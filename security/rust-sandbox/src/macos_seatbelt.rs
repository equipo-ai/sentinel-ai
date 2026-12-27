use crate::policy::{is_network_tool, Intent, ScopeConfig};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

fn sb_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

pub fn generate_profile(intent: &Intent, scope: &ScopeConfig) -> String {
    let mut p = String::new();
    p.push_str("(version 1)\n");
    p.push_str("(deny default)\n");
    p.push_str("; Sentinel-IA macOS Seatbelt profile (Secure by Default)\n");
    p.push_str("(allow process-exec)\n");
    p.push_str("(allow process-fork)\n");
    p.push_str("(allow signal (target self))\n");
    p.push_str("(allow sysctl-read)\n");
    p.push_str("(allow file-read-metadata)\n");

    // Minimal read-only runtime paths required to execute binaries on macOS (including Apple Silicon dyld cryptexes)
    p.push_str("(allow file-map-executable\n");
    p.push_str("  (subpath \"/usr/lib\")\n");
    p.push_str("  (subpath \"/usr/bin\")\n");
    p.push_str("  (subpath \"/bin\")\n");
    p.push_str("  (subpath \"/opt/homebrew\")\n");
    p.push_str("  (subpath \"/System/Library\")\n");
    p.push_str("  (subpath \"/System/Cryptexes\")\n");
    p.push_str("  (subpath \"/private/var/db/dyld\")\n");
    p.push_str(")\n");

    p.push_str("(allow file-read*\n");
    p.push_str("  (literal \"/\")\n");
    p.push_str("  (subpath \"/usr/lib\")\n");
    p.push_str("  (subpath \"/usr/share\")\n");
    p.push_str("  (subpath \"/usr/bin\")\n");
    p.push_str("  (subpath \"/bin\")\n");
    p.push_str("  (subpath \"/opt/homebrew\")\n");
    p.push_str("  (subpath \"/System/Library\")\n");
    p.push_str("  (subpath \"/System/Cryptexes\")\n");
    p.push_str("  (subpath \"/private/var/db/dyld\")\n");
    p.push_str("  (subpath \"/Library/Preferences\")\n");
    p.push_str("  (literal \"/dev/null\")\n");
    p.push_str("  (literal \"/dev/urandom\")\n");
    p.push_str("  (literal \"/dev/random\")\n");
    p.push_str(")\n");

    // Allow read/write strictly inside authorized User Garden paths
    if !scope.allowed_garden_paths.is_empty() {
        p.push_str("(allow file-read* file-write*\n");
        for g in &scope.allowed_garden_paths {
            p.push_str(&format!("  (subpath \"{}\")\n", sb_escape(g)));
        }
        p.push_str(")\n");
    }

    // Explicit denials for sensitive credentials and system files (last rule wins in SBPL)
    p.push_str("(deny file-read* file-write*\n");
    p.push_str("  (regex #\".*/\\.ssh(/|$)\")\n");
    p.push_str("  (regex #\".*/\\.aws(/|$)\")\n");
    p.push_str("  (regex #\".*/\\.gnupg(/|$)\")\n");
    p.push_str("  (regex #\".*/\\.kube(/|$)\")\n");
    p.push_str("  (regex #\".*/Library/Keychains(/|$)\")\n");
    p.push_str("  (literal \"/private/etc/sudoers\")\n");
    p.push_str("  (literal \"/private/etc/master.passwd\")\n");
    p.push_str(")\n");

    // Network outbound only for explicitly authorized network/recon tools
    let base_cmd = intent.base_command();
    if is_network_tool(&base_cmd) {
        p.push_str("(allow network-outbound)\n");
        p.push_str("(allow mach-lookup (global-name \"com.apple.mDNSResponder\"))\n");
    } else {
        p.push_str("(deny network*)\n");
    }

    p
}

pub fn execute_in_seatbelt(profile: &str, intent: &Intent) -> Result<ExecResult, String> {
    if !cfg!(target_os = "macos") {
        return Err("Seatbelt execution is only supported on macOS hosts".to_string());
    }

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let profile_path: PathBuf = std::env::temp_dir().join(format!(
        "sentinel-seatbelt-{}-{}.sb",
        std::process::id(),
        nanos
    ));

    fs::write(&profile_path, profile)
        .map_err(|e| format!("failed to write temporary Seatbelt profile: {}", e))?;

    let mut cmd = Command::new("/usr/bin/sandbox-exec");
    cmd.arg("-f")
        .arg(&profile_path)
        .arg("--")
        .arg(&intent.command);
    for arg in &intent.args {
        cmd.arg(arg);
    }
    if !intent.cwd.is_empty() {
        cmd.current_dir(&intent.cwd);
    }

    let output_result = cmd.output();
    let _ = fs::remove_file(&profile_path);

    let output =
        output_result.map_err(|e| format!("failed to invoke /usr/bin/sandbox-exec: {}", e))?;

    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let exit_code = output.status.code().unwrap_or(-1);

    // Strictly fail closed when nested sandboxing blocks sandbox_apply
    if !output.status.success() && stderr.contains("sandbox_apply") {
        return Err(format!(
            "FAIL-CLOSED: Seatbelt sandbox_apply rejected by host kernel (exit {}): {}. Refusing to run unsandboxed.",
            exit_code,
            stderr.trim()
        ));
    }

    Ok(ExecResult {
        exit_code,
        stdout,
        stderr,
    })
}
