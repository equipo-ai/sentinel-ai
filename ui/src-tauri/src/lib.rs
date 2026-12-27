use std::path::PathBuf;
use std::process::Command;

/// Quote-aware command line tokenizer (single/double quotes and backslash escapes).
/// Prevents shell injection by NEVER passing user input through `sh -c`.
pub fn split_command_line(input: &str) -> Result<Vec<String>, String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escape = false;
    let mut token_started = false;

    for ch in input.chars() {
        if escape {
            current.push(ch);
            escape = false;
            token_started = true;
            continue;
        }
        match ch {
            '\\' if !in_single => {
                escape = true;
                token_started = true;
            }
            '\'' if !in_double => {
                in_single = !in_single;
                token_started = true;
            }
            '"' if !in_single => {
                in_double = !in_double;
                token_started = true;
            }
            c if c.is_whitespace() && !in_single && !in_double => {
                if token_started {
                    args.push(std::mem::take(&mut current));
                    token_started = false;
                }
            }
            c => {
                current.push(c);
                token_started = true;
            }
        }
    }

    if escape {
        return Err("trailing backslash escape in command".to_string());
    }
    if in_single || in_double {
        return Err("unclosed quote in command".to_string());
    }
    if token_started {
        args.push(current);
    }
    Ok(args)
}

struct SentinelPaths {
    working_dir: PathBuf,
    sentinel_bin: PathBuf,
    policy_bin: Option<PathBuf>,
}

fn resolve_sentinel_paths() -> SentinelPaths {
    // 1. Explicit override (dev or custom install)
    if let Ok(env_root) = std::env::var("SENTINEL_ROOT") {
        let root = PathBuf::from(env_root);
        let bin = root.join("bin/sentinel");
        if bin.exists() {
            let policy = root.join("security/rust-sandbox/target/release/sentinel-policy");
            return SentinelPaths {
                working_dir: root,
                sentinel_bin: bin,
                policy_bin: policy.exists().then_some(policy),
            };
        }
    }

    // 2. Packaged macOS .app bundle: Contents/MacOS/<app> -> Contents/Resources/bin/sentinel
    if let Ok(exe) = std::env::current_exe() {
        if let Some(macos_dir) = exe.parent() {
            let mut candidates = vec![macos_dir.join("sentinel")];
            if let Some(contents_dir) = macos_dir.parent() {
                candidates.insert(0, contents_dir.join("Resources/bin/sentinel"));
            }
            for bin in candidates {
                if bin.exists() {
                    let policy = bin.parent().map(|d| d.join("sentinel-policy"));
                    let working_dir = std::env::var("HOME")
                        .map(|h| PathBuf::from(h).join("Projects"))
                        .ok()
                        .filter(|p| p.exists())
                        .unwrap_or_else(|| bin.parent().map(PathBuf::from).unwrap_or_else(|| PathBuf::from(".")));
                    return SentinelPaths {
                        working_dir,
                        sentinel_bin: bin,
                        policy_bin: policy.filter(|p| p.exists()),
                    };
                }
            }
        }
    }

    // 3. Development repository layout
    if let Ok(cwd) = std::env::current_dir() {
        for cand in [cwd.clone(), cwd.join(".."), cwd.join("../..")] {
            let bin = cand.join("bin/sentinel");
            if bin.exists() {
                let policy = cand.join("security/rust-sandbox/target/release/sentinel-policy");
                return SentinelPaths {
                    working_dir: cand,
                    sentinel_bin: bin,
                    policy_bin: policy.exists().then_some(policy),
                };
            }
        }
    }

    SentinelPaths {
        working_dir: PathBuf::from(".."),
        sentinel_bin: PathBuf::from("../bin/sentinel"),
        policy_bin: None,
    }
}

fn run_sentinel_json(args: &[String]) -> Result<serde_json::Value, String> {
    let paths = resolve_sentinel_paths();
    let mut cmd = Command::new(&paths.sentinel_bin);
    cmd.current_dir(&paths.working_dir).args(args);
    if let Some(policy_bin) = paths.policy_bin {
        cmd.env("SENTINEL_POLICY_BIN", policy_bin);
    }
    let output = cmd
        .output()
        .map_err(|e| format!("failed to run {}: {}", paths.sentinel_bin.display(), e))?;

    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();

    // Note: Sentinel-IA exits with code 10 on policy DENY while still printing valid JSON to stdout.
    if !stdout.trim().is_empty() {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&stdout) {
            return Ok(val);
        }
    }

    if !output.status.success() {
        return Err(format!(
            "sentinel exited with {:?}: {}",
            output.status.code(),
            stderr.trim()
        ));
    }
    serde_json::from_str(&stdout).map_err(|e| format!("invalid JSON from sentinel: {}", e))
}

#[tauri::command]
async fn run_sentinel_eval(
    command: String,
    target_os: Option<String>,
    garden: Option<String>,
    targets: Option<String>,
) -> Result<serde_json::Value, String> {
    let tokens = split_command_line(&command)?;
    if tokens.is_empty() {
        return Err("command cannot be empty".to_string());
    }

    let mut args = vec!["eval".to_string()];
    args.push("--os".to_string());
    args.push(target_os.unwrap_or_else(|| "auto".to_string()));
    if let Some(g) = garden.filter(|s| !s.trim().is_empty()) {
        args.push("--garden".to_string());
        args.push(g);
    }
    if let Some(t) = targets.filter(|s| !s.trim().is_empty()) {
        args.push("--target".to_string());
        args.push(t);
    }
    args.push("--".to_string());
    args.extend(tokens);

    run_sentinel_json(&args)
}

#[tauri::command]
async fn run_sentinel_ask(
    model: Option<String>,
    prompt: String,
    garden: Option<String>,
    targets: Option<String>,
) -> Result<serde_json::Value, String> {
    let mut args = vec![
        "ask".to_string(),
        "--model".to_string(),
        model.unwrap_or_else(|| "llama3.2".to_string()),
        "--prompt".to_string(),
        prompt,
    ];
    if let Some(g) = garden.filter(|s| !s.trim().is_empty()) {
        args.push("--garden".to_string());
        args.push(g);
    }
    if let Some(t) = targets.filter(|s| !s.trim().is_empty()) {
        args.push("--target".to_string());
        args.push(t);
    }
    run_sentinel_json(&args)
}

#[tauri::command]
async fn get_audit_logs(limit: Option<usize>) -> Result<serde_json::Value, String> {
    let args = vec![
        "audit".to_string(),
        "--limit".to_string(),
        limit.unwrap_or(500).to_string(),
    ];
    run_sentinel_json(&args)
}

#[tauri::command]
async fn search_memories(query: String, limit: Option<usize>) -> Result<serde_json::Value, String> {
    let args = vec![
        "memory".to_string(),
        "search".to_string(),
        "--query".to_string(),
        query,
        "--limit".to_string(),
        limit.unwrap_or(8).to_string(),
    ];
    run_sentinel_json(&args)
}

#[tauri::command]
async fn add_memory(text: String) -> Result<serde_json::Value, String> {
    let args = vec![
        "memory".to_string(),
        "add".to_string(),
        "--text".to_string(),
        text,
    ];
    run_sentinel_json(&args)
}

#[tauri::command]
async fn get_doctor_status() -> Result<serde_json::Value, String> {
    run_sentinel_json(&["doctor".to_string(), "--json".to_string()])
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            run_sentinel_eval,
            run_sentinel_ask,
            get_audit_logs,
            search_memories,
            add_memory,
            get_doctor_status
        ])
        .run(tauri::generate_context!())
        .expect("error while running Sentinel-IA Tauri application");
}

#[cfg(test)]
mod tests {
    use super::split_command_line;

    #[test]
    fn tokenizes_quoted_and_escaped_args() {
        let got = split_command_line("nmap -sV \"203.0.113.10\" -oN 'out file.txt'").unwrap();
        assert_eq!(got, vec!["nmap", "-sV", "203.0.113.10", "-oN", "out file.txt"]);
    }

    #[test]
    fn rejects_unclosed_quote() {
        assert!(split_command_line("echo \"unterminated").is_err());
    }
}
