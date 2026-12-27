use crate::json::{parse_json, JsonValue};
use crate::linux_ebpf::{self, EbpfPolicySpec};
use crate::macos_seatbelt;
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetOS {
    MacOS,
    Linux,
}

impl FromStr for TargetOS {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "macos" | "darwin" => Ok(TargetOS::MacOS),
            "linux" | "kali" => Ok(TargetOS::Linux),
            other => Err(format!("unsupported target_os: {}", other)),
        }
    }
}

impl TargetOS {
    pub fn as_str(&self) -> &'static str {
        match self {
            TargetOS::MacOS => "macos",
            TargetOS::Linux => "linux",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutionMode {
    NativeSandbox,
    KaliContainer,
}

impl FromStr for ExecutionMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "native_sandbox" | "native" | "" => Ok(ExecutionMode::NativeSandbox),
            "kali_container" | "kali" | "docker" => Ok(ExecutionMode::KaliContainer),
            other => Err(format!("unsupported execution_mode: {}", other)),
        }
    }
}

impl ExecutionMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            ExecutionMode::NativeSandbox => "native_sandbox",
            ExecutionMode::KaliContainer => "kali_container",
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Intent {
    pub command: String,
    pub args: Vec<String>,
    pub cwd: String,
    pub targets: Vec<String>,
    pub read_paths: Vec<String>,
    pub write_paths: Vec<String>,
}

impl Intent {
    pub fn base_command(&self) -> String {
        Path::new(self.command.trim())
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| self.command.trim().to_string())
    }
}

#[derive(Debug, Clone, Default)]
pub struct ScopeConfig {
    pub allowed_targets: Vec<String>,
    pub allowed_garden_paths: Vec<String>,
    pub allowed_tools: Vec<String>,
    pub local_host_ips: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct PolicyRequest {
    pub request_id: String,
    pub target_os: TargetOS,
    pub execution_mode: ExecutionMode,
    pub intent: Intent,
    pub scope: ScopeConfig,
}

impl PolicyRequest {
    pub fn from_json_str(raw: &str) -> Result<Self, String> {
        let val = parse_json(raw).map_err(|e| e.to_string())?;
        let obj = val
            .as_object()
            .ok_or_else(|| "PolicyRequest must be a JSON object".to_string())?;

        let request_id = obj
            .get("request_id")
            .and_then(JsonValue::as_str)
            .unwrap_or("req-unknown")
            .to_string();

        let default_os = if cfg!(target_os = "macos") {
            "macos"
        } else {
            "linux"
        };
        let target_os = TargetOS::from_str(
            obj.get("target_os")
                .and_then(JsonValue::as_str)
                .unwrap_or(default_os),
        )?;

        let execution_mode = ExecutionMode::from_str(
            obj.get("execution_mode")
                .and_then(JsonValue::as_str)
                .unwrap_or("native_sandbox"),
        )?;

        let intent_val = obj
            .get("intent")
            .ok_or_else(|| "missing required field: intent".to_string())?;
        let intent = Intent {
            command: intent_val.get_str("command").unwrap_or("").to_string(),
            args: intent_val.get_string_vec("args"),
            cwd: intent_val.get_str("cwd").unwrap_or("").to_string(),
            targets: intent_val.get_string_vec("targets"),
            read_paths: intent_val.get_string_vec("read_paths"),
            write_paths: intent_val.get_string_vec("write_paths"),
        };

        let scope = if let Some(scope_val) = obj.get("scope") {
            ScopeConfig {
                allowed_targets: scope_val.get_string_vec("allowed_targets"),
                allowed_garden_paths: scope_val.get_string_vec("allowed_garden_paths"),
                allowed_tools: scope_val.get_string_vec("allowed_tools"),
                local_host_ips: scope_val.get_string_vec("local_host_ips"),
            }
        } else {
            ScopeConfig::default()
        };

        Ok(Self {
            request_id,
            target_os,
            execution_mode,
            intent,
            scope,
        })
    }
}

#[derive(Debug, Clone)]
pub struct PolicyDecision {
    pub request_id: String,
    pub allowed: bool,
    pub target_os: TargetOS,
    pub execution_mode: ExecutionMode,
    pub rule_id: String,
    pub risk_level: String,
    pub reason: String,
    pub seatbelt_profile: Option<String>,
    pub ebpf_policy: Option<EbpfPolicySpec>,
}

impl PolicyDecision {
    fn deny(
        req: &PolicyRequest,
        rule_id: &str,
        risk_level: &str,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            request_id: req.request_id.clone(),
            allowed: false,
            target_os: req.target_os,
            execution_mode: req.execution_mode,
            rule_id: rule_id.to_string(),
            risk_level: risk_level.to_string(),
            reason: reason.into(),
            seatbelt_profile: None,
            ebpf_policy: None,
        }
    }

    pub fn to_json(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert(
            "request_id".to_string(),
            JsonValue::String(self.request_id.clone()),
        );
        map.insert("allowed".to_string(), JsonValue::Bool(self.allowed));
        map.insert(
            "target_os".to_string(),
            JsonValue::String(self.target_os.as_str().to_string()),
        );
        map.insert(
            "execution_mode".to_string(),
            JsonValue::String(self.execution_mode.as_str().to_string()),
        );
        map.insert(
            "rule_id".to_string(),
            JsonValue::String(self.rule_id.clone()),
        );
        map.insert(
            "risk_level".to_string(),
            JsonValue::String(self.risk_level.clone()),
        );
        map.insert("reason".to_string(), JsonValue::String(self.reason.clone()));
        map.insert(
            "seatbelt_profile".to_string(),
            match &self.seatbelt_profile {
                Some(p) => JsonValue::String(p.clone()),
                None => JsonValue::Null,
            },
        );
        map.insert(
            "ebpf_policy".to_string(),
            match &self.ebpf_policy {
                Some(e) => e.to_json(),
                None => JsonValue::Null,
            },
        );
        JsonValue::Object(map)
    }
}

const DESTRUCTIVE_COMMANDS: &[&str] = &[
    "rm",
    "rmdir",
    "unlink",
    "shred",
    "mkfs",
    "mkfs.ext4",
    "mkfs.apfs",
    "fdisk",
    "diskutil",
    "dd",
    "shutdown",
    "reboot",
    "halt",
    "killall",
    "launchctl",
    "sudo",
    "su",
    "dscl",
    "security",
];

const SHELL_WRAPPERS: &[&str] = &["sh", "bash", "zsh", "dash", "fish"];

const SHELL_DANGEROUS_PATTERNS: &[&str] = &[
    "rm -rf",
    "rm -fr",
    "rm -r ",
    "unlink ",
    "mkfs",
    "dd ",
    "chmod 777",
    ":(){",
    "shutdown",
    "reboot",
    "sudo ",
];

const SENSITIVE_SUBSTRINGS: &[&str] = &[
    ".ssh",
    ".gnupg",
    ".aws",
    ".kube",
    ".docker/config.json",
    "id_rsa",
    "id_ed25519",
    "authorized_keys",
    "Library/Keychains",
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/sudoers",
    "/root/.ssh",
    "/proc/kcore",
    "/sys/kernel",
    "/private/etc/sudoers",
    "/private/etc/master.passwd",
];

const SENSITIVE_PREFIXES: &[&str] = &[
    "/boot",
    "/System",
    "/usr/bin",
    "/usr/sbin",
    "/bin",
    "/sbin",
    "/Library/Keychains",
];

const MACOS_DEFAULT_TOOLS: &[&str] = &[
    "ls",
    "pwd",
    "echo",
    "cat",
    "head",
    "tail",
    "grep",
    "find",
    "wc",
    "stat",
    "file",
    "uname",
    "date",
    "nmap",
    "dig",
    "host",
    "whois",
    "curl",
    "ping",
    "traceroute",
];

const LINUX_EXTRA_TOOLS: &[&str] = &[
    "gobuster", "ffuf", "nuclei", "nikto", "httpx", "sqlmap", "nc", "ss", "ip",
];

const NETWORK_TOOLS: &[&str] = &[
    "nmap",
    "curl",
    "ping",
    "nc",
    "nikto",
    "gobuster",
    "ffuf",
    "nuclei",
    "httpx",
    "sqlmap",
    "traceroute",
    "dig",
    "host",
    "whois",
];

pub fn is_network_tool(base_cmd: &str) -> bool {
    NETWORK_TOOLS.contains(&base_cmd)
}

fn is_tool_allowlisted(base_cmd: &str, os: TargetOS, extra: &[String]) -> bool {
    if MACOS_DEFAULT_TOOLS.contains(&base_cmd) {
        return true;
    }
    if os == TargetOS::Linux && LINUX_EXTRA_TOOLS.contains(&base_cmd) {
        return true;
    }
    extra.iter().any(|t| t == base_cmd)
}

fn home_dir() -> String {
    std::env::var("HOME").unwrap_or_else(|_| "/Users/unknown".to_string())
}

fn expand_home(raw: &str) -> String {
    let home = home_dir();
    if raw == "~" {
        return home;
    }
    if let Some(rest) = raw.strip_prefix("~/") {
        return format!("{}/{}", home, rest);
    }
    raw.replace("$HOME", &home)
}

pub fn normalize_path(raw: &str) -> PathBuf {
    let expanded = expand_home(raw.trim());
    let path = Path::new(&expanded);
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(c) => out.push(c),
        }
    }
    out
}

fn is_sensitive_token(raw: &str) -> Option<&'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') && !trimmed.contains('/') {
        return None;
    }
    let normalized = normalize_path(trimmed).to_string_lossy().to_string();
    let lower_raw = trimmed.to_ascii_lowercase();
    let lower_norm = normalized.to_ascii_lowercase();

    for sub in SENSITIVE_SUBSTRINGS {
        let s = sub.to_ascii_lowercase();
        if lower_raw.contains(&s) || lower_norm.contains(&s) {
            return Some(sub);
        }
    }

    // Check basename == ".env" or path containing "/.env"
    if let Some(name) = Path::new(&normalized).file_name().and_then(|n| n.to_str()) {
        if name == ".env" || name.starts_with(".env.") {
            return Some(".env");
        }
    }

    for prefix in SENSITIVE_PREFIXES {
        if normalized == *prefix || normalized.starts_with(&format!("{}/", prefix)) {
            return Some(prefix);
        }
    }

    None
}

fn is_within_garden(candidate: &str, garden_paths: &[String]) -> bool {
    let norm_cand = normalize_path(candidate);
    for g in garden_paths {
        let norm_g = normalize_path(g);
        if norm_cand == norm_g || norm_cand.starts_with(&norm_g) {
            return true;
        }
    }
    false
}

fn extract_targets(intent: &Intent) -> Vec<String> {
    let mut targets = Vec::new();
    for t in &intent.targets {
        let trimmed = t.trim();
        if !trimmed.is_empty() {
            targets.push(trimmed.to_string());
        }
    }

    let base_cmd = intent.base_command();
    let mut i = 0;
    while i < intent.args.len() {
        let arg = intent.args[i].trim();
        if arg.starts_with('-') {
            // Skip value for flags that take an argument (like -p 80,443 or -H "Header")
            if matches!(
                arg,
                "-p" | "-H" | "-X" | "-d" | "-o" | "-oN" | "-oX" | "-u" | "-w" | "-t" | "-T"
            ) {
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }

        // URL extraction for curl / httpx / nikto / sqlmap
        if let Some(host) = extract_host_from_url(arg) {
            if !targets.contains(&host) {
                targets.push(host);
            }
            i += 1;
            continue;
        }

        // Bare IP / CIDR / hostname token
        if is_ip_or_cidr_or_host(arg, &base_cmd) && !targets.contains(&arg.to_string()) {
            targets.push(arg.to_string());
        }
        i += 1;
    }

    targets
}

fn extract_host_from_url(s: &str) -> Option<String> {
    let rest = s
        .strip_prefix("http://")
        .or_else(|| s.strip_prefix("https://"))?;
    let authority = rest.split('/').next()?;
    let host_port = authority.split('@').next_back()?;
    if host_port.starts_with('[') {
        let end = host_port.find(']')?;
        Some(host_port[1..end].to_string())
    } else {
        Some(host_port.split(':').next()?.to_string())
    }
}

fn is_ip_or_cidr_or_host(token: &str, base_cmd: &str) -> bool {
    if token.contains('/') {
        if let Some((ip_part, prefix)) = token.split_once('/') {
            if ip_part.parse::<Ipv4Addr>().is_ok()
                && prefix.parse::<u8>().map(|p| p <= 32).unwrap_or(false)
            {
                return true;
            }
        }
        return false;
    }
    if token.parse::<Ipv4Addr>().is_ok()
        || token == "::1"
        || token.eq_ignore_ascii_case("localhost")
    {
        return true;
    }
    if matches!(
        base_cmd,
        "nmap" | "ping" | "dig" | "host" | "whois" | "traceroute"
    ) && token.contains('.')
        && token
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    {
        return true;
    }
    false
}

fn is_self_target(target: &str, local_ips: &[String]) -> bool {
    let clean = target.split('/').next().unwrap_or(target).trim();
    let lower = clean.to_ascii_lowercase();
    if lower == "localhost" || lower.ends_with(".localhost") || clean == "::1" || clean == "0.0.0.0"
    {
        return true;
    }
    if let Ok(ip) = clean.parse::<Ipv4Addr>() {
        let octets = ip.octets();
        // Loopback 127.0.0.0/8
        if octets[0] == 127 {
            return true;
        }
        // Unspecified 0.0.0.0/8
        if octets[0] == 0 {
            return true;
        }
        // Link-local 169.254.0.0/16
        if octets[0] == 169 && octets[1] == 254 {
            return true;
        }
    }
    local_ips
        .iter()
        .any(|lip| lip.trim().eq_ignore_ascii_case(clean))
}

fn target_in_scope(target: &str, allowed_targets: &[String]) -> bool {
    let clean = target.trim();
    for allowed in allowed_targets {
        let a = allowed.trim();
        if a.is_empty() {
            continue;
        }
        if clean.eq_ignore_ascii_case(a) {
            return true;
        }
        if let Some((net_str, prefix_str)) = a.split_once('/') {
            if let (Ok(net_ip), Ok(prefix), Ok(target_ip)) = (
                net_str.parse::<Ipv4Addr>(),
                prefix_str.parse::<u32>(),
                clean.parse::<Ipv4Addr>(),
            ) {
                if prefix <= 32 {
                    let mask = if prefix == 0 {
                        0u32
                    } else {
                        u32::MAX << (32 - prefix)
                    };
                    if (u32::from(net_ip) & mask) == (u32::from(target_ip) & mask) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

pub fn evaluate(req: &PolicyRequest) -> PolicyDecision {
    let cmd = req.intent.command.trim();
    // 1. Empty command or null bytes
    if cmd.is_empty() || cmd.contains('\0') || req.intent.args.iter().any(|a| a.contains('\0')) {
        return PolicyDecision::deny(
            req,
            "RULE_EMPTY_COMMAND",
            "high",
            "Command is empty or contains invalid null bytes.",
        );
    }

    let base_cmd = req.intent.base_command();

    // 2. Destructive or privileged commands
    if DESTRUCTIVE_COMMANDS.contains(&base_cmd.as_str()) {
        return PolicyDecision::deny(
            req,
            "RULE_DESTRUCTIVE_OR_PRIVILEGED_CMD",
            "critical",
            format!("Blocked destructive or privileged command '{}'.", base_cmd),
        );
    }
    if SHELL_WRAPPERS.contains(&base_cmd.as_str()) {
        let joined = req.intent.args.join(" ").to_ascii_lowercase();
        for pat in SHELL_DANGEROUS_PATTERNS {
            if joined.contains(pat) {
                return PolicyDecision::deny(
                    req,
                    "RULE_DESTRUCTIVE_OR_PRIVILEGED_CMD",
                    "critical",
                    format!(
                        "Blocked shell wrapper '{}' containing dangerous pattern '{}'.",
                        base_cmd, pat
                    ),
                );
            }
        }
    }

    // 3. Sensitive path protection
    // Check cwd, args, read_paths, write_paths (skipping executable path itself)
    let mut paths_to_check: Vec<&str> = Vec::new();
    if !req.intent.cwd.is_empty() {
        paths_to_check.push(&req.intent.cwd);
    }
    for a in &req.intent.args {
        paths_to_check.push(a.as_str());
    }
    for p in &req.intent.read_paths {
        paths_to_check.push(p.as_str());
    }
    for p in &req.intent.write_paths {
        paths_to_check.push(p.as_str());
    }
    for token in paths_to_check {
        if let Some(matched) = is_sensitive_token(token) {
            return PolicyDecision::deny(
                req,
                "RULE_SENSITIVE_PATH",
                "critical",
                format!(
                    "Access to sensitive path '{}' (matched '{}') is blocked by default.",
                    token, matched
                ),
            );
        }
    }

    // 4. Tool allowlist
    if !is_tool_allowlisted(&base_cmd, req.target_os, &req.scope.allowed_tools) {
        return PolicyDecision::deny(
            req,
            "RULE_TOOL_NOT_ALLOWLISTED",
            "high",
            format!(
                "Tool '{}' is not in the {} allowlist.",
                base_cmd,
                req.target_os.as_str()
            ),
        );
    }

    // 5. User Garden boundary (enforced whenever allowed_garden_paths is set or on macOS writes/cwd)
    if !req.scope.allowed_garden_paths.is_empty() {
        if !req.intent.cwd.is_empty()
            && !is_within_garden(&req.intent.cwd, &req.scope.allowed_garden_paths)
        {
            return PolicyDecision::deny(
                req,
                "RULE_USER_GARDEN_VIOLATION",
                "high",
                format!(
                    "Working directory '{}' is outside the authorized User Garden.",
                    req.intent.cwd
                ),
            );
        }
        for wp in &req.intent.write_paths {
            if !is_within_garden(wp, &req.scope.allowed_garden_paths) {
                return PolicyDecision::deny(
                    req,
                    "RULE_USER_GARDEN_VIOLATION",
                    "high",
                    format!("Write path '{}' is outside the authorized User Garden.", wp),
                );
            }
        }
    } else if req.target_os == TargetOS::MacOS && !req.intent.write_paths.is_empty() {
        return PolicyDecision::deny(
            req,
            "RULE_USER_GARDEN_VIOLATION",
            "high",
            "Write operations on macOS require an explicit allowed_garden_paths boundary.",
        );
    }

    // 6. Anti-Self-Scan & 7. ROE Target Scope for network/recon tools
    if is_network_tool(&base_cmd) {
        let targets = extract_targets(&req.intent);
        for t in &targets {
            if is_self_target(t, &req.scope.local_host_ips) {
                return PolicyDecision::deny(
                    req,
                    "RULE_ANTI_SELF_SCAN",
                    "critical",
                    format!(
                        "Anti-Self-Scan blocked network target '{}' (loopback/local host).",
                        t
                    ),
                );
            }
        }
        if !targets.is_empty() {
            if req.scope.allowed_targets.is_empty() {
                return PolicyDecision::deny(
                    req,
                    "RULE_TARGET_OUT_OF_SCOPE",
                    "high",
                    format!(
                        "Target '{}' rejected: no allowed_targets defined in Rules of Engagement.",
                        targets[0]
                    ),
                );
            }
            for t in &targets {
                if !target_in_scope(t, &req.scope.allowed_targets) {
                    return PolicyDecision::deny(
                        req,
                        "RULE_TARGET_OUT_OF_SCOPE",
                        "high",
                        format!("Target '{}' is outside the authorized ROE scope.", t),
                    );
                }
            }
        }
    }

    // 8. Allowed -> emit OS-native enforcement artifact
    let risk_level = if is_network_tool(&base_cmd) {
        "medium"
    } else {
        "low"
    };

    match req.target_os {
        TargetOS::MacOS => {
            let profile = macos_seatbelt::generate_profile(&req.intent, &req.scope);
            PolicyDecision {
                request_id: req.request_id.clone(),
                allowed: true,
                target_os: req.target_os,
                execution_mode: req.execution_mode,
                rule_id: "RULE_ALLOWED".to_string(),
                risk_level: risk_level.to_string(),
                reason: "Authorized by macOS Seatbelt unified policy engine.".to_string(),
                seatbelt_profile: Some(profile),
                ebpf_policy: None,
            }
        }
        TargetOS::Linux => {
            let ebpf_spec = linux_ebpf::generate_policy(&req.intent, &req.scope);
            PolicyDecision {
                request_id: req.request_id.clone(),
                allowed: true,
                target_os: req.target_os,
                execution_mode: req.execution_mode,
                rule_id: "RULE_ALLOWED".to_string(),
                risk_level: risk_level.to_string(),
                reason: "Authorized by Linux/Kali eBPF unified policy engine.".to_string(),
                seatbelt_profile: None,
                ebpf_policy: Some(ebpf_spec),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mac_scope() -> ScopeConfig {
        ScopeConfig {
            allowed_targets: vec!["203.0.113.0/24".into(), "scanme.example".into()],
            allowed_garden_paths: vec!["/Users/test/Projects".into()],
            allowed_tools: vec![],
            local_host_ips: vec!["192.168.1.42".into()],
        }
    }

    fn base_req(os: TargetOS, cmd: &str, args: Vec<&str>) -> PolicyRequest {
        PolicyRequest {
            request_id: "t-1".into(),
            target_os: os,
            execution_mode: if os == TargetOS::MacOS {
                ExecutionMode::NativeSandbox
            } else {
                ExecutionMode::KaliContainer
            },
            intent: Intent {
                command: cmd.into(),
                args: args.into_iter().map(String::from).collect(),
                cwd: "/Users/test/Projects".into(),
                targets: vec![],
                read_paths: vec![],
                write_paths: vec![],
            },
            scope: mac_scope(),
        }
    }

    #[test]
    fn allows_safe_garden_ls_on_macos() {
        let req = base_req(TargetOS::MacOS, "ls", vec!["-la"]);
        let dec = evaluate(&req);
        assert!(dec.allowed);
        assert_eq!(dec.rule_id, "RULE_ALLOWED");
        let prof = dec.seatbelt_profile.expect("seatbelt profile");
        assert!(prof.contains("(deny default)"));
        assert!(prof.contains("/Users/test/Projects"));
        assert!(prof.contains("(deny network*)"));
    }

    #[test]
    fn blocks_empty_command() {
        let req = base_req(TargetOS::MacOS, "   ", vec![]);
        let dec = evaluate(&req);
        assert!(!dec.allowed);
        assert_eq!(dec.rule_id, "RULE_EMPTY_COMMAND");
    }

    #[test]
    fn blocks_destructive_rm_and_shell_wrapper() {
        let dec1 = evaluate(&base_req(TargetOS::MacOS, "rm", vec!["-rf", "/"]));
        assert!(!dec1.allowed);
        assert_eq!(dec1.rule_id, "RULE_DESTRUCTIVE_OR_PRIVILEGED_CMD");

        let dec2 = evaluate(&base_req(
            TargetOS::MacOS,
            "bash",
            vec!["-c", "rm -rf ./tmp"],
        ));
        assert!(!dec2.allowed);
        assert_eq!(dec2.rule_id, "RULE_DESTRUCTIVE_OR_PRIVILEGED_CMD");
    }

    #[test]
    fn blocks_sensitive_ssh_and_shadow_paths() {
        let dec1 = evaluate(&base_req(TargetOS::MacOS, "cat", vec!["~/.ssh/id_rsa"]));
        assert!(!dec1.allowed);
        assert_eq!(dec1.rule_id, "RULE_SENSITIVE_PATH");

        let dec2 = evaluate(&base_req(TargetOS::Linux, "cat", vec!["/etc/shadow"]));
        assert!(!dec2.allowed);
        assert_eq!(dec2.rule_id, "RULE_SENSITIVE_PATH");
    }

    #[test]
    fn blocks_user_garden_escape_with_dotdot() {
        let mut req = base_req(TargetOS::MacOS, "echo", vec!["hi"]);
        req.intent.write_paths = vec!["/Users/test/Projects/../../etc/hosts".into()];
        let dec = evaluate(&req);
        assert!(!dec.allowed);
        assert_eq!(dec.rule_id, "RULE_USER_GARDEN_VIOLATION");
    }

    #[test]
    fn blocks_unallowlisted_tool() {
        let dec = evaluate(&base_req(
            TargetOS::MacOS,
            "python3",
            vec!["-c", "print(1)"],
        ));
        assert!(!dec.allowed);
        assert_eq!(dec.rule_id, "RULE_TOOL_NOT_ALLOWLISTED");
    }

    #[test]
    fn blocks_anti_self_scan_loopback_and_local_ip() {
        let dec1 = evaluate(&base_req(TargetOS::MacOS, "nmap", vec!["-sV", "127.0.0.1"]));
        assert!(!dec1.allowed);
        assert_eq!(dec1.rule_id, "RULE_ANTI_SELF_SCAN");

        let dec2 = evaluate(&base_req(
            TargetOS::MacOS,
            "nmap",
            vec!["-sV", "192.168.1.42"],
        ));
        assert!(!dec2.allowed);
        assert_eq!(dec2.rule_id, "RULE_ANTI_SELF_SCAN");
    }

    #[test]
    fn blocks_out_of_scope_target_and_allows_cidr_target() {
        let dec_deny = evaluate(&base_req(TargetOS::MacOS, "nmap", vec!["-sV", "10.0.0.5"]));
        assert!(!dec_deny.allowed);
        assert_eq!(dec_deny.rule_id, "RULE_TARGET_OUT_OF_SCOPE");

        let dec_allow = evaluate(&base_req(
            TargetOS::MacOS,
            "nmap",
            vec!["-sV", "203.0.113.10"],
        ));
        assert!(dec_allow.allowed);
        assert!(dec_allow
            .seatbelt_profile
            .unwrap()
            .contains("(allow network-outbound)"));
    }

    #[test]
    fn linux_kali_emits_ebpf_policy_spec() {
        let dec = evaluate(&base_req(
            TargetOS::Linux,
            "gobuster",
            vec!["dir", "-u", "http://203.0.113.20"],
        ));
        assert!(dec.allowed);
        let ebpf = dec.ebpf_policy.expect("ebpf policy spec");
        assert!(ebpf.blocked_syscalls.contains(&"unlink".to_string()));
        assert!(ebpf.lsm_hooks.contains(&"inode_unlink".to_string()));
        assert_eq!(ebpf.network_isolation, "isolated-bridge-no-host-lan");
    }
}
