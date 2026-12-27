use crate::json::JsonValue;
use crate::policy::{Intent, ScopeConfig};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EbpfPolicySpec {
    pub blocked_syscalls: Vec<String>,
    pub monitored_syscalls: Vec<String>,
    pub denied_paths: Vec<String>,
    pub lsm_hooks: Vec<String>,
    pub allowed_binaries: Vec<String>,
    pub network_isolation: String,
}

impl EbpfPolicySpec {
    pub fn to_json(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert(
            "blocked_syscalls".to_string(),
            vec_to_json(&self.blocked_syscalls),
        );
        map.insert(
            "monitored_syscalls".to_string(),
            vec_to_json(&self.monitored_syscalls),
        );
        map.insert("denied_paths".to_string(), vec_to_json(&self.denied_paths));
        map.insert("lsm_hooks".to_string(), vec_to_json(&self.lsm_hooks));
        map.insert(
            "allowed_binaries".to_string(),
            vec_to_json(&self.allowed_binaries),
        );
        map.insert(
            "network_isolation".to_string(),
            JsonValue::String(self.network_isolation.clone()),
        );
        JsonValue::Object(map)
    }
}

fn vec_to_json(items: &[String]) -> JsonValue {
    JsonValue::Array(items.iter().cloned().map(JsonValue::String).collect())
}

pub fn generate_policy(intent: &Intent, _scope: &ScopeConfig) -> EbpfPolicySpec {
    let base_bin = intent.base_command();
    EbpfPolicySpec {
        blocked_syscalls: vec![
            "unlink".into(),
            "unlinkat".into(),
            "rmdir".into(),
            "mount".into(),
            "ptrace".into(),
            "setuid".into(),
            "kexec_load".into(),
        ],
        monitored_syscalls: vec![
            "execve".into(),
            "execveat".into(),
            "openat".into(),
            "connect".into(),
        ],
        denied_paths: vec![
            "/etc/shadow".into(),
            "/etc/gshadow".into(),
            "/etc/sudoers".into(),
            "/root/.ssh".into(),
            ".ssh".into(),
            ".aws".into(),
            ".gnupg".into(),
            "/proc/kcore".into(),
            "/sys/kernel".into(),
            "/boot".into(),
        ],
        lsm_hooks: vec![
            "bprm_check_security".into(),
            "file_open".into(),
            "inode_unlink".into(),
        ],
        allowed_binaries: vec![base_bin],
        network_isolation: "isolated-bridge-no-host-lan".into(),
    }
}
