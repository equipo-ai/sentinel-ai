use sentinel_policy::json::{to_json_string, JsonValue};
use sentinel_policy::macos_seatbelt;
use sentinel_policy::policy::{evaluate, PolicyRequest, TargetOS};
use std::collections::BTreeMap;
use std::io::{self, Read};
use std::process;

const VERSION: &str = "0.1.0";

fn read_stdin() -> Result<String, String> {
    let mut buf = String::new();
    io::stdin()
        .read_to_string(&mut buf)
        .map_err(|e| format!("failed to read stdin: {}", e))?;
    Ok(buf)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let subcmd = args.get(1).map(String::as_str).unwrap_or("help");

    match subcmd {
        "version" => {
            println!("sentinel-policy {}", VERSION);
        }
        "eval" => {
            let raw = match read_stdin() {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("{}", e);
                    process::exit(2);
                }
            };
            let req = match PolicyRequest::from_json_str(&raw) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("invalid PolicyRequest: {}", e);
                    process::exit(2);
                }
            };
            let decision = evaluate(&req);
            println!("{}", to_json_string(&decision.to_json()));
        }
        "exec" => {
            let raw = match read_stdin() {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("{}", e);
                    process::exit(2);
                }
            };
            let req = match PolicyRequest::from_json_str(&raw) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("invalid PolicyRequest: {}", e);
                    process::exit(2);
                }
            };
            let decision = evaluate(&req);
            if !decision.allowed {
                println!("{}", to_json_string(&decision.to_json()));
                process::exit(10);
            }
            match req.target_os {
                TargetOS::MacOS => {
                    let profile = decision.seatbelt_profile.clone().unwrap_or_default();
                    match macos_seatbelt::execute_in_seatbelt(&profile, &req.intent) {
                        Ok(res) => {
                            let mut out = BTreeMap::new();
                            out.insert("decision".to_string(), decision.to_json());
                            out.insert(
                                "exit_code".to_string(),
                                JsonValue::Number(res.exit_code as f64),
                            );
                            out.insert("stdout".to_string(), JsonValue::String(res.stdout));
                            out.insert("stderr".to_string(), JsonValue::String(res.stderr));
                            println!("{}", to_json_string(&JsonValue::Object(out)));
                            if res.exit_code != 0 {
                                process::exit(res.exit_code);
                            }
                        }
                        Err(err) => {
                            eprintln!("{}", err);
                            process::exit(71);
                        }
                    }
                }
                TargetOS::Linux => {
                    eprintln!("Direct Linux eBPF execution requires Phase 3 Kali container runtime; use 'eval' to inspect EbpfPolicySpec.");
                    process::exit(12);
                }
            }
        }
        _ => {
            eprintln!("Usage: sentinel-policy <eval|exec|version>");
            process::exit(1);
        }
    }
}
