## Summary
Describe what this PR changes and why.

## Security & Architecture Checklist
- [ ] Preserves **fail-closed** enforcement (no silent fallback without sandboxing)
- [ ] Zero new external dependencies in Go (`go.mod`) or Rust core (`security/rust-sandbox/Cargo.toml`)
- [ ] No dynamic shell execution (`sh -c` / `bash -c` / `eval(`) — uses structured `argv`
- [ ] No secrets, tokens, keys, or personal paths committed
- [ ] Passed `make verify-all` (Rust fmt/clippy/test, Go vet/`-race`, VS Code tests, shell/plist lint)
- [ ] Passed `./bin/sentinel debt-radar --path . --json` with **0 critical** findings

## Testing Notes
Paste relevant command outputs or screenshots.
