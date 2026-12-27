.PHONY: build-rust build-go build test-rust test-go test-vscode test lint verify-all demo ui-install ui-dev package-macos-adhoc package-macos-release clean

RUST_MANIFEST := security/rust-sandbox/Cargo.toml
GO_BIN := bin/sentinel
RUST_BIN := security/rust-sandbox/target/release/sentinel-policy

build-rust:
	cargo build --release --manifest-path $(RUST_MANIFEST)

build-go:
	mkdir -p bin
	go build -o $(GO_BIN) ./cmd/sentinel

build: build-rust build-go

test-rust:
	cargo test --manifest-path $(RUST_MANIFEST)

test-go: build-rust
	go test -race -v ./...

test-vscode: build
	node --test editors/vscode/test/sentinel_cli.test.js

test: test-rust test-go test-vscode

lint:
	cargo fmt --manifest-path $(RUST_MANIFEST) --check
	cargo clippy --manifest-path $(RUST_MANIFEST) --all-targets -- -D warnings
	go vet ./...
	bash -n scripts/macos/package_and_sign.sh scripts/macos/notarize_setup.sh
	plutil -lint ui/src-tauri/Info.plist ui/src-tauri/Entitlements.plist

verify-all: lint test build

demo: build
	./$(GO_BIN) demo

ui-install:
	cd ui && npm install

ui-dev: build
	cd ui && npm run tauri dev

package-macos-adhoc: build
	./scripts/macos/package_and_sign.sh --ad-hoc --skip-build

package-macos-release: build
	./scripts/macos/package_and_sign.sh --notarize --skip-build

clean:
	rm -rf bin .sentinel
	cargo clean --manifest-path $(RUST_MANIFEST)
