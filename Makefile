PREFIX ?= $(HOME)/.local
BINDIR := $(PREFIX)/bin
APPDIR := $(PREFIX)/share/applications
ICONDIR := $(PREFIX)/share/icons/hicolor/scalable/apps

.PHONY: run test check verify release dist install-local uninstall-local

run:
	cargo run

test:
	cargo test

check:
	cargo test
	cargo clippy -- -D warnings

verify:
	cargo fmt --all -- --check
	cargo test --all-targets
	cargo clippy --all-targets -- -D warnings
	desktop-file-validate packaging/rnotes.desktop

release:
	cargo build --release --bin rnotes

dist:
	./packaging/build-release.sh

install-local: release
	install -Dm755 target/release/rnotes "$(BINDIR)/rnotes"
	install -Dm644 assets/icons/rnotes.svg "$(ICONDIR)/rnotes.svg"
	sed "s|^Exec=rnotes|Exec=$(BINDIR)/rnotes|" packaging/rnotes.desktop > "$(APPDIR)/rnotes.desktop"
	chmod 644 "$(APPDIR)/rnotes.desktop"
	@echo "Installed rnotes to $(BINDIR)/rnotes and registered GNOME desktop launcher."

uninstall-local:
	rm -f "$(BINDIR)/rnotes" "$(ICONDIR)/rnotes.svg" "$(APPDIR)/rnotes.desktop"
	@echo "Uninstalled local rnotes files (vault in ~/.local/share/rnotes preserved)."
