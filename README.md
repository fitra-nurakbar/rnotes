# rnotes

Fast, **100% offline** native Linux notes workspace inspired by Standard Notes, built in Rust and Slint.

No account, signup, cloud sync, or telemetry — all notes, tags, smart views, revision history, and attachments stay locally on your machine.

## Key Features

- **Standard Notes-Inspired 3-Pane Dynamic UI**:
  - Collapsible sidebar (`216px` expanded ↔ `44px` icon rail) with tag search, Views (`Notes`, `Pinned`, `Starred`, `Archived`, `Trash`, `Untagged`), Smart Views DSL, and nested `#folder/subtag` hierarchy.
  - Fluid, unrestricted drag splitters (with double-click reset) and responsive narrow/wide pane layouts.
  - Light (`Clean Daylight`) and dark themes (`Dark Charcoal`, `Midnight OLED`, `Solarized Dark`, `Titanium Slate`, `System Default`) switchable from the bottom bar or Preferences.
- **7 Built-in Note Editors**:
  - **Markdown** (Edit / Split / Live Preview, checklists, tables, `[[WikiLinks]]`, backlinks, clipboard image paste)
  - **Plain Text**
  - **Super** (block-based editor with `/h1`, `/h2`, `/todo`, `/callout`, `/toggle`, `/code`, `/hr` slash commands)
  - **Task List**
  - **Code** (syntax highlighting for Rust, TypeScript, Python, SQL, JSON, Bash)
  - **Authenticator** (live RFC 6238 2FA TOTP generator)
  - **Spreadsheet** (grid with `=SUM(...)`, `=AVG(...)`, and arithmetic formulas)
- **Local-First Storage & Security**:
  - Bundled SQLite + FTS5 full-text search and session revision snapshots.
  - Optional local vault encryption using **Argon2id + XChaCha20-Poly1305** with idle auto-lock and per-note protection.
  - Standard Notes `004` JSON import/export (plain or encrypted), Markdown/text import, full `.zip` vault export, and standalone HTML article export.

## Installation (Linux x86_64)

### Option 1: Debian / Ubuntu (`.deb`)

```bash
sudo apt install ./rnotes_0.1.0_amd64.deb
```

### Option 2: Portable Tarball (`.tar.gz`)

```bash
tar -xzf rnotes-0.1.0-linux-x86_64.tar.gz
cd rnotes-0.1.0-linux-x86_64
./install.sh
```

Installs to `~/.local` by default (override with `PREFIX=/usr/local ./install.sh`).

### Option 3: Build from Source

Requires Rust toolchain (`cargo`) and `libfontconfig1` at runtime.

```bash
make verify
make install-local
```

## Keyboard Shortcuts

| Shortcut | Action |
| --- | --- |
| `Ctrl + N` | Create new Markdown note |
| `Ctrl + Shift + F` / `Ctrl + K` | Focus global FTS5 search |
| `Ctrl + F` | Toggle in-note Find & Replace |
| `Ctrl + B` / `Ctrl + I` | Bold / Italic selection |
| `Ctrl + V` | Paste clipboard image at cursor |
| `Alt + ↑` / `Alt + ↓` | Select previous / next note |
| `Ctrl + \` | Collapse / expand sidebar |
| `Ctrl + Shift + P` | Cycle Edit / Split / Preview |
| `F11` / `Alt + Shift + F` | Toggle Focus Mode |
| `Ctrl + L` | Lock encrypted vault |
| `Ctrl + ,` | Open / close Preferences |

## Testing & Release Packaging

```bash
make verify   # Runs cargo fmt --check, cargo test --all-targets, clippy (-D warnings), desktop-file-validate
make dist     # Builds release .tar.gz, .deb, and SHA256SUMS.txt in dist/
```

## License

MIT — see [LICENSE](LICENSE).
