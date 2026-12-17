#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

VERSION="$(grep -E '^version\s*=' Cargo.toml | head -n1 | cut -d'"' -f2)"
if [[ -z "$VERSION" ]]; then
    echo "error: failed to read version from Cargo.toml" >&2
    exit 1
fi

ARCH="$(uname -m)"
if [[ "$ARCH" != "x86_64" ]]; then
    echo "warning: building on $ARCH (artifact names target x86_64/amd64)" >&2
fi

if command -v desktop-file-validate >/dev/null 2>&1; then
    desktop-file-validate packaging/rnotes.desktop
fi

echo "==> Building optimized release binary (v${VERSION})..."
cargo build --release --bin rnotes

BIN_PATH="target/release/rnotes"
if [[ ! -x "$BIN_PATH" ]]; then
    echo "error: missing release binary at $BIN_PATH" >&2
    exit 1
fi

DIST_DIR="$ROOT_DIR/dist"
rm -rf "$DIST_DIR"
mkdir -p "$DIST_DIR"

# 1. Portable Linux x86_64 tarball
TAR_NAME="rnotes-${VERSION}-linux-x86_64"
TAR_STAGE="$DIST_DIR/$TAR_NAME"
mkdir -p "$TAR_STAGE"

install -Dm755 "$BIN_PATH" "$TAR_STAGE/rnotes"
install -Dm644 assets/icons/rnotes.svg "$TAR_STAGE/rnotes.svg"
install -Dm644 packaging/rnotes.desktop "$TAR_STAGE/rnotes.desktop"
install -Dm644 README.md "$TAR_STAGE/README.md"
install -Dm644 LICENSE "$TAR_STAGE/LICENSE"

cat > "$TAR_STAGE/install.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PREFIX="${PREFIX:-$HOME/.local}"
BINDIR="${PREFIX}/bin"
APPDIR="${PREFIX}/share/applications"
ICONDIR="${PREFIX}/share/icons/hicolor/scalable/apps"

install -Dm755 "$SCRIPT_DIR/rnotes" "$BINDIR/rnotes"
install -Dm644 "$SCRIPT_DIR/rnotes.svg" "$ICONDIR/rnotes.svg"
mkdir -p "$APPDIR"
sed "s|^Exec=rnotes|Exec=$BINDIR/rnotes|" "$SCRIPT_DIR/rnotes.desktop" > "$APPDIR/rnotes.desktop"
chmod 644 "$APPDIR/rnotes.desktop"

echo "Installed rnotes to $BINDIR/rnotes"
EOF
chmod 755 "$TAR_STAGE/install.sh"

tar -C "$DIST_DIR" -czf "$DIST_DIR/${TAR_NAME}.tar.gz" "$TAR_NAME"

# 2. Debian / Ubuntu amd64 .deb package
DEB_NAME="rnotes_${VERSION}_amd64"
DEB_STAGE="$DIST_DIR/$DEB_NAME"
mkdir -p "$DEB_STAGE/DEBIAN"

install -Dm755 "$BIN_PATH" "$DEB_STAGE/usr/bin/rnotes"
install -Dm644 packaging/rnotes.desktop "$DEB_STAGE/usr/share/applications/rnotes.desktop"
install -Dm644 assets/icons/rnotes.svg "$DEB_STAGE/usr/share/icons/hicolor/scalable/apps/rnotes.svg"
install -Dm644 README.md "$DEB_STAGE/usr/share/doc/rnotes/README.md"
install -Dm644 LICENSE "$DEB_STAGE/usr/share/doc/rnotes/copyright"

INSTALLED_SIZE="$(du -sk "$DEB_STAGE/usr" | awk '{print $1}')"

cat > "$DEB_STAGE/DEBIAN/control" <<EOF
Package: rnotes
Version: ${VERSION}
Section: editors
Priority: optional
Architecture: amd64
Maintainer: fitra-nurakbar <fitra-nurakbar@users.noreply.github.com>
Installed-Size: ${INSTALLED_SIZE}
Depends: libc6, libgcc-s1, libfontconfig1
Description: Fast, 100% offline native Linux notes app inspired by Standard Notes
 Local-first desktop notes workspace built with Rust and Slint.
 Supports Markdown, Plain Text, Super blocks, Task Lists, Code,
 2FA Authenticator, and Spreadsheet notes with SQLite FTS5 search
 and optional Argon2id + XChaCha20-Poly1305 vault encryption.
EOF

dpkg-deb --build --root-owner-group "$DEB_STAGE" "$DIST_DIR/${DEB_NAME}.deb"

# Clean staging folders, keep publishable artifacts + SHA256SUMS.txt
rm -rf "$TAR_STAGE" "$DEB_STAGE"

(
    cd "$DIST_DIR"
    sha256sum "${TAR_NAME}.tar.gz" "${DEB_NAME}.deb" > SHA256SUMS.txt
)

echo "==> Release artifacts ready in dist/:"
ls -lh "$DIST_DIR"
