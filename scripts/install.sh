#!/bin/bash
# KernelLens installer — downloads the latest release binary and installs to /usr/local/bin.
#
# Usage:
#   curl -sSL https://raw.githubusercontent.com/ojas-2003/kernellens/main/scripts/install.sh | sudo bash
#
# Or specify a version:
#   curl -sSL ... | sudo bash -s -- v1.0.0

set -euo pipefail

REPO="ojas-2003/kernellens"
BINARY="kernellens"
INSTALL_DIR="/usr/local/bin"

# --- Detect platform ---
OS=$(uname -s | tr '[:upper:]' '[:lower:]')
ARCH=$(uname -m)

case "$ARCH" in
    x86_64)  ARCH="amd64" ;;
    aarch64) ARCH="arm64" ;;
    arm64)   ARCH="arm64" ;;
    *)
        echo "error: unsupported architecture: $ARCH" >&2
        exit 1
        ;;
esac

if [ "$OS" != "linux" ]; then
    echo "error: KernelLens requires Linux (got: $OS)" >&2
    echo "       It uses eBPF, which is a Linux kernel feature." >&2
    exit 1
fi

# --- Determine version ---
VERSION="${1:-}"
if [ -z "$VERSION" ]; then
    echo "==> Fetching latest release..."
    VERSION=$(curl -sSL "https://api.github.com/repos/${REPO}/releases/latest" \
        | grep '"tag_name"' | head -1 | sed 's/.*"tag_name": *"\([^"]*\)".*/\1/')
    if [ -z "$VERSION" ]; then
        echo "error: could not determine latest version. Specify one: $0 v1.0.0" >&2
        exit 1
    fi
fi

# Strip leading 'v' for the archive name
VERSION_NUM="${VERSION#v}"

ARCHIVE="${BINARY}_${VERSION_NUM}_${OS}_${ARCH}.tar.gz"
URL="https://github.com/${REPO}/releases/download/${VERSION}/${ARCHIVE}"
CHECKSUM_URL="https://github.com/${REPO}/releases/download/${VERSION}/checksums.txt"

echo "==> KernelLens ${VERSION} (${OS}/${ARCH})"
echo "==> Downloading ${URL}..."

TMPDIR=$(mktemp -d)
trap 'rm -rf "$TMPDIR"' EXIT

curl -sSL -o "${TMPDIR}/${ARCHIVE}" "$URL"
curl -sSL -o "${TMPDIR}/checksums.txt" "$CHECKSUM_URL"

# --- Verify checksum ---
echo "==> Verifying checksum..."
cd "$TMPDIR"
if command -v sha256sum &>/dev/null; then
    grep "$ARCHIVE" checksums.txt | sha256sum -c --quiet
elif command -v shasum &>/dev/null; then
    grep "$ARCHIVE" checksums.txt | shasum -a 256 -c --quiet
else
    echo "    warning: no sha256sum found, skipping verification"
fi

# --- Extract and install ---
echo "==> Extracting..."
tar xzf "$ARCHIVE"

echo "==> Installing to ${INSTALL_DIR}/${BINARY}..."
install -m 755 "${BINARY}" "${INSTALL_DIR}/${BINARY}"

echo ""
echo "  ✓ KernelLens ${VERSION} installed to ${INSTALL_DIR}/${BINARY}"
echo ""
echo "  Usage:  sudo kernellens"
echo "  Help:   kernellens --help"
echo "  Docs:   https://github.com/${REPO}/tree/main/docs"
echo ""

# --- Check kernel compatibility ---
KVER=$(uname -r | cut -d. -f1-2)
KMAJOR=$(echo "$KVER" | cut -d. -f1)
KMINOR=$(echo "$KVER" | cut -d. -f2)

if [ "$KMAJOR" -lt 5 ] || ([ "$KMAJOR" -eq 5 ] && [ "$KMINOR" -lt 8 ]); then
    echo "  ⚠ Warning: kernel ${KVER} detected. KernelLens requires 5.8+."
    echo "    Some features may not work."
    echo ""
fi
