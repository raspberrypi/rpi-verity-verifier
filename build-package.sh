#!/bin/bash
# Build rpi-verity-verifier Debian packages.
#
# Mirrors the rpi-fastbootd build-package.sh pattern.

set -euo pipefail

ROOT=$(cd "$(dirname "$0")" && pwd)
cd "$ROOT"

if [ ! -f debian/control ]; then
    echo "Error: must run from repository root (no debian/control here)" >&2
    exit 1
fi

echo "Checking required tools..."
for pkg in devscripts debhelper cmake; do
    if ! dpkg-query -W "$pkg" >/dev/null 2>&1; then
        echo "Error: $pkg is required but not installed" >&2
        echo "  sudo apt-get install $pkg" >&2
        exit 1
    fi
done

echo "Cleaning previous build artifacts..."
rm -rf debian/tmp debian/tmp-strict debian/tmp-permissive \
       debian/.debhelper debian/debhelper-build-stamp \
       debian/files debian/*.debhelper.log \
       debian/rpi-verity-verifier debian/rpi-verity-verifier-dev \
       debian/librpi-verity-verifier-dev \
       build-strict build-permissive

echo "Building packages..."
dpkg-buildpackage -b -uc -us "-j$(nproc)"

echo
echo "Build complete."
ls -1 ../*.deb ../*.buildinfo ../*.changes 2>/dev/null || true
