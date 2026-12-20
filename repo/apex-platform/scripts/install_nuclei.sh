#!/usr/bin/env bash
# Installs the official nuclei release binary and the default template repository (both MIT, ProjectDiscovery).
# APEX does not bundle either. Verify the release checksum yourself if your policy requires it.
set -euo pipefail
VER="${NUCLEI_VERSION:-3.11.1}"
DEST="${APEX_NUCLEI_PREFIX:-$HOME/bin}"
TPL="${APEX_NUCLEI_TEMPLATES:-$HOME/nuclei-templates}"
OS=linux; ARCH=amd64
case "$(uname -m)" in aarch64|arm64) ARCH=arm64;; esac
[ "$(uname -s)" = Darwin ] && OS=macOS
mkdir -p "$DEST"
tmp="$(mktemp -d)"
curl -fsSL -o "$tmp/n.zip" "https://github.com/projectdiscovery/nuclei/releases/download/v${VER}/nuclei_${VER}_${OS}_${ARCH}.zip"
unzip -q -o "$tmp/n.zip" nuclei -d "$DEST"
chmod +x "$DEST/nuclei"
if [ ! -d "$TPL" ]; then git clone --depth 1 https://github.com/projectdiscovery/nuclei-templates "$TPL"; fi
echo "nuclei: $DEST/nuclei"
echo "templates: $TPL"
echo "export PATH=$DEST:\$PATH APEX_NUCLEI_TEMPLATES=$TPL"
