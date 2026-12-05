#!/usr/bin/env bash
# Build the distributable artifacts for SYGNIF py into ./dist :
#   sygnif-py.tar.gz   (Linux/macOS, fetched by install.sh)
#   sygnif-py.zip      (Windows, fetched by install.ps1)
#   install.sh, install.ps1  (copied alongside so a static host can serve them)
#
# Commit dist/ to the repo: the installers fetch these from
# https://raw.githubusercontent.com/Giansn/sygnif-py/main/dist by default, so the
# README one-liners just work. Override with SYGNIF_PY_BASE_URL for any static host.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$HERE"

# VERSION must describe the tree being packaged, not an older commit.  When
# the worktree has uncommitted changes, mark it explicitly rather than
# claiming the archive is an exact commit.
if git -C "$HERE" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  BASE_VERSION="$(git -C "$HERE" rev-parse --short HEAD 2>/dev/null || echo unknown)"
  if ! git -C "$HERE" diff --quiet -- . ':(exclude)VERSION' ':(exclude)dist' 2>/dev/null \
     || ! git -C "$HERE" diff --cached --quiet -- . ':(exclude)VERSION' ':(exclude)dist' 2>/dev/null; then
    BASE_VERSION="${BASE_VERSION}-dirty"
  fi
else
  BASE_VERSION="unknown"
fi
printf "%s\n" "$BASE_VERSION $(date -u +%Y-%m-%dT%H:%MZ)" > "$HERE/VERSION"
DIST="$HERE/dist"
rm -rf "$DIST"
mkdir -p "$DIST"

# Files that make up the runtime package (NOT the installers or dist tooling).
PKG=(
  seat.py pix.py render.py pentest.py tools.py models.py identity.py engagement.py
  toolspec.py toolhealth.py advanced_tools.py browser_workflows.py
  deep_workflows.py conformance.py coherence.py mcp_bridge.py tool_cli.py config.json
  centre.py commander.py desk.py nexus.py
  static/index.html static/app.js static/style.css static/theme-dark.css
  static/nexus.html
  sygnif.sh sygnif.ps1 sygnif-py.sh
  sygnif-centre.sh sygnif-centre.ps1
  sygnif-commander.sh sygnif-commander.ps1
  sygnif-desk.sh sygnif-desk.ps1
  sygnif-nexus.sh sygnif-nexus.ps1
  nexus.sh nexus.ps1
  knowledge/tailscale.md
  README.md TOOLS.md THIRD_PARTY.md custom_tools.py.example methodology.md VERSION
  sygnif-steer
)

for f in "${PKG[@]}"; do
  [ -f "$f" ] || { echo "missing package file: $f" >&2; exit 1; }
done

# Flat tarball: files at the archive root (static/ keeps its subdir), so
# install.sh extracts straight into HOME_DIR.
tar -czf "$DIST/sygnif-py.tar.gz" "${PKG[@]}"

# Zip for Windows — same layout (static/ subdir preserved).
if command -v zip >/dev/null 2>&1; then
  ( cd "$HERE" && zip -q "$DIST/sygnif-py.zip" "${PKG[@]}" )
else
  python3 - "$DIST/sygnif-py.zip" "${PKG[@]}" <<'PY'
import sys, zipfile
out, files = sys.argv[1], sys.argv[2:]
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
    for f in files:
        z.write(f, f)
PY
fi

cp install.sh install.ps1 "$DIST/"

# Verify the archive contents rather than trusting the file list.
python3 - "$DIST/sygnif-py.tar.gz" <<'PY2'
import sys, tarfile
required = {
    "seat.py", "engagement.py", "toolspec.py", "toolhealth.py",
    "advanced_tools.py", "browser_workflows.py", "deep_workflows.py",
    "conformance.py", "coherence.py", "mcp_bridge.py", "config.json",
}
with tarfile.open(sys.argv[1], "r:gz") as tf:
    names = set(tf.getnames())
missing = sorted(required - names)
if missing:
    raise SystemExit("archive verification failed: missing " + ", ".join(missing))
print("archive verification: " + str(len(required)) + " required files present")
PY2

echo "built:"
ls -la "$DIST"
