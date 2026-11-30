#!/usr/bin/env bash
# Build the exact vendored pn532-python helpers for the RFID ARM64 root.
set -euo pipefail
PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VENDOR_DIR="$PROJECT_DIR/main/tools/autopwn"
OUT_DIR="${OUT_DIR:-$PROJECT_DIR/dist_autopwn}"
SDK_SYSROOT="${SDK_SYSROOT:-$PROJECT_DIR/../../SDK/github_source/static_lib_v0.0.3}"
CROSS_CC="${CROSS_CC:-/opt/homebrew/bin/aarch64-linux-gnu-gcc}"
SDK_SYSROOT="$(cd "$SDK_SYSROOT" && pwd)"
export SDK_SYSROOT CROSS_CC
[[ -x "$CROSS_CC" ]] || { echo "Missing compiler: $CROSS_CC" >&2; exit 1; }
[[ "$($CROSS_CC -dumpmachine)" == aarch64*-linux-gnu ]] || { echo 'Expected an ARM64 Linux compiler' >&2; exit 1; }
LZMA_ARCHIVE="$SDK_SYSROOT/usr/lib/aarch64-linux-gnu/liblzma.a"
[[ -f "$SDK_SYSROOT/usr/include/lzma.h" && -f "$LZMA_ARCHIVE" ]] || { echo 'ARM64 SDK liblzma headers/static archive are required' >&2; exit 1; }
# The upstream script detects the build host, not compiler target. Supply its
# Linux platform API and route all compiler invocations through this function.
# In particular, never feed Homebrew/macOS liblzma to the cross compiler.
uname() {
  if [[ "${1:-}" == '-m' ]]; then printf 'aarch64\n'; else printf 'Linux\n'; fi
}
autopwn_cross_cc() {
  local arg
  local args=()
  for arg in "$@"; do
    case "$arg" in
      -I/opt/homebrew/include|-L/opt/homebrew/lib|-I/usr/local/include|-L/usr/local/lib|-I/opt/local/include|-L/opt/local/lib|-I/usr/include|-L/usr/lib) ;;
      -llzma) args+=("$SDK_SYSROOT/usr/lib/aarch64-linux-gnu/liblzma.a") ;;
      *) args+=("$arg") ;;
    esac
  done
  "$CROSS_CC" -D_DEFAULT_SOURCE --sysroot="$SDK_SYSROOT" -B"$SDK_SYSROOT/usr/lib/aarch64-linux-gnu/" -isystem "$SDK_SYSROOT/usr/include/aarch64-linux-gnu" -L"$SDK_SYSROOT/usr/lib/aarch64-linux-gnu" "${args[@]}"
}
export -f uname autopwn_cross_cc
# Fail before upstream's host-compiler fallback if the cross SDK is unusable.
PROBE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rfid-autopwn-probe.XXXXXX")"
trap 'if [[ -n "${PROBE_DIR:-}" && "$PROBE_DIR" == *"/rfid-autopwn-probe."* ]]; then rm -rf "$PROBE_DIR"; fi' EXIT
printf 'int main(void){return 0;}\n' > "$PROBE_DIR/probe.c"
autopwn_cross_cc "$PROBE_DIR/probe.c" -o "$PROBE_DIR/probe"
mkdir -p "$OUT_DIR/build"
CC=autopwn_cross_cc OUT_DIR="$OUT_DIR/build" bash "$VENDOR_DIR/script/build_helpers.sh"
# Include the adapter owned by the integrating caller when present.
python3 - "$VENDOR_DIR" "$OUT_DIR" <<'PY'
import hashlib, json, os, pathlib, shutil, subprocess, sys
source, output = map(pathlib.Path, sys.argv[1:])
for folder in ('script', 'third_party', 'python_deps'):
    for path in (source / folder).rglob('*'):
        if not path.is_file() or '__pycache__' in path.parts or path.suffix == '.pyc' or path.name == '.DS_Store':
            continue
        target = output / path.relative_to(source)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, target)
        target.chmod(0o755 if os.access(path, os.X_OK) else 0o644)
for name in ('LICENSE.md', 'SOURCE_MANIFEST.json', 'requirements.txt', 'BUILD_NOTES.md'):
    shutil.copy2(source / name, output / name)
manifest = {str(p.relative_to(output)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(output.rglob('*')) if p.is_file() and p.name != 'BUILD_MANIFEST.json'}
(output / 'BUILD_MANIFEST.json').write_text(json.dumps({'target': 'aarch64-linux-gnu', 'compiler': os.environ['CROSS_CC'], 'compiler_version': subprocess.check_output([os.environ['CROSS_CC'], '--version'], text=True).splitlines()[0], 'sysroot': os.environ['SDK_SYSROOT'], 'liblzma': 'statically linked from SDK ARM64 liblzma.a', 'liblzma_sha256': hashlib.sha256((pathlib.Path(os.environ['SDK_SYSROOT']) / 'usr/lib/aarch64-linux-gnu/liblzma.a').read_bytes()).hexdigest(), 'sha256': manifest}, indent=2) + '\n')
print(f'Packaged {len(manifest)} files into {output}')
PY
file "$OUT_DIR/build/"*
