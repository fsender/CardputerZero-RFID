#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}" )" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
OUT_DIR="${OUT_DIR:-$ROOT_DIR/build}"

UNAME=$(uname | tr '[:upper:]' '[:lower:]')
IS_DARWIN=0
EXE_SUFFIX=""
SHLIB_SUFFIX=".so"
SHLIB_FLAGS=(-shared -fPIC)
if [[ "$UNAME" == darwin* ]]; then
  IS_DARWIN=1
  SHLIB_SUFFIX=".dylib"
  SHLIB_FLAGS=(-dynamiclib -fPIC)
elif [[ "$UNAME" == *mingw* || "$UNAME" == *msys* || "$UNAME" == *cygwin* ]]; then
  EXE_SUFFIX=".exe"
  SHLIB_SUFFIX=".dll"
fi

# macOS: a machine can have CommandLineTools installed while /usr/bin/cc still
# reports "You have not agreed to the Xcode license agreements".  Point the
# toolchain at CLT when the caller did not choose a developer directory.
if [[ "$IS_DARWIN" == "1" && -z "${DEVELOPER_DIR:-}" && -d /Library/Developer/CommandLineTools ]]; then
  export DEVELOPER_DIR=/Library/Developer/CommandLineTools
fi

cc_works() {
  local candidate="$1"
  [[ -n "$candidate" ]] || return 1
  command -v "$candidate" >/dev/null 2>&1 || return 1
  local probe
  probe="$(mktemp "${TMPDIR:-/tmp}/pn532-cc-probe.XXXXXX")"
  printf 'int main(void){return 0;}\n' > "${probe}.c"
  if "$candidate" "${probe}.c" -o "$probe" >/dev/null 2>&1; then
    rm -f "${probe}.c" "$probe"
    return 0
  fi
  rm -f "${probe}.c" "$probe"
  return 1
}

CC="${CC:-cc}"
if ! cc_works "$CC"; then
  for fallback in /opt/homebrew/opt/llvm/bin/clang /usr/local/opt/llvm/bin/clang clang gcc; do
    if cc_works "$fallback"; then
      echo "Compiler '$CC' is unusable; falling back to '$fallback'."
      CC="$fallback"
      break
    fi
  done
fi
if ! cc_works "$CC"; then
  echo "error: no working C compiler found (set CC=... or install Xcode CLT/gcc)" >&2
  exit 1
fi

mkdir -p "$OUT_DIR"

MIFARE_DIR="$ROOT_DIR/third_party/mifare"
MFC_DIR="$MIFARE_DIR/tools/mfc"
COMMON_FLAGS=(
  -std=c99 -O2
  -I"$MIFARE_DIR/include"
  -I"$MIFARE_DIR/common"
  -I"$MIFARE_DIR/common/crapto1"
  -I"$MFC_DIR"
)

COMMON_SRCS=(
  "$MFC_DIR/util_posix.c"
  "$MFC_DIR/sleep.c"
  "$MIFARE_DIR/common/bucketsort.c"
  "$MIFARE_DIR/common/crapto1/crapto1.c"
  "$MIFARE_DIR/common/crapto1/crypto1.c"
)

LIBS=( -lpthread )

build_tool() {
  local target="$1"
  local src="$MFC_DIR/${target}.c"
  local output="$OUT_DIR/${target}${EXE_SUFFIX}"
  echo "Building $target -> $output"
  "$CC" "${COMMON_FLAGS[@]}" "$src" "${COMMON_SRCS[@]}" "${LIBS[@]}" -o "$output"
}

build_tool mfkey32v2
build_tool mfkey64

STATIC_SRCS=(
  "$MFC_DIR/staticnested.c"
  "$MFC_DIR/nested_util.c"
  "$MIFARE_DIR/common/bucketsort.c"
  "$MIFARE_DIR/common/crapto1/crapto1.c"
  "$MIFARE_DIR/common/crapto1/crypto1.c"
)

STATIC_OUTPUT="$OUT_DIR/staticnested${EXE_SUFFIX}"
echo "Building staticnested -> $STATIC_OUTPUT"
"$CC" "${COMMON_FLAGS[@]}" "${STATIC_SRCS[@]}" -lpthread -o "$STATIC_OUTPUT"

# Bounded ordinary nested solver (separate from staticnested).
"$CC" "${COMMON_FLAGS[@]}" "$SCRIPT_DIR/nested_window.c" \
  "$MIFARE_DIR/common/bucketsort.c" \
  "$MIFARE_DIR/common/crapto1/crapto1.c" \
  "$MIFARE_DIR/common/crapto1/crypto1.c" -o "$OUT_DIR/nested_window${EXE_SUFFIX}"

# ── Darkside / nonce2key solver ─────────────────────────────────────────────
# The host-side darkside collector emits one sample; nonce2key turns it into
# candidate Crypto1 keys.  This helper used to be missing entirely, which made
# every darkside acquisition end with "darkside binary not found".
NONCE2KEY_OUTPUT="$OUT_DIR/nonce2key${EXE_SUFFIX}"
echo "Building nonce2key -> $NONCE2KEY_OUTPUT"
"$CC" "${COMMON_FLAGS[@]}" \
  "$MFC_DIR/nonce2key.c" \
  "$MIFARE_DIR/common/bucketsort.c" \
  "$MIFARE_DIR/common/crapto1/crapto1.c" \
  "$MIFARE_DIR/common/crapto1/crypto1.c" \
  -lpthread -o "$NONCE2KEY_OUTPUT"

# Historical ChameleonUltra interface (uid nt ks par nr ar, "KeyN:" output).
# The Python code prefers nonce2key, but keeping this compatibility binary
# means existing scripts and PN532_DARKSIDE_BIN setups keep working.
DARK_SIDE_OUTPUT="$OUT_DIR/darkside${EXE_SUFFIX}"
echo "Building darkside -> $DARK_SIDE_OUTPUT"
"$CC" "${COMMON_FLAGS[@]}" \
  "$SCRIPT_DIR/darkside_compat.c" \
  "$MIFARE_DIR/common/bucketsort.c" \
  "$MIFARE_DIR/common/crapto1/crapto1.c" \
  "$MIFARE_DIR/common/crapto1/crypto1.c" \
  -lpthread -o "$DARK_SIDE_OUTPUT"

# ── libcrapto1 for the Python host-side collectors ──────────────────────────
LIBRARY_OUTPUT="$OUT_DIR/libcrapto1${SHLIB_SUFFIX}"
echo "Building libcrapto1 -> $LIBRARY_OUTPUT"
"$CC" "${SHLIB_FLAGS[@]}" "${COMMON_FLAGS[@]}" \
  "$MIFARE_DIR/common/bucketsort.c" \
  "$MIFARE_DIR/common/crapto1/crapto1.c" \
  "$MIFARE_DIR/common/crapto1/crypto1.c" \
  -lpthread -o "$LIBRARY_OUTPUT"

# ── hardnested ──────────────────────────────────────────────────────────────
HN_DIR="$MFC_DIR/hardnested"
HN_FLAGS=(
  -std=c99 -O2
  -I"$HN_DIR" -I"$HN_DIR/pm3" -I"$HN_DIR/hardnested"
)
HN_SRCS=(
  "$HN_DIR/hardnested_main.c"
  "$HN_DIR/cmdhfmfhard.c"
  "$HN_DIR/crapto1.c" "$HN_DIR/crypto1.c"
  "$HN_DIR/pm3/ui.c" "$HN_DIR/pm3/util.c" "$HN_DIR/pm3/commonutil.c" "$HN_DIR/pm3/util_posix.c"
  "$HN_DIR/hardnested/hardnested_bf_core.c"
  "$HN_DIR/hardnested/hardnested_bruteforce.c"
  "$HN_DIR/hardnested/hardnested_bitarray_core.c"
  "$HN_DIR/hardnested/tables.c"
)
HN_OUTPUT="$OUT_DIR/hardnested${EXE_SUFFIX}"
echo "Building hardnested -> $HN_OUTPUT"

# liblzma is not part of the macOS SDK and lives in different prefixes on
# Intel/Homebrew, Apple-silicon Homebrew and Linux.  Resolve it explicitly so
# the build does not silently fail and leave a missing helper behind.
LZMA_CFLAGS=()
LZMA_LIBS=()
ARCH="$(uname -m 2>/dev/null || true)"
if [[ "$ARCH" == "arm64" || "$ARCH" == "aarch64" ]]; then
  LZMA_PREFIXES=(/opt/homebrew /usr/local /opt/local /usr)
else
  LZMA_PREFIXES=(/usr/local /opt/homebrew /opt/local /usr)
fi
for prefix in "${LZMA_PREFIXES[@]}"; do
  if [[ -f "$prefix/include/lzma.h" && -d "$prefix/lib" ]]; then
    LZMA_CFLAGS=(-I"$prefix/include")
    LZMA_LIBS=(-L"$prefix/lib" -llzma)
    break
  fi
done
if [[ ${#LZMA_LIBS[@]} -eq 0 ]] && command -v pkg-config >/dev/null 2>&1 && pkg-config --exists liblzma 2>/dev/null; then
  # shellcheck disable=SC2207
  LZMA_CFLAGS=($(pkg-config --cflags liblzma))
  # shellcheck disable=SC2207
  LZMA_LIBS=($(pkg-config --libs liblzma))
fi
if [[ ${#LZMA_LIBS[@]} -eq 0 ]]; then
  LZMA_LIBS=(-llzma)
fi

if ! "$CC" "${HN_FLAGS[@]}" "${LZMA_CFLAGS[@]}" "${HN_SRCS[@]}" \
      -lpthread "${LZMA_LIBS[@]}" -lm -o "$HN_OUTPUT"; then
  echo "error: hardnested build failed. Install liblzma development files" >&2
  echo "       (macOS: brew install xz; Debian/Ubuntu: apt install liblzma-dev)" >&2
  exit 1
fi

echo
echo "Build artifacts are in $OUT_DIR:"
for artifact in mfkey32v2 mfkey64 staticnested nested_window nonce2key darkside hardnested; do
  echo "  - ${artifact}${EXE_SUFFIX}"
done
echo "  - libcrapto1${SHLIB_SUFFIX}"
