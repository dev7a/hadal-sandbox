#!/bin/bash
# Builds the workspace with cargo --locked (plus nocrash and layout tools in full
# mode) and signs every binary into out/. Prints only signature flags, never
# signing identities.
#
# Usage: ./build_sign.sh [options]
#   --adhoc                    skip Developer ID signing (ad-hoc + hardened runtime only)
#   --workers-only             build and sign only hadal-sandbox-{js,py} workers for
#                              embedding in another project (requires --target-dir and
#                              --out-dir; does not write into the repo checkout; allows
#                              fetching locked deps unless --offline is also passed)
#   --target-dir <dir>         Cargo target directory (required with --workers-only)
#   --out-dir <dir>            destination directory for signed binaries (required with
#                              --workers-only; never wiped with rm -rf)
#   --sign-identity <id>       explicit Developer ID signing identity
#   --timestamp                pass --timestamp instead of --timestamp=none when
#                              Developer ID signing (required for Apple notarization)
#   --offline                  pass --offline to Cargo even with --workers-only
#   --toolchain <tc|default>   rustup toolchain override (default: pinned 1.98.1;
#                              pass 'default' to use the ambient cargo toolchain)
#
# Full-mode outputs in out/ (default):
#   out/hadal-sandbox                    host CLI (ad hoc)
#   out/hadal-sandbox-{js,py}-devid      release, Developer ID + hardened runtime (unless --adhoc)
#   out/hadal-sandbox-{js,py}-adhoc-hr   release, ad hoc + hardened runtime
#   out/hadal-sandbox-{js,py}-plain      release, linker-signed (self-check must exit 72)
#   out/hadal-sandbox-{js,py}-test-adhoc-hr  --features testflags, ad hoc + hardened runtime
#   out/nocrash                          crash-suppressing test launcher
#   out/layout                           macOS SDK ABI struct/constant printer
#
# Workers-only outputs in --out-dir:
#   hadal-sandbox-{js,py}-adhoc-hr       when --adhoc is passed
#   hadal-sandbox-{js,py}-devid          otherwise (Developer ID + hardened runtime)
set -euo pipefail

abs_path() {
  /usr/bin/python3 -I -c 'import os, sys; print(os.path.abspath(sys.argv[1]))' "$1"
}

usage() {
  cat <<EOF >&2
usage: $0 [--adhoc] [--workers-only --target-dir <dir> --out-dir <dir>] [--sign-identity <id>] [--timestamp] [--offline] [--toolchain <tc|default>]
EOF
}

ADHOC_ONLY=0
WORKERS_ONLY=0
CUSTOM_TARGET=0
CUSTOM_OUT=0
TARGET_DIR=
OUT=
SIGN_IDENTITY=
USE_TIMESTAMP=0
FORCE_OFFLINE=0
TOOLCHAIN_ARG=

while [ $# -gt 0 ]; do
  case "$1" in
    --adhoc) ADHOC_ONLY=1 ;;
    --workers-only) WORKERS_ONLY=1 ;;
    --target-dir)
      [ $# -ge 2 ] || { echo "build_sign: --target-dir requires a value" >&2; exit 64; }
      TARGET_DIR=$(abs_path "$2")
      CUSTOM_TARGET=1
      shift
      ;;
    --out-dir)
      [ $# -ge 2 ] || { echo "build_sign: --out-dir requires a value" >&2; exit 64; }
      OUT=$(abs_path "$2")
      CUSTOM_OUT=1
      shift
      ;;
    --sign-identity)
      [ $# -ge 2 ] || { echo "build_sign: --sign-identity requires a value" >&2; exit 64; }
      SIGN_IDENTITY=$2
      shift
      ;;
    --timestamp) USE_TIMESTAMP=1 ;;
    --offline) FORCE_OFFLINE=1 ;;
    --toolchain)
      [ $# -ge 2 ] || { echo "build_sign: --toolchain requires a value" >&2; exit 64; }
      TOOLCHAIN_ARG=$2
      shift
      ;;
    -h|--help) usage; exit 0 ;;
    *) usage; exit 64 ;;
  esac
  shift
done

if [ "$WORKERS_ONLY" = 1 ] && { [ "$CUSTOM_TARGET" = 0 ] || [ "$CUSTOM_OUT" = 0 ]; }; then
  echo "build_sign: --workers-only requires --target-dir and --out-dir" >&2
  exit 64
fi

ROOT=$(cd "$(dirname "$0")" && pwd)

redact() { sed "s#$HOME#\$HOME#g"; }
fail() { echo "build_sign: $*" >&2; exit 1; }

PINNED_TC=1.98.1
if [ -z "$TOOLCHAIN_ARG" ]; then
  grep -qx "channel = \"$PINNED_TC\"" "$ROOT/rust-toolchain.toml" || fail "rust-toolchain.toml does not pin $PINNED_TC"
  CARGO_CMD=(cargo "+$PINNED_TC")
elif [ "$TOOLCHAIN_ARG" = "default" ]; then
  CARGO_CMD=(cargo)
else
  CARGO_CMD=(cargo "+$TOOLCHAIN_ARG")
fi

if [ "$CUSTOM_TARGET" = 0 ]; then
  TARGET_DIR="$ROOT/target"
  TEST_TARGET_DIR="$ROOT/target-test"
else
  TEST_TARGET_DIR="${TARGET_DIR}-test"
fi
if [ "$CUSTOM_OUT" = 0 ]; then
  OUT="$ROOT/out"
fi
T="$TARGET_DIR/release"
TT="$TEST_TARGET_DIR/release"

OFFLINE_ARGS=()
if [ "$WORKERS_ONLY" = 0 ] || [ "$FORCE_OFFLINE" = 1 ]; then
  OFFLINE_ARGS=(--offline)
  export CARGO_NET_OFFLINE=true
fi

# Remap $HOME to ~ so dependency panic paths never embed the local username.
export CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=$HOME=~"

if [ "$ADHOC_ONLY" = 0 ] && [ -z "$SIGN_IDENTITY" ]; then
  security find-identity -v -p codesigning | grep -q 'Developer ID Application' \
    || fail "no Developer ID Application identity (pass --adhoc to skip DevID signing)"
fi

L=$(mktemp -d "${TMPDIR:-/tmp}/hadal-sandbox-build.XXXXXX")
trap 'rm -rf "$L"' EXIT
MARK=$L/start
touch "$MARK"
sleep 1

if [ "$WORKERS_ONLY" = 0 ] && [ "$CUSTOM_OUT" = 0 ]; then
  rm -rf "$OUT"
fi

# If the caller pre-created an empty target dir, remove it so Cargo initializes
# CACHEDIR.TAG and subsequent `cargo clean -p` runs work cleanly.
prepare_target_dir() {
  local dir=$1
  if [ -d "$dir" ] && [ ! -f "$dir/CACHEDIR.TAG" ] && [ -z "$(ls -A "$dir")" ]; then
    rmdir "$dir"
  fi
}

prepare_target_dir "$TARGET_DIR"
if [ "$WORKERS_ONLY" = 1 ]; then
  if [ -d "$TARGET_DIR" ]; then
    "${CARGO_CMD[@]}" clean --locked ${OFFLINE_ARGS[@]+"${OFFLINE_ARGS[@]}"} --manifest-path "$ROOT/Cargo.toml" \
      --release --target-dir "$TARGET_DIR" -p hadal-sandbox-js -p hadal-sandbox-py >"$L/clean.log" 2>&1 \
      || { redact <"$L/clean.log"; exit 1; }
  fi
else
  prepare_target_dir "$TEST_TARGET_DIR"
  if [ -d "$TARGET_DIR" ]; then
    "${CARGO_CMD[@]}" clean --locked ${OFFLINE_ARGS[@]+"${OFFLINE_ARGS[@]}"} --manifest-path "$ROOT/Cargo.toml" \
      --release --target-dir "$TARGET_DIR" -p hadal-sandbox -p hadal-sandbox-js -p hadal-sandbox-py >"$L/clean.log" 2>&1 \
      || { redact <"$L/clean.log"; exit 1; }
  fi
  if [ -d "$TEST_TARGET_DIR" ]; then
    "${CARGO_CMD[@]}" clean --locked ${OFFLINE_ARGS[@]+"${OFFLINE_ARGS[@]}"} --manifest-path "$ROOT/Cargo.toml" \
      --release --target-dir "$TEST_TARGET_DIR" -p hadal-sandbox-js -p hadal-sandbox-py >"$L/clean-test.log" 2>&1 \
      || { redact <"$L/clean-test.log"; exit 1; }
  fi
fi

build() {
  local name=$1
  shift
  echo "== cargo build ($name)"
  if ! "${CARGO_CMD[@]}" build --release --locked ${OFFLINE_ARGS[@]+"${OFFLINE_ARGS[@]}"} --manifest-path "$ROOT/Cargo.toml" "$@" >"$L/$name.log" 2>&1; then
    redact <"$L/$name.log"
    fail "cargo build ($name) failed; nothing copied or signed"
  fi
  { grep -E '^(warning|error)|-->|Finished|Compiling hadal-sandbox' "$L/$name.log" || true; } | redact
  if grep -q '^warning' "$L/$name.log"; then
    fail "cargo build ($name) printed warnings; nothing copied or signed"
  fi
}

build js -p hadal-sandbox-js --target-dir "$TARGET_DIR"
build py -p hadal-sandbox-py --target-dir "$TARGET_DIR"

BUILT_BINS=("$T/hadal-sandbox-js" "$T/hadal-sandbox-py")
BUILT_LABELS=("target/release/hadal-sandbox-js" "target/release/hadal-sandbox-py")
WORKER_PAIRS=("$T/hadal-sandbox-js:$ROOT/profiles/js.sb" "$T/hadal-sandbox-py:$ROOT/profiles/py.sb")

if [ "$WORKERS_ONLY" = 0 ]; then
  build js-test -p hadal-sandbox-js --features testflags --target-dir "$TEST_TARGET_DIR"
  build py-test -p hadal-sandbox-py --features testflags --target-dir "$TEST_TARGET_DIR"
  build host -p hadal-sandbox --target-dir "$TARGET_DIR"

  echo "== clang (nocrash, layout)"
  NC=$L/nocrash
  LY=$L/layout
  /usr/bin/clang -O2 -Wall -Werror -o "$NC" "$ROOT/tools/nocrash/nocrash.c" >"$L/nocrash.log" 2>&1 \
    || { redact <"$L/nocrash.log"; fail "nocrash build failed"; }
  /usr/bin/clang -O2 -Wall -Werror -o "$LY" "$ROOT/tools/layout/layout.c" >"$L/layout.log" 2>&1 \
    || { redact <"$L/layout.log"; fail "layout build failed"; }

  BUILT_BINS=(
    "$T/hadal-sandbox-js"
    "$TT/hadal-sandbox-js"
    "$T/hadal-sandbox-py"
    "$TT/hadal-sandbox-py"
    "$T/hadal-sandbox"
    "$NC"
    "$LY"
  )
  BUILT_LABELS=(
    "target/release/hadal-sandbox-js"
    "target-test/release/hadal-sandbox-js"
    "target/release/hadal-sandbox-py"
    "target-test/release/hadal-sandbox-py"
    "target/release/hadal-sandbox"
    "tools/nocrash"
    "tools/layout"
  )
  WORKER_PAIRS=(
    "$T/hadal-sandbox-js:$ROOT/profiles/js.sb"
    "$TT/hadal-sandbox-js:$ROOT/profiles/js.sb"
    "$T/hadal-sandbox-py:$ROOT/profiles/py.sb"
    "$TT/hadal-sandbox-py:$ROOT/profiles/py.sb"
  )
fi

for f in "${BUILT_BINS[@]}"; do
  if ! [ -x "$f" ] || ! [ "$f" -nt "$MARK" ]; then
    fail "$f was not built by this run"
  fi
done

# Every worker binary must embed its Seatbelt profile verbatim exactly once.
embeds() {
  /usr/bin/python3 -I -c 'import sys; d=open(sys.argv[1],"rb").read(); p=open(sys.argv[2],"rb").read(); print(d.count(p))' "$1" "$2"
}
for pair in "${WORKER_PAIRS[@]}"; do
  f=${pair%%:*}
  sb=${pair#*:}
  n=$(embeds "$f" "$sb")
  [ "$n" = 1 ] || fail "$f embeds ${sb#"$ROOT"/} $n times, not once"
done

# No built binary may embed the home directory path.
for f in "${BUILT_BINS[@]}"; do
  if grep -a -q -F "$HOME/" "$f"; then
    fail "$f contains the home directory path"
  fi
done

# Copy onto a fresh inode so macOS Apple Silicon code-signing vnode caches stay valid.
install_bin() {
  rm -f "$2"
  cp "$1" "$2"
}

TS_FLAG="--timestamp=none"
if [ "$USE_TIMESTAMP" = 1 ]; then
  TS_FLAG="--timestamp"
fi

mkdir -p "$OUT"
PRODUCED=()
PRODUCED_WORKERS=()
VERIFY_LIST=()

if [ "$WORKERS_ONLY" = 1 ]; then
  if [ "$ADHOC_ONLY" = 1 ]; then
    for w in js py; do
      dst="$OUT/hadal-sandbox-$w-adhoc-hr"
      install_bin "$T/hadal-sandbox-$w" "$dst"
      codesign -f -s - -o runtime "$dst" 2>/dev/null
      PRODUCED+=("$dst")
      PRODUCED_WORKERS+=("$dst:$ROOT/profiles/$w.sb")
      VERIFY_LIST+=("$dst")
    done
  else
    if [ -n "$SIGN_IDENTITY" ]; then
      ID=$SIGN_IDENTITY
    else
      ID=$(security find-identity -v -p codesigning | awk '/Developer ID Application/ {print $2; exit}')
    fi
    test -n "$ID"
    for w in js py; do
      dst="$OUT/hadal-sandbox-$w-devid"
      install_bin "$T/hadal-sandbox-$w" "$dst"
      codesign -f -s "$ID" -o runtime "$TS_FLAG" "$dst" 2>/dev/null
      PRODUCED+=("$dst")
      PRODUCED_WORKERS+=("$dst:$ROOT/profiles/$w.sb")
      VERIFY_LIST+=("$dst")
    done
    unset ID
  fi
else
  for w in js py; do
    install_bin "$T/hadal-sandbox-$w" "$OUT/hadal-sandbox-$w-plain"
    install_bin "$T/hadal-sandbox-$w" "$OUT/hadal-sandbox-$w-adhoc-hr"
    install_bin "$TT/hadal-sandbox-$w" "$OUT/hadal-sandbox-$w-test-adhoc-hr"
    codesign -f -s - -o runtime "$OUT/hadal-sandbox-$w-adhoc-hr" 2>/dev/null
    codesign -f -s - -o runtime "$OUT/hadal-sandbox-$w-test-adhoc-hr" 2>/dev/null
    PRODUCED+=("$OUT/hadal-sandbox-$w-adhoc-hr" "$OUT/hadal-sandbox-$w-plain" "$OUT/hadal-sandbox-$w-test-adhoc-hr")
    PRODUCED_WORKERS+=(
      "$OUT/hadal-sandbox-$w-adhoc-hr:$ROOT/profiles/$w.sb"
      "$OUT/hadal-sandbox-$w-plain:$ROOT/profiles/$w.sb"
      "$OUT/hadal-sandbox-$w-test-adhoc-hr:$ROOT/profiles/$w.sb"
    )
    VERIFY_LIST+=("$OUT/hadal-sandbox-$w-adhoc-hr" "$OUT/hadal-sandbox-$w-test-adhoc-hr")
  done
  install_bin "$T/hadal-sandbox" "$OUT/hadal-sandbox"
  install_bin "$NC" "$OUT/nocrash"
  install_bin "$LY" "$OUT/layout"
  codesign -f -s - "$OUT/hadal-sandbox" 2>/dev/null
  PRODUCED+=("$OUT/hadal-sandbox" "$OUT/layout" "$OUT/nocrash")
  VERIFY_LIST+=("$OUT/hadal-sandbox" "$OUT/nocrash" "$OUT/layout")

  if [ "$ADHOC_ONLY" = 0 ]; then
    if [ -n "$SIGN_IDENTITY" ]; then
      ID=$SIGN_IDENTITY
    else
      ID=$(security find-identity -v -p codesigning | awk '/Developer ID Application/ {print $2; exit}')
    fi
    test -n "$ID"
    for w in js py; do
      dst="$OUT/hadal-sandbox-$w-devid"
      install_bin "$T/hadal-sandbox-$w" "$dst"
      codesign -f -s "$ID" -o runtime "$TS_FLAG" "$dst" 2>/dev/null
      PRODUCED+=("$dst")
      PRODUCED_WORKERS+=("$dst:$ROOT/profiles/$w.sb")
      VERIFY_LIST+=("$dst")
    done
    unset ID
  fi
fi

codesign --verify --strict "${VERIFY_LIST[@]}"

# Every signed worker must carry zero entitlements (no get-task-allow, allow-jit,
# or allow-unsigned-executable-memory).
check_no_entitlements() {
  local bin=$1 entitlements parsed
  entitlements=$(codesign --display --entitlements - --xml "$bin" 2>/dev/null) || \
    fail "cannot read entitlements of $bin"
  if grep -qi 'get-task-allow' <<< "$entitlements"; then
    fail "$bin carries get-task-allow entitlement"
  fi
  if [ -n "$entitlements" ]; then
    parsed=$(plutil -convert json -o - - <<< "$entitlements" 2>&1) || parsed=
    if [ "$parsed" != "{}" ]; then
      fail "$bin carries unexpected entitlements"
    fi
  fi
}

for pair in "${PRODUCED_WORKERS[@]}"; do
  f=${pair%%:*}
  case "$(basename "$f")" in
    *-plain) ;;
    *) check_no_entitlements "$f" ;;
  esac
done

echo "== signatures"
for f in "${PRODUCED[@]}"; do
  printf '%s %s devid_authority=%s\n' "$(basename "$f")" \
    "$(codesign -dv "$f" 2>&1 | grep -oE 'flags=0x[0-9a-f]+\([a-z,-]*\)' | head -1)" \
    "$(codesign -dvv "$f" 2>&1 | grep -c '^Authority=Developer ID Application' || true)"
done

echo "== profile embedded verbatim, once, in each worker"
embed_bad=0
for pair in "${PRODUCED_WORKERS[@]}"; do
  f=${pair%%:*}
  sb=${pair#*:}
  n=$(embeds "$f" "$sb")
  printf '%s %s\n' "$(basename "$f")" "$n"
  if [ "$n" != 1 ]; then
    echo "build_sign: $f embeds ${sb#"$ROOT"/} $n times, not once" >&2
    embed_bad=1
  fi
done
[ "$embed_bad" = 0 ] || exit 1

echo "== sha256 (first 16) of unsigned builds"
i=0
while [ "$i" -lt "${#BUILT_BINS[@]}" ]; do
  printf '%s %s\n' "$(shasum -a 256 "${BUILT_BINS[$i]}" | cut -c1-16)" "${BUILT_LABELS[$i]}"
  i=$((i + 1))
done
