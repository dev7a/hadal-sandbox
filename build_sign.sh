#!/bin/bash
# Builds the workspace with cargo +1.98.1 --locked --offline (plus nocrash and
# layout tools) and signs every binary into out/. Prints only signature flags,
# never signing identities.
#
# Usage: ./build_sign.sh [--adhoc]
#   --adhoc  skip Developer ID signing (useful on machines without a Developer ID
#            Application certificate in the keychain)
#
# Outputs in out/:
#   out/hadal-sandbox                    host CLI (ad hoc)
#   out/hadal-sandbox-{js,py}-devid      release, Developer ID + hardened runtime (unless --adhoc)
#   out/hadal-sandbox-{js,py}-adhoc-hr   release, ad hoc + hardened runtime
#   out/hadal-sandbox-{js,py}-plain      release, linker-signed (self-check must exit 72)
#   out/hadal-sandbox-{js,py}-test-adhoc-hr  --features testflags, ad hoc + hardened runtime
#   out/nocrash                          crash-suppressing test launcher
#   out/layout                           macOS SDK ABI struct/constant printer
set -euo pipefail
ROOT=$(cd "$(dirname "$0")" && pwd)
cd "$ROOT"

ADHOC_ONLY=0
for arg in "$@"; do
  case "$arg" in
    --adhoc) ADHOC_ONLY=1 ;;
    *) echo "usage: $0 [--adhoc]" >&2; exit 64 ;;
  esac
done

TC=1.98.1
grep -qx "channel = \"$TC\"" rust-toolchain.toml || { echo "build_sign: rust-toolchain.toml does not pin $TC" >&2; exit 1; }
T=target/release
TT=target-test/release
OUT=out
export CARGO_NET_OFFLINE=true
# Remap $HOME to ~ so dependency panic paths never embed the local username.
export CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=$HOME=~"
redact() { sed "s#$HOME#\$HOME#g"; }
fail() { echo "build_sign: $*" >&2; exit 1; }

if [ "$ADHOC_ONLY" = 0 ]; then
  security find-identity -v -p codesigning | grep -q 'Developer ID Application' \
    || fail "no Developer ID Application identity (pass --adhoc to skip DevID signing)"
fi

L=$ROOT/.build_logs
rm -rf "$L"
mkdir -p "$L"
trap 'rm -rf "$L"' EXIT
MARK=$L/start
touch "$MARK"
sleep 1

rm -rf "$OUT"

cargo +$TC clean --offline --release -p hadal-sandbox -p hadal-sandbox-js -p hadal-sandbox-py >"$L/clean.log" 2>&1 \
  || { redact <"$L/clean.log"; exit 1; }
cargo +$TC clean --offline --release -p hadal-sandbox-js -p hadal-sandbox-py --target-dir target-test >"$L/clean-test.log" 2>&1 \
  || { redact <"$L/clean-test.log"; exit 1; }

build() {
  local name=$1
  shift
  echo "== cargo build ($name)"
  if ! cargo +$TC build --release --locked --offline "$@" >"$L/$name.log" 2>&1; then
    redact <"$L/$name.log"
    fail "cargo build ($name) failed; nothing copied or signed"
  fi
  { grep -E '^(warning|error)|-->|Finished|Compiling hadal-sandbox' "$L/$name.log" || true; } | redact
  if grep -q '^warning' "$L/$name.log"; then
    fail "cargo build ($name) printed warnings; nothing copied or signed"
  fi
}

build js -p hadal-sandbox-js
build js-test -p hadal-sandbox-js --features testflags --target-dir target-test
build py -p hadal-sandbox-py
build py-test -p hadal-sandbox-py --features testflags --target-dir target-test
build host -p hadal-sandbox

echo "== clang (nocrash, layout)"
NC=$L/nocrash
LY=$L/layout
/usr/bin/clang -O2 -Wall -Werror -o "$NC" tools/nocrash/nocrash.c >"$L/nocrash.log" 2>&1 \
  || { redact <"$L/nocrash.log"; fail "nocrash build failed"; }
/usr/bin/clang -O2 -Wall -Werror -o "$LY" tools/layout/layout.c >"$L/layout.log" 2>&1 \
  || { redact <"$L/layout.log"; fail "layout build failed"; }

for f in "$T/hadal-sandbox-js" "$TT/hadal-sandbox-js" "$T/hadal-sandbox-py" "$TT/hadal-sandbox-py" "$T/hadal-sandbox" "$NC" "$LY"; do
  if ! [ -x "$f" ] || ! [ "$f" -nt "$MARK" ]; then
    fail "$f was not built by this run"
  fi
done

# Every worker binary must embed its Seatbelt profile verbatim exactly once.
embeds() {
  /usr/bin/python3 -I -c 'import sys; d=open(sys.argv[1],"rb").read(); p=open(sys.argv[2],"rb").read(); print(d.count(p))' "$1" "$2"
}
for pair in \
  "$T/hadal-sandbox-js:profiles/js.sb" \
  "$TT/hadal-sandbox-js:profiles/js.sb" \
  "$T/hadal-sandbox-py:profiles/py.sb" \
  "$TT/hadal-sandbox-py:profiles/py.sb"; do
  f=${pair%%:*}
  sb=${pair#*:}
  n=$(embeds "$f" "$sb")
  [ "$n" = 1 ] || fail "$f embeds $sb $n times, not once"
done

# No built binary may embed the home directory path.
for f in "$T/hadal-sandbox-js" "$TT/hadal-sandbox-js" "$T/hadal-sandbox-py" "$TT/hadal-sandbox-py" "$T/hadal-sandbox" "$NC" "$LY"; do
  if grep -a -q -F "$HOME/" "$f"; then
    fail "$f contains the home directory path"
  fi
done

mkdir -p "$OUT"
for w in js py; do
  cp -f "$T/hadal-sandbox-$w" "$OUT/hadal-sandbox-$w-plain"
  cp -f "$T/hadal-sandbox-$w" "$OUT/hadal-sandbox-$w-adhoc-hr"
  cp -f "$TT/hadal-sandbox-$w" "$OUT/hadal-sandbox-$w-test-adhoc-hr"
  codesign -f -s - -o runtime "$OUT/hadal-sandbox-$w-adhoc-hr" 2>/dev/null
  codesign -f -s - -o runtime "$OUT/hadal-sandbox-$w-test-adhoc-hr" 2>/dev/null
done
cp -f "$T/hadal-sandbox" "$OUT/hadal-sandbox"
cp -f "$NC" "$OUT/nocrash"
cp -f "$LY" "$OUT/layout"
codesign -f -s - "$OUT/hadal-sandbox" 2>/dev/null

VERIFY_LIST=("$OUT"/hadal-sandbox-*-adhoc-hr "$OUT"/hadal-sandbox-*-test-adhoc-hr "$OUT/hadal-sandbox" "$OUT/nocrash" "$OUT/layout")
if [ "$ADHOC_ONLY" = 0 ]; then
  ID=$(security find-identity -v -p codesigning | awk '/Developer ID Application/ {print $2; exit}')
  test -n "$ID"
  for w in js py; do
    cp -f "$T/hadal-sandbox-$w" "$OUT/hadal-sandbox-$w-devid"
    codesign -f -s "$ID" -o runtime --timestamp=none "$OUT/hadal-sandbox-$w-devid" 2>/dev/null
    VERIFY_LIST+=("$OUT/hadal-sandbox-$w-devid")
  done
  unset ID
fi

codesign --verify --strict "${VERIFY_LIST[@]}"

echo "== signatures"
for f in "$OUT"/*; do
  printf '%s %s devid_authority=%s\n' "$(basename "$f")" \
    "$(codesign -dv "$f" 2>&1 | grep -oE 'flags=0x[0-9a-f]+\([a-z,-]*\)' | head -1)" \
    "$(codesign -dvv "$f" 2>&1 | grep -c '^Authority=Developer ID Application' || true)"
done

echo "== profile embedded verbatim, once, in each worker"
embed_bad=0
for w in js py; do
  for v in devid adhoc-hr plain test-adhoc-hr; do
    f=$OUT/hadal-sandbox-$w-$v
    [ -f "$f" ] || continue
    n=$(embeds "$f" "profiles/$w.sb")
    printf '%s %s\n' "$(basename "$f")" "$n"
    if [ "$n" != 1 ]; then
      echo "build_sign: $f embeds profiles/$w.sb $n times, not once" >&2
      embed_bad=1
    fi
  done
done
[ "$embed_bad" = 0 ] || exit 1

echo "== sha256 (first 16) of unsigned builds"
for f in "$T/hadal-sandbox-js" "$TT/hadal-sandbox-js" "$T/hadal-sandbox-py" "$TT/hadal-sandbox-py" "$T/hadal-sandbox" "$NC" "$LY"; do
  printf '%s %s\n' "$(shasum -a 256 "$f" | cut -c1-16)" "${f#"$ROOT"/}"
done
