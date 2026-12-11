#!/usr/bin/env bash
# Copy only the PQClean ML-KEM-768 clean implementation used by the paper.
# This replaces the instrumented indcpa.c; reapply local A/B trigger edits
# and rerun the emulator checks before capturing any traces.
#
#   tools/import_pqm4.sh /path/to/pqm4      (pqm4 cloned with --recursive)
set -euo pipefail
PQM4="$(cd "${1:?usage: $0 /path/to/pqm4}" && pwd)"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DST="$ROOT/firmware/mcu/pqm4"

rm -rf "$DST/crypto_kem" "$DST/common" "$DST/mupq" "$DST/VERSION"
mkdir -p "$DST/common" "$DST/mupq/common"

# Keccak permutation (pqm4/common) and FIPS 202 / randombytes / compat (pqm4/mupq/common)
cp -L "$PQM4/common/keccakf1600.S" "$DST/common/"
cp -L "$PQM4/mupq/common/fips202.c" "$PQM4/mupq/common/fips202.h" \
      "$PQM4/mupq/common/keccakf1600.h" "$PQM4/mupq/common/randombytes.h" \
      "$PQM4/mupq/common/compat.h" "$DST/mupq/common/"

d="mupq/pqclean/crypto_kem/ml-kem-768/clean"
mkdir -p "$DST/$d"
( cd "$PQM4/$d" && cp -L *.c *.h LICENSE "$DST/$d/" )

cat > "$DST/VERSION" <<EOV
pqm4   $(git -C "$PQM4" rev-parse HEAD 2>/dev/null || echo unknown)
mupq   $(git -C "$PQM4/mupq" rev-parse HEAD 2>/dev/null || echo unknown)
EOV
echo "imported into $DST"
cat "$DST/VERSION"
