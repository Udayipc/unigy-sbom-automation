#!/usr/bin/env bash
# Runs on the UNIGY server. Inputs come from environment variables set by
# Invoke-SbomGeneration.ps1. Prints KEY=VALUE lines for the caller to parse.
set -eu

fail() { echo "ERR=$1"; exit 2; }

# --- Environment checks -----------------------------------------------------
[ -d "$SCAN_DIR" ] || fail "Scan directory $SCAN_DIR not found"
[ -r "$SCAN_DIR" ] || fail "Scan directory $SCAN_DIR is not readable"
command -v syft >/dev/null 2>&1 || fail "Syft is not installed or not on PATH"
command -v python3 >/dev/null 2>&1 || fail "python3 is not available"

SV=$(syft version 2>/dev/null | awk '/^Version:/ {print $2}')
echo "SYFTVER=$SV"
[ "$SV" = "$SYFT_VERSION" ] || fail "Syft version $SV is not the approved $SYFT_VERSION"

mkdir -p "$WORK_DIR"
FREE_MB=$(df -Pm "$WORK_DIR" | awk 'NR==2 {print $4}')
echo "FREEMB=$FREE_MB"
[ "$FREE_MB" -ge "$MIN_FREE_MB" ] || fail "Only ${FREE_MB} MB free in $WORK_DIR (need $MIN_FREE_MB)"

OUT="$WORK_DIR/$SBOM_FILE"
LOG="$WORK_DIR/${SBOM_FILE%.json}_syft.log"
[ -e "$OUT" ] && fail "$OUT already exists; refusing to overwrite"

# --- Generate ---------------------------------------------------------------
echo "STARTED=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
export SYFT_FILE_METADATA_SELECTION=none
if ! syft scan "dir:$SCAN_DIR" \
      --source-name "$PRODUCT" \
      --source-version "$RELEASE" \
      --exclude "$EXCLUDE" \
      -o "$FORMAT" > "$OUT" 2> "$LOG"; then
  fail "Syft failed; see $LOG"
fi
echo "FINISHED=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
[ -s "$OUT" ] || fail "SBOM file is empty"

# --- Validate ---------------------------------------------------------------
SBOM_PATH="$OUT" python3 - <<'PY'
import json, os, sys
p = os.environ["SBOM_PATH"]
try:
    d = json.load(open(p))
except Exception as e:
    print("ERR=Invalid JSON: %s" % e); sys.exit(2)

comps = d.get("components", []) or []
types = {}
for c in comps:
    t = c.get("type", "unknown")
    types[t] = types.get(t, 0) + 1
keys = [(c.get("name"), c.get("version"), c.get("purl")) for c in comps]
meta = d.get("metadata", {}) or {}
comp_meta = meta.get("component", {}) or {}

print("FORMAT=%s" % d.get("bomFormat"))
print("SPEC=%s" % d.get("specVersion"))
print("SERIAL=%s" % d.get("serialNumber"))
print("HASMETA=%s" % ("yes" if meta.get("timestamp") else "no"))
print("SRCNAME=%s" % comp_meta.get("name"))
print("SRCVER=%s" % comp_meta.get("version"))
print("COMPONENTS=%d" % len(comps))
print("TYPES=%s" % ",".join("%s:%d" % kv for kv in sorted(types.items())))
print("NOVERSION=%d" % sum(1 for c in comps if not c.get("version")))
print("NOPURL=%d" % sum(1 for c in comps if not c.get("purl")))
print("DUPLICATES=%d" % (len(keys) - len(set(keys))))
PY

echo "COPPATCH=$(grep -c 'cop/patch' "$OUT" || true)"
echo "SIZE=$(stat -c %s "$OUT")"
echo "SHA=$(sha256sum "$OUT" | cut -d' ' -f1)"
echo "REMOTEPATH=$OUT"
exit 0
