#!/usr/bin/env bash
# Build the course submission package: a zip of a tagged commit.
#
# Usage:
#   bash deploy/make-submission.sh [TAG] [OUTDIR]
#
# TAG defaults to the current HEAD; OUTDIR defaults to the current directory.
# The zip contains exactly what is committed at that tag (git archive), so
# untracked files, the .git history and local scratch are never included.
# The two intentional databases (victim/demo/skynet-demo.db and the benchmark
# sentinel.db) are tracked on purpose, for the offline demo and the benchmark.
#
# After building, the script lists the archive and checks it holds no .env,
# key or model (.joblib) files. Submit the resulting zip with the report and
# the slides to the course address.
set -euo pipefail

TAG="${1:-HEAD}"
OUTDIR="${2:-.}"
NAME="skynet-submission-$(git rev-parse --short "$TAG").zip"
OUT="$OUTDIR/$NAME"

mkdir -p "$OUTDIR"
git archive --format=zip -o "$OUT" "$TAG"

echo "Built: $OUT"
echo "Size:  $(du -h "$OUT" | cut -f1)"

# Fail loudly if anything that must never ship is inside.
if unzip -Z1 "$OUT" | grep -qiE '(^|/)\.env$|\.pem$|id_rsa|\.joblib$'; then
  echo "ERROR: the archive contains a secret or model file. Do not submit it." >&2
  unzip -Z1 "$OUT" | grep -iE '(^|/)\.env$|\.pem$|id_rsa|\.joblib$' >&2
  exit 1
fi
echo "OK: no secret or model files in the archive."
