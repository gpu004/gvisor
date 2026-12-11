#!/bin/bash
# Regenerates the segment set instances used by the model-based tests from the
# pkg/segment template. Usage: gen.sh <template dir> <go_merge> <go_generics>
set -euo pipefail
tmpl="$1"; merge="$2"; gen="$3"
here="$(cd "$(dirname "$0")" && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
"$merge" -o "$tmp/set.go" "$tmpl/set.go" "$tmpl/set_state.go"
# name trackGaps minDegree
for cfg in "g3 1 3" "g8 1 8" "n3 0 3"; do
  set -- $cfg
  pkg=$1
  mkdir -p "$here/$pkg"
  "$gen" -i "$tmpl/range.go" -o "$here/$pkg/range.go" -p "$pkg" -t T=uint64
  "$gen" -i "$tmp/set.go" -o "$here/$pkg/set.go" -p "$pkg" \
    -c trackGaps="$2" -c minDegree="$3" \
    -t Key=uint64 -t Range=Range -t Value=Value -t Functions=setFunctions
  if [ "$pkg" != g3 ]; then
    sed "s/^package g3$/package $pkg/" "$here/g3/funcs.go" > "$here/$pkg/funcs.go"
    sed "s/^package g3$/package $pkg/" "$here/g3/model_test.go" > "$here/$pkg/model_test.go"
  fi
done
