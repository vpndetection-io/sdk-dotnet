#!/bin/bash

# Publishes tests/Trim untrimmed and trimmed, runs both, and fails unless the trimmed app reads
# what the untrimmed one does.
#
#   ./scripts/check-trim.sh

set -euo pipefail

cd "$(dirname "$0")/.."

out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT

for trimmed in false true ; do
    dotnet publish tests/Trim/Trim.csproj -c Release -r "${RID:-linux-x64}" --self-contained \
        -p:PublishTrimmed="$trimmed" -o "$out/$trimmed" -v quiet
    "$out/$trimmed/Trim" testdata/testdata.json > "$out/$trimmed.txt"
done

diff "$out/false.txt" "$out/true.txt"
cat "$out/true.txt"
echo "the trimmed app reads what the untrimmed one does"
