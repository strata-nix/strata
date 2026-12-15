#!/usr/bin/env bash
# Native smoke in disposable rooted stores, also usable on macOS without namespaces.
set -euo pipefail
variant=${1:-upstream}
case "$variant" in upstream|determinate) ;; *) exit 2 ;; esac
root=$(mktemp -d "${TMPDIR:-/tmp}/strata-portable.XXXXXXXX")
root=$(cd "$root" && pwd -P)
printf 'Portable evidence: %s\n' "$root"
system=$(nix eval --impure --raw --expr builtins.currentSystem)
outputs=$(nix build --no-link --no-update-lock-file --json ".#plugin-$variant" ".#nix-$variant" .#strata .#portable-tools .#portable-fixture)
python=$(nix eval --raw ".#packages.$system.portable-tools.outPath")/bin/python3
"$python" -B tests/benchmark_meter_test.py
"$python" tests/portable.py --root "$root" --variant "$variant" --system "$system" --outputs "$outputs"
