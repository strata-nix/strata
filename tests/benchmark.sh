#!/usr/bin/env bash
# Build/select runtimes without changing the installed Nix; use disposable stores.
set -euo pipefail
variant=${1:-upstream}
trials=${2:-3}
case "$variant" in upstream|determinate) ;; *) exit 2 ;; esac
[[ $trials =~ ^[1-9][0-9]*$ ]] || exit 2
repo=$(git rev-parse --show-toplevel)
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
cd "$repo"
work_base=${STRATA_BENCH_ROOT:-${XDG_CACHE_HOME:-$HOME/.cache}/strata-benchmark}
mkdir -p "$work_base"
root=$(mktemp -d "$work_base/$variant.XXXXXXXX")
mkdir -p "$root/tmp" "$root/work/home" "$root/work/conf"
export TMPDIR="$root/tmp"
printf 'Benchmark evidence: %s\n' "$root"
package=${STRATA_BENCH_PACKAGE:-nodejs}
[[ $package =~ ^[a-zA-Z_][a-zA-Z0-9_-]*$ ]] || exit 2
if [[ -n ${STRATA_BENCH_INPUTS_JSON:-} ]]; then
  input_manifest=$STRATA_BENCH_INPUTS_JSON
else
  # One flake resolution builds every selected output and its JSON manifest.
  # String contexts in writeText retain the package/source dependencies.
  input_manifest=$(nix build --impure --no-link --no-update-lock-file --print-out-paths \
    --argstr repo "$repo" --argstr variant "$variant" --argstr package "$package" --expr '
      { repo, variant, package }:
      let
        flake = builtins.getFlake ("git+file://" + repo);
        packages = flake.packages.x86_64-linux;
        pkgs = flake.inputs.nixpkgs.legacyPackages.x86_64-linux;
      in pkgs.writeText "strata-benchmark-inputs.json" (builtins.toJSON {
        inherit variant package;
        plugin = (builtins.getAttr ("plugin-" + variant) packages).outPath;
        runtime = (builtins.getAttr ("nix-" + variant) packages).outPath;
        strata = packages.strata.outPath;
        tools = packages.test-tools.outPath;
        source = flake.inputs.nixpkgs.outPath;
        output = (builtins.getAttr package pkgs).outPath;
        pin = flake.inputs.nixpkgs.sourceInfo;
      })')
fi
cp "$input_manifest" "$root/work/inputs.json"
# Reading the materialized map does not resolve or snapshot the checkout again.
resolved=$(STRATA_BENCH_MANIFEST="$root/work/inputs.json" STRATA_BENCH_VARIANT="$variant" \
  nix eval --impure --raw --expr '
    let
      inputs = builtins.fromJSON (builtins.readFile (builtins.getEnv "STRATA_BENCH_MANIFEST"));
      variant = builtins.getEnv "STRATA_BENCH_VARIANT";
    in assert inputs.variant == variant;
       assert builtins.isAttrs inputs.pin;
       assert inputs.pin ? rev && inputs.pin ? narHash;
       builtins.concatStringsSep "\n" [
         inputs.plugin inputs.runtime inputs.strata inputs.tools inputs.source inputs.output
         (inputs.source_tree or "-") (inputs.seed_root or "-")
       ]')
mapfile -t selected <<< "$resolved"
[[ ${#selected[@]} == 8 ]] || exit 2
seed_prefix=
if [[ ${selected[7]} != - ]]; then
  seed_prefix=${selected[7]}
  [[ $seed_prefix == /* && -d $seed_prefix/nix/store ]] || exit 2
fi
for store_path in "${selected[0]}" "${selected[1]}" "${selected[2]}" "${selected[3]}" "${selected[5]}"; do
  [[ $store_path == /nix/store/* && -e $seed_prefix$store_path ]] || {
    printf 'Benchmark input is not a realized store path: %s\n' "$store_path" >&2
    exit 2
  }
done
plugin=${selected[0]}
runtime=${selected[1]}
strata=${selected[2]}
tools=${selected[3]}
source=${selected[4]}
output=${selected[5]}
source_tree=${selected[6]}
source_seed=()
source_bind=()
if [[ $source_tree == - ]]; then
  [[ $source == /nix/store/* && -e $seed_prefix$source ]] || exit 2
  source_seed=("$source")
else
  [[ $source == /nix/store/* && $source_tree == /* && -d $source_tree ]] || exit 2
  source_bind=(--ro-bind "$source_tree" "$source_tree")
fi
git rev-parse HEAD > "$root/work/base-commit"
git diff --binary > "$root/work/candidate.diff"
cp "$script_dir/benchmark.py" "$root/work/benchmark.py"
cp "$script_dir/benchmark.sh" "$root/work/benchmark.sh"
# This signature bypass is confined to trusted local harness seeding.
if [[ -n $seed_prefix ]]; then
  launcher=${STRATA_BENCH_BWRAP:-$(command -v bwrap)}
  # The retained qualification store is mounted read-only, including its DB.
  "$launcher" --die-with-parent --unshare-user --ro-bind / / --proc /proc --dev /dev \
    --ro-bind "$seed_prefix/nix/store" /nix/store \
    --ro-bind "$seed_prefix/nix/var/nix" /nix/var/nix \
    --bind "$root" "$root" --tmpfs /tmp --clearenv \
    --setenv HOME "$root/work/home" --setenv TMPDIR "$root/tmp" \
    --setenv NIX_CONF_DIR "$root/work/conf" --setenv NIX_USER_CONF_FILES /dev/null \
    --setenv NIX_CONFIG 'experimental-features = nix-command read-only-local-store' \
    -- "$runtime/bin/nix" copy --from 'local?read-only=true' --no-check-sigs \
    --to "local?root=$root/producer-store" "$runtime" "$plugin" "$strata" "$tools" "${source_seed[@]}" "$output"
else
  launcher=$tools/bin/bwrap
  nix copy --no-check-sigs --to "local?root=$root/producer-store" "$runtime" "$plugin" "$strata" "$tools" "${source_seed[@]}" "$output"
fi
"$launcher" --die-with-parent --unshare-user --unshare-net \
  --ro-bind / / --proc /proc --dev /dev --tmpfs /run \
  --bind "$root" "$root" "${source_bind[@]}" \
  --bind "$root/producer-store/nix/store" /nix/store \
  --bind "$root/producer-store/nix/var/nix" /nix/var/nix --tmpfs /tmp \
  --clearenv --setenv HOME "$root/work/home" --setenv TMPDIR "$root/tmp" \
  --setenv PATH "$runtime/bin:$strata/bin:$tools/bin" \
  --setenv NIX_REMOTE local --setenv NIX_CONF_DIR "$root/work/conf" \
  --setenv NIX_USER_CONF_FILES /dev/null \
  --chdir "$root/work" -- "$tools/bin/python3" benchmark.py orchestrate \
  --root "$root" --runtime "$runtime" --plugin "$plugin/lib/strata/libstrata-nix.so" \
  --strata "$strata" --tools "$tools" --source "$source" --output "$output" \
  --variant "$variant" --trials "$trials" --source-tree "$source_tree"
