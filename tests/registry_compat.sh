#!/usr/bin/env bash
# Positive registry protocol workflows in an isolated, disposable Linux Nix store.
set -euo pipefail
variant=${1:-upstream}
case "$variant" in upstream|determinate) ;; *) exit 2 ;; esac
openssl=${STRATA_REGISTRY_OPENSSL:-$(command -v openssl)}
: "${STRATA_REGISTRY_INPUTS_JSON:?Select an exact realized package input map}"
root=$(mktemp -d "${STRATA_REGISTRY_ROOT:-${TMPDIR:-/tmp}}/strata-registry.XXXXXXXX")
mkdir -p "$root/work/home" "$root/work/conf" "$root/work/tmp"
mapfile -t selected < <(python3 - "$STRATA_REGISTRY_INPUTS_JSON" "$variant" <<'PY'
import json,sys
inputs=json.load(open(sys.argv[1]))
assert inputs['variant']==sys.argv[2]
for key in ('runtime','plugin','strata','tools','seed_root'):
    value=inputs[key]
    assert isinstance(value,str) and value.startswith('/')
    print(value)
PY
)
[[ ${#selected[@]} == 5 ]] || exit 2
runtime=${selected[0]}
plugin=${selected[1]}
strata=${selected[2]}
tools=${selected[3]}
seed=${selected[4]}
script_dir=$(dirname -- "${BASH_SOURCE[0]}")
cp "$script_dir/registry_compat.py" "$script_dir/metadata_cache.py" "$script_dir/benchmark.py" "$root/work/"
launcher=${STRATA_REGISTRY_BWRAP:-$(command -v bwrap)}
producer_store=${STRATA_REGISTRY_PRODUCER_STORE:-$root/producer-store}
if [[ -n ${STRATA_REGISTRY_PRODUCER_STORE:-} ]]; then
  # CI may reuse its just-qualified disposable producer to avoid another seed.
  [[ $producer_store == "$seed" && -d $producer_store/nix/store ]] || exit 2
else
  "$launcher" --die-with-parent --unshare-user --ro-bind / / --proc /proc --dev /dev \
    --ro-bind "$seed/nix/store" /nix/store --ro-bind "$seed/nix/var/nix" /nix/var/nix \
    --tmpfs /tmp --bind "$root" "$root" --clearenv \
    --setenv HOME "$root/work/home" --setenv TMPDIR "$root/work/tmp" \
    --setenv NIX_CONF_DIR "$root/work/conf" --setenv NIX_USER_CONF_FILES /dev/null \
    --setenv NIX_CONFIG 'experimental-features = nix-command read-only-local-store' \
    -- "$runtime/bin/nix" copy --from 'local?read-only=true' --no-check-sigs \
    --to "local?root=$root/producer-store" "$runtime" "$plugin" "$strata" "$tools"
fi
"$launcher" --die-with-parent --unshare-user --unshare-net --ro-bind / / --proc /proc --dev /dev --tmpfs /tmp \
  --bind "$root" "$root" --bind "$producer_store/nix/store" /nix/store \
  --bind "$producer_store/nix/var/nix" /nix/var/nix --clearenv \
  --setenv HOME "$root/work/home" --setenv TMPDIR "$root/work/tmp" \
  --setenv PATH "$runtime/bin:$strata/bin:$tools/bin" --setenv NIX_REMOTE local \
  --setenv NIX_CONF_DIR "$root/work/conf" --setenv NIX_USER_CONF_FILES /dev/null \
  --chdir "$root/work" -- "$tools/bin/python3" registry_compat.py --root "$root/work" \
  --runtime "$runtime" --plugin "$plugin" --strata "$strata" --tools "$tools" --variant "$variant" --openssl "$openssl"
printf 'Registry evidence: %s\n' "$root/work/receipts.json"
