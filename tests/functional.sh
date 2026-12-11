#!/usr/bin/env bash
# Run outside the Nix build sandbox; every store and registry is disposable.
set -euo pipefail
variant=${1:-upstream}
case "$variant" in upstream|determinate) ;; *) exit 2 ;; esac
root=$(mktemp -d "${TMPDIR:-/tmp}/strata-functional.XXXXXXXX")
# Preserve execution receipts and failed stores for diagnosis; no host state changes.
printf 'Functional evidence: %s\n' "$root"
nix build --no-link "path:.#plugin-$variant" "path:.#nix-$variant" path:.#strata path:.#test-tools path:.#test-git path:.#fixture-tools
plugin=$(nix eval --raw "path:.#packages.x86_64-linux.plugin-$variant.outPath")
nix_package=$(nix eval --raw "path:.#packages.x86_64-linux.nix-$variant.outPath")
strata=$(nix eval --raw path:.#packages.x86_64-linux.strata.outPath)
tools=$(nix eval --raw path:.#packages.x86_64-linux.test-tools.outPath)
git_package=$(nix eval --raw path:.#packages.x86_64-linux.test-git.outPath)
fixture_tools=$(nix eval --raw path:.#packages.x86_64-linux.fixture-tools.outPath)
mkdir -p "$root/shared"
# Seed both independent stores before either test runs. --no-check-sigs applies
# only to these trusted local harness packages, never to OCI artifact admission.
for phase in producer consumer; do
  mkdir -p "$root/$phase-store" "$root/$phase-work/conf" "$root/$phase-work/log"
  nix copy --no-check-sigs --to "local?root=$root/$phase-store" "$plugin" "$nix_package" "$strata" "$tools"
  if [[ $phase == producer ]]; then
    nix copy --no-check-sigs --to "local?root=$root/$phase-store" "$git_package" "$fixture_tools"
  fi
  cp tests/functional.py tests/native_cache.py tests/streaming.py "$root/$phase-work/"
done
for phase in producer consumer; do
  "$tools/bin/bwrap" --die-with-parent --unshare-user --unshare-net \
    --ro-bind / / --proc /proc --dev /dev --tmpfs /run \
    --bind "$root/$phase-store/nix/store" /nix/store \
    --bind "$root/$phase-store/nix/var/nix" /nix/var/nix \
    --bind "$root/$phase-work" "$root/$phase-work" \
    --bind "$root/shared" "$root/shared" --tmpfs /tmp \
    --clearenv --setenv HOME "$root/$phase-work/home" --setenv TMPDIR /tmp \
    --setenv PATH "$nix_package/bin:$strata/bin:$tools/bin" \
    --setenv STRATA_VARIANT "$variant" \
    --setenv STRATA_PLUGIN "$plugin/lib/strata/libstrata-nix.so" \
    --setenv STRATA_TIME "$tools/bin/time" \
    --setenv STRATA_REGISTRY "$tools/bin/registry" \
    --setenv STRATA_FIXTURE_TOOLS "$fixture_tools" \
    --setenv STRATA_TOOLS "$tools" \
    --setenv STRATA_BASH "$tools/bin/bash" \
    --setenv STRATA_HTPASSWD "$tools/bin/htpasswd" \
    --setenv STRATA_GIT "$git_package/bin" \
    --setenv STRATA_SHARED "$root/shared" \
    --setenv NIX_LOG_DIR "$root/$phase-work/log" \
    --setenv NIX_REMOTE local --setenv NIX_CONF_DIR "$root/$phase-work/conf" \
    --setenv NIX_USER_CONF_FILES /dev/null \
    --chdir "$root/$phase-work" -- "$tools/bin/python3" functional.py "$phase"
done
