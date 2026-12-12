#include "internal.hh"

extern "C" void nix_plugin_entry()
{
    if (nix::nixVersion != STRATA_NIX_VERSION)
        throw nix::Error("Strata plugin requires Nix %s, running %s", STRATA_NIX_VERSION, nix::nixVersion);
    strata_plugin::registerSourceScheme();
    strata_plugin::registerStore();
}
