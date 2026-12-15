#include "internal.hh"
#include "version.hh"
#include "nix/store/global-paths.hh"
#include "nix/util/config-global.hh"
#include "nix/util/users.hh"

#include <algorithm>

namespace {

// Settings registered by a plugin are replayed after nix_plugin_entry returns.
// A later accepted flake nixConfig has exactly the same setter. Let Nix parse
// the appropriate account's actual file here, then expose only a frozen view.
struct HelperConfig final : nix::Config {
    nix::Setting<nix::StringMap> helpers{
        this, {}, "strata-credential-helpers",
        "Registry host[:port]=/absolute/path/to/docker-credential-helper pairs. "
        "Read only from the account's nix.conf (system nix.conf for root)."};
    bool frozen = false;

    bool set(const std::string & name, const std::string & value) override
    {
        if (frozen)
            return name == helpers.name || name == "extra-" + helpers.name;
        return nix::Config::set(name, value);
    }

    void load()
    {
        if (getuid() != geteuid() || getgid() != getegid())
            return;
        std::filesystem::path path;
        if (geteuid() == 0) {
            path = "/etc/nix/nix.conf";
            if (nix::nixConfFile() != path)
                return;
        } else {
            try {
                path = nix::getHomeOf(geteuid()) / ".config/nix/nix.conf";
            } catch (const nix::Error &) {
                return; // Some sandbox accounts have no passwd entry.
            }
            const auto & files = nix::nixUserConfFiles();
            if (!path.is_absolute() || std::find(files.begin(), files.end(), path) == files.end())
                return;
        }
        if (auto file = nix::maybeStat(path)) {
            applyConfig(nix::readFile(path), path.string());
            if (!helpers.get().empty()
                && ((file->st_uid != 0 && file->st_uid != geteuid()) || (file->st_mode & 0022)))
                throw nix::Error("Strata helper configuration must be owned by the account or root and not writable by others");
        }
    }
};

std::string helperMappings;

} // namespace

void strata_plugin::configureHelpers(strata::CacheReadSession & session)
{
    if (!helperMappings.empty())
        session.configure_helpers(bridgeBytes(helperMappings));
}

extern "C" void nix_plugin_entry()
{
    if (nix::nixVersion != STRATA_NIX_VERSION)
        throw nix::Error("Strata plugin requires Nix %s, running %s", STRATA_NIX_VERSION, nix::nixVersion);
#ifdef STRATA_DETERMINATE
    if (!strata_plugin::supportsDeterminate(nix::determinateNixVersion))
        throw nix::Error("Strata plugin requires Determinate Nix %s, running %s",
            strata_plugin::supportedDeterminate, nix::determinateNixVersion);
#endif
    static HelperConfig config;
    config.load();
    config.frozen = true;
    config.resetOverridden();
    helperMappings = config.helpers.to_string();
    static nix::GlobalConfig::Register registration(&config);
    strata_plugin::registerSourceScheme();
    strata_plugin::registerStore();
}
