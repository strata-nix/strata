#pragma once

#include "strata.h"
#include "nix/fetchers/cache.hh"
#include "nix/fetchers/fetch-settings.hh"
#include "nix/fetchers/fetch-to-store.hh"
#include "nix/fetchers/fetchers.hh"
#include "nix/store/binary-cache-store.hh"
#include "nix/store/filetransfer.hh"
#include "nix/store/globals.hh"
#include "nix/store/nar-info-disk-cache.hh"
#include "nix/store/nar-info.hh"
#include "nix/store/sqlite.hh"
#include "nix/store/store-registration.hh"
#ifndef STRATA_DETERMINATE
#include "nix/store/substituter.hh"
#endif
#include "nix/util/archive.hh"
#include "nix/util/callback.hh"
#include "nix/util/compression.hh"
#include "nix/util/file-system.hh"
#include "nix/util/signals.hh"
#include "nix/util/source-accessor.hh"

#include "nix/util/closure.hh"
#include "nix/util/topo-sort.hh"

#include <unordered_map>
#include <variant>

#include <exception>
#include <memory>
#include <nlohmann/json.hpp>
#include <type_traits>
#include <unistd.h>
#include <vector>

#ifndef STRATA_NIX_VERSION
#error Build Strata against an exact Nix package and define STRATA_NIX_VERSION
#endif

namespace {
using namespace nix;
using namespace nix::fetchers;

using RustString = std::unique_ptr<char, decltype(&strata_free)>;

// Keep the backing strings alive for the complete synchronous Rust call.
struct NativeTransportSettings {
    std::string netrc = fileTransferSettings.netrcFile.get().string();
    std::string ca = fileTransferSettings.caFile.get()
        ? fileTransferSettings.caFile.get()->string() : "";
    strata_transport_settings value{
        netrc.c_str(), ca.c_str(), fileTransferSettings.connectTimeout.get(),
        fileTransferSettings.stalledDownloadTimeout.get()};
};

inline strata_nar_recovery_settings globalRecovery()
{
    return {
        fileTransferSettings.tries.get(),
        fileTransferSettings.retryDelayMs.get(),
        fileTransferSettings.retryDelayRateLimitedMs.get(),
        fileTransferSettings.retryMaxDelayMs.get(),
        fileTransferSettings.retryJitter.get(),
#ifdef STRATA_DETERMINATE
        1
#else
        0
#endif
    };
}

inline int interrupted() noexcept
{
    return getInterrupted() ? 1 : 0;
}

inline strata_cache_read_session * nativeSession(strata_nar_recovery_settings policy, bool suppress)
{
    return strata_native_session_new(interrupted, policy, suppress,
        fileTransferSettings.downloadSpeed.get(), fileTransferSettings.userAgentSuffix.get().c_str());
}

inline bool supportedScheme(std::string_view scheme)
{
    return scheme == "oci" || scheme == "oci+http";
}

inline ParsedURL validateURL(const std::string & reference)
{
    auto url = parseURL(reference);
    if (!supportedScheme(url.scheme) || !url.authority || url.authority->host.empty()
        || url.authority->user || url.authority->password || !url.fragment.empty())
        throw Error("Strata requires oci://registry/repository or explicit oci+http://registry/repository");
    return url;
}

inline std::string transportURL(ParsedURL url)
{
    url.scheme = url.scheme == "oci+http" ? "http" : "https";
    url.query.clear();
    return url.to_string();
}

} // namespace

namespace strata_plugin {
[[gnu::visibility("hidden")]] void registerSourceScheme();
[[gnu::visibility("hidden")]] void registerStore();
} // namespace strata_plugin
