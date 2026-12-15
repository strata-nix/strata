#pragma once

#include "strata/src/bridge.rs.h"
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

namespace strata_plugin {
[[gnu::visibility("hidden")]] void configureHelpers(strata::CacheReadSession & session);
} // namespace strata_plugin

namespace {
using namespace nix;
using namespace nix::fetchers;

inline rust::Slice<const uint8_t> bridgeBytes(std::string_view value)
{
    return {reinterpret_cast<const uint8_t *>(value.data()), value.size()};
}

struct NativeInterrupt final : strata::Interrupt {
    bool interrupted() const noexcept override { return getInterrupted(); }
};

// The bridge borrows these strings for one call. Queued requests copy them before return.
struct NativeTransportSettings {
    std::string netrc = fileTransferSettings.netrcFile.get().string();
    std::string ca = fileTransferSettings.caFile.get()
        ? fileTransferSettings.caFile.get()->string() : "";
    strata::Settings value{
        bridgeBytes(netrc), bridgeBytes(ca), fileTransferSettings.connectTimeout.get(),
        fileTransferSettings.stalledDownloadTimeout.get()};
};

inline strata::NarRecoverySettings globalRecovery()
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

inline rust::Box<strata::CacheReadSession> nativeSession(strata::NarRecoverySettings policy, bool suppress)
{
    auto session = strata::native_session(policy, suppress,
        fileTransferSettings.downloadSpeed.get(), bridgeBytes(fileTransferSettings.userAgentSuffix.get()));
    strata_plugin::configureHelpers(*session);
    return session;
}

inline bool supportedScheme(std::string_view scheme)
{
    return scheme == "oci" || scheme == "oci+http";
}

inline void validateURL(const ParsedURL & url)
{
    if (!supportedScheme(url.scheme) || !url.authority || url.authority->host.empty()
        || url.authority->user || url.authority->password || !url.fragment.empty())
        throw Error("Strata requires oci://registry/repository or explicit oci+http://registry/repository");
}

inline ParsedURL validateURL(const std::string & reference)
{
    auto url = parseURL(reference);
    validateURL(url);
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
