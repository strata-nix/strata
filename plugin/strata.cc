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

#include "nix/store/build-result.hh"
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

strata_nar_recovery_settings globalRecovery()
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

int interrupted() noexcept
{
    return getInterrupted() ? 1 : 0;
}

// C++ exceptions must never cross the Rust callback boundary.
struct Transfer {
    Sink & sink;
    std::exception_ptr error;

    static int write(void * context, const unsigned char * bytes, size_t length) noexcept
    {
        auto & transfer = *static_cast<Transfer *>(context);
        try {
            checkInterrupt();
            transfer.sink(std::string_view(reinterpret_cast<const char *>(bytes), length));
            return 0;
        } catch (...) {
            transfer.error = std::current_exception();
            return -1;
        }
    }

    void check(int status, const char * message) const
    {
        if (error)
            std::rethrow_exception(error);
        if (status != 0)
            throw Error("Strata OCI transfer failed: %s", message ? message : "object unavailable");
    }
};

struct Upload {
    Source & source;
    std::exception_ptr error;

    static int read(void * context, unsigned char * bytes, size_t capacity, size_t * count) noexcept
    {
        auto & upload = *static_cast<Upload *>(context);
        *count = 0;
        try {
            checkInterrupt();
            *count = upload.source.read(reinterpret_cast<char *>(bytes), capacity);
            return 0;
        } catch (EndOfFile &) {
            return 0;
        } catch (...) {
            upload.error = std::current_exception();
            return -1;
        }
    }
};

bool supportedScheme(std::string_view scheme)
{
    return scheme == "oci" || scheme == "oci+http";
}

ParsedURL validateURL(const std::string & reference)
{
    auto url = parseURL(reference);
    if (!supportedScheme(url.scheme) || !url.authority || url.authority->host.empty()
        || url.authority->user || url.authority->password || !url.fragment.empty())
        throw Error("Strata requires oci://registry/repository or explicit oci+http://registry/repository");
    return url;
}

std::string transportURL(ParsedURL url)
{
    url.scheme = url.scheme == "oci+http" ? "http" : "https";
    url.query.clear();
    return url.to_string();
}

bool pinned(const std::string & reference)
{
    auto at = reference.rfind("@sha256:");
    if (at == std::string::npos || reference.size() != at + 72)
        return false;
    return reference.find_first_not_of("0123456789abcdef", at + 8) == std::string::npos;
}

struct OCIInputScheme final : InputScheme {
    std::string_view schemeName() const override { return "oci"; }
    std::string schemeDescription() const override { return "OCI source trees with native NAR identity"; }

    const std::map<std::string, AttributeInfo> & allowedAttrs() const override
    {
        static const std::map<std::string, AttributeInfo> attrs{
            {"url", {}}, {"narHash", {}}, {"lastModified", {}}, {"rev", {}}, {"revCount", {}}};
        return attrs;
    }

#ifdef STRATA_DETERMINATE
    std::optional<Input> inputFromURL(const fetchers::Settings &, const ParsedURL & url, bool) const override
#else
    std::optional<Input> inputFromURL(const ParsedURL & url, bool) const override
#endif
    {
        if (!supportedScheme(url.scheme))
            return {};
        auto base = url;
        base.query.clear();
        validateURL(base.to_string());
        Input input;
        input.attrs = {{"type", "oci"}, {"url", base.to_string()}};
        for (const auto & [key, value] : url.query) {
            if (key == "narHash" || key == "rev")
                input.attrs[key] = value;
            else if (key == "lastModified" || key == "revCount") {
                auto number = string2Int<uint64_t>(value);
                if (!number)
                    throw Error("invalid OCI input parameter '%s'", key);
                input.attrs[key] = *number;
            } else
                throw Error("unsupported OCI input parameter '%s'", key);
        }
        return input;
    }

#ifdef STRATA_DETERMINATE
    std::optional<Input> inputFromAttrs(const fetchers::Settings &, const Attrs & attrs) const override
#else
    std::optional<Input> inputFromAttrs(const Attrs & attrs) const override
#endif
    {
        if (maybeGetStrAttr(attrs, "type") != "oci")
            return {};
        auto url = validateURL(getStrAttr(attrs, "url"));
        if (!url.query.empty())
            throw Error("OCI input URL attributes must put query parameters in separate attributes");
        Input input;
        input.attrs = attrs;
        return input;
    }

#ifdef STRATA_DETERMINATE
    ParsedURL toURL(const Input & input, bool) const override
#else
    ParsedURL toURL(const Input & input) const override
#endif
    {
        auto url = validateURL(getStrAttr(input.attrs, "url"));
        url.query = attrsToQuery(input.attrs);
        for (auto key : {"type", "url", "__final"})
            url.query.erase(key);
        return url;
    }

    bool isLocked(const fetchers::Settings &, const Input & input) const override
    {
        return pinned(getStrAttr(input.attrs, "url"));
    }

    std::optional<std::string> getFingerprint(Store &, const Input & input) const override
    {
        auto reference = getStrAttr(input.attrs, "url");
        auto hash = input.getNarHash();
        if (!pinned(reference) || !hash)
            return std::nullopt;
        auto fingerprint = "source-v4:" + reference + ":" + hash->to_string(HashFormat::SRI, true);
        // The native flake fingerprint also includes dir, revCount and
        // lastModified; revision identity belongs to this fetcher.
        if (auto rev = input.getRev())
            fingerprint += ";rev=" + rev->to_string(HashFormat::Base16, true);
        else
            fingerprint += ";no-rev";
        return fingerprint;
    }

    std::pair<ref<SourceAccessor>, Input>
    getAccessor(const fetchers::Settings & settings, Store & store, const Input & original) const override
    {
        Input input = original;
        auto reference = getStrAttr(input.attrs, "url");
        auto cacheKey = [](const std::string & ref) {
            return Cache::Key{"strata-oci-source-v2", {{"url", ref}}};
        };
        auto finish = [&](const StorePath & path) {
            store.addTempRoot(path);
            auto accessor = store.requireStoreObjectAccessor(path);
            auto hash = store.queryPathInfo(path)->narHash;
            if (auto expected = original.getNarHash(); expected && *expected != hash)
                throw Error("OCI source NAR hash does not match the locked narHash");
            auto narHash = hash.to_string(HashFormat::SRI, true);
            input.attrs["narHash"] = narHash;
            input.cachedFingerprint.reset();
            accessor->fingerprint = input.getFingerprint(store);
            settings.getCache()->upsert(
                makeSourcePathToHashCacheKey(
                    *accessor->fingerprint, ContentAddressMethod::Raw::NixArchive, CanonPath::root),
                {{"hash", narHash}});
            return std::make_pair(accessor, input);
        };
        if (pinned(reference))
            if (auto cached = settings.getCache()->lookupStorePath(cacheKey(reference), store))
                return finish(cached->storePath);

        // Take ownership of the transport's fully verified, private NAR spool.
        // Native Nix owns decoding, content addressing and the store object lifetime.
        // OCI always returns a native materialized store object accessor, including
        // when the evaluator lazily handles other source trees.
        int fdRaw = -1;
        char * digestRaw = nullptr;
        char * errorRaw = nullptr;
        NativeTransportSettings transport;
        // Nix may invoke a copied callback after unregistration. Keep only
        // the Rust session alive in that copy, never a borrowed descriptor.
        auto session = std::shared_ptr<strata_cache_read_session>(
            strata_native_session_new(interrupted, globalRecovery(), 0), strata_cache_read_session_free);
        auto cancel = createInterruptCallback([session] { strata_cache_read_session_interrupt(session.get()); });
        checkInterrupt();
        auto result = strata_session_source_get_fd(session.get(),
            transportURL(validateURL(reference)).c_str(), &transport.value,
            &fdRaw, &digestRaw, &errorRaw);
        AutoCloseFD fd(fdRaw);
        RustString digest(digestRaw, strata_free), error(errorRaw, strata_free);
        checkInterrupt();
        if (result != 0)
            throw Error("Strata OCI transfer failed: %s", error ? error.get() : "object unavailable");
        if (!digest)
            throw Error("OCI source transport did not return a manifest digest");
        if (!fd)
            throw Error("OCI source transport did not return a file descriptor");
        auto url = validateURL(reference);
        auto path = url.renderPath();
        auto at = path.rfind('@');
        auto colon = path.rfind(':');
        auto slash = path.rfind('/');
        if (at != std::string::npos)
            path.erase(at);
        else if (colon != std::string::npos && colon > slash)
            path.erase(colon);
        path += "@" + std::string(digest.get());
        url.path = pathToUrlPath(std::filesystem::path(path));
        reference = url.to_string();
        if (!pinned(reference))
            throw Error("OCI transport returned an invalid manifest SHA-256");
        input.attrs["url"] = reference;
        // addToStoreFromDump may hash a buffered suffix that restorePath
        // doesn't consume. Prove framing before either store or cache writes.
        {
            FdSource archive(fd.get());
            NullFileSystemObjectSink discard;
            try {
                parseDump(discard, archive);
            } catch (EndOfFile &) {
                throw Error("incomplete OCI source NAR");
            }
            char extra;
            try {
                static_cast<Source &>(archive).read(&extra, 1);
                throw Error("trailing decoded bytes after OCI source NAR");
            } catch (EndOfFile &) {
                // Test the same buffered source, then discard its read-ahead.
            }
        }
        checkInterrupt();
        if (lseek(fd.get(), 0, SEEK_SET) == -1)
            throw SysError("rewinding OCI source spool");
        FdSource source(fd.get());
        auto storePath = store.addToStoreFromDump(source, "source");
        auto output = finish(storePath);
        settings.getCache()->upsert(cacheKey(reference), store, output.second.attrs, storePath);
        return output;
    }
};

struct OCIStoreConfig final : std::enable_shared_from_this<OCIStoreConfig>, virtual StoreConfig, BinaryCacheStoreConfig {
    std::string scheme = "oci";
    std::string authority;
    Setting<uint32_t> retryAttempts{this, 0, "retry-attempts", "Total attempts for each OCI read."};
    Setting<uint32_t> retryDelay{this, 0, "retry-delay", "Initial OCI read retry delay in milliseconds."};
    Setting<uint32_t> rateDelay{this, 0, "retry-delay-rate-limited", "Initial OCI 429/503 delay in milliseconds."};
    Setting<uint32_t> maxDelay{this, 0, "retry-max-delay", "Maximum OCI read backoff in milliseconds."};

    strata_nar_recovery_settings recovery() const
    {
        auto value = globalRecovery();
        if (retryAttempts.isOverridden())
            value.attempts = retryAttempts.get();
        if (retryDelay.isOverridden())
            value.delay_ms = retryDelay.get();
        if (rateDelay.isOverridden())
            value.rate_limited_delay_ms = rateDelay.get();
        if (maxDelay.isOverridden())
            value.max_delay_ms = maxDelay.get();
        return value;
    }

    OCIStoreConfig(const Params & params) : StoreConfig(params, FilePathType::Unix), BinaryCacheStoreConfig(params)
    {
        compression.setDefault(CompressionAlgo::zstd);
    }
    OCIStoreConfig(std::string_view scheme, std::string_view authority, const Params & params)
        : OCIStoreConfig(params)
    {
        this->scheme = scheme;
        this->authority = authority;
        validateURL(std::string(scheme) + "://" + std::string(authority));
    }
    static std::string name() { return "Strata OCI Binary Cache"; }
    static StringSet uriSchemes() { return {"oci", "oci+http"}; }
    static std::string doc() { return "OCI cache with native Nix copying, signatures and NAR admission."; }
    StoreReference getReference() const override
    {
        return {.variant = StoreReference::Specified{.scheme = scheme, .authority = authority}, .params = getQueryParams()};
    }
    ref<Store> openStore() const override;
};

struct OCIStore final : virtual BinaryCacheStore {
    ref<OCIStoreConfig> config;
#ifdef STRATA_DETERMINATE
    const bool suppress = settings.getWorkerSettings().tryFallback.get();
#else
    static constexpr bool suppress = true;
#endif
    std::unique_ptr<strata_cache_read_session, decltype(&strata_cache_read_session_free)>
        readSession{strata_native_session_new(interrupted, config->recovery(), suppress), strata_cache_read_session_free};
    std::unique_ptr<InterruptCallback> readInterrupt;
    explicit OCIStore(ref<OCIStoreConfig> config) : Store{*config}, BinaryCacheStore{*config}, config(config)
    {
#ifndef STRATA_DETERMINATE
        // Upstream 2.36 leaves this null at size zero, but isValidPath
        // writes through it on disk hits. Match Determinate's zero-capacity
        // LRU: retain no memory entries and keep the native disk cache.
        if (!pathInfoCache)
            pathInfoCache = std::make_shared<decltype(pathInfoCache)::element_type>(size_t{0});
#endif
        diskCache = NarInfoDiskCache::get(settings.getNarInfoDiskCacheSettings(), {.useWAL = settings.useSQLiteWAL});
    }

    void init() override
    {
        // Nix can copy the interrupt handler before unregistering it.
        readInterrupt = createInterruptCallback([weak = weak_from_this(), session = readSession.get()] {
            if (auto owner = weak.lock())
                strata_cache_read_session_interrupt(session);
        });
        auto cacheKey = config->getReference().render(/*withParams=*/false);
#ifdef STRATA_DETERMINATE
        if (auto cacheInfo = diskCache->upToDateCacheExists(cacheKey)) {
            applyCacheInfoFields(cacheInfo->fields);
        } else {
            auto fields = parseNixCacheInfo();
            applyCacheInfoFields(fields);
            diskCache->createCache(cacheKey, config->storeDir, {.fields = std::move(fields)});
        }
#else
        if (auto cacheInfo = diskCache->upToDateCacheExists(cacheKey)) {
            config->wantMassQuery.setDefault(cacheInfo->wantMassQuery);
            config->priority.setDefault(cacheInfo->priority);
        } else {
            BinaryCacheStore::init();
            diskCache->createCache(
                cacheKey, config->storeDir, {.wantMassQuery = config->wantMassQuery, .priority = config->priority});
        }
#endif
    }

    std::optional<TrustedFlag> isTrustedClient() override { return std::nullopt; }
#ifdef STRATA_DETERMINATE
    using BinaryCacheStore::registerDrvOutput;
    void registerDrvOutput(const Realisation & info) override
#else
    void registerDrvOutputUnchecked(const Realisation & info) override
#endif
    {
        // Use the SDK's key and signed representation, but only advertise a
        // local hit once the registry has accepted the complete publication.
        BinaryCacheStore::upsertFile(
            makeRealisationPath(info.id),
            static_cast<nlohmann::json>(static_cast<const UnkeyedRealisation &>(info)).dump(),
            "application/json");
        if (diskCache)
            diskCache->upsertRealisation(config->getReference().render(/*withParams=*/false), info);
    }

    void upsertFile(const std::string & path, RestartableSource & source, const std::string &, uint64_t sizeHint) override
    {
        if (config->compression != CompressionAlgo::zstd)
            throw Error("Strata OCI package publishing requires compression=zstd; use native nix copy to transcode input caches");
        // Rust validates the native key and binds it to the OCI artifact.
        // BinaryCacheStore owns the optional metadata formats and their writers.
        Upload upload{source, {}};
        char * errorRaw = nullptr;
        NativeTransportSettings transport;
        checkInterrupt();
        auto result = strata_session_cache_put(readSession.get(),
            transportURL(validateURL(config->scheme + "://" + config->authority)).c_str(),
            &transport.value, path.c_str(),
            Upload::read, &upload, sizeHint, &errorRaw);
        RustString error(errorRaw, strata_free);
        if (upload.error)
            std::rethrow_exception(upload.error);
        checkInterrupt();
        if (result != 0)
            throw Error("Strata OCI upload failed: %s", error ? error.get() : "unknown transport error");
    }
    void checkEnabled() const
    {
        checkInterrupt();
        RustString cause(strata_session_disabled(readSession.get()), strata_free);
        if (!cause)
            return;
#ifdef STRATA_DETERMINATE
        throw SubstituterDisabled("substituter '%s' is disabled", config->getHumanReadableURI());
#else
        throw Error("substituter '%s' is temporarily disabled after an OCI transfer failure: %s",
            config->getHumanReadableURI(), cause.get());
#endif
    }

    bool fileExists(const std::string & path) override
    {
        if (path == "nix-cache-info")
            return true;
        char * errorRaw = nullptr;
        NativeTransportSettings transport;
        checkEnabled();
        auto result = strata_cache_read_session_has(
            readSession.get(), transportURL(validateURL(config->scheme + "://" + config->authority)).c_str(),
            &transport.value, path.c_str(), &errorRaw);
        RustString error(errorRaw, strata_free);
        checkInterrupt();
        if (result == 0 || result == 1)
            return result == 0;
        throw Error("Strata OCI lookup failed: %s", error ? error.get() : "unknown transport error");
    }
    struct MetadataRead {
        std::shared_ptr<Store> owner;
        Callback<std::optional<std::string>> callback;
        static inline thread_local bool delivering = false;

        static void complete(void * context, int status, const char * data, size_t size, const char * error) noexcept
        {
            std::unique_ptr<MetadataRead> read(static_cast<MetadataRead *>(context));
            delivering = true;
            try {
                checkInterrupt();
                if (status == 1)
                    read->callback(std::nullopt);
                else if (status == 0)
                    read->callback(std::string(data, size));
                else
                    throw Error("Strata OCI transfer failed: %s", error ? error : "object unavailable");
            } catch (...) {
                read->callback.rethrow();
            }
            delivering = false;
        }
    };

    void getFile(const std::string & path, Callback<std::optional<std::string>> callback) noexcept override
    {
        const bool narinfo = path.ends_with(".narinfo") && path.find('/') == std::string::npos;
        // Both pinned BinaryCacheStore implementations use this key family.
        // Rust validates the derivation basename and output name before I/O.
        const bool realisation = path.starts_with("build-trace-v2/") && path.ends_with(".doi");
        try {
            if (realisation && path.find('\0') != std::string::npos)
                throw Error("Invalid Strata OCI realisation key");
            // A synchronous query from inside delivery cannot wait on its own runner.
            if ((!narinfo && !realisation) || MetadataRead::delivering)
                return BinaryCacheStore::getFile(path, std::move(callback));
            checkEnabled();
            auto owner = shared_from_this();
            auto repository = transportURL(validateURL(config->scheme + "://" + config->authority));
            NativeTransportSettings transport;
            auto connections = fileTransferSettings.httpConnections.get();
            auto submit = realisation ? strata_cache_read_session_realisation : strata_cache_read_session_narinfo;
            // Nothing may throw after moving the callback. Keep a second owner
            // until submission returns, even if Rust completes immediately.
            static_assert(std::is_nothrow_move_constructible_v<decltype(callback)>);
            auto read = new MetadataRead{owner, std::move(callback)};
            submit(
                readSession.get(), repository.c_str(), &transport.value, path.c_str(), connections,
                MetadataRead::complete, read);
            // Cover an interrupt between checkInterrupt() and subscription.
            if (getInterrupted())
                strata_cache_read_session_interrupt(readSession.get());
        } catch (...) {
            callback.rethrow();
        }
    }

    StorePaths topoSortPaths(const StorePathSet & paths) override
    {
        if (paths.size() < 2 || MetadataRead::delivering)
            return Store::topoSortPaths(paths);

        std::unordered_map<StorePath, std::variant<std::shared_ptr<const ValidPathInfo>, std::exception_ptr>> pathInfos;
        StorePathSet queried;
        computeClosure<StorePath>(
            paths,
            queried,
            [store = static_cast<Store *>(this), &pathInfos](const StorePath & path) -> asio::awaitable<StorePathSet> {
                try {
                    auto info = co_await callbackToAwaitable<ref<const ValidPathInfo>>(
                        [store, path](Callback<ref<const ValidPathInfo>> callback) {
                            store->queryPathInfo(path, std::move(callback));
                        });
                    pathInfos.emplace(path, info.get_ptr());
                } catch (InvalidPath &) {
                    pathInfos.emplace(path, std::shared_ptr<const ValidPathInfo>{});
                } catch (Interrupted &) {
                    throw;
                } catch (...) {
                    // Report path errors in the same DFS order as Store::topoSortPaths.
                    pathInfos.emplace(path, std::current_exception());
                }
                // All query targets are already roots. The sorter filters references.
                co_return StorePathSet{};
            });

        const StorePathSet noReferences;
        auto result = topoSort(paths, [&](const StorePath & path) -> const StorePathSet & {
            const auto & entry = pathInfos.at(path);
            if (auto error = std::get_if<std::exception_ptr>(&entry))
                std::rethrow_exception(*error);
            const auto & info = std::get<std::shared_ptr<const ValidPathInfo>>(entry);
            return info ? info->references : noReferences;
        });
        if (auto cycle = std::get_if<Cycle<StorePath>>(&result))
            throw BuildError(
                BuildResult::Failure::OutputRejected,
                "cycle detected in the references of '%s' from '%s'",
                printStorePath(cycle->path),
                printStorePath(cycle->parent));
        return std::get<StorePaths>(std::move(result));
    }
    void narFromPath(const StorePath & path, Sink & destination) override
    {
        auto info = queryPathInfo(path).cast<const NarInfo>();
        auto codec = info->compression.value_or(CompressionAlgo::none);

#ifdef STRATA_DETERMINATE
        // Match Determinate's decoded-byte accounting, including early unwind.
        uint64_t narSize = 0;
        LambdaSink sink{
            [&](std::string_view data) {
                narSize += data.size();
                destination(data);
            },
            [&]() {
                stats.narRead++;
                stats.narReadBytes += narSize;
            }};
#else
        auto & sink = destination;
#endif

        // Both copyNAR and restorePath parse exactly one NAR. Hold the last
        // nonempty read *of that NAR*, even if more decoded data follows.
        // Neither EOF on the destination nor a fresh NarSize lookup is a fence.
        std::string pending;
        LambdaSink defer([&](std::string_view data) {
            if (!data.empty()) {
                if (!pending.empty())
                    sink(pending);
                pending.assign(data);
            }
        });
        bool complete = false;
        auto gate = sourceToSink([&](Source & source) {
            try {
                copyNAR(source, defer);
            } catch (EndOfFile &) {
                // A remote store can drain the source until EndOfFile.
                throw Error("incomplete staged NAR");
            }
            char extra;
            try {
                source.read(&extra, 1);
            } catch (EndOfFile &) {
                complete = true;
                return;
            }
            throw Error("trailing decoded bytes after staged NAR");
        });
        auto decoder = makeDecompressionSink(codec, *gate);
        NativeTransportSettings transport;
        auto recovery = config->recovery();
        char * errorRaw = nullptr;
        strata_nar_stream * raw = nullptr;
        auto check = [&](int status) {
            RustString error(errorRaw, strata_free);
            checkInterrupt();
            if (status == 1)
                throw SubstituteGone("OCI cache has no '%s'", info->url);
            if (status != 0)
                throw Error("Strata OCI transfer failed: %s", error ? error.get() : "unknown transport error");
        };
        checkEnabled();
        auto result = strata_nar_open(
            readSession.get(), transportURL(validateURL(config->scheme + "://" + config->authority)).c_str(),
            &transport.value, &recovery, info->url.c_str(), info->fileSize, &raw, &errorRaw);
        std::unique_ptr<strata_nar_stream, decltype(&strata_nar_free)> stream(raw, strata_nar_free);
        check(result);
        std::vector<unsigned char> buffer(64 * 1024);
        while (true) {
            size_t count;
            check(strata_nar_read(stream.get(), buffer.data(), buffer.size(), &count, &errorRaw));
            if (!count)
                break; // EOF only after a successful producer join and OCI verification.
            (*decoder)({reinterpret_cast<const char *>(buffer.data()), count});
        }
        decoder->finish();
        gate->finish();
        if (!complete || pending.empty())
            throw Error("incomplete staged NAR");
        checkInterrupt();
        sink(pending);
    }

    void getFile(const std::string & path, Sink & sink) override
    {
        if (path == "nix-cache-info") {
            sink("StoreDir: " + storeDir + "\nWantMassQuery: 0\nPriority: 40\n");
            return;
        }
        Transfer transfer{sink, {}};
        char * errorRaw = nullptr;
        NativeTransportSettings transport;
        checkEnabled();
        auto result = strata_cache_read_session_get(
            readSession.get(), transportURL(validateURL(config->scheme + "://" + config->authority)).c_str(),
            &transport.value, path.c_str(),
            Transfer::write, &transfer, &errorRaw);
        RustString error(errorRaw, strata_free);
        if (transfer.error)
            std::rethrow_exception(transfer.error);
        checkInterrupt();
        if (result == 1)
            throw NoSuchBinaryCacheFile("OCI cache has no '%s'", path);
        transfer.check(result, error.get());
    }
};

ref<Store> OCIStoreConfig::openStore() const
{
    if (storeDir != "/nix/store")
        throw Error("Strata OCI cache requires logical store directory /nix/store (got '%s')", storeDir);
    if (compression != CompressionAlgo::zstd && compression != CompressionAlgo::none && compression != CompressionAlgo::xz)
        throw Error("Strata OCI cache supports compression=zstd, none or xz; publishing requires zstd");
    return make_ref<OCIStore>(ref{std::const_pointer_cast<OCIStoreConfig>(shared_from_this())});
}
} // namespace

extern "C" void nix_plugin_entry()
{
    if (nix::nixVersion != STRATA_NIX_VERSION)
        throw nix::Error("Strata plugin requires Nix %s, running %s", STRATA_NIX_VERSION, nix::nixVersion);
    nix::fetchers::registerInputScheme(std::make_unique<OCIInputScheme>());
    static nix::RegisterStoreImplementation<OCIStoreConfig> store;
}
