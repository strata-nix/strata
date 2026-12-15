#include "internal.hh"
#include <sys/stat.h>
#include "nix/util/finally.hh"

namespace {
// C++ exceptions must never cross the Rust callback boundary.
struct Transfer final : strata::Output {
    Sink & sink;
    std::exception_ptr error;

    explicit Transfer(Sink & sink) : sink(sink) {}

    int32_t write(rust::Slice<const uint8_t> bytes) noexcept override
    {
        try {
            checkInterrupt();
            sink(std::string_view(reinterpret_cast<const char *>(bytes.data()), bytes.size()));
            return 0;
        } catch (...) {
            error = std::current_exception();
            return -1;
        }
    }

    void check(int status, const char * message) const
    {
        if (status != 0)
            throw Error("Strata OCI transfer failed: %s", message ? message : "object unavailable");
    }
};

struct Upload final : strata::Input {
    Source & source;
    std::exception_ptr error;

    explicit Upload(Source & source) : source(source) {}

    int32_t read(rust::Slice<uint8_t> bytes, size_t & count) noexcept override
    {
        count = 0;
        try {
            checkInterrupt();
            count = source.read(reinterpret_cast<char *>(bytes.data()), bytes.size());
            return 0;
        } catch (EndOfFile &) {
            return 0;
        } catch (...) {
            error = std::current_exception();
            return -1;
        }
    }
};

struct OCIStoreConfig final : std::enable_shared_from_this<OCIStoreConfig>, virtual StoreConfig, BinaryCacheStoreConfig {
    std::string scheme = "oci";
    std::string authority;
    std::string repositoryURL;
    Setting<uint32_t> retryAttempts{this, 0, "retry-attempts", "Total attempts for each OCI read."};
    Setting<uint32_t> retryDelay{this, 0, "retry-delay", "Initial OCI read retry delay in milliseconds."};
    Setting<uint32_t> rateDelay{this, 0, "retry-delay-rate-limited", "Initial OCI 429/503 delay in milliseconds."};
    Setting<uint32_t> maxDelay{this, 0, "retry-max-delay", "Maximum OCI read backoff in milliseconds."};

    strata::NarRecoverySettings recovery() const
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
        repositoryURL = transportURL(validateURL(std::string(scheme) + "://" + std::string(authority)));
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
    rust::Box<strata::CacheReadSession> readSession{nativeSession(config->recovery(), suppress)};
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
        readInterrupt = createInterruptCallback([weak = weak_from_this(), session = &*readSession] {
            if (auto owner = weak.lock())
                strata::interrupt(*session);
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

    static constexpr auto compressionError =
        "Strata OCI package publishing requires compression=zstd; use native nix copy to transcode input caches";

    // The SDK hashes and spools before its first transport callback. Admit
    // the repository locally, leaving credentials and availability to I/O.
    std::optional<Error> packageError() const
    {
        if (config->compression != CompressionAlgo::zstd)
            return Error(compressionError);
        auto result = strata::admit_destination(*readSession, bridgeBytes(config->repositoryURL));
        if (result.code != 0)
            return Error("Strata OCI upload failed: %s", result.message.c_str());
        return std::nullopt;
    }

    // Graph workers do not inherit thread locals. Keep the proof scope
    // alive until the SDK joins them, including when it unwinds.
    void addMultipleToStore(PathsSource && paths, Activity & act, RepairFlag repair, CheckSigsFlag checkSigs) override
    {
        // uploadData is non-virtual in both SDKs and publishes side files
        // before the NAR. Preserve native skips before admitting production.
        if (auto error = packageError()) {
            for (auto & item : paths) {
                checkInterrupt();
                if (repair || !isValidPath(item.first.path))
                    throw *error;
            }
            return;
        }
        auto operation = strata::begin_publication(*readSession);
        BinaryCacheStore::addMultipleToStore(std::move(paths), act, repair, checkSigs);
    }

    using BinaryCacheStore::addToStore;
    void addToStore(const ValidPathInfo & info, Source & source, RepairFlag repair, CheckSigsFlag checkSigs) override
    {
        if (auto error = packageError()) {
            if (!repair && isValidPath(info.path))
                return;
            throw *error;
        }
        auto operation = strata::begin_publication(*readSession);
        BinaryCacheStore::addToStore(info, source, repair, checkSigs);
    }

    StorePath addToStore(std::string_view name, const SourcePath & path, ContentAddressMethod method,
        HashAlgorithm algo, const StorePathSet & refs, PathFilter & filter, RepairFlag repair) override
    {
        if (auto error = packageError())
            throw *error;
        auto operation = strata::begin_publication(*readSession);
        return BinaryCacheStore::addToStore(name, path, method, algo, refs, filter, repair);
    }

    StorePath addToStoreFromDump(Source & dump, std::string_view name, FileSerialisationMethod format,
        ContentAddressMethod method, HashAlgorithm algo, const StorePathSet & refs, RepairFlag repair
#ifdef STRATA_DETERMINATE
        , std::shared_ptr<const Provenance> provenance
#endif
    ) override
    {
        if (auto error = packageError())
            throw *error;
        auto operation = strata::begin_publication(*readSession);
        return BinaryCacheStore::addToStoreFromDump(dump, name, format, method, algo, refs, repair
#ifdef STRATA_DETERMINATE
            , std::move(provenance)
#endif
        );
    }

    // Both pinned SDKs synchronously call writeNarInfo from addSignatures.
    // Leave signing, serialization and cache update ordering in Nix.
    struct SignatureUpdate {
        const OCIStore * store;
        std::string key;
    };
    static inline thread_local const SignatureUpdate * signing = nullptr;

    void addSignatures(const StorePath & path, const std::set<Signature> & sigs) override
    {
        requirePackageCompression();
        SignatureUpdate update{this, std::string(path.hashPart()) + ".narinfo"};
        auto previous = std::exchange(signing, &update);
        Finally restore([previous] { signing = previous; });
        BinaryCacheStore::addSignatures(path, sigs);
    }

    void requirePackageCompression() const
    {
        if (config->compression != CompressionAlgo::zstd)
            throw Error(compressionError);
    }

    void upsertFile(const std::string & path, RestartableSource & source, const std::string &, uint64_t sizeHint) override
    {
        const bool nar = path.starts_with("nar/");
        const bool narinfo = !nar && path.ends_with(".narinfo") && path.find('/') == std::string::npos;
        if (nar || narinfo)
            requirePackageCompression();
        // Rust validates the native key and binds it to the OCI artifact.
        // BinaryCacheStore owns the optional metadata formats and their writers.
        Upload upload{source};
        NativeTransportSettings transport;
        NativeInterrupt probe;
        checkInterrupt();
        // Both SDKs pass a fresh FdSource over their anonymous compressed
        // spool after deciding to upload (absent or repair). Reuse only the
        // backing file. Rust verifies both identities from its actual bytes.
        auto file = dynamic_cast<FdSource *>(&source);
        struct stat st{};
        bool spool = nar && file && typeid(source) == typeid(FdSource)
            && file->isSeekable && file->read == 0 && fstat(file->fd, &st) == 0
            && S_ISREG(st.st_mode) && st.st_nlink == 0 && lseek(file->fd, 0, SEEK_CUR) == 0;
        if (spool && (st.st_size < 0 || static_cast<uint64_t>(st.st_size) != sizeHint))
            throw Error("native NAR spool size mismatch");
        auto result = spool
            ? strata::cache_put_nar(*readSession, probe, bridgeBytes(config->repositoryURL),
                transport.value, bridgeBytes(path), file->fd)
            : strata::cache_put(*readSession, probe, bridgeBytes(config->repositoryURL),
                transport.value, bridgeBytes(path), upload, sizeHint,
                signing && signing->store == this && signing->key == path);
        if (upload.error)
            std::rethrow_exception(upload.error);
        checkInterrupt();
        if (result.code != 0)
            throw Error("Strata OCI upload failed: %s", result.message.empty() ? "unknown transport error" : result.message.c_str());
        // writeNarInfo updates the real path after upsertFile returns.
        // A previous hash-only query may have cached a different key.
        if (narinfo)
            invalidatePathInfoCacheFor(StorePath(path.substr(0, path.size() - 8) + "-" + MissingName));
    }
    void checkEnabled() const
    {
        checkInterrupt();
        rust::String cause;
        if (!strata::disabled(*readSession, cause))
            return;
#ifdef STRATA_DETERMINATE
        throw SubstituterDisabled("substituter '%s' is disabled", config->getHumanReadableURI());
#else
        throw Error("substituter '%s' is temporarily disabled after an OCI transfer failure: %s",
            config->getHumanReadableURI(), cause.c_str());
#endif
    }

    bool isValidPathUncached(const StorePath & path) override
    {
        // Store::isValidPath already checked both caches and owns the
        // negative disk update. Retain the parsed positive result for copy.
        std::promise<std::shared_ptr<const ValidPathInfo>> result;
        queryPathInfoUncached(path, {[&](std::future<std::shared_ptr<const ValidPathInfo>> value) {
            try {
                result.set_value(value.get());
            } catch (...) {
                result.set_exception(std::current_exception());
            }
        }});
        auto info = result.get_future().get();
        if (!info)
            return false;
        if (diskCache)
            diskCache->upsertNarInfo(config->getReference().render(false), std::string(path.hashPart()), info);
        pathInfoCache->lock()->upsert(info->path, PathInfoCacheValue{.value = info});
        return true;
    }

    bool fileExists(const std::string & path) override
    {
        if (path == "nix-cache-info")
            return true;
        checkEnabled();
        NativeTransportSettings transport;
        NativeInterrupt probe;
        auto result = strata::cache_has(*readSession, probe,
            bridgeBytes(config->repositoryURL),
            transport.value, bridgeBytes(path));
        checkInterrupt();
        if (result.code == 0 || result.code == 1)
            return result.code == 0;
        throw Error("Strata OCI lookup failed: %s", result.message.empty() ? "unknown transport error" : result.message.c_str());
    }
    struct MetadataRead final : strata::Completion {
        std::shared_ptr<Store> owner;
        Callback<std::optional<std::string>> callback;
        static inline thread_local bool delivering = false;

        MetadataRead(std::shared_ptr<Store> owner, Callback<std::optional<std::string>> callback) noexcept
            : owner(std::move(owner)), callback(std::move(callback)) {}

        void complete(int32_t status, rust::Slice<const uint8_t> data, rust::Slice<const uint8_t> error) noexcept override
        {
            delivering = true;
            try {
                checkInterrupt();
                if (status == 1)
                    callback(std::nullopt);
                else if (status == 0)
                    callback(std::string(reinterpret_cast<const char *>(data.data()), data.size()));
                else {
                    std::string message = error.empty() ? "object unavailable"
                        : std::string(reinterpret_cast<const char *>(error.data()), error.size());
                    throw Error("Strata OCI transfer failed: %s", message);
                }
            } catch (...) {
                callback.rethrow();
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
            // A synchronous query from inside delivery cannot wait on its own runner.
            if ((!narinfo && !realisation) || MetadataRead::delivering)
                return BinaryCacheStore::getFile(path, std::move(callback));
            checkEnabled();
            auto owner = shared_from_this();
            const auto & repository = config->repositoryURL;
            NativeTransportSettings transport;
            auto connections = fileTransferSettings.httpConnections.get();
            auto submit = realisation ? strata::submit_realisation : strata::submit_narinfo;
            // Nothing may throw after moving the callback. Keep a second owner
            // until submission returns, even if Rust completes immediately.
            static_assert(std::is_nothrow_move_constructible_v<decltype(callback)>);
            auto read = std::make_unique<MetadataRead>(owner, std::move(callback));
            submit(
                *readSession, bridgeBytes(repository), transport.value, bridgeBytes(path), connections,
                std::move(read));
            // Cover an interrupt between checkInterrupt() and subscription.
            if (getInterrupted())
                strata::interrupt(*readSession);
        } catch (...) {
            callback.rethrow();
        }
    }

    StorePaths topoSortPaths(const StorePathSet & paths) override
    {
        if (MetadataRead::delivering)
            return Store::topoSortPaths(paths);

        // As in both native HTTP stores, an unavailable requested path
        // fails the query. Only references within the input set participate.
        std::unordered_map<StorePath, ref<const ValidPathInfo>> pathInfos;
        StorePathSet queried;
        computeClosure<StorePath>(
            paths,
            queried,
            [store = static_cast<Store *>(this), &pathInfos](const StorePath & path) -> asio::awaitable<StorePathSet> {
                auto info = co_await callbackToAwaitable<ref<const ValidPathInfo>>(
                    [store, path](Callback<ref<const ValidPathInfo>> callback) {
                        store->queryPathInfo(path, std::move(callback));
                    });
                pathInfos.emplace(path, info);
                // Every requested path is already a root.
                co_return StorePathSet{};
            });

        auto result = topoSort(paths, [&](const StorePath & path) -> const StorePathSet & {
            return pathInfos.at(path)->references;
        });
        if (auto cycle = std::get_if<Cycle<StorePath>>(&result))
            throw Error(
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

        checkEnabled();
        // Both copyNAR and restorePath parse exactly one NAR. Hold at most
        // the final eight bytes of the parser's last nonempty read.
        // Neither EOF on the destination nor a fresh NarSize lookup is a fence.
        std::string pending;
        LambdaSink defer([&](std::string_view data) {
            if (!data.empty()) {
                if (!pending.empty())
                    sink(pending);
                constexpr size_t tail = 8;
                if (data.size() > tail) {
                    sink(data.substr(0, data.size() - tail));
                    data.remove_prefix(data.size() - tail);
                }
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
        strata::Status status;
        auto check = [&](strata::Status & result) {
            checkInterrupt();
            if (result.code == 1)
                throw SubstituteGone("OCI cache has no '%s'", info->url);
            if (result.code != 0)
                throw Error("Strata OCI transfer failed: %s", result.message.empty() ? "unknown transport error" : result.message.c_str());
        };
        auto stream = strata::nar_open(*readSession,
            bridgeBytes(config->repositoryURL),
            transport.value, recovery, bridgeBytes(info->url), info->fileSize, status);
        check(status);
        std::vector<unsigned char> buffer(64 * 1024);
        while (true) {
            size_t count = 0;
            status = strata::nar_read(*stream, {buffer.data(), buffer.size()}, count);
            check(status);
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
        checkEnabled();
        Transfer transfer{sink};
        NativeTransportSettings transport;
        NativeInterrupt probe;
        auto result = strata::cache_get(*readSession, probe,
            bridgeBytes(config->repositoryURL),
            transport.value, bridgeBytes(path), transfer);
        if (transfer.error)
            std::rethrow_exception(transfer.error);
        checkInterrupt();
        if (result.code == 1)
            throw NoSuchBinaryCacheFile("OCI cache has no '%s'", path);
        transfer.check(result.code, result.message.empty() ? nullptr : result.message.c_str());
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

void strata_plugin::registerStore()
{
    static nix::RegisterStoreImplementation<OCIStoreConfig> store;
}
