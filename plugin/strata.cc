#include "strata.h"
#include "nix/fetchers/cache.hh"
#include "nix/fetchers/fetch-settings.hh"
#include "nix/fetchers/fetch-to-store.hh"
#include "nix/fetchers/fetchers.hh"
#include "nix/store/binary-cache-store.hh"
#include "nix/store/filetransfer.hh"
#include "nix/store/globals.hh"
#include "nix/store/nar-info-disk-cache.hh"
#include "nix/store/sqlite.hh"
#include "nix/store/store-registration.hh"
#include "nix/util/file-system.hh"
#include "nix/util/source-accessor.hh"

#ifdef STRATA_LAZY_NAR
#include "nix/store/local-fs-store.hh"
#include "nix/util/nar-accessor.hh"
#endif

#include <algorithm>
#include <cerrno>
#include <exception>
#include <fcntl.h>
#include <limits>
#include <memory>
#include <sys/stat.h>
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

#ifdef STRATA_LAZY_NAR
struct VerifiedNarReader {
    std::shared_ptr<AutoCloseFD> fd;
    GetNarBytes nativeRead;
    uint64_t fileSize;
    std::vector<char> window = std::vector<char>(1024 * 1024);
    uint64_t windowOffset = 0;
    size_t windowSize = 0;
    bool verifying = true;

    VerifiedNarReader(std::shared_ptr<AutoCloseFD> fd, uint64_t fileSize)
        : fd(std::move(fd)), nativeRead(seekableGetNarBytes(this->fd->get())), fileSize(fileSize)
    {
    }

    void read(uint64_t offset, uint64_t length, Sink & sink)
    {
        if (!verifying)
            return nativeRead(offset, length, sink);
        if (offset > fileSize || length > fileSize - offset)
            throw Error("OCI source NAR read exceeds backing file");
        while (length) {
            if (offset < windowOffset || offset - windowOffset >= windowSize) {
                if (offset >= static_cast<uint64_t>(std::numeric_limits<off_t>::max()))
                    throw Error("OCI source NAR offset is too large");
                auto count = std::min<uint64_t>(window.size(), fileSize - offset);
                ssize_t actual;
                do {
                    actual = pread(fd->get(), window.data(), count, static_cast<off_t>(offset));
                } while (actual < 0 && errno == EINTR);
                if (actual < 0)
                    throw SysError("reading OCI source NAR verification window");
                if (actual == 0)
                    throw Error("OCI source NAR ended during verification");
                windowOffset = offset;
                windowSize = static_cast<size_t>(actual);
            }
            auto position = static_cast<size_t>(offset - windowOffset);
            auto count = std::min<uint64_t>(length, windowSize - position);
            sink(std::string_view(window.data() + position, count));
            offset += count;
            length -= count;
        }
    }

    void finishVerification()
    {
        // Returned accessors use the native positional reader without mutable
        // read-ahead state, including when evaluation reads files concurrently.
        verifying = false;
        std::vector<char>().swap(window);
    }
};
#endif

// C++ exceptions must never cross the Rust callback boundary.
struct Transfer {
    Sink & sink;
    std::exception_ptr error;

    static int write(void * context, const unsigned char * bytes, size_t length) noexcept
    {
        auto & transfer = *static_cast<Transfer *>(context);
        try {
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
        auto fingerprint = "source-v3:" + reference + ":" + hash->to_string(HashFormat::SRI, true);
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
            return Cache::Key{"strata-oci-source-v1", {{"url", ref}}};
        };
        auto finishAccessor = [&](ref<SourceAccessor> accessor, const Hash & hash) {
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
        auto finish = [&](const StorePath & path) {
            store.addTempRoot(path);
            return finishAccessor(store.requireStoreObjectAccessor(path), store.queryPathInfo(path)->narHash);
        };
        if (pinned(reference))
            if (auto cached = settings.getCache()->lookupStorePath(cacheKey(reference), store))
                return finish(cached->storePath);

#ifdef STRATA_LAZY_NAR
        // A native flat store object retains the verified NAR for GC-aware,
        // offline reuse. Other stores keep the ordinary eager source path.
        auto localStore = dynamic_cast<LocalFSStore *>(&store);
        auto narCacheKey = [](const std::string & ref) {
            return Cache::Key{"strata-oci-source-nar-v1", {{"url", ref}}};
        };
        auto finishNar = [&](const StorePath & path) {
            store.addTempRoot(path);
            auto info = store.queryPathInfo(path);
            if (!info->ca || info->ca->method != ContentAddressMethod::Raw::Flat
                || info->ca->hash.algo != HashAlgorithm::SHA256)
                throw Error("OCI source backing object is not a native SHA-256 flat object");
            auto physical = store.requireStoreObjectAccessor(path)->getPhysicalPath(CanonPath::root);
            if (!physical)
                throw Error("OCI source backing object has no local physical path");
            auto narFd = std::make_shared<AutoCloseFD>(open(physical->c_str(), O_RDONLY | O_CLOEXEC));
            if (!*narFd)
                throw SysError("opening OCI source backing NAR");
            struct stat status;
            if (fstat(narFd->get(), &status) == -1)
                throw SysError("stating OCI source backing NAR");
            if (!S_ISREG(status.st_mode) || status.st_size < 0)
                throw Error("OCI source backing NAR is not a regular file");
            FdSource narSource(narFd->get());
            auto listing = parseNarListing(narSource);
            try {
                char trailing;
                narSource(&trailing, 1);
                throw Error("OCI source contains trailing bytes after its NAR");
            } catch (EndOfFile &) {
            }
            // Read ahead across neighboring files during full canonical
            // hashing, while retaining this exact descriptor for later reads.
            auto reader = std::make_shared<VerifiedNarReader>(narFd, status.st_size);
            auto accessor = makeLazyNarAccessor(
                std::move(listing), [reader](uint64_t offset, uint64_t length, Sink & sink) {
                    reader->read(offset, length, sink);
                });
            // Verify native tree identity, including the effective case-hack
            // interpretation, before admitting a source-path hash cache entry.
            // The backing object's narHash describes a wrapper regular file;
            // its flat content address is the hash of the original NAR bytes.
            auto hash = accessor->hashPath(CanonPath::root);
            reader->finishVerification();
            if (hash != info->ca->hash)
                throw Error("OCI source NAR bytes do not match their native tree serialization");
            auto output = finishAccessor(accessor, hash);
            // lookupStorePath checks validity before reusing this path. Once
            // Nix materializes the tree it can survive collection of its backing NAR.
            settings.getCache()->upsert(
                cacheKey(reference), store, output.second.attrs, output.second.computeStorePath(store));
            return output;
        };
        if (localStore && pinned(reference))
            if (auto cached = settings.getCache()->lookupStorePath(narCacheKey(reference), store))
                return finishNar(cached->storePath);
#endif

        // Spool the verified transport to disk, keeping whole NARs out of memory.
        // Native Nix owns decoding, content addressing and the store object lifetime.
        AutoDelete temporary(createTempDir("", "strata-source", 0700));
        AutoCloseFD fd(open((temporary.path() / "source.nar").c_str(), O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
        if (!fd)
            throw SysError("creating OCI source spool");
        FdSink sink(fd.get());
        Transfer transfer{sink, {}};
        char * digestRaw = nullptr;
        char * errorRaw = nullptr;
        NativeTransportSettings transport;
        auto result = strata_source_get(
            transportURL(validateURL(reference)).c_str(), &transport.value,
            Transfer::write, &transfer, &digestRaw, &errorRaw);
        RustString digest(digestRaw, strata_free), error(errorRaw, strata_free);
        transfer.check(result, error.get());
        if (!digest)
            throw Error("OCI source transport did not return a manifest digest");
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
        sink.flush();
        if (lseek(fd.get(), 0, SEEK_SET) == -1)
            throw SysError("rewinding OCI source spool");
        FdSource source(fd.get());
#ifdef STRATA_LAZY_NAR
        if (localStore) {
            auto narPath = store.addToStoreFromDump(
                source, "strata-source-nar", FileSerialisationMethod::Flat, ContentAddressMethod::Raw::Flat);
            auto output = finishNar(narPath);
            settings.getCache()->upsert(narCacheKey(reference), store, output.second.attrs, narPath);
            return output;
        }
#endif
        auto storePath = store.addToStoreFromDump(source, "source");
        auto output = finish(storePath);
        settings.getCache()->upsert(cacheKey(reference), store, output.second.attrs, storePath);
        return output;
    }
};

struct OCIStoreConfig final : std::enable_shared_from_this<OCIStoreConfig>, virtual StoreConfig, BinaryCacheStoreConfig {
    std::string scheme = "oci";
    std::string authority;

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
#ifdef __linux__
    std::unique_ptr<strata_cache_read_session, decltype(&strata_cache_read_session_free)>
        readSession{strata_cache_read_session_new(), strata_cache_read_session_free};
#endif
    explicit OCIStore(ref<OCIStoreConfig> config) : Store{*config}, BinaryCacheStore{*config}, config(config)
    {
        diskCache = NarInfoDiskCache::get(settings.getNarInfoDiskCacheSettings(), {.useWAL = settings.useSQLiteWAL});
    }

    void init() override
    {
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
    void upsertFile(const std::string & path, RestartableSource & source, const std::string &, uint64_t sizeHint) override
    {
        bool nar = path.starts_with("nar/")
                   && (path.ends_with(".nar") || path.ends_with(".nar.zst") || path.ends_with(".nar.xz"));
        if (!path.ends_with(".narinfo") && !nar)
            throw Error("Strata OCI cache does not support writing '%s'", path);
        Upload upload{source, {}};
        char * errorRaw = nullptr;
        NativeTransportSettings transport;
        auto result = strata_cache_put(
            transportURL(validateURL(config->scheme + "://" + config->authority)).c_str(),
            &transport.value, path.c_str(),
            Upload::read, &upload, sizeHint, &errorRaw);
        RustString error(errorRaw, strata_free);
        if (upload.error)
            std::rethrow_exception(upload.error);
        if (result != 0)
            throw Error("Strata OCI upload failed: %s", error ? error.get() : "unknown transport error");
    }
    bool fileExists(const std::string & path) override
    {
        if (path == "nix-cache-info")
            return true;
        char * errorRaw = nullptr;
        NativeTransportSettings transport;
#ifdef __linux__
        auto result = strata_cache_read_session_has(
            readSession.get(), transportURL(validateURL(config->scheme + "://" + config->authority)).c_str(),
            &transport.value, path.c_str(), &errorRaw);
#else
        auto result = strata_cache_has(
            transportURL(validateURL(config->scheme + "://" + config->authority)).c_str(),
            &transport.value, path.c_str(), &errorRaw);
#endif
        RustString error(errorRaw, strata_free);
        if (result == 0 || result == 1)
            return result == 0;
        throw Error("Strata OCI lookup failed: %s", error ? error.get() : "unknown transport error");
    }
#ifdef STRATA_DETERMINATE
    void registerDrvOutput(const Realisation &) override
#else
    void registerDrvOutputUnchecked(const Realisation &) override
#endif
    {
        throw Error("Strata OCI cache does not support floating content-addressed realisation writes");
    }
    void addBuildLog(const StorePath &, std::string_view) override
    {
        throw Error("Strata OCI cache does not support build log writes");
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
#ifdef __linux__
        auto result = strata_cache_read_session_get(
            readSession.get(), transportURL(validateURL(config->scheme + "://" + config->authority)).c_str(),
            &transport.value, path.c_str(),
            Transfer::write, &transfer, &errorRaw);
#else
        auto result = strata_cache_get(
            transportURL(validateURL(config->scheme + "://" + config->authority)).c_str(),
            &transport.value, path.c_str(),
            Transfer::write, &transfer, &errorRaw);
#endif
        RustString error(errorRaw, strata_free);
        if (transfer.error)
            std::rethrow_exception(transfer.error);
        if (result == 1)
            throw NoSuchBinaryCacheFile("OCI cache has no '%s'", path);
        transfer.check(result, error.get());
    }
};

ref<Store> OCIStoreConfig::openStore() const
{
    if (compression != CompressionAlgo::zstd && compression != CompressionAlgo::none && compression != CompressionAlgo::xz)
        throw Error("Strata OCI cache supports compression=zstd, none or xz");
    if (writeNARListing || writeDebugInfo)
        throw Error("Strata OCI cache does not support NAR listings or debug indexes");
    auto store = make_ref<OCIStore>(ref{std::const_pointer_cast<OCIStoreConfig>(shared_from_this())});
    store->init();
    return store;
}
} // namespace

extern "C" void nix_plugin_entry()
{
    if (nix::nixVersion != STRATA_NIX_VERSION)
        throw nix::Error("Strata plugin requires Nix %s, running %s", STRATA_NIX_VERSION, nix::nixVersion);
    nix::fetchers::registerInputScheme(std::make_unique<OCIInputScheme>());
    static nix::RegisterStoreImplementation<OCIStoreConfig> store;
}
