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
#include "nix/util/config-global.hh"
#include "nix/util/file-system.hh"
#include "nix/util/source-accessor.hh"

#include <nlohmann/json.hpp>

#include <exception>
#include <map>
#include <memory>
#include <regex>
#include <vector>
#include <unistd.h>

#ifndef STRATA_NIX_VERSION
#error Build Strata against an exact Nix package and define STRATA_NIX_VERSION
#endif

namespace {
using namespace nix;
using namespace nix::fetchers;

using RustString = std::unique_ptr<char, decltype(&strata_free)>;

struct StrataSettings : Config {
    Setting<std::string> sourceMirrors{
        this, "{}", "strata-source-mirrors",
        "JSON map from OCI source prefixes to ordered mirror prefixes for digest-pinned inputs."};
};

StrataSettings & strataSettings()
{
    static StrataSettings settings;
    return settings;
}

// Keep the backing strings alive for the complete synchronous Rust call.
struct NativeTransportSettings {
    std::string netrc = fileTransferSettings.netrcFile.get().string();
    std::string ca = fileTransferSettings.caFile.get()
        ? fileTransferSettings.caFile.get()->string() : "";
    strata_transport_settings value{
        netrc.c_str(), ca.c_str(), fileTransferSettings.connectTimeout.get(),
        fileTransferSettings.stalledDownloadTimeout.get()};
};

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

void validateMirrorPrefix(const std::string & prefix)
{
    if (prefix.empty() || prefix.find_first_of("@%?#\\") != std::string::npos)
        throw Error("strata-source-mirrors requires registry or registry/repository prefixes");
    auto url = validateURL("oci://" + prefix);
    if (url.renderAuthorityAndPath() != prefix)
        throw Error("strata-source-mirrors requires canonical registry prefixes");
    // OCI Distribution repository name grammar. A registry-only prefix is also valid.
    static const std::regex repository(R"(/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*)");
    auto path = url.renderPath();
    if (!path.empty() && !std::regex_match(path, repository))
        throw Error("strata-source-mirrors requires untagged OCI repository prefixes");
}

std::vector<std::string> sourceMirrorCandidates(const ParsedURL & origin, const std::string & transport)
{
    const auto & setting = strataSettings().sourceMirrors.get();
    if (origin.scheme != "oci" || setting == "{}" || !pinned(transport))
        return {};

    auto reference = std::string_view(transport).substr(std::string_view("https://").size());
    auto digest = reference.rfind('@');
    auto repository = reference.substr(0, digest);
    if (repository.find(':', repository.rfind('/')) != std::string_view::npos)
        return {}; // A tag selector is outside the mirror policy.

    using MirrorRules = std::map<std::string, std::vector<std::string>, std::less<>>;
    MirrorRules rules;
    try {
        rules = nlohmann::json::parse(setting).get<MirrorRules>();
    } catch (const nlohmann::json::exception &) {
        throw Error("strata-source-mirrors must be a JSON object mapping prefixes to arrays of prefixes");
    }
    for (const auto & [prefix, mirrors] : rules) {
        validateMirrorPrefix(prefix);
        for (const auto & mirror : mirrors)
            validateMirrorPrefix(mirror);
    }

    for (auto prefix = repository; ; prefix = prefix.substr(0, prefix.rfind('/'))) {
        if (auto rule = rules.find(prefix); rule != rules.end()) {
            std::vector<std::string> candidates;
            for (const auto & mirror : rule->second)
                candidates.push_back("https://" + mirror + std::string(reference.substr(prefix.size())));
            return candidates;
        }
        if (!prefix.contains('/'))
            return {};
    }
}

std::pair<AutoCloseFD, RustString> fetchSource(const ParsedURL & origin)
{
    auto transportOrigin = transportURL(origin);
    NativeTransportSettings transport;
    auto attempt = [&](const std::string & candidate) -> std::pair<AutoCloseFD, RustString> {
        int fdRaw = -1;
        char * digestRaw = nullptr;
        char * errorRaw = nullptr;
        auto result = strata_source_get_fd(
            candidate.c_str(), &transport.value, &fdRaw, &digestRaw, &errorRaw);
        AutoCloseFD fd(fdRaw);
        RustString digest(digestRaw, strata_free), error(errorRaw, strata_free);
        if (result != 0)
            throw Error("Strata OCI transfer failed: %s", error ? error.get() : "object unavailable");
        if (!digest)
            throw Error("OCI source transport did not return a manifest digest");
        if (!fd)
            throw Error("OCI source transport did not return a file descriptor");
        return {std::move(fd), std::move(digest)};
    };
    for (const auto & candidate : sourceMirrorCandidates(origin, transportOrigin)) {
        try {
            return attempt(candidate);
        } catch (const Error & error) {
            debug("Strata OCI source mirror '%s' failed: %s", candidate, error.what());
        }
    }
    return attempt(transportOrigin);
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
        auto url = validateURL(reference);
        auto [fd, digest] = fetchSource(url);
        if (pinned(reference)) {
            if (reference.substr(reference.rfind('@') + 1) != digest.get())
                throw Error("OCI transport returned a different manifest digest from the pinned source");
        } else {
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
        }
        if (!pinned(reference))
            throw Error("OCI transport returned an invalid manifest SHA-256");
        input.attrs["url"] = reference;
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
        if (config->compression != CompressionAlgo::zstd)
            throw Error("Strata OCI package publishing requires compression=zstd; use native nix copy to transcode input caches");
        // Rust validates the native key and binds it to the OCI artifact.
        // BinaryCacheStore owns the optional metadata formats and their writers.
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
    if (storeDir != "/nix/store")
        throw Error("Strata OCI cache requires logical store directory /nix/store (got '%s')", storeDir);
    if (compression != CompressionAlgo::zstd && compression != CompressionAlgo::none && compression != CompressionAlgo::xz)
        throw Error("Strata OCI cache supports compression=zstd, none or xz; publishing requires zstd");
    auto store = make_ref<OCIStore>(ref{std::const_pointer_cast<OCIStoreConfig>(shared_from_this())});
    store->init();
    return store;
}
} // namespace

extern "C" void nix_plugin_entry()
{
    if (nix::nixVersion != STRATA_NIX_VERSION)
        throw nix::Error("Strata plugin requires Nix %s, running %s", STRATA_NIX_VERSION, nix::nixVersion);
    static nix::GlobalConfig::Register config(&strataSettings());
    nix::fetchers::registerInputScheme(std::make_unique<OCIInputScheme>());
    static nix::RegisterStoreImplementation<OCIStoreConfig> store;
}
