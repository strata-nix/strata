#include "internal.hh"

namespace {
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
        validateURL(base);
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
        return sourceFingerprint(input, reference, hash->to_string(HashFormat::SRI, true));
    }

    static std::string sourceFingerprint(
        const Input & input, const std::string & reference, const std::string & narHash)
    {
        auto fingerprint = "source-v4:" + reference + ":" + narHash;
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
        auto originalReference = getStrAttr(original.attrs, "url");
        bool restoreURL = false;
        auto cacheKey = [](const std::string & ref) {
            return Cache::Key{"strata-oci-source-v2", {{"url", ref}}};
        };
        // lookupStorePath and addToStoreFromDump both root their results.
        const auto expected = original.getNarHash();
        auto finish = [&](const StorePath & path, const std::string & reference, bool cached) {
            auto accessor = store.requireStoreObjectAccessor(path);
            auto hash = store.queryPathInfo(path)->narHash;
            auto narHash = hash.to_string(HashFormat::SRI, true);
            input.attrs["narHash"] = narHash;
            if (expected && *expected != hash)
                Input::checkLocks(original, input);
            // Both hosts cache the accessor's fingerprint on the returned input.
            // Only upstream prefixes scheme fingerprints in Input::getFingerprint.
            auto fingerprint = sourceFingerprint(input, reference, narHash);
#ifndef STRATA_DETERMINATE
            fingerprint.insert(0, "oci:");
#endif
            accessor->fingerprint = std::move(fingerprint);
            auto key = makeSourcePathToHashCacheKey(
                *accessor->fingerprint, ContentAddressMethod::Raw::NixArchive, CanonPath::root);
            auto cache = settings.getCache();
            auto mapping = cached ? cache->lookup(key) : std::nullopt;
            const std::string * mappedHash = nullptr;
            if (mapping)
                if (auto i = mapping->find("hash"); i != mapping->end())
                    mappedHash = std::get_if<std::string>(&i->second);
            if (!mappedHash || *mappedHash != narHash)
                cache->upsert(key, {{"hash", narHash}});
            if (!cached)
                cache->upsert(cacheKey(reference), store, input.attrs, path);
            // A final input must preserve every shared lock attribute.
            // Keep the digest fingerprint computed above for the accessor.
            if (restoreURL)
                input.attrs["url"] = std::move(originalReference);
            return std::make_pair(std::move(accessor), std::move(input));
        };
        if (pinned(originalReference))
            if (auto cached = settings.getCache()->lookupStorePath(cacheKey(originalReference), store))
                return finish(cached->storePath, originalReference, true);

        // Take ownership of the transport's fully verified, private NAR spool.
        // Native Nix owns decoding, content addressing and the store object lifetime.
        // OCI always returns a native materialized store object accessor, including
        // when the evaluator lazily handles other source trees.
        NativeTransportSettings transport;
        NativeInterrupt probe;
        // Nix may invoke a copied callback after unregistration. Keep only
        // the Rust session alive in that copy, never a borrowed descriptor.
        auto session = std::make_shared<rust::Box<strata::CacheReadSession>>(nativeSession(globalRecovery(), false));
        auto cancel = createInterruptCallback([session] { strata::interrupt(**session); });
        checkInterrupt();
        auto url = validateURL(originalReference);
        auto result = strata::resolve_source(**session, probe,
            bridgeBytes(transportURL(url)), transport.value);
        checkInterrupt();
        if (result.status.code != 0)
            throw Error("Strata OCI transfer failed: %s", result.status.message.empty() ? "object unavailable" : result.status.message.c_str());
        if (result.digest.empty())
            throw Error("OCI source transport did not return a manifest digest");
        auto path = url.renderPath();
        auto at = path.rfind('@');
        auto colon = path.rfind(':');
        auto slash = path.rfind('/');
        if (at != std::string::npos)
            path.erase(at);
        else if (colon != std::string::npos && colon > slash)
            path.erase(colon);
        path += '@';
        path.append(result.digest.data(), result.digest.size());
        url.path = pathToUrlPath(std::filesystem::path(path));
        const auto reference = url.to_string();
        if (!pinned(reference))
            throw Error("OCI transport returned an invalid manifest SHA-256");
        // Resolve tags afresh, then reuse the immutable native object. On
        // a miss the same verified manifest drives the body transfer.
        if (reference != originalReference) {
            restoreURL = original.isFinal();
            input.attrs["url"] = reference;
            if (auto cached = settings.getCache()->lookupStorePath(cacheKey(reference), store))
                return finish(cached->storePath, reference, true);
        }
        int32_t rawFd = -1;
        rust::Slice<const uint8_t> lock;
        if (expected)
            lock = {expected->hash, expected->hashSize};
        rust::String mismatch;
        auto status = strata::fetch_source(**session, probe, std::move(result.source), lock, mismatch, rawFd);
        AutoCloseFD fd(rawFd);
        checkInterrupt();
        if (!mismatch.empty()) {
            input.attrs["narHash"] = std::string(mismatch);
            Input::checkLocks(original, input);
        }
        if (status.code != 0)
            throw Error("Strata OCI transfer failed: %s", status.message.empty() ? "object unavailable" : status.message.c_str());
        if (!fd)
            throw Error("OCI source transport did not return a file descriptor");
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
        return finish(storePath, reference, false);
    }
};

} // namespace

void strata_plugin::registerSourceScheme()
{
    nix::fetchers::registerInputScheme(std::make_unique<OCIInputScheme>());
}
