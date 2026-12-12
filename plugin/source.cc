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
            nativeSession(globalRecovery(), false), strata_cache_read_session_free);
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

} // namespace

void strata_plugin::registerSourceScheme()
{
    nix::fetchers::registerInputScheme(std::make_unique<OCIInputScheme>());
}
