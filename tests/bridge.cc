// Standalone generated-ABI smoke test. Does not need a Nix SDK or registry.
#include "strata/src/bridge.rs.h"
#include "../plugin/version.hh"

static_assert(strata_plugin::supportsDeterminate("3.24.5"));
static_assert(!strata_plugin::supportsDeterminate("3.24.4"));

#include <cassert>
#include <cstdio>
#include <memory>
#include <string>
#include <string_view>
#include <thread>

namespace {
rust::Slice<const uint8_t> bytes(std::string_view s)
{
    return {reinterpret_cast<const uint8_t *>(s.data()), s.size()};
}

struct Probe final : strata::Interrupt {
    bool interrupted() const noexcept override { return true; }
};

struct Unread final : strata::Input {
    int32_t read(rust::Slice<uint8_t>, size_t &) noexcept override
    {
        assert(false && "rejected destination consumed input");
        return -1;
    }
};

struct Receipt {
    std::thread::id thread;
    unsigned calls = 0;
    unsigned drops = 0;
};

struct Done final : strata::Completion {
    Receipt & receipt;
    explicit Done(Receipt & receipt) : receipt(receipt) {}
    ~Done() override { ++receipt.drops; }

    void complete(int32_t status, rust::Slice<const uint8_t> data, rust::Slice<const uint8_t> error) noexcept override
    {
        assert(status == -1 && data.empty() && !error.empty());
        receipt.thread = std::this_thread::get_id();
        ++receipt.calls;
    }
};
} // namespace

int main()
{
    Receipt rejected, invalidRepository, queued;
    {
        auto session = strata::native_session({}, false, 0, {});
        strata::Settings settings{};
        Probe probe;
        auto source = strata::resolve_source(*session, probe, bytes("oci://example.invalid/source:tag"), settings);
        assert(source.status.code == -1 && source.digest.empty());
        assert(std::string(source.status.message).find("interrupted") != std::string::npos);

        int32_t fd = -1;
        rust::String mismatch;
        auto status = strata::fetch_source(*session, probe, std::move(source.source), {}, mismatch, fd);
        assert(status.code == -1 && fd == -1);
        assert(std::string(status.message).find("missing resolved source") != std::string::npos);

        Unread input;
        auto key = std::string("nar/") + std::string(52, '0') + ".nar.zst";
        auto destination = bytes("oci://example.invalid/cache");
        assert(strata::admit_destination(*session, destination).code == 0);
        auto invalid = settings;
        invalid.netrc_file = bytes("/ordinary/invalid-\xff");
        for (auto name : {key, std::string(32, '0') + ".narinfo"}) {
            auto rejected = strata::cache_put(*session, probe, destination, invalid, bytes(name), input, 0, false);
            assert(rejected.code == -1 && std::string(rejected.message).find("utf-8") != std::string::npos);
        }
        auto file = std::tmpfile();
        assert(file);
        auto lookup = strata::cache_has(*session, probe, destination, invalid, bytes(key));
        auto upload = strata::cache_put_nar(*session, probe, destination, invalid, bytes(key), fileno(file));
        for (auto result : {&lookup, &upload})
            assert(result->code == -1 && std::string(result->message).find("utf-8") != std::string::npos);
        auto empty = strata::native_session({}, false, 0, {});
        auto missing = strata::admit_destination(*empty, bytes("https://example.invalid"));
        assert(missing.code == -1 && std::string(missing.message).find("repository") != std::string::npos);
        for (auto suffix : {std::string(":latest"), std::string("@sha256:") + std::string(64, 'a')}) {
            auto repo = "oci://example.invalid/cache" + suffix;
            auto store = strata::native_session({}, false, 0, {});
            auto admission = strata::admit_destination(*store, bytes(repo));
            auto callback = strata::cache_put(*session, probe, bytes(repo), settings, bytes(key), input, 0, false);
            auto spool = strata::cache_put_nar(*session, probe, bytes(repo), settings, bytes(key), fileno(file));
            for (auto result : {&admission, &callback, &spool})
                assert(result->code == -1 && std::string(result->message).find("without a tag or digest") != std::string::npos);
        }
        std::fclose(file);

        strata::submit_narinfo(*session, {}, settings, bytes("not-a-narinfo"), 1, std::make_unique<Done>(rejected));
        assert(rejected.calls == 1 && rejected.drops == 1 && rejected.thread == std::this_thread::get_id());

        auto trace = bytes("build-trace-v2/00000000000000000000000000000000-test.drv/out.doi");
        strata::submit_realisation(*session, {}, settings, trace, 1, std::make_unique<Done>(invalidRepository));
        assert(invalidRepository.calls == 1 && invalidRepository.drops == 1
            && invalidRepository.thread == std::this_thread::get_id());

        // A directory as the netrc file fails on the driver before network I/O.
        settings.netrc_file = bytes(".");
        strata::submit_realisation(*session, bytes("oci://example.invalid/cache"), settings, trace, 1,
            std::make_unique<Done>(queued));
    }
    assert(queued.calls == 1 && queued.drops == 1 && queued.thread != std::this_thread::get_id());
}
