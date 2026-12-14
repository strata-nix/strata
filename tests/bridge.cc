// Standalone generated-ABI smoke test. Does not need a Nix SDK or registry.
#include "strata/src/bridge.rs.h"
#include "../plugin/version.hh"

static_assert(strata_plugin::supportsDeterminate("3.24.5"));
static_assert(!strata_plugin::supportsDeterminate("3.24.4"));

#include <cassert>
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
    Receipt rejected, queued;
    {
        auto session = strata::native_session({}, false, 0, {});
        strata::Settings settings{};
        Probe probe;
        auto source = strata::resolve_source(*session, probe, bytes("oci://example.invalid/source:tag"), settings);
        assert(source.status.code == -1 && source.digest.empty());
        assert(std::string(source.status.message).find("interrupted") != std::string::npos);

        int32_t fd = -1;
        auto status = strata::fetch_source(*session, probe, std::move(source.source), fd);
        assert(status.code == -1 && fd == -1);
        assert(std::string(status.message).find("missing resolved source") != std::string::npos);

        strata::submit_narinfo(*session, {}, settings, bytes("not-a-narinfo"), 1, std::make_unique<Done>(rejected));
        assert(rejected.calls == 1 && rejected.drops == 1 && rejected.thread == std::this_thread::get_id());

        // The key is accepted synchronously. The empty repository is rejected
        // on the driver before any network access. Session drop drains delivery.
        strata::submit_realisation(*session, {}, settings,
            bytes("build-trace-v2/00000000000000000000000000000000-test.drv/out.doi"), 1,
            std::make_unique<Done>(queued));
    }
    assert(queued.calls == 1 && queued.drops == 1 && queued.thread != std::this_thread::get_id());
}
