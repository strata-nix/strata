#pragma once

#include "rust/cxx.h"
#include <cstddef>
#include <cstdint>

namespace strata {

// Borrowed only by synchronous calls. Implementations catch Nix exceptions
// and rethrow on the native side after the Rust call returns.
struct Interrupt {
    virtual ~Interrupt() = default;
    virtual bool interrupted() const noexcept = 0;
};

struct Output {
    virtual ~Output() = default;
    virtual std::int32_t write(rust::Slice<const std::uint8_t>) noexcept = 0;
};

struct Input {
    virtual ~Input() = default;
    virtual std::int32_t read(rust::Slice<std::uint8_t>, std::size_t & count) noexcept = 0;
};

// Ownership moves into submit. May be completed and destroyed inline or
// on the delivery thread. Neither view may be retained after complete.
struct Completion {
    virtual ~Completion() = default;
    virtual void complete(std::int32_t status, rust::Slice<const std::uint8_t> data,
        rust::Slice<const std::uint8_t> error) noexcept = 0;
};

} // namespace strata
