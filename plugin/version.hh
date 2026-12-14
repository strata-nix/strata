#pragma once
#include <string_view>

namespace strata_plugin {
inline constexpr std::string_view supportedDeterminate = "3.24.5";

constexpr bool supportsDeterminate(std::string_view version)
{
    return version == supportedDeterminate;
}
}
