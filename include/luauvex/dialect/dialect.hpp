#pragma once

#include <cstdint>
#include <optional>
#include <string_view>

namespace luauvex {

enum class TargetDialect : uint8_t {
    Luau,
    Lua51,
    Lua52,
    Lua53,
    Lua54,
    LuaJIT,
};

struct DialectFeatures {
    TargetDialect dialect = TargetDialect::Luau;

    bool has_type_annotations   = true;
    bool has_compound_assign    = true;
    bool has_string_interp      = true;
    bool has_continue_soft_kw   = true;
    bool has_generalized_iter   = true;
    bool has_if_expression      = true;
    bool has_attributes         = true;
    bool has_binary_literals    = true;
    bool has_number_underscores = true;
    bool has_goto               = false;
    bool has_bitwise_ops        = false;
    bool has_floor_div          = true;
    bool has_int64_subtype      = false;
    bool has_close_const_attrs  = false;
    bool has_bit32_lib          = true;
    bool has_bit_lib            = false;
    bool has_buffer_lib         = true;
    bool has_hex_string_escapes = true;
    bool use_debug_info_luau    = true;
    bool allow_fenv_emulation   = false;
    uint16_t max_locals_per_func = 180;

    [[nodiscard]] static DialectFeatures for_dialect(TargetDialect d) noexcept;
    [[nodiscard]] static std::optional<TargetDialect> parse_name(std::string_view name) noexcept;
    [[nodiscard]] static std::string_view to_string(TargetDialect d) noexcept;
};

}
