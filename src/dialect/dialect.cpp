#include "luauvex/dialect/dialect.hpp"

#include <algorithm>
#include <cctype>
#include <string>

namespace luauvex {

DialectFeatures DialectFeatures::for_dialect(TargetDialect d) noexcept {
    DialectFeatures f;
    f.dialect = d;

    switch (d) {
    case TargetDialect::Luau:
        break;

    case TargetDialect::Lua51:
        f.has_type_annotations   = false;
        f.has_compound_assign    = false;
        f.has_string_interp      = false;
        f.has_continue_soft_kw   = false;
        f.has_generalized_iter   = false;
        f.has_if_expression      = false;
        f.has_attributes         = false;
        f.has_binary_literals    = false;
        f.has_number_underscores = false;
        f.has_goto               = false;
        f.has_bitwise_ops        = false;
        f.has_floor_div          = false;
        f.has_int64_subtype      = false;
        f.has_close_const_attrs  = false;
        f.has_bit32_lib          = false;
        f.has_bit_lib            = false;
        f.has_buffer_lib         = false;
        f.has_hex_string_escapes = false;
        f.use_debug_info_luau    = false;
        f.allow_fenv_emulation   = true;
        break;

    case TargetDialect::Lua52:
        f.has_type_annotations   = false;
        f.has_compound_assign    = false;
        f.has_string_interp      = false;
        f.has_continue_soft_kw   = false;
        f.has_generalized_iter   = false;
        f.has_if_expression      = false;
        f.has_attributes         = false;
        f.has_binary_literals    = false;
        f.has_number_underscores = false;
        f.has_goto               = true;
        f.has_bitwise_ops        = false;
        f.has_floor_div          = false;
        f.has_int64_subtype      = false;
        f.has_close_const_attrs  = false;
        f.has_bit32_lib          = true;
        f.has_bit_lib            = false;
        f.has_buffer_lib         = false;
        f.has_hex_string_escapes = true;
        f.use_debug_info_luau    = false;
        f.allow_fenv_emulation   = false;
        break;

    case TargetDialect::Lua53:
    case TargetDialect::Lua54:
        f.has_type_annotations   = false;
        f.has_compound_assign    = false;
        f.has_string_interp      = false;
        f.has_continue_soft_kw   = false;
        f.has_generalized_iter   = false;
        f.has_if_expression      = false;
        f.has_attributes         = false;
        f.has_binary_literals    = false;
        f.has_number_underscores = false;
        f.has_goto               = true;
        f.has_bitwise_ops        = true;
        f.has_floor_div          = true;
        f.has_int64_subtype      = true;
        f.has_close_const_attrs  = (d == TargetDialect::Lua54);
        f.has_bit32_lib          = false;
        f.has_bit_lib            = false;
        f.has_buffer_lib         = false;
        f.has_hex_string_escapes = true;
        f.use_debug_info_luau    = false;
        f.allow_fenv_emulation   = false;
        break;

    case TargetDialect::LuaJIT:
        f.has_type_annotations   = false;
        f.has_compound_assign    = false;
        f.has_string_interp      = false;
        f.has_continue_soft_kw   = false;
        f.has_generalized_iter   = false;
        f.has_if_expression      = false;
        f.has_attributes         = false;
        f.has_binary_literals    = true;
        f.has_number_underscores = false;
        f.has_goto               = true;
        f.has_bitwise_ops        = false;
        f.has_floor_div          = false;
        f.has_int64_subtype      = false;
        f.has_close_const_attrs  = false;
        f.has_bit32_lib          = false;
        f.has_bit_lib            = true;
        f.has_buffer_lib         = false;
        f.has_hex_string_escapes = true;
        f.use_debug_info_luau    = false;
        f.allow_fenv_emulation   = true;
        break;
    }

    return f;
}

std::optional<TargetDialect> DialectFeatures::parse_name(std::string_view name) noexcept {
    std::string lower(name);
    std::transform(lower.begin(), lower.end(), lower.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (lower == "luau" || lower == "roblox") return TargetDialect::Luau;
    if (lower == "lua51" || lower == "lua5.1" || lower == "5.1") return TargetDialect::Lua51;
    if (lower == "lua52" || lower == "lua5.2" || lower == "5.2") return TargetDialect::Lua52;
    if (lower == "lua53" || lower == "lua5.3" || lower == "5.3") return TargetDialect::Lua53;
    if (lower == "lua54" || lower == "lua5.4" || lower == "5.4") return TargetDialect::Lua54;
    if (lower == "luajit" || lower == "jit") return TargetDialect::LuaJIT;
    return std::nullopt;
}

std::string_view DialectFeatures::to_string(TargetDialect d) noexcept {
    switch (d) {
    case TargetDialect::Luau:   return "luau";
    case TargetDialect::Lua51:  return "lua51";
    case TargetDialect::Lua52:  return "lua52";
    case TargetDialect::Lua53:  return "lua53";
    case TargetDialect::Lua54:  return "lua54";
    case TargetDialect::LuaJIT: return "luajit";
    }
    return "luau";
}

}
