#pragma once

#include <compare>
#include <cstdint>
#include <functional>

namespace luauvex {

template <typename Tag>
struct Handle {
    uint32_t id = UINT32_MAX;

    [[nodiscard]] constexpr bool valid() const noexcept { return id != UINT32_MAX; }
    [[nodiscard]] constexpr explicit operator bool() const noexcept { return valid(); }
    constexpr auto operator<=>(const Handle&) const noexcept = default;
};

using SymbolId = Handle<struct SymbolTag>;
using NodeId   = Handle<struct NodeTag>;
using VReg     = Handle<struct VRegTag>;
using BlockId  = Handle<struct BlockTag>;
using ConstId  = Handle<struct ConstTag>;
using FuncId   = Handle<struct FuncTag>;
using UpvalId  = Handle<struct UpvalTag>;
using VarId    = Handle<struct VarTag>;

}

namespace std {
template <typename Tag>
struct hash<luauvex::Handle<Tag>> {
    size_t operator()(luauvex::Handle<Tag> h) const noexcept {
        return std::hash<uint32_t>{}(h.id);
    }
};
}
