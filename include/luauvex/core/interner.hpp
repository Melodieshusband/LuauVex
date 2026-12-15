#pragma once

#include "luauvex/core/arena.hpp"
#include "luauvex/core/handle.hpp"

#include <string_view>
#include <unordered_map>
#include <vector>

namespace luauvex {

class StringInterner {
public:
    explicit StringInterner(BumpArena& arena);

    [[nodiscard]] SymbolId intern(std::string_view text);
    [[nodiscard]] std::string_view get(SymbolId id) const;
    [[nodiscard]] size_t count() const noexcept { return strings_.size(); }

private:
    BumpArena& arena_;
    std::vector<std::string_view> strings_;
    std::unordered_map<std::string_view, SymbolId> map_;
};

}
