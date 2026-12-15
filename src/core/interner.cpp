#include "luauvex/core/interner.hpp"

#include <cassert>

namespace luauvex {

StringInterner::StringInterner(BumpArena& arena) : arena_(arena) {}

SymbolId StringInterner::intern(std::string_view text) {
    auto it = map_.find(text);
    if (it != map_.end()) {
        return it->second;
    }
    std::string_view copied = arena_.copy_string(text);
    SymbolId id{static_cast<uint32_t>(strings_.size())};
    strings_.push_back(copied);
    map_.emplace(copied, id);
    return id;
}

std::string_view StringInterner::get(SymbolId id) const {
    assert(id.valid() && id.id < strings_.size());
    return strings_[id.id];
}

}
