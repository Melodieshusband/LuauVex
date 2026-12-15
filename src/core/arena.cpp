#include "luauvex/core/arena.hpp"

#include <algorithm>
#include <cstring>

namespace luauvex {

BumpArena::BumpArena(size_t page_size) : default_page_size_(page_size) {}

BumpArena::~BumpArena() = default;

void BumpArena::add_page(size_t min_size) {
    size_t sz = std::max(default_page_size_, min_size);
    Page page;
    page.data = std::make_unique<uint8_t[]>(sz);
    page.size = sz;
    page.used = 0;
    pages_.push_back(std::move(page));
}

void* BumpArena::alloc_raw(size_t size, size_t align) {
    if (size == 0) {
        size = 1;
    }
    if (align < 1) {
        align = 1;
    }

    if (pages_.empty()) {
        add_page(size + align);
    }

    Page* cur = &pages_.back();
    uintptr_t base = reinterpret_cast<uintptr_t>(cur->data.get());
    uintptr_t cur_ptr = base + cur->used;
    uintptr_t aligned = (cur_ptr + (align - 1)) & ~(static_cast<uintptr_t>(align - 1));
    size_t padding = static_cast<size_t>(aligned - cur_ptr);

    if (cur->used + padding + size > cur->size) {
        add_page(size + align);
        cur = &pages_.back();
        base = reinterpret_cast<uintptr_t>(cur->data.get());
        aligned = (base + (align - 1)) & ~(static_cast<uintptr_t>(align - 1));
        padding = static_cast<size_t>(aligned - base);
    }

    cur->used += padding + size;
    total_allocated_ += size;
    return reinterpret_cast<void*>(aligned);
}

std::string_view BumpArena::copy_string(std::string_view sv) {
    if (sv.empty()) {
        return {};
    }
    char* dst = static_cast<char*>(alloc_raw(sv.size() + 1, 1));
    std::memcpy(dst, sv.data(), sv.size());
    dst[sv.size()] = '\0';
    return {dst, sv.size()};
}

void BumpArena::reset() {
    pages_.clear();
    total_allocated_ = 0;
}

}
