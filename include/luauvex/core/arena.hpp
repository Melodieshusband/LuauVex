#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace luauvex {

class BumpArena {
public:
    explicit BumpArena(size_t page_size = 64 * 1024);
    ~BumpArena();

    BumpArena(const BumpArena&) = delete;
    BumpArena& operator=(const BumpArena&) = delete;
    BumpArena(BumpArena&&) noexcept = default;
    BumpArena& operator=(BumpArena&&) noexcept = default;

    [[nodiscard]] void* alloc_raw(size_t size, size_t align);

    template <typename T, typename... Args>
    [[nodiscard]] T* make(Args&&... args) {
        static_assert(std::is_trivially_destructible_v<T>,
                      "Arena objects must be trivially destructible");
        void* mem = alloc_raw(sizeof(T), alignof(T));
        return new (mem) T(std::forward<Args>(args)...);
    }

    template <typename T>
    [[nodiscard]] std::span<T> alloc_array(size_t count) {
        static_assert(std::is_trivially_destructible_v<T>,
                      "Arena arrays must be trivially destructible");
        if (count == 0) {
            return {};
        }
        void* mem = alloc_raw(sizeof(T) * count, alignof(T));
        T* ptr = static_cast<T*>(mem);
        for (size_t i = 0; i < count; ++i) {
            new (ptr + i) T{};
        }
        return {ptr, count};
    }

    template <typename T>
    [[nodiscard]] std::span<T> copy_span(std::span<const T> src) {
        auto dst = alloc_array<T>(src.size());
        for (size_t i = 0; i < src.size(); ++i) {
            dst[i] = src[i];
        }
        return dst;
    }

    [[nodiscard]] std::string_view copy_string(std::string_view sv);

    void reset();
    [[nodiscard]] size_t bytes_allocated() const noexcept { return total_allocated_; }

private:
    struct Page {
        std::unique_ptr<uint8_t[]> data;
        size_t size = 0;
        size_t used = 0;
    };

    void add_page(size_t min_size);

    size_t default_page_size_;
    size_t total_allocated_ = 0;
    std::vector<Page> pages_;
};

}
