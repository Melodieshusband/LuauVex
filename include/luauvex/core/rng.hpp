#pragma once

#include <array>
#include <cstdint>
#include <vector>

namespace luauvex {

class CryptoRng {
public:
    explicit CryptoRng(uint64_t seed = 0x4C75617556657831ULL);

    [[nodiscard]] uint64_t next_u64() noexcept;
    [[nodiscard]] uint32_t next_u32() noexcept;
    [[nodiscard]] uint32_t range_u32(uint32_t min_inclusive, uint32_t max_inclusive) noexcept;
    [[nodiscard]] uint64_t range_u64(uint64_t min_inclusive, uint64_t max_inclusive) noexcept;
    [[nodiscard]] bool chance(double probability) noexcept;

    template <typename T>
    void shuffle(std::vector<T>& items) noexcept {
        for (size_t i = items.size(); i > 1; --i) {
            uint32_t j = range_u32(0, static_cast<uint32_t>(i - 1));
            std::swap(items[i - 1], items[j]);
        }
    }

private:
    std::array<uint64_t, 4> state_{};
};

}
