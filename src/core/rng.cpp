#include "luauvex/core/rng.hpp"

#include <bit>

namespace luauvex {

namespace {
uint64_t splitmix64(uint64_t& x) noexcept {
    uint64_t z = (x += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}
}

CryptoRng::CryptoRng(uint64_t seed) {
    uint64_t s = seed;
    for (auto& w : state_) {
        w = splitmix64(s);
    }
    if ((state_[0] | state_[1] | state_[2] | state_[3]) == 0) {
        state_[0] = 0x123456789ABCDEF0ULL;
    }
}

uint64_t CryptoRng::next_u64() noexcept {
    const uint64_t result = std::rotl(state_[1] * 5, 7) * 9;
    const uint64_t t = state_[1] << 17;

    state_[2] ^= state_[0];
    state_[3] ^= state_[1];
    state_[1] ^= state_[2];
    state_[0] ^= state_[3];

    state_[2] ^= t;
    state_[3] = std::rotl(state_[3], 45);
    return result;
}

uint32_t CryptoRng::next_u32() noexcept {
    return static_cast<uint32_t>(next_u64() >> 32);
}

uint32_t CryptoRng::range_u32(uint32_t min_inclusive, uint32_t max_inclusive) noexcept {
    if (min_inclusive >= max_inclusive) {
        return min_inclusive;
    }
    uint32_t span = max_inclusive - min_inclusive + 1;
    if (span == 0) {
        return next_u32();
    }
    return min_inclusive + (next_u32() % span);
}

uint64_t CryptoRng::range_u64(uint64_t min_inclusive, uint64_t max_inclusive) noexcept {
    if (min_inclusive >= max_inclusive) {
        return min_inclusive;
    }
    uint64_t span = max_inclusive - min_inclusive + 1;
    if (span == 0) {
        return next_u64();
    }
    return min_inclusive + (next_u64() % span);
}

bool CryptoRng::chance(double probability) noexcept {
    if (probability <= 0.0) return false;
    if (probability >= 1.0) return true;
    double unit = static_cast<double>(next_u64() >> 11) * (1.0 / 9007199254740992.0);
    return unit < probability;
}

}
