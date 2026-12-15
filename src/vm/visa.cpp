#include "luauvex/vm/visa.hpp"

#include <numeric>

namespace luauvex {

VIsaSpec VIsaSpec::generate(CryptoRng& rng) {
    VIsaSpec spec;
    std::vector<uint8_t> phys(kPhysSpace);
    std::iota(phys.begin(), phys.end(), static_cast<uint8_t>(0));
    rng.shuffle(phys);

    size_t cursor = 0;
    for (size_t i = 0; i < kOpCount; ++i) {
        uint8_t p = phys[cursor++];
        spec.aliases[i].push_back(p);
        spec.decode_map[p] = static_cast<VOpcode>(i);
    }

    while (cursor < kPhysSpace) {
        size_t target_op = rng.range_u32(0, static_cast<uint32_t>(kOpCount - 1));
        uint8_t p = phys[cursor++];
        spec.aliases[target_op].push_back(p);
        spec.decode_map[p] = static_cast<VOpcode>(target_op);
    }

    spec.init_key  = rng.next_u32() | 1u;
    spec.key_mult  = (rng.next_u32() | 1u) & 0x00FFFFFFu;
    spec.key_add   = rng.next_u32();
    spec.rot_shift = static_cast<uint8_t>(rng.range_u32(3, 29));

    spec.crc_mul = rng.range_u32(10007, 65521) | 1u;
    spec.crc_add = rng.range_u32(1024, 999999) | 1u;

    for (auto& b : spec.str_key) {
        b = static_cast<uint8_t>(rng.next_u32() & 0xFFu);
    }
    spec.str_step = static_cast<uint8_t>((rng.range_u32(3, 125) * 2) + 1);

    std::vector<uint8_t> slots{1, 2, 3, 4};
    rng.shuffle(slots);
    for (size_t i = 0; i < 4; ++i) {
        spec.proto_slots[i] = slots[i];
    }

    return spec;
}

} // namespace luauvex
