#pragma once

#include "luauvex/core/rng.hpp"

#include <array>
#include <cstdint>
#include <vector>

namespace luauvex {

enum class VOpcode : uint8_t {
    LoadK = 0,
    LoadNil,
    LoadBool,
    Move,
    NewTable,
    Add,
    Sub,
    Mul,
    Div,
    IDiv,
    Mod,
    Pow,
    Concat,
    Band,
    Bor,
    Bxor,
    Shl,
    Shr,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Unm,
    Not,
    Len,
    Bnot,
    GetGlobal,
    SetGlobal,
    BoxAlloc,
    BoxGet,
    BoxSet,
    GetUpval,
    SetUpval,
    GetTable,
    SetTable,
    SetList,
    Self,
    Call,
    TailCall,
    Vararg,
    Closure,
    Jmp,
    JmpIf,
    JmpIfNot,
    Return,
    ForNumPrep,
    ForNumStep,
    ForGenPrep,
    ForGenLoop,
    Count
};

struct VIsaSpec {
    static constexpr size_t kOpCount = static_cast<size_t>(VOpcode::Count);
    static constexpr size_t kPhysSpace = 96;

    std::array<std::vector<uint8_t>, kOpCount> aliases{};
    std::array<VOpcode, kPhysSpace> decode_map{};

    uint32_t init_key = 0;
    uint32_t key_mult = 0;
    uint32_t key_add  = 0;
    uint8_t  rot_shift = 13;

    uint32_t crc_mul = 65521;
    uint32_t crc_add = 131071;

    std::array<uint8_t, 16> str_key{};
    uint8_t str_step = 13;

    std::array<uint8_t, 4> proto_slots{1, 2, 3, 4};

    static VIsaSpec generate(CryptoRng& rng);

    [[nodiscard]] uint8_t pick_phys_op(VOpcode op, CryptoRng& rng) const noexcept {
        const auto& list = aliases[static_cast<size_t>(op)];
        if (list.size() == 1) return list[0];
        return list[rng.range_u32(0, static_cast<uint32_t>(list.size() - 1))];
    }
};

} // namespace luauvex
