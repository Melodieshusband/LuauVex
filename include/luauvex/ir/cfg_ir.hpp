#pragma once

#include "luauvex/core/handle.hpp"
#include "luauvex/frontend/ast.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace luauvex {

inline constexpr int32_t kVariadic = -1;

struct IrConst {
    enum class Kind : uint8_t { Nil, Bool, Number, Int64, String };
    Kind kind = Kind::Nil;
    bool bool_val = false;
    double num_val = 0.0;
    int64_t int_val = 0;
    std::string str_val;
};

enum class IrOp : uint8_t {
    Nop = 0,
    LoadK,
    LoadNil,
    LoadBool,
    Move,
    NewTable,
    BinOp,
    UnOp,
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
    Jump,
    Branch,
    Return,
    ForNumPrep,
    ForNumStep,
    ForGenPrep,
    ForGenLoop,
};

struct IrInstr {
    IrOp op = IrOp::Nop;
    VReg dst{};
    VReg src1{};
    VReg src2{};
    int32_t imm1 = 0;
    int32_t imm2 = 0;
    ConstId const_id{};
    SymbolId sym{};
    FuncId func_id{};
    BinaryOp bin_op = BinaryOp::Add;
    UnaryOp un_op = UnaryOp::Neg;
    BlockId target1{};
    BlockId target2{};
    std::vector<VReg> extra_regs;
};

struct BasicBlock {
    BlockId id{};
    std::vector<IrInstr> instrs;
    std::vector<BlockId> preds;
    std::vector<BlockId> succs;
};

struct IrUpvalDesc {
    bool is_local_reg = true;
    uint32_t index = 0;
    bool is_boxed = false;
};

struct IrFunction {
    FuncId id{};
    std::string debug_name;
    uint32_t num_params = 0;
    bool has_vararg = false;
    bool is_native = false;
    VexDirective directive = VexDirective::None;
    uint32_t next_vreg = 0;
    std::vector<IrUpvalDesc> upvalues;
    std::vector<BasicBlock> blocks;
    BlockId entry_block{0};

    VReg alloc_reg() { return VReg{next_vreg++}; }
    BlockId create_block() {
        BlockId bid{static_cast<uint32_t>(blocks.size())};
        blocks.push_back(BasicBlock{bid, {}, {}, {}});
        return bid;
    }
};

struct IrModule {
    std::vector<IrConst> constants;
    std::vector<IrFunction> functions;
    FuncId main_func{0};
    bool has_native_flag = false;

    ConstId add_nil();
    ConstId add_bool(bool v);
    ConstId add_number(double v);
    ConstId add_int64(int64_t v);
    ConstId add_string(std::string_view s);
};

}
