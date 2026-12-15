#include "luauvex/vm/vm_compiler.hpp"

#include <algorithm>

namespace luauvex {

namespace {
VOpcode binop_to_vop(BinaryOp op) noexcept {
    switch (op) {
    case BinaryOp::Add:    return VOpcode::Add;
    case BinaryOp::Sub:    return VOpcode::Sub;
    case BinaryOp::Mul:    return VOpcode::Mul;
    case BinaryOp::Div:    return VOpcode::Div;
    case BinaryOp::IDiv:   return VOpcode::IDiv;
    case BinaryOp::Mod:    return VOpcode::Mod;
    case BinaryOp::Pow:    return VOpcode::Pow;
    case BinaryOp::Concat: return VOpcode::Concat;
    case BinaryOp::Band:   return VOpcode::Band;
    case BinaryOp::Bor:    return VOpcode::Bor;
    case BinaryOp::Bxor:   return VOpcode::Bxor;
    case BinaryOp::Shl:    return VOpcode::Shl;
    case BinaryOp::Shr:    return VOpcode::Shr;
    case BinaryOp::Eq:     return VOpcode::Eq;
    case BinaryOp::Ne:     return VOpcode::Ne;
    case BinaryOp::Lt:     return VOpcode::Lt;
    case BinaryOp::Le:     return VOpcode::Le;
    case BinaryOp::Gt:     return VOpcode::Gt;
    case BinaryOp::Ge:     return VOpcode::Ge;
    case BinaryOp::And:
    case BinaryOp::Or:
        return VOpcode::Move;
    }
    return VOpcode::Add;
}

VOpcode unop_to_vop(UnaryOp op) noexcept {
    switch (op) {
    case UnaryOp::Neg:  return VOpcode::Unm;
    case UnaryOp::Not:  return VOpcode::Not;
    case UnaryOp::Len:  return VOpcode::Len;
    case UnaryOp::Bnot: return VOpcode::Bnot;
    }
    return VOpcode::Unm;
}

uint32_t rotl32(uint32_t v, int shift) noexcept {
    return (v << shift) | (v >> (32 - shift));
}
}

VmCompiler::VmCompiler(const StringInterner& interner, const VIsaSpec& isa)
    : interner_(interner), isa_(isa) {}

uint32_t VmCompiler::map_const(ConstId cid, const IrModule& module, VProgram& prog, CryptoRng& rng) {
    if (cid.id < const_remap_.size() && const_remap_[cid.id] != UINT32_MAX) {
        return const_remap_[cid.id];
    }
    const IrConst& ic = module.constants[cid.id];
    VConst vc;
    switch (ic.kind) {
    case IrConst::Kind::Nil:    vc.kind = VConst::Kind::Nil; break;
    case IrConst::Kind::Bool:   vc.kind = VConst::Kind::Bool; vc.bool_val = ic.bool_val; break;
    case IrConst::Kind::Number: vc.kind = VConst::Kind::Number; vc.num_val = ic.num_val; break;
    case IrConst::Kind::Int64:  vc.kind = VConst::Kind::Int64; vc.int_val = ic.int_val; break;
    case IrConst::Kind::String: {
        vc.kind = VConst::Kind::EncryptedString;
        vc.str_salt = static_cast<uint8_t>(rng.next_u32() & 0xFFu);
        vc.enc_bytes.resize(ic.str_val.size());
        for (size_t i = 0; i < ic.str_val.size(); ++i) {
            uint8_t key = isa_.str_key[i & 15u] ^ static_cast<uint8_t>((vc.str_salt + i * isa_.str_step) & 0xFFu);
            vc.enc_bytes[i] = static_cast<uint8_t>(ic.str_val[i]) ^ key;
        }
        break;
    }
    }
    uint32_t new_id = static_cast<uint32_t>(prog.constants.size());
    prog.constants.push_back(std::move(vc));
    if (cid.id >= const_remap_.size()) {
        const_remap_.resize(cid.id + 1, UINT32_MAX);
    }
    const_remap_[cid.id] = new_id;
    return new_id;
}

uint32_t VmCompiler::intern_global_name(SymbolId sym, VProgram& prog, CryptoRng& rng) {
    std::string_view name = interner_.get(sym);
    VConst vc;
    vc.kind = VConst::Kind::EncryptedString;
    vc.str_salt = static_cast<uint8_t>(rng.next_u32() & 0xFFu);
    vc.enc_bytes.resize(name.size());
    for (size_t i = 0; i < name.size(); ++i) {
        uint8_t key = isa_.str_key[i & 15u] ^ static_cast<uint8_t>((vc.str_salt + i * isa_.str_step) & 0xFFu);
        vc.enc_bytes[i] = static_cast<uint8_t>(name[i]) ^ key;
    }
    uint32_t id = static_cast<uint32_t>(prog.constants.size());
    prog.constants.push_back(std::move(vc));
    return id;
}

VProgram VmCompiler::compile(const IrModule& module, CryptoRng& rng) {
    VProgram prog;
    prog.isa = isa_;
    prog.main_proto = module.main_func.id;
    const_remap_.assign(module.constants.size(), UINT32_MAX);

    for (const auto& fn : module.functions) {
        prog.protos.push_back(compile_function(fn, module, prog, rng));
    }
    return prog;
}

VProto VmCompiler::compile_function(const IrFunction& fn,
                                    const IrModule& module,
                                    VProgram& prog,
                                    CryptoRng& rng) {
    VProto vp;
    vp.id = fn.id.id;
    vp.num_params = fn.num_params;
    vp.max_regs = fn.next_vreg;
    vp.has_vararg = fn.has_vararg;
    vp.upvalues = fn.upvalues;

    struct JumpPatch {
        uint32_t instr_idx;
        BlockId target;
        uint32_t upper8;
    };

    std::vector<uint32_t> block_pc(fn.blocks.size(), 0);
    std::vector<JumpPatch> patches;

    auto emit_inst = [&](VOpcode op, uint32_t a, uint32_t w1) -> uint32_t {
        uint32_t pc = static_cast<uint32_t>(vp.code.size() / 2);
        uint32_t w0 = static_cast<uint32_t>(isa_.pick_phys_op(op, rng)) | ((a & 0xFFFFFFu) << 8);
        vp.code.push_back(w0);
        vp.code.push_back(w1);
        return pc;
    };

    std::vector<uint32_t> order;
    order.reserve(fn.blocks.size());
    order.push_back(fn.entry_block.id);
    for (uint32_t i = 0; i < fn.blocks.size(); ++i) {
        if (i != fn.entry_block.id) order.push_back(i);
    }

    for (uint32_t bid : order) {
        block_pc[bid] = static_cast<uint32_t>(vp.code.size() / 2);
        const BasicBlock& bb = fn.blocks[bid];

        for (const auto& ins : bb.instrs) {
            switch (ins.op) {
            case IrOp::Nop:
                break;
            case IrOp::LoadK:
                emit_inst(VOpcode::LoadK, ins.dst.id, map_const(ins.const_id, module, prog, rng));
                break;
            case IrOp::LoadNil:
                emit_inst(VOpcode::LoadNil, ins.dst.id, static_cast<uint32_t>(ins.imm1));
                break;
            case IrOp::LoadBool:
                emit_inst(VOpcode::LoadBool, ins.dst.id, static_cast<uint32_t>(ins.imm1 ? 1 : 0));
                break;
            case IrOp::Move:
                emit_inst(VOpcode::Move, ins.dst.id, ins.src1.id);
                break;
            case IrOp::NewTable:
                emit_inst(VOpcode::NewTable, ins.dst.id, 0);
                break;
            case IrOp::BinOp:
                emit_inst(binop_to_vop(ins.bin_op), ins.dst.id,
                          (ins.src1.id & 0xFFFFu) | ((ins.src2.id & 0xFFFFu) << 16));
                break;
            case IrOp::UnOp:
                emit_inst(unop_to_vop(ins.un_op), ins.dst.id, ins.src1.id);
                break;
            case IrOp::GetGlobal:
                emit_inst(VOpcode::GetGlobal, ins.dst.id, intern_global_name(ins.sym, prog, rng));
                break;
            case IrOp::SetGlobal:
                emit_inst(VOpcode::SetGlobal, ins.src1.id, intern_global_name(ins.sym, prog, rng));
                break;
            case IrOp::BoxAlloc:
                emit_inst(VOpcode::BoxAlloc, ins.dst.id, ins.src1.id);
                break;
            case IrOp::BoxGet:
                emit_inst(VOpcode::BoxGet, ins.dst.id, ins.src1.id);
                break;
            case IrOp::BoxSet:
                emit_inst(VOpcode::BoxSet, ins.dst.id, ins.src1.id);
                break;
            case IrOp::GetUpval:
                emit_inst(VOpcode::GetUpval, ins.dst.id, static_cast<uint32_t>(ins.imm1));
                break;
            case IrOp::SetUpval:
                emit_inst(VOpcode::SetUpval, ins.src1.id, static_cast<uint32_t>(ins.imm1));
                break;
            case IrOp::GetTable:
                emit_inst(VOpcode::GetTable, ins.dst.id,
                          (ins.src1.id & 0xFFFFu) | ((ins.src2.id & 0xFFFFu) << 16));
                break;
            case IrOp::SetTable:
                emit_inst(VOpcode::SetTable, ins.dst.id,
                          (ins.src1.id & 0xFFFFu) | ((ins.src2.id & 0xFFFFu) << 16));
                break;
            case IrOp::SetList: {
                uint32_t cnt_enc = static_cast<uint32_t>(ins.imm1 + 1);
                emit_inst(VOpcode::SetList, ins.dst.id,
                          (ins.src1.id & 0xFFFFu) | ((cnt_enc & 0xFFFFu) << 16));
                break;
            }
            case IrOp::Self:
                emit_inst(VOpcode::Self, ins.dst.id,
                          (ins.src1.id & 0xFFFFu) |
                              ((map_const(ins.const_id, module, prog, rng) & 0xFFFFu) << 16));
                break;
            case IrOp::Call: {
                uint32_t ac = static_cast<uint32_t>(ins.imm1 + 1);
                uint32_t rc = static_cast<uint32_t>(ins.imm2 + 1);
                emit_inst(VOpcode::Call, ins.dst.id, (ac & 0xFFFFu) | ((rc & 0xFFFFu) << 16));
                break;
            }
            case IrOp::TailCall: {
                uint32_t ac = static_cast<uint32_t>(ins.imm1 + 1);
                emit_inst(VOpcode::TailCall, ins.dst.id, ac & 0xFFFFu);
                break;
            }
            case IrOp::Vararg: {
                uint32_t rc = static_cast<uint32_t>(ins.imm1 + 1);
                emit_inst(VOpcode::Vararg, ins.dst.id, rc & 0xFFFFu);
                break;
            }
            case IrOp::Closure:
                emit_inst(VOpcode::Closure, ins.dst.id, ins.func_id.id);
                break;
            case IrOp::Jump: {
                uint32_t pc = emit_inst(VOpcode::Jmp, 0, 0);
                patches.push_back(JumpPatch{pc, ins.target1, 0});
                break;
            }
            case IrOp::Branch: {
                uint32_t pc1 = emit_inst(VOpcode::JmpIf, ins.src1.id, 0);
                patches.push_back(JumpPatch{pc1, ins.target1, 0});
                uint32_t pc2 = emit_inst(VOpcode::Jmp, 0, 0);
                patches.push_back(JumpPatch{pc2, ins.target2, 0});
                break;
            }
            case IrOp::Return: {
                uint32_t rc = static_cast<uint32_t>(ins.imm1 + 1);
                emit_inst(VOpcode::Return, ins.src1.id, rc & 0xFFFFu);
                break;
            }
            case IrOp::ForNumPrep: {
                uint32_t pc1 = emit_inst(VOpcode::ForNumPrep, ins.dst.id, 0);
                patches.push_back(JumpPatch{pc1, ins.target1, 0});
                uint32_t pc2 = emit_inst(VOpcode::Jmp, 0, 0);
                patches.push_back(JumpPatch{pc2, ins.target2, 0});
                break;
            }
            case IrOp::ForNumStep: {
                uint32_t pc1 = emit_inst(VOpcode::ForNumStep, ins.dst.id, 0);
                patches.push_back(JumpPatch{pc1, ins.target1, 0});
                uint32_t pc2 = emit_inst(VOpcode::Jmp, 0, 0);
                patches.push_back(JumpPatch{pc2, ins.target2, 0});
                break;
            }
            case IrOp::ForGenPrep: {
                uint32_t pc1 = emit_inst(VOpcode::ForGenPrep, ins.dst.id, 0);
                patches.push_back(JumpPatch{pc1, ins.target1, 0});
                uint32_t pc2 = emit_inst(VOpcode::Jmp, 0, 0);
                patches.push_back(JumpPatch{pc2, ins.target2, 0});
                break;
            }
            case IrOp::ForGenLoop: {
                uint32_t pc1 = emit_inst(VOpcode::ForGenLoop, ins.dst.id, 0);
                patches.push_back(JumpPatch{pc1, ins.target1, static_cast<uint32_t>(ins.imm1 & 0xFF)});
                uint32_t pc2 = emit_inst(VOpcode::Jmp, 0, 0);
                patches.push_back(JumpPatch{pc2, ins.target2, 0});
                break;
            }
            }
        }
    }

    for (const auto& p : patches) {
        uint32_t target_pc_1based = block_pc[p.target.id] + 1;
        vp.code[p.instr_idx * 2 + 1] = (target_pc_1based & 0xFFFFFFu) | ((p.upper8 & 0xFFu) << 24);
    }

    uint32_t num_insts = static_cast<uint32_t>(vp.code.size() / 2);
    for (uint32_t pc = 0; pc < num_insts; ++pc) {
        uint32_t k = isa_.init_key ^ (((pc + 1) * isa_.key_mult + isa_.key_add) & 0xFFFFFFFFu);
        vp.code[pc * 2 + 0] ^= k;
        vp.code[pc * 2 + 1] ^= rotl32(k, isa_.rot_shift);
    }

    return vp;
}

}
