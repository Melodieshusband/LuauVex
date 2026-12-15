#include "luauvex/passes/pass.hpp"

namespace luauvex {

namespace {
class OpaquePredicatesPass final : public IrPass {
public:
    std::string_view name() const noexcept override { return "OpaquePredicatesPass"; }

    void run(IrModule& module, PassContext& ctx) override {
        for (auto& fn : module.functions) {
            if (fn.directive == VexDirective::Skip || fn.is_native) continue;

            size_t orig_count = fn.blocks.size();
            for (size_t i = 0; i < orig_count; ++i) {
                if (fn.blocks[i].instrs.empty()) continue;
                const IrInstr& term = fn.blocks[i].instrs.back();
                if (term.op != IrOp::Jump || !ctx.rng.chance(0.45)) continue;

                BlockId real_target = term.target1;
                fn.blocks[i].instrs.pop_back();

                uint32_t x_val = ctx.rng.range_u32(13, 9999);
                VReg rx = fn.alloc_reg();
                VReg r1 = fn.alloc_reg();
                VReg rxp1 = fn.alloc_reg();
                VReg rprod = fn.alloc_reg();
                VReg r2 = fn.alloc_reg();
                VReg rmod = fn.alloc_reg();
                VReg rzero = fn.alloc_reg();
                VReg rcond = fn.alloc_reg();

                auto& ins = fn.blocks[i].instrs;
                IrInstr lx{IrOp::LoadK, rx}; lx.const_id = module.add_number(static_cast<double>(x_val));
                IrInstr l1{IrOp::LoadK, r1}; l1.const_id = module.add_number(1.0);
                IrInstr add{IrOp::BinOp, rxp1, rx, r1}; add.bin_op = BinaryOp::Add;
                IrInstr mul{IrOp::BinOp, rprod, rx, rxp1}; mul.bin_op = BinaryOp::Mul;
                IrInstr l2{IrOp::LoadK, r2}; l2.const_id = module.add_number(2.0);
                IrInstr mod{IrOp::BinOp, rmod, rprod, r2}; mod.bin_op = BinaryOp::Mod;
                IrInstr lz{IrOp::LoadK, rzero}; lz.const_id = module.add_number(0.0);
                IrInstr eq{IrOp::BinOp, rcond, rmod, rzero}; eq.bin_op = BinaryOp::Eq;

                ins.push_back(std::move(lx));
                ins.push_back(std::move(l1));
                ins.push_back(std::move(add));
                ins.push_back(std::move(mul));
                ins.push_back(std::move(l2));
                ins.push_back(std::move(mod));
                ins.push_back(std::move(lz));
                ins.push_back(std::move(eq));

                BlockId bogus_bb = fn.create_block();
                VReg rdead = fn.alloc_reg();
                IrInstr dk{IrOp::LoadK, rdead};
                dk.const_id = module.add_number(static_cast<double>(ctx.rng.range_u32(100, 99999)));
                IrInstr dj{IrOp::Jump};
                dj.target1 = real_target;
                fn.blocks[bogus_bb.id].instrs.push_back(std::move(dk));
                fn.blocks[bogus_bb.id].instrs.push_back(std::move(dj));
                fn.blocks[bogus_bb.id].succs.push_back(real_target);

                IrInstr br{IrOp::Branch, {}, rcond};
                br.target1 = real_target;
                br.target2 = bogus_bb;
                fn.blocks[i].instrs.push_back(std::move(br));
            }
        }
    }
};
}

std::unique_ptr<IrPass> make_opaque_predicates_pass() {
    return std::make_unique<OpaquePredicatesPass>();
}

}
