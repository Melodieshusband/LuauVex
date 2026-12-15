#include "luauvex/passes/pass.hpp"

#include <cmath>

namespace luauvex {

namespace {
class ConstantObfPass final : public IrPass {
public:
    std::string_view name() const noexcept override { return "ConstantObfPass"; }

    void run(IrModule& module, PassContext& ctx) override {
        for (auto& fn : module.functions) {
            if (fn.directive == VexDirective::Skip) continue;

            for (auto& bb : fn.blocks) {
                std::vector<IrInstr> out;
                out.reserve(bb.instrs.size());

                for (const auto& ins : bb.instrs) {
                    if (ins.op == IrOp::LoadK && ins.const_id.valid() &&
                        ctx.rng.chance(ctx.profile == ProtectionProfile::Lite ? 0.35 : 0.75)) {
                        const IrConst& c = module.constants[ins.const_id.id];
                        if (c.kind == IrConst::Kind::Number &&
                            std::isfinite(c.num_val) &&
                            std::floor(c.num_val) == c.num_val &&
                            std::abs(c.num_val) <= 1000000.0) {
                            double offset = static_cast<double>(ctx.rng.range_u32(17, 65535));
                            double a = c.num_val + offset;
                            VReg r1 = fn.alloc_reg();
                            VReg r2 = fn.alloc_reg();
                            IrInstr l1{IrOp::LoadK, r1};
                            l1.const_id = module.add_number(a);
                            IrInstr l2{IrOp::LoadK, r2};
                            l2.const_id = module.add_number(offset);
                            IrInstr sub{IrOp::BinOp, ins.dst, r1, r2};
                            sub.bin_op = BinaryOp::Sub;
                            out.push_back(std::move(l1));
                            out.push_back(std::move(l2));
                            out.push_back(std::move(sub));
                            continue;
                        }
                    }
                    out.push_back(ins);
                }
                bb.instrs = std::move(out);
            }
        }
    }
};
}

std::unique_ptr<IrPass> make_constant_obf_pass() {
    return std::make_unique<ConstantObfPass>();
}

}
