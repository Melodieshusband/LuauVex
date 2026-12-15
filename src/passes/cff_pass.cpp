#include "luauvex/passes/pass.hpp"

#include <unordered_map>

namespace luauvex {

namespace {
class CffPass final : public IrPass {
public:
    std::string_view name() const noexcept override { return "CffPass"; }

    void run(IrModule& module, PassContext& ctx) override {
        for (auto& fn : module.functions) {
            if (fn.directive == VexDirective::Skip || fn.is_native) continue;
            if (fn.blocks.size() < 3) continue;
            bool has_for_term = false;
            for (const auto& bb : fn.blocks) {
                if (bb.instrs.empty()) continue;
                IrOp op = bb.instrs.back().op;
                if (op == IrOp::ForNumPrep || op == IrOp::ForNumStep ||
                    op == IrOp::ForGenPrep || op == IrOp::ForGenLoop) {
                    has_for_term = true;
                    break;
                }
            }
            if (has_for_term) continue;

            flatten_function(fn, module, ctx);
        }
    }

private:
    void flatten_function(IrFunction& fn, IrModule& module, PassContext& ctx) {
        size_t n = fn.blocks.size();
        std::vector<uint32_t> state_ids(n);
        for (size_t i = 0; i < n; ++i) {
            state_ids[i] = ctx.rng.range_u32(10000, 0x7FFFFFFF);
        }

        VReg state_reg = fn.alloc_reg();
        VReg cmp_reg = fn.alloc_reg();
        VReg const_reg = fn.alloc_reg();

        std::vector<BasicBlock> old_blocks = std::move(fn.blocks);
        fn.blocks.clear();

        BlockId entry_bb = fn.create_block();
        BlockId dispatch_bb = fn.create_block();
        fn.entry_block = entry_bb;

        {
            IrInstr init{IrOp::LoadK, state_reg};
            init.const_id = module.add_number(static_cast<double>(state_ids[0]));
            IrInstr jmp{IrOp::Jump};
            jmp.target1 = dispatch_bb;
            fn.blocks[entry_bb.id].instrs.push_back(std::move(init));
            fn.blocks[entry_bb.id].instrs.push_back(std::move(jmp));
        }

        std::vector<BlockId> new_case_bbs(n);
        for (size_t i = 0; i < n; ++i) {
            BlockId case_id = fn.create_block();
            new_case_bbs[i] = case_id;
            fn.blocks[case_id.id].instrs = std::move(old_blocks[i].instrs);
            if (fn.blocks[case_id.id].instrs.empty()) continue;

            IrInstr term = fn.blocks[case_id.id].instrs.back();
            if (term.op == IrOp::Jump) {
                fn.blocks[case_id.id].instrs.pop_back();
                IrInstr set_s{IrOp::LoadK, state_reg};
                set_s.const_id = module.add_number(static_cast<double>(state_ids[term.target1.id]));
                IrInstr j{IrOp::Jump};
                j.target1 = dispatch_bb;
                fn.blocks[case_id.id].instrs.push_back(std::move(set_s));
                fn.blocks[case_id.id].instrs.push_back(std::move(j));
            } else if (term.op == IrOp::Branch) {
                fn.blocks[case_id.id].instrs.pop_back();
                BlockId t_bb = fn.create_block();
                BlockId f_bb = fn.create_block();
                IrInstr br{IrOp::Branch, {}, term.src1};
                br.target1 = t_bb;
                br.target2 = f_bb;
                fn.blocks[case_id.id].instrs.push_back(std::move(br));

                IrInstr st_t{IrOp::LoadK, state_reg};
                st_t.const_id = module.add_number(static_cast<double>(state_ids[term.target1.id]));
                IrInstr jt{IrOp::Jump};
                jt.target1 = dispatch_bb;
                fn.blocks[t_bb.id].instrs.push_back(std::move(st_t));
                fn.blocks[t_bb.id].instrs.push_back(std::move(jt));

                IrInstr st_f{IrOp::LoadK, state_reg};
                st_f.const_id = module.add_number(static_cast<double>(state_ids[term.target2.id]));
                IrInstr jf{IrOp::Jump};
                jf.target1 = dispatch_bb;
                fn.blocks[f_bb.id].instrs.push_back(std::move(st_f));
                fn.blocks[f_bb.id].instrs.push_back(std::move(jf));
            }
        }

        BlockId cur_disp = dispatch_bb;
        for (size_t i = 0; i < n; ++i) {
            if (i + 1 == n) {
                IrInstr j{IrOp::Jump};
                j.target1 = new_case_bbs[i];
                fn.blocks[cur_disp.id].instrs.push_back(std::move(j));
            } else {
                BlockId next_disp = fn.create_block();
                IrInstr lk{IrOp::LoadK, const_reg};
                lk.const_id = module.add_number(static_cast<double>(state_ids[i]));
                IrInstr eq{IrOp::BinOp, cmp_reg, state_reg, const_reg};
                eq.bin_op = BinaryOp::Eq;
                IrInstr br{IrOp::Branch, {}, cmp_reg};
                br.target1 = new_case_bbs[i];
                br.target2 = next_disp;
                fn.blocks[cur_disp.id].instrs.push_back(std::move(lk));
                fn.blocks[cur_disp.id].instrs.push_back(std::move(eq));
                fn.blocks[cur_disp.id].instrs.push_back(std::move(br));
                cur_disp = next_disp;
            }
        }
    }
};
}

std::unique_ptr<IrPass> make_cff_pass() {
    return std::make_unique<CffPass>();
}

}
