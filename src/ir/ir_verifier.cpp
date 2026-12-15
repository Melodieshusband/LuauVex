#include "luauvex/ir/ir_verifier.hpp"

#include <string>

namespace luauvex {

namespace {
bool is_terminator(IrOp op) noexcept {
    switch (op) {
    case IrOp::Jump:
    case IrOp::Branch:
    case IrOp::Return:
    case IrOp::TailCall:
    case IrOp::ForNumPrep:
    case IrOp::ForNumStep:
    case IrOp::ForGenPrep:
    case IrOp::ForGenLoop:
        return true;
    default:
        return false;
    }
}
}

bool IrVerifier::verify(const IrModule& module, DiagnosticEngine& diag) {
    bool ok = true;
    for (const auto& fn : module.functions) {
        if (fn.blocks.empty()) {
            diag.error({}, "IR verify: function " + fn.debug_name + " has no basic blocks");
            ok = false;
            continue;
        }
        for (const auto& bb : fn.blocks) {
            if (bb.instrs.empty()) {
                diag.error({}, "IR verify: empty basic block in " + fn.debug_name);
                ok = false;
                continue;
            }
            for (size_t i = 0; i + 1 < bb.instrs.size(); ++i) {
                if (is_terminator(bb.instrs[i].op)) {
                    diag.error({}, "IR verify: terminator in middle of block in " + fn.debug_name);
                    ok = false;
                }
            }
            const auto& last = bb.instrs.back();
            if (!is_terminator(last.op)) {
                diag.error({}, "IR verify: block missing terminator in " + fn.debug_name);
                ok = false;
            }
            auto check_bb = [&](BlockId target) {
                if (target.id >= fn.blocks.size()) {
                    diag.error({}, "IR verify: invalid branch target in " + fn.debug_name);
                    ok = false;
                }
            };
            if (last.op == IrOp::Jump) check_bb(last.target1);
            else if (last.op == IrOp::Branch || last.op == IrOp::ForNumPrep ||
                     last.op == IrOp::ForNumStep || last.op == IrOp::ForGenPrep ||
                     last.op == IrOp::ForGenLoop) {
                check_bb(last.target1);
                check_bb(last.target2);
            }
        }
    }
    return ok;
}

}
