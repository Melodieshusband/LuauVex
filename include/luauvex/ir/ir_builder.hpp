#pragma once

#include "luauvex/core/diagnostics.hpp"
#include "luauvex/core/interner.hpp"
#include "luauvex/dialect/dialect.hpp"
#include "luauvex/frontend/ast.hpp"
#include "luauvex/ir/cfg_ir.hpp"
#include "luauvex/sema/sema.hpp"

#include <unordered_map>
#include <vector>

namespace luauvex {

class IrBuilder {
public:
    IrBuilder(const DialectFeatures& features,
              StringInterner& interner,
              const SemaResult& sema,
              DiagnosticEngine& diag);

    [[nodiscard]] IrModule build(const AstChunk& chunk);

private:
    struct LoopTargets {
        BlockId break_bb{};
        BlockId continue_bb{};
    };

    void build_function(FuncId fid,
                        const std::vector<ParamDecl>& params,
                        bool has_vararg,
                        const Stmt* body,
                        bool is_native,
                        VexDirective dir,
                        const std::vector<VarId>& param_vars);

    void emit_block(const Stmt* block);
    void emit_stmt(const Stmt* stmt);
    void emit_compound_assign(const Stmt* stmt);
    VReg emit_expr(const Expr* expr, VReg suggested_dst = VReg{});
    bool emit_expr_open_ret(const Expr* expr, VReg dst_base);
    void emit_store_var(const Expr* lvalue, VReg val_reg);
    void emit_store_resolved(const IdentResolution& res, VReg val_reg);

    void emit(IrInstr instr);
    bool cur_terminated() const noexcept;
    void switch_block(BlockId bb);
    void link_blocks(BlockId from, BlockId to);

    const DialectFeatures& features_;
    StringInterner& interner_;
    const SemaResult& sema_;
    DiagnosticEngine& diag_;

    IrModule module_;
    IrFunction* cur_fn_ = nullptr;
    BlockId cur_bb_{};
    std::unordered_map<VarId, VReg> var_regs_;
    std::vector<LoopTargets> loop_stack_;
    std::unordered_map<SymbolId, BlockId> label_blocks_;
    std::vector<std::pair<BlockId, SymbolId>> pending_gotos_;
};

}
