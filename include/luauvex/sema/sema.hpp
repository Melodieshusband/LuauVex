#pragma once

#include "luauvex/core/diagnostics.hpp"
#include "luauvex/core/handle.hpp"
#include "luauvex/frontend/ast.hpp"

#include <unordered_map>
#include <vector>

namespace luauvex {

struct VarInfo {
    VarId id{};
    SymbolId name{};
    FuncId owner_func{};
    bool is_captured = false;
    bool is_mutated = false;
    bool needs_box = false;
    bool is_const = false;
};

struct UpvalBinding {
    VarId outer_var{};
    bool is_from_parent_upval = false;
    uint32_t parent_index = 0;
};

struct FuncSema {
    FuncId id{};
    FuncId parent{};
    std::vector<VarId> locals;
    std::vector<UpvalBinding> upvalues;
};

struct IdentResolution {
    enum class Kind : uint8_t { Global, Local, Upvalue };
    Kind kind = Kind::Global;
    VarId var{};
    uint32_t upval_index = 0;
    SymbolId global_name{};
};

class SemaResult {
public:
    std::vector<VarInfo> vars;
    std::vector<FuncSema> funcs;
    std::unordered_map<const Expr*, IdentResolution> expr_resolutions;
    std::unordered_map<const Expr*, FuncId> func_expr_ids;
    std::unordered_map<const Stmt*, FuncId> func_stmt_ids;
    std::unordered_map<const Stmt*, std::vector<VarId>> stmt_vars;
    std::unordered_map<const FunctionBody*, std::vector<VarId>> param_vars;
};

class SemanticAnalyzer {
public:
    explicit SemanticAnalyzer(DiagnosticEngine& diag);

    [[nodiscard]] SemaResult analyze(const AstChunk& chunk);

private:
    struct ScopeFrame {
        std::vector<std::pair<SymbolId, VarId>> bindings;
    };

    struct ActiveFunc {
        FuncId id{};
        std::vector<ScopeFrame> scopes;
    };

    VarId declare_local(SymbolId name, bool is_const);
    IdentResolution resolve_name(SymbolId name, size_t func_stack_idx);
    void mark_mutated(const IdentResolution& res);

    void visit_block(const Stmt* block);
    void visit_stmt(const Stmt* stmt);
    void visit_expr(const Expr* expr);
    void visit_lvalue(const Expr* expr);
    FuncId visit_function(const FunctionBody& fb);

    DiagnosticEngine& diag_;
    SemaResult result_;
    std::vector<ActiveFunc> func_stack_;
};

}
