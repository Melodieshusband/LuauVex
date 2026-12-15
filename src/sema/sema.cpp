#include "luauvex/sema/sema.hpp"

namespace luauvex {

SemanticAnalyzer::SemanticAnalyzer(DiagnosticEngine& diag) : diag_(diag) {}

SemaResult SemanticAnalyzer::analyze(const AstChunk& chunk) {
    result_ = SemaResult{};
    func_stack_.clear();

    FuncId main_id{0};
    result_.funcs.push_back(FuncSema{main_id, FuncId{}, {}, {}});
    func_stack_.push_back(ActiveFunc{main_id, {ScopeFrame{}}});

    if (chunk.root) {
        visit_block(chunk.root);
    }

    func_stack_.pop_back();

    for (auto& v : result_.vars) {
        v.needs_box = v.is_captured && v.is_mutated;
    }

    return std::move(result_);
}

VarId SemanticAnalyzer::declare_local(SymbolId name, bool is_const) {
    VarId vid{static_cast<uint32_t>(result_.vars.size())};
    FuncId owner = func_stack_.back().id;
    result_.vars.push_back(VarInfo{vid, name, owner, false, false, false, is_const});
    result_.funcs[owner.id].locals.push_back(vid);
    func_stack_.back().scopes.back().bindings.emplace_back(name, vid);
    return vid;
}

IdentResolution SemanticAnalyzer::resolve_name(SymbolId name, size_t func_idx) {
    ActiveFunc& af = func_stack_[func_idx];

    for (size_t s = af.scopes.size(); s > 0; --s) {
        const auto& bindings = af.scopes[s - 1].bindings;
        for (size_t b = bindings.size(); b > 0; --b) {
            if (bindings[b - 1].first == name) {
                IdentResolution res;
                res.kind = IdentResolution::Kind::Local;
                res.var = bindings[b - 1].second;
                return res;
            }
        }
    }

    if (func_idx == 0) {
        IdentResolution res;
        res.kind = IdentResolution::Kind::Global;
        res.global_name = name;
        return res;
    }

    IdentResolution parent_res = resolve_name(name, func_idx - 1);
    if (parent_res.kind == IdentResolution::Kind::Global) {
        return parent_res;
    }

    result_.vars[parent_res.var.id].is_captured = true;

    auto& upvals = result_.funcs[af.id.id].upvalues;
    for (uint32_t i = 0; i < upvals.size(); ++i) {
        if (upvals[i].outer_var == parent_res.var) {
            IdentResolution res;
            res.kind = IdentResolution::Kind::Upvalue;
            res.var = parent_res.var;
            res.upval_index = i;
            return res;
        }
    }

    UpvalBinding uv;
    uv.outer_var = parent_res.var;
    uv.is_from_parent_upval = (parent_res.kind == IdentResolution::Kind::Upvalue);
    uv.parent_index = parent_res.upval_index;
    uint32_t new_idx = static_cast<uint32_t>(upvals.size());
    upvals.push_back(uv);

    IdentResolution res;
    res.kind = IdentResolution::Kind::Upvalue;
    res.var = parent_res.var;
    res.upval_index = new_idx;
    return res;
}

void SemanticAnalyzer::mark_mutated(const IdentResolution& res) {
    if (res.kind != IdentResolution::Kind::Global && res.var.valid()) {
        result_.vars[res.var.id].is_mutated = true;
    }
}

void SemanticAnalyzer::visit_block(const Stmt* block) {
    if (!block || block->kind != Stmt::Kind::Block) return;
    func_stack_.back().scopes.emplace_back();
    for (const Stmt* s : block->block.stmts) {
        visit_stmt(s);
    }
    func_stack_.back().scopes.pop_back();
}

void SemanticAnalyzer::visit_lvalue(const Expr* expr) {
    if (!expr) return;
    if (expr->kind == Expr::Kind::Ident) {
        IdentResolution res = resolve_name(expr->ident, func_stack_.size() - 1);
        result_.expr_resolutions[expr] = res;
        mark_mutated(res);
    } else {
        visit_expr(expr);
    }
}

void SemanticAnalyzer::visit_stmt(const Stmt* stmt) {
    if (!stmt) return;
    switch (stmt->kind) {
    case Stmt::Kind::Block:
        visit_block(stmt);
        break;

    case Stmt::Kind::Local: {
        for (const Expr* v : stmt->local.values) {
            visit_expr(v);
        }
        std::vector<VarId> vids;
        for (const auto& item : stmt->local.vars) {
            vids.push_back(declare_local(item.name, item.attr == LocalAttr::Const));
        }
        result_.stmt_vars[stmt] = std::move(vids);
        break;
    }

    case Stmt::Kind::Assign:
        for (const Expr* v : stmt->assign.values) {
            visit_expr(v);
        }
        for (const Expr* t : stmt->assign.targets) {
            visit_lvalue(t);
        }
        break;

    case Stmt::Kind::CompoundAssign:
        visit_expr(stmt->compound.value);
        visit_lvalue(stmt->compound.target);
        break;

    case Stmt::Kind::ExprStmt:
        visit_expr(stmt->expr_stmt);
        break;

    case Stmt::Kind::Do:
        visit_block(stmt->do_stmt.body);
        break;

    case Stmt::Kind::While:
        visit_expr(stmt->while_stmt.cond);
        visit_block(stmt->while_stmt.body);
        break;

    case Stmt::Kind::Repeat: {
        func_stack_.back().scopes.emplace_back();
        if (stmt->repeat_stmt.body && stmt->repeat_stmt.body->kind == Stmt::Kind::Block) {
            for (const Stmt* s : stmt->repeat_stmt.body->block.stmts) {
                visit_stmt(s);
            }
        }
        visit_expr(stmt->repeat_stmt.cond);
        func_stack_.back().scopes.pop_back();
        break;
    }

    case Stmt::Kind::If:
        for (const auto& br : stmt->if_stmt.branches) {
            visit_expr(br.cond);
            visit_block(br.body);
        }
        if (stmt->if_stmt.else_body) {
            visit_block(stmt->if_stmt.else_body);
        }
        break;

    case Stmt::Kind::ForNum: {
        visit_expr(stmt->for_num.start);
        visit_expr(stmt->for_num.stop);
        if (stmt->for_num.step) visit_expr(stmt->for_num.step);
        func_stack_.back().scopes.emplace_back();
        VarId vid = declare_local(stmt->for_num.var, true);
        result_.stmt_vars[stmt] = {vid};
        if (stmt->for_num.body && stmt->for_num.body->kind == Stmt::Kind::Block) {
            for (const Stmt* s : stmt->for_num.body->block.stmts) {
                visit_stmt(s);
            }
        }
        func_stack_.back().scopes.pop_back();
        break;
    }

    case Stmt::Kind::ForGen: {
        for (const Expr* it : stmt->for_gen.iters) {
            visit_expr(it);
        }
        func_stack_.back().scopes.emplace_back();
        std::vector<VarId> vids;
        for (SymbolId sym : stmt->for_gen.vars) {
            vids.push_back(declare_local(sym, false));
        }
        result_.stmt_vars[stmt] = std::move(vids);
        if (stmt->for_gen.body && stmt->for_gen.body->kind == Stmt::Kind::Block) {
            for (const Stmt* s : stmt->for_gen.body->block.stmts) {
                visit_stmt(s);
            }
        }
        func_stack_.back().scopes.pop_back();
        break;
    }

    case Stmt::Kind::FunctionDecl: {
        if (stmt->func_decl.is_local && !stmt->func_decl.name_parts.empty()) {
            VarId vid = declare_local(stmt->func_decl.name_parts[0], false);
            result_.vars[vid.id].is_mutated = true;
            result_.stmt_vars[stmt] = {vid};
        } else if (!stmt->func_decl.name_parts.empty()) {
            IdentResolution res = resolve_name(stmt->func_decl.name_parts[0], func_stack_.size() - 1);
            if (stmt->func_decl.name_parts.size() == 1) {
                mark_mutated(res);
            }
        }
        FuncId fid = visit_function(stmt->func_decl.func);
        result_.func_stmt_ids[stmt] = fid;
        break;
    }

    case Stmt::Kind::Return:
        for (const Expr* v : stmt->ret.values) {
            visit_expr(v);
        }
        break;

    case Stmt::Kind::Break:
    case Stmt::Kind::Continue:
    case Stmt::Kind::Goto:
    case Stmt::Kind::Label:
    case Stmt::Kind::Empty:
        break;
    }
}

void SemanticAnalyzer::visit_expr(const Expr* expr) {
    if (!expr) return;
    switch (expr->kind) {
    case Expr::Kind::Nil:
    case Expr::Kind::Bool:
    case Expr::Kind::Number:
    case Expr::Kind::String:
    case Expr::Kind::Vararg:
        break;

    case Expr::Kind::Ident:
        result_.expr_resolutions[expr] = resolve_name(expr->ident, func_stack_.size() - 1);
        break;

    case Expr::Kind::Unary:
        visit_expr(expr->unary.operand);
        break;

    case Expr::Kind::Binary:
        visit_expr(expr->binary.left);
        visit_expr(expr->binary.right);
        break;

    case Expr::Kind::Table:
        for (const auto& f : expr->table.fields) {
            if (f.key) visit_expr(f.key);
            visit_expr(f.value);
        }
        break;

    case Expr::Kind::Index:
        visit_expr(expr->index.base);
        visit_expr(expr->index.index);
        break;

    case Expr::Kind::Member:
        visit_expr(expr->member.base);
        break;

    case Expr::Kind::Call:
        visit_expr(expr->call.callee);
        for (const Expr* a : expr->call.args) {
            visit_expr(a);
        }
        break;

    case Expr::Kind::MethodCall:
        visit_expr(expr->method_call.object);
        for (const Expr* a : expr->method_call.args) {
            visit_expr(a);
        }
        break;

    case Expr::Kind::Function: {
        FuncId fid = visit_function(expr->func);
        result_.func_expr_ids[expr] = fid;
        break;
    }

    case Expr::Kind::IfExpr:
        for (const auto& br : expr->if_expr.branches) {
            visit_expr(br.cond);
            visit_expr(br.value);
        }
        visit_expr(expr->if_expr.else_expr);
        break;

    case Expr::Kind::InterpString:
        for (const auto& p : expr->interp.parts) {
            if (p.expr) visit_expr(p.expr);
        }
        break;

    case Expr::Kind::Paren:
        visit_expr(expr->inner);
        break;
    }
}

FuncId SemanticAnalyzer::visit_function(const FunctionBody& fb) {
    FuncId parent_id = func_stack_.back().id;
    FuncId fid{static_cast<uint32_t>(result_.funcs.size())};
    result_.funcs.push_back(FuncSema{fid, parent_id, {}, {}});
    func_stack_.push_back(ActiveFunc{fid, {ScopeFrame{}}});

    std::vector<VarId> pvars;
    for (const auto& p : fb.params) {
        pvars.push_back(declare_local(p.name, false));
    }
    result_.param_vars[&fb] = std::move(pvars);

    if (fb.body) {
        visit_block(fb.body);
    }

    func_stack_.pop_back();
    return fid;
}

}
