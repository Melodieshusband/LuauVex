#include "luauvex/ir/ir_builder.hpp"

#include <cassert>

namespace luauvex {

namespace {
BinaryOp compound_to_binop(CompoundOp op) noexcept {
    switch (op) {
    case CompoundOp::Add:    return BinaryOp::Add;
    case CompoundOp::Sub:    return BinaryOp::Sub;
    case CompoundOp::Mul:    return BinaryOp::Mul;
    case CompoundOp::Div:    return BinaryOp::Div;
    case CompoundOp::IDiv:   return BinaryOp::IDiv;
    case CompoundOp::Mod:    return BinaryOp::Mod;
    case CompoundOp::Pow:    return BinaryOp::Pow;
    case CompoundOp::Concat: return BinaryOp::Concat;
    }
    return BinaryOp::Add;
}

bool can_be_multret(const Expr* e) noexcept {
    if (!e) return false;
    return e->kind == Expr::Kind::Call ||
           e->kind == Expr::Kind::MethodCall ||
           e->kind == Expr::Kind::Vararg;
}
}

IrBuilder::IrBuilder(const DialectFeatures& features,
                     StringInterner& interner,
                     const SemaResult& sema,
                     DiagnosticEngine& diag)
    : features_(features), interner_(interner), sema_(sema), diag_(diag) {}

IrModule IrBuilder::build(const AstChunk& chunk) {
    module_ = IrModule{};
    module_.has_native_flag = chunk.has_native_flag;

    module_.functions.resize(sema_.funcs.size());
    for (uint32_t i = 0; i < sema_.funcs.size(); ++i) {
        module_.functions[i].id = FuncId{i};
    }

    build_function(FuncId{0}, {}, true, chunk.root, chunk.has_native_flag, VexDirective::None, {});
    module_.main_func = FuncId{0};
    return std::move(module_);
}

void IrBuilder::build_function(FuncId fid,
                               const std::vector<ParamDecl>& params,
                               bool has_vararg,
                               const Stmt* body,
                               bool is_native,
                               VexDirective dir,
                               const std::vector<VarId>& param_vars) {
    IrFunction* prev_fn = cur_fn_;
    BlockId prev_bb = cur_bb_;
    auto prev_var_regs = std::move(var_regs_);
    auto prev_loops = std::move(loop_stack_);
    auto prev_labels = std::move(label_blocks_);
    auto prev_gotos = std::move(pending_gotos_);

    var_regs_.clear();
    loop_stack_.clear();
    label_blocks_.clear();
    pending_gotos_.clear();

    cur_fn_ = &module_.functions[fid.id];
    cur_fn_->num_params = static_cast<uint32_t>(params.size());
    cur_fn_->has_vararg = has_vararg;
    cur_fn_->is_native = is_native;
    cur_fn_->directive = dir;
    cur_fn_->debug_name = (fid.id == 0) ? "<main>" : ("fn_" + std::to_string(fid.id));

    const auto& fsema = sema_.funcs[fid.id];
    for (const auto& uv : fsema.upvalues) {
        IrUpvalDesc desc;
        desc.is_local_reg = !uv.is_from_parent_upval;
        desc.index = uv.parent_index;
        desc.is_boxed = sema_.vars[uv.outer_var.id].needs_box;
        cur_fn_->upvalues.push_back(desc);
    }

    BlockId entry = cur_fn_->create_block();
    cur_fn_->entry_block = entry;
    switch_block(entry);

    for (size_t i = 0; i < param_vars.size(); ++i) {
        VReg preg = cur_fn_->alloc_reg();
        VarId vid = param_vars[i];
        if (sema_.vars[vid.id].needs_box) {
            VReg box = cur_fn_->alloc_reg();
            IrInstr bi;
            bi.op = IrOp::BoxAlloc;
            bi.dst = box;
            bi.src1 = preg;
            emit(std::move(bi));
            var_regs_[vid] = box;
        } else {
            var_regs_[vid] = preg;
        }
    }

    if (body) {
        emit_block(body);
    }

    if (!cur_terminated()) {
        IrInstr ret;
        ret.op = IrOp::Return;
        ret.imm1 = 0;
        emit(std::move(ret));
    }

    for (const auto& [from_bb, lbl] : pending_gotos_) {
        auto it = label_blocks_.find(lbl);
        if (it == label_blocks_.end()) {
            diag_.error({}, "undefined goto label '" + std::string(interner_.get(lbl)) + "'");
        } else {
            auto& instrs = cur_fn_->blocks[from_bb.id].instrs;
            if (!instrs.empty() && instrs.back().op == IrOp::Jump) {
                instrs.back().target1 = it->second;
                link_blocks(from_bb, it->second);
            }
        }
    }

    cur_fn_ = prev_fn;
    cur_bb_ = prev_bb;
    var_regs_ = std::move(prev_var_regs);
    loop_stack_ = std::move(prev_loops);
    label_blocks_ = std::move(prev_labels);
    pending_gotos_ = std::move(prev_gotos);
}

void IrBuilder::emit(IrInstr instr) {
    if (cur_terminated()) return;
    cur_fn_->blocks[cur_bb_.id].instrs.push_back(std::move(instr));
}

bool IrBuilder::cur_terminated() const noexcept {
    const auto& instrs = cur_fn_->blocks[cur_bb_.id].instrs;
    if (instrs.empty()) return false;
    IrOp op = instrs.back().op;
    return op == IrOp::Jump || op == IrOp::Branch || op == IrOp::Return ||
           op == IrOp::TailCall || op == IrOp::ForNumPrep || op == IrOp::ForNumStep ||
           op == IrOp::ForGenPrep || op == IrOp::ForGenLoop;
}

void IrBuilder::switch_block(BlockId bb) {
    cur_bb_ = bb;
}

void IrBuilder::link_blocks(BlockId from, BlockId to) {
    cur_fn_->blocks[from.id].succs.push_back(to);
    cur_fn_->blocks[to.id].preds.push_back(from);
}

void IrBuilder::emit_block(const Stmt* block) {
    if (!block || block->kind != Stmt::Kind::Block) return;
    for (const Stmt* s : block->block.stmts) {
        if (cur_terminated()) break;
        emit_stmt(s);
    }
}

void IrBuilder::emit_stmt(const Stmt* stmt) {
    if (!stmt) return;
    switch (stmt->kind) {
    case Stmt::Kind::Block:
        emit_block(stmt);
        break;

    case Stmt::Kind::Empty:
        break;

    case Stmt::Kind::Do:
        emit_block(stmt->do_stmt.body);
        break;

    case Stmt::Kind::Local: {
        const auto& vids = sema_.stmt_vars.at(stmt);
        size_t n_vars = vids.size();
        size_t n_vals = stmt->local.values.size();

        std::vector<VReg> rhs_regs(n_vars);
        if (n_vals == 0) {
            for (size_t i = 0; i < n_vars; ++i) {
                rhs_regs[i] = cur_fn_->alloc_reg();
                IrInstr ln;
                ln.op = IrOp::LoadNil;
                ln.dst = rhs_regs[i];
                ln.imm1 = 1;
                emit(std::move(ln));
            }
        } else {
            for (size_t i = 0; i + 1 < n_vals; ++i) {
                VReg r = emit_expr(stmt->local.values[i]);
                if (i < n_vars) rhs_regs[i] = r;
            }
            const Expr* last_val = stmt->local.values.back();
            if (n_vals <= n_vars && can_be_multret(last_val)) {
                size_t rem = n_vars - (n_vals - 1);
                VReg base = cur_fn_->alloc_reg();
                for (size_t k = 1; k < rem; ++k) (void)cur_fn_->alloc_reg();

                if (last_val->kind == Expr::Kind::Vararg) {
                    IrInstr va;
                    va.op = IrOp::Vararg;
                    va.dst = base;
                    va.imm1 = static_cast<int32_t>(rem);
                    emit(std::move(va));
                } else {
                    emit_expr_open_ret(last_val, base);
                    auto& instrs = cur_fn_->blocks[cur_bb_.id].instrs;
                    if (!instrs.empty() && instrs.back().op == IrOp::Call) {
                        instrs.back().imm2 = static_cast<int32_t>(rem);
                    }
                }
                for (size_t k = 0; k < rem; ++k) {
                    rhs_regs[n_vals - 1 + k] = VReg{base.id + static_cast<uint32_t>(k)};
                }
            } else {
                VReg r = emit_expr(last_val);
                if (n_vals - 1 < n_vars) rhs_regs[n_vals - 1] = r;
                for (size_t i = n_vals; i < n_vars; ++i) {
                    rhs_regs[i] = cur_fn_->alloc_reg();
                    IrInstr ln;
                    ln.op = IrOp::LoadNil;
                    ln.dst = rhs_regs[i];
                    ln.imm1 = 1;
                    emit(std::move(ln));
                }
            }
        }

        for (size_t i = 0; i < n_vars; ++i) {
            VarId vid = vids[i];
            if (sema_.vars[vid.id].needs_box) {
                VReg box = cur_fn_->alloc_reg();
                IrInstr ba;
                ba.op = IrOp::BoxAlloc;
                ba.dst = box;
                ba.src1 = rhs_regs[i];
                emit(std::move(ba));
                var_regs_[vid] = box;
            } else {
                VReg lreg = cur_fn_->alloc_reg();
                IrInstr mv;
                mv.op = IrOp::Move;
                mv.dst = lreg;
                mv.src1 = rhs_regs[i];
                emit(std::move(mv));
                var_regs_[vid] = lreg;
            }
        }
        break;
    }

    case Stmt::Kind::Assign: {
        size_t n_targets = stmt->assign.targets.size();
        size_t n_vals = stmt->assign.values.size();
        std::vector<VReg> rhs_regs(n_targets);

        for (size_t i = 0; i + 1 < n_vals; ++i) {
            VReg r = emit_expr(stmt->assign.values[i]);
            if (i < n_targets) rhs_regs[i] = r;
        }

        const Expr* last_val = stmt->assign.values.back();
        if (n_vals <= n_targets && can_be_multret(last_val)) {
            size_t rem = n_targets - (n_vals - 1);
            VReg base = cur_fn_->alloc_reg();
            for (size_t k = 1; k < rem; ++k) (void)cur_fn_->alloc_reg();
            if (last_val->kind == Expr::Kind::Vararg) {
                IrInstr va;
                va.op = IrOp::Vararg;
                va.dst = base;
                va.imm1 = static_cast<int32_t>(rem);
                emit(std::move(va));
            } else {
                emit_expr_open_ret(last_val, base);
                auto& instrs = cur_fn_->blocks[cur_bb_.id].instrs;
                if (!instrs.empty() && instrs.back().op == IrOp::Call) {
                    instrs.back().imm2 = static_cast<int32_t>(rem);
                }
            }
            for (size_t k = 0; k < rem; ++k) {
                rhs_regs[n_vals - 1 + k] = VReg{base.id + static_cast<uint32_t>(k)};
            }
        } else {
            VReg r = emit_expr(last_val);
            if (n_vals - 1 < n_targets) rhs_regs[n_vals - 1] = r;
            for (size_t i = n_vals; i < n_targets; ++i) {
                rhs_regs[i] = cur_fn_->alloc_reg();
                IrInstr ln;
                ln.op = IrOp::LoadNil;
                ln.dst = rhs_regs[i];
                ln.imm1 = 1;
                emit(std::move(ln));
            }
        }

        for (size_t i = n_targets; i > 0; --i) {
            emit_store_var(stmt->assign.targets[i - 1], rhs_regs[i - 1]);
        }
        break;
    }

    case Stmt::Kind::CompoundAssign:
        emit_compound_assign(stmt);
        break;

    case Stmt::Kind::ExprStmt:
        (void)emit_expr(stmt->expr_stmt);
        break;

    case Stmt::Kind::If: {
        BlockId join_bb = cur_fn_->create_block();
        for (size_t i = 0; i < stmt->if_stmt.branches.size(); ++i) {
            const auto& br = stmt->if_stmt.branches[i];
            VReg cond = emit_expr(br.cond);
            BlockId then_bb = cur_fn_->create_block();
            BlockId next_bb = (i + 1 < stmt->if_stmt.branches.size() || stmt->if_stmt.else_body)
                                  ? cur_fn_->create_block()
                                  : join_bb;

            IrInstr br_i;
            br_i.op = IrOp::Branch;
            br_i.src1 = cond;
            br_i.target1 = then_bb;
            br_i.target2 = next_bb;
            emit(std::move(br_i));
            link_blocks(cur_bb_, then_bb);
            link_blocks(cur_bb_, next_bb);

            switch_block(then_bb);
            emit_block(br.body);
            if (!cur_terminated()) {
                IrInstr j;
                j.op = IrOp::Jump;
                j.target1 = join_bb;
                emit(std::move(j));
                link_blocks(cur_bb_, join_bb);
            }

            switch_block(next_bb);
        }

        if (stmt->if_stmt.else_body) {
            emit_block(stmt->if_stmt.else_body);
            if (!cur_terminated()) {
                IrInstr j;
                j.op = IrOp::Jump;
                j.target1 = join_bb;
                emit(std::move(j));
                link_blocks(cur_bb_, join_bb);
            }
        }

        switch_block(join_bb);
        break;
    }

    case Stmt::Kind::While: {
        BlockId cond_bb = cur_fn_->create_block();
        BlockId body_bb = cur_fn_->create_block();
        BlockId exit_bb = cur_fn_->create_block();

        IrInstr j;
        j.op = IrOp::Jump;
        j.target1 = cond_bb;
        emit(std::move(j));
        link_blocks(cur_bb_, cond_bb);

        switch_block(cond_bb);
        VReg cond = emit_expr(stmt->while_stmt.cond);
        IrInstr br;
        br.op = IrOp::Branch;
        br.src1 = cond;
        br.target1 = body_bb;
        br.target2 = exit_bb;
        emit(std::move(br));
        link_blocks(cur_bb_, body_bb);
        link_blocks(cur_bb_, exit_bb);

        loop_stack_.push_back(LoopTargets{exit_bb, cond_bb});
        switch_block(body_bb);
        emit_block(stmt->while_stmt.body);
        if (!cur_terminated()) {
            IrInstr jb;
            jb.op = IrOp::Jump;
            jb.target1 = cond_bb;
            emit(std::move(jb));
            link_blocks(cur_bb_, cond_bb);
        }
        loop_stack_.pop_back();
        switch_block(exit_bb);
        break;
    }

    case Stmt::Kind::Repeat: {
        BlockId body_bb = cur_fn_->create_block();
        BlockId cond_bb = cur_fn_->create_block();
        BlockId exit_bb = cur_fn_->create_block();

        IrInstr j;
        j.op = IrOp::Jump;
        j.target1 = body_bb;
        emit(std::move(j));
        link_blocks(cur_bb_, body_bb);

        loop_stack_.push_back(LoopTargets{exit_bb, cond_bb});
        switch_block(body_bb);
        emit_block(stmt->repeat_stmt.body);
        if (!cur_terminated()) {
            IrInstr jc;
            jc.op = IrOp::Jump;
            jc.target1 = cond_bb;
            emit(std::move(jc));
            link_blocks(cur_bb_, cond_bb);
        }
        loop_stack_.pop_back();

        switch_block(cond_bb);
        VReg cond = emit_expr(stmt->repeat_stmt.cond);
        IrInstr br;
        br.op = IrOp::Branch;
        br.src1 = cond;
        br.target1 = exit_bb;
        br.target2 = body_bb;
        emit(std::move(br));
        link_blocks(cur_bb_, exit_bb);
        link_blocks(cur_bb_, body_bb);

        switch_block(exit_bb);
        break;
    }

    case Stmt::Kind::ForNum: {
        VReg base = cur_fn_->alloc_reg();
        VReg r_lim = cur_fn_->alloc_reg();
        VReg r_step = cur_fn_->alloc_reg();
        VReg r_var = cur_fn_->alloc_reg();

        VReg s_reg = emit_expr(stmt->for_num.start);
        VReg e_reg = emit_expr(stmt->for_num.stop);
        VReg st_reg{};
        if (stmt->for_num.step) {
            st_reg = emit_expr(stmt->for_num.step);
        } else {
            st_reg = cur_fn_->alloc_reg();
            IrInstr lk;
            lk.op = IrOp::LoadK;
            lk.dst = st_reg;
            lk.const_id = module_.add_number(1.0);
            emit(std::move(lk));
        }

        auto emit_mv = [&](VReg d, VReg s) {
            IrInstr m;
            m.op = IrOp::Move;
            m.dst = d;
            m.src1 = s;
            emit(std::move(m));
        };
        emit_mv(base, s_reg);
        emit_mv(r_lim, e_reg);
        emit_mv(r_step, st_reg);

        VarId vid = sema_.stmt_vars.at(stmt)[0];
        if (sema_.vars[vid.id].needs_box) {
            VReg box = cur_fn_->alloc_reg();
            IrInstr ba;
            ba.op = IrOp::BoxAlloc;
            ba.dst = box;
            ba.src1 = r_var;
            var_regs_[vid] = box;
        } else {
            var_regs_[vid] = r_var;
        }

        BlockId body_bb = cur_fn_->create_block();
        BlockId step_bb = cur_fn_->create_block();
        BlockId exit_bb = cur_fn_->create_block();

        IrInstr prep;
        prep.op = IrOp::ForNumPrep;
        prep.dst = base;
        prep.target1 = body_bb;
        prep.target2 = exit_bb;
        emit(std::move(prep));
        link_blocks(cur_bb_, body_bb);
        link_blocks(cur_bb_, exit_bb);

        loop_stack_.push_back(LoopTargets{exit_bb, step_bb});
        switch_block(body_bb);
        if (sema_.vars[vid.id].needs_box) {
            IrInstr ba;
            ba.op = IrOp::BoxAlloc;
            ba.dst = var_regs_[vid];
            ba.src1 = r_var;
            emit(std::move(ba));
        }
        emit_block(stmt->for_num.body);
        if (!cur_terminated()) {
            IrInstr js;
            js.op = IrOp::Jump;
            js.target1 = step_bb;
            emit(std::move(js));
            link_blocks(cur_bb_, step_bb);
        }
        loop_stack_.pop_back();

        switch_block(step_bb);
        IrInstr step;
        step.op = IrOp::ForNumStep;
        step.dst = base;
        step.target1 = body_bb;
        step.target2 = exit_bb;
        emit(std::move(step));
        link_blocks(cur_bb_, body_bb);
        link_blocks(cur_bb_, exit_bb);

        switch_block(exit_bb);
        break;
    }

    case Stmt::Kind::ForGen: {
        VReg base = cur_fn_->alloc_reg();
        VReg r_state = cur_fn_->alloc_reg();
        VReg r_ctrl = cur_fn_->alloc_reg();

        const auto& vids = sema_.stmt_vars.at(stmt);
        std::vector<VReg> lvars;
        for (size_t i = 0; i < vids.size(); ++i) {
            lvars.push_back(cur_fn_->alloc_reg());
        }

        size_t n_it = stmt->for_gen.iters.size();
        if (n_it == 1 && can_be_multret(stmt->for_gen.iters[0])) {
            emit_expr_open_ret(stmt->for_gen.iters[0], base);
            auto& instrs = cur_fn_->blocks[cur_bb_.id].instrs;
            if (!instrs.empty() && instrs.back().op == IrOp::Call) {
                instrs.back().imm2 = 3;
            }
        } else {
            VReg r0 = (n_it >= 1) ? emit_expr(stmt->for_gen.iters[0]) : cur_fn_->alloc_reg();
            VReg r1 = (n_it >= 2) ? emit_expr(stmt->for_gen.iters[1]) : cur_fn_->alloc_reg();
            VReg r2 = (n_it >= 3) ? emit_expr(stmt->for_gen.iters[2]) : cur_fn_->alloc_reg();
            if (n_it < 2) { IrInstr ln; ln.op = IrOp::LoadNil; ln.dst = r1; ln.imm1 = 1; emit(std::move(ln)); }
            if (n_it < 3) { IrInstr ln; ln.op = IrOp::LoadNil; ln.dst = r2; ln.imm1 = 1; emit(std::move(ln)); }
            IrInstr m0{IrOp::Move, base, r0}; emit(std::move(m0));
            IrInstr m1{IrOp::Move, r_state, r1}; emit(std::move(m1));
            IrInstr m2{IrOp::Move, r_ctrl, r2}; emit(std::move(m2));
        }

        for (size_t i = 0; i < vids.size(); ++i) {
            if (sema_.vars[vids[i].id].needs_box) {
                var_regs_[vids[i]] = cur_fn_->alloc_reg();
            } else {
                var_regs_[vids[i]] = lvars[i];
            }
        }

        BlockId loop_bb = cur_fn_->create_block();
        BlockId body_bb = cur_fn_->create_block();
        BlockId exit_bb = cur_fn_->create_block();

        IrInstr prep;
        prep.op = IrOp::ForGenPrep;
        prep.dst = base;
        prep.target1 = loop_bb;
        prep.target2 = exit_bb;
        emit(std::move(prep));
        link_blocks(cur_bb_, loop_bb);
        link_blocks(cur_bb_, exit_bb);

        switch_block(loop_bb);
        IrInstr gloop;
        gloop.op = IrOp::ForGenLoop;
        gloop.dst = base;
        gloop.imm1 = static_cast<int32_t>(vids.size());
        gloop.target1 = body_bb;
        gloop.target2 = exit_bb;
        emit(std::move(gloop));
        link_blocks(cur_bb_, body_bb);
        link_blocks(cur_bb_, exit_bb);

        loop_stack_.push_back(LoopTargets{exit_bb, loop_bb});
        switch_block(body_bb);
        for (size_t i = 0; i < vids.size(); ++i) {
            if (sema_.vars[vids[i].id].needs_box) {
                IrInstr ba;
                ba.op = IrOp::BoxAlloc;
                ba.dst = var_regs_[vids[i]];
                ba.src1 = lvars[i];
                emit(std::move(ba));
            }
        }
        emit_block(stmt->for_gen.body);
        if (!cur_terminated()) {
            IrInstr jl;
            jl.op = IrOp::Jump;
            jl.target1 = loop_bb;
            emit(std::move(jl));
            link_blocks(cur_bb_, loop_bb);
        }
        loop_stack_.pop_back();
        switch_block(exit_bb);
        break;
    }

    case Stmt::Kind::FunctionDecl: {
        FuncId child_id = sema_.func_stmt_ids.at(stmt);
        const auto& fb = stmt->func_decl.func;
        std::vector<ParamDecl> pvec(fb.params.begin(), fb.params.end());
        const auto& pvars = sema_.param_vars.at(&fb);

        if (stmt->func_decl.is_local) {
            VarId vid = sema_.stmt_vars.at(stmt)[0];
            VReg fn_reg = cur_fn_->alloc_reg();
            if (sema_.vars[vid.id].needs_box) {
                VReg box = cur_fn_->alloc_reg();
                IrInstr ba{IrOp::BoxAlloc, box, fn_reg};
                emit(std::move(ba));
                var_regs_[vid] = box;
            } else {
                var_regs_[vid] = fn_reg;
            }

            build_function(child_id, pvec, fb.has_vararg, fb.body, fb.is_native, fb.directive, pvars);

            IrInstr cl;
            cl.op = IrOp::Closure;
            cl.dst = fn_reg;
            cl.func_id = child_id;
            const auto& child_uvs = sema_.funcs[child_id.id].upvalues;
            for (size_t ui = 0; ui < child_uvs.size(); ++ui) {
                if (!child_uvs[ui].is_from_parent_upval) {
                    VReg vr = var_regs_.at(child_uvs[ui].outer_var);
                    module_.functions[child_id.id].upvalues[ui].index = vr.id;
                    cl.extra_regs.push_back(vr);
                }
            }
            emit(std::move(cl));
            if (sema_.vars[vid.id].needs_box) {
                IrInstr bs;
                bs.op = IrOp::BoxSet;
                bs.dst = var_regs_[vid];
                bs.src1 = fn_reg;
                emit(std::move(bs));
            }
        } else {
            build_function(child_id, pvec, fb.has_vararg, fb.body, fb.is_native, fb.directive, pvars);

            VReg fn_reg = cur_fn_->alloc_reg();
            IrInstr cl;
            cl.op = IrOp::Closure;
            cl.dst = fn_reg;
            cl.func_id = child_id;
            const auto& child_uvs = sema_.funcs[child_id.id].upvalues;
            for (size_t ui = 0; ui < child_uvs.size(); ++ui) {
                if (!child_uvs[ui].is_from_parent_upval) {
                    VReg vr = var_regs_.at(child_uvs[ui].outer_var);
                    module_.functions[child_id.id].upvalues[ui].index = vr.id;
                    cl.extra_regs.push_back(vr);
                }
            }
            emit(std::move(cl));

            const auto& parts = stmt->func_decl.name_parts;
            if (parts.size() == 1) {
                IrInstr sg;
                sg.op = IrOp::SetGlobal;
                sg.sym = parts[0];
                sg.src1 = fn_reg;
                emit(std::move(sg));
            } else {
                VReg tbl = cur_fn_->alloc_reg();
                IrInstr gg{IrOp::GetGlobal, tbl};
                gg.sym = parts[0];
                emit(std::move(gg));
                for (size_t i = 1; i + 1 < parts.size(); ++i) {
                    VReg nxt = cur_fn_->alloc_reg();
                    VReg k = cur_fn_->alloc_reg();
                    IrInstr lk{IrOp::LoadK, k};
                    lk.const_id = module_.add_string(interner_.get(parts[i]));
                    emit(std::move(lk));
                    IrInstr gt{IrOp::GetTable, nxt, tbl, k};
                    emit(std::move(gt));
                    tbl = nxt;
                }
                VReg fk = cur_fn_->alloc_reg();
                IrInstr lk{IrOp::LoadK, fk};
                lk.const_id = module_.add_string(interner_.get(parts.back()));
                emit(std::move(lk));
                IrInstr st;
                st.op = IrOp::SetTable;
                st.dst = tbl;
                st.src1 = fk;
                st.src2 = fn_reg;
                emit(std::move(st));
            }
        }
        break;
    }

    case Stmt::Kind::Return: {
        size_t n = stmt->ret.values.size();
        if (n == 0) {
            IrInstr r{IrOp::Return};
            r.imm1 = 0;
            emit(std::move(r));
            break;
        }
        if (n == 1 && (stmt->ret.values[0]->kind == Expr::Kind::Call ||
                       stmt->ret.values[0]->kind == Expr::Kind::MethodCall)) {
            VReg base = cur_fn_->alloc_reg();
            bool open = emit_expr_open_ret(stmt->ret.values[0], base);
            (void)open;
            auto& instrs = cur_fn_->blocks[cur_bb_.id].instrs;
            if (!instrs.empty() && instrs.back().op == IrOp::Call) {
                instrs.back().op = IrOp::TailCall;
                instrs.back().imm2 = 0;
                break;
            }
        }

        VReg base = cur_fn_->alloc_reg();
        for (size_t i = 1; i < n; ++i) (void)cur_fn_->alloc_reg();

        for (size_t i = 0; i + 1 < n; ++i) {
            VReg r = emit_expr(stmt->ret.values[i]);
            IrInstr mv{IrOp::Move, VReg{base.id + static_cast<uint32_t>(i)}, r};
            emit(std::move(mv));
        }

        const Expr* last = stmt->ret.values.back();
        bool is_open = false;
        if (can_be_multret(last)) {
            VReg last_slot{base.id + static_cast<uint32_t>(n - 1)};
            is_open = emit_expr_open_ret(last, last_slot);
        } else {
            VReg r = emit_expr(last);
            IrInstr mv{IrOp::Move, VReg{base.id + static_cast<uint32_t>(n - 1)}, r};
            emit(std::move(mv));
        }

        IrInstr ret;
        ret.op = IrOp::Return;
        ret.src1 = base;
        ret.imm1 = is_open ? kVariadic : static_cast<int32_t>(n);
        emit(std::move(ret));
        break;
    }

    case Stmt::Kind::Break: {
        if (loop_stack_.empty()) {
            diag_.error(stmt->span, "'break' outside loop");
            break;
        }
        BlockId target = loop_stack_.back().break_bb;
        IrInstr j{IrOp::Jump};
        j.target1 = target;
        emit(std::move(j));
        link_blocks(cur_bb_, target);
        break;
    }

    case Stmt::Kind::Continue: {
        if (loop_stack_.empty()) {
            diag_.error(stmt->span, "'continue' outside loop");
            break;
        }
        BlockId target = loop_stack_.back().continue_bb;
        IrInstr j{IrOp::Jump};
        j.target1 = target;
        emit(std::move(j));
        link_blocks(cur_bb_, target);
        break;
    }

    case Stmt::Kind::Goto: {
        BlockId from = cur_bb_;
        IrInstr j{IrOp::Jump};
        emit(std::move(j));
        pending_gotos_.emplace_back(from, stmt->label);
        break;
    }

    case Stmt::Kind::Label: {
        BlockId lbl_bb = cur_fn_->create_block();
        if (!cur_terminated()) {
            IrInstr j{IrOp::Jump};
            j.target1 = lbl_bb;
            emit(std::move(j));
            link_blocks(cur_bb_, lbl_bb);
        }
        switch_block(lbl_bb);
        label_blocks_[stmt->label] = lbl_bb;
        break;
    }
    }
}

void IrBuilder::emit_compound_assign(const Stmt* stmt) {
    const Expr* lhs = stmt->compound.target;
    BinaryOp bop = compound_to_binop(stmt->compound.op);

    if (lhs->kind == Expr::Kind::Ident) {
        VReg cur_val = emit_expr(lhs);
        VReg rhs_val = emit_expr(stmt->compound.value);
        VReg res = cur_fn_->alloc_reg();
        IrInstr b{IrOp::BinOp, res, cur_val, rhs_val};
        b.bin_op = bop;
        emit(std::move(b));
        emit_store_var(lhs, res);
    } else if (lhs->kind == Expr::Kind::Index) {
        VReg t = emit_expr(lhs->index.base);
        VReg k = emit_expr(lhs->index.index);
        VReg cur_val = cur_fn_->alloc_reg();
        emit(IrInstr{IrOp::GetTable, cur_val, t, k});
        VReg rhs_val = emit_expr(stmt->compound.value);
        VReg res = cur_fn_->alloc_reg();
        IrInstr b{IrOp::BinOp, res, cur_val, rhs_val};
        b.bin_op = bop;
        emit(std::move(b));
        IrInstr st{IrOp::SetTable, t, k, res};
        emit(std::move(st));
    } else if (lhs->kind == Expr::Kind::Member) {
        VReg t = emit_expr(lhs->member.base);
        VReg k = cur_fn_->alloc_reg();
        IrInstr lk{IrOp::LoadK, k};
        lk.const_id = module_.add_string(interner_.get(lhs->member.field));
        emit(std::move(lk));
        VReg cur_val = cur_fn_->alloc_reg();
        emit(IrInstr{IrOp::GetTable, cur_val, t, k});
        VReg rhs_val = emit_expr(stmt->compound.value);
        VReg res = cur_fn_->alloc_reg();
        IrInstr b{IrOp::BinOp, res, cur_val, rhs_val};
        b.bin_op = bop;
        emit(std::move(b));
        emit(IrInstr{IrOp::SetTable, t, k, res});
    }
}

void IrBuilder::emit_store_var(const Expr* lvalue, VReg val_reg) {
    if (!lvalue) return;
    if (lvalue->kind == Expr::Kind::Ident) {
        emit_store_resolved(sema_.expr_resolutions.at(lvalue), val_reg);
    } else if (lvalue->kind == Expr::Kind::Index) {
        VReg t = emit_expr(lvalue->index.base);
        VReg k = emit_expr(lvalue->index.index);
        emit(IrInstr{IrOp::SetTable, t, k, val_reg});
    } else if (lvalue->kind == Expr::Kind::Member) {
        VReg t = emit_expr(lvalue->member.base);
        VReg k = cur_fn_->alloc_reg();
        IrInstr lk{IrOp::LoadK, k};
        lk.const_id = module_.add_string(interner_.get(lvalue->member.field));
        emit(std::move(lk));
        emit(IrInstr{IrOp::SetTable, t, k, val_reg});
    }
}

void IrBuilder::emit_store_resolved(const IdentResolution& res, VReg val_reg) {
    if (res.kind == IdentResolution::Kind::Local) {
        VReg lreg = var_regs_.at(res.var);
        if (sema_.vars[res.var.id].needs_box) {
            emit(IrInstr{IrOp::BoxSet, lreg, val_reg});
        } else {
            emit(IrInstr{IrOp::Move, lreg, val_reg});
        }
    } else if (res.kind == IdentResolution::Kind::Upvalue) {
        if (sema_.vars[res.var.id].needs_box) {
            VReg box = cur_fn_->alloc_reg();
            IrInstr gu{IrOp::GetUpval, box};
            gu.imm1 = static_cast<int32_t>(res.upval_index);
            emit(std::move(gu));
            emit(IrInstr{IrOp::BoxSet, box, val_reg});
        } else {
            IrInstr su{IrOp::SetUpval};
            su.imm1 = static_cast<int32_t>(res.upval_index);
            su.src1 = val_reg;
            emit(std::move(su));
        }
    } else {
        IrInstr sg{IrOp::SetGlobal};
        sg.sym = res.global_name;
        sg.src1 = val_reg;
        emit(std::move(sg));
    }
}

bool IrBuilder::emit_expr_open_ret(const Expr* expr, VReg dst_base) {
    if (expr->kind == Expr::Kind::Vararg) {
        IrInstr va{IrOp::Vararg, dst_base};
        va.imm1 = kVariadic;
        emit(std::move(va));
        return true;
    }

    if (expr->kind == Expr::Kind::Call || expr->kind == Expr::Kind::MethodCall) {
        bool is_method = (expr->kind == Expr::Kind::MethodCall);
        std::span<Expr*> args = is_method ? expr->method_call.args : expr->call.args;
        size_t n_args = args.size();
        size_t total_slots = 1 + (is_method ? 1 : 0) + n_args;

        for (size_t i = 1; i < total_slots; ++i) {
            (void)cur_fn_->alloc_reg();
        }

        if (is_method) {
            VReg obj = emit_expr(expr->method_call.object);
            IrInstr sf{IrOp::Self, dst_base, obj};
            sf.const_id = module_.add_string(interner_.get(expr->method_call.method));
            emit(std::move(sf));
        } else {
            VReg fn = emit_expr(expr->call.callee);
            emit(IrInstr{IrOp::Move, dst_base, fn});
        }

        size_t arg_offset = 1 + (is_method ? 1 : 0);
        bool open_arg = false;
        if (n_args > 0) {
            for (size_t i = 0; i + 1 < n_args; ++i) {
                VReg a = emit_expr(args[i]);
                emit(IrInstr{IrOp::Move, VReg{dst_base.id + static_cast<uint32_t>(arg_offset + i)}, a});
            }
            const Expr* last_arg = args.back();
            VReg last_slot{dst_base.id + static_cast<uint32_t>(arg_offset + n_args - 1)};
            if (can_be_multret(last_arg)) {
                open_arg = emit_expr_open_ret(last_arg, last_slot);
            } else {
                VReg a = emit_expr(last_arg);
                emit(IrInstr{IrOp::Move, last_slot, a});
            }
        }

        IrInstr call;
        call.op = IrOp::Call;
        call.dst = dst_base;
        call.imm1 = open_arg ? kVariadic : static_cast<int32_t>(n_args + (is_method ? 1 : 0));
        call.imm2 = kVariadic;
        emit(std::move(call));
        return true;
    }

    VReg r = emit_expr(expr, dst_base);
    if (r != dst_base) {
        emit(IrInstr{IrOp::Move, dst_base, r});
    }
    return false;
}

VReg IrBuilder::emit_expr(const Expr* expr, VReg suggested_dst) {
    VReg dst = suggested_dst.valid() ? suggested_dst : cur_fn_->alloc_reg();
    if (!expr) {
        emit(IrInstr{IrOp::LoadNil, dst, {}, {}, 1});
        return dst;
    }

    switch (expr->kind) {
    case Expr::Kind::Nil:
        emit(IrInstr{IrOp::LoadNil, dst, {}, {}, 1});
        return dst;

    case Expr::Kind::Bool: {
        IrInstr lb{IrOp::LoadBool, dst};
        lb.imm1 = expr->bool_val ? 1 : 0;
        emit(std::move(lb));
        return dst;
    }

    case Expr::Kind::Number: {
        IrInstr lk{IrOp::LoadK, dst};
        lk.const_id = expr->num.is_int ? module_.add_int64(expr->num.int_val)
                                       : module_.add_number(expr->num.number_val);
        emit(std::move(lk));
        return dst;
    }

    case Expr::Kind::String: {
        IrInstr lk{IrOp::LoadK, dst};
        lk.const_id = module_.add_string(expr->str_val);
        emit(std::move(lk));
        return dst;
    }

    case Expr::Kind::Vararg: {
        IrInstr va{IrOp::Vararg, dst};
        va.imm1 = 1;
        emit(std::move(va));
        return dst;
    }

    case Expr::Kind::Paren:
        return emit_expr(expr->inner, dst);

    case Expr::Kind::Ident: {
        const auto& res = sema_.expr_resolutions.at(expr);
        if (res.kind == IdentResolution::Kind::Local) {
            VReg lreg = var_regs_.at(res.var);
            if (sema_.vars[res.var.id].needs_box) {
                emit(IrInstr{IrOp::BoxGet, dst, lreg});
                return dst;
            }
            return lreg;
        }
        if (res.kind == IdentResolution::Kind::Upvalue) {
            if (sema_.vars[res.var.id].needs_box) {
                VReg box = cur_fn_->alloc_reg();
                IrInstr gu{IrOp::GetUpval, box};
                gu.imm1 = static_cast<int32_t>(res.upval_index);
                emit(std::move(gu));
                emit(IrInstr{IrOp::BoxGet, dst, box});
            } else {
                IrInstr gu{IrOp::GetUpval, dst};
                gu.imm1 = static_cast<int32_t>(res.upval_index);
                emit(std::move(gu));
            }
            return dst;
        }
        IrInstr gg{IrOp::GetGlobal, dst};
        gg.sym = res.global_name;
        emit(std::move(gg));
        return dst;
    }

    case Expr::Kind::Unary: {
        VReg s = emit_expr(expr->unary.operand);
        IrInstr u{IrOp::UnOp, dst, s};
        u.un_op = expr->unary.op;
        emit(std::move(u));
        return dst;
    }

    case Expr::Kind::Binary: {
        if (expr->binary.op == BinaryOp::And || expr->binary.op == BinaryOp::Or) {
            VReg l = emit_expr(expr->binary.left, dst);
            if (l != dst) emit(IrInstr{IrOp::Move, dst, l});
            BlockId rhs_bb = cur_fn_->create_block();
            BlockId join_bb = cur_fn_->create_block();

            IrInstr br{IrOp::Branch, {}, dst};
            if (expr->binary.op == BinaryOp::And) {
                br.target1 = rhs_bb;
                br.target2 = join_bb;
            } else {
                br.target1 = join_bb;
                br.target2 = rhs_bb;
            }
            emit(std::move(br));
            link_blocks(cur_bb_, rhs_bb);
            link_blocks(cur_bb_, join_bb);

            switch_block(rhs_bb);
            VReg r = emit_expr(expr->binary.right, dst);
            if (r != dst) emit(IrInstr{IrOp::Move, dst, r});
            if (!cur_terminated()) {
                IrInstr j{IrOp::Jump};
                j.target1 = join_bb;
                emit(std::move(j));
                link_blocks(cur_bb_, join_bb);
            }
            switch_block(join_bb);
            return dst;
        }

        VReg l = emit_expr(expr->binary.left);
        VReg r = emit_expr(expr->binary.right);
        IrInstr b{IrOp::BinOp, dst, l, r};
        b.bin_op = expr->binary.op;
        emit(std::move(b));
        return dst;
    }

    case Expr::Kind::Index: {
        VReg t = emit_expr(expr->index.base);
        VReg k = emit_expr(expr->index.index);
        emit(IrInstr{IrOp::GetTable, dst, t, k});
        return dst;
    }

    case Expr::Kind::Member: {
        VReg t = emit_expr(expr->member.base);
        VReg k = cur_fn_->alloc_reg();
        IrInstr lk{IrOp::LoadK, k};
        lk.const_id = module_.add_string(interner_.get(expr->member.field));
        emit(std::move(lk));
        emit(IrInstr{IrOp::GetTable, dst, t, k});
        return dst;
    }

    case Expr::Kind::Call:
    case Expr::Kind::MethodCall: {
        (void)emit_expr_open_ret(expr, dst);
        auto& instrs = cur_fn_->blocks[cur_bb_.id].instrs;
        if (!instrs.empty() && instrs.back().op == IrOp::Call) {
            instrs.back().imm2 = 1;
        }
        return dst;
    }

    case Expr::Kind::Table: {
        uint32_t arr_count = 0;
        uint32_t hash_count = 0;
        for (const auto& f : expr->table.fields) {
            if (f.kind == TableField::Kind::Array) ++arr_count;
            else ++hash_count;
        }
        IrInstr nt{IrOp::NewTable, dst};
        nt.imm1 = static_cast<int32_t>(arr_count);
        nt.imm2 = static_cast<int32_t>(hash_count);
        emit(std::move(nt));

        std::vector<const Expr*> arr_items;
        for (const auto& f : expr->table.fields) {
            if (f.kind == TableField::Kind::Array) {
                arr_items.push_back(f.value);
            } else if (f.kind == TableField::Kind::Record) {
                VReg k = cur_fn_->alloc_reg();
                IrInstr lk{IrOp::LoadK, k};
                lk.const_id = module_.add_string(interner_.get(f.name));
                emit(std::move(lk));
                VReg v = emit_expr(f.value);
                emit(IrInstr{IrOp::SetTable, dst, k, v});
            } else {
                VReg k = emit_expr(f.key);
                VReg v = emit_expr(f.value);
                emit(IrInstr{IrOp::SetTable, dst, k, v});
            }
        }

        if (!arr_items.empty()) {
            VReg base = cur_fn_->alloc_reg();
            for (size_t i = 1; i < arr_items.size(); ++i) (void)cur_fn_->alloc_reg();
            for (size_t i = 0; i + 1 < arr_items.size(); ++i) {
                VReg v = emit_expr(arr_items[i]);
                emit(IrInstr{IrOp::Move, VReg{base.id + static_cast<uint32_t>(i)}, v});
            }
            bool open = false;
            const Expr* last = arr_items.back();
            VReg last_slot{base.id + static_cast<uint32_t>(arr_items.size() - 1)};
            if (can_be_multret(last)) {
                open = emit_expr_open_ret(last, last_slot);
            } else {
                VReg v = emit_expr(last);
                emit(IrInstr{IrOp::Move, last_slot, v});
            }
            IrInstr sl{IrOp::SetList, dst, base};
            sl.imm1 = open ? kVariadic : static_cast<int32_t>(arr_items.size());
            sl.imm2 = 1;
            emit(std::move(sl));
        }
        return dst;
    }

    case Expr::Kind::Function: {
        FuncId child_id = sema_.func_expr_ids.at(expr);
        const auto& fb = expr->func;
        std::vector<ParamDecl> pvec(fb.params.begin(), fb.params.end());
        const auto& pvars = sema_.param_vars.at(&fb);
        build_function(child_id, pvec, fb.has_vararg, fb.body, fb.is_native, fb.directive, pvars);

        IrInstr cl{IrOp::Closure, dst};
        cl.func_id = child_id;
        const auto& child_uvs = sema_.funcs[child_id.id].upvalues;
        for (size_t ui = 0; ui < child_uvs.size(); ++ui) {
            if (!child_uvs[ui].is_from_parent_upval) {
                VReg vr = var_regs_.at(child_uvs[ui].outer_var);
                module_.functions[child_id.id].upvalues[ui].index = vr.id;
                cl.extra_regs.push_back(vr);
            }
        }
        emit(std::move(cl));
        return dst;
    }

    case Expr::Kind::IfExpr: {
        BlockId join_bb = cur_fn_->create_block();
        for (const auto& br : expr->if_expr.branches) {
            VReg c = emit_expr(br.cond);
            BlockId then_bb = cur_fn_->create_block();
            BlockId next_bb = cur_fn_->create_block();

            IrInstr bi{IrOp::Branch, {}, c};
            bi.target1 = then_bb;
            bi.target2 = next_bb;
            emit(std::move(bi));
            link_blocks(cur_bb_, then_bb);
            link_blocks(cur_bb_, next_bb);

            switch_block(then_bb);
            VReg v = emit_expr(br.value, dst);
            if (v != dst) emit(IrInstr{IrOp::Move, dst, v});
            IrInstr j{IrOp::Jump};
            j.target1 = join_bb;
            emit(std::move(j));
            link_blocks(cur_bb_, join_bb);

            switch_block(next_bb);
        }
        VReg ev = emit_expr(expr->if_expr.else_expr, dst);
        if (ev != dst) emit(IrInstr{IrOp::Move, dst, ev});
        IrInstr je{IrOp::Jump};
        je.target1 = join_bb;
        emit(std::move(je));
        link_blocks(cur_bb_, join_bb);

        switch_block(join_bb);
        return dst;
    }

    case Expr::Kind::InterpString: {
        VReg acc{};
        bool has_acc = false;
        SymbolId tostring_sym = interner_.intern("tostring");

        auto append_reg = [&](VReg r) {
            if (!has_acc) {
                acc = r;
                has_acc = true;
            } else {
                VReg next_acc = cur_fn_->alloc_reg();
                IrInstr cat{IrOp::BinOp, next_acc, acc, r};
                cat.bin_op = BinaryOp::Concat;
                emit(std::move(cat));
                acc = next_acc;
            }
        };

        for (const auto& part : expr->interp.parts) {
            if (!part.literal.empty()) {
                VReg lr = cur_fn_->alloc_reg();
                IrInstr lk{IrOp::LoadK, lr};
                lk.const_id = module_.add_string(part.literal);
                emit(std::move(lk));
                append_reg(lr);
            }
            if (part.expr) {
                VReg fn = cur_fn_->alloc_reg();
                VReg arg = cur_fn_->alloc_reg();
                IrInstr gg{IrOp::GetGlobal, fn};
                gg.sym = tostring_sym;
                emit(std::move(gg));
                VReg val = emit_expr(part.expr);
                emit(IrInstr{IrOp::Move, arg, val});
                IrInstr call{IrOp::Call, fn};
                call.imm1 = 1;
                call.imm2 = 1;
                emit(std::move(call));
                append_reg(fn);
            }
        }
        if (!has_acc) {
            IrInstr lk{IrOp::LoadK, dst};
            lk.const_id = module_.add_string("");
            emit(std::move(lk));
            return dst;
        }
        if (acc != dst) {
            emit(IrInstr{IrOp::Move, dst, acc});
        }
        return dst;
    }
    }

    return dst;
}

}
