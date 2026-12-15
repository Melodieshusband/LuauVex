#include "luauvex/frontend/parser.hpp"

#include <optional>
#include <vector>

namespace luauvex {

namespace {

std::optional<BinaryOp> token_to_binop(TokenKind k, const DialectFeatures& f) noexcept {
    switch (k) {
    case TokenKind::Plus:       return BinaryOp::Add;
    case TokenKind::Minus:      return BinaryOp::Sub;
    case TokenKind::Star:       return BinaryOp::Mul;
    case TokenKind::Slash:      return BinaryOp::Div;
    case TokenKind::SlashSlash: return f.has_floor_div ? std::optional{BinaryOp::IDiv} : std::nullopt;
    case TokenKind::Percent:    return BinaryOp::Mod;
    case TokenKind::Caret:      return BinaryOp::Pow;
    case TokenKind::DotDot:     return BinaryOp::Concat;
    case TokenKind::Amp:        return f.has_bitwise_ops ? std::optional{BinaryOp::Band} : std::nullopt;
    case TokenKind::Pipe:       return f.has_bitwise_ops ? std::optional{BinaryOp::Bor} : std::nullopt;
    case TokenKind::Tilde:      return f.has_bitwise_ops ? std::optional{BinaryOp::Bxor} : std::nullopt;
    case TokenKind::ShiftLeft:  return f.has_bitwise_ops ? std::optional{BinaryOp::Shl} : std::nullopt;
    case TokenKind::ShiftRight: return f.has_bitwise_ops ? std::optional{BinaryOp::Shr} : std::nullopt;
    case TokenKind::EqualEqual:   return BinaryOp::Eq;
    case TokenKind::TildeEqual:   return BinaryOp::Ne;
    case TokenKind::Less:         return BinaryOp::Lt;
    case TokenKind::LessEqual:    return BinaryOp::Le;
    case TokenKind::Greater:      return BinaryOp::Gt;
    case TokenKind::GreaterEqual: return BinaryOp::Ge;
    case TokenKind::KwAnd:        return BinaryOp::And;
    case TokenKind::KwOr:         return BinaryOp::Or;
    default: return std::nullopt;
    }
}

std::pair<int, int> binop_precedence(BinaryOp op) noexcept {
    switch (op) {
    case BinaryOp::Or:  return {1, 1};
    case BinaryOp::And: return {2, 2};
    case BinaryOp::Eq: case BinaryOp::Ne:
    case BinaryOp::Lt: case BinaryOp::Le:
    case BinaryOp::Gt: case BinaryOp::Ge:
        return {3, 3};
    case BinaryOp::Bor:  return {4, 4};
    case BinaryOp::Bxor: return {5, 5};
    case BinaryOp::Band: return {6, 6};
    case BinaryOp::Shl: case BinaryOp::Shr: return {7, 7};
    case BinaryOp::Concat: return {8, 7};
    case BinaryOp::Add: case BinaryOp::Sub: return {9, 9};
    case BinaryOp::Mul: case BinaryOp::Div: case BinaryOp::IDiv: case BinaryOp::Mod:
        return {10, 10};
    case BinaryOp::Pow: return {12, 11};
    }
    return {0, 0};
}

std::optional<CompoundOp> token_to_compound(TokenKind k) noexcept {
    switch (k) {
    case TokenKind::PlusAssign:       return CompoundOp::Add;
    case TokenKind::MinusAssign:      return CompoundOp::Sub;
    case TokenKind::StarAssign:       return CompoundOp::Mul;
    case TokenKind::SlashAssign:      return CompoundOp::Div;
    case TokenKind::SlashSlashAssign: return CompoundOp::IDiv;
    case TokenKind::PercentAssign:    return CompoundOp::Mod;
    case TokenKind::CaretAssign:      return CompoundOp::Pow;
    case TokenKind::DotDotAssign:     return CompoundOp::Concat;
    default: return std::nullopt;
    }
}

bool is_lvalue_expr(const Expr* e) noexcept {
    if (!e) return false;
    return e->kind == Expr::Kind::Ident ||
           e->kind == Expr::Kind::Index ||
           e->kind == Expr::Kind::Member;
}

bool is_call_expr(const Expr* e) noexcept {
    if (!e) return false;
    return e->kind == Expr::Kind::Call || e->kind == Expr::Kind::MethodCall;
}

}

Parser::Parser(Lexer& lexer,
               const DialectFeatures& features,
               BumpArena& arena,
               StringInterner& interner,
               DiagnosticEngine& diag)
    : lexer_(lexer), features_(features), arena_(arena), interner_(interner), diag_(diag) {
    cur_ = lexer_.next_token();
    if (cur_.has_native_comment) chunk_native_ = true;
    next_ = lexer_.next_token();
    if (next_.has_native_comment) chunk_native_ = true;
}

void Parser::advance() {
    prev_ = cur_;
    cur_ = next_;
    next_ = lexer_.next_token();
    if (next_.has_native_comment) {
        chunk_native_ = true;
    }
}

bool Parser::match(TokenKind k) {
    if (check(k)) {
        advance();
        return true;
    }
    return false;
}

bool Parser::expect(TokenKind k, const char* msg) {
    if (check(k)) {
        advance();
        return true;
    }
    diag_.error(cur_.span, msg);
    return false;
}

bool Parser::is_block_follow() const noexcept {
    switch (cur_.kind) {
    case TokenKind::Eof:
    case TokenKind::KwElse:
    case TokenKind::KwElseif:
    case TokenKind::KwEnd:
    case TokenKind::KwUntil:
        return true;
    default:
        return false;
    }
}

AstChunk Parser::parse_chunk() {
    AstChunk chunk;
    chunk.root = parse_block();
    chunk.has_native_flag = chunk_native_;
    if (!check(TokenKind::Eof)) {
        diag_.error(cur_.span, "unexpected token after end of chunk");
    }
    return chunk;
}

Stmt* Parser::parse_block() {
    SourceSpan start_span = cur_.span;
    std::vector<Stmt*> stmts;
    while (!is_block_follow()) {
        if (match(TokenKind::Semicolon)) {
            continue;
        }
        Stmt* s = parse_stmt();
        if (s && s->kind != Stmt::Kind::Empty) {
            stmts.push_back(s);
        }
        if (s && (s->kind == Stmt::Kind::Return || s->kind == Stmt::Kind::Break ||
                  s->kind == Stmt::Kind::Continue)) {
            match(TokenKind::Semicolon);
            if (!is_block_follow() && features_.dialect != TargetDialect::Luau) {
            }
            break;
        }
    }
    auto* blk = arena_.make<Stmt>();
    blk->kind = Stmt::Kind::Block;
    blk->span = start_span;
    blk->block.stmts = arena_.copy_span<Stmt*>(stmts);
    return blk;
}

void Parser::skip_attribute_list(bool& is_native) {
    while (features_.has_attributes && check(TokenKind::At)) {
        advance();
        if (check(TokenKind::Ident)) {
            if (cur_.lexeme == "native") {
                is_native = true;
            }
            advance();
        } else {
            diag_.error(cur_.span, "expected attribute name after '@'");
        }
    }
}

void Parser::skip_generic_params() {
    if (!features_.has_type_annotations || !check(TokenKind::Less)) return;
    int depth = 0;
    do {
        if (check(TokenKind::Less)) ++depth;
        else if (check(TokenKind::Greater)) --depth;
        else if (check(TokenKind::ShiftRight)) depth -= 2;
        if (check(TokenKind::Eof)) break;
        advance();
    } while (depth > 0);
}

void Parser::skip_type_annotation() {
    if (!features_.has_type_annotations) return;
    int paren = 0;
    int brace = 0;
    int angle = 0;
    int brack = 0;

    auto at_top = [&]() {
        return paren == 0 && brace == 0 && angle == 0 && brack == 0;
    };

    bool need_atom = true;
    while (!check(TokenKind::Eof)) {
        TokenKind k = cur_.kind;
        if (at_top()) {
            if (!need_atom) {
                if (k == TokenKind::Pipe || k == TokenKind::Amp || k == TokenKind::Arrow) {
                    need_atom = true;
                    advance();
                    continue;
                }
                if (k == TokenKind::Question) {
                    advance();
                    continue;
                }
                if (k == TokenKind::Dot) {
                    need_atom = true;
                    advance();
                    continue;
                }
                if (k == TokenKind::Less) {
                    skip_generic_params();
                    continue;
                }
                break;
            }
        }

        if (k == TokenKind::LParen) {
            ++paren;
            need_atom = false;
            advance();
        } else if (k == TokenKind::RParen) {
            if (paren == 0) break;
            --paren;
            need_atom = false;
            advance();
        } else if (k == TokenKind::LBrace) {
            ++brace;
            need_atom = false;
            advance();
        } else if (k == TokenKind::RBrace) {
            if (brace == 0) break;
            --brace;
            need_atom = false;
            advance();
        } else if (k == TokenKind::LBracket) {
            ++brack;
            need_atom = false;
            advance();
        } else if (k == TokenKind::RBracket) {
            if (brack == 0) break;
            --brack;
            need_atom = false;
            advance();
        } else if (k == TokenKind::Less) {
            ++angle;
            need_atom = true;
            advance();
        } else if (k == TokenKind::Greater) {
            if (angle == 0) break;
            --angle;
            need_atom = false;
            advance();
        } else if (k == TokenKind::ShiftRight && angle >= 2) {
            angle -= 2;
            need_atom = false;
            advance();
        } else if (k == TokenKind::Ident && cur_.lexeme == "typeof" && peek_kind() == TokenKind::LParen) {
            advance();
            advance();
            int p = 1;
            while (!check(TokenKind::Eof) && p > 0) {
                if (check(TokenKind::LParen)) ++p;
                else if (check(TokenKind::RParen)) --p;
                advance();
            }
            need_atom = false;
        } else if (k == TokenKind::Ident || k == TokenKind::String || k == TokenKind::KwNil ||
                   k == TokenKind::KwTrue || k == TokenKind::KwFalse || k == TokenKind::DotDotDot) {
            need_atom = false;
            advance();
        } else if (k == TokenKind::Pipe || k == TokenKind::Amp || k == TokenKind::Arrow) {
            need_atom = true;
            advance();
        } else if (!at_top()) {
            advance();
        } else {
            break;
        }
    }
}

void Parser::skip_type_pack_or_single() {
    skip_type_annotation();
}

void Parser::skip_luau_type_stmt() {
    if (check(TokenKind::Ident) && cur_.lexeme == "export") {
        advance();
    }
    advance();
    if (check(TokenKind::Ident)) advance();
    skip_generic_params();
    if (match(TokenKind::Assign)) {
        skip_type_annotation();
    }
}

Stmt* Parser::parse_stmt() {
    VexDirective dir = cur_.pending_directive;
    bool is_native = false;
    if (features_.has_attributes && check(TokenKind::At)) {
        skip_attribute_list(is_native);
    }

    if (features_.has_type_annotations && check(TokenKind::Ident)) {
        if (cur_.lexeme == "type" && peek_kind() == TokenKind::Ident) {
            SourceSpan sp = cur_.span;
            skip_luau_type_stmt();
            auto* s = arena_.make<Stmt>();
            s->kind = Stmt::Kind::Empty;
            s->span = sp;
            return s;
        }
        if (cur_.lexeme == "export" && peek_kind() == TokenKind::Ident) {
            SourceSpan sp = cur_.span;
            advance();
            if (check(TokenKind::Ident) && cur_.lexeme == "type" && peek_kind() == TokenKind::Ident) {
                skip_luau_type_stmt();
                auto* s = arena_.make<Stmt>();
                s->kind = Stmt::Kind::Empty;
                s->span = sp;
                return s;
            }
            auto* id = arena_.make<Expr>();
            id->kind = Expr::Kind::Ident;
            id->span = sp;
            id->ident = interner_.intern("export");
            Expr* suff = parse_suffixed_expr(id);
            if (is_call_expr(suff)) {
                auto* es = arena_.make<Stmt>();
                es->kind = Stmt::Kind::ExprStmt;
                es->span = sp;
                es->expr_stmt = suff;
                return es;
            }
            std::vector<Expr*> targets{suff};
            while (match(TokenKind::Comma)) {
                targets.push_back(parse_prefix_expr());
            }
            expect(TokenKind::Assign, "expected '=' in assignment");
            auto vals = parse_expr_list();
            auto* as = arena_.make<Stmt>();
            as->kind = Stmt::Kind::Assign;
            as->span = sp;
            as->assign.targets = arena_.copy_span<Expr*>(targets);
            as->assign.values = vals;
            return as;
        }
    }

    if (features_.has_continue_soft_kw && check(TokenKind::Ident) && cur_.lexeme == "continue") {
        TokenKind nk = peek_kind();
        bool looks_like_var = (nk == TokenKind::Assign || nk == TokenKind::LParen ||
                               nk == TokenKind::LBracket || nk == TokenKind::Dot ||
                               nk == TokenKind::Colon || nk == TokenKind::Comma ||
                               token_to_compound(nk).has_value());
        if (!looks_like_var && loop_depth_ > 0) {
            SourceSpan sp = cur_.span;
            advance();
            auto* s = arena_.make<Stmt>();
            s->kind = Stmt::Kind::Continue;
            s->span = sp;
            return s;
        }
    }

    switch (cur_.kind) {
    case TokenKind::KwLocal:
        return parse_local_stmt(dir, is_native);

    case TokenKind::KwFunction:
        return parse_function_stmt(false, dir, is_native);

    case TokenKind::KwIf:
        return parse_if_stmt();

    case TokenKind::KwWhile: {
        SourceSpan sp = cur_.span;
        advance();
        Expr* cond = parse_expr();
        expect(TokenKind::KwDo, "expected 'do' after while condition");
        ++loop_depth_;
        Stmt* body = parse_block();
        --loop_depth_;
        expect(TokenKind::KwEnd, "expected 'end' to close while");
        auto* s = arena_.make<Stmt>();
        s->kind = Stmt::Kind::While;
        s->span = sp;
        s->while_stmt = {cond, body};
        return s;
    }

    case TokenKind::KwRepeat: {
        SourceSpan sp = cur_.span;
        advance();
        ++loop_depth_;
        Stmt* body = parse_block();
        --loop_depth_;
        expect(TokenKind::KwUntil, "expected 'until' after repeat body");
        Expr* cond = parse_expr();
        auto* s = arena_.make<Stmt>();
        s->kind = Stmt::Kind::Repeat;
        s->span = sp;
        s->repeat_stmt = {body, cond};
        return s;
    }

    case TokenKind::KwDo: {
        SourceSpan sp = cur_.span;
        advance();
        Stmt* body = parse_block();
        expect(TokenKind::KwEnd, "expected 'end' to close do block");
        auto* s = arena_.make<Stmt>();
        s->kind = Stmt::Kind::Do;
        s->span = sp;
        s->do_stmt.body = body;
        return s;
    }

    case TokenKind::KwFor:
        return parse_for_stmt();

    case TokenKind::KwReturn:
        return parse_return_stmt();

    case TokenKind::KwBreak: {
        SourceSpan sp = cur_.span;
        advance();
        auto* s = arena_.make<Stmt>();
        s->kind = Stmt::Kind::Break;
        s->span = sp;
        return s;
    }

    case TokenKind::KwGoto: {
        SourceSpan sp = cur_.span;
        advance();
        SymbolId lbl{};
        if (check(TokenKind::Ident)) {
            lbl = interner_.intern(cur_.lexeme);
            advance();
        } else {
            diag_.error(cur_.span, "expected label name after 'goto'");
        }
        auto* s = arena_.make<Stmt>();
        s->kind = Stmt::Kind::Goto;
        s->span = sp;
        s->label = lbl;
        return s;
    }

    case TokenKind::DoubleColon: {
        SourceSpan sp = cur_.span;
        advance();
        SymbolId lbl{};
        if (check(TokenKind::Ident)) {
            lbl = interner_.intern(cur_.lexeme);
            advance();
        } else {
            diag_.error(cur_.span, "expected label name");
        }
        expect(TokenKind::DoubleColon, "expected '::' after label name");
        auto* s = arena_.make<Stmt>();
        s->kind = Stmt::Kind::Label;
        s->span = sp;
        s->label = lbl;
        return s;
    }

    default:
        return parse_expr_or_assign_stmt();
    }
}

Stmt* Parser::parse_local_stmt(VexDirective dir, bool is_native) {
    SourceSpan sp = cur_.span;
    advance();

    if (check(TokenKind::KwFunction)) {
        return parse_function_stmt(true, dir, is_native);
    }

    std::vector<LocalDeclItem> vars;
    do {
        if (!check(TokenKind::Ident)) {
            diag_.error(cur_.span, "expected local variable name");
            break;
        }
        LocalDeclItem item;
        item.name = interner_.intern(cur_.lexeme);
        item.span = cur_.span;
        advance();

        if (features_.has_close_const_attrs && match(TokenKind::Less)) {
            if (check(TokenKind::Ident)) {
                if (cur_.lexeme == "const") item.attr = LocalAttr::Const;
                else if (cur_.lexeme == "close") item.attr = LocalAttr::Close;
                advance();
            }
            expect(TokenKind::Greater, "expected '>' after local attribute");
        }

        if (features_.has_type_annotations && match(TokenKind::Colon)) {
            skip_type_annotation();
        }

        vars.push_back(item);
    } while (match(TokenKind::Comma));

    std::span<Expr*> values;
    if (match(TokenKind::Assign)) {
        values = parse_expr_list();
    }

    auto* s = arena_.make<Stmt>();
    s->kind = Stmt::Kind::Local;
    s->span = sp;
    s->local.vars = arena_.copy_span<LocalDeclItem>(vars);
    s->local.values = values;
    return s;
}

Stmt* Parser::parse_if_stmt() {
    SourceSpan sp = cur_.span;
    advance();

    std::vector<IfBranch> branches;
    Expr* cond = parse_expr();
    expect(TokenKind::KwThen, "expected 'then' after if condition");
    Stmt* body = parse_block();
    branches.push_back(IfBranch{cond, body});

    while (match(TokenKind::KwElseif)) {
        Expr* econd = parse_expr();
        expect(TokenKind::KwThen, "expected 'then' after elseif condition");
        Stmt* ebody = parse_block();
        branches.push_back(IfBranch{econd, ebody});
    }

    Stmt* else_body = nullptr;
    if (match(TokenKind::KwElse)) {
        else_body = parse_block();
    }
    expect(TokenKind::KwEnd, "expected 'end' to close if statement");

    auto* s = arena_.make<Stmt>();
    s->kind = Stmt::Kind::If;
    s->span = sp;
    s->if_stmt.branches = arena_.copy_span<IfBranch>(branches);
    s->if_stmt.else_body = else_body;
    return s;
}

Stmt* Parser::parse_for_stmt() {
    SourceSpan sp = cur_.span;
    advance();

    if (!check(TokenKind::Ident)) {
        diag_.error(cur_.span, "expected loop variable name");
        auto* e = arena_.make<Stmt>();
        e->kind = Stmt::Kind::Empty;
        return e;
    }

    SymbolId first_var = interner_.intern(cur_.lexeme);
    advance();
    if (features_.has_type_annotations && match(TokenKind::Colon)) {
        skip_type_annotation();
    }

    if (match(TokenKind::Assign)) {
        Expr* start = parse_expr();
        expect(TokenKind::Comma, "expected ',' in numeric for");
        Expr* stop = parse_expr();
        Expr* step = nullptr;
        if (match(TokenKind::Comma)) {
            step = parse_expr();
        }
        expect(TokenKind::KwDo, "expected 'do' in numeric for");
        ++loop_depth_;
        Stmt* body = parse_block();
        --loop_depth_;
        expect(TokenKind::KwEnd, "expected 'end' after numeric for");

        auto* s = arena_.make<Stmt>();
        s->kind = Stmt::Kind::ForNum;
        s->span = sp;
        s->for_num = {first_var, start, stop, step, body};
        return s;
    }

    std::vector<SymbolId> vars{first_var};
    while (match(TokenKind::Comma)) {
        if (!check(TokenKind::Ident)) {
            diag_.error(cur_.span, "expected variable name in generic for");
            break;
        }
        vars.push_back(interner_.intern(cur_.lexeme));
        advance();
        if (features_.has_type_annotations && match(TokenKind::Colon)) {
            skip_type_annotation();
        }
    }
    expect(TokenKind::KwIn, "expected 'in' in generic for");
    std::span<Expr*> iters = parse_expr_list();
    expect(TokenKind::KwDo, "expected 'do' in generic for");
    ++loop_depth_;
    Stmt* body = parse_block();
    --loop_depth_;
    expect(TokenKind::KwEnd, "expected 'end' after generic for");

    auto* s = arena_.make<Stmt>();
    s->kind = Stmt::Kind::ForGen;
    s->span = sp;
    s->for_gen.vars = arena_.copy_span<SymbolId>(vars);
    s->for_gen.iters = iters;
    s->for_gen.body = body;
    return s;
}

Stmt* Parser::parse_function_stmt(bool is_local, VexDirective dir, bool is_native) {
    SourceSpan sp = cur_.span;
    advance();

    std::vector<SymbolId> names;
    bool is_method = false;

    if (check(TokenKind::Ident)) {
        names.push_back(interner_.intern(cur_.lexeme));
        advance();
    } else {
        diag_.error(cur_.span, "expected function name");
    }

    if (!is_local) {
        while (match(TokenKind::Dot)) {
            if (check(TokenKind::Ident)) {
                names.push_back(interner_.intern(cur_.lexeme));
                advance();
            } else {
                diag_.error(cur_.span, "expected field name after '.'");
                break;
            }
        }
        if (match(TokenKind::Colon)) {
            is_method = true;
            if (check(TokenKind::Ident)) {
                names.push_back(interner_.intern(cur_.lexeme));
                advance();
            } else {
                diag_.error(cur_.span, "expected method name after ':'");
            }
        }
    }

    FunctionBody body = parse_function_body(is_method, dir, is_native);
    auto* s = arena_.make<Stmt>();
    s->kind = Stmt::Kind::FunctionDecl;
    s->span = sp;
    s->func_decl.is_local = is_local;
    s->func_decl.is_method = is_method;
    s->func_decl.name_parts = arena_.copy_span<SymbolId>(names);
    s->func_decl.func = body;
    return s;
}

FunctionBody Parser::parse_function_body(bool has_self, VexDirective dir, bool is_native) {
    skip_generic_params();
    expect(TokenKind::LParen, "expected '(' for parameter list");

    std::vector<ParamDecl> params;
    if (has_self) {
        params.push_back(ParamDecl{interner_.intern("self"), prev_.span});
    }

    bool has_vararg = false;
    if (!check(TokenKind::RParen)) {
        do {
            if (match(TokenKind::DotDotDot)) {
                has_vararg = true;
                if (features_.has_type_annotations && match(TokenKind::Colon)) {
                    skip_type_pack_or_single();
                }
                break;
            }
            if (check(TokenKind::Ident)) {
                ParamDecl p;
                p.name = interner_.intern(cur_.lexeme);
                p.span = cur_.span;
                advance();
                if (features_.has_type_annotations && match(TokenKind::Colon)) {
                    skip_type_annotation();
                }
                params.push_back(p);
            } else {
                diag_.error(cur_.span, "expected parameter name or '...'");
                break;
            }
        } while (match(TokenKind::Comma));
    }
    expect(TokenKind::RParen, "expected ')' after parameter list");

    if (features_.has_type_annotations && match(TokenKind::Colon)) {
        skip_type_pack_or_single();
    }

    int saved_loop_depth = loop_depth_;
    loop_depth_ = 0;
    Stmt* body = parse_block();
    loop_depth_ = saved_loop_depth;
    expect(TokenKind::KwEnd, "expected 'end' to close function body");

    FunctionBody fb;
    fb.params = arena_.copy_span<ParamDecl>(params);
    fb.has_vararg = has_vararg;
    fb.body = body;
    fb.is_native = is_native;
    fb.directive = dir;
    return fb;
}

Stmt* Parser::parse_return_stmt() {
    SourceSpan sp = cur_.span;
    advance();
    std::span<Expr*> values;
    if (!is_block_follow() && !check(TokenKind::Semicolon)) {
        values = parse_expr_list();
    }
    auto* s = arena_.make<Stmt>();
    s->kind = Stmt::Kind::Return;
    s->span = sp;
    s->ret.values = values;
    return s;
}

Stmt* Parser::parse_expr_or_assign_stmt() {
    SourceSpan sp = cur_.span;
    Expr* first = parse_prefix_expr();
    if (!first) {
        advance();
        auto* s = arena_.make<Stmt>();
        s->kind = Stmt::Kind::Empty;
        return s;
    }

    if (auto cop = token_to_compound(cur_.kind)) {
        if (!is_lvalue_expr(first)) {
            diag_.error(first->span, "invalid left-hand side for compound assignment");
        }
        advance();
        Expr* rhs = parse_expr();
        auto* s = arena_.make<Stmt>();
        s->kind = Stmt::Kind::CompoundAssign;
        s->span = sp;
        s->compound = {*cop, first, rhs};
        return s;
    }

    if (check(TokenKind::Comma) || check(TokenKind::Assign)) {
        std::vector<Expr*> targets{first};
        if (!is_lvalue_expr(first)) {
            diag_.error(first->span, "invalid assignment target");
        }
        while (match(TokenKind::Comma)) {
            Expr* t = parse_prefix_expr();
            if (!is_lvalue_expr(t)) {
                diag_.error(t ? t->span : cur_.span, "invalid assignment target");
            }
            targets.push_back(t);
        }
        expect(TokenKind::Assign, "expected '=' in assignment");
        std::span<Expr*> values = parse_expr_list();

        auto* s = arena_.make<Stmt>();
        s->kind = Stmt::Kind::Assign;
        s->span = sp;
        s->assign.targets = arena_.copy_span<Expr*>(targets);
        s->assign.values = values;
        return s;
    }

    if (!is_call_expr(first)) {
        diag_.error(sp, "expected function call or assignment statement");
    }
    auto* s = arena_.make<Stmt>();
    s->kind = Stmt::Kind::ExprStmt;
    s->span = sp;
    s->expr_stmt = first;
    return s;
}

std::span<Expr*> Parser::parse_expr_list() {
    std::vector<Expr*> list;
    list.push_back(parse_expr());
    while (match(TokenKind::Comma)) {
        list.push_back(parse_expr());
    }
    return arena_.copy_span<Expr*>(list);
}

Expr* Parser::parse_expr(int min_prec) {
    Expr* lhs = nullptr;

    if (check(TokenKind::Minus) || check(TokenKind::KwNot) || check(TokenKind::Hash) ||
        (features_.has_bitwise_ops && check(TokenKind::Tilde))) {
        SourceSpan sp = cur_.span;
        UnaryOp op = UnaryOp::Neg;
        if (check(TokenKind::KwNot)) op = UnaryOp::Not;
        else if (check(TokenKind::Hash)) op = UnaryOp::Len;
        else if (check(TokenKind::Tilde)) op = UnaryOp::Bnot;
        advance();
        Expr* operand = parse_expr(11);
        lhs = arena_.make<Expr>();
        lhs->kind = Expr::Kind::Unary;
        lhs->span = sp;
        lhs->unary = {op, operand};
    } else {
        lhs = parse_primary_expr();
    }

    while (true) {
        auto bop = token_to_binop(cur_.kind, features_);
        if (!bop) break;
        auto [lprec, rprec] = binop_precedence(*bop);
        if (lprec < min_prec) break;

        SourceSpan sp = cur_.span;
        advance();
        Expr* rhs = parse_expr(rprec);
        Expr* bin = arena_.make<Expr>();
        bin->kind = Expr::Kind::Binary;
        bin->span = sp;
        bin->binary = {*bop, lhs, rhs};
        lhs = bin;
    }

    return lhs;
}

Expr* Parser::parse_primary_expr() {
    SourceSpan sp = cur_.span;

    if (match(TokenKind::KwNil)) {
        auto* e = arena_.make<Expr>();
        e->kind = Expr::Kind::Nil;
        e->span = sp;
        return e;
    }
    if (match(TokenKind::KwTrue)) {
        auto* e = arena_.make<Expr>();
        e->kind = Expr::Kind::Bool;
        e->span = sp;
        e->bool_val = true;
        return e;
    }
    if (match(TokenKind::KwFalse)) {
        auto* e = arena_.make<Expr>();
        e->kind = Expr::Kind::Bool;
        e->span = sp;
        e->bool_val = false;
        return e;
    }
    if (check(TokenKind::Number)) {
        auto* e = arena_.make<Expr>();
        e->kind = Expr::Kind::Number;
        e->span = sp;
        e->num = {cur_.number_val, cur_.int_val, cur_.is_int};
        advance();
        return e;
    }
    if (check(TokenKind::String)) {
        auto* e = arena_.make<Expr>();
        e->kind = Expr::Kind::String;
        e->span = sp;
        e->str_val = cur_.decoded;
        advance();
        return e;
    }
    if (check(TokenKind::InterpSimple)) {
        auto* e = arena_.make<Expr>();
        e->kind = Expr::Kind::String;
        e->span = sp;
        e->str_val = cur_.decoded;
        advance();
        return e;
    }
    if (check(TokenKind::InterpBegin)) {
        return parse_interp_string();
    }
    if (match(TokenKind::DotDotDot)) {
        auto* e = arena_.make<Expr>();
        e->kind = Expr::Kind::Vararg;
        e->span = sp;
        return e;
    }
    if (check(TokenKind::LBrace)) {
        return parse_table_ctor();
    }
    if (check(TokenKind::KwFunction)) {
        VexDirective dir = cur_.pending_directive;
        advance();
        auto* e = arena_.make<Expr>();
        e->kind = Expr::Kind::Function;
        e->span = sp;
        e->func = parse_function_body(false, dir, false);
        return e;
    }
    if (features_.has_if_expression && check(TokenKind::KwIf)) {
        return parse_if_expr();
    }

    return parse_prefix_expr();
}

Expr* Parser::parse_prefix_expr() {
    SourceSpan sp = cur_.span;
    Expr* base = nullptr;

    if (match(TokenKind::LParen)) {
        Expr* inner = parse_expr();
        expect(TokenKind::RParen, "expected ')'");
        base = arena_.make<Expr>();
        base->kind = Expr::Kind::Paren;
        base->span = sp;
        base->inner = inner;
    } else if (check(TokenKind::Ident)) {
        base = arena_.make<Expr>();
        base->kind = Expr::Kind::Ident;
        base->span = sp;
        base->ident = interner_.intern(cur_.lexeme);
        advance();
    } else {
        diag_.error(cur_.span, "unexpected token in expression");
        auto* nil_e = arena_.make<Expr>();
        nil_e->kind = Expr::Kind::Nil;
        nil_e->span = sp;
        return nil_e;
    }

    return parse_suffixed_expr(base);
}

Expr* Parser::parse_suffixed_expr(Expr* base) {
    while (true) {
        if (match(TokenKind::Dot)) {
            SourceSpan sp = prev_.span;
            if (!check(TokenKind::Ident)) {
                diag_.error(cur_.span, "expected field identifier after '.'");
                break;
            }
            SymbolId field = interner_.intern(cur_.lexeme);
            advance();
            auto* mem = arena_.make<Expr>();
            mem->kind = Expr::Kind::Member;
            mem->span = sp;
            mem->member = {base, field};
            base = mem;
        } else if (match(TokenKind::LBracket)) {
            SourceSpan sp = prev_.span;
            Expr* idx = parse_expr();
            expect(TokenKind::RBracket, "expected ']'");
            auto* ix = arena_.make<Expr>();
            ix->kind = Expr::Kind::Index;
            ix->span = sp;
            ix->index = {base, idx};
            base = ix;
        } else if (match(TokenKind::Colon)) {
            SourceSpan sp = prev_.span;
            if (!check(TokenKind::Ident)) {
                diag_.error(cur_.span, "expected method name after ':'");
                break;
            }
            SymbolId method = interner_.intern(cur_.lexeme);
            advance();
            std::span<Expr*> args = parse_call_args();
            auto* mc = arena_.make<Expr>();
            mc->kind = Expr::Kind::MethodCall;
            mc->span = sp;
            mc->method_call = {base, method, args};
            base = mc;
        } else if (check(TokenKind::LParen) || check(TokenKind::LBrace) || check(TokenKind::String)) {
            SourceSpan sp = cur_.span;
            std::span<Expr*> args = parse_call_args();
            auto* c = arena_.make<Expr>();
            c->kind = Expr::Kind::Call;
            c->span = sp;
            c->call = {base, args};
            base = c;
        } else if (features_.has_type_annotations && match(TokenKind::DoubleColon)) {
            skip_type_annotation();
        } else {
            break;
        }
    }
    return base;
}

std::span<Expr*> Parser::parse_call_args() {
    if (match(TokenKind::LParen)) {
        std::span<Expr*> args;
        if (!check(TokenKind::RParen)) {
            args = parse_expr_list();
        }
        expect(TokenKind::RParen, "expected ')' after arguments");
        return args;
    }
    if (check(TokenKind::LBrace)) {
        Expr* tbl = parse_table_ctor();
        return arena_.copy_span<Expr*>(std::span<Expr*>{&tbl, 1});
    }
    if (check(TokenKind::String)) {
        auto* str = arena_.make<Expr>();
        str->kind = Expr::Kind::String;
        str->span = cur_.span;
        str->str_val = cur_.decoded;
        advance();
        return arena_.copy_span<Expr*>(std::span<Expr*>{&str, 1});
    }
    diag_.error(cur_.span, "expected function arguments");
    return {};
}

Expr* Parser::parse_table_ctor() {
    SourceSpan sp = cur_.span;
    expect(TokenKind::LBrace, "expected '{'");
    std::vector<TableField> fields;

    while (!check(TokenKind::RBrace) && !check(TokenKind::Eof)) {
        TableField f;
        if (match(TokenKind::LBracket)) {
            f.kind = TableField::Kind::Indexed;
            f.key = parse_expr();
            expect(TokenKind::RBracket, "expected ']'");
            expect(TokenKind::Assign, "expected '='");
            f.value = parse_expr();
        } else if (check(TokenKind::Ident) && peek_kind() == TokenKind::Assign) {
            f.kind = TableField::Kind::Record;
            f.name = interner_.intern(cur_.lexeme);
            advance();
            advance();
            f.value = parse_expr();
        } else {
            f.kind = TableField::Kind::Array;
            f.value = parse_expr();
        }
        fields.push_back(f);
        if (!match(TokenKind::Comma) && !match(TokenKind::Semicolon)) {
            break;
        }
    }
    expect(TokenKind::RBrace, "expected '}'");

    auto* t = arena_.make<Expr>();
    t->kind = Expr::Kind::Table;
    t->span = sp;
    t->table.fields = arena_.copy_span<TableField>(fields);
    return t;
}

Expr* Parser::parse_if_expr() {
    SourceSpan sp = cur_.span;
    advance();

    std::vector<IfExprBranch> branches;
    Expr* cond = parse_expr();
    expect(TokenKind::KwThen, "expected 'then' in if-expression");
    Expr* val = parse_expr();
    branches.push_back(IfExprBranch{cond, val});

    while (match(TokenKind::KwElseif)) {
        Expr* ec = parse_expr();
        expect(TokenKind::KwThen, "expected 'then' in elseif-expression");
        Expr* ev = parse_expr();
        branches.push_back(IfExprBranch{ec, ev});
    }

    expect(TokenKind::KwElse, "expected 'else' in if-expression");
    Expr* else_val = parse_expr();

    auto* e = arena_.make<Expr>();
    e->kind = Expr::Kind::IfExpr;
    e->span = sp;
    e->if_expr.branches = arena_.copy_span<IfExprBranch>(branches);
    e->if_expr.else_expr = else_val;
    return e;
}

Expr* Parser::parse_interp_string() {
    SourceSpan sp = cur_.span;
    std::vector<InterpPart> parts;

    std::string_view first_lit = cur_.decoded;
    advance();
    Expr* first_expr = parse_expr();
    parts.push_back(InterpPart{first_lit, first_expr});

    while (check(TokenKind::InterpMid)) {
        std::string_view mid_lit = cur_.decoded;
        advance();
        Expr* mid_expr = parse_expr();
        parts.push_back(InterpPart{mid_lit, mid_expr});
    }

    if (check(TokenKind::InterpEnd)) {
        parts.push_back(InterpPart{cur_.decoded, nullptr});
        advance();
    } else {
        diag_.error(cur_.span, "expected closing backtick in interpolated string");
    }

    auto* e = arena_.make<Expr>();
    e->kind = Expr::Kind::InterpString;
    e->span = sp;
    e->interp.parts = arena_.copy_span<InterpPart>(parts);
    return e;
}

}
