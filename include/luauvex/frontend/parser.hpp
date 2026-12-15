#pragma once

#include "luauvex/core/arena.hpp"
#include "luauvex/core/diagnostics.hpp"
#include "luauvex/core/interner.hpp"
#include "luauvex/dialect/dialect.hpp"
#include "luauvex/frontend/ast.hpp"
#include "luauvex/frontend/lexer.hpp"

namespace luauvex {

class Parser {
public:
    Parser(Lexer& lexer,
           const DialectFeatures& features,
           BumpArena& arena,
           StringInterner& interner,
           DiagnosticEngine& diag);

    [[nodiscard]] AstChunk parse_chunk();

private:
    void advance();
    TokenKind peek_kind() const noexcept { return next_.kind; }
    bool check(TokenKind k) const noexcept { return cur_.kind == k; }
    bool match(TokenKind k);
    bool expect(TokenKind k, const char* msg);
    bool is_block_follow() const noexcept;

    Stmt* parse_block();
    Stmt* parse_stmt();
    Stmt* parse_local_stmt(VexDirective dir, bool is_native);
    Stmt* parse_if_stmt();
    Stmt* parse_for_stmt();
    Stmt* parse_function_stmt(bool is_local, VexDirective dir, bool is_native);
    Stmt* parse_return_stmt();
    Stmt* parse_expr_or_assign_stmt();
    void skip_luau_type_stmt();

    void skip_type_annotation();
    void skip_type_pack_or_single();
    void skip_generic_params();
    void skip_attribute_list(bool& is_native);

    Expr* parse_expr(int min_prec = 1);
    Expr* parse_prefix_expr();
    Expr* parse_primary_expr();
    Expr* parse_suffixed_expr(Expr* base);
    Expr* parse_table_ctor();
    FunctionBody parse_function_body(bool has_self, VexDirective dir, bool is_native);
    Expr* parse_if_expr();
    Expr* parse_interp_string();
    std::span<Expr*> parse_expr_list();
    std::span<Expr*> parse_call_args();

    Lexer& lexer_;
    const DialectFeatures& features_;
    BumpArena& arena_;
    StringInterner& interner_;
    DiagnosticEngine& diag_;

    Token cur_{};
    Token next_{};
    Token prev_{};
    bool chunk_native_ = false;
    int loop_depth_ = 0;
};

}
