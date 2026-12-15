#pragma once

#include "luauvex/core/diagnostics.hpp"
#include "luauvex/core/handle.hpp"
#include "luauvex/frontend/token.hpp"

#include <cstdint>
#include <span>
#include <string_view>

namespace luauvex {

struct Expr;
struct Stmt;

enum class UnaryOp : uint8_t {
    Neg,
    Not,
    Len,
    Bnot,
};

enum class BinaryOp : uint8_t {
    Add, Sub, Mul, Div, IDiv, Mod, Pow, Concat,
    Band, Bor, Bxor, Shl, Shr,
    Eq, Ne, Lt, Le, Gt, Ge,
    And, Or,
};

enum class CompoundOp : uint8_t {
    Add, Sub, Mul, Div, IDiv, Mod, Pow, Concat,
};

enum class LocalAttr : uint8_t {
    None = 0,
    Const,
    Close,
};

struct TableField {
    enum class Kind : uint8_t { Array, Record, Indexed };
    Kind kind = Kind::Array;
    SymbolId name{};
    Expr* key = nullptr;
    Expr* value = nullptr;
};

struct ParamDecl {
    SymbolId name{};
    SourceSpan span{};
};

struct FunctionBody {
    std::span<ParamDecl> params;
    bool has_vararg = false;
    Stmt* body = nullptr;
    bool is_native = false;
    VexDirective directive = VexDirective::None;
};

struct IfExprBranch {
    Expr* cond = nullptr;
    Expr* value = nullptr;
};

struct InterpPart {
    std::string_view literal;
    Expr* expr = nullptr;
};

struct Expr {
    enum class Kind : uint8_t {
        Nil,
        Bool,
        Number,
        String,
        Vararg,
        Ident,
        Unary,
        Binary,
        Table,
        Index,
        Member,
        Call,
        MethodCall,
        Function,
        IfExpr,
        InterpString,
        Paren,
    };

    Kind kind = Kind::Nil;
    SourceSpan span{};

    Expr() noexcept : bool_val(false) {}

    union {
        bool bool_val;
        struct {
            double number_val;
            int64_t int_val;
            bool is_int;
        } num;
        std::string_view str_val;
        SymbolId ident;
        struct {
            UnaryOp op;
            Expr* operand;
        } unary;
        struct {
            BinaryOp op;
            Expr* left;
            Expr* right;
        } binary;
        struct {
            std::span<TableField> fields;
        } table;
        struct {
            Expr* base;
            Expr* index;
        } index;
        struct {
            Expr* base;
            SymbolId field;
        } member;
        struct {
            Expr* callee;
            std::span<Expr*> args;
        } call;
        struct {
            Expr* object;
            SymbolId method;
            std::span<Expr*> args;
        } method_call;
        FunctionBody func;
        struct {
            std::span<IfExprBranch> branches;
            Expr* else_expr;
        } if_expr;
        struct {
            std::span<InterpPart> parts;
        } interp;
        Expr* inner;
    };
};

struct LocalDeclItem {
    SymbolId name{};
    LocalAttr attr = LocalAttr::None;
    SourceSpan span{};
};

struct IfBranch {
    Expr* cond = nullptr;
    Stmt* body = nullptr;
};

struct Stmt {
    enum class Kind : uint8_t {
        Block,
        Local,
        Assign,
        CompoundAssign,
        ExprStmt,
        Do,
        While,
        Repeat,
        If,
        ForNum,
        ForGen,
        FunctionDecl,
        Return,
        Break,
        Continue,
        Goto,
        Label,
        Empty,
    };

    Kind kind = Kind::Empty;
    SourceSpan span{};

    Stmt() noexcept : expr_stmt(nullptr) {}

    union {
        struct {
            std::span<Stmt*> stmts;
        } block;
        struct {
            std::span<LocalDeclItem> vars;
            std::span<Expr*> values;
        } local;
        struct {
            std::span<Expr*> targets;
            std::span<Expr*> values;
        } assign;
        struct {
            CompoundOp op;
            Expr* target;
            Expr* value;
        } compound;
        Expr* expr_stmt;
        struct {
            Stmt* body;
        } do_stmt;
        struct {
            Expr* cond;
            Stmt* body;
        } while_stmt;
        struct {
            Stmt* body;
            Expr* cond;
        } repeat_stmt;
        struct {
            std::span<IfBranch> branches;
            Stmt* else_body;
        } if_stmt;
        struct {
            SymbolId var;
            Expr* start;
            Expr* stop;
            Expr* step;
            Stmt* body;
        } for_num;
        struct {
            std::span<SymbolId> vars;
            std::span<Expr*> iters;
            Stmt* body;
        } for_gen;
        struct {
            bool is_local;
            bool is_method;
            std::span<SymbolId> name_parts;
            FunctionBody func;
        } func_decl;
        struct {
            std::span<Expr*> values;
        } ret;
        SymbolId label;
    };
};

struct AstChunk {
    Stmt* root = nullptr;
    bool has_native_flag = false;
};

}
