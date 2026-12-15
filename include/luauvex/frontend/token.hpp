#pragma once

#include "luauvex/core/diagnostics.hpp"

#include <cstdint>
#include <string_view>

namespace luauvex {

enum class TokenKind : uint16_t {
    Eof = 0,
    Invalid,

    Ident,
    Number,
    String,
    InterpBegin,
    InterpMid,
    InterpEnd,
    InterpSimple,

    KwAnd,
    KwBreak,
    KwDo,
    KwElse,
    KwElseif,
    KwEnd,
    KwFalse,
    KwFor,
    KwFunction,
    KwIf,
    KwIn,
    KwLocal,
    KwNil,
    KwNot,
    KwOr,
    KwRepeat,
    KwReturn,
    KwThen,
    KwTrue,
    KwUntil,
    KwWhile,

    KwGoto,

    Plus,
    Minus,
    Star,
    Slash,
    SlashSlash,
    Percent,
    Caret,
    Hash,
    Amp,
    Pipe,
    Tilde,
    ShiftLeft,
    ShiftRight,
    EqualEqual,
    TildeEqual,
    LessEqual,
    GreaterEqual,
    Less,
    Greater,
    Assign,
    LParen,
    RParen,
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    DoubleColon,
    Semicolon,
    Colon,
    Comma,
    Dot,
    DotDot,
    DotDotDot,
    Arrow,
    Question,
    At,

    PlusAssign,
    MinusAssign,
    StarAssign,
    SlashAssign,
    SlashSlashAssign,
    PercentAssign,
    CaretAssign,
    DotDotAssign,
};

enum class VexDirective : uint8_t {
    None = 0,
    Vm,
    Cff,
    Skip,
};

struct Token {
    TokenKind kind = TokenKind::Eof;
    SourceSpan span{};
    std::string_view lexeme;
    std::string_view decoded;
    double number_val = 0.0;
    int64_t int_val   = 0;
    bool is_int       = false;
    VexDirective pending_directive = VexDirective::None;
    bool has_native_comment        = false;
};

}
