#include "luauvex/frontend/lexer.hpp"

#include <cctype>
#include <charconv>
#include <cmath>
#include <cstdlib>
#include <string>

namespace luauvex {

namespace {

bool is_ident_start(char c) noexcept {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}

bool is_ident_char(char c) noexcept {
    return is_ident_start(c) || (c >= '0' && c <= '9');
}

bool is_hex_digit(char c) noexcept {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

int hex_val(char c) noexcept {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return 0;
}

void append_utf8(std::string& out, uint32_t cp) {
    if (cp <= 0x7F) {
        out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FF) {
        out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp <= 0xFFFF) {
        out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp <= 0x10FFFF) {
        out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
}

TokenKind match_keyword(std::string_view s, const DialectFeatures& f) noexcept {
    if (s == "and") return TokenKind::KwAnd;
    if (s == "break") return TokenKind::KwBreak;
    if (s == "do") return TokenKind::KwDo;
    if (s == "else") return TokenKind::KwElse;
    if (s == "elseif") return TokenKind::KwElseif;
    if (s == "end") return TokenKind::KwEnd;
    if (s == "false") return TokenKind::KwFalse;
    if (s == "for") return TokenKind::KwFor;
    if (s == "function") return TokenKind::KwFunction;
    if (s == "if") return TokenKind::KwIf;
    if (s == "in") return TokenKind::KwIn;
    if (s == "local") return TokenKind::KwLocal;
    if (s == "nil") return TokenKind::KwNil;
    if (s == "not") return TokenKind::KwNot;
    if (s == "or") return TokenKind::KwOr;
    if (s == "repeat") return TokenKind::KwRepeat;
    if (s == "return") return TokenKind::KwReturn;
    if (s == "then") return TokenKind::KwThen;
    if (s == "true") return TokenKind::KwTrue;
    if (s == "until") return TokenKind::KwUntil;
    if (s == "while") return TokenKind::KwWhile;
    if (f.has_goto && s == "goto") return TokenKind::KwGoto;
    return TokenKind::Ident;
}

}

Lexer::Lexer(std::string_view source,
             const DialectFeatures& features,
             BumpArena& arena,
             DiagnosticEngine& diag)
    : source_(source), features_(features), arena_(arena), diag_(diag) {
    if (source_.size() >= 3 &&
        static_cast<unsigned char>(source_[0]) == 0xEF &&
        static_cast<unsigned char>(source_[1]) == 0xBB &&
        static_cast<unsigned char>(source_[2]) == 0xBF) {
        pos_ = 3;
    }
}

char Lexer::peek(size_t ahead) const noexcept {
    if (pos_ + ahead >= source_.size()) return '\0';
    return source_[pos_ + ahead];
}

char Lexer::advance() noexcept {
    if (pos_ >= source_.size()) return '\0';
    char c = source_[pos_++];
    if (c == '\n') {
        ++line_;
        col_ = 1;
    } else {
        ++col_;
    }
    return c;
}

bool Lexer::at_end() const noexcept {
    return pos_ >= source_.size();
}

SourceSpan Lexer::make_span(uint32_t start_off, uint32_t start_line, uint32_t start_col) const noexcept {
    return SourceSpan{start_off, static_cast<uint32_t>(pos_ - start_off), start_line, start_col};
}

int Lexer::check_long_bracket() const noexcept {
    if (peek(0) != '[') return -1;
    size_t i = 1;
    while (peek(i) == '=') {
        ++i;
    }
    if (peek(i) == '[') {
        return static_cast<int>(i - 1);
    }
    return -1;
}

std::string_view Lexer::read_long_string(int eq_count,
                                         uint32_t start_off,
                                         uint32_t start_line,
                                         uint32_t start_col) {
    advance();
    for (int i = 0; i < eq_count; ++i) advance();
    advance();

    if (peek() == '\r' && peek(1) == '\n') {
        advance();
        advance();
    } else if (peek() == '\n') {
        advance();
    }

    size_t content_start = pos_;
    while (!at_end()) {
        if (peek() == ']') {
            size_t i = 1;
            while (static_cast<int>(i - 1) < eq_count && peek(i) == '=') {
                ++i;
            }
            if (static_cast<int>(i - 1) == eq_count && peek(i) == ']') {
                std::string_view content = source_.substr(content_start, pos_ - content_start);
                for (size_t k = 0; k <= i; ++k) advance();
                return arena_.copy_string(content);
            }
        }
        advance();
    }

    diag_.error(make_span(start_off, start_line, start_col), "unterminated long string/comment");
    return arena_.copy_string(source_.substr(content_start, pos_ - content_start));
}

void Lexer::skip_whitespace_and_comments(VexDirective& dir, bool& has_native) {
    while (!at_end()) {
        char c = peek();
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == '\v') {
            advance();
            continue;
        }
        if (c == '-' && peek(1) == '-') {
            uint32_t sl = line_;
            uint32_t sc = col_;
            uint32_t so = static_cast<uint32_t>(pos_);
            advance();
            advance();
            int eq = check_long_bracket();
            if (eq >= 0) {
                (void)read_long_string(eq, so, sl, sc);
                continue;
            }
            size_t comment_start = pos_;
            while (!at_end() && peek() != '\n') {
                advance();
            }
            std::string_view text = source_.substr(comment_start, pos_ - comment_start);
            if (text.find("!native") != std::string_view::npos) {
                has_native = true;
            }
            if (text.find("@vex:vm") != std::string_view::npos) {
                dir = VexDirective::Vm;
            } else if (text.find("@vex:cff") != std::string_view::npos) {
                dir = VexDirective::Cff;
            } else if (text.find("@vex:skip") != std::string_view::npos) {
                dir = VexDirective::Skip;
            }
            continue;
        }
        break;
    }
}

Token Lexer::read_quoted_string(char quote, uint32_t start_off, uint32_t start_line, uint32_t start_col) {
    advance();
    std::string buf;
    bool closed = false;

    while (!at_end()) {
        char c = advance();
        if (c == quote) {
            closed = true;
            break;
        }
        if (c == '\n' || c == '\r') {
            diag_.error(make_span(start_off, start_line, start_col), "unfinished string");
            break;
        }
        if (c != '\\') {
            buf.push_back(c);
            continue;
        }
        if (at_end()) break;
        char esc = advance();
        switch (esc) {
        case 'a': buf.push_back('\a'); break;
        case 'b': buf.push_back('\b'); break;
        case 'f': buf.push_back('\f'); break;
        case 'n': buf.push_back('\n'); break;
        case 'r': buf.push_back('\r'); break;
        case 't': buf.push_back('\t'); break;
        case 'v': buf.push_back('\v'); break;
        case '\\': buf.push_back('\\'); break;
        case '"': buf.push_back('"'); break;
        case '\'': buf.push_back('\''); break;
        case '\r':
            if (peek() == '\n') advance();
            buf.push_back('\n');
            break;
        case '\n':
            buf.push_back('\n');
            break;
        case 'z':
            while (!at_end() && (peek() == ' ' || peek() == '\t' || peek() == '\r' ||
                                 peek() == '\n' || peek() == '\f' || peek() == '\v')) {
                advance();
            }
            break;
        case 'x': {
            if (is_hex_digit(peek(0)) && is_hex_digit(peek(1))) {
                int v = (hex_val(advance()) << 4) | hex_val(advance());
                buf.push_back(static_cast<char>(v));
            } else {
                diag_.error(make_span(start_off, start_line, start_col), "invalid \\x escape");
            }
            break;
        }
        case 'u': {
            if (peek() == '{') {
                advance();
                uint32_t cp = 0;
                int digits = 0;
                while (!at_end() && is_hex_digit(peek())) {
                    cp = (cp << 4) | static_cast<uint32_t>(hex_val(advance()));
                    ++digits;
                }
                if (digits > 0 && peek() == '}') {
                    advance();
                    append_utf8(buf, cp);
                } else {
                    diag_.error(make_span(start_off, start_line, start_col), "invalid \\u{} escape");
                }
            } else {
                buf.push_back('u');
            }
            break;
        }
        default:
            if (esc >= '0' && esc <= '9') {
                int val = esc - '0';
                for (int i = 0; i < 2 && peek() >= '0' && peek() <= '9'; ++i) {
                    val = val * 10 + (advance() - '0');
                }
                if (val > 255) {
                    diag_.error(make_span(start_off, start_line, start_col), "decimal escape too large");
                }
                buf.push_back(static_cast<char>(val & 0xFF));
            } else {
                buf.push_back(esc);
            }
            break;
        }
    }

    if (!closed) {
        diag_.error(make_span(start_off, start_line, start_col), "unterminated string literal");
    }

    Token tok;
    tok.kind = TokenKind::String;
    tok.span = make_span(start_off, start_line, start_col);
    tok.lexeme = source_.substr(start_off, pos_ - start_off);
    tok.decoded = arena_.copy_string(buf);
    return tok;
}

Token Lexer::read_interp_segment(bool is_start, uint32_t start_off, uint32_t start_line, uint32_t start_col) {
    if (is_start) {
        advance();
    }
    std::string buf;
    bool hit_brace = false;
    bool closed = false;

    while (!at_end()) {
        char c = advance();
        if (c == '`') {
            closed = true;
            break;
        }
        if (c == '{') {
            hit_brace = true;
            interp_brace_stack_.push_back(0);
            break;
        }
        if (c == '\\') {
            if (at_end()) break;
            char esc = advance();
            switch (esc) {
            case 'a': buf.push_back('\a'); break;
            case 'b': buf.push_back('\b'); break;
            case 'f': buf.push_back('\f'); break;
            case 'n': buf.push_back('\n'); break;
            case 'r': buf.push_back('\r'); break;
            case 't': buf.push_back('\t'); break;
            case 'v': buf.push_back('\v'); break;
            case '\\': buf.push_back('\\'); break;
            case '`': buf.push_back('`'); break;
            case '{': buf.push_back('{'); break;
            case '\n': buf.push_back('\n'); break;
            case '\r':
                if (peek() == '\n') advance();
                buf.push_back('\n');
                break;
            case 'x':
                if (is_hex_digit(peek(0)) && is_hex_digit(peek(1))) {
                    int v = (hex_val(advance()) << 4) | hex_val(advance());
                    buf.push_back(static_cast<char>(v));
                }
                break;
            default:
                if (esc >= '0' && esc <= '9') {
                    int val = esc - '0';
                    for (int i = 0; i < 2 && peek() >= '0' && peek() <= '9'; ++i) {
                        val = val * 10 + (advance() - '0');
                    }
                    buf.push_back(static_cast<char>(val & 0xFF));
                } else {
                    buf.push_back(esc);
                }
                break;
            }
            continue;
        }
        buf.push_back(c);
    }

    if (!hit_brace && !closed) {
        diag_.error(make_span(start_off, start_line, start_col), "unterminated interpolated string");
    }

    Token tok;
    if (is_start) {
        tok.kind = hit_brace ? TokenKind::InterpBegin : TokenKind::InterpSimple;
    } else {
        tok.kind = hit_brace ? TokenKind::InterpMid : TokenKind::InterpEnd;
    }
    tok.span = make_span(start_off, start_line, start_col);
    tok.lexeme = source_.substr(start_off, pos_ - start_off);
    tok.decoded = arena_.copy_string(buf);
    return tok;
}

Token Lexer::read_number(uint32_t start_off, uint32_t start_line, uint32_t start_col) {
    bool is_hex = false;
    bool is_bin = false;
    bool has_dot_or_exp = false;

    if (peek() == '0' && (peek(1) == 'x' || peek(1) == 'X')) {
        is_hex = true;
        advance();
        advance();
        while (is_hex_digit(peek()) || (features_.has_number_underscores && peek() == '_')) {
            advance();
        }
        if (peek() == '.') {
            has_dot_or_exp = true;
            advance();
            while (is_hex_digit(peek()) || (features_.has_number_underscores && peek() == '_')) {
                advance();
            }
        }
        if (peek() == 'p' || peek() == 'P') {
            has_dot_or_exp = true;
            advance();
            if (peek() == '+' || peek() == '-') advance();
            while (std::isdigit(static_cast<unsigned char>(peek())) ||
                   (features_.has_number_underscores && peek() == '_')) {
                advance();
            }
        }
    } else if (features_.has_binary_literals && peek() == '0' && (peek(1) == 'b' || peek(1) == 'B')) {
        is_bin = true;
        advance();
        advance();
        while (peek() == '0' || peek() == '1' || (features_.has_number_underscores && peek() == '_')) {
            advance();
        }
    } else {
        while (std::isdigit(static_cast<unsigned char>(peek())) ||
               (features_.has_number_underscores && peek() == '_')) {
            advance();
        }
        if (peek() == '.' && peek(1) != '.') {
            has_dot_or_exp = true;
            advance();
            while (std::isdigit(static_cast<unsigned char>(peek())) ||
                   (features_.has_number_underscores && peek() == '_')) {
                advance();
            }
        }
        if (peek() == 'e' || peek() == 'E') {
            has_dot_or_exp = true;
            advance();
            if (peek() == '+' || peek() == '-') advance();
            while (std::isdigit(static_cast<unsigned char>(peek())) ||
                   (features_.has_number_underscores && peek() == '_')) {
                advance();
            }
        }
    }

    std::string_view raw = source_.substr(start_off, pos_ - start_off);
    std::string clean;
    clean.reserve(raw.size());
    for (char c : raw) {
        if (c != '_') clean.push_back(c);
    }

    Token tok;
    tok.kind = TokenKind::Number;
    tok.span = make_span(start_off, start_line, start_col);
    tok.lexeme = raw;

    if (is_bin) {
        uint64_t val = 0;
        for (size_t i = 2; i < clean.size(); ++i) {
            val = (val << 1) | static_cast<uint64_t>(clean[i] - '0');
        }
        tok.number_val = static_cast<double>(val);
        tok.int_val = static_cast<int64_t>(val);
        tok.is_int = features_.has_int64_subtype;
    } else if (!has_dot_or_exp && features_.has_int64_subtype) {
        int64_t iv = 0;
        const char* start_ptr = is_hex ? clean.c_str() + 2 : clean.c_str();
        int base = is_hex ? 16 : 10;
        auto [ptr, ec] = std::from_chars(start_ptr, clean.c_str() + clean.size(), iv, base);
        if (ec == std::errc() && ptr == clean.c_str() + clean.size()) {
            tok.int_val = iv;
            tok.number_val = static_cast<double>(iv);
            tok.is_int = true;
        } else {
            tok.number_val = std::strtod(clean.c_str(), nullptr);
        }
    } else {
        tok.number_val = std::strtod(clean.c_str(), nullptr);
    }

    return tok;
}

Token Lexer::read_ident_or_keyword(uint32_t start_off, uint32_t start_line, uint32_t start_col) {
    while (is_ident_char(peek())) {
        advance();
    }
    std::string_view lex = source_.substr(start_off, pos_ - start_off);
    Token tok;
    tok.kind = match_keyword(lex, features_);
    tok.span = make_span(start_off, start_line, start_col);
    tok.lexeme = lex;
    return tok;
}

Token Lexer::next_token() {
    VexDirective dir = VexDirective::None;
    bool has_native = false;
    skip_whitespace_and_comments(dir, has_native);

    Token tok;
    tok.pending_directive = dir;
    tok.has_native_comment = has_native;

    if (at_end()) {
        tok.kind = TokenKind::Eof;
        tok.span = SourceSpan{static_cast<uint32_t>(pos_), 0, line_, col_};
        return tok;
    }

    uint32_t start_off = static_cast<uint32_t>(pos_);
    uint32_t start_line = line_;
    uint32_t start_col = col_;
    char c = peek();

    if (is_ident_start(c)) {
        tok = read_ident_or_keyword(start_off, start_line, start_col);
        tok.pending_directive = dir;
        tok.has_native_comment = has_native;
        return tok;
    }

    if (std::isdigit(static_cast<unsigned char>(c)) ||
        (c == '.' && std::isdigit(static_cast<unsigned char>(peek(1))))) {
        tok = read_number(start_off, start_line, start_col);
        tok.pending_directive = dir;
        tok.has_native_comment = has_native;
        return tok;
    }

    if (c == '"' || c == '\'') {
        tok = read_quoted_string(c, start_off, start_line, start_col);
        tok.pending_directive = dir;
        tok.has_native_comment = has_native;
        return tok;
    }

    if (c == '`' && features_.has_string_interp) {
        tok = read_interp_segment(true, start_off, start_line, start_col);
        tok.pending_directive = dir;
        tok.has_native_comment = has_native;
        return tok;
    }

    if (c == '[') {
        int eq = check_long_bracket();
        if (eq >= 0) {
            std::string_view decoded = read_long_string(eq, start_off, start_line, start_col);
            tok.kind = TokenKind::String;
            tok.span = make_span(start_off, start_line, start_col);
            tok.lexeme = source_.substr(start_off, pos_ - start_off);
            tok.decoded = decoded;
            return tok;
        }
    }

    advance();

    auto set_simple = [&](TokenKind k) {
        tok.kind = k;
        tok.span = make_span(start_off, start_line, start_col);
        tok.lexeme = source_.substr(start_off, pos_ - start_off);
        return tok;
    };

    switch (c) {
    case '+':
        if (features_.has_compound_assign && peek() == '=') { advance(); return set_simple(TokenKind::PlusAssign); }
        return set_simple(TokenKind::Plus);
    case '-':
        if (peek() == '>') { advance(); return set_simple(TokenKind::Arrow); }
        if (features_.has_compound_assign && peek() == '=') { advance(); return set_simple(TokenKind::MinusAssign); }
        return set_simple(TokenKind::Minus);
    case '*':
        if (features_.has_compound_assign && peek() == '=') { advance(); return set_simple(TokenKind::StarAssign); }
        return set_simple(TokenKind::Star);
    case '/':
        if (peek() == '/') {
            advance();
            if (features_.has_compound_assign && peek() == '=') { advance(); return set_simple(TokenKind::SlashSlashAssign); }
            return set_simple(TokenKind::SlashSlash);
        }
        if (features_.has_compound_assign && peek() == '=') { advance(); return set_simple(TokenKind::SlashAssign); }
        return set_simple(TokenKind::Slash);
    case '%':
        if (features_.has_compound_assign && peek() == '=') { advance(); return set_simple(TokenKind::PercentAssign); }
        return set_simple(TokenKind::Percent);
    case '^':
        if (features_.has_compound_assign && peek() == '=') { advance(); return set_simple(TokenKind::CaretAssign); }
        return set_simple(TokenKind::Caret);
    case '#': return set_simple(TokenKind::Hash);
    case '&': return set_simple(TokenKind::Amp);
    case '|': return set_simple(TokenKind::Pipe);
    case '~':
        if (peek() == '=') { advance(); return set_simple(TokenKind::TildeEqual); }
        return set_simple(TokenKind::Tilde);
    case '<':
        if (peek() == '=') { advance(); return set_simple(TokenKind::LessEqual); }
        if (peek() == '<') { advance(); return set_simple(TokenKind::ShiftLeft); }
        return set_simple(TokenKind::Less);
    case '>':
        if (peek() == '=') { advance(); return set_simple(TokenKind::GreaterEqual); }
        if (peek() == '>') { advance(); return set_simple(TokenKind::ShiftRight); }
        return set_simple(TokenKind::Greater);
    case '=':
        if (peek() == '=') { advance(); return set_simple(TokenKind::EqualEqual); }
        return set_simple(TokenKind::Assign);
    case '(': return set_simple(TokenKind::LParen);
    case ')': return set_simple(TokenKind::RParen);
    case '{':
        if (!interp_brace_stack_.empty()) {
            ++interp_brace_stack_.back();
        }
        return set_simple(TokenKind::LBrace);
    case '}':
        if (!interp_brace_stack_.empty()) {
            if (interp_brace_stack_.back() == 0) {
                interp_brace_stack_.pop_back();
                tok = read_interp_segment(false, start_off, start_line, start_col);
                tok.pending_directive = dir;
                tok.has_native_comment = has_native;
                return tok;
            }
            --interp_brace_stack_.back();
        }
        return set_simple(TokenKind::RBrace);
    case '[': return set_simple(TokenKind::LBracket);
    case ']': return set_simple(TokenKind::RBracket);
    case ';': return set_simple(TokenKind::Semicolon);
    case ',': return set_simple(TokenKind::Comma);
    case '?': return set_simple(TokenKind::Question);
    case '@': return set_simple(TokenKind::At);
    case ':':
        if (peek() == ':') { advance(); return set_simple(TokenKind::DoubleColon); }
        return set_simple(TokenKind::Colon);
    case '.':
        if (peek() == '.') {
            advance();
            if (peek() == '.') { advance(); return set_simple(TokenKind::DotDotDot); }
            if (features_.has_compound_assign && peek() == '=') { advance(); return set_simple(TokenKind::DotDotAssign); }
            return set_simple(TokenKind::DotDot);
        }
        return set_simple(TokenKind::Dot);
    default:
        diag_.error(make_span(start_off, start_line, start_col),
                    std::string("unexpected character: '") + c + "'");
        return set_simple(TokenKind::Invalid);
    }
}

}
