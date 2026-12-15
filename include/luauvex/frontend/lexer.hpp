#pragma once

#include "luauvex/core/arena.hpp"
#include "luauvex/core/diagnostics.hpp"
#include "luauvex/dialect/dialect.hpp"
#include "luauvex/frontend/token.hpp"

#include <string_view>
#include <vector>

namespace luauvex {

class Lexer {
public:
    Lexer(std::string_view source,
          const DialectFeatures& features,
          BumpArena& arena,
          DiagnosticEngine& diag);

    [[nodiscard]] Token next_token();

private:
    char peek(size_t ahead = 0) const noexcept;
    char advance() noexcept;
    bool at_end() const noexcept;
    SourceSpan make_span(uint32_t start_off, uint32_t start_line, uint32_t start_col) const noexcept;

    void skip_whitespace_and_comments(VexDirective& dir, bool& has_native);
    int check_long_bracket() const noexcept;
    std::string_view read_long_string(int eq_count, uint32_t start_off, uint32_t start_line, uint32_t start_col);
    Token read_quoted_string(char quote, uint32_t start_off, uint32_t start_line, uint32_t start_col);
    Token read_interp_segment(bool is_start, uint32_t start_off, uint32_t start_line, uint32_t start_col);
    Token read_number(uint32_t start_off, uint32_t start_line, uint32_t start_col);
    Token read_ident_or_keyword(uint32_t start_off, uint32_t start_line, uint32_t start_col);

    std::string_view source_;
    const DialectFeatures& features_;
    BumpArena& arena_;
    DiagnosticEngine& diag_;

    size_t pos_     = 0;
    uint32_t line_  = 1;
    uint32_t col_   = 1;

    std::vector<int> interp_brace_stack_;
};

}
