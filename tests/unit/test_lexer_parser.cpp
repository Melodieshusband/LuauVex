#include "luauvex/core/arena.hpp"
#include "luauvex/core/diagnostics.hpp"
#include "luauvex/core/interner.hpp"
#include "luauvex/dialect/dialect.hpp"
#include "luauvex/frontend/lexer.hpp"
#include "luauvex/frontend/parser.hpp"

#include <iostream>
#include <string_view>

namespace {
bool parse_ok(std::string_view src, luauvex::TargetDialect dialect) {
    luauvex::BumpArena arena;
    luauvex::StringInterner interner(arena);
    luauvex::DiagnosticEngine diag;
    auto feat = luauvex::DialectFeatures::for_dialect(dialect);
    luauvex::Lexer lex(src, feat, arena, diag);
    luauvex::Parser parser(lex, feat, arena, interner, diag);
    auto chunk = parser.parse_chunk();
    if (diag.has_errors() || !chunk.root) {
        std::cerr << "Parse error (" << luauvex::DialectFeatures::to_string(dialect) << "):\n"
                  << diag.format_all();
        return false;
    }
    return true;
}
}

int run_lexer_parser_tests() {
    int fails = 0;
    auto check = [&](bool cond, const char* name) {
        if (!cond) {
            std::cerr << "FAIL [lexer_parser]: " << name << "\n";
            ++fails;
        }
    };

    check(parse_ok(R"luau(
        --!native
        export type Point<T> = { x: T, y: T }
        type Callback = (number, string?) -> boolean

        local count: number = 1_000_000
        local mask = 0b1010_0101

        @native
        local function compute(a: number, b: number): number
            local s = `sum={a + b}, mask={mask}`
            local res = if a > b then a :: number else b
            for i = 1, 10 do
                if i % 2 == 0 then continue end
                res += i
            end
            return res
        end

        local continue = 42
        local type = function(x) return x end
        return compute(count, continue)
    )luau", luauvex::TargetDialect::Luau), "Luau types, interp, if-expr, continue, @native");

    check(parse_ok(R"lua(
        local x <const> = (0xFF & 0x0F) | (1 << 4)
        local i = 0
        ::again::
        i = i + 1
        if i < 3 then goto again end
        return x ~ 0x10
    )lua", luauvex::TargetDialect::Lua54), "Lua 5.4 goto, attrs, bitwise");

    check(parse_ok(R"lua(
        local s = [=[hello
world]=]
        local function f(a, ...)
            return a, select('#', ...)
        end
        return f(1, nil, 3)
    )lua", luauvex::TargetDialect::Lua51), "Lua 5.1 long string & varargs");

    return fails;
}
