#include "luauvex/codegen/codegen.hpp"

#include <cstdio>

namespace luauvex {

NameMangler::NameMangler(NameMangleStyle style, CryptoRng& rng)
    : style_(style), rng_(rng) {}

bool NameMangler::is_reserved(std::string_view s) noexcept {
    static constexpr std::string_view kKeywords[] = {
        "and", "break", "do", "else", "elseif", "end", "false", "for",
        "function", "if", "in", "local", "nil", "not", "or", "repeat",
        "return", "then", "true", "until", "while", "goto"
    };
    for (auto kw : kKeywords) {
        if (s == kw) return true;
    }
    return false;
}

std::string NameMangler::next_name() {
    while (true) {
        std::string name;
        uint32_t id = counter_++;
        if (style_ == NameMangleStyle::Minimal) {
            static constexpr char kAlpha[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_";
            name.push_back('_');
            uint32_t v = id;
            do {
                name.push_back(kAlpha[v % 53]);
                v /= 53;
            } while (v > 0);
        } else {
            static constexpr char kFirst[] = "lI_";
            static constexpr char kRest[]  = "lI1_0O";
            name.push_back(kFirst[rng_.range_u32(0, 2)]);
            for (int i = 0; i < 5; ++i) {
                name.push_back(kRest[rng_.range_u32(0, 5)]);
            }
            uint32_t v = id;
            do {
                name.push_back(kRest[v % 6]);
                v /= 6;
            } while (v > 0);
        }
        if (!is_reserved(name)) {
            return name;
        }
    }
}

std::string encode_lua_string_literal(std::string_view bytes, const DialectFeatures& features) {
    std::string out;
    out.reserve(bytes.size() * 2 + 2);
    out.push_back('"');
    for (unsigned char c : bytes) {
        if (c == '"') out += "\\\"";
        else if (c == '\\') out += "\\\\";
        else if (c == '\n') out += "\\n";
        else if (c == '\r') out += "\\r";
        else if (c == '\t') out += "\\t";
        else if (c >= 32 && c < 127) {
            out.push_back(static_cast<char>(c));
        } else if (features.has_hex_string_escapes) {
            char buf[5];
            std::snprintf(buf, sizeof(buf), "\\x%02X", static_cast<unsigned>(c));
            out += buf;
        } else {
            char buf[5];
            std::snprintf(buf, sizeof(buf), "\\%03u", static_cast<unsigned>(c));
            out += buf;
        }
    }
    out.push_back('"');
    return out;
}

}
