#include "luauvex/codegen/codegen.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <functional>
#include <iomanip>
#include <sstream>

namespace luauvex {

namespace {

std::string format_double(double v) {
    if (std::isnan(v)) return "(0/0)";
    if (std::isinf(v)) return (v > 0) ? "(1/0)" : "(-1/0)";
    std::ostringstream oss;
    oss << std::setprecision(17) << v;
    return oss.str();
}

std::string words_to_le_bytes(const std::vector<uint32_t>& words) {
    std::string bytes;
    bytes.reserve(words.size() * 4);
    for (uint32_t w : words) {
        bytes.push_back(static_cast<char>(w & 0xFFu));
        bytes.push_back(static_cast<char>((w >> 8) & 0xFFu));
        bytes.push_back(static_cast<char>((w >> 16) & 0xFFu));
        bytes.push_back(static_cast<char>((w >> 24) & 0xFFu));
    }
    return bytes;
}

std::array<char, 91> generate_base91_alphabet(CryptoRng& rng) {
    std::vector<char> chars;
    chars.reserve(91);
    for (int c = 33; c <= 126; ++c) {
        if (c == '\'' || c == '"' || c == '\\') continue;
        chars.push_back(static_cast<char>(c));
    }
    rng.shuffle(chars);
    std::array<char, 91> alpha{};
    for (size_t i = 0; i < 91; ++i) {
        alpha[i] = chars[i];
    }
    return alpha;
}

std::string base91_encode(std::string_view data, const std::array<char, 91>& alpha) {
    std::string out;
    out.reserve((data.size() * 16) / 13 + 4);
    uint32_t b = 0;
    uint32_t n = 0;
    for (unsigned char byte : data) {
        b |= static_cast<uint32_t>(byte) << n;
        n += 8;
        if (n > 13) {
            uint32_t v = b & 8191u;
            if (v > 88u) {
                b >>= 13;
                n -= 13;
            } else {
                v = b & 16383u;
                b >>= 14;
                n -= 14;
            }
            out.push_back(alpha[v % 91u]);
            out.push_back(alpha[v / 91u]);
        }
    }
    if (n > 0) {
        out.push_back(alpha[b % 91u]);
        if (n > 7 || b > 90u) {
            out.push_back(alpha[b / 91u]);
        }
    }
    return out;
}

uint32_t update_tamper_hash(uint32_t h,
                            std::string_view bytes,
                            uint32_t mul,
                            uint32_t add) noexcept {
    for (unsigned char c : bytes) {
        h ^= static_cast<uint32_t>(c);
        uint64_t prod = static_cast<uint64_t>(h) * static_cast<uint64_t>(mul);
        h = static_cast<uint32_t>((prod + static_cast<uint64_t>(add)) & 0xFFFFFFFFULL);
    }
    return h;
}

} // namespace

VmSynthesizer::VmSynthesizer(const DialectFeatures& features,
                             CryptoRng& rng,
                             NameMangleStyle mangle_style,
                             bool enable_integrity_check,
                             bool minify)
    : features_(features),
      rng_(rng),
      mangler_(mangle_style, rng),
      enable_integrity_check_(enable_integrity_check),
      minify_(minify) {}

std::string VmSynthesizer::synthesize(const VProgram& program) {
    std::ostringstream out;
    const char* nl = minify_ ? " " : "\n";

    auto b91_alpha = generate_base91_alphabet(rng_);
    std::string b91_alpha_str(b91_alpha.data(), b91_alpha.size());

    std::string v_unpack = mangler_.next_name();
    std::string v_pack   = mangler_.next_name();
    std::string v_env    = mangler_.next_name();
    std::string v_bxor   = mangler_.next_name();
    std::string v_band   = mangler_.next_name();
    std::string v_bor    = mangler_.next_name();
    std::string v_rsh    = mangler_.next_name();
    std::string v_lsh    = mangler_.next_name();
    std::string v_rotl   = mangler_.next_name();
    std::string v_b91map = mangler_.next_name();
    std::string v_b91dec = mangler_.next_name();
    std::string v_crc    = mangler_.next_name();
    std::string v_hashfn = mangler_.next_name();
    std::string v_skey   = mangler_.next_name();
    std::string v_decstr = mangler_.next_name();
    std::string v_consts = mangler_.next_name();
    std::string v_kcache = mangler_.next_name();
    std::string v_getk   = mangler_.next_name();
    std::string v_protos = mangler_.next_name();
    std::string v_exec   = mangler_.next_name();
    std::string v_ikey   = mangler_.next_name();
    std::string v_decbuf = mangler_.next_name();

    std::string p_a      = mangler_.next_name();
    std::string p_b      = mangler_.next_name();
    std::string p_s      = mangler_.next_name();
    std::string p_salt   = mangler_.next_name();
    std::string p_t      = mangler_.next_name();
    std::string p_i      = mangler_.next_name();
    std::string p_k      = mangler_.next_name();
    std::string p_id     = mangler_.next_name();
    std::string p_v      = mangler_.next_name();
    std::string p_raw    = mangler_.next_name();
    std::string p_off    = mangler_.next_name();
    std::string p_cnt    = mangler_.next_name();
    std::string p_end    = mangler_.next_name();
    std::string p_ac     = mangler_.next_name();
    std::string p_rc     = mangler_.next_name();
    std::string p_n      = mangler_.next_name();
    std::string p_r      = mangler_.next_name();
    std::string p_cp     = mangler_.next_name();
    std::string p_cuv    = mangler_.next_name();
    std::string p_d      = mangler_.next_name();
    std::string p_mt     = mangler_.next_name();
    std::string p_tgt    = mangler_.next_name();
    std::string p_nv     = mangler_.next_name();
    std::string p_av     = mangler_.next_name();

    uint8_t s_np   = program.isa.proto_slots[0];
    uint8_t s_va   = program.isa.proto_slots[1];
    uint8_t s_code = program.isa.proto_slots[2];
    uint8_t s_uv   = program.isa.proto_slots[3];

    out << "return(function(...)" << nl;

    std::vector<std::string> base_decls;
    base_decls.push_back("local " + v_unpack + "=table and table.unpack or unpack");
    base_decls.push_back("local " + v_pack + "=function(...)return select('#',...),{...}end");
    if (features_.allow_fenv_emulation) {
        base_decls.push_back("local " + v_env + "=getfenv and getfenv(1)or _G");
    } else if (features_.dialect == TargetDialect::Luau ||
               features_.dialect == TargetDialect::Lua51 ||
               features_.dialect == TargetDialect::LuaJIT) {
        base_decls.push_back("local " + v_env + "=_G");
    } else {
        base_decls.push_back("local " + v_env + "=_ENV");
    }
    base_decls.push_back("local " + v_kcache + "={}");
    {
        std::ostringstream sk;
        sk << "local " << v_skey << "={";
        for (size_t i = 0; i < 16; ++i) {
            if (i > 0) sk << ",";
            sk << static_cast<int>(program.isa.str_key[i]);
        }
        sk << "}";
        base_decls.push_back(sk.str());
    }

    uint32_t decoy_count = rng_.range_u32(1, 3);
    for (uint32_t d = 0; d < decoy_count; ++d) {
        std::string dv = mangler_.next_name();
        uint32_t c1 = rng_.range_u32(100, 9999);
        uint32_t c2 = rng_.range_u32(100, 9999);
        base_decls.push_back("local " + dv + "=(" + std::to_string(c1) + "*" + std::to_string(c2) + ")%" + std::to_string(rng_.range_u32(17, 251)));
    }

    std::vector<std::string> bit_decls;
    if (features_.has_bit32_lib) {
        bit_decls.push_back("local " + v_bxor + "=bit32.bxor");
        bit_decls.push_back("local " + v_band + "=bit32.band");
        bit_decls.push_back("local " + v_bor  + "=bit32.bor");
        bit_decls.push_back("local " + v_rsh  + "=bit32.rshift");
        bit_decls.push_back("local " + v_lsh  + "=bit32.lshift");
        bit_decls.push_back("local " + v_rotl + "=bit32.lrotate");
    } else if (features_.has_bitwise_ops) {
        bit_decls.push_back("local function " + v_bxor + "(" + p_a + "," + p_b + ")return(" + p_a + "~" + p_b + ")&0xFFFFFFFF end");
        bit_decls.push_back("local function " + v_band + "(" + p_a + "," + p_b + ")return(" + p_a + "&" + p_b + ")&0xFFFFFFFF end");
        bit_decls.push_back("local function " + v_bor  + "(" + p_a + "," + p_b + ")return(" + p_a + "|" + p_b + ")&0xFFFFFFFF end");
        bit_decls.push_back("local function " + v_rsh  + "(" + p_a + "," + p_b + ")return(" + p_a + "&0xFFFFFFFF)>>" + p_b + " end");
        bit_decls.push_back("local function " + v_lsh  + "(" + p_a + "," + p_b + ")return(" + p_a + "<<" + p_b + ")&0xFFFFFFFF end");
        bit_decls.push_back("local function " + v_rotl + "(" + p_a + "," + p_b + ")" + p_a + "=" + p_a + "&0xFFFFFFFF return((" + p_a + "<<" + p_b + ")|(" + p_a + ">>(32-" + p_b + ")))&0xFFFFFFFF end");
    } else if (features_.has_bit_lib) {
        bit_decls.push_back("local function " + v_bxor + "(" + p_a + "," + p_b + ")return bit.bxor(" + p_a + "," + p_b + ")%4294967296 end");
        bit_decls.push_back("local function " + v_band + "(" + p_a + "," + p_b + ")return bit.band(" + p_a + "," + p_b + ")%4294967296 end");
        bit_decls.push_back("local function " + v_bor  + "(" + p_a + "," + p_b + ")return bit.bor(" + p_a + "," + p_b + ")%4294967296 end");
        bit_decls.push_back("local function " + v_rsh  + "(" + p_a + "," + p_b + ")return bit.rshift(" + p_a + "," + p_b + ")%4294967296 end");
        bit_decls.push_back("local function " + v_lsh  + "(" + p_a + "," + p_b + ")return bit.lshift(" + p_a + "," + p_b + ")%4294967296 end");
        bit_decls.push_back("local function " + v_rotl + "(" + p_a + "," + p_b + ")return bit.rol(" + p_a + "," + p_b + ")%4294967296 end");
    } else {
        std::string t_x = mangler_.next_name();
        std::string t_y = mangler_.next_name();
        std::string t_p = mangler_.next_name();
        std::string t_r = mangler_.next_name();
        bit_decls.push_back("local function " + v_bxor + "(" + p_a + "," + p_b + ")local " + t_r + "," + t_p + "=0,1 for " + p_i + "=1,32 do local " + t_x + "," + t_y + "=" + p_a + "%2," + p_b + "%2 if " + t_x + "~=" + t_y + " then " + t_r + "=" + t_r + "+" + t_p + " end " + p_a + "=(" + p_a + "-" + t_x + ")/2 " + p_b + "=(" + p_b + "-" + t_y + ")/2 " + t_p + "=" + t_p + "*2 if " + p_a + "==0 and " + p_b + "==0 then break end end return " + t_r + " end");
        bit_decls.push_back("local function " + v_band + "(" + p_a + "," + p_b + ")local " + t_r + "," + t_p + "=0,1 for " + p_i + "=1,32 do local " + t_x + "," + t_y + "=" + p_a + "%2," + p_b + "%2 if " + t_x + "==1 and " + t_y + "==1 then " + t_r + "=" + t_r + "+" + t_p + " end " + p_a + "=(" + p_a + "-" + t_x + ")/2 " + p_b + "=(" + p_b + "-" + t_y + ")/2 " + t_p + "=" + t_p + "*2 if " + p_a + "==0 or " + p_b + "==0 then break end end return " + t_r + " end");
        bit_decls.push_back("local function " + v_bor  + "(" + p_a + "," + p_b + ")local " + t_r + "," + t_p + "=0,1 for " + p_i + "=1,32 do local " + t_x + "," + t_y + "=" + p_a + "%2," + p_b + "%2 if " + t_x + "==1 or " + t_y + "==1 then " + t_r + "=" + t_r + "+" + t_p + " end " + p_a + "=(" + p_a + "-" + t_x + ")/2 " + p_b + "=(" + p_b + "-" + t_y + ")/2 " + t_p + "=" + t_p + "*2 if " + p_a + "==0 and " + p_b + "==0 then break end end return " + t_r + " end");
        bit_decls.push_back("local function " + v_rsh  + "(" + p_a + "," + p_b + ")return math.floor((" + p_a + "%4294967296)/(2^" + p_b + "))end");
        bit_decls.push_back("local function " + v_lsh  + "(" + p_a + "," + p_b + ")return(" + p_a + "*(2^" + p_b + "))%4294967296 end");
        bit_decls.push_back("local function " + v_rotl + "(" + p_a + "," + p_b + ")" + p_a + "=" + p_a + "%4294967296 local " + t_r + "=math.floor(" + p_a + "/(2^(32-" + p_b + ")))return((" + p_a + "*(2^" + p_b + "))%4294967296)+" + t_r + " end");
    }

    base_decls.insert(base_decls.end(), bit_decls.begin(), bit_decls.end());
    rng_.shuffle(base_decls);
    for (const auto& decl : base_decls) {
        out << decl << nl;
    }

    std::string b91_al = mangler_.next_name();
    std::string b91_o  = mangler_.next_name();
    std::string b91_b  = mangler_.next_name();
    std::string b91_n  = mangler_.next_name();
    std::string b91_v  = mangler_.next_name();
    std::string b91_c  = mangler_.next_name();
    out << "local " << v_b91map << "={}local " << b91_al << "='" << b91_alpha_str << "'for " << p_i
        << "=1,91 do " << v_b91map << "[string.byte(" << b91_al << "," << p_i << ")]=" << p_i << "-1 end" << nl;
    out << "local function " << v_b91dec << "(" << p_s << ")local " << b91_o << "," << b91_b << "," << b91_n
        << "," << b91_v << "={},0,0,-1 for " << p_i << "=1,#" << p_s << " do local " << b91_c << "=" << v_b91map
        << "[string.byte(" << p_s << "," << p_i << ")]if " << b91_c << " then if " << b91_v << "<0 then " << b91_v
        << "=" << b91_c << " else " << b91_v << "=" << b91_v << "+" << b91_c << "*91 " << b91_b << "=" << v_bor
        << "(" << b91_b << "," << v_lsh << "(" << b91_v << "," << b91_n << "))" << b91_n << "=" << b91_n
        << "+((" << v_band << "(" << b91_v << ",8191)>88)and 13 or 14)while " << b91_n << ">7 do " << b91_o
        << "[#" << b91_o << "+1]=string.char(" << v_band << "(" << b91_b << ",255))" << b91_b << "=" << v_rsh
        << "(" << b91_b << ",8)" << b91_n << "=" << b91_n << "-8 end " << b91_v << "=-1 end end end if " << b91_v
        << ">=0 then " << b91_o << "[#" << b91_o << "+1]=string.char(" << v_band << "(" << v_bor << "(" << b91_b
        << "," << v_lsh << "(" << b91_v << "," << b91_n << ")),255))end return table.concat(" << b91_o << ")end" << nl;

    uint32_t tamper_seed = rng_.next_u32();
    uint32_t expected_crc = tamper_seed;
    out << "local " << v_crc << "=" << tamper_seed << nl;
    out << "local function " << v_hashfn << "(" << p_s << ")for " << p_i << "=1,#" << p_s << " do "
        << v_crc << "=" << v_bxor << "(" << v_crc << ",string.byte(" << p_s << "," << p_i << "))" << nl
        << v_crc << "=(" << v_crc << "*" << program.isa.crc_mul << "+" << program.isa.crc_add << ")%4294967296 end return " << p_s << " end" << nl;

    out << "local function " << v_decstr << "(" << p_s << "," << p_salt << ")local " << p_t << "={}for " << p_i
        << "=1,#" << p_s << " do local " << p_k << "=" << v_bxor << "(" << v_skey << "[((" << p_i << "-1)%16)+1],("
        << p_salt << "+(" << p_i << "-1)*" << static_cast<int>(program.isa.str_step) << ")%256)" << p_t << "[" << p_i
        << "]=string.char(" << v_bxor << "(string.byte(" << p_s << "," << p_i << ")," << p_k << "))end return table.concat(" << p_t << ")end" << nl;

    out << "local " << v_consts << "={";
    for (size_t i = 0; i < program.constants.size(); ++i) {
        if (i > 0) out << ",";
        const auto& c = program.constants[i];
        switch (c.kind) {
        case VConst::Kind::Nil:    out << "nil"; break;
        case VConst::Kind::Bool:   out << (c.bool_val ? "true" : "false"); break;
        case VConst::Kind::Number: out << format_double(c.num_val); break;
        case VConst::Kind::Int64:  out << c.int_val; break;
        case VConst::Kind::EncryptedString: {
            std::string_view sv(reinterpret_cast<const char*>(c.enc_bytes.data()), c.enc_bytes.size());
            expected_crc = update_tamper_hash(expected_crc, sv, program.isa.crc_mul, program.isa.crc_add);
            std::string b91 = base91_encode(sv, b91_alpha);
            out << "{" << v_hashfn << "(" << v_b91dec << "('" << b91 << "')),"
                << static_cast<int>(c.str_salt) << "}";
            break;
        }
        }
    }
    out << "}" << nl;

    out << "local function " << v_getk << "(" << p_id << ")local " << p_v << "=" << v_kcache << "[" << p_id
        << "]if " << p_v << "~=nil then return " << p_v << " end local " << p_raw << "=" << v_consts << "["
        << p_id << "+1]if type(" << p_raw << ")=='table'then " << p_v << "=" << v_decstr << "(" << p_raw
        << "[1]," << p_raw << "[2])" << v_kcache << "[" << p_id << "]=" << p_v << " return " << p_v << " end "
        << v_kcache << "[" << p_id << "]=" << p_raw << " return " << p_raw << " end" << nl;

    if (features_.has_buffer_lib) {
        out << "local function " << v_decbuf << "(" << p_s << ")return buffer.fromstring(" << v_hashfn
            << "(" << v_b91dec << "(" << p_s << ")))end" << nl;
    } else {
        std::string b0 = mangler_.next_name();
        std::string b1 = mangler_.next_name();
        std::string b2 = mangler_.next_name();
        std::string b3 = mangler_.next_name();
        out << "local function " << v_decbuf << "(" << p_s << ")" << p_s << "=" << v_hashfn << "(" << v_b91dec
            << "(" << p_s << "))local " << p_t << "={}local " << p_n << "=#" << p_s << "/4 for " << p_i
            << "=1," << p_n << " do local " << p_off << "=(" << p_i << "-1)*4+1 local " << b0 << "," << b1
            << "," << b2 << "," << b3 << "=string.byte(" << p_s << "," << p_off << "," << p_off << "+3)"
            << p_t << "[" << p_i << "]=" << b0 << "+" << b1 << "*256+" << b2 << "*65536+" << b3
            << "*16777216 end return " << p_t << " end" << nl;
    }

    out << "local " << v_protos << "={";
    for (size_t pi = 0; pi < program.protos.size(); ++pi) {
        const auto& p = program.protos[pi];
        if (pi > 0) out << ",";
        std::string raw_bytes = words_to_le_bytes(p.code);
        expected_crc = update_tamper_hash(expected_crc, raw_bytes, program.isa.crc_mul, program.isa.crc_add);
        std::string b91_code = base91_encode(raw_bytes, b91_alpha);

        std::array<std::string, 5> fields;
        fields[s_np]   = std::to_string(p.num_params);
        fields[s_va]   = p.has_vararg ? "true" : "false";
        fields[s_code] = v_decbuf + "('" + b91_code + "')";
        {
            std::ostringstream uvs;
            uvs << "{";
            for (size_t ui = 0; ui < p.upvalues.size(); ++ui) {
                if (ui > 0) uvs << ",";
                uvs << "{" << (p.upvalues[ui].is_local_reg ? "true" : "false") << ","
                    << p.upvalues[ui].index << "}";
            }
            uvs << "}";
            fields[s_uv] = uvs.str();
        }
        out << "{" << fields[1] << "," << fields[2] << "," << fields[3] << "," << fields[4] << "}";
    }
    out << "}" << nl;

    out << "local " << v_ikey << "=" << program.isa.init_key << nl;
    if (enable_integrity_check_) {
        out << v_ikey << "=" << v_bxor << "(" << v_ikey << "," << v_bxor << "(" << v_crc << "," << expected_crc << "))" << nl;
        if (features_.use_debug_info_luau) {
            out << "if debug and debug.info then if debug.info(type,'s')~='[C]'or debug.info(select,'s')~='[C]'or "
                   "debug.info(string.byte,'s')~='[C]'or debug.info(table.concat,'s')~='[C]'then "
                << v_ikey << "=" << v_bxor << "(" << v_ikey << ",1)end end" << nl;
        } else {
            out << "if debug and debug.getinfo then local " << p_r << "=debug.getinfo(type,'S')local " << p_d
                << "=debug.getinfo(string.byte,'S')if(" << p_r << " and " << p_r << ".what~='C')or(" << p_d
                << " and " << p_d << ".what~='C')then " << v_ikey << "=" << v_bxor << "(" << v_ikey << ",1)end end" << nl;
        }
    }

    std::string a_pid  = mangler_.next_name();
    std::string a_uv   = mangler_.next_name();
    std::string v_pr   = mangler_.next_name();
    std::string v_code = mangler_.next_name();
    std::string v_regs = mangler_.next_name();
    std::string v_pc   = mangler_.next_name();
    std::string v_top  = mangler_.next_name();
    std::string v_nva  = mangler_.next_name();
    std::string v_va   = mangler_.next_name();
    std::string v_w0   = mangler_.next_name();
    std::string v_w1   = mangler_.next_name();
    std::string v_k    = mangler_.next_name();
    std::string v_op   = mangler_.next_name();
    std::string v_A    = mangler_.next_name();
    std::string v_B    = mangler_.next_name();
    std::string v_C    = mangler_.next_name();

    out << "local function " << v_exec << "(" << a_pid << "," << a_uv << ",...)" << nl;
    out << "local " << v_pr << "=" << v_protos << "[" << a_pid << "+1]" << nl;
    out << "local " << v_code << "=" << v_pr << "[" << static_cast<int>(s_code) << "]" << nl;
    out << "local " << v_regs << "={}" << nl;
    out << "local " << v_nva << "," << v_va << "=" << v_pack << "(...)" << nl;
    out << "for " << p_i << "=1," << v_pr << "[" << static_cast<int>(s_np) << "]do " << v_regs << "[" << p_i << "-1]=" << v_va << "[" << p_i << "]end" << nl;
    out << "local " << v_pc << "=1" << nl;
    out << "local " << v_top << "=0" << nl;
    out << "while true do" << nl;

    if (features_.has_buffer_lib) {
        out << "local " << p_off << "=(" << v_pc << "-1)*8" << nl;
        out << "local " << v_w0 << "=buffer.readu32(" << v_code << "," << p_off << ")" << nl;
        out << "local " << v_w1 << "=buffer.readu32(" << v_code << "," << p_off << "+4)" << nl;
    } else {
        out << "local " << p_off << "=" << v_pc << "*2" << nl;
        out << "local " << v_w0 << "=" << v_code << "[" << p_off << "-1]" << nl;
        out << "local " << v_w1 << "=" << v_code << "[" << p_off << "]" << nl;
    }
    out << "local " << v_k << "=" << v_bxor << "(" << v_ikey << ",(" << v_pc << "*"
        << program.isa.key_mult << "+" << program.isa.key_add << ")%4294967296)" << nl;
    out << v_w0 << "=" << v_bxor << "(" << v_w0 << "," << v_k << ")" << nl;
    out << v_w1 << "=" << v_bxor << "(" << v_w1 << "," << v_rotl << "(" << v_k << "," << static_cast<int>(program.isa.rot_shift) << "))" << nl;
    out << v_pc << "=" << v_pc << "+1" << nl;
    out << "local " << v_op << "=" << v_band << "(" << v_w0 << ",255)" << nl;
    out << "local " << v_A << "=" << v_rsh << "(" << v_w0 << ",8)" << nl;

    auto emit_op_body = [&](VOpcode op) {
        auto decode_BC = [&]() {
            out << "local " << v_B << "=" << v_band << "(" << v_w1 << ",65535)local "
                << v_C << "=" << v_rsh << "(" << v_w1 << ",16) ";
        };
        switch (op) {
        case VOpcode::LoadK:
            out << v_regs << "[" << v_A << "]=" << v_getk << "(" << v_w1 << ")" << nl;
            break;
        case VOpcode::LoadNil:
            out << "for " << p_i << "=0," << v_w1 << "-1 do " << v_regs << "[" << v_A << "+" << p_i << "]=nil end" << nl;
            break;
        case VOpcode::LoadBool:
            out << v_regs << "[" << v_A << "]=(" << v_w1 << "~=0)" << nl;
            break;
        case VOpcode::Move:
            out << v_regs << "[" << v_A << "]=" << v_regs << "[" << v_w1 << "]" << nl;
            break;
        case VOpcode::NewTable:
            out << v_regs << "[" << v_A << "]={}" << nl;
            break;
        case VOpcode::Add:    decode_BC(); out << v_regs << "[" << v_A << "]=" << v_regs << "[" << v_B << "]+" << v_regs << "[" << v_C << "]" << nl; break;
        case VOpcode::Sub:    decode_BC(); out << v_regs << "[" << v_A << "]=" << v_regs << "[" << v_B << "]-" << v_regs << "[" << v_C << "]" << nl; break;
        case VOpcode::Mul:    decode_BC(); out << v_regs << "[" << v_A << "]=" << v_regs << "[" << v_B << "]*" << v_regs << "[" << v_C << "]" << nl; break;
        case VOpcode::Div:    decode_BC(); out << v_regs << "[" << v_A << "]=" << v_regs << "[" << v_B << "]/" << v_regs << "[" << v_C << "]" << nl; break;
        case VOpcode::IDiv:
            decode_BC();
            if (features_.has_floor_div) {
                out << v_regs << "[" << v_A << "]=" << v_regs << "[" << v_B << "]//" << v_regs << "[" << v_C << "]" << nl;
            } else {
                out << v_regs << "[" << v_A << "]=math.floor(" << v_regs << "[" << v_B << "]/" << v_regs << "[" << v_C << "])" << nl;
            }
            break;
        case VOpcode::Mod:    decode_BC(); out << v_regs << "[" << v_A << "]=" << v_regs << "[" << v_B << "]%" << v_regs << "[" << v_C << "]" << nl; break;
        case VOpcode::Pow:    decode_BC(); out << v_regs << "[" << v_A << "]=" << v_regs << "[" << v_B << "]^" << v_regs << "[" << v_C << "]" << nl; break;
        case VOpcode::Concat: decode_BC(); out << v_regs << "[" << v_A << "]=" << v_regs << "[" << v_B << "].." << v_regs << "[" << v_C << "]" << nl; break;
        case VOpcode::Band:   decode_BC(); out << v_regs << "[" << v_A << "]=" << v_band << "(" << v_regs << "[" << v_B << "]," << v_regs << "[" << v_C << "])" << nl; break;
        case VOpcode::Bor:    decode_BC(); out << v_regs << "[" << v_A << "]=" << v_bor  << "(" << v_regs << "[" << v_B << "]," << v_regs << "[" << v_C << "])" << nl; break;
        case VOpcode::Bxor:   decode_BC(); out << v_regs << "[" << v_A << "]=" << v_bxor << "(" << v_regs << "[" << v_B << "]," << v_regs << "[" << v_C << "])" << nl; break;
        case VOpcode::Shl:    decode_BC(); out << v_regs << "[" << v_A << "]=" << v_lsh  << "(" << v_regs << "[" << v_B << "]," << v_regs << "[" << v_C << "])" << nl; break;
        case VOpcode::Shr:    decode_BC(); out << v_regs << "[" << v_A << "]=" << v_rsh  << "(" << v_regs << "[" << v_B << "]," << v_regs << "[" << v_C << "])" << nl; break;
        case VOpcode::Eq:     decode_BC(); out << v_regs << "[" << v_A << "]=(" << v_regs << "[" << v_B << "]==" << v_regs << "[" << v_C << "])" << nl; break;
        case VOpcode::Ne:     decode_BC(); out << v_regs << "[" << v_A << "]=(" << v_regs << "[" << v_B << "]~=" << v_regs << "[" << v_C << "])" << nl; break;
        case VOpcode::Lt:     decode_BC(); out << v_regs << "[" << v_A << "]=(" << v_regs << "[" << v_B << "]<"  << v_regs << "[" << v_C << "])" << nl; break;
        case VOpcode::Le:     decode_BC(); out << v_regs << "[" << v_A << "]=(" << v_regs << "[" << v_B << "]<=" << v_regs << "[" << v_C << "])" << nl; break;
        case VOpcode::Gt:     decode_BC(); out << v_regs << "[" << v_A << "]=(" << v_regs << "[" << v_B << "]>"  << v_regs << "[" << v_C << "])" << nl; break;
        case VOpcode::Ge:     decode_BC(); out << v_regs << "[" << v_A << "]=(" << v_regs << "[" << v_B << "]>=" << v_regs << "[" << v_C << "])" << nl; break;
        case VOpcode::Unm:    out << v_regs << "[" << v_A << "]=-" << v_regs << "[" << v_w1 << "]" << nl; break;
        case VOpcode::Not:    out << v_regs << "[" << v_A << "]=not " << v_regs << "[" << v_w1 << "]" << nl; break;
        case VOpcode::Len:    out << v_regs << "[" << v_A << "]=#" << v_regs << "[" << v_w1 << "]" << nl; break;
        case VOpcode::Bnot:   out << v_regs << "[" << v_A << "]=" << v_bxor << "(" << v_regs << "[" << v_w1 << "],4294967295)" << nl; break;
        case VOpcode::GetGlobal:
            out << v_regs << "[" << v_A << "]=" << v_env << "[" << v_getk << "(" << v_w1 << ")]" << nl;
            break;
        case VOpcode::SetGlobal:
            out << v_env << "[" << v_getk << "(" << v_w1 << ")]=" << v_regs << "[" << v_A << "]" << nl;
            break;
        case VOpcode::BoxAlloc:
            out << v_regs << "[" << v_A << "]={" << v_regs << "[" << v_w1 << "]}" << nl;
            break;
        case VOpcode::BoxGet:
            out << v_regs << "[" << v_A << "]=" << v_regs << "[" << v_w1 << "][1]" << nl;
            break;
        case VOpcode::BoxSet:
            out << v_regs << "[" << v_A << "][1]=" << v_regs << "[" << v_w1 << "]" << nl;
            break;
        case VOpcode::GetUpval:
            out << v_regs << "[" << v_A << "]=" << a_uv << "[" << v_w1 << "+1]" << nl;
            break;
        case VOpcode::SetUpval:
            out << a_uv << "[" << v_w1 << "+1]=" << v_regs << "[" << v_A << "]" << nl;
            break;
        case VOpcode::GetTable:
            decode_BC();
            out << v_regs << "[" << v_A << "]=" << v_regs << "[" << v_B << "][" << v_regs << "[" << v_C << "]]" << nl;
            break;
        case VOpcode::SetTable:
            decode_BC();
            out << v_regs << "[" << v_A << "][" << v_regs << "[" << v_B << "]]=" << v_regs << "[" << v_C << "]" << nl;
            break;
        case VOpcode::SetList:
            decode_BC();
            out << "local " << p_cnt << "=" << v_C << "-1 local " << p_end << "=(" << p_cnt << "==-1)and " << v_top
                << " or(" << v_B << "+" << p_cnt << "-1)for " << p_i << "=" << v_B << "," << p_end << " do "
                << v_regs << "[" << v_A << "][" << p_i << "-" << v_B << "+1]=" << v_regs << "[" << p_i << "]end" << nl;
            break;
        case VOpcode::Self:
            decode_BC();
            out << v_regs << "[" << v_A << "+1]=" << v_regs << "[" << v_B << "]" << nl
                << v_regs << "[" << v_A << "]=" << v_regs << "[" << v_B << "][" << v_getk << "(" << v_C << ")]" << nl;
            break;
        case VOpcode::Call:
            decode_BC();
            out << "local " << p_ac << "=" << v_B << "-1 local " << p_rc << "=" << v_C << "-1 local " << p_n << "," << p_r
                << " if " << p_ac << "==-1 then " << p_n << "," << p_r << "=" << v_pack << "(" << v_regs << "[" << v_A
                << "](" << v_unpack << "(" << v_regs << "," << v_A << "+1," << v_top << ")))elseif " << p_ac << "==0 then "
                << p_n << "," << p_r << "=" << v_pack << "(" << v_regs << "[" << v_A << "]())else " << p_n << "," << p_r
                << "=" << v_pack << "(" << v_regs << "[" << v_A << "](" << v_unpack << "(" << v_regs << "," << v_A
                << "+1," << v_A << "+" << p_ac << ")))end if " << p_rc << "==-1 then for " << p_i << "=1," << p_n << " do "
                << v_regs << "[" << v_A << "+" << p_i << "-1]=" << p_r << "[" << p_i << "]end " << v_top << "=" << v_A
                << "+" << p_n << "-1 else for " << p_i << "=1," << p_rc << " do " << v_regs << "[" << v_A << "+" << p_i
                << "-1]=" << p_r << "[" << p_i << "]end end" << nl;
            break;
        case VOpcode::TailCall:
            out << "local " << p_ac << "=" << v_w1 << "-1 if " << p_ac << "==-1 then return " << v_regs << "[" << v_A
                << "](" << v_unpack << "(" << v_regs << "," << v_A << "+1," << v_top << "))elseif " << p_ac
                << "==0 then return " << v_regs << "[" << v_A << "]()else return " << v_regs << "[" << v_A << "]("
                << v_unpack << "(" << v_regs << "," << v_A << "+1," << v_A << "+" << p_ac << "))end" << nl;
            break;
        case VOpcode::Vararg:
            out << "local " << p_rc << "=" << v_w1 << "-1 local " << p_off << "=" << v_pr << "[" << static_cast<int>(s_np)
                << "]local " << p_av << "=" << v_nva << "-" << p_off << " if " << p_av << "<0 then " << p_av << "=0 end if " << p_rc
                << "==-1 then for " << p_i << "=1," << p_av << " do " << v_regs << "[" << v_A << "+" << p_i << "-1]="
                << v_va << "[" << p_off << "+" << p_i << "]end " << v_top << "=" << v_A << "+" << p_av
                << "-1 else for " << p_i << "=1," << p_rc << " do " << v_regs << "[" << v_A << "+" << p_i << "-1]="
                << v_va << "[" << p_off << "+" << p_i << "]end end" << nl;
            break;
        case VOpcode::Closure:
            out << "local " << p_cp << "=" << v_protos << "[" << v_w1 << "+1]local " << p_cuv << "={}for " << p_i
                << "=1,#" << p_cp << "[" << static_cast<int>(s_uv) << "]do local " << p_d << "=" << p_cp << "["
                << static_cast<int>(s_uv) << "][" << p_i << "]if " << p_d << "[1]then " << p_cuv << "[" << p_i
                << "]=" << v_regs << "[" << p_d << "[2]]else " << p_cuv << "[" << p_i << "]=" << a_uv << "["
                << p_d << "[2]+1]end end " << v_regs << "[" << v_A << "]=function(...)return " << v_exec << "("
                << v_w1 << "," << p_cuv << ",...)end" << nl;
            break;
        case VOpcode::Jmp:
            out << v_pc << "=" << v_w1 << nl;
            break;
        case VOpcode::JmpIf:
            out << "if " << v_regs << "[" << v_A << "]then " << v_pc << "=" << v_w1 << " end" << nl;
            break;
        case VOpcode::JmpIfNot:
            out << "if not " << v_regs << "[" << v_A << "]then " << v_pc << "=" << v_w1 << " end" << nl;
            break;
        case VOpcode::Return:
            out << "local " << p_rc << "=" << v_w1 << "-1 if " << p_rc << "==0 then return elseif " << p_rc
                << "==-1 then return " << v_unpack << "(" << v_regs << "," << v_A << "," << v_top
                << ")else return " << v_unpack << "(" << v_regs << "," << v_A << "," << v_A << "+" << p_rc << "-1)end" << nl;
            break;
        case VOpcode::ForNumPrep:
            out << v_regs << "[" << v_A << "]=tonumber(" << v_regs << "[" << v_A << "])" << nl
                << v_regs << "[" << v_A << "+1]=tonumber(" << v_regs << "[" << v_A << "+1])" << nl
                << v_regs << "[" << v_A << "+2]=tonumber(" << v_regs << "[" << v_A << "+2])" << nl
                << "if(" << v_regs << "[" << v_A << "+2]>=0 and " << v_regs << "[" << v_A << "]<=" << v_regs << "[" << v_A << "+1])or("
                << v_regs << "[" << v_A << "+2]<0 and " << v_regs << "[" << v_A << "]>=" << v_regs << "[" << v_A << "+1])then "
                << v_regs << "[" << v_A << "+3]=" << v_regs << "[" << v_A << "]" << nl << v_pc << "=" << v_w1 << " end" << nl;
            break;
        case VOpcode::ForNumStep:
            out << v_regs << "[" << v_A << "]=" << v_regs << "[" << v_A << "]+" << v_regs << "[" << v_A << "+2]" << nl
                << "if(" << v_regs << "[" << v_A << "+2]>=0 and " << v_regs << "[" << v_A << "]<=" << v_regs << "[" << v_A << "+1])or("
                << v_regs << "[" << v_A << "+2]<0 and " << v_regs << "[" << v_A << "]>=" << v_regs << "[" << v_A << "+1])then "
                << v_regs << "[" << v_A << "+3]=" << v_regs << "[" << v_A << "]" << nl << v_pc << "=" << v_w1 << " end" << nl;
            break;
        case VOpcode::ForGenPrep:
            if (features_.has_generalized_iter) {
                out << "if type(" << v_regs << "[" << v_A << "])=='table'and " << v_regs << "[" << v_A << "+1]==nil then local "
                    << p_mt << "=getmetatable(" << v_regs << "[" << v_A << "])if " << p_mt << " and " << p_mt << ".__iter then "
                    << v_regs << "[" << v_A << "]," << v_regs << "[" << v_A << "+1]," << v_regs << "[" << v_A << "+2]="
                    << p_mt << ".__iter(" << v_regs << "[" << v_A << "])else " << v_regs << "[" << v_A << "+1]="
                    << v_regs << "[" << v_A << "]" << nl << v_regs << "[" << v_A << "]=next end end" << nl;
            }
            out << v_pc << "=" << v_w1 << nl;
            break;
        case VOpcode::ForGenLoop:
            out << "local " << p_tgt << "=" << v_band << "(" << v_w1 << ",16777215)local " << p_nv << "=" << v_rsh
                << "(" << v_w1 << ",24)local " << p_n << "," << p_r << "=" << v_pack << "(" << v_regs << "[" << v_A
                << "](" << v_regs << "[" << v_A << "+1]," << v_regs << "[" << v_A << "+2]))for " << p_i << "=1,"
                << p_nv << " do " << v_regs << "[" << v_A << "+2+" << p_i << "]=" << p_r << "[" << p_i << "]end if "
                << v_regs << "[" << v_A << "+3]~=nil then " << v_regs << "[" << v_A << "+2]=" << v_regs << "[" << v_A
                << "+3]" << nl << v_pc << "=" << p_tgt << " end" << nl;
            break;
        case VOpcode::Count:
            break;
        }
    };

    std::function<void(size_t, size_t)> emit_tree = [&](size_t lo, size_t hi) {
        if (lo == hi) {
            emit_op_body(program.isa.decode_map[lo]);
            return;
        }
        size_t span = hi - lo;
        size_t mid = lo + span / 2;
        if (span >= 4) {
            uint32_t jitter = rng_.range_u32(0, 2);
            if (jitter == 0 && mid > lo) --mid;
            else if (jitter == 2 && mid + 1 < hi) ++mid;
        }
        bool flip = rng_.chance(0.5);
        if (!flip) {
            out << "if " << v_op << "<=" << mid << " then" << nl;
            emit_tree(lo, mid);
            out << "else" << nl;
            emit_tree(mid + 1, hi);
            out << "end" << nl;
        } else {
            out << "if " << v_op << ">" << mid << " then" << nl;
            emit_tree(mid + 1, hi);
            out << "else" << nl;
            emit_tree(lo, mid);
            out << "end" << nl;
        }
    };

    emit_tree(0, VIsaSpec::kPhysSpace - 1);

    out << "end" << nl << "end" << nl;
    out << "return " << v_exec << "(" << program.main_proto << ",{},...)" << nl;
    out << "end)(...)";
    if (!minify_) out << "\n";
    return out.str();
}

} // namespace luauvex
