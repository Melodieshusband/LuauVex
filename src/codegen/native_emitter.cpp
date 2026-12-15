#include "luauvex/codegen/codegen.hpp"

#include <cmath>
#include <iomanip>
#include <sstream>

namespace luauvex {

namespace {
std::string format_number(double v) {
    if (std::isnan(v)) return "(0/0)";
    if (std::isinf(v)) return (v > 0) ? "(1/0)" : "(-1/0)";
    std::ostringstream oss;
    oss << std::setprecision(17) << v;
    return oss.str();
}

const char* binop_lua_str(BinaryOp op) noexcept {
    switch (op) {
    case BinaryOp::Add:    return "+";
    case BinaryOp::Sub:    return "-";
    case BinaryOp::Mul:    return "*";
    case BinaryOp::Div:    return "/";
    case BinaryOp::IDiv:   return "//";
    case BinaryOp::Mod:    return "%";
    case BinaryOp::Pow:    return "^";
    case BinaryOp::Concat: return "..";
    case BinaryOp::Band:   return "&";
    case BinaryOp::Bor:    return "|";
    case BinaryOp::Bxor:   return "~";
    case BinaryOp::Shl:    return "<<";
    case BinaryOp::Shr:    return ">>";
    case BinaryOp::Eq:     return "==";
    case BinaryOp::Ne:     return "~=";
    case BinaryOp::Lt:     return "<";
    case BinaryOp::Le:     return "<=";
    case BinaryOp::Gt:     return ">";
    case BinaryOp::Ge:     return ">=";
    case BinaryOp::And:    return "and";
    case BinaryOp::Or:     return "or";
    }
    return "+";
}
}

NativeEmitter::NativeEmitter(const DialectFeatures& features,
                             const StringInterner& interner,
                             CryptoRng& rng,
                             NameMangleStyle mangle_style,
                             bool minify)
    : features_(features), interner_(interner), rng_(rng), mangler_(mangle_style, rng), minify_(minify) {}

std::string NativeEmitter::emit(const IrModule& module, ProtectionProfile ) {
    std::ostringstream out;
    const char* nl = minify_ ? " " : "\n";

    if (features_.dialect == TargetDialect::Luau && module.has_native_flag) {
        out << "--!native\n";
    }

    std::string v_unpack = mangler_.next_name();
    std::string v_pack   = mangler_.next_name();
    std::string v_env    = mangler_.next_name();
    std::string v_fns    = mangler_.next_name();
    std::string v_consts = mangler_.next_name();
    std::string v_dec    = mangler_.next_name();
    std::string v_xor    = mangler_.next_name();

    out << "local " << v_unpack << "=table and table.unpack or unpack\n";
    out << "local " << v_pack << "=function(...)return select('#',...),{...}end\n";

    if (features_.allow_fenv_emulation) {
        out << "local " << v_env << "=getfenv and getfenv(1)or _G\n";
    } else if (features_.dialect == TargetDialect::Luau ||
               features_.dialect == TargetDialect::Lua51 ||
               features_.dialect == TargetDialect::LuaJIT) {
        out << "local " << v_env << "=_G\n";
    } else {
        out << "local " << v_env << "=_ENV\n";
    }

    uint8_t skey = static_cast<uint8_t>(rng_.range_u32(17, 240));
    if (features_.has_bit32_lib) {
        out << "local " << v_xor << "=bit32.bxor\n";
    } else if (features_.has_bitwise_ops) {
        out << "local function " << v_xor << "(a,b)return a~b end\n";
    } else if (features_.has_bit_lib) {
        out << "local " << v_xor << "=bit.bxor\n";
    } else {
        out << "local function " << v_xor << "(a,b)local r,p=0,1 while a>0 or b>0 do "
               "local x,y=a%2,b%2 if x~=y then r=r+p end a=(a-x)/2 b=(b-y)/2 p=p*2 end return r end\n";
    }

    out << "local function " << v_dec << "(s,k)local t={}for i=1,#s do "
           "t[i]=string.char(" << v_xor << "(string.byte(s,i),(k+i*7)%256))end "
           "return table.concat(t)end\n";

    out << "local " << v_consts << "={";
    for (size_t i = 0; i < module.constants.size(); ++i) {
        if (i > 0) out << ",";
        const auto& c = module.constants[i];
        switch (c.kind) {
        case IrConst::Kind::Nil:    out << "nil"; break;
        case IrConst::Kind::Bool:   out << (c.bool_val ? "true" : "false"); break;
        case IrConst::Kind::Number: out << format_number(c.num_val); break;
        case IrConst::Kind::Int64:  out << c.int_val; break;
        case IrConst::Kind::String: {
            std::string enc(c.str_val.size(), '\0');
            for (size_t j = 0; j < c.str_val.size(); ++j) {
                uint8_t k = static_cast<uint8_t>((skey + (j + 1) * 7) & 0xFFu);
                enc[j] = static_cast<char>(static_cast<uint8_t>(c.str_val[j]) ^ k);
            }
            out << v_dec << "(" << encode_lua_string_literal(enc, features_) << ","
                << static_cast<int>(skey) << ")";
            break;
        }
        }
    }
    out << "}\n";

    out << "local " << v_fns << "={}\n";

    for (const auto& fn : module.functions) {
        std::string v_uv   = mangler_.next_name();
        std::string v_regs = mangler_.next_name();
        std::string v_st   = mangler_.next_name();
        std::string v_top  = mangler_.next_name();
        std::string v_va_n = mangler_.next_name();
        std::string v_va_t = mangler_.next_name();

        if (fn.is_native && features_.dialect == TargetDialect::Luau) {
            out << "@native\n";
        }
        out << v_fns << "[" << (fn.id.id + 1) << "]=function(" << v_uv;
        for (uint32_t p = 0; p < fn.num_params; ++p) {
            out << ",_p" << p;
        }
        if (fn.has_vararg) {
            out << ",...";
        }
        out << ")\n";
        out << "local " << v_regs << "={}\n";
        for (uint32_t p = 0; p < fn.num_params; ++p) {
            out << v_regs << "[" << p << "]=_p" << p << "\n";
        }
        if (fn.has_vararg) {
            out << "local " << v_va_n << "," << v_va_t << "=" << v_pack << "(...)\n";
        }
        out << "local " << v_top << "=0\n";
        out << "local " << v_st << "=" << fn.entry_block.id << "\n";
        out << "while true do\n";

        for (size_t bi = 0; bi < fn.blocks.size(); ++bi) {
            const auto& bb = fn.blocks[bi];
            out << (bi == 0 ? "if " : "elseif ") << v_st << "==" << bb.id.id << " then\n";
            for (const auto& ins : bb.instrs) {
                switch (ins.op) {
                case IrOp::Nop:
                    break;
                case IrOp::LoadK:
                    out << v_regs << "[" << ins.dst.id << "]=" << v_consts << "["
                        << (ins.const_id.id + 1) << "]\n";
                    break;
                case IrOp::LoadNil:
                    for (int32_t k = 0; k < ins.imm1; ++k) {
                        out << v_regs << "[" << (ins.dst.id + k) << "]=nil\n";
                    }
                    break;
                case IrOp::LoadBool:
                    out << v_regs << "[" << ins.dst.id << "]="
                        << (ins.imm1 ? "true" : "false") << "\n";
                    break;
                case IrOp::Move:
                    out << v_regs << "[" << ins.dst.id << "]=" << v_regs << "[" << ins.src1.id << "]\n";
                    break;
                case IrOp::NewTable:
                    out << v_regs << "[" << ins.dst.id << "]={}\n";
                    break;
                case IrOp::BinOp:
                    if (ins.bin_op == BinaryOp::IDiv && !features_.has_floor_div) {
                        out << v_regs << "[" << ins.dst.id << "]=math.floor(" << v_regs << "["
                            << ins.src1.id << "]/" << v_regs << "[" << ins.src2.id << "])\n";
                    } else {
                        out << v_regs << "[" << ins.dst.id << "]=" << v_regs << "[" << ins.src1.id
                            << "]" << binop_lua_str(ins.bin_op) << v_regs << "[" << ins.src2.id << "]\n";
                    }
                    break;
                case IrOp::UnOp: {
                    const char* uo = "-";
                    if (ins.un_op == UnaryOp::Not) uo = "not ";
                    else if (ins.un_op == UnaryOp::Len) uo = "#";
                    else if (ins.un_op == UnaryOp::Bnot) uo = "~";
                    out << v_regs << "[" << ins.dst.id << "]=" << uo << v_regs << "[" << ins.src1.id << "]\n";
                    break;
                }
                case IrOp::GetGlobal:
                    out << v_regs << "[" << ins.dst.id << "]=" << v_env << "["
                        << encode_lua_string_literal(interner_.get(ins.sym), features_) << "]\n";
                    break;
                case IrOp::SetGlobal:
                    out << v_env << "[" << encode_lua_string_literal(interner_.get(ins.sym), features_)
                        << "]=" << v_regs << "[" << ins.src1.id << "]\n";
                    break;
                case IrOp::BoxAlloc:
                    out << v_regs << "[" << ins.dst.id << "]={" << v_regs << "[" << ins.src1.id << "]}\n";
                    break;
                case IrOp::BoxGet:
                    out << v_regs << "[" << ins.dst.id << "]=" << v_regs << "[" << ins.src1.id << "][1]\n";
                    break;
                case IrOp::BoxSet:
                    out << v_regs << "[" << ins.dst.id << "][1]=" << v_regs << "[" << ins.src1.id << "]\n";
                    break;
                case IrOp::GetUpval:
                    out << v_regs << "[" << ins.dst.id << "]=" << v_uv << "[" << (ins.imm1 + 1) << "]\n";
                    break;
                case IrOp::SetUpval:
                    out << v_uv << "[" << (ins.imm1 + 1) << "]=" << v_regs << "[" << ins.src1.id << "]\n";
                    break;
                case IrOp::GetTable:
                    out << v_regs << "[" << ins.dst.id << "]=" << v_regs << "[" << ins.src1.id << "]["
                        << v_regs << "[" << ins.src2.id << "]]\n";
                    break;
                case IrOp::SetTable:
                    out << v_regs << "[" << ins.dst.id << "][" << v_regs << "[" << ins.src1.id << "]]="
                        << v_regs << "[" << ins.src2.id << "]\n";
                    break;
                case IrOp::SetList:
                    out << "do local _e="
                        << (ins.imm1 == kVariadic ? v_top : std::to_string(ins.src1.id + ins.imm1 - 1))
                        << " for _i=" << ins.src1.id << ",_e do " << v_regs << "[" << ins.dst.id
                        << "][_i-" << ins.src1.id << "+" << ins.imm2 << "]=" << v_regs << "[_i]end end\n";
                    break;
                case IrOp::Self:
                    out << v_regs << "[" << (ins.dst.id + 1) << "]=" << v_regs << "[" << ins.src1.id << "] "
                        << v_regs << "[" << ins.dst.id << "]=" << v_regs << "[" << ins.src1.id << "]["
                        << v_consts << "[" << (ins.const_id.id + 1) << "]]\n";
                    break;
                case IrOp::Call: {
                    out << "do local _n,_r=" << v_pack << "(" << v_regs << "[" << ins.dst.id << "](";
                    if (ins.imm1 == kVariadic) {
                        out << v_unpack << "(" << v_regs << "," << (ins.dst.id + 1) << "," << v_top << ")";
                    } else if (ins.imm1 > 0) {
                        out << v_unpack << "(" << v_regs << "," << (ins.dst.id + 1) << ","
                            << (ins.dst.id + ins.imm1) << ")";
                    }
                    out << ")) ";
                    if (ins.imm2 == kVariadic) {
                        out << "for _i=1,_n do " << v_regs << "[" << ins.dst.id << "+_i-1]=_r[_i]end "
                            << v_top << "=" << ins.dst.id << "+_n-1 ";
                    } else {
                        out << "for _i=1," << ins.imm2 << " do " << v_regs << "[" << ins.dst.id
                            << "+_i-1]=_r[_i]end ";
                    }
                    out << "end\n";
                    break;
                }
                case IrOp::TailCall:
                    out << "return " << v_regs << "[" << ins.dst.id << "](";
                    if (ins.imm1 == kVariadic) {
                        out << v_unpack << "(" << v_regs << "," << (ins.dst.id + 1) << "," << v_top << ")";
                    } else if (ins.imm1 > 0) {
                        out << v_unpack << "(" << v_regs << "," << (ins.dst.id + 1) << ","
                            << (ins.dst.id + ins.imm1) << ")";
                    }
                    out << ")\n";
                    break;
                case IrOp::Vararg:
                    if (ins.imm1 == kVariadic) {
                        out << "for _i=1," << v_va_n << " do " << v_regs << "[" << ins.dst.id
                            << "+_i-1]=" << v_va_t << "[_i]end " << v_top << "=" << ins.dst.id
                            << "+" << v_va_n << "-1\n";
                    } else {
                        out << "for _i=1," << ins.imm1 << " do " << v_regs << "[" << ins.dst.id
                            << "+_i-1]=" << v_va_t << "[_i]end\n";
                    }
                    break;
                case IrOp::Closure: {
                    const auto& cfn = module.functions[ins.func_id.id];
                    out << "do local _cuv={";
                    for (size_t ui = 0; ui < cfn.upvalues.size(); ++ui) {
                        if (ui > 0) out << ",";
                        if (cfn.upvalues[ui].is_local_reg) {
                            out << v_regs << "[" << cfn.upvalues[ui].index << "]";
                        } else {
                            out << v_uv << "[" << (cfn.upvalues[ui].index + 1) << "]";
                        }
                    }
                    out << "} " << v_regs << "[" << ins.dst.id << "]=function(...)return "
                        << v_fns << "[" << (ins.func_id.id + 1) << "](_cuv,...)end end\n";
                    break;
                }
                case IrOp::Jump:
                    out << v_st << "=" << ins.target1.id << "\n";
                    break;
                case IrOp::Branch:
                    out << "if " << v_regs << "[" << ins.src1.id << "] then " << v_st << "="
                        << ins.target1.id << " else " << v_st << "=" << ins.target2.id << " end\n";
                    break;
                case IrOp::Return:
                    if (ins.imm1 == 0) {
                        out << "return\n";
                    } else if (ins.imm1 == kVariadic) {
                        out << "return " << v_unpack << "(" << v_regs << "," << ins.src1.id << ","
                            << v_top << ")\n";
                    } else {
                        out << "return " << v_unpack << "(" << v_regs << "," << ins.src1.id << ","
                            << (ins.src1.id + ins.imm1 - 1) << ")\n";
                    }
                    break;
                case IrOp::ForNumPrep:
                    out << v_regs << "[" << ins.dst.id << "]=tonumber(" << v_regs << "[" << ins.dst.id << "]) "
                        << v_regs << "[" << (ins.dst.id + 1) << "]=tonumber(" << v_regs << "[" << (ins.dst.id + 1) << "]) "
                        << v_regs << "[" << (ins.dst.id + 2) << "]=tonumber(" << v_regs << "[" << (ins.dst.id + 2) << "]) "
                        << "if(" << v_regs << "[" << (ins.dst.id + 2) << "]>=0 and " << v_regs << "[" << ins.dst.id << "]<="
                        << v_regs << "[" << (ins.dst.id + 1) << "])or(" << v_regs << "[" << (ins.dst.id + 2) << "]<0 and "
                        << v_regs << "[" << ins.dst.id << "]>=" << v_regs << "[" << (ins.dst.id + 1) << "])then "
                        << v_regs << "[" << (ins.dst.id + 3) << "]=" << v_regs << "[" << ins.dst.id << "] "
                        << v_st << "=" << ins.target1.id << " else " << v_st << "=" << ins.target2.id << " end\n";
                    break;
                case IrOp::ForNumStep:
                    out << v_regs << "[" << ins.dst.id << "]=" << v_regs << "[" << ins.dst.id << "]+"
                        << v_regs << "[" << (ins.dst.id + 2) << "] "
                        << "if(" << v_regs << "[" << (ins.dst.id + 2) << "]>=0 and " << v_regs << "[" << ins.dst.id << "]<="
                        << v_regs << "[" << (ins.dst.id + 1) << "])or(" << v_regs << "[" << (ins.dst.id + 2) << "]<0 and "
                        << v_regs << "[" << ins.dst.id << "]>=" << v_regs << "[" << (ins.dst.id + 1) << "])then "
                        << v_regs << "[" << (ins.dst.id + 3) << "]=" << v_regs << "[" << ins.dst.id << "] "
                        << v_st << "=" << ins.target1.id << " else " << v_st << "=" << ins.target2.id << " end\n";
                    break;
                case IrOp::ForGenPrep:
                    if (features_.has_generalized_iter) {
                        out << "if type(" << v_regs << "[" << ins.dst.id << "])=='table' and "
                            << v_regs << "[" << (ins.dst.id + 1) << "]==nil then "
                            << "local _mt=getmetatable(" << v_regs << "[" << ins.dst.id << "]) "
                            << "if _mt and _mt.__iter then "
                            << v_regs << "[" << ins.dst.id << "]," << v_regs << "[" << (ins.dst.id + 1) << "],"
                            << v_regs << "[" << (ins.dst.id + 2) << "]=_mt.__iter(" << v_regs << "[" << ins.dst.id << "]) "
                            << "else " << v_regs << "[" << (ins.dst.id + 1) << "]=" << v_regs << "[" << ins.dst.id << "] "
                            << v_regs << "[" << ins.dst.id << "]=next end end\n";
                    }
                    out << v_st << "=" << ins.target1.id << "\n";
                    break;
                case IrOp::ForGenLoop:
                    out << "do local _,_r=" << v_pack << "(" << v_regs << "[" << ins.dst.id << "]("
                        << v_regs << "[" << (ins.dst.id + 1) << "]," << v_regs << "[" << (ins.dst.id + 2) << "])) "
                        << "for _i=1," << ins.imm1 << " do " << v_regs << "[" << (ins.dst.id + 2)
                        << "+_i]=_r[_i]end "
                        << "if " << v_regs << "[" << (ins.dst.id + 3) << "]~=nil then "
                        << v_regs << "[" << (ins.dst.id + 2) << "]=" << v_regs << "[" << (ins.dst.id + 3) << "] "
                        << v_st << "=" << ins.target1.id << " else " << v_st << "=" << ins.target2.id << " end end\n";
                    break;
                }
            }
        }
        out << "end" << nl << "end" << nl << "end" << nl;
    }

    out << "return " << v_fns << "[" << (module.main_func.id + 1) << "]({},...)";
    if (!minify_) out << "\n";
    return out.str();
}

}
