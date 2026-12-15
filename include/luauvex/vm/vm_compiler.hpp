#pragma once

#include "luauvex/core/interner.hpp"
#include "luauvex/ir/cfg_ir.hpp"
#include "luauvex/vm/visa.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace luauvex {

struct VConst {
    enum class Kind : uint8_t { Nil, Bool, Number, Int64, EncryptedString };
    Kind kind = Kind::Nil;
    bool bool_val = false;
    double num_val = 0.0;
    int64_t int_val = 0;
    std::vector<uint8_t> enc_bytes;
    uint8_t str_salt = 0;
};

struct VProto {
    uint32_t id = 0;
    uint32_t num_params = 0;
    uint32_t max_regs = 0;
    bool has_vararg = false;
    std::vector<IrUpvalDesc> upvalues;
    std::vector<uint32_t> code;
};

struct VProgram {
    VIsaSpec isa;
    std::vector<VConst> constants;
    std::vector<VProto> protos;
    uint32_t main_proto = 0;
};

class VmCompiler {
public:
    VmCompiler(const StringInterner& interner, const VIsaSpec& isa);

    [[nodiscard]] VProgram compile(const IrModule& module, CryptoRng& rng);

private:
    VProto compile_function(const IrFunction& fn,
                            const IrModule& module,
                            VProgram& prog,
                            CryptoRng& rng);
    uint32_t intern_global_name(SymbolId sym, VProgram& prog, CryptoRng& rng);
    uint32_t map_const(ConstId cid, const IrModule& module, VProgram& prog, CryptoRng& rng);

    const StringInterner& interner_;
    const VIsaSpec& isa_;
    std::vector<uint32_t> const_remap_;
};

}
