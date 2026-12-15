#pragma once

#include "luauvex/core/interner.hpp"
#include "luauvex/core/rng.hpp"
#include "luauvex/dialect/dialect.hpp"
#include "luauvex/ir/cfg_ir.hpp"
#include "luauvex/passes/pass.hpp"
#include "luauvex/vm/vm_compiler.hpp"

#include <string>
#include <vector>

namespace luauvex {

enum class NameMangleStyle : uint8_t {
    Minimal,
    Confusable,
};

class NameMangler {
public:
    NameMangler(NameMangleStyle style, CryptoRng& rng);

    [[nodiscard]] std::string next_name();
    [[nodiscard]] static bool is_reserved(std::string_view s) noexcept;

private:
    NameMangleStyle style_;
    CryptoRng& rng_;
    uint32_t counter_ = 0;
};

[[nodiscard]] std::string encode_lua_string_literal(std::string_view bytes,
                                                    const DialectFeatures& features);

class NativeEmitter {
public:
    NativeEmitter(const DialectFeatures& features,
                  const StringInterner& interner,
                  CryptoRng& rng,
                  NameMangleStyle mangle_style,
                  bool minify = true);

    [[nodiscard]] std::string emit(const IrModule& module, ProtectionProfile profile);

private:
    const DialectFeatures& features_;
    const StringInterner& interner_;
    CryptoRng& rng_;
    NameMangler mangler_;
    bool minify_;
};

class VmSynthesizer {
public:
    VmSynthesizer(const DialectFeatures& features,
                  CryptoRng& rng,
                  NameMangleStyle mangle_style,
                  bool enable_integrity_check,
                  bool minify = true);

    [[nodiscard]] std::string synthesize(const VProgram& program);

private:
    const DialectFeatures& features_;
    CryptoRng& rng_;
    NameMangler mangler_;
    bool enable_integrity_check_;
    bool minify_;
};

}
