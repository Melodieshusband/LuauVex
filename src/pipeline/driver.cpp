#include "luauvex/pipeline/driver.hpp"

#include "luauvex/core/arena.hpp"
#include "luauvex/core/interner.hpp"
#include "luauvex/core/rng.hpp"
#include "luauvex/frontend/lexer.hpp"
#include "luauvex/frontend/parser.hpp"
#include "luauvex/ir/ir_builder.hpp"
#include "luauvex/ir/ir_verifier.hpp"
#include "luauvex/sema/sema.hpp"
#include "luauvex/vm/visa.hpp"
#include "luauvex/vm/vm_compiler.hpp"

#include <chrono>
#include <random>
#include <sstream>

namespace luauvex {

ObfuscateResult ObfuscatorDriver::obfuscate(std::string_view source,
                                            const ObfuscateOptions& opts,
                                            std::string_view filename) {
    ObfuscateResult res;

    DialectFeatures features = DialectFeatures::for_dialect(opts.dialect);
    if (opts.allow_fenv_emulation) {
        features.allow_fenv_emulation = true;
    }

    BumpArena arena;
    StringInterner interner(arena);
    DiagnosticEngine diag;
    uint64_t active_seed = opts.seed;
    if (active_seed == 0) {
        std::random_device rd;
        uint64_t hi = (static_cast<uint64_t>(rd()) << 32) ^ static_cast<uint64_t>(rd());
        uint64_t clk = static_cast<uint64_t>(
            std::chrono::high_resolution_clock::now().time_since_epoch().count());
        active_seed = hi ^ clk;
        if (active_seed == 0) active_seed = 0x5665784C75617531ULL;
    }
    CryptoRng rng(active_seed);

    Lexer lexer(source, features, arena, diag);
    Parser parser(lexer, features, arena, interner, diag);
    AstChunk chunk = parser.parse_chunk();

    if (diag.has_errors()) {
        res.diagnostics_text = diag.format_all(filename);
        return res;
    }

    SemanticAnalyzer sema(diag);
    SemaResult sema_res = sema.analyze(chunk);

    IrBuilder builder(features, interner, sema_res, diag);
    IrModule ir = builder.build(chunk);

    if (diag.has_errors() || !IrVerifier::verify(ir, diag)) {
        res.diagnostics_text = diag.format_all(filename);
        return res;
    }

    PassContext pctx{features, rng, diag, opts.profile};
    if (opts.profile == ProtectionProfile::Vm) {
        PassManager pm;
        pm.add_pass(make_constant_obf_pass());
        pm.add_pass(make_opaque_predicates_pass());
        pm.run_all(ir, pctx);

        VIsaSpec isa = VIsaSpec::generate(rng);
        VmCompiler vmc(interner, isa);
        VProgram vprog = vmc.compile(ir, rng);

        VmSynthesizer synth(features, rng, opts.mangle_style, opts.enable_integrity_check, opts.minify);
        res.output_code = synth.synthesize(vprog);
    } else {
        PassManager pm;
        PassManager::populate_for_profile(pm, opts.profile);
        pm.run_all(ir, pctx);

        NativeEmitter emitter(features, interner, rng, opts.mangle_style, opts.minify);
        res.output_code = emitter.emit(ir, opts.profile);
    }

    if (opts.generate_source_map) {
        std::ostringstream sm;
        sm << "{\n"
           << "  \"version\": 1,\n"
           << "  \"dialect\": \"" << DialectFeatures::to_string(opts.dialect) << "\",\n"
           << "  \"profile\": \"" << profile_to_string(opts.profile) << "\",\n"
           << "  \"seed\": " << active_seed << ",\n"
           << "  \"functions\": [\n";
        for (size_t i = 0; i < ir.functions.size(); ++i) {
            sm << "    {\"id\": " << ir.functions[i].id.id << ", \"name\": \""
               << ir.functions[i].debug_name << "\", \"blocks\": "
               << ir.functions[i].blocks.size() << "}";
            if (i + 1 < ir.functions.size()) sm << ",";
            sm << "\n";
        }
        sm << "  ]\n}\n";
        res.source_map_json = sm.str();
    }

    res.diagnostics_text = diag.format_all(filename);
    res.success = !diag.has_errors();
    return res;
}

}
