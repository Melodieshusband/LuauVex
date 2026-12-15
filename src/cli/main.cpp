#include "luauvex/pipeline/driver.hpp"

#include <cstdlib>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>

namespace {

void print_usage() {
    std::cout <<
        "LuauVex - Multi-Dialect Lua & Luau Obfuscator\n"
        "Usage: luauvex <input.luau|lua> [options]\n\n"
        "Options:\n"
        "  -o, --output <file>        Output file (default: stdout)\n"
        "  -d, --dialect <name>       Target dialect: luau (default), lua51, lua52, lua53, lua54, luajit\n"
        "  -p, --profile <name>       Protection profile: lite, balanced, hardened, vm (default)\n"
        "  -s, --seed <number>        Deterministic PRNG seed (uint64)\n"
        "  --mangle <minimal|confuse> Identifier mangling style (default: confuse)\n"
        "  --compat-fenv              Enable getfenv/setfenv compatibility\n"
        "  --no-integrity             Disable runtime anti-hook integrity binding\n"
        "  --no-minify                Disable single-line minification\n"
        "  --source-map <file>        Write .vexmap JSON source map\n"
        "  -h, --help                 Show this help\n";
}

}

int main(int argc, char** argv) {
    if (argc < 2) {
        print_usage();
        return 1;
    }

    std::string input_path;
    std::string output_path;
    std::string map_path;
    luauvex::ObfuscateOptions opts;

    for (int i = 1; i < argc; ++i) {
        std::string_view arg = argv[i];
        if (arg == "-h" || arg == "--help") {
            print_usage();
            return 0;
        } else if ((arg == "-o" || arg == "--output") && i + 1 < argc) {
            output_path = argv[++i];
        } else if ((arg == "-d" || arg == "--dialect") && i + 1 < argc) {
            auto d = luauvex::DialectFeatures::parse_name(argv[++i]);
            if (!d) {
                std::cerr << "Unknown dialect\n";
                return 1;
            }
            opts.dialect = *d;
        } else if ((arg == "-p" || arg == "--profile") && i + 1 < argc) {
            auto p = luauvex::parse_profile_name(argv[++i]);
            if (!p) {
                std::cerr << "Unknown profile\n";
                return 1;
            }
            opts.profile = *p;
        } else if ((arg == "-s" || arg == "--seed") && i + 1 < argc) {
            opts.seed = std::strtoull(argv[++i], nullptr, 0);
        } else if (arg == "--mangle" && i + 1 < argc) {
            std::string_view m = argv[++i];
            if (m == "minimal") opts.mangle_style = luauvex::NameMangleStyle::Minimal;
            else opts.mangle_style = luauvex::NameMangleStyle::Confusable;
        } else if (arg == "--compat-fenv") {
            opts.allow_fenv_emulation = true;
        } else if (arg == "--no-integrity") {
            opts.enable_integrity_check = false;
        } else if (arg == "--no-minify") {
            opts.minify = false;
        } else if (arg == "--source-map" && i + 1 < argc) {
            map_path = argv[++i];
            opts.generate_source_map = true;
        } else if (!arg.empty() && arg[0] == '-') {
            std::cerr << "Unknown option: " << arg << "\n";
            return 1;
        } else {
            input_path = std::string(arg);
        }
    }

    if (input_path.empty()) {
        std::cerr << "Error: missing input file\n";
        return 1;
    }

    std::ifstream ifs(input_path, std::ios::binary);
    if (!ifs) {
        std::cerr << "Error: cannot open input file: " << input_path << "\n";
        return 1;
    }
    std::ostringstream ss;
    ss << ifs.rdbuf();

    luauvex::ObfuscatorDriver driver;
    auto res = driver.obfuscate(ss.str(), opts, input_path);
    if (!res.diagnostics_text.empty()) {
        std::cerr << res.diagnostics_text;
    }
    if (!res.success) {
        return 1;
    }

    if (output_path.empty()) {
        std::cout << res.output_code;
    } else {
        std::ofstream ofs(output_path, std::ios::binary);
        if (!ofs) {
            std::cerr << "Error: cannot write output file: " << output_path << "\n";
            return 1;
        }
        ofs << res.output_code;
    }

    if (opts.generate_source_map && !map_path.empty()) {
        std::ofstream mfs(map_path, std::ios::binary);
        if (mfs) {
            mfs << res.source_map_json;
        }
    }

    return 0;
}
