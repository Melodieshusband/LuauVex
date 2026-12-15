#include "luauvex/pipeline/driver.hpp"

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>

namespace {

std::pair<int, std::string> run_process(const std::string& cmd) {
#ifdef _WIN32
    std::string full_cmd = "\"" + cmd + " 2>&1\"";
#else
    std::string full_cmd = cmd + " 2>&1";
#endif
    FILE* pipe = _popen(full_cmd.c_str(), "r");
    if (!pipe) return {-1, "popen failed"};
    std::string out;
    char buf[512];
    while (std::fgets(buf, sizeof(buf), pipe) != nullptr) {
        out += buf;
    }
    int rc = _pclose(pipe);
    return {rc, out};
}

std::string write_temp_file(const std::filesystem::path& p, std::string_view content) {
    std::ofstream ofs(p, std::ios::binary);
    ofs << content;
    return p.string();
}

}

int run_differential_tests() {
    int fails = 0;

    const char* luau_corpus = R"luau(
        export type Pair = { a: number, b: number }

        -- 1. Closures & mutable shared upvalues
        local function make_pair_counter(start: number)
            local x = start
            local function inc(d: number) x += d; return x end
            local function get() return x end
            return inc, get
        end
        local inc, get = make_pair_counter(10)
        print("c1", inc(5), get(), inc(2))

        -- 2. String interpolation, if-expr, continue, compound assign on table
        local t = { v = 10 }
        local calls = 0
        local function idx() calls += 1; return "v" end
        t[idx()] += 32
        print("c2", t.v, calls)

        local msg = `val={if t.v > 40 then "big" else "small"}`
        print("c3", msg)

        local sum = 0
        for i = 1, 10 do
            if i % 2 == 0 then continue end
            sum += i
        end
        print("c4", sum)

        -- 3. Generalized iteration + __iter metamethod
        local arr = { 10, 20, 30 }
        local acc = 0
        for _, v in arr do acc += v end
        print("c5", acc)

        local custom = setmetatable({ 3, 6, 9 }, {
            __iter = function(self)
                local i = 0
                return function()
                    i += 1
                    if i <= #self then return i, self[i] * 2 end
                    return nil
                end
            end
        })
        local cacc = 0
        for k, v in custom do cacc += k + v end
        print("c6", cacc)

        -- 4. Varargs & nil holes & MULTRET
        local function multi(...)
            return select("#", ...), ...
        end
        local n, a, b, c = multi(1, nil, 3)
        print("c7", n, a, b == nil, c)

        -- 5. Coroutines & yield inside closures
        local co = coroutine.create(function(x)
            local y = coroutine.yield(x + 1)
            return y * 2
        end)
        local ok1, r1 = coroutine.resume(co, 10)
        local ok2, r2 = coroutine.resume(co, 21)
        print("c8", ok1, r1, ok2, r2)

        -- 6. Tail recursion (must not stack overflow)
        local function tail_sum(k: number, tot: number): number
            if k <= 0 then return tot end
            return tail_sum(k - 1, tot + k)
        end
        print("c9", tail_sum(500, 0))
    )luau";

    const char* lua54_corpus = R"lua(
        local function make_counter(start)
            local x = start
            return function(d) x = x + d; return x end
        end
        local c = make_counter(5)
        print("l1", c(3), c(4))

        local sum = 0
        for i = 10, 1, -2 do
            sum = sum + i
        end
        print("l2", sum)

        local co = coroutine.create(function(a)
            local b = coroutine.yield(a * 3)
            return b + 7
        end)
        local _, v1 = coroutine.resume(co, 4)
        local _, v2 = coroutine.resume(co, 5)
        print("l3", v1, v2)

        local function tail(n, acc)
            if n == 0 then return acc end
            return tail(n - 1, acc + n)
        end
        print("l4", tail(15000, 0))
    )lua";

    auto tmp_dir = std::filesystem::temp_directory_path() / "luauvex_diff";
    std::filesystem::create_directories(tmp_dir);

    luauvex::ObfuscatorDriver driver;

#ifdef LUAUVEX_LUAU_BIN
    {
        std::string orig_path = write_temp_file(tmp_dir / "orig.luau", luau_corpus);
        auto [orig_rc, orig_out] = run_process(std::string("\"") + LUAUVEX_LUAU_BIN + "\" \"" + orig_path + "\"");
        if (orig_rc != 0) {
            std::cerr << "FAIL [diff]: baseline luau failed: " << orig_out << "\n";
            ++fails;
        } else {
            for (auto prof : {luauvex::ProtectionProfile::Lite,
                              luauvex::ProtectionProfile::Balanced,
                              luauvex::ProtectionProfile::Hardened,
                              luauvex::ProtectionProfile::Vm}) {
                luauvex::ObfuscateOptions opts;
                opts.dialect = luauvex::TargetDialect::Luau;
                opts.profile = prof;
                opts.seed = 424242ULL;
                auto res = driver.obfuscate(luau_corpus, opts, "corpus.luau");
                if (!res.success) {
                    std::cerr << "FAIL [diff/luau]: obfuscate failed for profile "
                              << luauvex::profile_to_string(prof) << "\n"
                              << res.diagnostics_text;
                    ++fails;
                    continue;
                }
                std::string obf_path = write_temp_file(
                    tmp_dir / ("obf_" + std::string(luauvex::profile_to_string(prof)) + ".luau"),
                    res.output_code);
                std::cout << "[diff] running luau/" << luauvex::profile_to_string(prof) << "...\n" << std::flush;
                auto [obf_rc, obf_out] = run_process(std::string("\"") + LUAUVEX_LUAU_BIN + "\" \"" + obf_path + "\"");
                if (obf_rc != 0 || obf_out != orig_out) {
                    std::cerr << "FAIL [diff/luau/" << luauvex::profile_to_string(prof)
                              << "]: rc=" << obf_rc << "\nExpected:\n" << orig_out
                              << "\nActual:\n" << obf_out << "\n";
                    ++fails;
                }
            }
        }
    }
#endif

#ifdef LUAUVEX_LUA_BIN
    {
        std::string orig_path = write_temp_file(tmp_dir / "orig.lua", lua54_corpus);
        auto [orig_rc, orig_out] = run_process(std::string("\"") + LUAUVEX_LUA_BIN + "\" \"" + orig_path + "\"");
        if (orig_rc != 0) {
            std::cerr << "FAIL [diff]: baseline lua54 failed: " << orig_out << "\n";
            ++fails;
        } else {
            for (auto prof : {luauvex::ProtectionProfile::Lite,
                              luauvex::ProtectionProfile::Balanced,
                              luauvex::ProtectionProfile::Hardened,
                              luauvex::ProtectionProfile::Vm}) {
                luauvex::ObfuscateOptions opts;
                opts.dialect = luauvex::TargetDialect::Lua54;
                opts.profile = prof;
                opts.seed = 999111ULL;
                auto res = driver.obfuscate(lua54_corpus, opts, "corpus.lua");
                if (!res.success) {
                    std::cerr << "FAIL [diff/lua54]: obfuscate failed\n" << res.diagnostics_text;
                    ++fails;
                    continue;
                }
                std::string obf_path = write_temp_file(
                    tmp_dir / ("obf_" + std::string(luauvex::profile_to_string(prof)) + ".lua"),
                    res.output_code);
                std::cout << "[diff] running lua54/" << luauvex::profile_to_string(prof) << "...\n" << std::flush;
                auto [obf_rc, obf_out] = run_process(std::string("\"") + LUAUVEX_LUA_BIN + "\" \"" + obf_path + "\"");
                if (obf_rc != 0 || obf_out != orig_out) {
                    std::cerr << "FAIL [diff/lua54/" << luauvex::profile_to_string(prof)
                              << "]: rc=" << obf_rc << "\nExpected:\n" << orig_out
                              << "\nActual:\n" << obf_out << "\n";
                    ++fails;
                }
            }
        }
    }
#endif

    return fails;
}
