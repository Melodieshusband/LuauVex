<div align="center">

# LuauVex

### A multi-dialect Lua & Luau obfuscator, written in C++ while learning C++

A from-scratch compiler pipeline — lexer, parser, CFG-based IR, obfuscation passes, and a custom bytecode VM — for Lua 5.1–5.4, LuaJIT, and Luau.

![C++](https://img.shields.io/badge/C%2B%2B-20-00599C?logo=cplusplus&logoColor=white)
![CMake](https://img.shields.io/badge/build-CMake-064F8C?logo=cmake&logoColor=white)
![License](https://img.shields.io/badge/license-MIT-blue)
![Status](https://img.shields.io/badge/status-learning%20project-orange)
![Dependencies](https://img.shields.io/badge/dependencies-none-success)

[Why this exists](#why-this-exists) •
[Quick start](#quick-start) •
[Pipeline](#pipeline) •
[Supported dialects](#supported-dialects) •
[Protection profiles](#protection-profiles) •
[CLI options](#cli-options) •
[Example](#example) •
[Project structure](#project-structure) •
[Limitations](#limitations)

</div>

---

> [!NOTE]
> **This is a C++ learning project, not a polished tool.** I normally write Python (see [Weak-Lua-Obfuscator](https://github.com/Melodieshusband/Weak-Lua-Obfuscator)), and I wanted to actually learn C++ by building something harder than a tutorial exercise — a real compiler pipeline instead of a toy. This is the result. It's rough in places, the tests are thin, and it hasn't been battle-tested the way my Python obfuscator has. I'm publishing it mostly in case the code is useful or interesting to someone, not because I think it's production-ready.

## Why this exists

I already had a working Lua/Luau obfuscator in Python. Writing the same kind of thing in C++ — with a real lexer/parser, a typed AST, a CFG-based IR with a verifier, and an actual pass manager instead of string manipulation — seemed like a good way to learn the language properly: manual memory layout, RAII, move semantics, templates, the works. LuauVex is what came out of that.

It takes Lua/Luau source in, runs it through a small compiler pipeline, and emits either obfuscated-but-still-plain-Lua source, or a program compiled to a custom virtual instruction set with a per-build randomized VM interpreter.

## Quick start

**Requirements:** a C++20 compiler (MSVC, Clang, or GCC/MinGW) and CMake 3.20+. No third-party dependencies.

```bash
git clone https://github.com/Melodieshusband/LuauVex.git
cd LuauVex

cmake -B build -G Ninja
cmake --build build

./build/luauvex examples/demo.luau -o demo.obf.luau
```

Run the tests with CTest:

```bash
cmake --build build --target luauvex_tests
ctest --test-dir build
```

## Pipeline

```
source (.lua / .luau)
      │
      ▼
   Lexer  ──▶  Parser  ──▶  Sema
                                │
                                ▼
                          CFG-based IR  ──▶  IR Verifier
                                │
                                ▼
                     Obfuscation passes
            (constant obfuscation, opaque predicates,
                control-flow flattening)
                                │
                  ┌─────────────┴─────────────┐
                  ▼                           ▼
           Native emitter              VM compiler + synthesizer
         (obfuscated Lua source)   (custom bytecode + interpreter)
```

Each stage is its own translation unit with its own header: `frontend/` (lexer, parser, AST), `sema/`, `ir/` (CFG, builder, verifier), `passes/` (the IR passes above, run through a `PassManager`), `vm/` (the virtual ISA and bytecode compiler), and `codegen/` (name mangling and the two output emitters).

## Supported dialects

| Dialect | Flag | Notes |
| --- | --- | --- |
| **Luau** (default) | `--dialect luau` / `--dialect roblox` | Type annotations, compound assignment, string interpolation, `continue`, generalized iteration, `if`-expressions, `buffer` library |
| **Lua 5.1** | `--dialect lua51` | Baseline syntax, `getfenv`/`setfenv` emulation support |
| **Lua 5.2** | `--dialect lua52` | `goto`/labels, native `bit32` |
| **Lua 5.3** | `--dialect lua53` | Native bitwise operators, floor division, 64-bit integer subtype |
| **Lua 5.4** | `--dialect lua54` | Same as 5.3, plus `<const>`/`<close>` attributes |
| **LuaJIT** | `--dialect luajit` | `goto`/labels, native `bit` library, binary literals |

Each dialect is a `DialectFeatures` struct that flips feature flags on or off (type annotations, string interpolation, bitwise operator syntax, etc.) — the lexer, parser, and both code emitters read from it instead of hard-coding one Lua version.

## Protection profiles

| Profile | Flag | What runs |
| --- | --- | --- |
| **Lite** | `--profile lite` | Constant obfuscation only |
| **Balanced** | `--profile balanced` | Constant obfuscation + opaque predicates |
| **Hardened** | `--profile hardened` | Constant obfuscation + opaque predicates + control-flow flattening |
| **Vm** (default) | `--profile vm` | All IR passes above, then compiled to a custom bytecode format with a randomized, per-build virtual ISA (aliased opcodes, randomized decode table, encrypted string pool) |

`lite`/`balanced`/`hardened` emit obfuscated-but-still-readable-as-Lua source through the native emitter. `vm` compiles the IR down to a `VProgram` and synthesizes a standalone interpreter for it, with every build getting its own opcode mapping and keys.

## CLI options

```
luauvex <input.luau|lua> [options]
```

| Option | Description |
| --- | --- |
| `-o, --output <file>` | Output file (default: stdout) |
| `-d, --dialect <name>` | Target dialect — `luau` (default), `lua51`, `lua52`, `lua53`, `lua54`, `luajit` |
| `-p, --profile <name>` | Protection profile — `lite`, `balanced`, `hardened`, `vm` (default) |
| `-s, --seed <number>` | Deterministic PRNG seed (uint64), useful for reproducible test builds |
| `--mangle <minimal\|confuse>` | Identifier mangling style |
| `--compat-fenv` | Enable `getfenv`/`setfenv` compatibility |
| `--no-integrity` | Disable the VM's runtime anti-hook integrity binding |
| `--no-minify` | Disable single-line minification |
| `--source-map <file>` | Write a `.vexmap` JSON source map alongside the output |

## Example

Input (`examples/demo.luau`, a small Luau snippet using type annotations, string interpolation, and `continue`):

```lua
local function makeScoreTracker(initial: number)
    local total = initial
    return function(delta: number): number
        total += delta
        return total
    end
end

local addScore = makeScoreTracker(100)
local bonus = if addScore(25) > 120 then "VIP" else "Regular"
```

Running it through the default `vm` profile compiles it to a standalone bytecode interpreter rather than readable Lua — the output is a self-contained chunk with a randomized opcode table and an encrypted string pool, around 40x the size of the input. `examples/demo.obf.luau` and `examples/demo.vexmap` (the matching source map) in this repo were generated from the snippet above.

## Project structure

```
.
├── CMakeLists.txt
├── cmake/
│   └── CompilerWarnings.cmake
├── include/luauvex/
│   ├── core/          Arena allocator, string interner, CSPRNG, diagnostics
│   ├── dialect/        Per-dialect feature flags
│   ├── frontend/       Lexer, parser, AST, tokens
│   ├── sema/           Semantic analysis
│   ├── ir/              CFG-based IR, builder, verifier
│   ├── passes/          IrPass interface, PassManager
│   ├── vm/              Virtual ISA (VIsaSpec) and bytecode compiler
│   ├── codegen/         Name mangler, native emitter, VM synthesizer
│   └── pipeline/        ObfuscatorDriver — ties every stage together
├── src/                 Implementation files mirroring the headers above
├── examples/            A sample input, its obfuscated output, and a source map
└── tests/
    ├── unit/            Lexer/parser and IR-pass tests
    └── differential/    Runs original vs. obfuscated output through a real
                         luau/lua binary (if found on the host) and compares
```

## Limitations

- This is the first non-trivial thing I've written in C++ — there are almost certainly rough edges in the memory management and API design that someone more experienced would do differently.
- Only tested with one real-world sample (`examples/demo.luau`) plus the unit tests. The differential tests only run if `luau`/`lua` binaries are found by CMake; I haven't validated this against a wide range of Luau scripts.
- No anti-tamper / anti-debugging layer in the VM yet — `--no-integrity` just disables a basic hook check, there's nothing close to the anti-tamper work in my Python obfuscator.
- `lua53`/`lua54` bitwise-operator codegen and the `luajit` native `bit` library path are implemented but not run against real interpreters in CI.
- Error messages from the diagnostic engine are functional but not particularly polished.

If you find a bug, or you're also learning C++ and see something that's clearly wrong, issues and PRs are welcome.

## Credits

Written by **Melodieshusband**, while learning C++.

## License

MIT License. See [`LICENSE`](LICENSE).

