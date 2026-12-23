# isa-check

Fast, cross-platform x86/x86-64 **ISA regression & symbol blame gate** for CI — scans **Windows PE** (`.exe`, `.dll`, `.pyd`, `.asi`), **Linux ELF** (`.so`), **macOS Mach-O**, and **Python wheels** (`.whl`) to catch accidental `AVX2`, `FMA`, `BMI2`, or `AVX-512` leaks **before** users hit `0xC000001D` / `SIGILL`.

Built in Rust on top of `iced-x86`, `object`, `pdb`, and `undname`. Runs offline with zero external C dependencies.

## Why?

Tools that simply list every SIMD instruction in a binary drown you in false positives from runtime-dispatched CRT helpers (`memcpy`, `log10`, `__ftol3`, `__dtol3`, etc.).

`isa-check` fixes that in two ways:
1. **Separates runtime-guarded CRT dispatch** (when `cpuid` + `xgetbv` are present) and flags `TZCNT`/`LZCNT` accurately as non-`SIGILL` `BSF`/`BSR` aliases on pre-Haswell Intel CPUs.
2. **`isa-check diff <old> <new>`** catches **only newly introduced** ISA regressions with demangled symbol names and exact instruction offsets.

### Real-world proof on an Intel Core i3-3210 (Ivy Bridge — AVX1, no AVX2/BMI2/FMA)

~~~text
> isa-check diff demo\good.exe demo\bad.exe --target ivy-bridge --fail-on-regression
[REGRESSION] ISA DIFF: demo\good.exe -> demo\bad.exe
Effective ISA: x86-64-v2 -> x86-64-v3
Newly Introduced Extensions: BMI2

Newly Affected Functions:
  + AVX2 (x86-64-v3) 1x in int __cdecl leaky_avx2_sum(int const *, int const *) @ 0x140007274 -> `vpaddd ymm1,ymm0,[rcx]`
  + BMI2 (x86-64-v3) 1x in unsigned __int64 __cdecl leaky_bmi2_pdep(unsigned __int64, unsigned __int64) @ 0x1400072a0 -> `pdep rax,rcx,rdx`
  + FMA  (x86-64-v3) 1x in float __cdecl leaky_fma_dot(float, float, float) @ 0x1400072b0 -> `vfmadd213ss xmm0,xmm1,xmm2`

> demo\bad.exe --crash
EXIT_CODE=-1073741795   # 0xC000001D (STATUS_ILLEGAL_INSTRUCTION)
~~~

*(Running `bad.exe` without `--crash` printed `OK!` — the exact way `--version` smoke tests miss fatal `BMI2`/`AVX2` crashes in production.)*

## Install

~~~bash
uvx isa-check app.exe --target ivy-bridge
# or
pip install isa-check
# or
cargo build --release
~~~

## Usage

~~~bash
# Scan a single binary or wheel against a target CPU baseline
isa-check app.exe --target ivy-bridge
isa-check dist/pkg-1.0-cp312-win_amd64.whl --fail-above v2

# Release-to-release regression gate (best for CI — ignores existing CRT/dispatch code)
isa-check diff old/app.exe new/app.exe --target ivy-bridge --fail-on-regression

# Whitelist intentional runtime-dispatched symbols
isa-check lib.so --target v2 --allow-symbol "*_avx2*" --allow-symbol "*_ifunc*"

# JSON or SARIF 2.1.0 output for GitHub Code Scanning
isa-check app.exe --target v2 --format sarif > isa-check.sarif
~~~

## GitHub Action

~~~yaml
- uses: master4824/isa-check@main
  with:
    file: dist/my-app.exe
    old_file: previous-release/my-app.exe
    target: ivy-bridge
~~~

## Honest Limitations

Static binary analysis cannot prove with 100% certainty whether an arbitrary function is reachable behind a runtime CPUID guard in another module. Use `isa-check diff` + `--allow-symbol` as your fast CI regression gate, and pair it with emulated runtime tests (e.g. QEMU `-cpu Nehalem`) for high-stakes releases.

## License

MIT — Copyright (c) 2026 master4824
