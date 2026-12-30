# Validation tests

Standalone checks for the version-independence machinery:

- **`Ldisasm.h`** — the x64 length-disassembler used to steal whole instructions
  when inline-hooking, so hooks work regardless of how a function's prologue
  changes between game versions.
- **`AddressLibrary.h`** — the runtime reader for the "Address Library for F4SE
  Plugins" database (canonical meh321 *format 2*, plus the simple count-prefixed
  dumps used by some tooling).

`test_resolve.cpp` validates the length-disassembler against real Fallout 4
1.11.221/1.11.240 prologue bytes (captured from Ghidra; these
prologues are byte-identical between the two versions) and synthetic instructions, and
validates the address-library reader against both a count-prefixed dump and a
synthetic format-2 file.

## Run

```powershell
# from this folder; needs a VS2022 x64 dev prompt (vcvars64.bat) on PATH
# 1) build a format-2 test bin from a local address-library dump:
python make_fmt2.py <path-to>\version-1-11-191-0.bin fmt2_test.bin

# 2) compile and run:
cl /nologo /EHsc /std:c++17 /I..\src test_resolve.cpp /Fe:test_resolve.exe
test_resolve.exe <path-to>\version-1-11-191-0.bin fmt2_test.bin
```

Expected: `ALL TESTS PASSED (0 failures)`.

The four Next-Gen address-library IDs the plugin relies on
(`2192321` CompileFiles, `2192326` ConstructObjectList, `2192344` InitAllForms,
`2192489` OpenTES) are verified stable across 1.10.984, 1.11.191, 1.11.221 and
1.11.240; the same IDs resolve correctly in future Next-Gen builds.

Note: `2192314` is **not** CompileFiles - it is a dependency-checking helper that
never calls the loaders. An early build used it by mistake; the real
`TESDataHandler::CompileFiles` is `2192321`.

Re-verified in Ghidra against `Fallout4_1_11_240.exe`: `2192321` -> `0x2E8020`
(calls ConstructObjectList + InitAllForms + OpenTES), `2192326` -> `0x2E9FA0`,
`2192344` -> `0x2ECB50`, `2192489` -> `0x2F5630` (`LEA R8,[RCX+0x70]`).
