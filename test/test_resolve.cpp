// Standalone validation for Ldisasm.h and AddressLibrary.h.
// Build: cl /EHsc /std:c++17 /I F4LoadTimeProfiler\src test_resolve.cpp
#include "Ldisasm.h"
#include "AddressLibrary.h"
#include <cstdio>
#include <string>

static int g_fail = 0;
#define CHECK(cond, msg, ...) do { if (cond) { printf("  [ OK ] " msg "\n", __VA_ARGS__); } \
	else { printf("  [FAIL] " msg "\n", __VA_ARGS__); g_fail++; } } while(0)

// ---- LDE test vectors captured from Ghidra disassembly of FO4 1.11.221 ----
struct Insn { const char* asm_; unsigned char bytes[16]; int len; int expLen; };

struct Seq { const char* name; const unsigned char* code; int total; int* lens; int nLens; int expStolen; };

static void testInsn(const char* label, const unsigned char* code, const int* expLens, int n, int expStolen)
{
	printf("--- %s ---\n", label);
	size_t off = 0;
	int stolen = 0, idx = 0;
	bool boundaryOk = true;
	for (int i = 0; i < n; i++) {
		size_t l = ldisasm(code + off, true);
		CHECK((int)l == expLens[i], "%s insn[%d] len=%zu expected=%d", label, i, l, expLens[i]);
		off += l;
	}
	// simulate the hooker stealing whole instructions until >= 14
	off = 0; stolen = 0;
	while (stolen < 14) { stolen += (int)ldisasm(code + stolen, true); }
	CHECK(stolen == expStolen, "%s stolen-bytes-to-14 = %d expected %d", label, stolen, expStolen);
}

int main(int argc, char** argv)
{
	printf("==== Length disassembler (real FO4 1.11.221 prologues) ====\n");

	// CompileFiles @0x2E7D00: 48 89 5C 24 10 | 48 89 6C 24 18 | 48 89 74 24 20 | 57 | 41 54 | 41 55
	// (byte-identical prologue on 1.11.240 @0x2E8020 - re-verified in Ghidra)
	{
		unsigned char c[] = {0x48,0x89,0x5C,0x24,0x10, 0x48,0x89,0x6C,0x24,0x18, 0x48,0x89,0x74,0x24,0x20, 0x57, 0x41,0x54, 0x41,0x55};
		int exp[] = {5,5,5,1,2,2};
		testInsn("CompileFiles", c, exp, 6, 15);
	}
	// OpenTES @0x2F5310: 48 83 EC 38 | 41 0F B6 C0 | 44 8B CA | 4C 8D 41 70 | 88 44 24 20 | 48 8D 91 74 01 00 00
	// (byte-identical prologue on 1.11.240 @0x2F5630 - re-verified in Ghidra)
	{
		unsigned char c[] = {0x48,0x83,0xEC,0x38, 0x41,0x0F,0xB6,0xC0, 0x44,0x8B,0xCA, 0x4C,0x8D,0x41,0x70, 0x88,0x44,0x24,0x20, 0x48,0x8D,0x91,0x74,0x01,0x00,0x00};
		int exp[] = {4,4,3,4,4,7};
		testInsn("OpenTES", c, exp, 6, 15);
	}
	// AddCompiledFile @0x2E6AA0: 48 89 5C 24 08 | 48 89 6C 24 10 | 48 89 74 24 18 | 57 | 41 56 | 41 57
	{
		unsigned char c[] = {0x48,0x89,0x5C,0x24,0x08, 0x48,0x89,0x6C,0x24,0x10, 0x48,0x89,0x74,0x24,0x18, 0x57, 0x41,0x56, 0x41,0x57};
		int exp[] = {5,5,5,1,2,2};
		testInsn("AddCompiledFile", c, exp, 6, 15);
	}
	// Documented 1.11.191 CompileFiles prologue: MOV RAX,RSP(3) + PUSH RBP(1) + PUSH RDI(1) + PUSH R12(2) + PUSH R13(2) + LEA(7) = 16
	{
		unsigned char c[] = {0x48,0x8B,0xC4, 0x55, 0x57, 0x41,0x54, 0x41,0x55, 0x48,0x8D,0xA8,0x78,0xFF,0xFF,0xFF};
		int exp[] = {3,1,1,2,2,7};
		testInsn("191-style CompileFiles", c, exp, 6, 16);
	}
	// Synthetic coverage: RIP-relative LEA, MOV imm32, operand-size prefix, group FF /call
	{
		// 48 8D 05 11 22 33 44  LEA RAX,[rip+disp32] (7)
		// B8 78 56 34 12        MOV EAX,imm32 (5)
		// 66 B8 34 12           MOV AX,imm16 (4)
		// FF 15 11 22 33 44     CALL [rip+disp32] (6)
		unsigned char c[] = {0x48,0x8D,0x05,0x11,0x22,0x33,0x44, 0xB8,0x78,0x56,0x34,0x12, 0x66,0xB8,0x34,0x12, 0xFF,0x15,0x11,0x22,0x33,0x44};
		int exp[] = {7,5,4,6};
		printf("--- synthetic mixed ---\n");
		size_t off=0; for(int i=0;i<4;i++){size_t l=ldisasm(c+off,true); CHECK((int)l==exp[i],"synthetic insn[%d] len=%zu exp=%d",i,l,exp[i]); off+=l;}
	}

	printf("\n==== Address library reader ====\n");
	if (argc > 1) {
		// Custom count-prefixed dump (real 1.11.191 local bin)
		AddressLibrary lib;
		if (lib.LoadPath(argv[1])) {
			printf("  loaded %s (%zu entries)\n", lib.Path().c_str(), lib.Count());
			CHECK(lib.GetOffset(2192321) == 0x2E8020, "CompileFiles id2192321 -> 0x%llX (exp 0x2E8020)", (unsigned long long)lib.GetOffset(2192321));
			CHECK(lib.GetOffset(2192326) == 0x2E9FA0, "ConstructObjectList id2192326 -> 0x%llX (exp 0x2E9FA0)", (unsigned long long)lib.GetOffset(2192326));
			CHECK(lib.GetOffset(2192344) == 0x2ECB50, "InitAllForms id2192344 -> 0x%llX (exp 0x2ECB50)", (unsigned long long)lib.GetOffset(2192344));
			CHECK(lib.GetOffset(2192489) == 0x2F5630, "OpenTES id2192489 -> 0x%llX (exp 0x2F5630)", (unsigned long long)lib.GetOffset(2192489));
			CHECK(lib.GetOffset(999999999) == 0, "missing id -> 0 (got 0x%llX)", (unsigned long long)lib.GetOffset(999999999));
		} else {
			printf("  [FAIL] could not load custom dump %s: %s\n", argv[1], lib.LastError().c_str()); g_fail++;
		}
	}
	if (argc > 2) {
		// Synthetic format-2 bin
		AddressLibrary lib;
		if (lib.LoadPath(argv[2])) {
			printf("  loaded format2 %s (%zu entries)\n", lib.Path().c_str(), lib.Count());
			CHECK(lib.GetOffset(2192321) == 0x2E8020, "fmt2 CompileFiles -> 0x%llX (exp 0x2E8020)", (unsigned long long)lib.GetOffset(2192321));
			CHECK(lib.GetOffset(2192326) == 0x2E9FA0, "fmt2 ConstructObjectList -> 0x%llX (exp 0x2E9FA0)", (unsigned long long)lib.GetOffset(2192326));
			CHECK(lib.GetOffset(2192344) == 0x2ECB50, "fmt2 InitAllForms -> 0x%llX (exp 0x2ECB50)", (unsigned long long)lib.GetOffset(2192344));
			CHECK(lib.GetOffset(2192489) == 0x2F5630, "fmt2 OpenTES -> 0x%llX (exp 0x2F5630)", (unsigned long long)lib.GetOffset(2192489));
		} else {
			printf("  [FAIL] could not load fmt2 %s: %s\n", argv[2], lib.LastError().c_str()); g_fail++;
		}
	}

	printf("\n%s (%d failures)\n", g_fail ? "**** TESTS FAILED ****" : "ALL TESTS PASSED", g_fail);
	return g_fail ? 1 : 0;
}
