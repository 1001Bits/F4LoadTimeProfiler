#pragma once

// Minimal x64 inline function hooking utility
// Patches the first 14 bytes of a target function with an absolute jump
// to a hook function, and creates a trampoline to call the original.

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <cstdint>
#include <cstring>

#include "Ldisasm.h"

class InlineHook
{
public:
	static constexpr size_t MIN_PATCH_SIZE = 14;	// mov rax, imm64 (10) + jmp rax (2) + 2 nop = 14
	static constexpr size_t TRAMP_SIZE = 96;	// generous trampoline buffer

	InlineHook() = default;
	~InlineHook() { Uninstall(); }

	// Compute how many bytes to steal from a function's prologue: whole
	// instructions, decoded with the length-disassembler, until at least
	// MIN_PATCH_SIZE. This is what makes hooking version-independent — we no
	// longer need a hand-counted prologue length per game build. Returns 0 if
	// the prologue can't be decoded safely (caller should skip the hook rather
	// than risk corrupting code).
	static size_t ComputeStolenBytes(uintptr_t target)
	{
		size_t total = 0;
		while (total < MIN_PATCH_SIZE) {
			size_t len = ldisasm((const void*)(target + total), true);
			if (len == 0 || len > 15) return 0;	// undecodable / implausible instruction
			total += len;
			if (total > MAX_STOLEN) return 0;	// prologue too long to relocate safely
		}
		return total;
	}

	// Install hook with automatic stolen-byte detection (preferred when the
	// address comes from the address library and the prologue is unknown).
	bool Install(uintptr_t targetAddr, void* hookFunc)
	{
		if (!targetAddr) return false;
		size_t stolen = ComputeStolenBytes(targetAddr);
		if (stolen == 0) return false;
		return Install(targetAddr, hookFunc, stolen);
	}

	// Install hook: redirect targetAddr to hookFunc
	// stolenBytes: number of bytes to steal (must be >= 14, must end on instruction boundary)
	// Returns true on success, trampoline is callable via GetOriginal<T>()
	bool Install(uintptr_t targetAddr, void* hookFunc, size_t stolenBytes)
	{
		if (m_installed || !targetAddr || !hookFunc) return false;
		if (stolenBytes < MIN_PATCH_SIZE || stolenBytes > MAX_STOLEN) return false;

		m_target = targetAddr;
		m_patchSize = stolenBytes;

		// Allocate executable memory for trampoline
		m_trampoline = (uint8_t*)VirtualAlloc(
			NULL, TRAMP_SIZE, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
		if (!m_trampoline) return false;

		// Save original bytes
		memcpy(m_savedBytes, (void*)m_target, m_patchSize);

		// Build trampoline: original bytes + absolute jmp back to target+patchSize
		memcpy(m_trampoline, m_savedBytes, m_patchSize);
		WriteAbsoluteJump(m_trampoline + m_patchSize, m_target + m_patchSize);

		// Patch target with absolute jmp to hook (14 bytes), NOP the rest
		DWORD oldProtect = 0;
		VirtualProtect((void*)m_target, m_patchSize, PAGE_EXECUTE_READWRITE, &oldProtect);
		WriteAbsoluteJump((uint8_t*)m_target, (uintptr_t)hookFunc);
		// NOP any remaining bytes beyond the 14-byte jump
		for (size_t i = MIN_PATCH_SIZE; i < m_patchSize; i++) {
			((uint8_t*)m_target)[i] = 0x90;
		}
		VirtualProtect((void*)m_target, m_patchSize, oldProtect, &oldProtect);
		FlushInstructionCache(GetCurrentProcess(), (void*)m_target, m_patchSize);

		m_installed = true;
		return true;
	}

	void Uninstall()
	{
		if (!m_installed) return;

		// Restore original bytes
		DWORD oldProtect = 0;
		VirtualProtect((void*)m_target, m_patchSize, PAGE_EXECUTE_READWRITE, &oldProtect);
		memcpy((void*)m_target, m_savedBytes, m_patchSize);
		VirtualProtect((void*)m_target, m_patchSize, oldProtect, &oldProtect);
		FlushInstructionCache(GetCurrentProcess(), (void*)m_target, m_patchSize);

		if (m_trampoline) {
			VirtualFree(m_trampoline, 0, MEM_RELEASE);
			m_trampoline = nullptr;
		}

		m_installed = false;
	}

	template<typename T>
	T GetOriginal() const { return (T)(void*)m_trampoline; }

	bool IsInstalled() const { return m_installed; }

private:
	// Write "jmp [rip+0]; addr" (14 bytes, no register clobbering)
	// Uses RIP-relative indirect jump so stolen bytes' register values are preserved
	static void WriteAbsoluteJump(uint8_t* dst, uintptr_t addr)
	{
		dst[0] = 0xFF;					// JMP QWORD PTR [RIP+0]
		dst[1] = 0x25;
		dst[2] = 0x00;
		dst[3] = 0x00;
		dst[4] = 0x00;
		dst[5] = 0x00;
		memcpy(dst + 6, &addr, 8);		// 8-byte absolute address
	}

	static constexpr size_t MAX_STOLEN = 32;

	uintptr_t	m_target = 0;
	uint8_t*	m_trampoline = nullptr;
	uint8_t		m_savedBytes[MAX_STOLEN] = {};
	size_t		m_patchSize = MIN_PATCH_SIZE;
	bool		m_installed = false;
};
