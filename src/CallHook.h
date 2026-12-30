#pragma once

// Call-site hooking: patches 5-byte E8 rel32 CALL instructions
// instead of function prologues. This avoids issues with MOV RAX,RSP
// prologues in 1.11.191 (Next-Gen) that break standard inline hooks.

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <cstdint>
#include <cstring>
#include <vector>

class CallSiteHook
{
public:
	CallSiteHook() = default;
	~CallSiteHook() { Uninstall(); }

	// Scan `searchLen` bytes starting at `searchStart` for an E8 CALL
	// whose resolved target matches `targetFunc`.
	// Returns the address of the E8 byte, or 0 if not found.
	static uintptr_t FindCallSite(uintptr_t searchStart, size_t searchLen, uintptr_t targetFunc)
	{
		auto results = FindAllCallSites(searchStart, searchLen, targetFunc);
		return results.empty() ? 0 : results[0];
	}

	// Find ALL E8 CALL instructions in the search range that target `targetFunc`.
	static std::vector<uintptr_t> FindAllCallSites(uintptr_t searchStart, size_t searchLen, uintptr_t targetFunc)
	{
		std::vector<uintptr_t> results;
		if (!searchStart || !targetFunc || searchLen < 5) return results;

		const uint8_t* p = (const uint8_t*)searchStart;
		const uint8_t* end = p + searchLen - 4; // need 5 bytes for E8 + rel32

		for (; p < end; ++p) {
			if (*p == 0xE8) {
				int32_t rel32 = 0;
				memcpy(&rel32, p + 1, 4);
				uintptr_t resolved = (uintptr_t)(p + 5) + (intptr_t)rel32;
				if (resolved == targetFunc) {
					results.push_back((uintptr_t)p);
				}
			}
		}
		return results;
	}

	// Allocate executable page within +/-2GB of `addr`.
	// Scans in 64KB increments starting from addr downward, then upward.
	static void* AllocNear(uintptr_t addr, size_t size)
	{
		const uintptr_t ALLOC_GRANULARITY = 0x10000; // 64KB
		const intptr_t  MAX_RANGE = 0x7FFF0000LL;     // ~2GB

		SYSTEM_INFO si = {};
		GetSystemInfo(&si);
		uintptr_t minAddr = (uintptr_t)si.lpMinimumApplicationAddress;
		uintptr_t maxAddr = (uintptr_t)si.lpMaximumApplicationAddress;

		// Try decreasing addresses first (more likely to be in range for game code)
		for (intptr_t delta = ALLOC_GRANULARITY; delta < MAX_RANGE; delta += ALLOC_GRANULARITY) {
			uintptr_t candidate = addr - delta;
			candidate &= ~(ALLOC_GRANULARITY - 1); // align to 64KB
			if (candidate < minAddr) break;

			void* mem = VirtualAlloc((void*)candidate, size,
				MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
			if (mem) return mem;
		}

		// Try increasing addresses
		for (intptr_t delta = ALLOC_GRANULARITY; delta < MAX_RANGE; delta += ALLOC_GRANULARITY) {
			uintptr_t candidate = addr + delta;
			candidate &= ~(ALLOC_GRANULARITY - 1);
			if (candidate > maxAddr) break;

			void* mem = VirtualAlloc((void*)candidate, size,
				MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
			if (mem) return mem;
		}

		return nullptr;
	}

	// Install: patch the 5-byte CALL at `callSiteAddr` to redirect through a
	// nearby trampoline that jumps to `hookFunc`.
	// `originalTarget` is the original call target (for GetOriginal).
	bool Install(uintptr_t callSiteAddr, void* hookFunc, uintptr_t originalTarget)
	{
		if (m_installed || !callSiteAddr || !hookFunc) return false;

		// Verify it's an E8 instruction
		if (*(uint8_t*)callSiteAddr != 0xE8) return false;

		m_callSite = callSiteAddr;
		m_originalTarget = originalTarget;

		// Allocate a small trampoline near the call site (within rel32 range)
		// Trampoline: mov rax, hookFunc; jmp rax (12 bytes)
		m_trampoline = (uint8_t*)AllocNear(callSiteAddr, TRAMP_SIZE);
		if (!m_trampoline) return false;

		// Build trampoline: mov rax, <hookFunc>; jmp rax
		m_trampoline[0] = 0x48;  // REX.W
		m_trampoline[1] = 0xB8;  // mov rax, imm64
		uintptr_t hookAddr = (uintptr_t)hookFunc;
		memcpy(m_trampoline + 2, &hookAddr, 8);
		m_trampoline[10] = 0xFF; // jmp rax
		m_trampoline[11] = 0xE0;

		FlushInstructionCache(GetCurrentProcess(), m_trampoline, TRAMP_SIZE);

		// Calculate new rel32 from call site to trampoline
		intptr_t newRel = (intptr_t)m_trampoline - (intptr_t)(callSiteAddr + 5);
		if (newRel > INT32_MAX || newRel < INT32_MIN) {
			// Trampoline too far — shouldn't happen with AllocNear but just in case
			VirtualFree(m_trampoline, 0, MEM_RELEASE);
			m_trampoline = nullptr;
			return false;
		}

		// Save original 5 bytes
		memcpy(m_savedBytes, (void*)callSiteAddr, 5);

		// Patch the call site: E8 <new_rel32>
		DWORD oldProtect = 0;
		VirtualProtect((void*)callSiteAddr, 5, PAGE_EXECUTE_READWRITE, &oldProtect);

		int32_t rel32 = (int32_t)newRel;
		memcpy((void*)(callSiteAddr + 1), &rel32, 4);

		VirtualProtect((void*)callSiteAddr, 5, oldProtect, &oldProtect);
		FlushInstructionCache(GetCurrentProcess(), (void*)callSiteAddr, 5);

		m_installed = true;
		return true;
	}

	void Uninstall()
	{
		if (!m_installed) return;

		// Restore original 5 bytes
		DWORD oldProtect = 0;
		VirtualProtect((void*)m_callSite, 5, PAGE_EXECUTE_READWRITE, &oldProtect);
		memcpy((void*)m_callSite, m_savedBytes, 5);
		VirtualProtect((void*)m_callSite, 5, oldProtect, &oldProtect);
		FlushInstructionCache(GetCurrentProcess(), (void*)m_callSite, 5);

		if (m_trampoline) {
			VirtualFree(m_trampoline, 0, MEM_RELEASE);
			m_trampoline = nullptr;
		}

		m_installed = false;
	}

	// Get the original call target as a typed function pointer
	template<typename T>
	T GetOriginal() const { return (T)(void*)m_originalTarget; }

	bool IsInstalled() const { return m_installed; }
	uintptr_t GetCallSite() const { return m_callSite; }

private:
	static constexpr size_t TRAMP_SIZE = 16; // 12 used, 4 padding

	uintptr_t	m_callSite = 0;
	uintptr_t	m_originalTarget = 0;
	uint8_t*	m_trampoline = nullptr;
	uint8_t		m_savedBytes[5] = {};
	bool		m_installed = false;
};
