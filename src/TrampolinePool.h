#pragma once

// Runtime trampoline pool for callback wrapping.
// Replaces compile-time template wrapper table with dynamically generated
// trampoline stubs, allowing up to 4096 callback slots.
//
// Each 32-byte slot contains a thunk that:
//   1. Moves the original rcx (Message*) to rdx (2nd param)
//   2. Loads the slot index into ecx (1st param)
//   3. Jumps to the shared TrampolineTarget function

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <cstdint>
#include <cstring>

#include "F4SE_PluginAPI.h"

class TrampolinePool
{
public:
	static constexpr size_t MAX_SLOTS = 4096;
	static constexpr size_t SLOT_SIZE = 32;  // bytes per trampoline stub

	using EventCallback = F4SEMessagingInterface::EventCallback;

	static TrampolinePool& Get()
	{
		static TrampolinePool instance;
		return instance;
	}

	// Initialize the pool. Must be called once before use.
	// targetFunc is the shared dispatcher: void TrampolineTarget(size_t index, Message* msg)
	bool Initialize(void* targetFunc)
	{
		if (m_pool) return true; // already initialized

		m_targetFunc = (uintptr_t)targetFunc;

		// Allocate executable memory for all slots
		size_t totalSize = MAX_SLOTS * SLOT_SIZE;
		m_pool = (uint8_t*)VirtualAlloc(
			NULL, totalSize, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
		if (!m_pool) return false;

		// Pre-generate all trampoline stubs
		for (size_t i = 0; i < MAX_SLOTS; i++) {
			BuildStub(i);
		}

		FlushInstructionCache(GetCurrentProcess(), m_pool, totalSize);
		return true;
	}

	// Get the trampoline function pointer for a given slot index.
	// This pointer has the signature: void(Message* msg)
	// It will call TrampolineTarget(index, msg).
	EventCallback GetTrampoline(size_t index) const
	{
		if (!m_pool || index >= MAX_SLOTS) return nullptr;
		return (EventCallback)(void*)(m_pool + index * SLOT_SIZE);
	}

	~TrampolinePool()
	{
		if (m_pool) {
			VirtualFree(m_pool, 0, MEM_RELEASE);
			m_pool = nullptr;
		}
	}

private:
	TrampolinePool() = default;

	// Build one trampoline stub at slot `index`.
	// Layout (20 bytes used, 12 padding):
	//   [0..2]   mov rdx, rcx              ; 48 89 CA  (Message* becomes 2nd param)
	//   [3..7]   mov ecx, <index>           ; B9 xx xx xx xx  (slot index as 1st param)
	//   [8..17]  mov rax, <TrampolineTarget>; 48 B8 xx xx xx xx xx xx xx xx
	//   [18..19] jmp rax                    ; FF E0
	//   [20..31] padding (CC or 00)
	void BuildStub(size_t index)
	{
		uint8_t* stub = m_pool + index * SLOT_SIZE;

		// mov rdx, rcx (48 89 CA)
		stub[0] = 0x48;
		stub[1] = 0x89;
		stub[2] = 0xCA;

		// mov ecx, <index> (B9 xx xx xx xx)
		stub[3] = 0xB9;
		uint32_t idx32 = (uint32_t)index;
		memcpy(stub + 4, &idx32, 4);

		// mov rax, <TrampolineTarget> (48 B8 xx xx xx xx xx xx xx xx)
		stub[8] = 0x48;
		stub[9] = 0xB8;
		memcpy(stub + 10, &m_targetFunc, 8);

		// jmp rax (FF E0)
		stub[18] = 0xFF;
		stub[19] = 0xE0;

		// Padding with INT3 for safety
		for (size_t j = 20; j < SLOT_SIZE; j++) {
			stub[j] = 0xCC;
		}
	}

	uint8_t*	m_pool = nullptr;
	uintptr_t	m_targetFunc = 0;
};
