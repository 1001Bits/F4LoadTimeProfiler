#pragma once

// ESP/ESM load time profiling via game function hooks
// Hooks into the game's loading pipeline to measure per-file load times:
//   - TESDataHandler::CompileFiles      — wraps the whole compilation
//   - TESDataHandler::ConstructObjectList — per-file record loading
//   - TESDataHandler::InitAllForms       — post-load form initialization
//   - TESFile::OpenTES                   — per-file open/header phase
//
// All four are inline-hooked on every supported version. The hooker uses a
// length-disassembler (Hook.h / Ldisasm.h) to steal whole instructions, so the
// same code works regardless of how a function's prologue differs between
// builds. Addresses come from the Address Library on Next-Gen (version-
// independent IDs) and from a frozen hardcoded table on OG 1.10.163 / VR.

#include "Hook.h"
#include "AddressLibrary.h"
#include <chrono>
#include <string>
#include <unordered_map>
#include <vector>

class ESPProfiler
{
public:
	struct ESPEntry
	{
		std::string	filename;
		double		loadTimeMs = 0.0;	// ConstructObjectList time for this file
		int			index = 0;			// load order index

		// 3-phase timing (OG/VR only — NG only has loadMs)
		double		openMs    = 0.0;	// OpenTES phase
		double		loadMs    = 0.0;	// ConstructObjectList phase (same as loadTimeMs)
		double		closeMs   = 0.0;	// Close/gap phase

		// Trace timestamps (microseconds relative to profiler start)
		double		traceStartUs    = 0.0;
		double		traceDurationUs = 0.0;
	};

	static ESPProfiler& Get()
	{
		static ESPProfiler instance;
		return instance;
	}

	// Install game function hooks. Call from F4SEPlugin_Load.
	// runtimeVersion is F4SE's packed game version (MAKE_EXE_VERSION); used to
	// locate the matching address library file. 0 = detect from the exe.
	bool Install(uint32_t runtimeVersion = 0);

	bool IsInstalled() const { return m_installed; }

	const std::vector<ESPEntry>& GetEntries() const { return m_entries; }

	double GetTotalCompileTimeMs() const {
		// Compute total as full span: CompileFiles start → latest end point
		// This handles both OG/VR (everything inside CompileFiles) and NG
		// (CompileFiles, COL, InitAllForms run as separate phases)
		auto endPoint = m_compileStartTime;

		// CompileFiles end
		if (m_totalCompileTimeMs > 0.0) {
			auto cfEnd = m_compileStartTime + std::chrono::duration_cast<
				std::chrono::high_resolution_clock::duration>(
				std::chrono::duration<double, std::milli>(m_totalCompileTimeMs));
			if (cfEnd > endPoint) endPoint = cfEnd;
		}

		// Last ConstructObjectList end
		if (m_hasLastConstructEnd && m_lastConstructEnd > endPoint)
			endPoint = m_lastConstructEnd;

		// InitAllForms end
		if (m_initAllFormsTimeMs > 0.0 && m_initAllFormsEnd > endPoint)
			endPoint = m_initAllFormsEnd;

		double total = std::chrono::duration<double, std::milli>(
			endPoint - m_compileStartTime).count();
		return total > 0.0 ? total : m_totalCompileTimeMs;
	}
	double GetInitAllFormsTimeMs() const { return m_initAllFormsTimeMs; }
	bool IsCompileDone() const { return m_compileDone || !m_entries.empty(); }

	// Get the profiler start time for trace correlation
	std::chrono::high_resolution_clock::time_point GetCompileStartTime() const { return m_compileStartTime; }

private:
	ESPProfiler() = default;

	enum class GameVersion {
		Unknown,
		FO4_1_10_163,
		FO4_1_11_191,
		FO4_1_10_984,
		FO4_VR_1_2_72,
		FO4_NG_AddrLib		// any Next-Gen build resolved via the address library
	};

	struct GameAddresses
	{
		// A patch size of 0 means "auto-detect via the length-disassembler"
		// (used for address-library resolution where the prologue is unknown).
		uintptr_t compileFiles = 0;
		size_t    compileFilesPatch = 0;
		uintptr_t constructObjectList = 0;
		size_t    constructObjectListPatch = 0;
		uintptr_t initAllForms = 0;
		size_t    initAllFormsPatch = 0;
		uintptr_t openTES = 0;
		size_t    openTESPatch = 0;

		GameVersion version = GameVersion::Unknown;
	};
	// Primary path: resolve via the installed address library (version-independent).
	GameAddresses ResolveViaAddressLibrary(uintptr_t base, uint32_t runtimeVersion);
	// Fallback path: prologue-byte detection against the known-version table.
	GameAddresses ResolveAddresses();

	// Directory of this plugin DLL (where the address library is installed too).
	static std::string GetPluginDir();

	// Extract filename from TESFile* (offset +0x70 in FO4/VR/NG, inline char[260])
	static const char* ExtractFilename(void* tesFile);

	// --- Hook callbacks ---

	// CompileFiles: rcx=TESDataHandler*, rdx=param (bool in DL, but preserve full RDX)
	static void __fastcall HookedCompileFiles(void* thisPtr, uint64_t param);
	using CompileFiles_t = void(__fastcall*)(void*, uint64_t);

	// ConstructObjectList: rcx=TESDataHandler*, rdx=TESFile*, r8b=isFirst, r9=extra (flat FO4 only)
	// VR has 3 params, flat FO4 has 4. Declaring 4 is safe for both.
	static void __fastcall HookedConstructObjectList(void* thisPtr, void* tesFile, bool isFirst, void* param4);
	using ConstructObjectList_t = void(__fastcall*)(void*, void*, bool, void*);

	// InitAllForms: rcx=TESDataHandler*
	static void __fastcall HookedInitAllForms(void* thisPtr);
	using InitAllForms_t = void(__fastcall*)(void*);

	// OpenTES: TESFile member function — rcx=TESFile*(this), rdx=OpenMode, r8=lock
	static void __fastcall HookedOpenTES(void* tesFileThis, uint64_t openMode, uint64_t lock);
	using OpenTES_t = void(__fastcall*)(void*, uint64_t, uint64_t);

	// Inline hooks (shared across all versions)
	InlineHook	m_hookCompileFiles;
	InlineHook	m_hookConstructObjectList;
	InlineHook	m_hookInitAllForms;
	InlineHook	m_hookOpenTES;

	// Installation helper
	bool InstallInlineHooks(const GameAddresses& addrs);

	std::vector<ESPEntry>	m_entries;
	double	m_totalCompileTimeMs = 0.0;
	double	m_initAllFormsTimeMs = 0.0;
	bool	m_installed = false;
	bool	m_compileDone = false;
	int		m_fileIndex = 0;

	// For trace timestamps
	std::chrono::high_resolution_clock::time_point m_compileStartTime;

	// Track last ConstructObjectList end time for close-phase calculation
	std::chrono::high_resolution_clock::time_point m_lastConstructEnd;
	bool m_hasLastConstructEnd = false;

	// Buffer for OpenTES times (OpenTES fires before COL creates entries)
	std::unordered_map<std::string, double> m_pendingOpenTimes;

	// Track InitAllForms end time for total calculation fallback
	std::chrono::high_resolution_clock::time_point m_initAllFormsEnd;

	// Track which version we're running on
	GameVersion m_gameVersion = GameVersion::Unknown;

	// Address library (version-independent resolution). Empty unless loaded.
	AddressLibrary m_addrLib;
};
