#include "ESPProfiler.h"
#include "Profiler.h"

#include <algorithm>
#include <cctype>
#include <cstring>

// ---- Known RVAs from Ghidra analysis and fo4_database.csv ----
//
// TESDataHandler::CompileFiles(bool)
//   id 57137 | FO4: 0x140116c20 | VR: 0x14011e8e0
//
// TESDataHandler::ConstructObjectList(TESFile*, bool [,extra])
//   VR: 0x140120350 (3 params) | FO4: 0x140118750 (4 params)
//   NG: 0x1402E9C80 (addr library ID 2192326, calls OpenTES internally)
//
// TESDataHandler::InitAllForms()
//   NOT in address library — found via Ghidra decompilation of CompileFiles
//   VR: 0x140122c40 | FO4: 0x14011b070
//
// TESDataHandler::OpenTES (per-file open/header reading)
//   FO4 1.10.163: 0x14012e470 | VR: 0x140135180

// Per-version address configurations
// Each version needs: RVA, stolenBytes (minimum bytes to steal on instruction boundary)
struct FuncAddr { uintptr_t rva; size_t stolen; };

struct VersionAddrs {
	const char* name;
	uint8_t     prologueCheck[8];	// first bytes to verify at runtime
	FuncAddr    compileFiles;
	FuncAddr    constructObjectList;
	FuncAddr    initAllForms;		// {0,0} if not applicable
	FuncAddr    openTES;			// {0,0} if not applicable
};

// Prologue bytes confirmed via Ghidra analysis:
static const VersionAddrs g_versions[] = {
	{
		"FO4 1.10.163",
		{ 0x88, 0x54, 0x24, 0x10, 0x53, 0x55, 0x56, 0x57 },
		{ 0x116c20, 14 },		// CompileFiles: MOV [RSP+10],DL; PUSH RBX..R15 (14 aligned)
		{ 0x118750, 14 },		// ConstructObjectList: MOV [RSP+18],RBX; PUSH RBP..R15 (14 aligned)
		{ 0x11b070, 14 },		// InitAllForms: MOV [RSP+10],RBX; MOV [RSP+18],RBP; PUSH.. (14 aligned)
		{ 0x12e470, 15 },		// OpenTES: SUB(4)+MOVZX(4)+MOV(3)+LEA(4)=15
	},
	// Next-Gen (1.10.984 / 1.11.191 / 1.11.221 / 1.11.240 / future) is handled by the
	// address library path (ResolveViaAddressLibrary) — it is version-
	// independent and is the required mechanism on Next-Gen, so there are no
	// hard-coded Next-Gen entries here. (The previous hard-coded NG table also
	// hooked the wrong "CompileFiles": id 2192314 / 0x2E6C50 only does
	// dependency checking; the real driver is id 2192321.)
	{
		"FO4 VR 1.2.72",
		{ 0x88, 0x54, 0x24, 0x10, 0x53, 0x56, 0x57, 0x41 },  // slightly different: no PUSH RBP
		{ 0x11e8e0, 14 },		// CompileFiles
		{ 0x120350, 14 },		// ConstructObjectList
		{ 0x122c40, 14 },		// InitAllForms
		{ 0x135180, 15 },		// OpenTES: SUB(4)+MOVZX(4)+MOV(3)+LEA(4)=15
	},
};

// TESFile filename: inline char[260] at offset +0x70 in FO4/VR
// Confirmed by Ghidra: strcpy_s(buf, 0x104, (char*)(file + 0x70))
//                   and _stricmp(str, (char*)(file + 0x70))
// Re-verified on 1.11.221 and 1.11.240: OpenTES does `LEA R8,[RCX+0x70]`
// (RCX = TESFile*).
static constexpr int TESFILE_FILENAME_OFFSET = 0x70;

// Next-Gen address library IDs for the four loader functions.
// Verified stable across 1.10.984 / 1.11.191 / 1.11.221 / 1.11.240 (same IDs
// -> the correct, different per-version RVAs); the same IDs resolve in future
// Next-Gen builds, which is what makes this plugin version-independent.
//
// 1.11.240 re-verification (Ghidra, Fallout4_1_11_240.exe):
//   2192321 CompileFiles        -> 0x2E8020  (calls COL + InitAllForms + OpenTES)
//   2192326 ConstructObjectList -> 0x2E9FA0  (calls OpenTES)
//   2192344 InitAllForms        -> 0x2ECB50
//   2192489 OpenTES             -> 0x2F5630  (LEA R8,[RCX+0x70] => filename +0x70)
//
// CompileFiles is id 2192321 (the real TESDataHandler::CompileFiles, verified
// in Ghidra to call ConstructObjectList/InitAllForms/OpenTES). NOTE: id 2192314
// is a *different* function (dependency checking only) and was incorrectly used
// as "CompileFiles" by earlier builds — do not use it.
static constexpr uint64_t ID_CompileFiles_NG        = 2192321;
static constexpr uint64_t ID_ConstructObjectList_NG = 2192326;
static constexpr uint64_t ID_InitAllForms_NG        = 2192344;
static constexpr uint64_t ID_OpenTES_NG             = 2192489;

// ---------------------------------------------------------------------------
// Plugin directory (where the address library is installed alongside us)
// ---------------------------------------------------------------------------

std::string ESPProfiler::GetPluginDir()
{
	HMODULE hSelf = nullptr;
	GetModuleHandleExA(
		GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
		(LPCSTR)&ESPProfiler::GetPluginDir, &hSelf);
	char path[MAX_PATH] = {};
	GetModuleFileNameA(hSelf, path, MAX_PATH);
	char* slash = strrchr(path, '\\');
	if (slash) *(slash + 1) = '\0';
	return path;
}

// ---------------------------------------------------------------------------
// Primary resolution: address library (version-independent)
// ---------------------------------------------------------------------------

ESPProfiler::GameAddresses ESPProfiler::ResolveViaAddressLibrary(uintptr_t base, uint32_t runtimeVersion)
{
	GameAddresses addrs;

	if (runtimeVersion == 0) {
		Profiler::Get().Log("ESP: no runtime version supplied; skipping address library");
		return addrs;
	}

	// Unpack F4SE's packed version (see MAKE_EXE_VERSION_EX).
	uint32_t maj   = (runtimeVersion >> 24) & 0xFF;
	uint32_t minr  = (runtimeVersion >> 16) & 0xFF;
	uint32_t build = (runtimeVersion >> 4) & 0xFFF;
	uint32_t sub   = runtimeVersion & 0xF;

	std::string dir = GetPluginDir();
	std::string fname = AddressLibrary::FileName(maj, minr, build, sub);
	Profiler::Get().Log("ESP: looking for address library '%s' in %s", fname.c_str(), dir.c_str());

	if (!m_addrLib.Load(dir, maj, minr, build, sub)) {
		Profiler::Get().Log("ESP: address library not usable (%s)", m_addrLib.LastError().c_str());
		return addrs;
	}
	Profiler::Get().Log("ESP: address library loaded: %s (%zu entries)",
		m_addrLib.Path().c_str(), m_addrLib.Count());

	uintptr_t cf  = m_addrLib.GetOffset(ID_CompileFiles_NG);
	uintptr_t col = m_addrLib.GetOffset(ID_ConstructObjectList_NG);
	uintptr_t iaf = m_addrLib.GetOffset(ID_InitAllForms_NG);
	uintptr_t ot  = m_addrLib.GetOffset(ID_OpenTES_NG);

	// Guard against a corrupt database that parses but yields garbage offsets:
	// every RVA must fall inside the module image before we read/patch it.
	uintptr_t imageSize = 0;
	{
		auto dos = (IMAGE_DOS_HEADER*)base;
		if (dos->e_magic == IMAGE_DOS_SIGNATURE) {
			auto nt = (IMAGE_NT_HEADERS64*)(base + dos->e_lfanew);
			if (nt->Signature == IMAGE_NT_SIGNATURE)
				imageSize = nt->OptionalHeader.SizeOfImage;
		}
	}
	auto inRange = [imageSize](uintptr_t off) {
		return off > 0x1000 && (imageSize == 0 || off < imageSize);
	};

	// These IDs only exist in the Next-Gen scheme. If the loaded database is an
	// OG/VR one (or otherwise lacks them), defer to the fallback table.
	if (!cf || !col) {
		Profiler::Get().Log("ESP: Next-Gen IDs absent from this address library; using fallback table");
		return addrs;
	}
	if (!inRange(cf) || !inRange(col)) {
		Profiler::Get().Log("ESP: address library offsets out of module range (corrupt db?); using fallback table");
		return addrs;
	}
	if (iaf && !inRange(iaf)) iaf = 0;
	if (ot && !inRange(ot)) ot = 0;

	addrs.version = GameVersion::FO4_NG_AddrLib;
	addrs.compileFiles = base + cf;			// patch size left 0 => auto length-disasm
	addrs.constructObjectList = base + col;
	if (iaf) addrs.initAllForms = base + iaf;
	if (ot)  addrs.openTES = base + ot;

	Profiler::Get().Log("ESP: resolved via address library (version-independent):");
	Profiler::Get().Log("ESP:   CompileFiles        id %llu -> 0x%llX",
		(unsigned long long)ID_CompileFiles_NG, (unsigned long long)addrs.compileFiles);
	Profiler::Get().Log("ESP:   ConstructObjectList id %llu -> 0x%llX",
		(unsigned long long)ID_ConstructObjectList_NG, (unsigned long long)addrs.constructObjectList);
	if (iaf) Profiler::Get().Log("ESP:   InitAllForms        id %llu -> 0x%llX",
		(unsigned long long)ID_InitAllForms_NG, (unsigned long long)addrs.initAllForms);
	if (ot)  Profiler::Get().Log("ESP:   OpenTES             id %llu -> 0x%llX",
		(unsigned long long)ID_OpenTES_NG, (unsigned long long)addrs.openTES);

	return addrs;
}

// ---------------------------------------------------------------------------
// Fallback resolution: prologue-byte detection (known versions)
// ---------------------------------------------------------------------------

ESPProfiler::GameAddresses ESPProfiler::ResolveAddresses()
{
	GameAddresses addrs;

	HMODULE hGame = GetModuleHandleA("Fallout4VR.exe");
	bool isVR = (hGame != NULL);
	if (!hGame) {
		hGame = GetModuleHandleA("Fallout4.exe");
	}
	if (!hGame) {
		Profiler::Get().Log("ESP: Could not find game executable module");
		return addrs;
	}

	uintptr_t base = (uintptr_t)hGame;
	Profiler::Get().Log("ESP: Game base: 0x%llX (%s)", (unsigned long long)base, isVR ? "VR" : "Flat");

	// Frozen versions only — Next-Gen is handled by the address library path.
	static const struct { uintptr_t checkRVA; } g_checkAddrs[] = {
		{ 0x116c20 },	// 1.10.163 CompileFiles
		{ 0x11e8e0 },	// VR 1.2.72 CompileFiles
	};

	// Map index to GameVersion (parallel to g_versions / g_checkAddrs)
	static const GameVersion g_versionEnums[] = {
		GameVersion::FO4_1_10_163,
		GameVersion::FO4_VR_1_2_72,
	};

	const VersionAddrs* matched = nullptr;
	size_t matchedIndex = 0;
	for (size_t vi = 0; vi < sizeof(g_versions) / sizeof(g_versions[0]); vi++) {
		const auto& ver = g_versions[vi];
		uintptr_t checkAddr = base + g_checkAddrs[vi].checkRVA;
		if (memcmp((void*)checkAddr, ver.prologueCheck, 8) == 0) {
			matched = &ver;
			matchedIndex = vi;
			Profiler::Get().Log("ESP: Detected %s", ver.name);
			break;
		}
	}

	if (!matched) {
		Profiler::Get().Log("ESP: no prologue match (frozen-version table: FO4 1.10.163, FO4 VR 1.2.72)");
		Profiler::Get().Log("ESP: on Next-Gen this means the address library was not found/usable");
		return addrs;
	}

	addrs.version = g_versionEnums[matchedIndex];

	{
		// All versions: resolve addresses from version config
		addrs.compileFiles = base + matched->compileFiles.rva;
		addrs.compileFilesPatch = matched->compileFiles.stolen;

		if (matched->constructObjectList.rva) {
			addrs.constructObjectList = base + matched->constructObjectList.rva;
			addrs.constructObjectListPatch = matched->constructObjectList.stolen;
		}

		if (matched->initAllForms.rva) {
			addrs.initAllForms = base + matched->initAllForms.rva;
			addrs.initAllFormsPatch = matched->initAllForms.stolen;
		}

		if (matched->openTES.rva) {
			addrs.openTES = base + matched->openTES.rva;
			addrs.openTESPatch = matched->openTES.stolen;
		}

		Profiler::Get().Log("ESP: CompileFiles at 0x%llX (steal %zu)",
			(unsigned long long)addrs.compileFiles, addrs.compileFilesPatch);
		if (addrs.constructObjectList)
			Profiler::Get().Log("ESP: ConstructObjectList at 0x%llX (steal %zu)",
				(unsigned long long)addrs.constructObjectList, addrs.constructObjectListPatch);
		if (addrs.initAllForms)
			Profiler::Get().Log("ESP: InitAllForms at 0x%llX (steal %zu)",
				(unsigned long long)addrs.initAllForms, addrs.initAllFormsPatch);
		if (addrs.openTES)
			Profiler::Get().Log("ESP: OpenTES at 0x%llX (steal %zu)",
				(unsigned long long)addrs.openTES, addrs.openTESPatch);
	}

	return addrs;
}

// ---------------------------------------------------------------------------
// Filename extraction from TESFile struct
// ---------------------------------------------------------------------------

static bool LooksLikePluginFilename(const char* str)
{
	size_t len = strnlen_s(str, 260);
	if (len < 5 || len >= 260) return false;

	for (size_t i = 0; i < len; i++) {
		unsigned char c = (unsigned char)str[i];
		if (c < 0x20 || c > 0x7E) return false;
	}

	const char* ext = str + len - 4;
	return (_stricmp(ext, ".esp") == 0 ||
			_stricmp(ext, ".esm") == 0 ||
			_stricmp(ext, ".esl") == 0);
}

// SEH isolated for safe memory probing
static const char* SafeReadString(const void* addr)
{
	__try {
		const char* str = (const char*)addr;
		if (LooksLikePluginFilename(str))
			return str;
	}
	__except (EXCEPTION_EXECUTE_HANDLER) {}
	return nullptr;
}

const char* ESPProfiler::ExtractFilename(void* tesFile)
{
	if (!tesFile) return nullptr;

	// Primary: known offset +0x70 (inline char[] in FO4/VR)
	const char* result = SafeReadString((const char*)((uintptr_t)tesFile + TESFILE_FILENAME_OFFSET));
	if (result) return result;

	// Fallback: scan nearby offsets
	static const int fallbacks[] = { 0x58, 0x60, 0x68, 0x78, 0x80, 0x48, 0x50 };
	for (int offset : fallbacks) {
		result = SafeReadString((const char*)((uintptr_t)tesFile + offset));
		if (result) {
			Profiler::Get().Log("ESP: Filename found at unexpected offset 0x%X (expected 0x%X)",
				offset, TESFILE_FILENAME_OFFSET);
			return result;
		}
	}

	return nullptr;
}

// ---------------------------------------------------------------------------
// Hook: CompileFiles — wraps the entire loading process
// ---------------------------------------------------------------------------

void __fastcall ESPProfiler::HookedCompileFiles(void* thisPtr, uint64_t param)
{
	auto& esp = ESPProfiler::Get();

	Profiler::Get().Log("ESP: ===== CompileFiles started =====");
	esp.m_fileIndex = 0;
	esp.m_compileDone = false;
	esp.m_hasLastConstructEnd = false;
	esp.m_compileStartTime = std::chrono::high_resolution_clock::now();

	auto startTime = std::chrono::high_resolution_clock::now();

	auto original = esp.m_hookCompileFiles.GetOriginal<CompileFiles_t>();
	original(thisPtr, param);

	auto endTime = std::chrono::high_resolution_clock::now();
	esp.m_totalCompileTimeMs =
		std::chrono::duration<double, std::milli>(endTime - startTime).count();
	esp.m_compileDone = true;

	// Summary
	double espSum = 0.0;
	for (const auto& e : esp.m_entries) espSum += e.loadTimeMs;

	Profiler::Get().Log("ESP: ===== CompileFiles completed =====");
	Profiler::Get().Log("ESP:   Total: %s", Profiler::FmtTime(esp.m_totalCompileTimeMs).c_str());
	Profiler::Get().Log("ESP:   Files: %zu", esp.m_entries.size());
	Profiler::Get().Log("ESP:   ConstructObjectList sum: %s", Profiler::FmtTime(espSum).c_str());
	Profiler::Get().Log("ESP:   InitAllForms: %s", Profiler::FmtTime(esp.m_initAllFormsTimeMs).c_str());
	Profiler::Get().Log("ESP:   Overhead (deps/ordering/open): %s",
		Profiler::FmtTime(esp.m_totalCompileTimeMs - espSum - esp.m_initAllFormsTimeMs).c_str());
}

// ---------------------------------------------------------------------------
// Hook: ConstructObjectList — called per-file, the heavy loading phase
// ---------------------------------------------------------------------------

void __fastcall ESPProfiler::HookedConstructObjectList(void* thisPtr, void* tesFile, bool isFirst, void* param4)
{
	auto& esp = ESPProfiler::Get();

	const char* filename = ExtractFilename(tesFile);
	std::string name = filename ? filename : "(unknown)";

	// Initialize compile start time on first file if CompileFiles wrapper didn't fire
	// (happens on NG where the loading function bypasses our hook's prologue)
	if (esp.m_fileIndex == 0 && !esp.m_compileDone) {
		auto now = std::chrono::high_resolution_clock::now();
		if (!esp.m_hookCompileFiles.IsInstalled() ||
			esp.m_compileStartTime.time_since_epoch().count() == 0) {
			esp.m_compileStartTime = now;
		}
	}

	// Calculate close-phase time (gap since last ConstructObjectList ended)
	double closeMs = 0.0;
	if (esp.m_hasLastConstructEnd && !esp.m_entries.empty()) {
		auto now = std::chrono::high_resolution_clock::now();
		closeMs = std::chrono::duration<double, std::milli>(now - esp.m_lastConstructEnd).count();
		// Attribute close time to the PREVIOUS entry
		esp.m_entries.back().closeMs = closeMs;
	}

	// Record trace start time
	auto startTime = std::chrono::high_resolution_clock::now();
	double traceStartUs = std::chrono::duration<double, std::micro>(
		startTime - esp.m_compileStartTime).count();

	auto original = esp.m_hookConstructObjectList.GetOriginal<ConstructObjectList_t>();
	original(thisPtr, tesFile, isFirst, param4);

	auto endTime = std::chrono::high_resolution_clock::now();
	double durationMs = std::chrono::duration<double, std::milli>(endTime - startTime).count();
	double traceDurationUs = std::chrono::duration<double, std::micro>(endTime - startTime).count();

	ESPEntry entry;
	entry.filename = std::move(name);
	entry.loadTimeMs = durationMs;
	entry.loadMs = durationMs;
	entry.index = esp.m_fileIndex;
	entry.traceStartUs = traceStartUs;
	entry.traceDurationUs = traceDurationUs;

	// Pick up buffered OpenTES time if available
	auto it = esp.m_pendingOpenTimes.find(entry.filename);
	if (it != esp.m_pendingOpenTimes.end()) {
		entry.openMs = it->second;
		esp.m_pendingOpenTimes.erase(it);
	}

	esp.m_entries.push_back(std::move(entry));

	// Update last construct end time for close-phase tracking
	esp.m_lastConstructEnd = endTime;
	esp.m_hasLastConstructEnd = true;

	// Log: always first few, then only slow ones
	if (esp.m_fileIndex < 5 || durationMs > 100.0) {
		Profiler::Get().Log("ESP: [%d] %-40s %s",
			esp.m_fileIndex, esp.m_entries.back().filename.c_str(),
			Profiler::FmtTime(durationMs).c_str());
	}

	esp.m_fileIndex++;
}

// ---------------------------------------------------------------------------
// Hook: InitAllForms — called once after all files loaded
// ---------------------------------------------------------------------------

void __fastcall ESPProfiler::HookedInitAllForms(void* thisPtr)
{
	auto& esp = ESPProfiler::Get();

	Profiler::Get().Log("ESP: InitAllForms started");

	auto startTime = std::chrono::high_resolution_clock::now();

	auto original = esp.m_hookInitAllForms.GetOriginal<InitAllForms_t>();
	original(thisPtr);

	auto endTime = std::chrono::high_resolution_clock::now();
	esp.m_initAllFormsTimeMs =
		std::chrono::duration<double, std::milli>(endTime - startTime).count();
	esp.m_initAllFormsEnd = endTime;

	Profiler::Get().Log("ESP: InitAllForms completed: %s", Profiler::FmtTime(esp.m_initAllFormsTimeMs).c_str());

	// On NG, InitAllForms fires after GameDataReady, so report was deferred.
	// Generate it now. Only do this when CompileFiles ISN'T hooked (NG),
	// because on OG/VR InitAllForms fires inside CompileFiles (before it
	// sets the total time), and we want GameDataReady to generate instead.
	if (!Profiler::Get().IsReportGenerated() && !esp.m_hookCompileFiles.IsInstalled()) {
		Profiler::Get().Log("Generating deferred report after InitAllForms");
		Profiler::Get().GenerateReport();
	}
}

// ---------------------------------------------------------------------------
// Hook: OpenTES — called per-file for the open/header phase
// ---------------------------------------------------------------------------

// TESFile::OpenTES member function — this=TESFile*, filename at this+0x70
void __fastcall ESPProfiler::HookedOpenTES(void* tesFileThis, uint64_t openMode, uint64_t lock)
{
	auto& esp = ESPProfiler::Get();

	const char* filename = ExtractFilename(tesFileThis);

	auto startTime = std::chrono::high_resolution_clock::now();

	auto original = esp.m_hookOpenTES.GetOriginal<OpenTES_t>();
	original(tesFileThis, openMode, lock);

	auto endTime = std::chrono::high_resolution_clock::now();
	double durationMs = std::chrono::duration<double, std::milli>(endTime - startTime).count();

	if (filename && durationMs > 1.0) {
		Profiler::Get().Log("ESP: OpenTES %-40s %s", filename, Profiler::FmtTime(durationMs).c_str());
	}

	// Buffer the open time — ConstructObjectList will pick it up when creating the entry.
	// OpenTES fires BEFORE ConstructObjectList, so entries don't exist yet.
	if (filename) {
		esp.m_pendingOpenTimes[std::string(filename)] = durationMs;
	}
}

// ---------------------------------------------------------------------------
// Inline hook installation (1.10.163 and VR)
// ---------------------------------------------------------------------------

bool ESPProfiler::InstallInlineHooks(const GameAddresses& addrs)
{
	auto logBytes = [](const char* name, uintptr_t addr) {
		uint8_t* p = (uint8_t*)addr;
		Profiler::Get().Log("ESP: %s bytes: %02X %02X %02X %02X %02X %02X %02X %02X (steal %zu)",
			name, p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7],
			InlineHook::ComputeStolenBytes(addr));
	};

	// patch == 0 means "auto-detect stolen bytes via the length-disassembler"
	// (address-library path); a non-zero value is the known count for a
	// specific version from the fallback table.
	auto doInstall = [](InlineHook& hook, uintptr_t addr, void* fn, size_t patch) -> bool {
		return patch ? hook.Install(addr, fn, patch) : hook.Install(addr, fn);
	};

	// Hook 1: CompileFiles (wraps everything)
	logBytes("CompileFiles", addrs.compileFiles);
	if (!doInstall(m_hookCompileFiles, addrs.compileFiles, (void*)&HookedCompileFiles, addrs.compileFilesPatch)) {
		Profiler::Get().Log("ESP: Failed to hook CompileFiles");
		return false;
	}
	Profiler::Get().Log("ESP: CompileFiles hooked (inline)");

	// Hook 2: ConstructObjectList (per-file heavy loading)
	if (addrs.constructObjectList) {
		logBytes("ConstructObjectList", addrs.constructObjectList);
		if (doInstall(m_hookConstructObjectList, addrs.constructObjectList, (void*)&HookedConstructObjectList, addrs.constructObjectListPatch)) {
			Profiler::Get().Log("ESP: ConstructObjectList hooked (inline, per-file timing active)");
		}
		else {
			Profiler::Get().Log("ESP: WARNING - Failed to hook ConstructObjectList");
		}
	}

	// Hook 3: InitAllForms (post-load init)
	if (addrs.initAllForms) {
		logBytes("InitAllForms", addrs.initAllForms);
		if (doInstall(m_hookInitAllForms, addrs.initAllForms, (void*)&HookedInitAllForms, addrs.initAllFormsPatch)) {
			Profiler::Get().Log("ESP: InitAllForms hooked (inline)");
		}
		else {
			Profiler::Get().Log("ESP: WARNING - Failed to hook InitAllForms");
		}
	}

	// Hook 4: OpenTES (per-file open phase)
	if (addrs.openTES) {
		logBytes("OpenTES", addrs.openTES);
		if (doInstall(m_hookOpenTES, addrs.openTES, (void*)&HookedOpenTES, addrs.openTESPatch)) {
			Profiler::Get().Log("ESP: OpenTES hooked (inline)");
		}
		else {
			Profiler::Get().Log("ESP: WARNING - Failed to hook OpenTES");
		}
	}

	return true;
}

// ---------------------------------------------------------------------------
// Installation
// ---------------------------------------------------------------------------

bool ESPProfiler::Install(uint32_t runtimeVersion)
{
	// Locate the game module + base.
	HMODULE hGame = GetModuleHandleA("Fallout4VR.exe");
	bool isVR = (hGame != nullptr);
	if (!hGame) hGame = GetModuleHandleA("Fallout4.exe");
	if (!hGame) {
		Profiler::Get().Log("ESP: could not find game module - ESP profiling disabled");
		return false;
	}
	uintptr_t base = (uintptr_t)hGame;
	Profiler::Get().Log("ESP: game base 0x%llX (%s), runtime version 0x%08X",
		(unsigned long long)base, isVR ? "VR" : "Flat", runtimeVersion);

	GameAddresses addrs;

	// Primary path: address library (version-independent), for Next-Gen flat
	// builds only. OG (1.10.163) and VR (1.2.72) are frozen and use a different
	// or absent ID scheme, so they go straight to the prologue-detection table.
	bool looksNextGen = false;
	if (runtimeVersion) {
		uint32_t minr = (runtimeVersion >> 16) & 0xFF;
		uint32_t build = (runtimeVersion >> 4) & 0xFFF;
		looksNextGen = (minr > 10) || (minr == 10 && build >= 900);
	}
	if (!isVR && looksNextGen) {
		addrs = ResolveViaAddressLibrary(base, runtimeVersion);
	}

	// Fallback path: prologue-byte detection against the known-version table
	// (covers OG 1.10.163, VR 1.2.72, and NG 1.10.984 / 1.11.191 without an
	// address library installed).
	if (addrs.version == GameVersion::Unknown) {
		addrs = ResolveAddresses();
	}

	m_gameVersion = addrs.version;

	if (addrs.version == GameVersion::Unknown || !addrs.compileFiles) {
		Profiler::Get().Log("ESP: unable to resolve loader addresses - ESP profiling disabled");
		if (looksNextGen) {
			Profiler::Get().Log("ESP: install 'Address Library for F4SE Plugins' to enable ESP profiling on this version");
		}
		return false;
	}

	bool success = InstallInlineHooks(addrs);

	if (success) {
		m_installed = true;
		Profiler::Get().Log("ESP: All hooks installed - ESP profiling active");
	}

	return success;
}
