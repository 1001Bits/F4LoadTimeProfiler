#include "F4SE_PluginAPI.h"
#include "Profiler.h"
#include "ESPProfiler.h"
#include "Config.h"
#include "ModuleInfo.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <chrono>
#include <intrin.h>

#define PLUGIN_NAME		"F4LoadTimeProfiler"
#define PLUGIN_VERSION	9

static HMODULE	g_hModule = NULL;
static PluginHandle	g_pluginHandle = kPluginHandle_Invalid;
static F4SEMessagingInterface*	g_messaging = nullptr;

// Original RegisterListener function pointer (before our hook)
static bool (* g_originalRegisterListener)(PluginHandle, const char*, F4SEMessagingInterface::EventCallback) = nullptr;

// ---------------------------------------------------------------------------
// GetProcAddress IAT hook — intercepts F4SEPlugin_Query/Load resolution
// so we can time each plugin's initialization
// ---------------------------------------------------------------------------

static FARPROC (WINAPI *g_originalGetProcAddress)(HMODULE, LPCSTR) = nullptr;

// Pending plugin state (F4SE loads plugins sequentially)
static struct {
	FARPROC		originalLoad = nullptr;
	FARPROC		originalQuery = nullptr;
	std::string	dllName;
	std::string	dllPath;	// full path for ModuleInfo lookup
	double		queryTimeMs = 0.0;
} g_pendingPlugin;

// Wrapper for F4SEPlugin_Query
static bool WrappedF4SEPluginQuery(const F4SEInterface* f4se, PluginInfo* info)
{
	auto start = std::chrono::high_resolution_clock::now();
	bool result = ((bool(*)(const F4SEInterface*, PluginInfo*))g_pendingPlugin.originalQuery)(f4se, info);
	auto end = std::chrono::high_resolution_clock::now();
	g_pendingPlugin.queryTimeMs = std::chrono::duration<double, std::milli>(end - start).count();
	return result;
}

// Track time between plugin loads to detect F4SE overhead
static std::chrono::high_resolution_clock::time_point g_lastPluginEnd;
static bool g_hasLastPluginEnd = false;

// Wrapper for F4SEPlugin_Load
static bool WrappedF4SEPluginLoad(const F4SEInterface* f4se)
{
	auto start = std::chrono::high_resolution_clock::now();

	// Log gap since previous plugin finished (F4SE overhead between plugins)
	if (g_hasLastPluginEnd) {
		double gapMs = std::chrono::duration<double, std::milli>(start - g_lastPluginEnd).count();
		if (gapMs > 1.0) {
			Profiler::Get().Log("DLL: --- gap before %s: %s (F4SE/LoadLibrary overhead) ---",
				g_pendingPlugin.dllName.c_str(), Profiler::FmtTime(gapMs).c_str());
		}
	}

	bool result = ((bool(*)(const F4SEInterface*))g_pendingPlugin.originalLoad)(f4se);
	auto end = std::chrono::high_resolution_clock::now();
	double loadMs = std::chrono::duration<double, std::milli>(end - start).count();

	g_lastPluginEnd = end;
	g_hasLastPluginEnd = true;

	// Extract module metadata
	ModuleInfo::DLLMeta meta;
	if (!g_pendingPlugin.dllPath.empty()) {
		meta = ModuleInfo::GetVersionInfo(g_pendingPlugin.dllPath);
	}

	Profiler::Get().Log("DLL: %-40s Load: %s  Query: %s  Ver: %s",
		g_pendingPlugin.dllName.c_str(),
		Profiler::FmtTime(loadMs).c_str(),
		Profiler::FmtTime(g_pendingPlugin.queryTimeMs).c_str(),
		meta.fileVersion.empty() ? "(none)" : meta.fileVersion.c_str());

	Profiler::Get().AddDLLLoadEntry(
		g_pendingPlugin.dllName, loadMs, g_pendingPlugin.queryTimeMs,
		g_pendingPlugin.dllPath,
		meta.fileVersion, meta.productVersion, meta.companyName);

	return result;
}

// Hooked GetProcAddress — only intercepts calls from the F4SE module
static FARPROC WINAPI HookedGetProcAddress(HMODULE hModule, LPCSTR lpProcName)
{
	FARPROC result = g_originalGetProcAddress(hModule, lpProcName);

	if (result && lpProcName && !IS_INTRESOURCE(lpProcName)) {
		if (strcmp(lpProcName, "F4SEPlugin_Query") == 0) {
			// New plugin being checked — capture DLL name and full path
			char path[MAX_PATH] = {};
			GetModuleFileNameA(hModule, path, MAX_PATH);
			g_pendingPlugin.dllPath = path;
			const char* fname = strrchr(path, '\\');
			g_pendingPlugin.dllName = fname ? (fname + 1) : path;
			g_pendingPlugin.originalQuery = result;
			g_pendingPlugin.queryTimeMs = 0.0;
			return (FARPROC)&WrappedF4SEPluginQuery;
		}
		else if (strcmp(lpProcName, "F4SEPlugin_Load") == 0) {
			// Always capture name from the current module handle.
			// On NG (F4SE 0.7.x), F4SEPlugin_Query may be skipped entirely,
			// so this is the only chance to get the DLL name.
			char path[MAX_PATH] = {};
			GetModuleFileNameA(hModule, path, MAX_PATH);
			g_pendingPlugin.dllPath = path;
			const char* fname = strrchr(path, '\\');
			g_pendingPlugin.dllName = fname ? (fname + 1) : path;
			if (g_pendingPlugin.queryTimeMs < 0.0) g_pendingPlugin.queryTimeMs = 0.0;
			g_pendingPlugin.originalLoad = result;
			return (FARPROC)&WrappedF4SEPluginLoad;
		}
	}

	return result;
}

// Install IAT hook for GetProcAddress in the F4SE module
static bool HookGetProcAddressInF4SE(const F4SEInterface* f4se)
{
	// Find the F4SE module from its function pointers
	HMODULE hF4SE = NULL;
	GetModuleHandleExA(
		GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
		(LPCSTR)f4se->QueryInterface, &hF4SE);

	if (!hF4SE) {
		Profiler::Get().Log("DLL: Could not find F4SE module");
		return false;
	}

	char f4sePath[MAX_PATH] = {};
	GetModuleFileNameA(hF4SE, f4sePath, MAX_PATH);
	Profiler::Get().Log("DLL: F4SE module: %s", f4sePath);

	// Walk the PE import table to find GetProcAddress
	auto dosHeader = (IMAGE_DOS_HEADER*)hF4SE;
	if (dosHeader->e_magic != IMAGE_DOS_SIGNATURE) return false;

	auto ntHeaders = (IMAGE_NT_HEADERS64*)((uint8_t*)hF4SE + dosHeader->e_lfanew);
	if (ntHeaders->Signature != IMAGE_NT_SIGNATURE) return false;

	auto& importDir = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
	if (importDir.VirtualAddress == 0) return false;

	auto importDesc = (IMAGE_IMPORT_DESCRIPTOR*)((uint8_t*)hF4SE + importDir.VirtualAddress);

	for (; importDesc->Name; importDesc++) {
		auto origThunk = (IMAGE_THUNK_DATA64*)((uint8_t*)hF4SE + importDesc->OriginalFirstThunk);
		auto thunk = (IMAGE_THUNK_DATA64*)((uint8_t*)hF4SE + importDesc->FirstThunk);

		for (; origThunk->u1.AddressOfData; origThunk++, thunk++) {
			if (origThunk->u1.Ordinal & IMAGE_ORDINAL_FLAG64) continue;

			auto importByName = (IMAGE_IMPORT_BY_NAME*)((uint8_t*)hF4SE + origThunk->u1.AddressOfData);
			if (strcmp(importByName->Name, "GetProcAddress") == 0) {
				// Found it — swap the IAT entry
				g_originalGetProcAddress = (decltype(g_originalGetProcAddress))thunk->u1.Function;

				DWORD oldProtect = 0;
				VirtualProtect(&thunk->u1.Function, sizeof(void*), PAGE_READWRITE, &oldProtect);
				thunk->u1.Function = (ULONGLONG)&HookedGetProcAddress;
				VirtualProtect(&thunk->u1.Function, sizeof(void*), oldProtect, &oldProtect);

				Profiler::Get().Log("DLL: GetProcAddress IAT hook installed in F4SE module");
				return true;
			}
		}
	}

	Profiler::Get().Log("DLL: GetProcAddress not found in F4SE IAT");
	return false;
}

// ---------------------------------------------------------------------------
// Resolve which DLL a callback function pointer belongs to
// ---------------------------------------------------------------------------

static std::string GetDllNameFromAddress(void* address)
{
	HMODULE hMod = nullptr;
	if (!GetModuleHandleExA(
			GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
			GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
			(LPCSTR)address, &hMod))
	{
		return "Unknown";
	}

	char path[MAX_PATH] = {};
	if (!GetModuleFileNameA(hMod, path, MAX_PATH)) {
		return "Unknown";
	}

	const char* filename = strrchr(path, '\\');
	return filename ? (filename + 1) : path;
}

// ---------------------------------------------------------------------------
// Hooked RegisterListener - intercepts all plugin callback registrations
// ---------------------------------------------------------------------------

static bool HookedRegisterListener(PluginHandle listener, const char* sender,
	F4SEMessagingInterface::EventCallback handler)
{
	// Use both callback address and return address for module identification
	std::string dllName = GetDllNameFromAddress((void*)handler);
	std::string callerDll = GetDllNameFromAddress(_ReturnAddress());
	// Prefer caller DLL if callback is in a different module (e.g. shared library)
	if (!callerDll.empty() && callerDll != "Unknown" && callerDll != dllName) {
		dllName = callerDll;
	}

	// Track F4SE init span (first→last RegisterListener call)
	Profiler::Get().OnRegisterListener();

	size_t slotIndex = Profiler::Get().RegisterCallback(listener, sender, handler, dllName);

	if (slotIndex < Profiler::MAX_CALLBACKS) {
		auto wrapper = Profiler::Get().GetWrapper(slotIndex);
		Profiler::Get().Log("Hooked listener: '%s' from %s (slot %zu, handle %u)",
			sender ? sender : "(null)", dllName.c_str(), slotIndex, listener);
		return g_originalRegisterListener(listener, sender, wrapper);
	}

	Profiler::Get().Log("WARNING: Slot limit reached, unwrapped: %s", dllName.c_str());
	return g_originalRegisterListener(listener, sender, handler);
}

// ---------------------------------------------------------------------------
// Our own message handler - triggers report generation
// ---------------------------------------------------------------------------

static void OurMessageHandler(F4SEMessagingInterface::Message* msg)
{
	if (!msg) return;

	Profiler::Get().Log("Received message: type=%u (%s)",
		msg->type,
		(msg->type == F4SEMessagingInterface::kMessage_PostLoad)		? "PostLoad" :
		(msg->type == F4SEMessagingInterface::kMessage_PostPostLoad)	? "PostPostLoad" :
		(msg->type == F4SEMessagingInterface::kMessage_InputLoaded)	? "InputLoaded" :
		(msg->type == F4SEMessagingInterface::kMessage_GameLoaded)	? "GameLoaded" :
		(msg->type == F4SEMessagingInterface::kMessage_GameDataReady)? "GameDataReady" :
		"other");

	// At GameLoaded, signal the profiler to generate the report after
	// all other plugins' GameLoaded callbacks have completed.
	if (msg->type == F4SEMessagingInterface::kMessage_GameLoaded) {
		Profiler::Get().OnGameLoaded();
	}
}

// ---------------------------------------------------------------------------
// F4SE plugin entry points
// ---------------------------------------------------------------------------

extern "C"
{

// Next-Gen F4SE (0.7.x) version data - required for 1.11.191+
// Exported via exports.def; no __declspec(dllexport) needed
F4SEPluginVersionData F4SEPlugin_Version = {
	F4SEPluginVersionData::kDataVersion,
	PLUGIN_VERSION,
	PLUGIN_NAME,
	"",							// author
	// addressIndependence bit 0 = "uses the post-1.10.980 address library".
	// Declaring independence tells F4SE to load us on ANY runtime version
	// (compatibleVersions below is then ignored), so future game updates work
	// without a new build as long as the user updates their address library.
	1,
	0,							// structureIndependence
	{							// compatibleVersions (informational; ignored when address-independent)
		MAKE_EXE_VERSION(1, 10, 163),	// 1.10.163 (OG)
		MAKE_EXE_VERSION(1, 10, 984),	// 1.10.984 (Next-Gen)
		MAKE_EXE_VERSION(1, 11, 191),	// 1.11.191 (Next-Gen)
		MAKE_EXE_VERSION(1, 11, 221),	// 1.11.221 (Next-Gen)
		MAKE_EXE_VERSION(1, 11, 240),	// 1.11.240 (Next-Gen)
		0
	},
	0,							// xseMinimum
	0, 0, {}
};

bool F4SEPlugin_Query(const F4SEInterface* f4se, PluginInfo* info)
{
	info->infoVersion = PluginInfo::kInfoVersion;
	info->name = PLUGIN_NAME;
	info->version = PLUGIN_VERSION;

	if (f4se->isEditor) {
		return false;
	}

	return true;
}

bool F4SEPlugin_Load(const F4SEInterface* f4se)
{
	g_pluginHandle = f4se->GetPluginHandle();
	if (g_pluginHandle == kPluginHandle_Invalid) {
		return false;
	}

	Profiler::Get().Initialize(g_hModule);
	Profiler::Get().StartWatchdog();
	Profiler::Get().Log("========================================");
	Profiler::Get().Log(PLUGIN_NAME " v%d loaded (handle=%u)", PLUGIN_VERSION, g_pluginHandle);

	// Log system info
	const auto& sysInfo = Profiler::Get().GetSystemInfo();
	Profiler::Get().Log("System: %s | %s | %s",
		sysInfo.osVersion.c_str(), sysInfo.cpuModel.c_str(), sysInfo.gameVersion.c_str());

	// Load config
	{
		char dllDir[MAX_PATH] = {};
		GetModuleFileNameA(g_hModule, dllDir, MAX_PATH);
		// Find last backslash to get directory
		char* lastSlash = strrchr(dllDir, '\\');
		if (lastSlash) *(lastSlash + 1) = '\0';
		std::string configPath = std::string(dllDir) + "F4LoadTimeProfiler.json";
		Config::Get().Load(configPath);
		Profiler::Get().Log("Config: warn=%.0fms crit=%.0fms dll=%s esp=%s",
			Config::Get().profilerWarnMs, Config::Get().profilerCritMs,
			Config::Get().showDllEntries ? "on" : "off",
			Config::Get().showEspEntries ? "on" : "off");
	}

	// Detect game version from F4SE's reported runtime version (version-agnostic).
	const uint32_t rtv = f4se->runtimeVersion;
	const uint32_t verMaj   = (rtv >> 24) & 0xFF;
	const uint32_t verMin   = (rtv >> 16) & 0xFF;
	const uint32_t verBuild = (rtv >> 4) & 0xFFF;
	const bool isNextGen = (verMin > 10) || (verMin == 10 && verBuild >= 900);
	Profiler::Get().Log("Game runtime version: %u.%u.%u (0x%08X) — %s",
		verMaj, verMin, verBuild, rtv,
		isNextGen ? "Next-Gen" : "Legacy/VR/OG");

	// Install GetProcAddress IAT hook for DLL load timing
	HookGetProcAddressInF4SE(f4se);

	// Get the messaging interface
	g_messaging = (F4SEMessagingInterface*)f4se->QueryInterface(kInterface_Messaging);
	if (!g_messaging) {
		Profiler::Get().Log("FATAL: Failed to get F4SE messaging interface");
		return false;
	}
	Profiler::Get().Log("Messaging interface acquired (version=%u)", g_messaging->interfaceVersion);

	// Register our OWN listener FIRST, using the real RegisterListener
	if (!g_messaging->RegisterListener(g_pluginHandle, "F4SE", OurMessageHandler)) {
		Profiler::Get().Log("FATAL: Failed to register own message listener");
		return false;
	}
	Profiler::Get().Log("Own message listener registered");

	// Hook RegisterListener so subsequent plugins get wrapped
	// Struct layout verified identical across F4SE 0.6.x and 0.7.x (PluginAPI.h)
	g_originalRegisterListener = g_messaging->RegisterListener;

	DWORD oldProtect = 0;
	VirtualProtect(&g_messaging->RegisterListener, sizeof(void*), PAGE_READWRITE, &oldProtect);
	g_messaging->RegisterListener = &HookedRegisterListener;
	VirtualProtect(&g_messaging->RegisterListener, sizeof(void*), oldProtect, &oldProtect);

	Profiler::Get().Log("RegisterListener hooked - profiling active for subsequent plugins");

	// Install ESP/ESM load time hooks (game function hooks).
	// Pass the runtime version so the profiler can locate the matching address
	// library and resolve loader functions in a version-independent way.
	if (ESPProfiler::Get().Install(rtv)) {
		Profiler::Get().Log("ESP/ESM profiling hooks installed");
	}
	else {
		Profiler::Get().Log("WARNING: ESP/ESM profiling unavailable (hooks failed)");
	}

	return true;
}

} // extern "C"

// ---------------------------------------------------------------------------
// DllMain - capture our module handle for path resolution
// ---------------------------------------------------------------------------

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID /*reserved*/)
{
	if (reason == DLL_PROCESS_ATTACH) {
		g_hModule = hModule;
	}
	return TRUE;
}
