#pragma once

#include "F4SE_PluginAPI.h"
#include "TrampolinePool.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

#include <array>
#include <atomic>
#include <chrono>
#include <cstdarg>
#include <cstdio>
#include <ctime>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

class Profiler
{
public:
	static constexpr size_t MAX_CALLBACKS = TrampolinePool::MAX_SLOTS;  // 4096
	static constexpr size_t MAX_MESSAGE_TYPES = F4SEMessagingInterface::kMessage_Count;

	using EventCallback = F4SEMessagingInterface::EventCallback;

	struct CallbackSlot
	{
		EventCallback	originalCallback = nullptr;
		std::string		pluginName;
		std::string		sender;
		PluginHandle	pluginHandle = kPluginHandle_Invalid;
		std::array<double, MAX_MESSAGE_TYPES>	durations{};	// cumulative ms per message type
		std::array<int, MAX_MESSAGE_TYPES>		callCounts{};
		double	totalDuration = 0.0;
		int		totalCalls = 0;
	};

	struct DLLLoadEntry
	{
		std::string	dllName;
		double		loadTimeMs = 0.0;
		double		queryTimeMs = 0.0;
		std::string	dllPath;		// full path for ModuleInfo lookup
		std::string	fileVersion;
		std::string	productVersion;
		std::string	companyName;
	};

	struct SystemInfoData
	{
		std::string osVersion;
		std::string cpuVendor;
		std::string cpuModel;
		std::vector<std::string> gpuList;
		std::string gameVersion;
		std::string gameExePath;
	};

	static Profiler& Get()
	{
		static Profiler instance;
		return instance;
	}

	void Initialize(HMODULE hModule);

	// Called from hooked RegisterListener - returns slot index
	size_t RegisterCallback(PluginHandle handle, const char* sender,
		EventCallback callback, const std::string& pluginName);

	// Returns the wrapper function pointer for a slot
	EventCallback GetWrapper(size_t index);

	// Called by trampoline stubs (via TrampolineTarget)
	void OnWrappedCallback(size_t index, F4SEMessagingInterface::Message* msg);

	// Generate all report files
	void GenerateReport();
	bool IsReportGenerated() const { return m_reportGenerated; }

	// Called from our GameLoaded handler — waits for all wrapped GameLoaded callbacks
	void OnGameLoaded();

	// Called on each RegisterListener to track F4SE init span
	void OnRegisterListener();

	// Get the total F4SE init span (first→last RegisterListener call)
	double GetF4SEInitSpanMs() const { return m_f4seInitSpanMs; }

	// Format milliseconds as "X.Xs (XXX ms)" — seconds with 1 decimal, integer ms (no decimals)
	static std::string FmtTime(double ms) {
		int msInt = (int)(ms + 0.5);  // round to nearest integer
		char buf[64];
		snprintf(buf, sizeof(buf), "%.1fs (%d ms)", ms / 1000.0, msInt);
		return buf;
	}

	// Printf-style logging
	void Log(const char* fmt, ...);

	void AddDLLLoadEntry(const std::string& name, double loadMs, double queryMs,
		const std::string& dllPath = "",
		const std::string& fileVersion = "",
		const std::string& productVersion = "",
		const std::string& companyName = "");

	const std::vector<DLLLoadEntry>& GetDLLLoadEntries() const { return m_dllLoadEntries; }

	size_t GetSlotCount() const { return m_slotCount; }
	const CallbackSlot& GetSlot(size_t i) const { return m_slots[i]; }

	const SystemInfoData& GetSystemInfo() const { return m_systemInfo; }

	// Trampoline target - called by TrampolinePool stubs
	// Must be a static function with signature: void(size_t, Message*)
	static void __fastcall TrampolineTarget(size_t index, F4SEMessagingInterface::Message* msg);

	// Watchdog: detects hung plugin callbacks and logs progressive warnings
	void StartWatchdog();
	void StopWatchdog();

private:
	void WatchdogLoop();
	Profiler() = default;

	std::string GetOutputDir() const;
	std::string GetLogPath() const;
	std::string GetTimestampSuffix() const;
	static const char* GetMessageTypeName(UInt32 type);

	void ExportCSV(const std::string& dir);
	void ExportTXT(const std::string& dir);
	void ExportPerfettoJSON(const std::string& dir);
	void PruneExports(const std::string& dir, const char* extension, size_t maxKeep);

	// JSON string escaping helper
	static std::string EscapeJSON(const std::string& s);

	std::vector<CallbackSlot>	m_slots;
	size_t	m_slotCount = 0;

	HMODULE	m_hModule = NULL;
	FILE*	m_logFile = nullptr;

	std::chrono::high_resolution_clock::time_point m_startTime;

	// Wall-clock start for correlation
	std::time_t m_wallClockStart = 0;

	SystemInfoData m_systemInfo;

	struct TimingEvent
	{
		size_t	slotIndex;
		UInt32	messageType;
		double	startUs;	// microseconds from m_startTime
		double	durationUs;
	};
	std::vector<TimingEvent> m_events;
	std::vector<DLLLoadEntry> m_dllLoadEntries;

	bool m_reportGenerated = false;

	// F4SE init span: first→last RegisterListener call
	std::chrono::high_resolution_clock::time_point m_firstRegisterTime;
	std::chrono::high_resolution_clock::time_point m_lastRegisterTime;
	bool m_hasFirstRegister = false;
	double m_f4seInitSpanMs = 0.0;

	// Log serialization (main thread + watchdog thread)
	std::mutex m_logMutex;

	// Guards m_slots write data (durations/counts), m_events, and
	// GenerateReport's reads. Held briefly in OnWrappedCallback and for
	// the duration of export in the watchdog thread.
	std::mutex m_dataMutex;

	// Deadline for scheduled report generation, in ns since m_startTime.
	// 0 = not scheduled. Set by OnGameLoaded, polled by WatchdogLoop.
	std::atomic<uint64_t> m_generateReportAtNs{ 0 };

	// Watchdog state — tracks the callback currently executing on the main thread
	// so a background thread can detect hangs and log progressive warnings.
	// SIZE_MAX = idle. startNs is nanoseconds since m_startTime.
	std::atomic<size_t>		m_currentSlot{ SIZE_MAX };
	std::atomic<uint32_t>	m_currentMsgType{ 0 };
	std::atomic<uint64_t>	m_currentStartNs{ 0 };
	std::atomic<int>		m_hangLogCount{ 0 };
	std::atomic<bool>		m_watchdogStop{ false };
	bool					m_watchdogStarted = false;
};
