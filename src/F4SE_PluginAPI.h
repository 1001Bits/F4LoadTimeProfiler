#pragma once

// Minimal F4SE Plugin API definitions
// Extracted from F4SE source for standalone compilation

#include <cstdint>

typedef std::uint8_t  UInt8;
typedef std::uint16_t UInt16;
typedef std::uint32_t UInt32;
typedef std::uint64_t UInt64;

typedef UInt32 PluginHandle;

enum
{
	kPluginHandle_Invalid = 0xFFFFFFFF
};

enum
{
	kInterface_Invalid = 0,
	kInterface_Messaging,
	kInterface_Scaleform,
	kInterface_Papyrus,
	kInterface_Serialization,
	kInterface_Task,
	kInterface_Object,
	kInterface_Max,
};

struct F4SEInterface
{
	UInt32	f4seVersion;
	UInt32	runtimeVersion;
	UInt32	editorVersion;
	UInt32	isEditor;
	void *	(* QueryInterface)(UInt32 id);
	PluginHandle	(* GetPluginHandle)(void);
	UInt32			(* GetReleaseIndex)(void);
};

struct PluginInfo
{
	enum
	{
		kInfoVersion = 1
	};

	UInt32			infoVersion;
	const char *	name;
	UInt32			version;
};

struct F4SEMessagingInterface
{
	struct Message
	{
		const char *	sender;
		UInt32			type;
		UInt32			dataLen;
		void *			data;
	};

	typedef void (* EventCallback)(Message * msg);

	enum
	{
		kInterfaceVersion = 1
	};

	enum
	{
		kMessage_PostLoad,		// 0 - sent after all plugins loaded
		kMessage_PostPostLoad,	// 1 - sent right after PostLoad
		kMessage_PreLoadGame,	// 2 - before savegame is read
		kMessage_PostLoadGame,	// 3 - after LoadGame() returns
		kMessage_PreSaveGame,	// 4 - right before game saved
		kMessage_PostSaveGame,	// 5 - right after game saved
		kMessage_DeleteGame,	// 6 - before .f4se cosave deleted
		kMessage_InputLoaded,	// 7 - after game input loaded
		kMessage_NewGame,		// 8 - after new game created
		kMessage_GameLoaded,	// 9 - after game finished loading
		kMessage_GameDataReady,	// 10 - when data handler ready
		kMessage_Count
	};

	UInt32	interfaceVersion;
	bool	(* RegisterListener)(PluginHandle listener, const char * sender, EventCallback handler);
	bool	(* Dispatch)(PluginHandle sender, UInt32 messageType, void * data, UInt32 dataLen, const char * receiver);
	void *	(* GetEventDispatcher)(UInt32 dispatcherId);
};

// F4SE 0.7.x+ (Next-Gen) plugin version data
struct F4SEPluginVersionData
{
	enum { kDataVersion = 1 };

	UInt32	dataVersion;
	UInt32	pluginVersion;
	char	pluginName[256];
	char	author[256];
	UInt32	addressIndependence;	// bit 0: sig scanning, bit 1: address library
	UInt32	structureIndependence;
	UInt32	compatibleVersions[16];	// zero-terminated packed versions
	UInt32	xseMinimum;
	UInt32	reservedNonBreaking;
	UInt32	reservedBreaking;
	UInt8	reserved[512];
};

// Version macros
#define MAKE_EXE_VERSION_EX(major, minor, build, sub)	\
	((((major) & 0xFF) << 24) | (((minor) & 0xFF) << 16) | (((build) & 0xFFF) << 4) | ((sub) & 0xF))
#define MAKE_EXE_VERSION(major, minor, build)		MAKE_EXE_VERSION_EX(major, minor, build, 0)
#define MAKE_EXE_VR_VERSION(major, minor, build)	MAKE_EXE_VERSION_EX(major, minor, build, 2)

#define RUNTIME_VR_VERSION_1_2_72	MAKE_EXE_VR_VERSION(1, 2, 72)
