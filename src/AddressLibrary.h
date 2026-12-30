#pragma once

// Address Library reader — version-independent function resolution.
//
// Loads the "Address Library for F4SE Plugins" database that the user installs
// into Data/F4SE/Plugins/ (the same folder as this plugin). The database maps
// version-independent IDs to per-version RVAs, so when Bethesda ships a new
// game build the user only updates the address library and our IDs keep
// resolving — no rebuild of this plugin required.
//
// Supports the canonical meh321 "format 2" binary used by the official
// Fallout 4 address library, and (as a convenience) the simple count-prefixed
// id/offset dumps produced by some local tooling. All reads are bounds-checked;
// a corrupt or unexpected file fails cleanly (IsLoaded()==false) and the caller
// falls back to its hard-coded address table.

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <string>
#include <unordered_map>
#include <vector>

class AddressLibrary
{
public:
	// Build the canonical filename for a version, e.g. "version-1-11-221-0.bin".
	static std::string FileName(uint32_t major, uint32_t minor, uint32_t build, uint32_t sub)
	{
		char buf[64];
		snprintf(buf, sizeof(buf), "version-%u-%u-%u-%u.bin", major, minor, build, sub);
		return buf;
	}

	// Locate and parse the address library for the running version.
	// pluginDir must end with a path separator.
	bool Load(const std::string& pluginDir, uint32_t major, uint32_t minor, uint32_t build, uint32_t sub)
	{
		return LoadPath(pluginDir + FileName(major, minor, build, sub));
	}

	// Parse an address library at an explicit path.
	bool LoadPath(const std::string& path)
	{
		m_loaded = false;
		m_map.clear();
		m_path = path;

		std::ifstream file(m_path, std::ios::binary | std::ios::ate);
		if (!file) {
			m_lastError = "address library not found: " + m_path;
			return false;
		}

		std::streamsize size = file.tellg();
		if (size < 16 || size > (256 * 1024 * 1024)) {
			m_lastError = "address library has implausible size";
			return false;
		}
		file.seekg(0, std::ios::beg);
		m_buf.resize((size_t)size);
		if (!file.read(reinterpret_cast<char*>(m_buf.data()), size)) {
			m_lastError = "failed to read address library";
			return false;
		}

		m_cursor = 0;
		uint32_t a = 0, b = 0;
		if (!ReadRaw(a) || !ReadRaw(b)) {
			m_lastError = "address library too small for header";
			return false;
		}

		bool ok = false;
		if (a == 2) {
			m_cursor = 4;       // rewind past the format word; ParseFormat2 reads the rest
			ok = ParseFormat2();
		}
		else if (b == 0 && (uint64_t)size == 8ull + (uint64_t)a * 16ull) {
			m_cursor = 8;       // a == entry count
			ok = ParseCountPrefixed(a);
		}
		else {
			m_lastError = "unrecognized address library format";
		}

		// release the file buffer; we only keep the id->offset map
		std::vector<uint8_t>().swap(m_buf);
		m_loaded = ok && !m_map.empty();
		return m_loaded;
	}

	// Returns the RVA (module-relative) for an id, or 0 if absent.
	uintptr_t GetOffset(uint64_t id) const
	{
		auto it = m_map.find(id);
		return it != m_map.end() ? (uintptr_t)it->second : 0;
	}

	bool IsLoaded() const { return m_loaded; }
	size_t Count() const { return m_map.size(); }
	const std::string& Path() const { return m_path; }
	const std::string& LastError() const { return m_lastError; }

private:
	template <typename T>
	bool ReadRaw(T& out)
	{
		if (m_cursor + sizeof(T) > m_buf.size()) return false;
		memcpy(&out, m_buf.data() + m_cursor, sizeof(T));
		m_cursor += sizeof(T);
		return true;
	}

	// Simple [int64 count][ (int64 id, int64 offset) x count ] dump.
	bool ParseCountPrefixed(uint32_t count)
	{
		m_map.reserve(count);
		for (uint32_t i = 0; i < count; i++) {
			uint64_t id = 0, off = 0;
			if (!ReadRaw(id) || !ReadRaw(off)) { m_lastError = "truncated count-prefixed db"; return false; }
			m_map[id] = off;
		}
		return true;
	}

	// Canonical meh321 "format 2" delta-encoded database.
	bool ParseFormat2()
	{
		int32_t ver[4];
		for (int i = 0; i < 4; i++) if (!ReadRaw(ver[i])) return false;
		int32_t nameLen = 0;
		if (!ReadRaw(nameLen) || nameLen < 0 || (size_t)nameLen > m_buf.size()) return false;
		m_cursor += (size_t)nameLen;   // skip module name
		int32_t ptrSize = 0, addrCount = 0;
		if (!ReadRaw(ptrSize) || !ReadRaw(addrCount)) return false;
		if (ptrSize <= 0 || addrCount < 0) { m_lastError = "format2 header invalid"; return false; }

		m_map.reserve((size_t)addrCount);
		uint64_t pvid = 0, poffset = 0;
		for (int32_t i = 0; i < addrCount; i++) {
			uint8_t type = 0;
			if (!ReadRaw(type)) { m_lastError = "format2 truncated"; return false; }
			const uint8_t lo = type & 0x0F;
			const uint8_t hi = (uint8_t)(type >> 4);

			uint64_t id = 0;
			switch (lo) {
			case 0: { if (!ReadRaw(id)) return false; } break;
			case 1: id = pvid + 1; break;
			case 2: { uint8_t d;  if (!ReadRaw(d)) return false; id = pvid + d; } break;
			case 3: { uint8_t d;  if (!ReadRaw(d)) return false; id = pvid - d; } break;
			case 4: { uint16_t d; if (!ReadRaw(d)) return false; id = pvid + d; } break;
			case 5: { uint16_t d; if (!ReadRaw(d)) return false; id = pvid - d; } break;
			case 6: { uint16_t v; if (!ReadRaw(v)) return false; id = v; } break;
			case 7: { uint32_t v; if (!ReadRaw(v)) return false; id = v; } break;
			default: return false;
			}

			const uint64_t tmp = (hi & 8) ? (poffset / (uint64_t)ptrSize) : poffset;
			uint64_t offset = 0;
			switch (hi & 7) {
			case 0: { if (!ReadRaw(offset)) return false; } break;
			case 1: offset = tmp + 1; break;
			case 2: { uint8_t d;  if (!ReadRaw(d)) return false; offset = tmp + d; } break;
			case 3: { uint8_t d;  if (!ReadRaw(d)) return false; offset = tmp - d; } break;
			case 4: { uint16_t d; if (!ReadRaw(d)) return false; offset = tmp + d; } break;
			case 5: { uint16_t d; if (!ReadRaw(d)) return false; offset = tmp - d; } break;
			case 6: { uint16_t v; if (!ReadRaw(v)) return false; offset = v; } break;
			case 7: { uint32_t v; if (!ReadRaw(v)) return false; offset = v; } break;
			default: return false;
			}
			if (hi & 8) offset *= (uint64_t)ptrSize;

			m_map[id] = offset;
			pvid = id;
			poffset = offset;
		}
		return true;
	}

	std::unordered_map<uint64_t, uint64_t> m_map;
	std::vector<uint8_t> m_buf;
	size_t m_cursor = 0;
	std::string m_path;
	std::string m_lastError;
	bool m_loaded = false;
};
