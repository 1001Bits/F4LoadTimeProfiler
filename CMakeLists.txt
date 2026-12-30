cmake_minimum_required(VERSION 3.18)
project(F4LoadTimeProfiler VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Source files
set(SOURCES
	src/main.cpp
	src/Profiler.cpp
	src/ESPProfiler.cpp
)

set(HEADERS
	src/F4SE_PluginAPI.h
	src/Profiler.h
	src/ESPProfiler.h
	src/Hook.h
	src/Ldisasm.h
	src/AddressLibrary.h
	src/CallHook.h
	src/TrampolinePool.h
	src/SystemInfo.h
	src/Config.h
	src/ModuleInfo.h
)

# Build as shared library (DLL)
add_library(${PROJECT_NAME} SHARED
	${SOURCES}
	${HEADERS}
	exports.def
)

target_include_directories(${PROJECT_NAME} PRIVATE src)

# Link Windows libraries
target_link_libraries(${PROJECT_NAME} PRIVATE
	Shell32.lib
	Version.lib
)

# Dynamic runtime (/MD) for compatibility with F4SE
set_target_properties(${PROJECT_NAME} PROPERTIES
	MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>DLL"
)

# Output DLL named with 00 prefix so F4SE loads us before other plugins
set_target_properties(${PROJECT_NAME} PROPERTIES
	OUTPUT_NAME "00F4LoadTimeProfiler"
	PREFIX ""
)

# Optional: copy to MO2 mod folder after build
# Uncomment and adjust the path to your MO2 mods directory:
# add_custom_command(TARGET ${PROJECT_NAME} POST_BUILD
# 	COMMAND ${CMAKE_COMMAND} -E make_directory
# 		"C:/Games/MO2/mods/F4 Load Time Profiler/F4SE/Plugins"
# 	COMMAND ${CMAKE_COMMAND} -E copy_if_different
# 		$<TARGET_FILE:${PROJECT_NAME}>
# 		"C:/Games/MO2/mods/F4 Load Time Profiler/F4SE/Plugins/"
# )
