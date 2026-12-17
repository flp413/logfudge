cmake_minimum_required(VERSION 3.20)
project(logfudge-windows CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)

if(NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
    message(FATAL_ERROR "logfudge-windows only supports 64-bit builds")
endif()

# Static C runtime everywhere, Detours included: the hook DLL gets loaded
# into arbitrary programs that may not have VC++ runtime DLLs next to them.
# This has to be set before any target exists, or the runtimes won't match.
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

include(FetchContent)

FetchContent_Declare(detours
    GIT_REPOSITORY https://github.com/microsoft/Detours.git
    # master: v4.0.1 is from 2018 and does not build with MinGW
    GIT_TAG 8ec477064c39a260fb6d9916c3e602168e63c0a4
    # no CMakeLists.txt there, this only downloads the sources
    SOURCE_SUBDIR none)
FetchContent_Declare(json
    URL https://github.com/nlohmann/json/releases/download/v3.11.3/json.tar.xz
    DOWNLOAD_EXTRACT_TIMESTAMP TRUE)
FetchContent_MakeAvailable(json detours)

# Detours ships with nmake files only, so it is built here as a static
# library. uimports.cpp is included by creatwth.cpp and not built on its own.
set(DETOURS_SRC ${detours_SOURCE_DIR}/src)
add_library(detours STATIC
    ${DETOURS_SRC}/detours.cpp ${DETOURS_SRC}/modules.cpp ${DETOURS_SRC}/disasm.cpp
    ${DETOURS_SRC}/image.cpp ${DETOURS_SRC}/creatwth.cpp ${DETOURS_SRC}/disolx86.cpp
    ${DETOURS_SRC}/disolx64.cpp ${DETOURS_SRC}/disolia64.cpp ${DETOURS_SRC}/disolarm.cpp
    ${DETOURS_SRC}/disolarm64.cpp)
target_include_directories(detours PUBLIC ${DETOURS_SRC})
target_compile_definitions(detours PRIVATE WIN32_LEAN_AND_MEAN _WIN32_WINNT=0x0601)
if(MSVC)
    target_compile_options(detours PRIVATE /W0)
else()
    target_compile_options(detours PRIVATE -w)
endif()

if(MSVC)
    add_compile_options(/W4 /utf-8)
    add_compile_definitions(_CRT_SECURE_NO_WARNINGS UNICODE _UNICODE NOMINMAX)
else()
    add_compile_options(-Wall -Wextra -Wno-cast-function-type)
    add_compile_definitions(NOMINMAX)
    add_link_options(-static)
endif()

# injected into the traced program and everything it starts
add_library(logfudge_hook SHARED src/hook.cpp src/hook.def)
target_link_libraries(logfudge_hook PRIVATE detours advapi32)
set_target_properties(logfudge_hook PROPERTIES PREFIX "")

add_executable(logfudge src/main.cpp)
target_link_libraries(logfudge PRIVATE detours nlohmann_json::nlohmann_json advapi32)
if(NOT MSVC)
    target_link_options(logfudge PRIVATE -municode)
endif()

add_executable(sample_program tests/sample_program.cpp)
if(NOT MSVC)
    target_link_options(sample_program PRIVATE -municode)
endif()
