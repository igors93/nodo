# The host SDK and compiler are provisioned outside this build. Pin their
# concrete executables for all later configures, or require a reviewed lock
# fingerprint on the first configure as well.
set(NODO_SYSTEM_TOOLS_SHA256 "" CACHE STRING "Approved SHA256 of system-tools.sha256")
set(nodo_system_tools
    CMAKE_COMMAND CMAKE_CTEST_COMMAND CMAKE_MAKE_PROGRAM
    CMAKE_C_COMPILER CMAKE_CXX_COMPILER CMAKE_AR CMAKE_RANLIB CMAKE_LINKER
    Python3_EXECUTABLE)
if(MINGW)
    get_filename_component(compiler_dir "${CMAKE_CXX_COMPILER}" DIRECTORY)
    set(nodo_runtime_dlls)
    foreach(name libstdc++-6.dll libgcc_s_seh-1.dll libwinpthread-1.dll)
        set("${name}" "${compiler_dir}/${name}")
        list(APPEND nodo_system_tools "${name}")
        list(APPEND nodo_runtime_dlls "${compiler_dir}/${name}")
    endforeach()
else()
    # Resolve exactly the programs invoked by the OpenSSL build through
    # PATH. Never reuse a stale CMake cache entry after the host changes.
    unset(NODO_PERL CACHE)
    unset(NODO_MAKE CACHE)
    find_program(NODO_PERL perl PATHS ENV PATH NO_DEFAULT_PATH REQUIRED)
    find_program(NODO_MAKE make PATHS ENV PATH NO_DEFAULT_PATH REQUIRED)
    list(APPEND nodo_system_tools NODO_PERL NODO_MAKE)
endif()

set(tool_list "")
foreach(tool IN LISTS nodo_system_tools)
    file(SHA256 "${${tool}}" hash)
    string(APPEND tool_list "${hash}  ${tool}\n")
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${${tool}}")
endforeach()
string(SHA256 tool_fingerprint "${tool_list}")
if(NOT NODO_SYSTEM_TOOLS_SHA256 STREQUAL "" AND NOT NODO_SYSTEM_TOOLS_SHA256 STREQUAL tool_fingerprint)
    message(FATAL_ERROR "System tools SHA256 mismatch. Review the platform packages before building.")
endif()
set(NODO_SYSTEM_TOOLS_SHA256 "${tool_fingerprint}" CACHE STRING "Approved SHA256 of system-tools.sha256" FORCE)
file(GENERATE OUTPUT "${CMAKE_BINARY_DIR}/system-tools.sha256"
     CONTENT "${tool_list}" NEWLINE_STYLE LF)
message(STATUS "System tools SHA256: ${tool_fingerprint}")
