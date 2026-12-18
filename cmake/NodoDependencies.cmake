# Never combine discovered libraries, headers or unverified source directories.
include("${CMAKE_CURRENT_LIST_DIR}/CheckDependencyEnvironment.cmake")
string(TOUPPER "${CMAKE_BUILD_TYPE}" build_type)
foreach(flags CMAKE_C_FLAGS CMAKE_CXX_FLAGS CMAKE_C_FLAGS_${build_type} CMAKE_CXX_FLAGS_${build_type})
    if("${${flags}}" MATCHES "(^|[ \t])-(I|isystem|include|imacros)")
        message(FATAL_ERROR "Unsupported dependency override ${flags}. Set include paths through verified targets.")
    endif()
endforeach()
foreach(name BLST_ROOT BLST_LIBRARY BLST_INCLUDE_DIR BLST_SOURCE_DIR
        NODO_ASIO_SOURCE_DIR NODO_JSON_SOURCE_DIR FETCHCONTENT_SOURCE_DIR_ASIO
        FETCHCONTENT_SOURCE_DIR_NLOHMANN_JSON FETCHCONTENT_SOURCE_DIR_BLST
        OPENSSL_ROOT_DIR OPENSSL_INCLUDE_DIR OPENSSL_CRYPTO_LIBRARY)
    if(DEFINED ${name} OR DEFINED ENV{${name}})
        message(FATAL_ERROR "Unsupported dependency override ${name}. Use a clean build and NODO_DEPENDENCY_CACHE.")
    endif()
endforeach()

if(CMAKE_CROSSCOMPILING)
    message(FATAL_ERROR "Dependency verification requires a native build to run the link probe")
endif()
if(WIN32)
    include(CheckCSourceCompiles)
    check_c_source_compiles("#include <_mingw.h>
        #if !defined(_UCRT) || !defined(__x86_64__)
        #error Wrong CRT
        #endif
        int main(void) {return 0;}" NODO_HAS_UCRT64)
    if(NOT NODO_HAS_UCRT64)
        message(FATAL_ERROR "Nodo requires x86-64 MinGW UCRT for the pinned Windows libcrypto")
    endif()
endif()

find_package(Python3 3.10 REQUIRED COMPONENTS Interpreter)
include("${CMAKE_CURRENT_LIST_DIR}/NodoSystemTools.cmake")
set(NODO_DEPENDENCY_CACHE "${CMAKE_BINARY_DIR}/archives" CACHE PATH "SHA256-verified source archives")
option(NODO_OFFLINE "Forbid downloads, including on a fresh configure" OFF)
set(NODO_VERIFIED "${CMAKE_BINARY_DIR}/verified")
set(prepare
    "${Python3_EXECUTABLE}" -E -s "${CMAKE_SOURCE_DIR}/scripts/build_dependencies.py"
    --cache "${NODO_DEPENDENCY_CACHE}" --stage "${NODO_VERIFIED}"
    --cmake "${CMAKE_COMMAND}" --cc "${CMAKE_C_COMPILER}" --cxx "${CMAKE_CXX_COMPILER}"
    --ar "${CMAKE_AR}" --builder "${CMAKE_MAKE_PROGRAM}")
set(check_args)
if(NODO_OFFLINE OR FETCHCONTENT_FULLY_DISCONNECTED)
    list(APPEND check_args --offline)
endif()
if(DEFINED NODO_DEPENDENCY_DIGEST)
    list(APPEND check_args --expected "${NODO_DEPENDENCY_DIGEST}")
endif()
message(STATUS "Verifying locked Nodo dependencies")
execute_process(COMMAND ${prepare} ${check_args}
    RESULT_VARIABLE prepare_result OUTPUT_VARIABLE digest OUTPUT_STRIP_TRAILING_WHITESPACE)
string(LENGTH "${digest}" digest_length)
if(NOT prepare_result STREQUAL "0" OR NOT digest_length EQUAL 64 OR NOT digest MATCHES "^[0-9a-f]+$")
    message(FATAL_ERROR "Dependency verification failed. Review diagnostics above.")
endif()
set(NODO_DEPENDENCY_DIGEST "${digest}" CACHE INTERNAL "Verified dependency and tool fingerprint")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
    "${CMAKE_SOURCE_DIR}/cmake/dependencies.lock.json"
    "${CMAKE_SOURCE_DIR}/cmake/DependencyProbe.c"
    "${CMAKE_SOURCE_DIR}/scripts/prepare_dependencies.py"
    "${CMAKE_SOURCE_DIR}/scripts/build_dependencies.py")

# Verify again even if the builder sees no timestamps that require a reconfigure.
add_custom_target(nodo_verify_dependencies
    COMMAND "${CMAKE_COMMAND}" -P "${CMAKE_CURRENT_LIST_DIR}/CheckDependencyEnvironment.cmake"
    COMMAND ${prepare} --offline --expected "${digest}"
    COMMENT "Checking cached inputs and staged libraries" VERBATIM)

foreach(lib blst openssl)
    add_library(nodo_${lib} STATIC IMPORTED GLOBAL)
    add_dependencies(nodo_${lib} nodo_verify_dependencies)
endforeach()
set_target_properties(nodo_blst PROPERTIES
    IMPORTED_LOCATION "${NODO_VERIFIED}/blst/libblst.a"
    INTERFACE_INCLUDE_DIRECTORIES "${NODO_VERIFIED}/blst/bindings")
add_library(blst::blst ALIAS nodo_blst)
set_target_properties(nodo_openssl PROPERTIES
    IMPORTED_LOCATION "${NODO_VERIFIED}/openssl/lib/libcrypto.a"
    INTERFACE_INCLUDE_DIRECTORIES "${NODO_VERIFIED}/openssl/include")
if(WIN32)
    target_link_libraries(nodo_openssl INTERFACE ws2_32 gdi32 crypt32)
else()
    target_link_libraries(nodo_openssl INTERFACE ${CMAKE_DL_LIBS})
endif()
set(NODO_CRYPTO_TARGET nodo_openssl)
add_library(nodo_json INTERFACE)
target_include_directories(nodo_json SYSTEM INTERFACE "${NODO_VERIFIED}/json/include")
target_compile_definitions(nodo_json INTERFACE JSON_USE_IMPLICIT_CONVERSIONS=0)
add_library(nlohmann_json::nlohmann_json ALIAS nodo_json)

option(NODO_COVERAGE "Instrument project targets for GCC coverage" OFF)
if(NODO_COVERAGE)
    if(NOT CMAKE_C_COMPILER_ID STREQUAL "GNU" OR NOT CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
        message(FATAL_ERROR "NODO_COVERAGE requires GCC and matching gcov")
    endif()
    # gcovr must be able to open the recorded source paths from an external tree.
    add_compile_options(--coverage -fprofile-abs-path -fprofile-update=atomic)
    add_link_options(--coverage)
else()
    # Stable file names in diagnostics, __FILE__ and debug info for equal toolchains.
    add_compile_options("-ffile-prefix-map=${CMAKE_SOURCE_DIR}=/nodo"
                        "-ffile-prefix-map=${CMAKE_BINARY_DIR}=/nodo-build")
endif()
if(MINGW)
    add_link_options("-Wl,--no-insert-timestamp")
elseif(APPLE)
    add_link_options("-Wl,-no_uuid")
endif()
