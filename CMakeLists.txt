cmake_minimum_required(VERSION 3.20)

file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/VERSION" NODO_SOFTWARE_VERSION LIMIT_COUNT 1)
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/VERSION")
if(NOT NODO_SOFTWARE_VERSION MATCHES "^[0-9]+\\.[0-9]+\\.[0-9]+$")
    message(FATAL_ERROR "VERSION must contain a semantic software version")
endif()

project(Nodo
    VERSION ${NODO_SOFTWARE_VERSION}
    LANGUAGES C CXX
)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Consensus and monetary arithmetic currently require compiler 128-bit integers.
include(CheckCXXSourceCompiles)
check_cxx_source_compiles(
    "int main() { unsigned __int128 value = 1; return value != 1; }"
    NODO_HAS_UINT128)
if(NOT NODO_HAS_UINT128)
    message(FATAL_ERROR "Nodo requires a C++20 compiler with unsigned __int128 (GCC or Clang)")
endif()

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Debug CACHE STRING "Build type" FORCE)
endif()

option(NODO_WARNINGS_AS_ERRORS "Treat project compiler warnings as errors" OFF)
if(NODO_WARNINGS_AS_ERRORS)
    add_compile_options($<$<COMPILE_LANGUAGE:C>:-Werror>
                        $<$<COMPILE_LANGUAGE:CXX>:-Werror>)
endif()

# Every inline function gets its own COFF sections. Large translation units
# pass the 16-bit section limit, and older assemblers need to be told.
if(MINGW)
    add_compile_options($<$<COMPILE_LANGUAGE:CXX>:-Wa,-mbig-obj>)
endif()

include(cmake/NodoDependencies.cmake)

function(nodo_copy_mingw_runtime_dlls target_name)
    foreach(dll IN LISTS nodo_runtime_dlls)
        add_custom_command(TARGET ${target_name} POST_BUILD
            COMMAND "${CMAKE_COMMAND}" -E copy_if_different
                "${dll}" "$<TARGET_FILE_DIR:${target_name}>"
            VERBATIM)
    endforeach()
endfunction()

add_library(nodo_core STATIC
    src/crypto/hash.c
)

target_include_directories(nodo_core
    PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${NODO_VERIFIED}/asio/include
)

target_compile_definitions(nodo_core
    PUBLIC
    ASIO_STANDALONE
    # Without an explicit target Asio warns on every Windows translation unit
    # and assumes Windows 7; Windows 10 is also MinGW's own default.
    $<$<BOOL:${WIN32}>:_WIN32_WINNT=0x0A00>
)

target_compile_options(nodo_core
    PRIVATE
    $<$<COMPILE_LANGUAGE:C>:-Wall -Wextra>
    $<$<COMPILE_LANGUAGE:CXX>:-Wall -Wextra>
)

find_package(Threads REQUIRED)

target_link_libraries(nodo_core
    PUBLIC
    ${NODO_CRYPTO_TARGET}
    blst::blst
    Threads::Threads
    PRIVATE
    nlohmann_json::nlohmann_json
)

if(WIN32)
    target_link_libraries(nodo_core
        PUBLIC
        ws2_32
        mswsock # Asio's asynchronous accept on Windows
    )
endif()

file(GLOB_RECURSE NODO_CORE_CPP_SOURCES CONFIGURE_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/src/*.cpp"
)

target_sources(nodo_core
    PRIVATE
    ${NODO_CORE_CPP_SOURCES}
)

add_executable(nodo
    apps/cli/main.cpp
)

# Keep the documented wrapper location for builds under the checkout. An
# external binary tree must be self-contained even with the default options.
cmake_path(IS_PREFIX CMAKE_CURRENT_SOURCE_DIR "${CMAKE_CURRENT_BINARY_DIR}" NORMALIZE nodo_in_checkout)
if(nodo_in_checkout)
    set(nodo_default_cli_dir "${CMAKE_CURRENT_SOURCE_DIR}/build")
else()
    set(nodo_default_cli_dir "${CMAKE_CURRENT_BINARY_DIR}/bin")
endif()
set(NODO_CLI_OUTPUT_DIRECTORY "${nodo_default_cli_dir}" CACHE PATH
    "Location of the node executable (use a private directory for parallel builds)")
set_target_properties(nodo
    PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${NODO_CLI_OUTPUT_DIRECTORY}"
)

target_link_libraries(nodo
    PRIVATE
    nodo_core
)

nodo_copy_mingw_runtime_dlls(nodo)

enable_testing()
option(NODO_TESTS_GROUPED "Link tests by module into a shared runner" ON)
set(NODO_TEST_WORK_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/test-work" CACHE PATH
    "Root of isolated CTest working and temporary directories")

# Test executables keep assertions in Release. Only they need the location of
# the reviewed vectors and formal model, independent of the invocation path.
add_library(nodo_test_support INTERFACE)
target_link_libraries(nodo_test_support INTERFACE nodo_core)
target_compile_options(nodo_test_support INTERFACE -UNDEBUG)
target_compile_definitions(nodo_test_support INTERFACE
    NODO_TEST_SPEC_DIRECTORY="${CMAKE_CURRENT_SOURCE_DIR}/docs/spec")

function(nodo_add_test test_name test_source)
    add_executable(${test_name}
        ${test_source}
    )

    target_link_libraries(${test_name} PRIVATE nodo_test_support)

    nodo_copy_mingw_runtime_dlls(${test_name})

    add_test(
        NAME ${test_name}
        COMMAND ${test_name}
    )
endfunction()

file(GLOB_RECURSE NODO_TEST_SOURCES CONFIGURE_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/tests/*.cpp"
)

set(NODO_TEST_MODULE_KEYS)
foreach(NODO_TEST_SOURCE ${NODO_TEST_SOURCES})
    get_filename_component(NODO_TEST_NAME ${NODO_TEST_SOURCE} NAME_WE)
    get_filename_component(NODO_TEST_DIR ${NODO_TEST_SOURCE} DIRECTORY)
    file(RELATIVE_PATH NODO_TEST_REL_DIR "${CMAKE_CURRENT_SOURCE_DIR}/tests" "${NODO_TEST_DIR}")
    string(REPLACE "/" "_" NODO_TEST_PREFIX "${NODO_TEST_REL_DIR}")

    if(NODO_TEST_PREFIX STREQUAL "")
        set(NODO_TEST_TARGET "${NODO_TEST_NAME}")
    else()
        set(NODO_TEST_TARGET "${NODO_TEST_PREFIX}_${NODO_TEST_NAME}")
    endif()

    if(NODO_TESTS_GROUPED)
        if(NODO_TEST_PREFIX STREQUAL "")
            set(NODO_TEST_MODULE root)
        else()
            set(NODO_TEST_MODULE ${NODO_TEST_PREFIX})
        endif()
        list(APPEND NODO_TEST_MODULE_KEYS ${NODO_TEST_MODULE})
        set(NODO_TEST_ENTRY "nodo_test_${NODO_TEST_TARGET}")
        set_property(SOURCE ${NODO_TEST_SOURCE} PROPERTY
            COMPILE_DEFINITIONS "main=${NODO_TEST_ENTRY}")
        list(APPEND NODO_TEST_GROUP_${NODO_TEST_MODULE} ${NODO_TEST_SOURCE})
        list(APPEND NODO_TEST_NAMES_${NODO_TEST_MODULE} ${NODO_TEST_TARGET})
        string(APPEND NODO_TEST_DECL_${NODO_TEST_MODULE}
            "int ${NODO_TEST_ENTRY}();\n")
        string(APPEND NODO_TEST_DISPATCH_${NODO_TEST_MODULE}
            "  if (name == \"${NODO_TEST_TARGET}\") return ${NODO_TEST_ENTRY}();\n")
    else()
        nodo_add_test(${NODO_TEST_TARGET} ${NODO_TEST_SOURCE})
    endif()
endforeach()

if(NODO_TESTS_GROUPED)
    list(REMOVE_DUPLICATES NODO_TEST_MODULE_KEYS)
    file(MAKE_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/generated")
    foreach(NODO_TEST_MODULE ${NODO_TEST_MODULE_KEYS})
        set(NODO_TEST_RUNNER "${CMAKE_CURRENT_BINARY_DIR}/generated/${NODO_TEST_MODULE}_runner.cpp")
        file(WRITE "${NODO_TEST_RUNNER}"
            "#include <string_view>\n${NODO_TEST_DECL_${NODO_TEST_MODULE}}\n"
            "int main(int argc, char **argv) {\n"
            "  if (argc != 2) return 2;\n"
            "  const std::string_view name(argv[1]);\n"
            "${NODO_TEST_DISPATCH_${NODO_TEST_MODULE}}"
            "  return 2;\n}\n")
        set(NODO_TEST_GROUP_TARGET "nodo_tests_${NODO_TEST_MODULE}")
        add_executable(${NODO_TEST_GROUP_TARGET}
            ${NODO_TEST_GROUP_${NODO_TEST_MODULE}} ${NODO_TEST_RUNNER})
        target_link_libraries(${NODO_TEST_GROUP_TARGET} PRIVATE nodo_test_support)
        nodo_copy_mingw_runtime_dlls(${NODO_TEST_GROUP_TARGET})
        foreach(NODO_TEST_NAME ${NODO_TEST_NAMES_${NODO_TEST_MODULE}})
            add_test(NAME ${NODO_TEST_NAME}
                COMMAND ${NODO_TEST_GROUP_TARGET} ${NODO_TEST_NAME})
        endforeach()
    endforeach()
endif()

# Compile the real hash boundary with interposed OpenSSL calls in a dedicated
# executable. It must not share symbols with the normal grouped test runner.
add_executable(nodo_hash_failure_injection
    fault_tests/HashFailureInjectionTests.cpp)
target_link_libraries(nodo_hash_failure_injection PRIVATE nodo_test_support)
nodo_copy_mingw_runtime_dlls(nodo_hash_failure_injection)
add_test(NAME crypto_HashFailureInjectionTests
    COMMAND nodo_hash_failure_injection)

# Compile the real key-encryption service with interposed OpenSSL calls to
# prove that derived keys and decrypted key material are wiped on every
# failure path (roadmap 2.9). It replaces the library's definitions, so it
# also gets its own executable.
add_executable(nodo_secret_wipe_failure_injection
    fault_tests/SecretWipeFailureInjectionTests.cpp)
target_link_libraries(nodo_secret_wipe_failure_injection PRIVATE nodo_test_support)
nodo_copy_mingw_runtime_dlls(nodo_secret_wipe_failure_injection)
add_test(NAME crypto_SecretWipeFailureInjectionTests
    COMMAND nodo_secret_wipe_failure_injection)

if(TEST node_RealTcpThreeNodeEndToEndTests)
    if(WIN32)
        set_tests_properties(node_RealTcpThreeNodeEndToEndTests
            PROPERTIES DISABLED TRUE
        )
    else()
        set_tests_properties(node_RealTcpThreeNodeEndToEndTests
            PROPERTIES
            RUN_SERIAL TRUE
            TIMEOUT 300
        )
    endif()
endif()

# Every multi-node real-TCP end-to-end test built on
# tests/common/RealTcpNodeTestSupport.hpp spawns real OS processes bound to
# ports derived from its own PID. Two such tests running concurrently under
# ctest -j can race on the same port (or otherwise starve each other's
# handshake timing), so they must never run in parallel with each other or
# with anything else, matching node_RealTcpThreeNodeEndToEndTests above.
set(NODO_REAL_TCP_MULTI_NODE_TESTS
    node_DistributedFinalizationTests
    node_TransactionPropagationTests
    node_WrongGenesisRejectionTests
    node_ProposerFailoverTests
    node_EquivocationSlashingE2ETests
    node_GovernanceGossipE2ETests
    node_FourValidatorDevnetTests
)
foreach(NODO_REAL_TCP_TEST ${NODO_REAL_TCP_MULTI_NODE_TESTS})
    if(TEST ${NODO_REAL_TCP_TEST})
        if(WIN32)
            set_tests_properties(${NODO_REAL_TCP_TEST}
                PROPERTIES DISABLED TRUE
            )
        else()
            # 600s, not 300s: some of these tests (e.g. proposer failover,
            # equivocation slashing, governance gossip's filler-block loop)
            # sum multiple sequential waitUntil() budgets that can total
            # close to 500s in the worst case on slow/loaded runners (Clang
            # Debug, ASan+UBSan), and a ctest-level TIMEOUT firing first
            # would mask the test's own, more specific failure message.
            set_tests_properties(${NODO_REAL_TCP_TEST}
                PROPERTIES
                RUN_SERIAL TRUE
                TIMEOUT 600
            )
        endif()
    endif()
endforeach()

if(TEST node_CrossPlatformRealTcpHandshakeTests)
    set_tests_properties(node_CrossPlatformRealTcpHandshakeTests
        PROPERTIES RUN_SERIAL TRUE TIMEOUT 180)
endif()

# Fuzz targets for every decoder that reads untrusted input (roadmap 2.11).
# Each source in fuzz/ defines one target. All compilers build one replay
# executable that runs the seeds and the regression inputs in CTest; Clang
# additionally builds one libFuzzer executable per target.
set(NODO_FUZZ_TARGETS
    transaction:TransactionFuzzer
    block:BlockFuzzer
    vote:VoteFuzzer
    quorum_certificate:QuorumCertificateFuzzer
    network_message:NetworkMessageFuzzer
    encrypted_frame:EncryptedFrameFuzzer
    genesis:GenesisFuzzer
    snapshot:SnapshotFuzzer
    history:HistoryCodecFuzzer
    json_rpc:JsonRpcFuzzer
)
set(NODO_FUZZ_SEEDS "${CMAKE_CURRENT_BINARY_DIR}/fuzz-seeds")

option(NODO_BUILD_FUZZERS "Build libFuzzer targets (Clang only)" OFF)
set(NODO_FUZZ_ENGINE "-fsanitize=fuzzer" CACHE STRING
    "Linker flag or library that provides the fuzzing engine")
if(NODO_BUILD_FUZZERS AND NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    message(FATAL_ERROR "NODO_BUILD_FUZZERS requires Clang")
endif()

# Writes a fresh corpus of valid objects built by the production code, so
# seeds never go stale when a development format version changes.
add_executable(nodo_fuzz_seeds fuzz/SeedGenerator.cpp)
target_link_libraries(nodo_fuzz_seeds PRIVATE nodo_core nlohmann_json::nlohmann_json)
nodo_copy_mingw_runtime_dlls(nodo_fuzz_seeds)
add_test(NAME fuzz_GenerateSeeds
    COMMAND nodo_fuzz_seeds "${CMAKE_CURRENT_SOURCE_DIR}" "${NODO_FUZZ_SEEDS}")
set_tests_properties(fuzz_GenerateSeeds PROPERTIES FIXTURES_SETUP nodo_fuzz_seeds)

# Accept/reject decisions of the v1 codec, compared with the independent
# Python decoder by scripts/verify_v1_vectors.py --probe.
add_executable(nodo_v1_probe fuzz/V1Probe.cpp)
target_link_libraries(nodo_v1_probe PRIVATE nodo_core)
nodo_copy_mingw_runtime_dlls(nodo_v1_probe)

add_executable(nodo_fuzz_replay fuzz/ReplayMain.cpp)
nodo_copy_mingw_runtime_dlls(nodo_fuzz_replay)

if(NODO_BUILD_FUZZERS)
    add_custom_target(nodo_fuzzers DEPENDS nodo_fuzz_seeds)
endif()

foreach(NODO_FUZZ_ENTRY ${NODO_FUZZ_TARGETS})
    string(REPLACE ":" ";" NODO_FUZZ_ENTRY "${NODO_FUZZ_ENTRY}")
    list(GET NODO_FUZZ_ENTRY 0 NODO_FUZZ_NAME)
    list(GET NODO_FUZZ_ENTRY 1 NODO_FUZZ_SOURCE)

    add_library(nodo_fuzz_object_${NODO_FUZZ_NAME} OBJECT fuzz/${NODO_FUZZ_SOURCE}.cpp)
    target_compile_definitions(nodo_fuzz_object_${NODO_FUZZ_NAME}
        PRIVATE "LLVMFuzzerTestOneInput=nodo_fuzz_${NODO_FUZZ_NAME}")
    target_link_libraries(nodo_fuzz_object_${NODO_FUZZ_NAME}
        PRIVATE nodo_core nlohmann_json::nlohmann_json)
    target_link_libraries(nodo_fuzz_replay PRIVATE nodo_fuzz_object_${NODO_FUZZ_NAME})

    add_test(NAME fuzz_Replay_${NODO_FUZZ_NAME}
        COMMAND nodo_fuzz_replay ${NODO_FUZZ_NAME}
            "${NODO_FUZZ_SEEDS}/${NODO_FUZZ_NAME}"
            "${CMAKE_CURRENT_SOURCE_DIR}/fuzz/regressions/${NODO_FUZZ_NAME}")
    # The timeout is part of the check: hostile input must also be refused fast.
    set_tests_properties(fuzz_Replay_${NODO_FUZZ_NAME} PROPERTIES
        FIXTURES_REQUIRED nodo_fuzz_seeds
        TIMEOUT 120)

    if(NODO_BUILD_FUZZERS)
        add_executable(nodo_fuzz_${NODO_FUZZ_NAME} fuzz/${NODO_FUZZ_SOURCE}.cpp)
        target_link_libraries(nodo_fuzz_${NODO_FUZZ_NAME}
            PRIVATE nodo_core nlohmann_json::nlohmann_json ${NODO_FUZZ_ENGINE})
        add_dependencies(nodo_fuzzers nodo_fuzz_${NODO_FUZZ_NAME})
    endif()
endforeach()
target_link_libraries(nodo_fuzz_replay PRIVATE nodo_core)

# Exercise every test outside the source and executable directories. Keep
# fixture paths short for Windows, even for long module and case names.
get_property(nodo_tests DIRECTORY PROPERTY TESTS)
foreach(test_name IN LISTS nodo_tests)
    string(SHA256 work_id "${test_name}")
    string(SUBSTRING "${work_id}" 0 12 work_id)
    set(work_dir "${NODO_TEST_WORK_DIRECTORY}/${work_id}")
    file(MAKE_DIRECTORY "${work_dir}")
    set_tests_properties("${test_name}" PROPERTIES WORKING_DIRECTORY "${work_dir}")
    set_property(TEST "${test_name}" APPEND PROPERTY ENVIRONMENT
        "TMPDIR=${work_dir}" "TMP=${work_dir}" "TEMP=${work_dir}")
endforeach()
