# GCC and Clang can search these before an imported target's -isystem
# directory. Do not let an ambient header replace a verified one, including
# when the environment changes between configuration and compilation.
foreach(name CPATH C_INCLUDE_PATH CPLUS_INCLUDE_PATH)
    if(DEFINED ENV{${name}} AND NOT "$ENV{${name}}" STREQUAL "")
        message(FATAL_ERROR "Unsupported dependency override ${name}. Clear the include search environment.")
    endif()
endforeach()
