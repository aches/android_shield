include_guard(GLOBAL)

# Applies only to an explicitly selected, owned SHARED target. Exact export
# names preserve JNI/name-bound ABI; third-party targets are never rewritten.
function(appshield_protect_target target)
    cmake_parse_arguments(SHIELD "" "STRING_SEED;SYMBOL_DIRECTORY" "EXPORTS" ${ARGN})
    if(SHIELD_UNPARSED_ARGUMENTS OR SHIELD_KEYWORDS_MISSING_VALUES)
        message(FATAL_ERROR "Unknown or incomplete appshield_protect_target arguments: ${ARGN}")
    endif()
    if(NOT TARGET "${target}")
        message(FATAL_ERROR "AppShield target does not exist: ${target}")
    endif()
    get_target_property(_type "${target}" TYPE)
    get_target_property(_imported "${target}" IMPORTED)
    get_target_property(_already "${target}" APP_SHIELD_PROTECTED)
    if(NOT _type STREQUAL "SHARED_LIBRARY" OR _imported OR _already)
        message(FATAL_ERROR "AppShield requires an owned, not-yet-protected SHARED target: ${target}")
    endif()
    if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU")
        message(FATAL_ERROR "AppShield Native supports Clang/GCC only")
    endif()
    string(LENGTH "${SHIELD_STRING_SEED}" _seed_length)
    if(NOT SHIELD_STRING_SEED MATCHES "^0x[0-9a-fA-F]+$" OR _seed_length GREATER 18)
        message(FATAL_ERROR "STRING_SEED must be a persisted 64-bit hexadecimal integer (0x...)")
    endif()
    if(NOT SHIELD_EXPORTS)
        message(FATAL_ERROR "EXPORTS must list every intended C/JNI export explicitly")
    endif()
    set(_exports_file "${CMAKE_CURRENT_BINARY_DIR}/${target}.appshield.exports")
    set(_exports_text "")
    set(_elf_script "{\n  global:\n")
    set(_apple_script "")
    set(_seen "")
    foreach(_symbol IN LISTS SHIELD_EXPORTS)
        if(NOT _symbol MATCHES "^[A-Za-z_][A-Za-z0-9_]*$" OR _symbol IN_LIST _seen)
            message(FATAL_ERROR "EXPORTS must contain unique, exact C identifiers: ${_symbol}")
        endif()
        list(APPEND _seen "${_symbol}")
        string(APPEND _exports_text "${_symbol}\n")
        string(APPEND _elf_script "    ${_symbol};\n")
        string(APPEND _apple_script "_${_symbol}\n")
    endforeach()
    string(APPEND _elf_script "  local: *;\n};\n")
    file(WRITE "${_exports_file}" "${_exports_text}")
    if(NOT SHIELD_SYMBOL_DIRECTORY)
        set(SHIELD_SYMBOL_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/appshield-symbols")
    endif()
    get_filename_component(SHIELD_SYMBOL_DIRECTORY "${SHIELD_SYMBOL_DIRECTORY}" ABSOLUTE BASE_DIR "${CMAKE_CURRENT_BINARY_DIR}")
    find_package(Python3 3.9 REQUIRED COMPONENTS Interpreter)
    set_target_properties("${target}" PROPERTIES
        CXX_VISIBILITY_PRESET hidden VISIBILITY_INLINES_HIDDEN YES APP_SHIELD_PROTECTED YES)
    target_compile_features("${target}" PRIVATE cxx_std_17)
    target_compile_options("${target}" PRIVATE -g -fvisibility=hidden)
    target_compile_definitions("${target}" PRIVATE "APP_SHIELD_BUILD_SEED=${SHIELD_STRING_SEED}ULL")
    target_link_libraries("${target}" PRIVATE appshield-native)
    set(_finalize "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/../tools/native_artifact.py")
    # These are target-platform conditions. A Windows/macOS host cross-compiling
    # with the Android NDK enters the ELF branch; host WIN32 is not a restriction.
    if(APPLE)
        set(_link_script "${CMAKE_CURRENT_BINARY_DIR}/${target}.appshield.export-list")
        file(WRITE "${_link_script}" "${_apple_script}")
        target_link_options("${target}" PRIVATE "LINKER:-exported_symbols_list,${_link_script}")
        find_program(_dsymutil NAMES dsymutil REQUIRED)
        find_program(_nm NAMES nm REQUIRED)
        add_custom_command(TARGET "${target}" POST_BUILD
            COMMAND "${Python3_EXECUTABLE}" "${_finalize}" finalize
                --format macho --abi "${CMAKE_SYSTEM_PROCESSOR}"
                --binary "$<TARGET_FILE:${target}>" --exports "${_exports_file}"
                --symbols-dir "${SHIELD_SYMBOL_DIRECTORY}/$<CONFIG>"
                --dsymutil "${_dsymutil}" --strip "${CMAKE_STRIP}" --nm "${_nm}"
            VERBATIM)
    elseif(ANDROID OR CMAKE_SYSTEM_NAME STREQUAL "Linux")
        set(_link_script "${CMAKE_CURRENT_BINARY_DIR}/${target}.appshield.version-script")
        file(WRITE "${_link_script}" "${_elf_script}")
        target_link_options("${target}" PRIVATE
            "LINKER:--version-script=${_link_script}"
            "LINKER:--exclude-libs,ALL" "LINKER:--build-id=sha1"
            "LINKER:-z,max-page-size=16384")
        if(ANDROID)
            set(_abi "${ANDROID_ABI}")
        else()
            set(_abi "host-${CMAKE_SYSTEM_PROCESSOR}")
        endif()
        if(NOT CMAKE_OBJCOPY OR NOT CMAKE_STRIP)
            message(FATAL_ERROR "Selected toolchain must provide CMAKE_OBJCOPY and CMAKE_STRIP")
        endif()
        add_custom_command(TARGET "${target}" POST_BUILD
            COMMAND "${Python3_EXECUTABLE}" "${_finalize}" finalize
                --format elf --abi "${_abi}" --minimum-alignment 16384
                --binary "$<TARGET_FILE:${target}>" --exports "${_exports_file}"
                --symbols-dir "${SHIELD_SYMBOL_DIRECTORY}/$<CONFIG>"
                --objcopy "${CMAKE_OBJCOPY}" --strip "${CMAKE_STRIP}"
            VERBATIM)
    else()
        message(FATAL_ERROR "AppShield Native symbol tooling currently supports Android/Linux/macOS")
    endif()
    set_property(TARGET "${target}" APPEND PROPERTY LINK_DEPENDS "${_link_script}" "${_exports_file}" "${_finalize}")
endfunction()
