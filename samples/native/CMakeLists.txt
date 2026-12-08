cmake_minimum_required(VERSION 3.22)
project(AppShieldNativeSample LANGUAGES CXX)

option(APP_SHIELD_SAMPLE_THIN_LTO "Test Android thinLTO without CMake 3.22's obsolete gold-linker injection" OFF)
if(APP_SHIELD_SAMPLE_THIN_LTO)
    if(NOT ANDROID)
        message(FATAL_ERROR "Use CMAKE_INTERPROCEDURAL_OPTIMIZATION for host LTO builds")
    endif()
    add_compile_options(-flto=thin)
    add_link_options(-flto=thin -fuse-ld=lld)
endif()

add_subdirectory("${CMAKE_CURRENT_SOURCE_DIR}/../../native" appshield-runtime)

if(NOT ANDROID)
    find_package(JNI REQUIRED)
endif()

foreach(_variant baseline protected)
    add_library(appshield-sample-${_variant} SHARED cpp/native_core.cpp)
    target_compile_features(appshield-sample-${_variant} PRIVATE cxx_std_17)
    target_compile_options(appshield-sample-${_variant} PRIVATE -Wall -Wextra -Wpedantic -Werror)
    if(NOT ANDROID)
        target_include_directories(appshield-sample-${_variant} PRIVATE ${JNI_INCLUDE_DIRS})
    endif()
endforeach()
target_compile_definitions(appshield-sample-protected PRIVATE APP_SAMPLE_PROTECTED=1)
appshield_protect_target(appshield-sample-protected
    STRING_SEED 0xd81a039be74625c1
    EXPORTS
        appshield_sample_fingerprint
        appshield_sample_text
        Java_appshield_sample_NativeCore_fingerprint
        JNI_OnLoad)

if(NOT ANDROID)
    enable_testing()
    find_package(Threads REQUIRED)
    add_executable(appshield-native-tests "../../native/tests/native_tests.cpp")
    target_link_libraries(appshield-native-tests PRIVATE appshield-native Threads::Threads)
    target_compile_options(appshield-native-tests PRIVATE -Wall -Wextra -Wpedantic -Werror)
    add_test(NAME native-string-and-vm COMMAND appshield-native-tests)
endif()
