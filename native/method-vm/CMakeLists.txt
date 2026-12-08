cmake_minimum_required(VERSION 3.22)
project(AppShieldMethodVm LANGUAGES CXX)
add_library(appshield_vm SHARED ../src/method_vm.cpp ../src/method_vm_jni.cpp)
target_include_directories(appshield_vm PRIVATE ../include)
target_compile_features(appshield_vm PRIVATE cxx_std_17)
target_compile_options(appshield_vm PRIVATE -Wall -Wextra -Wpedantic -Werror -fvisibility=hidden -fvisibility-inlines-hidden)
if(ANDROID)
    # LLD 14 rounds RELRO up to common-page-size without extending the last LOAD.
    # Back its trailing pages so mprotect also succeeds on 4KB devices (NDK25/API19).
    target_link_options(appshield_vm PRIVATE "-Wl,-z,max-page-size=16384" "-Wl,-z,common-page-size=16384" "-Wl,--exclude-libs,ALL"
        "-Wl,-T,${CMAKE_CURRENT_SOURCE_DIR}/relro-padding.ld")
    set_property(TARGET appshield_vm APPEND PROPERTY LINK_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/relro-padding.ld")
else()
    find_package(JNI REQUIRED)
    target_include_directories(appshield_vm PRIVATE ${JNI_INCLUDE_DIRS})
endif()
