cmake_minimum_required(VERSION 3.22)
project(AppShieldNative VERSION 0.1.0 LANGUAGES CXX)

add_library(appshield-native STATIC src/string.cpp src/vm.cpp)
target_include_directories(appshield-native PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include")
target_compile_features(appshield-native PUBLIC cxx_std_17)
set_target_properties(appshield-native PROPERTIES
    POSITION_INDEPENDENT_CODE YES
    CXX_VISIBILITY_PRESET hidden
    VISIBILITY_INLINES_HIDDEN YES)
target_compile_options(appshield-native PRIVATE -g -Wall -Wextra -Wpedantic -Werror)

include("${CMAKE_CURRENT_SOURCE_DIR}/cmake/AppShield.cmake")
