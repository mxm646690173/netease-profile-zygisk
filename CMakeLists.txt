cmake_minimum_required(VERSION 3.22)
project(netease_profile_zygisk LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_library(netease_profile_zygisk SHARED src/main.cpp)
target_include_directories(netease_profile_zygisk PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})

add_library(shadowhook SHARED IMPORTED)
set_target_properties(shadowhook PROPERTIES
    IMPORTED_LOCATION ${CMAKE_CURRENT_SOURCE_DIR}/libs/arm64-v8a/libshadowhook.so
    INTERFACE_INCLUDE_DIRECTORIES ${CMAKE_CURRENT_SOURCE_DIR}/include)

target_compile_definitions(netease_profile_zygisk PRIVATE _GLIBCXX_USE_CXX11_ABI=0)
target_link_libraries(netease_profile_zygisk log shadowhook)
