cmake_minimum_required(VERSION 3.22)
project(netease_profile_zygisk LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if (NOT EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/zygisk.hpp")
  message(FATAL_ERROR "zygisk.hpp not found")
endif()

add_library(netease_profile_zygisk SHARED src/main.cpp)
target_include_directories(netease_profile_zygisk PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(netease_profile_zygisk log)
