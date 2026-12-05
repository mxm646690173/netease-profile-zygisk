cmake_minimum_required(VERSION 3.22)
project(netease_profile_zygisk LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

set(ZYGISK_HPP "${CMAKE_CURRENT_BINARY_DIR}/zygisk.hpp")
if (NOT EXISTS "${ZYGISK_HPP}")
  file(DOWNLOAD
    "https://raw.githubusercontent.com/topjohnwu/Magisk/master/native/src/include/zygisk.hpp"
    "${ZYGISK_HPP}"
    SHOW_PROGRESS)
endif()

include(FetchContent)
FetchContent_Declare(
  dobby
  GIT_REPOSITORY https://github.com/bmax121/Dobby.git
  GIT_TAG master
  GIT_SHALLOW TRUE
)
FetchContent_MakeAvailable(dobby)

add_library(netease_profile_zygisk SHARED src/main.cpp)

target_include_directories(netease_profile_zygisk PRIVATE
  "${CMAKE_CURRENT_BINARY_DIR}"
  "${dobby_SOURCE_DIR}/include"
)

target_link_libraries(netease_profile_zygisk dobby)
