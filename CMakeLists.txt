cmake_minimum_required(VERSION 3.16)
project(persim CXX)

# Build options
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
if (NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

# Try to locate wolfSSL (headers + lib)
find_path(WOLFSSL_INCLUDE_DIR wolfssl/options.h)
find_library(WOLFSSL_LIBRARY NAMES wolfssl)
if (NOT WOLFSSL_INCLUDE_DIR OR NOT WOLFSSL_LIBRARY)
  message(FATAL_ERROR "wolfSSL not found. Install dev package or set WOLFSSL_INCLUDE_DIR/WOLFSSL_LIBRARY.")
endif()

add_executable(persim
  src/persim.cpp
)

# Includes
target_include_directories(persim PRIVATE
  ${CMAKE_SOURCE_DIR}/third_party
  ${WOLFSSL_INCLUDE_DIR}
)

# Large file support & Linuxy warnings
target_compile_definitions(persim PRIVATE _FILE_OFFSET_BITS=64)
target_compile_options(persim PRIVATE -Wall -Wextra -Wpedantic)

target_link_libraries(persim PRIVATE
  ${WOLFSSL_LIBRARY}
)

# Some older libstdc++ needed stdc++fs for <filesystem>.
# Uncomment if you hit unresolved filesystem symbols.
# target_link_libraries(persim PRIVATE stdc++fs)

message(STATUS "Using wolfSSL include: ${WOLFSSL_INCLUDE_DIR}")
message(STATUS "Using wolfSSL library: ${WOLFSSL_LIBRARY}")
