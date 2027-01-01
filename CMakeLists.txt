# kerlico/socks — builds standalone (top level) or as a submodule of kerlico/kerlico.
cmake_minimum_required(VERSION 3.22)
project(kerlico-socks LANGUAGES C CXX)

if(PROJECT_IS_TOP_LEVEL)
  include(${CMAKE_CURRENT_SOURCE_DIR}/cmake/KerlicoSdk.cmake)
endif()
option(KERLICO_BUILD_TESTS "Build protocol tests" ON)

add_library(kerlico-socks STATIC
  src/socks.cpp
  src/landing.cpp
  src/udp_associate.cpp
  src/module.cpp)
target_include_directories(kerlico-socks PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(kerlico-socks PUBLIC kerlico-module PRIVATE kerlico-crypto)
kerlico_add_protocol(NAME socks TARGET kerlico-socks)

if(PROJECT_IS_TOP_LEVEL)
  # Single-protocol server: same config format as kerlico-server.
  kerlico_add_module_registry()
  kerlico_add_server_executable(kerlico-socks-server)
endif()

if(KERLICO_BUILD_TESTS)
  foreach(t socks_connect socks_auth socks_udp socks_landing)
    kerlico_add_test(${t} SOURCES tests/${t}.cpp LIBS kerlico-socks)
  endforeach()
  kerlico_add_test(socks_shutdown SOURCES tests/socks_shutdown.cpp src/socks.cpp
                   src/udp_associate.cpp LIBS kerlico-module kerlico-crypto)
  target_include_directories(socks_shutdown PRIVATE src)
  target_compile_definitions(socks_shutdown PRIVATE KERLICO_SOCKS_TEST_STARTUP)
endif()
