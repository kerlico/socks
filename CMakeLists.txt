add_library(kerlico-inbound STATIC
  socks.cpp
  udp_associate.cpp
)
target_link_libraries(kerlico-inbound PUBLIC kerlico-core kerlico-outbound)

foreach(test socks_connect socks_auth socks_udp socks_landing)
  add_executable(inbound_${test} tests/${test}.cpp)
  target_link_libraries(inbound_${test} PRIVATE kerlico-inbound)
  add_test(NAME inbound_${test} COMMAND inbound_${test})
endforeach()
