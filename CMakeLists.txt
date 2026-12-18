add_library(kerlico-inbound STATIC
  socks.cpp
)
target_link_libraries(kerlico-inbound PUBLIC kerlico-core kerlico-outbound)

foreach(test socks_connect socks_auth)
  add_executable(inbound_${test} tests/${test}.cpp)
  target_link_libraries(inbound_${test} PRIVATE kerlico-inbound)
  add_test(NAME inbound_${test} COMMAND inbound_${test})
endforeach()
