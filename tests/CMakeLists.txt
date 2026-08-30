add_executable(test_tlv test_tlv.cpp)
target_link_libraries(test_tlv PRIVATE eim_core)
add_test(NAME test_tlv COMMAND test_tlv WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})

add_executable(test_utils test_utils.cpp)
target_link_libraries(test_utils PRIVATE eim_core)
add_test(NAME test_utils COMMAND test_utils WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})

add_executable(test_rest_utils test_rest_utils.cpp)
target_link_libraries(test_rest_utils PRIVATE eim_core)
add_test(NAME test_rest_utils COMMAND test_rest_utils WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})

add_executable(test_asn1_interp test_asn1_interp.cpp)
target_link_libraries(test_asn1_interp PRIVATE eim_core)
add_test(NAME test_asn1_interp COMMAND test_asn1_interp WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})

add_executable(test_crypto test_crypto.cpp)
target_link_libraries(test_crypto PRIVATE eim_core)
add_test(NAME test_crypto COMMAND test_crypto WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})

add_executable(test_eim test_eim.cpp)
target_link_libraries(test_eim PRIVATE eim_core)
add_test(NAME test_eim COMMAND test_eim WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})

add_executable(test_tls test_tls.cpp)
target_link_libraries(test_tls PRIVATE eim_core)
add_test(NAME test_tls COMMAND test_tls WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
