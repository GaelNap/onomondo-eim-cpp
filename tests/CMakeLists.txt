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

add_executable(test_audit test_audit.cpp)
target_link_libraries(test_audit PRIVATE eim_core)
add_test(NAME test_audit COMMAND test_audit WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})

add_executable(test_tls test_tls.cpp)
target_link_libraries(test_tls PRIVATE eim_core)
add_test(NAME test_tls COMMAND test_tls WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})

# Reference-module cross-check (dev-only python3+asn1tools dependency;
# SKIPs cleanly when unavailable).
add_test(NAME crosscheck_asn1 COMMAND python3 ${CMAKE_SOURCE_DIR}/contrib/asn1_crosscheck.py
         WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
set_tests_properties(crosscheck_asn1 PROPERTIES SKIP_RETURN_CODE 77)
