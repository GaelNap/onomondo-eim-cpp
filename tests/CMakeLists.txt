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

# Reference-module cross-check (dev-only python3+asn1tools dependency;
# SKIPs cleanly when unavailable).
add_test(NAME crosscheck_asn1 COMMAND python3 ${CMAKE_SOURCE_DIR}/contrib/asn1_crosscheck.py
         WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
set_tests_properties(crosscheck_asn1 PROPERTIES SKIP_RETURN_CODE 77)

# Web UI JavaScript unit tests (tests/webui, node:test; the same files as
# "npm test"). They need Node.js only, no npm packages, and SKIP cleanly
# without a suitable node. The files are passed explicitly: Node 20 does
# not expand globs in --test and Node >= 21 does not search directories.
find_program(NODE_EXECUTABLE node)
if(NODE_EXECUTABLE)
    execute_process(COMMAND ${NODE_EXECUTABLE} --version
                    OUTPUT_VARIABLE NODE_VERSION OUTPUT_STRIP_TRAILING_WHITESPACE)
    string(REGEX REPLACE "^v" "" NODE_VERSION "${NODE_VERSION}")
endif()
if(NODE_EXECUTABLE AND NODE_VERSION VERSION_GREATER_EQUAL 20.19)
    file(GLOB WEBUI_JS_TESTS CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/webui/*.test.js)
    add_test(NAME webui_js COMMAND ${NODE_EXECUTABLE} --test ${WEBUI_JS_TESTS}
             WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
else()
    add_test(NAME webui_js COMMAND ${CMAKE_COMMAND} -E echo
             "webui_js: Node.js >= 20.19 not found - SKIP")
    set_tests_properties(webui_js PROPERTIES SKIP_REGULAR_EXPRESSION "SKIP")
endif()
