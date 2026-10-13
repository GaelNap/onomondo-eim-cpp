cmake_minimum_required(VERSION 3.16)
project(onomondo_eim CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE RelWithDebInfo)
endif()

add_compile_options(-Wall -Wextra)

find_package(OpenSSL REQUIRED)
find_package(SQLite3 REQUIRED)
find_package(Threads REQUIRED)

add_library(eim_core STATIC
    src/utils.cpp
    src/logger.cpp
    src/tlv.cpp
    src/asn1_interp.cpp
    src/config.cpp
    src/db.cpp
    src/event_bus.cpp
    src/op_server.cpp
    src/crypto_utils.cpp
    src/eim_cfg.cpp
    src/es9p_client.cpp
    src/rest_utils.cpp
    src/esipa_handler.cpp
    src/esipa_server.cpp
    src/rest_server.cpp
)
target_include_directories(eim_core PUBLIC src third_party)
target_compile_definitions(eim_core PUBLIC CPPHTTPLIB_OPENSSL_SUPPORT)
target_link_libraries(eim_core PUBLIC
    OpenSSL::SSL
    OpenSSL::Crypto
    SQLite::SQLite3
    Threads::Threads
)

add_executable(onomondo_eim src/main.cpp)
target_link_libraries(onomondo_eim PRIVATE eim_core)

add_executable(eimopctl tools/eimopctl.cpp)
target_link_libraries(eimopctl PRIVATE eim_core)

# The web UI (webui/ -> webui/dist, served at /ui/, see doc/webui.md) is
# built with Vite, which needs Node.js and npm. Opt-in only
# (cmake --build build --target webui): the eIM itself builds without Node.
find_program(NPM_EXECUTABLE npm)
if(NPM_EXECUTABLE)
    add_custom_target(webui
        COMMAND ${NPM_EXECUTABLE} ci
        COMMAND ${NPM_EXECUTABLE} run build
        WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
        COMMENT "Building the web UI (npm ci && npm run build -> webui/dist)"
        USES_TERMINAL
        VERBATIM)
else()
    add_custom_target(webui
        COMMAND ${CMAKE_COMMAND} -E echo
                "npm not found: install Node.js (^20.19.0 or >= 22.12.0) with npm"
                "to build the web UI, then re-run cmake"
        COMMAND ${CMAKE_COMMAND} -E false
        VERBATIM)
endif()

enable_testing()
add_subdirectory(tests)
