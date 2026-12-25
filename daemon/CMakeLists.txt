cmake_minimum_required(VERSION 3.16)
project(playos-account C)

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

set(PLAYOS_IPC_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../playos-init/ipc"
    CACHE PATH "Path to the canonical playos-init IPC sources")
set(PLAYOS_STORE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../playos-runtime/src"
    CACHE PATH "Path to the playos-runtime shared store source")
set(PLAYOS_STORE_INCLUDE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../playos-runtime/include"
    CACHE PATH "Path to the playos-runtime include directory")

find_package(CURL REQUIRED)
find_package(Threads REQUIRED)

add_executable(playos-account
    src/main.c
    src/config.c
    src/seal.c
    src/json_util.c
    src/http.c
    src/jwt.c
    ${PLAYOS_STORE_DIR}/store.c
    vendor/monocypher/monocypher.c
    vendor/monocypher/monocypher-ed25519.c
    ${PLAYOS_IPC_DIR}/ipc_framing.c
)
target_include_directories(playos-account PRIVATE
    src vendor vendor/monocypher ${PLAYOS_IPC_DIR} ${PLAYOS_STORE_INCLUDE_DIR})
target_compile_options(playos-account PRIVATE -Wall -Wextra -Wno-format-truncation)
target_link_libraries(playos-account PRIVATE CURL::libcurl Threads::Threads)
install(TARGETS playos-account RUNTIME DESTINATION sbin)

option(PLAYOS_ACCOUNT_BUILD_TESTS "Build playos-account host tests" ON)
if(PLAYOS_ACCOUNT_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()
