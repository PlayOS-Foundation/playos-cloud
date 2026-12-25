add_executable(test_account_seal test_seal.c ../src/seal.c
    ${PLAYOS_STORE_DIR}/store.c
    ../vendor/monocypher/monocypher.c)
target_include_directories(test_account_seal PRIVATE ../src ../vendor ../vendor/monocypher
    ${PLAYOS_STORE_INCLUDE_DIR})
target_compile_options(test_account_seal PRIVATE -Wall -Wextra -Wno-format-truncation)
add_test(NAME account_seal COMMAND test_account_seal)

add_executable(test_account_config test_config.c ../src/config.c)
target_include_directories(test_account_config PRIVATE ../src)
target_compile_options(test_account_config PRIVATE -Wall -Wextra -Wno-format-truncation)
add_test(NAME account_config COMMAND test_account_config)

add_executable(test_account_jwt test_jwt.c ../src/jwt.c ../src/json_util.c ../src/http.c
    ../vendor/monocypher/monocypher.c ../vendor/monocypher/monocypher-ed25519.c)
target_include_directories(test_account_jwt PRIVATE ../src ../vendor ../vendor/monocypher)
target_compile_options(test_account_jwt PRIVATE -Wall -Wextra -Wno-format-truncation)
find_package(CURL REQUIRED)
target_link_libraries(test_account_jwt PRIVATE CURL::libcurl)
add_test(NAME account_jwt COMMAND test_account_jwt)
