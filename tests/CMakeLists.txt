# Host-side unit tests. No hardware dependency; mocks rpifwcrypto.

add_executable(test_blob_parser test_blob_parser.c)
target_include_directories(test_blob_parser PRIVATE
    ${CMAKE_SOURCE_DIR}/src)
target_link_libraries(test_blob_parser PRIVATE
    rpi_verity_identity
    OpenSSL::Crypto)

add_test(NAME blob_parser COMMAND test_blob_parser)

add_executable(test_identity test_identity.c)
target_include_directories(test_identity PRIVATE
    ${CMAKE_SOURCE_DIR}/src)
target_link_libraries(test_identity PRIVATE
    rpi_verity_identity
    OpenSSL::Crypto)
add_test(NAME identity COMMAND test_identity)

add_executable(test_sig_verify test_sig_verify.c)
target_include_directories(test_sig_verify PRIVATE
    ${CMAKE_SOURCE_DIR}/src)
target_link_libraries(test_sig_verify PRIVATE
    rpi_verity_identity
    OpenSSL::Crypto)
add_test(NAME sig_verify COMMAND test_sig_verify)
