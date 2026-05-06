cmake_minimum_required(VERSION 3.15)
project(rpi-verity-verifier
    VERSION 0.1.0
    DESCRIPTION "Boot-time verifier for signed dm-verity root hashes on Raspberry Pi"
    LANGUAGES C CXX)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

include(GNUInstallDirs)

option(RPI_VERITY_PERMISSIVE
    "Build the permissive (dev) variant that logs failures instead of rebooting. NEVER ship in prod." OFF)
option(BUILD_TESTING "Build unit tests" ON)

if(RPI_VERITY_PERMISSIVE)
    add_compile_definitions(RPI_VERITY_PERMISSIVE=1)
    message(WARNING
        "Building permissive variant: output binary will be installed as "
        "'rpi-verity-verify-permissive' and soft-fails every signature, "
        "secure-boot and locked-key check. NEVER include in a production image.")
endif()

find_package(OpenSSL REQUIRED COMPONENTS Crypto)
find_package(PkgConfig REQUIRED)
pkg_check_modules(CRYPTSETUP REQUIRED libcryptsetup)

add_library(rpi_verity_identity STATIC src/identity.c)
target_include_directories(rpi_verity_identity PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/src>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)
target_link_libraries(rpi_verity_identity PUBLIC OpenSSL::Crypto)
set_target_properties(rpi_verity_identity PROPERTIES POSITION_INDEPENDENT_CODE ON)

add_executable(rpi-verity-verify
    src/rpi-verity-verify.c
    src/reboot_or_die.c)
target_include_directories(rpi-verity-verify PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(rpi-verity-verify PRIVATE
    rpi_verity_identity
    OpenSSL::Crypto
    rpifwcrypto)
if(RPI_VERITY_PERMISSIVE)
    set_target_properties(rpi-verity-verify PROPERTIES
        OUTPUT_NAME rpi-verity-verify-permissive)
endif()

add_executable(rpi-verity-image-check src/image_check.c)
target_include_directories(rpi-verity-image-check PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(rpi-verity-image-check PRIVATE
    rpi_verity_identity
    OpenSSL::Crypto)

install(TARGETS rpi-verity-verify
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(TARGETS rpi-verity-image-check
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(TARGETS rpi_verity_identity
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR})
install(FILES src/rpi_verity_blob.h src/rpi_verity_identity.h
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})

# ---------------------------------------------------------------------------
# librpi-verity-sign — shared library exposing a stable C API for both
# rpi-fastbootd (at provisioning) and OTA clients (at field-update time).
# Internal implementation is C++; the public ABI is C-only.

add_library(rpi_verity_sign SHARED
    sign/sign_internal.cpp
    sign/rpi_verity_sign.cpp)
set_target_properties(rpi_verity_sign PROPERTIES
    VERSION   ${PROJECT_VERSION}
    SOVERSION 0
    OUTPUT_NAME rpi-verity-sign
    POSITION_INDEPENDENT_CODE ON)
target_include_directories(rpi_verity_sign
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/sign>
        $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
        ${CRYPTSETUP_INCLUDE_DIRS})
target_link_libraries(rpi_verity_sign
    PUBLIC
        OpenSSL::Crypto
    PRIVATE
        rpi_verity_identity
        ${CRYPTSETUP_LIBRARIES}
        rpifwcrypto)

install(TARGETS rpi_verity_sign
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR})
install(FILES sign/rpi_verity_sign.h
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})

# pkg-config metadata so downstream builds can `pkg-config --libs
# --cflags rpi-verity-sign` regardless of multiarch layout.
configure_file(
    ${CMAKE_CURRENT_SOURCE_DIR}/sign/rpi-verity-sign.pc.in
    ${CMAKE_CURRENT_BINARY_DIR}/rpi-verity-sign.pc @ONLY)
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/rpi-verity-sign.pc
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/pkgconfig)

install(FILES initramfs-tools/hooks/rpi-verity
    DESTINATION /usr/share/initramfs-tools/hooks
    PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE
                GROUP_READ GROUP_EXECUTE
                WORLD_READ WORLD_EXECUTE)
install(FILES initramfs-tools/scripts/local-premount/95-rpi-verity
    DESTINATION /usr/share/initramfs-tools/scripts/local-premount
    PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE
                GROUP_READ GROUP_EXECUTE
                WORLD_READ WORLD_EXECUTE)

if(BUILD_TESTING)
    enable_testing()
    add_subdirectory(tests)
endif()
