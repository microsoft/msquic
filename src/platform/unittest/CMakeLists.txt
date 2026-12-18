# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

set(SOURCES
    main.cpp
    AllocTest.cpp
    CryptTest.cpp
    DataPathTest.cpp
    PlatformTest.cpp
    # StorageTest.cpp
    ToeplitzTest.cpp
    TlsTest.cpp
)

if(QUIC_TLS_LIB STREQUAL "openssl")
    list(APPEND SOURCES TlsOpenSslTest.cpp)
endif()

add_executable(msquicplatformtest ${SOURCES})

target_include_directories(msquicplatformtest PRIVATE ${PROJECT_SOURCE_DIR}/src/core)

set_property(TARGET msquicplatformtest PROPERTY FOLDER "${QUIC_FOLDER_PREFIX}tests")
set_property(TARGET msquicplatformtest APPEND PROPERTY BUILD_RPATH "$ORIGIN")

target_link_libraries(msquicplatformtest msquic)

if (BUILD_SHARED_LIBS)
    target_link_libraries(msquicplatformtest msquic_platform)
endif()

target_link_libraries(msquicplatformtest inc gtest warnings logging base_link)

if(QUIC_TLS_LIB STREQUAL "openssl" OR QUIC_TLS_LIB STREQUAL "quictls")
    # Inspect serialized sessions through the public API even when MsQuic's symbols are prefixed.
    target_link_libraries(msquicplatformtest OpenSSLQuic)
    target_compile_definitions(msquicplatformtest PRIVATE QUIC_TEST_OPENSSL_SESSION)
endif()

if (WIN32)
    target_link_libraries(msquicplatformtest oldnames)
endif()

add_test(NAME msquicplatformtest
         COMMAND msquicplatformtest
         WORKING_DIRECTORY ${QUIC_OUTPUT_DIR})
