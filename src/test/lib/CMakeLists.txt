# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

set(SOURCES
    ApiTest.cpp
    BasicTest.cpp
    DatagramTest.cpp
    DataTest.cpp
    DrillDescriptor.cpp
    EventTest.cpp
    HandshakeTest.cpp
    MtuTest.cpp
    OwnershipTest.cpp
    PathTest.cpp
    QuicDrill.cpp
    TestConnection.cpp
    TestListener.cpp
    TestStream.cpp
    TestHelpers.h
    TestUtility.h
)

add_library(testlib STATIC ${SOURCES})

target_include_directories(testlib PRIVATE ${PROJECT_SOURCE_DIR}/src/test)

target_link_libraries(testlib PRIVATE inc warnings)

if(CMAKE_CXX_COMPILER_ID STREQUAL "MSVC" AND NOT QUIC_ENABLE_LOGGING)
    # The stub trace macros in TestHelpers.h forward an empty variadic argument list.
    target_compile_options(testlib PUBLIC /Zc:preprocessor)
endif()

set_property(TARGET testlib PROPERTY FOLDER "${QUIC_FOLDER_PREFIX}tests")
