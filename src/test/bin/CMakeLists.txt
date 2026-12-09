# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

set(SOURCES
    quic_gtest.cpp
    quic_gtest.h
)

if (WIN32)
    list(APPEND SOURCES XdpMapModeHelpers.cpp XdpMapModeHelpers.h)
endif()

add_executable(msquictest ${SOURCES})

target_include_directories(msquictest PRIVATE ${PROJECT_SOURCE_DIR}/src/test)

if (WIN32)
    target_include_directories(msquictest PRIVATE ${PROJECT_SOURCE_DIR}/submodules/xdp-for-windows/published/external)
endif()

set_property(TARGET msquictest PROPERTY FOLDER "${QUIC_FOLDER_PREFIX}tests")
set_property(TARGET msquictest APPEND PROPERTY BUILD_RPATH "$ORIGIN")

target_link_libraries(msquictest msquic testlib)

if (BUILD_SHARED_LIBS)
    target_link_libraries(msquictest msquic_platform)
endif()

target_link_libraries(msquictest inc GTest::gtest logging base_link)

if (WIN32)
    target_link_libraries(msquictest oldnames iphlpapi)
endif()

# At least /W3 must be used on all windows builds to pass compliance
if(MSVC)
    target_compile_options(msquictest PRIVATE /W3 /bigobj)
endif()

add_test(NAME msquictest
         COMMAND msquictest
         WORKING_DIRECTORY ${QUIC_OUTPUT_DIR})
