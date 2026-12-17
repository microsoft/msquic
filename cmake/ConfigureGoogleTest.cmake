# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

# Import and configure GoogleTest.
find_package(GTest CONFIG REQUIRED)

if(MSVC AND CMAKE_MSVC_RUNTIME_LIBRARY STREQUAL "MultiThreadedDLL")
    # MsQuic's dynamic-CRT Debug builds use /MD, so link GoogleTest's /MD Release library.
    set_property(TARGET GTest::gtest PROPERTY MAP_IMPORTED_CONFIG_DEBUG Release)
endif()

if(MSVC AND QUIC_ENABLE_ASAN)
    # Disable vector, string, and optional ASAN annotations in MsQuic test code to match
    # the uninstrumented GoogleTest package. This does not change how GoogleTest is built.
    add_compile_definitions(
        _DISABLE_VECTOR_ANNOTATION _DISABLE_STRING_ANNOTATION _DISABLE_OPTIONAL_ANNOTATION)
endif()
