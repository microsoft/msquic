# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

if("$ENV{VCPKG_ROOT}" STREQUAL "")
    message(STATUS "VCPKG_ROOT is not set; using CMake package discovery")
    return()
endif()

file(TO_CMAKE_PATH "$ENV{VCPKG_ROOT}/scripts/buildsystems/vcpkg.cmake" QUIC_VCPKG_TOOLCHAIN)
if(CMAKE_TOOLCHAIN_FILE)
    get_filename_component(QUIC_EXISTING_TOOLCHAIN "${CMAKE_TOOLCHAIN_FILE}" ABSOLUTE
        BASE_DIR "${CMAKE_CURRENT_SOURCE_DIR}")
    if(NOT QUIC_EXISTING_TOOLCHAIN STREQUAL QUIC_VCPKG_TOOLCHAIN)
        set(VCPKG_CHAINLOAD_TOOLCHAIN_FILE "${QUIC_EXISTING_TOOLCHAIN}"
            CACHE FILEPATH "Cross-compilation toolchain" FORCE)
    endif()
endif()
set(CMAKE_TOOLCHAIN_FILE "${QUIC_VCPKG_TOOLCHAIN}" CACHE FILEPATH "CMake toolchain file" FORCE)

# vcpkg has no stock static-library ARM64EC triplets.
list(APPEND VCPKG_OVERLAY_TRIPLETS "${CMAKE_CURRENT_LIST_DIR}/triplets")
list(REMOVE_DUPLICATES VCPKG_OVERLAY_TRIPLETS)
