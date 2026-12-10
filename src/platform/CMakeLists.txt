# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

if (QUIC_CODE_CHECK)
    # enable static analyzers for this directory
    set(CMAKE_C_CLANG_TIDY ${CMAKE_C_CLANG_TIDY_AVAILABLE})
    set(CMAKE_CXX_CLANG_TIDY ${CMAKE_C_CLANG_TIDY_AVAILABLE})
    set(CMAKE_C_CPPCHECK ${CMAKE_C_CPPCHECK_AVAILABLE})
    set(CMAKE_CXX_CPPCHECK ${CMAKE_C_CPPCHECK_AVAILABLE})
endif()

set(SOURCES crypt.c hashtable.c pcp.c platform_worker.c toeplitz.c)

if("${CX_PLATFORM}" STREQUAL "windows")
    set(SOURCES ${SOURCES} platform_winuser.c storage_winuser.c datapath_win.c datapath_winuser.c datapath_winrdma.c datapath_rdma_ringbuffer.c datapath_xplat.c)
    if(QUIC_UWP_BUILD OR
       QUIC_GAMECORE_BUILD OR
       ${SYSTEM_PROCESSOR} STREQUAL "arm" OR
       ${SYSTEM_PROCESSOR} STREQUAL "arm64" OR
       ${SYSTEM_PROCESSOR} STREQUAL "arm64ec")
        set(SOURCES ${SOURCES} datapath_raw_dummy.c)
    else()
        set(SOURCES ${SOURCES} datapath_raw.c datapath_raw_win.c datapath_raw_socket.c datapath_raw_socket_win.c datapath_raw_xdp_win.c)
    endif()
else()
    set(SOURCES ${SOURCES} platform_posix.c storage_posix.c cgroup.c datapath_unix.c)
    if(CX_PLATFORM STREQUAL "linux" AND NOT CMAKE_SYSTEM_NAME STREQUAL "FreeBSD")
        set(SOURCES ${SOURCES} datapath_linux.c)
        if (QUIC_LINUX_IOURING_ENABLED)
            set(SOURCES ${SOURCES} datapath_iouring.c)
        else()
            set(SOURCES ${SOURCES} datapath_epoll.c)
        endif()
        set(SOURCES ${SOURCES} datapath_xplat.c datapath_raw_dummy.c)
    else()
        set(SOURCES ${SOURCES} datapath_kqueue.c)
    endif()

    # Compile for Android failed by __atomic_add_fetch(), only emulator and some old ChromeBooks are X86, so the performance penalty may be acceptable, do not patch all the atomic usage for now
    # > error: misaligned atomic operation may incur significant performance penalty; the expected alignment (8 bytes) exceeds the actual alignment (4 bytes)
    if (ANDROID AND ANDROID_ABI STREQUAL "x86")
        add_compile_options(-Wno-atomic-alignment)
    endif()
endif()

if (QUIC_TLS_LIB STREQUAL "schannel")
    message(STATUS "Configuring for Schannel")
    set(SOURCES ${SOURCES} cert_capi.c crypt_bcrypt.c selfsign_capi.c tls_schannel.c)
elseif(QUIC_TLS_LIB STREQUAL "quictls" OR QUIC_TLS_LIB STREQUAL "openssl")
    if (QUIC_TLS_LIB STREQUAL "quictls")
        message(STATUS "Configuring for QuicTLS")
        set(SOURCES ${SOURCES} tls_quictls.c crypt_openssl.c)
    else()
        message(STATUS "Configuring for OpenSSL")
        set(SOURCES ${SOURCES} tls_openssl.c tls_openssl_record.c crypt_openssl.c)
    endif()
    if ("${CX_PLATFORM}" STREQUAL "windows")
        set(SOURCES ${SOURCES} certificates_capi.c cert_capi.c  selfsign_capi.c)
    elseif(CX_PLATFORM STREQUAL "linux")
        set(SOURCES ${SOURCES} certificates_posix.c selfsign_openssl.c)
    else()
        set(SOURCES ${SOURCES} certificates_darwin.c selfsign_openssl.c)
    endif()
else()
    message(FATAL_ERROR "TLS Provider not configured")
endif()

add_library(msquic_platform STATIC ${SOURCES})
add_library(msquic::platform ALIAS msquic_platform)
set_target_properties(msquic_platform PROPERTIES EXPORT_NAME platform)

# RDMA references
if ("${CX_PLATFORM}" STREQUAL "windows")
    target_link_options(msquic_platform PRIVATE "$<$<CONFIG:Release>:/LTCG>")
    target_include_directories(msquic_platform PRIVATE ${PROJECT_SOURCE_DIR}/Rdma/NetworkDirect/include)
    target_include_directories(msquic_platform PRIVATE ${PROJECT_SOURCE_DIR}/Rdma/Mana)
    target_link_libraries(msquic_platform PUBLIC ${PROJECT_SOURCE_DIR}/Rdma/NetworkDirect/lib/x64/ndutil.lib)
endif()


if("${CX_PLATFORM}" STREQUAL "windows")
    target_link_libraries(
        msquic_platform
        PUBLIC
        wbemuuid)
    target_link_libraries(msquic_platform PUBLIC winmm)
endif()

target_link_libraries(msquic_platform PUBLIC inc)
target_link_libraries(msquic_platform PRIVATE warnings main_binary_link_args)

set_property(TARGET msquic_platform PROPERTY FOLDER "${QUIC_FOLDER_PREFIX}libraries")

if ("${CX_PLATFORM}" STREQUAL "windows")
    target_include_directories(
        msquic_platform
        PRIVATE
        ${EXTRA_PLATFORM_INCLUDE_DIRECTORIES}
        ${PROJECT_SOURCE_DIR}/submodules/xdp-for-windows/published/external)
else()
    target_include_directories(msquic_platform PRIVATE ${EXTRA_PLATFORM_INCLUDE_DIRECTORIES})
endif()

if (MSVC AND (QUIC_TLS_LIB STREQUAL "quictls" OR QUIC_TLS_LIB STREQUAL "schannel") AND NOT QUIC_SANITIZER_ACTIVE)
    target_compile_options(msquic_platform PRIVATE /analyze)
endif()

if(QUIC_TLS_LIB STREQUAL "quictls" OR QUIC_TLS_LIB STREQUAL "openssl")
    target_link_libraries(msquic_platform PUBLIC OpenSSL)
    if (CX_PLATFORM STREQUAL "darwin")
        target_link_libraries(msquic_platform PUBLIC "-framework CoreFoundation" "-framework Security")
    endif()

    # If QUIC_OPENSSL_SYMBOL_PREFIX is set, rewrite OpenSSL references inside
    # libmsquic_platform.a so they match the prefixed bundled archives. See
    # cmake/PrefixOpenSSLArchives.cmake and cmake/openssl-prefix-rename.sh.
    if(NOT "${QUIC_OPENSSL_SYMBOL_PREFIX}" STREQUAL "")
        set(_prefix_env_args)
        if(CMAKE_NM)
            list(APPEND _prefix_env_args "NM=${CMAKE_NM}")
        endif()
        if(CMAKE_OBJCOPY)
            list(APPEND _prefix_env_args "OBJCOPY=${CMAKE_OBJCOPY}")
        endif()
        get_target_property(_prefix_script  OpenSSLQuicPrefixed PREFIX_RENAME_SCRIPT)
        get_target_property(_prefix_syms    OpenSSLQuicPrefixed PREFIX_RENAME_SYMS_FILE)
        add_custom_command(
            TARGET msquic_platform
            POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E env ${_prefix_env_args}
                "${_prefix_script}" apply
                "${_prefix_syms}"
                "$<TARGET_FILE:msquic_platform>"
                "$<TARGET_FILE:msquic_platform>"
            COMMENT
                "Prefix-renaming OpenSSL references in $<TARGET_FILE_NAME:msquic_platform> (prefix=${QUIC_OPENSSL_SYMBOL_PREFIX})"
            VERBATIM
        )
        add_dependencies(msquic_platform OpenSSLQuicPrefixed_Build)
    endif()
elseif(QUIC_TLS_LIB STREQUAL "schannel")
    target_link_libraries(msquic_platform PUBLIC secur32)
    if (NOT QUIC_GAMECORE_BUILD)
        target_link_libraries(msquic_platform PUBLIC onecore)
    endif()
endif()
