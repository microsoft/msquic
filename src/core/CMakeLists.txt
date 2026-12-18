# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

if (QUIC_CODE_CHECK)
    # enable static analyzers for this directory
    set(CMAKE_C_CLANG_TIDY ${CMAKE_C_CLANG_TIDY_AVAILABLE})
    set(CMAKE_CXX_CLANG_TIDY ${CMAKE_C_CLANG_TIDY_AVAILABLE})
    set(CMAKE_C_CPPCHECK ${CMAKE_C_CPPCHECK_AVAILABLE})
    set(CMAKE_CXX_CPPCHECK ${CMAKE_C_CPPCHECK_AVAILABLE})
endif()

set(SOURCES
    ack_tracker.c
    api.c
    binding.c
    configuration.c
    congestion_control.c
    connection.c
    connection_pool.c
    crypto.c
    crypto_tls.c
    cubic.c
    bbr.c
    bbr_common.c
    bbr_v3.c
    datagram.c
    frame.c
    partition.c
    library.c
    listener.c
    lookup.c
    loss_detection.c
    mtu_discovery.c
    operation.c
    packet.c
    packet_builder.c
    packet_space.c
    path.c
    range_array.c
    range.c
    range_tiered.c
    recv_buffer.c
    registration.c
    send.c
    send_buffer.c
    sent_packet_metadata.c
    settings.c
    stream.c
    stream_recv.c
    stream_send.c
    stream_set.c
    timer_wheel.c
    worker.c
    version_neg.c
    operation.h
    stream.h
    connection.h
    sliding_window_extremum.c
)

add_library(core STATIC ${SOURCES})

if(NOT QUIC_BUILD_SHARED)
    target_compile_definitions(core PUBLIC QUIC_BUILD_STATIC)
endif()

target_link_libraries(core PUBLIC inc)

target_link_libraries(core PRIVATE warnings main_binary_link_args)

set_property(TARGET core PROPERTY FOLDER "${QUIC_FOLDER_PREFIX}libraries")

if (MSVC AND NOT QUIC_SANITIZER_ACTIVE)
    target_compile_options(core PRIVATE /analyze)
endif()

# Special scoped down static lib for fuzzing dependencies.
add_library(core_fuzz STATIC frame.c range_array.c range.c range_tiered.c crypto_tls.c)
target_link_libraries(core_fuzz PUBLIC inc)
target_link_libraries(core_fuzz PRIVATE warnings main_binary_link_args)
