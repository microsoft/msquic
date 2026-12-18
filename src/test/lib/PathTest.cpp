/*++

    Copyright (c) Microsoft Corporation.
    Licensed under the MIT License.

Abstract:

    MsQuic Path Unittest

--*/

#include "precomp.h"
#ifdef QUIC_CLOG
#include "PathTest.cpp.clog.h"
#endif

struct PathTestContext {
    CxPlatEvent HandshakeCompleteEvent;
    CxPlatEvent ShutdownEvent;
    MsQuicConnection* Connection {nullptr};
    CxPlatEvent PeerAddrChangedEvent;

    static QUIC_STATUS ConnCallback(_In_ MsQuicConnection* Conn, _In_opt_ void* Context, _Inout_ QUIC_CONNECTION_EVENT* Event) {
        PathTestContext* Ctx = static_cast<PathTestContext*>(Context);
        Ctx->Connection = Conn;
        if (Event->Type == QUIC_CONNECTION_EVENT_SHUTDOWN_COMPLETE) {
            Ctx->Connection = nullptr;
            Ctx->PeerAddrChangedEvent.Set();
            Ctx->ShutdownEvent.Set();
            Ctx->HandshakeCompleteEvent.Set();
        } else if (Event->Type == QUIC_CONNECTION_EVENT_CONNECTED) {
            Ctx->HandshakeCompleteEvent.Set();
        } else if (Event->Type == QUIC_CONNECTION_EVENT_PEER_ADDRESS_CHANGED) {
            MsQuicSettings Settings;
            Conn->GetSettings(&Settings);
            Settings.IsSetFlags = 0;
            Settings.SetPeerBidiStreamCount(Settings.PeerBidiStreamCount + 1);
            Conn->SetSettings(Settings);
            Ctx->PeerAddrChangedEvent.Set();
        }
        return QUIC_STATUS_SUCCESS;
    }
};

static
QUIC_STATUS
QUIC_API
ClientCallback(
    _In_ MsQuicConnection* /* Connection */,
    _In_opt_ void* Context,
    _Inout_ QUIC_CONNECTION_EVENT* Event
    ) noexcept
{
    if (Event->Type == QUIC_CONNECTION_EVENT_PEER_STREAM_STARTED) {
        MsQuic->StreamClose(Event->PEER_STREAM_STARTED.Stream);
    } else if (Event->Type == QUIC_CONNECTION_EVENT_STREAMS_AVAILABLE) {
        CxPlatEvent* StreamCountEvent = static_cast<CxPlatEvent*>(Context);
        StreamCountEvent->Set();
    }
    return QUIC_STATUS_SUCCESS;
}

void
QuicTestLocalPathChanges(
    const FamilyArgs& Params
    )
{
    const int Family = Params.Family;
    PathTestContext Context;
    CxPlatEvent PeerStreamsChanged;
    MsQuicRegistration Registration{true};
    TEST_QUIC_SUCCEEDED(Registration.GetInitStatus());

    MsQuicSettings Settings;
    Settings.SetMinimumMtu(1280).SetMaximumMtu(1280);

    MsQuicConfiguration ServerConfiguration(Registration, "MsQuicTest", Settings, ServerSelfSignedCredConfig);
    TEST_QUIC_SUCCEEDED(ServerConfiguration.GetInitStatus());

    MsQuicConfiguration ClientConfiguration(Registration, "MsQuicTest", Settings, MsQuicCredentialConfig{});
    TEST_QUIC_SUCCEEDED(ClientConfiguration.GetInitStatus());

    MsQuicAutoAcceptListener Listener(Registration, ServerConfiguration, PathTestContext::ConnCallback, &Context);
    TEST_QUIC_SUCCEEDED(Listener.GetInitStatus());
    QUIC_ADDRESS_FAMILY QuicAddrFamily = (Family == 4) ? QUIC_ADDRESS_FAMILY_INET : QUIC_ADDRESS_FAMILY_INET6;
    QuicAddr ServerLocalAddr(QuicAddrFamily);
    TEST_QUIC_SUCCEEDED(Listener.Start("MsQuicTest", &ServerLocalAddr.SockAddr));
    TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(ServerLocalAddr));

    MsQuicConnection Connection(Registration, CleanUpManual, ClientCallback, &PeerStreamsChanged);
    TEST_QUIC_SUCCEEDED(Connection.GetInitStatus());

    TEST_QUIC_SUCCEEDED(Connection.Start(ClientConfiguration, ServerLocalAddr.GetFamily(), QUIC_TEST_LOOPBACK_FOR_AF(ServerLocalAddr.GetFamily()), ServerLocalAddr.GetPort()));
    TEST_TRUE(Connection.HandshakeCompleteEvent.WaitTimeout(TestWaitTimeout));
    TEST_NOT_EQUAL(nullptr, Context.Connection);
    TEST_TRUE(Context.Connection->HandshakeCompleteEvent.WaitTimeout(TestWaitTimeout));

    QuicAddr OrigLocalAddr;
    TEST_QUIC_SUCCEEDED(Connection.GetLocalAddr(OrigLocalAddr));
    ReplaceAddressHelper AddrHelper(OrigLocalAddr.SockAddr, OrigLocalAddr.SockAddr);

    uint16_t ServerPort = ServerLocalAddr.GetPort();
    for (int i = 0; i < 50; i++) {
        uint16_t NextPort = QuicAddrGetPort(&AddrHelper.New) + 1;
        if (NextPort == ServerPort) {
            // Skip the port if it is same as that of server
            // This is to avoid Loopback test failure
            NextPort++;
        }
        QuicAddrSetPort(&AddrHelper.New, NextPort);
        Connection.SetSettings(MsQuicSettings{}.SetKeepAlive(25));

        TEST_TRUE(Context.PeerAddrChangedEvent.WaitTimeout(1500));
        Context.PeerAddrChangedEvent.Reset();
        QuicAddr ServerRemoteAddr;
        TEST_QUIC_SUCCEEDED(Context.Connection->GetRemoteAddr(ServerRemoteAddr));
        TEST_TRUE(QuicAddrCompare(&AddrHelper.New, &ServerRemoteAddr.SockAddr));
        Connection.SetSettings(MsQuicSettings{}.SetKeepAlive(0));
        TEST_TRUE(PeerStreamsChanged.WaitTimeout(1500));
        PeerStreamsChanged.Reset();
    }
}

struct PathRetrainContext {
    CxPlatEvent SendCompleteEvent;

    static QUIC_STATUS ServerConnCallback(_In_ MsQuicConnection* /* Connection */, _In_opt_ void* /* Context */, _Inout_ QUIC_CONNECTION_EVENT* Event) {
        if (Event->Type == QUIC_CONNECTION_EVENT_PEER_STREAM_STARTED) {
            new(std::nothrow) MsQuicStream(Event->PEER_STREAM_STARTED.Stream, CleanUpAutoDelete);
        }
        return QUIC_STATUS_SUCCESS;
    }

    static QUIC_STATUS ClientStreamCallback(_In_ MsQuicStream* /* Stream */, _In_opt_ void* Context, _Inout_ QUIC_STREAM_EVENT* Event) {
        if (Event->Type == QUIC_STREAM_EVENT_SEND_COMPLETE) {
            static_cast<PathRetrainContext*>(Context)->SendCompleteEvent.Set();
        }
        return QUIC_STATUS_SUCCESS;
    }
};

void
QuicTestPathRetrainAfterLocalAddrChange(
    const FamilyArgs& Params
    )
{
    const int Family = Params.Family;
    const uint32_t InitialRttMs = 500;
    const uint32_t InitialRttUs = InitialRttMs * 1000;
    const uint32_t SendLength = 1024 * 1024;

    PathRetrainContext Context;
    MsQuicRegistration Registration{true};
    TEST_QUIC_SUCCEEDED(Registration.GetInitStatus());

    MsQuicSettings Settings;
    Settings.SetInitialRttMs(InitialRttMs);
    Settings.SetSendBufferingEnabled(false).SetPeerUnidiStreamCount(1).SetIdleTimeoutMs(30000).SetDisconnectTimeoutMs(30000);

    MsQuicConfiguration ServerConfiguration(Registration, "MsQuicTest", Settings, ServerSelfSignedCredConfig);
    TEST_QUIC_SUCCEEDED(ServerConfiguration.GetInitStatus());

    MsQuicConfiguration ClientConfiguration(Registration, "MsQuicTest", Settings, MsQuicCredentialConfig{});
    TEST_QUIC_SUCCEEDED(ClientConfiguration.GetInitStatus());

    MsQuicAutoAcceptListener Listener(Registration, ServerConfiguration, PathRetrainContext::ServerConnCallback);
    TEST_QUIC_SUCCEEDED(Listener.GetInitStatus());
    QUIC_ADDRESS_FAMILY QuicAddrFamily = (Family == 4) ? QUIC_ADDRESS_FAMILY_INET : QUIC_ADDRESS_FAMILY_INET6;
    QuicAddr ServerLocalAddr(QuicAddrFamily);
    TEST_QUIC_SUCCEEDED(Listener.Start("MsQuicTest", &ServerLocalAddr.SockAddr));
    TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(ServerLocalAddr));

    MsQuicConnection Connection(Registration);
    TEST_QUIC_SUCCEEDED(Connection.GetInitStatus());
    TEST_QUIC_SUCCEEDED(Connection.Start(ClientConfiguration, ServerLocalAddr.GetFamily(), QUIC_TEST_LOOPBACK_FOR_AF(ServerLocalAddr.GetFamily()), ServerLocalAddr.GetPort()));
    TEST_TRUE(Connection.HandshakeCompleteEvent.WaitTimeout(TestWaitTimeout));
    TEST_TRUE(Connection.HandshakeComplete);

    UniquePtrArray<uint8_t> SendData(new(std::nothrow) uint8_t[SendLength]);
    TEST_NOT_EQUAL(nullptr, SendData.get());
    CxPlatZeroMemory(SendData.get(), SendLength);
    QUIC_BUFFER SendBuffer { SendLength, SendData.get() };

    MsQuicStream Stream(Connection, QUIC_STREAM_OPEN_FLAG_UNIDIRECTIONAL, CleanUpManual, PathRetrainContext::ClientStreamCallback, &Context);
    TEST_QUIC_SUCCEEDED(Stream.GetInitStatus());
    TEST_QUIC_SUCCEEDED(Stream.Send(&SendBuffer, 1, QUIC_SEND_FLAG_START | QUIC_SEND_FLAG_FIN));
    TEST_TRUE(Context.SendCompleteEvent.WaitTimeout(TestWaitTimeout));

    QUIC_STATISTICS_V2 Before;
    TEST_QUIC_SUCCEEDED(Connection.GetStatistics(&Before));
    TEST_TRUE(Before.Rtt < InitialRttUs);
    TEST_NOT_EQUAL(0u, Before.MaxRtt);

    SelectiveLossHelper LossHelper(UINT32_MAX);

    QuicAddr NewLocalAddr(QuicAddrFamily);
    TEST_QUIC_SUCCEEDED(Connection.SetLocalAddr(NewLocalAddr));

    QUIC_STATISTICS_V2 After;
    TEST_QUIC_SUCCEEDED(Connection.GetStatistics(&After));
    TEST_EQUAL(InitialRttUs, After.Rtt);
    TEST_EQUAL(UINT32_MAX, After.MinRtt);
    TEST_EQUAL(0u, After.MaxRtt);
    TEST_TRUE(After.SendCongestionWindow < Before.SendCongestionWindow);
}

struct RebindInFlightContext {
    static const uint32_t SendLength = 16 * 1024 * 1024;

    static const uint64_t ProgressStep = 256 * 1024;

    UniquePtrArray<uint8_t> SendData;
    QUIC_BUFFER SendBuffer {0, nullptr};
    CxPlatEvent ProgressEvent;
    uint64_t ReceivedLength {0};
    uint64_t NextProgressLength {ProgressStep};

    RebindInFlightContext() : SendData(new(std::nothrow) uint8_t[SendLength]) {
        if (SendData.get() != nullptr) {
            CxPlatZeroMemory(SendData.get(), SendLength);
            SendBuffer.Length = SendLength;
            SendBuffer.Buffer = SendData.get();
        }
    }

    static QUIC_STATUS ServerConnCallback(_In_ MsQuicConnection* Conn, _In_opt_ void* Context, _Inout_ QUIC_CONNECTION_EVENT* Event) {
        if (Event->Type == QUIC_CONNECTION_EVENT_CONNECTED) {
            auto Ctx = static_cast<RebindInFlightContext*>(Context);
            auto Stream = new(std::nothrow) MsQuicStream(*Conn, QUIC_STREAM_OPEN_FLAG_UNIDIRECTIONAL, CleanUpAutoDelete);
            if (Stream != nullptr) {
                Stream->Send(&Ctx->SendBuffer, 1, QUIC_SEND_FLAG_START | QUIC_SEND_FLAG_FIN);
            }
        }
        return QUIC_STATUS_SUCCESS;
    }

    static QUIC_STATUS ClientConnCallback(_In_ MsQuicConnection* /* Conn */, _In_opt_ void* Context, _Inout_ QUIC_CONNECTION_EVENT* Event) {
        if (Event->Type == QUIC_CONNECTION_EVENT_PEER_STREAM_STARTED) {
            new(std::nothrow) MsQuicStream(Event->PEER_STREAM_STARTED.Stream, CleanUpAutoDelete, ClientStreamCallback, Context);
        }
        return QUIC_STATUS_SUCCESS;
    }

    static QUIC_STATUS ClientStreamCallback(_In_ MsQuicStream* /* Stream */, _In_opt_ void* Context, _Inout_ QUIC_STREAM_EVENT* Event) {
        if (Event->Type == QUIC_STREAM_EVENT_RECEIVE) {
            auto Ctx = static_cast<RebindInFlightContext*>(Context);
            Ctx->ReceivedLength += Event->RECEIVE.TotalBufferLength;
            if (Ctx->ReceivedLength >= Ctx->NextProgressLength) {
                Ctx->NextProgressLength = Ctx->ReceivedLength + ProgressStep;
                Ctx->ProgressEvent.Set();
            }
        }
        return QUIC_STATUS_SUCCESS;
    }
};

void
QuicTestRebindWithPacketsInFlight(
    const FamilyArgs& Params
    )
{
    const int Family = Params.Family;
    const uint32_t Rebinds = 12;
    const uint32_t MaxAttempts = 1000000;

    RebindInFlightContext Context;
    TEST_NOT_EQUAL(nullptr, Context.SendData.get());

    MsQuicRegistration Registration{true};
    TEST_QUIC_SUCCEEDED(Registration.GetInitStatus());

    MsQuicSettings Settings;
    Settings.SetPeerUnidiStreamCount(1).SetIdleTimeoutMs(30000).SetDisconnectTimeoutMs(30000);
    Settings.SetStreamRecvWindowDefault(RebindInFlightContext::SendLength).SetConnFlowControlWindow(RebindInFlightContext::SendLength);

    MsQuicConfiguration ServerConfiguration(Registration, "MsQuicTest", Settings, ServerSelfSignedCredConfig);
    TEST_QUIC_SUCCEEDED(ServerConfiguration.GetInitStatus());

    MsQuicConfiguration ClientConfiguration(Registration, "MsQuicTest", Settings, MsQuicCredentialConfig{});
    TEST_QUIC_SUCCEEDED(ClientConfiguration.GetInitStatus());

    MsQuicAutoAcceptListener Listener(Registration, ServerConfiguration, RebindInFlightContext::ServerConnCallback, &Context);
    TEST_QUIC_SUCCEEDED(Listener.GetInitStatus());
    QUIC_ADDRESS_FAMILY QuicAddrFamily = (Family == 4) ? QUIC_ADDRESS_FAMILY_INET : QUIC_ADDRESS_FAMILY_INET6;
    QuicAddr ServerLocalAddr(QuicAddrFamily);
    TEST_QUIC_SUCCEEDED(Listener.Start("MsQuicTest", &ServerLocalAddr.SockAddr));
    TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(ServerLocalAddr));

    MsQuicConnection Connection(Registration, CleanUpManual, RebindInFlightContext::ClientConnCallback, &Context);
    TEST_QUIC_SUCCEEDED(Connection.GetInitStatus());
    TEST_QUIC_SUCCEEDED(Connection.Start(ClientConfiguration, ServerLocalAddr.GetFamily(), QUIC_TEST_LOOPBACK_FOR_AF(ServerLocalAddr.GetFamily()), ServerLocalAddr.GetPort()));
    TEST_TRUE(Connection.HandshakeCompleteEvent.WaitTimeout(TestWaitTimeout));
    TEST_TRUE(Connection.HandshakeComplete);

    for (uint32_t Rebind = 0; Rebind < Rebinds; ++Rebind) {
        TEST_TRUE(Context.ProgressEvent.WaitTimeout(TestWaitTimeout * 10));
        Context.ProgressEvent.Reset();

        QuicAddr NewLocalAddr(QuicAddrFamily);
        QUIC_STATUS Status = QUIC_STATUS_INVALID_STATE;
        for (uint32_t Attempt = 0; Status == QUIC_STATUS_INVALID_STATE && Attempt < MaxAttempts; ++Attempt) {
            Status = Connection.SetLocalAddr(NewLocalAddr);
        }
        TEST_QUIC_SUCCEEDED(Status);
    }

    QUIC_STATISTICS_V2 Stats;
    TEST_QUIC_SUCCEEDED(Connection.GetStatistics(&Stats));
}
