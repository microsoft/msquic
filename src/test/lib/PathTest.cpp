/*++

    Copyright (c) Microsoft Corporation.
    Licensed under the MIT License.

Abstract:

    MsQuic Path Unittest

--*/

#define QUIC_API_ENABLE_INSECURE_FEATURES 1 // Needed for disabling 1-RTT encryption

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

//
// Turns a keep alive sent by the client into a path challenge coming from a new
// address, and then only lets through what the server sends to that address.
// Requires 1-RTT encryption to be disabled.
//
struct PathProbeHelper : public DatapathHook
{
    const uint8_t PingFrame {0x01};
    const uint8_t ChallengeFrame[9] {0x1a, 'm', 's', 'q', 'u', 'i', 'c', '!', '!'};
    const uint8_t ResponseFrame[9] {0x1b, 'm', 's', 'q', 'u', 'i', 'c', '!', '!'};
    const uint16_t ServerPort;
    uint8_t ServerCidLength {0};
    bool Enabled {false};
    bool ProbeSent {false};
    QUIC_ADDR ClientAddr {};
    QUIC_ADDR ProbeAddr {};
    uint16_t ResponseLength {0};
    CxPlatEvent ResponseEvent;

    PathProbeHelper(uint16_t ServerPort) : ServerPort(ServerPort) {
        DatapathHooks::Instance->AddHook(this);
    }
    ~PathProbeHelper() {
        DatapathHooks::Instance->RemoveHook(this);
    }
    _IRQL_requires_max_(DISPATCH_LEVEL)
    BOOLEAN
    Receive(
        _Inout_ struct CXPLAT_RECV_DATA* Datagram
        ) {
        uint8_t* Buffer = Datagram->Buffer;
        const uint16_t Length = Datagram->BufferLength;
        const bool IsLongHeader = Length > 5 && (Buffer[0] & 0x80) != 0;

        if (QuicAddrGetPort(&Datagram->Route->LocalAddress) != ServerPort) {
            for (uint16_t i = 0; !IsLongHeader && i + sizeof(ResponseFrame) <= Length; ++i) {
                if (ProbeSent && memcmp(Buffer + i, ResponseFrame, sizeof(ResponseFrame)) == 0) {
                    ResponseLength = Length;
                    ResponseEvent.Set();
                    break;
                }
            }
            return FALSE;
        }

        if (IsLongHeader) {
            ServerCidLength = Buffer[5];
            return FALSE;
        }

        const uint16_t HeaderLength = (uint16_t)(1 + ServerCidLength + 4);
        if (Enabled && !ProbeSent &&
            Length >= HeaderLength + sizeof(ChallengeFrame) &&
            Buffer[HeaderLength] == PingFrame) {
            CxPlatZeroMemory(Buffer + HeaderLength, Length - HeaderLength);
            CxPlatCopyMemory(Buffer + HeaderLength, ChallengeFrame, sizeof(ChallengeFrame));
            ClientAddr = Datagram->Route->RemoteAddress;
            ProbeAddr = ClientAddr;
            do {
                QuicAddrSetPort(&ProbeAddr, (uint16_t)(QuicAddrGetPort(&ProbeAddr) + 1));
            } while (QuicAddrGetPort(&ProbeAddr) == ServerPort || QuicAddrGetPort(&ProbeAddr) == 0);
            Datagram->Route->RemoteAddress = ProbeAddr;
            ProbeSent = true;
        }
        return FALSE;
    }
    _IRQL_requires_max_(PASSIVE_LEVEL)
    BOOLEAN
    Send(
        _Inout_ QUIC_ADDR* RemoteAddress,
        _Inout_opt_ QUIC_ADDR* /* LocalAddress */,
        _Inout_ struct CXPLAT_SEND_DATA* /* SendData */
        ) {
        if (ProbeSent) {
            if (QuicAddrCompare(RemoteAddress, &ProbeAddr)) {
                *RemoteAddress = ClientAddr;
            } else if (QuicAddrCompare(RemoteAddress, &ClientAddr)) {
                return TRUE; // Drop
            }
        }
        return FALSE;
    }
};

struct UnencryptedServerContext {
    const MsQuicConfiguration* Configuration {nullptr};
    PathTestContext Path;

    static
    QUIC_STATUS
    QUIC_API
    ListenerCallback(
        _In_ MsQuicListener* /* Listener */,
        _In_opt_ void* Context,
        _Inout_ QUIC_LISTENER_EVENT* Event
        ) noexcept {
        auto This = static_cast<UnencryptedServerContext*>(Context);
        if (Event->Type != QUIC_LISTENER_EVENT_NEW_CONNECTION) {
            return QUIC_STATUS_SUCCESS;
        }
        auto Connection =
            new(std::nothrow) MsQuicConnection(
                Event->NEW_CONNECTION.Connection,
                CleanUpAutoDelete,
                PathTestContext::ConnCallback,
                &This->Path);
        if (Connection == nullptr) {
            return QUIC_STATUS_OUT_OF_MEMORY;
        }
        BOOLEAN DisableEncryption = TRUE;
        QUIC_STATUS Status =
            Connection->SetParam(
                QUIC_PARAM_CONN_DISABLE_1RTT_ENCRYPTION,
                sizeof(DisableEncryption),
                &DisableEncryption);
        if (QUIC_SUCCEEDED(Status)) {
            Status = Connection->SetConfiguration(*This->Configuration);
        }
        if (QUIC_FAILED(Status)) {
            //
            // The connection is being rejected. Let MsQuic free the handle.
            //
            Connection->Handle = nullptr;
            delete Connection;
        }
        return Status;
    }
};

static
void
ProbeNonActivePath(
    _In_ int Family,
    _In_ uint16_t KeepAlivePadding
    )
{
    UnencryptedServerContext Server;
    MsQuicRegistration Registration{true};
    TEST_QUIC_SUCCEEDED(Registration.GetInitStatus());

    //
    // No MTU discovery, so that keep alives are the only pings.
    //
    MsQuicSettings Settings;
    Settings.SetMinimumMtu(1280).SetMaximumMtu(1280);

    MsQuicConfiguration ServerConfiguration(Registration, "MsQuicTest", Settings, ServerSelfSignedCredConfig);
    TEST_QUIC_SUCCEEDED(ServerConfiguration.GetInitStatus());

    MsQuicConfiguration ClientConfiguration(Registration, "MsQuicTest", Settings, MsQuicCredentialConfig{});
    TEST_QUIC_SUCCEEDED(ClientConfiguration.GetInitStatus());

    Server.Configuration = &ServerConfiguration;
    MsQuicListener Listener(Registration, CleanUpManual, UnencryptedServerContext::ListenerCallback, &Server);
    TEST_QUIC_SUCCEEDED(Listener.GetInitStatus());
    QUIC_ADDRESS_FAMILY QuicAddrFamily = (Family == 4) ? QUIC_ADDRESS_FAMILY_INET : QUIC_ADDRESS_FAMILY_INET6;
    QuicAddr ServerLocalAddr(QuicAddrFamily);
    TEST_QUIC_SUCCEEDED(Listener.Start("MsQuicTest", &ServerLocalAddr.SockAddr));
    TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(ServerLocalAddr));

    MsQuicConnection Connection(Registration);
    TEST_QUIC_SUCCEEDED(Connection.GetInitStatus());
    BOOLEAN DisableEncryption = TRUE;
    TEST_QUIC_SUCCEEDED(
        Connection.SetParam(
            QUIC_PARAM_CONN_DISABLE_1RTT_ENCRYPTION,
            sizeof(DisableEncryption),
            &DisableEncryption));

    PathProbeHelper Probe(ServerLocalAddr.GetPort());

    TEST_QUIC_SUCCEEDED(Connection.Start(ClientConfiguration, ServerLocalAddr.GetFamily(), QUIC_TEST_LOOPBACK_FOR_AF(ServerLocalAddr.GetFamily()), ServerLocalAddr.GetPort()));
    TEST_TRUE(Connection.HandshakeCompleteEvent.WaitTimeout(TestWaitTimeout));
    TEST_TRUE(Server.Path.HandshakeCompleteEvent.WaitTimeout(TestWaitTimeout));
    TEST_NOT_EQUAL(nullptr, Server.Path.Connection);

    Probe.Enabled = true;
    if (KeepAlivePadding) {
        Connection.SetKeepAlivePadding(KeepAlivePadding);
    }
    Connection.SetSettings(MsQuicSettings{}.SetKeepAlive(25));

    TEST_TRUE(Probe.ResponseEvent.WaitTimeout(TestWaitTimeout));
    if (!KeepAlivePadding) {
        TEST_TRUE(Probe.ResponseLength >= QUIC_MIN_INITIAL_PACKET_LENGTH);
    }

    //
    // The probe alone must not have changed the active path.
    //
    TEST_FALSE(Server.Path.PeerAddrChangedEvent.WaitTimeout(0));

    Connection.Shutdown(1);
}

void
QuicTestNonActivePathResponse(
    const FamilyArgs& Params
    )
{
    //
    // Try with a small probe as well, which leaves little allowance to respond.
    //
    ProbeNonActivePath(Params.Family, 0);
    ProbeNonActivePath(Params.Family, 20);
}
