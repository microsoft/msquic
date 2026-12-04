/*++

    Copyright (c) Microsoft Corporation.
    Licensed under the MIT License.

Abstract:

    MsQuic MTU Unittest

--*/

#include "precomp.h"
#ifdef QUIC_CLOG
#include "MtuTest.cpp.clog.h"
#endif

#if defined(_KERNEL_MODE)
static bool UseQTIP = false;
#elif defined(QUIC_API_ENABLE_PREVIEW_FEATURES)
extern bool UseQTIP;
#endif

static QUIC_STATUS QUIC_API MtuStreamCallback(_In_ MsQuicStream*, _In_opt_ void*, _Inout_ QUIC_STREAM_EVENT*) {
    return QUIC_STATUS_SUCCESS;
}

static QUIC_STATUS QUIC_API MtuSettingsCallback(_In_ MsQuicConnection*, _In_opt_ void*, _Inout_ QUIC_CONNECTION_EVENT* Event) {
    if (Event->Type == QUIC_CONNECTION_EVENT_PEER_STREAM_STARTED) {
        new(std::nothrow) MsQuicStream(Event->PEER_STREAM_STARTED.Stream, CleanUpAutoDelete, MtuStreamCallback, nullptr);
    }
    return QUIC_STATUS_SUCCESS;
}

struct ResetSettings {
    MsQuicSettings CurrentSettings;
    QUIC_STATUS GetResult = QUIC_STATUS_OUT_OF_MEMORY;
    ResetSettings() {
        GetResult = CurrentSettings.GetGlobal();
    }

    ~ResetSettings() {
        if (QUIC_SUCCEEDED(GetResult)) {
            CurrentSettings.IsSetFlags = 0;
            CurrentSettings.IsSet.MaximumMtu = 1;
            CurrentSettings.IsSet.MinimumMtu = 1;
            CurrentSettings.SetGlobal();
        }
    }
};

void
QuicTestMtuSettings()
{
#if defined(QUIC_API_ENABLE_PREVIEW_FEATURES)
    const uint16_t DefaultMaximumMtu = UseQTIP ? 1488 : 1500; // reserve 12B for TCP header
#else
    const uint16_t DefaultMaximumMtu = 1500;
#endif

    {
        //
        // Test setting on library works
        //
        ResetSettings Resetter;

        MsQuicSettings NewSettings;
        QUIC_STATUS SetSuccess =
            NewSettings.
                SetMinimumMtu(1400).
                SetMaximumMtu(1400).
                SetGlobal();

        MsQuicSettings UpdatedSettings;
        QUIC_STATUS GetSuccess = UpdatedSettings.GetGlobal();

        TEST_QUIC_SUCCEEDED(SetSuccess);
        TEST_QUIC_SUCCEEDED(GetSuccess);

        TEST_EQUAL(NewSettings.MinimumMtu, UpdatedSettings.MinimumMtu);
        TEST_EQUAL(NewSettings.MaximumMtu, UpdatedSettings.MaximumMtu);
    }

    MsQuicRegistration Registration;
    TEST_QUIC_SUCCEEDED(Registration.GetInitStatus());
    MsQuicAlpn Alpn("MsQuicTest");
    {
        {
            MsQuicSettings Settings;

            //
            // Test just setting lower bound
            //
            Settings.SetMinimumMtu(1);

            MsQuicCredentialConfig ClientCredConfig;
            MsQuicConfiguration ClientConfiguration(Registration, Alpn, Settings, ClientCredConfig);
            TEST_QUIC_SUCCEEDED(ClientConfiguration.GetInitStatus());
        }

        {
            ResetSettings Resetter;

            MsQuicSettings NewGlobalSettings;
            TEST_QUIC_SUCCEEDED(
                NewGlobalSettings.
                    SetMinimumMtu(1400).
                    SetMaximumMtu(1400).
                    SetGlobal());


            MsQuicSettings Settings;

            //
            // Test setting minimum higher then global maximum
            //
            Settings.SetMinimumMtu(1450);

            MsQuicCredentialConfig ClientCredConfig;
            MsQuicConfiguration ClientConfiguration(Registration, Alpn, Settings, ClientCredConfig);
            TEST_QUIC_SUCCEEDED(ClientConfiguration.GetInitStatus());

            Settings.IsSetFlags = 0;
            TEST_QUIC_SUCCEEDED(ClientConfiguration.GetSettings(Settings));
            TEST_EQUAL(1450, Settings.MinimumMtu);
            TEST_NOT_EQUAL(Settings.MaximumMtu, NewGlobalSettings.MaximumMtu);
            TEST_TRUE(Settings.MinimumMtu <= Settings.MaximumMtu);
        }

        {
            ResetSettings Resetter;

            MsQuicSettings NewGlobalSettings;
            TEST_QUIC_SUCCEEDED(
                NewGlobalSettings.
                    SetMinimumMtu(1400).
                    SetMaximumMtu(1460).
                    SetGlobal());


            MsQuicSettings Settings;

            //
            // Test setting minimum higher then global, and setting global max
            //
            Settings.SetMinimumMtu(1450);

            MsQuicCredentialConfig ClientCredConfig;
            MsQuicConfiguration ClientConfiguration(Registration, Alpn, Settings, ClientCredConfig);
            TEST_QUIC_SUCCEEDED(ClientConfiguration.GetInitStatus());

            Settings.IsSetFlags = 0;
            TEST_QUIC_SUCCEEDED(ClientConfiguration.GetSettings(Settings));
            TEST_EQUAL(1450, Settings.MinimumMtu);
            TEST_EQUAL(Settings.MaximumMtu, NewGlobalSettings.MaximumMtu);
        }

        {
            MsQuicCredentialConfig ClientCredConfig;
            MsQuicConfiguration ClientConfiguration(Registration, Alpn, ClientCredConfig);
            TEST_QUIC_SUCCEEDED(ClientConfiguration.GetInitStatus());

            MsQuicSettings Settings;

            //
            // Set out of range, correct order. This should just coerce our boundaries.
            //
            Settings.SetMaximumMtu(0xFFFF).SetMinimumMtu(1);

            TEST_QUIC_SUCCEEDED(ClientConfiguration.SetSettings(Settings));

            //
            // Invalid: Set Max < Min
            //
            TEST_QUIC_STATUS(
                QUIC_STATUS_INVALID_PARAMETER,
                ClientConfiguration.SetSettings(
                    MsQuicSettings().SetMaximumMtu(1300).SetMinimumMtu(1400)));
        }

        MsQuicSettings ServerSettings;
        MsQuicConfiguration ServerConfiguration(Registration, Alpn, ServerSettings, ServerSelfSignedCredConfig);
        TEST_QUIC_SUCCEEDED(ServerConfiguration.GetInitStatus());

        MsQuicAutoAcceptListener Listener(Registration, ServerConfiguration, MtuSettingsCallback, nullptr);
        TEST_QUIC_SUCCEEDED(Listener.GetInitStatus());
        QuicAddr ServerLocalAddr(QUIC_ADDRESS_FAMILY_INET);
        TEST_QUIC_SUCCEEDED(Listener.Start(Alpn, &ServerLocalAddr.SockAddr));
        TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(ServerLocalAddr));

        const uint16_t MinimumMtu = 1248;

        {
            //
            // Test a started connection keeps the 1500 default maximum when it
            // is not set, even though larger values are supported. Reading the
            // configuration is not enough, as the connection settings are
            // merged separately from it.
            //
            MsQuicSettings Settings;
            Settings.SetIdleTimeoutMs(30000);

            MsQuicCredentialConfig ClientCredConfig;
            MsQuicConfiguration ClientConfiguration(Registration, Alpn, Settings, ClientCredConfig);
            TEST_TRUE(ClientConfiguration.IsValid());

            MsQuicConnection Connection(Registration);
            TEST_QUIC_SUCCEEDED(Connection.GetInitStatus());
            TEST_QUIC_SUCCEEDED(Connection.Start(ClientConfiguration, ServerLocalAddr.GetFamily(), QUIC_TEST_LOOPBACK_FOR_AF(ServerLocalAddr.GetFamily()), ServerLocalAddr.GetPort()));

            MsQuicSettings CheckSettings;
            TEST_QUIC_SUCCEEDED(Connection.GetSettings(&CheckSettings));

            Connection.Shutdown(1);

            TEST_EQUAL(1500, CheckSettings.MaximumMtu);
        }

        {
            MsQuicSettings Settings;
            Settings.SetMaximumMtu(1450).SetMinimumMtu(MinimumMtu);

            MsQuicCredentialConfig ClientCredConfig;
            MsQuicConfiguration ClientConfiguration(Registration, Alpn, Settings, ClientCredConfig);
            TEST_TRUE(ClientConfiguration.IsValid());

            MsQuicConnection Connection(Registration);
            TEST_QUIC_SUCCEEDED(Connection.GetInitStatus());
            TEST_QUIC_SUCCEEDED(Connection.Start(ClientConfiguration, ServerLocalAddr.GetFamily(), QUIC_TEST_LOOPBACK_FOR_AF(ServerLocalAddr.GetFamily()), ServerLocalAddr.GetPort()));

            //
            // Set connection settings after open, should fail
            //
            Settings.SetMaximumMtu(1400).SetMinimumMtu(1300);
            TEST_QUIC_STATUS(
                QUIC_STATUS_INVALID_PARAMETER,
                Connection.SetSettings(Settings));

            MsQuicSettings CheckSettings;
            TEST_QUIC_SUCCEEDED(Connection.GetSettings(&CheckSettings));

            Connection.Shutdown(1);

            TEST_EQUAL(1450, CheckSettings.MaximumMtu);
            TEST_EQUAL(MinimumMtu, CheckSettings.MinimumMtu);
        }
    }

    {
        MsQuicSettings ServerSettings;
        ServerSettings.
            SetMaximumMtu(DefaultMaximumMtu).
            SetMinimumMtu(1280).
            SetPeerUnidiStreamCount(1).
            SetIdleTimeoutMs(30000).
            SetDisconnectTimeoutMs(30000);
        MsQuicConfiguration ServerConfiguration(Registration, Alpn, ServerSettings, ServerSelfSignedCredConfig);
        TEST_QUIC_SUCCEEDED(ServerConfiguration.GetInitStatus());

        MsQuicAutoAcceptListener Listener(Registration, ServerConfiguration, MtuSettingsCallback, nullptr);
        TEST_QUIC_SUCCEEDED(Listener.GetInitStatus());
        QuicAddr ServerLocalAddr(QUIC_ADDRESS_FAMILY_INET);
        TEST_QUIC_SUCCEEDED(Listener.Start(Alpn, &ServerLocalAddr.SockAddr));
        TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(ServerLocalAddr));

        {
            MsQuicSettings Settings;
            Settings.
                SetMaximumMtu(DefaultMaximumMtu).
                SetMinimumMtu(1280).
                SetMtuDiscoveryMissingProbeCount(1).
                SetPeerUnidiStreamCount(1).
                SetIdleTimeoutMs(30000).
                SetDisconnectTimeoutMs(30000);

            MsQuicCredentialConfig ClientCredConfig;
            MsQuicConfiguration ClientConfiguration(Registration, Alpn, Settings, ClientCredConfig);
            TEST_TRUE(ClientConfiguration.IsValid());

            MsQuicConnection Connection(Registration);
            TEST_QUIC_SUCCEEDED(Connection.GetInitStatus());

            MtuDropHelper ServerDropper(
                0,
                ServerLocalAddr.GetPort(),
                DefaultMaximumMtu - 1);
            TEST_QUIC_SUCCEEDED(Connection.Start(ClientConfiguration, ServerLocalAddr.GetFamily(), QUIC_TEST_LOOPBACK_FOR_AF(ServerLocalAddr.GetFamily()), ServerLocalAddr.GetPort()));
            MsQuicStream Stream(Connection, QUIC_STREAM_OPEN_FLAG_UNIDIRECTIONAL);
            TEST_QUIC_SUCCEEDED(Stream.GetInitStatus());

            //
            // Send a bunch of data.
            //
            uint8_t RawBuffer[100];
            QUIC_BUFFER Buffer { sizeof(RawBuffer), RawBuffer };
            TEST_QUIC_SUCCEEDED(Stream.Send(&Buffer, 1, QUIC_SEND_FLAG_START));
            CxPlatSleep(50);
            for (int i = 0; i < 10; i++) {
                TEST_QUIC_SUCCEEDED(Stream.Send(&Buffer, 1, QUIC_SEND_FLAG_NONE));
                CxPlatSleep(50);
            }

            //
            // Ensure our MTU is in the middle somewhere
            //
            QUIC_STATISTICS_V2 Stats;
            TEST_QUIC_SUCCEEDED(Connection.GetStatistics(&Stats));
            TEST_NOT_EQUAL(DefaultMaximumMtu, Stats.SendPathMtu);
            TEST_NOT_EQUAL(1280, Stats.SendPathMtu);

            ServerDropper.ClientDropPacketSize = 0xFFFF;

            TEST_QUIC_SUCCEEDED(Connection.SetSettings(MsQuicSettings().SetMtuDiscoverySearchCompleteTimeoutUs(1)));

            // Send a bunch more data
            for (int i = 0; i < 10; i++) {
                TEST_QUIC_SUCCEEDED(Stream.Send(&Buffer, 1, QUIC_SEND_FLAG_NONE));
                CxPlatSleep(50);
            }

            //
            // Ensure our MTU is in the max
            //
            TEST_QUIC_SUCCEEDED(Connection.GetStatistics(&Stats));
            TEST_EQUAL(DefaultMaximumMtu, Stats.SendPathMtu);

            TEST_QUIC_SUCCEEDED(Stream.Send(&Buffer, 1, QUIC_SEND_FLAG_FIN));

            Stream.Shutdown(1);
            Connection.Shutdown(1);
        }
    }
}

void
QuicTestMtuDiscovery(const MtuArgs& Params)
{
    int Family = Params.Family;
    bool DropClientProbePackets = Params.DropMode & 1;
    bool DropServerProbePackets = Params.DropMode & 2;
    bool RaiseMinimumMtu = Params.RaiseMinimum;

    MsQuicRegistration Registration(true);
    TEST_QUIC_SUCCEEDED(Registration.GetInitStatus());

    const uint16_t MinimumMtu = RaiseMinimumMtu ? 1360 : 1248;
#if defined(QUIC_API_ENABLE_PREVIEW_FEATURES)
    const uint16_t MaximumMtu = UseQTIP ? 1488 : 1500; // reserve 12B for TCP header
#else
    const uint16_t MaximumMtu = 1500;
#endif

    MsQuicAlpn Alpn("MsQuicTest");
    MsQuicSettings Settings;
    Settings.SetMinimumMtu(MinimumMtu).SetMaximumMtu(MaximumMtu).SetIdleTimeoutMs(30000).SetDisconnectTimeoutMs(30000);

    MsQuicConfiguration ServerConfiguration(Registration, Alpn, Settings, ServerSelfSignedCredConfig);
    TEST_QUIC_SUCCEEDED(ServerConfiguration.GetInitStatus());

    MsQuicCredentialConfig ClientCredConfig;
    MsQuicConfiguration ClientConfiguration(Registration, Alpn, Settings, ClientCredConfig);
    TEST_QUIC_SUCCEEDED(ClientConfiguration.GetInitStatus());

    MsQuicAutoAcceptListener Listener(Registration, ServerConfiguration, MsQuicConnection::NoOpCallback);
    TEST_QUIC_SUCCEEDED(Listener.GetInitStatus());
    QUIC_ADDRESS_FAMILY QuicAddrFamily = (Family == 4) ? QUIC_ADDRESS_FAMILY_INET : QUIC_ADDRESS_FAMILY_INET6;
    QuicAddr ServerLocalAddr(QuicAddrFamily);
    TEST_QUIC_SUCCEEDED(Listener.Start(Alpn, &ServerLocalAddr.SockAddr));
    TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(ServerLocalAddr));

    MtuDropHelper ServerDropper(
        DropServerProbePackets ? MinimumMtu : 0,
        ServerLocalAddr.GetPort(),
        DropClientProbePackets ? MinimumMtu : 0);
    uint16_t ServerExpectedMtu = DropServerProbePackets ? MinimumMtu : MaximumMtu;
    uint16_t ClientExpectedMtu = DropClientProbePackets ? MinimumMtu : MaximumMtu;

    MsQuicConnection Connection(Registration);
    TEST_QUIC_SUCCEEDED(Connection.GetInitStatus());
    TEST_QUIC_SUCCEEDED(Connection.Start(ClientConfiguration, ServerLocalAddr.GetFamily(), QUIC_TEST_LOOPBACK_FOR_AF(ServerLocalAddr.GetFamily()), ServerLocalAddr.GetPort()));

    CxPlatSleep(1000); // TODO - Make this event based.
    TEST_NOT_EQUAL(nullptr, Listener.LastConnection);

    QUIC_STATISTICS_V2 ClientStats;
    TEST_QUIC_SUCCEEDED(Connection.GetStatistics(&ClientStats));
    TEST_EQUAL(ClientExpectedMtu, ClientStats.SendPathMtu);

    QUIC_STATISTICS_V2 ServerStats;
    TEST_QUIC_SUCCEEDED(Listener.LastConnection->GetStatistics(&ServerStats));
    TEST_EQUAL(ServerExpectedMtu, ServerStats.SendPathMtu);
}

struct MtuJumboServerContext {
    uint64_t BytesReceived {0};
    CxPlatEvent AllDataReceived;
    volatile bool ConnectionShutdown {false};
};

static QUIC_STATUS QUIC_API MtuJumboStreamCallback(_In_ MsQuicStream*, _In_opt_ void* Context, _Inout_ QUIC_STREAM_EVENT* Event) {
    auto ServerContext = (MtuJumboServerContext*)Context;
    if (Event->Type == QUIC_STREAM_EVENT_RECEIVE) {
        ServerContext->BytesReceived += Event->RECEIVE.TotalBufferLength;
    } else if (Event->Type == QUIC_STREAM_EVENT_PEER_SEND_SHUTDOWN) {
        ServerContext->AllDataReceived.Set();
    }
    return QUIC_STATUS_SUCCESS;
}

static QUIC_STATUS QUIC_API MtuJumboConnectionCallback(_In_ MsQuicConnection*, _In_opt_ void* Context, _Inout_ QUIC_CONNECTION_EVENT* Event) {
    auto ServerContext = (MtuJumboServerContext*)Context;
    if (Event->Type == QUIC_CONNECTION_EVENT_PEER_STREAM_STARTED) {
        new(std::nothrow) MsQuicStream(Event->PEER_STREAM_STARTED.Stream, CleanUpAutoDelete, MtuJumboStreamCallback, Context);
    } else if (Event->Type == QUIC_CONNECTION_EVENT_SHUTDOWN_INITIATED_BY_TRANSPORT ||
        Event->Type == QUIC_CONNECTION_EVENT_SHUTDOWN_INITIATED_BY_PEER) {
        //
        // The accepted connection is deleted after shutdown completes, so stop
        // using it as soon as shutdown starts.
        //
        ServerContext->ConnectionShutdown = true;
    }
    return QUIC_STATUS_SUCCESS;
}

struct MtuJumboClientContext {
    volatile bool ConnectionShutdown {false};
};

static QUIC_STATUS QUIC_API MtuJumboClientCallback(_In_ MsQuicConnection*, _In_opt_ void* Context, _Inout_ QUIC_CONNECTION_EVENT* Event) {
    auto ClientContext = (MtuJumboClientContext*)Context;
    if (Event->Type == QUIC_CONNECTION_EVENT_SHUTDOWN_INITIATED_BY_TRANSPORT ||
        Event->Type == QUIC_CONNECTION_EVENT_SHUTDOWN_INITIATED_BY_PEER) {
        ClientContext->ConnectionShutdown = true;
    }
    return QUIC_STATUS_SUCCESS;
}

void
QuicTestMtuDiscoveryJumbo(const MtuJumboArgs& Params)
{
    //
    // The connection opts in to the largest supported MTU. A path that supports
    // less than that is simulated by dropping every packet larger than the path
    // MTU.
    //
    const uint16_t MaximumMtu = 9000;
    const uint32_t DiscoveryTimeoutMs = 60000;
    const uint32_t DataSendCount = 16;

    //
    // QTIP reserves 12 bytes for the TCP header, so it can't reach 1500.
    //
#if defined(QUIC_API_ENABLE_PREVIEW_FEATURES)
    const uint16_t LocalMtuLimit = UseQTIP ? 1488 : MaximumMtu;
#else
    const uint16_t LocalMtuLimit = MaximumMtu;
#endif
    const uint16_t ExpectedMtu = CXPLAT_MIN(Params.PathMtu, LocalMtuLimit);

    MsQuicRegistration Registration(true);
    TEST_QUIC_SUCCEEDED(Registration.GetInitStatus());

    MsQuicAlpn Alpn("MsQuicTest");
    MsQuicSettings Settings;
    //
    // Keep both connections alive for longer than the discovery wait, with
    // keep alives, so they are not idled out and deleted while being polled.
    //
    Settings.
        SetMaximumMtu(MaximumMtu).
        SetPeerUnidiStreamCount(1).
        SetKeepAlive(1000).
        SetIdleTimeoutMs(DiscoveryTimeoutMs * 4).
        SetDisconnectTimeoutMs(DiscoveryTimeoutMs * 4);

    MsQuicConfiguration ServerConfiguration(Registration, Alpn, Settings, ServerSelfSignedCredConfig);
    TEST_QUIC_SUCCEEDED(ServerConfiguration.GetInitStatus());

    MsQuicCredentialConfig ClientCredConfig;
    MsQuicConfiguration ClientConfiguration(Registration, Alpn, Settings, ClientCredConfig);
    TEST_QUIC_SUCCEEDED(ClientConfiguration.GetInitStatus());

    MtuJumboServerContext ServerContext;
    MsQuicAutoAcceptListener Listener(Registration, ServerConfiguration, MtuJumboConnectionCallback, &ServerContext);
    TEST_QUIC_SUCCEEDED(Listener.GetInitStatus());
    QUIC_ADDRESS_FAMILY QuicAddrFamily = (Params.Family == 4) ? QUIC_ADDRESS_FAMILY_INET : QUIC_ADDRESS_FAMILY_INET6;
    QuicAddr ServerLocalAddr(QuicAddrFamily);
    TEST_QUIC_SUCCEEDED(Listener.Start(Alpn, &ServerLocalAddr.SockAddr));
    TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(ServerLocalAddr));

    uint16_t DropPacketSize = (Params.PathMtu < MaximumMtu) ? Params.PathMtu : 0;
    MtuDropHelper PathLimiter(DropPacketSize, ServerLocalAddr.GetPort(), DropPacketSize);

    MtuJumboClientContext ClientContext;
    MsQuicConnection Connection(Registration, CleanUpManual, MtuJumboClientCallback, &ClientContext);
    TEST_QUIC_SUCCEEDED(Connection.GetInitStatus());
    TEST_QUIC_SUCCEEDED(Connection.Start(ClientConfiguration, ServerLocalAddr.GetFamily(), QUIC_TEST_LOOPBACK_FOR_AF(ServerLocalAddr.GetFamily()), ServerLocalAddr.GetPort()));

    //
    // Discovery probes in small increments, so wait for both sides to reach the
    // expected MTU instead of using a fixed delay. A shutdown of either side
    // fails the test, since the accepted connection is freed after it.
    //
    QUIC_STATISTICS_V2 ClientStats {};
    QUIC_STATISTICS_V2 ServerStats {};
    for (uint32_t WaitedMs = 0; WaitedMs < DiscoveryTimeoutMs; WaitedMs += 100) {
        TEST_FALSE(ClientContext.ConnectionShutdown);
        TEST_FALSE(ServerContext.ConnectionShutdown);
        TEST_QUIC_SUCCEEDED(Connection.GetStatistics(&ClientStats));
        MsQuicConnection* ServerConnection = Listener.LastConnection;
        if (ServerConnection != nullptr) {
            TEST_QUIC_SUCCEEDED(ServerConnection->GetStatistics(&ServerStats));
            if (ClientStats.SendPathMtu == ExpectedMtu && ServerStats.SendPathMtu == ExpectedMtu) {
                break;
            }
        }
        CxPlatSleep(100);
    }
    TEST_EQUAL(ExpectedMtu, ClientStats.SendPathMtu);
    TEST_EQUAL(ExpectedMtu, ServerStats.SendPathMtu);

    //
    // Ensure data is delivered using the discovered MTU.
    //
    MsQuicStream Stream(Connection, QUIC_STREAM_OPEN_FLAG_UNIDIRECTIONAL);
    TEST_QUIC_SUCCEEDED(Stream.GetInitStatus());

    uint8_t RawBuffer[4096] = {};
    QUIC_BUFFER Buffer { sizeof(RawBuffer), RawBuffer };
    TEST_QUIC_SUCCEEDED(Stream.Send(&Buffer, 1, QUIC_SEND_FLAG_START));
    for (uint32_t i = 1; i < DataSendCount - 1; i++) {
        TEST_QUIC_SUCCEEDED(Stream.Send(&Buffer, 1, QUIC_SEND_FLAG_NONE));
    }
    TEST_QUIC_SUCCEEDED(Stream.Send(&Buffer, 1, QUIC_SEND_FLAG_FIN));

    TEST_TRUE(ServerContext.AllDataReceived.WaitTimeout(TestWaitTimeout));
    TEST_EQUAL((uint64_t)DataSendCount * sizeof(RawBuffer), ServerContext.BytesReceived);

    TEST_QUIC_SUCCEEDED(Connection.GetStatistics(&ClientStats));
    TEST_EQUAL(ExpectedMtu, ClientStats.SendPathMtu);

    Connection.Shutdown(1);
}
