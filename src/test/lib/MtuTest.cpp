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

static
uint16_t
WaitForSendPathMtu(
    _In_ const MsQuicConnection& Connection,
    _In_ uint16_t ExpectedMtu
    )
{
    const uint32_t PollIntervalMs = 10;
    QUIC_STATISTICS_V2 Stats;
    CxPlatZeroMemory(&Stats, sizeof(Stats));
    for (uint32_t WaitedMs = 0; WaitedMs < TestWaitTimeout; WaitedMs += PollIntervalMs) {
        if (QUIC_FAILED(Connection.GetStatistics(&Stats))) {
            return 0;
        }
        if (Stats.SendPathMtu == ExpectedMtu) {
            break;
        }
        CxPlatSleep(PollIntervalMs);
    }
    return Stats.SendPathMtu;
}

void
QuicTestMtuRetrainAfterLocalAddrChange(const FamilyArgs& Params)
{
    const int Family = Params.Family;

    MsQuicRegistration Registration(true);
    TEST_QUIC_SUCCEEDED(Registration.GetInitStatus());

    const uint16_t MinimumMtu = 1248;
#if defined(QUIC_API_ENABLE_PREVIEW_FEATURES)
    const uint16_t MaximumMtu = UseQTIP ? 1488 : 1500;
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

    MsQuicConnection Connection(Registration);
    TEST_QUIC_SUCCEEDED(Connection.GetInitStatus());
    TEST_QUIC_SUCCEEDED(Connection.Start(ClientConfiguration, ServerLocalAddr.GetFamily(), QUIC_TEST_LOOPBACK_FOR_AF(ServerLocalAddr.GetFamily()), ServerLocalAddr.GetPort()));
    TEST_TRUE(Connection.HandshakeCompleteEvent.WaitTimeout(TestWaitTimeout));
    TEST_TRUE(Connection.HandshakeComplete);

    TEST_EQUAL(MaximumMtu, WaitForSendPathMtu(Connection, MaximumMtu));

    MtuDropHelper ClientDropper(0, ServerLocalAddr.GetPort(), MinimumMtu);

    QuicAddr NewLocalAddr(QuicAddrFamily);
    TEST_QUIC_SUCCEEDED(Connection.SetLocalAddr(NewLocalAddr));

    QUIC_STATISTICS_V2 ClientStats;
    TEST_QUIC_SUCCEEDED(Connection.GetStatistics(&ClientStats));
    TEST_EQUAL(MinimumMtu, ClientStats.SendPathMtu);
}

struct MtuStallContext {
    CxPlatEvent SendCompleteEvent;
    bool SendCanceled {true};

    static QUIC_STATUS StreamCallback(_In_ MsQuicStream* /* Stream */, _In_opt_ void* Context, _Inout_ QUIC_STREAM_EVENT* Event) {
        if (Event->Type == QUIC_STREAM_EVENT_SEND_COMPLETE) {
            auto Ctx = static_cast<MtuStallContext*>(Context);
            Ctx->SendCanceled = Event->SEND_COMPLETE.Canceled != FALSE;
            Ctx->SendCompleteEvent.Set();
        }
        return QUIC_STATUS_SUCCESS;
    }
};

static
void
MtuRetrainAfterSendStall(
    _In_ int Family,
    _In_ bool KeepAlive
    )
{
    const uint16_t MinimumMtu = 1248;
#if defined(QUIC_API_ENABLE_PREVIEW_FEATURES)
    const uint16_t MaximumMtu = UseQTIP ? 1488 : 1500;
#else
    const uint16_t MaximumMtu = 1500;
#endif
    const uint32_t DisconnectTimeoutMs = 2000;
    const uint32_t SendLength = 256 * 1024;

    MtuStallContext Context;
    MsQuicRegistration Registration(true);
    TEST_QUIC_SUCCEEDED(Registration.GetInitStatus());

    MsQuicAlpn Alpn("MsQuicTest");
    MsQuicSettings Settings;
    Settings.SetMinimumMtu(MinimumMtu).SetMaximumMtu(MaximumMtu).SetIdleTimeoutMs(30000).SetDisconnectTimeoutMs(DisconnectTimeoutMs);
    Settings.SetSendBufferingEnabled(false).SetPeerUnidiStreamCount(1);
    if (KeepAlive) {
        Settings.SetKeepAlive(50);
    }

    MsQuicConfiguration ServerConfiguration(Registration, Alpn, Settings, ServerSelfSignedCredConfig);
    TEST_QUIC_SUCCEEDED(ServerConfiguration.GetInitStatus());

    MsQuicCredentialConfig ClientCredConfig;
    MsQuicConfiguration ClientConfiguration(Registration, Alpn, Settings, ClientCredConfig);
    TEST_QUIC_SUCCEEDED(ClientConfiguration.GetInitStatus());

    MsQuicAutoAcceptListener Listener(Registration, ServerConfiguration, MtuSettingsCallback);
    TEST_QUIC_SUCCEEDED(Listener.GetInitStatus());
    QUIC_ADDRESS_FAMILY QuicAddrFamily = (Family == 4) ? QUIC_ADDRESS_FAMILY_INET : QUIC_ADDRESS_FAMILY_INET6;
    QuicAddr ServerLocalAddr(QuicAddrFamily);
    TEST_QUIC_SUCCEEDED(Listener.Start(Alpn, &ServerLocalAddr.SockAddr));
    TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(ServerLocalAddr));

    MsQuicConnection Connection(Registration);
    TEST_QUIC_SUCCEEDED(Connection.GetInitStatus());
    TEST_QUIC_SUCCEEDED(Connection.Start(ClientConfiguration, ServerLocalAddr.GetFamily(), QUIC_TEST_LOOPBACK_FOR_AF(ServerLocalAddr.GetFamily()), ServerLocalAddr.GetPort()));
    TEST_TRUE(Connection.HandshakeCompleteEvent.WaitTimeout(TestWaitTimeout));
    TEST_TRUE(Connection.HandshakeComplete);

    TEST_EQUAL(MaximumMtu, WaitForSendPathMtu(Connection, MaximumMtu));

    QUIC_STATISTICS_V2 Before;
    TEST_QUIC_SUCCEEDED(Connection.GetStatistics(&Before));

    MtuDropHelper ClientDropper(0, ServerLocalAddr.GetPort(), MinimumMtu);

    UniquePtrArray<uint8_t> SendData(new(std::nothrow) uint8_t[SendLength]);
    TEST_NOT_EQUAL(nullptr, SendData.get());
    CxPlatZeroMemory(SendData.get(), SendLength);
    QUIC_BUFFER SendBuffer { SendLength, SendData.get() };

    MsQuicStream Stream(Connection, QUIC_STREAM_OPEN_FLAG_UNIDIRECTIONAL, CleanUpManual, MtuStallContext::StreamCallback, &Context);
    TEST_QUIC_SUCCEEDED(Stream.GetInitStatus());
    TEST_QUIC_SUCCEEDED(Stream.Send(&SendBuffer, 1, QUIC_SEND_FLAG_START | QUIC_SEND_FLAG_FIN));
    TEST_TRUE(Context.SendCompleteEvent.WaitTimeout(DisconnectTimeoutMs * 2));
    TEST_FALSE(Context.SendCanceled);

    QUIC_STATISTICS_V2 ClientStats;
    TEST_QUIC_SUCCEEDED(Connection.GetStatistics(&ClientStats));
    TEST_EQUAL(MinimumMtu, ClientStats.SendPathMtu);
    TEST_TRUE(ClientStats.MaxRtt >= Before.MaxRtt);
}

void
QuicTestMtuRetrainAfterSendStall(const FamilyArgs& Params)
{
    MtuRetrainAfterSendStall(Params.Family, false);
    MtuRetrainAfterSendStall(Params.Family, true);
}
