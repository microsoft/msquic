/*++

    Copyright (c) Microsoft Corporation.
    Licensed under the MIT License.

Abstract:

    Tests handshake related features and functionality.

--*/

#include "precomp.h"
#ifdef QUIC_CLOG
#include "HandshakeTest.cpp.clog.h"
#endif

#include "MsQuicTests.h"

char CurrentWorkingDirectory[MAX_PATH + 1];

QUIC_TEST_DATAPATH_HOOKS DatapathHooks::FuncTable = {
    DatapathHooks::CreateCallback,
    DatapathHooks::GetLocalAddressCallback,
    DatapathHooks::GetRemoteAddressCallback,
    DatapathHooks::ReceiveCallback,
    DatapathHooks::SendCallback
};
DatapathHooks* DatapathHooks::Instance;

void QuicTestInitialize()
{
    DatapathHooks::Instance = new(std::nothrow) DatapathHooks;
}

void QuicTestUninitialize()
{
    delete DatapathHooks::Instance;
    DatapathHooks::Instance = nullptr;
}

#ifdef QUIC_API_ENABLE_PREVIEW_FEATURES

struct ExportKeyingMaterialServerContext {
    //
    // Label, context, and length shared between the server's inline export and
    // the client export so both peers derive comparable material.
    //
    static constexpr uint32_t KmLength = 32;
    static constexpr const char* KmLabel = "EXPORTER-MsQuicTest";
    static constexpr uint8_t KmContext[] = { 1, 2, 3, 4, 5 };

    MsQuicConfiguration* ServerConfiguration;
    UniquePtr<MsQuicConnection>* Server;
    //
    // Signaled once the keying material export completed.
    //
    CxPlatEvent ExportComplete;
    QUIC_STATUS ExportStatus;
    uint8_t Km[KmLength];
};

static
QUIC_STATUS
ExportKeyingMaterialListenerCallback(
    _In_ MsQuicListener* /* Listener */,
    _In_opt_ void* ListenerContext,
    _Inout_ QUIC_LISTENER_EVENT* Event
    )
{
    ExportKeyingMaterialServerContext* Context =
        (ExportKeyingMaterialServerContext*)ListenerContext;
    if (Event->Type == QUIC_LISTENER_EVENT_NEW_CONNECTION) {
        Context->Server->reset(new(std::nothrow) MsQuicConnection(
            Event->NEW_CONNECTION.Connection,
            CleanUpManual,
            [](MsQuicConnection* Connection, void* ConnContext, QUIC_CONNECTION_EVENT* Event) {
                if (Event->Type == QUIC_CONNECTION_EVENT_CONNECTED) {
                    ExportKeyingMaterialServerContext* Context =
                        (ExportKeyingMaterialServerContext*)ConnContext;

                    //
                    // Server must export its keying material while its TLS context is still
                    // alive. The server releases the TLS context immediately after the handshake
                    // completes unless resumption is enabled.
                    //
                    QUIC_KEYING_MATERIAL_CONFIG Config;
                    Config.Label = Context->KmLabel;
                    Config.Context = Context->KmContext;
                    Config.ContextLength = sizeof(Context->KmContext);
                    Config.OutputLength = Context->KmLength;
                    Context->ExportStatus =
                        MsQuic->ConnectionExportKeyingMaterial(
                            *Connection, &Config, Context->Km);
                    Context->ExportComplete.Set();
                }
                return QUIC_STATUS_SUCCESS;
            },
            Context));
        (*Context->Server)->SetConfiguration(*Context->ServerConfiguration);
    }
    return QUIC_STATUS_SUCCESS;
}

//
// Validate peers can export matching keying material after a successful connection.
//
void QuicTestConnectionExportKeyingMaterial()
{
    MsQuicRegistration Registration(true);
    TEST_TRUE(Registration.IsValid());

    MsQuicAlpn Alpn("MsQuicTest");

    MsQuicConfiguration ServerConfiguration(Registration, Alpn, ServerSelfSignedCredConfig);
    TEST_TRUE(ServerConfiguration.IsValid());

    MsQuicCredentialConfig ClientCredConfig;
    MsQuicConfiguration ClientConfiguration(Registration, Alpn, ClientCredConfig);
    TEST_TRUE(ClientConfiguration.IsValid());

    //
    // Establish a connection. The server exports its keying material inline in
    // the CONNECTED callback (see ExportKeyingMaterialListenerCallback).
    //
    ExportKeyingMaterialServerContext ServerContext = {};
    ServerContext.ServerConfiguration = &ServerConfiguration;
    ServerContext.ExportStatus = QUIC_STATUS_INVALID_STATE;

    UniquePtr<MsQuicConnection> Server;
    ServerContext.Server = &Server;

    MsQuicListener Listener(
        Registration, CleanUpManual, ExportKeyingMaterialListenerCallback, &ServerContext);
    TEST_QUIC_SUCCEEDED(Listener.GetInitStatus());

    QuicAddr ServerLocalAddr(QUIC_ADDRESS_FAMILY_INET);
    TEST_QUIC_SUCCEEDED(Listener.Start(Alpn, ServerLocalAddr));
    TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(ServerLocalAddr));

    MsQuicConnection Client(Registration);
    TEST_QUIC_SUCCEEDED(Client.GetInitStatus());
    TEST_QUIC_SUCCEEDED(Client.Start(ClientConfiguration, ServerLocalAddr.GetFamily(), QUIC_TEST_LOOPBACK_FOR_AF(ServerLocalAddr.GetFamily()), ServerLocalAddr.GetPort()));

    TEST_TRUE(Client.HandshakeCompleteEvent.WaitTimeout(TestWaitTimeout));
    TEST_TRUE(Client.HandshakeComplete);
    TEST_TRUE(Server);
    TEST_TRUE(Server->HandshakeCompleteEvent.WaitTimeout(TestWaitTimeout));
    TEST_TRUE(Server->HandshakeComplete);

    //
    // Wait for the server's inline export (which runs after the connection's
    // HandshakeCompleteEvent is signaled) to complete before reading results.
    //
    TEST_TRUE(ServerContext.ExportComplete.WaitTimeout(TestWaitTimeout));

    //
    // The client retains its TLS context after the handshake, so it can export
    // from the app thread. The no-context case and the label/context variations
    // are covered at the TLS layer in TlsTest.ExportKeyingMaterial.
    //
    uint8_t ClientKm[ExportKeyingMaterialServerContext::KmLength];
    QUIC_KEYING_MATERIAL_CONFIG Config;
    Config.Label = ExportKeyingMaterialServerContext::KmLabel;
    Config.Context = ExportKeyingMaterialServerContext::KmContext;
    Config.ContextLength = sizeof(ExportKeyingMaterialServerContext::KmContext);
    Config.OutputLength = ExportKeyingMaterialServerContext::KmLength;

    const QUIC_STATUS ClientExportStatus =
        MsQuic->ConnectionExportKeyingMaterial(Client.Handle, &Config, ClientKm);

#ifdef _KERNEL_MODE
    TEST_QUIC_STATUS(QUIC_STATUS_NOT_SUPPORTED, ServerContext.ExportStatus);
    TEST_QUIC_STATUS(QUIC_STATUS_NOT_SUPPORTED, ClientExportStatus);
#else
    TEST_QUIC_STATUS(QUIC_STATUS_SUCCESS, ServerContext.ExportStatus);
    TEST_QUIC_STATUS(QUIC_STATUS_SUCCESS, ClientExportStatus);
    TEST_EQUAL(
        0,
        memcmp(ClientKm, ServerContext.Km, ExportKeyingMaterialServerContext::KmLength));
#endif
}

// Public X25519 test key from RFC 7748 section 6.1 and an RFC 9849 configuration for cover.test.
static constexpr uint8_t TestEchConfigList[] = {
    0x00,0x3d,0xfe,0x0d,0x00,0x39,0x33,0x00,0x20,0x00,0x20,
    0x85,0x20,0xf0,0x09,0x89,0x30,0xa7,0x54,0x74,0x8b,0x7d,0xdc,0xb4,0x3e,0xf7,0x5a,
    0x0d,0xbf,0x3a,0x0d,0x26,0x38,0x1a,0xf4,0xeb,0xa4,0xa9,0x8e,0xaa,0x9b,0x4e,0x6a,
    0x00,0x04,0x00,0x01,0x00,0x01,0x40,0x0a,'c','o','v','e','r','.','t','e','s','t',0x00,0x00
};

static const char TestEchKeys[] =
    "-----BEGIN PRIVATE KEY-----\n"
    "MC4CAQAwBQYDK2VuBCIEIHcHbQpzGKV9PBbBclGyZkXfTC+H68CZKrF3+6UduSwq\n"
    "-----END PRIVATE KEY-----\n"
    "-----BEGIN ECHCONFIG-----\n"
    "AD3+DQA5MwAgACCFIPAJiTCnVHSLfdy0PvdaDb86DSY4GvTrpKmOqptOagAEAAEA\n"
    "AUAKY292ZXIudGVzdAAA\n"
    "-----END ECHCONFIG-----\n";

static const uint8_t TestCoverAlpn[] = {5, 'c', 'o', 'v', 'e', 'r'};

void QuicTestValidateEncryptedClientHello()
{
    BOOLEAN Capable = FALSE;
    uint32_t Size = 0;
    TEST_QUIC_STATUS(QUIC_STATUS_BUFFER_TOO_SMALL,
        MsQuic->GetParam(nullptr, QUIC_PARAM_GLOBAL_TLS_ECH_CAPABLE, &Size, nullptr));
    TEST_EQUAL(sizeof(Capable), Size);
    TEST_QUIC_SUCCEEDED(MsQuic->GetParam(nullptr, QUIC_PARAM_GLOBAL_TLS_ECH_CAPABLE, &Size, &Capable));

    MsQuicRegistration Registration(true);
    TEST_TRUE(Registration.IsValid());
    MsQuicAlpn Alpn("private");
    MsQuicConfiguration Client(Registration, Alpn);
    TEST_TRUE(Client.IsValid());
    MsQuicConfiguration Server(Registration, Alpn, ServerSelfSignedCredConfig);
    TEST_TRUE(Server.IsValid());
    MsQuicAutoAcceptListener Listener(Registration, Server, MsQuicConnection::NoOpCallback);
    TEST_QUIC_SUCCEEDED(Listener.GetInitStatus());
    BOOLEAN Enabled = TRUE;
    TEST_QUIC_SUCCEEDED(Listener.GetParam(QUIC_PARAM_LISTENER_ECH_ENABLED, &Size, &Enabled));
    TEST_FALSE(Enabled);
    Enabled = TRUE;
    const QUIC_STATUS Support = Capable ? QUIC_STATUS_SUCCESS : QUIC_STATUS_NOT_SUPPORTED;
    TEST_QUIC_STATUS(Support, Listener.SetParam(QUIC_PARAM_LISTENER_ECH_ENABLED, sizeof(Enabled), &Enabled));
    Enabled = 2;
    TEST_QUIC_STATUS(QUIC_STATUS_INVALID_PARAMETER,
        Listener.SetParam(QUIC_PARAM_LISTENER_ECH_ENABLED, sizeof(Enabled), &Enabled));
    TEST_QUIC_STATUS(QUIC_STATUS_INVALID_STATE, MsQuic->SetParam(
        Client, QUIC_PARAM_CONFIGURATION_ECH_CONFIG_LIST, sizeof(TestEchConfigList), TestEchConfigList));
    MsQuicCredentialConfig Credentials;
    TEST_QUIC_SUCCEEDED(Client.LoadCredential(&Credentials));

    TEST_QUIC_STATUS(Support, MsQuic->SetParam(
        Client, QUIC_PARAM_CONFIGURATION_ECH_CONFIG_LIST, sizeof(TestEchConfigList), TestEchConfigList));
    TEST_QUIC_STATUS(Support, MsQuic->SetParam(
        Server, QUIC_PARAM_CONFIGURATION_ECH_KEYS, sizeof(TestEchKeys) - 1, TestEchKeys));
    TEST_QUIC_STATUS(Support, MsQuic->SetParam(
        Client, QUIC_PARAM_CONFIGURATION_ECH_OUTER_ALPN, sizeof(TestCoverAlpn), TestCoverAlpn));
    if (Capable) {
        TEST_QUIC_STATUS(QUIC_STATUS_INVALID_PARAMETER, MsQuic->SetParam(
            Server, QUIC_PARAM_CONFIGURATION_ECH_CONFIG_LIST, sizeof(TestEchConfigList), TestEchConfigList));
        TEST_QUIC_STATUS(QUIC_STATUS_INVALID_PARAMETER, MsQuic->SetParam(
            Client, QUIC_PARAM_CONFIGURATION_ECH_KEYS, sizeof(TestEchKeys) - 1, TestEchKeys));
        TEST_QUIC_STATUS(QUIC_STATUS_INVALID_PARAMETER, MsQuic->SetParam(
            Server, QUIC_PARAM_CONFIGURATION_ECH_OUTER_ALPN, sizeof(TestCoverAlpn), TestCoverAlpn));
    }
}

enum class EchHandshake {
    Accepted, CoverAlpn, WrongKey, NoKeys, NoOffer, ListenerAlpnMismatch, ConfigurationAlpnMismatch, UntrustedName, IpLiteral,
    DeferredCertificate, PortableCertificate, ClientCertificate
};

static void TestEchHandshake(EchHandshake Mode)
{
    MsQuicRegistration Registration(true);
    TEST_TRUE(Registration.IsValid());
    MsQuicAlpn Alpn("private");
    MsQuicSettings Settings;
    Settings.SetReliableResetEnabled(true).SetOneWayDelayEnabled(true);
    MsQuicConfiguration Server(Registration,
        Mode == EchHandshake::ConfigurationAlpnMismatch ? MsQuicAlpn("other") : Alpn, Settings,
        Mode == EchHandshake::ClientCertificate ? ServerSelfSignedCredConfigClientAuth : ServerSelfSignedCredConfig);
    //
    // The certificate modes accept an untrusted peer certificate whose failed
    // verify result stays recorded in the TLS session: deferred to the client
    // application, ignored after building the portable chain, or deferred to
    // the server application for the client's certificate.
    //
    MsQuicCredentialConfig ClientCred;
    if (Mode == EchHandshake::UntrustedName) {
        ClientCred.Flags = QUIC_CREDENTIAL_FLAG_CLIENT | QUIC_CREDENTIAL_FLAG_USE_TLS_BUILTIN_CERTIFICATE_VALIDATION;
    } else if (Mode == EchHandshake::DeferredCertificate) {
        ClientCred.Flags = QUIC_CREDENTIAL_FLAG_CLIENT | QUIC_CREDENTIAL_FLAG_USE_TLS_BUILTIN_CERTIFICATE_VALIDATION |
            QUIC_CREDENTIAL_FLAG_DEFER_CERTIFICATE_VALIDATION | QUIC_CREDENTIAL_FLAG_INDICATE_CERTIFICATE_RECEIVED;
    } else if (Mode == EchHandshake::PortableCertificate) {
        ClientCred.Flags |= QUIC_CREDENTIAL_FLAG_INDICATE_CERTIFICATE_RECEIVED | QUIC_CREDENTIAL_FLAG_USE_PORTABLE_CERTIFICATES;
    } else if (Mode == EchHandshake::ClientCertificate) {
        ClientCred = ClientCertCredConfig;
        ClientCred.Flags |= QUIC_CREDENTIAL_FLAG_CLIENT; // Not set for the OpenSSL test certificate files.
    }
    MsQuicConfiguration ClientConfig(Registration, Alpn, Settings, ClientCred);
    TEST_TRUE(Server.IsValid());
    TEST_TRUE(ClientConfig.IsValid());
    if (Mode != EchHandshake::NoOffer) {
        uint8_t Config[sizeof(TestEchConfigList)];
        memcpy(Config, TestEchConfigList, sizeof(Config));
        if (Mode == EchHandshake::WrongKey) {
            Config[11] ^= 0x80;
        }
        TEST_QUIC_SUCCEEDED(MsQuic->SetParam(ClientConfig, QUIC_PARAM_CONFIGURATION_ECH_CONFIG_LIST, sizeof(Config), Config));
    }
    if (Mode != EchHandshake::NoKeys) {
        TEST_QUIC_SUCCEEDED(MsQuic->SetParam(Server, QUIC_PARAM_CONFIGURATION_ECH_KEYS, sizeof(TestEchKeys) - 1, TestEchKeys));
    }
    if (Mode == EchHandshake::CoverAlpn || Mode == EchHandshake::ListenerAlpnMismatch) {
        TEST_QUIC_SUCCEEDED(MsQuic->SetParam(ClientConfig, QUIC_PARAM_CONFIGURATION_ECH_OUTER_ALPN, sizeof(TestCoverAlpn), TestCoverAlpn));
    }
    if (Mode == EchHandshake::CoverAlpn) {
        // Rotation validates each replacement before publishing it to new connections.
        const uint8_t Invalid[] = { 0, 5, 0, 0, 0, 0 };
        TEST_QUIC_STATUS(QUIC_STATUS_INVALID_PARAMETER, MsQuic->SetParam(
            ClientConfig, QUIC_PARAM_CONFIGURATION_ECH_CONFIG_LIST, sizeof(Invalid), Invalid));
        TEST_QUIC_STATUS(QUIC_STATUS_INVALID_PARAMETER, MsQuic->SetParam(
            Server, QUIC_PARAM_CONFIGURATION_ECH_KEYS, sizeof(Invalid), Invalid));
        TEST_QUIC_STATUS(QUIC_STATUS_INVALID_PARAMETER, MsQuic->SetParam(
            ClientConfig, QUIC_PARAM_CONFIGURATION_ECH_OUTER_ALPN, sizeof(Invalid), Invalid));
    }

    struct ServerContext {
        MsQuicConfiguration* Config;
        bool CoverName;
        bool CoverAlpn;
        bool PrivateAlpn;
        unsigned ReliableResetEvents;
        unsigned OneWayDelayEvents;
        bool ReliableResetNegotiated;
        bool BothDelayDirectionsNegotiated;
        QUIC_STATUS NameStatus;
        char InnerName[32];
        uint32_t NameLength;
        CxPlatEvent Connected;
        UniquePtr<MsQuicConnection> Peer;

        static QUIC_STATUS QUIC_API OnConnection(MsQuicConnection* Conn, void* Context, QUIC_CONNECTION_EVENT* Event) {
            auto* Self = static_cast<ServerContext*>(Context);
            if (Event->Type == QUIC_CONNECTION_EVENT_CONNECTED) {
                Self->NameLength = sizeof(Self->InnerName);
                Self->NameStatus = Conn->GetParam(QUIC_PARAM_TLS_ECH_INNER_SERVER_NAME, &Self->NameLength, Self->InnerName);
                Self->PrivateAlpn = Event->CONNECTED.NegotiatedAlpnLength == sizeof("private") - 1 &&
                    memcmp(Event->CONNECTED.NegotiatedAlpn, "private", sizeof("private") - 1) == 0;
                Self->Connected.Set();
            } else if (Event->Type == QUIC_CONNECTION_EVENT_RELIABLE_RESET_NEGOTIATED) {
                ++Self->ReliableResetEvents;
                Self->ReliableResetNegotiated = Event->RELIABLE_RESET_NEGOTIATED.IsNegotiated;
            } else if (Event->Type == QUIC_CONNECTION_EVENT_ONE_WAY_DELAY_NEGOTIATED) {
                ++Self->OneWayDelayEvents;
                Self->BothDelayDirectionsNegotiated = Event->ONE_WAY_DELAY_NEGOTIATED.SendNegotiated &&
                    Event->ONE_WAY_DELAY_NEGOTIATED.ReceiveNegotiated;
            }
            return QUIC_STATUS_SUCCESS;
        }

        static QUIC_STATUS QUIC_API OnListener(MsQuicListener*, void* Context, QUIC_LISTENER_EVENT* Event) {
            if (Event->Type != QUIC_LISTENER_EVENT_NEW_CONNECTION) {
                return QUIC_STATUS_SUCCESS;
            }
            auto* Self = static_cast<ServerContext*>(Context);
            const auto* Info = Event->NEW_CONNECTION.Info;
            Self->CoverName = Info->ServerNameLength == sizeof("cover.test") - 1 &&
                memcmp(Info->ServerName, "cover.test", sizeof("cover.test") - 1) == 0;
            Self->CoverAlpn = Info->ClientAlpnListLength == sizeof(TestCoverAlpn) &&
                memcmp(Info->ClientAlpnList, TestCoverAlpn, sizeof(TestCoverAlpn)) == 0;
            Self->Peer.reset(new(std::nothrow) MsQuicConnection(
                Event->NEW_CONNECTION.Connection, CleanUpManual, OnConnection, Self));
            if (!Self->Peer) {
                return QUIC_STATUS_OUT_OF_MEMORY;
            }
            QUIC_STATUS Status = Self->Peer->SetConfiguration(*Self->Config);
            if (QUIC_FAILED(Status)) {
                Self->Peer->Handle = nullptr; // The listener retains ownership on rejection.
                Self->Peer.reset(nullptr);
            }
            return Status;
        }
    } Result = {};
    Result.Config = &Server;
    MsQuicListener Listener(Registration, CleanUpManual, ServerContext::OnListener, &Result);
    BOOLEAN Enabled = TRUE;
    TEST_QUIC_SUCCEEDED(Listener.SetParam(QUIC_PARAM_LISTENER_ECH_ENABLED, sizeof(Enabled), &Enabled));
    QuicAddr Address(QUIC_ADDRESS_FAMILY_INET);
    QuicAddrSetToLoopback(&Address.SockAddr);
    TEST_QUIC_SUCCEEDED(Listener.Start(Mode == EchHandshake::ListenerAlpnMismatch ? MsQuicAlpn("cover") : Alpn, Address));
    TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(Address));
    MsQuicConnection Client(Registration);
    TEST_QUIC_SUCCEEDED(Client.SetRemoteAddr(Address));
    const char* Name = Mode == EchHandshake::UntrustedName ? "wrong.invalid" :
        Mode == EchHandshake::IpLiteral ? "127.0.0.1" : "localhost";
    uint32_t Size = 0;
    TEST_QUIC_STATUS(QUIC_STATUS_INVALID_STATE, Client.GetParam(QUIC_PARAM_TLS_ECH_INNER_SERVER_NAME, &Size, nullptr));
    TEST_QUIC_SUCCEEDED(Client.Start(ClientConfig, Address.GetFamily(), Name, Address.GetPort()));
    TEST_TRUE(Client.HandshakeCompleteEvent.WaitTimeout(TestWaitTimeout));
    const bool ExpectConnected =
        Mode == EchHandshake::Accepted || Mode == EchHandshake::CoverAlpn || Mode == EchHandshake::NoOffer ||
        Mode == EchHandshake::DeferredCertificate || Mode == EchHandshake::PortableCertificate ||
        Mode == EchHandshake::ClientCertificate;
    if (!ExpectConnected) {
        TEST_FALSE(Client.HandshakeComplete);
        if (Mode == EchHandshake::WrongKey || Mode == EchHandshake::NoKeys) {
            TEST_QUIC_STATUS(QUIC_STATUS_TLS_ALERT(121), Client.TransportShutdownStatus); // ech_required
        } else if (Mode == EchHandshake::ListenerAlpnMismatch || Mode == EchHandshake::ConfigurationAlpnMismatch) {
            TEST_QUIC_STATUS(QUIC_STATUS_ALPN_NEG_FAILURE, Client.TransportShutdownStatus);
        }
        return;
    }
    TEST_TRUE(Client.HandshakeComplete);
    TEST_TRUE(Result.Connected.WaitTimeout(TestWaitTimeout));
    TEST_TRUE(Result.PrivateAlpn);
    TEST_EQUAL(1u, Result.ReliableResetEvents);
    TEST_EQUAL(1u, Result.OneWayDelayEvents);
    TEST_TRUE(Result.ReliableResetNegotiated);
    TEST_TRUE(Result.BothDelayDirectionsNegotiated);
    TEST_EQUAL((Mode == EchHandshake::CoverAlpn), Result.CoverAlpn);
    TEST_EQUAL((Mode != EchHandshake::NoOffer), Result.CoverName);
    if (Mode == EchHandshake::NoOffer) {
        TEST_QUIC_STATUS(QUIC_STATUS_INVALID_STATE, Result.NameStatus);
    } else {
        TEST_QUIC_SUCCEEDED(Result.NameStatus);
        TEST_EQUAL(strlen(Name), Result.NameLength);
        TEST_EQUAL(0, memcmp(Name, Result.InnerName, Result.NameLength));
        TEST_QUIC_STATUS(QUIC_STATUS_BUFFER_TOO_SMALL, Client.GetParam(QUIC_PARAM_TLS_ECH_INNER_SERVER_NAME, &Size, nullptr));
        TEST_EQUAL(strlen(Name), Size);
        char InnerName[32];
        TEST_QUIC_SUCCEEDED(Client.GetParam(QUIC_PARAM_TLS_ECH_INNER_SERVER_NAME, &Size, InnerName));
        TEST_EQUAL(0, memcmp(Name, InnerName, Size));
    }
}

void QuicTestEncryptedClientHelloRejectionCertificate(const QUIC_CREDENTIAL_CONFIG& ServerCred)
{
    MsQuicRegistration Registration(true);
    MsQuicAlpn Alpn("private");
    MsQuicConfiguration Server(Registration, Alpn, ServerCred);
    MsQuicCredentialConfig ClientCred(QUIC_CREDENTIAL_FLAG_CLIENT);
    if (ServerCred.Type == QUIC_CREDENTIAL_TYPE_CERTIFICATE_FILE) {
        ClientCred.Flags |= QUIC_CREDENTIAL_FLAG_USE_TLS_BUILTIN_CERTIFICATE_VALIDATION |
            QUIC_CREDENTIAL_FLAG_SET_CA_CERTIFICATE_FILE;
        ClientCred.CaCertificateFile = ServerCred.CertificateFile->CertificateFile;
    }
    MsQuicConfiguration ClientConfig(Registration, Alpn, ClientCred);
    TEST_TRUE(Server.IsValid());
    TEST_TRUE(ClientConfig.IsValid());
    MsQuicAutoAcceptListener Listener(Registration, Server, MsQuicConnection::NoOpCallback);
    QuicAddr Address(QUIC_ADDRESS_FAMILY_INET);
    QuicAddrSetToLoopback(&Address.SockAddr);
    TEST_QUIC_SUCCEEDED(Listener.Start(Alpn, Address));
    TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(Address));

    uint8_t Config[sizeof(TestEchConfigList)];
    memcpy(Config, TestEchConfigList, sizeof(Config));
    uint32_t Size = sizeof(Config);
    const bool PublicNameMatchCases[] = { false, true };
    for (bool PublicNameMatches : PublicNameMatchCases) {
        if (PublicNameMatches) {
            // Replace cover.test with localhost and shorten the name, ECHConfig and ECHConfigList vectors.
            constexpr size_t NameOffset = sizeof(Config) - 2 - (sizeof("cover.test") - 1);
            static_assert(sizeof("localhost") + 1 == sizeof("cover.test"));
            memcpy(Config + NameOffset, "localhost", sizeof("localhost"));
            --Config[NameOffset - 1];
            --Config[5];
            --Config[1];
            --Size;
        }
        TEST_QUIC_SUCCEEDED(MsQuic->SetParam(ClientConfig, QUIC_PARAM_CONFIGURATION_ECH_CONFIG_LIST, Size, Config));
        MsQuicConnection Client(Registration);
        TEST_QUIC_SUCCEEDED(Client.SetRemoteAddr(Address));
        TEST_QUIC_SUCCEEDED(Client.Start(ClientConfig, Address.GetFamily(),
            PublicNameMatches ? "private.invalid" : "localhost", Address.GetPort()));
        TEST_TRUE(Client.HandshakeCompleteEvent.WaitTimeout(TestWaitTimeout));
        TEST_FALSE(Client.HandshakeComplete);
        TEST_QUIC_STATUS(PublicNameMatches ? QUIC_STATUS_TLS_ALERT(121) : QUIC_STATUS_BAD_CERTIFICATE,
            Client.TransportShutdownStatus);
    }
}

static void TestEchResumption()
{
    MsQuicRegistration Registration(true);
    MsQuicAlpn Alpn("private");
    MsQuicSettings Settings;
    Settings.SetServerResumptionLevel(QUIC_SERVER_RESUME_AND_ZERORTT);
    MsQuicConfiguration Server(Registration, Alpn, Settings, ServerSelfSignedCredConfig);
    MsQuicCredentialConfig ClientCred(
        QUIC_CREDENTIAL_FLAG_CLIENT | QUIC_CREDENTIAL_FLAG_USE_TLS_BUILTIN_CERTIFICATE_VALIDATION |
        QUIC_CREDENTIAL_FLAG_DEFER_CERTIFICATE_VALIDATION | QUIC_CREDENTIAL_FLAG_INDICATE_CERTIFICATE_RECEIVED);
    MsQuicConfiguration Client(Registration, Alpn, ClientCred);
    TEST_TRUE(Server.IsValid());
    TEST_TRUE(Client.IsValid());
    TEST_QUIC_SUCCEEDED(MsQuic->SetParam(Server, QUIC_PARAM_CONFIGURATION_ECH_KEYS, sizeof(TestEchKeys) - 1, TestEchKeys));
    TEST_QUIC_SUCCEEDED(MsQuic->SetParam(Client, QUIC_PARAM_CONFIGURATION_ECH_CONFIG_LIST, sizeof(TestEchConfigList), TestEchConfigList));
    MsQuicAutoAcceptListener Listener(Registration, Server, MsQuicConnection::SendResumptionCallback);
    BOOLEAN Enabled = TRUE;
    TEST_QUIC_SUCCEEDED(Listener.SetParam(QUIC_PARAM_LISTENER_ECH_ENABLED, sizeof(Enabled), &Enabled));
    QuicAddr Address(QUIC_ADDRESS_FAMILY_INET);
    QuicAddrSetToLoopback(&Address.SockAddr);
    TEST_QUIC_SUCCEEDED(Listener.Start(Alpn, Address));
    TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(Address));

    MsQuicConnection First(Registration);
    TEST_QUIC_SUCCEEDED(First.SetRemoteAddr(Address));
    TEST_QUIC_SUCCEEDED(First.Start(Client, Address.GetFamily(), "localhost", Address.GetPort()));
    TEST_TRUE(First.ResumptionTicketReceivedEvent.WaitTimeout(TestWaitTimeout));

    // The cover name is unchanged. A different inner name must trigger a full
    // handshake, even though the application accepts the new certificate.
    MsQuicConnection DifferentName(Registration);
    TEST_QUIC_SUCCEEDED(DifferentName.SetRemoteAddr(Address));
    TEST_QUIC_SUCCEEDED(DifferentName.SetResumptionTicket(First.ResumptionTicket, First.ResumptionTicketLength));
    TEST_QUIC_SUCCEEDED(DifferentName.Start(Client, Address.GetFamily(), "other.invalid", Address.GetPort()));
    TEST_TRUE(DifferentName.HandshakeCompleteEvent.WaitTimeout(TestWaitTimeout));
    TEST_TRUE(DifferentName.HandshakeComplete);
    TEST_FALSE(DifferentName.HandshakeResumed);

    QUIC_TLS_SECRETS Secrets = {};
    MsQuicConnection Second(Registration);
    TEST_QUIC_SUCCEEDED(Second.SetParam(QUIC_PARAM_CONN_TLS_SECRETS, sizeof(Secrets), &Secrets));
    TEST_QUIC_SUCCEEDED(Second.SetRemoteAddr(Address));
    TEST_QUIC_SUCCEEDED(Second.SetResumptionTicket(First.ResumptionTicket, First.ResumptionTicketLength));
    TEST_QUIC_SUCCEEDED(Second.Start(Client, Address.GetFamily(), "localhost", Address.GetPort()));
    TEST_TRUE(Second.HandshakeCompleteEvent.WaitTimeout(TestWaitTimeout));
    TEST_TRUE(Second.HandshakeComplete);
    TEST_TRUE(Second.HandshakeResumed);
    TEST_TRUE(Secrets.IsSet.ClientTrafficSecret0);
    TEST_FALSE(Secrets.IsSet.ClientEarlyTrafficSecret);
}

static void TestEchListenerRouting()
{
    struct Observation {
        CxPlatEvent Indicated;
        uint32_t QuicVersion;
        bool CoverMatched;
    };
    auto Callback = [](MsQuicListener*, void* Context, QUIC_LISTENER_EVENT* Event) -> QUIC_STATUS {
        if (Event->Type == QUIC_LISTENER_EVENT_NEW_CONNECTION) {
            auto* Result = static_cast<Observation*>(Context);
            Result->QuicVersion = Event->NEW_CONNECTION.Info->QuicVersion;
            Result->CoverMatched = Event->NEW_CONNECTION.Info->NegotiatedAlpnLength != 0;
            Result->Indicated.Set();
            return QUIC_STATUS_CONNECTION_REFUSED;
        }
        return QUIC_STATUS_SUCCESS;
    };
    struct Route {
        const char* FirstAlpn;
        BOOLEAN FirstEch;
        const char* SecondAlpn;
        BOOLEAN SecondEch;
        uint8_t ExpectedListener;
        bool CoverMatched;
        uint32_t ExpectedVersion;
    };
    const Route Cases[] = {
        {"cover", FALSE, nullptr, FALSE, 1, true, QUIC_VERSION_2},
        {"other", FALSE, nullptr, FALSE, 0, false, 0},
        {"cover", FALSE, "private", TRUE, 1, true, QUIC_VERSION_2},
        {"other", FALSE, "cover", TRUE, 2, true, QUIC_VERSION_1},
        {"other", FALSE, "private", TRUE, 2, false, QUIC_VERSION_1},
        {"first", TRUE, "second", TRUE, 0, false, 0}
    };

    MsQuicRegistration Registration(true);
    TEST_TRUE(Registration.IsValid());
    MsQuicConfiguration ClientConfig(Registration, MsQuicAlpn("cover"), MsQuicCredentialConfig());
    TEST_TRUE(ClientConfig.IsValid());
    BOOLEAN Enabled = TRUE;
    ClearGlobalVersionListScope ClearVersions;
    TEST_QUIC_SUCCEEDED(MsQuic->SetParam(
        nullptr, QUIC_PARAM_GLOBAL_VERSION_NEGOTIATION_ENABLED, sizeof(Enabled), &Enabled));
    const uint32_t Versions[] = {QUIC_VERSION_1_H, QUIC_VERSION_2_H};
    TEST_QUIC_SUCCEEDED(ClientConfig.SetVersionSettings(MsQuicVersionSettings(Versions, ARRAYSIZE(Versions))));
    TEST_QUIC_SUCCEEDED(ClientConfig.SetVersionNegotiationExtEnabled());
    TEST_QUIC_SUCCEEDED(MsQuic->SetParam(
        ClientConfig, QUIC_PARAM_CONFIGURATION_ECH_CONFIG_LIST, sizeof(TestEchConfigList), TestEchConfigList));

    for (const Route& Case : Cases) {
        Observation First = {}, Second = {};
        MsQuicListener FirstListener(Registration, CleanUpManual, Callback, &First);
        MsQuicListener SecondListener(Registration, CleanUpManual, Callback, &Second);
        BOOLEAN Value = TRUE;
        uint32_t Size = sizeof(Value);
        TEST_QUIC_SUCCEEDED(FirstListener.GetParam(QUIC_PARAM_LISTENER_ECH_ENABLED, &Size, &Value));
        TEST_FALSE(Value);
        TEST_QUIC_SUCCEEDED(FirstListener.SetParam(QUIC_PARAM_LISTENER_ECH_ENABLED, sizeof(BOOLEAN), &Case.FirstEch));
        QuicAddr Address(QUIC_ADDRESS_FAMILY_INET);
        QuicAddrSetToLoopback(&Address.SockAddr);
        TEST_QUIC_SUCCEEDED(FirstListener.Start(MsQuicAlpn(Case.FirstAlpn), Address));
        TEST_QUIC_STATUS(QUIC_STATUS_INVALID_STATE, FirstListener.SetParam(
            QUIC_PARAM_LISTENER_ECH_ENABLED, sizeof(Enabled), &Enabled));
        TEST_QUIC_SUCCEEDED(FirstListener.GetLocalAddr(Address));
        if (Case.SecondAlpn != nullptr) {
            TEST_QUIC_SUCCEEDED(SecondListener.SetParam(QUIC_PARAM_LISTENER_ECH_ENABLED, sizeof(BOOLEAN), &Case.SecondEch));
            TEST_QUIC_SUCCEEDED(SecondListener.Start(MsQuicAlpn(Case.SecondAlpn), Address));
        }
        MsQuicConnection Client(Registration);
        TEST_QUIC_SUCCEEDED(Client.SetRemoteAddr(Address));
        TEST_QUIC_SUCCEEDED(Client.Start(ClientConfig, Address.GetFamily(), "localhost", Address.GetPort()));
        TEST_TRUE(Client.HandshakeCompleteEvent.WaitTimeout(TestWaitTimeout));
        TEST_FALSE(Client.HandshakeComplete);
        TEST_EQUAL((Case.ExpectedListener == 1), First.Indicated.WaitTimeout(0));
        TEST_EQUAL((Case.ExpectedListener == 2), Second.Indicated.WaitTimeout(0));
        if (Case.ExpectedListener != 0) {
            const auto& Result = Case.ExpectedListener == 1 ? First : Second;
            TEST_EQUAL(Case.CoverMatched, Result.CoverMatched);
            TEST_EQUAL(Case.ExpectedVersion, Result.QuicVersion);
        }
    }
}

void QuicTestConnectionEncryptedClientHello()
{
    const EchHandshake Cases[] = {
        EchHandshake::Accepted, EchHandshake::CoverAlpn, EchHandshake::WrongKey, EchHandshake::NoKeys,
        EchHandshake::NoOffer, EchHandshake::ListenerAlpnMismatch, EchHandshake::ConfigurationAlpnMismatch,
        EchHandshake::UntrustedName, EchHandshake::IpLiteral, EchHandshake::DeferredCertificate,
        EchHandshake::PortableCertificate, EchHandshake::ClientCertificate
    };
    for (auto Case : Cases) {
        TestEchHandshake(Case);
    }
    TestEchListenerRouting();
    TestEchResumption();
}
#endif // QUIC_API_ENABLE_PREVIEW_FEATURES

void
QuicTestPrimeResumption(
    _In_ QUIC_ADDRESS_FAMILY QuicAddrFamily,
    _In_ MsQuicRegistration& Registration,
    _In_ MsQuicConfiguration& ServerConfiguration,
    _In_ MsQuicConfiguration& ClientConfiguration,
    _Out_ QUIC_BUFFER** ResumptionTicket
    )
{
    TestScopeLogger logScope("PrimeResumption");
    *ResumptionTicket = nullptr;

    struct PrimeResumption {
        CxPlatEvent ShutdownEvent;
        MsQuicConnection* Connection {nullptr};

        static QUIC_STATUS ConnCallback(_In_ MsQuicConnection* Conn, _In_opt_ void* Context, _Inout_ QUIC_CONNECTION_EVENT* Event) {
            PrimeResumption* Ctx = static_cast<PrimeResumption*>(Context);
            Ctx->Connection = Conn;
            if (Event->Type == QUIC_CONNECTION_EVENT_SHUTDOWN_COMPLETE) {
                Ctx->Connection = nullptr;
                Ctx->ShutdownEvent.Set();
            } else if (Event->Type == QUIC_CONNECTION_EVENT_CONNECTED) {
                MsQuic->ConnectionSendResumptionTicket(Conn->Handle, QUIC_SEND_RESUMPTION_FLAG_FINAL, 0, nullptr);
            }
            return QUIC_STATUS_SUCCESS;
        }
    };

    PrimeResumption Context;
    MsQuicAutoAcceptListener Listener(Registration, ServerConfiguration, PrimeResumption::ConnCallback, &Context);
    TEST_TRUE(Listener.IsValid());

    QuicAddr ServerLocalAddr;
    TEST_QUIC_SUCCEEDED(Listener.Start("MsQuicTest"));
    TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(ServerLocalAddr));

    {
        TestConnection Client(Registration);
        TEST_TRUE(Client.IsValid());

        if (UseDuoNic) {
            QuicAddr RemoteAddr{QuicAddrFamily, ServerLocalAddr.GetPort()};
            QuicAddrSetToDuoNic(&RemoteAddr.SockAddr);
            TEST_QUIC_SUCCEEDED(Client.SetRemoteAddr(RemoteAddr));
        }

        TEST_QUIC_SUCCEEDED(
            Client.Start(
                ClientConfiguration,
                QuicAddrGetFamily(&ServerLocalAddr.SockAddr),
                QUIC_LOCALHOST_FOR_AF(QuicAddrFamily),
                ServerLocalAddr.GetPort()));
        if (Client.WaitForConnectionComplete()) {
            TEST_TRUE(Client.GetIsConnected());
            *ResumptionTicket = Client.WaitForResumptionTicket();
            if (*ResumptionTicket == nullptr) {
                TEST_FAILURE("Failed to prime resumption ticket.");
            }
        }

        TEST_NOT_EQUAL(nullptr, Context.Connection);
        Client.Shutdown(QUIC_CONNECTION_SHUTDOWN_FLAG_SILENT, 0);
        Context.Connection->Shutdown(0, QUIC_CONNECTION_SHUTDOWN_FLAG_SILENT);
        Context.ShutdownEvent.WaitTimeout(2000);
    }
}

_Function_class_(NEW_CONNECTION_CALLBACK)
static
bool
QUIC_API
ListenerAcceptConnection(
    _In_ TestListener* Listener,
    _In_ HQUIC ConnectionHandle
    )
{
    ServerAcceptContext* AcceptContext = (ServerAcceptContext*)Listener->Context;
    AcceptContext->NewConnection->reset(new(std::nothrow) TestConnection(ConnectionHandle, (NEW_STREAM_CALLBACK_HANDLER)AcceptContext->NewStreamHandler));
    if (*AcceptContext->NewConnection == nullptr || !(*AcceptContext->NewConnection)->IsValid()) {
        TEST_FAILURE("Failed to accept new TestConnection.");
        AcceptContext->NewConnection->reset(nullptr);
        return false;
    }
    (*AcceptContext->NewConnection)->SetExpectedCustomTicketValidationResult(AcceptContext->ExpectedCustomTicketValidationResult);
    (*AcceptContext->NewConnection)->SetAsyncCustomValidationResult(AcceptContext->AsyncCustomCertValidation);
    if (AcceptContext->IsCustomCertValidationResultSet) {
        (*AcceptContext->NewConnection)->SetExpectedCustomValidationResult(AcceptContext->CustomCertValidationResult);
    }
    (*AcceptContext->NewConnection)->SetHasRandomLoss(Listener->GetHasRandomLoss());
    if (AcceptContext->ExpectedTransportCloseStatus != QUIC_STATUS_SUCCESS) {
        (*AcceptContext->NewConnection)->SetExpectedTransportCloseStatus(
            AcceptContext->ExpectedTransportCloseStatus);
    }
    if (AcceptContext->ExpectedClientCertValidationResultCount > 0) {
        for (unsigned i = 0; i < AcceptContext->ExpectedClientCertValidationResultCount; i++) {
            (*AcceptContext->NewConnection)->AddExpectedClientCertValidationResult(
                AcceptContext->ExpectedClientCertValidationResult[i]);
        }
    }
    if (AcceptContext->PeerCertEventReturnStatus != QUIC_STATUS_SUCCESS) {
        (*AcceptContext->NewConnection)->SetPeerCertEventReturnStatus(
            AcceptContext->PeerCertEventReturnStatus);
    }
    if (AcceptContext->TlsSecrets != NULL) {
        auto Status = (*AcceptContext->NewConnection)->SetTlsSecrets(AcceptContext->TlsSecrets);
        if (QUIC_FAILED(Status)) {
            TEST_FAILURE("SetParam(QUIC_PARAM_CONN_TLS_SECRETS) returned 0x%x", Status);
            return false;
        }
    }
    CxPlatEventSet(AcceptContext->NewConnectionReady);
    return true;
}

void
QuicTestConnect(
    _In_ int Family,
    _In_ bool ServerStatelessRetry,
    _In_ bool ClientUsesOldVersion,
    _In_ bool MultipleALPNs,
    _In_ bool GreaseQuicBitEnabled,
    _In_ QUIC_TEST_ASYNC_CONFIG_MODE AsyncConfiguration,
    _In_ bool MultiPacketClientInitial,
    _In_ QUIC_TEST_RESUMPTION_MODE SessionResumption,
    _In_ uint8_t RandomLossPercentage
    )
{
    QUIC_ADDRESS_FAMILY QuicAddrFamily = (Family == 4) ? QUIC_ADDRESS_FAMILY_INET : QUIC_ADDRESS_FAMILY_INET6;
    MsQuicRegistration Registration;
    bool AsyncTicketValidation = SessionResumption == QUIC_TEST_RESUMPTION_ENABLED_ASYNC ||
                                 SessionResumption == QUIC_TEST_RESUMPTION_REJECTED_BY_SERVER_APP_ASYNC;
    TEST_TRUE(Registration.IsValid());

    MsQuicAlpn Alpn1("MsQuicTest");
    MsQuicAlpn Alpn2("MsQuicTest2", "MsQuicTest");

    QUIC_TLS_SECRETS ClientSecrets{}, ServerSecrets{};

    MsQuicSettings Settings;
    Settings.SetPeerBidiStreamCount(4);
    Settings.SetGreaseQuicBitEnabled(GreaseQuicBitEnabled);
    if (RandomLossPercentage != 0) {
        Settings.SetIdleTimeoutMs(30000);
        Settings.SetDisconnectTimeoutMs(30000);
        Settings.SetInitialRttMs(50);
    } else {
        Settings.SetIdleTimeoutMs(10000);
    }
    if (SessionResumption != QUIC_TEST_RESUMPTION_DISABLED) {
        Settings.SetServerResumptionLevel(QUIC_SERVER_RESUME_ONLY);
    }

    MsQuicConfiguration ServerConfiguration(Registration, Alpn2, Settings, ServerSelfSignedCredConfig);
    TEST_TRUE(ServerConfiguration.IsValid());

    MsQuicCredentialConfig ClientCredConfig;
    MsQuicConfiguration ClientConfiguration(Registration, Alpn1, Settings, ClientCredConfig);
    TEST_TRUE(ClientConfiguration.IsValid());

    QUIC_TICKET_KEY_CONFIG GoodKey;
    CxPlatZeroMemory(&GoodKey, sizeof(GoodKey));
    GoodKey.MaterialLength = 64;

    QUIC_TICKET_KEY_CONFIG BadKey;
    CxPlatZeroMemory(&BadKey, sizeof(BadKey));
    BadKey.MaterialLength = 64;
    BadKey.Material[0] = 0xFF;

    if (SessionResumption == QUIC_TEST_RESUMPTION_REJECTED) {
        TEST_QUIC_SUCCEEDED(ServerConfiguration.SetTicketKey(&GoodKey));
    }

    QUIC_BUFFER* ResumptionTicket = nullptr;
    if (SessionResumption != QUIC_TEST_RESUMPTION_DISABLED) {
        QuicTestPrimeResumption(
            QuicAddrFamily,
            Registration,
            ServerConfiguration,
            ClientConfiguration,
            &ResumptionTicket);
        if (!ResumptionTicket) {
            return;
        }
    }

    StatelessRetryHelper RetryHelper(ServerStatelessRetry);
    PrivateTransportHelper TpHelper(MultiPacketClientInitial, !!ResumptionTicket);
    RandomLossHelper LossHelper(RandomLossPercentage);

    if (SessionResumption == QUIC_TEST_RESUMPTION_REJECTED) {
        TEST_QUIC_SUCCEEDED(ServerConfiguration.SetTicketKey(&BadKey));
    }
    UniquePtr<TestConnection> Server;
    TestListener Listener(
        Registration,
        ListenerAcceptConnection,
        (AsyncConfiguration ? (HQUIC)nullptr : (HQUIC)ServerConfiguration));
    TEST_TRUE(Listener.IsValid());
    Listener.SetHasRandomLoss(RandomLossPercentage != 0);

    QuicAddr ServerLocalAddr(QuicAddrFamily);
    TEST_QUIC_SUCCEEDED(Listener.Start(MultipleALPNs ? Alpn2 : Alpn1, &ServerLocalAddr.SockAddr));
    TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(ServerLocalAddr));

    ServerAcceptContext ServerAcceptCtx(&Server);
    if (AsyncTicketValidation) {
        ServerAcceptCtx.ExpectedCustomTicketValidationResult = QUIC_STATUS_PENDING;
    } else {
        if (SessionResumption == QUIC_TEST_RESUMPTION_ENABLED) {
            ServerAcceptCtx.ExpectedCustomTicketValidationResult = QUIC_STATUS_SUCCESS;
        } else if (SessionResumption == QUIC_TEST_RESUMPTION_REJECTED_BY_SERVER_APP) {
            ServerAcceptCtx.ExpectedCustomTicketValidationResult = QUIC_STATUS_INTERNAL_ERROR;
        }
    }

    Listener.Context = &ServerAcceptCtx;

    {
        TestConnection Client(Registration);
        TEST_TRUE(Client.IsValid());
        Client.SetSslKeyLogFilePath();
        Client.SetHasRandomLoss(RandomLossPercentage != 0);

        if (ClientUsesOldVersion) {
            TEST_QUIC_SUCCEEDED(
                Client.SetQuicVersion(OLD_SUPPORTED_VERSION));
        }

        if (MultiPacketClientInitial) {
            TEST_QUIC_SUCCEEDED(
                Client.SetTestTransportParameter(&TpHelper));
        }

        if (SessionResumption != QUIC_TEST_RESUMPTION_DISABLED) {
            Client.SetResumptionTicket(ResumptionTicket);
            CXPLAT_FREE(ResumptionTicket, QUIC_POOL_TEST);
            Client.SetExpectedResumed(SessionResumption == QUIC_TEST_RESUMPTION_ENABLED ||
                                      SessionResumption == QUIC_TEST_RESUMPTION_ENABLED_ASYNC);
        }

        if (UseDuoNic) {
            QuicAddr RemoteAddr{QuicAddrGetFamily(&ServerLocalAddr.SockAddr), ServerLocalAddr.GetPort()};
            QuicAddrSetToDuoNic(&RemoteAddr.SockAddr);
            TEST_QUIC_SUCCEEDED(Client.SetRemoteAddr(RemoteAddr));
        }

        TEST_QUIC_SUCCEEDED(
            Client.Start(
                ClientConfiguration,
                QuicAddrFamily,
                QUIC_LOCALHOST_FOR_AF(QuicAddrFamily),
                ServerLocalAddr.GetPort()));

        if (AsyncConfiguration || AsyncTicketValidation) {
            if (!CxPlatEventWaitWithTimeout(ServerAcceptCtx.NewConnectionReady, TestWaitTimeout)) {
                TEST_FAILURE("Timed out waiting for server accept.");
            } else if (Server == nullptr) {
                TEST_FAILURE("Failed to accept server connection.");
            } else {
                if (AsyncConfiguration) {
                    if (AsyncConfiguration == QUIC_TEST_ASYNC_CONFIG_DELAYED) {
                        CxPlatSleep(1000);
                    }
                    TEST_QUIC_SUCCEEDED(
                        Server->SetConfiguration(ServerConfiguration));
                }
                if (AsyncTicketValidation) {
                    CxPlatSleep(1000);
                    TEST_QUIC_SUCCEEDED(Server->SetCustomTicketValidationResult(SessionResumption == QUIC_TEST_RESUMPTION_ENABLED_ASYNC));
                }
            }
        }

        if (!Client.WaitForConnectionComplete()) {
            return;
        }
        TEST_TRUE(Client.GetIsConnected());

        // After handshake, check and see if we have cached the TTL of the handshake packet.
        if (QuitTestIsFeatureSupported(CXPLAT_DATAPATH_FEATURE_TTL)) {
            TEST_TRUE(Client.GetStatistics().HandshakeHopLimitTTL > 0);
        } else {
            TEST_EQUAL(Client.GetStatistics().HandshakeHopLimitTTL, 0);
        }

        TEST_NOT_EQUAL(nullptr, Server);
        Server->SetSslKeyLogFilePath();
        if (!Server->WaitForConnectionComplete()) {
            return;
        }
        TEST_TRUE(Server->GetIsConnected());

        ClientSecrets = Client.GetTlsSecrets();
        ServerSecrets = Server->GetTlsSecrets();

        TEST_EQUAL(
            ServerSecrets.IsSet.ClientRandom,
            ClientSecrets.IsSet.ClientRandom);
        TEST_TRUE(
            !memcmp(
                ServerSecrets.ClientRandom,
                ClientSecrets.ClientRandom,
                sizeof(ServerSecrets.ClientRandom)));

        TEST_EQUAL(ServerSecrets.SecretLength, ClientSecrets.SecretLength);
        TEST_TRUE(ServerSecrets.SecretLength <= QUIC_TLS_SECRETS_MAX_SECRET_LEN);

        TEST_EQUAL(
            ServerSecrets.IsSet.ClientHandshakeTrafficSecret,
            ClientSecrets.IsSet.ClientHandshakeTrafficSecret);
        TEST_TRUE(
            !memcmp(
                ServerSecrets.ClientHandshakeTrafficSecret,
                ClientSecrets.ClientHandshakeTrafficSecret,
                ServerSecrets.SecretLength));

        TEST_EQUAL(
            ServerSecrets.IsSet.ServerHandshakeTrafficSecret,
            ClientSecrets.IsSet.ServerHandshakeTrafficSecret);
        TEST_TRUE(
            !memcmp(
                ServerSecrets.ServerHandshakeTrafficSecret,
                ClientSecrets.ServerHandshakeTrafficSecret,
                ServerSecrets.SecretLength));

        TEST_EQUAL(
            ServerSecrets.IsSet.ClientTrafficSecret0,
            ClientSecrets.IsSet.ClientTrafficSecret0);
        TEST_TRUE(
            !memcmp(
                ServerSecrets.ClientTrafficSecret0,
                ClientSecrets.ClientTrafficSecret0,
                ServerSecrets.SecretLength));

        TEST_EQUAL(
            ServerSecrets.IsSet.ServerTrafficSecret0,
            ClientSecrets.IsSet.ServerTrafficSecret0);
        TEST_TRUE(
            !memcmp(
                ServerSecrets.ServerTrafficSecret0,
                ClientSecrets.ServerTrafficSecret0,
                ServerSecrets.SecretLength));

        uint8_t ClientOrigCid[32], ServerOrigCid[32];
        uint32_t ClientOrigCidLen, ServerOrigCidLen;
        TEST_QUIC_SUCCEEDED(Client.GetOrigDestCid(ClientOrigCid, ClientOrigCidLen));
        TEST_QUIC_SUCCEEDED(Server->GetOrigDestCid(ServerOrigCid, ServerOrigCidLen));
        TEST_EQUAL(ClientOrigCidLen, ServerOrigCidLen);
        TEST_TRUE(!memcmp(ClientOrigCid, ServerOrigCid, ClientOrigCidLen));

        if (ClientUsesOldVersion) {
            TEST_EQUAL(Server->GetQuicVersion(), OLD_SUPPORTED_VERSION);
        } else {
            TEST_EQUAL(Server->GetQuicVersion(), LATEST_SUPPORTED_VERSION);
        }

        if (ServerStatelessRetry) {
            TEST_TRUE(Client.GetStatistics().StatelessRetry);
        }

        if (SessionResumption == QUIC_TEST_RESUMPTION_ENABLED ||
            SessionResumption == QUIC_TEST_RESUMPTION_ENABLED_ASYNC) {
            TEST_TRUE(Client.GetResumed());
            TEST_TRUE(Server->GetResumed());
        } else if (SessionResumption == QUIC_TEST_RESUMPTION_REJECTED ||
                   SessionResumption == QUIC_TEST_RESUMPTION_REJECTED_BY_SERVER_APP ||
                   SessionResumption == QUIC_TEST_RESUMPTION_REJECTED_BY_SERVER_APP_ASYNC) {
            TEST_FALSE(Client.GetResumed());
            TEST_FALSE(Server->GetResumed());
        }

        TEST_EQUAL(
            Server->GetPeerBidiStreamCount(),
            Client.GetLocalBidiStreamCount());

        if (GreaseQuicBitEnabled) {
            TEST_TRUE(Client.GetStatistics().GreaseBitNegotiated);
            TEST_TRUE(Server->GetStatistics().GreaseBitNegotiated);
        }

        if (RandomLossPercentage == 0) {
            //
            // Don't worry about graceful shutdown if we have random
            // loss. It will likely just result in the maximum wait
            // timeout, causing the test to run longer.
            //
            Client.Shutdown(QUIC_CONNECTION_SHUTDOWN_FLAG_NONE, QUIC_TEST_NO_ERROR);
            if (!Client.WaitForShutdownComplete()) {
                return;
            }

            TEST_FALSE(Client.GetPeerClosed());
            TEST_FALSE(Client.GetTransportClosed());
        }
    }

    if (RandomLossPercentage == 0) {
        Server->WaitForPeerClose();
        TEST_TRUE(Server->GetPeerClosed());
        TEST_EQUAL(Server->GetPeerCloseErrorCode(), QUIC_TEST_NO_ERROR);
    } else {
        Server->Shutdown(QUIC_CONNECTION_SHUTDOWN_FLAG_SILENT, 0);
    }
}

void
QuicTestConnect_Connect(
    const HandshakeArgs& Params
    )
{
    QuicTestConnect(
        Params.Family,
        Params.ServerStatelessRetry,
        false,
        Params.MultipleALPNs,
        Params.GreaseQuicBitExtension,
        QUIC_TEST_ASYNC_CONFIG_DISABLED,
        Params.MultiPacketClientInitial,
        QUIC_TEST_RESUMPTION_DISABLED,
        0 // RandomLossPercentage
        );
}

void
QuicTestConnect_Resume(
    const HandshakeArgs& Params
    )
{
    QuicTestConnect(
        Params.Family,
        Params.ServerStatelessRetry,
        false,
        Params.MultipleALPNs,
        Params.GreaseQuicBitExtension,
        QUIC_TEST_ASYNC_CONFIG_DISABLED,
        Params.MultiPacketClientInitial,
        QUIC_TEST_RESUMPTION_ENABLED,
        0 // RandomLossPercentage
        );
}

void
QuicTestConnect_ResumeAsync(
    const HandshakeArgs& Params
    )
{
    QuicTestConnect(
        Params.Family,
        Params.ServerStatelessRetry,
        false,
        Params.MultipleALPNs,
        Params.GreaseQuicBitExtension,
        QUIC_TEST_ASYNC_CONFIG_DISABLED,
        Params.MultiPacketClientInitial,
        QUIC_TEST_RESUMPTION_ENABLED_ASYNC,
        0 // RandomLossPercentage
        );
}

void
QuicTestConnect_ResumeRejection(
    const HandshakeArgs& Params
    )
{
    QuicTestConnect(
        Params.Family,
        Params.ServerStatelessRetry,
        false,
        Params.MultipleALPNs,
        Params.GreaseQuicBitExtension,
        QUIC_TEST_ASYNC_CONFIG_DISABLED,
        Params.MultiPacketClientInitial,
        QUIC_TEST_RESUMPTION_REJECTED,
        0 // RandomLossPercentage
        );
}

void
QuicTestConnect_ResumeRejectionByServerApp(
    const HandshakeArgs& Params
    )
{
    QuicTestConnect(
        Params.Family,
        Params.ServerStatelessRetry,
        false,
        Params.MultipleALPNs,
        Params.GreaseQuicBitExtension,
        QUIC_TEST_ASYNC_CONFIG_DISABLED,
        Params.MultiPacketClientInitial,
        QUIC_TEST_RESUMPTION_REJECTED_BY_SERVER_APP,
        0 // RandomLossPercentage
        );
}

void
QuicTestConnect_ResumeRejectionByServerAppAsync(
    const HandshakeArgs& Params
    )
{
    QuicTestConnect(
        Params.Family,
        Params.ServerStatelessRetry,
        false,
        Params.MultipleALPNs,
        Params.GreaseQuicBitExtension,
        QUIC_TEST_ASYNC_CONFIG_DISABLED,
        Params.MultiPacketClientInitial,
        QUIC_TEST_RESUMPTION_REJECTED_BY_SERVER_APP_ASYNC,
        0 // RandomLossPercentage
        );
}

void
QuicTestConnect_OldVersion(
    const HandshakeArgs& Params
    )
{
    QuicTestConnect(
        Params.Family,
        Params.ServerStatelessRetry,
        true,
        Params.MultipleALPNs,
        Params.GreaseQuicBitExtension,
        QUIC_TEST_ASYNC_CONFIG_DISABLED,
        Params.MultiPacketClientInitial,
        QUIC_TEST_RESUMPTION_DISABLED,
        0 // RandomLossPercentage
        );
}

void
QuicTestConnect_RandomLoss(
    const HandshakeArgs4& Params
    )
{
    QuicTestConnect(
        Params.Family,
        Params.ServerStatelessRetry,
        false,  // ClientUsesOldVersion
        false,  // MultipleALPNs
        false,  // GreaseQuicBitExtension
        QUIC_TEST_ASYNC_CONFIG_DISABLED,
        Params.MultiPacketClientInitial,
        QUIC_TEST_RESUMPTION_DISABLED,
        Params.RandomLossPercentage
        );
}

void
QuicTestConnect_RandomLossResume(
    const HandshakeArgs4& Params
    )
{
    QuicTestConnect(
        Params.Family,
        Params.ServerStatelessRetry,
        false,  // ClientUsesOldVersion
        false,  // MultipleALPNs
        false,  // GreaseQuicBitExtension
        QUIC_TEST_ASYNC_CONFIG_DISABLED,
        Params.MultiPacketClientInitial,
        QUIC_TEST_RESUMPTION_ENABLED,
        Params.RandomLossPercentage
        );
}

void
QuicTestConnect_RandomLossResumeRejection(
    const HandshakeArgs4& Params
    )
{
    QuicTestConnect(
        Params.Family,
        Params.ServerStatelessRetry,
        false,  // ClientUsesOldVersion
        false,  // MultipleALPNs
        false,  // GreaseQuicBitExtension
        QUIC_TEST_ASYNC_CONFIG_DISABLED,
        Params.MultiPacketClientInitial,
        QUIC_TEST_RESUMPTION_REJECTED,
        Params.RandomLossPercentage
        );
}

void
QuicTestConnect_AsyncSecurityConfig(
    const HandshakeArgs& Params
    )
{
    QuicTestConnect(
        Params.Family,
        Params.ServerStatelessRetry,
        false,
        Params.MultipleALPNs,
        Params.GreaseQuicBitExtension,
        QUIC_TEST_ASYNC_CONFIG_ENABLED,
        Params.MultiPacketClientInitial,
        QUIC_TEST_RESUMPTION_DISABLED,
        0 // RandomLossPercentage
        );
}

void
QuicTestConnect_AsyncSecurityConfig_Delayed(
    const HandshakeArgs& Params
    )
{
    QuicTestConnect(
        Params.Family,
        Params.ServerStatelessRetry,
        false,
        Params.MultipleALPNs,
        Params.GreaseQuicBitExtension,
        QUIC_TEST_ASYNC_CONFIG_DELAYED,
        Params.MultiPacketClientInitial,
        QUIC_TEST_RESUMPTION_DISABLED,
        0 // RandomLossPercentage
        );
}

struct RebindContext {
    bool Connected {false};
    CxPlatEvent HandshakeCompleteEvent;
    CxPlatEvent PeerAddrChangedEvent;
    QuicAddr PeerAddr;
    static QUIC_STATUS ConnCallback(_In_ MsQuicConnection*, _In_opt_ void* Context, _Inout_ QUIC_CONNECTION_EVENT* Event) {
        auto This = static_cast<RebindContext*>(Context);
        if (Event->Type == QUIC_CONNECTION_EVENT_SHUTDOWN_COMPLETE) {
            This->PeerAddrChangedEvent.Set();
            This->HandshakeCompleteEvent.Set();
        } else if (Event->Type == QUIC_CONNECTION_EVENT_CONNECTED) {
            This->Connected = true;
            This->HandshakeCompleteEvent.Set();
        } else if (Event->Type == QUIC_CONNECTION_EVENT_PEER_ADDRESS_CHANGED) {
            This->PeerAddr.SockAddr = *Event->PEER_ADDRESS_CHANGED.Address;
            This->PeerAddrChangedEvent.Set();
        }
        return QUIC_STATUS_SUCCESS;
    }
};

void
QuicTestNatPortRebind(
    _In_ int Family,
    _In_ uint16_t KeepAlivePaddingSize
    )
{
    RebindContext Context;
    MsQuicRegistration Registration(true);
    TEST_TRUE(Registration.IsValid());

    MsQuicConfiguration ServerConfiguration(Registration, "MsQuicTest", ServerSelfSignedCredConfig);
    TEST_TRUE(ServerConfiguration.IsValid());

    MsQuicCredentialConfig ClientCredConfig;
    MsQuicConfiguration ClientConfiguration(Registration, "MsQuicTest", ClientCredConfig);
    TEST_TRUE(ClientConfiguration.IsValid());

    MsQuicAutoAcceptListener Listener(Registration, ServerConfiguration, RebindContext::ConnCallback, &Context);
    TEST_QUIC_SUCCEEDED(Listener.GetInitStatus());
    QUIC_ADDRESS_FAMILY QuicAddrFamily = (Family == 4) ? QUIC_ADDRESS_FAMILY_INET : QUIC_ADDRESS_FAMILY_INET6;
    QuicAddr ServerLocalAddr(QuicAddrFamily);
    TEST_QUIC_SUCCEEDED(Listener.Start("MsQuicTest", &ServerLocalAddr.SockAddr));
    TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(ServerLocalAddr));

    MsQuicConnection Connection(Registration);
    TEST_QUIC_SUCCEEDED(Connection.GetInitStatus());

    TEST_QUIC_SUCCEEDED(Connection.Start(ClientConfiguration, ServerLocalAddr.GetFamily(), QUIC_TEST_LOOPBACK_FOR_AF(ServerLocalAddr.GetFamily()), ServerLocalAddr.GetPort()));
    TEST_TRUE(Connection.HandshakeCompleteEvent.WaitTimeout(TestWaitTimeout));
    TEST_TRUE(Context.HandshakeCompleteEvent.WaitTimeout(TestWaitTimeout));
    TEST_TRUE(Context.Connected);
    CxPlatSleep(10);

    QuicAddr OrigLocalAddr;
    TEST_QUIC_SUCCEEDED(Connection.GetLocalAddr(OrigLocalAddr));
    ReplaceAddressHelper AddrHelper(OrigLocalAddr.SockAddr);

    // Skip the port if it collides with the server's port,
    // the ReplaceAddressHelper can't simulate a NAT rebind in that case.
    do {
        AddrHelper.IncrementPort();
    } while (QuicAddrGetPort(&AddrHelper.New) == ServerLocalAddr.GetPort());

    if (KeepAlivePaddingSize) {
        Connection.SetKeepAlivePadding(KeepAlivePaddingSize);
    }
    Connection.SetSettings(MsQuicSettings{}.SetKeepAlive(25));

    TEST_TRUE(Context.PeerAddrChangedEvent.WaitTimeout(TestWaitTimeout))
    TEST_TRUE(QuicAddrCompare(&AddrHelper.New, &Context.PeerAddr.SockAddr));

    Connection.Shutdown(1);
}

void
QuicTestNatAddrRebind(
    _In_ int Family,
    _In_ uint16_t KeepAlivePaddingSize,
    _In_ bool RebindDatapathAddr
    )
{
    RebindContext Context;
    MsQuicRegistration Registration(true);
    TEST_TRUE(Registration.IsValid());

    MsQuicConfiguration ServerConfiguration(Registration, "MsQuicTest", ServerSelfSignedCredConfig);
    TEST_TRUE(ServerConfiguration.IsValid());

    MsQuicCredentialConfig ClientCredConfig;
    MsQuicConfiguration ClientConfiguration(Registration, "MsQuicTest", ClientCredConfig);
    TEST_TRUE(ClientConfiguration.IsValid());

    MsQuicAutoAcceptListener Listener(Registration, ServerConfiguration, RebindContext::ConnCallback, &Context);
    TEST_QUIC_SUCCEEDED(Listener.GetInitStatus());
    QUIC_ADDRESS_FAMILY QuicAddrFamily = (Family == 4) ? QUIC_ADDRESS_FAMILY_INET : QUIC_ADDRESS_FAMILY_INET6;
    QuicAddr ServerLocalAddr(QuicAddrFamily);
    TEST_QUIC_SUCCEEDED(Listener.Start("MsQuicTest", &ServerLocalAddr.SockAddr));
    TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(ServerLocalAddr));

    MsQuicConnection Connection(Registration);
    TEST_QUIC_SUCCEEDED(Connection.GetInitStatus());

    TEST_QUIC_SUCCEEDED(Connection.Start(ClientConfiguration, ServerLocalAddr.GetFamily(), QUIC_TEST_LOOPBACK_FOR_AF(ServerLocalAddr.GetFamily()), ServerLocalAddr.GetPort()));
    TEST_TRUE(Connection.HandshakeCompleteEvent.WaitTimeout(TestWaitTimeout));
    TEST_TRUE(Context.HandshakeCompleteEvent.WaitTimeout(TestWaitTimeout));
    TEST_TRUE(Context.Connected);
    CxPlatSleep(10);

    QuicAddr OrigLocalAddr;
    TEST_QUIC_SUCCEEDED(Connection.GetLocalAddr(OrigLocalAddr));
    ReplaceAddressHelper AddrHelper(OrigLocalAddr.SockAddr, OrigLocalAddr.SockAddr);

    if (RebindDatapathAddr) {
        QuicAddrFromString(UseDuoNic ? ((Family == AF_INET) ? "127.0.0.1" : "::1") : ((Family == AF_INET) ? "192.168.1.11" : "fc00::1:11"),
                           OrigLocalAddr.GetPort(),
                           &AddrHelper.New);
    } else {
        AddrHelper.IncrementAddr();
    }
    if (KeepAlivePaddingSize) {
        Connection.SetKeepAlivePadding(KeepAlivePaddingSize);
    }
    Connection.SetSettings(MsQuicSettings{}.SetKeepAlive(1));

    TEST_TRUE(Context.PeerAddrChangedEvent.WaitTimeout(TestWaitTimeout))
    TEST_TRUE(QuicAddrCompare(&AddrHelper.New, &Context.PeerAddr.SockAddr));

    Connection.Shutdown(1);
}

void
QuicTestNatPortRebind_NoPadding(
    const FamilyArgs& Params
    )
{
    QuicTestNatPortRebind(Params.Family, 0);
}

void
QuicTestNatPortRebind_WithPadding(
    const RebindPaddingArgs& Params
    )
{
    QuicTestNatPortRebind(Params.Family, Params.Padding);
}

void
QuicTestNatAddrRebind_NoPadding(
    const FamilyArgs& Params
    )
{
    QuicTestNatAddrRebind(Params.Family, 0, FALSE);
}

void
QuicTestNatAddrRebind_WithPadding(
    const RebindPaddingArgs& Params
    )
{
    QuicTestNatAddrRebind(Params.Family, Params.Padding, FALSE);
}

void
QuicTestPathValidationTimeout(
    const FamilyArgs& Params
    )
{
    const int Family = Params.Family;
    MsQuicRegistration Registration;
    TEST_TRUE(Registration.IsValid());

    MsQuicAlpn Alpn("MsQuicTest");

    MsQuicSettings Settings;
    Settings.SetIdleTimeoutMs(10000);

    MsQuicConfiguration ServerConfiguration(Registration, Alpn, Settings, ServerSelfSignedCredConfig);
    TEST_TRUE(ServerConfiguration.IsValid());

    MsQuicCredentialConfig ClientCredConfig;
    MsQuicConfiguration ClientConfiguration(Registration, Alpn, Settings, ClientCredConfig);
    TEST_TRUE(ClientConfiguration.IsValid());

    {
        UniquePtr<TestConnection> Server;
        TestListener Listener(Registration, ListenerAcceptConnection, ServerConfiguration);
        TEST_TRUE(Listener.IsValid());

        QUIC_ADDRESS_FAMILY QuicAddrFamily = (Family == 4) ? QUIC_ADDRESS_FAMILY_INET : QUIC_ADDRESS_FAMILY_INET6;
        QuicAddr ServerLocalAddr(QuicAddrFamily);
        TEST_QUIC_SUCCEEDED(Listener.Start(Alpn, &ServerLocalAddr.SockAddr));
        TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(ServerLocalAddr));

        {
            ServerAcceptContext ServerAcceptCtx(&Server);
            Listener.Context = &ServerAcceptCtx;

            {
                TestConnection Client(Registration);
                TEST_TRUE(Client.IsValid());

                TEST_QUIC_SUCCEEDED(
                    Client.Start(
                        ClientConfiguration,
                        QuicAddrFamily,
                        QUIC_TEST_LOOPBACK_FOR_AF(QuicAddrFamily),
                        ServerLocalAddr.GetPort()));

                if (!Client.WaitForConnectionComplete()) {
                    return;
                }
                TEST_TRUE(Client.GetIsConnected());

                TEST_NOT_EQUAL(nullptr, Server);
                if (!Server->WaitForConnectionComplete()) {
                    return;
                }
                TEST_TRUE(Server->GetIsConnected());

                Server->SetExpectedTransportCloseStatus(QUIC_STATUS_CONNECTION_TIMEOUT);
                TEST_QUIC_SUCCEEDED(Server->SetDisconnectTimeout(1000)); // ms

                QuicAddr OrigLocalAddr;
                TEST_QUIC_SUCCEEDED(Client.GetLocalAddr(OrigLocalAddr));
                QuicAddr NewLocalAddr(OrigLocalAddr, 1);
                CxPlatSleep(200);

                ReplaceAddressThenDropHelper AddrHelper(OrigLocalAddr.SockAddr, NewLocalAddr.SockAddr, 1);
                TEST_FALSE(Client.GetIsShutdown());
                Client.SetKeepAlive(25);

                CxPlatSleep(200);
                Client.Shutdown(QUIC_CONNECTION_SHUTDOWN_FLAG_SILENT, QUIC_TEST_NO_ERROR);
            }

            if (Server) {
                Server->WaitForShutdownComplete();
            }
        }
    }
}

struct PathValidationContext {
    bool Connected {false};
    QUIC_STATUS TransportCloseStatus {QUIC_STATUS_SUCCESS};
    CxPlatEvent HandshakeCompleteEvent;
    CxPlatEvent ShutdownEvent;
    static QUIC_STATUS ConnCallback(
        _In_ MsQuicConnection*,
        _In_opt_ void* Context,
        _Inout_ QUIC_CONNECTION_EVENT* Event
        ) {
        auto This = static_cast<PathValidationContext*>(Context);
        switch (Event->Type) {
        case QUIC_CONNECTION_EVENT_CONNECTED:
            This->Connected = true;
            This->HandshakeCompleteEvent.Set();
            break;
        case QUIC_CONNECTION_EVENT_SHUTDOWN_INITIATED_BY_TRANSPORT:
            This->TransportCloseStatus = Event->SHUTDOWN_INITIATED_BY_TRANSPORT.Status;
            break;
        case QUIC_CONNECTION_EVENT_SHUTDOWN_COMPLETE:
            This->ShutdownEvent.Set();
            This->HandshakeCompleteEvent.Set();
            break;
        default:
            break;
        }
        return QUIC_STATUS_SUCCESS;
    }
};

//
// Verifies that when all paths fail validation the connection closes with
// QUIC_STATUS_UNREACHABLE.
//
void
QuicTestPathValidationLastPathClose(
    const FamilyArgs& Params
    )
{
    const int Family = Params.Family;
    PathValidationContext Context;

    MsQuicRegistration Registration(true);
    TEST_TRUE(Registration.IsValid());

    MsQuicSettings Settings;
    Settings.SetIdleTimeoutMs(10000).SetInitialRttMs(100);

    MsQuicConfiguration ServerConfiguration(Registration, "MsQuicTest", Settings, ServerSelfSignedCredConfig);
    TEST_TRUE(ServerConfiguration.IsValid());

    MsQuicCredentialConfig ClientCredConfig;
    MsQuicConfiguration ClientConfiguration(Registration, "MsQuicTest", Settings, ClientCredConfig);
    TEST_TRUE(ClientConfiguration.IsValid());

    MsQuicAutoAcceptListener Listener(
        Registration, ServerConfiguration,
        PathValidationContext::ConnCallback, &Context);
    TEST_QUIC_SUCCEEDED(Listener.GetInitStatus());
    QUIC_ADDRESS_FAMILY QuicAddrFamily =
        (Family == 4) ? QUIC_ADDRESS_FAMILY_INET : QUIC_ADDRESS_FAMILY_INET6;
    QuicAddr ServerLocalAddr(QuicAddrFamily);
    TEST_QUIC_SUCCEEDED(Listener.Start("MsQuicTest", &ServerLocalAddr.SockAddr));
    TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(ServerLocalAddr));

    MsQuicConnection Connection(Registration);
    TEST_QUIC_SUCCEEDED(Connection.GetInitStatus());

    TEST_QUIC_SUCCEEDED(
        Connection.Start(
            ClientConfiguration,
            ServerLocalAddr.GetFamily(),
            QUIC_TEST_LOOPBACK_FOR_AF(ServerLocalAddr.GetFamily()),
            ServerLocalAddr.GetPort()));
    TEST_TRUE(Connection.HandshakeCompleteEvent.WaitTimeout(TestWaitTimeout));
    TEST_TRUE(Context.HandshakeCompleteEvent.WaitTimeout(TestWaitTimeout));
    TEST_TRUE(Context.Connected);

    QuicAddr OrigLocalAddr;
    TEST_QUIC_SUCCEEDED(Connection.GetLocalAddr(OrigLocalAddr));
    QuicAddr NewLocalAddr(OrigLocalAddr, 1);

    //
    // Rewrite the client's address then drop all traffic. Both
    // old and new paths will fail validation.
    //
    ReplaceAddressThenDropHelper AddrHelper(
        OrigLocalAddr.SockAddr, NewLocalAddr.SockAddr, 1);
    Connection.SetSettings(MsQuicSettings{}.SetKeepAlive(25));

    //
    // The server should close with UNREACHABLE when the last
    // path's validation fails.
    //
    TEST_TRUE(Context.ShutdownEvent.WaitTimeout(TestWaitTimeout));
    TEST_EQUAL(Context.TransportCloseStatus, QUIC_STATUS_UNREACHABLE);

    Connection.Shutdown(QUIC_TEST_NO_ERROR, QUIC_CONNECTION_SHUTDOWN_FLAG_SILENT);
}

void
QuicTestChangeMaxStreamID(
    const FamilyArgs& Params
    )
{
    const int Family = Params.Family;
    MsQuicRegistration Registration;
    TEST_TRUE(Registration.IsValid());

    MsQuicAlpn Alpn("MsQuicTest");

    MsQuicSettings Settings;
    Settings.SetIdleTimeoutMs(10000);

    MsQuicConfiguration ServerConfiguration(Registration, Alpn, Settings, ServerSelfSignedCredConfig);
    TEST_TRUE(ServerConfiguration.IsValid());

    MsQuicCredentialConfig ClientCredConfig;
    MsQuicConfiguration ClientConfiguration(Registration, Alpn, Settings, ClientCredConfig);
    TEST_TRUE(ClientConfiguration.IsValid());

    {
        UniquePtr<TestConnection> Server;
        TestListener Listener(Registration, ListenerAcceptConnection, ServerConfiguration);
        TEST_TRUE(Listener.IsValid());

        QUIC_ADDRESS_FAMILY QuicAddrFamily = (Family == 4) ? QUIC_ADDRESS_FAMILY_INET : QUIC_ADDRESS_FAMILY_INET6;
        QuicAddr ServerLocalAddr(QuicAddrFamily);
        TEST_QUIC_SUCCEEDED(Listener.Start(Alpn, &ServerLocalAddr.SockAddr));
        TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(ServerLocalAddr));


        {
            ServerAcceptContext ServerAcceptCtx(&Server);
            Listener.Context = &ServerAcceptCtx;

            {
                TestConnection Client(Registration);
                TEST_TRUE(Client.IsValid());

                TEST_QUIC_SUCCEEDED(
                    Client.Start(
                        ClientConfiguration,
                        QuicAddrFamily,
                        QUIC_TEST_LOOPBACK_FOR_AF(QuicAddrFamily),
                        ServerLocalAddr.GetPort()));

                if (!Client.WaitForConnectionComplete()) {
                    return;
                }
                TEST_TRUE(Client.GetIsConnected());

                TEST_NOT_EQUAL(nullptr, Server);
                if (!Server->WaitForConnectionComplete()) {
                    return;
                }
                TEST_TRUE(Server->GetIsConnected());

                TEST_EQUAL(
                    Server->GetPeerBidiStreamCount(),
                    Client.GetLocalBidiStreamCount());

                TEST_QUIC_SUCCEEDED(Client.SetPeerBidiStreamCount(101));
                TEST_EQUAL(101, Client.GetPeerBidiStreamCount());
                CxPlatSleep(100);
                TEST_EQUAL(101, Server->GetLocalBidiStreamCount());

                TEST_QUIC_SUCCEEDED(Server->SetPeerBidiStreamCount(100));
                TEST_EQUAL(100, Server->GetPeerBidiStreamCount());
                CxPlatSleep(100);
                TEST_EQUAL(100, Client.GetLocalBidiStreamCount());

                Client.Shutdown(QUIC_CONNECTION_SHUTDOWN_FLAG_NONE, QUIC_TEST_NO_ERROR);
                if (!Client.WaitForShutdownComplete()) {
                    return;
                }

                TEST_FALSE(Client.GetPeerClosed());
                TEST_FALSE(Client.GetTransportClosed());
            }

            TEST_TRUE(Server->GetPeerClosed());
            TEST_EQUAL(Server->GetPeerCloseErrorCode(), QUIC_TEST_NO_ERROR);
        }
    }
}

void
QuicTestConnectAndIdle(
    const bool& EnableKeepAlive
    )
{
    MsQuicRegistration Registration;
    TEST_TRUE(Registration.IsValid());

    MsQuicAlpn Alpn("MsQuicTest");

    MsQuicSettings Settings;
    Settings.SetIdleTimeoutMs(3000);

    MsQuicConfiguration ServerConfiguration(Registration, Alpn, Settings, ServerSelfSignedCredConfig);
    TEST_TRUE(ServerConfiguration.IsValid());

    MsQuicCredentialConfig ClientCredConfig;
    MsQuicConfiguration ClientConfiguration(Registration, Alpn, Settings, ClientCredConfig);
    TEST_TRUE(ClientConfiguration.IsValid());

    {
        UniquePtr<TestConnection> Server;
        TestListener Listener(Registration, ListenerAcceptConnection, ServerConfiguration);
        TEST_TRUE(Listener.IsValid());
        TEST_QUIC_SUCCEEDED(Listener.Start(Alpn));

        QuicAddr ServerLocalAddr;
        TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(ServerLocalAddr));

        {
            ServerAcceptContext ServerAcceptCtx(&Server);
            Listener.Context = &ServerAcceptCtx;

            {
                TestConnection Client(Registration);
                TEST_TRUE(Client.IsValid());

                if (!EnableKeepAlive) {
                    Client.SetExpectedTransportCloseStatus(QUIC_STATUS_CONNECTION_IDLE);
                }

                TEST_QUIC_SUCCEEDED(
                    Client.Start(
                        ClientConfiguration,
                        QUIC_ADDRESS_FAMILY_UNSPEC,
                        QUIC_TEST_LOOPBACK_FOR_AF(
                            QuicAddrGetFamily(&ServerLocalAddr.SockAddr)),
                        ServerLocalAddr.GetPort()));

                if (!Client.WaitForConnectionComplete()) {
                    return;
                }
                TEST_TRUE(Client.GetIsConnected());

                TEST_NOT_EQUAL(nullptr, Server);
                if (!EnableKeepAlive) {
                    Server->SetExpectedTransportCloseStatus(QUIC_STATUS_CONNECTION_IDLE);
                }
                if (!Server->WaitForConnectionComplete()) {
                    return;
                }
                TEST_TRUE(Server->GetIsConnected());

                if (EnableKeepAlive) {
                    TEST_QUIC_SUCCEEDED(Client.SetKeepAlive(1000));
                }

                CxPlatSleep(4000); // Wait for the first idle period to expire.

                if (EnableKeepAlive) {
                    TEST_FALSE(Client.GetIsShutdown());
                    TEST_FALSE(Server->GetIsShutdown());

                    Client.Shutdown(QUIC_CONNECTION_SHUTDOWN_FLAG_NONE, QUIC_TEST_NO_ERROR);
                    if (!Client.WaitForShutdownComplete()) {
                        return;
                    }

                    TEST_FALSE(Client.GetPeerClosed());
                    TEST_FALSE(Client.GetTransportClosed());

#if !QUIC_SEND_FAKE_LOSS
                    TEST_TRUE(Server->GetPeerClosed());
                    TEST_EQUAL(Server->GetPeerCloseErrorCode(), QUIC_TEST_NO_ERROR);
#endif
                } else {
                    TEST_TRUE(Client.GetIsShutdown());
                    TEST_TRUE(Server->GetIsShutdown());
                    TEST_TRUE(Client.GetTransportClosed());
                    TEST_TRUE(Server->GetTransportClosed());
                }
            }
        }
    }
}

void
QuicTestCustomServerCertificateValidation(
    const CustomCertValidationArgs& Params
    )
{
    const bool AcceptCert = Params.AcceptCert;
    const bool AsyncValidation = Params.AsyncValidation;

    MsQuicRegistration Registration;
    TEST_TRUE(Registration.IsValid());

    MsQuicAlpn Alpn("MsQuicTest");

    MsQuicSettings Settings;
    Settings.SetIdleTimeoutMs(3000);

    MsQuicConfiguration ServerConfiguration(Registration, Alpn, Settings, ServerSelfSignedCredConfig);
    TEST_TRUE(ServerConfiguration.IsValid());

    MsQuicCredentialConfig ClientCredConfig(QUIC_CREDENTIAL_FLAG_CLIENT | QUIC_CREDENTIAL_FLAG_NO_CERTIFICATE_VALIDATION | QUIC_CREDENTIAL_FLAG_INDICATE_CERTIFICATE_RECEIVED);
    MsQuicConfiguration ClientConfiguration(Registration, Alpn, Settings, ClientCredConfig);
    TEST_TRUE(ClientConfiguration.IsValid());

    {
        UniquePtr<TestConnection> Server;
        TestListener Listener(Registration, ListenerAcceptConnection, ServerConfiguration);
        TEST_TRUE(Listener.IsValid());
        TEST_QUIC_SUCCEEDED(Listener.Start(Alpn));

        QuicAddr ServerLocalAddr;
        TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(ServerLocalAddr));

        {
            ServerAcceptContext ServerAcceptCtx(&Server);
            if (!AcceptCert) {
                ServerAcceptCtx.ExpectedTransportCloseStatus = QUIC_STATUS_BAD_CERTIFICATE;
            }
            Listener.Context = &ServerAcceptCtx;

            {
                TestConnection Client(Registration);
                TEST_TRUE(Client.IsValid());

                Client.SetSslKeyLogFilePath();
                Client.SetExpectedCustomValidationResult(AcceptCert);
                Client.SetAsyncCustomValidationResult(AsyncValidation);
                if (!AcceptCert) {
                    Client.SetExpectedTransportCloseStatus(QUIC_STATUS_BAD_CERTIFICATE);
                }

                TEST_QUIC_SUCCEEDED(
                    Client.Start(
                        ClientConfiguration,
                        QUIC_ADDRESS_FAMILY_UNSPEC,
                        QUIC_TEST_LOOPBACK_FOR_AF(
                            QuicAddrGetFamily(&ServerLocalAddr.SockAddr)),
                        ServerLocalAddr.GetPort()));

                if (AsyncValidation) {
                    CxPlatSleep(1000);
                    TEST_QUIC_SUCCEEDED(Client.SetCustomValidationResult(AcceptCert));
                }

                if (!Client.WaitForConnectionComplete()) {
                    return;
                }
                TEST_EQUAL(AcceptCert, Client.GetIsConnected());

                TEST_NOT_EQUAL(nullptr, Server);
                Server->SetSslKeyLogFilePath();
                if (!Server->WaitForConnectionComplete()) {
                    return;
                }
                TEST_EQUAL(AcceptCert, Server->GetIsConnected());
            }
        }
    }
}

void
NoOpStreamShutdownCallback(
    _In_ TestStream* Stream
    )
{
    UNREFERENCED_PARAMETER(Stream);
}

void
NewStreamCallbackTestFail(
    _In_ TestConnection* Connection,
    _In_ HQUIC StreamHandle,
    _In_ QUIC_STREAM_OPEN_FLAGS Flags
    )
{
    UNREFERENCED_PARAMETER(Connection);
    UNREFERENCED_PARAMETER(Flags);
    MsQuic->StreamClose(StreamHandle);
    TEST_FAILURE("Unexpected new Stream received");
}

void
QuicTestCustomClientCertificateValidation(
    const CustomCertValidationArgs& Params
    )
{
    const bool AcceptCert = Params.AcceptCert;
    const bool AsyncValidation = Params.AsyncValidation;

    MsQuicRegistration Registration;
    TEST_TRUE(Registration.IsValid());

    MsQuicAlpn Alpn("MsQuicTest");

    MsQuicSettings Settings;
    Settings.SetPeerBidiStreamCount(1);
    Settings.SetIdleTimeoutMs(3000);

    MsQuicConfiguration ServerConfiguration(Registration, Alpn, Settings, ServerSelfSignedCredConfigClientAuth);
    TEST_TRUE(ServerConfiguration.IsValid());

    MsQuicConfiguration ClientConfiguration(Registration, Alpn, Settings, ClientCertCredConfig);
    TEST_TRUE(ClientConfiguration.IsValid());

    {
        UniquePtr<TestConnection> Server;
        TestListener Listener(Registration, ListenerAcceptConnection, ServerConfiguration);
        TEST_TRUE(Listener.IsValid());
        TEST_QUIC_SUCCEEDED(Listener.Start(Alpn));

        QuicAddr ServerLocalAddr;
        TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(ServerLocalAddr));

        {
            ServerAcceptContext ServerAcceptCtx(&Server);
            if (!AcceptCert) {
                ServerAcceptCtx.ExpectedTransportCloseStatus = QUIC_STATUS_BAD_CERTIFICATE;
                ServerAcceptCtx.NewStreamHandler = (void*)NewStreamCallbackTestFail;
            }
            ServerAcceptCtx.AsyncCustomCertValidation = AsyncValidation;
            if (!AsyncValidation) {
                ServerAcceptCtx.IsCustomCertValidationResultSet = true;
                ServerAcceptCtx.CustomCertValidationResult = AcceptCert;
            }
            ServerAcceptCtx.AddExpectedClientCertValidationResult(QUIC_STATUS_CERT_UNTRUSTED_ROOT);
            Listener.Context = &ServerAcceptCtx;

            {
                TestConnection Client(Registration);
                TEST_TRUE(Client.IsValid());
                Client.SetSslKeyLogFilePath();

                if (!AcceptCert) {
                    Client.SetExpectedTransportCloseStatus(QUIC_STATUS_BAD_CERTIFICATE);
                }

                UniquePtr<TestStream> ClientStream(
                    TestStream::FromConnectionHandle(
                        Client.GetConnection(),
                        NoOpStreamShutdownCallback,
                        QUIC_STREAM_OPEN_FLAG_NONE));

                TEST_QUIC_SUCCEEDED(ClientStream->Start(QUIC_STREAM_START_FLAG_IMMEDIATE));

                TEST_QUIC_SUCCEEDED(
                    Client.Start(
                        ClientConfiguration,
                        QUIC_ADDRESS_FAMILY_UNSPEC,
                        QUIC_TEST_LOOPBACK_FOR_AF(
                            QuicAddrGetFamily(&ServerLocalAddr.SockAddr)),
                        ServerLocalAddr.GetPort()));

                if (!CxPlatEventWaitWithTimeout(ServerAcceptCtx.NewConnectionReady, TestWaitTimeout)) {
                    TEST_FAILURE("Timed out waiting for server accept.");
                }

                if (AsyncValidation) {
                    CxPlatSleep(2000);
                    TEST_QUIC_SUCCEEDED(Server->SetCustomValidationResult(AcceptCert));
                }

                if (!Client.WaitForConnectionComplete()) {
                    return;
                }
                // In all cases, the client "connects", but in the rejection case, it gets disconnected.
                TEST_TRUE(Client.GetIsConnected());

                TEST_NOT_EQUAL(nullptr, Server);
                Server->SetSslKeyLogFilePath();
                if (!Server->WaitForConnectionComplete()) {
                    return;
                }

                TEST_EQUAL(AcceptCert, Server->GetIsConnected());
            }
        }
    }
}

void
QuicTestCustomServerCertValidationAfterShutdown()
{
    //
    // Client enables async custom server cert validation, shuts down the
    // connection while validation is still pending, and then completes the
    // validation. This used to crash due to a null SourceCids dereference.
    //
    MsQuicRegistration Registration;
    TEST_TRUE(Registration.IsValid());

    MsQuicAlpn Alpn("MsQuicTest");

    MsQuicConfiguration ServerConfiguration(Registration, Alpn, MsQuicSettings{}, ServerSelfSignedCredConfig);
    TEST_TRUE(ServerConfiguration.IsValid());

    MsQuicCredentialConfig ClientCredConfig(QUIC_CREDENTIAL_FLAG_CLIENT | QUIC_CREDENTIAL_FLAG_NO_CERTIFICATE_VALIDATION | QUIC_CREDENTIAL_FLAG_INDICATE_CERTIFICATE_RECEIVED);
    MsQuicConfiguration ClientConfiguration(Registration, Alpn, MsQuicSettings{}, ClientCredConfig);
    TEST_TRUE(ClientConfiguration.IsValid());

    UniquePtr<TestConnection> Server;
    TestListener Listener(Registration, ListenerAcceptConnection, ServerConfiguration);
    TEST_TRUE(Listener.IsValid());
    TEST_QUIC_SUCCEEDED(Listener.Start(Alpn));

    QuicAddr ServerLocalAddr;
    TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(ServerLocalAddr));

    ServerAcceptContext ServerAcceptCtx(&Server);
    ServerAcceptCtx.ExpectedTransportCloseStatus = QUIC_STATUS_USER_CANCELED;
    Listener.Context = &ServerAcceptCtx;

    TestConnection Client(Registration);
    TEST_TRUE(Client.IsValid());

    Client.SetExpectedCustomValidationResult(true);
    Client.SetAsyncCustomValidationResult(true);
    Client.SetExpectedTransportCloseStatus(QUIC_STATUS_USER_CANCELED);

    TEST_QUIC_SUCCEEDED(
        Client.Start(
            ClientConfiguration,
            QUIC_ADDRESS_FAMILY_UNSPEC,
            QUIC_TEST_LOOPBACK_FOR_AF(QuicAddrGetFamily(&ServerLocalAddr.SockAddr)),
            ServerLocalAddr.GetPort()));

    //
    // Wait for the cert validation callback to fire.
    // We configured the callback to defer the validation.
    //
    if (!Client.WaitForPeerCertReceived()) {
        TEST_FAILURE("Timed out waiting for peer certificate.");
        return;
    }

    Client.Shutdown(QUIC_CONNECTION_SHUTDOWN_FLAG_NONE, QUIC_TEST_NO_ERROR);
    if (!Client.WaitForShutdownComplete()) {
        return;
    }

    //
    // Complete the validation after shutdown. This must not crash.
    //
    TEST_QUIC_SUCCEEDED(Client.SetCustomValidationResult(true));
}

void
QuicTestCustomClientCertValidationAfterShutdown()
{
    //
    // Server enables async custom client cert validation, the client
    // disconnects while validation is still pending, and then the server
    // completes the validation. This is the exact scenario from the original
    // kernel crash dump.
    //
    MsQuicRegistration Registration;
    TEST_TRUE(Registration.IsValid());

    MsQuicAlpn Alpn("MsQuicTest");

    MsQuicConfiguration ServerConfiguration(Registration, Alpn, MsQuicSettings{}, ServerSelfSignedCredConfigClientAuth);
    TEST_TRUE(ServerConfiguration.IsValid());

    MsQuicConfiguration ClientConfiguration(Registration, Alpn, MsQuicSettings{}, ClientCertCredConfig);
    TEST_TRUE(ClientConfiguration.IsValid());

    UniquePtr<TestConnection> Server;
    TestListener Listener(Registration, ListenerAcceptConnection, ServerConfiguration);
    TEST_TRUE(Listener.IsValid());
    TEST_QUIC_SUCCEEDED(Listener.Start(Alpn));

    QuicAddr ServerLocalAddr;
    TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(ServerLocalAddr));

    ServerAcceptContext ServerAcceptCtx(&Server);
    ServerAcceptCtx.ExpectedTransportCloseStatus = QUIC_STATUS_USER_CANCELED;
    ServerAcceptCtx.AsyncCustomCertValidation = true;
    ServerAcceptCtx.AddExpectedClientCertValidationResult(QUIC_STATUS_CERT_UNTRUSTED_ROOT);
    Listener.Context = &ServerAcceptCtx;

    TestConnection Client(Registration);
    TEST_TRUE(Client.IsValid());
    Client.SetExpectedTransportCloseStatus(QUIC_STATUS_USER_CANCELED);

    TEST_QUIC_SUCCEEDED(
        Client.Start(
            ClientConfiguration,
            QUIC_ADDRESS_FAMILY_UNSPEC,
            QUIC_TEST_LOOPBACK_FOR_AF(
                QuicAddrGetFamily(&ServerLocalAddr.SockAddr)),
            ServerLocalAddr.GetPort()));

    if (!CxPlatEventWaitWithTimeout(ServerAcceptCtx.NewConnectionReady, TestWaitTimeout)) {
        TEST_FAILURE("Timed out waiting for server accept.");
    }

    TEST_NOT_EQUAL(nullptr, Server);

    //
    // Wait for the server's cert validation callback to fire.
    // We configured the callback to defer the validation.
    //
    if (!Server->WaitForPeerCertReceived()) {
        TEST_FAILURE("Timed out waiting for peer certificate.");
        return;
    }

    Client.Shutdown(QUIC_CONNECTION_SHUTDOWN_FLAG_NONE, QUIC_TEST_NO_ERROR);
    if (!Server->WaitForShutdownComplete()) {
        return;
    }

    //
    // Now complete the certificate validation after shutdown. This must not crash.
    //
    TEST_QUIC_SUCCEEDED(Server->SetCustomValidationResult(TRUE));
}

void
QuicTestCustomTicketValidationAfterShutdown(
    bool AcceptTicket
    )
{
    //
    // Server enables async custom ticket validation via QUIC_CONNECTION_EVENT_RESUMED.
    // The client shuts down the connection while ticket validation is still pending,
    // and then the server completes the validation. This must not crash.
    //
    MsQuicRegistration Registration;
    TEST_TRUE(Registration.IsValid());

    MsQuicAlpn Alpn("MsQuicTest");

    MsQuicSettings Settings;
    Settings.SetServerResumptionLevel(QUIC_SERVER_RESUME_ONLY);

    MsQuicConfiguration ServerConfiguration(Registration, Alpn, Settings, ServerSelfSignedCredConfig);
    TEST_TRUE(ServerConfiguration.IsValid());

    MsQuicCredentialConfig ClientCredConfig(QUIC_CREDENTIAL_FLAG_CLIENT | QUIC_CREDENTIAL_FLAG_NO_CERTIFICATE_VALIDATION);
    MsQuicConfiguration ClientConfiguration(Registration, Alpn, MsQuicSettings{}, ClientCredConfig);
    TEST_TRUE(ClientConfiguration.IsValid());

    //
    // Prime resumption to obtain a ticket.
    //
    QUIC_BUFFER* ResumptionTicket = nullptr;
    QuicTestPrimeResumption(
        QUIC_ADDRESS_FAMILY_INET,
        Registration,
        ServerConfiguration,
        ClientConfiguration,
        &ResumptionTicket);
    if (ResumptionTicket == nullptr) {
        return;
    }

    //
    // Now attempt a resumed connection. The server will return PENDING
    // from the RESUMED callback, deferring ticket validation.
    //
    UniquePtr<TestConnection> Server;
    TestListener Listener(Registration, ListenerAcceptConnection, ServerConfiguration);
    TEST_TRUE(Listener.IsValid());
    TEST_QUIC_SUCCEEDED(Listener.Start(Alpn));

    QuicAddr ServerLocalAddr;
    TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(ServerLocalAddr));

    ServerAcceptContext ServerAcceptCtx(&Server);
    Listener.Context = &ServerAcceptCtx;

    TestConnection Client(Registration);
    TEST_TRUE(Client.IsValid());

    //
    // Configure server to defer ticket validation asynchronously.
    //
    ServerAcceptCtx.ExpectedCustomTicketValidationResult = QUIC_STATUS_PENDING;

    TEST_QUIC_SUCCEEDED(
        Client.SetResumptionTicket(ResumptionTicket));
    CXPLAT_FREE(ResumptionTicket, QUIC_POOL_TEST);

    TEST_QUIC_SUCCEEDED(
        Client.Start(
            ClientConfiguration,
            QUIC_ADDRESS_FAMILY_INET,
            QUIC_TEST_LOOPBACK_FOR_AF(QUIC_ADDRESS_FAMILY_INET),
            ServerLocalAddr.GetPort()));

    //
    // Wait for the server to receive the RESUMED event.
    //
    if (!CxPlatEventWaitWithTimeout(ServerAcceptCtx.NewConnectionReady, TestWaitTimeout)) {
        TEST_FAILURE("Timed out waiting for server accept.");
        return;
    }
    TEST_NOT_EQUAL(nullptr, Server.get());

    if (!Server->WaitForResumed()) {
        TEST_FAILURE("Timed out waiting for server RESUMED event.");
        return;
    }

    //
    // Shut down the client (and wait for server to see it) while ticket
    // validation is still pending on the server. Because the connection has
    // not yet reached 1-RTT, the client's application CONNECTION_CLOSE is
    // mapped to a transport-level CONNECTION_CLOSE with APPLICATION_ERROR,
    // which surfaces on the server as QUIC_STATUS_USER_CANCELED.
    //
    Server->SetExpectedTransportCloseStatus(QUIC_STATUS_USER_CANCELED);
    Client.Shutdown(QUIC_CONNECTION_SHUTDOWN_FLAG_NONE, QUIC_TEST_NO_ERROR);
    if (!Server->WaitForShutdownComplete()) {
        return;
    }

    //
    // Complete the ticket validation after shutdown. This must not crash.
    //
    TEST_QUIC_SUCCEEDED(
        Server->SetCustomTicketValidationResult(AcceptTicket));
}

//
// Shared state used by the listener, connection, and stream callbacks for the
// deferred ticket-validation test.
//
struct DeferredTicketValidationContext : ServerAcceptContext {
    CxPlatEvent ServerStreamShutdown;
    uint64_t BytesReceived{};
    bool AllDataReceived{};
    bool UsedZeroRtt{};

    //
    // Configures the standard server accept path to leave ticket validation
    // pending until the test supplies the final result.
    //
    DeferredTicketValidationContext(
        UniquePtr<TestConnection>* ServerConnection
        ) :
        ServerAcceptContext(ServerConnection)
    {
        ExpectedCustomTicketValidationResult = QUIC_STATUS_PENDING;
    }
};

//
// Captures the completed server stream's receive results before deleting the
// TestStream, then wakes the test thread.
//
_Function_class_(STREAM_SHUTDOWN_CALLBACK)
static
void
QUIC_API
DeferredTicketValidationServerStreamShutdown(
    _In_ TestStream* Stream
    )
{
    auto TestContext = (DeferredTicketValidationContext*)Stream->Context;
    TestContext->BytesReceived = Stream->GetBytesReceived();
    TestContext->AllDataReceived = Stream->GetAllDataReceived();
    TestContext->UsedZeroRtt = Stream->GetUsedZeroRtt();
    delete Stream;
    TestContext->ServerStreamShutdown.Set();
}

//
// Wraps the peer-created stream in TestStream and attaches the shared context.
//
_Function_class_(NEW_STREAM_CALLBACK)
static
void
QUIC_API
DeferredTicketValidationNewStream(
    _In_ TestConnection* Connection,
    _In_ HQUIC StreamHandle,
    _In_ QUIC_STREAM_OPEN_FLAGS Flags
    )
{
    auto Stream =
        TestStream::FromStreamHandle(
            StreamHandle,
            DeferredTicketValidationServerStreamShutdown,
            Flags);
    if (Stream != nullptr) {
        Stream->Context = Connection->Context;
    }
}

//
// Uses the standard server connection setup, then installs the test context
// before any peer stream can be indicated.
//
_Function_class_(NEW_CONNECTION_CALLBACK)
static
bool
QUIC_API
DeferredTicketValidationAcceptConnection(
    _In_ TestListener* Listener,
    _In_ HQUIC ConnectionHandle
    )
{
    auto TestContext = (DeferredTicketValidationContext*)Listener->Context;
    if (!ListenerAcceptConnection(Listener, ConnectionHandle)) {
        return false;
    }
    (*TestContext->NewConnection)->Context = TestContext;
    return true;
}

//
// Waits until the per-connection receive-byte counter observes another datagram.
//
static
QUIC_STATUS
DeferredTicketValidationWaitForDatagram(
    _In_ TestConnection& Connection,
    uint64_t PreviousRecvTotalBytes
    )
{
    return TryUntil(10, 2000, [&]() {
        return Connection.GetStatistics().RecvTotalBytes != PreviousRecvTotalBytes ?
            QUIC_STATUS_SUCCESS :
            QUIC_STATUS_CONTINUE;
    });
}

//
// Queues 0-RTT stream data while the server's ticket decision is pending.
// The Accept case verifies delivery after resumption with the 0-RTT indication.
// The Reject case verifies a full handshake and delivery without that indication.
//
void
QuicTestDeferredTicketValidationData(
    bool AcceptTicket
    )
{
    constexpr uint64_t PayloadLength = 1000;

    MsQuicRegistration Registration;
    TEST_TRUE(Registration.IsValid());

    MsQuicAlpn Alpn("MsQuicTest");

    MsQuicSettings Settings;
    Settings.SetServerResumptionLevel(QUIC_SERVER_RESUME_AND_ZERORTT);
    Settings.SetPeerUnidiStreamCount(1);

    MsQuicConfiguration ServerConfiguration(
        Registration,
        Alpn,
        Settings,
        ServerSelfSignedCredConfig);
    TEST_TRUE(ServerConfiguration.IsValid());

    MsQuicCredentialConfig ClientCredConfig(
        QUIC_CREDENTIAL_FLAG_CLIENT |
        QUIC_CREDENTIAL_FLAG_NO_CERTIFICATE_VALIDATION);
    MsQuicConfiguration ClientConfiguration(
        Registration,
        Alpn,
        Settings,
        ClientCredConfig);
    TEST_TRUE(ClientConfiguration.IsValid());

    //
    // Establish an initial connection and obtain the ticket used by the test
    // connection.
    //
    QUIC_BUFFER* ResumptionTicket = nullptr;
    QuicTestPrimeResumption(
        QUIC_ADDRESS_FAMILY_INET,
        Registration,
        ServerConfiguration,
        ClientConfiguration,
        &ResumptionTicket);
    if (ResumptionTicket == nullptr) {
        return;
    }

    DeferredTicketValidationContext TestContext(nullptr);
    UniquePtr<TestConnection> Server;
    TestContext.NewConnection = &Server;
    TestContext.NewStreamHandler = (void*)DeferredTicketValidationNewStream;
    TestListener Listener(
        Registration,
        DeferredTicketValidationAcceptConnection,
        ServerConfiguration);
    TEST_TRUE(Listener.IsValid());
    Listener.Context = &TestContext;
    TEST_QUIC_SUCCEEDED(Listener.Start(Alpn));

    QuicAddr ServerLocalAddr;
    TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(ServerLocalAddr));

    TestConnection Client(Registration);
    TEST_TRUE(Client.IsValid());
    TEST_QUIC_SUCCEEDED(Client.SetResumptionTicket(ResumptionTicket));
    CXPLAT_FREE(ResumptionTicket, QUIC_POOL_TEST);

    TEST_QUIC_SUCCEEDED(
        Client.Start(
            ClientConfiguration,
            QUIC_ADDRESS_FAMILY_INET,
            QUIC_TEST_LOOPBACK_FOR_AF(QUIC_ADDRESS_FAMILY_INET),
            ServerLocalAddr.GetPort()));

    TEST_TRUE(
        CxPlatEventWaitWithTimeout(
            TestContext.NewConnectionReady,
            TestWaitTimeout));
    TEST_NOT_EQUAL(nullptr, Server.get());
    if (!Server->WaitForResumed()) {
        return;
    }

    //
    // Capture the receive-byte baseline before queueing the stream so the
    // stream's datagram cannot be included in the baseline.
    //
    const uint64_t ServerRecvBytes =
        Server->GetStatistics().RecvTotalBytes;

    //
    // Queue stream data after the resumed event so packet admission sees the
    // 0-RTT key installed while ticket validation remains pending.
    //
    UniquePtr<TestStream> ClientStream(
        Client.NewStream(
            NoOpStreamShutdownCallback,
            QUIC_STREAM_OPEN_FLAG_UNIDIRECTIONAL,
            NEW_STREAM_START_SYNC));
    TEST_NOT_EQUAL(nullptr, ClientStream);
    TEST_TRUE(ClientStream->StartPing(PayloadLength));

    //
    // Wait until the server receives a new datagram. RecvTotalBytes advances
    // before packet admission, whether the stream packet is deferred or processed.
    //
    TEST_QUIC_SUCCEEDED(
        DeferredTicketValidationWaitForDatagram(*Server, ServerRecvBytes));

    const uint64_t ServerStreamBytesBeforeDecision =
        Server->GetStatistics().RecvTotalStreamBytes;
    TEST_QUIC_SUCCEEDED(
        Server->SetCustomTicketValidationResult(AcceptTicket));
    TEST_EQUAL(0, ServerStreamBytesBeforeDecision);

    //
    // Both ticket-validation outcomes allow the handshake to complete. If the
    // application accepts the ticket, the connection completes a resumed handshake.
    // If it rejects the ticket, the connection completes a full, non-resumed handshake.
    //
    TEST_TRUE(Client.WaitForConnectionComplete());
    TEST_TRUE(Server->WaitForConnectionComplete());
    TEST_TRUE(Client.GetIsConnected());
    TEST_TRUE(Server->GetIsConnected());
    TEST_EQUAL(AcceptTicket, Client.GetResumed());
    TEST_EQUAL(AcceptTicket, Server->GetResumed());

    //
    // The complete payload is always delivered. Only the accepted case keeps
    // the 0-RTT indication; rejected reliable data is delivered using 1-RTT.
    //
    TEST_TRUE(TestContext.ServerStreamShutdown.WaitTimeout(TestWaitTimeout));
    TEST_EQUAL(PayloadLength, TestContext.BytesReceived);
    TEST_TRUE(TestContext.AllDataReceived);
    TEST_EQUAL(AcceptTicket, TestContext.UsedZeroRtt);

    Client.Shutdown(QUIC_CONNECTION_SHUTDOWN_FLAG_SILENT, QUIC_TEST_NO_ERROR);
    Server->Shutdown(QUIC_CONNECTION_SHUTDOWN_FLAG_SILENT, QUIC_TEST_NO_ERROR);
    TEST_TRUE(Client.WaitForShutdownComplete());
    TEST_TRUE(Server->WaitForShutdownComplete());
}

void
QuicTestShutdownDuringHandshake(
    const ShutdownDuringHandshakeArgs& Params
    )
{
    bool ClientShutdown = Params.ClientShutdown;

    MsQuicRegistration Registration;
    TEST_TRUE(Registration.IsValid());

    MsQuicAlpn Alpn("MsQuicTest");

    MsQuicSettings Settings;
    Settings.SetIdleTimeoutMs(3000);

    MsQuicConfiguration ServerConfiguration(Registration, Alpn, Settings, ServerSelfSignedCredConfig);
    TEST_TRUE(ServerConfiguration.IsValid());

    MsQuicCredentialConfig ClientCredConfig(QUIC_CREDENTIAL_FLAG_CLIENT | QUIC_CREDENTIAL_FLAG_NO_CERTIFICATE_VALIDATION | QUIC_CREDENTIAL_FLAG_INDICATE_CERTIFICATE_RECEIVED);
    MsQuicConfiguration ClientConfiguration(Registration, Alpn, Settings, ClientCredConfig);
    TEST_TRUE(ClientConfiguration.IsValid());

    {
        UniquePtr<TestConnection> Server;
        TestListener Listener(Registration, ListenerAcceptConnection, ServerConfiguration);
        TEST_TRUE(Listener.IsValid());
        TEST_QUIC_SUCCEEDED(Listener.Start(Alpn));

        QuicAddr ServerLocalAddr;
        TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(ServerLocalAddr));

        {
            ServerAcceptContext ServerAcceptCtx(&Server);
            ServerAcceptCtx.ExpectedTransportCloseStatus = QUIC_STATUS_USER_CANCELED;
            Listener.Context = &ServerAcceptCtx;

            {
                TestConnection Client(Registration);
                TEST_TRUE(Client.IsValid());

                Client.SetSslKeyLogFilePath();
                Client.SetExpectedCustomValidationResult(TRUE);
                Client.SetAsyncCustomValidationResult(TRUE);
                Client.SetExpectedTransportCloseStatus(QUIC_STATUS_USER_CANCELED);

                TEST_QUIC_SUCCEEDED(
                    Client.Start(
                        ClientConfiguration,
                        QUIC_ADDRESS_FAMILY_UNSPEC,
                        QUIC_TEST_LOOPBACK_FOR_AF(
                            QuicAddrGetFamily(&ServerLocalAddr.SockAddr)),
                        ServerLocalAddr.GetPort()));

                CxPlatSleep(1000);

                TEST_NOT_EQUAL(nullptr, Server);
                Server->SetSslKeyLogFilePath();

                //
                // By now, the handshake is waiting for custom certificate validation.
                //
                if (ClientShutdown) {
                    Client.Shutdown(QUIC_CONNECTION_SHUTDOWN_FLAG_NONE, QUIC_TEST_NO_ERROR);

                    if (!Client.WaitForShutdownComplete()) {
                        return;
                    }

                    if (!Server->WaitForConnectionComplete()) {
                        return;
                    }

                    //
                    // server is not allowed to respond to 1-RTT packets, so it will only
                    // receive Handshake CONNECTION_CLOSE which cannot bear app error code
                    //
                    TEST_EQUAL(TRUE, Server->GetTransportClosed());
                } else {
                    Server->Shutdown(QUIC_CONNECTION_SHUTDOWN_FLAG_NONE, QUIC_TEST_NO_ERROR);

                    if (!Server->WaitForShutdownComplete()) {
                        return;
                    }

                    if (!Client.WaitForConnectionComplete()) {
                        return;
                    }

                    //
                    // We can assert neither transport nor peer closed because the behavior
                    // is platform dependent. Schannel provides 1-RTT read keys early enough to
                    // receive the app CONNECTION_CLOSE, but OpenSSL does not and leads to
                    // transport close.
                    //
                }
            }
        }
    }

}

void
QuicTestConnectUnreachable(
    const FamilyArgs& Params
    )
{
    const int Family = Params.Family;
    MsQuicRegistration Registration;
    TEST_TRUE(Registration.IsValid());
    if (QuitTestIsFeatureSupported(CXPLAT_DATAPATH_FEATURE_RAW)) {
        return;
    }

    MsQuicAlpn Alpn("MsQuicTest");

    MsQuicSettings Settings;
    Settings.SetIdleTimeoutMs(3000);

    MsQuicConfiguration ServerConfiguration(Registration, Alpn, Settings, ServerSelfSignedCredConfig);
    TEST_TRUE(ServerConfiguration.IsValid());

    MsQuicCredentialConfig ClientCredConfig;
    MsQuicConfiguration ClientConfiguration(Registration, Alpn, Settings, ClientCredConfig);
    TEST_TRUE(ClientConfiguration.IsValid());

    {
        QUIC_ADDRESS_FAMILY QuicAddrFamily = (Family == 4) ? QUIC_ADDRESS_FAMILY_INET : QUIC_ADDRESS_FAMILY_INET6;

        TestConnection Client(Registration);
        TEST_TRUE(Client.IsValid());

        Client.SetExpectedTransportCloseStatus(QUIC_STATUS_UNREACHABLE);
        TEST_QUIC_SUCCEEDED(
            Client.Start(
                ClientConfiguration,
                QuicAddrFamily,
                QUIC_TEST_LOOPBACK_FOR_AF(QuicAddrFamily),
                TestUdpPortBase - 1));
        if (!Client.WaitForConnectionComplete()) {
            return;
        }

        TEST_FALSE(Client.GetIsConnected());
        TEST_TRUE(Client.GetTransportClosed());
    }
}

void
QuicTestConnectInvalidAddress(
    )
{
    MsQuicRegistration Registration;
    TEST_TRUE(Registration.IsValid());

    MsQuicAlpn Alpn("MsQuicTest");

    MsQuicSettings Settings;
    Settings.SetIdleTimeoutMs(3000);

    MsQuicCredentialConfig ClientCredConfig;
    MsQuicConfiguration ClientConfiguration(Registration, Alpn, Settings, ClientCredConfig);
    TEST_TRUE(ClientConfiguration.IsValid());

    {
        TestConnection Client(Registration);
        TEST_TRUE(Client.IsValid());

        QuicAddr LocalAddr{QUIC_ADDRESS_FAMILY_INET, true};
        if (UseDuoNic) {
            QuicAddrSetToDuoNic(&LocalAddr.SockAddr);
        }
        LocalAddr.SetPort(TestUdpPortBase - 2);

        QuicAddr RemoteAddr{QUIC_ADDRESS_FAMILY_INET6, true};
        if (UseDuoNic) {
            QuicAddrSetToDuoNic(&RemoteAddr.SockAddr);
        }
        RemoteAddr.SetPort(TestUdpPortBase - 1);

        TEST_QUIC_SUCCEEDED(Client.SetLocalAddr(LocalAddr));
        TEST_QUIC_SUCCEEDED(Client.SetRemoteAddr(RemoteAddr));

        Client.SetExpectedTransportCloseStatus(QUIC_STATUS_INVALID_ADDRESS);
        TEST_QUIC_SUCCEEDED(
            Client.Start(
                ClientConfiguration,
                QUIC_ADDRESS_FAMILY_INET6,
                QUIC_TEST_LOOPBACK_FOR_AF(QUIC_ADDRESS_FAMILY_INET6),
                TestUdpPortBase - 1));
        if (!Client.WaitForConnectionComplete()) {
            return;
        }

        TEST_FALSE(Client.GetIsConnected());
        TEST_TRUE(Client.GetTransportClosed());
    }
}

#ifdef QUIC_API_ENABLE_PREVIEW_FEATURES
void
QuicTestVersionNegotiation(
    const FamilyArgs& Params
    )
{
    const int Family = Params.Family;
    const uint32_t ClientVersions[] = { 168430090ul, LATEST_SUPPORTED_VERSION }; // Random reserved version to force VN.
    const uint32_t ClientVersionsLength = ARRAYSIZE(ClientVersions);
    MsQuicRegistration Registration;
    TEST_TRUE(Registration.IsValid());

    MsQuicAlpn Alpn("MsQuicTest");

    MsQuicSettings Settings;
    Settings.SetIdleTimeoutMs(3000);

    MsQuicSettings ClientSettings;
    ClientSettings.SetIdleTimeoutMs(3000);

    MsQuicVersionSettings VersionSettings(ClientVersions, ClientVersionsLength);

    MsQuicConfiguration ServerConfiguration(Registration, Alpn, Settings, ServerSelfSignedCredConfig);
    TEST_TRUE(ServerConfiguration.IsValid());

    MsQuicCredentialConfig ClientCredConfig;
    MsQuicConfiguration ClientConfiguration(Registration, Alpn, ClientSettings, ClientCredConfig);
    TEST_TRUE(ClientConfiguration.IsValid());
    TEST_QUIC_SUCCEEDED(ClientConfiguration.SetVersionSettings(VersionSettings));

    ClearGlobalVersionListScope ClearVersionsScope;
    BOOLEAN Enabled = TRUE;
    TEST_QUIC_SUCCEEDED(
        MsQuic->SetParam(
            NULL,
            QUIC_PARAM_GLOBAL_VERSION_NEGOTIATION_ENABLED,
            sizeof(Enabled),
            &Enabled));

    {
        UniquePtr<TestConnection> Server;
        TestListener Listener(Registration, ListenerAcceptConnection, ServerConfiguration);
        TEST_TRUE(Listener.IsValid());
        TEST_QUIC_SUCCEEDED(Listener.Start(Alpn));

        QUIC_ADDRESS_FAMILY QuicAddrFamily = (Family == 4) ? QUIC_ADDRESS_FAMILY_INET : QUIC_ADDRESS_FAMILY_INET6;
        QuicAddr ServerLocalAddr;
        TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(ServerLocalAddr));

        {
            ServerAcceptContext ServerAcceptCtx(&Server);
            Listener.Context = &ServerAcceptCtx;

            {
                TestConnection Client(Registration);
                TEST_TRUE(Client.IsValid());
                Client.SetSslKeyLogFilePath();

                TEST_QUIC_SUCCEEDED(
                    Client.Start(
                        ClientConfiguration,
                        QuicAddrFamily,
                        QUIC_TEST_LOOPBACK_FOR_AF(QuicAddrFamily),
                        ServerLocalAddr.GetPort()));
                if (!Client.WaitForConnectionComplete()) {
                    return;
                }

                TEST_TRUE(Client.GetIsConnected());
                TEST_TRUE(Client.GetStatistics().VersionNegotiation);
                TEST_EQUAL(Client.GetQuicVersion(), LATEST_SUPPORTED_VERSION);

                TEST_NOT_EQUAL(nullptr, Server);
                Server->SetSslKeyLogFilePath();
            }
        }
    }
}

struct ClearForcedRetryScope {
    ~ClearForcedRetryScope() {
        uint16_t value = 65;

        TEST_QUIC_SUCCEEDED(
            MsQuic->SetParam(
                NULL,
                QUIC_PARAM_GLOBAL_RETRY_MEMORY_PERCENT,
                sizeof(value),
                &value));
    }
};

void
QuicTestVersionNegotiationRetry(
    const FamilyArgs& Params
    )
{
    const int Family = Params.Family;
    const uint32_t ClientVersions[] = { 168430090ul, LATEST_SUPPORTED_VERSION }; // Random reserved version to force VN.
    const uint32_t ClientVersionsLength = ARRAYSIZE(ClientVersions);
    const uint16_t RetryMemoryLimit = 0;

    MsQuicRegistration Registration;
    TEST_TRUE(Registration.IsValid());

    TEST_QUIC_SUCCEEDED(
        MsQuic->SetParam(
            NULL,
            QUIC_PARAM_GLOBAL_RETRY_MEMORY_PERCENT,
            sizeof(RetryMemoryLimit),
            &RetryMemoryLimit));

    ClearForcedRetryScope ClearForcedRetry;

    MsQuicAlpn Alpn("MsQuicTest");

    MsQuicSettings Settings;
    Settings.SetIdleTimeoutMs(3000);

    MsQuicSettings ClientSettings;
    ClientSettings.SetIdleTimeoutMs(3000);

    MsQuicVersionSettings VersionSettings(ClientVersions, ClientVersionsLength);

    MsQuicConfiguration ServerConfiguration(Registration, Alpn, Settings, ServerSelfSignedCredConfig);
    TEST_TRUE(ServerConfiguration.IsValid());

    MsQuicCredentialConfig ClientCredConfig;
    MsQuicConfiguration ClientConfiguration(Registration, Alpn, ClientSettings, ClientCredConfig);
    TEST_TRUE(ClientConfiguration.IsValid());
    TEST_QUIC_SUCCEEDED(ClientConfiguration.SetVersionSettings(VersionSettings));

    ClearGlobalVersionListScope ClearVersionsScope;
    BOOLEAN Enabled = TRUE;
    TEST_QUIC_SUCCEEDED(
        MsQuic->SetParam(
            NULL,
            QUIC_PARAM_GLOBAL_VERSION_NEGOTIATION_ENABLED,
            sizeof(Enabled),
            &Enabled));

    {
        UniquePtr<TestConnection> Server;
        TestListener Listener(Registration, ListenerAcceptConnection, ServerConfiguration);
        TEST_TRUE(Listener.IsValid());
        TEST_QUIC_SUCCEEDED(Listener.Start(Alpn));

        QUIC_ADDRESS_FAMILY QuicAddrFamily = (Family == 4) ? QUIC_ADDRESS_FAMILY_INET : QUIC_ADDRESS_FAMILY_INET6;
        QuicAddr ServerLocalAddr;
        TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(ServerLocalAddr));

        {
            ServerAcceptContext ServerAcceptCtx(&Server);
            Listener.Context = &ServerAcceptCtx;

            {
                TestConnection Client(Registration);
                TEST_TRUE(Client.IsValid());
                Client.SetSslKeyLogFilePath();

                TEST_QUIC_SUCCEEDED(
                    Client.Start(
                        ClientConfiguration,
                        QuicAddrFamily,
                        QUIC_TEST_LOOPBACK_FOR_AF(QuicAddrFamily),
                        ServerLocalAddr.GetPort()));
                if (!Client.WaitForConnectionComplete()) {
                    return;
                }

                TEST_TRUE(Client.GetIsConnected());
                TEST_TRUE(Client.GetStatistics().VersionNegotiation);
                TEST_TRUE(Client.GetStatistics().StatelessRetry);
                TEST_EQUAL(Client.GetQuicVersion(), LATEST_SUPPORTED_VERSION);

                TEST_NOT_EQUAL(nullptr, Server);
                Server->SetSslKeyLogFilePath();
            }
        }
    }
}

void
QuicTestCompatibleVersionNegotiation(
    const VersionNegotiationExtArgs& Params
    )
{
    const int Family = Params.Family;
    const bool DisableVNEClient = Params.DisableVNEClient;
    const bool DisableVNEServer = Params.DisableVNEServer;
    const uint32_t ClientVersions[] = { QUIC_VERSION_1_H, QUIC_VERSION_2_H };
    const uint32_t ServerVersions[] = { QUIC_VERSION_2_H, QUIC_VERSION_1_H };
    const uint32_t ClientVersionsLength = ARRAYSIZE(ClientVersions);
    const uint32_t ServerVersionsLength = ARRAYSIZE(ServerVersions);
    const uint32_t ExpectedSuccessVersion = QUIC_VERSION_2_H;
    const uint32_t ExpectedFailureVersion = QUIC_VERSION_1_H;

    ClearGlobalVersionListScope ClearVersionsScope;

    MsQuicSettings ClientSettings;
    ClientSettings.SetIdleTimeoutMs(3000);

    MsQuicVersionSettings ClientVersionSettings(ClientVersions, ClientVersionsLength);

    MsQuicSettings ServerSettings;
    ServerSettings.SetIdleTimeoutMs(3000);

    MsQuicVersionSettings ServerVersionsSettings(ServerVersions, ServerVersionsLength);

    TEST_QUIC_SUCCEEDED(
        MsQuic->SetParam(
            NULL,
            QUIC_PARAM_GLOBAL_VERSION_SETTINGS,
            sizeof(ServerVersionsSettings),
            &ServerVersionsSettings));

    BOOLEAN Value = !DisableVNEServer;
    TEST_QUIC_SUCCEEDED(
        MsQuic->SetParam(
            NULL,
            QUIC_PARAM_GLOBAL_VERSION_NEGOTIATION_ENABLED,
            sizeof(Value),
            &Value));

    MsQuicRegistration Registration;
    TEST_TRUE(Registration.IsValid());

    MsQuicAlpn Alpn("MsQuicTest");

    MsQuicConfiguration ServerConfiguration(Registration, Alpn, ServerSettings, ServerSelfSignedCredConfig);
    TEST_TRUE(ServerConfiguration.IsValid());

    MsQuicCredentialConfig ClientCredConfig;
    MsQuicConfiguration ClientConfiguration(Registration, Alpn, ClientSettings, ClientCredConfig);
    TEST_TRUE(ClientConfiguration.IsValid());
    TEST_QUIC_SUCCEEDED(ClientConfiguration.SetVersionSettings(ClientVersionSettings));
    TEST_QUIC_SUCCEEDED(ClientConfiguration.SetVersionNegotiationExtEnabled(!DisableVNEClient));

    {
        UniquePtr<TestConnection> Server;
        TestListener Listener(Registration, ListenerAcceptConnection, ServerConfiguration);
        TEST_TRUE(Listener.IsValid());

        QUIC_ADDRESS_FAMILY QuicAddrFamily = (Family == 4) ? QUIC_ADDRESS_FAMILY_INET : QUIC_ADDRESS_FAMILY_INET6;
        QuicAddr ServerLocalAddr(QuicAddrFamily);
        TEST_QUIC_SUCCEEDED(Listener.Start(Alpn, &ServerLocalAddr.SockAddr));
        TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(ServerLocalAddr));
        {
            ServerAcceptContext ServerAcceptCtx(&Server);
            Listener.Context = &ServerAcceptCtx;

            {
                TestConnection Client(Registration);
                TEST_TRUE(Client.IsValid());
                Client.SetSslKeyLogFilePath();

                TEST_QUIC_SUCCEEDED(
                    Client.Start(
                        ClientConfiguration,
                        QuicAddrFamily,
                        QUIC_TEST_LOOPBACK_FOR_AF(QuicAddrFamily),
                        ServerLocalAddr.GetPort()));

                if (!Client.WaitForConnectionComplete()) {
                    return;
                }
                TEST_TRUE(Client.GetIsConnected());

                TEST_NOT_EQUAL(nullptr, Server);
                Server->SetSslKeyLogFilePath();
                if (!Server->WaitForConnectionComplete()) {
                    return;
                }
                TEST_TRUE(Server->GetIsConnected());

                if (DisableVNEClient || DisableVNEServer) {
                    TEST_EQUAL(Client.GetQuicVersion(), ExpectedFailureVersion);
                    TEST_EQUAL(Server->GetQuicVersion(), ExpectedFailureVersion);
                } else {
                    TEST_EQUAL(Client.GetQuicVersion(), ExpectedSuccessVersion);
                    TEST_EQUAL(Server->GetQuicVersion(), ExpectedSuccessVersion);
                }
                TEST_FALSE(Client.GetStatistics().VersionNegotiation);
            }
        }
    }
}

void
QuicTestCompatibleVersionNegotiationRetry(
    const FamilyArgs& Params
    )
{
    const int Family = Params.Family;
    const uint32_t ClientVersions[] = { QUIC_VERSION_1_H, QUIC_VERSION_2_H };
    const uint32_t ServerVersions[] = { QUIC_VERSION_2_H, QUIC_VERSION_1_H };
    const uint32_t ClientVersionsLength = ARRAYSIZE(ClientVersions);
    const uint32_t ServerVersionsLength = ARRAYSIZE(ServerVersions);
    const uint32_t ExpectedSuccessVersion = QUIC_VERSION_2_H;
    const uint16_t RetryMemoryLimit = 0;

    MsQuicSettings ClientSettings;
    ClientSettings.SetIdleTimeoutMs(3000);

    MsQuicVersionSettings ClientVersionSettings(ClientVersions, ClientVersionsLength);

    MsQuicSettings ServerSettings;
    ServerSettings.SetIdleTimeoutMs(3000);

    MsQuicVersionSettings ServerVersionsSettings(ServerVersions, ServerVersionsLength);

    TEST_QUIC_SUCCEEDED(
        MsQuic->SetParam(
            NULL,
            QUIC_PARAM_GLOBAL_RETRY_MEMORY_PERCENT,
            sizeof(RetryMemoryLimit),
            &RetryMemoryLimit));
    ClearForcedRetryScope ClearForcedRetry;

    TEST_QUIC_SUCCEEDED(
        MsQuic->SetParam(
            NULL,
            QUIC_PARAM_GLOBAL_VERSION_SETTINGS,
            sizeof(ServerVersionsSettings),
            &ServerVersionsSettings));
    BOOLEAN Value = TRUE;
    TEST_QUIC_SUCCEEDED(
        MsQuic->SetParam(
            NULL,
            QUIC_PARAM_GLOBAL_VERSION_NEGOTIATION_ENABLED,
            sizeof(Value),
            &Value));
    ClearGlobalVersionListScope ClearVersionsScope;

    MsQuicRegistration Registration;
    TEST_TRUE(Registration.IsValid());

    MsQuicAlpn Alpn("MsQuicTest");

    MsQuicConfiguration ServerConfiguration(Registration, Alpn, ServerSettings, ServerSelfSignedCredConfig);
    TEST_TRUE(ServerConfiguration.IsValid());

    MsQuicCredentialConfig ClientCredConfig;
    MsQuicConfiguration ClientConfiguration(Registration, Alpn, ClientSettings, ClientCredConfig);
    TEST_TRUE(ClientConfiguration.IsValid());
    TEST_QUIC_SUCCEEDED(ClientConfiguration.SetVersionSettings(ClientVersionSettings));

    {
        UniquePtr<TestConnection> Server;
        TestListener Listener(Registration, ListenerAcceptConnection, ServerConfiguration);
        TEST_TRUE(Listener.IsValid());

        QUIC_ADDRESS_FAMILY QuicAddrFamily = (Family == 4) ? QUIC_ADDRESS_FAMILY_INET : QUIC_ADDRESS_FAMILY_INET6;
        QuicAddr ServerLocalAddr(QuicAddrFamily);
        TEST_QUIC_SUCCEEDED(Listener.Start(Alpn, &ServerLocalAddr.SockAddr));
        TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(ServerLocalAddr));
        {
            ServerAcceptContext ServerAcceptCtx(&Server);
            Listener.Context = &ServerAcceptCtx;

            {
                TestConnection Client(Registration);
                TEST_TRUE(Client.IsValid());
                Client.SetSslKeyLogFilePath();

                TEST_QUIC_SUCCEEDED(
                    Client.Start(
                        ClientConfiguration,
                        QuicAddrFamily,
                        QUIC_TEST_LOOPBACK_FOR_AF(QuicAddrFamily),
                        ServerLocalAddr.GetPort()));

                if (!Client.WaitForConnectionComplete()) {
                    return;
                }
                TEST_TRUE(Client.GetIsConnected());

                TEST_NOT_EQUAL(nullptr, Server);
                Server->SetSslKeyLogFilePath();
                if (!Server->WaitForConnectionComplete()) {
                    return;
                }
                TEST_TRUE(Server->GetIsConnected());

                TEST_EQUAL(Client.GetQuicVersion(), ExpectedSuccessVersion);
                TEST_EQUAL(Server->GetQuicVersion(), ExpectedSuccessVersion);
                TEST_FALSE(Client.GetStatistics().VersionNegotiation);
                TEST_TRUE(Client.GetStatistics().StatelessRetry);
            }
        }
    }
}

void
QuicTestCompatibleVersionNegotiationDefaultServer(
    const VersionNegotiationExtArgs& Params
    )
{
    const int Family = Params.Family;
    const bool DisableVNEClient = Params.DisableVNEClient;
    const bool DisableVNEServer = Params.DisableVNEServer;
    const uint32_t ClientVersions[] = { QUIC_VERSION_1_H, QUIC_VERSION_2_H };
    const uint32_t ClientVersionsLength = ARRAYSIZE(ClientVersions);
    const uint32_t ExpectedSuccessVersion = QUIC_VERSION_2_H;
    const uint32_t ExpectedFailureVersion = QUIC_VERSION_1_H;

    MsQuicSettings ClientSettings;
    ClientSettings.SetIdleTimeoutMs(3000);

    MsQuicVersionSettings ClientVersionSettings(ClientVersions, ClientVersionsLength);

    MsQuicSettings ServerSettings;
    ServerSettings.SetIdleTimeoutMs(3000);

    //
    // Enable the VNE for server at the global level.
    //
    BOOLEAN Value = !DisableVNEServer;
    TEST_QUIC_SUCCEEDED(
        MsQuic->SetParam(
            NULL,
            QUIC_PARAM_GLOBAL_VERSION_NEGOTIATION_ENABLED,
            sizeof(Value),
            &Value));
    ClearGlobalVersionListScope ClearVersionsScope;

    MsQuicRegistration Registration;
    TEST_TRUE(Registration.IsValid());

    MsQuicAlpn Alpn("MsQuicTest");

    MsQuicConfiguration ServerConfiguration(Registration, Alpn, ServerSettings, ServerSelfSignedCredConfig);
    TEST_TRUE(ServerConfiguration.IsValid());

    MsQuicCredentialConfig ClientCredConfig;
    MsQuicConfiguration ClientConfiguration(Registration, Alpn, ClientSettings, ClientCredConfig);
    TEST_TRUE(ClientConfiguration.IsValid());
    TEST_QUIC_SUCCEEDED(ClientConfiguration.SetVersionSettings(ClientVersionSettings));
    TEST_QUIC_SUCCEEDED(ClientConfiguration.SetVersionNegotiationExtEnabled(!DisableVNEClient));

    {
        UniquePtr<TestConnection> Server;
        TestListener Listener(Registration, ListenerAcceptConnection, ServerConfiguration);
        TEST_TRUE(Listener.IsValid());

        QUIC_ADDRESS_FAMILY QuicAddrFamily = (Family == 4) ? QUIC_ADDRESS_FAMILY_INET : QUIC_ADDRESS_FAMILY_INET6;
        QuicAddr ServerLocalAddr(QuicAddrFamily);
        TEST_QUIC_SUCCEEDED(Listener.Start(Alpn, &ServerLocalAddr.SockAddr));
        TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(ServerLocalAddr));
        {
            ServerAcceptContext ServerAcceptCtx(&Server);
            Listener.Context = &ServerAcceptCtx;

            {
                TestConnection Client(Registration);
                TEST_TRUE(Client.IsValid());
                Client.SetSslKeyLogFilePath();

                TEST_QUIC_SUCCEEDED(
                    Client.Start(
                        ClientConfiguration,
                        QuicAddrFamily,
                        QUIC_TEST_LOOPBACK_FOR_AF(QuicAddrFamily),
                        ServerLocalAddr.GetPort()));

                if (!Client.WaitForConnectionComplete()) {
                    return;
                }
                TEST_TRUE(Client.GetIsConnected());

                TEST_NOT_EQUAL(nullptr, Server);
                Server->SetSslKeyLogFilePath();
                if (!Server->WaitForConnectionComplete()) {
                    return;
                }
                TEST_TRUE(Server->GetIsConnected());

                if (DisableVNEClient || DisableVNEServer) {
                    TEST_EQUAL(Client.GetQuicVersion(), ExpectedFailureVersion);
                    TEST_EQUAL(Server->GetQuicVersion(), ExpectedFailureVersion);
                } else {
                    TEST_EQUAL(Client.GetQuicVersion(), ExpectedSuccessVersion);
                    TEST_EQUAL(Server->GetQuicVersion(), ExpectedSuccessVersion);
                }
                TEST_FALSE(Client.GetStatistics().VersionNegotiation);
            }
        }
    }
}

void
QuicTestCompatibleVersionNegotiationDefaultClient(
    const VersionNegotiationExtArgs& Params
    )
{
    const int Family = Params.Family;
    const bool DisableVNEClient = Params.DisableVNEClient;
    const bool DisableVNEServer = Params.DisableVNEServer;
    const uint32_t ServerVersions[] = { QUIC_VERSION_2_H, QUIC_VERSION_1_H };
    const uint32_t ServerVersionsLength = ARRAYSIZE(ServerVersions);
    const uint32_t ExpectedSuccessVersion = QUIC_VERSION_2_H;
    const uint32_t ExpectedFailureVersion = QUIC_VERSION_1_H;

    MsQuicSettings ClientSettings;
    ClientSettings.SetIdleTimeoutMs(3000);

    MsQuicSettings ServerSettings;
    ServerSettings.SetIdleTimeoutMs(3000);

    MsQuicVersionSettings ServerVersionsSettings(ServerVersions, ServerVersionsLength);

    TEST_QUIC_SUCCEEDED(
        MsQuic->SetParam(
            NULL,
            QUIC_PARAM_GLOBAL_VERSION_SETTINGS,
            sizeof(ServerVersionsSettings),
            &ServerVersionsSettings));

    BOOLEAN Value = !DisableVNEServer;
    TEST_QUIC_SUCCEEDED(
        MsQuic->SetParam(
            NULL,
            QUIC_PARAM_GLOBAL_VERSION_NEGOTIATION_ENABLED,
            sizeof(Value),
            &Value));
    ClearGlobalVersionListScope ClearVersionsScope;

    MsQuicRegistration Registration;
    TEST_TRUE(Registration.IsValid());

    MsQuicAlpn Alpn("MsQuicTest");

    MsQuicConfiguration ServerConfiguration(Registration, Alpn, ServerSettings, ServerSelfSignedCredConfig);
    TEST_TRUE(ServerConfiguration.IsValid());

    MsQuicCredentialConfig ClientCredConfig;
    MsQuicConfiguration ClientConfiguration(Registration, Alpn, ClientSettings, ClientCredConfig);
    TEST_TRUE(ClientConfiguration.IsValid());
    TEST_QUIC_SUCCEEDED(ClientConfiguration.SetVersionNegotiationExtEnabled(!DisableVNEClient));

    {
        UniquePtr<TestConnection> Server;
        TestListener Listener(Registration, ListenerAcceptConnection, ServerConfiguration);
        TEST_TRUE(Listener.IsValid());

        QUIC_ADDRESS_FAMILY QuicAddrFamily = (Family == 4) ? QUIC_ADDRESS_FAMILY_INET : QUIC_ADDRESS_FAMILY_INET6;
        QuicAddr ServerLocalAddr(QuicAddrFamily);
        TEST_QUIC_SUCCEEDED(Listener.Start(Alpn, &ServerLocalAddr.SockAddr));
        TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(ServerLocalAddr));
        {
            ServerAcceptContext ServerAcceptCtx(&Server);
            Listener.Context = &ServerAcceptCtx;

            {
                TestConnection Client(Registration);
                TEST_TRUE(Client.IsValid());
                Client.SetSslKeyLogFilePath();

                TEST_QUIC_SUCCEEDED(
                    Client.Start(
                        ClientConfiguration,
                        QuicAddrFamily,
                        QUIC_TEST_LOOPBACK_FOR_AF(QuicAddrFamily),
                        ServerLocalAddr.GetPort()));

                if (!Client.WaitForConnectionComplete()) {
                    return;
                }
                TEST_TRUE(Client.GetIsConnected());

                TEST_NOT_EQUAL(nullptr, Server);
                Server->SetSslKeyLogFilePath();
                if (!Server->WaitForConnectionComplete()) {
                    return;
                }
                TEST_TRUE(Server->GetIsConnected());

                if (DisableVNEClient || DisableVNEServer) {
                    TEST_EQUAL(Client.GetQuicVersion(), ExpectedFailureVersion);
                    TEST_EQUAL(Server->GetQuicVersion(), ExpectedFailureVersion);
                } else {
                    TEST_EQUAL(Client.GetQuicVersion(), ExpectedSuccessVersion);
                    TEST_EQUAL(Server->GetQuicVersion(), ExpectedSuccessVersion);
                }
                TEST_FALSE(Client.GetStatistics().VersionNegotiation);
            }
        }
    }
}

void
QuicTestIncompatibleVersionNegotiation(
    const FamilyArgs& Params
    )
{
    const int Family = Params.Family;
    const uint32_t ClientVersions[] = { QUIC_VERSION_2_H, QUIC_VERSION_1_H };
    const uint32_t ServerVersions[] = { QUIC_VERSION_1_H };
    const uint32_t ClientVersionsLength = ARRAYSIZE(ClientVersions);
    const uint32_t ServerVersionsLength = ARRAYSIZE(ServerVersions);
    const uint32_t ExpectedResultVersion = QUIC_VERSION_1_H;

    MsQuicSettings ClientSettings;
    ClientSettings.SetIdleTimeoutMs(3000);

    MsQuicVersionSettings ClientVersionSettings(ClientVersions, ClientVersionsLength);

    MsQuicSettings ServerSettings;
    ServerSettings.SetIdleTimeoutMs(3000);

    MsQuicVersionSettings ServerVersionsSettings(ServerVersions, ServerVersionsLength);

    TEST_QUIC_SUCCEEDED(
        MsQuic->SetParam(
            NULL,
            QUIC_PARAM_GLOBAL_VERSION_SETTINGS,
            sizeof(ServerVersionsSettings),
            &ServerVersionsSettings));
    ClearGlobalVersionListScope ClearVersionsScope;

    MsQuicRegistration Registration;
    TEST_TRUE(Registration.IsValid());

    MsQuicAlpn Alpn("MsQuicTest");

    MsQuicConfiguration ServerConfiguration(Registration, Alpn, ServerSettings, ServerSelfSignedCredConfig);
    TEST_TRUE(ServerConfiguration.IsValid());

    MsQuicCredentialConfig ClientCredConfig;
    MsQuicConfiguration ClientConfiguration(Registration, Alpn, ClientSettings, ClientCredConfig);
    TEST_TRUE(ClientConfiguration.IsValid());
    TEST_QUIC_SUCCEEDED(ClientConfiguration.SetVersionSettings(ClientVersionSettings));

    {
        UniquePtr<TestConnection> Server;
        TestListener Listener(Registration, ListenerAcceptConnection, ServerConfiguration);
        TEST_TRUE(Listener.IsValid());

        QUIC_ADDRESS_FAMILY QuicAddrFamily = (Family == 4) ? QUIC_ADDRESS_FAMILY_INET : QUIC_ADDRESS_FAMILY_INET6;
        QuicAddr ServerLocalAddr(QuicAddrFamily);
        TEST_QUIC_SUCCEEDED(Listener.Start(Alpn, &ServerLocalAddr.SockAddr));
        TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(ServerLocalAddr));
        {
            ServerAcceptContext ServerAcceptCtx(&Server);
            Listener.Context = &ServerAcceptCtx;

            {
                TestConnection Client(Registration);
                TEST_TRUE(Client.IsValid());
                Client.SetSslKeyLogFilePath();

                TEST_QUIC_SUCCEEDED(
                    Client.Start(
                        ClientConfiguration,
                        QuicAddrFamily,
                        QUIC_TEST_LOOPBACK_FOR_AF(QuicAddrFamily),
                        ServerLocalAddr.GetPort()));

                if (!Client.WaitForConnectionComplete()) {
                    return;
                }
                TEST_TRUE(Client.GetIsConnected());

                TEST_NOT_EQUAL(nullptr, Server);
                Server->SetSslKeyLogFilePath();
                if (!Server->WaitForConnectionComplete()) {
                    return;
                }
                TEST_TRUE(Server->GetIsConnected());

                TEST_EQUAL(Client.GetQuicVersion(), ExpectedResultVersion);
                TEST_EQUAL(Server->GetQuicVersion(), ExpectedResultVersion);
                TEST_TRUE(Client.GetStatistics().VersionNegotiation);
            }
        }
    }
}

void
RunFailedVersionNegotiation(
    _In_reads_bytes_(ClientVersionsLength * sizeof(uint32_t))
        const uint32_t* ClientVersions,
    _In_reads_bytes_(ServerVersionsLength * sizeof(uint32_t))
         const uint32_t* ServerVersions,
    _In_ const uint32_t ClientVersionsLength,
    _In_ const uint32_t ServerVersionsLength,
    _In_ QUIC_STATUS ExpectedClientError,
    _In_ QUIC_STATUS ExpectedServerError,
    _In_ uint32_t ExpectedClientVersion,
    _In_ int Family
    )
{
    MsQuicSettings ClientSettings;
    ClientSettings.SetIdleTimeoutMs(2000);
    ClientSettings.SetDisconnectTimeoutMs(1000);

    MsQuicVersionSettings ClientVersionSettings(ClientVersions, ClientVersionsLength);

    MsQuicSettings ServerSettings;
    ServerSettings.SetIdleTimeoutMs(2000);
    ServerSettings.SetDisconnectTimeoutMs(1000);

    MsQuicVersionSettings ServerVersionsSettings(ServerVersions, ServerVersionsLength);

    if (ServerVersions != NULL) {
        TEST_QUIC_SUCCEEDED(
            MsQuic->SetParam(
                NULL,
                QUIC_PARAM_GLOBAL_VERSION_SETTINGS,
                sizeof(ServerVersionsSettings),
                &ServerVersionsSettings));
    } else {
        BOOLEAN Disabled = FALSE;
        TEST_QUIC_SUCCEEDED(
            MsQuic->SetParam(
                NULL,
                QUIC_PARAM_GLOBAL_VERSION_NEGOTIATION_ENABLED,
                sizeof(Disabled),
                &Disabled));
    }
    ClearGlobalVersionListScope ClearVersionsScope;

    MsQuicRegistration Registration;
    TEST_TRUE(Registration.IsValid());

    MsQuicAlpn Alpn("MsQuicTest");

    MsQuicConfiguration ServerConfiguration(Registration, Alpn, ServerSettings, ServerSelfSignedCredConfig);
    TEST_TRUE(ServerConfiguration.IsValid());

    MsQuicCredentialConfig ClientCredConfig;
    MsQuicConfiguration ClientConfiguration(Registration, Alpn, ClientSettings, ClientCredConfig);
    TEST_TRUE(ClientConfiguration.IsValid());
    TEST_QUIC_SUCCEEDED(ClientConfiguration.SetVersionSettings(ClientVersionSettings));

    {
        UniquePtr<TestConnection> Server;
        TestListener Listener(Registration, ListenerAcceptConnection, ServerConfiguration);
        TEST_TRUE(Listener.IsValid());

        QUIC_ADDRESS_FAMILY QuicAddrFamily = (Family == 4) ? QUIC_ADDRESS_FAMILY_INET : QUIC_ADDRESS_FAMILY_INET6;
        QuicAddr ServerLocalAddr(QuicAddrFamily);
        TEST_QUIC_SUCCEEDED(Listener.Start(Alpn, &ServerLocalAddr.SockAddr));
        TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(ServerLocalAddr));
        {
            ServerAcceptContext ServerAcceptCtx(&Server);
            Listener.Context = &ServerAcceptCtx;
            if (QUIC_FAILED(ExpectedServerError)) {
                ServerAcceptCtx.ExpectedTransportCloseStatus = ExpectedServerError;
            }

            {
                TestConnection Client(Registration);
                TEST_TRUE(Client.IsValid());
                Client.SetSslKeyLogFilePath();
                Client.SetExpectedTransportCloseStatus(ExpectedClientError);

                TEST_QUIC_SUCCEEDED(
                    Client.Start(
                        ClientConfiguration,
                        QuicAddrFamily,
                        QUIC_TEST_LOOPBACK_FOR_AF(QuicAddrFamily),
                        ServerLocalAddr.GetPort()));

                Client.WaitForShutdownComplete();
                TEST_FALSE(Client.GetIsConnected());

                if (QUIC_FAILED(ExpectedServerError)) {
                    TEST_NOT_EQUAL(nullptr, Server);
                    Server->SetSslKeyLogFilePath();
                } else {
                    TEST_EQUAL(nullptr, Server);
                }

                TEST_EQUAL(Client.GetQuicVersion(), ExpectedClientVersion);
                TEST_TRUE(Client.GetStatistics().VersionNegotiation);
                TEST_EQUAL(Client.GetTransportCloseStatus(), ExpectedClientError);
            }
        }
    }
}

void
QuicTestFailedVersionNegotiation(
    const FamilyArgs& Params
    )
{
    const int Family = Params.Family;
    const uint32_t NoCommonClientVersions[] = { QUIC_VERSION_DRAFT_29_H };
    const uint32_t NoCommonServerVersions[] = { QUIC_VERSION_1_MS_H };

    RunFailedVersionNegotiation(
        NoCommonClientVersions,
        NoCommonServerVersions,
        ARRAYSIZE(NoCommonClientVersions),
        ARRAYSIZE(NoCommonServerVersions),
        QUIC_STATUS_VER_NEG_ERROR,
        QUIC_STATUS_SUCCESS,
        QUIC_VERSION_DRAFT_29_H,
        Family);

    const uint32_t ClientVersions[] = { 0x0a0a0a0a, QUIC_VERSION_1_H }; // Random reserved version to force VN.

    RunFailedVersionNegotiation(
        ClientVersions,
        NULL,
        ARRAYSIZE(ClientVersions),
        0,
        QUIC_STATUS_VER_NEG_ERROR,
        QUIC_STATUS_VER_NEG_ERROR,
        QUIC_VERSION_1_H,
        Family);
}

void
QuicTestReliableResetNegotiation(
    const FeatureSupportArgs& Params
    )
{
    const int Family = Params.Family;
    const bool ServerSupport = Params.ServerSupport;
    const bool ClientSupport = Params.ClientSupport;
    struct Context {
        bool Negotiated {false};
        bool CallbackReceived {false};
        QUIC_STATUS ConnectionCallback(_Inout_ QUIC_CONNECTION_EVENT* Event) {
            if (Event->Type == QUIC_CONNECTION_EVENT_RELIABLE_RESET_NEGOTIATED) {
                CallbackReceived = true;
                Negotiated = Event->RELIABLE_RESET_NEGOTIATED.IsNegotiated;
            }
            return QUIC_STATUS_SUCCESS;
        }
        static QUIC_STATUS s_ConnectionCallback(_In_ MsQuicConnection*, _In_opt_ void* context, _Inout_ QUIC_CONNECTION_EVENT* Event) {
            return ((Context*)context)->ConnectionCallback(Event);
        }
    };

    Context ClientContext, ServerContext;

    MsQuicRegistration Registration(true);
    TEST_TRUE(Registration.IsValid());

    MsQuicSettings ServerSettings;
    MsQuicSettings ClientSettings;
    ServerSettings.SetReliableResetEnabled(ServerSupport);
    ClientSettings.SetReliableResetEnabled(ClientSupport);

    MsQuicConfiguration ServerConfiguration(Registration, "MsQuicTest", ServerSettings, ServerSelfSignedCredConfig);
    TEST_QUIC_SUCCEEDED(ServerConfiguration.GetInitStatus());

    MsQuicConfiguration ClientConfiguration(Registration, "MsQuicTest", ClientSettings, MsQuicCredentialConfig());
    TEST_QUIC_SUCCEEDED(ClientConfiguration.GetInitStatus());

    QUIC_ADDRESS_FAMILY QuicAddrFamily = (Family == 4) ? QUIC_ADDRESS_FAMILY_INET : QUIC_ADDRESS_FAMILY_INET6;
    QuicAddr ServerLocalAddr(QuicAddrFamily);
    MsQuicAutoAcceptListener Listener(Registration, ServerConfiguration, Context::s_ConnectionCallback, &ServerContext);

    TEST_QUIC_SUCCEEDED(Listener.Start("MsQuicTest", &ServerLocalAddr.SockAddr));
    TEST_QUIC_SUCCEEDED(Listener.GetInitStatus());
    TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(ServerLocalAddr));

    MsQuicConnection Connection(Registration, CleanUpManual, Context::s_ConnectionCallback, &ClientContext);
    TEST_QUIC_SUCCEEDED(Connection.GetInitStatus());
    TEST_QUIC_SUCCEEDED(Connection.Start(ClientConfiguration, ServerLocalAddr.GetFamily(), QUIC_TEST_LOOPBACK_FOR_AF(ServerLocalAddr.GetFamily()), ServerLocalAddr.GetPort()));

    TEST_TRUE(Connection.HandshakeCompleteEvent.WaitTimeout(TestWaitTimeout));
    TEST_TRUE(Connection.HandshakeComplete);
    TEST_TRUE(Listener.LastConnection->HandshakeCompleteEvent.WaitTimeout(TestWaitTimeout));
    TEST_TRUE(Listener.LastConnection->HandshakeComplete);

    MsQuicSettings ListenerServerSettings2;
    TEST_QUIC_SUCCEEDED(Listener.LastConnection->GetSettings(&ListenerServerSettings2));
    TEST_EQUAL(ListenerServerSettings2.ReliableResetEnabled, (int) ServerSupport);

    if (ClientSupport) {
        TEST_TRUE(ClientContext.CallbackReceived);
        TEST_TRUE(ClientContext.Negotiated == ServerSupport);
    } else {
        TEST_FALSE(ClientContext.CallbackReceived);
    }
    if (ServerSupport) {
        TEST_TRUE(ServerContext.CallbackReceived);
        TEST_TRUE(ServerContext.Negotiated == ClientSupport);
    } else {
        TEST_FALSE(ServerContext.CallbackReceived);
    }
}

void
QuicTestOneWayDelayNegotiation(
    const FeatureSupportArgs& Params
    )
{
    const int Family = Params.Family;
    const bool ServerSupport = Params.ServerSupport;
    const bool ClientSupport = Params.ClientSupport;
    struct Context {
        bool SendNegotiated {false};
        bool RecvNegotiated {false};
        bool CallbackReceived {false};
        QUIC_STATUS ConnectionCallback(_Inout_ QUIC_CONNECTION_EVENT* Event) {
            if (Event->Type == QUIC_CONNECTION_EVENT_ONE_WAY_DELAY_NEGOTIATED) {
                CallbackReceived = true;
                SendNegotiated = Event->ONE_WAY_DELAY_NEGOTIATED.SendNegotiated;
                RecvNegotiated = Event->ONE_WAY_DELAY_NEGOTIATED.ReceiveNegotiated;
            }
            return QUIC_STATUS_SUCCESS;
        }
        static QUIC_STATUS s_ConnectionCallback(_In_ MsQuicConnection*, _In_opt_ void* context, _Inout_ QUIC_CONNECTION_EVENT* Event) {
            return ((Context*)context)->ConnectionCallback(Event);
        }
    } ClientContext, ServerContext;

    MsQuicRegistration Registration(true);
    TEST_TRUE(Registration.IsValid());

    MsQuicSettings ServerSettings; ServerSettings.SetOneWayDelayEnabled(ServerSupport);
    MsQuicConfiguration ServerConfiguration(Registration, "MsQuicTest", ServerSettings, ServerSelfSignedCredConfig);
    TEST_QUIC_SUCCEEDED(ServerConfiguration.GetInitStatus());

    MsQuicSettings ClientSettings; ClientSettings.SetOneWayDelayEnabled(ClientSupport);
    MsQuicConfiguration ClientConfiguration(Registration, "MsQuicTest", ClientSettings, MsQuicCredentialConfig());
    TEST_QUIC_SUCCEEDED(ClientConfiguration.GetInitStatus());

    QUIC_ADDRESS_FAMILY QuicAddrFamily = (Family == 4) ? QUIC_ADDRESS_FAMILY_INET : QUIC_ADDRESS_FAMILY_INET6;
    QuicAddr ServerLocalAddr(QuicAddrFamily);
    MsQuicAutoAcceptListener Listener(Registration, ServerConfiguration, Context::s_ConnectionCallback, &ServerContext);
    TEST_QUIC_SUCCEEDED(Listener.Start("MsQuicTest", &ServerLocalAddr.SockAddr));
    TEST_QUIC_SUCCEEDED(Listener.GetInitStatus());
    TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(ServerLocalAddr));

    MsQuicConnection Connection(Registration, CleanUpManual, Context::s_ConnectionCallback, &ClientContext);
    TEST_QUIC_SUCCEEDED(Connection.GetInitStatus());
    TEST_QUIC_SUCCEEDED(Connection.Start(ClientConfiguration, ServerLocalAddr.GetFamily(), QUIC_TEST_LOOPBACK_FOR_AF(ServerLocalAddr.GetFamily()), ServerLocalAddr.GetPort()));
    TEST_TRUE(Connection.HandshakeCompleteEvent.WaitTimeout(TestWaitTimeout));
    TEST_TRUE(Connection.HandshakeComplete);
    TEST_TRUE(Listener.LastConnection->HandshakeCompleteEvent.WaitTimeout(TestWaitTimeout));
    TEST_TRUE(Listener.LastConnection->HandshakeComplete);

    MsQuicSettings ListenerServerSettings2;
    TEST_QUIC_SUCCEEDED(Listener.LastConnection->GetSettings(&ListenerServerSettings2));
    TEST_EQUAL(ListenerServerSettings2.OneWayDelayEnabled, (int)ServerSupport);

    if (ClientSupport) {
        TEST_TRUE(ClientContext.CallbackReceived);
        TEST_TRUE(ClientContext.SendNegotiated == ServerSupport);
        TEST_TRUE(ClientContext.RecvNegotiated == ServerSupport);
    } else {
        TEST_FALSE(ClientContext.CallbackReceived);
    }
    if (ServerSupport) {
        TEST_TRUE(ServerContext.CallbackReceived);
        TEST_TRUE(ServerContext.SendNegotiated == ClientSupport);
        TEST_TRUE(ServerContext.RecvNegotiated == ClientSupport);
    } else {
        TEST_FALSE(ServerContext.CallbackReceived);
    }
}

#endif // QUIC_API_ENABLE_PREVIEW_FEATURES

void
QuicTestConnectBadAlpn(
    const FamilyArgs& Params
    )
{
    const int Family = Params.Family;
    MsQuicRegistration Registration;
    TEST_TRUE(Registration.IsValid());

    MsQuicAlpn Alpn("MsQuicTest");

    MsQuicSettings Settings;
    Settings.SetIdleTimeoutMs(3000);

    MsQuicConfiguration ServerConfiguration(Registration, Alpn, Settings, ServerSelfSignedCredConfig);
    TEST_TRUE(ServerConfiguration.IsValid());

    MsQuicCredentialConfig ClientCredConfig;
    MsQuicConfiguration ClientConfiguration(Registration, "BadALPN", Settings, ClientCredConfig);
    TEST_TRUE(ClientConfiguration.IsValid());

    {
        UniquePtr<TestConnection> Server;
        TestListener Listener(Registration, ListenerAcceptConnection, ServerConfiguration);
        TEST_TRUE(Listener.IsValid());
        TEST_QUIC_SUCCEEDED(Listener.Start(Alpn));

        QUIC_ADDRESS_FAMILY QuicAddrFamily = (Family == 4) ? QUIC_ADDRESS_FAMILY_INET : QUIC_ADDRESS_FAMILY_INET6;
        QuicAddr ServerLocalAddr;
        TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(ServerLocalAddr));

        {
            ServerAcceptContext ServerAcceptCtx(&Server);
            Listener.Context = &ServerAcceptCtx;

            {
                TestConnection Client(Registration);
                TEST_TRUE(Client.IsValid());
                Client.SetSslKeyLogFilePath();

                Client.SetExpectedTransportCloseStatus(QUIC_STATUS_ALPN_NEG_FAILURE);
                TEST_QUIC_SUCCEEDED(
                    Client.Start(
                        ClientConfiguration,
                        QuicAddrFamily,
                        QUIC_TEST_LOOPBACK_FOR_AF(QuicAddrFamily),
                        ServerLocalAddr.GetPort()));
                if (!Client.WaitForConnectionComplete()) {
                    return;
                }

                TEST_FALSE(Client.GetIsConnected());
                TEST_TRUE(Client.GetTransportClosed());

                TEST_EQUAL(nullptr, Server);
            }
        }
    }
}

void
QuicTestConnectBadSni(
    const FamilyArgs& Params
    )
{
    const int Family = Params.Family;
    MsQuicRegistration Registration;
    TEST_TRUE(Registration.IsValid());

    MsQuicAlpn Alpn("MsQuicTest");

    MsQuicSettings Settings;
    Settings.SetIdleTimeoutMs(3000);

    MsQuicConfiguration ServerConfiguration(Registration, Alpn, Settings, ServerSelfSignedCredConfig);
    TEST_TRUE(ServerConfiguration.IsValid());

    MsQuicCredentialConfig ClientCredConfig;
    MsQuicConfiguration ClientConfiguration(Registration, Alpn, Settings, ClientCredConfig);
    TEST_TRUE(ClientConfiguration.IsValid());

    {
        UniquePtr<TestConnection> Server;
        TestListener Listener(Registration, ListenerAcceptConnection, ServerConfiguration);
        TEST_TRUE(Listener.IsValid());
        TEST_QUIC_SUCCEEDED(Listener.Start(Alpn));

        QuicAddr ServerLocalAddr;
        TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(ServerLocalAddr));

        {
            ServerAcceptContext ServerAcceptCtx(&Server);
            Listener.Context = &ServerAcceptCtx;

            {
                TestConnection Client(Registration);
                TEST_TRUE(Client.IsValid());
                Client.SetSslKeyLogFilePath();

                QuicAddr RemoteAddr(Family == 4 ? QUIC_ADDRESS_FAMILY_INET : QUIC_ADDRESS_FAMILY_INET6, true);
                if (UseDuoNic) {
                    QuicAddrSetToDuoNic(&RemoteAddr.SockAddr);
                }
                TEST_QUIC_SUCCEEDED(Client.SetRemoteAddr(RemoteAddr));

                Client.SetExpectedTransportCloseStatus(QUIC_STATUS_CONNECTION_REFUSED);
                TEST_QUIC_SUCCEEDED(
                    Client.Start(
                        ClientConfiguration,
                        Family == 4 ? QUIC_ADDRESS_FAMILY_INET : QUIC_ADDRESS_FAMILY_INET6,
                        "badlocalhost",
                        ServerLocalAddr.GetPort()));
                if (!Client.WaitForConnectionComplete()) {
                    return;
                }

                TEST_FALSE(Client.GetIsConnected());
                TEST_TRUE(Client.GetTransportClosed());

                TEST_EQUAL(nullptr, Server);
            }
        }
    }
}

void
QuicTestConnectIpSni(
    const FamilyArgs& Params
    )
{
    const int Family = Params.Family;
    MsQuicRegistration Registration;
    TEST_TRUE(Registration.IsValid());

    MsQuicAlpn Alpn("MsQuicTest");

    MsQuicSettings Settings;
    Settings.SetIdleTimeoutMs(3000);

    MsQuicConfiguration ServerConfiguration(Registration, Alpn, Settings, ServerSelfSignedCredConfig);
    TEST_TRUE(ServerConfiguration.IsValid());

    MsQuicCredentialConfig ClientCredConfig;
    MsQuicConfiguration ClientConfiguration(Registration, Alpn, Settings, ClientCredConfig);
    TEST_TRUE(ClientConfiguration.IsValid());

    UniquePtr<TestConnection> Server;
    TestListener Listener(Registration, ListenerAcceptConnection, ServerConfiguration);
    TEST_TRUE(Listener.IsValid());

    QUIC_ADDRESS_FAMILY QuicAddrFamily = (Family == 4) ? QUIC_ADDRESS_FAMILY_INET : QUIC_ADDRESS_FAMILY_INET6;
    QuicAddr ServerLocalAddr(QuicAddrFamily);
    TEST_QUIC_SUCCEEDED(Listener.Start(Alpn, &ServerLocalAddr.SockAddr));
    TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(ServerLocalAddr));

    ServerAcceptContext ServerAcceptCtx(&Server);
    Listener.Context = &ServerAcceptCtx;

    TestConnection Client(Registration);
    TEST_TRUE(Client.IsValid());
    Client.SetSslKeyLogFilePath();

    QuicAddr RemoteAddr(QuicAddrFamily, true);
    if (UseDuoNic) {
        QuicAddrSetToDuoNic(&RemoteAddr.SockAddr);
    }
    RemoteAddr.SetPort(ServerLocalAddr.GetPort());
    TEST_QUIC_SUCCEEDED(Client.SetRemoteAddr(RemoteAddr));

    const char* IpServerName =
        UseDuoNic ?
            ((Family == 4) ? "192.168.1.11" : "fc00::1:11") :
            ((Family == 4) ? "127.0.0.1" : "::1");

    TEST_QUIC_SUCCEEDED(
        Client.Start(
            ClientConfiguration,
            QuicAddrFamily,
            IpServerName,
            ServerLocalAddr.GetPort()));

    if (!Client.WaitForConnectionComplete()) {
        return;
    }
    TEST_TRUE(Client.GetIsConnected());

    TEST_NOT_EQUAL(nullptr, Server);
    if (!Server->WaitForConnectionComplete()) {
        return;
    }
    TEST_TRUE(Server->GetIsConnected());
}

_Function_class_(NEW_CONNECTION_CALLBACK)
static
bool
QUIC_API
ListenerRejectConnection(
    _In_ TestListener* /*  Listener */,
    _In_ HQUIC ConnectionHandle
    )
{
    auto Connection = new(std::nothrow) TestConnection(ConnectionHandle);
    if (Connection == nullptr || !Connection->IsValid()) {
        TEST_FAILURE("Failed to accept new TestConnection.");
        delete Connection;
        return false;
    }
    Connection->SetAutoDelete();
    Connection->Shutdown(QUIC_CONNECTION_SHUTDOWN_FLAG_NONE, QUIC_TEST_SPECIAL_ERROR);
    return true;
}

void
QuicTestConnectServerRejected(
    const FamilyArgs& Params
    )
{
    const int Family = Params.Family;
    MsQuicRegistration Registration;
    TEST_TRUE(Registration.IsValid());

    MsQuicAlpn Alpn("MsQuicTest");

    MsQuicSettings Settings;
    Settings.SetIdleTimeoutMs(3000);
    Settings.SetSendBufferingEnabled(true);

    MsQuicConfiguration ServerConfiguration(Registration, Alpn, Settings, ServerSelfSignedCredConfig);
    TEST_TRUE(ServerConfiguration.IsValid());

    MsQuicCredentialConfig ClientCredConfig;
    MsQuicConfiguration ClientConfiguration(Registration, Alpn, Settings, ClientCredConfig);
    TEST_TRUE(ClientConfiguration.IsValid());

    {
        TestListener Listener(Registration, ListenerRejectConnection, ServerConfiguration);
        TEST_TRUE(Listener.IsValid());
        TEST_QUIC_SUCCEEDED(Listener.Start(Alpn));

        QUIC_ADDRESS_FAMILY QuicAddrFamily = (Family == 4) ? QUIC_ADDRESS_FAMILY_INET : QUIC_ADDRESS_FAMILY_INET6;
        QuicAddr ServerLocalAddr;
        TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(ServerLocalAddr));

        {
            TestConnection Client(Registration);
            TEST_TRUE(Client.IsValid());

            Client.SetExpectedTransportCloseStatus(QUIC_STATUS_USER_CANCELED);
            TEST_QUIC_SUCCEEDED(
                Client.Start(
                    ClientConfiguration,
                    QuicAddrFamily,
                    QUIC_TEST_LOOPBACK_FOR_AF(QuicAddrFamily),
                    ServerLocalAddr.GetPort()));
            if (!Client.WaitForShutdownComplete()) {
                return;
            }
        }
    }
}

QUIC_STATUS
SendFrame(
    TestConnection& Sender,
    TestConnection& Receiver
    )
{
    //
    // Force a frame to be sent and wait for its reception.
    // Stream count updates are used as a simple way to force an ack eliciting frame.
    //
    const uint16_t NewStreamCount = Sender.GetPeerBidiStreamCount() + 1;
    const auto Status = Sender.SetPeerBidiStreamCount(NewStreamCount);
    if (QUIC_FAILED(Status)) {
        return Status;
    }

    return TryUntil(100, 2000, [&]() {
        const auto PeerCount = Receiver.GetLocalBidiStreamCount();
        return PeerCount == NewStreamCount ? QUIC_STATUS_SUCCESS : QUIC_STATUS_CONTINUE;
    });
}

void
QuicTestKeyUpdateRandomLoss(
    const KeyUpdateRandomLossArgs& Params
    )
{
    int Family = Params.Family;
    uint8_t RandomLossPercentage = Params.RandomLossPercentage;
    TestScopeLogger LogScope("QuicTestKeyUpdateRandomLoss");

    MsQuicRegistration Registration;
    TEST_TRUE(Registration.IsValid());

    MsQuicAlpn Alpn("MsQuicTest");

    MsQuicSettings Settings;
    MsQuicConfiguration ServerConfiguration(Registration, Alpn, Settings, ServerSelfSignedCredConfig);
    TEST_TRUE(ServerConfiguration.IsValid());

    MsQuicCredentialConfig ClientCredConfig;
    MsQuicConfiguration ClientConfiguration(Registration, Alpn, Settings, ClientCredConfig);
    TEST_TRUE(ClientConfiguration.IsValid());

    UniquePtr<TestConnection> Server;
    TestListener Listener(Registration, ListenerAcceptConnection, ServerConfiguration);
    TEST_TRUE(Listener.IsValid());
    Listener.SetHasRandomLoss(true);

    QUIC_ADDRESS_FAMILY QuicAddrFamily = (Family == 4) ? QUIC_ADDRESS_FAMILY_INET : QUIC_ADDRESS_FAMILY_INET6;
    QuicAddr ServerLocalAddr(QuicAddrFamily);
    TEST_QUIC_SUCCEEDED(Listener.Start(Alpn, &ServerLocalAddr.SockAddr));
    TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(ServerLocalAddr));

    ServerAcceptContext ServerAcceptCtx(&Server);
    Listener.Context = &ServerAcceptCtx;

    TestConnection Client(Registration);
    TEST_TRUE(Client.IsValid());
    Client.SetHasRandomLoss(true);

    TEST_QUIC_SUCCEEDED(
        Client.Start(
            ClientConfiguration,
            QuicAddrFamily,
            QUIC_TEST_LOOPBACK_FOR_AF(QuicAddrFamily),
            ServerLocalAddr.GetPort()));

    if (!Client.WaitForConnectionComplete()) {
        return;
    }
    TEST_TRUE(Client.GetIsConnected());

    TEST_NOT_EQUAL(nullptr, Server);
    if (!Server->WaitForConnectionComplete()) {
        return;
    }
    TEST_TRUE(Server->GetIsConnected());

    //
    // Inject some losses in the datapath
    //
    RandomLossHelper LossHelper(RandomLossPercentage);

    CxPlatSleep(100);

    const int Iterations = 10;
    for (uint16_t i = 0; i < Iterations; ++i) {
        TestScopeLogger IterationScope("QuicTestKeyUpdateRandomLoss - Iteration");

        //
        // We don't care if this call succeeds, we just want to trigger it every time
        //
        Client.ForceKeyUpdate();
        Server->ForceKeyUpdate();

        //
        // Ensures both peer send an ACK eliciting frame,
        // so the key update is complete on both sides
        //
        TEST_QUIC_SUCCEEDED(SendFrame(Client, *Server));

        //
        // Force a client key update to occur again to check for double update
        // while server is still waiting for key response.
        //
        Client.ForceKeyUpdate();

        TEST_QUIC_SUCCEEDED(SendFrame(*Server, Client));

        CxPlatSleep(50);
    }

    const auto ClientStats = Client.GetStatistics();
    TEST_EQUAL(ClientStats.RecvDecryptionFailures, 0);

    if (ClientStats.KeyUpdateCount < 1) {
        TEST_FAILURE("%u Key updates occured. Expected at least 1", ClientStats.KeyUpdateCount);
        return;
    }

    const auto ServerStats = Server->GetStatistics();
    TEST_EQUAL(ServerStats.RecvDecryptionFailures, 0);

    if (ServerStats.KeyUpdateCount < 1) {
        TEST_FAILURE("%u Key updates occured. Expected at least 1", ServerStats.KeyUpdateCount);
        return;
    }
}

void
QuicTestForceKeyUpdate(
    const FamilyArgs& Params
    )
{
    const int Family = Params.Family;
    MsQuicRegistration Registration{};
    TEST_TRUE(Registration.IsValid());

    MsQuicAlpn Alpn{"MsQuicTest"};
    MsQuicSettings Settings{};
    MsQuicConfiguration ServerConfiguration{Registration, Alpn, Settings, ServerSelfSignedCredConfig};
    TEST_TRUE(ServerConfiguration.IsValid());

    MsQuicCredentialConfig ClientCredConfig{};
    MsQuicConfiguration ClientConfiguration{Registration, Alpn, Settings, ClientCredConfig};
    TEST_TRUE(ClientConfiguration.IsValid());

    UniquePtr<TestConnection> Server;
    TestListener Listener(Registration, ListenerAcceptConnection, ServerConfiguration);
    TEST_TRUE(Listener.IsValid());

    QUIC_ADDRESS_FAMILY QuicAddrFamily = (Family == 4) ? QUIC_ADDRESS_FAMILY_INET : QUIC_ADDRESS_FAMILY_INET6;
    QuicAddr ServerLocalAddr{QuicAddrFamily};
    TEST_QUIC_SUCCEEDED(Listener.Start(Alpn, &ServerLocalAddr.SockAddr));
    TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(ServerLocalAddr));

    ServerAcceptContext ServerAcceptCtx(&Server);
    Listener.Context = &ServerAcceptCtx;

    TestConnection Client{Registration};
    TEST_TRUE(Client.IsValid());

    TEST_QUIC_SUCCEEDED(
        Client.Start(
            ClientConfiguration,
            QuicAddrFamily,
            QUIC_TEST_LOOPBACK_FOR_AF(QuicAddrFamily),
            ServerLocalAddr.GetPort()));

    if (!Client.WaitForConnectionComplete()) {
        return;
    }
    TEST_TRUE(Client.GetIsConnected());

    TEST_NOT_EQUAL(nullptr, Server);
    if (!Server->WaitForConnectionComplete()) {
        return;
    }
    TEST_TRUE(Server->GetIsConnected());

    //
    // We are connected and ready to start testing the key update.
    // Give the connection a little bit of time to limit the number packet exchanged (PDMTU...).
    //
    CxPlatSleep(100);

    //
    // Client initiated key update
    //
    {
        TEST_QUIC_SUCCEEDED(Client.ForceKeyUpdate());

        //
        // Ensures both peer send an ACK eliciting frame,
        // so the key update is complete on both sides
        //
        TEST_QUIC_SUCCEEDED(SendFrame(Client, *Server));
        TEST_QUIC_SUCCEEDED(SendFrame(*Server, Client));

        const auto ClientStats = Client.GetStatistics();
        const auto ServerStats = Server->GetStatistics();
        TEST_EQUAL(ClientStats.KeyUpdateCount, 1);
        TEST_EQUAL(ServerStats.KeyUpdateCount, 1);
        TEST_EQUAL(ClientStats.RecvDecryptionFailures, 0);
        TEST_EQUAL(ServerStats.RecvDecryptionFailures, 0);
    }

    //
    // Server initiated key update
    //
    {
        TEST_QUIC_SUCCEEDED(Server->ForceKeyUpdate());

        //
        // Ensures both peer send an ACK eliciting frame,
        // so the key update is complete on both sides
        //
        TEST_QUIC_SUCCEEDED(SendFrame(*Server, Client));
        TEST_QUIC_SUCCEEDED(SendFrame(Client, *Server));

        const auto ClientStats = Client.GetStatistics();
        const auto ServerStats = Server->GetStatistics();
        TEST_EQUAL(ClientStats.KeyUpdateCount, 2);
        TEST_EQUAL(ServerStats.KeyUpdateCount, 2);
        TEST_EQUAL(ClientStats.RecvDecryptionFailures, 0);
        TEST_EQUAL(ServerStats.RecvDecryptionFailures, 0);
    }

    //
    // Simultaneous key update.
    // This is a best effort: we can't fully control if a packet is sent with the updated keys
    // from one peer before we trigger the key update on the other peer - which can prevent us
    // from doing so.
    //
    {
        TEST_QUIC_SUCCEEDED(Client.ForceKeyUpdate());
        Server->ForceKeyUpdate();

        //
        // Ensures both peer send an ACK eliciting frame,
        // so the key update is complete on both sides
        //
        TEST_QUIC_SUCCEEDED(SendFrame(Client, *Server));
        TEST_QUIC_SUCCEEDED(SendFrame(*Server, Client));

        const auto ClientStats = Client.GetStatistics();
        const auto ServerStats = Server->GetStatistics();
        TEST_EQUAL(ClientStats.KeyUpdateCount, 3);
        TEST_EQUAL(ServerStats.KeyUpdateCount, 3);
        TEST_EQUAL(ClientStats.RecvDecryptionFailures, 0);
        TEST_EQUAL(ServerStats.RecvDecryptionFailures, 0);
    }

    //
    // Second client key update before server key update completion.
    // This is a best effort: we can't fully control if a packet is sent from the client
    // between after the server ack the key update and before the next key update.
    //
    {
        TEST_QUIC_SUCCEEDED(Client.ForceKeyUpdate());

        //
        // Send an ACK eliciting frame from the client to complete the key udpate.
        // The server should generally not receive a confirmation of its own update.
        //
        TEST_QUIC_SUCCEEDED(SendFrame(Client, *Server));

        TEST_QUIC_SUCCEEDED(Client.ForceKeyUpdate());

        //
        // Ensure both peer send an ACK eliciting frame,
        // so the key update is complete on both sides
        //
        TEST_QUIC_SUCCEEDED(SendFrame(Client, *Server));
        TEST_QUIC_SUCCEEDED(SendFrame(*Server, Client));

        const auto ClientStats = Client.GetStatistics();
        const auto ServerStats = Server->GetStatistics();
        TEST_EQUAL(ClientStats.KeyUpdateCount, 5);
        TEST_EQUAL(ServerStats.KeyUpdateCount, 5);
        TEST_EQUAL(ClientStats.RecvDecryptionFailures, 0);
        TEST_EQUAL(ServerStats.RecvDecryptionFailures, 0);
    }
}

void
QuicTestKeyUpdate(
    const FamilyArgs& Params
    )
{
    const int Family = Params.Family;
    MsQuicRegistration Registration;
    TEST_TRUE(Registration.IsValid());

    MsQuicAlpn Alpn("MsQuicTest");

    //
    // Set the number of bytes per key to 0: a key update is triggered with each packet.
    //
    const uint32_t KeyUpdateBytes = 0;
    MsQuicSettings Settings;
    Settings.SetMaxBytesPerKey(KeyUpdateBytes);

    MsQuicConfiguration ServerConfiguration(Registration, Alpn, Settings, ServerSelfSignedCredConfig);
    TEST_TRUE(ServerConfiguration.IsValid());

    MsQuicCredentialConfig ClientCredConfig;
    MsQuicConfiguration ClientConfiguration(Registration, Alpn, Settings, ClientCredConfig);
    TEST_TRUE(ClientConfiguration.IsValid());

    UniquePtr<TestConnection> Server;
    TestListener Listener(Registration, ListenerAcceptConnection, ServerConfiguration);
    TEST_TRUE(Listener.IsValid());

    QUIC_ADDRESS_FAMILY QuicAddrFamily = (Family == 4) ? QUIC_ADDRESS_FAMILY_INET : QUIC_ADDRESS_FAMILY_INET6;
    QuicAddr ServerLocalAddr(QuicAddrFamily);
    TEST_QUIC_SUCCEEDED(Listener.Start(Alpn, &ServerLocalAddr.SockAddr));
    TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(ServerLocalAddr));

    ServerAcceptContext ServerAcceptCtx(&Server);
    Listener.Context = &ServerAcceptCtx;

    TestConnection Client(Registration);
    TEST_TRUE(Client.IsValid());

    TEST_QUIC_SUCCEEDED(
        Client.Start(
            ClientConfiguration,
            QuicAddrFamily,
            QUIC_TEST_LOOPBACK_FOR_AF(QuicAddrFamily),
            ServerLocalAddr.GetPort()));

    if (!Client.WaitForConnectionComplete()) {
        return;
    }
    TEST_TRUE(Client.GetIsConnected());

    TEST_NOT_EQUAL(nullptr, Server);
    if (!Server->WaitForConnectionComplete()) {
        return;
    }
    TEST_TRUE(Server->GetIsConnected());

    const uint32_t Iterations = 5;
    for (uint16_t i = 0; i < Iterations; ++i) {

        CxPlatSleep(100);

        //
        // Send an ACK eliciting frame:
        // - it will trigger a key update because we set the number of bytes per keys to 0
        // - it will ensure the peer acknowledge the key update
        //
        TEST_QUIC_SUCCEEDED(SendFrame(Client, *Server));

    }

    CxPlatSleep(100);

    const uint16_t ExpectedUpdates = Iterations;
    const auto ClientStats = Client.GetStatistics();
    TEST_EQUAL(ClientStats.RecvDecryptionFailures, 0);

    if (ClientStats.KeyUpdateCount < ExpectedUpdates) {
        TEST_FAILURE("%u Key updates occured. Expected %d", ClientStats.KeyUpdateCount, ExpectedUpdates);
        return;
    }

    const auto ServerStats = Server->GetStatistics();
    TEST_EQUAL(ServerStats.RecvDecryptionFailures, 0);

    if (ServerStats.KeyUpdateCount < ExpectedUpdates) {
        TEST_FAILURE("%u Key updates occured. Expected %d", ServerStats.KeyUpdateCount, ExpectedUpdates);
        return;
    }
}

void
QuicTestCidUpdate(
    const CidUpdateArgs& Params
    )
{
    int Family = Params.Family;
    uint16_t Iterations = Params.Iterations;
    MsQuicRegistration Registration;
    TEST_TRUE(Registration.IsValid());

    MsQuicAlpn Alpn("MsQuicTest");

    MsQuicConfiguration ServerConfiguration(Registration, Alpn, ServerSelfSignedCredConfig);
    TEST_TRUE(ServerConfiguration.IsValid());

    MsQuicCredentialConfig ClientCredConfig;
    MsQuicConfiguration ClientConfiguration(Registration, Alpn, ClientCredConfig);
    TEST_TRUE(ClientConfiguration.IsValid());

    {
        UniquePtr<TestConnection> Server;
        TestListener Listener(Registration, ListenerAcceptConnection, ServerConfiguration);
        TEST_TRUE(Listener.IsValid());

        QUIC_ADDRESS_FAMILY QuicAddrFamily = (Family == 4) ? QUIC_ADDRESS_FAMILY_INET : QUIC_ADDRESS_FAMILY_INET6;
        QuicAddr ServerLocalAddr(QuicAddrFamily);
        TEST_QUIC_SUCCEEDED(Listener.Start(Alpn, &ServerLocalAddr.SockAddr));
        TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(ServerLocalAddr));

        {
            ServerAcceptContext ServerAcceptCtx(&Server);
            Listener.Context = &ServerAcceptCtx;

            {
                TestConnection Client(Registration);
                TEST_TRUE(Client.IsValid());

                TEST_QUIC_SUCCEEDED(
                    Client.Start(
                        ClientConfiguration,
                        QuicAddrFamily,
                        QUIC_TEST_LOOPBACK_FOR_AF(QuicAddrFamily),
                        ServerLocalAddr.GetPort()));

                if (!Client.WaitForConnectionComplete()) {
                    return;
                }
                TEST_TRUE(Client.GetIsConnected());

                TEST_NOT_EQUAL(nullptr, Server);
                if (!Server->WaitForConnectionComplete()) {
                    return;
                }
                TEST_TRUE(Server->GetIsConnected());

                for (uint16_t i = 0; i < Iterations; ++i) {

                    CxPlatSleep(100);

                    TEST_QUIC_SUCCEEDED(Client.ForceCidUpdate());

                    TEST_QUIC_SUCCEEDED(Client.SetPeerBidiStreamCount((uint16_t)(101+i)));
                    TEST_EQUAL((uint16_t)(101+i), Client.GetPeerBidiStreamCount());
                    CxPlatSleep(100);
                    TEST_EQUAL((uint16_t)(101+i), Server->GetLocalBidiStreamCount());

                    TEST_QUIC_SUCCEEDED(Server->SetPeerBidiStreamCount((uint16_t)(100+i)));
                    TEST_EQUAL((uint16_t)(100+i), Server->GetPeerBidiStreamCount());
                    CxPlatSleep(100);
                    TEST_EQUAL((uint16_t)(100+i), Client.GetLocalBidiStreamCount());
                }

                CxPlatSleep(100);

                QUIC_STATISTICS_V2 Stats = Client.GetStatistics();
                if (Stats.RecvDecryptionFailures) {
                    TEST_FAILURE("%llu server packets failed to decrypt!", Stats.RecvDecryptionFailures);
                    return;
                }

                Stats = Server->GetStatistics();
                if (Stats.RecvDecryptionFailures) {
                    TEST_FAILURE("%llu client packets failed to decrypt!", Stats.RecvDecryptionFailures);
                    return;
                }

                Client.Shutdown(QUIC_CONNECTION_SHUTDOWN_FLAG_NONE, QUIC_TEST_NO_ERROR);
                if (!Client.WaitForShutdownComplete()) {
                    return;
                }

                TEST_FALSE(Client.GetPeerClosed());
                TEST_FALSE(Client.GetTransportClosed());
            }

#if !QUIC_SEND_FAKE_LOSS
            TEST_TRUE(Server->GetPeerClosed());
            TEST_EQUAL(Server->GetPeerCloseErrorCode(), QUIC_TEST_NO_ERROR);
#endif
        }
    }
}

void
QuicTestConnectClientCertificate(
    const ClientCertificateArgs& Params
    )
{
    int Family = Params.Family;
    bool UseClientCertificate = Params.UseClientCertificate;

    MsQuicRegistration Registration;
    TEST_TRUE(Registration.IsValid());

    MsQuicAlpn Alpn("MsQuicTest");

    MsQuicSettings Settings;
    Settings.SetIdleTimeoutMs(3000);

    MsQuicConfiguration ServerConfiguration(Registration, Alpn, Settings, ServerSelfSignedCredConfigClientAuth);
    TEST_TRUE(ServerConfiguration.IsValid());

    MsQuicCredentialConfig ClientNoCertCredConfig;
    MsQuicConfiguration ClientConfiguration(Registration, Alpn, Settings, UseClientCertificate ? ClientCertCredConfig : ClientNoCertCredConfig);
    TEST_TRUE(ClientConfiguration.IsValid());

    QUIC_ADDRESS_FAMILY QuicAddrFamily = (Family == 4) ? QUIC_ADDRESS_FAMILY_INET : QUIC_ADDRESS_FAMILY_INET6;

    {
        UniquePtr<TestConnection> Server;
        TestListener Listener(Registration, ListenerAcceptConnection, ServerConfiguration);
        TEST_TRUE(Listener.IsValid());
        QuicAddr ServerLocalAddr(QuicAddrFamily);
        TEST_QUIC_SUCCEEDED(Listener.Start(Alpn, &ServerLocalAddr.SockAddr));

        TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(ServerLocalAddr));

        {
            ServerAcceptContext ServerAcceptCtx(&Server);
            ServerAcceptCtx.AddExpectedClientCertValidationResult(QUIC_STATUS_CERT_UNTRUSTED_ROOT);
            if (!UseClientCertificate) {
                ServerAcceptCtx.AddExpectedClientCertValidationResult(QUIC_STATUS_CERT_NO_CERT);
                ServerAcceptCtx.PeerCertEventReturnStatus = QUIC_STATUS_CONNECTION_REFUSED;
                ServerAcceptCtx.ExpectedTransportCloseStatus = QUIC_STATUS_REQUIRED_CERTIFICATE;
            }
            Listener.Context = &ServerAcceptCtx;

            {
                TestConnection Client(Registration);
                TEST_TRUE(Client.IsValid());
                Client.SetSslKeyLogFilePath();
                if (!UseClientCertificate) {
                    Client.SetExpectedTransportCloseStatus(QUIC_STATUS_REQUIRED_CERTIFICATE);
                }

                TEST_QUIC_SUCCEEDED(
                    Client.Start(
                        ClientConfiguration,
                        QuicAddrFamily,
                        QUIC_TEST_LOOPBACK_FOR_AF(
                            QuicAddrGetFamily(&ServerLocalAddr.SockAddr)),
                        ServerLocalAddr.GetPort()));

                if (!Client.WaitForConnectionComplete()) {
                    return;
                }

                TEST_NOT_EQUAL(nullptr, Server);
                Server->SetSslKeyLogFilePath();
                if (UseClientCertificate) {
                    if (!Server->WaitForConnectionComplete()) {
                        return;
                    }
                }
                TEST_EQUAL(UseClientCertificate, Server->GetIsConnected());
            }
        }
    }
}

void
QuicTestInvalidAlpnLengths(
    void
    )
{
    MsQuicRegistration Registration;
    TEST_TRUE(Registration.IsValid());

    int Lengths[] = { 0, QUIC_MAX_ALPN_LENGTH + 1 };
    char AlpnBuffer[QUIC_MAX_ALPN_LENGTH + 3]; // + 3 so it can always be 0 terminated
    for (int Len = 0; Len < (int)ARRAYSIZE(Lengths); Len++) {
        int AlpnLength = Lengths[Len];
        CxPlatZeroMemory(AlpnBuffer, sizeof(AlpnBuffer));
        for (int i = 0; i < AlpnLength; i++) {
            AlpnBuffer[i] = 'a';
        }

        MsQuicAlpn Alpn(AlpnBuffer);

        MsQuicSettings Settings;
        Settings.SetIdleTimeoutMs(3000);

        MsQuicConfiguration ServerConfiguration(Registration, Alpn, Settings, ServerSelfSignedCredConfig);
        TEST_FALSE(ServerConfiguration.IsValid());
    }
}

void
QuicTestValidAlpnLengths(
    void
    )
{
    MsQuicRegistration Registration;
    TEST_TRUE(Registration.IsValid());

    char AlpnBuffer[QUIC_MAX_ALPN_LENGTH + 2]; // + 2 so it can always be 0 terminated
    for (int AlpnLength = 1; AlpnLength <= QUIC_MAX_ALPN_LENGTH; AlpnLength++) {
        CxPlatZeroMemory(AlpnBuffer, sizeof(AlpnBuffer));
        for (int i = 0; i < AlpnLength; i++) {
            AlpnBuffer[i] = 'a';
        }

        MsQuicAlpn Alpn(AlpnBuffer);

        MsQuicSettings Settings;
        Settings.SetIdleTimeoutMs(3000);

        MsQuicConfiguration ServerConfiguration(Registration, Alpn, Settings, ServerSelfSignedCredConfig);
        TEST_TRUE(ServerConfiguration.IsValid());

        MsQuicCredentialConfig ClientCredConfig;
        MsQuicConfiguration ClientConfiguration(Registration, Alpn, Settings, ClientCredConfig);
        TEST_TRUE(ClientConfiguration.IsValid());

        QUIC_ADDRESS_FAMILY QuicAddrFamily = QUIC_ADDRESS_FAMILY_INET;

        {
            UniquePtr<TestConnection> Server;
            TestListener Listener(Registration, ListenerAcceptConnection, ServerConfiguration);
            TEST_TRUE(Listener.IsValid());
            QuicAddr ServerLocalAddr(QuicAddrFamily);
            TEST_QUIC_SUCCEEDED(Listener.Start(Alpn, &ServerLocalAddr.SockAddr));

            TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(ServerLocalAddr));

            {
                ServerAcceptContext ServerAcceptCtx(&Server);
                Listener.Context = &ServerAcceptCtx;

                {
                    TestConnection Client(Registration);
                    TEST_TRUE(Client.IsValid());
                    Client.SetSslKeyLogFilePath();

                    TEST_QUIC_SUCCEEDED(
                        Client.Start(
                            ClientConfiguration,
                            QuicAddrFamily,
                            QUIC_TEST_LOOPBACK_FOR_AF(
                                QuicAddrGetFamily(&ServerLocalAddr.SockAddr)),
                            ServerLocalAddr.GetPort()));

                    if (!Client.WaitForConnectionComplete()) {
                        return;
                    }
                    TEST_TRUE(Client.GetIsConnected());

                    TEST_NOT_EQUAL(nullptr, Server);
                    Server->SetSslKeyLogFilePath();
                    if (!Server->WaitForConnectionComplete()) {
                        return;
                    }
                    TEST_TRUE(Server->GetIsConnected());
                }
            }
        }
    }
}

void
QuicTestConnectExpiredServerCertificate(
    const QUIC_CREDENTIAL_BLOB& Config
    )
{
    MsQuicRegistration Registration;
    TEST_TRUE(Registration.IsValid());

    MsQuicAlpn Alpn("MsQuicTest");

    MsQuicSettings Settings;
    Settings.SetIdleTimeoutMs(3000);

    MsQuicConfiguration ServerConfiguration(Registration, Alpn, Settings, Config.CredConfig);
    TEST_TRUE(ServerConfiguration.IsValid());

    MsQuicCredentialConfig ClientCredConfig;
    ClientCredConfig.Flags &= ~QUIC_CREDENTIAL_FLAG_NO_CERTIFICATE_VALIDATION;
    MsQuicConfiguration ClientConfiguration(Registration, Alpn, Settings, ClientCredConfig);
    TEST_TRUE(ClientConfiguration.IsValid());

    QUIC_ADDRESS_FAMILY QuicAddrFamily = QUIC_ADDRESS_FAMILY_INET;

    {
        UniquePtr<TestConnection> Server;
        TestListener Listener(Registration, ListenerAcceptConnection, ServerConfiguration);
        TEST_TRUE(Listener.IsValid());
        QuicAddr ServerLocalAddr(QuicAddrFamily);
        TEST_QUIC_SUCCEEDED(Listener.Start(Alpn, &ServerLocalAddr.SockAddr));

        TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(ServerLocalAddr));

        {
            ServerAcceptContext ServerAcceptCtx(&Server);
            ServerAcceptCtx.ExpectedTransportCloseStatus = QUIC_STATUS_EXPIRED_CERTIFICATE;
            Listener.Context = &ServerAcceptCtx;

            {
                TestConnection Client(Registration);
                TEST_TRUE(Client.IsValid());
                Client.SetSslKeyLogFilePath();
                Client.SetExpectedTransportCloseStatus(QUIC_STATUS_EXPIRED_CERTIFICATE);

                TEST_QUIC_SUCCEEDED(
                    Client.Start(
                        ClientConfiguration,
                        QuicAddrFamily,
                        QUIC_TEST_LOOPBACK_FOR_AF(
                            QuicAddrGetFamily(&ServerLocalAddr.SockAddr)),
                        ServerLocalAddr.GetPort()));

                if (!Client.WaitForConnectionComplete()) {
                    return;
                }
                TEST_EQUAL(false, Client.GetIsConnected());

                TEST_NOT_EQUAL(nullptr, Server);
                Server->SetSslKeyLogFilePath();
                if (!Server->WaitForConnectionComplete()) {
                    return;
                }
                TEST_EQUAL(false, Server->GetIsConnected());
            }
        }
    }
}

void
QuicTestConnectValidServerCertificate(
    const QUIC_CREDENTIAL_BLOB& Config
    )
{
    MsQuicRegistration Registration;
    TEST_TRUE(Registration.IsValid());

    MsQuicAlpn Alpn("MsQuicTest");

    MsQuicSettings Settings;
    Settings.SetIdleTimeoutMs(3000);

    MsQuicConfiguration ServerConfiguration(Registration, Alpn, Settings, Config.CredConfig);
    TEST_TRUE(ServerConfiguration.IsValid());

    MsQuicCredentialConfig ClientCredConfig;
    ClientCredConfig.Flags &= ~QUIC_CREDENTIAL_FLAG_NO_CERTIFICATE_VALIDATION;
    MsQuicConfiguration ClientConfiguration(Registration, Alpn, Settings, ClientCredConfig);
    TEST_TRUE(ClientConfiguration.IsValid());

    QUIC_ADDRESS_FAMILY QuicAddrFamily = QUIC_ADDRESS_FAMILY_INET;

    {
        UniquePtr<TestConnection> Server;
        TestListener Listener(Registration, ListenerAcceptConnection, ServerConfiguration);
        TEST_TRUE(Listener.IsValid());
        QuicAddr ServerLocalAddr(QuicAddrFamily);
        TEST_QUIC_SUCCEEDED(Listener.Start(Alpn, &ServerLocalAddr.SockAddr));

        TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(ServerLocalAddr));

        {
            ServerAcceptContext ServerAcceptCtx(&Server);
            Listener.Context = &ServerAcceptCtx;

            {
                TestConnection Client(Registration);
                TEST_TRUE(Client.IsValid());
                Client.SetSslKeyLogFilePath();

                TEST_QUIC_SUCCEEDED(
                    Client.Start(
                        ClientConfiguration,
                        QuicAddrFamily,
                        QUIC_TEST_LOOPBACK_FOR_AF(
                            QuicAddrGetFamily(&ServerLocalAddr.SockAddr)),
                        ServerLocalAddr.GetPort()));

                if (!Client.WaitForConnectionComplete()) {
                    return;
                }
                TEST_EQUAL(true, Client.GetIsConnected());

                TEST_NOT_EQUAL(nullptr, Server);
                Server->SetSslKeyLogFilePath();
                if (!Server->WaitForConnectionComplete()) {
                    return;
                }
                TEST_EQUAL(true, Server->GetIsConnected());
            }
        }
    }
}

void
QuicTestConnectValidClientCertificate(
    const QUIC_CREDENTIAL_BLOB& Config
    )
{
    MsQuicRegistration Registration;
    TEST_TRUE(Registration.IsValid());

    MsQuicAlpn Alpn("MsQuicTest");

    MsQuicSettings Settings;
    Settings.SetIdleTimeoutMs(3000);

    MsQuicConfiguration ServerConfiguration(Registration, Alpn, Settings, ServerSelfSignedCredConfigClientAuth);
    TEST_TRUE(ServerConfiguration.IsValid());

    MsQuicCredentialConfig ClientCredConfig;
    MsQuicConfiguration ClientConfiguration(Registration, Alpn, Settings, Config.CredConfig);
    TEST_TRUE(ClientConfiguration.IsValid());

    QUIC_ADDRESS_FAMILY QuicAddrFamily = QUIC_ADDRESS_FAMILY_INET;

    {
        UniquePtr<TestConnection> Server;
        TestListener Listener(Registration, ListenerAcceptConnection, ServerConfiguration);
        TEST_TRUE(Listener.IsValid());
        QuicAddr ServerLocalAddr(QuicAddrFamily);
        TEST_QUIC_SUCCEEDED(Listener.Start(Alpn, &ServerLocalAddr.SockAddr));

        TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(ServerLocalAddr));

        {
            ServerAcceptContext ServerAcceptCtx(&Server);
            ServerAcceptCtx.AddExpectedClientCertValidationResult(QUIC_STATUS_SUCCESS);
            Listener.Context = &ServerAcceptCtx;

            {
                TestConnection Client(Registration);
                TEST_TRUE(Client.IsValid());
                Client.SetSslKeyLogFilePath();

                TEST_QUIC_SUCCEEDED(
                    Client.Start(
                        ClientConfiguration,
                        QuicAddrFamily,
                        QUIC_TEST_LOOPBACK_FOR_AF(
                            QuicAddrGetFamily(&ServerLocalAddr.SockAddr)),
                        ServerLocalAddr.GetPort()));

                if (!Client.WaitForConnectionComplete()) {
                    return;
                }
                TEST_EQUAL(true, Client.GetIsConnected());

                TEST_NOT_EQUAL(nullptr, Server);
                Server->SetSslKeyLogFilePath();
                if (!Server->WaitForConnectionComplete()) {
                    return;
                }
                TEST_EQUAL(true, Server->GetIsConnected());
            }
        }
    }
}

void
QuicTestConnectExpiredClientCertificate(
    const QUIC_CREDENTIAL_BLOB& Config
    )
{
    MsQuicRegistration Registration;
    TEST_TRUE(Registration.IsValid());

    MsQuicAlpn Alpn("MsQuicTest");

    MsQuicSettings Settings;
    Settings.SetIdleTimeoutMs(3000);

    MsQuicConfiguration ServerConfiguration(Registration, Alpn, Settings, ServerSelfSignedCredConfigClientAuth);
    TEST_TRUE(ServerConfiguration.IsValid());

    MsQuicCredentialConfig ClientCredConfig;
    MsQuicConfiguration ClientConfiguration(Registration, Alpn, Settings, Config.CredConfig);
    TEST_TRUE(ClientConfiguration.IsValid());

    QUIC_ADDRESS_FAMILY QuicAddrFamily = QUIC_ADDRESS_FAMILY_INET;

    {
        UniquePtr<TestConnection> Server;
        TestListener Listener(Registration, ListenerAcceptConnection, ServerConfiguration);
        TEST_TRUE(Listener.IsValid());
        QuicAddr ServerLocalAddr(QuicAddrFamily);
        TEST_QUIC_SUCCEEDED(Listener.Start(Alpn, &ServerLocalAddr.SockAddr));

        TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(ServerLocalAddr));

        {
            ServerAcceptContext ServerAcceptCtx(&Server);
            ServerAcceptCtx.AddExpectedClientCertValidationResult(QUIC_STATUS_CERT_EXPIRED);
            Listener.Context = &ServerAcceptCtx;

            {
                TestConnection Client(Registration);
                TEST_TRUE(Client.IsValid());
                Client.SetSslKeyLogFilePath();

                TEST_QUIC_SUCCEEDED(
                    Client.Start(
                        ClientConfiguration,
                        QuicAddrFamily,
                        QUIC_TEST_LOOPBACK_FOR_AF(
                            QuicAddrGetFamily(&ServerLocalAddr.SockAddr)),
                        ServerLocalAddr.GetPort()));

                //
                // This test expects the server to accept the client
                // cert even though it gives a validation error.
                //
                if (!Client.WaitForConnectionComplete()) {
                    return;
                }
                TEST_EQUAL(true, Client.GetIsConnected());

                TEST_NOT_EQUAL(nullptr, Server);
                Server->SetSslKeyLogFilePath();
                if (!Server->WaitForConnectionComplete()) {
                    return;
                }
                TEST_EQUAL(true, Server->GetIsConnected());
            }
        }
    }
}

struct LoadBalancedServer {
    QuicAddr PublicAddress;
    QuicAddr* PrivateAddresses {nullptr};
    QUIC_TICKET_KEY_CONFIG KeyConfig;
    MsQuicConfiguration** Configurations {nullptr};
    MsQuicAutoAcceptListener** Listeners {nullptr};
    uint32_t ListenerCount;
    LoadBalancerHelper* LoadBalancer {nullptr};
    QUIC_STATUS InitStatus {QUIC_STATUS_INVALID_PARAMETER}; // Only hit in ListenerCount == 0 scenario
    LoadBalancedServer(
        _In_ const MsQuicRegistration& Registration,
        _In_ QUIC_ADDRESS_FAMILY QuicAddrFamily = QUIC_ADDRESS_FAMILY_UNSPEC,
        _In_ MsQuicConnectionCallback* ConnectionHandler = MsQuicConnection::NoOpCallback,
        _In_ uint32_t ListenerCount = 2
        ) noexcept :
        PublicAddress(QuicAddrFamily, (uint16_t)443), PrivateAddresses(new(std::nothrow) QuicAddr[ListenerCount]),
        Configurations(new(std::nothrow) MsQuicConfiguration*[ListenerCount]),
        Listeners(new(std::nothrow) MsQuicAutoAcceptListener*[ListenerCount]), ListenerCount(ListenerCount) {
        CxPlatRandom(sizeof(KeyConfig), &KeyConfig);
        KeyConfig.MaterialLength = sizeof(KeyConfig.Material);
        CxPlatZeroMemory(Configurations, sizeof(MsQuicConfiguration*) * ListenerCount);
        CxPlatZeroMemory(Listeners, sizeof(MsQuicAutoAcceptListener*) * ListenerCount);
        MsQuicSettings Settings;
        Settings.SetServerResumptionLevel(QUIC_SERVER_RESUME_AND_ZERORTT);
        if (UseDuoNic) {
            QuicAddrSetToDuoNic(&PublicAddress.SockAddr);
        } else {
            QuicAddrSetToLoopback(&PublicAddress.SockAddr);
        }
        for (uint32_t i = 0; i < ListenerCount; ++i) {
            PrivateAddresses[i] = QuicAddr(QuicAddrFamily);
            if (UseDuoNic) {
                QuicAddrSetToDuoNic(&PrivateAddresses[i].SockAddr);
            } else {
                QuicAddrSetToLoopback(&PrivateAddresses[i].SockAddr);
            }
            Configurations[i] = new(std::nothrow) MsQuicConfiguration(Registration, "MsQuicTest", Settings, ServerSelfSignedCredConfig);
            TEST_QUIC_SUCCEEDED(InitStatus = Configurations[i]->GetInitStatus());
            TEST_QUIC_SUCCEEDED(InitStatus = Configurations[i]->SetTicketKey(&KeyConfig));
            Listeners[i] = new(std::nothrow) MsQuicAutoAcceptListener(Registration, *Configurations[i], ConnectionHandler);
            TEST_QUIC_SUCCEEDED(InitStatus = Listeners[i]->GetInitStatus());
            TEST_QUIC_SUCCEEDED(InitStatus = Listeners[i]->Start("MsQuicTest", &PrivateAddresses[i].SockAddr));
            TEST_QUIC_SUCCEEDED(InitStatus = Listeners[i]->GetLocalAddr(PrivateAddresses[i]));
        }
        LoadBalancer = new(std::nothrow) LoadBalancerHelper(PublicAddress.SockAddr, (QUIC_ADDR*)PrivateAddresses, ListenerCount);
    }
    ~LoadBalancedServer() noexcept {
        delete LoadBalancer;
        for (uint32_t i = 0; i < ListenerCount; ++i) {
            delete Listeners[i];
            delete Configurations[i];
        }
        delete[] Listeners;
        delete[] Configurations;
        delete[] PrivateAddresses;
    }
    QUIC_STATUS GetInitStatus() const noexcept { return InitStatus; }
    void ValidateLoadBalancing() const noexcept {
        for (uint32_t i = 0; i < ListenerCount; ++i) {
            TEST_TRUE(Listeners[i]->AcceptedConnectionCount != 0);
        }
    }
};

void
QuicTestLoadBalancedHandshake(
    const FamilyArgs& Params
    )
{
    const int Family = Params.Family;
    MsQuicRegistration Registration(true);
    TEST_QUIC_SUCCEEDED(Registration.GetInitStatus());
    if (QuitTestIsFeatureSupported(CXPLAT_DATAPATH_FEATURE_RAW)) {
        return; // TODO - QUIC_STATUS_NOT_SUPPORTED
    }

    MsQuicConfiguration ClientConfiguration(Registration, "MsQuicTest", MsQuicCredentialConfig());
    TEST_QUIC_SUCCEEDED(ClientConfiguration.GetInitStatus());

    QUIC_ADDRESS_FAMILY QuicAddrFamily = (Family == 4) ? QUIC_ADDRESS_FAMILY_INET : QUIC_ADDRESS_FAMILY_INET6;
    LoadBalancedServer Listeners(Registration, QuicAddrFamily, MsQuicConnection::SendResumptionCallback, 3);
    TEST_QUIC_SUCCEEDED(Listeners.GetInitStatus());

    QuicAddr ConnLocalAddr(QuicAddrFamily, false);
    uint32_t ResumptionTicketLength = 0;
    uint8_t* ResumptionTicket = nullptr;
    bool SchannelMode = false; // Only determined on first resumed connection.
    ConnLocalAddr.SetPort(33667); // Randomly chosen!
    for (uint32_t i = 0; i < 100; ++i) {
        MsQuicConnection Connection(Registration);
        TEST_QUIC_SUCCEEDED(Connection.GetInitStatus());
        bool TryingResumption = false;
        if (ResumptionTicket) {
            TEST_QUIC_SUCCEEDED(Connection.SetResumptionTicket(ResumptionTicket, ResumptionTicketLength));
            delete[] ResumptionTicket;
            ResumptionTicket = nullptr;
            TryingResumption = true;
        }
        TEST_QUIC_SUCCEEDED(Connection.SetLocalAddr(ConnLocalAddr));
        TEST_QUIC_SUCCEEDED(Connection.Start(ClientConfiguration, Listeners.PublicAddress.GetFamily(), QUIC_TEST_LOOPBACK_FOR_AF(Listeners.PublicAddress.GetFamily()), Listeners.PublicAddress.GetPort()));
        TEST_TRUE(Connection.HandshakeCompleteEvent.WaitTimeout(TestWaitTimeout));
        if (!Connection.HandshakeComplete) {
#ifdef WSAEACCES
            TEST_TRUE(
                Connection.TransportShutdownStatus == QUIC_STATUS_ADDRESS_IN_USE ||
                Connection.TransportShutdownStatus == HRESULT_FROM_WIN32(WSAEACCES));
#else
            TEST_TRUE(Connection.TransportShutdownStatus == QUIC_STATUS_ADDRESS_IN_USE);
#endif

        } else {
            if (SchannelMode) {
                //
                // HACK: Schannel reuses tickets, so it always resumes. Also, no
                // point in waiting for a ticket because it won't send it.
                //
                TEST_TRUE(Connection.HandshakeResumed);

            } else {
                TEST_TRUE(Connection.HandshakeResumed == TryingResumption);
                if (!Connection.ResumptionTicketReceivedEvent.WaitTimeout(TestWaitTimeout)) {
                    if (Connection.HandshakeResumed) {
                        SchannelMode = true; // Schannel doesn't send tickets on resumed connections.
                        ResumptionTicket = nullptr;
                    } else {
                        TEST_FAILURE("Timeout waiting for resumption ticket");
                        return;
                    }
                } else {
                    TEST_TRUE(Connection.ResumptionTicket != nullptr);
                    ResumptionTicketLength = Connection.ResumptionTicketLength;
                    ResumptionTicket = Connection.ResumptionTicket;
                    Connection.ResumptionTicket = nullptr;
                }
            }
            Connection.Shutdown(0); // Best effort start peer shutdown
        }
        ConnLocalAddr.IncrementPort();
    }
    delete[] ResumptionTicket;
    Listeners.ValidateLoadBalancing();
}

void
QuicTestClientSharedLocalPort(
    const FamilyArgs& Params
    )
{
    const int Family = Params.Family;
    MsQuicRegistration Registration(true);
    TEST_QUIC_SUCCEEDED(Registration.GetInitStatus());

    MsQuicConfiguration ServerConfiguration(Registration, "MsQuicTest", ServerSelfSignedCredConfig);
    TEST_QUIC_SUCCEEDED(ServerConfiguration.GetInitStatus());

    MsQuicConfiguration ClientConfiguration(Registration, "MsQuicTest", MsQuicCredentialConfig());
    TEST_QUIC_SUCCEEDED(ClientConfiguration.GetInitStatus());

    QUIC_ADDRESS_FAMILY QuicAddrFamily = (Family == 4) ? QUIC_ADDRESS_FAMILY_INET : QUIC_ADDRESS_FAMILY_INET6;
    QuicAddr ServerLocalAddr(QuicAddrFamily);

    MsQuicAutoAcceptListener Listener1(Registration, ServerConfiguration, MsQuicConnection::NoOpCallback);
    TEST_QUIC_SUCCEEDED(Listener1.Start("MsQuicTest", &ServerLocalAddr.SockAddr));
    TEST_QUIC_SUCCEEDED(Listener1.GetInitStatus());
    QuicAddr Server1LocalAddr;
    TEST_QUIC_SUCCEEDED(Listener1.GetLocalAddr(Server1LocalAddr));

    MsQuicAutoAcceptListener Listener2(Registration, ServerConfiguration, MsQuicConnection::NoOpCallback);
    TEST_QUIC_SUCCEEDED(Listener2.Start("MsQuicTest", &ServerLocalAddr.SockAddr));
    TEST_QUIC_SUCCEEDED(Listener2.GetInitStatus());
    QuicAddr Server2LocalAddr;
    TEST_QUIC_SUCCEEDED(Listener2.GetLocalAddr(Server2LocalAddr));

    MsQuicConnection Connection1(Registration);
    TEST_QUIC_SUCCEEDED(Connection1.GetInitStatus());
    TEST_QUIC_SUCCEEDED(Connection1.SetShareUdpBinding());
    TEST_QUIC_SUCCEEDED(Connection1.Start(ClientConfiguration, Server1LocalAddr.GetFamily(), QUIC_TEST_LOOPBACK_FOR_AF(Server1LocalAddr.GetFamily()), Server1LocalAddr.GetPort()));
    TEST_TRUE(Connection1.HandshakeCompleteEvent.WaitTimeout(TestWaitTimeout));
    TEST_TRUE(Connection1.HandshakeComplete);
    QuicAddr Client1LocalAddr;
    TEST_QUIC_SUCCEEDED(Connection1.GetLocalAddr(Client1LocalAddr));

    MsQuicConnection Connection2(Registration);
    TEST_QUIC_SUCCEEDED(Connection2.GetInitStatus());
    TEST_QUIC_SUCCEEDED(Connection2.SetShareUdpBinding());
    TEST_QUIC_SUCCEEDED(Connection2.SetLocalAddr(Client1LocalAddr));
    TEST_QUIC_SUCCEEDED(Connection2.Start(ClientConfiguration, Server1LocalAddr.GetFamily(), QUIC_TEST_LOOPBACK_FOR_AF(Server1LocalAddr.GetFamily()), Server1LocalAddr.GetPort()));
    TEST_TRUE(Connection2.HandshakeCompleteEvent.WaitTimeout(TestWaitTimeout));
    TEST_TRUE(Connection2.HandshakeComplete);
}

bool
GetTestInterfaceIndices(
    _In_ QUIC_ADDRESS_FAMILY QuicAddrFamily,
    _Out_ uint32_t& LoopbackInterfaceIndex,
    _Out_ uint32_t& OtherInterfaceIndex
    )
{
    CXPLAT_ADAPTER_ADDRESS* Addresses = nullptr;
    uint32_t AddressesCount = 0;
    if (CxPlatDataPathGetLocalAddresses(nullptr, &Addresses, &AddressesCount) == QUIC_STATUS_NOT_SUPPORTED) {
        return false; // Not currently supported by this platform.
    }

    for (uint32_t i = 0; i < AddressesCount; ++i) {
        if (Addresses[i].OperationStatus == CXPLAT_OPERATION_STATUS_UP &&
            QuicAddrGetFamily(&Addresses[i].Address) == QuicAddrFamily) {
            if (Addresses[i].InterfaceType == CXPLAT_IF_TYPE_SOFTWARE_LOOPBACK &&
                LoopbackInterfaceIndex == UINT32_MAX) {
                LoopbackInterfaceIndex = Addresses[i].InterfaceIndex;
            }
            if (Addresses[i].InterfaceType != CXPLAT_IF_TYPE_SOFTWARE_LOOPBACK &&
                OtherInterfaceIndex == UINT32_MAX) {
                OtherInterfaceIndex = Addresses[i].InterfaceIndex;
            }
        }
    }

    CXPLAT_FREE(Addresses, QUIC_POOL_DATAPATH_ADDRESSES);

    return LoopbackInterfaceIndex != UINT32_MAX && OtherInterfaceIndex != UINT32_MAX;
}

void
QuicTestInterfaceBinding(
    const FamilyArgs& Params
    )
{
    const int Family = Params.Family;
    QUIC_ADDRESS_FAMILY QuicAddrFamily = (Family == 4) ? QUIC_ADDRESS_FAMILY_INET : QUIC_ADDRESS_FAMILY_INET6;
    uint32_t LoopbackInterfaceIndex = UINT32_MAX;
    uint32_t OtherInterfaceIndex = UINT32_MAX;
    if (!GetTestInterfaceIndices(QuicAddrFamily, LoopbackInterfaceIndex, OtherInterfaceIndex)) {
        return; // Not supported
    }

    MsQuicRegistration Registration(true);
    TEST_QUIC_SUCCEEDED(Registration.GetInitStatus());

    MsQuicConfiguration ServerConfiguration(Registration, "MsQuicTest", ServerSelfSignedCredConfig);
    TEST_QUIC_SUCCEEDED(ServerConfiguration.GetInitStatus());

    MsQuicConfiguration ClientConfiguration(Registration, "MsQuicTest", MsQuicCredentialConfig());
    TEST_QUIC_SUCCEEDED(ClientConfiguration.GetInitStatus());

    QuicAddr ServerLocalAddr(QuicAddrFamily);
    MsQuicAutoAcceptListener Listener(Registration, ServerConfiguration, MsQuicConnection::NoOpCallback);
    TEST_QUIC_SUCCEEDED(Listener.Start("MsQuicTest", &ServerLocalAddr.SockAddr));
    TEST_QUIC_SUCCEEDED(Listener.GetInitStatus());
    TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(ServerLocalAddr));

    MsQuicConnection Connection1(Registration);
    TEST_QUIC_SUCCEEDED(Connection1.GetInitStatus());
    TEST_QUIC_SUCCEEDED(Connection1.SetLocalInterface(LoopbackInterfaceIndex));
    TEST_QUIC_SUCCEEDED(Connection1.Start(ClientConfiguration, ServerLocalAddr.GetFamily(), QUIC_TEST_LOOPBACK_FOR_AF(ServerLocalAddr.GetFamily()), ServerLocalAddr.GetPort()));
    TEST_TRUE(Connection1.HandshakeCompleteEvent.WaitTimeout(TestWaitTimeout));
    TEST_TRUE(Connection1.HandshakeComplete);

    MsQuicConnection Connection2(Registration);
    TEST_QUIC_SUCCEEDED(Connection2.GetInitStatus());
    TEST_QUIC_SUCCEEDED(Connection2.SetLocalInterface(OtherInterfaceIndex));
    TEST_QUIC_SUCCEEDED(Connection2.Start(ClientConfiguration, ServerLocalAddr.GetFamily(), QUIC_TEST_LOOPBACK_FOR_AF(ServerLocalAddr.GetFamily()), ServerLocalAddr.GetPort()));
    Connection2.HandshakeCompleteEvent.WaitTimeout(TestWaitTimeout);
    TEST_TRUE(!Connection2.HandshakeComplete);
}

struct ListenerContext {
    bool DosModeChangeEventReceived {false};
    CxPlatEvent DosModeChanged;
    static QUIC_STATUS ListenerCallback(_In_ MsQuicListener *, _In_opt_ void* Context, _Inout_ QUIC_LISTENER_EVENT* Event) {
        auto This = static_cast<ListenerContext *>(Context);
        if (Event->Type == QUIC_LISTENER_EVENT_DOS_MODE_CHANGED) {
            This->DosModeChanged.Set();
            This->DosModeChangeEventReceived = true;
        }
        return QUIC_STATUS_SUCCESS;
    }
};

void
QuicTestRetryMemoryLimitConnect(
    const FamilyArgs& Params
    )
{
    const int Family = Params.Family;
    ListenerContext Context;
    QUIC_ADDRESS_FAMILY QuicAddrFamily = (Family == 4) ? QUIC_ADDRESS_FAMILY_INET : QUIC_ADDRESS_FAMILY_INET6;
    uint32_t LoopbackInterfaceIndex = UINT32_MAX;
    uint32_t OtherInterfaceIndex = UINT32_MAX;
    const uint16_t RetryMemoryLimit = 0;
    if (!GetTestInterfaceIndices(QuicAddrFamily, LoopbackInterfaceIndex, OtherInterfaceIndex)) {
        return; // Not supported
    }

    MsQuicRegistration Registration(true);
    TEST_QUIC_SUCCEEDED(Registration.GetInitStatus());
    TEST_TRUE(Registration.IsValid());

    QuicAddr ServerLocalAddr(QuicAddrFamily);
    MsQuicListener Listener(Registration, CleanUpManual, ListenerContext::ListenerCallback, &Context);

    TEST_QUIC_SUCCEEDED(
        MsQuic->SetParam(
            NULL,
            QUIC_PARAM_GLOBAL_RETRY_MEMORY_PERCENT,
            sizeof(RetryMemoryLimit),
            &RetryMemoryLimit));

    uint8_t buffer[1] = {1};
    TEST_QUIC_SUCCEEDED(
        MsQuic->SetParam(
            Listener.Handle,
            QUIC_PARAM_DOS_MODE_EVENTS,
            sizeof(buffer),
            &buffer));

    uint32_t Length = 65535;
    buffer[0] = {0};
    TEST_QUIC_SUCCEEDED(
        Listener.GetParam(
            QUIC_PARAM_DOS_MODE_EVENTS,
            &Length,
            &buffer));
    TEST_EQUAL(Length, sizeof(BOOLEAN)); //sizeof (((QUIC_LISTENER *)0)->DosModeEventsEnabled)
    TEST_EQUAL(buffer[0], 1);

    TEST_QUIC_SUCCEEDED(Listener.Start("MsQuicTest", &ServerLocalAddr.SockAddr));
    TEST_QUIC_SUCCEEDED(Listener.GetInitStatus());
    TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(ServerLocalAddr));
    TEST_TRUE(Context.DosModeChanged.WaitTimeout(TestWaitTimeout));
    TEST_TRUE(Context.DosModeChangeEventReceived);
}

#ifdef QUIC_API_ENABLE_PREVIEW_FEATURES
void
QuicTestCibirExtension(
    const CibirExtensionParams& Params
    )
{
    const int Family = Params.Family;
    const uint8_t Mode = Params.Mode;

    const uint8_t CibirId[] = { 0 /* offset */, 4, 3, 2, 1 };
    const uint8_t CibirIdLength = sizeof(CibirId);
    const bool ShouldConnnect = !!(Mode & 1) == !!(Mode & 2);

    MsQuicRegistration Registration(true);
    TEST_QUIC_SUCCEEDED(Registration.GetInitStatus());

    MsQuicConfiguration ServerConfiguration(Registration, "MsQuicTest", ServerSelfSignedCredConfig);
    TEST_QUIC_SUCCEEDED(ServerConfiguration.GetInitStatus());

    MsQuicConfiguration ClientConfiguration(Registration, "MsQuicTest", MsQuicCredentialConfig());
    TEST_QUIC_SUCCEEDED(ClientConfiguration.GetInitStatus());

    QUIC_ADDRESS_FAMILY QuicAddrFamily = (Family == 4) ? QUIC_ADDRESS_FAMILY_INET : QUIC_ADDRESS_FAMILY_INET6;
    QuicAddr ServerLocalAddr(QuicAddrFamily);
#if defined(_WIN32) && !defined(_KERNEL_MODE)
    QuicTestPortReservation PortReservation(QuicAddrFamily);
    if (UseDuoNic && (Mode & 1)) {
        //
        // CIBIR + XDP requires an explicit local port. Reserve an ephemeral port
        // up front so the listener always binds to a known port.
        //
        TEST_NOT_EQUAL(0, PortReservation.Port);
        ServerLocalAddr.SetPort(PortReservation.Port);
    }
#endif
    MsQuicAutoAcceptListener Listener(Registration, ServerConfiguration, MsQuicConnection::NoOpCallback);
    if (Mode & 1) {
        TEST_QUIC_SUCCEEDED(Listener.SetCibirId(CibirId, CibirIdLength));
    }

    TEST_QUIC_SUCCEEDED(Listener.Start("MsQuicTest", &ServerLocalAddr.SockAddr));
    TEST_QUIC_SUCCEEDED(Listener.GetInitStatus());
    TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(ServerLocalAddr));

    MsQuicConnection Connection(Registration);
    TEST_QUIC_SUCCEEDED(Connection.GetInitStatus());
    if (Mode & 2) {
        TEST_QUIC_SUCCEEDED(Connection.SetShareUdpBinding());
        TEST_QUIC_SUCCEEDED(Connection.SetCibirId(CibirId, CibirIdLength));
    }
    if (!ShouldConnnect) {
        // TODO - Set expected transport error
    }
    TEST_QUIC_SUCCEEDED(Connection.Start(ClientConfiguration, ServerLocalAddr.GetFamily(), QUIC_TEST_LOOPBACK_FOR_AF(ServerLocalAddr.GetFamily()), ServerLocalAddr.GetPort()));
    Connection.HandshakeCompleteEvent.WaitTimeout(TestWaitTimeout);
    TEST_EQUAL(Connection.HandshakeComplete, ShouldConnnect);
}

#endif // QUIC_API_ENABLE_PREVIEW_FEATURES

void
QuicTestClientBlockedSourcePort(
    const FamilyArgs& Params
    )
{
    const int Family = Params.Family;
    MsQuicRegistration Registration(true);
    TEST_QUIC_SUCCEEDED(Registration.GetInitStatus());

    MsQuicConfiguration ServerConfiguration(Registration, "MsQuicTest", ServerSelfSignedCredConfig);
    TEST_QUIC_SUCCEEDED(ServerConfiguration.GetInitStatus());

    MsQuicSettings ClientSettings;
    ClientSettings.SetDisconnectTimeoutMs(500);

    MsQuicConfiguration ClientConfiguration(Registration, "MsQuicTest", ClientSettings, MsQuicCredentialConfig());
    TEST_QUIC_SUCCEEDED(ClientConfiguration.GetInitStatus());

    const QUIC_ADDRESS_FAMILY QuicAddrFamily = (Family == 4) ? QUIC_ADDRESS_FAMILY_INET : QUIC_ADDRESS_FAMILY_INET6;
    QuicAddr ServerLocalAddr(QuicAddrFamily);

    MsQuicAutoAcceptListener Listener(Registration, ServerConfiguration, MsQuicConnection::NoOpCallback);
    TEST_QUIC_SUCCEEDED(Listener.Start("MsQuicTest", &ServerLocalAddr.SockAddr));
    TEST_QUIC_SUCCEEDED(Listener.GetInitStatus());
    TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(ServerLocalAddr));

    MsQuicConnection Client(Registration);
    TEST_QUIC_SUCCEEDED(Client.GetInitStatus());
    TEST_QUIC_SUCCEEDED(Client.SetLocalAddr(QuicAddr(QuicAddrFamily, (uint16_t)11211 /* memcache port */)));
    TEST_QUIC_SUCCEEDED(Client.Start(ClientConfiguration, QuicAddrFamily, QUIC_TEST_LOOPBACK_FOR_AF(QuicAddrFamily), ServerLocalAddr.GetPort()));
    TEST_TRUE(Client.HandshakeCompleteEvent.WaitTimeout(TestWaitTimeout));
    TEST_TRUE(!Client.HandshakeComplete);
    TEST_EQUAL(Client.TransportShutdownStatus, QUIC_STATUS_CONNECTION_TIMEOUT);

    QUIC_LISTENER_STATISTICS ListenerStats {0};
    TEST_QUIC_SUCCEEDED(Listener.GetStatistics(ListenerStats));
    TEST_TRUE(ListenerStats.BindingRecvDroppedPackets > 0);
}

void
QuicTestChangeAlpn(
    void
    )
{
    MsQuicRegistration Registration;
    TEST_TRUE(Registration.IsValid());

    // Success cases
    {
        const char* FirstAlpns[] = {"quic1", "quic1", "VerifyThisAsQuicALPN", "VerifyThisAsQuicALPN", "quic1"};
        const char* SecondAlpns[] = {"MsQuicTest", "MsQuicVerifyThisAsQuicALPN", "MsQuicTest", "MsQuicVerifyThisAsQuicALPN", "MsQuicTest"};
        for (uint32_t idx = 0; idx < ARRAYSIZE(FirstAlpns); ++idx) {
            MsQuicAlpn Alpn(FirstAlpns[idx], SecondAlpns[idx]);

            MsQuicAlpn NewAlpn(SecondAlpns[idx]);

            MsQuicSettings Settings;
            Settings.SetIdleTimeoutMs(3000);

            MsQuicConfiguration ServerConfiguration(Registration, NewAlpn, Settings, ServerSelfSignedCredConfig);
            TEST_TRUE(ServerConfiguration.IsValid());

            MsQuicCredentialConfig ClientCredConfig;
            MsQuicConfiguration ClientConfiguration(Registration, Alpn, Settings, ClientCredConfig);
            TEST_TRUE(ClientConfiguration.IsValid());

            QUIC_ADDRESS_FAMILY QuicAddrFamily = QUIC_ADDRESS_FAMILY_INET;

            {
                UniquePtr<TestConnection> Server;
                TestListener Listener(Registration, ListenerAcceptConnection, ServerConfiguration);
                TEST_TRUE(Listener.IsValid());
                QuicAddr ServerLocalAddr(QuicAddrFamily);
                TEST_QUIC_SUCCEEDED(Listener.Start(Alpn, &ServerLocalAddr.SockAddr));

                TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(ServerLocalAddr));

                {
                    ServerAcceptContext ServerAcceptCtx(&Server);
                    Listener.Context = &ServerAcceptCtx;

                    {
                        TestConnection Client(Registration);
                        TEST_TRUE(Client.IsValid());
                        Client.SetSslKeyLogFilePath();

                        TEST_QUIC_SUCCEEDED(
                            Client.Start(
                                ClientConfiguration,
                                QuicAddrFamily,
                                QUIC_TEST_LOOPBACK_FOR_AF(
                                    QuicAddrGetFamily(&ServerLocalAddr.SockAddr)),
                                ServerLocalAddr.GetPort()));

                        if (!Client.WaitForConnectionComplete()) {
                            return;
                        }
                        TEST_TRUE(Client.GetIsConnected());

                        TEST_NOT_EQUAL(nullptr, Server);
                        Server->SetSslKeyLogFilePath();
                        if (!Server->WaitForConnectionComplete()) {
                            return;
                        }
                        TEST_TRUE(Server->GetIsConnected());

                        auto& AlpnBuffer = NewAlpn[0];

                        TEST_EQUAL(Server->GetNegotiatedAlpnLength(), AlpnBuffer.Length);
                        for (uint32_t i = 0; i < AlpnBuffer.Length; i++) {
                            TEST_EQUAL(Server->GetNegotiatedAlpn()[i], AlpnBuffer.Buffer[i]);
                        }

                        TEST_EQUAL(Client.GetNegotiatedAlpnLength(), AlpnBuffer.Length);
                        for (uint32_t i = 0; i < AlpnBuffer.Length; i++) {
                            TEST_EQUAL(Client.GetNegotiatedAlpn()[i], AlpnBuffer.Buffer[i]);
                        }
                    }
                }
            }
        }
    }
    // Failure cases
    {
        MsQuicAlpn Alpn("quic1", "MsQuicTest");

        MsQuicAlpn NewAlpn("MsQuicTest23");

        MsQuicSettings Settings;
        Settings.SetIdleTimeoutMs(3000);

        MsQuicConfiguration ServerConfiguration(Registration, NewAlpn, Settings, ServerSelfSignedCredConfig);
        TEST_TRUE(ServerConfiguration.IsValid());

        MsQuicCredentialConfig ClientCredConfig;
        MsQuicConfiguration ClientConfiguration(Registration, Alpn, Settings, ClientCredConfig);
        TEST_TRUE(ClientConfiguration.IsValid());

        QUIC_ADDRESS_FAMILY QuicAddrFamily = QUIC_ADDRESS_FAMILY_INET;

        {
            UniquePtr<TestConnection> Server;
            TestListener Listener(Registration, ListenerAcceptConnection, ServerConfiguration);
            TEST_TRUE(Listener.IsValid());
            QuicAddr ServerLocalAddr(QuicAddrFamily);
            TEST_QUIC_SUCCEEDED(Listener.Start(Alpn, &ServerLocalAddr.SockAddr));

            TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(ServerLocalAddr));

            {
                ServerAcceptContext ServerAcceptCtx(&Server);
                ServerAcceptCtx.ExpectedTransportCloseStatus = QUIC_STATUS_ALPN_NEG_FAILURE;
                Listener.Context = &ServerAcceptCtx;

                {
                    TestConnection Client(Registration);
                    TEST_TRUE(Client.IsValid());

                    Client.SetExpectedTransportCloseStatus(QUIC_STATUS_ALPN_NEG_FAILURE);

                    TEST_QUIC_SUCCEEDED(
                        Client.Start(
                            ClientConfiguration,
                            QuicAddrFamily,
                            QUIC_TEST_LOOPBACK_FOR_AF(
                                QuicAddrGetFamily(&ServerLocalAddr.SockAddr)),
                            ServerLocalAddr.GetPort()));

                    if (!Client.WaitForConnectionComplete()) {
                        return;
                    }
                    TEST_FALSE(Client.GetIsConnected());

                    TEST_NOT_EQUAL(nullptr, Server);
                    if (!Server->WaitForConnectionComplete()) {
                        return;
                    }
                    TEST_FALSE(Server->GetIsConnected());
                }
            }
        }
    }
}

#ifdef QUIC_API_ENABLE_PREVIEW_FEATURES
_Function_class_(NEW_CONNECTION_CALLBACK)
static
bool
QUIC_API
ListenerAcceptConnectionTestTP(
    _In_ TestListener* Listener,
    _In_ HQUIC ConnectionHandle
    )
{
    ServerAcceptContext* AcceptContext = (ServerAcceptContext*)Listener->Context;
    const BOOLEAN Disable = TRUE;
    QUIC_STATUS Status;
    if (QUIC_FAILED(
        Status = MsQuic->SetParam(
            ConnectionHandle,
            QUIC_PARAM_CONN_DISABLE_VNE_TP_GENERATION,
            sizeof(Disable),
            &Disable))) {
        TEST_FAILURE("Failed to disable VNE TP generation, 0x%x", Status);
        return false;
    }
    if (AcceptContext->TestTP == nullptr) {
        TEST_FAILURE("Did you forget to set the test TP on the acceptcontext?");
        return false;
    }
    if (QUIC_FAILED(
        Status = MsQuic->SetParam(
            ConnectionHandle,
            QUIC_PARAM_CONN_TEST_TRANSPORT_PARAMETER,
            sizeof(*AcceptContext->TestTP),
            AcceptContext->TestTP))) {
        TEST_FAILURE("Failed to set test TP on connection, 0x%x", Status);
        return false;
    }
    return ListenerAcceptConnection(Listener, ConnectionHandle);
}

void
QuicTestCustomVNTP(
    _In_ bool TestServer,
    _In_ QUIC_PRIVATE_TRANSPORT_PARAMETER* TestTP
    )
{
    MsQuicRegistration Registration;
    TEST_QUIC_SUCCEEDED(Registration.GetInitStatus());

    MsQuicAlpn Alpn("MsQuicTest");

    ClearGlobalVersionListScope ClearVersionsScope;
    BOOLEAN Enabled = TRUE;
    TEST_QUIC_SUCCEEDED(
        MsQuic->SetParam(
            NULL,
            QUIC_PARAM_GLOBAL_VERSION_NEGOTIATION_ENABLED,
            sizeof(Enabled),
            &Enabled));

    MsQuicConfiguration ServerConfiguration(Registration, Alpn, ServerSelfSignedCredConfig);
    TEST_QUIC_SUCCEEDED(ServerConfiguration.GetInitStatus());

    MsQuicConfiguration ClientConfiguration(Registration, Alpn, MsQuicCredentialConfig());
    TEST_QUIC_SUCCEEDED(ClientConfiguration.GetInitStatus());

    QUIC_ADDRESS_FAMILY QuicAddrFamily = QUIC_ADDRESS_FAMILY_INET;

    {
        UniquePtr<TestConnection> Server;
        TestListener Listener(Registration, TestServer ? ListenerAcceptConnectionTestTP : ListenerAcceptConnection, ServerConfiguration);
        TEST_TRUE(Listener.IsValid());
        QuicAddr ServerLocalAddr(QuicAddrFamily);
        TEST_QUIC_SUCCEEDED(Listener.Start(Alpn, &ServerLocalAddr.SockAddr));

        TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(ServerLocalAddr));

        {
            ServerAcceptContext ServerAcceptCtx(&Server);
            ServerAcceptCtx.ExpectedTransportCloseStatus = QUIC_STATUS_INTERNAL_ERROR;
            Listener.Context = &ServerAcceptCtx;
            ServerAcceptCtx.TestTP = TestTP;
            {
                TestConnection Client(Registration);
                if (!TestServer) {
                    Client.SetTestTransportParameter(TestTP);
                    BOOLEAN Disable = TRUE;
                    TEST_QUIC_SUCCEEDED(
                        MsQuic->SetParam(
                            Client.GetConnection(),
                            QUIC_PARAM_CONN_DISABLE_VNE_TP_GENERATION,
                            sizeof(Disable),
                            &Disable));
                }
                TEST_TRUE(Client.IsValid());
                Client.SetSslKeyLogFilePath();
                Client.SetExpectedTransportCloseStatus(QUIC_STATUS_INTERNAL_ERROR);

                TEST_QUIC_SUCCEEDED(
                    Client.Start(
                        ClientConfiguration,
                        QuicAddrFamily,
                        QUIC_TEST_LOOPBACK_FOR_AF(QuicAddrFamily),
                        ServerLocalAddr.GetPort()));

                if (!Client.WaitForConnectionComplete()) {
                    return;
                }
                TEST_FALSE(Client.GetIsConnected());

                if (TestServer) {
                    TEST_NOT_EQUAL(nullptr, Server);
                    Server->SetSslKeyLogFilePath();
                    if (!Server->WaitForConnectionComplete()) {
                        return;
                    }
                    TEST_FALSE(Server->GetIsConnected());
                }
            }

        }
    }
}

#define QUIC_TP_ID_VERSION_NEGOTIATION_EXT                  0x11

void
QuicTestVNTPOddSize(
    _In_ const OddSizeVnTpParams& Params
    )
{
    const auto& TestServer = Params.TestServer;
    const auto VNTPSize = Params.VnTpSize;

    QUIC_PRIVATE_TRANSPORT_PARAMETER TestTP;
    TestTP.Type = QUIC_TP_ID_VERSION_NEGOTIATION_EXT;
    TestTP.Length = VNTPSize;
    UniquePtr<uint8_t[]> TPData(
        VNTPSize ? new(std::nothrow) uint8_t[VNTPSize] : nullptr);
    TestTP.Buffer = TPData.get();

    if (VNTPSize > 0) {
        TEST_TRUE(TPData.get());
        CxPlatZeroMemory(TPData.get(), VNTPSize);
    }

    if (VNTPSize >= sizeof(uint32_t)) {
        uint32_t Latest = QUIC_VERSION_LATEST;
        //
        // Ensure that if a chosen_version can fit, it is a valid version.
        //
        CxPlatCopyMemory(TPData.get(), &Latest, sizeof(uint32_t));
    }

    QuicTestCustomVNTP(TestServer, &TestTP);
}

void
QuicTestVNTPChosenVersionMismatch(
    const bool& TestServer
    )
{
    const uint32_t VNTPSize = 8;

    QUIC_PRIVATE_TRANSPORT_PARAMETER TestTP;
    TestTP.Type = QUIC_TP_ID_VERSION_NEGOTIATION_EXT;
    TestTP.Length = VNTPSize;
    UniquePtr<uint8_t[]> TPData(new(std::nothrow) uint8_t[VNTPSize]);
    TestTP.Buffer = TPData.get();

    const uint32_t WrongVersion = QUIC_VERSION_MS_1;

    CxPlatCopyMemory(TPData.get(), &WrongVersion, sizeof(WrongVersion));
    CxPlatCopyMemory(TPData.get() + sizeof(WrongVersion), &WrongVersion, sizeof(WrongVersion));

    QuicTestCustomVNTP(TestServer, &TestTP);
}

void
QuicTestVNTPChosenVersionZero(
    const bool& TestServer
    )
{
    const uint32_t VNTPSize = 3 * sizeof(uint32_t);

    QUIC_PRIVATE_TRANSPORT_PARAMETER TestTP;
    TestTP.Type = QUIC_TP_ID_VERSION_NEGOTIATION_EXT;
    TestTP.Length = VNTPSize;
    UniquePtr<uint8_t[]> TPData(new(std::nothrow) uint8_t[VNTPSize]);
    TestTP.Buffer = TPData.get();

    const uint32_t ZeroVersion = 0;
    const uint32_t Version1 = QUIC_VERSION_1;
    const uint32_t Version2 = QUIC_VERSION_2;
    uint8_t* Cursor = TPData.get();

    CxPlatCopyMemory(Cursor, &ZeroVersion, sizeof(ZeroVersion));
    Cursor += sizeof(uint32_t);
    //
    // Use Version 2 when testing server because the server will perform
    // Compatible Version Negotiation, and if using Version1, the client
    // will fail for the wrong reason: Long Header Version/Chosen Version
    // mismatch.
    //
    CxPlatCopyMemory(Cursor, TestServer ? &Version2 : &Version1, sizeof(Version1));
    Cursor += sizeof(uint32_t);
    CxPlatCopyMemory(Cursor, &ZeroVersion, sizeof(ZeroVersion));

    QuicTestCustomVNTP(TestServer, &TestTP);
}

void
QuicTestVNTPOtherVersionZero(
    const bool& TestServer
    )
{
    const uint32_t VNTPSize = 3 * sizeof(uint32_t);

    QUIC_PRIVATE_TRANSPORT_PARAMETER TestTP;
    TestTP.Type = QUIC_TP_ID_VERSION_NEGOTIATION_EXT;
    TestTP.Length = VNTPSize;
    UniquePtr<uint8_t[]> TPData(new(std::nothrow) uint8_t[VNTPSize]);
    TestTP.Buffer = TPData.get();

    const uint32_t ZeroVersion = 0;
    const uint32_t Version1 = QUIC_VERSION_1;
    uint8_t* Cursor = TPData.get();

    CxPlatCopyMemory(Cursor, &Version1, sizeof(Version1));
    Cursor += sizeof(uint32_t);
    CxPlatCopyMemory(Cursor, &Version1, sizeof(Version1));
    Cursor += sizeof(uint32_t);
    CxPlatCopyMemory(Cursor, &ZeroVersion, sizeof(ZeroVersion));

    QuicTestCustomVNTP(TestServer, &TestTP);
}
#endif // QUIC_API_ENABLE_PREVIEW_FEATURES

void
QuicTestHandshakeSpecificLossPatterns(
    const HandshakeLossPatternsArgs& Params
    )
{
    int Family = Params.Family;
    QUIC_CONGESTION_CONTROL_ALGORITHM CcAlgo = Params.CcAlgo;

    MsQuicRegistration Registration(true);
    TEST_QUIC_SUCCEEDED(Registration.GetInitStatus());

    MsQuicSettings Settings;
    Settings.SetIdleTimeoutMs(60000)
        .SetDisconnectTimeoutMs(60000)
        .SetInitialRttMs(20)
        .SetCongestionControlAlgorithm(CcAlgo);

    MsQuicConfiguration ServerConfiguration(Registration, "MsQuicTest", Settings, ServerSelfSignedCredConfig);
    TEST_QUIC_SUCCEEDED(ServerConfiguration.GetInitStatus());

    MsQuicConfiguration ClientConfiguration(Registration, "MsQuicTest", Settings, MsQuicCredentialConfig());
    TEST_QUIC_SUCCEEDED(ClientConfiguration.GetInitStatus());

    QuicAddr ServerLocalAddr((Family == 4) ? QUIC_ADDRESS_FAMILY_INET : QUIC_ADDRESS_FAMILY_INET6);
    MsQuicAutoAcceptListener Listener(Registration, ServerConfiguration, MsQuicConnection::NoOpCallback);
    TEST_QUIC_SUCCEEDED(Listener.Start("MsQuicTest", &ServerLocalAddr.SockAddr));
    TEST_QUIC_SUCCEEDED(Listener.GetInitStatus());
    TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(ServerLocalAddr));

    for (uint64_t Bitmap = 1; Bitmap < 128; ++Bitmap) {
        char Name[64]; sprintf_s(Name, sizeof(Name), "DoHandshake %llu", (unsigned long long)Bitmap);
        TestScopeLogger logScope(Name);
        BitmapLossHelper LossHelper(Bitmap);
        MsQuicConnection Connection(Registration);
        TEST_QUIC_SUCCEEDED(Connection.GetInitStatus());
        TEST_QUIC_SUCCEEDED(Connection.Start(ClientConfiguration, ServerLocalAddr.GetFamily(), QUIC_TEST_LOOPBACK_FOR_AF(ServerLocalAddr.GetFamily()), ServerLocalAddr.GetPort()));
        TEST_TRUE(Connection.HandshakeCompleteEvent.WaitTimeout(TestWaitTimeout*20));
        TEST_TRUE(Connection.HandshakeComplete);
        Listener.LastConnection->Shutdown(0, QUIC_CONNECTION_SHUTDOWN_FLAG_SILENT);
    }
}

struct ConnectionPoolConnectionContext {
    CxPlatEvent ConnectedEvent{};
    uint16_t IdealProcessor{};
    uint16_t PartitionIndex{};
    bool Connected{false};
    HQUIC ConnectionHandle{};
    bool SpuriousNotification{false};

    static QUIC_STATUS ConnCallback(_In_ HQUIC Connection, _In_opt_ void* Context, _Inout_ QUIC_CONNECTION_EVENT* Event) {
        auto* This = (ConnectionPoolConnectionContext*)Context;

        if (This->ConnectionHandle == nullptr) {
            This->ConnectionHandle = Connection;
        } else if (This->ConnectionHandle != Connection) {
            //
            // If a connection fails to start inline, the connection pool implementation will reuse
            // the same context with a new connection in its retry logic.
            // No notification must be received by the app for the failing connection.
            //
            This->SpuriousNotification = true;
        }

        switch (Event->Type) {
            case QUIC_CONNECTION_EVENT_CONNECTED:
                This->Connected = true;
                This->ConnectedEvent.Set();
                break;
            case QUIC_CONNECTION_EVENT_IDEAL_PROCESSOR_CHANGED:
                This->IdealProcessor = Event->IDEAL_PROCESSOR_CHANGED.IdealProcessor;
                This->PartitionIndex = Event->IDEAL_PROCESSOR_CHANGED.PartitionIndex;
                break;
            default:
                break;
        }
        return QUIC_STATUS_SUCCESS;
    }
};

#ifdef QUIC_API_ENABLE_PREVIEW_FEATURES
void
QuicTestConnectionPoolCreate(
    const ConnectionPoolCreateArgs& Params
    )
{
    int Family = Params.Family;
    uint16_t NumberOfConnections = Params.NumberOfConnections;
    bool XdpSupported = Params.XdpSupported;
    bool TestCibirSupport = Params.TestCibirSupport;

    QUIC_ADDRESS_FAMILY QuicAddrFamily = (Family == 4) ? QUIC_ADDRESS_FAMILY_INET : QUIC_ADDRESS_FAMILY_INET6;
    const uint8_t CibirId[] = { 0 /* offset */, 4, 3, 2, 1 };
    const uint8_t CibirIdLength = sizeof(CibirId);

    MsQuicRegistration Registration(true);
    TEST_QUIC_SUCCEEDED(Registration.GetInitStatus());
    MsQuicAlpn Alpn("MsQuicTest");

    MsQuicSettings Settings;
    Settings.SetIdleTimeoutMs(TestWaitTimeout);
    Settings.SetPeerBidiStreamCount(1);

    MsQuicConfiguration ServerConfiguration(Registration, Alpn, Settings, ServerSelfSignedCredConfig);
    TEST_QUIC_SUCCEEDED(ServerConfiguration.GetInitStatus());

    MsQuicConfiguration ClientConfiguration(Registration, Alpn, Settings, MsQuicCredentialConfig());
    TEST_QUIC_SUCCEEDED(ClientConfiguration.GetInitStatus());

    QuicAddr ServerAddr(QuicAddrFamily);

    if (XdpSupported) {
        QuicAddrSetToDuoNic(&ServerAddr.SockAddr);
    }

#if defined(_WIN32) && !defined(_KERNEL_MODE)
    QuicTestPortReservation PortReservation(QuicAddrFamily);
    if (UseDuoNic && TestCibirSupport) {
        //
        // If Cibir+XDP mode is active, we can't pass in a 0 local port
        // hoping the stack will assign us an ephemeral port.
        //
        TEST_NOT_EQUAL(0, PortReservation.Port);
        ServerAddr.SetPort(PortReservation.Port);
    }
#endif

    //
    // Make sure to create the connection contexts before the connections,
    // to ensure they are not freed before the connection is closed.
    //
    UniquePtrArray<ConnectionPoolConnectionContext> Contexts(new(std::nothrow) ConnectionPoolConnectionContext[NumberOfConnections]);
    TEST_NOT_EQUAL(nullptr, Contexts);

    UniquePtrArray<ConnectionPoolConnectionContext*> ContextPtrs(new(std::nothrow) ConnectionPoolConnectionContext*[NumberOfConnections]);
    TEST_NOT_EQUAL(nullptr, ContextPtrs);

    UniquePtrArray<ConnectionScope> Connections(new(std::nothrow) ConnectionScope[NumberOfConnections]);
    TEST_NOT_EQUAL(nullptr, Connections);

    for (uint32_t i = 0; i < NumberOfConnections; ++i) {
        ContextPtrs[i] = &Contexts[i];
        Contexts[i].Connected = false;
        Contexts[i].IdealProcessor = 0;
        Contexts[i].PartitionIndex = 0;
    }

    MsQuicAutoAcceptListener Listener(Registration, ServerConfiguration, MsQuicConnection::NoOpCallback);
    TEST_QUIC_SUCCEEDED(Listener.GetInitStatus());

    if (TestCibirSupport) {
        TEST_QUIC_SUCCEEDED(Listener.SetCibirId(CibirId, CibirIdLength));
    }

    TEST_QUIC_SUCCEEDED(Listener.Start(Alpn, ServerAddr));
    TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(ServerAddr));

    //
    // Build the connection pool configuration based on test options.
    //
    QUIC_CONNECTION_POOL_CONFIG PoolConfig{};
    PoolConfig.Registration = Registration;
    PoolConfig.Configuration = ClientConfiguration;
    PoolConfig.Handler = ConnectionPoolConnectionContext::ConnCallback;
    PoolConfig.ServerName = QUIC_LOCALHOST_FOR_AF(QuicAddrFamily);
    if (XdpSupported) {
        PoolConfig.ServerAddress = &ServerAddr.SockAddr;
    }
    PoolConfig.ServerPort = ServerAddr.GetPort();
    PoolConfig.Context = (void**)ContextPtrs.get();
    PoolConfig.Family = QuicAddrFamily;
    PoolConfig.NumberOfConnections = NumberOfConnections;
    PoolConfig.Flags = QUIC_CONNECTION_POOL_FLAG_NONE;

    //
    // Provide CIBIR IDs if requested for the test.
    //
    UniquePtrArray<uint8_t*> CibirIdPtrs(new(std::nothrow) uint8_t*[NumberOfConnections]);
    TEST_NOT_EQUAL(nullptr, CibirIdPtrs);
    UniquePtrArray<uint8_t> CibirIdBuffer(new(std::nothrow) uint8_t[NumberOfConnections * CibirIdLength]);
    TEST_NOT_EQUAL(nullptr, CibirIdBuffer);
    if (TestCibirSupport) {
        for (uint32_t i = 0; i < NumberOfConnections; i++) {
            CxPlatCopyMemory(&(CibirIdBuffer[i * CibirIdLength]), CibirId, CibirIdLength);
            CibirIdPtrs[i] = &CibirIdBuffer[i * CibirIdLength];
        }
        PoolConfig.CibirIds = CibirIdPtrs.get();
        PoolConfig.CibirIdLength = CibirIdLength;
    }

    //
    // Create the connection pool.
    //
    QUIC_STATUS Status = MsQuic->ConnectionPoolCreate(&PoolConfig, &(Connections.get()->Handle));
    if (XdpSupported) {
        TEST_QUIC_SUCCEEDED(Status);
        for (uint32_t i = 0; i < NumberOfConnections; i++) {
            //
            // Verify the client connection is connected.
            //
            Contexts[i].ConnectedEvent.WaitTimeout(TestWaitTimeout);
            if (!Contexts[i].Connected) {
                TEST_FAILURE("Client connection %u failed to connect", i);
            }
            if (Contexts[i].SpuriousNotification) {
                TEST_FAILURE("Context %u received notification for a failed connection", i);
            }
        }
        TEST_EQUAL(NumberOfConnections, Listener.AcceptedConnectionCount);
    } else {
        //
        // When testing no XDP support, the loopback address is used,
        // and XDP doesn't support the loopback interface, so the
        // expected error is "NOT_FOUND" since XDP isn't found for that
        // interface.
        // In the case the platform doesn't support XDP at all,
        // NOT_SUPPORTED is expected.
        //
        if (Status != QUIC_STATUS_NOT_SUPPORTED &&
            Status != QUIC_STATUS_FILE_NOT_FOUND &&
            Status != QUIC_STATUS_NOT_FOUND) {
            TEST_FAILURE(
                "Expected QUIC_STATUS_NOT_SUPPORTED or QUIC_STATUS_NOT_FOUND, but got 0x%x",
                Status);
        }
    }
}

void
QuicTestXdpMapModeHandshake(
    const XdpMapModeArgs& Params
    )
{
    QUIC_ADDRESS_FAMILY QuicAddrFamily =
        (Params.Family == 4) ? QUIC_ADDRESS_FAMILY_INET : QUIC_ADDRESS_FAMILY_INET6;

    MsQuicRegistration Registration;
    TEST_TRUE(Registration.IsValid());

    MsQuicAlpn Alpn("MsQuicTest");

    MsQuicSettings Settings;
    Settings.SetPeerBidiStreamCount(1);
    Settings.SetIdleTimeoutMs(10000);

    MsQuicConfiguration ServerConfiguration(Registration, Alpn, Settings, ServerSelfSignedCredConfig);
    TEST_TRUE(ServerConfiguration.IsValid());

    MsQuicCredentialConfig ClientCredConfig;
    MsQuicConfiguration ClientConfiguration(Registration, Alpn, Settings, ClientCredConfig);
    TEST_TRUE(ClientConfiguration.IsValid());

    //
    // CIBIR ID in API format: {offset, id_byte0, ...}
    //
    const uint8_t CibirId[] = { 0 /* offset */, 4, 3, 2, 1 };
    const uint8_t CibirIdLength = sizeof(CibirId);

    UniquePtr<TestConnection> Server;
    ServerAcceptContext ServerAcceptCtx(&Server);
    TestListener Listener(Registration, ListenerAcceptConnection, ServerConfiguration);
    TEST_TRUE(Listener.IsValid());

    Listener.Context = &ServerAcceptCtx;
    if (Params.UseCibir) {
        TEST_QUIC_SUCCEEDED(Listener.SetCibirId(CibirId, CibirIdLength));
    }

    QuicAddr ServerLocalAddr(QuicAddrFamily);
    QuicAddrSetPort(&ServerLocalAddr.SockAddr, Params.ServerPort);
    TEST_QUIC_SUCCEEDED(Listener.Start(Alpn, &ServerLocalAddr.SockAddr));
    TEST_QUIC_SUCCEEDED(Listener.GetLocalAddr(ServerLocalAddr));

    TestConnection Client(Registration);
    TEST_TRUE(Client.IsValid());

    if (Params.UseCibir) {
        TEST_QUIC_SUCCEEDED(Client.SetShareUdpBinding(true));
        TEST_QUIC_SUCCEEDED(
            MsQuic->SetParam(
                Client.GetConnection(),
                QUIC_PARAM_CONN_CIBIR_ID,
                CibirIdLength,
                CibirId));
    }

    QuicAddr ClientLocalAddr(QuicAddrFamily);
    QuicAddrSetToDuoNicClient(&ClientLocalAddr.SockAddr);
    QuicAddrSetPort(&ClientLocalAddr.SockAddr, Params.ClientPort);
    TEST_QUIC_SUCCEEDED(Client.SetLocalAddr(ClientLocalAddr));

    QuicAddr RemoteAddr{QuicAddrGetFamily(&ServerLocalAddr.SockAddr), ServerLocalAddr.GetPort()};
    QuicAddrSetToDuoNic(&RemoteAddr.SockAddr);
    TEST_QUIC_SUCCEEDED(Client.SetRemoteAddr(RemoteAddr));

    TEST_QUIC_SUCCEEDED(
        Client.Start(
            ClientConfiguration,
            QuicAddrFamily,
            QUIC_LOCALHOST_FOR_AF(QuicAddrFamily),
            ServerLocalAddr.GetPort()));

    if (!Client.WaitForConnectionComplete()) {
        return;
    }
    TEST_TRUE(Client.GetIsConnected());

    TEST_NOT_EQUAL(nullptr, Server);
    if (!Server->WaitForConnectionComplete()) {
        return;
    }
    TEST_TRUE(Server->GetIsConnected());

    Client.Shutdown(QUIC_CONNECTION_SHUTDOWN_FLAG_NONE, 0);
}

#endif // QUIC_API_ENABLE_PREVIEW_FEATURES
