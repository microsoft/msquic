GPreview features
=========
> [!IMPORTANT]
>
> Preview features are recently included features in the MsQuic library.
>
> The API for the preview features should be considered unstable / not fully baked in / subject to change.
>
> Please be aware of these additional risks before using the preview feature API.
>

New features added to the MsQuic library are exposed through newly added API as a preview, for stabilization and gradual adoption.

These new API are first made available in the export headers only in the **Preview mode**. The underlying functionality is still present in the MsQuic library but is unreachable through regular API.

When a new feature is deemed ready for wider use, its API is moved from the preview portion to the regular portion of MsQuic library headers.

## QUIC_API_ENABLE_PREVIEW_FEATURES

A preview feature's API declarations (typically in msquic.h) are placed within pre-processor conditional sections that are enabled using the QUIC_API_ENABLE_PREVIEW_FEATURES macro, to isolate it from the rest of the established API.

Any application wanting to use the preview features must declare this macro (and set it to 1) before including the MsQuic headers.

## Current list of Preview features

### Reliable Reset Negotiated

TODO

### Oneway Delay Negotiated

TODO

### Network Statistics

TODO

### App-provided receive buffers

- [StreamProvideReceiveBuffers](api/StreamProvideReceiveBuffers.md)
- [QUIC_API_ENABLE_PREVIEW_FEATURES](api/QUIC_STREAM_EVENT.md#quic_stream_event_receive_buffer_needed)

### Encrypted ClientHello

An application can use the OpenSSL provider to protect its private DNS name and ALPN in a QUIC handshake. MsQuic implements shared mode, where one endpoint holds the ECH key and terminates TLS. [RFC 9849](https://www.rfc-editor.org/rfc/rfc9849.html)

To build and exercise the preview, install an ECH-enabled OpenSSL 4.0.4 or newer in the 4.0 series, or 4.1.1 or later. These versions support QUIC transport parameters in both ClientHello messages across a TLS HelloRetryRequest. [OpenSSL issue 33231](https://github.com/openssl/openssl/issues/33231)

```powershell
./scripts/build.ps1 -Tls openssl -UseExternalOpenSSL -OpenSSLRootDir <openssl-install>
./scripts/test.ps1 -Tls openssl -Filter '*EncryptedClientHello*'
```

Define `QUIC_API_ENABLE_PREVIEW_FEATURES` before including `msquic.h`. Query `QUIC_PARAM_GLOBAL_TLS_ECH_CAPABLE` with a `BOOLEAN` to check the loaded provider. Schannel, QuicTLS, and OpenSSL builds without the required ECH support report `FALSE`. [Build options](BUILD.md)

1. Generate a server ECH key, for example with `openssl ech -public_name cover.example -out ech.pem`. Load the server's ordinary TLS certificate and key into its configuration, then set `QUIC_PARAM_CONFIGURATION_ECH_KEYS` to the contents of the PEM file. The certificate must authenticate the private name for accepted ECH. Clients authenticating rejection also need a certificate valid for the public name. [ECH PEM format](https://www.rfc-editor.org/rfc/rfc9934.html)
2. Set `QUIC_PARAM_LISTENER_ECH_ENABLED` to `TRUE` before `ListenerStart`. MsQuic first looks for a listener matching the local address and outer ALPN. If the offer omits an outer ALPN or has no match, exactly one ECH-enabled listener must match the destination address. Multiple ECH listeners sharing an address need distinct, matching public ALPNs, or separate addresses or ports.
3. On the client, load credentials and set `QUIC_PARAM_CONFIGURATION_ECH_CONFIG_LIST` to the binary ECHConfigList, including its two-byte length. Obtain it from provisioning or the decoded HTTPS/SVCB `ech` value. Supply the private DNS name to `ConnectionStart`. The client uses the public name from the selected ECHConfig. If the client ALPN list is sensitive, set `QUIC_PARAM_CONFIGURATION_ECH_OUTER_ALPN` to a public list, for example `{ 2, 'h', '3' }`. OpenSSL otherwise sends the configured application ALPN list in both hellos.
4. In `QUIC_LISTENER_EVENT_NEW_CONNECTION`, the server sees the outer SNI and ALPN for routing. The negotiated-ALPN hint may be empty. Choose a server configuration that can serve the private name. On ECH acceptance the protocol reported by `QUIC_CONNECTION_EVENT_CONNECTED` must be allowed by the listener, configuration and inner client offer. Query `QUIC_PARAM_TLS_ECH_INNER_SERVER_NAME` **in that callback** for the accepted inner name. An ordinary or GREASE handshake has no accepted inner name and the query returns `QUIC_STATUS_INVALID_STATE`. A server that requires ECH should admit application traffic only after this check.

Each new handshake takes a snapshot of the configured ECH key material. The server configuration holds one private key. After successful rotation, clients provisioned only with the old key need a fresh configuration to open a connection. A failed replacement retains the previous key.

A client with a configured list requires ECH acceptance before delivering CONNECTED. On rejection it verifies the certificate for the public name and closes the connection before sending application data. The application can obtain fresh configuration and start a new connection. Automatic retries and a retry-config getter are outside this preview. A server with a current ECH key can advertise its retry configuration to other implementations. [RFC 9849 §6.1.6](https://www.rfc-editor.org/rfc/rfc9849.html#section-6.1.6)

TLS 1.3 session resumption remains available. A client using an ECH list or a listener using an ECH key configuration disables 0-RTT, including on an ordinary handshake served by that configuration. For an ECH offer routed to an opted-in listener, version and transport parameter checks use the ClientHello processed by TLS. That handshake retains the QUIC version in the Initial header because the server prepares its own transport parameters before it can decrypt the inner offer. Ordinary listeners retain compatible version negotiation. [QUIC and TLS](https://www.rfc-editor.org/rfc/rfc9001.html)
