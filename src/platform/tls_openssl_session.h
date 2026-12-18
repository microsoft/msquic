/*++

    Copyright (c) Microsoft Corporation.
    Licensed under the MIT License.

Abstract:

    Session contexts for the OpenSSL and QuicTLS providers.

--*/

#pragma once

//
// OpenSSL requires a nonempty session ID context when verifying peers.
// Sharing ticket keys alone must not share client authentication decisions.
//
static
QUIC_STATUS
CxPlatTlsSetSessionIdContext(
    _Inout_ CXPLAT_SEC_CONFIG* SecurityConfig
    )
{
    QUIC_STATUS Status =
        CxPlatRandom(
            sizeof(SecurityConfig->SessionIdContext),
            SecurityConfig->SessionIdContext);
    if (QUIC_FAILED(Status)) {
        return Status;
    }
    if (SSL_CTX_set_session_id_context(
            SecurityConfig->SSLCtx,
            SecurityConfig->SessionIdContext,
            sizeof(SecurityConfig->SessionIdContext)) != 1) {
        return QUIC_STATUS_TLS_ERROR;
    }
    return QUIC_STATUS_SUCCESS;
}

//
// OpenSSL checks the session context after the ticket callback. Check it
// before reporting resumption to the application, including when a server
// accepts a missing client certificate through deferred validation.
//
static
BOOLEAN
CxPlatTlsSessionMatches(
    _In_ const CXPLAT_SEC_CONFIG* SecurityConfig,
    _In_ SSL_SESSION* Session
    )
{
    unsigned int Length;
    const unsigned char* Context = SSL_SESSION_get0_id_context(Session, &Length);
    if (!(SecurityConfig->Flags & QUIC_CREDENTIAL_FLAG_REQUIRE_CLIENT_AUTHENTICATION)) {
        return Length == 0;
    }
    return
        Length == sizeof(SecurityConfig->SessionIdContext) &&
        memcmp(Context, SecurityConfig->SessionIdContext, Length) == 0 &&
        SSL_SESSION_get0_peer(Session) != NULL;
}
