from pathlib import Path

text = Path("src/platform/datapath_winuser.c").read_text()
old1 = "    *AddressesCount = Index;\n\nExit:"
new1 = """    *AddressesCount = Index;
    if (Index == 0) {
        CXPLAT_FREE(*Addresses, QUIC_POOL_DATAPATH_ADDRESSES);
        *Addresses = NULL;
        QuicTraceEvent(
            LibraryError,
            "[ lib] ERROR, %s.",
            "No local unicast addresses found");
        Status = QUIC_STATUS_NOT_FOUND;
    }

Exit:"""
old2 = "    *GatewayAddressesCount = Index;\n\nExit:"
new2 = """    *GatewayAddressesCount = Index;
    if (Index == 0) {
        CXPLAT_FREE(*GatewayAddresses, QUIC_POOL_DATAPATH_ADDRESSES);
        *GatewayAddresses = NULL;
        QuicTraceEvent(
            LibraryError,
            "[ lib] ERROR, %s.",
            "No gateway server addresses found");
        Status = QUIC_STATUS_NOT_FOUND;
    }

Exit:"""
if text.count(old1) != 1 or text.count(old2) != 1:
    raise SystemExit(f"anchors {text.count(old1)} {text.count(old2)}")
text = text.replace(old1, new1, 1).replace(old2, new2, 1)
Path("src/platform/datapath_winuser.c").write_text(text)
print("restored", len(text))
