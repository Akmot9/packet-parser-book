# EAPOL

EAP over LAN, IEEE 802.1X, added in 13.5.0 ([#413](https://github.com/Akmot9/Packet-parser/pull/413), issue [#394](https://github.com/Akmot9/Packet-parser/issues/394)): the authentication of an Ethernet port or of a Wi-Fi station, and the key agreement of MACsec (MKA). Until 13.5.0 the frame stopped at the link layer, EtherType `Unknown (0x888E)`. The module is `packet_parser::parse::internet::protocols::eapol`.

## On Ethernet, as the internet layer

EAPOL has no IP and no transport. Its EtherType, `0x888E`, maps to `NetworkProtocol::Eapol`, added in 13.5.0 at the end of the enum, and, as for [LLDP](./lldp.md), the EAPOL frame *is* the internet layer. The [internet dispatch](./network.md#dispatch-on-the-announced-protocol-not-probing) has one arm for it:

```rust
NetworkProtocol::Eapol => Ok(Self::from_eapol(EapolFrame::try_from(payload)?)),
```

The flow gets an `Internet` with `protocol_name` `"EAPOL"`, no addresses, `payload_protocol` `None`, an empty `payload` and the decoded frame in `InternetDetails::Eapol`, also added at the end of its enum; `transport` and `application` stay `None`. In JSON, `protocol_internet` and `ethertype` are both `"EAPOL"`, and `network_protocol` is `{"kind": "eapol"}`. An EAPOL frame had no application label and still has none: in the golden histogram, only the 92 frames of the two captures added with it join the frames without application. Every `EapolParseError` that `try_from` returns is a corrupted internet layer, `InternetError::EapolError`, whose text in `corrupted` starts with `EAPOL error: `.

Frame 2 of `wireshark_15982_eap-tls-frag.pcap`, the identity a test `wpa_supplicant` sends (*tested*):

```rust
{{#include ../examples/src/eapol_mop.rs:eapol_response_identity}}
```

## The frame: `EapolFrame`

![The EAPOL frame of frame 2 of wireshark_15982_eap-tls-frag.pcap, after the EtherType 0x888E: version 1, packet type 0 (EAP-Packet), body length 13, then the 13-byte body, an EAP packet of RFC 3748: code 2 (Response), identifier 0x67, length 13, method type 1 (Identity) and the identity testuser; EapolFrame keeps the header as fields and the body as borrowed bytes, and eap() reads the EAP header from that body on demand.](images/network/eapol_struct.svg)

```rust
pub struct EapolFrame<'a> {
    pub version: u8,                    // 1 (802.1X-2001), 2 (-2004), 3 (-2010 and later)
    pub packet_type: EapolPacketType,
    pub body_length: u16,
    pub body: &'a [u8],                 // body_length bytes, borrowed from the frame
    pub padding: &'a [u8],              // what follows: the padding of a short Ethernet frame
}
```

| Bytes | Field | Note |
| --- | --- | --- |
| 0 | `version` | no value is refused |
| 1 | `packet_type` | see the table below; an unnamed value is kept |
| 2–3 | `body_length` | big-endian; the body must fit in the frame |
| 4… | `body` | `body_length` bytes |
| after the body | `padding` | kept as is, not checked |

`EapolPacketType` names the nine types of IEEE 802.1X-2020, table 11-3. `name()` gives the name, `value()` the byte. Any other value is `Unknown(u8)`: the frame is not refused. The enum is `#[non_exhaustive]`.

| Value | Variant | `name()` |
| --- | --- | --- |
| 0 | `EapPacket` | EAP-Packet |
| 1 | `Start` | Start |
| 2 | `Logoff` | Logoff |
| 3 | `Key` | Key |
| 4 | `EncapsulatedAsfAlert` | Encapsulated-ASF-Alert |
| 5 | `Mka` | MKA |
| 6 | `AnnouncementGeneric` | Announcement (Generic) |
| 7 | `AnnouncementSpecific` | Announcement (Specific) |
| 8 | `AnnouncementReq` | Announcement-Req |
| 9 to 255 | `Unknown(u8)` | `None` |

### The EAP header, on demand: `eap()`

The body of an EAPOL-EAP is an EAP packet (RFC 3748). `try_from` does not read it. `EapolFrame::eap()` does, when called: `None` for any other packet type, `Some(Ok(EapHeader))` or `Some(Err(…))` for an EAPOL-EAP. A frame with an inconsistent EAP body stays an EAPOL frame.

```rust
pub struct EapHeader<'a> {
    pub code: EapCode,
    pub identifier: u8,             // pairs a response with its request
    pub length: u16,                // the EAP packet, header included
    pub method_type: Option<u8>,    // the byte after the header, for the codes that carry one
    pub data: &'a [u8],             // the rest, up to `length`
}
```

| Code | `EapCode` | `method_type` |
| --- | --- | --- |
| 1 | `Request` | the method (IANA Method Types: 1 Identity, 13 EAP-TLS, 21 EAP-TTLS, 25 PEAP…) |
| 2 | `Response` | the method |
| 3 | `Success` | `None` |
| 4 | `Failure` | `None` |
| 5 | `Initiate` (RFC 6696) | the ERP type: 1 Re-auth-Start, 2 Re-auth |
| 6 | `Finish` (RFC 6696) | the ERP type |
| other | `Unknown(u8)` | `None` |

The EAP length must cover the header, plus the type byte for the four codes that carry one, and must not go past the EAPOL body. Body bytes beyond the EAP length are ignored, as RFC 3748 §4 says. `data` stays raw: no method is decoded. The bodies of EAPOL-Key and EAPOL-MKA are not read at all; they stay in `body`.

Frames 3 and 13 of the same capture, frame 2 of `eapol-mka.pcap`, then what is refused (*tested*):

```rust
{{#include ../examples/src/eapol_mop.rs:eapol_types_and_refusals}}
```

## Validations

All of them are `EapolParseError`, in `packet_parser::errors::internet::eapol`. `try_from` returns the first two; only `eap()` returns the last two.

| Error | Returned by | When |
| --- | --- | --- |
| `TruncatedHeader { expected, actual }` | `try_from` | fewer than 4 bytes |
| `BodyOverflow { declared, available }` | `try_from` | `body_length` is more than the bytes after the header |
| `TruncatedEapHeader { expected, actual }` | `eap()` | the body is shorter than the EAP header: 4 bytes, 5 for a code that carries a type byte |
| `InvalidEapLength { length, minimum, available }` | `eap()` | the EAP length is shorter than that header, or longer than the body |

## Not probed blindly

`Internet::try_from`, the probing parser for callers without an EtherType, never tries EAPOL: a four-byte header proves nothing without the EtherType. The EAPOL bytes of the example above, probed, give `UnsupportedProtocol`.

## Oracle: 229 frames

The golden test `tests/eapol_golden.rs` compares every EAPOL frame the crate reaches with tshark 4.6.10, frozen in `tests/data/eapol_tshark_oracle.tsv` by `tools/eapol_oracle.sh` (empty profile): the version, the packet type and the body length and, for an EAPOL-EAP, the EAP code, identifier, length and method type. Each of the 229 frames is an internet layer `EAPOL`, without corruption, with the values of tshark. Its body starts right after the header, body and padding tile what the link layer hands over, and the frame cut by one byte in its body is refused. No other frame of the three captures decodes as EAPOL. By type: 13 EAP-Packet, 4 Key, 212 MKA.

| Capture | EAPOL frames | Content |
| --- | --- | --- |
| `The-Ultimate-PCAP.pcapng`, read in place | 144 | EAPOL-MKA, version 3, all under a VLAN tag |
| `protocols/eapol/eapol-mka.pcap` | 68 | EAPOL-MKA of a Cisco switch on a wired link, version 3, bodies of 84, 104, 148 and 180 bytes |
| `protocols/eapol/wireshark_15982_eap-tls-frag.pcap` | 17 of 24 | an EAP-TTLS authentication between `hostapd` and `wpa_supplicant`: 13 EAPOL-EAP (identity, EAP-TTLS, Success) and 4 EAPOL-Key, versions 1 and 2 |

The two captures of `protocols/eapol/` were added with the decoder; they come from the Wireshark wiki and from its tracker, and their `SOURCE.md` gives their origin, their SHA-256 and their licence. They bring what the Ultimate PCAP does not: EAPOL without VLAN tag, versions 1 and 2, EAPOL-EAP and EAPOL-Key. The fuzz target `parse_eapol` runs nightly on the decoder and on `eap()`, seeded with four real frames, the Response/Identity, the EAP-TTLS Request, the Success and an EAPOL-MKA, and with the synthetic Logoff of the unit tests.

## What is left out

The limits every protocol shares, reassembly and checksums among them, are on the [Limits](./limits.md) page. The ones below are this protocol's own.

- **EAPOL over 802.11 is not reached.** The 802.11 captures of `protocols/ieee80211/` carry 12 EAPOL frames, 4 and 8, under radiotap, 802.11 and LLC/SNAP; the crate refuses those captures at the link layer. A golden test says so, and will say when they decode.
- **No EAPOL-Start or EAPOL-Logoff frame** in the corpus: both are covered by synthetic unit tests only. The one public capture found with a Logoff, from Wireshark issue 12880, waits for a decision on its metadata ([#396](https://github.com/Akmot9/Packet-parser/issues/396)).
- **No padded frame** in the corpus either: `padding` is covered by synthetic unit tests only. So are `Initiate` and `Finish`: no capture of the repository carries ERP.
- **Bodies stay bytes**: EAPOL-Key, EAPOL-MKA and the other types keep their body raw, and an EAP packet is read up to its method type, not further.
