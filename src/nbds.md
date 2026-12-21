# NBDS

NBDS, the NetBIOS Datagram Service (RFC 1002 §4.4), carries connectionless messages from one NetBIOS name to another on UDP 138. On a Windows network, most of them are the announcements and the elections of the Browser service, SMB on a mailslot. The decoder was added in 13.4.0 ([#377](https://github.com/Akmot9/Packet-parser/issues/377), PR [#378](https://github.com/Akmot9/Packet-parser/pull/378)), and its first fragments were fixed in the same release ([#382](https://github.com/Akmot9/Packet-parser/issues/382), PR [#384](https://github.com/Akmot9/Packet-parser/pull/384)). It is the third service of the module `packet_parser::parse::application::protocols::netbios`, beside NBNS and NBSS. The errors are `NbdsError`, in `packet_parser::errors::application::netbios`, and the label is `"NBDS"`.

![The NBDS datagram of frame 4 of smb-browser-elections.pcapng, 32 bits per row: message type 0x11, a direct group datagram; flags 0x02, a B node sending the first and only fragment; datagram ID 0x80d0; source IP 192.168.123.1 and source port 138; a datagram length of 165 and a packet offset of 0; then the source name OBSIDIAN<00> and the destination name SYNERITY<1d>, 34 bytes each: a length byte of 32, 32 bytes of first-level encoding and a null byte; then 97 bytes of user data, SMB on a mailslot; on the right NbdsPacket, which keeps the type, the flags, the identifier, the source address and port, and a Datagram body with the length, the offset, the two decoded names and the user data as bytes](images/application/nbds_datagram.svg)

```rust
pub struct NbdsPacket<'a> {
    pub message_type: NbdsMessageType,
    pub flags: NbdsFlags,            // node_type (0 to 3), first, more
    pub datagram_id: u16,            // shared by the fragments of a datagram
    pub source_ip: Ipv4Addr,         // as the sender writes it
    pub source_port: u16,
    pub body: NbdsBody<'a>,
}

pub enum NbdsBody<'a> {
    Datagram(NbdsDatagram<'a>),      // types 0x10 to 0x12
    Error { code: u8 },              // type 0x13
    Query { destination_name: NetbiosName, destination_scope: &'a [u8] }, // 0x14 to 0x16
}

pub struct NbdsDatagram<'a> {
    pub length: u16,                 // the two names and the user data
    pub packet_offset: u16,          // zero in a FIRST packet
    pub source_name: NetbiosName,
    pub source_scope: &'a [u8],      // raw scope labels, empty in practice
    pub destination_name: NetbiosName,
    pub destination_scope: &'a [u8],
    pub user_data: &'a [u8],         // most often SMB on a mailslot, not decoded
}

pub struct NetbiosName {
    pub name: [u8; 15],              // padded with spaces
    pub suffix: u8,                  // the service: 0x00, 0x1d, 0x1e...
}
```

Every message opens with a ten-byte header: the type, the flags, the datagram ID, the source address and the source port. What follows depends on the type:

| Type | `NbdsMessageType` | `NbdsBody` | After the header |
| --- | --- | --- | --- |
| 0x10 | `DirectUnique` | `Datagram` | length, offset, two names, user data |
| 0x11 | `DirectGroup` | `Datagram` | the same |
| 0x12 | `Broadcast` | `Datagram` | the same |
| 0x13 | `Error` | `Error { code }` | one byte, the error code: 0x82, 0x83 or 0x84 in the RFC |
| 0x14 | `QueryRequest` | `Query` | the name asked about |
| 0x15 | `PositiveQueryResponse` | `Query` | the same |
| 0x16 | `NegativeQueryResponse` | `Query` | the same |

The flags byte holds four reserved bits, the node type of the sender on two bits (0 B node, 1 P node, 2 M node, 3 NBDD), then `F`, the first fragment, and `M`, more fragments follow. A **name** is the first-level encoding of RFC 1001 §14.1: a length byte of 32, then each half-byte of the sixteen bytes of the name written as a letter from `A` to `P`, then the scope labels and a null byte. `NetbiosName` holds the fifteen decoded bytes and the sixteenth, the suffix. `trimmed()` drops the padding, and `as_str()` gives the name when it is printable ASCII. The types are `#[non_exhaustive]`, and every slice borrows from the datagram.

An election of the Browser service (*tested*):

```rust
{{#include ../examples/src/nbds.rs:nbds_datagram}}
```

A name is not always text. The group of the master browsers is `\x01\x02__MSBROWSE__\x02`, suffix 0x01, and the decoder keeps its bytes (*tested*):

```rust
{{#include ../examples/src/nbds.rs:nbds_names}}
```

## The three NetBIOS services

NetBIOS (RFC 1001 and 1002) has three services, and the crate gives each one its label, its decoder and its port rule. NBDS is the only one with a page; the two others are rows of the [dispatch table](./application.md#reading-the-table).

| Service | Label | Transport and ports | Rule | Decoder | Decode As |
| --- | --- | --- | --- | --- | --- |
| Name service | `"NBNS"` | UDP 137 | 17 | `NbnsPacket` | `DecodeAsProtocol::Nbns` |
| Datagram service | `"NBDS"` | UDP 138 | 18 | `NbdsPacket` | `DecodeAsProtocol::Nbds` |
| Session service | `"NBSS"` | TCP 139, 445 | 19 | `NbssPacket` | `DecodeAsProtocol::Nbss` |

They share the encoding of names: NBNS uses it in its questions and records, NBDS in its datagrams. The capture of the examples carries both: the host that calls the election also looks up the name of its group, on UDP 137 (*tested*):

```rust
{{#include ../examples/src/nbds.rs:nbds_three_services}}
```

## Detection: UDP 138

| Where | Rule | Probe | Accepts |
| --- | --- | --- | --- |
| UDP 138 | port rule 18 | `ProbeId::Nbds` | a datagram `NbdsPacket::try_from` accepts |
| a UDP port declared with `ParseConfig::decode_as(port, DecodeAsProtocol::Nbds)` | tried [before the table](./application.md#decode-as) | `ProbeId::Nbds` | the same |

UDP 138 is the IANA port `netbios-dgm`. There is no blind rule: another port is declared by Decode As. `DecodeAsProtocol::Nbds` resolves to the label `NBDS`, the guard `Udp` and the probe `Nbds`: the rule of port 138, on another port.

## Validations

| Part | Check | Error |
| --- | --- | --- |
| Header | ten bytes | `NbdsError::InvalidLength { expected: 10, actual }` |
| Type | 0x10 to 0x16 | `UnknownMessageType` |
| Flags | the high nibble is zero | `NonZeroReservedFlags` |
| Datagram header | fourteen bytes | `InvalidLength { expected: 14, actual }` |
| Length | the bytes after the offset; in a first fragment, more than that | `LengthMismatch { announced, actual }` |
| Offset | zero when `F` is set | `NonZeroFirstOffset` |
| Names | one label of 32 bytes from `A` to `P`, scope labels, a null byte; no compression pointer | `InvalidName(NbnsError)` |
| Error | eleven bytes, nothing after the code | `InvalidLength`, `TrailingBytes` |
| Query | nothing after the name | `TrailingBytes` |

The length counts the two names and the user data of the whole NetBIOS datagram. A sender cuts a datagram too long for one UDP packet in two, and computes the length before cutting (RFC 1002 §5.3.1). So a packet that carries the whole datagram (`F` without `M`) announces exactly what follows its offset, and the first of two fragments (`F` and `M`) announces more than it carries. A continuation fragment (`F` clear) is held to the equality, which refuses it: the RFC does not say whether it repeats the names, and no capture shows one. Both kinds of `F` packet open the user data, so their offset is zero. What the decoder refuses, on the bytes of the election (*tested*):

```rust
{{#include ../examples/src/nbds.rs:nbds_refusals}}
```

## What is not NBDS

Each row was checked against the crate with `classify_payload` and `classify_payload_with`, the source port 50000 (*tested* in `examples/src/nbds.rs`). "The election" is the payload of the first example.

| Payload | Where | Label | Why |
| --- | --- | --- | --- |
| the election | UDP 138 | `"NBDS"` | |
| the election | UDP 50001 | `"Unknown"` | no rule without the port |
| the election | UDP 50001, declared `Nbds` | `"NBDS"` | |
| the election | TCP 138, or TCP 50001 declared `Nbds` | `"Unknown"` | the guard is UDP |
| the election without its last byte | UDP 138 | `"Unknown"` | `LengthMismatch` |
| an NBNS name query | UDP 137 | `"NBNS"` | its first byte, 0x80, is no NBDS type |

## Oracle: 179 datagrams

The golden test `tests/nbds_golden.rs` reads every capture of `pcaps_exemple/protocols/` and compares the crate with tshark 4.6.9. `tools/nbds_oracle.sh` freezes, in `tests/data/nbds_tshark_oracle.tsv`, one line per datagram: the type, the flags, the datagram ID, the source address and port, the length, the offset and the two names, written the way tshark writes them.

| Capture | Datagrams | What |
| --- | --- | --- |
| `netbios/smb-browser-elections.pcapng` | 165 | two Windows hosts in 2005, over 36 minutes: elections, announcements, requests for announcements and for backup lists; around them 42 NBNS frames and 16 ARP |
| `sip/wireshark_aaa.pcap` | 8 | host announcements |
| `skinny/wireshark_10262_7911_CUCM_registration_RFC2833.pcapng` | 3 | host announcements |
| `profinet/cisagov_profinet_io_cm_mixed_1.pcap` | 2 | host announcements |
| `iec104/iti_090813_diverse.pcap` | 1 | a host announcement |

The first capture comes from the Wireshark wiki, under the GPL, with its provenance in `SOURCE.md`. Before 13.4.0 the fourteen datagrams of the four others came out `"Unknown"`. The test checks that:

- the crate labels `"NBDS"` exactly the 179 datagrams of the oracle, no other frame of the corpus, and that no payload of UDP 138 escapes the oracle;
- for each one, `NbdsPacket::try_from` gives what tshark reads: the type, the flags, the datagram ID, the source address and port, the length, the offset and the two names;
- the names and the user data tile what the length announces, and the user data open with `\xffSMB`.

It also freezes what the corpus carries:

| Count | What |
| --- | --- |
| 179 | direct group datagrams, type 0x11 |
| 173 | with flags 0x02: B node, first and only fragment |
| 6 | with flags 0x0e: node type 3, first and only fragment |
| 6 | distinct destination names |
| 19 794 | bytes of user data |

In the golden histogram, `"NBDS"` went from 0 to 179. On the field corpus of [#346](https://github.com/Akmot9/Packet-parser/issues/346), the 196 datagrams of UDP 138, in 18 captures, came out `"NBDS"`, and no other label moved.

## What is left out

The limits every protocol shares are on the [Limits](./limits.md) page. The ones below are this protocol's own.

- **Six of the seven types are tested on synthetic bytes only.** No public capture was found with a direct unique datagram, a broadcast, an error or a query to a datagram distribution server.
- **Fragments.** No datagram of the corpus is fragmented. A first fragment is read with the start of the user data, and tested on synthetic bytes; a continuation fragment is refused, as the RFC does not say whether it repeats the names. A fragmented datagram is not reassembled.
- **The user data.** SMB on a mailslot, the Browser service and NETLOGON, is returned as bytes.
- **Scope.** The scope labels of a name are returned raw, and the corpus has none.
