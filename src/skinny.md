# Skinny

Skinny, the Skinny Client Control Protocol of Cisco (SCCP), is how a Cisco IP phone talks to its call manager over TCP 2000. The phone sends events, an off-hook, a key; the server sends orders, ring, display, open a voice channel. The voice itself goes in [RTP](./rtp.md). Do not confuse it with the SCCP of SS7. The decoder was added in 13.4.0 ([#370](https://github.com/Akmot9/Packet-parser/issues/370), PR [#371](https://github.com/Akmot9/Packet-parser/pull/371)), and its probe was relaxed in the same release ([#382](https://github.com/Akmot9/Packet-parser/issues/382), PR [#384](https://github.com/Akmot9/Packet-parser/pull/384)). The module is `packet_parser::parse::application::protocols::skinny`, the errors are `SkinnyError`, in `packet_parser::errors::application::skinny`, and the label is `"Skinny"`.

![The TCP payload of frame 13 of ndpi_sccp_hw_conf_register.pcapng, 32 bits per row, two messages one after the other, each opened by a twelve-byte little-endian header: a data length, a header version and a message identifier; the first message has a data length of 4, header version 0x12 and identifier 0x000F, the identifier alone and no body; the second has a data length of 296, header version 0x12 and identifier 0x0010, then 292 bytes of body; on the right SkinnyMessage::messages, which gives the two messages in order, the header fields as numbers, the body as borrowed bytes and rest() the bytes after a message](images/application/skinny_messages.svg)

```rust
pub const SKINNY_HEADER_LENGTH: usize = 12;

pub struct SkinnyMessage<'a> {
    pub data_length: u32,    // the message identifier, 4 bytes, and the body
    pub header_version: u32, // 0 for the basic header, then 10, 11 and 15 to 22
    pub message_id: u32,     // gives the structure of the body
    pub body: &'a [u8],      // up to the end of the message or of the segment
    // private: the bytes of the segment after the message
}
```

Every message opens with twelve bytes: three little-endian integers. `data_length` counts what follows the header version, so a message without a body has a length of 4. The struct is `#[non_exhaustive]`, and `body` borrows from the segment.

| Method | Gives |
| --- | --- |
| `SkinnyMessage::try_from(bytes)` | the first message of `bytes` |
| `SkinnyMessage::messages(payload)` | an iterator over the messages of a segment, in order; it stops after the first error, or after a message its segment cuts |
| `is_truncated()` | `true` when the message goes on in the next TCP segment |
| `rest()` | the bytes of the segment after the message: another message, or nothing |

The protocol is proprietary and has no public specification. The reference is the Wireshark dissector: the header versions the decoder accepts and the range of identifiers the probe accepts come from it. The crate does not name the messages: `message_id` is a number. The body, whose structure depends on the identifier, is not decoded.

A call manager acknowledges a registration (*tested*):

```rust
{{#include ../examples/src/skinny.rs:skinny_register_ack}}
```

One segment often carries several messages. The answer of the conference bridge, a few frames later (*tested*):

```rust
{{#include ../examples/src/skinny.rs:skinny_two_messages}}
```

## Detection: TCP 2000

| Where | Rule | Probe | Accepts |
| --- | --- | --- | --- |
| TCP 2000 | port rule 45 | `ProbeId::Skinny` | messages that tile the segment, each with a plausible identifier |
| a TCP port declared with `ParseConfig::decode_as(port, DecodeAsProtocol::Skinny)` | tried [before the table](./application.md#decode-as) | `ProbeId::Skinny` | the same probe |

2000 is the IANA port `cisco-sccp`. Twelve bytes that are mostly zeros make no blind probe, so Skinny has none: off port 2000, only a declared port names it. 2000 is also an ephemeral port that a client may draw. Rule 45 therefore comes after most TCP port rules of the [table](./application.md#reading-the-table), and its probe asks for more than the decoder:

- every message decodes, and the messages tile the segment;
- every identifier is below `0x0200`, or is one of the three SPCP messages, `0x8000`, `0x8100` and `0x8101`. The known identifiers go from `0x0000` to `0x0160`;
- only the last message may be cut by the segment, and its data length is then at most 65 535 bytes. This is a guard, not a rule of the protocol: the longest message of the corpus is 2 124 bytes;
- behind a whole message, TCP may cut the next one before the end of its twelve-byte header. Those bytes take nothing away from the message before them, as long as the length and the version they already show are those of a message the probe would accept cut ([#382](https://github.com/Akmot9/Packet-parser/issues/382)). Alone, they name nothing.

`DecodeAsProtocol::Skinny` resolves to the label `Skinny`, the guard `Tcp` and the same probe: a call manager on another port (*tested*):

```rust
{{#include ../examples/src/skinny.rs:skinny_decode_as}}
```

## Validations

| Part | Check | Error |
| --- | --- | --- |
| Header | the 12 bytes are in the input | `SkinnyError::TooShort { expected, actual }` |
| Data length | at least 4, the bytes of the message identifier | `InvalidDataLength` |
| Header version | 0, 10, 11, or 15 to 22 | `UnsupportedHeaderVersion` |

The checks run in this order, and the first failure is the error. The decoder reads any message identifier: the range is a check of the probe. A body longer than the segment is not an error: `body` holds what the segment carries, and `is_truncated()` says that the message goes on. What the decoder refuses, and what only the probe refuses (*tested*):

```rust
{{#include ../examples/src/skinny.rs:skinny_refusals}}
```

## What is not Skinny

Each row was checked against the crate. The payloads are those of the examples: the RegisterAck of frame 8 and the KeepAlive of frame 52. TCP 2001 is declared `Skinny`, TCP 2002 is not.

| Payload | Where | Label | Why |
| --- | --- | --- | --- |
| the RegisterAck | TCP 2000 | `"Skinny"` | |
| the RegisterAck | TCP 2001, declared | `"Skinny"` | Decode As, the same probe |
| the RegisterAck | TCP 2002 | `"Unknown"` | no rule: Skinny is never probed blind |
| the RegisterAck | UDP 2000 | `"Unknown"` | the guard is TCP |
| its first 20 bytes | TCP 2000 | `"Skinny"` | a message cut by its segment |
| its first 11 bytes | TCP 2000 | `"Unknown"` | `TooShort` |
| the KeepAlive, then the first 5 bytes of the RegisterAck | TCP 2000 | `"Skinny"` | the start of a header that TCP cut, behind a whole message |
| the KeepAlive, then `DE AD BE EF` | TCP 2000 | `"Unknown"` | those four bytes announce a length of 4 022 250 974 |
| the RegisterAck, its data length set to 3 | TCP 2000 | `"Unknown"` | `InvalidDataLength` |
| the RegisterAck, its header version set to 1 | TCP 2000 | `"Unknown"` | `UnsupportedHeaderVersion` |
| the RegisterAck, its identifier set to `0x0281` | TCP 2000 | `"Unknown"` | the decoder reads it, the probe refuses it |
| the RegisterAck, its data length set to 65 560 | TCP 2000 | `"Unknown"` | a cut message longer than 65 535 bytes |

## Oracle: 656 segments, 933 messages

`pcaps_exemple/protocols/skinny/` holds six real captures, none of them modified: two from the nDPI test corpus, four attached to Wireshark issues. They show Cisco phones and their call managers, from 2010 to 2019, in header versions 0 and 0x11 to 0x16. Their `SOURCE.md` gives the origin and the SHA-256 of each.

| Capture | Skinny segments | Messages | Header versions |
| --- | --- | --- | --- |
| `ndpi_skinny.pcap` | 40 | 62 | 0x14 |
| `ndpi_sccp_hw_conf_register.pcapng` | 8 | 9 | 0x00, 0x12 |
| `wireshark_6041_cm7_type_b_more.pcap` | 85 | 327 | 0x11 |
| `wireshark_8616_100030.pcap` | 67 | 70 | 0x00, 0x11, 0x16 |
| `wireshark_8805_packets.cap` | 415 | 417 | 0x00, 0x13 |
| `wireshark_10262_7911_CUCM_registration_RFC2833.pcapng` | 41 | 48 | 0x00, 0x15 |

The golden test `tests/skinny_golden.rs` compares the crate with tshark 4.6.9, its TCP and Skinny reassembly switched off, and its analysis of sequence numbers too, so that retransmissions are dissected. `tools/skinny_oracle.sh` freezes, in `tests/data/skinny_tshark_oracle.tsv`, one line per segment that opens with a Skinny header: the length, the header version and the identifier of each of its messages.

For each of the 656 segments, the test checks that the crate says `"Skinny"`, that `SkinnyMessage::messages` gives the messages tshark reads, field by field, that headers and bodies tile the segment, and that only the last message may be cut. In all: 933 messages of 70 identifiers, 64 segments of several messages, 5 messages cut by their segment. The negative oracle: the 11 segments of TCP 2000 that carry the rest of a cut message are `"Unknown"`, for the crate as for tshark, and no other frame of the six captures is `"Skinny"`. `wireshark_8805_packets.cap` ends in the middle of a record, six bytes after its frame 759; the test reads the 759 frames.

On the field corpus of [#346](https://github.com/Akmot9/Packet-parser/issues/346), 3 287 frames that were `"Unknown"` became `"Skinny"`: everything TCP 2000 carries there. No other label moved.

## What is left out

The limits every protocol shares are on the [Limits](./limits.md) page. The ones below are this protocol's own.

- **Continuation segments.** A message longer than its segment is cut (`is_truncated()`), and the segments that carry the rest are `"Unknown"` ([Limits](./limits.md#what-a-stateless-parser-cannot-see)).
- **A message that starts in the middle of a segment.** Frames 43 and 106 of `wireshark_8616_100030.pcap` end a cut message, then carry a whole RegisterReq. Finding where it starts needs the state of the flow: they stay `"Unknown"`.
- **Retransmissions** are read like any other segment: 38 of the 85 frames of `wireshark_6041_cm7_type_b_more.pcap`, taken on the server, repeat the one before.
- **Message names and bodies.** `message_id` is a number, and the body is bytes.
- **Encrypted signalling**, TLS on TCP 2443, is labelled TLS.
- **The voice** is RTP, on ports the signalling negotiates: the crate names it only on a port the caller [declares](./rtp.md).
