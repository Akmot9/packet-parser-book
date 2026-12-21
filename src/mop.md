# DEC MOP

Maintenance Operations Protocol, DECnet Phase IV, added in 13.5.0 ([#417](https://github.com/Akmot9/Packet-parser/pull/417), issue [#395](https://github.com/Akmot9/Packet-parser/issues/395)): the loading, the memory dump and the remote console of a device, straight over Ethernet. Network devices still send one of its messages periodically, the System ID, to the multicast address `AB-00-00-02-00-00`. Until 13.5.0 the frame stopped at the link layer, EtherType `Unknown (0x6002)`. The module is `packet_parser::parse::internet::protocols::mop`.

## On Ethernet, as the internet layer

MOP has no IP and no transport, and two EtherTypes. Both map to a `NetworkProtocol` variant added in 13.5.0 at the end of the enum, and the [internet dispatch](./network.md#dispatch-on-the-announced-protocol-not-probing) has one arm for each:

```rust
NetworkProtocol::MopDumpLoad => Ok(Self::from_mop(
    "MOP Dump/Load",
    MopMessage::try_from(payload)?,
)),
NetworkProtocol::MopRemoteConsole => Ok(Self::from_mop(
    "MOP Remote Console",
    MopMessage::try_from(payload)?,
)),
```

| EtherType | `NetworkProtocol` | `ethertype` in JSON | `protocol_name` |
| --- | --- | --- | --- |
| `0x6001` | `MopDumpLoad` | `"DEC MOP Dump/Load"` | `"MOP Dump/Load"` |
| `0x6002` | `MopRemoteConsole` | `"DEC MOP Remote Console"` | `"MOP Remote Console"` |

The two arms call the same decoder. MOP message codes come from a single space (MOP 3.0.0, §5): a code names the same message under `0x6001` and under `0x6002`, so the decoder does not need to know which EtherType it reads; only the name of the layer says it. The flow gets an `Internet` with no addresses, `payload_protocol` `None`, an empty `payload` and the decoded message in `InternetDetails::Mop`; `transport` and `application` stay `None`, and no label of the golden histogram moves. Every `MopParseError` is a corrupted internet layer, `InternetError::MopError`, whose text in `corrupted` starts with `MOP error: `.

Frame 23603 of `The-Ultimate-PCAP.pcapng`, the System ID of a Cisco device (*tested*):

```rust
{{#include ../examples/src/eapol_mop.rs:mop_system_id}}
```

## The message: `MopMessage`

![The DEC MOP message of frame 23603 of The-Ultimate-PCAP.pcapng, after the EtherType 0x6002: the data length 61, low byte first, the code 7 (System ID), the reserved byte and the receipt number 0, then ten information fields, each a 16-bit type low byte first, an 8-bit length and the value: MAINTENANCE VERSION 3.0.0, FUNCTIONS 0x0021, CONSOLE USER, the timer and the console sizes, HARDWARE ADDRESS 00:1e:7a:79:3f:10, COMMUNICATION DEVICE 121, DATA LINK 1 and DATA LINK BUFFER SIZE 1518; four bytes follow the announced length. MopMessage keeps the length, the code and the body, and system_id() reads the System ID fields from that body.](images/network/mop_struct.svg)

```rust
pub struct MopMessage<'a> {
    pub data_length: u16,   // the message, code included, in bytes
    pub code: MopCode,
    pub body: &'a [u8],     // what follows the code: data_length - 1 bytes
    pub padding: &'a [u8],  // what follows data_length, not checked
}
```

| Bytes | Field | Note |
| --- | --- | --- |
| 0–1 | `data_length` | low byte first; neither zero nor more than the bytes that follow |
| 2 | `code` | see the table below; an unnamed value is kept |
| 3… | `body` | `data_length - 1` bytes, borrowed from the frame |
| after `data_length` | `padding` | the zeros of a short Ethernet frame; a capture may leave the frame check sequence there too |

The data length is not a field of MOP. It comes from the padding convention of the DNA Ethernet data link (*Ethernet Data Link Functional Specification*, §7.2.1), which MOP asks for on both of its protocol types. Every numeric field of MOP is sent low byte first.

`MopCode` names the 21 codes of MOP 3.0.0, §5. `name()` gives the name of the specification, `value()` the byte. The values 16 and 18 are reserved; they and any other value are `Unknown(u8)`: the message is not refused. The enum is `#[non_exhaustive]`.

| Code | `MopCode` | Code | `MopCode` |
| --- | --- | --- | --- |
| 0 | `MemoryLoadWithTransferAddress` | 11 | `Counters` |
| 1 | `DumpComplete` | 12 | `RequestDumpService` |
| 2 | `MemoryLoad` | 13 | `ReserveConsole` |
| 3 | `AssistanceVolunteer` | 14 | `MemoryDumpData` |
| 4 | `RequestMemoryDump` | 15 | `ReleaseConsole` |
| 5 | `RequestId` | 17 | `ConsoleCommandAndPoll` |
| 6 | `Boot` | 19 | `ConsoleResponseAndAcknowledge` |
| 7 | `SystemId` | 20 | `ParameterLoadWithTransferAddress` |
| 8 | `RequestProgram` | 24 | `LoopData` |
| 9 | `RequestCounters` | 26 | `LoopedData` |
| 10 | `RequestMemoryLoad` | other | `Unknown(u8)` |

Only the System ID is decoded. The other codes are named, and their body stays bytes.

### The System ID: `system_id()`

`MopMessage::system_id()` reads the body of a code 7 (§5.3.3); it is `None` for any other code. `try_from` has already checked a System ID, so on a message it returned, a code 7 always gives `Some`.

```rust
pub struct MopSystemId<'a> {
    pub reserved: u8,           // 0 per the specification, kept as read
    pub receipt_number: u16,    // the request this message answers
    pub info: &'a [u8],         // the information fields, raw
    pub padding: &'a [u8],      // 1 to 3 zero bytes at the end, most often empty
}
```

`fields()` iterates over `info`: each field is a type on 16 bits, low byte first, a length on 8 bits, and the value, borrowed. Zero fields are allowed. A System ID may end with one to three zero bytes, a PAD that a conforming sender does not put but that a receiver must accept, per the next version of the specification (MOP 4.0.0, §5.5.3); they are `padding`, not a field. Three zero bytes would also read as a field of type 0 and length 0: neither version defines that type, so they are padding. Four zero bytes are a field of type 0 and one byte of padding.

```rust
pub struct MopInfoField<'a> {
    pub info_type: MopInfoType,
    pub value: &'a [u8],
}
```

| Type | `MopInfoType` | Length | Accessor |
| --- | --- | --- | --- |
| 1 | `MaintenanceVersion` | 3 | `maintenance_version()`: version, ECO, user ECO |
| 2 | `Functions` | 2 | `functions()`: bit 0 Loop, 1 Dump, 2 Primary loader, 3 Multi-block loader, 4 Boot, 5 Console carrier, 6 Data link counters, 7 Console carrier reservation |
| 3 | `ConsoleUser` | 6 | `address()` |
| 4 | `ReservationTimer` | 2 | `u16_value()`, seconds |
| 5 | `ConsoleCommandSize` | 2 | `u16_value()` |
| 6 | `ConsoleResponseSize` | 2 | `u16_value()` |
| 7 | `HardwareAddress` | 6 | `address()` |
| 8 | `SystemTime` | 10 | none |
| 100 | `CommunicationDevice` | 1 | `u8_value()` (annex A.1) |
| 101 to 199 | `CommunicationDeviceRelated(u16)` | — | none |
| 200 | `SoftwareId` | — | none |
| 201 to 299 | `SoftwareIdRelated(u16)` | — | none |
| 300 | `SystemProcessor` | 1 | `u8_value()` (annex A.3) |
| 301 to 399 | `SystemProcessorRelated(u16)` | — | none |
| 400 | `DataLink` | 1 | `u8_value()`: 1 Ethernet, 2 DDCMP, 3 LAPB (annex A.2) |
| 401 | `DataLinkBufferSize` | 2 | `u16_value()` |
| 402 to 499 | `DataLinkRelated(u16)` | — | none |
| other | `Unknown(u16)` | — | none |

An accessor returns a value only for its type and for the length of the table; otherwise `None`, and `value` keeps the bytes. The two-byte values are read low byte first.

Frame 3413, under a VLAN tag, read under the other EtherType, probed, then cut by one byte (*tested*):

```rust
{{#include ../examples/src/eapol_mop.rs:mop_vlan_one_code_space_refusals}}
```

## Validations

All of them are `MopParseError`, in `packet_parser::errors::internet::mop`:

| Error | When |
| --- | --- |
| `TruncatedLength { expected, actual }` | fewer than 2 bytes |
| `LengthOverflow { declared, available }` | `data_length` is more than the bytes that follow it |
| `MissingCode` | `data_length` is zero: the message has no code |
| `TruncatedSystemId { expected, actual }` | a System ID without its reserved byte and receipt number; the lengths count the code byte |
| `TruncatedInfoField { offset, remaining }` | one or two bytes remain after the last field, not all zero: neither padding nor a type and a length |
| `InfoFieldOverflow { info_type, declared, available }` | the value of a field goes past the message |

The fields of a System ID are checked within `data_length`: the bytes after it do not count. The other codes are not checked beyond their length.

## Not probed blindly

`Internet::try_from`, the probing parser for callers without an EtherType, never tries MOP: a length and a code byte prove nothing.

## No oracle: a golden fixed on DEC's specifications

Wireshark has no MOP dissector: `tshark -G protocols` 4.6.10 lists none, and the frames come out as `data`. There is no tshark oracle. The values the golden test `tests/mop_golden.rs` expects come neither from tshark nor from the decoder: they were read by hand in the bytes of the frames, against two specifications of Digital Equipment Corporation:

- *DECnet Digital Network Architecture Phase IV, Maintenance Operations Functional Specification*, AA-X436A-TK, December 1983, MOP 3.0.0: §5, codes and message formats, §5.3.3 for the System ID; annex A, predefined values; annex B.3, the protocol types `60-01` and `60-02`;
- *DECnet Digital Network Architecture Phase IV, Ethernet Data Link Functional Specification*, AA-Y298A-TK, December 1983: §7.2, the padding convention, two bytes of length low byte first.

One point comes from the next version, *DNA Maintenance Operations Functional Specification*, EK-DNA11-FS-001, June 1992, MOP 4.0.0, §5.5.3: the PAD at the end of a System ID. The codes and information types were cross-checked with `mopdef.h` of the NetBSD `mopd`.

The one capture of the repository that carries MOP is `The-Ultimate-PCAP.pcapng`, read in place: 12 frames, all under `0x6002`, all System IDs of 61 bytes sent by Cisco devices.

| Frames | Link | After the message |
| --- | --- | --- |
| 3413, 4717 | Ethernet, under a VLAN tag | nothing |
| 23603, 23610 | Ethernet II | 4 bytes kept by the capture |
| 24695, 24873, 25595, 27220, 27417, 28822, 29807, 31109 | IEEE 802.3br interface | nothing: the link layer removes the frame check sequence |

The 12 frames differ only by the hardware address and by what follows the announced length. The test checks, frame by frame, the length, the code, the reserved byte, the receipt number, the ten fields and the typed accessors; that the hardware address is the source MAC of the frame; that body and padding tile what the link layer hands over; and that the message cut by one byte is refused. No other frame of the capture decodes as MOP. The fuzz target `parse_mop` runs nightly on the decoder, seeded with frames 23603 and 3413 and with the synthetic Request ID of the unit tests.

## What is left out

The limits every protocol shares, reassembly and checksums among them, are on the [Limits](./limits.md) page. The ones below are this protocol's own.

- **Only the System ID is decoded.** Request ID, Boot, Counters, the console and load messages are named, and their body stays bytes.
- **No `0x6001` frame and no code other than 7** in the corpus: they are covered by synthetic unit tests only. So is the PAD at the end of a System ID.
- **Some values stay raw**: SOFTWARE ID, SYSTEM TIME, the four RELATED ranges, and any value whose length is not the one of the table.
- **COMMUNICATION DEVICE 121**, the value of the 12 real frames, is not in annex A of the 1983 specification: it stays a number.
- **No tshark parity**: the golden is a reading of the specification, checked by hand, not a comparison with another implementation.
