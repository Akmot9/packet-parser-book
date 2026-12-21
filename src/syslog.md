# Syslog

Syslog is the log that a device or a system sends to a collector. The crate reads its three forms: the BSD format of RFC 3164, the format of RFC 5424, and the two framings of RFC 6587 that carry them over TCP. The decoder was added in 13.4.0 ([#374](https://github.com/Akmot9/Packet-parser/issues/374), PR [#376](https://github.com/Akmot9/Packet-parser/pull/376)). The module is `packet_parser::parse::application::protocols::syslog`, the errors are `SyslogError`, in `packet_parser::errors::application::syslog`, and the label is `"Syslog"`.

![The RFC 5424 message of frame 81 of ndpi_syslog.pcap, 32 bits per row: the priority, the digits 22 between angle brackets, then the version 1 and a space; the five header fields separated by spaces, the timestamp 2021-04-18T14:51:48+04:00, the hostname iPhone7,2, the app-name com.dts.freefireth, and a dash for the nil process ID and the nil message ID; then the structured data, a dash, the text and the LF that ends the frame; on the right SyslogFrame, with no octet count, and its message: priority 22, facility 2 and severity 6, version 1, and the five header fields on demand, the nil values as None](images/application/syslog_rfc5424.svg)

```rust
pub struct SyslogMessage<'a> {
    pub priority: u8,                // 0 to 191: facility * 8 + severity
    pub version: Option<u8>,         // Some(1) for RFC 5424, None for the BSD format
    pub content: &'a [u8],           // what follows the priority, or the version and its space
}

pub struct SyslogHeader<'a> {        // RFC 5424 §6.2, from header()
    pub timestamp: Option<&'a str>,  // None for the nil value, `-`
    pub hostname: Option<&'a str>,
    pub app_name: Option<&'a str>,
    pub procid: Option<&'a str>,
    pub msgid: Option<&'a str>,
    pub rest: &'a [u8],              // the structured data, then the text
}

pub struct SyslogFrame<'a> {         // one frame of a TCP segment (RFC 6587)
    pub octet_count: Option<u32>,    // None for a frame ended by LF
    pub message: SyslogMessage<'a>,
    /* is_truncated(), rest() */
}
```

A message opens with its **priority**, `<PRI>`: one to three digits between angle brackets. `facility()` is the priority divided by eight, from 0 (kernel) to 23 (local7); `severity()` is the rest, from 0 (emergency) to 7 (debug). RFC 5424 follows the priority with its version, `1`, and a space. The BSD format has no reliable header: devices write what they like after the priority, so `content` is returned as it is. The types are `#[non_exhaustive]`, and every field borrows from the payload.

A UDP datagram carries one message. A Cisco router logs a change of its configuration (*tested*):

```rust
{{#include ../examples/src/syslog.rs:syslog_datagram}}
```

`header()` reads the five header fields of an RFC 5424 message. A field is printable ASCII without a space, one space ends it, and `-` is the nil value, `None`. The last field, the message ID, may also end the message. `header()` is `None` for the BSD format, and for an RFC 5424 message whose five fields are not all there. No field is checked beyond that: the timestamp is not read as a date. `rest` is what follows: the structured data, then the text, not decoded.

Over TCP, a segment carries **frames** (RFC 6587 §3.4). Under *octet counting*, a frame opens with its length in decimal and a space, `MSG-LEN SP`, then that many bytes. Under *non-transparent framing*, the message ends with LF, which `content` does not hold. A frame that opens with a digit is counted; any other ends with LF. `SyslogFrame::try_from` reads the first frame of the bytes, `rest()` gives the bytes after it, and `SyslogFrame::frames` iterates over the frames of a segment. A frame cut by the end of the segment, fewer bytes than counted or no LF, is returned with `is_truncated()`; the iterator stops after it, or after the first error. Both framings, on real segments (*tested*):

```rust
{{#include ../examples/src/syslog.rs:syslog_tcp_frames}}
```

## Detection: UDP 514, TCP 514 and 601

| Where | Rule | Probe | Accepts |
| --- | --- | --- | --- |
| UDP 514 | port rule 48 | `ProbeId::Syslog` | a datagram `SyslogMessage::try_from` accepts: it opens with a valid priority |
| TCP 514 and 601 | port rule 49 | `ProbeId::SyslogTcp` | frames that tile the segment from its first byte, each one opened by a priority; only the last one may be cut |
| a port declared with `ParseConfig::decode_as(port, DecodeAsProtocol::Syslog)` | tried [before the table](./application.md#decode-as) | `SyslogTcp` on TCP, `Syslog` on UDP | the same as the port rules |

UDP 514 is the port of RFC 5426. On TCP, 601 is the port the IANA gives to syslog, and 514 the one most collectors use, though the IANA gives it to `shell`, which is `rsh`. A segment of `rsh` does not open with a priority, so the probe leaves it alone. There is no blind rule: a priority is three to five bytes, too weak a signature on its own, and a text without a priority has none at all. Every other port needs Decode As. `DecodeAsProtocol::Syslog` resolves by transport, like DNS and Kerberos: on TCP the label `Syslog`, the guard `Tcp` and the probe `SyslogTcp`; elsewhere the guard `Udp` and the probe `Syslog`.

A collector on a port of its own, here TCP 52173, needs it (*tested*):

```rust
{{#include ../examples/src/syslog.rs:syslog_rfc5424}}
```

## Validations

| Part | Check | Error |
| --- | --- | --- |
| Message | at least three bytes, `<0>` | `SyslogError::TooShort { expected: 3, actual }` |
| First byte | `<` | `MissingPriority(byte)` |
| Priority | one to three digits, no leading zero, 0 to 191, then `>` | `InvalidPriority` |
| Octet count, TCP | one to ten digits, no leading zero, not 0, at most 2<sup>32</sup> − 1, then a space | `InvalidOctetCount` |

Nothing else is refused. A message without `1 ` after its priority is BSD, not an error: `<13>1: text` is a BSD message whose content is `1: text`. An RFC 5424 message with an incomplete header is accepted, and only `header()` says `None`. The content may hold any byte. What the decoder refuses, on real bytes (*tested*):

```rust
{{#include ../examples/src/syslog.rs:syslog_refusals}}
```

## What is not Syslog

Each row was checked against the crate with `classify_payload`, the source port 50000 (*tested* in `examples/src/syslog.rs`). "The datagram" is the payload of the first example.

| Payload | Transport and port | Label | Why |
| --- | --- | --- | --- |
| the datagram | UDP 514 | `"Syslog"` | |
| the datagram | TCP 514, TCP 601 | `"Syslog"` | one frame without LF: a last frame may be cut |
| the datagram | UDP 5140 | `"Unknown"` | no rule without a port |
| the datagram | UDP 601 | `"Unknown"` | 601 is a TCP port |
| the datagram without its priority, `34: *Sep 22…` | UDP 514 | `"Unknown"` | `MissingPriority`: tshark names it syslog |
| `<192>x` | UDP 514 | `"Unknown"` | the priority goes up to 191 |
| the start of an `rsh` session, `1021\0root\0root\0ls\0` | TCP 514 | `"Unknown"` | `InvalidOctetCount`: digits not followed by a space |
| `<13>a\n<14>b\nc\n` | TCP 514 | `"Unknown"` | the third line has no priority |
| frame 8 of `ndpi_rsh-syslog-false-positive.pcap`, the end of a message then three whole ones | TCP 514 | `"Unknown"` | `MissingPriority(b'R')` on the first frame |

The `rsh` row uses the bytes of a unit test of the crate, not a capture. The last row is the false positive that gives its name to the nDPI capture: TCP 514 carries syslog there, and nDPI took it for `rsh`. The crate judges the content, and a segment that opens in the middle of a message cannot be told from anything else.

On the private field corpus of the crate's issue [#346](https://github.com/Akmot9/Packet-parser/issues/346), some UDP 5405 traffic was taken for Corosync. It is encrypted: no decoder will name it, syslog no more than another (the crate's `ROADMAP.md`).

## Oracle: 341 payloads

The golden test `tests/syslog_golden.rs` compares the crate with tshark 4.6.9, made stateless like the crate. `tools/syslog_oracle.sh` freezes, in `tests/data/syslog_tshark_oracle.tsv`, one line per payload: the facilities, the severities, the version, the octet counts and four fields of the RFC 5424 header. The two nDPI captures are in `pcaps_exemple/protocols/syslog/`, with their provenance and their licence, the LGPL 3.0, in `SOURCE.md`.

| Capture | Payloads | What |
| --- | --- | --- |
| `The-Ultimate-PCAP.pcapng` | 250 | 12 datagrams on UDP 514 (a Cisco router, a NetScreen firewall), 147 segments on TCP 514 (rsyslog ended by LF, FortiGate under octet counting) and 91 on TCP 601 (Palo Alto) |
| `ndpi_syslog.pcap` | 84 | 83 datagrams on UDP 514, from 2013 to 2022, six of them in an IPv6-in-IPv4 tunnel; one RFC 5424 message on TCP 52173, declared by Decode As |
| `ndpi_rsh-syslog-false-positive.pcap` | 7 | an OpenLDAP server on TCP 514: segments of one to six messages ended by LF |

Of the 341, 339 come out `"Syslog"` and match tshark. The two others, frames 6 and 7 of the `rsh` capture, were cut by the capture to 1 010 bytes, fewer than their IPv4 header announces: the crate stops at the network layer, and tshark reads what is left. The test also freezes what the corpus carries:

| Count | What |
| --- | --- |
| 95 | datagrams |
| 244 | TCP segments |
| 128 | frames under octet counting |
| 132 | frames ended by LF |
| 8 | segments of several frames |
| 5 | RFC 5424 messages |
| 20 | distinct priorities; the most frequent, 189 (facility 23, severity 5), 120 times |

The negative side: no other frame of these captures comes out `"Syslog"`, frame 8 of the `rsh` capture stays `"Unknown"`, and the message on TCP 52173 is `"Unknown"` until its port is declared. Three differences with tshark are deliberate. tshark reads syslog on UDP 514 only and takes TCP 514 for `rsh`: the oracle declares TCP by Decode As. Of a segment of messages ended by LF, tshark reads the first one only; the crate splits them, and the oracle compares the first. tshark names syslog any payload of UDP 514; the crate asks for a priority.

In the golden histogram of `pcaps_exemple/protocols/`, `"Syslog"` went from 0 to 88. On the field corpus of #346, 482 `"Unknown"` frames came out `"Syslog"`, and no other label moved. What stays unnamed on these ports there: continuation segments, and the datagrams of an agent that writes no priority.

## What is left out

The limits every protocol shares are on the [Limits](./limits.md) page. The ones below are this protocol's own.

- **Continuation segments.** A message longer than its segment is cut (`is_truncated()`), and the segments that carry the rest stay `"Unknown"`: knowing that their first bytes end a message takes the state of the flow ([Limits](./limits.md#what-a-stateless-parser-cannot-see)).
- **An inner LF.** A message that holds a LF is not told from two messages: each line must open with a priority, or the segment is refused.
- **Other ends of message.** Only LF ends a frame; the other trailers RFC 6587 mentions are not read.
- **A sender without a priority** is not named, even on UDP 514.
- **Syslog over TLS** (RFC 5425, TCP 6514) is TLS to the crate.
- **The content.** Neither the BSD content nor the structured data and the text of RFC 5424 are decoded, and no field is checked against its grammar.
