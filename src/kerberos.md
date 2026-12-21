# Kerberos

Kerberos V5 (RFC 4120) is authentication by tickets. A client asks the key distribution centre (KDC) of its realm for a ticket, then shows it to a service; in an Active Directory domain, the KDC is the domain controller. The crate names it on UDP 88 and TCP 88, where a client talks to its KDC. The decoder was added in 13.4.0 ([#379](https://github.com/Akmot9/Packet-parser/issues/379), PR [#380](https://github.com/Akmot9/Packet-parser/pull/380)), and the review of [#382](https://github.com/Akmot9/Packet-parser/issues/382) (PR [#384](https://github.com/Akmot9/Packet-parser/pull/384)) relaxed its TCP probe the same day. The module is `packet_parser::parse::application::protocols::kerberos`, the errors are `KerberosError`, in `packet_parser::errors::application::kerberos`, and the label is `"Kerberos"`.

![The AS-REQ of frame 1 of ndpi_kerberos.pcap, 32 bits per row: the four-byte record mark of TCP, 235; the tag 0x6A of APPLICATION 10, AS-REQ, and its length 232 on two bytes; the SEQUENCE, tag 0x30, length 229; the field 1, pvno, the INTEGER 5; the field 2, msg-type, the INTEGER 10 that repeats the tag; then 219 bytes of padata and request body; on the right KerberosRecord, with the length of the mark and the message, its type, its header fields, and the realm and the names read on demand](images/application/kerberos_record.svg)

```rust
pub struct KerberosMessage<'a> {
    pub message_type: KerberosMessageType, // its tag and its msg-type agree, its pvno is 5
    // private: the fields, the announced length, cut or not, the rest
}

pub struct KerberosRecord<'a> {            // over TCP only
    pub length: u32,                       // the record mark: the length of the message
    pub message: KerberosMessage<'a>,
}

pub struct KerberosPrincipalName<'a> {
    pub name_type: i32,                    // 1 NT-PRINCIPAL, 2 NT-SRV-INST, 3 NT-SRV-HST...
    // private: the components, given by components()
}
```

A message is DER: an `[APPLICATION n]` tag whose number is the type of the message, then a SEQUENCE of numbered fields. The first two are the version, `pvno`, always 5, and the type again, `msg-type`. They are the fields `[0]` and `[1]`, except in an AS-REQ and a TGS-REQ, where they are `[1]` and `[2]`. On UDP a datagram carries one message. On TCP each message follows four bytes of length, the record mark of RFC 4120 §7.2.2, whose high bit is reserved. The types are `#[non_exhaustive]`, and every slice borrows from the payload.

`KerberosMessageType` names the ten messages of RFC 4120, and `code()` gives the number back:

| Code | Tag | Variant | Message |
| --- | --- | --- | --- |
| 10 | `6A` | `AsReq` | a client asks the authentication service for a ticket |
| 11 | `6B` | `AsRep` | its answer |
| 12 | `6C` | `TgsReq` | a client asks the ticket-granting service for a service ticket |
| 13 | `6D` | `TgsRep` | its answer |
| 14 | `6E` | `ApReq` | a client authenticates to a service |
| 15 | `6F` | `ApRep` | its answer |
| 20 | `74` | `Safe` | application data with a checksum |
| 21 | `75` | `Priv` | encrypted application data |
| 22 | `76` | `Cred` | credentials forwarded to another host |
| 30 | `7E` | `Error` | KRB-ERROR |

The decoder checks the header and borrows the fields without decoding them. Five methods go further, for the messages of the exchange with the KDC; they are `None` for the others:

| Method | Gives |
| --- | --- |
| `field(n)` | the contents of the field `[n]`, one DER element, `pvno` and `msg-type` included; the last field the input holds is given cut |
| `error_code()` | the `error-code` of a KRB-ERROR, an `i32`: 6 unknown client, 24 pre-authentication failed, 25 pre-authentication required, 52 response too big for UDP |
| `realm()` | the realm of the service: from the body of an AS-REQ or a TGS-REQ, from the ticket of an AS-REP or a TGS-REP, from a KRB-ERROR |
| `client_realm()` | `crealm`, in an AS-REP, a TGS-REP, and a KRB-ERROR that has one |
| `client_name()`, `service_name()` | `cname` and `sname`, as a `KerberosPrincipalName`; `components()` gives `krbtgt` then the realm for the ticket-granting service |
| `wire_length()`, `is_truncated()`, `rest()` | the length the message announces, tag included; `true` when it goes on in the next segment; the bytes after it |

`KerberosRecord::records(payload)` gives the records of a TCP segment in order, and stops after the first error or after a record that its segment cuts.

An AS-REQ over UDP, and the error that sends the client to TCP (*tested*):

```rust
{{#include ../examples/src/kerberos.rs:kerberos_udp}}
```

The same exchange over TCP, between another client and its domain controller (*tested*):

```rust
{{#include ../examples/src/kerberos.rs:kerberos_tcp}}
```

Over TCP, a message is often longer than its segment: a ticket is large. The decoder reads what is there, and says so (*tested*):

```rust
{{#include ../examples/src/kerberos.rs:kerberos_cut}}
```

## Detection: UDP 88 and TCP 88

| Where | Rule | Probe | Accepts |
| --- | --- | --- | --- |
| UDP 88 | port rule 50 | `ProbeId::Kerberos` | one whole message, alone in its datagram |
| TCP 88 | port rule 51 | `ProbeId::KerberosTcp` | records that tile the segment, the last one possibly cut |
| a port declared with `ParseConfig::decode_as(port, DecodeAsProtocol::Kerberos)` | tried [before the table](./application.md#decode-as) | `ProbeId::KerberosTcp` on TCP, `ProbeId::Kerberos` otherwise | the same, by transport |

The header checks some fifteen bytes: an application tag among ten, a SEQUENCE that fills it, `pvno` 5 and a `msg-type` equal to the tag. That would be enough for a blind probe, but the corpus of the crate has no Kerberos off port 88, so the rules keep a port guard, and another port is declared with Decode As.

Each transport has its form. A datagram holds one message, whole: a byte more or less and it is refused. A segment holds records: each mark announces exactly the length of its message, and only the last record may run past the segment. Since [#382](https://github.com/Akmot9/Packet-parser/issues/382), behind a whole record, the start of the next one, cut by TCP in its mark or in the header of its message, is tolerated. Alone, such a start names nothing, and a whole mark that is wrong still refuses the segment.

`DecodeAsProtocol::Kerberos`, new in 13.4.0, resolves to the label `Kerberos` with the probe of the transport (*tested*):

```rust
{{#include ../examples/src/kerberos.rs:kerberos_decode_as}}
```

## Validations

| Part | Check | Error |
| --- | --- | --- |
| Message | not empty; at least the tag and its length | `KerberosError::TooShort { field, expected, actual }` |
| Tag | one of the ten application tags | `UnknownMessageTag(tag)` |
| Every length | definite, one to four length bytes, at most 2<sup>31</sup> − 1 | `InvalidLength { field }` |
| SEQUENCE | tag `30` | `UnexpectedTag { field: "sequence", .. }` |
| Its length | fills the message exactly; fits in it | `SequenceLengthMismatch { message, sequence }`, `LengthOverflow` |
| `pvno` | the field `[0]`, or `[1]` in a request to the KDC | `UnexpectedTag { field: "pvno", .. }` |
| Its value | the INTEGER 5 | `InvalidProtocolVersion` |
| `msg-type` | the next field, the INTEGER of the tag | `MessageTypeMismatch { expected }` |
| Header | whole, up to the end of `msg-type` | `TooShort { field: "msg-type", .. }` |
| Record mark, TCP | four bytes | `TooShort { field: "record mark", .. }` |
| Its value | reserved bit clear, at least 14, the shortest message | `InvalidRecordMark(mark)` |
| Its length | that of the message that follows | `RecordLengthMismatch { record, message }` |

The checks run in this order, and the first failure is the error. A whole record mark is judged alone, before its message is read, and it is compared with the length of the message as soon as that length is read, before the header ([#382](https://github.com/Akmot9/Packet-parser/issues/382)). The fields after `msg-type` are not checked: a message cut after its header is accepted, and `is_truncated()` says so. What the decoder refuses, on the bytes of the corpus (*tested*):

```rust
{{#include ../examples/src/kerberos.rs:kerberos_refusals}}
```

## What is not Kerberos

Each row was checked against the crate, with `classify_payload`:

| Payload | Transport and port | Label | Why |
| --- | --- | --- | --- |
| the AS-REQ datagram of the example | UDP 88 | `"Kerberos"` | |
| the AS-REQ record of the example | TCP 88 | `"Kerberos"` | |
| the datagram | TCP 88 | `"Unknown"` | over TCP, a record mark comes first |
| the record | UDP 88 | `"Unknown"` | over UDP, there is no mark |
| the first 60 bytes of the record | TCP 88 | `"Kerberos"` | a segment may cut a record |
| the first 60 bytes of the datagram | UDP 88 | `"Unknown"` | a datagram holds a whole message |
| the datagram and one byte more | UDP 88 | `"Unknown"` | the message must end the datagram |
| the record twice, then the first 3 bytes of a third | TCP 88 | `"Kerberos"` | the start of a mark behind whole records |
| the record from byte 120 on | TCP 88 | `"Unknown"` | a continuation segment |
| the datagram | UDP 464 | `"Unknown"` | kpasswd is not looked for |
| the record | TCP 8088 | `"Unknown"` | no rule off port 88; `"Kerberos"` once the port is declared |
| an LDAP buffer signed by a Kerberos V5 token | TCP 389 | `"LDAP"` | the GSS-API tokens inside [LDAP](./ldap.md) are LDAP |

## Oracle: 453 messages

The golden test `tests/kerberos_golden.rs` compares the crate with tshark 4.6.9, made stateless like the crate: no reassembly, each segment read alone. `tools/kerberos_oracle.sh` freezes, in `tests/data/kerberos_tshark_oracle.tsv`, one line per message: its type, the length of its TCP record, the error code, the two realms, and the type and components of the names of the client and of the service.

| Capture | Messages | What |
| --- | --- | --- |
| `The-Ultimate-PCAP.pcapng` | 134 | an Active Directory domain, over TCP |
| `ndpi_kerberos2.pcap` | 230 | several clients of a domain over 36 minutes, over TCP |
| `ndpi_kerberos-login.pcap` | 28 | TGS-REQs and TGS-REPs, 24 over UDP and 4 over TCP |
| `ndpi_kerberos.pcap` | 19 | a client and its domain controller, over TCP |
| `ndpi_kerberos-s4u2self.pcap` | 14 | S4U2Self, over TCP |
| `ndpi_kerberos-constrained-delegation.pcap` | 8 | 4 datagrams and 4 TCP messages |
| `ndpi_kerberos-pkinit.pcap` | 8 | a logon by certificate, PKINIT, over TCP |
| `ndpi_kerberos-short-realm.pcap` | 4 | over UDP, an AS-REP of 1 256 bytes |
| `ndpi_kerberos-cross-realm.pcap` | 2 | a TGS-REQ and its TGS-REP over UDP, between two realms |
| `ndpi_kerberos-error.pcap` | 2 | the AS-REQ and the error 52 of the example, over UDP |
| `ndpi_kerberos-user.pcap` | 2 | a TGS-REQ and a TGS-REP over TCP |
| `ldap-krb5-sign-seal-01.cap`, in the folder `ldap/` | 2 | two datagrams on UDP 88 |

The ten captures of nDPI sit in `pcaps_exemple/protocols/kerberos/`, unmodified but for the prefix `ndpi_` of their names. The five messages of the exchange with the KDC are all there, on both transports:

| Message | TCP | UDP |
| --- | --- | --- |
| AS-REQ | 91 | 4 |
| AS-REP | 38 | 2 |
| TGS-REQ | 118 | 15 |
| TGS-REP | 105 | 15 |
| KRB-ERROR | 63 | 2 |

| Error code | Meaning | Messages |
| --- | --- | --- |
| 6 | client unknown | 3 |
| 7 | service unknown | 7 |
| 13 | option refused | 7 |
| 14 | encryption type not supported | 1 |
| 25 | pre-authentication required | 45 |
| 52 | response too big for UDP | 1 |
| 68 | wrong realm | 1 |

Each of the 133 TGS-REQs carries an AP-REQ in its pre-authentication, field `[3]`: the test finds it there and reads it with the same decoder, the only AP-REQs of port 88. 150 of the 415 TCP messages run past their segment, and `is_truncated()` says so for exactly those.

The negative oracle: no other frame of these captures is `"Kerberos"`, and the other payloads of port 88, 181 continuation segments, are `"Unknown"`. In the golden histogram of `tests/golden_pcaps.rs`, `"Kerberos"` went from 0 to 319: the messages of the captures under `pcaps_exemple/protocols/`. On the field corpus of [#346](https://github.com/Akmot9/Packet-parser/issues/346), 30 frames of port 88 became `"Kerberos"`, 15 continuation segments stayed `"Unknown"`, and no other label moved.

## What is left out

The limits every protocol shares are on the [Limits](./limits.md) page. The ones below are this protocol's own.

- **Continuation segments.** A message longer than its segment is cut (`is_truncated()`, 150 of the 415 TCP messages of the corpus), and the segments that carry its rest stay `"Unknown"` ([Limits](./limits.md#what-a-stateless-parser-cannot-see)).
- **The encrypted parts.** Tickets, authenticators and pre-authentication data are not read.
- **AP-REP, KRB-SAFE, KRB-PRIV and KRB-CRED** are tested on synthetic bytes only: no capture of port 88 carries them. Neither does any segment of the corpus carry two records; that case too is tested on synthetic bytes.
- **Kerberos inside another protocol**, GSS-API in LDAP or in SMB, and kpasswd on port 464, is not looked for.
