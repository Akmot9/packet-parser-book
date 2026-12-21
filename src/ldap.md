# LDAP

LDAP, the Lightweight Directory Access Protocol (RFC 4511), is how a client reads and writes a directory. It runs on TCP 389, on TCP 3268 for the global catalog of an Active Directory domain, and on UDP 389: CLDAP, the connectionless search by which a Windows client finds its domain controller. The decoder was added in 13.4.0 ([#372](https://github.com/Akmot9/Packet-parser/issues/372), PR [#373](https://github.com/Akmot9/Packet-parser/pull/373)), and the review of [#382](https://github.com/Akmot9/Packet-parser/issues/382) (PR [#384](https://github.com/Akmot9/Packet-parser/pull/384)) relaxed two refusals the same day. The module is `packet_parser::parse::application::protocols::ldap`, the errors are `LdapError`, in `packet_parser::errors::application::ldap`, and the label is `"LDAP"`.

![The BindRequest of frame 4 of ldap-and-search.pcap, 32 bits per row, BER tag, length, value: the SEQUENCE of the message, tag 0x30, length 12; the message identifier, an INTEGER of one byte, 1; the operation, tag 0x60 for APPLICATION 0, BindRequest, length 7; then its body, the version 3, an empty name and the simple authentication, tag 0x80, an empty password; on the right LdapMessage, which keeps the identifier, the operation and the body as borrowed bytes, and reads the bind request on demand](images/application/ldap_bind.svg)

```rust
pub enum LdapPdu<'a> {
    Message(LdapMessage<'a>),          // opens with 30: a BER SEQUENCE
    SaslBuffer(LdapSaslBuffer<'a>),    // opens with 00: four bytes of length, then a token
}

pub struct LdapMessage<'a> {
    pub message_id: u32,               // 0 to 2^31 - 1; a response repeats its request's
    pub operation: LdapOperation,      // the [APPLICATION n] tag
    pub body: &'a [u8],                // the operation, not decoded
    pub controls: Option<&'a [u8]>,    // the [0] that may follow it, not decoded
    // private: the announced length, the visible length, the rest
}

pub struct LdapSaslBuffer<'a> {
    pub length: u32,                   // what follows the four bytes: token header and data
    pub token: LdapSaslToken,
    pub data: &'a [u8],                // what follows the header of the token
    // private: cut or not, the rest
}

pub enum LdapSaslToken {
    KerberosWrap { flags: u8, extra_count: u16, right_rotation_count: u16, sequence_number: u64 },
    KerberosV1Wrap { signing_algorithm: u16, sealing_algorithm: u16 },
    NtlmSignature { sequence_number: u32 },
}
```

A TCP segment or a datagram carries one PDU or several, back to back. A PDU is a message in the clear, or a buffer of the SASL security layer (RFC 4422 §3.7) once a bind has negotiated one. The first byte tells them apart: a buffer length fits on three bytes, so its first byte is `00`, which a SEQUENCE never is. The types are `#[non_exhaustive]`, and every slice borrows from the payload.

A message is BER: a tag, a length, a value. Every length is definite, short (one byte, below 128) or long (`8n` then `n` bytes). An OpenLDAP client writes the short form; Active Directory writes every length on five bytes, `84 00 00 00 xx`.

| Method | Gives |
| --- | --- |
| `LdapPdu::pdus(payload)` | the PDUs of a segment or a datagram, in order; it stops after the first error, or after a PDU that the segment cuts |
| `wire_length()`, `is_truncated()` | the length the message announces, envelope included; `true` when it goes on in the next segment |
| `rest()` | the bytes after this PDU: another PDU, or nothing |
| `result()` | `LdapResult { code, matched_dn, diagnostic_message }` of the eight responses that carry one |
| `bind_request()` | `LdapBindRequest { version, name, authentication }`: `Simple(password)`, `Sasl { mechanism, credentials }`, or `Other { tag, value }` for the NTLM bind of Active Directory |
| `search_request()` | `LdapSearchRequest { base_object, scope }`: the filter and the attributes stay bytes |
| `token.is_sealed()` | `Some(true)` for an encrypted Kerberos token, `Some(false)` for a signed one, `None` for an NTLMSSP signature |
| `plaintext()`, `messages()` | the messages of a Kerberos token that is signed and not sealed |

`LdapOperation` names the 21 operations of RFC 4511 by the number of their tag, and `as_u8()` gives it back. Three are primitive, `0x40 + n`: UnbindRequest, DelRequest and AbandonRequest. The others are constructed, `0x60 + n`.

| n | Variant | n | Variant | n | Variant |
| --- | --- | --- | --- | --- | --- |
| 0 | `BindRequest` | 7 | `ModifyResponse` | 14 | `CompareRequest` |
| 1 | `BindResponse` | 8 | `AddRequest` | 15 | `CompareResponse` |
| 2 | `UnbindRequest` | 9 | `AddResponse` | 16 | `AbandonRequest` |
| 3 | `SearchRequest` | 10 | `DelRequest` | 19 | `SearchResultReference` |
| 4 | `SearchResultEntry` | 11 | `DelResponse` | 23 | `ExtendedRequest` |
| 5 | `SearchResultDone` | 12 | `ModifyDnRequest` | 24 | `ExtendedResponse` |
| 6 | `ModifyRequest` | 13 | `ModifyDnResponse` | 25 | `IntermediateResponse` |

An anonymous bind, and the end of the search that follows it (*tested*):

```rust
{{#include ../examples/src/ldap.rs:ldap_simple_bind}}
```

On UDP 389, a datagram may hold several messages: here a search, and an answer that holds its entry and its end (*tested*):

```rust
{{#include ../examples/src/ldap.rs:ldap_cldap}}
```

### The SASL security layer

After a SASL bind that negotiates integrity or confidentiality, each PDU is a buffer: four bytes of length, then a token. The decoder reads the three tokens of an Active Directory domain:

| First byte | Token | Keys | Header |
| --- | --- | --- | --- |
| `05` | Kerberos V5 Wrap token of RFC 4121 §4.2.6.2 | AES | 16 bytes: `05 04`, flags, `FF`, EC, RRC, SND_SEQ |
| `60` | Kerberos V5 Wrap token of RFC 1964 §1.2.2, in the framing of RFC 2743 §3.1 | DES and RC4 | the framing, the OID of Kerberos V5, `02 01`, SGN_ALG, SEAL_ALG, `FF FF`, 16 bytes of sequence number and checksum |
| `01` | NTLMSSP signature, [MS-NLMP] §2.2.2.9 | NTLM | 16 bytes: version 1, checksum, SeqNum |

A sealed token is encrypted: only its header is read. A signed Kerberos token leaves the messages in the clear, and `messages()` reads them. For a token of RFC 4121, it follows the rotation that Active Directory uses, the checksum first, and a rotation of zero; another rotation splits the text, and `plaintext()` is `None`. An NTLMSSP signature does not say whether the message is encrypted, since the bind negotiated it, so nothing is read behind it (*tested*):

```rust
{{#include ../examples/src/ldap.rs:ldap_sasl_buffer}}
```

### A message longer than its segment

A message may be longer than the segment that carries it. The decoder reads what is there, and says so (*tested*):

```rust
{{#include ../examples/src/ldap.rs:ldap_cut}}
```

## Detection: TCP 389 and 3268, UDP 389

| Where | Rule | Probe | Accepts |
| --- | --- | --- | --- |
| TCP 389 and 3268 | port rule 46 | `ProbeId::Ldap` | PDUs that tile the payload, the last one possibly cut |
| UDP 389 | port rule 47 | `ProbeId::Ldap` | the same |
| a TCP or UDP port declared with `ParseConfig::decode_as(port, DecodeAsProtocol::Ldap)` | tried [before the table](./application.md#decode-as) | `ProbeId::Ldap` | the same |

A `30` byte and a BER length make no blind probe, so LDAP is named on its ports only. Even there, a valid first PDU is not enough: the PDUs must tile the payload, each one where the previous one ends, and only the last one may run past the segment. Since [#382](https://github.com/Akmot9/Packet-parser/issues/382), one exception: behind a whole PDU, the start of the next one, cut by TCP before the end of its header, is tolerated. Alone, such a start names nothing.

3268 is also an ephemeral port: an HTTP request sent from it is still `"HTTP"`, because the LDAP probe refuses its bytes and the rest of the table runs. LDAPS, TCP 636 and 3269, is TLS.

`DecodeAsProtocol::Ldap`, new in 13.4.0, resolves to the label `LDAP`, the guard `Any` and the probe `Ldap`: the same probe as on port 389, on TCP or on UDP (*tested*):

```rust
{{#include ../examples/src/ldap.rs:ldap_decode_as}}
```

## Validations

| Part | Check | Error |
| --- | --- | --- |
| Message | at least the tag and its length | `LdapError::TooShort { field, expected, actual }` |
| Envelope | tag `30` | `UnexpectedTag { field: "message", expected, actual }` |
| Every length | definite, one to four length bytes, at most 2<sup>31</sup> − 1 | `InvalidLength { field }` |
| Message identifier | tag `02` | `UnexpectedTag` |
| Its value | one to four bytes, 0 to 2<sup>31</sup> − 1 | `InvalidMessageId` |
| Operation | one of the 21 tags, in its primitive or constructed form | `UnknownOperation(tag)` |
| UnbindRequest, AbandonRequest | empty; one to four bytes | `InvalidOperationLength { operation, length }` |
| Operation | fits in the SEQUENCE | `LengthOverflow { field, length, available }` |
| After the operation | controls, tag `A0`, or nothing; nothing after the controls | `UnexpectedTag { field: "controls", .. }`, `TrailingBytes(n)` |
| SASL buffer | at least the four bytes of length and the header of the token | `TooShort { field: "SASL buffer", .. }` |
| Its length | 16 to 2<sup>24</sup> − 1 (RFC 4752 §3.1), and at least the header of its token | `InvalidSaslLength(length)` |
| Its token | one of the three, with its fixed bytes: `05 04` and `FF`; the framing that fills the buffer, the OID of Kerberos V5, `02 01` and `FF FF`; version 1 | `UnsupportedSaslToken` |

The checks run in this order, and the first failure is the error. A header cut by the end of the input is `TooShort`: what came before it is well-formed as far as it goes. Content cut by the end of the input is accepted, and `is_truncated()` says so. The bound of 2<sup>24</sup> − 1 holds for a SASL buffer only; a message in the clear may announce up to 2<sup>31</sup> − 1 bytes ([#382](https://github.com/Akmot9/Packet-parser/issues/382)). What the decoder refuses, on the bytes of the corpus (*tested*):

```rust
{{#include ../examples/src/ldap.rs:ldap_refusals}}
```

## What is not LDAP

Each row was checked against the crate, with `classify_payload`:

| Payload | Transport and port | Label | Why |
| --- | --- | --- | --- |
| the simple bind of the example | TCP 389 | `"LDAP"` | |
| the same | TCP 3268 | `"LDAP"` | the global catalog |
| the same | UDP 389 | `"LDAP"` | CLDAP, under the same label |
| the same | UDP 3268 | `"Unknown"` | the global catalog is on TCP only |
| the same | TCP 10389 | `"Unknown"` | no rule off the ports; `"LDAP"` once the port is declared |
| the bind twice in one segment | TCP 389 | `"LDAP"` | two PDUs that tile the segment |
| the bind followed by `DE AD` | TCP 389 | `"Unknown"` | two bytes that are no PDU |
| the bind followed by `30 84` | TCP 389 | `"LDAP"` | the start of the next message, cut in its length |
| `30 84` alone | TCP 389 | `"Unknown"` | a start alone names nothing |
| the signed buffer of the example, a Kerberos V5 token | TCP 389 | `"LDAP"` | the Kerberos inside LDAP is LDAP, not [Kerberos](./kerberos.md) |
| the BindResponse of the example | TCP 389 | `"LDAP"` | it also has the envelope of [Modbus/TCP](./modbus.md) |
| the same | TCP 10389 | `"Unknown"` | |
| its first 20 bytes | TCP 389 | `"LDAP"` | a message cut by its segment |
| the first 24 bytes of frame 40020 of `The-Ultimate-PCAP.pcapng` | TCP 389 | `"Unknown"` | a continuation segment: it opens with `2E` |

## Oracle: 519 payloads

The golden test `tests/ldap_golden.rs` compares the crate with tshark 4.6.9, made stateless like the crate: TCP and LDAP reassembly off, sequence analysis off. `tools/ldap_oracle.sh` freezes, in `tests/data/ldap_tshark_oracle.tsv`, one line per segment or datagram that opens with a message or a SASL buffer: the length of each buffer, then the identifier, the operation and the result code of each message.

| Capture | Payloads | What |
| --- | --- | --- |
| `The-Ultimate-PCAP.pcapng` | 440 | a Windows client and the controller of its Active Directory domain, in 2024: messages in the clear, SASL buffers under RFC 4121 tokens, CLDAP |
| `ldap-and-search.pcap`, `ldap-attribute-value-list.pcap`, `ldap-extensible-match.pcap`, `ldap-extensible-match-with-dn.pcap` | 5 each | an OpenLDAP client in 2005: short BER lengths, the simple bind |
| `ldap-substring.pcap` | 10 | the same, two connections |
| `ldap-controls-dirsync-01.cap` | 5 | a Windows Server 2003 domain: three buffers signed under RFC 1964 tokens |
| `ldap-krb5-sign-seal-01.cap` | 24 | the same domain: twenty buffers sealed under RFC 1964 tokens |
| `ntlm_ldap.pcapng` | 20 | a domain in NTLM, in 2022: twelve buffers under an NTLMSSP signature |

The eight small captures come from the Wireshark wiki and sit in `pcaps_exemple/protocols/ldap/`, unmodified. The test checks that the PDUs of each payload tile it, and compares 510 messages and 260 SASL buffers with tshark, field by field:

| SASL buffers | Signed | Sealed |
| --- | --- | --- |
| Kerberos V5, RFC 4121 | 150 | 75 |
| Kerberos V5, RFC 1964 | 3 | 20 |
| NTLMSSP signature | 12, sealed or not: the token does not say | |

| Operation | Messages | Operation | Messages |
| --- | --- | --- | --- |
| BindRequest | 46 | SearchResultDone | 118 |
| BindResponse | 47 | ModifyRequest | 1 |
| UnbindRequest | 34 | ModifyResponse | 1 |
| SearchRequest | 140 | SearchResultReference | 9 |
| SearchResultEntry | 114 | | |

The result codes are 0 (`success`), 14 (`saslBindInProgress`), 32 (`noSuchObject`) and 49 (`invalidCredentials`). 55 payloads hold more than one PDU; 53 messages and 12 buffers run past their segment.

One difference is deliberate. Of a signed buffer that its segment cuts, tshark reads no message; the crate reads the start of the first one, a SearchResultEntry. The test names the six frames of the Ultimate PCAP where it happens.

The negative oracle: the 75 continuation segments of TCP 389, 66 in the Ultimate PCAP, 6 in `ldap-krb5-sign-seal-01.cap` and 3 in `ntlm_ldap.pcapng`, are `"Unknown"`, as tshark does not dissect them either, and no other frame of these captures is `"LDAP"`. In the golden histogram of `tests/golden_pcaps.rs`, which counts the captures under `pcaps_exemple/protocols/`, `"LDAP"` went from 0 to 146: the 79 payloads of the folder `ldap/`, and 67 in the two Active Directory captures of the folder `kerberos/`. On the field corpus of [#346](https://github.com/Akmot9/Packet-parser/issues/346), 895 frames that were `"Unknown"` became `"LDAP"`, and no other label moved.

## What is left out

The limits every protocol shares are on the [Limits](./limits.md) page. The ones below are this protocol's own.

- **Continuation segments.** A PDU longer than its segment is cut (`is_truncated()`), and the segments that carry its rest stay `"Unknown"`, like a PDU that starts in the middle of a segment ([Limits](./limits.md#what-a-stateless-parser-cannot-see)). On the field corpus, most of the 333 payloads of these ports that stay unnamed are such segments.
- **Encrypted buffers.** A sealed token gives its header only. Behind an NTLMSSP signature, nothing is read.
- **DIGEST-MD5.** Its security layer (RFC 2831) is not read.
- **LDAPS**, TCP 636 and 3269, is TLS, and is labelled TLS.
- **The body.** Beyond `result()`, `bind_request()` and `search_request()`, the operations are not decoded: no filter, no attribute, no control.
