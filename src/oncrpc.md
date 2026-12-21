# ONC RPC

ONC RPC (RFC 5531) is the remote procedure call of Sun: NFS, the portmapper, `mountd`, NLM and NIS run on it. A call names a program, its version and a procedure, and carries credentials; the reply comes back with the same transaction identifier. The decoder was added in 13.4.0 ([#381](https://github.com/Akmot9/Packet-parser/issues/381), PR [#386](https://github.com/Akmot9/Packet-parser/pull/386), measured on the field corpus in PR [#387](https://github.com/Akmot9/Packet-parser/pull/387)). The module is `packet_parser::parse::application::protocols::oncrpc`, the errors are `OncRpcError`, in `packet_parser::errors::application::oncrpc`, and the label is `"ONC RPC"`.

![The UDP payload of frame 1 of ndpi_nfsv2.pcap, 32 bits per row, every field a big-endian XDR integer: the transaction identifier 0x3841169f, the message type 0 for a call, the RPC version 2, program 100000, the portmapper, its version 3 and procedure 3; then the credentials, flavor 0 and a length of 0, and the verifier, flavor 0 and a length of 0; then 24 bytes of arguments, which start with 100005, the program number of mountd; on the right OncRpcMessage, which keeps the identifier and a call with the program, its version, the procedure, the two OncRpcAuth and the arguments as borrowed bytes](images/application/oncrpc_call.svg)

```rust
pub struct OncRpcMessage<'a> {
    pub xid: u32,                    // a reply carries the xid of its call
    pub body: OncRpcBody<'a>,
}

pub enum OncRpcBody<'a> {
    Call(OncRpcCall<'a>),            // msg_type 0
    Reply(OncRpcReply<'a>),          // msg_type 1
}

pub struct OncRpcCall<'a> {
    pub program: u32,                // 100000 the portmapper, 100003 NFS, 100005 mountd
    pub version: u32,                // of the program
    pub procedure: u32,              // 0 is the null procedure
    pub credentials: OncRpcAuth<'a>,
    pub verifier: OncRpcAuth<'a>,
    pub arguments: &'a [u8],         // up to the end of the input, not decoded
}

pub struct OncRpcAuth<'a> {
    pub flavor: u32,                 // 0 AUTH_NONE, 1 AUTH_SYS, 6 RPCSEC_GSS...
    pub body: &'a [u8],              // at most 400 bytes, without its padding
}

pub enum OncRpcReply<'a> {
    Accepted(OncRpcAcceptedReply<'a>),   // MSG_ACCEPTED
    RpcMismatch { low: u32, high: u32 }, // MSG_DENIED: the RPC versions the server speaks
    AuthError { status: u32 },           // MSG_DENIED: the auth_stat
}

pub struct OncRpcAcceptedReply<'a> {
    pub verifier: OncRpcAuth<'a>,
    pub status: OncRpcAcceptStatus,  // code() gives 0 to 5
    pub results: &'a [u8],           // empty unless the status is Success
}
```

A message is XDR (RFC 4506): four-byte big-endian integers, and opaque fields preceded by their length and padded to a multiple of four bytes. All the types are `#[non_exhaustive]`, and every slice borrows from the input. `OncRpcMessage::try_from` reads one whole message: a UDP datagram, or a record fragment without its mark.

`OncRpcAcceptStatus` has six variants: `Success` (0), `ProgramUnavailable` (1), `ProgramMismatch { low, high }` (2), `ProcedureUnavailable` (3), `GarbageArguments` (4) and `SystemError` (5). `OncRpcCall::program_name()` names fourteen programs, from the `/etc/rpc` of a Unix host:

| Program | Name | Program | Name |
| --- | --- | --- | --- |
| 100000 | `portmapper` | 100008 | `walld` |
| 100001 | `rstatd` | 100009 | `yppasswdd` |
| 100002 | `rusersd` | 100011 | `rquotad` |
| 100003 | `nfs` | 100012 | `sprayd` |
| 100004 | `ypserv` | 100021 | `nlockmgr` |
| 100005 | `mountd` | 100024 | `status` |
| 100007 | `ypbind` | 100227 | `nfs_acl` |

A client asks the portmapper where `mountd` listens (*tested*):

```rust
{{#include ../examples/src/oncrpc.rs:oncrpc_call}}
```

The reply has the identifier of the call, and nothing else that ties it to the call (*tested*):

```rust
{{#include ../examples/src/oncrpc.rs:oncrpc_reply}}
```

## Over TCP: records

On TCP, each message follows a four-byte record mark (RFC 5531 §11): one bit set on the last fragment of the record, then the length of the fragment on 31 bits. Nearly every record has one fragment.

```rust
pub struct OncRpcRecord<'a> {
    pub is_last_fragment: bool,
    pub length: u32,                 // of the first fragment, from its mark
    pub message: OncRpcMessage<'a>,  // read from the first fragment
    // private: the continuation fragments, the truncation, the rest
}
```

| Method | Gives |
| --- | --- |
| `OncRpcRecord::try_from(bytes)` | the first record of `bytes` |
| `OncRpcRecord::records(payload)` | an iterator over the records of a segment; it stops after the first error, or after a record its segment cuts |
| `is_truncated()` | `true` when the record goes on in the next segment: the segment cuts its first fragment, or stops before its last one |
| `continuation()` | the fragments after the first one, marks included, not reassembled; empty for a record of one fragment |
| `rest()` | the bytes of the segment after the record: another record, or nothing |

An NFS version 3 call over TCP 2049 (*tested*):

```rust
{{#include ../examples/src/oncrpc.rs:oncrpc_tcp_record}}
```

## Detection: ports 111 and 2049

| Where | Rule | Probe | Accepts |
| --- | --- | --- | --- |
| UDP 111, 2049 | port rule 52 | `ProbeId::OncRpc` | one whole message, alone in its datagram: `OncRpcMessage::try_from` |
| TCP 111, 2049 | port rule 53 | `ProbeId::OncRpcTcp` | records that tile the segment, the last one possibly cut |
| a port declared with `ParseConfig::decode_as(port, DecodeAsProtocol::OncRpc)` | tried [before the table](./application.md#decode-as) | `OncRpcTcp` on TCP, `OncRpc` otherwise | the probe of the transport |

111 is the IANA port `sunrpc`, the portmapper, and 2049 the port `nfs`. Each carries both rules. There is no blind rule: a call opens with a free identifier, then seven null bytes and a `02`; a reply opens with bytes that are nearly all null. Other formats do the same.

On TCP, TCP cuts where it wants. Behind a whole record, the next one may stop in its mark, or in the header of its message, too early to be read. That start takes nothing away from the record before it. Alone, it names nothing, and a whole mark that is wrong refuses the segment.

The other programs, `mountd`, `statd`, `lockd`, take a port that the portmapper hands out. The crate does not follow the portmapper: their port is declared (*tested*):

```rust
{{#include ../examples/src/oncrpc.rs:oncrpc_decode_as}}
```

## Validations

| Part | Check | Error |
| --- | --- | --- |
| Header | every word up to the end of the header is in the input | `OncRpcError::TooShort { field, expected, actual }` |
| Message type | 0, a call, or 1, a reply | `UnknownMessageType` |
| RPC version of a call | 2 | `UnsupportedVersion` |
| Authentication flavor | an assigned number of the IANA registry: 0 to 7, 30001, 200000, 200004, 300000 to 300002, 390000 to 390255, 200100000 | `UnknownAuthFlavor { field, flavor }` |
| Authentication body | at most 400 bytes | `AuthBodyTooLong { field, length }` |
| Reply status | 0, accepted, or 1, denied | `UnknownReplyStatus` |
| Accept status | 0 to 5 | `UnknownAcceptStatus` |
| Reject status | 0, `RPC_MISMATCH`, or 1, `AUTH_ERROR` | `UnknownRejectStatus` |
| A reply without results | ends with its status: nothing after it in the input, in what its mark announces, or in its continuation fragments | `TrailingBytes` |
| Record mark | announces at least 20 bytes, at least the shortest message of its kind, 40 for a call and 24 for an accepted reply, and at least the header it opens | `FragmentTooShort { length }` |

`field` names the field where the reading stopped: `"xid"`, `"credentials"`, `"verifier"`, `"record mark"`... The checks run in wire order, and the first failure is the error. The registry check is what keeps a continuation segment of NFS from passing for a reply ([Oracle](#oracle-409-messages)). A first fragment that ends before the header it opens is refused, whether the segment carries it whole or not; a first fragment that the segment cuts, after its header, is a truncated record. What the decoder refuses (*tested*):

```rust
{{#include ../examples/src/oncrpc.rs:oncrpc_refusals}}
```

## What is not ONC RPC

Each row was checked against the crate. The payloads are those of the examples: the GETADDR call of frame 1 and the `mountd` call of frame 3 of `ndpi_nfsv2.pcap`, the ACCESS record of frame 1 of `wireshark_getsetacl.cap`. UDP 1048 and TCP 2050 are declared `OncRpc`.

| Payload | Where | Label | Why |
| --- | --- | --- | --- |
| the GETADDR call | UDP 111 | `"ONC RPC"` | |
| the GETADDR call | UDP 2049 | `"ONC RPC"` | both ports carry both rules |
| the GETADDR call | UDP 1049 | `"Unknown"` | no rule: ONC RPC is never probed blind |
| the `mountd` call | UDP 1048, declared | `"ONC RPC"` | Decode As |
| the `mountd` call | UDP 1049 | `"Unknown"` | no rule |
| the GETADDR call | TCP 111 | `"Unknown"` | read as a mark, its identifier leaves a message type of 2 |
| the ACCESS record | TCP 2049 | `"ONC RPC"` | |
| the ACCESS record | TCP 2050, declared | `"ONC RPC"` | Decode As, the TCP probe |
| the ACCESS record | TCP 2051 | `"Unknown"` | no rule |
| the ACCESS record | UDP 2049 | `"Unknown"` | a mark is not a message: the type would be `0x2A8D5752` |
| its first 120 bytes | TCP 2049 | `"ONC RPC"` | a record cut by its segment, after the header of its call |
| its first 20 bytes | TCP 2049 | `"Unknown"` | `TooShort`: cut in its header, with no whole record before it |
| the record, then its own first 10 bytes | TCP 2049 | `"ONC RPC"` | the start of a record behind a whole one |
| the record, its mark set to 24 bytes | TCP 2049 | `"Unknown"` | `FragmentTooShort`: a call needs 40 |
| the GETADDR call, its credentials flavor set to 8 | UDP 111 | `"Unknown"` | `UnknownAuthFlavor` |
| the first 64 bytes of frame 33 of `wireshark_getsetacl.cap`, a continuation segment | TCP 2049 | `"Unknown"` | `UnknownAuthFlavor`: a verifier flavor of `0x005BC010` |

## Oracle: 409 messages

`pcaps_exemple/protocols/oncrpc/` holds four captures, none of them modified: two from the nDPI test corpus, two from the Wireshark wiki. They carry NFS versions 2 and 3 over UDP, 3 and 4.1 over TCP, the portmapper, `mountd` and NFS_ACL. Three calls to the portmapper were already in `protocols/goose/iti_Sample_File_MMS_and_GOOSE.pcap`.

| Capture | Messages | Content |
| --- | --- | --- |
| `ndpi_nfsv2.pcap` | 156 | NFS version 2 over UDP, the portmapper and `mountd` |
| `ndpi_nfsv3.pcap` | 128 | NFS version 3 over UDP, the portmapper and `mountd` |
| `wireshark_getsetacl.cap` | 56 | NFS version 3 and NFS_ACL over TCP 2049 |
| `wireshark_nfsv4.1_pnfs.cap` | 66 | NFS version 4.1 over TCP 2049 |
| `goose/iti_Sample_File_MMS_and_GOOSE.pcap` | 3 | calls to the portmapper over UDP 111, without a reply |

The golden test `tests/oncrpc_golden.rs` compares the crate with tshark 4.6.9, its reassembly switched off, each segment read alone. `tools/oncrpc_oracle.sh` freezes, in `tests/data/oncrpc_tshark_oracle.tsv`, one line per message: the record mark on TCP, the identifier and the type; for a call, the program, its version, the procedure, the flavor and length of the credentials and the verifier; for a reply, its status, its verifier and the accept status.

| Messages | Calls | Replies |
| --- | --- | --- |
| over TCP | 61 | 61 |
| over UDP | 145 | 142 |

| Program, version | Calls |
| --- | --- |
| portmapper (100000), 2 and 3 | 3 and 6 |
| NFS (100003), 2, 3 and 4 | 73, 80 and 32 |
| `mountd` (100005), 1 and 3 | 3 and 2 |
| NFS_ACL (100227), 3 | 6 |
| the callback program of NFS 4.1 (`0x40000000`), 1 | 1 |

193 calls carry `AUTH_SYS` credentials, 13 `AUTH_NONE`. 399 messages are on ports 111 and 2049 and are `"ONC RPC"`. The 10 messages of `mountd` are on a port the portmapper announced: they are `"Unknown"`, then `"ONC RPC"` once that port is declared. Four NFS replies are longer than their segment, and `is_truncated()` says so for exactly those. The negative oracle: no other frame of these captures is `"ONC RPC"`, and the 8 segments of `wireshark_getsetacl.cap` that carry the rest of those replies are `"Unknown"`.

The golden test found one false positive, before the registry check. In the middle of an NFS directory listing, "an entry follows" (1), the high and low words of a file identifier and the length of a name fall where an accepted reply carries its type, its status, the flavor of its verifier and its length (frame 33 of `wireshark_getsetacl.cap`). Outside the repository, the 4 448 continuation segments of an NFS capture of 7 038 frames give no false positive.

On the field corpus of [#346](https://github.com/Akmot9/Packet-parser/issues/346), 194 frames of ports 111 and 2049 became `"ONC RPC"`, and 12 continuation segments stay `"Unknown"`. No other label moved.

## What is left out

The limits every protocol shares are on the [Limits](./limits.md) page. The ones below are this protocol's own.

- **A reply names neither its program nor its procedure.** Only the call carries them, and the crate keeps no state to match a reply with its call by `xid`.
- **Arguments and results** are borrowed, not decoded: their format is the one of each program, NFS, the portmapper, `mountd`...
- **Continuation segments.** A record longer than its segment is cut (`is_truncated()`), and the segments that carry the rest are `"Unknown"` ([Limits](./limits.md#what-a-stateless-parser-cannot-see)). A segment that cuts a call in its header is not named, unless a whole record comes before it.
- **Records of several fragments.** Only the first fragment, which carries the header, is decoded; `continuation()` gives the others as bytes. No capture of the corpus has one. Neither has it a denied reply nor an accepted reply with an error status: those, and the continuation fragments, are tested on synthetic bytes only.
- **Private flavors**, outside the IANA registry, leave the message `"Unknown"`.
- **Programs on a dynamic port**, `mountd`, `statd`, `lockd`, are named only on a declared port.
