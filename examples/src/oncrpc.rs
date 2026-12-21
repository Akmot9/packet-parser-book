//! Examples of the ONC RPC page. Every frame is a real frame of
//! `pcaps_exemple/protocols/oncrpc/` in the crate repository (see the
//! folder's `SOURCE.md`): frames 1 to 3 of `ndpi_nfsv2.pcap`, an NFS
//! version 2 client and server on UDP (nDPI test corpus), and frame 1 of
//! `wireshark_getsetacl.cap`, NFS version 3 on TCP 2049 (Wireshark wiki).
//! The payloads of frames 1 and 2 of each capture are the fixtures of the
//! crate's unit tests.

#[cfg(test)]
mod tests {
    use packet_parser::errors::application::oncrpc::OncRpcError;
    use packet_parser::parse::application::protocols::oncrpc::{
        OncRpcAcceptStatus, OncRpcBody, OncRpcMessage, OncRpcRecord, OncRpcReply,
    };
    use packet_parser::{
        DecodeAsProtocol, LinkType, PacketFlow, ParseConfig, TransportProtocol,
        classify_payload_with, parse, parse_with,
    };

    /// `ndpi_nfsv2.pcap`, frame 1: a call to the portmapper, Ethernet /
    /// IPv4 / UDP 3289 -> 111, rpcbind version 3, GETADDR, 64 bytes.
    const GETADDR_CALL_HEX: &str = concat!(
        "00c095f84dd300c095e019be08004500005c64c200004011d3348b1916028b19",
        "16660cd9006f00486de23841169f0000000000000002000186a0000000030000",
        "000300000000000000000000000000000000000186a500000001000000037564",
        "70000000000000000000",
    );

    /// Frame 2: its reply, UDP 111 -> 3289, 48 bytes.
    const GETADDR_REPLY_HEX: &str = concat!(
        "00c095e019be00c095f84dd308004500004c8e3400004011a9d28b1916668b19",
        "1602006f0cd9003899f03841169f000000010000000000000000000000000000",
        "0000000000123133392e32352e32322e3130322e342e32340000",
    );

    /// Frame 3: a call to `mountd`, UDP 671 -> 1048, the port the reply
    /// announced, 116 bytes.
    const MNT_CALL_HEX: &str = concat!(
        "00c095f84dd300c095e019be08004500009064c300004011d2ff8b1916028b19",
        "1666029f0418007c1a153841169f0000000000000002000186a5000000010000",
        "00010000000100000034384775d000000009776572726d736368650000000000",
        "0000000000010000000500000001000000000000000200000003000000110000",
        "000000000000000000142f686f6d652f6769726c6963682f6578706f7274",
    );

    /// `wireshark_getsetacl.cap`, frame 1: an NFSv3 ACCESS call, Ethernet /
    /// IPv4 / TCP 697 -> 2049, its record mark included, 144 bytes.
    const ACCESS_CALL_HEX: &str = concat!(
        "001e37f42d9300262d8cceb50800450000c47b0140004006a8b10a0101650a01",
        "011b02b90801e39fa992c5efd55d80180050173800000101080a0cc2fd3d1096",
        "3d188000008c2a8d57520000000000000002000186a300000003000000040000",
        "00010000004802b007a70000000f7361686c626572672d6c6170746f70000000",
        "03e8000003e8000000090000000400000014000000180000002e000000690000",
        "00770000007a0000007b000003e8000000000000000000000014010006003643",
        "452cf67348ea92152c6c306413990000001f",
    );

    fn label(flow: &PacketFlow<'_>) -> Option<&'static str> {
        flow.application.as_ref().map(|application| application.protocol.label())
    }

    fn payload<'a>(flow: &PacketFlow<'a>) -> &'a [u8] {
        flow.transport.as_ref().unwrap().payload.unwrap()
    }

    fn payload_of(hex_frame: &str) -> Vec<u8> {
        let raw = hex::decode(hex_frame).unwrap();
        let flow = parse(LinkType::ETHERNET, &raw).unwrap();
        payload(&flow).to_vec()
    }

    // ANCHOR: oncrpc_call
    #[test]
    fn a_call_to_the_portmapper() {
        let raw = hex::decode(GETADDR_CALL_HEX).unwrap();
        let flow = parse(LinkType::ETHERNET, &raw).unwrap();
        assert_eq!(label(&flow), Some("ONC RPC"));

        // On UDP, the datagram is the message.
        let message = OncRpcMessage::try_from(payload(&flow)).unwrap();
        assert_eq!(message.xid, 0x3841_169F);
        let OncRpcBody::Call(call) = message.body else {
            panic!("expected a call, got {:?}", message.body);
        };
        assert_eq!([call.program, call.version, call.procedure], [100_000, 3, 3]);
        assert_eq!(call.program_name(), Some("portmapper"));
        // AUTH_NONE (0), empty, for the credentials and the verifier.
        assert_eq!((call.credentials.flavor, call.credentials.body.len()), (0, 0));
        assert_eq!((call.verifier.flavor, call.verifier.body.len()), (0, 0));
        // The arguments are borrowed, not decoded: in the XDR of GETADDR,
        // the program looked for (100005, mountd), its version, "udp"...
        assert_eq!(call.arguments.len(), 24);
        assert_eq!(call.arguments[..4], 100_005u32.to_be_bytes());
        assert_eq!(&call.arguments[12..15], b"udp");
    }
    // ANCHOR_END: oncrpc_call

    // ANCHOR: oncrpc_reply
    #[test]
    fn a_reply_names_neither_program_nor_procedure() {
        let raw = hex::decode(GETADDR_REPLY_HEX).unwrap();
        let flow = parse(LinkType::ETHERNET, &raw).unwrap();
        assert_eq!(label(&flow), Some("ONC RPC"));

        let message = OncRpcMessage::try_from(payload(&flow)).unwrap();
        // The transaction identifier of the call: the only link between them.
        assert_eq!(message.xid, 0x3841_169F);
        let OncRpcBody::Reply(OncRpcReply::Accepted(reply)) = message.body else {
            panic!("expected an accepted reply, got {:?}", message.body);
        };
        assert_eq!(reply.verifier.flavor, 0);
        assert_eq!(reply.status, OncRpcAcceptStatus::Success);
        assert_eq!(reply.status.code(), 0);
        // The results, in the XDR of GETADDR: the universal address of
        // mountd, a string of 18 bytes. Its last two numbers, 4.24, are the
        // port: 4 * 256 + 24 = 1048.
        assert_eq!(reply.results[..4], 18u32.to_be_bytes());
        assert_eq!(&reply.results[4..22], b"139.25.22.102.4.24");
    }
    // ANCHOR_END: oncrpc_reply

    // ANCHOR: oncrpc_tcp_record
    #[test]
    fn a_record_over_tcp() {
        let raw = hex::decode(ACCESS_CALL_HEX).unwrap();
        let flow = parse(LinkType::ETHERNET, &raw).unwrap();
        assert_eq!(label(&flow), Some("ONC RPC"));

        // On TCP, a four-byte record mark comes first: 0x8000008C, the last
        // fragment, of 140 bytes.
        let records: Vec<OncRpcRecord<'_>> = OncRpcRecord::records(payload(&flow))
            .collect::<Result<_, _>>()
            .unwrap();
        let [record] = records[..] else {
            panic!("expected one record, got {records:?}");
        };
        assert!(record.is_last_fragment);
        assert_eq!(record.length, 140);
        assert!(!record.is_truncated());
        assert!(record.continuation().is_empty() && record.rest().is_empty());

        let OncRpcBody::Call(call) = record.message.body else {
            panic!("expected a call, got {:?}", record.message.body);
        };
        assert_eq!(call.program_name(), Some("nfs"));
        assert_eq!([call.version, call.procedure], [3, 4]);
        // AUTH_SYS (1): a Unix user and its groups, 72 bytes, with the name
        // of the machine.
        assert_eq!((call.credentials.flavor, call.credentials.body.len()), (1, 72));
        assert_eq!(&call.credentials.body[8..23], b"sahlberg-laptop");

        // Without its mark, the fragment is a message, as on UDP.
        assert_eq!(OncRpcMessage::try_from(&payload(&flow)[4..]), Ok(record.message));
    }
    // ANCHOR_END: oncrpc_tcp_record

    // ANCHOR: oncrpc_decode_as
    #[test]
    fn mountd_needs_a_declared_port() {
        let raw = hex::decode(MNT_CALL_HEX).unwrap();
        // UDP 1048 has no rule: the call is read, not named.
        let flow = parse(LinkType::ETHERNET, &raw).unwrap();
        assert_eq!(label(&flow), Some("Unknown"));

        // The port the portmapper announced, declared.
        let config = ParseConfig::new().decode_as(1048, DecodeAsProtocol::OncRpc);
        let flow = parse_with(LinkType::ETHERNET, &raw, &config).unwrap();
        assert_eq!(label(&flow), Some("ONC RPC"));

        let message = OncRpcMessage::try_from(payload(&flow)).unwrap();
        let OncRpcBody::Call(call) = message.body else {
            panic!("expected a call, got {:?}", message.body);
        };
        assert_eq!(call.program_name(), Some("mountd"));
        assert_eq!([call.version, call.procedure], [1, 1]);
        assert_eq!((call.credentials.flavor, call.credentials.body.len()), (1, 52));
    }
    // ANCHOR_END: oncrpc_decode_as

    // ANCHOR: oncrpc_refusals
    #[test]
    fn what_oncrpc_refuses() {
        let call = payload_of(GETADDR_CALL_HEX);
        let altered = |index: usize, value: u8| {
            let mut bytes = call.clone();
            bytes[index] = value;
            OncRpcMessage::try_from(bytes.as_slice()).map(|message| message.xid)
        };

        // A type that is neither a call (0) nor a reply (1).
        assert_eq!(altered(7, 2), Err(OncRpcError::UnknownMessageType(2)));
        // A call of another version of the protocol than 2.
        assert_eq!(altered(11, 3), Err(OncRpcError::UnsupportedVersion(3)));
        // A flavor that the IANA registry does not assign.
        assert_eq!(
            altered(27, 8),
            Err(OncRpcError::UnknownAuthFlavor { field: "credentials", flavor: 8 })
        );
        // A datagram cut in the header of its call, in the verifier.
        assert_eq!(
            OncRpcMessage::try_from(&call[..39]).unwrap_err(),
            OncRpcError::TooShort { field: "verifier", expected: 4, actual: 3 }
        );

        // On TCP, a mark that announces less than the shortest call, 40
        // bytes, is wrong, whether the segment carries the fragment or not.
        let record = payload_of(ACCESS_CALL_HEX);
        let mut short = record[..4 + 24].to_vec();
        short[..4].copy_from_slice(&[0x80, 0, 0, 24]);
        assert_eq!(
            OncRpcRecord::try_from(short.as_slice()).unwrap_err(),
            OncRpcError::FragmentTooShort { length: 24 }
        );
        // A UDP message has no mark, and a TCP record is not a datagram.
        assert!(OncRpcRecord::try_from(call.as_slice()).is_err());
        assert!(OncRpcMessage::try_from(record.as_slice()).is_err());
    }
    // ANCHOR_END: oncrpc_refusals

    /// The rows of the table "What is not ONC RPC" of the page.
    #[test]
    fn what_is_not_oncrpc() {
        use TransportProtocol::{Tcp, Udp};
        let call = payload_of(GETADDR_CALL_HEX);
        let mnt = payload_of(MNT_CALL_HEX);
        let record = payload_of(ACCESS_CALL_HEX);
        let declared = ParseConfig::new()
            .decode_as(1048, DecodeAsProtocol::OncRpc)
            .decode_as(2050, DecodeAsProtocol::OncRpc);
        let label = |protocol, port: u16, bytes: &[u8]| {
            classify_payload_with(protocol, Some(40000), Some(port), bytes, &declared)
                .map(|application| application.protocol.label())
        };
        let with = |bytes: &[u8], index: usize, value: u8| {
            let mut bytes = bytes.to_vec();
            bytes[index] = value;
            bytes
        };
        // The first 64 bytes of frame 33 of wireshark_getsetacl.cap, a
        // continuation segment: the crate's unit-test fixture.
        let continuation = hex::decode(concat!(
            "55c05b0029e8641a0000000100000000005bc010000000164261726368657374",
            "657220546f776572732e646a76750000000000007f1c51b50000000100000001",
        ))
        .unwrap();

        assert_eq!(label(Udp, 111, &call), Some("ONC RPC"));
        assert_eq!(label(Udp, 2049, &call), Some("ONC RPC"));
        assert_eq!(label(Udp, 1049, &call), Some("Unknown"));
        assert_eq!(label(Udp, 1048, &mnt), Some("ONC RPC"));
        assert_eq!(label(Udp, 1049, &mnt), Some("Unknown"));
        assert_eq!(label(Tcp, 111, &call), Some("Unknown"));
        assert_eq!(label(Tcp, 2049, &record), Some("ONC RPC"));
        assert_eq!(label(Tcp, 2050, &record), Some("ONC RPC"));
        assert_eq!(label(Tcp, 2051, &record), Some("Unknown"));
        assert_eq!(label(Udp, 2049, &record), Some("Unknown"));
        assert_eq!(label(Tcp, 2049, &record[..120]), Some("ONC RPC"));
        assert_eq!(label(Tcp, 2049, &record[..20]), Some("Unknown"));
        assert_eq!(label(Tcp, 2049, &[record.as_slice(), &record[..10]].concat()), Some("ONC RPC"));
        assert_eq!(label(Tcp, 2049, &with(&record, 3, 24)), Some("Unknown"));
        assert_eq!(label(Udp, 111, &with(&call, 27, 8)), Some("Unknown"));
        assert_eq!(label(Tcp, 2049, &continuation), Some("Unknown"));
    }
}
