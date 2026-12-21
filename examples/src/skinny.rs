//! Examples of the Skinny page. Every frame is a real frame of
//! `pcaps_exemple/protocols/skinny/` in the crate repository (see the
//! folder's `SOURCE.md`): frames 8 and 13 of
//! `ndpi_sccp_hw_conf_register.pcapng`, a hardware conference bridge that
//! registers with its call manager (nDPI test corpus), and frame 52 of
//! `wireshark_8805_packets.cap`, a Cisco phone (Wireshark issue 8805). The
//! payloads are the fixtures of the crate's unit tests.

#[cfg(test)]
mod tests {
    use packet_parser::errors::application::skinny::SkinnyError;
    use packet_parser::parse::application::protocols::skinny::{
        SKINNY_HEADER_LENGTH, SkinnyMessage,
    };
    use packet_parser::{
        DecodeAsProtocol, LinkType, PacketFlow, ParseConfig, TransportProtocol,
        classify_payload_with, parse, parse_with,
    };

    /// Frame 8: a RegisterAck from the call manager, Ethernet / IPv4 /
    /// TCP 2000 -> 46461, one message of 32 bytes, basic header.
    const REGISTER_ACK_HEX: &str = concat!(
        "b838618875c4005056eada92080045000048e26d4000400666700ab46e300ab4",
        "6e3a07d0b57d0a3dc93a60537f9a501875402277000018000000000000008100",
        "00001e000000556e7573656400003c00000012008028",
    );

    /// Frame 13: the bridge's answer, TCP 46461 -> 2000, two messages in a
    /// segment of 316 bytes, header version 0x12.
    const TWO_MESSAGES_HEX: &str = concat!(
        "005056eada92b838618875c408004560016438ca0000ff068f970ab46e3a0ab4",
        "6e30b57d07d060537fb60a3dc96650180ff4c132000004000000120000000f00",
        "000028010000120000001000000009000000040000001e000000000000000000",
        "0000020000001e00000000000000000000000c0000003c000000000000000000",
        "0000100000003c00000000000000000000000b0000003c000000000000000000",
        "00000f0000003c0000000000000000000000010100001e000000000000000000",
        "0000030100001e0000000000000000000000050100001e000000000000000000",
        "00000000000000000083ffffffff000000000070000000000101e20064020101",
        "0000000000200000000000000000001b00000000000001e20000000000000000",
        "00000000000000200000000000000000001a0000000000000384000000000000",
        "0000000000000000000c000000072ad69cec00000000000c7f8500887f850048",
        "000000000000000000000000000621000000",
    );

    /// Frame 52 of `wireshark_8805_packets.cap`: a KeepAlive from a phone,
    /// TCP 49171 -> 2000, twelve bytes, header version 0x13.
    const KEEP_ALIVE_HEX: &str = concat!(
        "000c299442fe001795a73e4108004568003412ff4000fe06319d0a6f20520afa",
        "0205c01307d0e171c7b3cd6bfc54501820000637000004000000130000000000",
        "0000",
    );

    fn label(flow: &PacketFlow<'_>) -> Option<&'static str> {
        flow.application.as_ref().map(|application| application.protocol.label())
    }

    fn payload<'a>(flow: &PacketFlow<'a>) -> &'a [u8] {
        flow.transport.as_ref().unwrap().payload.unwrap()
    }

    // ANCHOR: skinny_register_ack
    #[test]
    fn a_register_ack_and_its_header() {
        let raw = hex::decode(REGISTER_ACK_HEX).unwrap();
        let flow = parse(LinkType::ETHERNET, &raw).unwrap();
        assert_eq!(label(&flow), Some("Skinny"));

        let message = SkinnyMessage::try_from(payload(&flow)).unwrap();
        // The length counts the message identifier and the body: 4 + 20.
        assert_eq!(message.data_length, 24);
        assert_eq!(message.header_version, 0); // the basic header
        assert_eq!(message.message_id, 0x0081); // a number, not a name
        assert_eq!(message.body.len(), 20); // borrowed, not decoded
        assert!(!message.is_truncated());
        assert!(message.rest().is_empty());
        assert_eq!(SKINNY_HEADER_LENGTH + message.body.len(), payload(&flow).len());
    }
    // ANCHOR_END: skinny_register_ack

    // ANCHOR: skinny_two_messages
    #[test]
    fn two_messages_in_one_segment() {
        let raw = hex::decode(TWO_MESSAGES_HEX).unwrap();
        let flow = parse(LinkType::ETHERNET, &raw).unwrap();
        assert_eq!(label(&flow), Some("Skinny"));
        assert_eq!(payload(&flow).len(), 316);

        let messages: Vec<SkinnyMessage<'_>> = SkinnyMessage::messages(payload(&flow))
            .collect::<Result<_, _>>()
            .unwrap();
        let [first, second] = messages[..] else {
            panic!("expected two messages, got {messages:?}");
        };
        // A message without a body: twelve bytes of header.
        assert_eq!((first.message_id, first.data_length, first.body.len()), (0x000F, 4, 0));
        assert_eq!(first.rest().len(), 304);
        // The second one fills the rest of the segment.
        assert_eq!((second.message_id, second.data_length), (0x0010, 296));
        assert_eq!(second.header_version, 0x12);
        assert_eq!(second.body.len(), 292);
        assert!(second.rest().is_empty());

        // `try_from` reads the first message only; `rest()` gives the next.
        let alone = SkinnyMessage::try_from(payload(&flow)).unwrap();
        assert_eq!(SkinnyMessage::try_from(alone.rest()).unwrap(), second);
    }
    // ANCHOR_END: skinny_two_messages

    // ANCHOR: skinny_decode_as
    #[test]
    fn another_port_is_declared() {
        let raw = hex::decode(KEEP_ALIVE_HEX).unwrap();
        let flow = parse(LinkType::ETHERNET, &raw).unwrap();
        assert_eq!(label(&flow), Some("Skinny"));
        let keep_alive = payload(&flow);
        let message = SkinnyMessage::try_from(keep_alive).unwrap();
        assert_eq!((message.header_version, message.message_id), (0x13, 0x0000));

        // The same twelve bytes, to a call manager that listens on 2001.
        let label_on = |config: &ParseConfig| {
            classify_payload_with(TransportProtocol::Tcp, Some(49171), Some(2001), keep_alive, config)
                .map(|application| application.protocol.label())
        };
        assert_eq!(label_on(&ParseConfig::new()), Some("Unknown"));
        let config = ParseConfig::new().decode_as(2001, DecodeAsProtocol::Skinny);
        assert_eq!(label_on(&config), Some("Skinny"));

        // The frame itself, with its port declared: the same answer as 2000.
        let flow = parse_with(LinkType::ETHERNET, &raw, &config).unwrap();
        assert_eq!(label(&flow), Some("Skinny"));
    }
    // ANCHOR_END: skinny_decode_as

    // ANCHOR: skinny_refusals
    #[test]
    fn what_skinny_refuses() {
        let raw = hex::decode(REGISTER_ACK_HEX).unwrap();
        let flow = parse(LinkType::ETHERNET, &raw).unwrap();
        let register_ack = payload(&flow);
        let altered = |index: usize, value: u8| {
            let mut bytes = register_ack.to_vec();
            bytes[index] = value;
            SkinnyMessage::try_from(bytes.as_slice()).map(|message| message.message_id)
        };

        // A length below the four bytes of the message identifier.
        assert_eq!(altered(0, 3), Err(SkinnyError::InvalidDataLength(3)));
        // Header versions outside 0, 10, 11 and 15 to 22.
        assert_eq!(altered(4, 1), Err(SkinnyError::UnsupportedHeaderVersion(1)));
        assert_eq!(altered(4, 23), Err(SkinnyError::UnsupportedHeaderVersion(23)));
        // Eleven bytes are not a header.
        assert_eq!(
            SkinnyMessage::try_from(&register_ack[..11]).unwrap_err(),
            SkinnyError::TooShort { expected: 12, actual: 11 }
        );

        // The decoder reads any identifier; the probe of TCP 2000 wants one
        // below 0x0200, or one of the three SPCP messages.
        assert_eq!(altered(9, 0x02), Ok(0x0281));
        let mut bytes = register_ack.to_vec();
        bytes[9] = 0x02;
        let on_2000 = classify_payload_with(
            TransportProtocol::Tcp,
            Some(2000),
            Some(46461),
            &bytes,
            &ParseConfig::new(),
        );
        assert_eq!(on_2000.map(|application| application.protocol.label()), Some("Unknown"));
    }
    // ANCHOR_END: skinny_refusals

    /// The rows of the table "What is not Skinny" of the page.
    #[test]
    fn what_is_not_skinny() {
        let register_ack = {
            let raw = hex::decode(REGISTER_ACK_HEX).unwrap();
            let flow = parse(LinkType::ETHERNET, &raw).unwrap();
            payload(&flow).to_vec()
        };
        let keep_alive = {
            let raw = hex::decode(KEEP_ALIVE_HEX).unwrap();
            let flow = parse(LinkType::ETHERNET, &raw).unwrap();
            payload(&flow).to_vec()
        };
        let declared = ParseConfig::new().decode_as(2001, DecodeAsProtocol::Skinny);
        let label = |protocol, port: u16, bytes: &[u8]| {
            classify_payload_with(protocol, Some(port), Some(46461), bytes, &declared)
                .map(|application| application.protocol.label())
        };
        let tcp = TransportProtocol::Tcp;
        let with = |index: usize, value: u8| {
            let mut bytes = register_ack.clone();
            bytes[index] = value;
            bytes
        };
        let joined = |tail: &[u8]| [keep_alive.as_slice(), tail].concat();

        assert_eq!(label(tcp, 2000, &register_ack), Some("Skinny"));
        assert_eq!(label(tcp, 2001, &register_ack), Some("Skinny"));
        assert_eq!(label(tcp, 2002, &register_ack), Some("Unknown"));
        assert_eq!(label(TransportProtocol::Udp, 2000, &register_ack), Some("Unknown"));
        assert_eq!(label(tcp, 2000, &register_ack[..20]), Some("Skinny"));
        assert_eq!(label(tcp, 2000, &register_ack[..11]), Some("Unknown"));
        assert_eq!(label(tcp, 2000, &joined(&register_ack[..5])), Some("Skinny"));
        assert_eq!(label(tcp, 2000, &joined(&[0xde, 0xad, 0xbe, 0xef])), Some("Unknown"));
        assert_eq!(label(tcp, 2000, &with(0, 3)), Some("Unknown"));
        assert_eq!(label(tcp, 2000, &with(4, 1)), Some("Unknown"));
        assert_eq!(label(tcp, 2000, &with(9, 2)), Some("Unknown"));
        assert_eq!(label(tcp, 2000, &with(2, 1)), Some("Unknown"));
    }
}
