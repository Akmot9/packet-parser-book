//! Examples of the NBDS page. Every frame is a real frame of
//! `pcaps_exemple/protocols/netbios/smb-browser-elections.pcapng` in the
//! crate repository (see the folder's `SOURCE.md`): two Windows hosts of
//! 2005 that keep electing a master browser, from the Wireshark wiki. The
//! frames are copied byte for byte from the capture.

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use packet_parser::errors::application::netbios::{NbdsError, NbnsError};
    use packet_parser::parse::application::protocols::netbios::{
        NbdsBody, NbdsMessageType, NbdsPacket, NbnsPacket,
    };
    use packet_parser::{
        DecodeAsProtocol, LinkType, PacketFlow, ParseConfig, TransportProtocol, classify_payload,
        classify_payload_with, parse,
    };

    /// Frame 4: OBSIDIAN asks for an election of the master browser of the
    /// group SYNERITY, Ethernet / IPv4 / UDP 138 -> 138, broadcast.
    const ELECTION_HEX: &str = concat!(
        "ffffffffffff000ea68419c10800450000cf50c6000080117106c0a87b01c0a8",
        "7bff008a008a00bb9b3a110280d0c0a87b01008a00a500002045504543464445",
        "4a4545454a4542454f4341434143414341434143414341414100204644464a45",
        "4f45464643454a4645464a4341434143414341434143414341424e00ff534d42",
        "250000000000000000000000000000000000000000000000000000001100000b",
        "000000000000000000e80300000000000000000b00560003000100010002001c",
        "005c4d41494c534c4f545c42524f5753450002004f4253494449414e00",
    );

    /// Frame 3: TUMBLEWEED announces the domain SYNERITY to the group of
    /// the master browsers, UDP 138 -> 138, broadcast.
    const DOMAIN_ANNOUNCEMENT_HEX: &str = concat!(
        "ffffffffffff000c6e7473f00800450000ef025100008011bf5ac0a87b02c0a8",
        "7bff008a008a00db6d4d11028216c0a87b02008a00c500002046454646454e45",
        "43454d4546464845464546454543414341434143414341414100204142414346",
        "504650454e4644454346434550464846444546465046504143414200ff534d42",
        "250000000000000000000000000000000000000000000000000000001100002b",
        "000000000000000000e80300000000000000002b00560003000100010002003c",
        "005c4d41494c534c4f545c42524f575345000c00a0bb0d0053594e4552495459",
        "0000000000000100030a00100080d4febb0154554d424c455745454400",
    );

    /// Frame 25: OBSIDIAN looks up the name SYNERITY<1d>, an NBNS name
    /// query, UDP 137 -> 137, broadcast.
    const NAME_QUERY_HEX: &str = concat!(
        "ffffffffffff000ea68419c108004500004e50d200008011717bc0a87b01c0a8",
        "7bff00890089003a8bbf80dc01100001000000000000204644464a454f454646",
        "43454a4645464a4341434143414341434143414341424e0000200001",
    );

    fn label(flow: &PacketFlow<'_>) -> Option<&'static str> {
        flow.application.as_ref().map(|application| application.protocol.label())
    }

    fn payload<'a>(flow: &PacketFlow<'a>) -> &'a [u8] {
        flow.transport.as_ref().unwrap().payload.unwrap()
    }

    // ANCHOR: nbds_datagram
    #[test]
    fn a_group_datagram_of_the_browser_service() {
        let raw = hex::decode(ELECTION_HEX).unwrap();
        let flow = parse(LinkType::ETHERNET, &raw).unwrap();
        assert_eq!(label(&flow), Some("NBDS"));

        let packet = NbdsPacket::try_from(payload(&flow)).unwrap();
        assert_eq!(packet.message_type, NbdsMessageType::DirectGroup);
        assert_eq!(packet.message_type.code(), 0x11);
        // Flags 0x02: a B node, first and only fragment.
        assert_eq!(packet.flags.node_type, 0);
        assert!(packet.flags.first && !packet.flags.more);
        assert_eq!(packet.datagram_id, 0x80d0);
        assert_eq!(packet.source_ip, Ipv4Addr::new(192, 168, 123, 1));
        assert_eq!(packet.source_port, 138);

        let NbdsBody::Datagram(datagram) = packet.body else {
            panic!("expected a datagram, got {:?}", packet.body);
        };
        // 165 bytes follow the 14-byte header: two names of 34 bytes, then
        // 97 bytes of user data.
        assert_eq!((datagram.length, datagram.packet_offset), (165, 0));
        assert_eq!(datagram.source_name.as_str(), Some("OBSIDIAN"));
        assert_eq!(datagram.source_name.suffix, 0x00);
        assert_eq!(datagram.destination_name.as_str(), Some("SYNERITY"));
        assert_eq!(datagram.destination_name.suffix, 0x1d);
        assert!(datagram.source_scope.is_empty() && datagram.destination_scope.is_empty());
        // SMB on the mailslot \MAILSLOT\BROWSE, returned as bytes.
        assert_eq!(datagram.user_data.len(), 97);
        assert!(datagram.user_data.starts_with(b"\xffSMB"));
    }
    // ANCHOR_END: nbds_datagram

    // ANCHOR: nbds_names
    #[test]
    fn a_name_that_is_not_text() {
        let raw = hex::decode(DOMAIN_ANNOUNCEMENT_HEX).unwrap();
        let flow = parse(LinkType::ETHERNET, &raw).unwrap();
        assert_eq!(label(&flow), Some("NBDS"));

        let packet = NbdsPacket::try_from(payload(&flow)).unwrap();
        let NbdsBody::Datagram(datagram) = packet.body else {
            panic!("expected a datagram, got {:?}", packet.body);
        };
        assert_eq!(datagram.source_name.as_str(), Some("TUMBLEWEED"));
        // The group of the master browsers: unprintable bytes, kept raw.
        assert_eq!(&datagram.destination_name.name, b"\x01\x02__MSBROWSE__\x02");
        assert_eq!(datagram.destination_name.suffix, 0x01);
        assert_eq!(datagram.destination_name.as_str(), None);
    }
    // ANCHOR_END: nbds_names

    // ANCHOR: nbds_three_services
    #[test]
    fn the_name_service_beside_it() {
        // The same host, on UDP 137: a name query, NBNS.
        let raw = hex::decode(NAME_QUERY_HEX).unwrap();
        let flow = parse(LinkType::ETHERNET, &raw).unwrap();
        assert_eq!(label(&flow), Some("NBNS"));
        let query = NbnsPacket::try_from(payload(&flow)).unwrap();
        assert_eq!(query.questions[0].name.as_str(), Some("SYNERITY"));
        assert_eq!(query.questions[0].name.suffix, 0x1d);

        // Its first byte, 0x80, is no NBDS message type.
        assert_eq!(
            NbdsPacket::try_from(payload(&flow)).unwrap_err(),
            NbdsError::UnknownMessageType(0x80)
        );
    }
    // ANCHOR_END: nbds_three_services

    // ANCHOR: nbds_refusals
    #[test]
    fn what_nbds_refuses() {
        let raw = hex::decode(ELECTION_HEX).unwrap();
        let flow = parse(LinkType::ETHERNET, &raw).unwrap();
        let datagram = payload(&flow);
        let with = |index: usize, value: u8| {
            let mut bytes = datagram.to_vec();
            bytes[index] = value;
            NbdsPacket::try_from(bytes.as_slice()).map(|_| ())
        };

        // Seven message types, 0x10 to 0x16.
        assert_eq!(with(0, 0x17), Err(NbdsError::UnknownMessageType(0x17)));
        // The high nibble of the flags is reserved.
        assert_eq!(with(1, 0x12), Err(NbdsError::NonZeroReservedFlags(0x12)));
        // The length must be what the UDP datagram carries.
        assert_eq!(
            NbdsPacket::try_from(&datagram[..datagram.len() - 1]).unwrap_err(),
            NbdsError::LengthMismatch { announced: 165, actual: 164 }
        );
        // A FIRST packet opens the user data: its offset is zero.
        let mut bytes = datagram.to_vec();
        bytes[13] = 0x01;
        assert_eq!(
            NbdsPacket::try_from(bytes.as_slice()).unwrap_err(),
            NbdsError::NonZeroFirstOffset(1)
        );
        // A name is one label of 32 bytes from `A` to `P`, never a pointer.
        assert_eq!(
            with(15, b'Q'),
            Err(NbdsError::InvalidName(NbnsError::InvalidNameEncoding { offset: 15 }))
        );
        assert_eq!(
            with(48, 0xc0),
            Err(NbdsError::InvalidName(NbnsError::InvalidNameLength { offset: 48, length: 0xc0 }))
        );
        assert_eq!(
            NbdsPacket::try_from(&datagram[..12]).unwrap_err(),
            NbdsError::InvalidLength { expected: 14, actual: 12 }
        );
    }
    // ANCHOR_END: nbds_refusals

    /// The rows of the "What is not NBDS" table of the page.
    #[test]
    fn what_is_not_nbds() {
        let raw = hex::decode(ELECTION_HEX).unwrap();
        let flow = parse(LinkType::ETHERNET, &raw).unwrap();
        let datagram = payload(&flow);
        let udp = TransportProtocol::Udp;
        let tcp = TransportProtocol::Tcp;
        let label = |transport, port, payload: &[u8]| {
            classify_payload(transport, Some(50000), Some(port), payload)
                .map(|application| application.protocol.label())
        };
        assert_eq!(label(udp, 138, datagram), Some("NBDS"));
        assert_eq!(label(udp, 50001, datagram), Some("Unknown"));
        assert_eq!(label(tcp, 138, datagram), Some("Unknown"));

        let config = ParseConfig::new().decode_as(50001, DecodeAsProtocol::Nbds);
        let declared = |transport, payload: &[u8]| {
            classify_payload_with(transport, Some(50000), Some(50001), payload, &config)
                .map(|application| application.protocol.label())
        };
        assert_eq!(declared(udp, datagram), Some("NBDS"));
        assert_eq!(declared(tcp, datagram), Some("Unknown"));

        // The datagram cut by one byte, on UDP 138.
        assert_eq!(label(udp, 138, &datagram[..datagram.len() - 1]), Some("Unknown"));
    }
}
