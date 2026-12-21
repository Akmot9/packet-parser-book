//! Examples of the Syslog page. Every frame is a real frame of the crate
//! repository: `pcaps_exemple/protocols/syslog/ndpi_syslog.pcap` and
//! `ndpi_rsh-syslog-false-positive.pcap`, from the nDPI test corpus (see the
//! folder's `SOURCE.md`), and `pcaps_exemple/The-Ultimate-PCAP.pcapng`. The
//! frames are copied byte for byte from the captures.

#[cfg(test)]
mod tests {
    use packet_parser::errors::application::syslog::SyslogError;
    use packet_parser::parse::application::protocols::syslog::{SyslogFrame, SyslogMessage};
    use packet_parser::{
        DecodeAsProtocol, LinkType, PacketFlow, ParseConfig, TransportProtocol, classify_payload,
        parse, parse_with,
    };

    /// Frame 35 of `syslog/ndpi_syslog.pcap`: a Cisco router logs a change
    /// of configuration, BSD format, Ethernet / IPv4 / UDP 62679 -> 514.
    const BSD_DATAGRAM_HEX: &str = concat!(
        "aabbcc5e7529aabbcc3b84ad08004500006d00040000ff113f0ac0a8488cc0a8",
        "b294f4d7020200599fff3c31333e33343a202a5365702032322031333a33363a",
        "31362e3039313a20255359532d352d434f4e4649475f493a20436f6e66696775",
        "7265642066726f6d20636f6e736f6c6520627920636f6e736f6c65",
    );

    /// Frame 81 of the same capture: an RFC 5424 message, ended by LF, on
    /// TCP 49948 -> 52173, behind a VLAN tag.
    const RFC5424_TCP_HEX: &str = concat!(
        "000000000000000700000006810005e20800450000bc82f640003f063bf90aba",
        "75c2a92e52a2c31ccbcd2ee958d5faf45b9a801810187c3d00000101080a054a",
        "1c50a0ac36153c32323e3120323032312d30342d31385431343a35313a34382b",
        "30343a3030206950686f6e65372c3220636f6d2e6474732e6672656566697265",
        "7468202d202d202d205b312e36302e312d342e302e355d203c36304246373134",
        "332d3134343e203c2b5b42656554616c6b2068616e646c654469644265636f6d",
        "654163746976655d3a3332313e0a",
    );

    /// Frame 4 of `syslog/ndpi_rsh-syslog-false-positive.pcap`: an OpenLDAP
    /// server sends three messages ended by LF in one segment, raw IPv4 /
    /// TCP 9039 -> 514.
    const THREE_LINES_HEX: &str = concat!(
        "450001eabe2140003c06ac65ac1f4e81ac1d2bc9234f02027546d6d8379d4d42",
        "801800739ab100000101080a28ccbf849042e1183c3136373e323031362d3035",
        "2d32345430393a35303a35322e3935373931302b30323a3030206c6461703031",
        "20736c6170645b33343533345d3a20636f6e6e3d31313539303233206f703d34",
        "35205352434820617474723d6f626a656374436c61737320636e207573657250",
        "617373776f7264206769644e756d626572206d6f6469667954696d657374616d",
        "70206d6f6469667954696d657374616d700a3c3136373e323031362d30352d32",
        "345430393a35303a35322e3935373931362b30323a3030206c64617030312073",
        "6c6170645b33343533345d3a20636f6e6e3d31313539303233206f703d343520",
        "454e54525920646e3d22636e3d696e747369722d61646d696e732c6f753d6772",
        "6f757065732c64633d696e2c64633d70686d2c64633d656475636174696f6e2c",
        "64633d676f75762c64633d6672220a3c3136373e323031362d30352d32345430",
        "393a35303a35322e3935373932302b30323a3030206c646170303120736c6170",
        "645b33343533345d3a20636f6e6e3d31313539303233206f703d343520534541",
        "52434820524553554c54207461673d313031206572723d30206e656e74726965",
        "733d3120746578743d0a",
    );

    /// Frame 8 of the same capture: the same connection, a segment that
    /// opens in the middle of a message, then carries three whole ones.
    const CONTINUATION_HEX: &str = concat!(
        "45000291be2540003c06abbaac1f4e81ac1d2bc9234f02027546e493379d4d42",
        "80180073ff0f00000101080a28ccbfaa9042e13e524553554c54207461673d31",
        "3031206572723d30206e656e74726965733d3120746578743d0a3c3136373e32",
        "3031362d30352d32345430393a35303a35332e3030363738342b30323a303020",
        "6c646170303120736c6170645b33343533345d3a20636f6e6e3d313135393032",
        "33206f703d3530205352434820626173653d227569643d746f6f6c626f782c6f",
        "753d61632d6169782d6d61727365696c6c652c6f753d696e7465726e652c6f75",
        "3d70656f706c652c64633d696e2c64633d70686d2c64633d656475636174696f",
        "6e2c64633d676f75762c64633d6672222073636f70653d302064657265663d30",
        "2066696c7465723d222826287569643d746f6f6c626f7829286f626a65637443",
        "6c6173733d706f7369784163636f756e74292861637469663d6f75692929220a",
        "3c3136373e323031362d30352d32345430393a35303a35332e3030363830362b",
        "30323a3030206c646170303120736c6170645b33343533345d3a20636f6e6e3d",
        "31313539303233206f703d353020454e54525920646e3d227569643d746f6f6c",
        "626f782c6f753d61632d6169782d6d61727365696c6c652c6f753d696e746572",
        "6e652c6f753d70656f706c652c64633d696e2c64633d70686d2c64633d656475",
        "636174696f6e2c64633d676f75762c64633d6672220a3c3136373e323031362d",
        "30352d32345430393a35303a35332e3030363831332b30323a3030206c646170",
        "303120736c6170645b33343533345d3a20636f6e6e3d31313539303233206f70",
        "3d35302053454152434820524553554c54207461673d313031206572723d3020",
        "6e656e74726965733d3120746578743d0a",
    );

    /// Frame 32952 of `The-Ultimate-PCAP.pcapng`: a FortiGate firewall sends
    /// one frame under octet counting, Ethernet / IPv4 / TCP 3292 -> 514.
    const COUNTED_HEX: &str = concat!(
        "002170b20e6c704ca5994ab3080045000290af970000400638dbc2f70501c2f7",
        "05060cdc02023bdce729c68248d48018000fb14000000101080a0ae883514acb",
        "a929363030203c3138393e646174653d323032312d30352d32302074696d653d",
        "31353a33303a3533206465766e616d653d22666732222064657669643d224657",
        "46363145544b313830303030363622206c6f6769643d22303030313030303031",
        "342220747970653d22747261666669632220737562747970653d226c6f63616c",
        "22206c6576656c3d226e6f74696365222076643d22726f6f7422206576656e74",
        "74696d653d3136323135313734353337303131393433383620747a3d222b3032",
        "3030222073726369703d38342e3134362e3132382e31363720737263706f7274",
        "3d353232333520737263696e74663d2277616e312220737263696e7466726f6c",
        "653d2277616e222064737469703d3139342e3234372e352e3120647374706f72",
        "743d3834343320647374696e74663d22756e6b6e6f776e302220647374696e74",
        "66726f6c653d22756e646566696e6564222073657373696f6e69643d31303131",
        "393733342070726f746f3d3620616374696f6e3d22636c6f73652220706f6c69",
        "637969643d3220706f6c696379747970653d226c6f63616c2d696e2d706f6c69",
        "63792220736572766963653d2248545450532d383434332220647374636f756e",
        "7472793d224765726d616e792220737263636f756e7472793d224765726d616e",
        "7922207472616e646973703d226e6f6f7022206170703d22576562204d616e61",
        "67656d656e742848545450532922206475726174696f6e3d362073656e746279",
        "74653d353530312072637664627974653d343230372073656e74706b743d3133",
        "2072637664706b743d3131206170706361743d22756e7363616e6e656422",
    );

    fn label(flow: &PacketFlow<'_>) -> Option<&'static str> {
        flow.application.as_ref().map(|application| application.protocol.label())
    }

    fn payload<'a>(flow: &PacketFlow<'a>) -> &'a [u8] {
        flow.transport.as_ref().unwrap().payload.unwrap()
    }

    // ANCHOR: syslog_datagram
    #[test]
    fn a_bsd_datagram_on_udp_514() {
        let raw = hex::decode(BSD_DATAGRAM_HEX).unwrap();
        let flow = parse(LinkType::ETHERNET, &raw).unwrap();
        assert_eq!(label(&flow), Some("Syslog"));

        let message = SyslogMessage::try_from(payload(&flow)).unwrap();
        // <13>: facility 1, severity 5.
        assert_eq!(message.priority, 13);
        assert_eq!((message.facility(), message.severity()), (1, 5));
        // No `1 ` after the priority: the BSD format, without a header.
        assert_eq!(message.version, None);
        assert_eq!(message.header(), None);
        assert_eq!(
            message.content,
            b"34: *Sep 22 13:36:16.091: %SYS-5-CONFIG_I: Configured from console by console"
        );
    }
    // ANCHOR_END: syslog_datagram

    // ANCHOR: syslog_rfc5424
    #[test]
    fn an_rfc5424_message_on_a_declared_port() {
        let raw = hex::decode(RFC5424_TCP_HEX).unwrap();
        // TCP 52173 is no syslog port: the payload stays unnamed.
        let flow = parse(LinkType::ETHERNET, &raw).unwrap();
        assert_eq!(label(&flow), Some("Unknown"));

        let config = ParseConfig::new().decode_as(52173, DecodeAsProtocol::Syslog);
        let flow = parse_with(LinkType::ETHERNET, &raw, &config).unwrap();
        assert_eq!(label(&flow), Some("Syslog"));

        // Over TCP, a segment is read as RFC 6587 frames: here one message
        // ended by LF.
        let frame = SyslogFrame::try_from(payload(&flow)).unwrap();
        assert_eq!(frame.octet_count, None);
        assert!(!frame.is_truncated() && frame.rest().is_empty());

        let message = frame.message;
        assert_eq!((message.facility(), message.severity()), (2, 6));
        assert_eq!(message.version, Some(1));
        let header = message.header().unwrap();
        assert_eq!(header.timestamp, Some("2021-04-18T14:51:48+04:00"));
        assert_eq!(header.hostname, Some("iPhone7,2"));
        assert_eq!(header.app_name, Some("com.dts.freefireth"));
        // `-` is the nil value.
        assert_eq!((header.procid, header.msgid), (None, None));
        // The structured data, `-`, then the text; the LF is not in it.
        assert!(header.rest.starts_with(b"- [1.60.1-4.0.5]"));
        assert!(header.rest.ends_with(b"handleDidBecomeActive]:321>"));
    }
    // ANCHOR_END: syslog_rfc5424

    // ANCHOR: syslog_tcp_frames
    #[test]
    fn the_two_framings_of_rfc6587() {
        // Three messages ended by LF in one segment.
        let raw = hex::decode(THREE_LINES_HEX).unwrap();
        let flow = parse(LinkType::RAW, &raw).unwrap();
        assert_eq!(label(&flow), Some("Syslog"));
        let frames: Vec<SyslogFrame<'_>> =
            SyslogFrame::frames(payload(&flow)).collect::<Result<_, _>>().unwrap();
        assert_eq!(frames.len(), 3);
        for frame in &frames {
            assert_eq!(frame.octet_count, None);
            // <167>: facility 20, severity 7 (debug).
            assert_eq!((frame.message.facility(), frame.message.severity()), (20, 7));
            // A timestamp after the priority, but no `1 `: BSD format.
            assert_eq!(frame.message.version, None);
        }
        assert!(frames[2].message.content.ends_with(b"nentries=1 text="));

        // One frame under octet counting: `600 `, then 600 bytes.
        let raw = hex::decode(COUNTED_HEX).unwrap();
        let flow = parse(LinkType::ETHERNET, &raw).unwrap();
        assert_eq!(label(&flow), Some("Syslog"));
        let frame = SyslogFrame::try_from(payload(&flow)).unwrap();
        assert_eq!(frame.octet_count, Some(600));
        // <189>: facility 23 (local7), severity 5. The count covers the
        // priority, five bytes, and the content.
        assert_eq!((frame.message.facility(), frame.message.severity()), (23, 5));
        assert_eq!(frame.message.content.len(), 595);
        assert!(frame.message.content.starts_with(b"date=2021-05-20 time=15:30:53"));
        assert!(!frame.is_truncated() && frame.rest().is_empty());
    }
    // ANCHOR_END: syslog_tcp_frames

    // ANCHOR: syslog_refusals
    #[test]
    fn what_syslog_refuses() {
        // A segment that opens in the middle of a message: no priority.
        let raw = hex::decode(CONTINUATION_HEX).unwrap();
        let flow = parse(LinkType::RAW, &raw).unwrap();
        let segment = payload(&flow);
        assert!(segment.starts_with(b"RESULT tag=101"));
        assert_eq!(SyslogFrame::try_from(segment).unwrap_err(), SyslogError::MissingPriority(b'R'));
        // Three whole messages follow, but the frames must tile the segment
        // from its first byte.
        assert_eq!(label(&flow), Some("Unknown"));

        // The bytes of the BSD datagram, cut.
        let raw = hex::decode(BSD_DATAGRAM_HEX).unwrap();
        let flow = parse(LinkType::ETHERNET, &raw).unwrap();
        let message = payload(&flow);
        assert_eq!(
            SyslogMessage::try_from(&message[..2]).unwrap_err(),
            SyslogError::TooShort { expected: 3, actual: 2 }
        );
        // `<13` without its `>`.
        assert_eq!(
            SyslogMessage::try_from(&message[..3]).unwrap_err(),
            SyslogError::InvalidPriority
        );
        // Read from its fifth byte, the content opens with `34:`, digits:
        // over TCP, an octet count without its space.
        assert_eq!(
            SyslogFrame::try_from(&message[4..]).unwrap_err(),
            SyslogError::InvalidOctetCount
        );
    }
    // ANCHOR_END: syslog_refusals

    /// The rows of the "What is not Syslog" table of the page.
    #[test]
    fn what_is_not_syslog() {
        let label = |transport, port, payload: &[u8]| {
            classify_payload(transport, Some(50000), Some(port), payload)
                .map(|application| application.protocol.label())
        };
        let raw = hex::decode(BSD_DATAGRAM_HEX).unwrap();
        let flow = parse(LinkType::ETHERNET, &raw).unwrap();
        let bsd = payload(&flow);
        let udp = TransportProtocol::Udp;
        let tcp = TransportProtocol::Tcp;

        assert_eq!(label(udp, 514, bsd), Some("Syslog"));
        // A datagram on TCP 514: no LF and no count, the last frame is cut.
        assert_eq!(label(tcp, 514, bsd), Some("Syslog"));
        assert_eq!(label(tcp, 601, bsd), Some("Syslog"));
        // No rule without a port.
        assert_eq!(label(udp, 5140, bsd), Some("Unknown"));
        // UDP 601 is no syslog port.
        assert_eq!(label(udp, 601, bsd), Some("Unknown"));
        // The start of an rsh session: the error port, then names.
        assert_eq!(label(tcp, 514, b"1021\0root\0root\0ls\0"), Some("Unknown"));
        // A line without a priority, on UDP 514.
        assert_eq!(label(udp, 514, &bsd[4..]), Some("Unknown"));
        // A priority above 191.
        assert_eq!(label(udp, 514, b"<192>x"), Some("Unknown"));
        // Two whole lines, then one without a priority.
        assert_eq!(label(tcp, 514, b"<13>a\n<14>b\nc\n"), Some("Unknown"));
    }
}
