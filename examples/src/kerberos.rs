//! Examples of the Kerberos page. Every frame is a real frame of
//! `pcaps_exemple/protocols/kerberos/` in the crate repository, captures of
//! the nDPI test corpus (see the folder's `SOURCE.md`). Their payloads are
//! the fixtures of the crate's unit tests in
//! `src/parse/application/protocols/kerberos.rs`.

#[cfg(test)]
mod tests {
    use packet_parser::errors::application::kerberos::KerberosError;
    use packet_parser::parse::application::protocols::kerberos::{
        KerberosMessage, KerberosMessageType, KerberosPrincipalName, KerberosRecord,
    };
    use packet_parser::{
        DecodeAsProtocol, LinkType, PacketFlow, ParseConfig, TransportProtocol, classify_payload,
        classify_payload_with, parse, parse_with,
    };

    /// `ndpi_kerberos-error.pcap`, frame 1: an AS-REQ, Ethernet / VLAN /
    /// IPv4 / UDP 34473 -> 88, a message of 287 bytes.
    const UDP_AS_REQUEST_HEX: &str = concat!(
        "000000000000000c00000008810007d808004500013b4e8640003911722d9497",
        "4fb790c70ae986a900580127c1dc6a82011b30820117a103020105a20302010a",
        "a35830563048a103020102a241043f303da003020117a2360434b60e0b505f98",
        "104206f62503b8e0e7c82d842e6f01e5c7f0e1540d1ea4c7e89181e69691e0c4",
        "1d775649bd7fa5ac4b1874a91915300aa10402020095a2020400a481b03081ad",
        "a00703050000810000a11f301da003020101a11630141b04686f73741b0c6d75",
        "732d6e2d636a30373039a2111b0f4c494e55582e5348454c4c2e434f4da32430",
        "22a003020102a11b30191b066b72627467741b0f4c494e55582e5348454c4c2e",
        "434f4da511180f32303232303232333037343630335aa611180f323032323033",
        "30343037343630335aa706020447a1fa99a81a30180201170201120201110201",
        "1402011302011002011902011a",
    );

    /// The same capture, frame 2: the answer of the KDC, a KRB-ERROR
    /// `KRB_ERR_RESPONSE_TOO_BIG`, UDP 88 -> 34473, 102 bytes.
    const UDP_ERROR_HEX: &str = concat!(
        "000000000000000c00000008810007d808004500008247f5000073117f7790c7",
        "0ae994974fb7005886a9006e81b87e643062a003020105a10302011ea411180f",
        "32303232303232323037343630345aa50502030ec26da603020134a9111b0f4c",
        "494e55582e5348454c4c2e434f4daa243022a003020102a11b30191b066b7262",
        "7467741b0f4c494e55582e5348454c4c2e434f4d",
    );

    /// `ndpi_kerberos.pcap`, frame 1: an AS-REQ over TCP, Ethernet / IPv4 /
    /// TCP 49157 -> 88, a record of 4 + 235 bytes.
    const TCP_AS_REQUEST_HEX: &str = concat!(
        "a41f72c2096a0008021c47ae08004500011700174000800690d8ac1008c9ac10",
        "0808c0050058b29db4476f39d39e501801001fe50000000000eb6a81e83081e5",
        "a103020105a20302010aa31530133011a10402020080a20904073005a0030101",
        "ffa481c13081bea00703050040810010a1183016a003020101a10f300d1b0b6a",
        "6f686e736f6e2d706324a2101b0e686170707963726166742e6f7267a3233021",
        "a003020102a11a30181b066b72627467741b0e686170707963726166742e6f72",
        "67a511180f32303337303931333032343830355aa611180f3230333730393133",
        "3032343830355aa70602044ec01617a815301302011202011102011702011802",
        "02ff79020103a91d301b3019a003020114a11204104a4f484e534f4e2d504320",
        "2020202020",
    );

    /// The same capture, frame 2: the answer, a KRB-ERROR
    /// `KDC_ERR_PREAUTH_REQUIRED`, TCP 88 -> 49157, a record of 4 + 274 bytes.
    const TCP_ERROR_HEX: &str = concat!(
        "0008021c47aea41f72c2096a08004500013e1314400080067db4ac100808ac10",
        "08c90058c0056f39d39eb29db53650180100a4910000000001127e82010e3082",
        "010aa003020105a10302011ea411180f32303139303230353033333834385aa5",
        "050203063520a603020119a9101b0e686170707963726166742e6f7267aa2330",
        "21a003020102a11a30181b066b72627467741b0e686170707963726166742e6f",
        "7267ac81a70481a43081a1307ea103020113a277047530733034a003020112a1",
        "2d1b2b484150505943524146542e4f5247686f73746a6f686e736f6e2d70632e",
        "686170707963726166742e6f72673005a0030201173034a003020103a12d1b2b",
        "484150505943524146542e4f5247686f73746a6f686e736f6e2d70632e686170",
        "707963726166742e6f72673009a103020102a20204003009a103020110a20204",
        "003009a10302010fa2020400",
    );

    fn label(flow: &PacketFlow<'_>) -> Option<&'static str> {
        flow.application.as_ref().map(|application| application.protocol.label())
    }

    fn payload<'a>(flow: &PacketFlow<'a>) -> &'a [u8] {
        flow.transport.as_ref().unwrap().payload.unwrap()
    }

    /// The payload of a frame, copied.
    fn payload_of(frame_hex: &str) -> Vec<u8> {
        let raw = hex::decode(frame_hex).unwrap();
        let flow = parse(LinkType::ETHERNET, &raw).unwrap();
        payload(&flow).to_vec()
    }

    /// The type of a name and its components, as text.
    fn name(name: Option<KerberosPrincipalName<'_>>) -> (i32, Vec<String>) {
        let name = name.unwrap();
        let components = name
            .components()
            .map(|component| String::from_utf8_lossy(component).into_owned())
            .collect();
        (name.name_type, components)
    }

    // ANCHOR: kerberos_udp
    #[test]
    fn an_as_req_over_udp_and_its_error() {
        let raw = hex::decode(UDP_AS_REQUEST_HEX).unwrap();
        let flow = parse(LinkType::ETHERNET, &raw).unwrap();
        assert_eq!(label(&flow), Some("Kerberos"));

        // On UDP, the datagram is the message.
        let request = KerberosMessage::try_from(payload(&flow)).unwrap();
        assert_eq!(request.message_type, KerberosMessageType::AsReq);
        assert_eq!(request.message_type.code(), 10);
        assert_eq!(request.wire_length(), 287);
        assert!(!request.is_truncated());
        // In a request, pvno is the field [1] and msg-type the field [2].
        assert_eq!(request.field(1), Some(&[0x02, 0x01, 0x05][..]));
        assert_eq!(request.field(2), Some(&[0x02, 0x01, 0x0A][..]));

        // Who asks for what, read from the body of the request.
        assert_eq!(request.realm(), Some(&b"LINUX.SHELL.COM"[..]));
        assert_eq!(name(request.client_name()), (1, vec!["host".into(), "mus-n-cj0709".into()]));
        assert_eq!(
            name(request.service_name()),
            (2, vec!["krbtgt".into(), "LINUX.SHELL.COM".into()])
        );

        // The KDC answers 52, KRB_ERR_RESPONSE_TOO_BIG: try again over TCP.
        let raw = hex::decode(UDP_ERROR_HEX).unwrap();
        let flow = parse(LinkType::ETHERNET, &raw).unwrap();
        let error = KerberosMessage::try_from(payload(&flow)).unwrap();
        assert_eq!(error.message_type, KerberosMessageType::Error);
        assert_eq!(error.error_code(), Some(52));
        assert_eq!(error.client_name(), None); // this error names no client
    }
    // ANCHOR_END: kerberos_udp

    // ANCHOR: kerberos_tcp
    #[test]
    fn an_as_req_over_tcp_is_a_record() {
        let raw = hex::decode(TCP_AS_REQUEST_HEX).unwrap();
        let flow = parse(LinkType::ETHERNET, &raw).unwrap();
        assert_eq!(label(&flow), Some("Kerberos"));
        assert_eq!(flow.transport.as_ref().unwrap().protocol, TransportProtocol::Tcp);

        // Four bytes of length, 00 00 00 EB, then the message.
        let records: Vec<_> = KerberosRecord::records(payload(&flow)).collect();
        let [Ok(record)] = records.as_slice() else {
            panic!("expected one record, got {records:?}");
        };
        assert_eq!(record.length, 235);
        assert_eq!(record.message.wire_length(), 235);
        assert_eq!(record.message.message_type, KerberosMessageType::AsReq);
        assert_eq!(record.message.realm(), Some(&b"happycraft.org"[..]));
        assert_eq!(name(record.message.client_name()), (1, vec!["johnson-pc$".into()]));
        assert_eq!(
            name(record.message.service_name()),
            (2, vec!["krbtgt".into(), "happycraft.org".into()])
        );

        // The KDC wants a pre-authentication: 25, KDC_ERR_PREAUTH_REQUIRED.
        let raw = hex::decode(TCP_ERROR_HEX).unwrap();
        let flow = parse(LinkType::ETHERNET, &raw).unwrap();
        let record = KerberosRecord::try_from(payload(&flow)).unwrap();
        assert_eq!(record.length, 274);
        assert_eq!(record.message.error_code(), Some(25));
    }
    // ANCHOR_END: kerberos_tcp

    // ANCHOR: kerberos_cut
    #[test]
    fn a_record_longer_than_its_segment_is_cut() {
        let record = payload_of(TCP_AS_REQUEST_HEX);
        // The first 120 bytes, as a segment could cut them.
        let cut = KerberosRecord::try_from(&record[..120]).unwrap();
        assert_eq!(cut.length, 235);
        assert!(cut.is_truncated());
        // What comes before the cut is read: the client and the realm.
        assert_eq!(name(cut.message.client_name()), (1, vec!["johnson-pc$".into()]));
        assert_eq!(cut.message.realm(), Some(&b"happycraft.org"[..]));
        // The cut falls in the name of the service: its type, no component.
        assert_eq!(name(cut.message.service_name()), (2, vec![]));

        // The segment that carries the rest opens with no record mark.
        let label = |payload: &[u8]| {
            classify_payload(TransportProtocol::Tcp, Some(49157), Some(88), payload)
                .map(|application| application.protocol.label())
        };
        assert_eq!(label(&record[..120]), Some("Kerberos"));
        assert_eq!(label(&record[120..]), Some("Unknown"));
    }
    // ANCHOR_END: kerberos_cut

    // ANCHOR: kerberos_decode_as
    #[test]
    fn another_port_needs_decode_as() {
        let raw = hex::decode(TCP_AS_REQUEST_HEX).unwrap();
        // The same record, sent to a KDC that listens on TCP 8088.
        let mut moved = raw.clone();
        let ports = 14 + usize::from(raw[14] & 0x0f) * 4;
        moved[ports + 2..ports + 4].copy_from_slice(&8088u16.to_be_bytes());
        assert_eq!(label(&parse(LinkType::ETHERNET, &moved).unwrap()), Some("Unknown"));

        let config = ParseConfig::new().decode_as(8088, DecodeAsProtocol::Kerberos);
        let flow = parse_with(LinkType::ETHERNET, &moved, &config).unwrap();
        assert_eq!(label(&flow), Some("Kerberos"));
    }
    // ANCHOR_END: kerberos_decode_as

    // ANCHOR: kerberos_refusals
    #[test]
    fn what_kerberos_refuses() {
        let request = payload_of(UDP_AS_REQUEST_HEX); // 6a 82 01 1b 30 82 01 17 a1 03 02 01 05 ...
        let with = |index: usize, value: u8| {
            let mut bytes = request.clone();
            bytes[index] = value;
            KerberosMessage::try_from(bytes.as_slice()).unwrap_err()
        };
        // [APPLICATION 9]: none of the ten messages.
        assert_eq!(with(0, 0x69), KerberosError::UnknownMessageTag(0x69));
        // The tag of a TGS-REQ on a msg-type of 10.
        assert_eq!(with(0, 0x6C), KerberosError::MessageTypeMismatch { expected: 12 });
        // pvno 4.
        assert_eq!(with(12, 4), KerberosError::InvalidProtocolVersion);
        // A SEQUENCE one byte shorter than its message.
        assert_eq!(
            with(7, 0x16),
            KerberosError::SequenceLengthMismatch { message: 283, sequence: 282 }
        );

        let record = payload_of(TCP_AS_REQUEST_HEX); // 00 00 00 eb 6a 81 e8 ...
        // A record mark that the message contradicts.
        let mut bytes = record.clone();
        bytes[3] = 0xEC;
        assert_eq!(
            KerberosRecord::try_from(bytes.as_slice()).unwrap_err(),
            KerberosError::RecordLengthMismatch { record: 236, message: 235 }
        );
        // Its reserved high bit set.
        let mut bytes = record.clone();
        bytes[0] = 0x80;
        assert_eq!(
            KerberosRecord::try_from(bytes.as_slice()).unwrap_err(),
            KerberosError::InvalidRecordMark(0x8000_00EB)
        );
        // Cut before the end of msg-type: nothing to name.
        assert_eq!(
            KerberosRecord::try_from(&record[..19]).unwrap_err(),
            KerberosError::TooShort { field: "msg-type", expected: 5, actual: 4 }
        );
    }
    // ANCHOR_END: kerberos_refusals

    /// The rows of "What is not Kerberos", each checked against the crate.
    #[test]
    fn the_rows_of_what_is_not_kerberos() {
        use TransportProtocol::{Tcp, Udp};
        let label = |protocol, source, destination, payload: &[u8]| {
            classify_payload(protocol, Some(source), Some(destination), payload)
                .map(|application| application.protocol.label())
        };
        let message = payload_of(UDP_AS_REQUEST_HEX);
        let record = payload_of(TCP_AS_REQUEST_HEX);

        assert_eq!(label(Udp, 34473, 88, &message), Some("Kerberos"));
        assert_eq!(label(Tcp, 49157, 88, &record), Some("Kerberos"));
        // Each transport has its form.
        assert_eq!(label(Tcp, 49157, 88, &message), Some("Unknown"));
        assert_eq!(label(Udp, 34473, 88, &record), Some("Unknown"));
        // A segment may cut a record, not a datagram its message.
        assert_eq!(label(Tcp, 49157, 88, &record[..60]), Some("Kerberos"));
        assert_eq!(label(Udp, 34473, 88, &message[..60]), Some("Unknown"));
        // One byte more in the datagram.
        let mut long = message.clone();
        long.push(0);
        assert_eq!(label(Udp, 34473, 88, &long), Some("Unknown"));
        // Two records back to back, then a third cut in its mark (#382).
        let mut two = record.clone();
        two.extend(&record);
        assert_eq!(label(Tcp, 49157, 88, &two), Some("Kerberos"));
        two.extend(&record[..3]);
        assert_eq!(label(Tcp, 49157, 88, &two), Some("Kerberos"));
        // kpasswd, UDP 464, and another port.
        assert_eq!(label(Udp, 34473, 464, &message), Some("Unknown"));
        assert_eq!(label(Tcp, 49157, 8088, &record), Some("Unknown"));
        let config = ParseConfig::new().decode_as(8088, DecodeAsProtocol::Kerberos);
        let declared = classify_payload_with(Udp, Some(34473), Some(8088), &message, &config);
        assert_eq!(declared.map(|application| application.protocol.label()), Some("Kerberos"));
    }
}
