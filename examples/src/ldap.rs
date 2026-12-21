//! Examples of the LDAP page. Every frame is a real frame of the crate
//! repository: `pcaps_exemple/protocols/ldap/` (captures of the Wireshark
//! wiki, see the folder's `SOURCE.md`) and `pcaps_exemple/The-Ultimate-PCAP.pcapng`
//! (a Windows client and the controller of its Active Directory domain).
//! Their payloads are the fixtures of the crate's unit tests in
//! `src/parse/application/protocols/ldap.rs`.

#[cfg(test)]
mod tests {
    use packet_parser::errors::application::ldap::LdapError;
    use packet_parser::parse::application::protocols::ldap::{
        LdapAuthentication, LdapMessage, LdapOperation, LdapPdu, LdapSaslBuffer, LdapSaslToken,
    };
    use packet_parser::{
        DecodeAsProtocol, LinkType, PacketFlow, ParseConfig, TransportProtocol, classify_payload,
        classify_payload_with, parse, parse_with,
    };

    /// `ldap-and-search.pcap`, frame 4: an OpenLDAP client binds, anonymous
    /// and simple, Ethernet / IPv4 / TCP 40848 -> 389, a message of 14 bytes.
    const SIMPLE_BIND_HEX: &str = concat!(
        "000000000000000000000000080045000042fb8440004006412f7f0000017f00",
        "00019f9001853ab060ac3a58c85780182000fe3600000101080a2fd79b2b2fd7",
        "9b2b300c020101600702010304008000",
    );

    /// The same capture, frame 9: the SearchResultDone of the server,
    /// `noSuchObject`, TCP 389 -> 40848.
    const NO_SUCH_OBJECT_HEX: &str = concat!(
        "000000000000000000000000080045000042538040004006e9337f0000017f00",
        "000101859f903a58c8653ab060ef80182000fe3600000101080a2fd79b2c2fd7",
        "9b2c300c02010265070a012004000400",
    );

    /// `The-Ultimate-PCAP.pcapng`, frame 39247: a CLDAP search, the Netlogon
    /// ping by which a client finds its domain controller, Ethernet / VLAN /
    /// IPv6 / UDP 50374 -> 389, a datagram of 175 bytes.
    const CLDAP_REQUEST_HEX: &str = concat!(
        "3cfa30031230000c29c37feb8100005186dd6007634f00b711402a006020ad0b",
        "8381fd70e2f9f0319dc42a006020ad0b83800000000000000010c4c6018500b7",
        "26783084000000a90201016384000000a004000a01000a010002010002010001",
        "0100a08400000079a3840000001f0409446e73446f6d61696e04126164323032",
        "342e77656265726c61622e6465a384000000170404486f7374040f4445534b54",
        "4f502d36414a5442514da3840000000d04054e74566572040416000000a38400",
        "00001e040b446e73486f73744e616d65040f4445534b544f502d36414a544251",
        "4d30840000000a04084e65746c6f676f6e",
    );

    /// The same capture, frame 39248: its answer, two messages in one
    /// datagram of 186 bytes, UDP 389 -> 50374.
    const CLDAP_RESPONSE_HEX: &str = concat!(
        "3cfa30031230000c29a9e4e38100005086dd600d70f600c211402a006020ad0b",
        "838000000000000000102a006020ad0b8381fd70e2f9f0319dc40185c4c600c2",
        "0bf330840000009e020101648400000095040030840000008d30840000008704",
        "084e65746c6f676f6e318400000077047517000000fdf30300101b114ed42812",
        "4e9c1d09a4a351072b066164323032340877656265726c616202646500c0180b",
        "766d33392d616432303234c01806414432303234000b564d33392d4144323032",
        "3400001744656661756c742d46697273742d536974652d4e616d6500c0520500",
        "0000ffffffff3084000000100201016584000000070a010004000400",
    );

    /// The same capture, frame 40035: a BindResponse `invalidCredentials`,
    /// Ethernet / VLAN / IPv6 / TCP 389 -> 49961, a message of 110 bytes.
    const BIND_RESPONSE_HEX: &str = concat!(
        "3cfa30031230000c29a9e4e38100005086dd600d4a45008206402a006020ad0b",
        "838000000000000000102a006020ad0b8381fd70e2f9f0319dc40185c329afc2",
        "4adac5adcf1950181fff2936000030840000006802010961840000005f0a0131",
        "0400045838303039303330433a204c6461704572723a20445349442d30433039",
        "303641422c20636f6d6d656e743a204163636570745365637572697479436f6e",
        "74657874206572726f722c2064617461203532652c20763466376300",
    );

    /// `ldap-controls-dirsync-01.cap`, frame 8: a SASL buffer signed by a
    /// Kerberos V5 token of RFC 1964 (HMAC, not sealed) that carries an
    /// UnbindRequest, Ethernet / IPv4 / TCP 4066 -> 389, 61 bytes.
    const SIGNED_UNBIND_HEX: &str = concat!(
        "000c29094dfa005056c00001080045000065437f40007e064ae4c0a80003ac1f",
        "01650fe20185e5eb78b6a044ec7c5018f949c5ed000000000039603706092a86",
        "4886f71201020202011100ffffffff1418a39b929e3a1801328613112a7dc588",
        "04f8e66999eebe308400000005020109420001",
    );

    /// The first bytes of a segment that carries the rest of a long
    /// SearchResultEntry: `The-Ultimate-PCAP.pcapng`, frame 40020 (the
    /// `CONTINUATION` fixture of the crate's unit tests).
    const CONTINUATION_HEX: &str = "2e312e3131333733302e332e342e390418322e31362e3834";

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

    /// The same Ethernet / IPv4 frame, with other ports.
    fn with_ports(raw: &[u8], source: u16, destination: u16) -> Vec<u8> {
        let ports = 14 + usize::from(raw[14] & 0x0f) * 4;
        let mut moved = raw.to_vec();
        moved[ports..ports + 2].copy_from_slice(&source.to_be_bytes());
        moved[ports + 2..ports + 4].copy_from_slice(&destination.to_be_bytes());
        moved
    }

    // ANCHOR: ldap_simple_bind
    #[test]
    fn a_simple_bind_and_its_answer() {
        let raw = hex::decode(SIMPLE_BIND_HEX).unwrap();
        let flow = parse(LinkType::ETHERNET, &raw).unwrap();
        assert_eq!(label(&flow), Some("LDAP"));

        // One PDU in the segment: a message in the clear.
        let pdus: Vec<_> = LdapPdu::pdus(payload(&flow)).collect();
        let [Ok(LdapPdu::Message(bind))] = pdus.as_slice() else {
            panic!("expected one message, got {pdus:?}");
        };
        assert_eq!(bind.message_id, 1);
        assert_eq!(bind.operation, LdapOperation::BindRequest);
        assert_eq!(bind.operation.as_u8(), 0); // [APPLICATION 0]
        assert_eq!(bind.wire_length(), 14);
        assert!(!bind.is_truncated());
        assert_eq!(bind.controls, None);

        // LDAPv3, no name, an empty password: an anonymous bind.
        let request = bind.bind_request().unwrap();
        assert_eq!(request.version, 3);
        assert_eq!(request.name, b"");
        assert_eq!(request.authentication, LdapAuthentication::Simple(b""));
        assert_eq!(bind.result(), None); // a request has no result

        // Five frames later the server ends the search: 32, noSuchObject.
        let raw = hex::decode(NO_SUCH_OBJECT_HEX).unwrap();
        let flow = parse(LinkType::ETHERNET, &raw).unwrap();
        let done = LdapMessage::try_from(payload(&flow)).unwrap();
        assert_eq!(done.message_id, 2);
        assert_eq!(done.operation, LdapOperation::SearchResultDone);
        assert_eq!(done.result().map(|result| result.code), Some(32));
    }
    // ANCHOR_END: ldap_simple_bind

    // ANCHOR: ldap_cldap
    #[test]
    fn a_cldap_ping_and_its_two_messages() {
        let raw = hex::decode(CLDAP_REQUEST_HEX).unwrap();
        let flow = parse(LinkType::ETHERNET, &raw).unwrap();
        assert_eq!(label(&flow), Some("LDAP")); // UDP 389: the same label
        assert_eq!(flow.transport.as_ref().unwrap().protocol, TransportProtocol::Udp);

        let search = LdapMessage::try_from(payload(&flow)).unwrap();
        assert_eq!(search.operation, LdapOperation::SearchRequest);
        assert_eq!(search.wire_length(), payload(&flow).len()); // one message per datagram
        // The root DSE, scope 0 (baseObject): the filter stays bytes.
        let request = search.search_request().unwrap();
        assert_eq!((request.base_object, request.scope), (&b""[..], 0));

        // The answer: an entry, then the end of the search, back to back.
        let raw = hex::decode(CLDAP_RESPONSE_HEX).unwrap();
        let flow = parse(LinkType::ETHERNET, &raw).unwrap();
        let operations: Vec<_> = LdapPdu::pdus(payload(&flow))
            .map(|pdu| match pdu {
                Ok(LdapPdu::Message(message)) => (message.operation, message.message_id),
                other => panic!("expected a message, got {other:?}"),
            })
            .collect();
        assert_eq!(
            operations,
            [(LdapOperation::SearchResultEntry, 1), (LdapOperation::SearchResultDone, 1)]
        );
    }
    // ANCHOR_END: ldap_cldap

    // ANCHOR: ldap_sasl_buffer
    #[test]
    fn a_signed_sasl_buffer_shows_its_message() {
        let raw = hex::decode(SIGNED_UNBIND_HEX).unwrap();
        let flow = parse(LinkType::ETHERNET, &raw).unwrap();
        assert_eq!(label(&flow), Some("LDAP"));

        // The first byte is 00: four bytes of length, then a token.
        let Ok(LdapPdu::SaslBuffer(buffer)) = LdapPdu::try_from(payload(&flow)) else {
            panic!("expected a SASL buffer");
        };
        assert_eq!(buffer.length, 57);
        // A Kerberos V5 Wrap token of RFC 1964: HMAC, and no sealing.
        let LdapSaslToken::KerberosV1Wrap { signing_algorithm, sealing_algorithm, .. } =
            buffer.token
        else {
            panic!("expected an RFC 1964 token, got {:?}", buffer.token);
        };
        assert_eq!((signing_algorithm, sealing_algorithm), (0x0011, 0xFFFF));
        assert_eq!(buffer.token.is_sealed(), Some(false));

        // Signed, not sealed: the message is in the clear behind the token.
        let messages: Vec<_> = buffer.messages().collect();
        let [Ok(unbind)] = messages.as_slice() else {
            panic!("expected one message, got {messages:?}");
        };
        assert_eq!(unbind.message_id, 9);
        assert_eq!(unbind.operation, LdapOperation::UnbindRequest);
    }
    // ANCHOR_END: ldap_sasl_buffer

    // ANCHOR: ldap_cut
    #[test]
    fn a_message_longer_than_its_segment_is_cut() {
        let raw = hex::decode(BIND_RESPONSE_HEX).unwrap();
        let flow = parse(LinkType::ETHERNET, &raw).unwrap();
        assert_eq!(label(&flow), Some("LDAP"));
        let whole = payload(&flow);

        let response = LdapMessage::try_from(whole).unwrap();
        assert_eq!(response.operation, LdapOperation::BindResponse);
        let result = response.result().unwrap();
        assert_eq!(result.code, 49); // invalidCredentials
        assert!(result.diagnostic_message.starts_with(b"8009030C: LdapErr"));

        // Active Directory writes its lengths on five bytes, 30 84 00 00 00 68.
        assert_eq!(response.wire_length(), 110);
        // The first 20 bytes, as a segment could cut them: still a message,
        // flagged as cut, whose result is out of reach.
        let cut = LdapMessage::try_from(&whole[..20]).unwrap();
        assert!(cut.is_truncated());
        assert_eq!(cut.wire_length(), 110);
        assert_eq!(cut.result(), None);
        // The segment that carries the rest opens with no header: not LDAP.
        let rest = hex::decode(CONTINUATION_HEX).unwrap();
        assert!(LdapPdu::try_from(rest.as_slice()).is_err());
    }
    // ANCHOR_END: ldap_cut

    // ANCHOR: ldap_decode_as
    #[test]
    fn another_port_needs_decode_as() {
        let raw = hex::decode(SIMPLE_BIND_HEX).unwrap();
        // The same bind, sent to a directory that listens on TCP 10389.
        let moved = with_ports(&raw, 40848, 10389);
        assert_eq!(label(&parse(LinkType::ETHERNET, &moved).unwrap()), Some("Unknown"));

        let config = ParseConfig::new().decode_as(10389, DecodeAsProtocol::Ldap);
        let flow = parse_with(LinkType::ETHERNET, &moved, &config).unwrap();
        assert_eq!(label(&flow), Some("LDAP"));
    }
    // ANCHOR_END: ldap_decode_as

    // ANCHOR: ldap_refusals
    #[test]
    fn what_ldap_refuses() {
        let bind = payload_of(SIMPLE_BIND_HEX); // 30 0c 02 01 01 60 07 ...
        let with = |index: usize, value: u8| {
            let mut bytes = bind.clone();
            bytes[index] = value;
            LdapMessage::try_from(bytes.as_slice()).unwrap_err()
        };
        // A message is a SEQUENCE, 30, never a SET, 31.
        assert_eq!(
            with(0, 0x31),
            LdapError::UnexpectedTag { field: "message", expected: 0x30, actual: 0x31 }
        );
        // The indefinite length of BER: RFC 4511 §5.1 forbids it.
        assert_eq!(with(1, 0x80), LdapError::InvalidLength { field: "message" });
        // [APPLICATION 2] constructed: no operation has that tag.
        assert_eq!(with(5, 0x62), LdapError::UnknownOperation(0x62));
        // Cut before the end of the message identifier: nothing to read.
        assert_eq!(
            LdapMessage::try_from(&bind[..4]).unwrap_err(),
            LdapError::TooShort { field: "message identifier", expected: 3, actual: 2 }
        );

        // A SASL buffer shorter than the header of its token.
        let mut buffer = payload_of(SIGNED_UNBIND_HEX);
        buffer[3] = 15;
        assert_eq!(
            LdapSaslBuffer::try_from(buffer.as_slice()).unwrap_err(),
            LdapError::InvalidSaslLength(15)
        );
        // An object identifier that is not Kerberos V5.
        let mut buffer = payload_of(SIGNED_UNBIND_HEX);
        buffer[14] = 0x03;
        assert_eq!(
            LdapSaslBuffer::try_from(buffer.as_slice()).unwrap_err(),
            LdapError::UnsupportedSaslToken
        );
    }
    // ANCHOR_END: ldap_refusals

    /// The rows of "What is not LDAP", each checked against the crate.
    #[test]
    fn the_rows_of_what_is_not_ldap() {
        use TransportProtocol::{Tcp, Udp};
        let label = |protocol, source, destination, payload: &[u8]| {
            classify_payload(protocol, Some(source), Some(destination), payload)
                .map(|application| application.protocol.label())
        };
        let bind = payload_of(SIMPLE_BIND_HEX);
        let response = payload_of(BIND_RESPONSE_HEX);
        let signed = payload_of(SIGNED_UNBIND_HEX);

        assert_eq!(label(Tcp, 40848, 389, &bind), Some("LDAP"));
        assert_eq!(label(Tcp, 40848, 3268, &bind), Some("LDAP"));
        assert_eq!(label(Udp, 40848, 389, &bind), Some("LDAP"));
        assert_eq!(label(Udp, 40848, 3268, &bind), Some("Unknown"));
        assert_eq!(label(Tcp, 40848, 10389, &bind), Some("Unknown"));
        let config = ParseConfig::new().decode_as(10389, DecodeAsProtocol::Ldap);
        let declared = classify_payload_with(Tcp, Some(40848), Some(10389), &bind, &config);
        assert_eq!(declared.map(|application| application.protocol.label()), Some("LDAP"));

        // A Kerberos-signed buffer is LDAP on TCP 389.
        assert_eq!(label(Tcp, 4066, 389, &signed), Some("LDAP"));
        // The BindResponse has the envelope of Modbus/TCP, not its label.
        assert_eq!(label(Tcp, 389, 49961, &response), Some("LDAP"));
        assert_eq!(label(Tcp, 10389, 49961, &response), Some("Unknown"));

        // Two messages back to back; two bytes of more; the start of a
        // third, cut in its length (#382), and that start alone.
        let mut two = bind.clone();
        two.extend(&bind);
        assert_eq!(label(Tcp, 40848, 389, &two), Some("LDAP"));
        let mut trailing = bind.clone();
        trailing.extend([0xde, 0xad]);
        assert_eq!(label(Tcp, 40848, 389, &trailing), Some("Unknown"));
        let mut started = bind.clone();
        started.extend([0x30, 0x84]);
        assert_eq!(label(Tcp, 40848, 389, &started), Some("LDAP"));
        assert_eq!(label(Tcp, 40848, 389, &[0x30, 0x84]), Some("Unknown"));

        // A continuation segment, and a cut message.
        let rest = hex::decode(CONTINUATION_HEX).unwrap();
        assert_eq!(label(Tcp, 389, 49961, &rest), Some("Unknown"));
        assert_eq!(label(Tcp, 389, 49961, &response[..20]), Some("LDAP"));
    }
}
