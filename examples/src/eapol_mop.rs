//! The examples of the EAPOL and DEC MOP chapters: two protocols added in
//! 13.5.0 that travel straight over Ethernet and are decoded by the
//! internet layer.
//!
//! Every frame is a real one from the crate's corpus, copied byte for byte
//! from the capture; the comment above each constant names the capture and
//! the frame number. The bytes after the EtherType are those of the crate's
//! unit-test fixtures. The one synthetic input, a malformed EAP header, is
//! a fixture of the crate's own unit tests, said as such.

#[cfg(test)]
mod tests {
    use packet_parser::errors::internet::eapol::EapolParseError;
    use packet_parser::errors::internet::{InternetError, mop::MopParseError};
    use packet_parser::parse::internet::protocols::eapol::{
        EapCode, EapolFrame, EapolPacketType,
    };
    use packet_parser::parse::internet::protocols::mop::{
        MopCode, MopInfoField, MopInfoType, MopMessage, MopVersion,
    };
    use packet_parser::{
        CorruptedLayerKind, Internet, InternetDetails, LinkType, NetworkProtocol, parse,
    };

    /// Frame 2 of `pcaps_exemple/protocols/eapol/wireshark_15982_eap-tls-frag.pcap`
    /// (Wireshark tracker, issue 15982): the EAP Response/Identity of a test
    /// `wpa_supplicant`, EAPOL version 1, EtherType 0x888E.
    const EAPOL_RESPONSE_IDENTITY_HEX: &str =
        "020000000000020000000100888e0100000d0267000d017465737475736572";

    /// Frame 3 of the same capture: the EAP-TTLS Request (method 21) of
    /// `hostapd`, EAPOL version 2.
    const EAPOL_REQUEST_TTLS_HEX: &str = "020000000100020000000000888e02000006016800061520";

    /// Frame 13 of the same capture: EAP Success, which carries no method type.
    const EAPOL_SUCCESS_HEX: &str = "020000000100020000000000888e02000004036c0004";

    /// Frame 2 of `pcaps_exemple/protocols/eapol/eapol-mka.pcap` (Wireshark
    /// wiki): an EAPOL-MKA of a Cisco switch, version 3, 84-byte body.
    const EAPOL_MKA_HEX: &str = concat!(
        "ffffffffffffa80c0deece04888e030500540100f03ca80c0deece04000a373f",
        "563a4922788f277128f9000000010080c2019001000000000000000000000000",
        "000000000000000000000000000000000000ff0000108b1f3c430f24e096e93e",
        "fdffca50bd53"
    );

    /// Frame 23603 of `pcaps_exemple/The-Ultimate-PCAP.pcapng` (Johannes
    /// Weber): the periodic System ID of a Cisco device, EtherType 0x6002,
    /// to the multicast AB-00-00-02-00-00, followed by four bytes the capture
    /// kept at the end of the frame.
    const MOP_SYSTEM_ID_HEX: &str = concat!(
        "ab0000020000001e7a793f1060023d0007000000010003030000020002210003",
        "00060000000000000400023c00050002d8050600020001070006001e7a793f10",
        "6400017990010101910102ee05ef5e2714"
    );

    /// Frame 3413 of the same capture: the same System ID from another
    /// device, under a VLAN tag, with nothing after the message.
    const MOP_SYSTEM_ID_VLAN_HEX: &str = concat!(
        "ab00000200000014699e11418100007960023d00070000000100030300000200",
        "0221000300060000000000000400023c00050002d80506000200010700060014",
        "699e11416400017990010101910102ee05"
    );

    // ANCHOR: eapol_response_identity
    #[test]
    fn eapol_is_an_internet_layer_and_reads_eap_on_demand() {
        let raw = hex::decode(EAPOL_RESPONSE_IDENTITY_HEX).unwrap();
        let flow = parse(LinkType::ETHERNET, &raw).unwrap();
        assert_eq!(flow.data_link.network_protocol(), NetworkProtocol::Eapol);

        // No IP, no transport: the EAPOL frame is the internet layer.
        let internet = flow.internet.as_ref().unwrap();
        assert_eq!(internet.protocol_name, "EAPOL");
        assert!(internet.source.is_none() && internet.payload_protocol.is_none());
        assert!(flow.transport.is_none() && flow.application.is_none());
        assert!(flow.corrupted.is_none());

        let Some(InternetDetails::Eapol(eapol)) = &internet.details else {
            panic!("expected a decoded EAPOL frame in details");
        };
        // The four-byte header: version, packet type, body length.
        assert_eq!(eapol.version, 1);
        assert_eq!(eapol.packet_type, EapolPacketType::EapPacket);
        assert_eq!(eapol.packet_type.name(), Some("EAP-Packet"));
        assert_eq!(eapol.body_length, 13);
        // The body is borrowed from the frame; nothing pads this one.
        assert_eq!(eapol.body.len(), 13);
        assert!(eapol.padding.is_empty());

        // The EAP header of RFC 3748 is read only when asked for.
        let eap = eapol.eap().unwrap().unwrap();
        assert_eq!((eap.code, eap.identifier, eap.length), (EapCode::Response, 0x67, 13));
        assert_eq!(eap.method_type, Some(1)); // Identity
        assert_eq!(eap.data, b"testuser");

        // In JSON, the flow names the EtherType and the internet layer.
        let json = serde_json::to_value(flow.to_owned_flow()).unwrap();
        assert_eq!(json["protocol_internet"], "EAPOL");
        assert_eq!(json["data_link"]["network_protocol"]["kind"], "eapol");
        assert_eq!(json["data_link"]["link_details"]["ethertype"], "EAPOL");
    }
    // ANCHOR_END: eapol_response_identity

    // ANCHOR: eapol_types_and_refusals
    #[test]
    fn eapol_request_success_mka_and_what_is_refused() {
        fn eapol_of(raw: &[u8]) -> EapolFrame<'_> {
            let flow = parse(LinkType::ETHERNET, raw).unwrap();
            match flow.internet.and_then(|internet| internet.details) {
                Some(InternetDetails::Eapol(eapol)) => eapol,
                _ => panic!("expected a decoded EAPOL frame"),
            }
        }
        let [request, success, mka] = [EAPOL_REQUEST_TTLS_HEX, EAPOL_SUCCESS_HEX, EAPOL_MKA_HEX]
            .map(|frame| hex::decode(frame).unwrap());

        // A Request carries a method type: 21, EAP-TTLS.
        let request = eapol_of(&request);
        assert_eq!(request.version, 2);
        let eap = request.eap().unwrap().unwrap();
        assert_eq!((eap.code, eap.method_type, eap.data), (EapCode::Request, Some(21), &[0x20][..]));

        // A Success stops at its length: no method type, no data.
        let success = eapol_of(&success);
        let eap = success.eap().unwrap().unwrap();
        assert_eq!((eap.code, eap.length, eap.method_type), (EapCode::Success, 4, None));

        // An EAPOL-MKA keeps its body as bytes, and has no EAP header.
        let mka = eapol_of(&mka);
        assert_eq!((mka.version, mka.packet_type), (3, EapolPacketType::Mka));
        assert_eq!((mka.body_length, mka.body.len()), (84, 84));
        assert!(mka.eap().is_none());

        // Without the EtherType, four bytes of header prove nothing: EAPOL is
        // not probed blindly.
        let raw = hex::decode(EAPOL_RESPONSE_IDENTITY_HEX).unwrap();
        let flow = parse(LinkType::ETHERNET, &raw).unwrap();
        assert_eq!(
            Internet::try_from(flow.data_link.network_payload()).err(),
            Some(InternetError::UnsupportedProtocol)
        );

        // One byte short, the body overflows the frame: the EtherType
        // announced EAPOL, so the internet layer is corrupted.
        let flow = parse(LinkType::ETHERNET, &raw[..raw.len() - 1]).unwrap();
        assert!(flow.internet.is_none());
        let corrupted = flow.corrupted.unwrap();
        assert_eq!(corrupted.layer, CorruptedLayerKind::Internet);
        assert_eq!(
            corrupted.error.to_string(),
            "EAPOL error: EAPOL body length 13 exceeds the 12 bytes that follow the header"
        );

        // A bad EAP header does not refuse the EAPOL frame: eap() does.
        // Synthetic, from the crate's unit tests: an EAP length of 6 in a
        // body of 5.
        let bytes = [0x01, 0x00, 0x00, 0x05, 0x02, 0x01, 0x00, 0x06, 0x01];
        let frame = EapolFrame::try_from(&bytes[..]).unwrap();
        assert_eq!(
            frame.eap(),
            Some(Err(EapolParseError::InvalidEapLength { length: 6, minimum: 5, available: 5 }))
        );
    }
    // ANCHOR_END: eapol_types_and_refusals

    // ANCHOR: mop_system_id
    #[test]
    fn mop_system_id_is_an_internet_layer_with_typed_fields() {
        let raw = hex::decode(MOP_SYSTEM_ID_HEX).unwrap();
        let flow = parse(LinkType::ETHERNET, &raw).unwrap();
        assert_eq!(flow.data_link.network_protocol(), NetworkProtocol::MopRemoteConsole);

        let internet = flow.internet.as_ref().unwrap();
        assert_eq!(internet.protocol_name, "MOP Remote Console");
        assert!(internet.source.is_none() && internet.payload_protocol.is_none());
        assert!(flow.transport.is_none() && flow.application.is_none());
        assert!(flow.corrupted.is_none());

        let Some(InternetDetails::Mop(mop)) = &internet.details else {
            panic!("expected a decoded MOP message in details");
        };
        // Data length, low byte first (3d 00), then the code.
        assert_eq!((mop.data_length, mop.code), (61, MopCode::SystemId));
        assert_eq!(mop.code.name(), Some("System ID"));
        assert_eq!(mop.body.len(), 60);
        // What follows the 61 announced bytes, kept as is, not checked.
        assert_eq!(mop.padding, [0xef, 0x5e, 0x27, 0x14]);

        let system_id = mop.system_id().unwrap();
        assert_eq!((system_id.reserved, system_id.receipt_number), (0, 0));
        assert!(system_id.padding.is_empty());
        let fields: Vec<MopInfoField<'_>> =
            system_id.fields().collect::<Result<_, _>>().unwrap();
        let types: Vec<u16> = fields.iter().map(|field| field.info_type.value()).collect();
        assert_eq!(types, [1, 2, 3, 4, 5, 6, 7, 100, 400, 401]);

        // Typed accessors, where the specification fixes the length.
        let version: MopVersion = fields[0].maintenance_version().unwrap();
        assert_eq!((version.version, version.eco, version.user_eco), (3, 0, 0));
        assert_eq!(fields[1].functions(), Some(0x0021)); // bits 0 (Loop) and 5 (Console carrier)
        assert_eq!(fields[3].u16_value(), Some(60)); // RESERVATION TIMER, seconds
        assert_eq!(fields[4].u16_value(), Some(1496)); // CONSOLE COMMAND SIZE
        assert_eq!(fields[9].u16_value(), Some(1518)); // DATA LINK BUFFER SIZE
        assert_eq!(fields[8].u8_value(), Some(1)); // DATA LINK: 1, Ethernet
        // COMMUNICATION DEVICE 121 is not in the 1983 annex: just a number.
        assert_eq!(fields[7].info_type, MopInfoType::CommunicationDevice);
        assert_eq!(fields[7].u8_value(), Some(121));
        // The HARDWARE ADDRESS is the source MAC of the frame.
        let ethernet = flow.data_link.as_ethernet().unwrap();
        assert_eq!(fields[6].address(), Some(ethernet.source_mac.0));
        // An accessor answers for its own type only.
        assert_eq!(fields[6].u16_value(), None);

        // In JSON, the EtherType keeps DEC's name.
        let json = serde_json::to_value(flow.to_owned_flow()).unwrap();
        assert_eq!(json["protocol_internet"], "MOP Remote Console");
        assert_eq!(json["data_link"]["network_protocol"]["kind"], "mop_remote_console");
        assert_eq!(json["data_link"]["link_details"]["ethertype"], "DEC MOP Remote Console");
    }
    // ANCHOR_END: mop_system_id

    // ANCHOR: mop_vlan_one_code_space_refusals
    #[test]
    fn mop_under_a_vlan_tag_one_code_space_and_a_cut_message() {
        // Frame 3413: the link layer consumes the VLAN tag.
        let raw = hex::decode(MOP_SYSTEM_ID_VLAN_HEX).unwrap();
        let flow = parse(LinkType::ETHERNET, &raw).unwrap();
        assert!(flow.data_link.as_ethernet().unwrap().vlan.is_some());
        assert_eq!(flow.data_link.network_protocol(), NetworkProtocol::MopRemoteConsole);
        let payload = flow.data_link.network_payload();
        let message = MopMessage::try_from(payload).unwrap();
        assert!(message.padding.is_empty());

        // One code space: under 0x6001, the same bytes are the same message;
        // only the name of the layer changes.
        let dump_load =
            Internet::try_from_network_parts(NetworkProtocol::MopDumpLoad, payload).unwrap();
        assert_eq!(dump_load.protocol_name, "MOP Dump/Load");
        assert!(matches!(dump_load.details, Some(InternetDetails::Mop(other)) if other == message));

        // Without the EtherType, a length and a code prove nothing: MOP is
        // not probed blindly.
        assert_eq!(Internet::try_from(payload).err(), Some(InternetError::UnsupportedProtocol));

        // One byte short, the announced length overflows: corrupted.
        let flow = parse(LinkType::ETHERNET, &raw[..raw.len() - 1]).unwrap();
        assert!(flow.internet.is_none());
        let corrupted = flow.corrupted.unwrap();
        assert_eq!(corrupted.layer, CorruptedLayerKind::Internet);
        assert_eq!(
            corrupted.error.to_string(),
            "MOP error: MOP data length 61 exceeds the 60 bytes that follow it"
        );
        assert_eq!(
            MopMessage::try_from(&payload[..payload.len() - 1]),
            Err(MopParseError::LengthOverflow { declared: 61, available: 60 })
        );
    }
    // ANCHOR_END: mop_vlan_one_code_space_refusals
}
