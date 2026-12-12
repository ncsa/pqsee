// Microsoft-Windows-PktMon, Packet event 160 v0. The manifest packs
// the fields without alignment padding. Exclude drop events (170).
pub(super) fn frame(data: &[u8], component: u16) -> Option<(usize, &[u8])> {
    if data.len() < 34 {
        return None;
    }
    let word = |i: usize| u16::from_le_bytes([data[i], data[i + 1]]);
    if word(16) != component {
        return None;
    }
    let len = word(32) as usize;
    let payload = data.get(34..34 + len)?;
    let wire = word(30) as usize;
    match word(14) {
        1 => Some((wire, payload)), // Ethernet
        2 => {
            // Native 802.11 data. Packet Monitor supplies decrypted data
            // even when the frame still has its Protected bit set.
            let fc = u16::from_le_bytes(payload.get(..2)?.try_into().ok()?);
            if fc & 0x0c != 8 {
                return None;
            }
            let mut offset = if fc & 0x300 == 0x300 { 30 } else { 24 };
            if fc & 0x80 != 0 {
                offset += 2; // QoS control
                if fc & 0x8000 != 0 {
                    offset += 4;
                } // HT control
            }
            if payload.get(offset..offset + 6)? != [0xaa, 0xaa, 3, 0, 0, 0] {
                return None;
            }
            // The parser skips the first twelve bytes of Ethernet, then
            // reads the EtherType. Align the SNAP EtherType at that offset.
            let skip = offset - 6;
            Some((wire.checked_sub(skip)?, payload.get(skip..)?))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::frame;

    fn event(kind: u8, payload: &[u8]) -> Vec<u8> {
        let mut data = vec![0; 34];
        data[14] = kind;
        data[16] = 6;
        data[30] = 100;
        data[32] = payload.len() as u8;
        data.extend_from_slice(payload);
        data
    }

    #[test]
    fn ethernet_length_and_component() {
        let payload = [0; 64];
        let data = event(1, &payload);
        assert_eq!(frame(&data, 6), Some((100, &payload[..])));
        assert!(frame(&data, 5).is_none());
        for end in 0..data.len() {
            assert!(frame(&data[..end], 6).is_none());
        }
        assert!(frame(&event(9, &payload), 6).is_none());
    }

    #[test]
    fn wifi_snap_ethertype_follows_variable_header() {
        for (first, second, len) in [(8, 66, 24), (0x88, 1, 26), (0x88, 0x83, 36)] {
            let mut wifi = vec![0; len];
            wifi[..2].copy_from_slice(&[first, second]);
            wifi.extend_from_slice(&[170, 170, 3, 0, 0, 0, 0x86, 0xdd, 0x60]);
            let data = event(2, &wifi);
            let (wire, payload) = frame(&data, 6).unwrap();
            assert_eq!(wire, 100 - (len - 6));
            assert_eq!(&payload[12..], &[0x86, 0xdd, 0x60]);
            wifi[len] = 0;
            assert!(frame(&event(2, &wifi), 6).is_none());
        }
    }
}
