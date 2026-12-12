//! QUIC Initial packet protection (RFC 9001 §5): the keys any observer can
//! derive from the Destination Connection ID of the client's first Initial,
//! header protection removal and AEAD decryption.
//!
//! Versions are the ones Zeek's QUIC analyzer decrypts: QUIC v1 (RFC 9000),
//! v2 (RFC 9369), drafts 22-34 and Facebook's mvfst versions, each with its
//! draft's salt. Like Zeek, the nonce uses the packet number as sent, without
//! reconstructing its high bits (RFC 9000 §A.3); Initial packet numbers are
//! small.

use aes::cipher::BlockEncrypt;
use aes::Aes128;
use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::Aes128Gcm;
use hkdf::Hkdf;
use sha2::Sha256;

/// AEAD_AES_128_GCM tag length (RFC 9001 §5.3).
const TAG_LEN: usize = 16;
/// Header protection sample length (RFC 9001 §5.4.2).
const SAMPLE_LEN: usize = 16;

pub(super) const VERSION_2: u32 = 0x6b33_43cf;

const SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
];
const SALT_V2: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
];
const SALT_DRAFT22: [u8; 20] = [
    0x7f, 0xbc, 0xdb, 0x0e, 0x7c, 0x66, 0xbb, 0xe9, 0x19, 0x3a, 0x96, 0xcd, 0x21, 0x51, 0x9e, 0xbd, 0x7a, 0x02, 0x64, 0x4a,
];
const SALT_DRAFT23: [u8; 20] = [
    0xc3, 0xee, 0xf7, 0x12, 0xc7, 0x2e, 0xbb, 0x5a, 0x11, 0xa7, 0xd2, 0x43, 0x2b, 0xb4, 0x63, 0x65, 0xbe, 0xf9, 0xf5, 0x02,
];
const SALT_DRAFT29: [u8; 20] = [
    0xaf, 0xbf, 0xec, 0x28, 0x99, 0x93, 0xd2, 0x4c, 0x9e, 0x97, 0x86, 0xf1, 0x9c, 0x61, 0x11, 0xe0, 0x43, 0x90, 0xa8, 0x99,
];

/// The salt and whether the version uses v2's labels (RFC 9369 §3.3.2).
fn version_params(version: u32) -> Option<(&'static [u8; 20], bool)> {
    Some(match version {
        VERSION_2 => (&SALT_V2, true),
        0xff00_0016 | 0xface_b001 => (&SALT_DRAFT22, false),
        0xff00_0017..=0xff00_001c | 0xface_b002..=0xface_b013 => (&SALT_DRAFT23, false),
        0xff00_001d..=0xff00_0020 => (&SALT_DRAFT29, false),
        0x0000_0001 | 0xff00_0021..=0xff00_0022 => (&SALT_V1, false),
        _ => return None,
    })
}

/// Initial keys of both directions, derived from one DCID (RFC 9001 §5.2).
pub(super) struct InitialKeys {
    pub version: u32,
    pub dcid: Vec<u8>,
    pub client: Keys,
    pub server: Keys,
}

impl InitialKeys {
    pub fn derive(version: u32, dcid: &[u8]) -> Option<Self> {
        let (salt, v2) = version_params(version)?;
        let (_, initial) = Hkdf::<Sha256>::extract(Some(salt), dcid);
        Some(Self {
            version,
            dcid: dcid.to_vec(),
            client: Keys::derive(v2, &initial, b"client in")?,
            server: Keys::derive(v2, &initial, b"server in")?,
        })
    }
}

/// Packet protection keys of one direction (RFC 9001 §5.1).
pub(super) struct Keys {
    key: [u8; 16],
    iv: [u8; 12],
    hp: [u8; 16],
}

impl Keys {
    /// Expands the client or server Initial secret into key, iv, and hp.
    fn derive(v2: bool, initial: &Hkdf<Sha256>, label: &[u8]) -> Option<Self> {
        let secret: [u8; 32] = expand_label(initial, label)?;
        let hk = Hkdf::<Sha256>::from_prk(&secret).ok()?;
        let (key, iv, hp): (&[u8], &[u8], &[u8]) =
            if v2 { (b"quicv2 key", b"quicv2 iv", b"quicv2 hp") } else { (b"quic key", b"quic iv", b"quic hp") };
        Some(Self { key: expand_label(&hk, key)?, iv: expand_label(&hk, iv)?, hp: expand_label(&hk, hp)? })
    }

    /// Removes header protection (RFC 9001 §5.4.1, §5.4.3) from the packet
    /// in `pkt`, whose packet number starts at `pn_offset`, and decrypts its
    /// payload (§5.3). Returns the plaintext frames.
    pub fn open(&self, pkt: &[u8], pn_offset: usize) -> Option<Vec<u8>> {
        let sample_offset = pn_offset + 4;
        let sample: [u8; SAMPLE_LEN] = pkt.get(sample_offset..sample_offset + SAMPLE_LEN)?.try_into().ok()?;
        let mut mask = aes::Block::from(sample);
        Aes128::new(&self.hp.into()).encrypt_block(&mut mask);

        let pn_len = usize::from((pkt.first()? ^ mask[0]) & 0x03) + 1;
        let mut header = pkt.get(..pn_offset + pn_len)?.to_vec();
        *header.first_mut()? ^= mask[0] & 0x0f;
        let mut pn: u64 = 0;
        for (b, m) in header.get_mut(pn_offset..)?.iter_mut().zip(&mask[1..]) {
            *b ^= m;
            pn = pn << 8 | u64::from(*b);
        }
        let mut nonce = self.iv;
        for (n, p) in nonce[4..].iter_mut().zip(pn.to_be_bytes()) {
            *n ^= p;
        }
        let body = pkt.get(pn_offset + pn_len..)?;
        let (ciphertext, tag) = body.split_at_checked(body.len().checked_sub(TAG_LEN)?)?;
        let tag: [u8; TAG_LEN] = tag.try_into().ok()?;
        let mut plain = ciphertext.to_vec();
        Aes128Gcm::new(&self.key.into()).decrypt_in_place_detached(&nonce.into(), &header, &mut plain, &tag.into()).ok()?;
        Some(plain)
    }
}

/// HKDF-Expand-Label with an empty context (RFC 8446 §7.1).
fn expand_label<const N: usize>(prk: &Hkdf<Sha256>, label: &[u8]) -> Option<[u8; N]> {
    let mut info = Vec::with_capacity(10 + label.len());
    info.extend_from_slice(&u16::try_from(N).ok()?.to_be_bytes());
    info.push(u8::try_from(6 + label.len()).ok()?);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(0);
    let mut out = [0; N];
    prk.expand(&info, &mut out).ok()?;
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One specification's Appendix A sample values.
    struct Vectors {
        version: u32,
        client_key: &'static str,
        client_iv: &'static str,
        client_hp: &'static str,
        server_key: &'static str,
        server_iv: &'static str,
        server_hp: &'static str,
        /// A.2 frames before PADDING: one CRYPTO frame with a ClientHello.
        client_frames: &'static str,
        client_packet: &'static str,
        /// A.3 frames: ACK, then CRYPTO with a ServerHello.
        server_payload: &'static str,
        server_packet: &'static str,
    }

    /// The client-chosen DCID of every Appendix A sample.
    const RFC_DCID: &str = "8394c8f03e515708";

    /// RFC 9001, Appendix A; hex copied by script from the published text.
    const RFC9001_A: Vectors = Vectors {
        version: 0x0000_0001,
        client_key: "1f369613dd76d5467730efcbe3b1a22d",
        client_iv: "fa044b2f42a3fd3b46fb255c",
        client_hp: "9f50449e04a0e810283a1e9933adedd2",
        server_key: "cf3a5331653c364c88f0f379b6067e37",
        server_iv: "0ac1493ca1905853b0bba03e",
        server_hp: "c206b8d9b9f0f37644430b490eeaa314",
        client_frames: concat!(
            "060040f1010000ed0303ebf8fa56f12939b9584a3896472ec40bb863cfd3e868",
            "04fe3a47f06a2b69484c00000413011302010000c000000010000e00000b6578",
            "616d706c652e636f6dff01000100000a00080006001d00170018001000070005",
            "04616c706e000500050100000000003300260024001d00209370b2c9caa47fba",
            "baf4559fedba753de171fa71f50f1ce15d43e994ec74d748002b000302030400",
            "0d0010000e0403050306030203080408050806002d00020101001c0002400100",
            "3900320408ffffffffffffffff05048000ffff07048000ffff08011001048000",
            "75300901100f088394c8f03e51570806048000ffff",
        ),
        client_packet: concat!(
            "c000000001088394c8f03e5157080000449e7b9aec34d1b1c98dd7689fb8ec11",
            "d242b123dc9bd8bab936b47d92ec356c0bab7df5976d27cd449f63300099f399",
            "1c260ec4c60d17b31f8429157bb35a1282a643a8d2262cad67500cadb8e7378c",
            "8eb7539ec4d4905fed1bee1fc8aafba17c750e2c7ace01e6005f80fcb7df6212",
            "30c83711b39343fa028cea7f7fb5ff89eac2308249a02252155e2347b63d58c5",
            "457afd84d05dfffdb20392844ae812154682e9cf012f9021a6f0be17ddd0c208",
            "4dce25ff9b06cde535d0f920a2db1bf362c23e596d11a4f5a6cf3948838a3aec",
            "4e15daf8500a6ef69ec4e3feb6b1d98e610ac8b7ec3faf6ad760b7bad1db4ba3",
            "485e8a94dc250ae3fdb41ed15fb6a8e5eba0fc3dd60bc8e30c5c4287e53805db",
            "059ae0648db2f64264ed5e39be2e20d82df566da8dd5998ccabdae053060ae6c",
            "7b4378e846d29f37ed7b4ea9ec5d82e7961b7f25a9323851f681d582363aa5f8",
            "9937f5a67258bf63ad6f1a0b1d96dbd4faddfcefc5266ba6611722395c906556",
            "be52afe3f565636ad1b17d508b73d8743eeb524be22b3dcbc2c7468d54119c74",
            "68449a13d8e3b95811a198f3491de3e7fe942b330407abf82a4ed7c1b311663a",
            "c69890f4157015853d91e923037c227a33cdd5ec281ca3f79c44546b9d90ca00",
            "f064c99e3dd97911d39fe9c5d0b23a229a234cb36186c4819e8b9c5927726632",
            "291d6a418211cc2962e20fe47feb3edf330f2c603a9d48c0fcb5699dbfe58964",
            "25c5bac4aee82e57a85aaf4e2513e4f05796b07ba2ee47d80506f8d2c25e50fd",
            "14de71e6c418559302f939b0e1abd576f279c4b2e0feb85c1f28ff18f58891ff",
            "ef132eef2fa09346aee33c28eb130ff28f5b766953334113211996d20011a198",
            "e3fc433f9f2541010ae17c1bf202580f6047472fb36857fe843b19f5984009dd",
            "c324044e847a4f4a0ab34f719595de37252d6235365e9b84392b061085349d73",
            "203a4a13e96f5432ec0fd4a1ee65accdd5e3904df54c1da510b0ff20dcc0c77f",
            "cb2c0e0eb605cb0504db87632cf3d8b4dae6e705769d1de354270123cb11450e",
            "fc60ac47683d7b8d0f811365565fd98c4c8eb936bcab8d069fc33bd801b03ade",
            "a2e1fbc5aa463d08ca19896d2bf59a071b851e6c239052172f296bfb5e724047",
            "90a2181014f3b94a4e97d117b438130368cc39dbb2d198065ae3986547926cd2",
            "162f40a29f0c3c8745c0f50fba3852e566d44575c29d39a03f0cda721984b6f4",
            "40591f355e12d439ff150aab7613499dbd49adabc8676eef023b15b65bfc5ca0",
            "6948109f23f350db82123535eb8a7433bdabcb909271a6ecbcb58b936a88cd4e",
            "8f2e6ff5800175f113253d8fa9ca8885c2f552e657dc603f252e1a8e308f76f0",
            "be79e2fb8f5d5fbbe2e30ecadd220723c8c0aea8078cdfcb3868263ff8f09400",
            "54da48781893a7e49ad5aff4af300cd804a6b6279ab3ff3afb64491c85194aab",
            "760d58a606654f9f4400e8b38591356fbf6425aca26dc85244259ff2b19c41b9",
            "f96f3ca9ec1dde434da7d2d392b905ddf3d1f9af93d1af5950bd493f5aa731b4",
            "056df31bd267b6b90a079831aaf579be0a39013137aac6d404f518cfd4684064",
            "7e78bfe706ca4cf5e9c5453e9f7cfd2b8b4c8d169a44e55c88d4a9a7f9474241",
            "e221af44860018ab0856972e194cd934",
        ),
        server_payload: concat!(
            "02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf739",
            "88cfc79825df566dc5430b9a045a1200130100002e00330024001d00209d3c94",
            "0d89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b00",
            "020304",
        ),
        server_packet: concat!(
            "cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a",
            "5816b6394100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2493a1839b3",
            "dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84",
            "022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc4",
            "2158407dd074ee",
        ),
    };

    /// RFC 9369, Appendix A; hex copied by script from the published text.
    const RFC9369_A: Vectors = Vectors {
        version: 0x6b33_43cf,
        client_key: "8b1a0bc121284290a29e0971b5cd045d",
        client_iv: "91f73e2351d8fa91660e909f",
        client_hp: "45b95e15235d6f45a6b19cbcb0294ba9",
        server_key: "82db637861d55e1d011f19ea71d5d2a7",
        server_iv: "dd13c276499c0249d3310652",
        server_hp: "edf6d05c83121201b436e16877593c3a",
        client_frames: concat!(
            "060040f1010000ed0303ebf8fa56f12939b9584a3896472ec40bb863cfd3e868",
            "04fe3a47f06a2b69484c00000413011302010000c000000010000e00000b6578",
            "616d706c652e636f6dff01000100000a00080006001d00170018001000070005",
            "04616c706e000500050100000000003300260024001d00209370b2c9caa47fba",
            "baf4559fedba753de171fa71f50f1ce15d43e994ec74d748002b000302030400",
            "0d0010000e0403050306030203080408050806002d00020101001c0002400100",
            "3900320408ffffffffffffffff05048000ffff07048000ffff08011001048000",
            "75300901100f088394c8f03e51570806048000ffff",
        ),
        client_packet: concat!(
            "d76b3343cf088394c8f03e5157080000449ea0c95e82ffe67b6abcdb4298b485",
            "dd04de806071bf03dceebfa162e75d6c96058bdbfb127cdfcbf903388e99ad04",
            "9f9a3dd4425ae4d0992cfff18ecf0fdb5a842d09747052f17ac2053d21f57c5d",
            "250f2c4f0e0202b70785b7946e992e58a59ac52dea6774d4f03b55545243cf1a",
            "12834e3f249a78d395e0d18f4d766004f1a2674802a747eaa901c3f10cda5500",
            "cb9122faa9f1df66c392079a1b40f0de1c6054196a11cbea40afb6ef5253cd68",
            "18f6625efce3b6def6ba7e4b37a40f7732e093daa7d52190935b8da58976ff33",
            "12ae50b187c1433c0f028edcc4c2838b6a9bfc226ca4b4530e7a4ccee1bfa2a3",
            "d396ae5a3fb512384b2fdd851f784a65e03f2c4fbe11a53c7777c023462239dd",
            "6f7521a3f6c7d5dd3ec9b3f233773d4b46d23cc375eb198c63301c21801f6520",
            "bcfb7966fc49b393f0061d974a2706df8c4a9449f11d7f3d2dcbb90c6b877045",
            "636e7c0c0fe4eb0f697545460c806910d2c355f1d253bc9d2452aaa549e27a1f",
            "ac7cf4ed77f322e8fa894b6a83810a34b361901751a6f5eb65a0326e07de7c12",
            "16ccce2d0193f958bb3850a833f7ae432b65bc5a53975c155aa4bcb4f7b2c4e5",
            "4df16efaf6ddea94e2c50b4cd1dfe06017e0e9d02900cffe1935e0491d77ffb4",
            "fdf85290fdd893d577b1131a610ef6a5c32b2ee0293617a37cbb08b847741c3b",
            "8017c25ca9052ca1079d8b78aebd47876d330a30f6a8c6d61dd1ab5589329de7",
            "14d19d61370f8149748c72f132f0fc99f34d766c6938597040d8f9e2bb522ff9",
            "9c63a344d6a2ae8aa8e51b7b90a4a806105fcbca31506c446151adfeceb51b91",
            "abfe43960977c87471cf9ad4074d30e10d6a7f03c63bd5d4317f68ff325ba3bd",
            "80bf4dc8b52a0ba031758022eb025cdd770b44d6d6cf0670f4e990b22347a7db",
            "848265e3e5eb72dfe8299ad7481a408322cac55786e52f633b2fb6b614eaed18",
            "d703dd84045a274ae8bfa73379661388d6991fe39b0d93debb41700b41f90a15",
            "c4d526250235ddcd6776fc77bc97e7a417ebcb31600d01e57f32162a8560cacc",
            "7e27a096d37a1a86952ec71bd89a3e9a30a2a26162984d7740f81193e8238e61",
            "f6b5b984d4d3dfa033c1bb7e4f0037febf406d91c0dccf32acf423cfa1e70710",
            "10d3f270121b493ce85054ef58bada42310138fe081adb04e2bd901f2f13458b",
            "3d6758158197107c14ebb193230cd1157380aa79cae1374a7c1e5bbcb80ee23e",
            "06ebfde206bfb0fcbc0edc4ebec309661bdd908d532eb0c6adc38b7ca7331dce",
            "8dfce39ab71e7c32d318d136b6100671a1ae6a6600e3899f31f0eed19e3417d1",
            "34b90c9058f8632c798d4490da4987307cba922d61c39805d072b589bd52fdf1",
            "e86215c2d54e6670e07383a27bbffb5addf47d66aa85a0c6f9f32e59d85a44dd",
            "5d3b22dc2be80919b490437ae4f36a0ae55edf1d0b5cb4e9a3ecabee93dfc6e3",
            "8d209d0fa6536d27a5d6fbb17641cde27525d61093f1b28072d111b2b4ae5f89",
            "d5974ee12e5cf7d5da4d6a31123041f33e61407e76cffcdcfd7e19ba58cf4b53",
            "6f4c4938ae79324dc402894b44faf8afbab35282ab659d13c93f70412e85cb19",
            "9a37ddec600545473cfb5a05e08d0b209973b2172b4d21fb69745a262ccde96b",
            "a18b2faa745b6fe189cf772a9f84cbfc",
        ),
        server_payload: concat!(
            "02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf739",
            "88cfc79825df566dc5430b9a045a1200130100002e00330024001d00209d3c94",
            "0d89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b00",
            "020304",
        ),
        server_packet: concat!(
            "dc6b3343cf0008f067a5502a4262b5004075d92faaf16f05d8a4398c47089698",
            "baeea26b91eb761d9b89237bbf87263017915358230035f7fd3945d88965cf17",
            "f9af6e16886c61bfc703106fbaf3cb4cfa52382dd16a393e42757507698075b2",
            "c984c707f0a0812d8cd5a6881eaf21ceda98f4bd23f6fe1a3e2c43edd9ce7ca8",
            "4bed8521e2e140",
        ),
    };

    /// draft-ietf-quic-tls-29, Appendix A; hex copied by script from the published text.
    const DRAFT29_A: Vectors = Vectors {
        version: 0xff00_001d,
        client_key: "175257a31eb09dea9366d8bb79ad80ba",
        client_iv: "6b26114b9cba2b63a9e8dd4f",
        client_hp: "9ddd12c994c0698b89374a9c077a3077",
        server_key: "149d0b1662ab871fbe63c49b5e655a5d",
        server_iv: "bab2b12a4c76016ace47856d",
        server_hp: "c0c499a65a60024a18a250974ea01dfa",
        client_frames: concat!(
            "060040c4010000c003036660261ff947cea49cce6cfad687f457cf1b14531ba1",
            "4131a0e8f309a1d0b9c4000006130113031302010000910000000b0009000006",
            "736572766572ff01000100000a00140012001d00170018001901000101010201",
            "03010400230000003300260024001d00204cfdfcd178b784bf328cae793b136f",
            "2aedce005ff183d7bb1495207236647037002b0003020304000d0020001e0403",
            "05030603020308040805080604010501060102010402050206020202002d0002",
            "0101001c00024001",
        ),
        client_packet: concat!(
            "c5ff00001d088394c8f03e5157080000449e4a95245bfb66bc5f93032b7ddd89",
            "fe0ff15d9c4f7050fccdb71c1cd80512d4431643a53aafa1b0b518b44968b18b",
            "8d3e7a4d04c30b3ed9410325b2abb2dafb1c12f8b70479eb8df98abcaf95dd8f",
            "3d1c78660fbc719f88b23c8aef6771f3d50e10fdfb4c9d92386d44481b6c52d5",
            "9e5538d3d3942de9f13a7f8b702dc31724180da9df22714d01003fc5e3d165c9",
            "50e630b8540fbd81c9df0ee63f94997026c4f2e1887a2def79050ac2d86ba318",
            "e0b3adc4c5aa18bcf63c7cf8e85f569249813a2236a7e72269447cd1c755e451",
            "f5e77470eb3de64c8849d292820698029cfa18e5d66176fe6e5ba4ed18026f90",
            "900a5b4980e2f58e39151d5cd685b10929636d4f02e7fad2a5a458249f5c0298",
            "a6d53acbe41a7fc83fa7cc01973f7a74d1237a51974e097636b6203997f921d0",
            "7bc1940a6f2d0de9f5a11432946159ed6cc21df65c4ddd1115f86427259a196c",
            "7148b25b6478b0dc7766e1c4d1b1f5159f90eabc61636226244642ee148b464c",
            "9e619ee50a5e3ddc836227cad938987c4ea3c1fa7c75bbf88d89e9ada642b2b8",
            "8fe8107b7ea375b1b64889a4e9e5c38a1c896ce275a5658d250e2d76e1ed3a34",
            "ce7e3a3f383d0c996d0bed106c2899ca6fc263ef0455e74bb6ac1640ea7bfedc",
            "59f03fee0e1725ea150ff4d69a7660c5542119c71de270ae7c3ecfd1af2c4ce5",
            "51986949cc34a66b3e216bfe18b347e6c05fd050f85912db303a8f054ec23e38",
            "f44d1c725ab641ae929fecc8e3cefa5619df4231f5b4c009fa0c0bbc60bc75f7",
            "6d06ef154fc8577077d9d6a1d2bd9bf081dc783ece60111bea7da9e5a9748069",
            "d078b2bef48de04cabe3755b197d52b32046949ecaa310274b4aac0d008b1948",
            "c1082cdfe2083e386d4fd84c0ed0666d3ee26c4515c4fee73433ac703b690a9f",
            "7bf278a77486ace44c489a0c7ac8dfe4d1a58fb3a730b993ff0f0d61b4d89557",
            "831eb4c752ffd39c10f6b9f46d8db278da624fd800e4af85548a294c1518893a",
            "8778c4f6d6d73c93df200960104e062b388ea97dcf4016bced7f62b4f062cb6c",
            "04c20693d9a0e3b74ba8fe74cc01237884f40d765ae56a51688d985cf0ceaef4",
            "3045ed8c3f0c33bced08537f6882613acd3b08d665fce9dd8aa73171e2d3771a",
            "61dba2790e491d413d93d987e2745af29418e428be34941485c93447520ffe23",
            "1da2304d6a0fd5d07d0837220236966159bef3cf904d722324dd852513df39ae",
            "030d8173908da6364786d3c1bfcb19ea77a63b25f1e7fc661def480c5d00d444",
            "56269ebd84efd8e3a8b2c257eec76060682848cbf5194bc99e49ee75e4d0d254",
            "bad4bfd74970c30e44b65511d4ad0e6ec7398e08e01307eeeea14e46ccd87cf3",
            "6b285221254d8fc6a6765c524ded0085dca5bd688ddf722e2c0faf9d0fb2ce7a",
            "0c3f2cee19ca0ffba461ca8dc5d2c8178b0762cf67135558494d2a96f1a139f0",
            "edb42d2af89a9c9122b07acbc29e5e722df8615c343702491098478a389c9872",
            "a10b0c9875125e257c7bfdf27eef4060bd3d00f4c14fd3e3496c38d3c5d1a566",
            "8c39350effbc2d16ca17be4ce29f02ed969504dda2a8c6b9ff919e693ee79e09",
            "089316e7d1d89ec099db3b2b268725d888536a4b8bf9aee8fb43e82a4d919d48",
            "43b1ca70a2d8d3f725ead1391377dcc0",
        ),
        server_payload: concat!(
            "0d0000000018410a020000560303eefce7f7b37ba1d1632e96677825ddf73988",
            "cfc79825df566dc5430b9a045a1200130100002e00330024001d00209d3c940d",
            "89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b0002",
            "0304",
        ),
        server_packet: concat!(
            "caff00001d0008f067a5502a4262b5004074aaf2f007823a5d3a1207c86ee491",
            "32824f0465243d082d868b107a38092bc80528664cbf9456ebf27673fb5fa506",
            "1ab573c9f001b81da028a00d52ab00b15bebaa70640e106cf2acd043e9c6b441",
            "1c0a79637134d8993701fe779e58c2fe753d14b0564021565ea92e57bc6faf56",
            "dfc7a40870e6",
        ),
    };

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    fn put_varint(buf: &mut Vec<u8>, v: usize) {
        match v {
            0..=0x3f => buf.push(v as u8),
            0x40..=0x3fff => buf.extend((v as u16 | 0x4000).to_be_bytes()),
            _ => buf.extend((v as u32 | 0x8000_0000).to_be_bytes()),
        }
    }

    /// Header fields for `seal`, which builds Initial packets.
    struct Hdr<'a> {
        version: u32,
        dcid: &'a [u8],
        scid: &'a [u8],
        token: &'a [u8],
        pn: u64,
        pn_len: usize,
    }

    impl<'a> Hdr<'a> {
        fn initial(version: u32, dcid: &'a [u8], scid: &'a [u8], pn: u64) -> Self {
            Self { version, dcid, scid, token: &[], pn, pn_len: 2 }
        }
    }

    /// Builds a protected Initial packet with a 2-byte Length field
    /// (RFC 9001 §5.3, §5.4.1): the inverse of `Keys::open`. Returns the
    /// packet and its packet number offset.
    fn seal(h: &Hdr, frames: &[u8], keys: &Keys) -> (Vec<u8>, usize) {
        let bits = if h.version == VERSION_2 { 1 } else { 0 };
        let mut pkt = vec![0xc0 | bits << 4 | (h.pn_len as u8 - 1)];
        pkt.extend(h.version.to_be_bytes());
        pkt.push(h.dcid.len() as u8);
        pkt.extend(h.dcid);
        pkt.push(h.scid.len() as u8);
        pkt.extend(h.scid);
        put_varint(&mut pkt, h.token.len());
        pkt.extend(h.token);
        let mut payload = frames.to_vec();
        payload.resize(payload.len().max(4 - h.pn_len), 0);
        pkt.extend((0x4000 | (h.pn_len + payload.len() + TAG_LEN) as u16).to_be_bytes());
        let pn_offset = pkt.len();
        pkt.extend(&h.pn.to_be_bytes()[8 - h.pn_len..]);
        let mut nonce = keys.iv;
        for (n, p) in nonce[4..].iter_mut().zip(h.pn.to_be_bytes()) {
            *n ^= p;
        }
        let tag = Aes128Gcm::new(&keys.key.into())
            .encrypt_in_place_detached(&nonce.into(), &pkt, &mut payload)
            .unwrap();
        pkt.extend(payload);
        pkt.extend(tag);
        let sample = &pkt[pn_offset + 4..pn_offset + 4 + SAMPLE_LEN];
        let mut mask = aes::Block::clone_from_slice(sample);
        Aes128::new(&keys.hp.into()).encrypt_block(&mut mask);
        pkt[0] ^= mask[0] & 0x0f;
        for i in 0..h.pn_len {
            pkt[pn_offset + i] ^= mask[1 + i];
        }
        (pkt, pn_offset)
    }

    /// Checks keys, sealing, and decryption against Appendix A: the client's
    /// A.2 packet and the server's A.3 packet, byte for byte.
    fn check_appendix_a(v: &Vectors) {
        let dcid = unhex(RFC_DCID);
        let keys = InitialKeys::derive(v.version, &dcid).unwrap();
        for (k, key, iv, hp) in [
            (&keys.client, v.client_key, v.client_iv, v.client_hp),
            (&keys.server, v.server_key, v.server_iv, v.server_hp),
        ] {
            assert_eq!(k.key[..], unhex(key));
            assert_eq!(k.iv[..], unhex(iv));
            assert_eq!(k.hp[..], unhex(hp));
        }

        // A.2: one CRYPTO frame padded to a 1162-byte payload, packet number 2.
        let client_packet = unhex(v.client_packet);
        let mut client_plain = unhex(v.client_frames);
        client_plain.resize(1162, 0);
        let client_hdr = Hdr { pn: 2, pn_len: 4, ..Hdr::initial(v.version, &dcid, &[], 0) };
        let (sealed, pn_offset) = seal(&client_hdr, &client_plain, &keys.client);
        assert_eq!(sealed, client_packet);
        assert_eq!(keys.client.open(&client_packet, pn_offset), Some(client_plain.clone()));
        assert_eq!(client_plain[4], 0x01, "ClientHello");

        // A.3: the server's new connection ID, packet number 1 in 2 bytes.
        let server_packet = unhex(v.server_packet);
        let server_payload = unhex(v.server_payload);
        let scid_len = usize::from(server_packet[6]);
        let scid = &server_packet[7..7 + scid_len];
        let (sealed, pn_offset) = seal(&Hdr::initial(v.version, &[], scid, 1), &server_payload, &keys.server);
        assert_eq!(sealed, server_packet);
        assert_eq!(keys.server.open(&server_packet, pn_offset), Some(server_payload));

        // Any change to the protected bytes fails authentication.
        let mut broken = client_packet.clone();
        *broken.last_mut().unwrap() ^= 1;
        assert_eq!(keys.client.open(&broken, pn_offset_of(&client_packet)), None);
        assert_eq!(keys.client.open(&client_packet[..40], pn_offset_of(&client_packet)), None);
    }

    /// The packet number offset of a token-less Initial with a 2-byte Length.
    fn pn_offset_of(packet: &[u8]) -> usize {
        let dcid_len = usize::from(packet[5]);
        let scid_len = usize::from(packet[6 + dcid_len]);
        7 + dcid_len + scid_len + 1 + 2
    }

    #[test]
    fn rfc9001_appendix_a() {
        check_appendix_a(&RFC9001_A);
    }

    #[test]
    fn rfc9369_appendix_a() {
        check_appendix_a(&RFC9369_A);
    }

    #[test]
    fn draft29_appendix_a() {
        check_appendix_a(&DRAFT29_A);
    }

    #[test]
    fn versions_follow_zeek() {
        for version in [1, VERSION_2, 0xff00_0016, 0xff00_0022, 0xface_b001, 0xface_b013] {
            assert!(InitialKeys::derive(version, b"12345678").is_some(), "{version:#x}");
        }
        for version in [0, 2, 0xff00_0015, 0xff00_0023, 0xface_b000, 0xface_b014] {
            assert!(InitialKeys::derive(version, b"12345678").is_none(), "{version:#x}");
        }
        // Drafts 22, 23-28 and 29-32 have their own salts; 33, 34 use v1's.
        let client_key = |v| InitialKeys::derive(v, b"12345678").unwrap().client.key;
        assert_ne!(client_key(0xff00_0016), client_key(0xff00_0017));
        assert_eq!(client_key(0xff00_0017), client_key(0xface_b002));
        assert_eq!(client_key(0xff00_0016), client_key(0xface_b001));
        assert_eq!(client_key(0xff00_0021), client_key(1));
    }
}
