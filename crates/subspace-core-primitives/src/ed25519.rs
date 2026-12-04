//! Ed25519 helpers

/// Small-order Ed25519 point encodings, with the sign bit clear.
///
/// Copied from libsodium's `ge25519_has_small_order` blacklist (ref10):
/// https://github.com/jedisct1/libsodium/blob/1.0.20/src/libsodium/crypto_core/ed25519/ref10/ed25519_ref10.c#L1073-L1127
const SMALL_ORDER_ED25519_ENCODINGS: [[u8; 32]; 7] = [
    // 0 (order 4)
    [0; 32],
    // 1 (order 1)
    [
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ],
    // 2707385501144840649318225287225658788936804267575313519463743609750303402022 (order 8)
    [
        0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98,
        0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53,
        0xfc, 0x05,
    ],
    // 55188659117513257062467267217118295137698188065244968500265048394206261417927 (order 8)
    [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67,
        0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac,
        0x03, 0x7a,
    ],
    // p-1 (order 2)
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    // p (order 4)
    [
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    // p+1 (order 1)
    [
        0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
];

/// Returns `true` when `encoded` is a small-order Ed25519 point encoding.
///
/// Ed25519 verification accepts small-order public keys. A signature under such a key can
/// verify for arbitrary data, so callers that verify Ed25519 signatures should reject these
/// encodings. The sign bit is masked before comparing, which also covers the sign-bit twin of
/// every table entry.
///
/// The argument is exactly 32 bytes because an Ed25519 public key is a 32-byte curve-point
/// encoding; callers convert first, so a wrong length is a compile error rather than a silent
/// pass.
pub fn is_small_order_ed25519_encoding(encoded: &[u8; 32]) -> bool {
    let mut encoding = *encoded;
    encoding[31] &= 0x7f;
    SMALL_ORDER_ED25519_ENCODINGS.contains(&encoding)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_all_zero_and_sign_bit_twin() {
        assert!(is_small_order_ed25519_encoding(&[0u8; 32]));

        let mut twin = [0u8; 32];
        twin[31] = 0x80;
        assert!(is_small_order_ed25519_encoding(&twin));
    }

    #[test]
    fn rejects_every_encoding_and_sign_bit_twin() {
        for encoding in SMALL_ORDER_ED25519_ENCODINGS {
            assert!(is_small_order_ed25519_encoding(&encoding));

            let mut twin = encoding;
            twin[31] |= 0x80;
            assert!(is_small_order_ed25519_encoding(&twin));
        }
    }

    #[test]
    fn accepts_ordinary_ed25519_and_sr25519_public_keys() {
        // RFC 8032 Ed25519 TEST 1 public key
        let ed25519_public: [u8; 32] =
            hex::decode("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
                .unwrap()
                .try_into()
                .unwrap();
        // Substrate dev account Alice (sr25519)
        let sr25519_public: [u8; 32] =
            hex::decode("d43593c715fdd31c61141abd04a99fd6822c8558854ccde39a5684e7a56da27d")
                .unwrap()
                .try_into()
                .unwrap();

        assert!(!is_small_order_ed25519_encoding(&ed25519_public));
        assert!(!is_small_order_ed25519_encoding(&sr25519_public));
    }
}
