use crate::{DerVec, SignatureVerificationRequest, TbsCertificate, Validity};
use sp_core::U256;
use std::sync::Arc;
use subspace_core_primitives::ed25519::is_small_order_ed25519_encoding;
use x509_parser::der_parser::asn1_rs::BitString;
use x509_parser::oid_registry::OID_SIG_ED25519;
use x509_parser::prelude::{AlgorithmIdentifier, FromDer, SubjectPublicKeyInfo};

/// Host function trait for Certificate registration
pub trait HostFunctions: Send + Sync {
    fn verify_signature(&self, req: SignatureVerificationRequest) -> Option<()>;
    fn decode_tbs_certificate(&self, certificate: DerVec) -> Option<TbsCertificate>;
}

sp_externalities::decl_extension! {
    pub struct HostFunctionExtension(Arc<dyn HostFunctions>);
}

impl HostFunctionExtension {
    /// Create a new instance of [`HostFunctionExtension`].
    pub fn new(inner: Arc<dyn HostFunctions>) -> Self {
        Self(inner)
    }
}

/// Implementation of host functions for Certificate registry.
#[derive(Default)]
pub struct HostFunctionsImpl;

impl HostFunctions for HostFunctionsImpl {
    fn verify_signature(&self, req: SignatureVerificationRequest) -> Option<()> {
        verify_signature(req)
    }

    fn decode_tbs_certificate(&self, certificate: DerVec) -> Option<TbsCertificate> {
        decode_tbs_certificate(certificate)
    }
}

pub(crate) fn decode_tbs_certificate(certificate: DerVec) -> Option<TbsCertificate> {
    let (_, tbs_certificate) =
        x509_parser::certificate::TbsCertificate::from_der(certificate.as_ref()).ok()?;
    let serial = U256::from_big_endian(&tbs_certificate.serial.to_bytes_be());
    let validity = Validity::try_from(tbs_certificate.validity).ok()?;
    let subject_common_name = tbs_certificate
        .subject
        .iter_common_name()
        .next()
        .map(|cn| cn.attr_value().as_bytes().to_vec())?;

    Some(TbsCertificate {
        serial,
        subject_common_name,
        subject_public_key_info: tbs_certificate.subject_pki.raw.to_vec().into(),
        validity,
    })
}

pub(crate) fn verify_signature(req: SignatureVerificationRequest) -> Option<()> {
    let SignatureVerificationRequest {
        public_key_info,
        signature_algorithm,
        data,
        signature,
    } = req;

    let (_, public_key_info) = SubjectPublicKeyInfo::from_der(public_key_info.as_ref()).ok()?;
    let (_, signature_algorithm) =
        AlgorithmIdentifier::from_der(signature_algorithm.as_ref()).ok()?;

    // Ed25519 verification accepts small-order public keys, so a signature under one of them
    // can verify for arbitrary data. Reject those signers; RSA and ECDSA are left untouched.
    // An Ed25519 public key is exactly 32 bytes; anything else is not one and cannot be a
    // small-order encoding, so only a 32-byte value is checked.
    if signature_algorithm.algorithm == OID_SIG_ED25519
        && <&[u8; 32]>::try_from(public_key_info.subject_public_key.data.as_ref())
            .is_ok_and(is_small_order_ed25519_encoding)
    {
        return None;
    }

    let signature = BitString::new(0, &signature);
    x509_parser::verify::verify_signature(&public_key_info, &signature_algorithm, &signature, &data)
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use sp_core::{Pair as _, ed25519, sr25519};

    const ED25519_ALGORITHM: [u8; 7] = [0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70];

    fn ed25519_spki(public_key: &[u8; 32]) -> DerVec {
        let mut der = vec![
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
        ];
        der.extend_from_slice(public_key);
        der.into()
    }

    fn request(
        public_key: &[u8; 32],
        data: Vec<u8>,
        signature: Vec<u8>,
    ) -> SignatureVerificationRequest {
        SignatureVerificationRequest {
            public_key_info: ed25519_spki(public_key),
            signature_algorithm: ED25519_ALGORITHM.to_vec().into(),
            data,
            signature,
        }
    }

    /// R = identity, S = 0. Accepts under the identity key for any message and under other
    /// small-order keys for a share of messages.
    fn forged_signature() -> Vec<u8> {
        let mut signature = vec![0u8; 64];
        signature[0] = 0x01;
        signature
    }

    fn ring_verifies(req: &SignatureVerificationRequest) -> bool {
        let (_, public_key_info) =
            SubjectPublicKeyInfo::from_der(req.public_key_info.as_ref()).unwrap();
        let (_, signature_algorithm) =
            AlgorithmIdentifier::from_der(req.signature_algorithm.as_ref()).unwrap();
        let signature = BitString::new(0, &req.signature);
        x509_parser::verify::verify_signature(
            &public_key_info,
            &signature_algorithm,
            &signature,
            &req.data,
        )
        .is_ok()
    }

    #[test]
    fn rejects_identity_ed25519_signer_that_ring_accepts() {
        let identity = {
            let mut key = [0u8; 32];
            key[0] = 0x01;
            key
        };
        let req = request(
            &identity,
            b"auto-id certificate".to_vec(),
            forged_signature(),
        );

        // Control: the underlying X.509 verifier accepts this forgery, so only the new
        // small-order check can reject it.
        assert!(ring_verifies(&req));

        assert_eq!(verify_signature(req), None);
    }

    #[test]
    fn rejects_non_zero_torsion_point_signer() {
        // p - 1, an order-2 point. Non-zero, so a non-zero-sender check would not catch it.
        let mut order_two = [0xff; 32];
        order_two[0] = 0xec;
        order_two[31] = 0x7f;

        let first_accepting = (0..1024u64)
            .map(|i| i.to_le_bytes().to_vec())
            .find_map(|data| {
                let req = request(&order_two, data, forged_signature());
                if ring_verifies(&req) {
                    assert_eq!(verify_signature(req), None);
                    Some(())
                } else {
                    None
                }
            });

        assert!(
            first_accepting.is_some(),
            "expected the forged signature to verify for some message under the order-2 key"
        );
    }

    #[test]
    fn accepts_ordinary_ed25519_signer_and_rejects_forgery() {
        let pair = ed25519::Pair::from_seed(&[7u8; 32]);
        let public_key = pair.public().to_raw();
        let data = b"auto-id certificate".to_vec();
        let signature = pair.sign(&data).to_raw().to_vec();

        assert_eq!(
            verify_signature(request(&public_key, data.clone(), signature)),
            Some(())
        );

        // The forged (R = identity, S = 0) signature does not verify under a real key.
        assert_eq!(
            verify_signature(request(&public_key, data, forged_signature())),
            None
        );
    }

    #[test]
    fn rejects_all_zero_and_sign_bit_twin() {
        assert!(is_small_order_ed25519_encoding(&[0u8; 32]));

        let mut twin = [0u8; 32];
        twin[31] = 0x80;
        assert!(is_small_order_ed25519_encoding(&twin));
    }

    #[test]
    fn accepts_ordinary_ed25519_and_sr25519_public_keys() {
        let ed25519_public = ed25519::Pair::from_seed(&[7u8; 32]).public();
        let sr25519_public = sr25519::Pair::from_seed(&[9u8; 32]).public();

        assert!(!is_small_order_ed25519_encoding(&ed25519_public.to_raw()));
        assert!(!is_small_order_ed25519_encoding(&sr25519_public.to_raw()));
    }
}
