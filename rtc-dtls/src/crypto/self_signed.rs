//! Self-signed certificates: rcgen writes them, a key of the crypto provider signs them.

use std::sync::Arc;

use crypto::{HashAlgorithm, PublicKeyEncoding, RTCCrypto, SignatureScheme, SigningKey};
use rcgen::{CertificateParams, KeyIdMethod, PublicKeyData};
use rustls::pki_types::CertificateDer;
use shared::error::*;

use crate::crypto::crypto_error;

/// The length of a serial number and of a key identifier made from a hash. RFC 5280 section
/// 4.1.2.2 allows a serial number no more, and RFC 7093 section 2 takes as much for an identifier.
const HASH_ID_LEN: usize = 20;

/// Writes the certificate that `params` describes and signs it with `signing_key`.
pub(crate) fn self_sign(
    params: &CertificateParams,
    scheme: SignatureScheme,
    signing_key: Arc<dyn SigningKey>,
) -> Result<CertificateDer<'static>> {
    let key = RcgenKey::new(scheme, signing_key)?;
    let certificate = params
        .self_signed(&key)
        .map_err(|error| Error::Other(error.to_string()))?;
    Ok(certificate.der().to_owned())
}

/// Fills in what rcgen would need a cryptographic backend of its own for: the serial number and,
/// for a certificate that has one, the key identifier. What the caller set stays.
///
/// The values are those rcgen itself makes with its default settings.
pub(crate) fn complete_params(
    params: &mut CertificateParams,
    scheme: SignatureScheme,
    signing_key: &Arc<dyn SigningKey>,
    crypto: &dyn RTCCrypto,
) -> Result<()> {
    let key = RcgenKey::new(scheme, signing_key.clone())?;
    let hash = |data: &[u8]| -> Result<Vec<u8>> {
        let mut hash = crypto
            .hash(HashAlgorithm::Sha256, data)
            .map_err(crypto_error)?;
        hash.truncate(HASH_ID_LEN);
        Ok(hash)
    };
    if params.serial_number.is_none() {
        let mut serial_number = hash(key.der_bytes())?;
        // A serial number is positive (RFC 5280 section 4.1.2.2).
        serial_number[0] &= 0x7f;
        params.serial_number = Some(serial_number.into());
    }
    if params.key_identifier_method == KeyIdMethod::PreSpecified(vec![]) {
        params.key_identifier_method =
            KeyIdMethod::PreSpecified(hash(&key.subject_public_key_info())?);
    }
    Ok(())
}

/// A key of the crypto provider, as rcgen takes it.
struct RcgenKey {
    scheme: SignatureScheme,
    algorithm: &'static rcgen::SignatureAlgorithm,
    signing_key: Arc<dyn SigningKey>,
    public_key: Vec<u8>,
}

impl RcgenKey {
    fn new(scheme: SignatureScheme, signing_key: Arc<dyn SigningKey>) -> Result<Self> {
        let algorithm = match scheme {
            SignatureScheme::Ed25519 => &rcgen::PKCS_ED25519,
            SignatureScheme::EcdsaP256Sha256 => &rcgen::PKCS_ECDSA_P256_SHA256,
            SignatureScheme::EcdsaP384Sha384 => &rcgen::PKCS_ECDSA_P384_SHA384,
            SignatureScheme::RsaPkcs1Sha256 => &rcgen::PKCS_RSA_SHA256,
            SignatureScheme::RsaPkcs1Sha384 => &rcgen::PKCS_RSA_SHA384,
            SignatureScheme::RsaPkcs1Sha512 => &rcgen::PKCS_RSA_SHA512,
            _ => {
                return Err(Error::Crypto(format!(
                    "certificate generation does not support {scheme:?}"
                )));
            }
        };
        if !signing_key.supports(scheme) {
            return Err(Error::Crypto(format!(
                "signing key does not support {scheme:?}"
            )));
        }
        let public_key = signing_key.public_key();
        let public_key = match public_key.encoding {
            PublicKeyEncoding::SubjectPublicKeyInfoDer => {
                use x509_parser::prelude::FromDer;
                let (remaining, subject_public_key_info) =
                    x509_parser::x509::SubjectPublicKeyInfo::from_der(public_key.bytes)
                        .map_err(|error| Error::Other(error.to_string()))?;
                if !remaining.is_empty() {
                    return Err(Error::Other(
                        "trailing bytes in SubjectPublicKeyInfo".to_owned(),
                    ));
                }
                subject_public_key_info.subject_public_key.data.to_vec()
            }
            PublicKeyEncoding::EcUncompressedPoint
            | PublicKeyEncoding::Ed25519Raw
            | PublicKeyEncoding::RsaPkcs1Der => public_key.bytes.to_vec(),
            _ => {
                return Err(Error::Crypto(format!(
                    "certificate generation does not support public-key encoding {:?}",
                    public_key.encoding
                )));
            }
        };
        Ok(Self {
            scheme,
            algorithm,
            signing_key,
            public_key,
        })
    }
}

impl PublicKeyData for RcgenKey {
    fn der_bytes(&self) -> &[u8] {
        &self.public_key
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        self.algorithm
    }
}

impl rcgen::SigningKey for RcgenKey {
    fn sign(&self, message: &[u8]) -> std::result::Result<Vec<u8>, rcgen::Error> {
        self.signing_key
            .sign(self.scheme, message)
            .map_err(|_| rcgen::Error::RemoteKeyError)
    }
}

#[cfg(all(test, any(feature = "crypto-ring", feature = "crypto-aws-lc-rs")))]
mod tests {
    use super::*;
    use rcgen::{BasicConstraints, IsCa};
    use x509_parser::extensions::ParsedExtension;

    fn signed(params: &mut CertificateParams) -> (Vec<u8>, Arc<dyn SigningKey>) {
        let provider = crypto::default_provider().unwrap();
        let scheme = SignatureScheme::EcdsaP256Sha256;
        let key = provider.crypto().generate_signing_key(scheme).unwrap();
        complete_params(params, scheme, &key, provider.crypto()).unwrap();
        let certificate = self_sign(params, scheme, key.clone()).unwrap();
        (certificate.to_vec(), key)
    }

    #[test]
    fn missing_identifiers_come_from_the_hash_of_the_key() {
        let mut params = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        // What rcgen starts from when it has no cryptography.
        params.key_identifier_method = KeyIdMethod::PreSpecified(vec![]);
        let (certificate, key) = signed(&mut params);

        let provider = crypto::default_provider().unwrap();
        let sha256 = |data: &[u8]| provider.crypto().hash(HashAlgorithm::Sha256, data).unwrap();
        let (_, parsed) = x509_parser::parse_x509_certificate(&certificate).unwrap();
        let mut serial_number = sha256(key.public_key().bytes)[..HASH_ID_LEN].to_vec();
        serial_number[0] &= 0x7f;
        assert_eq!(
            parsed.serial,
            x509_parser::num_bigint::BigUint::from_bytes_be(&serial_number)
        );
        let identifier = parsed
            .iter_extensions()
            .find_map(|extension| match extension.parsed_extension() {
                ParsedExtension::SubjectKeyIdentifier(identifier) => Some(identifier.0),
                _ => None,
            })
            .unwrap();
        assert_eq!(identifier, &sha256(parsed.public_key().raw)[..HASH_ID_LEN]);
    }

    #[test]
    fn identifiers_the_caller_set_stay() {
        let mut params = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
        params.serial_number = Some(vec![0x12, 0x34].into());
        params.key_identifier_method = KeyIdMethod::PreSpecified(vec![0x56]);
        let (certificate, _) = signed(&mut params);
        let (_, parsed) = x509_parser::parse_x509_certificate(&certificate).unwrap();
        assert_eq!(parsed.raw_serial(), [0x12, 0x34]);
        assert_eq!(
            params.key_identifier_method,
            KeyIdMethod::PreSpecified(vec![0x56])
        );
    }
}
