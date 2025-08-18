use base64::{Engine as _, engine::general_purpose};
use chrono;
use serde::{Deserialize, Serialize};

use pqc_kyber;
use pqcrypto_dilithium::dilithium5;

use crate::aes_crypto;
use pqcrypto_traits::sign::*;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorableKyberKeys {
    pub public_key: String,
    pub secret_key: String,
    pub algorithm: String,
    pub created_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorableDilithiumKeys {
    pub public_key: String,
    pub secret_key: String,
    pub algorithm: String,
    pub created_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PQCKeyPairStorable {
    pub identity: String,
    pub kyber_keys: StorableKyberKeys,
    pub dilithium_keys: StorableDilithiumKeys,
}

#[derive(Clone)]
pub struct PQCKeyPair {
    pub identity: String,
    pub kyber_keys: pqc_kyber::Keypair,
    pub dilithium_keys: (dilithium5::PublicKey, dilithium5::SecretKey),
}

impl PQCKeyPairStorable {
    pub fn new(identity: String) -> Self {
        // Generate Kyber key pair
        let mut rng = rand::thread_rng();
        let keys = pqc_kyber::keypair(&mut rng).unwrap();
        let kyber_keys = StorableKyberKeys {
            public_key: general_purpose::STANDARD.encode(keys.public),
            secret_key: general_purpose::STANDARD.encode(keys.secret),
            algorithm: "Kyber768".to_string(),
            created_at: chrono::Utc::now().timestamp() as u64,
        };

        // Generate dilithium key pair
        let (dilithium_public_key, dilithium_secret_key) = dilithium5::keypair();
        let dilithium_keys = StorableDilithiumKeys {
            public_key: general_purpose::STANDARD.encode(dilithium_public_key.as_bytes()),
            secret_key: general_purpose::STANDARD.encode(dilithium_secret_key.as_bytes()),
            algorithm: "Dilithium5".to_string(),
            created_at: chrono::Utc::now().timestamp() as u64,
        };

        PQCKeyPairStorable {
            identity,
            kyber_keys,
            dilithium_keys,
        }
    }
    pub fn get_pair(&self) -> PQCKeyPair {
        let identity = "central_authority".to_string();
        let kyber_keys = pqc_kyber::Keypair {
            public: general_purpose::STANDARD
                .decode(&self.kyber_keys.public_key)
                .unwrap()
                .try_into()
                .unwrap(),
            secret: general_purpose::STANDARD
                .decode(&self.kyber_keys.secret_key)
                .unwrap()
                .try_into()
                .unwrap(),
        };
        let dilithium_public_key = dilithium5::PublicKey::from_bytes(
            &general_purpose::STANDARD
                .decode(&self.dilithium_keys.public_key)
                .unwrap(),
        )
        .unwrap();
        let dilithium_secret_key = dilithium5::SecretKey::from_bytes(
            &general_purpose::STANDARD
                .decode(&self.dilithium_keys.secret_key)
                .unwrap(),
        )
        .unwrap();
        PQCKeyPair {
            identity,
            kyber_keys,
            dilithium_keys: (dilithium_public_key, dilithium_secret_key),
        }
    }
}

impl PQCKeyPair {
    pub fn encapsulate(&self) -> (aes_crypto::CipherText, aes_crypto::SharedSecret) {
        let mut rng = rand::thread_rng();
        let (cipher_text, shared_secret) =
            pqc_kyber::encapsulate(&self.kyber_keys.public, &mut rng).unwrap();

        (cipher_text, shared_secret)
    }
    pub fn decapsulate(&self, ciphertext: &aes_crypto::CipherText) -> aes_crypto::SharedSecret {
        pqc_kyber::decapsulate(ciphertext, &self.kyber_keys.secret).unwrap()
    }
}
