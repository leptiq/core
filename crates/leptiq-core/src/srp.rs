//! SRP modulus handling and server-side proof verification (via `proton-srp`).

use base64::{Engine, engine::general_purpose::STANDARD};
use proton_srp::{
    RawSRPModulus, ServerClientProof, ServerClientVerifier, ServerEphemeral, ServerInteraction,
    ServerInteractionState,
};
use zeroize::Zeroizing;

/// Fails unless `signed` is a clearsigned message with a valid signature by
/// `armored_key`.
fn check_signature(signed: &str, armored_key: &str) -> anyhow::Result<()> {
    use pgp::composed::{CleartextSignedMessage, Deserializable, SignedPublicKey};
    let (key, _) = SignedPublicKey::from_string(armored_key)
        .map_err(|e| anyhow::anyhow!("srp_modulus_key_file: not an armored public key: {e}"))?;
    let (msg, _) = CleartextSignedMessage::from_string(signed)
        .map_err(|e| anyhow::anyhow!("srp_modulus_file: not a clearsigned message: {e}"))?;
    if msg.verify(&key).is_ok() || key.public_subkeys.iter().any(|k| msg.verify(k).is_ok()) {
        Ok(())
    } else {
        anyhow::bail!("srp_modulus_file is not signed by the key in srp_modulus_key_file")
    }
}

/// The publicly known 2048-bit SRP modulus, clearsigned by Proton's modulus key.
/// Official clients verify this signature, so serving it means clients need no
/// key patching. The modulus is public, so reusing it is not a security issue.
pub const DEFAULT_SIGNED_MODULUS: &str = "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\nW2z5HBi8RvsfYzZTS7qBaUxxPhsfHJFZpu3Kd6s1JafNrCCH9rfvPLrfuqocxWPgWDH2R8neK7PkNvjxto9TStuY5z7jAzWRvFWN9cQhAKkdWgy0JY6ywVn22+HFpF4cYesHrqFIKUPDMSSIlWjBVmEJZ/MusD44ZT29xcPrOqeZvwtCffKtGAIjLYPZIEbZKnDM1Dm3q2K/xS5h+xdhjnndhsrkwm9U9oyA2wxzSXFL+pdfj2fOdRwuR5nW0J2NFrq3kJjkRmpO/Genq1UW+TEknIWAb6VzJJJA244K/H8cnSx2+nSNZO3bbo6Ys228ruV9A8m6DhxmS+bihN3ttQ==\n-----BEGIN PGP SIGNATURE-----\nVersion: ProtonMail\nComment: https://protonmail.com\n\nwl4EARYIABAFAlwB1j0JEDUFhcTpUY8mAAD8CgEAnsFnF4cF0uSHKkXa1GIa\nGO86yMV4zDZEZcDSJo0fgr8A/AlupGN9EdHlsrZLmTA1vhIx+rOgxdEff28N\nkvNM7qIK\n=q6vu\n-----END PGP SIGNATURE-----";

pub struct SrpModulus {
    pub id: String,
    pub signed: String,
    /// The armored key that signed a custom modulus (`None` for Proton's).
    signing_key: Option<String>,
    raw_b64: String,
}

pub struct Challenge {
    pub server_ephemeral: String,
    pub server_secret: String,
}

impl SrpModulus {
    /// Loads Proton's modulus, or a custom clearsigned modulus together with
    /// the public key that signed it (checked here, so clients that trust the
    /// key can verify the modulus).
    pub fn load(path: Option<&str>, key_path: Option<&str>) -> anyhow::Result<Self> {
        let (signed, signing_key) = match (path, key_path) {
            (None, None) => (DEFAULT_SIGNED_MODULUS.to_string(), None),
            (Some(p), Some(k)) => {
                let signed = std::fs::read_to_string(p)?.replace("\r\n", "\n");
                let key = std::fs::read_to_string(k)?;
                check_signature(&signed, &key)?;
                (signed, Some(key.trim().to_string()))
            }
            (Some(_), None) => anyhow::bail!(
                "srp_modulus_file needs srp_modulus_key_file: the public key that signed it"
            ),
            (None, Some(_)) => {
                anyhow::bail!("srp_modulus_key_file is set without srp_modulus_file")
            }
        };
        let raw = RawSRPModulus::new_with_pgp_modulus(&signed)
            .map_err(|e| anyhow::anyhow!("invalid SRP modulus: {e:?}"))?;
        let raw_b64 = raw.encode_b64();
        // Stable ID derived from the modulus itself.
        let id = crate::util::sha256_hex(&raw_b64)[..32].to_string();
        Ok(Self {
            id,
            signed,
            signing_key,
            raw_b64,
        })
    }

    /// The armored public key of a custom modulus, for server discovery.
    pub fn custom_signing_key(&self) -> Option<&str> {
        self.signing_key.as_deref()
    }

    fn raw(&self) -> RawSRPModulus {
        RawSRPModulus::new(&self.raw_b64).expect("validated at load")
    }

    /// Starts a login: computes B for the stored verifier.
    pub fn challenge(&self, verifier_b64: &str) -> Result<Challenge, proton_srp::SRPError> {
        let verifier = ServerClientVerifier::new(verifier_b64)?;
        let mut server = ServerInteraction::new(&self.raw(), &verifier)?;
        let eph = server.generate_challenge();
        let state = server.state();
        Ok(Challenge {
            server_ephemeral: eph.encode_b64(),
            server_secret: STANDARD.encode(&*state.server_ephemeral_secret),
        })
    }

    /// Verifies the client proof; returns the base64 server proof on success.
    pub fn verify(
        &self,
        verifier_b64: &str,
        challenge: &Challenge,
        client_ephemeral: &str,
        client_proof: &str,
    ) -> Option<String> {
        let verifier = ServerClientVerifier::new(verifier_b64).ok()?;
        let eph_bytes: [u8; 256] = STANDARD
            .decode(&challenge.server_ephemeral)
            .ok()?
            .try_into()
            .ok()?;
        let state = ServerInteractionState {
            server_ephemeral: Some(ServerEphemeral(eph_bytes)),
            server_ephemeral_secret: Zeroizing::new(
                STANDARD.decode(&challenge.server_secret).ok()?,
            ),
        };
        let mut server = ServerInteraction::restore(&self.raw(), &verifier, &state).ok()?;
        let proof = ServerClientProof::new(client_ephemeral, client_proof).ok()?;
        server.verify_proof(&proof).ok().map(|p| p.encode_b64())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pgp::composed::{
        ArmorOptions, CleartextSignedMessage, KeyType, SecretKeyParamsBuilder, SignedSecretKey,
    };
    use pgp::types::Password;

    fn key(name: &str) -> SignedSecretKey {
        SecretKeyParamsBuilder::default()
            .key_type(KeyType::Ed25519Legacy)
            .can_certify(true)
            .can_sign(true)
            .primary_user_id(format!("{name} <{name}@example.test>"))
            .build()
            .unwrap()
            .generate(rand::thread_rng())
            .unwrap()
    }

    /// Proton's modulus, re-signed by `key`.
    fn resigned_modulus(key: &SignedSecretKey) -> String {
        let body = DEFAULT_SIGNED_MODULUS.lines().nth(3).unwrap();
        CleartextSignedMessage::sign(
            rand::thread_rng(),
            body,
            &key.primary_key,
            &Password::empty(),
        )
        .unwrap()
        .to_armored_string(ArmorOptions::default())
        .unwrap()
    }

    fn write(dir: &tempfile::TempDir, name: &str, content: &str) -> String {
        let path = dir.path().join(name);
        std::fs::write(&path, content).unwrap();
        path.display().to_string()
    }

    #[test]
    fn custom_modulus_needs_its_signing_key() {
        let dir = tempfile::tempdir().unwrap();
        let signer = key("signer");
        let modulus = write(&dir, "modulus.asc", &resigned_modulus(&signer));
        let public = signer
            .to_public_key()
            .to_armored_string(ArmorOptions::default())
            .unwrap();
        let good = write(&dir, "good.asc", &public);
        let other = key("other")
            .to_public_key()
            .to_armored_string(ArmorOptions::default())
            .unwrap();
        let bad = write(&dir, "bad.asc", &other);

        let loaded = SrpModulus::load(Some(&modulus), Some(&good)).unwrap();
        assert_eq!(loaded.custom_signing_key(), Some(public.trim()));
        assert_eq!(loaded.id, SrpModulus::load(None, None).unwrap().id);

        assert!(SrpModulus::load(Some(&modulus), Some(&bad)).is_err());
        assert!(SrpModulus::load(Some(&modulus), None).is_err());
        assert!(SrpModulus::load(None, Some(&good)).is_err());
        assert_eq!(
            SrpModulus::load(None, None).unwrap().custom_signing_key(),
            None
        );
    }
}
