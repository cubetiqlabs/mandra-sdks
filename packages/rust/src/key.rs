use std::{fmt, sync::Arc, time::SystemTime};

use aws_lc_rs::{
    digest,
    encoding::{AsBigEndian, EcPrivateKeyBin},
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use serde_json::{Value, json};

use crate::{
    app::random,
    error::{Result, config},
    remote::now,
};

const STATEMENT_LIFE: u64 = 60; // seconds; it is used at once

/// A key pair of a program's own. The private half stays with the program; give
/// [`public_jwk`](Self::public_jwk) to Mandra, under Keys of the service account
/// or agent.
#[derive(Clone)]
pub struct OwnKey {
    pair: Arc<EcdsaKeyPair>,
    id: String,
}

/// The private half stays out of logs.
impl fmt::Debug for OwnKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OwnKey({})", self.id)
    }
}

impl OwnKey {
    /// Makes a key pair. Keep [`private_jwk`](Self::private_jwk) where you keep
    /// secrets.
    pub fn generate() -> Result<Self> {
        let pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING)
            .map_err(|_| config("this computer gives no random numbers"))?;
        Ok(Self::named(pair, None))
    }

    /// Reads what [`private_jwk`](Self::private_jwk) gave: a P-256 private key as
    /// a JWK.
    pub fn from_jwk(private: &str) -> Result<Self> {
        // The errors never say what it was.
        let jwk: Value =
            serde_json::from_str(private).map_err(|_| config("the private key is not a JWK"))?;
        let part = |name: &str| {
            let bytes = B64.decode(jwk[name].as_str()?).ok()?;
            (bytes.len() == 32).then_some(bytes)
        };
        let (true, true, Some(x), Some(y), Some(d)) = (
            jwk["kty"] == "EC",
            jwk["crv"] == "P-256",
            part("x"),
            part("y"),
            part("d"),
        ) else {
            return Err(config("the private key is not a P-256 private key"));
        };
        let public = [&[4][..], &x, &y].concat();
        let pair = EcdsaKeyPair::from_private_key_and_public_key(
            &ECDSA_P256_SHA256_FIXED_SIGNING,
            &d,
            &public,
        )
        .map_err(|_| config("the halves of the key do not belong together"))?;
        let id = jwk["kid"].as_str().filter(|id| !id.is_empty());
        Ok(Self::named(pair, id))
    }

    fn named(pair: EcdsaKeyPair, id: Option<&str>) -> Self {
        let mut key = Self {
            pair: Arc::new(pair),
            id: String::new(),
        };
        key.id = match id {
            Some(id) => id.to_owned(),
            None => {
                // The name of RFC 7638: these fields in this order.
                let (x, y) = key.point();
                let text = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
                B64.encode(digest::digest(&digest::SHA256, text.as_bytes()))
            }
        };
        key
    }

    fn point(&self) -> (String, String) {
        let public = self.pair.public_key().as_ref(); // 4, x, y
        (B64.encode(&public[1..33]), B64.encode(&public[33..]))
    }

    fn jwk(&self) -> Value {
        let (x, y) = self.point();
        json!({ "kty": "EC", "crv": "P-256", "x": x, "y": y, "kid": self.id, "use": "sig", "alg": "ES256" })
    }

    /// The whole pair as a JWK, for your secret store.
    pub fn private_jwk(&self) -> Result<String> {
        let d: EcPrivateKeyBin = self
            .pair
            .private_key()
            .as_be_bytes()
            .map_err(|_| config("the private key cannot be read"))?;
        let mut jwk = self.jwk();
        jwk["d"] = B64.encode(d.as_ref()).into();
        Ok(jwk.to_string())
    }

    /// The public half as a JWK, for Mandra. It is no secret.
    pub fn public_jwk(&self) -> String {
        self.jwk().to_string()
    }

    /// Signs who the program is, new each time (RFC 7523 and RFC 10070).
    pub(crate) fn statement(&self, id: &str, issuer: &str) -> Result<String> {
        let at = now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let head = json!({ "alg": "ES256", "typ": "client-authentication+jwt", "kid": self.id });
        let body = json!({
            "iss": id, "sub": id, "aud": issuer, "jti": random()?, "iat": at, "exp": at + STATEMENT_LIFE,
        });
        let text = format!(
            "{}.{}",
            B64.encode(head.to_string()),
            B64.encode(body.to_string())
        );
        let mac = self
            .pair
            .sign(&SystemRandom::new(), text.as_bytes())
            .map_err(|_| config("the key could not sign"))?;
        Ok(format!("{text}.{}", B64.encode(mac)))
    }
}
