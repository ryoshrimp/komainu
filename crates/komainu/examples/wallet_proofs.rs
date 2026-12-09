//! Wallet-side helpers for trying a Credential Issuer locally: a holder key, DPoP proofs, and
//! Credential proofs. This is not a wallet implementation. `show` only decodes an SD-JWT; it
//! does not verify any signature.
//!
//! See `docs/credential-issuance.md` for the whole walkthrough.
//!
//! ```text
//! cargo run -q -p komainu --example wallet_proofs -- key > holder.pem
//! cargo run -q -p komainu --example wallet_proofs -- dpop --key holder.pem \
//!     --method POST --url http://localhost:8080/token
//! ```

use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use komainu::adapter_std::OsSecureRandom;
use komainu::application::port::SecureRandom;
use komainu::jose::jws::{self, SignOptions};
use komainu::jose::{Algorithm, Secret, SigningKey, dpop};
use serde_json::{Map, Value, json};

const USAGE: &str = "\
usage:
  wallet_proofs key
  wallet_proofs jwk --key FILE [--kid KID] [--alg ALG] [--use USE] [--private]
  wallet_proofs dpop --key FILE --method METHOD --url URL [--access-token TOKEN] [--nonce NONCE]
  wallet_proofs proof --key FILE --aud ISSUER --nonce C_NONCE [--iss CLIENT_ID]
  wallet_proofs show CREDENTIAL
note: show does not verify any signature";

#[derive(Debug)]
enum Error {
    Usage,
    Failure(String),
}

fn fail<T>(message: impl Into<String>) -> Result<T, Error> {
    Err(Error::Failure(message.into()))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(out) => {
            println!("{out}");
            ExitCode::SUCCESS
        }
        Err(Error::Usage) => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
        Err(Error::Failure(message)) => {
            eprintln!("error: {message}");
            ExitCode::from(1)
        }
    }
}

/// Parsed options: `values` for options that take a value, `flags` for the ones that do not.
struct Options {
    values: Vec<(String, String)>,
    flags: Vec<String>,
}

impl Options {
    fn parse(args: &[String], valued: &[&str], flags: &[&str]) -> Result<Self, Error> {
        let mut options = Options {
            values: Vec::new(),
            flags: Vec::new(),
        };
        let mut iter = args.iter();
        while let Some(arg) = iter.next() {
            if flags.contains(&arg.as_str()) {
                options.flags.push(arg.clone());
            } else if valued.contains(&arg.as_str()) {
                let value = iter.next().ok_or(Error::Usage)?;
                options.values.push((arg.clone(), value.clone()));
            } else {
                return Err(Error::Usage);
            }
        }
        Ok(options)
    }

    fn get(&self, name: &str) -> Option<&str> {
        self.values
            .iter()
            .rev()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    fn require(&self, name: &str) -> Result<&str, Error> {
        self.get(name).ok_or(Error::Usage)
    }

    fn flag(&self, name: &str) -> bool {
        self.flags.iter().any(|f| f == name)
    }
}

fn run(args: &[String]) -> Result<String, Error> {
    let Some((command, rest)) = args.split_first() else {
        return Err(Error::Usage);
    };
    match command.as_str() {
        "key" => {
            Options::parse(rest, &[], &[])?;
            let key = SigningKey::generate_es256().map_err(|e| Error::Failure(e.to_string()))?;
            let pem = key
                .to_pkcs8_pem()
                .map_err(|e| Error::Failure(e.to_string()))?;
            Ok(pem.expose_secret_ref().trim_end().to_owned())
        }
        "jwk" => {
            let o = Options::parse(rest, &["--key", "--kid", "--alg", "--use"], &["--private"])?;
            let key = load_key(o.require("--key")?)?;
            let mut jwk = public_jwk(&key)?;
            jwk.remove("use");
            jwk.remove("alg");
            if o.flag("--private") {
                jwk.insert("d".into(), json!(B64.encode(private_scalar(&key)?)));
            }
            for (option, member) in [("--kid", "kid"), ("--alg", "alg"), ("--use", "use")] {
                if let Some(value) = o.get(option) {
                    jwk.insert(member.into(), json!(value));
                }
            }
            Ok(Value::Object(jwk).to_string())
        }
        "dpop" => {
            let o = Options::parse(
                rest,
                &["--key", "--method", "--url", "--access-token", "--nonce"],
                &[],
            )?;
            let (key, method, url) = (
                load_key(o.require("--key")?)?,
                o.require("--method")?,
                o.require("--url")?,
            );
            let mut claims = json!({
                "jti": random_id(),
                "htm": method,
                "htu": url,
                "iat": now(),
            });
            if let Some(token) = o.get("--access-token") {
                claims["ath"] = json!(dpop::access_token_hash(token));
            }
            if let Some(nonce) = o.get("--nonce") {
                claims["nonce"] = json!(nonce);
            }
            sign(&claims, &key, "dpop+jwt")
        }
        "proof" => {
            let o = Options::parse(rest, &["--key", "--aud", "--nonce", "--iss"], &[])?;
            let (key, aud, nonce) = (
                load_key(o.require("--key")?)?,
                o.require("--aud")?,
                o.require("--nonce")?,
            );
            let mut claims = json!({ "aud": aud, "iat": now(), "nonce": nonce });
            if let Some(iss) = o.get("--iss") {
                claims["iss"] = json!(iss);
            }
            sign(&claims, &key, "openid4vci-proof+jwt")
        }
        "show" => match rest {
            [credential] if credential.starts_with('-') => Err(Error::Usage),
            [credential] => show(credential),
            _ => Err(Error::Usage),
        },
        _ => Err(Error::Usage),
    }
}

fn load_key(path: &str) -> Result<SigningKey, Error> {
    let pem = std::fs::read_to_string(path)
        .map_err(|e| Error::Failure(format!("cannot read {path}: {e}")))?;
    let key = SigningKey::from_pkcs8_pem(&Secret::new(pem))
        .map_err(|e| Error::Failure(format!("{path} is not a PKCS#8 private key: {e}")))?;
    if key.algorithm() != Algorithm::Es256 {
        return fail(format!("{path} is not an ES256 (P-256) key"));
    }
    Ok(key)
}

fn public_jwk(key: &SigningKey) -> Result<Map<String, Value>, Error> {
    match serde_json::from_str(&key.verifying_key().to_jwk()) {
        Ok(Value::Object(map)) => Ok(map),
        _ => fail("cannot build the JWK"),
    }
}

/// The 32-byte private scalar: the bytes after `04 20` in the PKCS#8 DER of a P-256 key.
fn private_scalar(key: &SigningKey) -> Result<Vec<u8>, Error> {
    let der = key
        .to_pkcs8_der()
        .map_err(|e| Error::Failure(e.to_string()))?;
    let der = der.expose_secret_ref();
    der.windows(2)
        .position(|w| w == [0x04, 0x20])
        .and_then(|i| der.get(i + 2..i + 34))
        .map(<[u8]>::to_vec)
        .ok_or_else(|| Error::Failure("cannot read the private key".into()))
}

fn random_id() -> String {
    let mut bytes = [0u8; 16];
    OsSecureRandom.fill_bytes(&mut bytes);
    B64.encode(bytes)
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn sign(claims: &Value, key: &SigningKey, typ: &str) -> Result<String, Error> {
    jws::sign(
        claims.to_string().as_bytes(),
        key,
        &SignOptions::new().typ(typ).embed_jwk(),
    )
    .map_err(|e| Error::Failure(e.to_string()))
}

fn decode_json(part: &str, what: &str) -> Result<Value, Error> {
    let bytes = B64
        .decode(part)
        .map_err(|_| Error::Failure(format!("{what} is not base64url")))?;
    serde_json::from_slice(&bytes).map_err(|_| Error::Failure(format!("{what} is not JSON")))
}

fn show(credential: &str) -> Result<String, Error> {
    let Some((jwt, rest)) = credential.split_once('~') else {
        return fail("not an SD-JWT: no `~` separator");
    };
    let mut segments = jwt.split('.');
    let (Some(header), Some(payload), Some(_signature), None) = (
        segments.next(),
        segments.next(),
        segments.next(),
        segments.next(),
    ) else {
        return fail("the issuer-signed JWT does not have three parts");
    };
    let mut disclosures = Vec::new();
    // The last element is empty, or a Key Binding JWT; both are ignored.
    let rest: Vec<&str> = rest.split('~').collect();
    for part in rest.iter().take(rest.len().saturating_sub(1)) {
        if !part.is_empty() {
            disclosures.push(decode_json(part, "a disclosure")?);
        }
    }
    let out = json!({
        "header": decode_json(header, "the JWT header")?,
        "payload": decode_json(payload, "the JWT payload")?,
        "disclosures": disclosures,
    });
    serde_json::to_string_pretty(&out).map_err(|e| Error::Failure(e.to_string()))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use komainu::jose::RsaKeySize;
    use komainu::jose::jws::VerifyOptions;

    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    /// A PEM file in the temp directory, removed on drop.
    struct TempPem(String);

    impl std::ops::Deref for TempPem {
        type Target = str;
        fn deref(&self) -> &str {
            &self.0
        }
    }

    impl Drop for TempPem {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    fn write_pem(pem: &str) -> TempPem {
        static N: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "wallet_proofs-{}-{}.pem",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::write(&path, pem).unwrap();
        TempPem(path.to_string_lossy().into_owned())
    }

    fn key_file() -> TempPem {
        write_pem(&run(&args(&["key"])).unwrap())
    }

    fn verify(token: &str, typ: &str) -> (Value, Value) {
        let v = jws::verify_embedded_jwk(token, &VerifyOptions::new().require_typ(typ)).unwrap();
        let claims = serde_json::from_slice(&v.payload).unwrap();
        (serde_json::from_str(&v.key.to_jwk()).unwrap(), claims)
    }

    fn dpop_args<'a>(key: &'a str, extra: &[&'a str]) -> Vec<String> {
        let mut a = vec![
            "dpop",
            "--key",
            key,
            "--method",
            "POST",
            "--url",
            "https://x.test/token",
        ];
        a.extend_from_slice(extra);
        args(&a)
    }

    #[test]
    fn dpop_verifies_with_and_without_ath() {
        let key = key_file();
        let (_, claims) = verify(&run(&dpop_args(&key, &[])).unwrap(), "dpop+jwt");
        assert_eq!(claims["htm"], "POST");
        assert_eq!(claims["htu"], "https://x.test/token");
        assert!(claims["iat"].is_u64() && claims["jti"].is_string());
        assert!(claims.get("ath").is_none() && claims.get("nonce").is_none());

        let a = dpop_args(&key, &["--access-token", "T", "--nonce", "n1"]);
        let (_, claims) = verify(&run(&a).unwrap(), "dpop+jwt");
        assert_eq!(claims["ath"], dpop::access_token_hash("T"));
        assert_eq!(claims["nonce"], "n1");
    }

    #[test]
    fn dpop_jti_differs() {
        let key = key_file();
        let jti = || verify(&run(&dpop_args(&key, &[])).unwrap(), "dpop+jwt").1["jti"].clone();
        assert_ne!(jti(), jti());
    }

    #[test]
    fn proof_verifies() {
        let key = key_file();
        let base = [
            "proof",
            "--key",
            &key,
            "--aud",
            "https://i.test",
            "--nonce",
            "cn",
        ];
        let (_, claims) = verify(&run(&args(&base)).unwrap(), "openid4vci-proof+jwt");
        assert_eq!(claims["aud"], "https://i.test");
        assert_eq!(claims["nonce"], "cn");
        assert!(claims.get("iss").is_none());
        let mut with_iss = base.to_vec();
        with_iss.extend(["--iss", "client"]);
        let (_, claims) = verify(&run(&args(&with_iss)).unwrap(), "openid4vci-proof+jwt");
        assert_eq!(claims["iss"], "client");
    }

    #[test]
    fn jwk_members() {
        let key = key_file();
        let (header_jwk, _) = verify(&run(&dpop_args(&key, &[])).unwrap(), "dpop+jwt");
        let plain: Value =
            serde_json::from_str(&run(&args(&["jwk", "--key", &key])).unwrap()).unwrap();
        let members: Vec<&str> = plain
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(members.len(), 4);
        for m in ["kty", "crv", "x", "y"] {
            assert!(members.contains(&m));
        }
        assert_eq!(
            (&plain["x"], &plain["y"]),
            (&header_jwk["x"], &header_jwk["y"])
        );

        let out = run(&args(&[
            "jwk",
            "--key",
            &key,
            "--private",
            "--kid",
            "k1",
            "--alg",
            "ECDH-ES",
            "--use",
            "enc",
        ]))
        .unwrap();
        let jwk: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(jwk["kty"], "EC");
        assert_eq!(jwk["crv"], "P-256");
        assert_eq!((&jwk["x"], &jwk["y"]), (&header_jwk["x"], &header_jwk["y"]));
        assert_eq!(B64.decode(jwk["d"].as_str().unwrap()).unwrap().len(), 32);
        assert_eq!(jwk["kid"], "k1");
        assert_eq!(jwk["alg"], "ECDH-ES");
        assert_eq!(jwk["use"], "enc");
        assert_eq!(jwk.as_object().unwrap().len(), 8);
    }

    #[test]
    fn show_decodes_sd_jwt() {
        let enc = |v: &Value| B64.encode(v.to_string());
        let header = json!({"alg": "ES256", "typ": "dc+sd-jwt"});
        let payload = json!({"iss": "https://i.test", "_sd": ["h"]});
        let d3 = json!(["salt", "family_name", "Doe"]);
        let d2 = json!(["salt2", "NL"]);
        let sd_jwt = format!(
            "{}.{}.sig~{}~{}~",
            enc(&header),
            enc(&payload),
            enc(&d3),
            enc(&d2)
        );
        let out: Value = serde_json::from_str(&run(&args(&["show", &sd_jwt])).unwrap()).unwrap();
        assert_eq!(out["header"], header);
        assert_eq!(out["payload"], payload);
        assert_eq!(out["disclosures"], json!([d3, d2]));
        assert!(matches!(
            run(&args(&["show", "a.b.c"])),
            Err(Error::Failure(_))
        ));
    }

    #[test]
    fn usage_errors() {
        let key = key_file();
        for a in [
            vec![],
            vec!["nope"],
            vec!["show", "--help"],
            vec!["--help"],
            vec!["dpop", "--key", &key],
            vec!["dpop", "--key"],
            vec!["jwk"],
            vec!["key", "--extra"],
        ] {
            assert!(matches!(run(&args(&a)), Err(Error::Usage)), "{a:?}");
        }
    }

    #[test]
    fn rsa_key_is_a_failure() {
        let rsa = SigningKey::generate_rsa(RsaKeySize::Bits2048).unwrap();
        let path = write_pem(rsa.to_pkcs8_pem().unwrap().expose_secret_ref());
        let a = dpop_args(&path, &[]);
        assert!(matches!(run(&a), Err(Error::Failure(_))));
    }
}
