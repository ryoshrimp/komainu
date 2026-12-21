//! Client-side helpers for trying a FAPI 2.0 authorization server and resource server locally:
//! a client key and its JWK Set, a `private_key_jwt` assertion, DPoP proofs, a Request Object,
//! HTTP message signatures for a request, and a check of a JWT the server returned. This is not
//! a client implementation.
//!
//! See `docs/fapi2.md` for the whole walkthrough.
//!
//! ```text
//! cargo run -q -p komainu --example fapi_client --features http-signatures -- key > client.pem
//! cargo run -q -p komainu --example fapi_client --features http-signatures -- \
//!     assertion --key client.pem --client-id my-client --aud http://localhost:8080
//! ```

use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64};
use komainu::adapter_std::OsSecureRandom;
use komainu::application::port::SecureRandom;
use komainu::jose::jws::{self, SignOptions, VerifyOptions};
use komainu::jose::{Algorithm, CertificateChain, JwkSet, Secret, SigningKey, dpop};
use komainu::resource_server::http_signatures::RequestSigner;
use serde_json::{Map, Value, json};

const USAGE: &str = "\
usage:
  fapi_client key
  fapi_client jwks --key FILE [--cert FILE]
  fapi_client assertion --key FILE --client-id ID --aud ISSUER
  fapi_client dpop --key FILE --method METHOD --url URL [--access-token TOKEN] [--nonce NONCE]
  fapi_client request-object --key FILE --client-id ID --aud ISSUER [--param NAME=VALUE]...
  fapi_client verify --jwks FILE --iss ISSUER --aud CLIENT_ID JWT
  fapi_client sign-request --key FILE --method METHOD --url URL [--header 'NAME: VALUE']... [--body FILE]";

/// Claims that `request-object` sets itself, so `--param` may not name them.
const REQUEST_OBJECT_CLAIMS: [&str; 7] = ["iss", "client_id", "aud", "iat", "nbf", "exp", "jti"];
/// `verify` accepts an `iat` this far from now when the JWT has no `exp`.
const IAT_WINDOW: u64 = 60;

#[derive(Debug)]
enum Error {
    Usage,
    Failure(String),
}

fn fail<T>(message: impl Into<String>) -> Result<T, Error> {
    Err(Error::Failure(message.into()))
}

fn failure(error: impl std::fmt::Display) -> Error {
    Error::Failure(error.to_string())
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

/// Parsed options, in the order given. Every option takes a value.
struct Options(Vec<(String, String)>);

impl Options {
    fn parse(args: &[String], valued: &[&str]) -> Result<Self, Error> {
        let mut options = Vec::new();
        let mut iter = args.iter();
        while let Some(arg) = iter.next() {
            if !valued.contains(&arg.as_str()) {
                return Err(Error::Usage);
            }
            options.push((arg.clone(), iter.next().ok_or(Error::Usage)?.clone()));
        }
        Ok(Self(options))
    }

    /// The last value given for `name`.
    fn get(&self, name: &str) -> Option<&str> {
        self.all(name).last().copied()
    }

    fn all(&self, name: &str) -> Vec<&str> {
        self.0
            .iter()
            .filter(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
            .collect()
    }

    fn require(&self, name: &str) -> Result<&str, Error> {
        self.get(name).ok_or(Error::Usage)
    }
}

fn run(args: &[String]) -> Result<String, Error> {
    let Some((command, rest)) = args.split_first() else {
        return Err(Error::Usage);
    };
    match command.as_str() {
        "key" => {
            Options::parse(rest, &[])?;
            let key = SigningKey::generate_es256().map_err(failure)?;
            let pem = key.to_pkcs8_pem().map_err(failure)?;
            Ok(pem.expose_secret_ref().trim_end().to_owned())
        }
        "jwks" => {
            let o = Options::parse(rest, &["--key", "--cert"])?;
            jwks(&load_key(o.require("--key")?)?, o.get("--cert"))
        }
        "assertion" => {
            let o = Options::parse(rest, &["--key", "--client-id", "--aud"])?;
            let (key, client_id, aud) = (
                load_key(o.require("--key")?)?,
                o.require("--client-id")?,
                o.require("--aud")?,
            );
            let iat = now();
            let claims = json!({
                "iss": client_id,
                "sub": client_id,
                "aud": aud,
                "iat": iat,
                "exp": iat + 60,
                "jti": random_id(),
            });
            sign(&claims, &key, None)
        }
        "dpop" => {
            let o = Options::parse(
                rest,
                &["--key", "--method", "--url", "--access-token", "--nonce"],
            )?;
            // A DPoP proof carries the public key in `jwk`, not a `kid`.
            let (key, method, url) = (
                load_key_plain(o.require("--key")?)?,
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
            jws::sign(
                claims.to_string().as_bytes(),
                &key,
                &SignOptions::new().typ("dpop+jwt").embed_jwk(),
            )
            .map_err(failure)
        }
        "request-object" => {
            let o = Options::parse(rest, &["--key", "--client-id", "--aud", "--param"])?;
            let (key, client_id, aud) = (
                load_key(o.require("--key")?)?,
                o.require("--client-id")?,
                o.require("--aud")?,
            );
            let iat = now();
            let mut claims = Map::new();
            for param in o.all("--param") {
                let (name, value) = param.split_once('=').ok_or(Error::Usage)?;
                if REQUEST_OBJECT_CLAIMS.contains(&name) || claims.contains_key(name) {
                    return Err(Error::Usage);
                }
                claims.insert(name.to_owned(), json!(value));
            }
            for (name, value) in [
                ("iss", json!(client_id)),
                ("client_id", json!(client_id)),
                ("aud", json!(aud)),
                ("iat", json!(iat)),
                ("nbf", json!(iat)),
                ("exp", json!(iat + 300)),
                ("jti", json!(random_id())),
            ] {
                claims.insert(name.to_owned(), value);
            }
            sign(&Value::Object(claims), &key, Some("oauth-authz-req+jwt"))
        }
        "verify" => {
            let Some((token, options)) = rest.split_last() else {
                return Err(Error::Usage);
            };
            if token.starts_with('-') {
                return Err(Error::Usage);
            }
            let o = Options::parse(options, &["--jwks", "--iss", "--aud"])?;
            verify(
                o.require("--jwks")?,
                o.require("--iss")?,
                o.require("--aud")?,
                token,
            )
        }
        "sign-request" => {
            let o = Options::parse(rest, &["--key", "--method", "--url", "--header", "--body"])?;
            sign_request(&o)
        }
        _ => Err(Error::Usage),
    }
}

/// The key without a `kid`.
fn load_key_plain(path: &str) -> Result<SigningKey, Error> {
    let pem = std::fs::read_to_string(path)
        .map_err(|e| Error::Failure(format!("cannot read {path}: {e}")))?;
    let key = SigningKey::from_pkcs8_pem(&Secret::new(pem))
        .map_err(|e| Error::Failure(format!("{path} is not a PKCS#8 private key: {e}")))?;
    if key.algorithm() != Algorithm::Es256 {
        return fail(format!("{path} is not an ES256 (P-256) key"));
    }
    Ok(key)
}

/// The key with its JWK thumbprint as the `kid`.
fn load_key(path: &str) -> Result<SigningKey, Error> {
    load_key_plain(path).map(SigningKey::with_thumbprint_kid)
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

fn sign(claims: &Value, key: &SigningKey, typ: Option<&str>) -> Result<String, Error> {
    let mut options = SignOptions::new();
    if let Some(typ) = typ {
        options = options.typ(typ);
    }
    jws::sign(claims.to_string().as_bytes(), key, &options).map_err(failure)
}

fn jwks(key: &SigningKey, cert: Option<&str>) -> Result<String, Error> {
    let public = key.verifying_key();
    let Ok(Value::Object(mut jwk)) = serde_json::from_str::<Value>(&public.to_jwk()) else {
        return fail("cannot build the JWK");
    };
    jwk.insert("alg".into(), json!("ES256"));
    jwk.insert("use".into(), json!("sig"));
    if let Some(path) = cert {
        let text = std::fs::read_to_string(path)
            .map_err(|e| Error::Failure(format!("cannot read {path}: {e}")))?;
        let chain = CertificateChain::from_pem(&first_certificate(&text, path)?)
            .map_err(|e| Error::Failure(format!("{path} is not a certificate: {e}")))?;
        if chain.leaf_key().to_spki_der().map_err(failure)?
            != public.to_spki_der().map_err(failure)?
        {
            return fail(format!("the certificate in {path} is not for this key"));
        }
        jwk.insert(
            "x5c".into(),
            json!([B64_STD.encode(&chain.certificates()[0])]),
        );
    }
    Ok(json!({ "keys": [Value::Object(jwk)] }).to_string())
}

/// The first `CERTIFICATE` PEM block of `text`.
fn first_certificate(text: &str, path: &str) -> Result<String, Error> {
    const END: &str = "-----END CERTIFICATE-----";
    let start = text
        .find("-----BEGIN CERTIFICATE-----")
        .ok_or_else(|| Error::Failure(format!("{path} has no certificate")))?;
    let end = text[start..]
        .find(END)
        .ok_or_else(|| Error::Failure(format!("{path} has an unterminated certificate")))?;
    Ok(text[start..start + end + END.len()].to_owned())
}

fn verify(jwks_path: &str, iss: &str, aud: &str, token: &str) -> Result<String, Error> {
    let json = std::fs::read_to_string(jwks_path)
        .map_err(|e| Error::Failure(format!("cannot read {jwks_path}: {e}")))?;
    let set = JwkSet::from_json(&json)
        .map_err(|e| Error::Failure(format!("{jwks_path} is not a JWK Set: {e}")))?;
    let header = jws::peek_header(token, usize::MAX).map_err(failure)?;
    if header.algorithm() != Algorithm::Es256 {
        return fail("the JWT is not signed with ES256");
    }
    let verified = jws::verify(token, set.keys(), &VerifyOptions::new()).map_err(failure)?;
    let Ok(Value::Object(claims)) = serde_json::from_slice::<Value>(&verified.payload) else {
        return fail("the payload is not a JSON object");
    };
    if claims.get("iss").and_then(Value::as_str) != Some(iss) {
        return fail("iss does not match");
    }
    let aud_ok = match claims.get("aud") {
        Some(Value::String(a)) => a == aud,
        Some(Value::Array(list)) => list.iter().any(|a| a.as_str() == Some(aud)),
        _ => false,
    };
    if !aud_ok {
        return fail("aud does not match");
    }
    let now = now();
    match (claims.get("exp"), claims.get("iat")) {
        (Some(exp), _) => match exp.as_u64() {
            Some(exp) if now < exp => {}
            Some(_) => return fail("the JWT has expired"),
            None => return fail("exp is not a number"),
        },
        (None, Some(iat)) => match iat.as_u64() {
            Some(iat) if iat.abs_diff(now) <= IAT_WINDOW => {}
            Some(_) => return fail("iat is not within 60 seconds of now"),
            None => return fail("iat is not a number"),
        },
        (None, None) => return fail("the JWT has neither exp nor iat"),
    }
    serde_json::to_string_pretty(&Value::Object(claims)).map_err(failure)
}

fn sign_request(o: &Options) -> Result<String, Error> {
    use axum::http::{HeaderMap, HeaderName, HeaderValue, Method};

    let (key, method, url) = (
        load_key(o.require("--key")?)?,
        o.require("--method")?,
        o.require("--url")?,
    );
    let method = Method::from_bytes(method.as_bytes()).map_err(|_| Error::Usage)?;
    let mut headers = HeaderMap::new();
    for header in o.all("--header") {
        let (name, value) = header.split_once(':').ok_or(Error::Usage)?;
        let name = HeaderName::from_bytes(name.trim().to_ascii_lowercase().as_bytes())
            .map_err(|_| Error::Usage)?;
        if !matches!(name.as_str(), "authorization" | "dpop") || headers.contains_key(&name) {
            return Err(Error::Usage);
        }
        headers.insert(
            name,
            HeaderValue::from_str(value.trim()).map_err(|_| Error::Usage)?,
        );
    }
    if !headers.contains_key("authorization") {
        return Err(Error::Usage);
    }
    let body = match o.get("--body") {
        Some(path) => {
            std::fs::read(path).map_err(|e| Error::Failure(format!("cannot read {path}: {e}")))?
        }
        None => Vec::new(),
    };
    let signer = RequestSigner::fapi2(key).map_err(failure)?;
    signer
        .sign(&method, url, &mut headers, &body, Some(&random_id()))
        .map_err(failure)?;
    let lines: Vec<String> = ["Content-Digest", "Signature-Input", "Signature"]
        .iter()
        .filter_map(|name| {
            let value = headers.get(*name)?.to_str().ok()?;
            Some(format!("{name}: {value}"))
        })
        .collect();
    Ok(lines.join("\n"))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::http::{HeaderMap, HeaderName, HeaderValue, Method};
    use komainu::resource_server::http_signatures::{
        RequestPolicy, RequestVerifier, RequestView, SignatureError, StaticClientKeys,
    };

    use komainu::jose::x509::test_util::{ClientCertOptions, self_signed_client};

    use super::*;

    /// A self-signed certificate (PEM) of the key in `key_pem`.
    fn certificate_pem(key_pem: &str) -> String {
        let key = SigningKey::from_pkcs8_pem(&Secret::new(key_pem.to_owned())).unwrap();
        let der = self_signed_client(
            &key,
            &ClientCertOptions::new("CN=client-1"),
            time::OffsetDateTime::now_utc(),
        );
        let body = B64_STD.encode(der);
        let lines: Vec<&str> = body
            .as_bytes()
            .chunks(64)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect();
        format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            lines.join("\n")
        )
    }

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    /// A file in the temp directory, removed on drop.
    struct TempFile(String);

    impl std::ops::Deref for TempFile {
        type Target = str;
        fn deref(&self) -> &str {
            &self.0
        }
    }

    impl Drop for TempFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    fn write_file(contents: &str) -> TempFile {
        static N: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "fapi_client-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::write(&path, contents).unwrap();
        TempFile(path.to_string_lossy().into_owned())
    }

    fn key_file() -> TempFile {
        write_file(&run(&args(&["key"])).unwrap())
    }

    fn jwks_file(key: &str) -> TempFile {
        write_file(&run(&args(&["jwks", "--key", key])).unwrap())
    }

    fn payload(token: &str) -> Value {
        let part = token.split('.').nth(1).unwrap();
        serde_json::from_slice(&B64.decode(part).unwrap()).unwrap()
    }

    fn header(token: &str) -> Value {
        let part = token.split('.').next().unwrap();
        serde_json::from_slice(&B64.decode(part).unwrap()).unwrap()
    }

    /// The JWT, verified against the public key of `key` through the JWK Set.
    fn verified_with_jwks(token: &str, key: &str) -> Value {
        let set = JwkSet::from_json(&run(&args(&["jwks", "--key", key])).unwrap()).unwrap();
        let v = jws::verify(token, set.keys(), &VerifyOptions::new()).unwrap();
        serde_json::from_slice(&v.payload).unwrap()
    }

    #[test]
    fn key_is_a_p256_pkcs8_pem() {
        let pem = run(&args(&["key"])).unwrap();
        assert!(pem.starts_with("-----BEGIN PRIVATE KEY-----"));
        let key = SigningKey::from_pkcs8_pem(&Secret::new(pem)).unwrap();
        assert_eq!(key.algorithm(), Algorithm::Es256);
    }

    #[test]
    fn jwks_has_one_public_key() {
        let key = key_file();
        let out: Value =
            serde_json::from_str(&run(&args(&["jwks", "--key", &key])).unwrap()).unwrap();
        let keys = out["keys"].as_array().unwrap();
        assert_eq!(keys.len(), 1);
        let jwk = &keys[0];
        assert_eq!(
            (jwk["kty"].as_str(), jwk["crv"].as_str()),
            (Some("EC"), Some("P-256"))
        );
        assert_eq!(
            (jwk["alg"].as_str(), jwk["use"].as_str()),
            (Some("ES256"), Some("sig"))
        );
        assert!(jwk["x"].is_string() && jwk["y"].is_string());
        assert!(jwk.get("d").is_none() && jwk.get("x5c").is_none());
        let set = JwkSet::from_json(&out.to_string()).unwrap();
        assert_eq!(jwk["kid"].as_str().unwrap(), set.keys()[0].thumbprint());
    }

    #[test]
    fn jwks_reads_a_certificate() {
        let key_pem = run(&args(&["key"])).unwrap();
        let cert_pem = certificate_pem(&key_pem);
        let key = write_file(&key_pem);
        let cert = write_file(&cert_pem);
        let out: Value =
            serde_json::from_str(&run(&args(&["jwks", "--key", &key, "--cert", &cert])).unwrap())
                .unwrap();
        let jwk = &out["keys"][0];
        assert_eq!(jwk["crv"], "P-256");
        let x5c = jwk["x5c"].as_array().unwrap();
        assert_eq!(x5c.len(), 1);
        let der = B64_STD.decode(x5c[0].as_str().unwrap()).unwrap();
        let chain = CertificateChain::from_der([der]).unwrap();
        assert_eq!(chain.leaf_subject(), "CN=client-1");

        // A second certificate after the first is ignored.
        let two = write_file(&format!("{cert_pem}{cert_pem}"));
        assert!(run(&args(&["jwks", "--key", &key, "--cert", &two])).is_ok());

        // The certificate of another key is refused.
        let other = key_file();
        assert!(matches!(
            run(&args(&["jwks", "--key", &other, "--cert", &cert])),
            Err(Error::Failure(_))
        ));
    }

    #[test]
    fn assertion_claims_and_signature() {
        let key = key_file();
        let a = args(&[
            "assertion",
            "--key",
            &key,
            "--client-id",
            "c1",
            "--aud",
            "https://as.test",
        ]);
        let token = run(&a).unwrap();
        let claims = verified_with_jwks(&token, &key);
        assert_eq!(claims["iss"], "c1");
        assert_eq!(claims["sub"], "c1");
        assert_eq!(claims["aud"], "https://as.test");
        let (iat, exp) = (
            claims["iat"].as_u64().unwrap(),
            claims["exp"].as_u64().unwrap(),
        );
        assert_eq!(exp - iat, 60);
        assert!(iat.abs_diff(now()) <= 5);
        assert_eq!(header(&token)["alg"], "ES256");
        assert_eq!(
            header(&token)["kid"],
            serde_json::from_str::<Value>(&run(&args(&["jwks", "--key", &key])).unwrap()).unwrap()
                ["keys"][0]["kid"]
        );
        assert_ne!(claims["jti"], payload(&run(&a).unwrap())["jti"]);
    }

    #[test]
    fn dpop_has_jwk_and_no_kid() {
        let key = key_file();
        let a = args(&[
            "dpop",
            "--key",
            &key,
            "--method",
            "POST",
            "--url",
            "https://x.test/token",
            "--access-token",
            "T",
            "--nonce",
            "n1",
        ]);
        let token = run(&a).unwrap();
        let v = jws::verify_embedded_jwk(&token, &VerifyOptions::new().require_typ("dpop+jwt"))
            .unwrap();
        assert!(header(&token).get("kid").is_none());
        let claims = payload(&token);
        assert_eq!(claims["htm"], "POST");
        assert_eq!(claims["htu"], "https://x.test/token");
        assert_eq!(claims["ath"], dpop::access_token_hash("T"));
        assert_eq!(claims["nonce"], "n1");
        assert_eq!(
            v.key.thumbprint(),
            load_key(&key).unwrap().verifying_key().thumbprint()
        );

        let a = args(&[
            "dpop",
            "--key",
            &key,
            "--method",
            "GET",
            "--url",
            "https://x.test/r",
        ]);
        let claims = payload(&run(&a).unwrap());
        assert!(claims.get("ath").is_none() && claims.get("nonce").is_none());
    }

    #[test]
    fn request_object_claims() {
        let key = key_file();
        let a = args(&[
            "request-object",
            "--key",
            &key,
            "--client-id",
            "c1",
            "--aud",
            "https://as.test",
            "--param",
            "response_type=code",
            "--param",
            "redirect_uri=https://c/cb?a=b=c",
        ]);
        let token = run(&a).unwrap();
        let claims = verified_with_jwks(&token, &key);
        assert_eq!(header(&token)["typ"], "oauth-authz-req+jwt");
        assert_eq!(claims["iss"], "c1");
        assert_eq!(claims["client_id"], "c1");
        assert_eq!(claims["aud"], "https://as.test");
        assert_eq!(claims["iat"], claims["nbf"]);
        assert_eq!(
            claims["exp"].as_u64().unwrap() - claims["iat"].as_u64().unwrap(),
            300
        );
        assert!(claims["jti"].is_string());
        assert_eq!(claims["response_type"], "code");
        assert_eq!(claims["redirect_uri"], "https://c/cb?a=b=c");
    }

    #[test]
    fn request_object_param_errors() {
        let key = key_file();
        let base = [
            "request-object",
            "--key",
            &key,
            "--client-id",
            "c",
            "--aud",
            "a",
        ];
        for param in [
            vec!["--param", "x"],
            vec!["--param", "aud=z"],
            vec!["--param", "exp=1"],
            vec!["--param", "jti=x"],
            vec!["--param", "x=1", "--param", "x=2"],
        ] {
            let mut a = base.to_vec();
            a.extend(param.iter().copied());
            assert!(matches!(run(&args(&a)), Err(Error::Usage)), "{param:?}");
        }
    }

    /// Signs claims with `key` (with its thumbprint `kid`), for `verify`.
    fn signed(key: &str, claims: &Value) -> String {
        sign(claims, &load_key(key).unwrap(), None).unwrap()
    }

    fn verify_args<'a>(jwks: &'a str, iss: &'a str, aud: &'a str, token: &'a str) -> Vec<String> {
        args(&["verify", "--jwks", jwks, "--iss", iss, "--aud", aud, token])
    }

    #[test]
    fn verify_accepts_and_rejects() {
        let key = key_file();
        let jwks = jwks_file(&key);
        let t = now();
        let good = json!({"iss": "https://as.test", "aud": "c1", "exp": t + 60, "x": 1});
        let out = run(&verify_args(
            &jwks,
            "https://as.test",
            "c1",
            &signed(&key, &good),
        ))
        .unwrap();
        assert_eq!(serde_json::from_str::<Value>(&out).unwrap(), good);

        // `aud` as an array, and no `exp` with a recent `iat` (RFC 9701).
        let no_exp = json!({"iss": "https://as.test", "aud": ["c0", "c1"], "iat": t});
        assert!(
            run(&verify_args(
                &jwks,
                "https://as.test",
                "c1",
                &signed(&key, &no_exp)
            ))
            .is_ok()
        );

        let failing = [
            ("iss", json!({"iss": "other", "aud": "c1", "exp": t + 60})),
            (
                "aud",
                json!({"iss": "https://as.test", "aud": "c2", "exp": t + 60}),
            ),
            (
                "expired",
                json!({"iss": "https://as.test", "aud": "c1", "exp": t - 1}),
            ),
            (
                "old iat",
                json!({"iss": "https://as.test", "aud": "c1", "iat": t - 3600}),
            ),
            ("no time", json!({"iss": "https://as.test", "aud": "c1"})),
        ];
        for (name, claims) in failing {
            let a = verify_args(&jwks, "https://as.test", "c1", &signed(&key, &claims));
            assert!(matches!(run(&a), Err(Error::Failure(_))), "{name}");
        }

        let other = key_file();
        let a = verify_args(&jwks, "https://as.test", "c1", &signed(&other, &good));
        assert!(matches!(run(&a), Err(Error::Failure(_))), "another key");
    }

    #[test]
    fn verify_usage_errors() {
        let key = key_file();
        let jwks = jwks_file(&key);
        for a in [
            vec!["verify"],
            vec!["verify", "--jwks", &jwks, "--iss", "i", "--aud", "a"],
            vec!["verify", "--jwks", &jwks, "--iss", "i", "--aud"],
            vec![
                "verify", "--jwks", &jwks, "--iss", "i", "--aud", "a", "--help",
            ],
        ] {
            assert!(matches!(run(&args(&a)), Err(Error::Usage)), "{a:?}");
        }
    }

    fn parse_lines(out: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for line in out.lines() {
            let (name, value) = line.split_once(": ").unwrap();
            headers.insert(
                HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_str(value).unwrap(),
            );
        }
        headers
    }

    async fn verify_signed(
        key: &str,
        out: &str,
        method: &Method,
        url: &str,
        extra: &[(&str, &str)],
        body: &[u8],
    ) -> Result<(), SignatureError> {
        let set = JwkSet::from_json(&run(&args(&["jwks", "--key", key])).unwrap()).unwrap();
        let verifier = RequestVerifier::new(
            RequestPolicy::fapi2(),
            Arc::new(StaticClientKeys::new().with_client("c1", set)),
        );
        let mut headers = parse_lines(out);
        for (name, value) in extra {
            headers.insert(
                HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_str(value).unwrap(),
            );
        }
        let view = RequestView::new(method, url, &headers)?;
        let verified = verifier.verify("c1", &view, body).await?;
        assert!(verified.nonce.is_some());
        Ok(())
    }

    #[tokio::test]
    async fn sign_request_verifies_with_and_without_body() {
        let key = key_file();
        let url = "https://rs.test/resource?a=1";
        let auth = ("authorization", "DPoP tok");
        let dpop_header = ("dpop", "proof");

        let a = args(&[
            "sign-request",
            "--key",
            &key,
            "--method",
            "GET",
            "--url",
            url,
            "--header",
            "Authorization: DPoP tok",
            "--header",
            "dpop: proof",
        ]);
        let out = run(&a).unwrap();
        assert!(out.lines().all(|l| !l.starts_with("Content-Digest")));
        verify_signed(&key, &out, &Method::GET, url, &[auth, dpop_header], b"")
            .await
            .unwrap();

        let body = write_file("{\"a\":1}");
        let a = args(&[
            "sign-request",
            "--key",
            &key,
            "--method",
            "POST",
            "--url",
            url,
            "--header",
            "Authorization: DPoP tok",
            "--body",
            &body,
        ]);
        let out = run(&a).unwrap();
        assert!(out.lines().next().unwrap().starts_with("Content-Digest: "));
        assert!(
            out.lines()
                .all(|l| !l.to_lowercase().starts_with("authorization"))
        );
        verify_signed(&key, &out, &Method::POST, url, &[auth], b"{\"a\":1}")
            .await
            .unwrap();
        // A different body no longer matches the digest.
        assert!(
            verify_signed(&key, &out, &Method::POST, url, &[auth], b"{\"a\":2}")
                .await
                .is_err()
        );
    }

    #[test]
    fn sign_request_usage_errors() {
        let key = key_file();
        let base = [
            "sign-request",
            "--key",
            &key,
            "--method",
            "GET",
            "--url",
            "https://rs.test/",
        ];
        for headers in [
            vec![],
            vec!["--header", "DPoP: p"],
            vec!["--header", "Authorization: a", "--header", "Cookie: c"],
            vec![
                "--header",
                "Authorization: a",
                "--header",
                "authorization: b",
            ],
            vec!["--header", "Authorization"],
        ] {
            let mut a = base.to_vec();
            a.extend(headers.iter().copied());
            assert!(matches!(run(&args(&a)), Err(Error::Usage)), "{headers:?}");
        }
        let mut ok = base.to_vec();
        ok.extend(["--header", "AUTHORIZATION: a"]);
        assert!(run(&args(&ok)).is_ok());
    }

    #[test]
    fn usage_errors() {
        let key = key_file();
        for a in [
            vec![],
            vec!["nope"],
            vec!["--help"],
            vec!["key", "--extra"],
            vec!["jwks"],
            vec!["assertion", "--key", &key, "--client-id", "c"],
            vec!["dpop", "--key"],
        ] {
            assert!(matches!(run(&args(&a)), Err(Error::Usage)), "{a:?}");
        }
    }

    #[test]
    fn failures_are_not_usage() {
        let missing = "/nonexistent/fapi_client.pem";
        let a = args(&["jwks", "--key", missing]);
        assert!(matches!(run(&a), Err(Error::Failure(_))));
    }
}
