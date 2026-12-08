#![cfg(feature = "pg-tests")]
//! Acceptance tests of the `[credential_issuer]` section of `komainu serve` (N-1 and the router).

mod common;

use std::time::{Duration, Instant};

async fn wait_ready(child: &mut common::ServeProcess, ops: std::net::SocketAddr) {
    let http = reqwest::Client::new();
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Ok(response) = http.get(format!("http://{ops}/healthz")).send().await
            && response.status() == 200
        {
            return;
        }
        child.assert_running();
        assert!(Instant::now() < deadline, "server did not start");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn without_the_section_the_issuer_routes_do_not_exist() {
    let db = common::start_db().await;
    let listeners = common::Listeners::bind();
    let (listen, ops) = (listeners.main_addr(), listeners.ops_addr());
    let config = common::write_config(&db.url, listen, ops);
    let mut child = common::ServeProcess::spawn(&config, listeners);
    wait_ready(&mut child, ops).await;
    let http = reqwest::Client::new();
    for (method, path) in [
        ("GET", "/.well-known/openid-credential-issuer"),
        ("POST", "/nonce"),
        ("POST", "/credential"),
    ] {
        let request = if method == "GET" {
            http.get(format!("http://{listen}{path}"))
        } else {
            http.post(format!("http://{listen}{path}"))
        };
        let status = request.send().await.expect("send").status();
        assert_eq!(status, 404, "{path}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn with_the_section_the_issuer_serves_metadata_and_nonces() {
    let db = common::start_db().await;
    let listeners = common::Listeners::bind();
    let (listen, ops) = (listeners.main_addr(), listeners.ops_addr());
    let config = common::write_config(&db.url, listen, ops);
    common::append_issuer(&config);
    let mut child = common::ServeProcess::spawn(&config, listeners);
    wait_ready(&mut child, ops).await;
    let http = reqwest::Client::new();

    let metadata: serde_json::Value = http
        .get(format!(
            "http://{listen}/.well-known/openid-credential-issuer"
        ))
        .send()
        .await
        .expect("send")
        .text()
        .await
        .map(|text| serde_json::from_str(&text).expect("json"))
        .expect("text");
    assert_eq!(metadata["credential_issuer"], format!("http://{listen}"));
    assert_eq!(
        metadata["credential_endpoint"],
        format!("http://{listen}/credential")
    );
    assert_eq!(metadata["nonce_endpoint"], format!("http://{listen}/nonce"));
    assert_eq!(
        metadata["credential_configurations_supported"]["pid"]["format"],
        "dc+sd-jwt"
    );

    let nonce = http
        .post(format!("http://{listen}/nonce"))
        .send()
        .await
        .expect("send");
    assert_eq!(nonce.status(), 200);
    let body: serde_json::Value =
        serde_json::from_str(&nonce.text().await.expect("text")).expect("json");
    assert!(body["c_nonce"].as_str().is_some_and(|n| !n.is_empty()));

    // No token: the Credential Endpoint refuses.
    let response = http
        .post(format!("http://{listen}/credential"))
        .header("content-type", "application/json")
        .body("{}")
        .send()
        .await
        .expect("send");
    assert_eq!(response.status(), 401);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_section_without_the_encryption_key_exits_with_2() {
    let db = common::start_db().await;
    let listeners = common::Listeners::bind();
    let config = common::write_config(&db.url, listeners.main_addr(), listeners.ops_addr());
    common::append_issuer(&config);
    let body = std::fs::read_to_string(&config).expect("read");
    let body = body.replace(
        "encryption_key = \"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\"",
        "",
    );
    std::fs::write(&config, body).expect("write");
    let out = common::run(&config, &["serve"], None);
    assert_eq!(
        out.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn credential_data_needs_the_section_and_a_known_configuration() {
    let db = common::start_db().await;
    let listeners = common::Listeners::bind();
    let config = common::write_config(&db.url, listeners.main_addr(), listeners.ops_addr());
    let out = common::run(
        &config,
        &["user", "create", "alice"],
        Some("correct horse\n"),
    );
    assert_eq!(out.status.code(), Some(0));
    let args = |name: &'static str| {
        [
            "credential-data",
            "set",
            "--user",
            "alice",
            "--configuration",
            name,
        ]
    };
    // No [credential_issuer]: usage error.
    let out = common::run(&config, &args("pid"), Some(r#"{"a":"b"}"#));
    assert_eq!(out.status.code(), Some(2));
    common::append_issuer(&config);
    let out = common::run(&config, &args("nope"), Some(r#"{"a":"b"}"#));
    assert_eq!(out.status.code(), Some(2));
    let out = common::run(&config, &args("pid"), Some(r#"{"a":"b"}"#));
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

// ---------------------------------------------------------------------------------------------
// End to end: tokens from the authorization code flow, DPoP, and the Credential Issuer endpoints.
// ---------------------------------------------------------------------------------------------

mod e2e {
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, Instant};

    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
    use komainu_jose::jwe::{
        self, ContentEncryptionAlgorithm as Enc, DecryptionKey, EncryptOptions,
        KeyManagementAlgorithm as Alg,
    };
    use komainu_jose::jws::{self, SignOptions};
    use komainu_jose::x509::test_util::{DsOptions, TestCa, TestCurve};
    use komainu_jose::{CertificateChain, Kid, SigningKey};
    use reqwest::redirect::Policy;
    use reqwest::{Client, Response};
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};
    use time::OffsetDateTime;
    use url::Url;

    use super::common;

    const REDIRECT_URI: &str = "https://app.example/cb";
    const PASSWORD: &str = "e2e-correct-horse-battery";
    const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    const MDOC_NAMESPACE: &str = "org.iso.18013.5.1";

    static JTI: AtomicU64 = AtomicU64::new(0);

    pub struct Issuer {
        _db: common::TestDb,
        pub config: PathBuf,
        pub base: String,
        pub http: Client,
        pub ca: TestCa,
        _server: Option<common::ServeProcess>,
        client: (String, String),
        details_client: (String, String),
        unbound_client: (String, String),
        /// The DPoP nonce the server asked for last (`[dpop] nonce_secret`).
        dpop_nonce: std::sync::Mutex<Option<String>>,
    }

    fn field(out: &str, name: &str) -> String {
        out.lines()
            .find_map(|l| l.strip_prefix(&format!("{name}: ")))
            .unwrap_or_else(|| panic!("no {name} in {out}"))
            .to_owned()
    }

    fn cli(config: &Path, args: &[&str], stdin: Option<&str>) -> String {
        let out = common::run(config, args, stdin);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        common::stdout(&out)
    }

    fn form(pairs: &[(&str, &str)]) -> String {
        let mut s = url::form_urlencoded::Serializer::new(String::new());
        for (k, v) in pairs {
            s.append_pair(k, v);
        }
        s.finish()
    }

    fn hidden(html: &str, name: &str) -> String {
        let marker = format!("name=\"{name}\" value=\"");
        let start = html.find(&marker).unwrap_or_else(|| panic!("no {name}")) + marker.len();
        let end = html[start..].find('"').expect("quote") + start;
        html[start..end].to_owned()
    }

    fn location(response: &Response) -> Url {
        let value = response
            .headers()
            .get("location")
            .expect("Location")
            .to_str()
            .unwrap();
        Url::parse(value).unwrap_or_else(|_| Url::parse("http://x").unwrap().join(value).unwrap())
    }

    fn now() -> i64 {
        OffsetDateTime::now_utc().unix_timestamp()
    }

    /// A DPoP proof (RFC 9449) for `htm` `htu`, bound to `token` with `ath` when given.
    pub fn dpop(key: &SigningKey, htm: &str, htu: &str, token: Option<&str>) -> String {
        dpop_with_nonce(key, htm, htu, token, None)
    }

    pub fn dpop_with_nonce(
        key: &SigningKey,
        htm: &str,
        htu: &str,
        token: Option<&str>,
        nonce: Option<&str>,
    ) -> String {
        let mut claims = json!({
            "jti": format!("jti-{}-{}", std::process::id(), JTI.fetch_add(1, Ordering::Relaxed)),
            "htm": htm,
            "htu": htu,
            "iat": now(),
        });
        if let Some(nonce) = nonce {
            claims["nonce"] = json!(nonce);
        }
        if let Some(token) = token {
            claims["ath"] = json!(B64.encode(Sha256::digest(token.as_bytes())));
        }
        jws::sign(
            claims.to_string().as_bytes(),
            key,
            &SignOptions::new().typ("dpop+jwt").embed_jwk(),
        )
        .unwrap()
    }

    pub fn jwk(key: &SigningKey) -> Value {
        serde_json::from_str(&key.verifying_key().to_jwk()).unwrap()
    }

    /// The issuer options of one test.
    #[derive(Default)]
    pub struct Options {
        /// Appended inside `[credential_issuer]` (before the configurations).
        pub issuer: String,
        pub configurations: String,
        /// Appended at the end of the file.
        pub extra: String,
        pub key_attestation_anchors: bool,
        /// The scope of `client` (`read` when `None`).
        pub client_scope: Option<String>,
    }

    impl Issuer {
        /// Starts `serve` with the issuer keys created and certified, a user `alice` and two
        /// clients.
        pub async fn start(options: &Options) -> Issuer {
            let db = common::start_db().await;
            let listeners = common::Listeners::bind();
            let (listen, ops) = (listeners.main_addr(), listeners.ops_addr());
            let config = common::write_config(&db.url, listen, ops);
            let ca = TestCa::iaca(TestCurve::P256, OffsetDateTime::now_utc());
            let anchors = config.with_file_name("anchors.pem");
            std::fs::write(&anchors, ca.certificate_pem()).unwrap();
            let attestation = if options.key_attestation_anchors {
                format!(
                    "key_attestation_trust_anchors = \"{}\"\n",
                    anchors.display()
                )
            } else {
                String::new()
            };
            let mut body = std::fs::read_to_string(&config).unwrap();
            body.push_str(&format!(
                "\n[signing]\nencryption_key = \"{KEY}\"\n\n[credential_keys]\nmdoc_trust_anchors = \"{0}\"\nsd_jwt_vc_trust_anchors = \"{0}\"\nstatus_list_trust_anchors = \"{0}\"\n\n[credential_issuer]\n{attestation}{1}\n{2}\n{3}\n",
                anchors.display(),
                options.issuer,
                options.configurations,
                options.extra
            ));
            std::fs::write(&config, body).unwrap();
            cli(&config, &["migrate"], None);

            for (usage, basic) in [("mdoc", false), ("sd-jwt-vc", true), ("status-list", true)] {
                let out = cli(
                    &config,
                    &[
                        "credential-key",
                        "create",
                        "--usage",
                        usage,
                        "--subject",
                        "CN=Test DS,O=Komainu,C=JP",
                    ],
                    None,
                );
                let (first, csr) = out.split_once('\n').unwrap();
                let kid = first.strip_prefix("kid: ").unwrap();
                let chain = ca.issue_csr(
                    csr,
                    &DsOptions {
                        basic,
                        ..DsOptions::default()
                    },
                    OffsetDateTime::now_utc(),
                );
                let file = config.with_file_name(format!("chain-{usage}.pem"));
                std::fs::write(&file, chain).unwrap();
                cli(
                    &config,
                    &[
                        "credential-key",
                        "attach-cert",
                        kid,
                        "--chain",
                        file.to_str().unwrap(),
                    ],
                    None,
                );
            }
            cli(&config, &["user", "create", "alice"], Some(PASSWORD));
            let base = format!("http://{listen}");
            let audience = format!("{base}/credential");
            let make_client = |name: &str, scope: &str, bound: &str, extra: &[&str]| {
                let mut args = vec![
                    "client",
                    "create",
                    "--name",
                    name,
                    "--redirect-uri",
                    REDIRECT_URI,
                    "--grant-type",
                    "authorization_code",
                    "--scope",
                    scope,
                    "--skip-consent",
                    "--access-token-audience",
                    &audience,
                    "--dpop-bound-access-tokens",
                    bound,
                ];
                args.extend_from_slice(extra);
                let out = cli(&config, &args, None);
                (field(&out, "client_id"), field(&out, "client_secret"))
            };
            let client = make_client(
                "wallet",
                options.client_scope.as_deref().unwrap_or("read"),
                "true",
                &["--grant-type", "client_credentials"],
            );
            let unbound_client = make_client(
                "wallet-unbound",
                "read",
                "false",
                &["--grant-type", "client_credentials"],
            );
            let details_client = make_client(
                "wallet-details",
                "read",
                "true",
                &["--authorization-details-types", "openid_credential"],
            );

            let mut server = common::ServeProcess::spawn(&config, listeners);
            let http = Client::builder()
                .cookie_store(true)
                .redirect(Policy::none())
                .build()
                .unwrap();
            let deadline = Instant::now() + Duration::from_secs(30);
            loop {
                if let Ok(r) = http.get(format!("http://{ops}/readyz")).send().await
                    && r.status() == 200
                {
                    break;
                }
                server.assert_running();
                assert!(Instant::now() < deadline, "server did not start");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Issuer {
                _db: db,
                config,
                base,
                http,
                ca,
                _server: Some(server),
                client,
                details_client,
                unbound_client,
                dpop_nonce: std::sync::Mutex::new(None),
            }
        }

        pub fn set_data(&self, configuration: &str, claims: &Value, pending: bool) {
            let mut args = vec![
                "credential-data",
                "set",
                "--user",
                "alice",
                "--configuration",
                configuration,
            ];
            if pending {
                args.push("--pending");
            }
            cli(&self.config, &args, Some(&claims.to_string()));
        }

        pub fn ready(&self, configuration: &str) {
            cli(
                &self.config,
                &[
                    "credential-data",
                    "ready",
                    "--user",
                    "alice",
                    "--configuration",
                    configuration,
                ],
                None,
            );
        }

        /// POST /par as the authorization code client with an `issuer_state`; the status and the
        /// JSON body.
        pub async fn par_with_issuer_state(&self, issuer_state: &str) -> (u16, Value) {
            let (client_id, secret) = &self.details_client;
            let (_, challenge) = komainu_testkit::pkce::fresh_pair();
            let response = self
                .http
                .post(format!("{}/par", self.base))
                .basic_auth(client_id, Some(secret))
                .header("content-type", "application/x-www-form-urlencoded")
                .body(form(&[
                    ("response_type", "code"),
                    ("client_id", client_id.as_str()),
                    ("redirect_uri", REDIRECT_URI),
                    ("scope", "read"),
                    ("state", "xyz"),
                    ("code_challenge", &challenge),
                    ("code_challenge_method", "S256"),
                    ("issuer_state", issuer_state),
                ]))
                .send()
                .await
                .unwrap();
            let status = response.status().as_u16();
            let body = response.text().await.unwrap();
            (status, serde_json::from_str(&body).unwrap_or(Value::Null))
        }

        pub fn sd_jwt_claims() -> Value {
            json!({ "family_name": "Doe", "birth_date": { "$full_date": "1990-01-31" } })
        }

        pub fn mdoc_claims() -> Value {
            json!({ MDOC_NAMESPACE: { "family_name": "Doe", "birth_date": { "$full_date": "1990-01-31" }, "at": { "$tdate": "2030-01-01T00:00:00Z" }, "photo": { "$bytes": "AQID" } } })
        }

        /// A DPoP-bound access token of `alice` from the authorization code flow.
        pub async fn token(&self, details: Option<&str>) -> (String, SigningKey, Value) {
            self.token_with_scope(details, "read").await
        }

        /// Like `token`, asking for `scope`.
        pub async fn token_with_scope(
            &self,
            details: Option<&str>,
            scope: &str,
        ) -> (String, SigningKey, Value) {
            let (client_id, secret) = if details.is_some() {
                &self.details_client
            } else {
                &self.client
            };
            let (verifier, challenge) = komainu_testkit::pkce::fresh_pair();
            let mut pairs = vec![
                ("response_type", "code"),
                ("client_id", client_id.as_str()),
                ("redirect_uri", REDIRECT_URI),
                ("scope", scope),
                ("state", "xyz"),
                ("code_challenge", &challenge),
                ("code_challenge_method", "S256"),
            ];
            if let Some(details) = details {
                pairs.push(("authorization_details", details));
            }
            let mut response = self
                .http
                .get(format!("{}/authorize?{}", self.base, form(&pairs)))
                .send()
                .await
                .unwrap();
            let code = loop {
                assert!(
                    response.status().is_redirection() || response.status() == 200,
                    "{}",
                    response.status()
                );
                if response.status() == 200 {
                    let page = response.text().await.unwrap();
                    if page.contains("name=\"username\"") {
                        response = self
                            .http
                            .post(format!("{}/login", self.base))
                            .header("content-type", "application/x-www-form-urlencoded")
                            .body(form(&[
                                ("request_id", &hidden(&page, "request_id")),
                                ("csrf_token", &hidden(&page, "csrf_token")),
                                ("username", "alice"),
                                ("password", PASSWORD),
                            ]))
                            .send()
                            .await
                            .unwrap();
                    } else {
                        response = self
                            .http
                            .post(format!("{}/authorize/decision", self.base))
                            .header("content-type", "application/x-www-form-urlencoded")
                            .body(form(&[
                                ("request_id", &hidden(&page, "request_id")),
                                ("csrf_token", &hidden(&page, "csrf_token")),
                                ("decision", "approve"),
                            ]))
                            .send()
                            .await
                            .unwrap();
                    }
                    continue;
                }
                let to = location(&response);
                if to.as_str().starts_with(REDIRECT_URI) {
                    break to
                        .query_pairs()
                        .find(|(k, _)| k == "code")
                        .map(|(_, v)| v.into_owned())
                        .unwrap_or_else(|| panic!("no code in {to}"));
                }
                response = self.http.get(to).send().await.unwrap();
            };
            let key = SigningKey::generate_es256().unwrap();
            let response = self
                .token_request(
                    &key,
                    client_id,
                    secret,
                    &[
                        ("grant_type", "authorization_code"),
                        ("code", &code),
                        ("redirect_uri", REDIRECT_URI),
                        ("code_verifier", &verifier),
                    ],
                )
                .await;
            let status = response.status();
            let body: Value = serde_json::from_str(&response.text().await.unwrap()).unwrap();
            assert_eq!(status, 200, "{body}");
            assert_eq!(body["token_type"], "DPoP");
            (body["access_token"].as_str().unwrap().to_owned(), key, body)
        }

        /// POST /token with a DPoP proof; follows one `use_dpop_nonce` answer.
        async fn token_request(
            &self,
            key: &SigningKey,
            client_id: &str,
            secret: &str,
            pairs: &[(&str, &str)],
        ) -> Response {
            let token_url = format!("{}/token", self.base);
            let mut nonce = self.dpop_nonce.lock().unwrap().clone();
            loop {
                let response = self
                    .http
                    .post(&token_url)
                    .basic_auth(client_id, Some(secret))
                    .header("content-type", "application/x-www-form-urlencoded")
                    .header(
                        "dpop",
                        dpop_with_nonce(key, "POST", &token_url, None, nonce.as_deref()),
                    )
                    .body(form(pairs))
                    .send()
                    .await
                    .unwrap();
                let offered = response
                    .headers()
                    .get("dpop-nonce")
                    .map(|v| v.to_str().unwrap().to_owned());
                match offered {
                    Some(offered)
                        if response.status() == 400 && nonce.as_deref() != Some(&offered) =>
                    {
                        *self.dpop_nonce.lock().unwrap() = Some(offered.clone());
                        nonce = Some(offered);
                    }
                    _ => return response,
                }
            }
        }

        /// A DPoP-bound access token of the client itself (`client_credentials`: no subject).
        pub async fn machine_token(&self) -> (String, SigningKey) {
            let key = SigningKey::generate_es256().unwrap();
            let (client_id, secret) = &self.client;
            let response = self
                .token_request(
                    &key,
                    client_id,
                    secret,
                    &[("grant_type", "client_credentials"), ("scope", "read")],
                )
                .await;
            let status = response.status();
            let body: Value = serde_json::from_str(&response.text().await.unwrap()).unwrap();
            assert_eq!(status, 200, "{body}");
            (body["access_token"].as_str().unwrap().to_owned(), key)
        }

        /// A plain Bearer access token (no DPoP binding) of a client that does not require it.
        pub async fn unbound_token(&self) -> String {
            let (client_id, secret) = &self.unbound_client;
            let response = self
                .http
                .post(format!("{}/token", self.base))
                .basic_auth(client_id, Some(secret))
                .header("content-type", "application/x-www-form-urlencoded")
                .body(form(&[
                    ("grant_type", "client_credentials"),
                    ("scope", "read"),
                ]))
                .send()
                .await
                .unwrap();
            let status = response.status();
            let body: Value = serde_json::from_str(&response.text().await.unwrap()).unwrap();
            assert_eq!(status, 200, "{body}");
            assert_eq!(body["token_type"], "Bearer");
            body["access_token"].as_str().unwrap().to_owned()
        }

        pub async fn nonce(&self) -> String {
            let r = self
                .http
                .post(format!("{}/nonce", self.base))
                .send()
                .await
                .unwrap();
            let body: Value = serde_json::from_str(&r.text().await.unwrap()).unwrap();
            body["c_nonce"].as_str().unwrap().to_owned()
        }

        /// A jwt proof of possession; `attestation` goes into the `key_attestation` header.
        pub async fn proof(&self, key: &SigningKey, attestation: Option<&str>) -> String {
            let claims = json!({ "aud": self.base, "iat": now(), "nonce": self.nonce().await });
            let mut header =
                json!({ "alg": "ES256", "typ": "openid4vci-proof+jwt", "jwk": jwk(key) });
            if let Some(att) = attestation {
                header["key_attestation"] = json!(att);
            }
            let input = format!(
                "{}.{}",
                B64.encode(header.to_string()),
                B64.encode(claims.to_string())
            );
            format!(
                "{input}.{}",
                B64.encode(key.sign_message(input.as_bytes()).unwrap())
            )
        }

        /// POST to a resource of the issuer with a DPoP-bound token.
        pub async fn post(
            &self,
            path: &str,
            token: &str,
            key: &SigningKey,
            content_type: &str,
            body: Vec<u8>,
        ) -> Response {
            let url = format!("{}{path}", self.base);
            let nonce = self.dpop_nonce.lock().unwrap().clone();
            self.http
                .post(&url)
                .header("authorization", format!("DPoP {token}"))
                .header(
                    "dpop",
                    dpop_with_nonce(key, "POST", &url, Some(token), nonce.as_deref()),
                )
                .header("content-type", content_type)
                .body(body)
                .send()
                .await
                .unwrap()
        }

        pub async fn post_json(
            &self,
            path: &str,
            token: &str,
            key: &SigningKey,
            body: &Value,
        ) -> (u16, Value) {
            let r = self
                .post(
                    path,
                    token,
                    key,
                    "application/json",
                    body.to_string().into_bytes(),
                )
                .await;
            let status = r.status().as_u16();
            let text = r.text().await.unwrap();
            (
                status,
                if text.is_empty() {
                    Value::Null
                } else {
                    serde_json::from_str(&text).unwrap_or_else(|_| panic!("{text}"))
                },
            )
        }

        /// A key attestation for `keys`, signed with a key certified by the test CA.
        pub async fn attestation(&self, keys: &[&SigningKey]) -> String {
            let signer = SigningKey::generate_es256().unwrap();
            let chain: CertificateChain = self.ca.issue(
                &signer.verifying_key(),
                &DsOptions {
                    basic: true,
                    ..DsOptions::default()
                },
                OffsetDateTime::now_utc(),
            );
            let claims = json!({
                "iat": now(), "exp": now() + 3600, "nonce": self.nonce().await,
                "attested_keys": keys.iter().map(|k| jwk(k)).collect::<Vec<_>>(),
            });
            jws::sign(
                claims.to_string().as_bytes(),
                &signer,
                &SignOptions::new().typ("key-attestation+jwt").x5c(chain),
            )
            .unwrap()
        }
    }

    pub const SD_JWT_CONFIGURATION: &str = r#"
[[credential_issuer.configurations]]
id = "pid"
format = "dc+sd-jwt"
vct = "https://issuer.example/pid"
scope = "read"
proof_signing_algs = ["ES256"]
"#;

    pub const MDOC_CONFIGURATION: &str = r#"
[[credential_issuer.configurations]]
id = "mdl"
format = "mso_mdoc"
doctype = "org.iso.18013.5.1.mDL"
scope = "read"
proof_signing_algs = ["ES256"]
"#;

    pub const NODATA_CONFIGURATION: &str = r#"
[[credential_issuer.configurations]]
id = "nodata"
format = "dc+sd-jwt"
vct = "https://issuer.example/nodata"
scope = "read"
proof_signing_algs = ["ES256"]
"#;

    pub const LATE_CONFIGURATION: &str = r#"
[[credential_issuer.configurations]]
id = "late"
format = "dc+sd-jwt"
vct = "https://issuer.example/late"
scope = "read"
proof_signing_algs = ["ES256"]
"#;

    pub fn sd_jwt_payload(credential: &str) -> Value {
        let jwt = credential.split('~').next().unwrap();
        serde_json::from_slice(&B64.decode(jwt.split('.').nth(1).unwrap()).unwrap()).unwrap()
    }

    /// The server key of `[credential_issuer.request_encryption]` and its JWK Set file.
    pub fn request_key_file(config: &Path) -> (DecryptionKey, String) {
        let key = DecryptionKey::generate_p256(Alg::EcdhEs)
            .unwrap()
            .with_kid(Kid::try_new("server-1".to_owned()).unwrap());
        let der = key.to_pkcs8_der().unwrap();
        let der = der.expose_secret_ref();
        let at = der
            .windows(5)
            .position(|w| w == [2, 1, 1, 4, 32])
            .expect("private key")
            + 5;
        let mut jwk = key.public_jwk();
        jwk["d"] = json!(B64.encode(&der[at..at + 32]));
        jwk["alg"] = json!("ECDH-ES");
        jwk["kid"] = json!("server-1");
        let path = config.with_file_name("request-keys.jwks");
        std::fs::write(&path, json!({ "keys": [jwk] }).to_string()).unwrap();
        (key, path.to_string_lossy().into_owned())
    }

    pub fn seal(server: &DecryptionKey, body: &Value) -> Vec<u8> {
        jwe::encrypt(
            body.to_string().as_bytes(),
            &server.encryption_key(),
            Enc::A256Gcm,
            &EncryptOptions::default(),
        )
        .unwrap()
        .into_bytes()
    }

    pub fn open(text: &str, wallet: &DecryptionKey) -> Value {
        serde_json::from_slice(&jwe::decrypt(text, wallet, &Enc::ALL).unwrap().plaintext).unwrap()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn issues_sd_jwt_vc_and_mdoc_with_dpop_bound_tokens_batch_notification_and_deferred() {
    use e2e::*;
    use serde_json::json;
    let issuer = Issuer::start(&Options {
        issuer: "batch_size = 2\ndeferred = true\nnotification = true\n".to_owned(),
        configurations: format!(
            "{SD_JWT_CONFIGURATION}{}{}{}",
            MDOC_CONFIGURATION.replace("scope = \"read\"", "scope = \"mdl\""),
            LATE_CONFIGURATION.replace("scope = \"read\"", "scope = \"late\""),
            NODATA_CONFIGURATION.replace("scope = \"read\"", "scope = \"nodata\"")
        ),
        extra: "\n[[scopes]]\nname = \"mdl\"\ndescription = \"mDL\"\n\n[[scopes]]\nname = \"late\"\ndescription = \"Late\"\n\n[[scopes]]\nname = \"nodata\"\ndescription = \"No data\"\n".to_owned(),
        client_scope: Some("read mdl late nodata".to_owned()),
        ..Options::default()
    })
    .await;
    issuer.set_data("pid", &Issuer::sd_jwt_claims(), false);
    issuer.set_data("mdl", &Issuer::mdoc_claims(), false);
    issuer.set_data("late", &Issuer::sd_jwt_claims(), true);
    // No row for "nodata": the Credential is refused.
    let (token, key, _) = issuer.token_with_scope(None, "read mdl late nodata").await;
    let holder = komainu_jose::SigningKey::generate_es256().unwrap();

    // SD-JWT VC, one key.
    let proof = issuer.proof(&holder, None).await;
    let (status, body) = issuer
        .post_json(
            "/credential",
            &token,
            &key,
            &json!({ "credential_configuration_id": "pid", "proofs": { "jwt": [proof] } }),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    let credential = body["credentials"][0]["credential"].as_str().unwrap();
    let payload = sd_jwt_payload(credential);
    assert_eq!(payload["vct"], "https://issuer.example/pid");
    assert!(payload.get("sub").is_none(), "{payload}");
    assert_eq!(
        payload["cnf"]["jwk"],
        jwk(&holder).as_object().map(|o| json!(o)).unwrap()
    );
    // Every top-level claim is selectively disclosable: none is in the clear.
    assert!(
        payload.get("family_name").is_none() && payload.get("birth_date").is_none(),
        "{payload}"
    );
    assert_eq!(
        credential.split('~').count() - 2,
        2,
        "two Disclosures: {credential}"
    );

    // No claims stored for this user and configuration: refused.
    let proof = issuer.proof(&holder, None).await;
    let (status, refused) = issuer
        .post_json(
            "/credential",
            &token,
            &key,
            &json!({ "credential_configuration_id": "nodata", "proofs": { "jwt": [proof] } }),
        )
        .await;
    assert_eq!(status, 400, "{refused}");
    assert_eq!(refused["error"], "credential_request_denied", "{refused}");

    // Notification Endpoint.
    let notification_id = body["notification_id"].as_str().expect("notification_id");
    let (status, _) = issuer
        .post_json(
            "/notification",
            &token,
            &key,
            &json!({ "notification_id": notification_id, "event": "credential_accepted" }),
        )
        .await;
    assert_eq!(status, 204);

    // mdoc.
    let proof = issuer.proof(&holder, None).await;
    let (status, body) = issuer
        .post_json(
            "/credential",
            &token,
            &key,
            &json!({ "credential_configuration_id": "mdl", "proofs": { "jwt": [proof] } }),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    let mdoc = e2e_base64(body["credentials"][0]["credential"].as_str().unwrap());
    assert!(mdoc.len() > 100);
    let has = |needle: &[u8]| mdoc.windows(needle.len()).any(|w| w == needle);
    // $full_date: tag 1004 on "1990-01-31"; $tdate: tag 0 on a 20-byte text; $bytes: a bstr.
    assert!(has(&[0xd9, 0x03, 0xec, 0x6a]) && has(b"1990-01-31"));
    assert!(has(&[0xc0, 0x74]) && has(b"2030-01-01T00:00:00Z"));
    assert!(has(&[0x43, 1, 2, 3]));

    // batch_size = 2: two keys, two Credentials.
    let second = komainu_jose::SigningKey::generate_es256().unwrap();
    let proofs = [
        issuer.proof(&holder, None).await,
        issuer.proof(&second, None).await,
    ];
    let (status, body) = issuer
        .post_json(
            "/credential",
            &token,
            &key,
            &json!({ "credential_configuration_id": "pid", "proofs": { "jwt": proofs } }),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["credentials"].as_array().unwrap().len(), 2);

    // Deferred: 202 with a transaction_id, then the Credential after `credential-data ready`.
    let proof = issuer.proof(&holder, None).await;
    let (status, body) = issuer
        .post_json(
            "/credential",
            &token,
            &key,
            &json!({ "credential_configuration_id": "late", "proofs": { "jwt": [proof] } }),
        )
        .await;
    assert_eq!(status, 202, "{body}");
    let transaction_id = body["transaction_id"].as_str().unwrap().to_owned();
    let (status, body) = issuer
        .post_json(
            "/deferred_credential",
            &token,
            &key,
            &json!({ "transaction_id": transaction_id }),
        )
        .await;
    assert_eq!(status, 202, "{body}");
    assert_eq!(body["transaction_id"], transaction_id.as_str());
    issuer.ready("late");
    let (status, body) = issuer
        .post_json(
            "/deferred_credential",
            &token,
            &key,
            &json!({ "transaction_id": transaction_id }),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        sd_jwt_payload(body["credentials"][0]["credential"].as_str().unwrap())["vct"],
        "https://issuer.example/late"
    );

    // authorization_details: credential_identifiers in the token response, used to issue.
    let details =
        json!([{ "type": "openid_credential", "credential_configuration_id": "pid" }]).to_string();
    let (token, key, response) = issuer.token(Some(&details)).await;
    let identifier = response["authorization_details"][0]["credential_identifiers"][0]
        .as_str()
        .expect("credential_identifiers")
        .to_owned();
    let proof = issuer.proof(&holder, None).await;
    let (status, body) = issuer
        .post_json(
            "/credential",
            &token,
            &key,
            &json!({ "credential_identifier": identifier, "proofs": { "jwt": [proof] } }),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert!(body["credentials"][0]["credential"].as_str().is_some());
}

#[tokio::test(flavor = "multi_thread")]
async fn combined_issuance_issues_sd_jwt_vc_and_mdoc_from_one_authorization() {
    use e2e::*;
    use serde_json::json;
    let issuer = Issuer::start(&Options {
        configurations: format!(
            "{}{}",
            SD_JWT_CONFIGURATION.replace("scope = \"read\"", "scope = \"pid\""),
            MDOC_CONFIGURATION.replace("scope = \"read\"", "scope = \"mdl\"")
        ),
        extra: "\n[[scopes]]\nname = \"pid\"\ndescription = \"PID\"\n\n[[scopes]]\nname = \"mdl\"\ndescription = \"mDL\"\n".to_owned(),
        client_scope: Some("pid mdl".to_owned()),
        ..Options::default()
    })
    .await;
    issuer.set_data("pid", &Issuer::sd_jwt_claims(), false);
    issuer.set_data("mdl", &Issuer::mdoc_claims(), false);
    let holder = komainu_jose::SigningKey::generate_es256().unwrap();

    // Issues one Credential for `request` and checks it: `sd_jwt` tells the format.
    let issue = |token: String,
                 key: komainu_jose::SigningKey,
                 mut request: serde_json::Value,
                 sd_jwt: bool| {
        let (issuer, holder) = (&issuer, &holder);
        async move {
            request["proofs"] = json!({ "jwt": [issuer.proof(holder, None).await] });
            let (status, body) = issuer
                .post_json("/credential", &token, &key, &request)
                .await;
            assert_eq!(status, 200, "{body}");
            let credential = body["credentials"][0]["credential"].as_str().unwrap();
            if sd_jwt {
                assert_eq!(
                    sd_jwt_payload(credential)["vct"],
                    "https://issuer.example/pid"
                );
            } else {
                let mdoc = e2e_base64(credential);
                assert!(mdoc.windows(10).any(|w| w == b"1990-01-31"));
            }
        }
    };

    // Scene 1: one authorization with `scope=pid mdl`, then both Configurations.
    let (token, key, _) = issuer.token_with_scope(None, "pid mdl").await;
    issue(
        token.clone(),
        key.clone(),
        json!({ "credential_configuration_id": "pid" }),
        true,
    )
    .await;
    issue(
        token,
        key,
        json!({ "credential_configuration_id": "mdl" }),
        false,
    )
    .await;

    // Scene 2: one authorization with two `authorization_details`, then each identifier.
    let details = json!([
        { "type": "openid_credential", "credential_configuration_id": "pid" },
        { "type": "openid_credential", "credential_configuration_id": "mdl" },
    ])
    .to_string();
    let (token, key, response) = issuer.token(Some(&details)).await;
    let granted = response["authorization_details"].as_array().unwrap();
    assert_eq!(granted.len(), 2, "{response}");
    for detail in granted {
        let ids = detail["credential_identifiers"].as_array().unwrap();
        assert!(!ids.is_empty(), "{detail}");
        let sd_jwt = match detail["credential_configuration_id"].as_str().unwrap() {
            "pid" => true,
            "mdl" => false,
            other => panic!("unexpected configuration {other}"),
        };
        issue(
            token.clone(),
            key.clone(),
            json!({ "credential_identifier": ids[0] }),
            sd_jwt,
        )
        .await;
    }
}

fn e2e_base64(text: &str) -> Vec<u8> {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(text.trim_end_matches('='))
        .expect("base64url")
}

#[tokio::test(flavor = "multi_thread")]
async fn encrypted_request_and_response_work_end_to_end() {
    use e2e::*;
    use serde_json::json;
    let dir = std::env::temp_dir().join(format!("komainu-enc-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (server_key, file) = request_key_file(&dir.join("komainu.toml"));
    let issuer = Issuer::start(&Options {
        issuer: format!(
            "[credential_issuer.request_encryption]\nkeys = \"{file}\"\n[credential_issuer.response_encryption]\n"
        ),
        configurations: SD_JWT_CONFIGURATION.to_owned(),
        ..Options::default()
    })
    .await;
    issuer.set_data("pid", &Issuer::sd_jwt_claims(), false);
    let (token, key, _) = issuer.token(None).await;
    let holder = komainu_jose::SigningKey::generate_es256().unwrap();
    let wallet = komainu_jose::jwe::DecryptionKey::generate_p256(
        komainu_jose::jwe::KeyManagementAlgorithm::EcdhEs,
    )
    .unwrap()
    .with_kid(komainu_jose::Kid::try_new("wallet-1".to_owned()).unwrap());

    let metadata: serde_json::Value = serde_json::from_str(
        &issuer
            .http
            .get(format!(
                "{}/.well-known/openid-credential-issuer",
                issuer.base
            ))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(metadata["credential_request_encryption"]["jwks"]["keys"][0]["d"].is_null());
    assert!(metadata["credential_response_encryption"].is_object());

    // A plain request cannot ask for an encrypted response.
    let proof = issuer.proof(&holder, None).await;
    let body = json!({
        "credential_configuration_id": "pid", "proofs": { "jwt": [proof] },
        "credential_response_encryption": { "jwk": wallet.public_jwk(), "enc": "A128GCM" },
    });
    let r = issuer
        .post(
            "/credential",
            &token,
            &key,
            "application/json",
            body.to_string().into_bytes(),
        )
        .await;
    assert_eq!(r.status(), 400);
    assert!(
        r.text()
            .await
            .unwrap()
            .contains("invalid_encryption_parameters")
    );

    // Encrypted request (carrying the response encryption), encrypted response.
    let proof = issuer.proof(&holder, None).await;
    let body = json!({
        "credential_configuration_id": "pid", "proofs": { "jwt": [proof] },
        "credential_response_encryption": { "jwk": wallet.public_jwk(), "enc": "A256GCM" },
    });
    let r = issuer
        .post(
            "/credential",
            &token,
            &key,
            "application/jwt",
            seal(&server_key, &body),
        )
        .await;
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["content-type"], "application/jwt");
    let opened = open(&r.text().await.unwrap(), &wallet);
    assert!(
        opened["credentials"][0]["credential"].as_str().is_some(),
        "{opened}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn zip_values_make_the_server_accept_and_send_compressed_jwes() {
    use e2e::*;
    use komainu_jose::jwe::{self, CompressionAlgorithm, DecryptOptions, EncryptOptions};
    use serde_json::json;
    let dir = std::env::temp_dir().join(format!("komainu-zip-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (server_key, file) = request_key_file(&dir.join("komainu.toml"));
    let issuer = Issuer::start(&Options {
        issuer: format!(
            "[credential_issuer.request_encryption]\nkeys = \"{file}\"\nzip_values = [\"DEF\"]\n[credential_issuer.response_encryption]\nzip_values = [\"DEF\"]\n"
        ),
        configurations: SD_JWT_CONFIGURATION.to_owned(),
        ..Options::default()
    })
    .await;
    issuer.set_data("pid", &Issuer::sd_jwt_claims(), false);
    let (token, key, _) = issuer.token(None).await;
    let holder = komainu_jose::SigningKey::generate_es256().unwrap();
    let wallet = jwe::DecryptionKey::generate_p256(jwe::KeyManagementAlgorithm::EcdhEs)
        .unwrap()
        .with_kid(komainu_jose::Kid::try_new("wallet-1".to_owned()).unwrap());

    let metadata: serde_json::Value = serde_json::from_str(
        &issuer
            .http
            .get(format!(
                "{}/.well-known/openid-credential-issuer",
                issuer.base
            ))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        metadata["credential_request_encryption"]["zip_values_supported"],
        json!(["DEF"])
    );
    assert_eq!(
        metadata["credential_response_encryption"]["zip_values_supported"],
        json!(["DEF"])
    );

    // A compressed request that asks for a compressed response.
    let proof = issuer.proof(&holder, None).await;
    let body = json!({
        "credential_configuration_id": "pid", "proofs": { "jwt": [proof] },
        "credential_response_encryption": {
            "jwk": wallet.public_jwk(), "enc": "A256GCM", "zip": "DEF",
        },
    });
    let compressed = jwe::encrypt(
        body.to_string().as_bytes(),
        &server_key.encryption_key(),
        jwe::ContentEncryptionAlgorithm::A256Gcm,
        &EncryptOptions {
            zip: Some(CompressionAlgorithm::Deflate),
            ..EncryptOptions::default()
        },
    )
    .unwrap()
    .into_bytes();
    let r = issuer
        .post("/credential", &token, &key, "application/jwt", compressed)
        .await;
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["content-type"], "application/jwt");
    let text = r.text().await.unwrap();
    assert_eq!(
        jwe::peek_header(&text).unwrap().zip,
        Some(CompressionAlgorithm::Deflate)
    );
    let allowed = [CompressionAlgorithm::Deflate];
    let opened = jwe::decrypt_with_options(
        &text,
        &wallet,
        &DecryptOptions::new(&jwe::ContentEncryptionAlgorithm::ALL).allowed_zip(&allowed),
    )
    .unwrap();
    let opened: serde_json::Value = serde_json::from_slice(&opened.plaintext).unwrap();
    assert!(
        opened["credentials"][0]["credential"].as_str().is_some(),
        "{opened}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_required_key_attestation_is_enforced() {
    use e2e::*;
    use serde_json::json;
    let issuer = Issuer::start(&Options {
        configurations: format!("{SD_JWT_CONFIGURATION}key_attestations = \"required\"\n"),
        key_attestation_anchors: true,
        ..Options::default()
    })
    .await;
    issuer.set_data("pid", &Issuer::sd_jwt_claims(), false);
    let (token, key, _) = issuer.token(None).await;
    let holder = komainu_jose::SigningKey::generate_es256().unwrap();

    let proof = issuer.proof(&holder, None).await;
    let (status, body) = issuer
        .post_json(
            "/credential",
            &token,
            &key,
            &json!({ "credential_configuration_id": "pid", "proofs": { "jwt": [proof] } }),
        )
        .await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"], "invalid_proof");

    let attestation = issuer.attestation(&[&holder]).await;
    let proof = issuer.proof(&holder, Some(&attestation)).await;
    let (status, body) = issuer
        .post_json(
            "/credential",
            &token,
            &key,
            &json!({ "credential_configuration_id": "pid", "proofs": { "jwt": [proof] } }),
        )
        .await;
    assert_eq!(status, 200, "{body}");
}

#[test]
fn a_duplicate_openid_credential_type_is_a_config_error_and_the_example_loads() {
    let dir = std::env::temp_dir().join(format!("komainu-dup-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let anchors = dir.join("anchors.pem");
    std::fs::write(&anchors, "").unwrap();
    let config = dir.join("komainu.toml");
    let mut body = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config/komainu.example.toml"),
    )
    .unwrap();
    // The example parses and validates as it is.
    std::fs::write(&config, &body).unwrap();
    let mut loaded = komainu_server::config::load(Some(&config)).expect("example loads");
    komainu_server::config::validate(&mut loaded).expect("example validates");

    body = body.replace("[signing]\n", "").replace(
        "[credential_keys]\n",
        &format!(
            "[credential_keys]\nsd_jwt_vc_trust_anchors = \"{}\"\n",
            anchors.display()
        ),
    );
    body.push_str(
        "\n[signing]\nencryption_key = \"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\"\n[[authorization_details_types]]\ntype = \"openid_credential\"\ndescription = \"x\"\n[credential_issuer]\n[[credential_issuer.configurations]]\nid = \"pid\"\nformat = \"dc+sd-jwt\"\nvct = \"v\"\n",
    );
    std::fs::write(&config, &body).unwrap();
    let mut loaded = komainu_server::config::load(Some(&config)).expect("loads");
    let error = komainu_server::config::validate(&mut loaded).expect_err("duplicate");
    assert!(error.to_string().contains("openid_credential"), "{error}");
}

#[tokio::test(flavor = "multi_thread")]
async fn credential_requires_dpop_and_the_dpop_nonce_and_a_user_token() {
    use e2e::*;
    use serde_json::json;
    let issuer = Issuer::start(&Options {
        configurations: SD_JWT_CONFIGURATION.to_owned(),
        extra: "\n[dpop]\nnonce_secret = \"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\"\n"
            .to_owned(),
        ..Options::default()
    })
    .await;
    issuer.set_data("pid", &Issuer::sd_jwt_claims(), false);
    let (token, key, _) = issuer.token(None).await;
    let url = format!("{}/credential", issuer.base);
    let body = json!({ "credential_configuration_id": "pid" }).to_string();

    // A Bearer token that is not DPoP-bound is refused: DPoP is required.
    let bearer = issuer.unbound_token().await;
    let r = issuer
        .http
        .post(&url)
        .header("authorization", format!("Bearer {bearer}"))
        .header("content-type", "application/json")
        .body(body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);
    let challenge = r.headers()["www-authenticate"].to_str().unwrap();
    assert!(challenge.starts_with("DPoP"), "{challenge}");

    // A proof without a nonce: use_dpop_nonce with a fresh DPoP-Nonce.
    let r = issuer
        .http
        .post(&url)
        .header("authorization", format!("DPoP {token}"))
        .header("dpop", dpop(&key, "POST", &url, Some(&token)))
        .header("content-type", "application/json")
        .body(body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);
    let challenge = r.headers()["www-authenticate"].to_str().unwrap().to_owned();
    assert!(challenge.contains("use_dpop_nonce"), "{challenge}");
    let nonce = r.headers()["dpop-nonce"].to_str().unwrap().to_owned();

    // With that nonce a Credential is issued.
    let holder = komainu_jose::SigningKey::generate_es256().unwrap();
    let proof = issuer.proof(&holder, None).await;
    let body = json!({ "credential_configuration_id": "pid", "proofs": { "jwt": [proof] } });
    let r = issuer
        .http
        .post(&url)
        .header("authorization", format!("DPoP {token}"))
        .header(
            "dpop",
            dpop_with_nonce(&key, "POST", &url, Some(&token), Some(&nonce)),
        )
        .header("content-type", "application/json")
        .body(body.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap());

    // A client_credentials token has no subject: no user data to issue from.
    let (machine, machine_key) = issuer.machine_token().await;
    let proof = issuer.proof(&holder, None).await;
    let (status, refused) = issuer
        .post_json(
            "/credential",
            &machine,
            &machine_key,
            &json!({ "credential_configuration_id": "pid", "proofs": { "jwt": [proof] } }),
        )
        .await;
    assert_eq!(status, 400, "{refused}");
    assert_eq!(refused["error"], "credential_request_denied", "{refused}");
}

const ISSUER_STATE_SECRET: &str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";

/// The `issuer_state` of the authorization code grant of an offer.
fn issuer_state_of(offer: &serde_json::Value) -> String {
    offer["grants"]["authorization_code"]["issuer_state"]
        .as_str()
        .expect("issuer_state")
        .to_owned()
}

#[tokio::test(flavor = "multi_thread")]
async fn credential_offer_create_prints_by_value_and_by_reference_offers() {
    use e2e::*;
    let issuer = Issuer::start(&Options {
        issuer: format!("issuer_state_secret = \"{ISSUER_STATE_SECRET}\"\n"),
        configurations: format!(
            "{SD_JWT_CONFIGURATION}{}",
            MDOC_CONFIGURATION.replace("scope = \"read\"", "scope = \"mdl\"")
        ),
        extra: "\n[[scopes]]\nname = \"mdl\"\ndescription = \"mDL\"\n".to_owned(),
        ..Options::default()
    })
    .await;

    // By value.
    let out = common::run(
        &issuer.config,
        &[
            "credential-offer",
            "create",
            "--configuration",
            "pid",
            "--configuration",
            "mdl",
            "--output",
            "json",
        ],
        None,
    );
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let printed: serde_json::Value = serde_json::from_str(&common::stdout(&out)).unwrap();
    let offer = &printed["offer"];
    assert_eq!(offer["credential_issuer"], issuer.base.as_str());
    assert_eq!(
        offer["credential_configuration_ids"],
        json_ids(&["pid", "mdl"])
    );
    let uri = printed["uri"].as_str().unwrap();
    assert!(
        uri.starts_with("openid-credential-offer://?credential_offer="),
        "{uri}"
    );
    assert!(!issuer_state_of(offer).is_empty());
    // The URI carries the same offer in its `credential_offer` query parameter.
    let parsed = url::Url::parse(uri).unwrap();
    let inline = parsed
        .query_pairs()
        .find(|(k, _)| k == "credential_offer")
        .map(|(_, v)| v.into_owned())
        .expect("credential_offer");
    let inline: serde_json::Value = serde_json::from_str(&inline).unwrap();
    assert_eq!(
        inline["credential_configuration_ids"],
        json_ids(&["pid", "mdl"])
    );
    assert_eq!(issuer_state_of(&inline), issuer_state_of(offer), "{inline}");

    // The plain output is the URI alone.
    let out = common::run(
        &issuer.config,
        &["credential-offer", "create", "--configuration", "pid"],
        None,
    );
    assert_eq!(out.status.code(), Some(0));
    let text = common::stdout(&out);
    assert!(
        text.trim().starts_with("openid-credential-offer://"),
        "{text}"
    );
    assert_eq!(text.trim().lines().count(), 1);

    // By reference: the URI points at /credential-offer/{id}, which serves the offer.
    let out = common::run(
        &issuer.config,
        &[
            "credential-offer",
            "create",
            "--configuration",
            "pid",
            "--by-reference",
            "--output",
            "json",
        ],
        None,
    );
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let printed: serde_json::Value = serde_json::from_str(&common::stdout(&out)).unwrap();
    let uri = url::Url::parse(printed["uri"].as_str().unwrap()).unwrap();
    let target = uri
        .query_pairs()
        .find(|(k, _)| k == "credential_offer_uri")
        .map(|(_, v)| v.into_owned())
        .expect("credential_offer_uri");
    assert!(
        target.starts_with(&format!("{}/credential-offer/", issuer.base)),
        "{target}"
    );
    let response = issuer.http.get(&target).send().await.unwrap();
    assert_eq!(response.status(), 200);
    let served: serde_json::Value = serde_json::from_str(&response.text().await.unwrap()).unwrap();
    assert_eq!(served, printed["offer"]);
    let missing = issuer
        .http
        .get(format!(
            "{}/credential-offer/AAAAAAAAAAAAAAAAAAAAAA",
            issuer.base
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(missing.status(), 404);
}

/// An `issuer_state` in the format of the design (4.3) that expired an hour ago.
fn expired_issuer_state(ids: &[&str]) -> String {
    use base64::Engine as _;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use hmac::{Hmac, KeyInit, Mac};
    let secret = STANDARD.decode(ISSUER_STATE_SECRET).unwrap();
    let expires = time::OffsetDateTime::now_utc().unix_timestamp() - 3600;
    let signed = format!(
        "v1.{expires}.{}.{}",
        URL_SAFE_NO_PAD.encode(ids.join(",")),
        URL_SAFE_NO_PAD.encode([9u8; 16])
    );
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(&secret).unwrap();
    mac.update(signed.as_bytes());
    format!(
        "{signed}.{}",
        URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
    )
}

fn json_ids(ids: &[&str]) -> serde_json::Value {
    serde_json::json!(ids)
}

#[tokio::test(flavor = "multi_thread")]
async fn par_accepts_the_issuer_state_of_an_offer_and_rejects_changed_or_expired_ones() {
    use e2e::*;
    let issuer = Issuer::start(&Options {
        issuer: format!("issuer_state_secret = \"{ISSUER_STATE_SECRET}\"\n"),
        configurations: SD_JWT_CONFIGURATION.to_owned(),
        ..Options::default()
    })
    .await;
    let out = common::run(
        &issuer.config,
        &[
            "credential-offer",
            "create",
            "--configuration",
            "pid",
            "--output",
            "json",
        ],
        None,
    );
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let printed: serde_json::Value = serde_json::from_str(&common::stdout(&out)).unwrap();
    let state = issuer_state_of(&printed["offer"]);

    let (status, body) = issuer.par_with_issuer_state(&state).await;
    assert_eq!(status, 201, "{body}");
    assert!(body["request_uri"].as_str().is_some(), "{body}");

    // One character of the MAC changed (the first one: all its bits count, and the value stays
    // valid base64url).
    let mut changed = state.clone().into_bytes();
    let first = state.rfind('.').expect("mac") + 1;
    changed[first] = if changed[first] == b'A' { b'B' } else { b'A' };
    let (status, body) = issuer
        .par_with_issuer_state(&String::from_utf8(changed).unwrap())
        .await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"], "invalid_request", "{body}");

    // A value of another form.
    let (status, body) = issuer.par_with_issuer_state("not-an-issuer-state").await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"], "invalid_request", "{body}");

    // Expired: signed with the same secret, with an expiry in the past.
    let expired = expired_issuer_state(&["pid"]);
    let (status, body) = issuer.par_with_issuer_state(&expired).await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"], "invalid_request", "{body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn credential_offer_create_needs_the_secret_the_section_and_a_known_configuration() {
    // There is no [credential_issuer] section: exit code 2.
    let db = common::start_db().await;
    let listeners = common::Listeners::bind();
    let config = common::write_config(&db.url, listeners.main_addr(), listeners.ops_addr());
    let args = ["credential-offer", "create", "--configuration", "pid"];
    let out = common::run(&config, &args, None);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("[credential_issuer]"));

    common::append_issuer(&config);
    let out = common::run(&config, &args, None);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("issuer_state_secret"), "{stderr}");
    assert!(!stderr.contains("openid-credential-offer"));

    let mut body = std::fs::read_to_string(&config).unwrap();
    body = body.replace(
        "[credential_issuer]\n",
        &format!("[credential_issuer]\nissuer_state_secret = \"{ISSUER_STATE_SECRET}\"\n"),
    );
    std::fs::write(&config, body).unwrap();
    let out = common::run(&config, &args, None);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let out = common::run(
        &config,
        &["credential-offer", "create", "--configuration", "nope"],
        None,
    );
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    // By reference needs the database tables: not migrated, so keeping the offer fails with 1.
    let out = common::run(
        &config,
        &[args[0], args[1], args[2], args[3], "--by-reference"],
        None,
    );
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("cannot keep the offer"), "{stderr}");
}

fn cli_in(issuer: &e2e::Issuer, args: &[&str]) -> String {
    let out = common::run(&issuer.config, args, None);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    common::stdout(&out)
}

#[tokio::test(flavor = "multi_thread")]
async fn status_list_entries_are_issued_served_and_revoked_with_the_cli() {
    use base64::Engine as _;
    use e2e::*;
    use serde_json::json;
    let issuer = Issuer::start(&Options {
        configurations: SD_JWT_CONFIGURATION.to_owned(),
        extra: "[credential_issuer.status_list]\nbits = 1\nlist_size = 64\nttl_secs = 1\nvalidity_secs = 3600\n".to_owned(),
        ..Options::default()
    })
    .await;
    issuer.set_data("pid", &Issuer::sd_jwt_claims(), false);
    let (token, key, _) = issuer.token(None).await;
    let holder = komainu_jose::SigningKey::generate_es256().unwrap();
    let proof = issuer.proof(&holder, None).await;
    let (status, body) = issuer
        .post_json(
            "/credential",
            &token,
            &key,
            &json!({ "credential_configuration_id": "pid", "proofs": { "jwt": [proof] } }),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    let payload = sd_jwt_payload(body["credentials"][0]["credential"].as_str().unwrap());
    let reference = &payload["status"]["status_list"];
    let idx = reference["idx"].as_u64().expect("idx");
    let uri = reference["uri"].as_str().expect("uri").to_owned();

    // The Status List Token: `statuslist+jwt`, signed with the status-list key (x5c).
    let fetch = async || {
        let response = issuer.http.get(&uri).send().await.unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(
            response.headers()["content-type"],
            "application/statuslist+jwt"
        );
        response.text().await.unwrap()
    };
    let bit = |token: &str| {
        let part = |n: usize| -> serde_json::Value {
            let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(token.split('.').nth(n).unwrap())
                .unwrap();
            serde_json::from_slice(&raw).unwrap()
        };
        assert_eq!(part(0)["typ"], "statuslist+jwt");
        assert!(part(0)["x5c"].as_array().is_some_and(|c| !c.is_empty()));
        let list = &part(1)["status_list"];
        assert_eq!(list["bits"], 1);
        let list = komainu_status_list::StatusList::from_lst(
            komainu_status_list::Bits::One,
            list["lst"].as_str().unwrap(),
        )
        .unwrap();
        u64::from(list.get(idx as u32).unwrap().value())
    };
    assert_eq!(bit(&fetch().await), 0);

    let listing = cli_in(&issuer, &["credential-status", "list", "--user", "alice"]);
    let line = listing
        .lines()
        .find(|l| l.contains(&format!("  {idx}  valid  pid  ")))
        .unwrap_or_else(|| panic!("{listing}"));
    let list_id = line.split_whitespace().next().unwrap().to_owned();
    assert!(uri.ends_with(&list_id), "{uri} {list_id}");
    let other = cli_in(
        &issuer,
        &[
            "credential-status",
            "list",
            "--user",
            "alice",
            "--configuration",
            "none",
        ],
    );
    assert_eq!(other, "");

    cli_in(
        &issuer,
        &[
            "credential-status",
            "set",
            "--list",
            &list_id,
            "--index",
            &idx.to_string(),
            "--status",
            "invalid",
        ],
    );
    // The token is cached for `ttl_secs` (1).
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(bit(&fetch().await), 1);
    assert!(
        cli_in(&issuer, &["credential-status", "list", "--user", "alice"]).contains("  invalid  ")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn credential_status_needs_the_status_list_section() {
    use e2e::*;
    let issuer = Issuer::start(&Options {
        configurations: SD_JWT_CONFIGURATION.to_owned(),
        ..Options::default()
    })
    .await;
    let out = common::run(
        &issuer.config,
        &["credential-status", "list", "--user", "alice"],
        None,
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("credential_issuer.status_list"));
}

#[tokio::test(flavor = "multi_thread")]
async fn credential_status_failures_exit_with_1() {
    use e2e::*;
    let issuer = Issuer::start(&Options {
        configurations: SD_JWT_CONFIGURATION.to_owned(),
        extra: "[credential_issuer.status_list]\nbits = 1\n".to_owned(),
        ..Options::default()
    })
    .await;
    let missing_user = common::run(
        &issuer.config,
        &["credential-status", "list", "--user", "nobody"],
        None,
    );
    assert_eq!(missing_user.status.code(), Some(1));
    let unknown_list = common::run(
        &issuer.config,
        &[
            "credential-status",
            "set",
            "--list",
            "AAAAAAAAAAAAAAAAAAAAAA",
            "--index",
            "0",
            "--status",
            "suspended",
        ],
        None,
    );
    assert_eq!(unknown_list.status.code(), Some(1));
}
