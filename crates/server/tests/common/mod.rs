//! Shared helpers: a PostgreSQL container, a config file and the `komainu` binary.
#![allow(dead_code)]

use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::process::Output;
use std::sync::atomic::{AtomicU32, Ordering};

use komainu::adapter_postgres::{PgStoreConfig, connect, migrate};
use komainu::domain::Secret;
use sqlx::PgPool;
use testcontainers_modules::postgres::Postgres;
use testcontainers_modules::testcontainers::runners::AsyncRunner;
use testcontainers_modules::testcontainers::{ContainerAsync, ImageExt};

pub struct TestDb {
    pub pool: PgPool,
    pub url: String,
    _container: ContainerAsync<Postgres>,
}

/// Starts `postgres:16-alpine` and applies the migrations.
pub async fn start_db() -> TestDb {
    let container = Postgres::default()
        .with_tag("16-alpine")
        .start()
        .await
        .expect("start postgres container");
    let port = container.get_host_port_ipv4(5432).await.expect("port");
    let url = format!("postgres://postgres:postgres@127.0.0.1:{port}/postgres");
    let pool = connect(&PgStoreConfig::new(Secret::new(url.clone())))
        .await
        .expect("connect");
    migrate(&pool).await.expect("migrate");
    TestDb {
        pool,
        url,
        _container: container,
    }
}

/// A `komainu serve` child process that is killed and reaped on drop, so that a failing
/// assertion never leaves it running. Its output goes to a file that is shown when the
/// process exits before it is ready.
pub struct ServeProcess {
    child: std::process::Child,
    log: PathBuf,
}

impl ServeProcess {
    pub fn spawn(config: &std::path::Path, listeners: Listeners) -> Self {
        let log = config.with_file_name("serve.log");
        let file = std::fs::File::create(&log).expect("create log file");
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_komainu"));
        command
            .env_clear()
            .arg("--config")
            .arg(config)
            .arg("serve")
            .stdout(file.try_clone().expect("clone log file"))
            .stderr(file);
        hand_over(&mut command, listeners);
        let child = command.spawn().expect("spawn komainu");
        Self { child, log }
    }

    pub fn id(&self) -> u32 {
        self.child.id()
    }

    /// Panics with the process output when it has already exited.
    pub fn assert_running(&mut self) {
        if let Some(status) = self.child.try_wait().expect("try_wait") {
            let output = std::fs::read_to_string(&self.log).unwrap_or_default();
            panic!("komainu serve exited early with {status}:\n{output}");
        }
    }

    /// Waits for the process to exit.
    pub fn wait(&mut self) -> std::process::ExitStatus {
        self.child.wait().expect("wait")
    }
}

impl Drop for ServeProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Two listeners bound to free local ports, kept open until they are handed to the server.
pub struct Listeners {
    pub main: TcpListener,
    pub ops: TcpListener,
}

impl Listeners {
    pub fn bind() -> Self {
        Self {
            main: TcpListener::bind("127.0.0.1:0").expect("bind main"),
            ops: TcpListener::bind("127.0.0.1:0").expect("bind ops"),
        }
    }

    pub fn main_addr(&self) -> SocketAddr {
        self.main.local_addr().expect("main addr")
    }

    pub fn ops_addr(&self) -> SocketAddr {
        self.ops.local_addr().expect("ops addr")
    }
}

/// Hands the listeners to `command` as inherited sockets (systemd style): main is fd 3, ops
/// is fd 4. Call it after `env_clear`. The `Command` owns the parent's copies, so they stay
/// open until it is dropped, which is after the spawn.
pub fn hand_over(command: &mut std::process::Command, listeners: Listeners) {
    use command_fds::{CommandFdExt, FdMapping};
    use std::os::fd::OwnedFd;
    let main: OwnedFd = listeners.main.into();
    let ops: OwnedFd = listeners.ops.into();
    command
        .fd_mappings(vec![
            FdMapping {
                parent_fd: main,
                child_fd: 3,
            },
            FdMapping {
                parent_fd: ops,
                child_fd: 4,
            },
        ])
        .expect("map the listener fds")
        .env("LISTEN_FDS", "2");
}

static NEXT: AtomicU32 = AtomicU32::new(0);

/// Writes a configuration file for `db_url` and returns its path.
pub fn write_config(db_url: &str, listen: SocketAddr, ops: SocketAddr) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "komainu-server-test-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).expect("create dir");
    let path = dir.join("komainu.toml");
    let body = format!(
        r#"
[server]
listen = "{listen}"
public_base_url = "http://{listen}"
allow_insecure_http = true

[ops]
listen = "{ops}"

[database]
url = "{db_url}"

[session]
cookie_secure = false

[[scopes]]
name = "read"
description = "Read your data"

[[scopes]]
name = "write"
description = "Modify your data"

[cleanup]
enabled = false

[log]
format = "pretty"
"#
    );
    std::fs::write(&path, body).expect("write config");
    path
}

pub fn command(config: &std::path::Path) -> assert_cmd::Command {
    let mut command = assert_cmd::Command::new(env!("CARGO_BIN_EXE_komainu"));
    command
        .env_remove("RUST_LOG")
        .env_clear()
        .arg("--config")
        .arg(config);
    command
}

pub fn run(config: &std::path::Path, args: &[&str], stdin: Option<&str>) -> Output {
    let mut command = command(config);
    command.args(args);
    if let Some(stdin) = stdin {
        command.write_stdin(stdin);
    }
    command.output().expect("run komainu")
}

pub fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// The rest of the first line of `out` that starts with `<name>: `.
///
/// # Panics
/// With `out` in the message when there is no such line.
pub fn field(out: &str, name: &str) -> String {
    out.lines()
        .find_map(|l| l.strip_prefix(&format!("{name}: ")))
        .unwrap_or_else(|| panic!("no {name} in {out}"))
        .to_owned()
}

/// Adds `[proxy]` with `client_cert = true` and `[oauth]` with the trust anchors of
/// `tls_client_auth` to a configuration file that has neither section.
pub fn append_mtls(config: &std::path::Path) {
    use komainu_jose::x509::test_util::{TestCa, TestCurve};
    let ca = TestCa::iaca(TestCurve::P256, time::OffsetDateTime::now_utc());
    let anchors = config.with_file_name("client-anchors.pem");
    std::fs::write(&anchors, ca.certificate_pem()).expect("write anchors");
    let mut body = std::fs::read_to_string(config).expect("read config");
    body.push_str(&format!(
        "\n[proxy]\ntrusted = [\"10.0.0.0/8\"]\nclient_cert = true\n\n[oauth]\ntls_client_auth_trust_anchors = \"{}\"\n",
        anchors.display()
    ));
    std::fs::write(config, body).expect("write config");
}

/// Adds `[signing]`, `[credential_keys]` and a `[credential_issuer]` with the configuration
/// `pid` (SD-JWT VC) to a configuration file.
pub fn append_issuer(config: &std::path::Path) {
    use komainu_jose::x509::test_util::{TestCa, TestCurve};
    let ca = TestCa::iaca(TestCurve::P256, time::OffsetDateTime::now_utc());
    let anchors = config.with_file_name("anchors.pem");
    std::fs::write(&anchors, ca.certificate_pem()).expect("write anchors");
    let mut body = std::fs::read_to_string(config).expect("read config");
    body.push_str(&format!(
        r#"
[signing]
encryption_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

[credential_keys]
sd_jwt_vc_trust_anchors = "{}"

[credential_issuer]
display_name = "Test Issuer"

[[credential_issuer.configurations]]
id = "pid"
format = "dc+sd-jwt"
vct = "https://issuer.example/pid"
proof_signing_algs = ["ES256"]
"#,
        anchors.display()
    ));
    std::fs::write(config, body).expect("write config");
}
