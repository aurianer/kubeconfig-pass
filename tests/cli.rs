//! End-to-end tests: the real kpass binary and daemon, with a fake standing in for `pass`.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};

const KUBECONFIG: &str = "\
apiVersion: v1
kind: Config
clusters:
- name: prod
  cluster: {server: 'https://k8s.example.org:6443'}
users:
- name: alice
  user: {token: tok-alice-SECRET}
- name: bob
  user:
    client-certificate-data: Q0VSVApMSU5FMgo=
    client-key-data: S0VZLVNFQ1JFVAo=
";

const FAKE_PASS: &str = "#!/bin/sh
echo call >> \"$FAKE_PASS_DIR/calls\"
[ \"$1\" = show ] && cat \"$FAKE_PASS_DIR/$2\"
";

static COUNTER: AtomicU32 = AtomicU32::new(0);

/// Private runtime directory and fake `pass` for one test; stops the daemon when dropped.
struct Sandbox {
    dir: PathBuf,
}

impl Sandbox {
    fn new() -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("kpass-{}-{id}", std::process::id()));
        fs::create_dir_all(dir.join("bin")).unwrap();
        fs::create_dir_all(dir.join("run")).unwrap();
        fs::create_dir_all(dir.join("store/work")).unwrap();
        fs::write(dir.join("store/work/prod"), KUBECONFIG).unwrap();
        let pass = dir.join("bin/pass");
        fs::write(&pass, FAKE_PASS).unwrap();
        fs::set_permissions(&pass, fs::Permissions::from_mode(0o755)).unwrap();
        Self { dir }
    }

    fn kpass(&self, args: &[&str]) -> Output {
        let path = format!("{}:{}", self.dir.join("bin").display(), env!("PATH"));
        Command::new(env!("CARGO_BIN_EXE_kpass"))
            .args(args)
            .env("PATH", path)
            .env("KPASS_RUNTIME_DIR", self.dir.join("run"))
            .env("KPASS_TTL_MINUTES", "1")
            .env("FAKE_PASS_DIR", self.dir.join("store"))
            .output()
            .unwrap()
    }

    fn stdout(&self, args: &[&str]) -> String {
        let output = self.kpass(args);
        assert!(
            output.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    }

    fn pass_calls(&self) -> usize {
        fs::read_to_string(self.dir.join("store/calls")).map_or(0, |log| log.lines().count())
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        self.kpass(&["lock"]);
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn credential_is_decrypted_once_then_served_from_the_daemon() {
    let sandbox = Sandbox::new();
    let first = sandbox.stdout(&["credential", "work/prod", "alice"]);
    assert!(first.starts_with(
        r#"{"apiVersion":"client.authentication.k8s.io/v1","kind":"ExecCredential","status":{"#
    ));
    assert!(first.contains(r#""expirationTimestamp":"20"#), "{first}");
    assert!(
        first
            .trim_end()
            .ends_with(r#""token":"tok-alice-SECRET"}}"#),
        "{first}"
    );

    let second = sandbox.stdout(&["credential", "work/prod", "alice"]);
    assert_eq!(first, second, "cached reply keeps the original expiry");
    assert_eq!(sandbox.pass_calls(), 1);
}

#[test]
fn one_decryption_caches_every_user_of_the_entry() {
    let sandbox = Sandbox::new();
    sandbox.stdout(&["credential", "work/prod", "alice"]);
    let bob = sandbox.stdout(&["credential", "work/prod", "bob"]);
    assert!(
        bob.contains(r#""clientCertificateData":"CERT\nLINE2\n""#),
        "{bob}"
    );
    assert!(bob.contains(r#""clientKeyData":"KEY-SECRET\n""#), "{bob}");
    assert_eq!(sandbox.pass_calls(), 1);
}

#[test]
fn status_lists_names_but_never_secrets() {
    let sandbox = Sandbox::new();
    assert!(sandbox.stdout(&["status"]).contains("no daemon running"));
    sandbox.stdout(&["credential", "work/prod", "alice"]);
    let status = sandbox.stdout(&["status"]);
    assert!(
        status.contains("work/prod  user alice  expires in 1 min"),
        "{status}"
    );
    assert!(status.contains("work/prod  user bob"), "{status}");
    assert!(!status.contains("SECRET"), "{status}");
}

#[test]
fn lock_wipes_the_cache_and_stops_the_daemon() {
    let sandbox = Sandbox::new();
    sandbox.stdout(&["credential", "work/prod", "alice"]);
    assert!(sandbox.stdout(&["lock"]).contains("cache wiped"));
    assert!(sandbox.stdout(&["status"]).contains("no daemon running"));
    sandbox.stdout(&["credential", "work/prod", "alice"]);
    assert_eq!(sandbox.pass_calls(), 2);
}

#[test]
fn nothing_secret_is_written_to_the_runtime_directory() {
    let sandbox = Sandbox::new();
    sandbox.stdout(&["credential", "work/prod", "alice"]);
    let kpass_dir = sandbox.dir.join("run/kpass");
    let names: Vec<_> = fs::read_dir(&kpass_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, ["daemon.sock"]);
    let mode = fs::metadata(&kpass_dir).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o700);
}

#[test]
fn pubconfig_contains_no_secrets() {
    let sandbox = Sandbox::new();
    let public = sandbox.stdout(&["pubconfig", "work/prod"]);
    assert!(public.contains("command: kpass"), "{public}");
    assert!(public.contains("https://k8s.example.org:6443"), "{public}");
    assert!(
        !public.contains("SECRET") && !public.contains("S0VZLVNFQ1JFVAo="),
        "{public}"
    );
}

#[test]
fn failures_are_reported() {
    let sandbox = Sandbox::new();
    for args in [
        &["credential", "work/missing", "alice"][..],
        &["credential", "work/prod", "nobody"],
        &["credential", "--help", "alice"],
        &["pubconfig", "-c"],
        &["bogus"],
    ] {
        let output = sandbox.kpass(args);
        assert!(!output.status.success(), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
    }
}
