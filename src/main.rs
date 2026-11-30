//! kpass: Kubernetes credentials from the `pass` password manager, cached in locked memory.

mod client;
mod daemon;
mod encode;
mod harden;
mod kubeconfig;
mod locked;
mod paths;
mod proto;
mod store;

use std::env;
use std::io::Write;
use std::process::{Command, ExitCode, Stdio};

use zeroize::Zeroizing;

use encode::{rfc3339, unix_now};

const USAGE: &str = "\
Usage:
  kpass pubconfig <entry>            print the public kubeconfig (no secrets) for a pass entry
  kpass credential <entry> <user>    print credentials for kubectl (called by kubectl)
  kpass status                       list cached credentials and when they expire
  kpass lock                         wipe all cached credentials now

Environment:
  KPASS_TTL_MINUTES   how long credentials stay cached (default 60)
  KPASS_RUNTIME_DIR   parent of the daemon socket directory (default $XDG_RUNTIME_DIR)
";

fn main() -> ExitCode {
    harden::harden_process();
    let args: Vec<String> = env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args[..] {
        ["pubconfig", entry] => pubconfig(entry),
        ["credential", entry, user] => credential(entry, user),
        ["status"] => status(),
        ["lock"] => lock(),
        ["daemon"] => daemon::run(),
        ["-h" | "--help"] => {
            print!("{USAGE}");
            Ok(())
        }
        ["--version"] => {
            println!("kpass {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        _ => {
            eprint!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("kpass: {message}");
            ExitCode::FAILURE
        }
    }
}

fn ttl_secs() -> Result<u32, String> {
    let minutes = match env::var("KPASS_TTL_MINUTES") {
        Ok(text) => text.parse::<u32>().ok().filter(|m| *m > 0),
        Err(_) => Some(60),
    };
    minutes
        .and_then(|m| m.checked_mul(60))
        .ok_or("KPASS_TTL_MINUTES must be a positive whole number".into())
}

/// Decrypts the kubeconfig by running `pass show`; PIN prompts reach the user as usual.
fn fetch(entry: &str) -> Result<Zeroizing<String>, String> {
    // A leading dash would be read by pass as an option.
    if entry.is_empty() || entry.starts_with('-') || entry.chars().any(char::is_control) {
        return Err(format!("invalid entry name '{entry}'"));
    }
    let output = Command::new("pass")
        .args(["show", entry])
        .stdin(Stdio::inherit())
        .stderr(Stdio::inherit())
        .output()
        .map_err(|e| format!("cannot run pass: {e}"))?;
    let stdout = Zeroizing::new(output.stdout);
    if !output.status.success() {
        return Err(format!("'pass show {entry}' failed"));
    }
    match std::str::from_utf8(&stdout) {
        Ok(text) => Ok(Zeroizing::new(text.to_string())),
        Err(_) => Err(format!("pass entry '{entry}' is not text")),
    }
}

fn cache_key(entry: &str, user: &str) -> Vec<u8> {
    [entry.as_bytes(), b"\0", user.as_bytes()].concat()
}

fn pubconfig(entry: &str) -> Result<(), String> {
    let text = fetch(entry)?;
    print!("{}", kubeconfig::pubconfig(&text, entry)?);
    Ok(())
}

/// A broken cache must not block cluster access, so daemon errors are only warnings here.
fn credential(entry: &str, user: &str) -> Result<(), String> {
    let cached = client::get(&cache_key(entry, user)).unwrap_or_else(|e| {
        eprintln!("kpass: warning: {e}");
        None
    });
    let (deadline, fragment) = match cached {
        Some(hit) => hit,
        None => {
            let ttl = ttl_secs()?;
            let text = fetch(entry)?;
            let mut wanted = None;
            let mut warned = false;
            for found in kubeconfig::credentials(&text)? {
                let stored = client::put(&cache_key(entry, &found.user), ttl, &found.fragment);
                if let (Err(e), false) = (stored, warned) {
                    eprintln!("kpass: warning: not cached: {e}");
                    warned = true;
                }
                if found.user == user {
                    wanted = Some(found.fragment);
                }
            }
            let fragment = wanted.ok_or(format!(
                "pass entry '{entry}' has no token or key for user '{user}'"
            ))?;
            (unix_now() + u64::from(ttl), fragment)
        }
    };
    let mut out = Zeroizing::new(Vec::with_capacity(fragment.len() + 160));
    out.extend_from_slice(
        br#"{"apiVersion":"client.authentication.k8s.io/v1","kind":"ExecCredential","status":{"#,
    );
    out.extend_from_slice(format!("\"expirationTimestamp\":\"{}\",", rfc3339(deadline)).as_bytes());
    out.extend_from_slice(&fragment);
    out.extend_from_slice(b"}}\n");
    std::io::stdout()
        .write_all(&out)
        .map_err(|e| format!("cannot write credential: {e}"))
}

fn status() -> Result<(), String> {
    let Some(entries) = client::status()? else {
        println!("no daemon running; nothing is cached");
        return Ok(());
    };
    let now = unix_now();
    for (key, deadline) in &entries {
        let key = String::from_utf8_lossy(key);
        let (entry, user) = key.split_once('\0').unwrap_or((&key, ""));
        let minutes = deadline.saturating_sub(now).div_ceil(60);
        println!("{entry}  user {user}  expires in {minutes} min");
    }
    if entries.is_empty() {
        println!("daemon running; nothing is cached");
    }
    Ok(())
}

fn lock() -> Result<(), String> {
    if client::lock()? {
        println!("cache wiped, daemon stopped");
    } else {
        println!("no daemon running; nothing was cached");
    }
    Ok(())
}
