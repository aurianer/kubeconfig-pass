//! Client side of the daemon protocol, including starting the daemon on demand.

use std::env;
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::thread::sleep;
use std::time::Duration;

use zeroize::Zeroizing;

use crate::paths;
use crate::proto::*;

/// Expiry time (Unix seconds) and value of a cached credential.
pub type Cached = (u64, Zeroizing<Vec<u8>>);
/// Cached keys with their expiry times (Unix seconds).
pub type Listing = Vec<(Vec<u8>, u64)>;

/// Connects to the daemon. Without `autostart`, a missing daemon yields None.
fn connect(autostart: bool) -> Result<Option<UnixStream>, String> {
    let path = paths::socket_path()?;
    let secured = |stream: UnixStream| {
        secure_stream(&stream).map_err(|e| format!("daemon socket: {e}"))?;
        Ok(Some(stream))
    };
    if let Ok(stream) = UnixStream::connect(&path) {
        return secured(stream);
    }
    if !autostart {
        return Ok(None);
    }
    spawn_daemon()?;
    for _ in 0..100 {
        sleep(Duration::from_millis(20));
        if let Ok(stream) = UnixStream::connect(&path) {
            return secured(stream);
        }
    }
    Err("the daemon did not start".into())
}

fn spawn_daemon() -> Result<(), String> {
    let exe = env::current_exe().map_err(|e| format!("cannot locate kpass: {e}"))?;
    let mut command = Command::new(exe);
    command
        .arg("daemon")
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // SAFETY: setsid is async-signal-safe; it detaches the daemon from our terminal.
    unsafe {
        command.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    command
        .spawn()
        .map(drop)
        .map_err(|e| format!("cannot start the daemon: {e}"))
}

fn io_err(e: io::Error) -> String {
    format!("daemon communication failed: {e}")
}

pub fn get(key: &[u8]) -> Result<Option<Cached>, String> {
    let Some(mut stream) = connect(false)? else {
        return Ok(None);
    };
    let mut request = || -> io::Result<_> {
        stream.write_all(&[OP_GET])?;
        write_bytes(&mut stream, key)?;
        if read_u8(&mut stream)? != ST_OK {
            return Ok(None);
        }
        let deadline = read_u64(&mut stream)?;
        let mut value = Zeroizing::new(vec![0; read_len(&mut stream, MAX_VALUE)?]);
        stream.read_exact(&mut value)?;
        Ok(Some((deadline, value)))
    };
    request().map_err(io_err)
}

pub fn put(key: &[u8], ttl_secs: u32, value: &[u8]) -> Result<(), String> {
    let mut stream = connect(true)?.expect("autostart returns a stream or an error");
    let mut request = || -> io::Result<_> {
        stream.write_all(&[OP_PUT])?;
        write_bytes(&mut stream, key)?;
        stream.write_all(&ttl_secs.to_be_bytes())?;
        write_bytes(&mut stream, value)?;
        if read_u8(&mut stream)? == ST_OK {
            return Ok(Ok(()));
        }
        let message = read_bytes(&mut stream, MAX_KEY)?;
        Ok(Err(String::from_utf8_lossy(&message).into_owned()))
    };
    request().map_err(io_err)?
}

/// Wipes the cache and stops the daemon. Returns false when no daemon was running.
pub fn lock() -> Result<bool, String> {
    let Some(mut stream) = connect(false)? else {
        return Ok(false);
    };
    stream.write_all(&[OP_LOCK]).map_err(io_err)?;
    read_u8(&mut stream).map_err(io_err)?;
    Ok(true)
}

/// Never returns secret values.
pub fn status() -> Result<Option<Listing>, String> {
    let Some(mut stream) = connect(false)? else {
        return Ok(None);
    };
    let mut request = || -> io::Result<_> {
        stream.write_all(&[OP_STATUS])?;
        read_u8(&mut stream)?;
        let count = read_len(&mut stream, MAX_ENTRIES)?;
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            let key = read_bytes(&mut stream, MAX_KEY)?;
            entries.push((key, read_u64(&mut stream)?));
        }
        Ok(entries)
    };
    request().map(Some).map_err(io_err)
}
