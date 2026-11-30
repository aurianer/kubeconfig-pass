//! The daemon: keeps credentials in locked memory and serves them over a private socket.
//!
//! Single-threaded on purpose: one short request per connection, with I/O timeouts, so a
//! stuck client cannot hold the daemon and there is no shared state to synchronise.

use std::fs;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;

use zeroize::Zeroize;

use crate::encode::unix_now;
use crate::harden::harden_process;
use crate::locked::LockedBuf;
use crate::paths;
use crate::proto::*;
use crate::store::Store;

/// A daemon holding nothing exits after this long without requests.
const IDLE_GRACE_SECS: u64 = 30;
/// Upper bound on one sleep, so entries that expired during a suspend are wiped soon after.
const MAX_SLEEP_SECS: u64 = 60;

enum Flow {
    Continue,
    Stop,
}

pub fn run() -> Result<(), String> {
    harden_process();
    // SAFETY: umask only changes the file mode mask of this process.
    unsafe { libc::umask(0o077) };
    let path = paths::socket_path()?;
    let Some(listener) = bind(&path).map_err(|e| format!("{}: {e}", path.display()))? else {
        return Ok(());
    };
    let mut store = Store::default();
    let mut idle_since = unix_now();
    loop {
        let now = unix_now();
        store.purge(now);
        let wait = match store.next_deadline() {
            Some(deadline) => deadline.saturating_sub(now).clamp(1, MAX_SLEEP_SECS),
            None => {
                let idle = now.saturating_sub(idle_since);
                if idle >= IDLE_GRACE_SECS {
                    break;
                }
                IDLE_GRACE_SECS - idle
            }
        };
        if !wait_readable(&listener, wait) {
            continue;
        }
        let Ok((mut stream, _)) = listener.accept() else {
            continue;
        };
        idle_since = unix_now();
        if let Ok(Flow::Stop) = serve(&mut stream, &mut store) {
            break;
        }
    }
    store.clear();
    let _ = fs::remove_file(&path);
    Ok(())
}

/// Returns None when another daemon already listens on the socket.
fn bind(path: &Path) -> io::Result<Option<UnixListener>> {
    match UnixListener::bind(path) {
        Ok(listener) => Ok(Some(listener)),
        Err(e) if e.kind() == io::ErrorKind::AddrInUse => {
            if UnixStream::connect(path).is_ok() {
                return Ok(None);
            }
            fs::remove_file(path)?;
            UnixListener::bind(path).map(Some)
        }
        Err(e) => Err(e),
    }
}

fn wait_readable(listener: &UnixListener, secs: u64) -> bool {
    let mut fd = libc::pollfd {
        fd: listener.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: fd is one valid pollfd and the count passed is 1.
    unsafe { libc::poll(&mut fd, 1, (secs * 1000) as libc::c_int) > 0 }
}

fn serve(stream: &mut UnixStream, store: &mut Store) -> io::Result<Flow> {
    secure_stream(stream)?;
    match read_u8(stream)? {
        OP_GET => {
            let key = read_bytes(stream, MAX_KEY)?;
            match store.get(&key, unix_now()) {
                Some(entry) => {
                    stream.write_all(&[ST_OK])?;
                    stream.write_all(&entry.deadline.to_be_bytes())?;
                    write_bytes(stream, entry.value.as_slice())?;
                }
                None => stream.write_all(&[ST_MISSING])?,
            }
        }
        OP_PUT => {
            let key = read_bytes(stream, MAX_KEY)?;
            let ttl = read_u32(stream)?;
            let len = read_len(stream, MAX_VALUE)?;
            match receive(stream, len) {
                Ok(value) => match store.put(key, value, ttl, unix_now()) {
                    Ok(()) => stream.write_all(&[ST_OK])?,
                    Err(message) => reply_error(stream, message)?,
                },
                Err(message) => reply_error(stream, &message)?,
            }
        }
        OP_LOCK => {
            store.clear();
            stream.write_all(&[ST_OK])?;
            return Ok(Flow::Stop);
        }
        OP_STATUS => {
            let entries = store.list();
            stream.write_all(&[ST_OK])?;
            stream.write_all(&(entries.len() as u32).to_be_bytes())?;
            for (key, deadline) in entries {
                write_bytes(stream, key)?;
                stream.write_all(&deadline.to_be_bytes())?;
            }
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unknown request",
            ))
        }
    }
    Ok(Flow::Continue)
}

/// Reads a secret straight from the socket into locked memory, with no unlocked copy.
fn receive(stream: &mut UnixStream, len: usize) -> Result<LockedBuf, String> {
    match LockedBuf::new(len) {
        Ok(mut value) => {
            stream
                .read_exact(value.as_mut_slice())
                .map_err(|e| e.to_string())?;
            Ok(value)
        }
        Err(e) => {
            // Consume the secret so the client receives the error reply, not a reset.
            let mut scratch = [0u8; 4096];
            let mut left = len;
            while left > 0 {
                let chunk = left.min(scratch.len());
                if stream.read_exact(&mut scratch[..chunk]).is_err() {
                    break;
                }
                left -= chunk;
            }
            scratch.zeroize();
            Err(format!("cannot lock memory ({e}); check 'ulimit -l'"))
        }
    }
}

fn reply_error(stream: &mut UnixStream, message: &str) -> io::Result<()> {
    stream.write_all(&[ST_ERROR])?;
    write_bytes(stream, message.as_bytes())
}
