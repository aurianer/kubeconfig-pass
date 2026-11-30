//! Wire format between the kpass client and daemon: one request and one reply per connection.
//!
//! Integers are big-endian. Byte strings are a u32 length followed by the bytes.
//!   GET    'G' key                    -> OK deadline:u64 value | MISSING
//!   PUT    'P' key ttl_secs:u32 value -> OK | ERROR message
//!   LOCK   'L'                        -> OK
//!   STATUS 'S'                        -> OK count:u32 (key deadline:u64)*

use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::time::Duration;

pub const OP_GET: u8 = b'G';
pub const OP_PUT: u8 = b'P';
pub const OP_LOCK: u8 = b'L';
pub const OP_STATUS: u8 = b'S';

pub const ST_OK: u8 = 0;
pub const ST_MISSING: u8 = 1;
pub const ST_ERROR: u8 = 2;

pub const MAX_KEY: usize = 4096;
pub const MAX_VALUE: usize = 256 * 1024;
pub const MAX_ENTRIES: usize = 256;

const IO_TIMEOUT: Duration = Duration::from_secs(5);

pub fn read_u8(r: &mut impl Read) -> io::Result<u8> {
    let mut b = [0; 1];
    r.read_exact(&mut b)?;
    Ok(b[0])
}

pub fn read_u32(r: &mut impl Read) -> io::Result<u32> {
    let mut b = [0; 4];
    r.read_exact(&mut b)?;
    Ok(u32::from_be_bytes(b))
}

pub fn read_u64(r: &mut impl Read) -> io::Result<u64> {
    let mut b = [0; 8];
    r.read_exact(&mut b)?;
    Ok(u64::from_be_bytes(b))
}

/// Reads a length and rejects it when it exceeds `max`, before any allocation.
pub fn read_len(r: &mut impl Read, max: usize) -> io::Result<usize> {
    let len = read_u32(r)? as usize;
    if len > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "message too large",
        ));
    }
    Ok(len)
}

pub fn read_bytes(r: &mut impl Read, max: usize) -> io::Result<Vec<u8>> {
    let mut buf = vec![0; read_len(r, max)?];
    r.read_exact(&mut buf)?;
    Ok(buf)
}

pub fn write_bytes(w: &mut impl Write, bytes: &[u8]) -> io::Result<()> {
    w.write_all(&(bytes.len() as u32).to_be_bytes())?;
    w.write_all(bytes)
}

/// Applies I/O timeouts and verifies that the other end runs as the same user.
pub fn secure_stream(stream: &UnixStream) -> io::Result<()> {
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    // SAFETY: geteuid has no preconditions.
    if peer_uid(stream)? != unsafe { libc::geteuid() } {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "peer is another user",
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn peer_uid(stream: &UnixStream) -> io::Result<libc::uid_t> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: cred and len describe a valid, correctly sized output buffer.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(cred.uid)
}

#[cfg(target_os = "macos")]
fn peer_uid(stream: &UnixStream) -> io::Result<libc::uid_t> {
    let (mut uid, mut gid) = (0, 0);
    // SAFETY: uid and gid are valid output locations.
    if unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(uid)
}
