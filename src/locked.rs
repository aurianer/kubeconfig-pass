//! Byte buffer that is locked into RAM (never swapped) and wiped when dropped.

use std::io;
use std::ptr::{self, NonNull};

use zeroize::Zeroize;

pub struct LockedBuf {
    ptr: NonNull<u8>,
    len: usize,
    map_len: usize,
}

impl LockedBuf {
    /// Fails if the pages cannot be locked, so a secret is never held in swappable memory.
    pub fn new(len: usize) -> io::Result<Self> {
        // SAFETY: sysconf has no preconditions.
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
        let map_len = len.max(1).div_ceil(page) * page;
        // SAFETY: anonymous private mapping, not backed by any file.
        let raw = unsafe {
            libc::mmap(
                ptr::null_mut(),
                map_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if raw == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let buf = Self {
            ptr: NonNull::new(raw.cast()).expect("mmap"),
            len,
            map_len,
        };
        // SAFETY: raw points to map_len bytes mapped above.
        if unsafe { libc::mlock(raw, map_len) } != 0 {
            return Err(io::Error::last_os_error());
        }
        #[cfg(target_os = "linux")]
        // SAFETY: same mapping; keeps the pages out of core dumps.
        unsafe {
            libc::madvise(raw, map_len, libc::MADV_DONTDUMP);
        }
        Ok(buf)
    }

    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: ptr is valid for len bytes for the lifetime of self.
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: ptr is valid for len bytes and uniquely borrowed through &mut self.
        unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
    }
}

impl Drop for LockedBuf {
    fn drop(&mut self) {
        self.as_mut_slice().zeroize();
        // SAFETY: unmaps exactly the region mapped in new(); this also unlocks it.
        unsafe {
            libc::munmap(self.ptr.as_ptr().cast(), self.map_len);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn holds_data_of_any_size() {
        for len in [0, 1, 4096, 10_000] {
            let mut buf = LockedBuf::new(len).unwrap();
            buf.as_mut_slice().fill(7);
            assert_eq!(buf.as_slice().len(), len);
            assert!(buf.as_slice().iter().all(|b| *b == 7));
        }
    }
}
