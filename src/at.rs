//! Mutex-serialized AT command driver for ZTE U10S `/dev/rpm*` channels.
//!
//! Always opens the rpmsg device exclusively per transaction and guards every
//! read with `select()` timeouts so `zx29_rpmsg` can never block in D-state.

use std::ffi::CString;
use std::sync::Mutex;

pub struct AtClient {
    dev_path: String,
    lock: Mutex<()>,
}

impl AtClient {
    pub fn new(dev_path: String) -> Self {
        Self {
            dev_path,
            lock: Mutex::new(()),
        }
    }

    /// Send a single AT command and read until `OK`, `ERROR`, or timeout.
    pub fn exec(&self, cmd: &str, timeout_ms: i32) -> Result<String, String> {
        let _guard = self.lock.lock().map_err(|_| "AT mutex poisoned".to_string())?;
        self.exec_raw(cmd, None, timeout_ms)
    }

    /// Send an AT command expecting a `>` prompt (such as `AT+CMGS`), then transmit
    /// `pdu_body` followed by Ctrl-Z (`0x1A`).
    pub fn exec_with_prompt(
        &self,
        cmd: &str,
        pdu_body: &str,
        timeout_ms: i32,
    ) -> Result<String, String> {
        let _guard = self.lock.lock().map_err(|_| "AT mutex poisoned".to_string())?;
        self.exec_raw(cmd, Some(pdu_body), timeout_ms)
    }

    fn exec_raw(
        &self,
        cmd: &str,
        prompt_body: Option<&str>,
        timeout_ms: i32,
    ) -> Result<String, String> {
        let cpath = CString::new(self.dev_path.as_str())
            .map_err(|_| "Invalid AT device path".to_string())?;
        let fd = unsafe { libc::open(cpath.as_ptr(), libc::O_RDWR | libc::O_NOCTTY) };
        if fd < 0 {
            let err = std::io::Error::last_os_error();
            return Err(format!("open({}) failed: {}", self.dev_path, err));
        }

        struct FdGuard(libc::c_int);
        impl Drop for FdGuard {
            fn drop(&mut self) {
                unsafe { libc::close(self.0) };
            }
        }
        let _fd_guard = FdGuard(fd);

        // Drain stale URC bytes with 20ms timeout (4096B so rpmsg frames are never truncated)
        let mut drain = [0u8; 4096];
        while wait_readable(fd, 20) {
            let r = unsafe { libc::read(fd, drain.as_mut_ptr() as *mut _, drain.len()) };
            if r <= 0 {
                break;
            }
        }

        let wire = format!("{}\r\n", cmd);
        write_all_fd(fd, wire.as_bytes())?;

        if let Some(body) = prompt_body {
            let p_resp = read_until(fd, 3000, |s| s.contains('>') || s.contains("ERROR"));
            if !p_resp.contains('>') {
                return Err(format!("AT prompt timeout/error: {}", p_resp.trim()));
            }
            let mut payload = body.as_bytes().to_vec();
            payload.push(0x1A); // Ctrl-Z
            write_all_fd(fd, &payload)?;
        }

        let resp = read_until(fd, timeout_ms, |s| {
            s.contains("\r\nOK\r\n")
                || s.contains("\nOK\r")
                || s.ends_with("OK\r\n")
                || s.contains("ERROR")
        });
        if resp.is_empty() {
            return Err(format!("AT timeout on '{}'", cmd));
        }
        Ok(resp)
    }
}

fn write_all_fd(fd: libc::c_int, mut buf: &[u8]) -> Result<(), String> {
    while !buf.is_empty() {
        let w = unsafe { libc::write(fd, buf.as_ptr() as *const _, buf.len()) };
        if w <= 0 {
            return Err(format!("AT write failed: {}", std::io::Error::last_os_error()));
        }
        buf = &buf[w as usize..];
    }
    Ok(())
}

fn wait_readable(fd: libc::c_int, timeout_ms: i32) -> bool {
    unsafe {
        let mut rfds: libc::fd_set = std::mem::zeroed();
        libc::FD_ZERO(&mut rfds);
        libc::FD_SET(fd, &mut rfds);
        let mut tv = libc::timeval {
            tv_sec: (timeout_ms / 1000) as libc::time_t,
            tv_usec: ((timeout_ms % 1000) * 1000) as libc::suseconds_t,
        };
        libc::select(
            fd + 1,
            &mut rfds,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut tv,
        ) > 0
    }
}

fn read_until<F>(fd: libc::c_int, timeout_ms: i32, done: F) -> String
where
    F: Fn(&str) -> bool,
{
    let mut out = Vec::with_capacity(1024);
    let mut buf = [0u8; 4096];
    let mut elapsed = 0i32;

    while elapsed < timeout_ms {
        if !wait_readable(fd, 100) {
            elapsed += 100;
            continue;
        }
        let r = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut _, buf.len()) };
        if r <= 0 {
            break;
        }
        out.extend_from_slice(&buf[..r as usize]);
        let s = String::from_utf8_lossy(&out);
        if done(&s) {
            return s.into_owned();
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}
