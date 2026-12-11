//! Linux syscall helpers: socket buffers and file locks.
//!
//! `SO_RCVBUFFORCE` / `SO_SNDBUFFORCE` have no safe wrapper. They live here so
//! the nexus crate can keep `forbid(unsafe_code)`.

use std::io;
use std::os::fd::RawFd;

/// Ask for `size` bytes on both buffers. Plain `SO_RCVBUF` / `SO_SNDBUF`
/// first, then the FORCE variants when the kernel cap got in the way.
/// Returns the sizes `getsockopt` reports (Linux doubles the stored value).
pub fn raise(fd: RawFd, size: i32) -> io::Result<(i32, i32)> {
    set_int(fd, libc::SO_RCVBUF, size)?;
    set_int(fd, libc::SO_SNDBUF, size)?;
    let mut recv = get_int(fd, libc::SO_RCVBUF).unwrap_or(0);
    let mut send = get_int(fd, libc::SO_SNDBUF).unwrap_or(0);
    if recv < size {
        let _ = set_int(fd, libc::SO_RCVBUFFORCE, size);
        recv = get_int(fd, libc::SO_RCVBUF).unwrap_or(recv);
    }
    if send < size {
        let _ = set_int(fd, libc::SO_SNDBUFFORCE, size);
        send = get_int(fd, libc::SO_SNDBUF).unwrap_or(send);
    }
    Ok((recv, send))
}

fn set_int(fd: RawFd, opt: libc::c_int, val: i32) -> io::Result<()> {
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            opt,
            &val as *const i32 as *const libc::c_void,
            std::mem::size_of::<i32>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn get_int(fd: RawFd, opt: libc::c_int) -> io::Result<i32> {
    let mut val: i32 = 0;
    let mut len = std::mem::size_of::<i32>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            opt,
            &mut val as *mut i32 as *mut libc::c_void,
            &mut len,
        )
    };
    if rc == 0 {
        Ok(val)
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Block until this process holds an exclusive `flock` on `fd`. Released
/// when the file is closed. Used to serialise writers of the config DB.
pub fn flock_exclusive(fd: RawFd) -> io::Result<()> {
    loop {
        let rc = unsafe { libc::flock(fd, libc::LOCK_EX) };
        if rc == 0 {
            return Ok(());
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

/// Seconds of silence on an origin connection before the first keepalive
/// probe, seconds between probes, and unanswered probes before the kernel
/// gives up: a dead origin is noticed after about 60 + 4 * 15 = 120 s.
pub const KEEPALIVE_IDLE_SECS: i32 = 60;
pub const KEEPALIVE_INTVL_SECS: i32 = 15;
pub const KEEPALIVE_COUNT: i32 = 4;

/// Turn on TCP keepalive with [`KEEPALIVE_IDLE_SECS`] / [`KEEPALIVE_INTVL_SECS`]
/// / [`KEEPALIVE_COUNT`] on a connected TCP socket.
pub fn keepalive(fd: RawFd) -> io::Result<()> {
    let set = |level: libc::c_int, opt: libc::c_int, val: i32| -> io::Result<()> {
        let rc = unsafe {
            libc::setsockopt(
                fd,
                level,
                opt,
                &val as *const i32 as *const libc::c_void,
                std::mem::size_of::<i32>() as libc::socklen_t,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    };
    set(libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1)?;
    set(libc::IPPROTO_TCP, libc::TCP_KEEPIDLE, KEEPALIVE_IDLE_SECS)?;
    set(libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, KEEPALIVE_INTVL_SECS)?;
    set(libc::IPPROTO_TCP, libc::TCP_KEEPCNT, KEEPALIVE_COUNT)
}

/// Read back `(SO_KEEPALIVE, TCP_KEEPIDLE, TCP_KEEPINTVL, TCP_KEEPCNT)`.
pub fn keepalive_settings(fd: RawFd) -> io::Result<(i32, i32, i32, i32)> {
    let get = |level: libc::c_int, opt: libc::c_int| -> io::Result<i32> {
        let mut val: i32 = 0;
        let mut len = std::mem::size_of::<i32>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                level,
                opt,
                &mut val as *mut i32 as *mut libc::c_void,
                &mut len,
            )
        };
        if rc == 0 {
            Ok(val)
        } else {
            Err(io::Error::last_os_error())
        }
    };
    Ok((
        get(libc::SOL_SOCKET, libc::SO_KEEPALIVE)?,
        get(libc::IPPROTO_TCP, libc::TCP_KEEPIDLE)?,
        get(libc::IPPROTO_TCP, libc::TCP_KEEPINTVL)?,
        get(libc::IPPROTO_TCP, libc::TCP_KEEPCNT)?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;

    #[test]
    fn keepalive_sets_the_probe_schedule() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let c = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
        keepalive(c.as_raw_fd()).unwrap();
        assert_eq!(
            keepalive_settings(c.as_raw_fd()).unwrap(),
            (1, KEEPALIVE_IDLE_SECS, KEEPALIVE_INTVL_SECS, KEEPALIVE_COUNT)
        );
    }
}
