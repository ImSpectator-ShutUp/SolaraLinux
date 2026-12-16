//! Transport between the injector and the injected payload.
//!
//! Linux uses an abstract unix socket named solara-exec-<pid>.
//! Windows has no abstract sockets, so the payload listens on loopback with a
//! port derived from its own pid. Both sides compute the same number.

#[cfg(unix)]
pub use unix::{ready, send};

#[cfg(windows)]
pub use win::{ready, send};

#[cfg(unix)]
pub fn describe(pid: i32) -> String {
    format!("@solara-exec-{pid} (abstract unix socket)")
}

#[cfg(windows)]
pub fn describe(pid: i32) -> String {
    format!("127.0.0.1:{} (tcp loopback)", port(pid))
}

#[cfg(windows)]
pub fn port(pid: i32) -> u16 {
    (39000 + pid.rem_euclid(20000)) as u16
}

#[cfg(unix)]
mod unix {
    use std::io::{Read, Write};
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::{SocketAddr, UnixStream};
    use std::time::Duration;

    fn addr(pid: i32) -> Result<SocketAddr, String> {
        let name = format!("solara-exec-{pid}");
        SocketAddr::from_abstract_name(name.as_bytes()).map_err(|e| format!("abstract addr: {e}"))
    }

    pub fn ready(pid: i32) -> bool {
        match addr(pid) {
            Ok(a) => UnixStream::connect_addr(&a).is_ok(),
            Err(_) => false,
        }
    }

    pub fn send(pid: i32, script: &[u8]) -> Result<String, String> {
        let a = addr(pid)?;
        let mut s = UnixStream::connect_addr(&a)
            .map_err(|e| format!("connect @solara-exec-{pid}: {e}"))?;
        s.set_read_timeout(Some(Duration::from_secs(5))).ok();
        s.write_all(&(script.len() as u32).to_le_bytes())
            .map_err(|e| e.to_string())?;
        s.write_all(script).map_err(|e| e.to_string())?;

        let mut hdr = [0u8; 4];
        s.read_exact(&mut hdr).map_err(|e| e.to_string())?;
        let len = u32::from_le_bytes(hdr) as usize;
        let mut buf = vec![0u8; len];
        s.read_exact(&mut buf).map_err(|e| e.to_string())?;
        Ok(String::from_utf8_lossy(&buf).into_owned())
    }
}

#[cfg(windows)]
mod win {
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpStream};
    use std::time::Duration;

    fn addr(pid: i32) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], super::port(pid)))
    }

    pub fn ready(pid: i32) -> bool {
        TcpStream::connect_timeout(&addr(pid), Duration::from_millis(200)).is_ok()
    }

    pub fn send(pid: i32, script: &[u8]) -> Result<String, String> {
        let mut s = TcpStream::connect_timeout(&addr(pid), Duration::from_secs(2))
            .map_err(|e| format!("connect 127.0.0.1:{}: {e}", super::port(pid)))?;
        s.set_read_timeout(Some(Duration::from_secs(5))).ok();
        s.write_all(&(script.len() as u32).to_le_bytes())
            .map_err(|e| e.to_string())?;
        s.write_all(script).map_err(|e| e.to_string())?;

        let mut hdr = [0u8; 4];
        s.read_exact(&mut hdr).map_err(|e| e.to_string())?;
        let len = u32::from_le_bytes(hdr) as usize;
        let mut buf = vec![0u8; len];
        s.read_exact(&mut buf).map_err(|e| e.to_string())?;
        Ok(String::from_utf8_lossy(&buf).into_owned())
    }
}
