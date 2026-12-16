//! Injected payload: receives a script over a local channel and answers.
//! The Luau VM hook is not connected yet, so the reply confirms injection + IPC.

use std::io::{Read, Write};

/// Exported so the injector can call it after the module is loaded.
#[no_mangle]
pub extern "C" fn solara_payload_start() {
    std::thread::spawn(server);
}

fn reply(script: &[u8]) -> String {
    format!(
        "[solara-payload] pid={} received {} bytes:\n{}\n--\n\
         note: luau vm hook not connected. this confirms injection + ipc only.\n",
        std::process::id(),
        script.len(),
        String::from_utf8_lossy(script)
    )
}

fn serve_stream<S: Read + Write>(mut s: S) {
    loop {
        let mut hdr = [0u8; 4];
        if s.read_exact(&mut hdr).is_err() {
            return;
        }
        let len = u32::from_le_bytes(hdr) as usize;
        if len > 1 << 20 {
            return;
        }
        let mut buf = vec![0u8; len];
        if s.read_exact(&mut buf).is_err() {
            return;
        }
        let resp = reply(&buf);
        let rb = resp.as_bytes();
        let _ = s.write_all(&(rb.len() as u32).to_le_bytes());
        let _ = s.write_all(rb);
        let _ = s.flush();
    }
}

#[cfg(unix)]
fn server() {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::{SocketAddr, UnixListener};

    let name = format!("solara-exec-{}", std::process::id());
    let Ok(addr) = SocketAddr::from_abstract_name(name.as_bytes()) else {
        return;
    };
    let Ok(listener) = UnixListener::bind_addr(&addr) else {
        return;
    };
    for stream in listener.incoming().flatten() {
        serve_stream(stream);
    }
}

#[cfg(windows)]
fn port() -> u16 {
    (39000 + (std::process::id() as i32).rem_euclid(20000)) as u16
}

#[cfg(windows)]
fn server() {
    let Ok(listener) = std::net::TcpListener::bind(("127.0.0.1", port())) else {
        return;
    };
    for stream in listener.incoming().flatten() {
        serve_stream(stream);
    }
}
