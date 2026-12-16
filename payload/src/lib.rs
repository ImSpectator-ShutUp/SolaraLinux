//! Injected payload: carries the Luau VM into the target process.
//!
//! A script sent over the local channel runs inside the target, and everything
//! it prints comes back to the caller - the console half of an executor,
//! pointed at any process you are allowed to open.

use mlua::{Lua, Value, Variadic};
use std::cell::RefCell;
use std::io::{Read, Write};
use std::rc::Rc;

/// Exported so the injector can call it after the module is loaded.
#[no_mangle]
pub extern "C" fn solara_payload_start() {
    std::thread::spawn(server);
}

fn show(v: &Value) -> String {
    match v {
        Value::Nil => "nil".to_string(),
        Value::Boolean(b) => b.to_string(),
        Value::Integer(i) => i.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.to_string_lossy().to_string(),
        Value::Table(_) => "table".to_string(),
        Value::Function(_) => "function".to_string(),
        Value::Thread(_) => "thread".to_string(),
        Value::UserData(_) => "userdata".to_string(),
        _ => "value".to_string(),
    }
}

/// Runs the script on a fresh Luau state and returns whatever it printed.
fn run_script(script: &str) -> String {
    let lua = Lua::new();
    let out = Rc::new(RefCell::new(String::new()));

    let sink = out.clone();
    match lua.create_function(move |_, args: Variadic<Value>| {
        let line = args.iter().map(show).collect::<Vec<_>>().join("\t");
        let mut buf = sink.borrow_mut();
        buf.push_str(&line);
        buf.push('\n');
        Ok(())
    }) {
        Ok(f) => {
            if let Err(e) = lua.globals().set("print", f) {
                return format!("error: could not set print: {e}");
            }
        }
        Err(e) => return format!("error: could not create print: {e}"),
    }

    let sink = out.clone();
    if let Ok(f) = lua.create_function(move |_, args: Variadic<Value>| {
        let line = args.iter().map(show).collect::<Vec<_>>().join("\t");
        let mut buf = sink.borrow_mut();
        buf.push_str("[warn] ");
        buf.push_str(&line);
        buf.push('\n');
        Ok(())
    }) {
        let _ = lua.globals().set("warn", f);
    }

    if let Err(e) = lua.load(script).set_name("script").exec() {
        let mut buf = out.borrow_mut();
        buf.push_str(&format!("error: {e}\n"));
    }

    let text = out.borrow().clone();
    if text.is_empty() {
        "(script produced no output)".to_string()
    } else {
        text
    }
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
        let script = String::from_utf8_lossy(&buf).to_string();
        let body = run_script(&script);
        let resp = format!("[solara-payload pid={}]\n{}", std::process::id(), body);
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
