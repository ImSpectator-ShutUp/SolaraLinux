//! luau-run - executes Luau with the real VM and prints its output.
//!
//! This is the console half of an executor: the VM, the environment and the
//! print bridge, without touching a game client.

use mlua::{Lua, Value, Variadic};
use std::io::Write;

fn die(msg: &str) -> ! {
    eprintln!("error: {msg}");
    std::process::exit(1)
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

fn usage() {
    println!(
        "luau-run - run Luau scripts and print their output\n\
         \n\
         \x20 luau-run \"print('hello')\"        run a script inline\n\
         \x20 luau-run --file script.luau       run a script file\n\
         \n\
         print() goes to stdout and warn() to stderr, like an executor console."
    );
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let source = match args.get(1).map(String::as_str) {
        Some("--file") => {
            let path = args
                .get(2)
                .unwrap_or_else(|| die("usage: luau-run --file <script.luau>"));
            std::fs::read_to_string(path).unwrap_or_else(|e| die(&format!("read {path}: {e}")))
        }
        Some(script) => script.to_string(),
        None => {
            usage();
            return;
        }
    };

    let lua = Lua::new();

    let print = lua
        .create_function(|_, args: Variadic<Value>| {
            let line = args.iter().map(show).collect::<Vec<_>>().join("\t");
            println!("{line}");
            let _ = std::io::stdout().flush();
            Ok(())
        })
        .unwrap_or_else(|e| die(&format!("create print: {e}")));
    lua.globals()
        .set("print", print)
        .unwrap_or_else(|e| die(&format!("set print: {e}")));

    let warn = lua
        .create_function(|_, args: Variadic<Value>| {
            let line = args.iter().map(show).collect::<Vec<_>>().join("\t");
            eprintln!("{line}");
            Ok(())
        })
        .unwrap_or_else(|e| die(&format!("create warn: {e}")));
    lua.globals()
        .set("warn", warn)
        .unwrap_or_else(|e| die(&format!("set warn: {e}")));

    if let Err(e) = lua.load(&source).set_name("script").exec() {
        eprintln!("{e}");
        std::process::exit(1);
    }
}
