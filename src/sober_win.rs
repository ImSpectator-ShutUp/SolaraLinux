//! Windows target discovery: there are no namespaces or flatpak, so this walks
//! the process list for Roblox / Wine style clients.

use std::ffi::c_void;

type Handle = *mut c_void;

const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;

#[repr(C)]
struct ProcessEntry32 {
    size: u32,
    usage: u32,
    process_id: u32,
    _pad0: u32,
    default_heap_id: u64,
    module_id: u32,
    threads: u32,
    parent_pid: u32,
    pri_class_base: i32,
    flags: u32,
    exe_file: [u16; 260],
}

#[link(name = "kernel32")]
extern "system" {
    fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> Handle;
    fn Process32FirstW(snap: Handle, entry: *mut ProcessEntry32) -> i32;
    fn Process32NextW(snap: Handle, entry: *mut ProcessEntry32) -> i32;
    fn CloseHandle(h: Handle) -> i32;
}

pub struct NamespaceInfo {
    pub same_pid_ns: bool,
    pub same_mnt_ns: bool,
    pub pid_ns: String,
    pub mnt_ns: String,
    pub flatpak_id: Option<String>,
}

pub fn namespace_info(_pid: i32) -> NamespaceInfo {
    NamespaceInfo {
        same_pid_ns: true,
        same_mnt_ns: true,
        pid_ns: "-".into(),
        mnt_ns: "-".into(),
        flatpak_id: None,
    }
}

pub fn enter_and_exec(_pid: i32, _args: &[String]) -> Result<(), String> {
    Err("not available on windows: there are no namespaces to enter".into())
}

fn snapshot() -> Vec<(i32, String)> {
    let mut found = Vec::new();
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap.is_null() || snap as isize == -1 {
        return found;
    }
    let mut entry: ProcessEntry32 = unsafe { std::mem::zeroed() };
    entry.size = std::mem::size_of::<ProcessEntry32>() as u32;
    let mut ok = unsafe { Process32FirstW(snap, &mut entry) };
    while ok != 0 {
        let end = entry
            .exe_file
            .iter()
            .position(|c| *c == 0)
            .unwrap_or(entry.exe_file.len());
        found.push((
            entry.process_id as i32,
            String::from_utf16_lossy(&entry.exe_file[..end]),
        ));
        entry.size = std::mem::size_of::<ProcessEntry32>() as u32;
        ok = unsafe { Process32NextW(snap, &mut entry) };
    }
    unsafe {
        CloseHandle(snap);
    }
    found
}

pub fn find_targets() -> Vec<(i32, String, Option<String>)> {
    let needles = ["roblox", "wine", "vinegar", "grapejuice"];
    snapshot()
        .into_iter()
        .filter(|(_, exe)| needles.iter().any(|n| exe.to_lowercase().contains(n)))
        .map(|(pid, exe)| (pid, exe, None))
        .collect()
}

/// Any process whose exe name contains the filter - Terminal.exe, notepad, yours.
pub fn find_named(filter: &str) -> Vec<(i32, String, Option<String>)> {
    let needle = filter.to_lowercase();
    snapshot()
        .into_iter()
        .filter(|(_, exe)| exe.to_lowercase().contains(&needle))
        .map(|(pid, exe)| (pid, exe, None))
        .collect()
}
