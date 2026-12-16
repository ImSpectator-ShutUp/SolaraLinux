//! Windows memory primitives: ReadProcessMemory / WriteProcessMemory,
//! VirtualQueryEx region walks and Toolhelp32 module names.

use std::ffi::c_void;

type Handle = *mut c_void;

const PROCESS_VM_READ: u32 = 0x0010;
const PROCESS_VM_WRITE: u32 = 0x0020;
const PROCESS_VM_OPERATION: u32 = 0x0008;
const PROCESS_QUERY_INFORMATION: u32 = 0x0400;

const MEM_COMMIT: u32 = 0x1000;
const PAGE_NOACCESS: u32 = 0x0001;
const PAGE_GUARD: u32 = 0x0100;

const TH32CS_SNAPMODULE: u32 = 0x0000_0008;
const TH32CS_SNAPMODULE32: u32 = 0x0000_0010;

#[derive(Clone)]
pub struct Region {
    pub start: u64,
    pub end: u64,
    pub perms: String,
    pub path: String,
}

#[repr(C)]
struct MemInfo {
    base: u64,
    allocation_base: u64,
    allocation_protect: u32,
    partition_id: u16,
    _pad0: u16,
    region_size: u64,
    state: u32,
    protect: u32,
    kind: u32,
    _pad1: u32,
}

#[repr(C)]
struct ModuleEntry32 {
    size: u32,
    module_id: u32,
    process_id: u32,
    global_usage: u32,
    proc_usage: u32,
    _pad0: u32,
    base_address: u64,
    base_size: u32,
    _pad1: u32,
    module_handle: u64,
    module_name: [u16; 256],
    exe_path: [u16; 260],
}

#[link(name = "kernel32")]
extern "system" {
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
    fn CloseHandle(h: Handle) -> i32;
    fn ReadProcessMemory(
        h: Handle,
        base: *const c_void,
        buf: *mut c_void,
        size: usize,
        read: *mut usize,
    ) -> i32;
    fn WriteProcessMemory(
        h: Handle,
        base: *mut c_void,
        buf: *const c_void,
        size: usize,
        written: *mut usize,
    ) -> i32;
    fn VirtualQueryEx(h: Handle, addr: *const c_void, info: *mut MemInfo, len: usize) -> usize;
    fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> Handle;
    fn Module32FirstW(snap: Handle, entry: *mut ModuleEntry32) -> i32;
    fn Module32NextW(snap: Handle, entry: *mut ModuleEntry32) -> i32;
    fn GetLastError() -> u32;
}

fn last_error() -> u32 {
    unsafe { GetLastError() }
}

pub fn open(pid: i32, access: u32) -> Result<Handle, String> {
    let h = unsafe { OpenProcess(access, 0, pid as u32) };
    if h.is_null() {
        return Err(format!(
            "OpenProcess({pid}) failed: win32 error {} (run elevated for protected targets)",
            last_error()
        ));
    }
    Ok(h)
}

fn close(h: Handle) {
    unsafe {
        CloseHandle(h);
    }
}

pub fn read_mem(pid: i32, addr: u64, len: usize) -> Result<Vec<u8>, String> {
    let h = open(pid, PROCESS_VM_READ | PROCESS_QUERY_INFORMATION)?;
    let mut buf = vec![0u8; len];
    let mut got = 0usize;
    let ok = unsafe {
        ReadProcessMemory(
            h,
            addr as *const c_void,
            buf.as_mut_ptr() as *mut c_void,
            len,
            &mut got,
        )
    };
    close(h);
    if ok == 0 {
        return Err(format!("read {addr:#x}: win32 error {}", last_error()));
    }
    buf.truncate(got);
    Ok(buf)
}

pub fn write_mem(pid: i32, addr: u64, data: &[u8]) -> Result<(), String> {
    let h = open(
        pid,
        PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION,
    )?;
    let mut wrote = 0usize;
    let ok = unsafe {
        WriteProcessMemory(
            h,
            addr as *mut c_void,
            data.as_ptr() as *const c_void,
            data.len(),
            &mut wrote,
        )
    };
    close(h);
    if ok == 0 || wrote != data.len() {
        return Err(format!("write {addr:#x}: win32 error {}", last_error()));
    }
    Ok(())
}

fn perms_of(protect: u32) -> String {
    let p = protect & 0xff;
    let r = matches!(p, 0x02 | 0x04 | 0x08 | 0x10 | 0x20 | 0x40 | 0x80);
    let w = matches!(p, 0x04 | 0x08 | 0x40 | 0x80);
    let x = matches!(p, 0x10 | 0x20 | 0x40 | 0x80);
    format!(
        "{}{}{}",
        if r { 'r' } else { '-' },
        if w { 'w' } else { '-' },
        if x { 'x' } else { '-' }
    )
}

fn wide_to_string(w: &[u16]) -> String {
    let end = w.iter().position(|c| *c == 0).unwrap_or(w.len());
    String::from_utf16_lossy(&w[..end])
}

fn module_snapshot(pid: i32) -> Vec<(String, u64, u32)> {
    let mut out = Vec::new();
    let snap =
        unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid as u32) };
    if snap.is_null() || snap as isize == -1 {
        return out;
    }
    let mut entry: ModuleEntry32 = unsafe { std::mem::zeroed() };
    entry.size = std::mem::size_of::<ModuleEntry32>() as u32;
    let mut ok = unsafe { Module32FirstW(snap, &mut entry) };
    while ok != 0 {
        out.push((
            wide_to_string(&entry.module_name),
            entry.base_address,
            entry.base_size,
        ));
        entry.size = std::mem::size_of::<ModuleEntry32>() as u32;
        ok = unsafe { Module32NextW(snap, &mut entry) };
    }
    close(snap);
    out
}

pub fn modules(pid: i32) -> Result<Vec<(String, u64, u32)>, String> {
    Ok(module_snapshot(pid))
}

pub fn maps(pid: i32) -> Result<Vec<Region>, String> {
    let h = open(pid, PROCESS_QUERY_INFORMATION | PROCESS_VM_READ)?;
    let mods = module_snapshot(pid);
    let mut out = Vec::new();
    let mut addr: u64 = 0;
    loop {
        let mut info: MemInfo = unsafe { std::mem::zeroed() };
        let n = unsafe {
            VirtualQueryEx(
                h,
                addr as *const c_void,
                &mut info,
                std::mem::size_of::<MemInfo>(),
            )
        };
        if n == 0 || info.region_size == 0 {
            break;
        }
        let p = info.protect & 0xff;
        if info.state == MEM_COMMIT && p != PAGE_NOACCESS && info.protect & PAGE_GUARD == 0 {
            let path = mods
                .iter()
                .find(|(_, base, size)| addr >= *base && addr < base.saturating_add(*size as u64))
                .map(|(name, _, _)| name.clone())
                .unwrap_or_default();
            out.push(Region {
                start: info.base,
                end: info.base.saturating_add(info.region_size),
                perms: perms_of(info.protect),
                path,
            });
        }
        let next = info.base.saturating_add(info.region_size);
        if next <= addr {
            break;
        }
        addr = next;
    }
    close(h);
    Ok(out)
}

pub fn find_all(hay: &[u8], needle: &[u8]) -> Vec<usize> {
    let mut hits = Vec::new();
    if needle.is_empty() || hay.len() < needle.len() {
        return hits;
    }
    let last = hay.len() - needle.len();
    let mut i = 0;
    while i <= last {
        if &hay[i..i + needle.len()] == needle {
            hits.push(i);
            i += needle.len();
        } else {
            i += 1;
        }
    }
    hits
}

pub fn scan(pid: i32, needle: &[u8]) -> Result<Vec<u64>, String> {
    let regions = maps(pid)?;
    let mut hits = Vec::new();
    let mut reads_ok = 0u64;
    let mut last_err = String::new();
    for r in regions.iter().filter(|r| r.perms.starts_with("rw")) {
        let mut off = r.start;
        while off < r.end {
            let span = (r.end - off).min(4 << 20) as usize;
            let want = ((r.end - off) as usize).min(span + needle.len().saturating_sub(1));
            match read_mem(pid, off, want) {
                Ok(data) => {
                    reads_ok += 1;
                    for i in find_all(&data, needle) {
                        hits.push(off + i as u64);
                    }
                }
                Err(e) => {
                    last_err = e;
                }
            }
            if (off + span as u64) <= off {
                break;
            }
            off += span as u64;
        }
    }
    if hits.is_empty() && reads_ok == 0 && !last_err.is_empty() {
        return Err(last_err);
    }
    Ok(hits)
}

pub fn hexdump_to_string(data: &[u8], base: u64) -> String {
    let mut out = String::with_capacity(data.len() * 4);
    for (i, chunk) in data.chunks(16).enumerate() {
        use std::fmt::Write;
        let _ = write!(out, "{:016x}  ", base + (i * 16) as u64);
        for b in chunk {
            let _ = write!(out, "{b:02x} ");
        }
        for _ in chunk.len()..16 {
            out.push_str("   ");
        }
        out.push_str(" |");
        for b in chunk {
            out.push(if b.is_ascii_graphic() { *b as char } else { '.' });
        }
        out.push_str("|\n");
    }
    out
}

pub fn hexdump(data: &[u8], base: u64) {
    print!("{}", hexdump_to_string(data, base));
}
