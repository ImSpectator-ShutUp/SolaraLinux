//! Windows injection: OpenProcess -> VirtualAllocEx -> WriteProcessMemory ->
//! CreateRemoteThread(LoadLibraryW) -> CreateRemoteThread(export).
//!
//! The export offset is measured in our own process first, then applied to the
//! dll base we find in the target module list, so ASLR is irrelevant.

use crate::mem;
use std::ffi::c_void;

type Handle = *mut c_void;
type ThreadFn = unsafe extern "system" fn(*mut c_void) -> u32;

const PROCESS_CREATE_THREAD: u32 = 0x0002;
const PROCESS_QUERY_INFORMATION: u32 = 0x0400;
const PROCESS_VM_OPERATION: u32 = 0x0008;
const PROCESS_VM_WRITE: u32 = 0x0020;
const PROCESS_VM_READ: u32 = 0x0010;
const MEM_COMMIT: u32 = 0x1000;
const MEM_RESERVE: u32 = 0x2000;
const MEM_RELEASE: u32 = 0x8000;
const PAGE_READWRITE: u32 = 0x04;

#[link(name = "kernel32")]
extern "system" {
    fn CloseHandle(h: Handle) -> i32;
    fn VirtualAllocEx(
        h: Handle,
        addr: *mut c_void,
        size: usize,
        ty: u32,
        protect: u32,
    ) -> *mut c_void;
    fn VirtualFreeEx(h: Handle, addr: *mut c_void, size: usize, ty: u32) -> i32;
    fn WriteProcessMemory(
        h: Handle,
        base: *mut c_void,
        buf: *const c_void,
        size: usize,
        written: *mut usize,
    ) -> i32;
    fn CreateRemoteThread(
        h: Handle,
        sa: *mut c_void,
        stack: usize,
        start: ThreadFn,
        param: *mut c_void,
        flags: u32,
        tid: *mut u32,
    ) -> Handle;
    fn WaitForSingleObject(h: Handle, ms: u32) -> u32;
    fn GetModuleHandleW(name: *const u16) -> Handle;
    fn GetProcAddress(h: Handle, name: *const u8) -> *const c_void;
    fn LoadLibraryW(path: *const u16) -> Handle;
    fn FreeLibrary(h: Handle) -> i32;
    fn GetLastError() -> u32;
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn last_error() -> u32 {
    unsafe { GetLastError() }
}

fn local_export_offset(path: &str) -> Result<u64, String> {
    let w = wide(path);
    let lib = unsafe { LoadLibraryW(w.as_ptr()) };
    if lib.is_null() {
        return Err(format!("LoadLibraryW({path}) failed: win32 error {}", last_error()));
    }
    let sym = unsafe { GetProcAddress(lib, b"solara_payload_start\0".as_ptr()) };
    let out = if sym.is_null() {
        Err("payload dll does not export solara_payload_start".to_string())
    } else {
        Ok(sym as u64 - lib as u64)
    };
    unsafe {
        FreeLibrary(lib);
    }
    out
}

pub fn inject_so(pid: i32, path: &str, _arg: Option<&str>) -> Result<(), String> {
    let p = std::path::Path::new(path);
    if !p.exists() {
        return Err(format!("{path}: not found"));
    }
    let dll = std::fs::canonicalize(p)
        .unwrap_or_else(|_| p.to_path_buf())
        .display()
        .to_string();
    let name = p
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();

    crate::trace::log(format!("  payload: {dll}"));
    let offset = local_export_offset(&dll)?;
    crate::trace::log(format!("  export offset: {offset:#x}"));

    let access = PROCESS_CREATE_THREAD
        | PROCESS_QUERY_INFORMATION
        | PROCESS_VM_OPERATION
        | PROCESS_VM_WRITE
        | PROCESS_VM_READ;
    let h = mem::open(pid, access)?;

    let outcome = (|| -> Result<(), String> {
        let path_w = wide(&dll);
        let size = path_w.len() * 2;
        let remote = unsafe {
            VirtualAllocEx(h, std::ptr::null_mut(), size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE)
        };
        if remote.is_null() {
            return Err(format!("VirtualAllocEx failed: win32 error {}", last_error()));
        }
        let mut wrote = 0usize;
        let ok = unsafe {
            WriteProcessMemory(h, remote, path_w.as_ptr() as *const c_void, size, &mut wrote)
        };
        if ok == 0 || wrote != size {
            unsafe {
                VirtualFreeEx(h, remote, 0, MEM_RELEASE);
            }
            return Err(format!("WriteProcessMemory failed: win32 error {}", last_error()));
        }
        crate::trace::log("  path staged in target");

        let k32 = unsafe { GetModuleHandleW(wide("kernel32.dll").as_ptr()) };
        let sym = unsafe { GetProcAddress(k32, b"LoadLibraryW\0".as_ptr()) };
        if sym.is_null() {
            unsafe {
                VirtualFreeEx(h, remote, 0, MEM_RELEASE);
            }
            return Err(format!("GetProcAddress(LoadLibraryW) failed: win32 error {}", last_error()));
        }
        let loadlib: ThreadFn = unsafe { std::mem::transmute(sym) };
        let t = unsafe {
            CreateRemoteThread(h, std::ptr::null_mut(), 0, loadlib, remote, 0, std::ptr::null_mut())
        };
        if t.is_null() {
            unsafe {
                VirtualFreeEx(h, remote, 0, MEM_RELEASE);
            }
            return Err(format!("CreateRemoteThread(LoadLibraryW) failed: win32 error {}", last_error()));
        }
        unsafe {
            WaitForSingleObject(t, 20000);
            CloseHandle(t);
            VirtualFreeEx(h, remote, 0, MEM_RELEASE);
        }
        crate::trace::log("  LoadLibraryW returned");

        let base = mem::modules(pid)?
            .into_iter()
            .find(|(n, _, _)| n.eq_ignore_ascii_case(&name))
            .map(|(_, b, _)| b)
            .ok_or_else(|| {
                format!("{name} is not in the target module list (LoadLibrary failed inside the target?)")
            })?;
        crate::trace::log(format!("  remote base: {base:#x}"));

        let start_addr = base + offset;
        let start: ThreadFn = unsafe { std::mem::transmute(start_addr as *const c_void) };
        let t = unsafe {
            CreateRemoteThread(h, std::ptr::null_mut(), 0, start, std::ptr::null_mut(), 0, std::ptr::null_mut())
        };
        if t.is_null() {
            return Err(format!("CreateRemoteThread(solara_payload_start) failed: win32 error {}", last_error()));
        }
        unsafe {
            WaitForSingleObject(t, 5000);
            CloseHandle(t);
        }
        crate::trace::log("  payload start thread returned");
        Ok(())
    })();

    unsafe {
        CloseHandle(h);
    }
    outcome
}
