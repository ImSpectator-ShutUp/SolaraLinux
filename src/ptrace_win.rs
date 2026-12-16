//! Windows has no ptrace: "attaching" means holding a process handle with the
//! rights the rest of the toolkit needs. Dropping the guard releases it.

use std::ffi::c_void;

type Handle = *mut c_void;

const PROCESS_VM_READ: u32 = 0x0010;
const PROCESS_VM_WRITE: u32 = 0x0020;
const PROCESS_VM_OPERATION: u32 = 0x0008;
const PROCESS_QUERY_INFORMATION: u32 = 0x0400;

#[link(name = "kernel32")]
extern "system" {
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
    fn CloseHandle(h: Handle) -> i32;
    fn GetLastError() -> u32;
}

pub struct Guard(Handle);

impl Drop for Guard {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

pub fn attach(pid: i32) -> Result<Guard, String> {
    let access =
        PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION;
    let h = unsafe { OpenProcess(access, 0, pid as u32) };
    if h.is_null() {
        let err = unsafe { GetLastError() };
        return Err(format!(
            "OpenProcess({pid}) failed: win32 error {err} (run elevated for protected targets)"
        ));
    }
    Ok(Guard(h))
}
