//! Owned kill-on-close job. Assignment failures must fail core startup.
use std::os::windows::io::AsRawHandle;
use windows_sys::Win32::{Foundation::{HANDLE, CloseHandle}, System::JobObjects::*};
pub struct Job(HANDLE);
impl Job {
    pub fn assign(child: &std::process::Child) -> anyhow::Result<Self> {
        let job = Self(unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) });
        anyhow::ensure!(!job.0.is_null(), "CreateJobObject: {}", std::io::Error::last_os_error());
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        anyhow::ensure!(unsafe { SetInformationJobObject(job.0, JobObjectExtendedLimitInformation,
            &limits as *const _ as *const _, std::mem::size_of_val(&limits) as u32) } != 0,
            "SetInformationJobObject: {}", std::io::Error::last_os_error());
        anyhow::ensure!(unsafe { AssignProcessToJobObject(job.0, child.as_raw_handle()) } != 0,
            "AssignProcessToJobObject: {}", std::io::Error::last_os_error());
        Ok(job)
    }
}
impl Drop for Job { fn drop(&mut self) { if !self.0.is_null() { unsafe { CloseHandle(self.0); } } } }
