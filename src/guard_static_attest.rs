//! Local attestation for the static guard: elevation, protected install directory
//! ACLs and core file identity. No WFP engine is opened here.
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use windows_sys::Win32::{Foundation::{GENERIC_ALL, GENERIC_WRITE, LocalFree},
    Security::{ACL, ACE_HEADER, ACCESS_ALLOWED_ACE, ACL_SIZE_INFORMATION, AclSizeInformation,
        GetAce, GetAclInformation, EqualSid, IsValidSid, PSID,
        DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, INHERIT_ONLY_ACE},
    Security::Authorization::{ConvertStringSidToSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT},
    Security::Cryptography::{BCryptOpenAlgorithmProvider, BCryptCreateHash, BCryptHashData,
        BCryptFinishHash, BCryptDestroyHash, BCryptCloseAlgorithmProvider, BCRYPT_SHA256_ALGORITHM},
    Storage::FileSystem::{DELETE, WRITE_DAC, WRITE_OWNER, FILE_WRITE_DATA, FILE_APPEND_DATA,
        FILE_WRITE_EA, FILE_WRITE_ATTRIBUTES, FILE_DELETE_CHILD},
    System::SystemServices::{ACCESS_ALLOWED_ACE_TYPE, ACCESS_ALLOWED_OBJECT_ACE_TYPE, MAXIMUM_ALLOWED}};

pub struct Attestation { pub owner: [u8; 32], pub identity: [u8; 32], pub core_path: PathBuf }

/// Same resolution order as CoreManager::exe_path(): bundled core next to the app
/// exe first, then the dev vendor path. The dev tree fails the ACL audit below.
pub fn core_path() -> Result<PathBuf, &'static str> {
    let mut path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("vendor").join("sing-box").join("sing-box.exe");
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let bundled = dir.join("sing-box.exe");
            if bundled.exists() { path = bundled; }
        }
    }
    if !path.is_absolute() { return Err("core path is not absolute"); }
    if path.as_os_str().encode_wide().any(|c| c == 0) { return Err("core path contains NUL"); }
    if !path.is_file() { return Err("protected core executable not found"); }
    Ok(path)
}

pub fn attest() -> Result<Attestation, &'static str> {
    if !crate::elevate::is_elevated() {
        return Err("kill switch requires an elevated process (run AUVPN as administrator)");
    }
    let path = core_path()?;
    let dir = path.parent().ok_or("core path has no parent directory")?;
    if !dir_is_protected(dir)? {
        return Err("core directory is writable by non-privileged users; install AUVPN into a protected directory (e.g. under Program Files)");
    }
    let identity = sha256_file(&path)?;
    let owner = owner_of(dir)?;
    Ok(Attestation { owner, identity, core_path: path })
}

/// Namespace/collision guard derived from the canonical install directory.
/// The directory ACLs are the real trust anchor, not this blob.
pub fn owner_of(dir: &Path) -> Result<[u8; 32], &'static str> {
    let canonical = std::fs::canonicalize(dir).map_err(|_| "cannot canonicalize install directory")?;
    let wide: Vec<u16> = canonical.as_os_str().encode_wide().collect();
    let bytes: Vec<u8> = wide.iter().flat_map(|c| c.to_le_bytes()).collect();
    sha256(&bytes)
}

pub fn sha256_file(path: &Path) -> Result<[u8; 32], &'static str> {
    let bytes = std::fs::read(path).map_err(|_| "cannot read core file")?;
    sha256(&bytes)
}

pub fn sha256(bytes: &[u8]) -> Result<[u8; 32], &'static str> {
    unsafe {
        let mut alg = null_mut();
        if BCryptOpenAlgorithmProvider(&mut alg, BCRYPT_SHA256_ALGORITHM, null(), 0) != 0 {
            return Err("BCryptOpenAlgorithmProvider");
        }
        let mut hash = null_mut();
        let mut out = [0u8; 32];
        let ok = BCryptCreateHash(alg, &mut hash, null_mut(), 0, null(), 0, 0) == 0
            && BCryptHashData(hash, bytes.as_ptr(), bytes.len() as u32, 0) == 0
            && BCryptFinishHash(hash, out.as_mut_ptr(), out.len() as u32, 0) == 0;
        if !hash.is_null() { BCryptDestroyHash(hash); }
        BCryptCloseAlgorithmProvider(alg, 0);
        if ok { Ok(out) } else { Err("BCrypt SHA-256") }
    }
}

const WRITE_MASK: u32 = FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES
    | FILE_DELETE_CHILD | DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL | MAXIMUM_ALLOWED;
const PRIVILEGED_SIDS: [&str; 3] = [
    "S-1-5-18",
    "S-1-5-32-544",
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
];

fn wide(s: &std::ffi::OsStr) -> Vec<u16> { s.encode_wide().chain(Some(0)).collect() }

/// True only when write/modify/delete on the directory is granted exclusively to
/// SYSTEM, Administrators or TrustedInstaller. A NULL DACL grants everyone full
/// access and is rejected.
pub fn dir_is_protected(dir: &Path) -> Result<bool, &'static str> {
    unsafe {
        let mut sd = null_mut();
        let mut dacl = null_mut();
        let code = GetNamedSecurityInfoW(wide(dir.as_os_str()).as_ptr(), SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            null_mut(), null_mut(), &mut dacl, null_mut(), &mut sd);
        if code != 0 { return Err("GetNamedSecurityInfoW on install directory"); }
        let result = dacl_protected(dacl);
        LocalFree(sd);
        result
    }
}

unsafe fn dacl_protected(dacl: *mut ACL) -> Result<bool, &'static str> {
    if dacl.is_null() { return Ok(false); }
    let mut info: ACL_SIZE_INFORMATION = std::mem::zeroed();
    if GetAclInformation(dacl, (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
        std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32, AclSizeInformation) == 0 {
        return Err("GetAclInformation");
    }
    let mut privileged: Vec<PSID> = vec![];
    for text in PRIVILEGED_SIDS {
        let mut sid: PSID = null_mut();
        let wide: Vec<u16> = text.encode_utf16().chain(Some(0)).collect();
        if ConvertStringSidToSidW(wide.as_ptr(), &mut sid) == 0 || sid.is_null() {
            for p in &privileged { LocalFree(*p); }
            return Err("ConvertStringSidToSidW");
        }
        privileged.push(sid);
    }
    let result = (|| {
        for i in 0..info.AceCount {
            let mut ace = null_mut();
            if GetAce(dacl, i, &mut ace) == 0 || ace.is_null() { return Err("GetAce"); }
            let header = &*(ace as *const ACE_HEADER);
            if header.AceFlags & INHERIT_ONLY_ACE as u8 != 0 { continue; }
            let (mask, sid) = match header.AceType as u32 {
                ACCESS_ALLOWED_ACE_TYPE => {
                    let allowed = &*(ace as *const ACCESS_ALLOWED_ACE);
                    (allowed.Mask, (&allowed.SidStart as *const u32 as PSID))
                }
                ACCESS_ALLOWED_OBJECT_ACE_TYPE => {
                    // Header(4) + Mask(4) + Flags(4), then one GUID per present flag.
                    let flags = *(ace as *const u32).add(2);
                    let guid_count = (flags & 1 != 0) as usize + (flags & 2 != 0) as usize;
                    let mask = *(ace as *const u32).add(1);
                    let sid = (ace as *mut u8).add(12 + 16 * guid_count) as PSID;
                    (mask, sid)
                }
                _ => continue,
            };
            if mask & WRITE_MASK == 0 { continue; }
            if IsValidSid(sid) == 0 { return Err("invalid ACE SID"); }
            if !privileged.iter().any(|p| EqualSid(sid, *p) != 0) { return Ok(false); }
        }
        Ok(true)
    })();
    for p in privileged { LocalFree(p); }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Security::GetSecurityDescriptorDacl;
    use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;

    unsafe fn sd_dacl(sddl: &str) -> Result<bool, &'static str> {
        let wide: Vec<u16> = sddl.encode_utf16().chain(Some(0)).collect();
        let mut sd = null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(wide.as_ptr(), 1, &mut sd, null_mut()) == 0 {
            return Err("SDDL conversion");
        }
        let mut present = 0; let mut dacl = null_mut(); let mut defaulted = 0;
        let ok = GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted);
        let result = if ok == 0 { Err("GetSecurityDescriptorDacl") } else { dacl_protected(dacl) };
        LocalFree(sd);
        result
    }

    #[test]
    fn sha256_known_vectors() {
        let abc = sha256(b"abc").unwrap();
        assert_eq!(abc[..4], [0xba, 0x78, 0x16, 0xbf]);
        assert_eq!(abc[28..], [0xf2, 0x00, 0x15, 0xad]);
        let empty = sha256(b"").unwrap();
        assert_eq!(empty[..4], [0xe3, 0xb0, 0xc4, 0x42]);
        assert_eq!(empty[28..], [0x78, 0x52, 0xb8, 0x55]);
    }

    #[test]
    fn acl_audit_accepts_only_privileged_writers() {
        unsafe {
            assert!(sd_dacl("O:SYG:SYD:P(A;;GA;;;SY)(A;;GA;;;BA)").unwrap());
            assert!(sd_dacl("O:SYG:SYD:P(A;;GR;;;WD)(A;;GA;;;BA)").unwrap());
            assert!(sd_dacl("O:SYG:SYD:P(A;OIIO;GA;;;WD)(A;;GA;;;BA)").unwrap());
            assert!(!sd_dacl("O:SYG:SYD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;WD)").unwrap());
            assert!(!sd_dacl("O:SYG:SYD:P(A;;GA;;;BA)(A;;GW;;;BU)").unwrap());
            assert!(!sd_dacl("O:SYG:SYD:NO_ACCESS_CONTROL").unwrap());
        }
    }

    #[test]
    fn user_temp_directory_is_not_protected() {
        let dir = std::env::temp_dir().join(format!("auvpn-acl-test-{}-{:?}", std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        std::fs::create_dir(&dir).unwrap();
        let protected = dir_is_protected(&dir).unwrap();
        std::fs::remove_dir(&dir).unwrap();
        assert!(!protected);
    }

    #[test]
    fn owner_is_deterministic_and_path_bound() {
        let a = owner_of(&std::env::temp_dir()).unwrap();
        assert_eq!(a, owner_of(&std::env::temp_dir()).unwrap());
        assert_ne!(a, [0; 32]);
        let dir = std::env::temp_dir().join(format!("auvpn-owner-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let b = owner_of(&dir).unwrap();
        std::fs::remove_dir(&dir).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn core_path_invariants_and_elevation_gate() {
        if let Ok(path) = core_path() {
            assert!(path.is_absolute() && path.is_file());
            assert!(!path.as_os_str().encode_wide().any(|c| c == 0));
        }
        if !crate::elevate::is_elevated() {
            assert!(attest().is_err());
        }
    }
}