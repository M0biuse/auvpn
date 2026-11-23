use anyhow::{bail, ensure, Context, Result};
use sha2::{Digest, Sha256};
use std::{collections::HashSet, io::{Read, Write}, path::{Component, Path}};

pub static PAYLOAD: &[u8] = include_bytes!(env!("AUVPN_PAYLOAD"));
pub struct Entry<'a> { pub name: &'a str, pub bytes: &'a [u8] }

pub fn entries(mut input: &[u8]) -> Result<Vec<Entry<'_>>> {
    ensure!(input.len() >= 8 && &input[..8] == b"AUVPN001", "Invalid payload header");
    input = &input[8..];
    let mut result = Vec::new();
    let mut names = HashSet::new();
    while !input.is_empty() {
        let mut header = [0; 12];
        input.read_exact(&mut header)?;
        let n = u32::from_le_bytes(header[..4].try_into()?) as usize;
        let size = usize::try_from(u64::from_le_bytes(header[4..].try_into()?))?;
        ensure!(n > 0 && n < 1024 && input.len() >= n + 32, "Invalid entry");
        let name = std::str::from_utf8(&input[..n])?;
        validate_name(name)?;
        ensure!(names.insert(name.to_ascii_lowercase()), "Duplicate payload path");
        let hash = &input[n..n + 32];
        input = &input[n + 32..];
        ensure!(size <= input.len(), "Truncated payload");
        let bytes = &input[..size];
        ensure!(Sha256::digest(bytes).as_slice() == hash, "Hash mismatch: {name}");
        result.push(Entry { name, bytes });
        input = &input[size..];
    }
    for required in ["auvpn.exe", "sing-box.exe", "guard_service.exe", "libcronet.dll", "LICENSE", "NOTICE"] {
        ensure!(names.contains(&required.to_ascii_lowercase()), "Missing {required}");
    }
    ensure!(result.iter().any(|e| e.name.starts_with("legal/")), "Missing legal documents");
    Ok(result)
}

fn validate_name(name: &str) -> Result<()> {
    ensure!(!name.contains(['\\', ':']) && !name.starts_with('/'), "Unsafe path");
    for c in Path::new(name).components() {
        match c {
            Component::Normal(s) => {
                let s = s.to_string_lossy();
                ensure!(!s.ends_with(['.', ' ']), "Unsafe filename");
                let stem = s.split('.').next().unwrap().to_ascii_uppercase();
                ensure!(!["CON", "PRN", "AUX", "NUL"].contains(&stem.as_str()), "Device path");
                ensure!(!(stem.starts_with("COM") || stem.starts_with("LPT")) || !stem[3..].chars().all(|c| c.is_ascii_digit()), "Device path");
            }
            _ => bail!("Unsafe path component"),
        }
    }
    Ok(())
}

pub fn install(destination: &Path) -> Result<()> {
    let files = entries(PAYLOAD)?;
    ensure!(destination.is_absolute(), "Укажите абсолютный путь к новой папке");
    ensure!(destination.components().all(|c| !matches!(c, Component::ParentDir)), "Путь содержит ..");
    let parent = destination.parent().context("Нет родительской папки")?;
    ensure!(parent.is_dir(), "Родительская папка должна уже существовать");
    let canonical_parent = parent.canonicalize()?;
    let leaf = destination.file_name().context("Нельзя устанавливать в корень диска")?;
    let target = canonical_parent.join(leaf);
    ensure!(!target.exists(), "Папка уже существует. Выберите новую папку; пользовательские файлы не изменены");
    // Atomic directory reservation; no replacement, cleanup or upgrade of user data.
    std::fs::create_dir(&target).context("Не удалось создать папку установки")?;
    for entry in files {
        let path = target.join(entry.name);
        std::fs::create_dir_all(path.parent().unwrap())?;
        let mut file = std::fs::OpenOptions::new().write(true).create_new(true).open(&path)
            .with_context(|| format!("Не удалось записать {}. Неполный комплект оставлен в {}", entry.name, target.display()))?;
        file.write_all(entry.bytes)?;
        file.sync_all()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn paths() {
        for path in ["../a", "/a", "C:/a", "a\\b", "NUL", "a.", "COM1.exe"] { assert!(validate_name(path).is_err(), "{path}"); }
        assert!(validate_name("legal/LICENSE.txt").is_ok());
    }
    #[test] fn integrity() {
        assert!(entries(PAYLOAD).is_ok());
        let mut damaged = PAYLOAD.to_vec();
        *damaged.last_mut().unwrap() ^= 1;
        assert!(entries(&damaged).is_err());
        assert!(entries(&PAYLOAD[..PAYLOAD.len() - 1]).is_err());
    }
    #[test] fn refuses_existing_directory() {
        assert!(install(&std::env::temp_dir()).is_err());
        assert!(install(Path::new("relative")).is_err());
    }
}
