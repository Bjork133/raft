use crate::{CryptoError, KeyMode, Result, CHUNK_SIZE, PBKDF2_ITERS};
use hmac::Hmac;
use pbkdf2::pbkdf2;
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use zeroize::Zeroizing;

pub(crate) type AesKey = Zeroizing<[u8; 32]>;

pub fn parse_hex_key(value: &str) -> Result<Vec<u8>> {
    let cleaned: String = value
        .chars()
        .filter(|ch| !ch.is_whitespace())
        .flat_map(char::to_lowercase)
        .collect();
    if cleaned.is_empty() {
        return Err(CryptoError::Invalid(
            "Введите Hex-ключ (символы 0-9, a-f)".into(),
        ));
    }
    if !cleaned.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(CryptoError::Invalid(
            "Ключ должен содержать только hex-символы (0-9, a-f)".into(),
        ));
    }
    if !cleaned.len().is_multiple_of(2) {
        return Err(CryptoError::Invalid(
            "Длина Hex-ключа должна быть чётным количеством символов".into(),
        ));
    }
    hex::decode(cleaned).map_err(|_| CryptoError::Invalid("Не удалось прочитать Hex-ключ".into()))
}

pub(crate) fn derive_phrase_key(phrase: &str, salt: &[u8; 16]) -> Result<AesKey> {
    let clean = phrase.trim();
    if clean.is_empty() {
        return Err(CryptoError::Invalid("Введите парольную фразу".into()));
    }
    let mut key = Zeroizing::new([0_u8; 32]);
    pbkdf2::<Hmac<Sha256>>(clean.as_bytes(), salt, PBKDF2_ITERS, key.as_mut())
        .map_err(|_| CryptoError::Invalid("Не удалось вычислить ключ из фразы".into()))?;
    Ok(key)
}

pub fn derive_keyfile_key(path: &Path) -> Result<String> {
    if !path.is_file() {
        return Err(CryptoError::Invalid(format!(
            "Ключевой файл не найден: {}",
            path.display()
        )));
    }
    if path.metadata()?.len() == 0 {
        return Err(CryptoError::Invalid(
            "Ключевой файл пуст (0 байт) — выберите непустой файл".into(),
        ));
    }
    let mut hasher = Sha256::new();
    hasher.update(b"raft-keyfile-v1:");
    let mut file = File::open(path)?;
    let mut buffer = vec![0_u8; CHUNK_SIZE];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    Ok(hex::encode(hasher.finalize()))
}

pub fn derive_folder_key(src: &Path, target_stem: Option<&str>) -> Result<String> {
    let folder_name = src
        .parent()
        .and_then(Path::file_name)
        .and_then(|name| name.to_str())
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .ok_or_else(|| {
            CryptoError::Invalid(
                "Не удалось определить имя родительской папки для автоключа".into(),
            )
        })?;
    let file_part = target_stem
        .map(str::to_owned)
        .or_else(|| {
            src.file_stem()
                .map(|stem| stem.to_string_lossy().into_owned())
        })
        .ok_or_else(|| {
            CryptoError::Invalid("Не удалось определить имя файла для автоключа".into())
        })?;
    let mut hasher = Sha256::new();
    hasher.update(b"raft-folder-key-v1:");
    hasher.update(format!("{folder_name}:{file_part}").as_bytes());
    Ok(hex::encode(hasher.finalize()))
}

pub fn generate_auto_filename(src: &Path) -> String {
    let name = src
        .file_name()
        .map(|name| name.to_string_lossy())
        .unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(format!("raft-autoname:{name}").as_bytes());
    hex::encode(hasher.finalize())[..16].to_owned()
}

pub fn generate_key() -> String {
    let mut key = [0_u8; 32];
    OsRng.fill_bytes(&mut key);
    hex::encode(key)
}

pub fn normalize_ext(ext: &str, default: &str) -> String {
    let cleaned = ext.trim();
    if cleaned.is_empty() {
        return default.to_owned();
    }
    if cleaned.starts_with('.') {
        cleaned.to_owned()
    } else {
        format!(".{cleaned}")
    }
}

pub(crate) fn resolve_raw_key(
    mode: KeyMode,
    material: &str,
    salt: &[u8; 16],
) -> Result<Zeroizing<Vec<u8>>> {
    match mode {
        KeyMode::Phrase => Ok(Zeroizing::new(derive_phrase_key(material, salt)?.to_vec())),
        _ => Ok(Zeroizing::new(parse_hex_key(material)?)),
    }
}

pub(crate) fn derive_subkeys(raw_key: &[u8]) -> (AesKey, AesKey) {
    let mut enc = Sha256::new();
    enc.update(b"raft-crypt/enc/v1:");
    enc.update(raw_key);
    let mut mac = Sha256::new();
    mac.update(b"raft-crypt/mac/v1:");
    mac.update(raw_key);
    let mut enc_key = Zeroizing::new([0_u8; 32]);
    let mut mac_key = Zeroizing::new([0_u8; 32]);
    enc_key.copy_from_slice(&enc.finalize());
    mac_key.copy_from_slice(&mac.finalize());
    (enc_key, mac_key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phrase_matches_python_pbkdf2_vector() {
        let key = derive_phrase_key("  secret  ", &[7_u8; 16]).unwrap();
        assert_eq!(
            hex::encode(*key),
            "9af93c0f1cafe0526c11f0419638b370667667fb1c78424ee26039392eeac029"
        );
    }

    #[test]
    fn subkeys_match_domain_separation() {
        let (enc, mac) = derive_subkeys(&[1, 2, 3]);
        assert_ne!(enc, mac);
        assert_eq!(enc.len(), 32);
        assert_eq!(mac.len(), 32);
    }

    #[test]
    fn hex_rules_match_python() {
        assert_eq!(parse_hex_key("AA bb\n00").unwrap(), [0xaa, 0xbb, 0]);
        assert!(parse_hex_key("abc").is_err());
        assert!(parse_hex_key("xyz0").is_err());
    }
}
