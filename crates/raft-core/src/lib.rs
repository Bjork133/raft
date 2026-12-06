mod archive;
mod container;
mod crypto;
mod key;
mod qr;

pub use container::inspect_container;
pub use crypto::{decrypt_file, encrypt_file};
pub use key::{
    derive_folder_key, derive_keyfile_key, generate_auto_filename, generate_key, normalize_ext,
    parse_hex_key,
};
pub use qr::{qr_svg, save_qr_svg};

use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use thiserror::Error;

pub const MAGIC: &[u8; 8] = b"RAFTCRPT";
pub const PART_MAGIC: &[u8; 8] = b"RAFTPART";
pub const VERSION_1: u8 = 1;
pub const VERSION_2: u8 = 2;
pub const VERSION_3: u8 = 3;
pub const CHUNK_SIZE: usize = 1024 * 1024;
pub const HMAC_SIZE: usize = 32;
pub const PBKDF2_ITERS: u32 = 200_000;
pub const FLAG_COMPRESSED: u8 = 1 << 0;
pub const FLAG_DUAL_LAYER: u8 = 1 << 1;
pub const FLAG_DIR_ARCHIVE: u8 = 1 << 2;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("{0}")]
    Invalid(String),
    #[error("Ошибка ввода-вывода: {0}")]
    Io(#[from] std::io::Error),
    #[error("Ошибка ZIP-архива: {0}")]
    Zip(#[from] zip::result::ZipError),
}

pub type Result<T> = std::result::Result<T, CryptoError>;
pub type ProgressCallback<'a> = Option<&'a mut dyn FnMut(u64, u64)>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KeyMode {
    Hex,
    Phrase,
    Folder,
    Keyfile,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ContainerReport {
    pub valid: bool,
    pub version: u8,
    pub total_file_size: u64,
    pub magic_offset: u64,
    pub payload_size: u64,
    pub is_compressed: bool,
    pub is_dual_layer: bool,
    pub is_dir_archive: bool,
    pub expire_ts: u64,
    pub orig_ext: Option<String>,
    pub orig_name: Option<String>,
    pub is_multipart: bool,
    pub part_index: u16,
    pub total_parts: u16,
    pub found_parts: Vec<u16>,
    pub missing_parts: Vec<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DualOptions {
    pub src: PathBuf,
    pub key_mode: KeyMode,
    pub key_material: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EncryptOptions {
    pub save_orig_name: bool,
    pub ttl_seconds: Option<u64>,
    pub compress: bool,
    pub cover_image_path: Option<PathBuf>,
    pub num_parts: u16,
    pub dual: Option<DualOptions>,
    pub shred_source: bool,
}

impl Default for EncryptOptions {
    fn default() -> Self {
        Self {
            save_orig_name: false,
            ttl_seconds: None,
            compress: false,
            cover_image_path: None,
            num_parts: 1,
            dual: None,
            shred_source: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EncryptResult {
    pub processed: u64,
    pub compressed: bool,
    pub saved_pct: u8,
    pub parts: Vec<PathBuf>,
    pub is_dir: bool,
    pub shredded: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecryptResult {
    pub processed: u64,
    pub orig_ext: String,
    pub orig_name: Option<String>,
    pub was_compressed: bool,
    pub is_secret_layer: bool,
    pub is_dir: bool,
    pub extracted_files: usize,
    pub final_path: PathBuf,
}
