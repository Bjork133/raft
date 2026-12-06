use raft_core::{
    decrypt_file, derive_folder_key, derive_keyfile_key, encrypt_file, generate_key,
    inspect_container, qr_svg, save_qr_svg, ContainerReport, DecryptResult, EncryptOptions,
    EncryptResult, KeyMode,
};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use tauri::{Emitter, Window};

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct EncryptRequest {
    src: PathBuf,
    dst: PathBuf,
    key_mode: KeyMode,
    key_material: String,
    options: EncryptOptions,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DecryptRequest {
    src: PathBuf,
    dst: PathBuf,
    key_mode: KeyMode,
    key_material: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct KeyRequest {
    mode: KeyMode,
    src: PathBuf,
    material: String,
    target_stem: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct Progress {
    done: u64,
    total: u64,
}

#[tauri::command]
fn new_key() -> String {
    generate_key()
}

#[tauri::command]
fn resolve_key(request: KeyRequest) -> Result<String, String> {
    match request.mode {
        KeyMode::Folder => derive_folder_key(&request.src, request.target_stem.as_deref()),
        KeyMode::Keyfile => derive_keyfile_key(&request.src),
        KeyMode::Hex | KeyMode::Phrase => Ok(request.material),
    }
    .map_err(|error| error.to_string())
}

#[tauri::command]
fn inspect(path: PathBuf) -> ContainerReport {
    inspect_container(&path)
}

#[tauri::command]
async fn encrypt(window: Window, request: EncryptRequest) -> Result<EncryptResult, String> {
    window
        .emit("crypto-progress", Progress { done: 0, total: 1 })
        .map_err(|error| error.to_string())?;
    tauri::async_runtime::spawn_blocking(move || {
        let mut callback = |done: u64, total: u64| {
            let _ = window.emit("crypto-progress", Progress { done, total });
        };
        encrypt_file(
            &request.src,
            &request.dst,
            request.key_mode,
            &request.key_material,
            &request.options,
            Some(&mut callback),
        )
        .map_err(|error| error.to_string())
    })
    .await
    .map_err(|error| format!("Операция прервана: {error}"))?
}

#[tauri::command]
async fn decrypt(window: Window, request: DecryptRequest) -> Result<DecryptResult, String> {
    window
        .emit("crypto-progress", Progress { done: 0, total: 1 })
        .map_err(|error| error.to_string())?;
    tauri::async_runtime::spawn_blocking(move || {
        let mut callback = |done: u64, total: u64| {
            let _ = window.emit("crypto-progress", Progress { done, total });
        };
        decrypt_file(
            &request.src,
            &request.dst,
            request.key_mode,
            &request.key_material,
            Some(&mut callback),
        )
        .map_err(|error| error.to_string())
    })
    .await
    .map_err(|error| format!("Операция прервана: {error}"))?
}

#[tauri::command]
fn make_qr(payload: String) -> Result<String, String> {
    qr_svg(&payload).map_err(|error| error.to_string())
}

#[tauri::command]
fn save_qr(payload: String, path: Option<PathBuf>) -> Result<PathBuf, String> {
    save_qr_svg(&payload, path.as_deref()).map_err(|error| error.to_string())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![
            new_key,
            resolve_key,
            inspect,
            encrypt,
            decrypt,
            make_qr,
            save_qr,
        ])
        .run(tauri::generate_context!())
        .expect("error while running RAFT application");
}
