use crate::{CryptoError, Result};
use directories::UserDirs;
use qrcode::render::svg;
use qrcode::QrCode;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn qr_svg(payload: &str) -> Result<String> {
    let clean = payload.trim();
    if clean.is_empty() {
        return Err(CryptoError::Invalid(
            "Пустые данные для генерации QR-кода".into(),
        ));
    }
    let code = QrCode::new(clean.as_bytes())
        .map_err(|error| CryptoError::Invalid(format!("Ошибка генерации QR-кода: {error}")))?;
    Ok(code
        .render()
        .min_dimensions(320, 320)
        .dark_color(svg::Color("#000000"))
        .light_color(svg::Color("#ffffff"))
        .build())
}

pub fn save_qr_svg(payload: &str, target: Option<&Path>) -> Result<PathBuf> {
    let svg = qr_svg(payload)?;
    let path = match target {
        Some(path) => path.to_owned(),
        None => {
            let pictures = UserDirs::new()
                .and_then(|dirs| dirs.picture_dir().map(Path::to_owned))
                .unwrap_or_else(std::env::temp_dir);
            fs::create_dir_all(&pictures)?;
            let timestamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            pictures.join(format!("raft_key_{timestamp}.svg"))
        }
    };
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&path, svg)?;
    Ok(path)
}
