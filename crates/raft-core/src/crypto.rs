use crate::archive::{compress_file, decompress_file, pack_directory, unpack_directory};
use crate::container::{
    collect_parts, find_magic_offset, read_part_header, read_u16, read_v3_header, split_container,
};
use crate::key::{derive_subkeys, resolve_raw_key};
use crate::{
    CryptoError, DecryptResult, EncryptOptions, EncryptResult, KeyMode, ProgressCallback, Result,
    CHUNK_SIZE, FLAG_COMPRESSED, FLAG_DIR_ARCHIVE, FLAG_DUAL_LAYER, HMAC_SIZE, MAGIC, VERSION_1,
    VERSION_2, VERSION_3,
};
use aes::Aes256;
use ctr::cipher::{KeyIvInit, StreamCipher};
use ctr::Ctr128BE;
use hmac::{Hmac, Mac};
use rand::{rngs::OsRng, RngCore};
use sha2::Sha256;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

type Aes256Ctr = Ctr128BE<Aes256>;
type HmacSha256 = Hmac<Sha256>;
type LayerMatch = (u8, Vec<u8>, [u8; 16], String, Option<String>);

fn unix_time() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn cipher(key: &[u8; 32], iv: &[u8; 16]) -> Result<Aes256Ctr> {
    Aes256Ctr::new_from_slices(key, iv)
        .map_err(|_| CryptoError::Invalid("Не удалось инициализировать AES-CTR".into()))
}

fn mac(key: &[u8; 32]) -> HmacSha256 {
    <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC accepts keys of any size")
}

fn push_u16(bytes: &mut Vec<u8>, value: &[u8], field: &str) -> Result<()> {
    let length = u16::try_from(value.len())
        .map_err(|_| CryptoError::Invalid(format!("Поле {field} слишком длинное")))?;
    bytes.extend_from_slice(&length.to_be_bytes());
    bytes.extend_from_slice(value);
    Ok(())
}

pub fn encrypt_file(
    src: &Path,
    dst: &Path,
    key_mode: KeyMode,
    key_material: &str,
    options: &EncryptOptions,
    mut progress: ProgressCallback<'_>,
) -> Result<EncryptResult> {
    if !src.exists() {
        return Err(CryptoError::Invalid(format!(
            "Исходный путь не найден: {}",
            src.display()
        )));
    }
    let is_dir = src.is_dir();
    if !is_dir && !src.is_file() {
        return Err(CryptoError::Invalid(format!(
            "Неподдерживаемый тип объекта: {}",
            src.display()
        )));
    }
    if same_path(src, dst) {
        return Err(CryptoError::Invalid(
            "Выходной файл не должен перезаписывать исходный".into(),
        ));
    }
    if options.num_parts == 0 || options.num_parts > 99 {
        return Err(CryptoError::Invalid(
            "Количество частей должно быть числом от 1 до 99".into(),
        ));
    }
    if let Some(cover) = &options.cover_image_path {
        if !cover.is_file() {
            return Err(CryptoError::Invalid(format!(
                "Картинка-контейнер не найдена: {}",
                cover.display()
            )));
        }
    }
    if let Some(dual) = &options.dual {
        if key_mode == KeyMode::Folder && dual.key_mode == KeyMode::Folder {
            return Err(CryptoError::Invalid(
                "Нельзя использовать «Ключевую папку» для обоих слоёв одновременно — ключи совпадут!"
                    .into(),
            ));
        }
        if !dual.src.is_file() {
            return Err(CryptoError::Invalid(format!(
                "Секретный файл для двойного дна не найден: {}",
                dual.src.display()
            )));
        }
        if dual.key_material.trim().is_empty() {
            return Err(CryptoError::Invalid(
                "Укажите ключ или фразу для второго (секретного) слоя!".into(),
            ));
        }
    }

    let mut salt = [0_u8; 16];
    OsRng.fill_bytes(&mut salt);
    let raw_key = resolve_raw_key(key_mode, key_material, &salt)?;
    let (enc_key, mac_key) = derive_subkeys(&raw_key);
    let mut flags = 0_u8;
    if options.compress && !is_dir {
        flags |= FLAG_COMPRESSED;
    }
    if options.dual.is_some() {
        flags |= FLAG_DUAL_LAYER;
    }
    if is_dir {
        flags |= FLAG_DIR_ARCHIVE;
    }
    let orig_ext = if is_dir {
        Vec::new()
    } else {
        src.extension()
            .map(|ext| format!(".{}", ext.to_string_lossy()).into_bytes())
            .unwrap_or_default()
    };
    let orig_name = if options.save_orig_name || is_dir {
        src.file_name()
            .map(|name| name.to_string_lossy().as_bytes().to_vec())
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let expire_ts = options
        .ttl_seconds
        .filter(|ttl| *ttl > 0)
        .map(|ttl| unix_time().saturating_add(ttl))
        .unwrap_or(0);
    let mut header = Vec::new();
    header.extend_from_slice(MAGIC);
    header.push(VERSION_3);
    header.push(flags);
    header.extend_from_slice(&expire_ts.to_be_bytes());
    header.extend_from_slice(&salt);
    push_u16(&mut header, &orig_ext, "расширения")?;
    push_u16(&mut header, &orig_name, "имени")?;

    let temp_dir = tempfile::tempdir()?;
    let payload = if is_dir {
        pack_directory(src, &temp_dir.path().join("folder_bundle.zip"))?
    } else if options.compress {
        let path = temp_dir.path().join("compressed_payload.zlib");
        compress_file(src, &path)?;
        path
    } else {
        src.to_owned()
    };
    let (raw_size, compressed_size) = if options.compress && !is_dir {
        (src.metadata()?.len(), payload.metadata()?.len())
    } else {
        (0, 0)
    };
    let saved_pct = if raw_size > 0 {
        ((1.0 - compressed_size as f64 / raw_size as f64).max(0.0) * 100.0) as u8
    } else {
        0
    };

    let assembled = temp_dir.path().join("container.bin");
    let mut output = File::create(&assembled)?;
    if let Some(cover) = &options.cover_image_path {
        let mut image = File::open(cover)?;
        std::io::copy(&mut image, &mut output)?;
    }
    output.write_all(&header)?;
    let mut iv = [0_u8; 16];
    OsRng.fill_bytes(&mut iv);
    output.write_all(&iv)?;
    let mut encryptor = cipher(&enc_key, &iv)?;
    let mut authenticator = mac(&mac_key);
    authenticator.update(&header);
    authenticator.update(&iv);
    let total_size = payload.metadata()?.len();
    let mut input = File::open(&payload)?;
    let mut buffer = vec![0_u8; CHUNK_SIZE];
    let mut processed = 0_u64;
    loop {
        let count = input.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        let mut encrypted = buffer[..count].to_vec();
        encryptor.apply_keystream(&mut encrypted);
        authenticator.update(&encrypted);
        output.write_all(&encrypted)?;
        processed += count as u64;
        if options.dual.is_none() {
            if let Some(callback) = progress.as_deref_mut() {
                callback(processed, total_size);
            }
        }
    }
    output.write_all(&authenticator.finalize().into_bytes())?;

    if let Some(dual) = &options.dual {
        let payload_2 = if options.compress {
            let path = temp_dir.path().join("compressed_secret.zlib");
            compress_file(&dual.src, &path)?;
            path
        } else {
            dual.src.clone()
        };
        let raw_key_2 = resolve_raw_key(dual.key_mode, &dual.key_material, &salt)?;
        let (enc_key_2, mac_key_2) = derive_subkeys(&raw_key_2);
        let mut iv_2 = [0_u8; 16];
        OsRng.fill_bytes(&mut iv_2);
        let ext_2 = dual
            .src
            .extension()
            .map(|ext| format!(".{}", ext.to_string_lossy()).into_bytes())
            .unwrap_or_default();
        let name_2 = dual
            .src
            .file_stem()
            .map(|name| name.to_string_lossy().as_bytes().to_vec())
            .unwrap_or_default();
        let mut slot_header = Vec::new();
        push_u16(&mut slot_header, &ext_2, "расширения второго слоя")?;
        push_u16(&mut slot_header, &name_2, "имени второго слоя")?;
        output.write_all(&slot_header)?;
        output.write_all(&iv_2)?;
        let mut encryptor_2 = cipher(&enc_key_2, &iv_2)?;
        let mut authenticator_2 = mac(&mac_key_2);
        authenticator_2.update(&slot_header);
        authenticator_2.update(&iv_2);
        let mut input_2 = File::open(payload_2)?;
        loop {
            let count = input_2.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            let mut encrypted = buffer[..count].to_vec();
            encryptor_2.apply_keystream(&mut encrypted);
            authenticator_2.update(&encrypted);
            output.write_all(&encrypted)?;
            processed += count as u64;
        }
        output.write_all(&authenticator_2.finalize().into_bytes())?;
    }
    output.flush()?;
    drop(output);

    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    let parts = if options.num_parts > 1 {
        split_container(&assembled, dst, options.num_parts)?
    } else {
        fs::copy(&assembled, dst)?;
        vec![dst.to_owned()]
    };
    let mut shredded = 0;
    if options.shred_source {
        shredded += shred_path(src);
        if let Some(dual) = &options.dual {
            shredded += shred_path(&dual.src);
        }
    }
    Ok(EncryptResult {
        processed,
        compressed: options.compress,
        saved_pct,
        parts,
        is_dir,
        shredded,
    })
}

pub fn decrypt_file(
    src: &Path,
    dst: &Path,
    key_mode: KeyMode,
    key_material: &str,
    mut progress: ProgressCallback<'_>,
) -> Result<DecryptResult> {
    if !src.is_file() {
        return Err(CryptoError::Invalid(format!(
            "Зашифрованный файл не найден: {}",
            src.display()
        )));
    }
    if same_path(src, dst) {
        return Err(CryptoError::Invalid(
            "Выходной файл не должен перезаписывать исходный".into(),
        ));
    }
    let temp_dir = tempfile::tempdir()?;
    let working = if read_part_header(src).is_some() {
        collect_parts(src, temp_dir.path())?
    } else {
        src.to_owned()
    };
    let magic_offset = find_magic_offset(&working)?;
    if magic_offset < 0 {
        return Err(CryptoError::Invalid(
            "В файле не найдена зашифрованная область RAFTCRPT".into(),
        ));
    }
    let magic_offset = magic_offset as u64;
    let total_size = working.metadata()?.len();
    let mut input = File::open(&working)?;
    input.seek(SeekFrom::Start(magic_offset))?;
    let mut prefix = [0_u8; 9];
    input.read_exact(&mut prefix)?;
    if &prefix[..8] != MAGIC {
        return Err(CryptoError::Invalid("Заголовок файла повреждён".into()));
    }
    if prefix[8] == VERSION_1 || prefix[8] == VERSION_2 {
        return decrypt_legacy(
            src,
            dst,
            key_mode,
            key_material,
            &mut input,
            prefix,
            magic_offset,
            total_size,
        );
    }
    if prefix[8] != VERSION_3 {
        return Err(CryptoError::Invalid(format!(
            "Неподдерживаемая версия формата: {}",
            prefix[8]
        )));
    }

    let header = read_v3_header(&mut input, magic_offset)?;
    let is_compressed = header.flags & FLAG_COMPRESSED != 0;
    let is_dual = header.flags & FLAG_DUAL_LAYER != 0;
    let is_dir = header.flags & FLAG_DIR_ARCHIVE != 0;
    let raw_key = resolve_raw_key(key_mode, key_material, &header.salt)?;
    let (enc_key, mac_key) = derive_subkeys(&raw_key);
    if !is_dual {
        let ciphertext_len = total_size
            .checked_sub(header.data_start + HMAC_SIZE as u64)
            .ok_or_else(|| CryptoError::Invalid("Файл повреждён".into()))?;
        input.seek(SeekFrom::Start(header.data_start))?;
        let mut authenticator = mac(&mac_key);
        authenticator.update(&header.bytes);
        authenticator.update(&header.iv);
        let mut remaining = ciphertext_len;
        let mut checked = 0_u64;
        let total_work = ciphertext_len.saturating_mul(2);
        let mut buffer = vec![0_u8; CHUNK_SIZE];
        while remaining > 0 {
            let wanted = remaining.min(CHUNK_SIZE as u64) as usize;
            let count = input.read(&mut buffer[..wanted])?;
            if count == 0 {
                return Err(CryptoError::Invalid("Файл повреждён".into()));
            }
            authenticator.update(&buffer[..count]);
            remaining -= count as u64;
            checked += count as u64;
            if let Some(callback) = progress.as_deref_mut() {
                callback(checked, total_work);
            }
        }
        let mut tag = [0_u8; HMAC_SIZE];
        input.read_exact(&mut tag)?;
        authenticator.verify_slice(&tag).map_err(|_| {
            CryptoError::Invalid("Неверный ключ / парольная фраза или файл повреждён!".into())
        })?;
        check_expiration(src, header.expire_ts)?;

        input.seek(SeekFrom::Start(header.data_start))?;
        let raw_out = if is_compressed || is_dir {
            temp_dir.path().join("decrypted_raw.bin")
        } else {
            ensure_parent(dst)?;
            dst.to_owned()
        };
        let mut output = File::create(&raw_out)?;
        let mut decryptor = cipher(&enc_key, &header.iv)?;
        let mut remaining = ciphertext_len;
        let mut processed = 0_u64;
        while remaining > 0 {
            let wanted = remaining.min(CHUNK_SIZE as u64) as usize;
            let count = input.read(&mut buffer[..wanted])?;
            if count == 0 {
                return Err(CryptoError::Invalid("Файл повреждён".into()));
            }
            let mut plain = buffer[..count].to_vec();
            decryptor.apply_keystream(&mut plain);
            output.write_all(&plain)?;
            remaining -= count as u64;
            processed += count as u64;
            if let Some(callback) = progress.as_deref_mut() {
                callback(ciphertext_len + processed, total_work);
            }
        }
        output.flush()?;
        drop(output);

        if is_dir {
            let folder_name = header
                .orig_name
                .as_deref()
                .or_else(|| dst.file_stem().and_then(|name| name.to_str()))
                .ok_or_else(|| CryptoError::Invalid("Не удалось определить имя папки".into()))?;
            if folder_name.contains(['/', '\\']) || folder_name == ".." {
                return Err(CryptoError::Invalid(
                    "Небезопасное имя папки в заголовке контейнера".into(),
                ));
            }
            let out_folder = dst
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join(folder_name);
            let extracted_files = unpack_directory(&raw_out, &out_folder)?;
            return Ok(DecryptResult {
                processed,
                orig_ext: String::new(),
                orig_name: header.orig_name,
                was_compressed: true,
                is_secret_layer: false,
                is_dir: true,
                extracted_files,
                final_path: out_folder,
            });
        }
        let final_processed = if is_compressed {
            decompress_file(&raw_out, dst)?
        } else {
            processed
        };
        return Ok(DecryptResult {
            processed: final_processed,
            orig_ext: header.orig_ext,
            orig_name: header.orig_name,
            was_compressed: is_compressed,
            is_secret_layer: false,
            is_dir: false,
            extracted_files: 0,
            final_path: dst.to_owned(),
        });
    }

    input.seek(SeekFrom::Start(header.data_start))?;
    let mut body = Vec::new();
    input.read_to_end(&mut body)?;
    let mut matched: Option<LayerMatch> = None;
    if body.len() >= 84 {
        let max_pos = body.len() - 84;
        for pos in 0..=max_pos {
            let candidate_header = pos + HMAC_SIZE;
            if candidate_header + 2 > body.len() {
                continue;
            }
            let ext_len = usize::from(u16::from_be_bytes([
                body[candidate_header],
                body[candidate_header + 1],
            ]));
            let Some(name_pos) = candidate_header.checked_add(2 + ext_len) else {
                continue;
            };
            if ext_len > 64 || name_pos + 2 > body.len() {
                continue;
            }
            let name_len = usize::from(u16::from_be_bytes([body[name_pos], body[name_pos + 1]]));
            let Some(iv_pos) = name_pos.checked_add(2 + name_len) else {
                continue;
            };
            let Some(ciphertext_start) = iv_pos.checked_add(16) else {
                continue;
            };
            if name_len > 255 || ciphertext_start + HMAC_SIZE > body.len() {
                continue;
            }
            let mut mac_1 = mac(&mac_key);
            mac_1.update(&header.bytes);
            mac_1.update(&header.iv);
            mac_1.update(&body[..pos]);
            if mac_1.verify_slice(&body[pos..pos + HMAC_SIZE]).is_ok() {
                matched = Some((
                    1,
                    body[..pos].to_vec(),
                    header.iv,
                    header.orig_ext.clone(),
                    header.orig_name.clone(),
                ));
                break;
            }
            let mut iv_2 = [0_u8; 16];
            iv_2.copy_from_slice(&body[iv_pos..ciphertext_start]);
            let ciphertext_2 = &body[ciphertext_start..body.len() - HMAC_SIZE];
            let mut mac_2 = mac(&mac_key);
            mac_2.update(&body[candidate_header..iv_pos]);
            mac_2.update(&iv_2);
            mac_2.update(ciphertext_2);
            if mac_2.verify_slice(&body[body.len() - HMAC_SIZE..]).is_ok() {
                matched = Some((
                    2,
                    ciphertext_2.to_vec(),
                    iv_2,
                    String::from_utf8_lossy(
                        &body[candidate_header + 2..candidate_header + 2 + ext_len],
                    )
                    .into_owned(),
                    (name_len > 0).then(|| {
                        String::from_utf8_lossy(&body[name_pos + 2..name_pos + 2 + name_len])
                            .into_owned()
                    }),
                ));
                break;
            }
        }
    }
    let (slot, ciphertext, selected_iv, orig_ext, orig_name) = matched.ok_or_else(|| {
        CryptoError::Invalid(
            "Неверный ключ / парольная фраза для контейнера с двойным дном!".into(),
        )
    })?;
    check_expiration(src, header.expire_ts)?;
    let actual_dst = if slot == 2 && !orig_ext.is_empty() {
        let ext = crate::normalize_ext(&orig_ext, ".dec");
        if dst
            .extension()
            .map(|value| value.to_string_lossy().to_lowercase())
            != Some(ext.trim_start_matches('.').to_lowercase())
        {
            dst.with_extension(ext.trim_start_matches('.'))
        } else {
            dst.to_owned()
        }
    } else {
        dst.to_owned()
    };
    let mut decryptor = cipher(&enc_key, &selected_iv)?;
    let mut plaintext = ciphertext;
    decryptor.apply_keystream(&mut plaintext);
    let raw_out = if is_compressed {
        let path = temp_dir.path().join("dual_dec.bin");
        fs::write(&path, &plaintext)?;
        path
    } else {
        ensure_parent(&actual_dst)?;
        fs::write(&actual_dst, &plaintext)?;
        actual_dst.clone()
    };
    let processed = if is_compressed {
        decompress_file(&raw_out, &actual_dst)?
    } else {
        plaintext.len() as u64
    };
    Ok(DecryptResult {
        processed,
        orig_ext,
        orig_name,
        was_compressed: is_compressed,
        is_secret_layer: slot == 2,
        is_dir: false,
        extracted_files: 0,
        final_path: actual_dst,
    })
}

#[allow(clippy::too_many_arguments)]
fn decrypt_legacy(
    src: &Path,
    dst: &Path,
    key_mode: KeyMode,
    key_material: &str,
    input: &mut File,
    prefix: [u8; 9],
    magic_offset: u64,
    total_size: u64,
) -> Result<DecryptResult> {
    if key_mode == KeyMode::Phrase {
        return Err(CryptoError::Invalid(
            "Этот файл зашифрован старой версией формата и не поддерживает парольную фразу".into(),
        ));
    }
    let raw_key = crate::parse_hex_key(key_material)?;
    let (enc_key, mac_key) = derive_subkeys(&raw_key);
    let mut header = prefix.to_vec();
    let mut expire_ts = 0_u64;
    let (orig_ext, orig_name, header_len) = if prefix[8] == VERSION_1 {
        let ext_len = read_u16(input)?;
        header.extend_from_slice(&ext_len.to_be_bytes());
        let mut ext = vec![0_u8; usize::from(ext_len)];
        input.read_exact(&mut ext)?;
        header.extend_from_slice(&ext);
        (
            String::from_utf8_lossy(&ext).into_owned(),
            None,
            11 + u64::from(ext_len),
        )
    } else {
        let mut meta = [0_u8; 10];
        input.read_exact(&mut meta)?;
        header.extend_from_slice(&meta);
        expire_ts = u64::from_be_bytes(meta[..8].try_into().unwrap());
        let ext_len = u16::from_be_bytes([meta[8], meta[9]]);
        let mut ext = vec![0_u8; usize::from(ext_len)];
        input.read_exact(&mut ext)?;
        header.extend_from_slice(&ext);
        let name_len = read_u16(input)?;
        header.extend_from_slice(&name_len.to_be_bytes());
        let mut name = vec![0_u8; usize::from(name_len)];
        input.read_exact(&mut name)?;
        header.extend_from_slice(&name);
        (
            String::from_utf8_lossy(&ext).into_owned(),
            (name_len > 0).then(|| String::from_utf8_lossy(&name).into_owned()),
            21 + u64::from(ext_len) + u64::from(name_len),
        )
    };
    let mut iv = [0_u8; 16];
    input.read_exact(&mut iv)?;
    let data_start = magic_offset + header_len + 16;
    let ciphertext_len = total_size
        .checked_sub(data_start + HMAC_SIZE as u64)
        .ok_or_else(|| CryptoError::Invalid("Файл повреждён".into()))?;
    let mut authenticator = mac(&mac_key);
    authenticator.update(&header);
    authenticator.update(&iv);
    let mut remaining = ciphertext_len;
    let mut buffer = vec![0_u8; CHUNK_SIZE];
    while remaining > 0 {
        let wanted = remaining.min(CHUNK_SIZE as u64) as usize;
        let count = input.read(&mut buffer[..wanted])?;
        if count == 0 {
            return Err(CryptoError::Invalid("Файл повреждён".into()));
        }
        authenticator.update(&buffer[..count]);
        remaining -= count as u64;
    }
    let mut tag = [0_u8; HMAC_SIZE];
    input.read_exact(&mut tag)?;
    authenticator
        .verify_slice(&tag)
        .map_err(|_| CryptoError::Invalid("Неверный ключ или файл повреждён!".into()))?;
    check_expiration(src, expire_ts)?;
    input.seek(SeekFrom::Start(data_start))?;
    ensure_parent(dst)?;
    let mut output = File::create(dst)?;
    let mut decryptor = cipher(&enc_key, &iv)?;
    let mut remaining = ciphertext_len;
    let mut processed = 0_u64;
    while remaining > 0 {
        let wanted = remaining.min(CHUNK_SIZE as u64) as usize;
        let count = input.read(&mut buffer[..wanted])?;
        if count == 0 {
            return Err(CryptoError::Invalid("Файл повреждён".into()));
        }
        let mut plain = buffer[..count].to_vec();
        decryptor.apply_keystream(&mut plain);
        output.write_all(&plain)?;
        remaining -= count as u64;
        processed += count as u64;
    }
    Ok(DecryptResult {
        processed,
        orig_ext,
        orig_name,
        was_compressed: false,
        is_secret_layer: false,
        is_dir: false,
        extracted_files: 0,
        final_path: dst.to_owned(),
    })
}

fn same_path(left: &Path, right: &Path) -> bool {
    match (left.canonicalize(), right.canonicalize()) {
        (Ok(left), Ok(right)) => left == right,
        _ => left == right,
    }
}

fn ensure_parent(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    Ok(())
}

fn check_expiration(src: &Path, expire_ts: u64) -> Result<()> {
    if expire_ts > 0 && unix_time() > expire_ts {
        return Err(CryptoError::Invalid(remove_or_zero_wipe(src)));
    }
    Ok(())
}

fn remove_or_zero_wipe(path: &Path) -> String {
    match fs::remove_file(path) {
        Ok(()) => {
            "Срок жизни файла истёк! Исходный зашифрованный файл был автоматически удалён.".into()
        }
        Err(_) => match overwrite_zeros(path) {
            Ok(()) => {
                "Срок жизни файла истёк! Удалить файл не удалось, содержимое затёрто нулями.".into()
            }
            Err(error) => format!("Срок жизни файла истёк! Расшифровка заблокирована ({error})."),
        },
    }
}

fn overwrite_zeros(path: &Path) -> std::io::Result<()> {
    let size = path.metadata()?.len();
    let mut file = File::options().write(true).open(path)?;
    let zeros = vec![0_u8; CHUNK_SIZE];
    let mut remaining = size;
    while remaining > 0 {
        let count = remaining.min(CHUNK_SIZE as u64) as usize;
        file.write_all(&zeros[..count])?;
        remaining -= count as u64;
    }
    file.sync_all()
}

fn shred_file(path: &Path) {
    if !path.is_file() {
        return;
    }
    if let Ok(size) = path.metadata().map(|meta| meta.len()) {
        if let Ok(mut file) = File::options().write(true).open(path) {
            let mut remaining = size;
            let mut buffer = vec![0_u8; CHUNK_SIZE];
            while remaining > 0 {
                let count = remaining.min(CHUNK_SIZE as u64) as usize;
                OsRng.fill_bytes(&mut buffer[..count]);
                if file.write_all(&buffer[..count]).is_err() {
                    break;
                }
                remaining -= count as u64;
            }
            let _ = file.sync_all();
            let _ = file.seek(SeekFrom::Start(0));
            buffer.fill(0);
            let mut remaining = size;
            while remaining > 0 {
                let count = remaining.min(CHUNK_SIZE as u64) as usize;
                if file.write_all(&buffer[..count]).is_err() {
                    break;
                }
                remaining -= count as u64;
            }
            let _ = file.sync_all();
        }
    }
    let _ = fs::remove_file(path);
}

fn shred_path(path: &Path) -> usize {
    if !path.exists() {
        return 0;
    }
    if path.is_file() {
        shred_file(path);
        return 1;
    }
    let mut files = Vec::new();
    let mut pending = vec![path.to_owned()];
    while let Some(dir) = pending.pop() {
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let item = entry.path();
                if item.is_dir() {
                    pending.push(item);
                } else if item.is_file() {
                    files.push(item);
                }
            }
        }
    }
    let count = files.len();
    for file in files {
        shred_file(&file);
    }
    let _ = fs::remove_dir_all(path);
    count
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{inspect_container, DualOptions};

    #[test]
    fn roundtrip_v3_phrase_and_compression() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("document.txt");
        let encrypted = temp.path().join("document.enc");
        let restored = temp.path().join("restored.txt");
        fs::write(&source, "RAFT совместимость\n".repeat(10_000)).unwrap();
        let options = EncryptOptions {
            compress: true,
            save_orig_name: true,
            ..EncryptOptions::default()
        };
        encrypt_file(
            &source,
            &encrypted,
            KeyMode::Phrase,
            "secret",
            &options,
            None,
        )
        .unwrap();
        let report = inspect_container(&encrypted);
        assert!(report.valid && report.is_compressed);
        let result = decrypt_file(&encrypted, &restored, KeyMode::Phrase, "secret", None).unwrap();
        assert!(result.was_compressed);
        assert_eq!(fs::read(source).unwrap(), fs::read(restored).unwrap());
    }

    #[test]
    fn roundtrip_dual_and_parts() {
        let temp = tempfile::tempdir().unwrap();
        let decoy = temp.path().join("decoy.txt");
        let secret = temp.path().join("secret.pdf");
        let encrypted = temp.path().join("bundle.enc");
        let restored = temp.path().join("opened.dec");
        fs::write(&decoy, b"public").unwrap();
        fs::write(&secret, b"hidden payload").unwrap();
        let options = EncryptOptions {
            num_parts: 3,
            dual: Some(DualOptions {
                src: secret,
                key_mode: KeyMode::Phrase,
                key_material: "second".into(),
            }),
            ..EncryptOptions::default()
        };
        let encrypted_result =
            encrypt_file(&decoy, &encrypted, KeyMode::Phrase, "first", &options, None).unwrap();
        assert_eq!(encrypted_result.parts.len(), 3);
        let result = decrypt_file(
            &encrypted_result.parts[1],
            &restored,
            KeyMode::Phrase,
            "second",
            None,
        )
        .unwrap();
        assert!(result.is_secret_layer);
        assert_eq!(fs::read(result.final_path).unwrap(), b"hidden payload");
    }

    #[test]
    fn roundtrip_directory_archive() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("documents");
        fs::create_dir_all(source.join("nested")).unwrap();
        fs::write(source.join("root.txt"), b"root").unwrap();
        fs::write(source.join("nested").join("child.bin"), [0, 1, 2, 255]).unwrap();
        let encrypted = temp.path().join("documents.enc");
        let output = temp.path().join("restored").join("result.dec");
        encrypt_file(
            &source,
            &encrypted,
            KeyMode::Phrase,
            "folder",
            &EncryptOptions::default(),
            None,
        )
        .unwrap();
        let result = decrypt_file(&encrypted, &output, KeyMode::Phrase, "folder", None).unwrap();
        assert!(result.is_dir);
        assert_eq!(result.extracted_files, 2);
        assert_eq!(
            fs::read(result.final_path.join("root.txt")).unwrap(),
            b"root"
        );
        assert_eq!(
            fs::read(result.final_path.join("nested").join("child.bin")).unwrap(),
            [0, 1, 2, 255]
        );
    }

    #[test]
    fn wrong_key_does_not_create_output() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("source.bin");
        let encrypted = temp.path().join("source.enc");
        let restored = temp.path().join("restored.bin");
        fs::write(&source, b"content").unwrap();
        encrypt_file(
            &source,
            &encrypted,
            KeyMode::Hex,
            &crate::generate_key(),
            &EncryptOptions::default(),
            None,
        )
        .unwrap();
        assert!(decrypt_file(&encrypted, &restored, KeyMode::Hex, "00", None).is_err());
        assert!(!restored.exists());
    }
}
