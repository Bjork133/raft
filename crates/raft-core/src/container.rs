use crate::{
    ContainerReport, CryptoError, Result, CHUNK_SIZE, FLAG_COMPRESSED, FLAG_DIR_ARCHIVE,
    FLAG_DUAL_LAYER, HMAC_SIZE, MAGIC, PART_MAGIC, VERSION_1, VERSION_2, VERSION_3,
};
use rand::{rngs::OsRng, RngCore};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

#[derive(Debug)]
pub(crate) struct V3Header {
    pub flags: u8,
    pub expire_ts: u64,
    pub salt: [u8; 16],
    pub orig_ext: String,
    pub orig_name: Option<String>,
    pub bytes: Vec<u8>,
    pub iv: [u8; 16],
    pub data_start: u64,
}

pub(crate) fn read_u16(file: &mut File) -> std::io::Result<u16> {
    let mut bytes = [0_u8; 2];
    file.read_exact(&mut bytes)?;
    Ok(u16::from_be_bytes(bytes))
}

pub(crate) fn find_magic_offset(path: &Path) -> Result<i64> {
    let mut file = File::open(path)?;
    let mut first = [0_u8; 8];
    if file.read(&mut first)? == 8 && &first == MAGIC {
        return Ok(0);
    }
    file.seek(SeekFrom::Start(0))?;
    let mut overlap = Vec::new();
    let mut offset = 0_i64;
    let mut buffer = vec![0_u8; CHUNK_SIZE];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        let mut chunk = overlap.clone();
        chunk.extend_from_slice(&buffer[..count]);
        if let Some(index) = chunk.windows(8).position(|window| window == MAGIC) {
            return Ok(offset - overlap.len() as i64 + index as i64);
        }
        overlap = chunk[chunk.len().saturating_sub(8)..].to_vec();
        offset += count as i64;
    }
    Ok(-1)
}

pub(crate) fn read_part_header(path: &Path) -> Option<([u8; 16], u16, u16)> {
    let mut file = File::open(path).ok()?;
    let mut header = [0_u8; 28];
    file.read_exact(&mut header).ok()?;
    if &header[..8] != PART_MAGIC {
        return None;
    }
    let mut group_id = [0_u8; 16];
    group_id.copy_from_slice(&header[8..24]);
    let index = u16::from_be_bytes([header[24], header[25]]);
    let total = u16::from_be_bytes([header[26], header[27]]);
    if total < 2 || index == 0 || index > total {
        return None;
    }
    Some((group_id, index, total))
}

fn find_sibling_parts(path: &Path, group_id: &[u8; 16]) -> BTreeMap<u16, PathBuf> {
    let mut found = BTreeMap::new();
    let Some(parent) = path.parent() else {
        return found;
    };
    let Ok(entries) = fs::read_dir(parent) else {
        return found;
    };
    for candidate in entries.flatten().map(|entry| entry.path()) {
        if !candidate.is_file() {
            continue;
        }
        if let Some((candidate_group, index, _)) = read_part_header(&candidate) {
            if &candidate_group == group_id {
                found.insert(index, candidate);
            }
        }
    }
    found
}

pub(crate) fn collect_parts(any_part: &Path, temp_dir: &Path) -> Result<PathBuf> {
    let Some((group_id, _, total)) = read_part_header(any_part) else {
        return Ok(any_part.to_owned());
    };
    let found = find_sibling_parts(any_part, &group_id);
    let missing = (1..=total)
        .filter(|index| !found.contains_key(index))
        .map(|index| index.to_string())
        .collect::<Vec<_>>();
    if !missing.is_empty() {
        return Err(CryptoError::Invalid(format!(
            "Не хватает частей файла (найдено {} из {total}). Отсутствуют номера: {}",
            found.len(),
            missing.join(", ")
        )));
    }
    let assembled = temp_dir.join(format!("assembled_{}.bin", hex::encode(group_id)));
    let mut output = File::create(&assembled)?;
    let mut buffer = vec![0_u8; CHUNK_SIZE];
    for index in 1..=total {
        let mut input = File::open(&found[&index])?;
        input.seek(SeekFrom::Start(28))?;
        loop {
            let count = input.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            output.write_all(&buffer[..count])?;
        }
    }
    Ok(assembled)
}

pub(crate) fn split_container(
    container: &Path,
    base_dst: &Path,
    num_parts: u16,
) -> Result<Vec<PathBuf>> {
    if num_parts <= 1 {
        return Ok(vec![container.to_owned()]);
    }
    let total_size = container.metadata()?.len();
    let payload_size = (total_size + u64::from(num_parts) - 1) / u64::from(num_parts);
    let payload_size = payload_size.max(1);
    let mut group_id = [0_u8; 16];
    OsRng.fill_bytes(&mut group_id);
    let stem = base_dst
        .file_stem()
        .map(|stem| stem.to_string_lossy())
        .unwrap_or_default();
    let ext = base_dst
        .extension()
        .map(|ext| format!(".{}", ext.to_string_lossy()))
        .unwrap_or_else(|| ".enc".into());
    let out_dir = base_dst.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(out_dir)?;
    let mut input = File::open(container)?;
    let mut paths = Vec::new();
    let mut buffer = vec![0_u8; CHUNK_SIZE];

    for index in 1..=num_parts {
        let path = out_dir.join(format!("{stem}_part{index}of{num_parts}{ext}"));
        let mut output = File::create(&path)?;
        output.write_all(PART_MAGIC)?;
        output.write_all(&group_id)?;
        output.write_all(&index.to_be_bytes())?;
        output.write_all(&num_parts.to_be_bytes())?;
        let mut written = 0_u64;
        while written < payload_size {
            let wanted = (payload_size - written).min(CHUNK_SIZE as u64) as usize;
            let count = input.read(&mut buffer[..wanted])?;
            if count == 0 {
                break;
            }
            output.write_all(&buffer[..count])?;
            written += count as u64;
        }
        paths.push(path);
    }
    Ok(paths)
}

pub(crate) fn read_v3_header(file: &mut File, magic_offset: u64) -> Result<V3Header> {
    file.seek(SeekFrom::Start(magic_offset))?;
    let mut bytes = Vec::new();
    let mut prefix = [0_u8; 9];
    file.read_exact(&mut prefix)?;
    if &prefix[..8] != MAGIC || prefix[8] != VERSION_3 {
        return Err(CryptoError::Invalid("Заголовок v3 повреждён".into()));
    }
    bytes.extend_from_slice(&prefix);
    let mut meta = [0_u8; 25];
    file.read_exact(&mut meta)?;
    bytes.extend_from_slice(&meta);
    let flags = meta[0];
    let expire_ts = u64::from_be_bytes(meta[1..9].try_into().unwrap());
    let mut salt = [0_u8; 16];
    salt.copy_from_slice(&meta[9..25]);

    let ext_len = read_u16(file)?;
    bytes.extend_from_slice(&ext_len.to_be_bytes());
    let mut ext = vec![0_u8; usize::from(ext_len)];
    file.read_exact(&mut ext)?;
    bytes.extend_from_slice(&ext);
    let name_len = read_u16(file)?;
    bytes.extend_from_slice(&name_len.to_be_bytes());
    let mut name = vec![0_u8; usize::from(name_len)];
    file.read_exact(&mut name)?;
    bytes.extend_from_slice(&name);
    let mut iv = [0_u8; 16];
    file.read_exact(&mut iv)?;
    let data_start = magic_offset + bytes.len() as u64 + 16;
    Ok(V3Header {
        flags,
        expire_ts,
        salt,
        orig_ext: String::from_utf8_lossy(&ext).into_owned(),
        orig_name: (name_len > 0).then(|| String::from_utf8_lossy(&name).into_owned()),
        bytes,
        iv,
        data_start,
    })
}

pub fn inspect_container(path: &Path) -> ContainerReport {
    inspect_container_inner(path).unwrap_or_default()
}

fn inspect_container_inner(path: &Path) -> Option<ContainerReport> {
    let mut report = ContainerReport {
        total_file_size: path.metadata().ok()?.len(),
        ..ContainerReport::default()
    };
    let temp_dir;
    let mut target = path.to_owned();
    if let Some((group_id, index, total)) = read_part_header(path) {
        report.is_multipart = true;
        report.part_index = index;
        report.total_parts = total;
        let found = find_sibling_parts(path, &group_id);
        report.found_parts = found.keys().copied().collect();
        report.missing_parts = (1..=total)
            .filter(|part| !found.contains_key(part))
            .collect();
        if !report.missing_parts.is_empty() {
            return Some(report);
        }
        temp_dir = tempfile::tempdir().ok()?;
        target = collect_parts(path, temp_dir.path()).ok()?;
    }
    let magic_offset = find_magic_offset(&target).ok()?;
    if magic_offset < 0 {
        return Some(report);
    }
    report.magic_offset = magic_offset as u64;
    let total_size = target.metadata().ok()?.len();
    let mut file = File::open(&target).ok()?;
    file.seek(SeekFrom::Start(report.magic_offset)).ok()?;
    let mut prefix = [0_u8; 9];
    file.read_exact(&mut prefix).ok()?;
    if &prefix[..8] != MAGIC {
        return Some(report);
    }
    report.version = prefix[8];
    report.valid = true;
    match report.version {
        VERSION_1 => {
            let ext_len = read_u16(&mut file).ok()?;
            let mut ext = vec![0_u8; usize::from(ext_len)];
            file.read_exact(&mut ext).ok()?;
            report.orig_ext = Some(String::from_utf8_lossy(&ext).into_owned());
            report.payload_size = total_size.saturating_sub(
                report.magic_offset + 11 + u64::from(ext_len) + 16 + HMAC_SIZE as u64,
            );
        }
        VERSION_2 => {
            let mut meta = [0_u8; 10];
            file.read_exact(&mut meta).ok()?;
            report.expire_ts = u64::from_be_bytes(meta[..8].try_into().ok()?);
            let ext_len = u16::from_be_bytes([meta[8], meta[9]]);
            let mut ext = vec![0_u8; usize::from(ext_len)];
            file.read_exact(&mut ext).ok()?;
            report.orig_ext = Some(String::from_utf8_lossy(&ext).into_owned());
            let name_len = read_u16(&mut file).ok()?;
            let mut name = vec![0_u8; usize::from(name_len)];
            file.read_exact(&mut name).ok()?;
            report.orig_name = (name_len > 0).then(|| String::from_utf8_lossy(&name).into_owned());
            report.payload_size = total_size.saturating_sub(
                report.magic_offset
                    + 21
                    + u64::from(ext_len)
                    + u64::from(name_len)
                    + 16
                    + HMAC_SIZE as u64,
            );
        }
        VERSION_3 => {
            let header = read_v3_header(&mut file, report.magic_offset).ok()?;
            report.is_compressed = header.flags & FLAG_COMPRESSED != 0;
            report.is_dual_layer = header.flags & FLAG_DUAL_LAYER != 0;
            report.is_dir_archive = header.flags & FLAG_DIR_ARCHIVE != 0;
            report.expire_ts = header.expire_ts;
            report.orig_ext = Some(header.orig_ext);
            report.orig_name = header.orig_name;
            report.payload_size = if report.is_dual_layer {
                0
            } else {
                total_size.saturating_sub(header.data_start + HMAC_SIZE as u64)
            };
        }
        _ => report.valid = false,
    }
    Some(report)
}
