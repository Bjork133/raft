use crate::{CryptoError, Result, CHUNK_SIZE};
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use flate2::Compression;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use zip::write::SimpleFileOptions;
use zip::{ZipArchive, ZipWriter};

pub(crate) fn compress_file(src: &Path, dst: &Path) -> Result<(u64, u64)> {
    let mut input = File::open(src)?;
    let raw_size = input.metadata()?.len();
    let mut encoder = ZlibEncoder::new(File::create(dst)?, Compression::new(6));
    let mut buffer = vec![0_u8; CHUNK_SIZE];
    loop {
        let count = input.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        encoder.write_all(&buffer[..count])?;
    }
    let output = encoder.finish()?;
    Ok((raw_size, output.metadata()?.len()))
}

pub(crate) fn decompress_file(src: &Path, dst: &Path) -> Result<u64> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    let input = File::open(src)?;
    let mut decoder = ZlibDecoder::new(input);
    let mut output = File::create(dst)?;
    let mut buffer = vec![0_u8; CHUNK_SIZE];
    let mut written = 0_u64;
    loop {
        let count = decoder.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        output.write_all(&buffer[..count])?;
        written += count as u64;
    }
    Ok(written)
}

pub(crate) fn pack_directory(src: &Path, dst: &Path) -> Result<PathBuf> {
    let mut archive = ZipWriter::new(File::create(dst)?);
    let options = SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated)
        .compression_level(Some(6));
    let mut entries = fs::read_dir(src)?
        .map(|entry| entry.map(|value| value.path()))
        .collect::<std::io::Result<Vec<_>>>()?;
    let mut index = 0;
    while index < entries.len() {
        let path = entries[index].clone();
        if path.is_dir() {
            for entry in fs::read_dir(&path)? {
                entries.push(entry?.path());
            }
        }
        index += 1;
    }
    entries.sort();

    for path in entries {
        let relative = path.strip_prefix(src).map_err(|_| {
            CryptoError::Invalid(format!("Не удалось упаковать путь: {}", path.display()))
        })?;
        let name = relative.to_string_lossy().replace('\\', "/");
        if path.is_dir() {
            archive.add_directory(format!("{name}/"), options)?;
        } else if path.is_file() {
            archive.start_file(name, options)?;
            let mut input = File::open(&path)?;
            let mut buffer = vec![0_u8; CHUNK_SIZE];
            loop {
                let count = input.read(&mut buffer)?;
                if count == 0 {
                    break;
                }
                archive.write_all(&buffer[..count])?;
            }
        }
    }
    archive.finish()?;
    Ok(dst.to_owned())
}

pub(crate) fn unpack_directory(archive_path: &Path, out_dir: &Path) -> Result<usize> {
    fs::create_dir_all(out_dir)?;
    let mut archive = ZipArchive::new(File::open(archive_path)?)?;
    let mut extracted = 0;
    for index in 0..archive.len() {
        let mut member = archive.by_index(index)?;
        let relative = member.enclosed_name().ok_or_else(|| {
            CryptoError::Invalid(format!(
                "Обнаружен небезопасный путь внутри архива: {}",
                member.name()
            ))
        })?;
        let target = out_dir.join(relative);
        if member.is_dir() {
            fs::create_dir_all(&target)?;
            continue;
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut output = File::create(target)?;
        let mut buffer = vec![0_u8; CHUNK_SIZE];
        loop {
            let count = member.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            output.write_all(&buffer[..count])?;
        }
        extracted += 1;
    }
    Ok(extracted)
}
