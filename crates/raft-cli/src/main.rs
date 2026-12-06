use clap::{Args, Parser, Subcommand};
use raft_core::{
    decrypt_file, derive_folder_key, derive_keyfile_key, encrypt_file, generate_key,
    inspect_container, CryptoError, DualOptions, EncryptOptions, KeyMode,
};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "raft",
    version,
    about = "RAFT CRYPT — шифрование файлов и папок"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Зашифровать файл или папку в контейнер v3
    Encrypt {
        src: PathBuf,
        #[arg(short, long)]
        out: Option<PathBuf>,
        #[command(flatten)]
        key: KeyArgs,
        /// Сжать данные zlib/DEFLATE перед шифрованием
        #[arg(long = "zip")]
        compress: bool,
        #[arg(long)]
        shred: bool,
        #[arg(long)]
        cover: Option<PathBuf>,
        #[arg(long, default_value_t = 1)]
        parts: u16,
        #[arg(long, default_value_t = 0)]
        ttl_hours: u64,
        #[arg(long)]
        dual_src: Option<PathBuf>,
        #[arg(long)]
        dual_phrase: Option<String>,
        #[arg(long)]
        dual_key: Option<String>,
        #[arg(long)]
        dual_keyfile: Option<PathBuf>,
        #[arg(long)]
        dual_folder: bool,
        #[arg(long)]
        save_name: bool,
    },
    /// Расшифровать контейнер v1, v2 или v3
    Decrypt {
        src: PathBuf,
        #[arg(short, long)]
        out: Option<PathBuf>,
        #[command(flatten)]
        key: KeyArgs,
    },
    /// Показать открытые метаданные контейнера
    Inspect { file: PathBuf },
    /// Сгенерировать случайный 256-битный Hex-ключ
    Genkey,
}

#[derive(Args)]
#[group(required = true, multiple = false)]
struct KeyArgs {
    #[arg(short, long)]
    key: Option<String>,
    #[arg(short, long)]
    phrase: Option<String>,
    #[arg(long)]
    keyfile: Option<PathBuf>,
    #[arg(long)]
    folder_key: bool,
}

impl KeyArgs {
    fn resolve(
        &self,
        src: &Path,
        target_stem: Option<&str>,
    ) -> Result<(KeyMode, String), CryptoError> {
        if let Some(key) = &self.key {
            return Ok((KeyMode::Hex, key.clone()));
        }
        if let Some(phrase) = &self.phrase {
            return Ok((KeyMode::Phrase, phrase.clone()));
        }
        if let Some(path) = &self.keyfile {
            return Ok((KeyMode::Keyfile, derive_keyfile_key(path)?));
        }
        Ok((KeyMode::Folder, derive_folder_key(src, target_stem)?))
    }
}

fn progress(done: u64, total: u64) {
    if total == 0 {
        return;
    }
    let percent = (done.saturating_mul(100) / total).min(100);
    let filled = (percent / 4) as usize;
    eprint!(
        "\r[{}{}] {:3}%",
        "█".repeat(filled),
        "░".repeat(25 - filled),
        percent
    );
    let _ = std::io::stderr().flush();
    if done >= total {
        eprintln!();
    }
}

fn run(cli: Cli) -> Result<(), CryptoError> {
    match cli.command {
        Command::Genkey => println!("{}", generate_key()),
        Command::Inspect { file } => {
            let report = inspect_container(&file);
            if !report.valid {
                return Err(CryptoError::Invalid(
                    "Сигнатура RAFTCRPT не найдена или не хватает частей".into(),
                ));
            }
            println!(
                "Файл:         {} ({} Б)",
                file.display(),
                report.total_file_size
            );
            println!("Формат:       RAFTCRPT v{}", report.version);
            println!(
                "Стего-обложка:{}",
                if report.magic_offset > 0 {
                    format!(" {} Б", report.magic_offset)
                } else {
                    " Нет".into()
                }
            );
            println!("Шифртекст:    {} Б", report.payload_size);
            println!(
                "Флаги:        ZIP={}, Dual={}, Dir={}",
                report.is_compressed, report.is_dual_layer, report.is_dir_archive
            );
            println!(
                "Расширение:   {}",
                report.orig_ext.as_deref().unwrap_or("-")
            );
            println!(
                "Срок жизни:   {}",
                if report.expire_ts == 0 {
                    "Вечно".into()
                } else {
                    format!("Unix timestamp {}", report.expire_ts)
                }
            );
        }
        Command::Encrypt {
            src,
            out,
            key,
            compress,
            shred,
            cover,
            parts,
            ttl_hours,
            dual_src,
            dual_phrase,
            dual_key,
            dual_keyfile,
            dual_folder,
            save_name,
        } => {
            let default_name = if src.is_dir() {
                format!(
                    "{}.enc",
                    src.file_name().unwrap_or_default().to_string_lossy()
                )
            } else {
                format!(
                    "{}.enc",
                    src.file_stem().unwrap_or_default().to_string_lossy()
                )
            };
            let dst = out.unwrap_or_else(|| {
                src.parent()
                    .unwrap_or_else(|| Path::new("."))
                    .join(default_name)
            });
            let (key_mode, key_material) =
                key.resolve(&src, dst.file_stem().and_then(|v| v.to_str()))?;
            let dual = match dual_src {
                Some(dual_src) => {
                    let (dual_mode, dual_material) = if let Some(value) = dual_key {
                        (KeyMode::Hex, value)
                    } else if let Some(value) = dual_phrase {
                        (KeyMode::Phrase, value)
                    } else if let Some(path) = dual_keyfile {
                        (KeyMode::Keyfile, derive_keyfile_key(&path)?)
                    } else if dual_folder {
                        (
                            KeyMode::Folder,
                            derive_folder_key(&src, dst.file_stem().and_then(|v| v.to_str()))?,
                        )
                    } else {
                        return Err(CryptoError::Invalid(
                            "Для второго слоя укажите --dual-phrase, --dual-key, --dual-keyfile или --dual-folder"
                                .into(),
                        ));
                    };
                    Some(DualOptions {
                        src: dual_src,
                        key_mode: dual_mode,
                        key_material: dual_material,
                    })
                }
                None => None,
            };
            let options = EncryptOptions {
                save_orig_name: save_name || key_mode == KeyMode::Folder,
                ttl_seconds: (ttl_hours > 0).then(|| ttl_hours.saturating_mul(3600)),
                compress,
                cover_image_path: cover,
                num_parts: parts,
                dual,
                shred_source: shred,
            };
            let result = encrypt_file(
                &src,
                &dst,
                key_mode,
                &key_material,
                &options,
                Some(&mut progress),
            )?;
            if result.parts.len() == 1 {
                println!("[+] Готово -> {}", result.parts[0].display());
            } else {
                println!("[+] Готово -> {} частей", result.parts.len());
                for part in result.parts {
                    println!("    {}", part.display());
                }
            }
        }
        Command::Decrypt { src, out, key } => {
            let report = inspect_container(&src);
            let ext = report.orig_ext.as_deref().unwrap_or(".dec");
            let stem = report
                .orig_name
                .as_deref()
                .or_else(|| src.file_stem().and_then(|value| value.to_str()))
                .unwrap_or("decrypted");
            let dst = out.unwrap_or_else(|| {
                src.parent()
                    .unwrap_or_else(|| Path::new("."))
                    .join(format!("{stem}{ext}"))
            });
            let (key_mode, key_material) =
                key.resolve(&src, src.file_stem().and_then(|v| v.to_str()))?;
            let result = decrypt_file(&src, &dst, key_mode, &key_material, Some(&mut progress))?;
            println!("[+] Расшифровано -> {}", result.final_path.display());
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("[!] Ошибка: {error}");
            ExitCode::FAILURE
        }
    }
}
