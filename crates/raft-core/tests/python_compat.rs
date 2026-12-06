use raft_core::{decrypt_file, encrypt_file, DecryptResult, DualOptions, EncryptOptions, KeyMode};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn python_project() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .unwrap()
}

fn python(script: &str, args: &[&Path]) -> Output {
    let mut command = Command::new(std::env::var("PYTHON").unwrap_or_else(|_| "python3".into()));
    command.arg("-c").arg(script);
    for arg in args {
        command.arg(arg);
    }
    command.env("PYTHONPATH", python_project());
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "Python failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

#[test]
fn python_v3_opens_in_rust_and_rust_v3_opens_in_python() {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("исходник.txt");
    let python_encrypted = temp.path().join("python.enc");
    let rust_decrypted = temp.path().join("rust.txt");
    let rust_encrypted = temp.path().join("rust.enc");
    let python_decrypted = temp.path().join("python.txt");
    let data = "RAFT ↔ Python\n".repeat(4096);
    fs::write(&source, &data).unwrap();

    python(
        r#"
import sys
from pathlib import Path
from raft.core_security import encrypt_file_stream
encrypt_file_stream(Path(sys.argv[1]), Path(sys.argv[2]), key_mode="phrase", key_material="общая фраза", compress_zip=True, save_orig_name=True)
"#,
        &[&source, &python_encrypted],
    );
    let result = decrypt_file(
        &python_encrypted,
        &rust_decrypted,
        KeyMode::Phrase,
        "общая фраза",
        None,
    )
    .unwrap();
    assert!(result.was_compressed);
    assert_eq!(fs::read_to_string(&rust_decrypted).unwrap(), data);

    encrypt_file(
        &source,
        &rust_encrypted,
        KeyMode::Phrase,
        "другая фраза",
        &EncryptOptions {
            compress: true,
            save_orig_name: true,
            ..EncryptOptions::default()
        },
        None,
    )
    .unwrap();
    python(
        r#"
import sys
from pathlib import Path
from raft.core_security import decrypt_file_stream
decrypt_file_stream(Path(sys.argv[1]), Path(sys.argv[2]), key_mode="phrase", key_material="другая фраза")
"#,
        &[&rust_encrypted, &python_decrypted],
    );
    assert_eq!(fs::read_to_string(python_decrypted).unwrap(), data);
}

#[test]
fn python_dual_covered_parts_open_secret_layer_in_rust() {
    let temp = tempfile::tempdir().unwrap();
    let decoy = temp.path().join("public.txt");
    let secret = temp.path().join("secret.pdf");
    let cover = temp.path().join("cover.png");
    let encrypted = temp.path().join("bundle.enc");
    let restored = temp.path().join("result.dec");
    fs::write(&decoy, b"public layer").unwrap();
    fs::write(&secret, b"secret from Python").unwrap();
    fs::write(
        &cover,
        b"\x89PNG\r\n\x1a\nnot-a-real-image-but-a-valid-cover",
    )
    .unwrap();
    python(
        r#"
import sys
from pathlib import Path
from raft.core_security import encrypt_file_stream
encrypt_file_stream(Path(sys.argv[1]), Path(sys.argv[4]), key_mode="phrase", key_material="first", compress_zip=True, cover_image_path=Path(sys.argv[3]), num_parts=3, dual_secret_src=Path(sys.argv[2]), dual_secret_mode="phrase", dual_secret_key="second")
"#,
        &[&decoy, &secret, &cover, &encrypted],
    );
    let part = temp.path().join("bundle_part2of3.enc");
    assert!(part.exists());
    let DecryptResult {
        final_path,
        is_secret_layer,
        ..
    } = decrypt_file(&part, &restored, KeyMode::Phrase, "second", None).unwrap();
    assert!(is_secret_layer);
    assert_eq!(fs::read(final_path).unwrap(), b"secret from Python");
}

#[test]
fn legacy_python_v1_and_v2_open_in_rust() {
    let temp = tempfile::tempdir().unwrap();
    let script = r#"
import hashlib, hmac, os, struct, sys
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
key = bytes.fromhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
enc_key = hashlib.sha256(b"raft-crypt/enc/v1:" + key).digest()
mac_key = hashlib.sha256(b"raft-crypt/mac/v1:" + key).digest()
plain = b"legacy RAFT payload"
for version in (1, 2):
    ext = b".txt"
    name = b"legacy.txt" if version == 2 else b""
    header = b"RAFTCRPT" + bytes([version])
    if version == 2:
        header += struct.pack(">Q", 0)
    header += struct.pack(">H", len(ext)) + ext
    if version == 2:
        header += struct.pack(">H", len(name)) + name
    iv = os.urandom(16)
    encryptor = Cipher(algorithms.AES(enc_key), modes.CTR(iv)).encryptor()
    ciphertext = encryptor.update(plain) + encryptor.finalize()
    tag = hmac.new(mac_key, header + iv + ciphertext, hashlib.sha256).digest()
    with open(sys.argv[version], "wb") as output:
        output.write(header + iv + ciphertext + tag)
"#;
    let v1 = temp.path().join("v1.enc");
    let v2 = temp.path().join("v2.enc");
    python(script, &[&v1, &v2]);
    let key = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    for container in [v1, v2] {
        let output = temp.path().join(format!(
            "{}.txt",
            container.file_stem().unwrap().to_string_lossy()
        ));
        decrypt_file(&container, &output, KeyMode::Hex, key, None).unwrap();
        assert_eq!(fs::read(output).unwrap(), b"legacy RAFT payload");
    }
}

#[test]
fn rust_dual_opens_both_layers_in_python() {
    let temp = tempfile::tempdir().unwrap();
    let decoy = temp.path().join("decoy.txt");
    let secret = temp.path().join("secret.txt");
    let encrypted = temp.path().join("dual.enc");
    let public_out = temp.path().join("public.txt");
    let secret_out = temp.path().join("opened").join("result.bin");
    fs::write(&decoy, b"rust public").unwrap();
    fs::write(&secret, b"rust secret").unwrap();
    encrypt_file(
        &decoy,
        &encrypted,
        KeyMode::Phrase,
        "one",
        &EncryptOptions {
            dual: Some(DualOptions {
                src: secret,
                key_mode: KeyMode::Phrase,
                key_material: "two".into(),
            }),
            ..EncryptOptions::default()
        },
        None,
    )
    .unwrap();
    let script = r#"
import sys
from pathlib import Path
from raft.core_security import decrypt_file_stream
decrypt_file_stream(Path(sys.argv[1]), Path(sys.argv[2]), key_mode="phrase", key_material=sys.argv[3])
"#;
    python(script, &[&encrypted, &public_out, Path::new("one")]);
    python(script, &[&encrypted, &secret_out, Path::new("two")]);
    assert_eq!(fs::read(public_out).unwrap(), b"rust public");
    assert_eq!(
        fs::read(secret_out.with_extension("txt")).unwrap(),
        b"rust secret"
    );
}
