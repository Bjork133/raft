# RAFT CRYPT — Rust

Кроссплатформенная версия RAFT с общей библиотекой, CLI и настоящим оконным приложением на Tauri 2. Python-реализация сохранена рядом и используется как эталон совместимости.

## Состав

- `crates/raft-core` — контейнеры v1/v2/v3, AES-256-CTR, HMAC-SHA256, PBKDF2, сжатие, ZIP-папки, стего-обложки, части, TTL, двойное дно, шредер и QR.
- `crates/raft-cli` — консольная программа `raft`.
- `crates/raft-gui` — оконная программа `raft-gui` для Linux и Windows.

GUI поддерживает четыре темы, акцентный цвет, радиус элементов, масштаб, компактный режим и произвольный пользовательский CSS. Настройки хранятся в `localStorage` текущего устройства. Ключи приложение не сохраняет.

## Arch Linux

```bash
sudo pacman -S --needed base-devel curl wget file openssl \
  appmenu-gtk-module gtk3 libappindicator-gtk3 librsvg webkit2gtk-4.1
```

Сборка и проверка:

```bash
cd rust
cargo test -p raft-core
cargo build -p raft-cli

cd crates/raft-gui
npm install
npm run tauri dev
```

Консольная программа:

```bash
cargo run -p raft-cli -- genkey
cargo run -p raft-cli -- encrypt ./secret.pdf -p "надёжная фраза" --zip
cargo run -p raft-cli -- decrypt ./secret.enc -p "надёжная фраза"
cargo run -p raft-cli -- inspect ./secret.enc
```

Двойное дно и части:

```bash
cargo run -p raft-cli -- encrypt decoy.txt -p "публичный" \
  --dual-src real.pdf --dual-phrase "секретный" --parts 3
cargo run -p raft-cli -- decrypt bundle_part2of3.enc -p "секретный"
```

Release-версии:

```bash
cargo build --release -p raft-cli
cd crates/raft-gui
npm run tauri build
```

CLI появится в `target/release/raft`. Пакеты приложения Tauri создаёт в `target/release/bundle/`.

## Windows

Требуются:

1. [Rust через rustup](https://rustup.rs/) с toolchain `stable-x86_64-pc-windows-msvc`.
2. [Microsoft C++ Build Tools](https://visualstudio.microsoft.com/visual-cpp-build-tools/) с компонентом «Разработка классических приложений на C++».
3. Node.js LTS.
4. Microsoft Edge WebView2 Runtime (обычно уже установлен в Windows 10/11).

В PowerShell:

```powershell
cd rust
cargo test -p raft-core --lib
cargo build --release -p raft-cli

cd crates/raft-gui
npm install
npm run tauri build
```

Будут созданы `target/release/raft.exe`, `raft-gui.exe` и Windows-инсталляторы в `target/release/bundle/`. Собирать MSVC-версию Windows следует на Windows или в Windows CI; обычный `cargo build` на Arch не создаёт работающий Windows-инсталлятор.

## Совместимость и тесты

Rust читает Python-контейнеры v1, v2 и v3 и записывает актуальный v3 без изменения формата. Это включает domain separation ключей, AES-CTR с big-endian счётчиком, encrypt-then-HMAC, PBKDF2 с 200 000 итераций и ZIP/ZLIB.

```bash
# Только автономные Rust-тесты
cargo test -p raft-core --lib

# Дополнительно двусторонняя проверка с текущей Python-версией
# Требуются python3 и cryptography.
cargo test -p raft-core --test python_compat
```

Интеграционные тесты проверяют Python → Rust и Rust → Python, v1/v2, сжатие, двойное дно, обложку и сборку частей. Можно указать другой интерпретатор через переменную `PYTHON`.

## Безопасность

- Перед записью расшифрованного результата проверяется HMAC.
- ZIP распаковывается только через безопасные относительные пути.
- `--shred` и соответствующая настройка GUI необратимо перезаписывают и удаляют исходники после успешного шифрования.
- TTL может удалить или затереть исходный зашифрованный контейнер при попытке открыть просроченный файл.
- Формат сохранён ради совместимости: это AES-CTR + HMAC, а не AEAD. Двойное дно при расшифровке обрабатывается в памяти; обычные контейнеры — потоково.
