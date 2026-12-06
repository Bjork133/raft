# RAFT Windows build

Скрипт `build-windows.ps1` собирает Windows-артефакты RAFT: CLI `raft.exe` и
GUI-инсталлятор (`.msi`/`.exe`), который создаёт Tauri.

> Эта папка исключена из исходных архивов (см. `export-ignore` в корневом
> `.gitattributes`), поэтому в GitHub-архивах и релизных tarball её нет — она есть
> только при `git clone`.

## Требования (на Windows)

1. [Rust через rustup](https://rustup.rs/) с toolchain `stable-x86_64-pc-windows-msvc`
   и целью `rustup target add x86_64-pc-windows-msvc`.
2. [Microsoft C++ Build Tools](https://visualstudio.microsoft.com/visual-cpp-build-tools/)
   с компонентом «Разработка классических приложений на C++».
3. Node.js LTS (npm идёт в комплекте).
4. Microsoft Edge WebView2 Runtime (в Windows 10/11 обычно уже установлен).

Скрипт проверяет `cargo`, `node`, `npm`, MSVC-цель и Build Tools и предупреждает,
если чего-то не хватает.

## Запуск

Если у тебя уже есть клон репозитория, собирай из него (без повторного клонирования),
указав корень репозитория:

```powershell
cd packaging\windows
.\build-windows.ps1 -SourceDir ..\..
```

Либо дай скрипту склонировать исходники сам (по умолчанию из
`https://github.com/Bjork133/raft.git`, ветка `main`):

```powershell
cd packaging\windows
.\build-windows.ps1
.\build-windows.ps1 -Ref v0.3.0 -SkipTests      # конкретный тег, без тестов ядра
```

Если PowerShell блокирует запуск скрипта:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

## Что делает скрипт

1. Проверяет инструменты и предупреждает о недостающих.
2. Берёт исходники: `-SourceDir` или `git clone` в `.\work\raft`.
3. `cargo test -p raft-core --lib` (можно пропустить через `-SkipTests`).
4. `cargo build --release -p raft-cli` → `raft.exe`.
5. В `crates/raft-gui`: `npm ci` и `npm run tauri build` → инсталляторы в
   `target\release\bundle\`.
6. Складывает `raft.exe` и все инсталляторы в `.\dist`, при необходимости пакует
   их в `raft-windows-<version>.zip`.

## Параметры

| Параметр     | По умолчанию                                | Назначение                              |
|--------------|---------------------------------------------|-----------------------------------------|
| `-RepoUrl`   | `https://github.com/Bjork133/raft.git`      | Репозиторий для клонирования            |
| `-Ref`       | `main`                                      | Ветка или тег                           |
| `-SourceDir` | —                                           | Готовый чекаут вместо клонирования      |
| `-WorkDir`   | `.\work`                                    | Куда клонировать                        |
| `-OutDir`    | `.\dist`                                    | Куда сложить артефакты                  |
| `-SkipTests` | выкл.                                       | Не прогонять тесты ядра                 |
| `-NoZip`     | выкл.                                       | Не создавать zip-архив                  |

## Примечание

Собрать работающий MSVC-инсталлятор надёжно можно только на Windows (или в Windows CI) —
кросс-сборка Tauri GUI с Linux не поддерживается. Поэтому это PowerShell-скрипт.
