# AUR: RAFT CRYPT

Пакеты проекта RAFT CRYPT для [AUR](https://aur.archlinux.org/). Каждая подпапка —
отдельный пакет со своей парой `PKGBUILD` + `.SRCINFO`.

| Папка | pkgname | Что ставит |
|---|---|---|
| `raft-crypt/` | `raft-crypt` | GUI + CLI, сборка из релизного tarball (актуальная версия 0.3.0) |
| `raft-crypt-bin/` | `raft-crypt-bin` | GUI + CLI, готовые Linux-бинарники из GitHub Releases |
| `raft-crypt-git/` | `raft-crypt-git` | GUI + CLI, сборка из ветки `main` (VCS) |

Все три ставят `/usr/bin/raft`, `/usr/bin/raft-gui`, `.desktop` и иконки, взаимно
конфликтуют и предоставляют `raft-crypt`/`raft` — одновременно можно держать только один.

## Общее

Источник: `https://github.com/Bjork133/raft`. При сборке GUI Tauri встраивает фронтенд,
поэтому в `build()` сначала идёт `npm ci && npm run build`, затем `cargo build --release --locked`.

## raft-crypt (релизная сборка)

`source=` привязан к тегу, имя каталога в архиве GitHub — `raft-$pkgver`.
При новой версии:

```bash
git tag vX.Y.Z && git push origin vX.Y.Z
cd raft-crypt
# обнови pkgver в PKGBUILD, затем:
curl -sL -o /tmp/raft.tar.gz \
  "https://github.com/Bjork133/raft/archive/refs/tags/vX.Y.Z.tar.gz"
sha256sum /tmp/raft.tar.gz   # вставь хеш в sha256sums (первый элемент)
makepkg --printsrcinfo > .SRCINFO
```

## raft-crypt-bin (готовые бинарники)

`-bin`-пакет нужен, чтобы ставить RAFT на Arch без компиляции. Он скачивает из релиза
`v$pkgver` поархитектурные архивы:

```
raft-$pkgver-linux-x86_64.tar.gz
raft-$pkgver-linux-aarch64.tar.gz
```

Архив должен **зеркалить дерево `usr/`** (распаковывается прямо в `$pkgdir`):

```
usr/bin/raft
usr/bin/raft-gui
usr/share/applications/raft.desktop
usr/share/icons/hicolor/32x32/apps/raft.png
usr/share/icons/hicolor/64x64/apps/raft.png
usr/share/icons/hicolor/128x128/apps/raft.png
usr/share/icons/hicolor/256x256/apps/raft.png
usr/share/icons/hicolor/512x512/apps/raft.png
```

Собрать такой архив (на Arch, из чекаута `raft-rust-src`, затем приложить к релизу
`v0.3.0`):

```bash
cd crates/raft-gui && npm ci && npm run build && cd ../..
cargo build --release --locked -p raft-cli -p raft-gui

ver=0.3.0
arch=$(uname -m)            # x86_64 или aarch64
root="raft-$ver-linux-$arch"
stage="$(mktemp -d)/$root"
ic="crates/raft-gui/icons"

mkdir -p "$stage"/usr/bin "$stage"/usr/share/applications
for s in 32x32 64x64 128x128 256x256 512x512; do
  mkdir -p "$stage/usr/share/icons/hicolor/$s/apps"
done

install -Dm755 target/release/raft      "$stage/usr/bin/raft"
install -Dm755 target/release/raft-gui  "$stage/usr/bin/raft-gui"
install -Dm644 aur/raft-crypt/raft.desktop "$stage/usr/share/applications/raft.desktop"
install -Dm644 "$ic/32x32.png"      "$stage/usr/share/icons/hicolor/32x32/apps/raft.png"
install -Dm644 "$ic/64x64.png"      "$stage/usr/share/icons/hicolor/64x64/apps/raft.png"
install -Dm644 "$ic/128x128.png"    "$stage/usr/share/icons/hicolor/128x128/apps/raft.png"
install -Dm644 "$ic/128x128@2x.png" "$stage/usr/share/icons/hicolor/256x256/apps/raft.png"
install -Dm644 "$ic/icon.png"       "$stage/usr/share/icons/hicolor/512x512/apps/raft.png"

tar -czf "$root.tar.gz" -C "$stage/.." "$root"
sha256sum "$root.tar.gz"    # вставь хеш в sha256sums_$arch
```

Загрузи `$root.tar.gz` в релиз `v0.3.0` и впиши хеш в
`raft-crypt-bin/PKGBUILD` (`sha256sums_x86_64` / `sha256sums_aarch64`), затем
`makepkg --printsrcinfo > .SRCINFO`.

> Windows-`.exe` в AUR не применим — это пакет для Arch Linux. Нужны Linux-архивы.

## raft-crypt-git (VCS)

Собирается из `main`; `pkgver()` пересчитывается при сборке. Хеши не нужны.

## Публикация в AUR

Для каждого пакета — свой git-репозиторий AUR:

```bash
git clone ssh://aur@aur.archlinux.org/raft-crypt.git aur-raft-crypt
cp raft-crypt/PKGBUILD raft-crypt/.SRCINFO aur-raft-crypt/
cd aur-raft-crypt && git add PKGBUILD .SRCINFO && git commit -m "Initial upload" && git push
# аналогично для raft-crypt-bin и raft-crypt-git
```

## Известное предупреждение

`makepkg` пишет `WARNING: Package contains reference to $srcdir` для `usr/bin/raft-gui`.
Так кодогенерация Tauri вшивает `env!("CARGO_MANIFEST_DIR")` в бинарник; `--remap-path-prefix`
на это не влияет (проверено). Предупреждение безвредно — утечка пути сборщика.
