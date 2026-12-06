# AUR: raft-crypt

Файлы для выкладки проекта в [AUR](https://aur.archlinux.org/). Пакет `raft-crypt`
собирается из исходников и ставит GUI (`raft-gui`) и CLI (`raft`).

## Состав

- `PKGBUILD` — сборочный рецепт.
- `.SRCINFO` — метаданные для AUR (регенерируется через `makepkg --printsrcinfo`).
- `raft.desktop` — ярлык меню приложений (устанавливается в `/usr/share/applications`).

## Перед публикацией

1. Опубликуй исходники в `https://github.com/Bjork133/raft`.
2. Поставь тег, совпадающий с `pkgver`: `git tag v0.3.0 && git push origin v0.3.0`.
   Имя каталога в архиве GitHub будет `raft-0.3.0` — именно его ждёт `build()`.
3. Подставь реальную сумму (сейчас `SKIP`), запустив в этой папке:

   ```bash
   updpkgsums
   makepkg --printsrcinfo > .SRCINFO
   ```

4. Собери пакет локально:

   ```bash
   makepkg -si
   ```

## Публикация в AUR

```bash
git clone ssh://aur@aur.archlinux.org/raft-crypt.git aurdest
cp PKGBUILD .SRCINFO aurdest/
cd aurdest
git add PKGBUILD .SRCINFO
git commit -m "Initial upload: raft-crypt 0.3.0"
git push
```

## Обновление версии

1. Подними `pkgver` и сбрось `pkgrel` в `1`.
2. `updpkgsums` (если менялся tarball) и `makepkg --printsrcinfo > .SRCINFO`.
3. Отправь обновлённые `PKGBUILD` и `.SRCINFO` в AUR-git.

## Замечания

- `-git`-вариант не делаем: пакет собран из релизного тега с фиксированной версией.
- `cargo` тянет крейты, а `npm ci` — фронтенд во время сборки; это ожидаемо для
  Tauri-пакетов и требует сети в `build()`.
