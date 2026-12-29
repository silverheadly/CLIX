<div align="center">

<img src="assets/banner.svg?v=2" alt="CLIX — VPN / WARP Client" width="540">

<br>

**Минималистичный кроссплатформенный VPN / WARP-клиент с терминальным ASCII-интерфейсом**

Построен на **Rust**, **eframe/egui** и **sing-box 1.14.x** · Лёгкий виджет `328×452` · Системный трей · 0% CPU в фоне

[![Release](https://img.shields.io/github/v/release/silverheadly/CLIX?style=flat-square&color=50FF30&labelColor=0D0D0D)](https://github.com/silverheadly/CLIX/releases)
[![Platform](https://img.shields.io/badge/platform-Windows%20x64%20%7C%20Linux-0D0D0D?style=flat-square&labelColor=0D0D0D&color=cccccc)](#архитектура)
[![Core](https://img.shields.io/badge/core-sing--box%201.14.x-0D0D0D?style=flat-square&labelColor=0D0D0D&color=50FF30)](#архитектура)

<br>

**Русский** · [English](README.en.md)

</div>

---

## Скриншоты

<div align="center">

| Главный экран (`OFF`) | Подключено (`ON`) | VPN и подписки |
| :---: | :---: | :---: |
| <img src="assets/screenshots/main-idle.png" width="250" alt="Главный экран CLIX — отключено"> | <img src="assets/screenshots/main-connected.png" width="250" alt="Главный экран CLIX — подключено"> | <img src="assets/screenshots/vpn.png" width="250" alt="Вкладка VPN — список серверов"> |
| Терминальный промпт `>` на фоне | Отзеркаленный ASCII-сигнал Wi-Fi | ASCII-замок · `VLESS` · честный RTT |

| Настройки (`OPT`) | Раздельное туннелирование (`APPS`) |
| :---: | :---: |
| <img src="assets/screenshots/opt.png" width="250" alt="Вкладка OPT — настройки интерфейса, сервиса и диагностики"> | <img src="assets/screenshots/apps.png" width="250" alt="Вкладка APPS — выбор приложений"> |
| ASCII-шестерёнка · пресеты тем · диагностика | Два перекрывающихся ASCII-окна · `EXCLUDE` / `ONLY` |

</div>

<sub>На всех скриншотах используются тестовые данные (IP `198.51.100.42`, домены `example.com`).</sub>

---

## Скачать и запустить (Windows)

1. Перейдите в раздел **[Releases](https://github.com/silverheadly/CLIX/releases/latest)** и скачайте архив `CLIX-v0.1.0-win64-portable.zip`.
2. Распакуйте архив в удобную папку (например, `C:\Apps\CLIX`).
3. Запустите `clix.exe` **от имени администратора** (необходимо для создания TUN-интерфейса и управления маршрутами).

> Portable-режим включён из коробки (файл `portable.txt` рядом с `clix.exe`): настройки, подписки и логи хранятся локально в папке приложения.

---

## Возможности

- **VPN-подписки и парсинг** — поддержка `VLESS` (вкл. `Reality`), `VMess`, `Trojan`, `Shadowsocks`, `Hysteria`/`Hysteria2`, `WireGuard`, `Clash YAML` и `sing-box JSON`; фоновое автообновление и сохранение метаданных провайдера.
- **Cloudflare WARP (`usque/tunnel`)** — встроенная работа через `tunnel.exe` с настройкой `ENDPOINT`, `SNI`, `HTTP/2` и автоматической перерегистрацией во вкладке `WARP`.
- **Честный замер пинга** — проверка через `SOCKS5 CONNECT` (RFC 1928/1929) в управляющем inbound `control-in`, а при остановленном ядре — прямой Windows-коннект через физический интерфейс (`IP_UNICAST_IF`), исключающий ложные `1 ms` от сторонних TUN.
- **Раздельное туннелирование (`APPS`)** — режимы `EXCLUDE` (пускать напрямую) и `ONLY` (белый список `WLIST`: через туннель только выбранные приложения), быстрый поиск по процессам и иконки.
- **Исключение РФ-трафика (`direct`, по умолчанию включено)** — переключатель `ИСКЛЮЧАТЬ РФ-ТРАФИК (DIRECT)` первым пунктом в `# СЕРВИС` (`< OPT`) пускает `.ru`, `.рф`, `.su`, `.xn--p1ai` (и при наличии локального кеша `ruleset/*.srs` — `geoip-ru` / `geosite-category-ru`) напрямую мимо VPN и WARP с резолвом через `local-dns`.
- **Темы и анимации** — динамическая палитра из одного HEX-акцента (`PHOSPHOR`, `AMBER`, `CYAN`, `CRIMSON`, `MONO` или свой цвет), фирменные процедурные 3D SDF ASCII-иллюстрации на каждом экране, переключатель плавных анимаций.
- **Контроль ресурсов** — при сворачивании в системный трей процесс сбрасывает рабочий набор памяти и останавливает перерисовку (`0% CPU` в фоне).
- **Приватность по умолчанию** — в заголовках подписки передаётся нейтральный `X-Device-Model: CLIX Desktop` (без модели материнской платы/DMI).

---

## Архитектура

```text
┌─────────────────────────────────────────────────────────────┐
│  CLIX (Rust + eframe / egui, 328×452, Win32 / Wayland+X11)  │
│  • общий UI: src/ui.rs, src/buttons.rs, src/bg3d.rs, blur   │
│  • подписки и конфиги: src/vpn.rs, src/subscription.rs      │
└──────────────┬──────────────────────────┬───────────────────┘
               │                          │
      ┌────────▼────────┐        ┌────────▼────────┐
      │   sing-box      │        │  usque / tunnel │
      │   (1.14.x TUN)  │        │  (WARP client)  │
      │  172.30.0.1/30  │        │   tunnel.exe    │
      └────────┬────────┘        └────────┬────────┘
               │                          │
      ┌────────▼──────────────────────────▼────────┐
      │  control-in (127.0.0.1:<port>, SOCKS5)     │
      │  → control-direct (DoH https://1.1.1.1)    │
      │  → Win32 Job Objects / планировщик Clix*   │
      └────────────────────────────────────────────┘
```

| Компонент | Роль |
| :--- | :--- |
| **`src/main.rs`** | Точка входа, UAC-подъём, `SingleInstanceGuard` (`Local\ClixApp` / `Local\ClixShow`), выбор бэкенда по `cfg(target_os)`. |
| **`src/backend.rs`** | Windows-бэкенд: задачи `Clix*`, WinHTTP с RAII, `GetAdaptersAddresses`, `IP_UNICAST_IF`, буфер обмена, трей. |
| **`src/backend_linux.rs`** | Linux-бэкенд: Wayland/Hyprland/X11, `ksni` SNI-трей, `curl`, `xdg-open`, `.desktop` автозапуск. |
| **`src/vpn.rs`** | Парсер подписок и генератор строгих конфигов `sing-box 1.14.x` (порядок `control-in → sniff → hijack-dns`, `route_exclude_address`, `WLIST`). |
| **`src/bg3d.rs` / `src/blur.rs`** | Процедурный 3D SDF ASCII-рендер (шеврон `>`, Wi-Fi, замок, облако, шестерёнка, окна `APPS`), «песочный» морфинг фигур по дугам Безье (`BgAnimator`) и OpenGL-размытие фона. |
| **`src/buttons.rs` / `src/ui.rs`** | Общие TUI-примитивы (`term_item`, `terminal_input`, `term_scroll_area`, `marquee`), экраны и диагностика. |
| **`src/device.rs`** | Встроенный SHA-256 для `X-HWID` и нейтральные заголовки подписки (`X-Device-Model: CLIX Desktop`). |

### Ключевые инварианты безопасности и сети
- **Строгая валидация конфигов:** каждый генерируемый JSON проверяется через `sing-box.exe check -c`.
- **Прямой DoH `https://1.1.1.1`:** `local-dns` / `control-dns` не зависят от мёртвого прокси, правило `www.cloudflare.com → control-dns` не даёт проверке туннеля зависнуть.
- **Защита от петель:** `INFRA_NAMES` (`sing-box.exe`, `tunnel.exe`, `usque.exe`, `happ.exe`, `xray.exe`) всегда идут напрямую (`direct`); подсеть `tun-in` — `172.30.0.1/30`.
- **Изоляция процессов:** дочерние процессы привязываются и завершаются штатно, без «осиротевших» экземпляров `sing-box.exe` и `tunnel.exe`.

---

## Сборка из исходников

Требуется установленный **Rust** (toolchain `x86_64-pc-windows-gnu` или `x86_64-pc-windows-msvc`):

```powershell
# Проверка и юнит-тесты (95 passed)
cargo check --all-targets
cargo test --no-fail-fast

# Релизная сборка (встроенная иконка и VERSIONINFO через build.rs)
cargo build --release

# Сборка чистого portable-артефакта в dist\CLIX-portable\
powershell -ExecutionPolicy Bypass -File scripts\pack_release.ps1
```

### Последняя сборка (29.12.2026)
- В раздел `< OPT` (первым пунктом в секции `# СЕРВИС`) добавлен переключатель `ИСКЛЮЧАТЬ РФ-ТРАФИК (DIRECT)` (`bypass_ru`, включён по умолчанию `true` с нуля): домены `.ru`, `.рф`, `.su`, `.xn--p1ai` и (при наличии локального кеша `ruleset/*.srs`, подгружаемого напрямую в фоне) `geoip-ru` / `geosite-category-ru` идут в `direct` и резолвятся через `local-dns`, с сохранением строгого порядка правил `control-in → sniff → hijack-dns → INFRA_NAMES → bypass_ru`.
- Настройки WARP перенесены из `< OPT` и переупорядочены во вкладке `< WARP` (`src/ui.rs`): убраны лишние заголовок `# WARP` и подписи `ENDPOINT`/`SNI`, сверху под кнопкой питания расположены поля `> 162.159.198.2` (`endpoint`), `> cloudflare.com` (`sni`), переключатель `HTTP/2 (TCP ВМЕСТО QUIC)` и кнопка `ПЕРЕРЕГИСТРИРОВАТЬ WARP`, а `# СТАТУС` перенесён ниже настроек.
- WARP: автоматическая первичная регистрация при запуске на чистом профиле (`config.json` отсутствует, пуст или без `private_key`/`access_token`/`id`) — одна попытка на запуск подключения, с текущими endpoint/SNI/HTTP2; при ошибке в статус возвращается понятное сообщение. Работает одинаково из вкладки `< WARP` и с главной кнопки.
- Во вкладке `< WARP` убран заголовок `# СТАТУС` (оставлены только строки состояния `LINK:`, `TUN:`, `ENDPOINT:`).
- Тесты: `95 passed; 0 failed; 3 ignored` · `portable\clix.exe`: `4 033 024` байт · MD5 `C92450AAD3EA8B39119048908FD5ADBB`.

---

<div align="center">
<sub>Шрифты: IBM Plex Mono (OFL) и Braille (OFL) — см. <code>assets/</code>.</sub>
</div>
