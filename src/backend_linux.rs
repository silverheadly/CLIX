//! Техническая часть для Linux: файлы в каталоге приложения, флаги режимов,
//! запуск/остановка `usque` и `sing-box`, логи, буфер обмена, HTTP (curl),
//! диагностика, значки приложений.
//!
//! Каталог данных: `$CLIX_ROOT`, иначе `$XDG_DATA_HOME/clix`, иначе
//! `~/.local/share/clix`. Бинарники — в `<root>/bin/` (usque — с поддержкой
//! UDP ASSOCIATE, sing-box — с capabilities cap_net_admin+cap_net_raw).

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::net::{TcpStream, ToSocketAddrs};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::subscription::{self, SubscriptionError, SubscriptionErrorKind};
use crate::vpn::{
    build_vpn_config_with_mode, build_vpn_config_with_outbound_mode,
    build_warp_config_with_excludes_mode, normalize_app_name, SubscriptionFetch, SubscriptionMeta,
    SubscriptionUserinfo, VpnServer, CONTROL_INBOUND_TAG, INFRA_NAMES, SELF_NAMES,
};

pub const SOCKS_TASK: &str = "ClixWarpSocks";
pub const TUN_TASK: &str = "ClixSplitTunnel";
pub const TRAY_TASK: &str = "ClixTray";
pub const VPN_TASK: &str = "ClixVpnTunnel";

static STARTUP_COMPLETE: AtomicBool = AtomicBool::new(false);
static SHUTTING_DOWN: AtomicBool = AtomicBool::new(false);
static CORE_LOCK: Mutex<()> = Mutex::new(());
static SETTINGS_LOCK: RwLock<()> = RwLock::new(());
static DIRECT_APPS_LOCK: RwLock<()> = RwLock::new(());
static VPN_SERVERS_LOCK: RwLock<()> = RwLock::new(());
static SUB_META_LOCK: RwLock<()> = RwLock::new(());
static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Завершено ли стартовое восстановление VPN-ядра (`ensure_started`).
pub fn startup_complete() -> bool {
    STARTUP_COMPLETE.load(Ordering::SeqCst)
}

/// Приложение начинает завершаться: запрещаем запуск/перезапуск VPN-ядра
/// (фоновый воркер подписки, незавершённые действия UI, `ensure_started`).
pub fn begin_shutdown() {
    SHUTTING_DOWN.store(true, Ordering::SeqCst);
}

fn shutting_down() -> bool {
    SHUTTING_DOWN.load(Ordering::SeqCst)
}

fn abort_if_shutting_down() -> Result<(), String> {
    if shutting_down() {
        Err("приложение завершается".to_string())
    } else {
        Ok(())
    }
}

/// Аварийное добивание VPN-ядра при выходе по таймауту: SIGKILL нашим
/// `usque`/`sing-box`, чтобы TUN-интерфейс и маршруты точно освободились.
pub fn force_kill_core() {
    for bin in ["usque", "sing-box"] {
        for pid in our_bin_pids(bin) {
            kill_pid(pid, libc::SIGKILL);
        }
        let _ = fs::remove_file(pid_file_for(bin));
    }
}

// ---------------- каталог данных и пути ----------------

/// Файл-маркер рядом с бинарником, включающий portable-режим: данные
/// (настройки, подписка, конфиги, логи) хранятся рядом с exe.
pub const PORTABLE_MARKER: &str = "portable.txt";

/// Каталог exe, если рядом лежит маркер `portable.txt`.
fn portable_dir() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    if dir.join(PORTABLE_MARKER).is_file() {
        Some(dir.to_path_buf())
    } else {
        None
    }
}

/// `$CLIX_ROOT` → portable-маркер рядом с exe → `$XDG_DATA_HOME/clix` →
/// `~/.local/share/clix`.
pub fn root_dir() -> PathBuf {
    if let Ok(p) = std::env::var("CLIX_ROOT") {
        if !p.trim().is_empty() {
            return PathBuf::from(p);
        }
    }
    if let Some(dir) = portable_dir() {
        return dir;
    }
    if let Ok(x) = std::env::var("XDG_DATA_HOME") {
        if !x.trim().is_empty() {
            return PathBuf::from(x).join("clix");
        }
    }
    if let Ok(h) = std::env::var("HOME") {
        if !h.trim().is_empty() {
            return PathBuf::from(h).join(".local").join("share").join("clix");
        }
    }
    PathBuf::from("/tmp/clix")
}

pub fn root_path(name: &str) -> PathBuf {
    root_dir().join(name)
}

fn our_bin(name: &str) -> PathBuf {
    root_dir().join("bin").join(name)
}

pub fn warp_config_path() -> PathBuf {
    root_path("sing-box/config.json")
}
pub fn vpn_config_path() -> PathBuf {
    root_path("vpn-config.json")
}
pub fn vpn_servers_path() -> PathBuf {
    root_path("vpn-servers.json")
}
pub fn vpn_source_path() -> PathBuf {
    root_path("vpn-source.txt")
}
pub fn vpn_provider_path() -> PathBuf {
    root_path("vpn-provider.txt")
}
pub fn vpn_active_path() -> PathBuf {
    root_path("vpn-active-server.txt")
}
pub fn vpn_selected_path() -> PathBuf {
    root_path("vpn-selected.txt")
}
pub fn vpn_userinfo_path() -> PathBuf {
    root_path("vpn-userinfo.json")
}
pub fn direct_apps_path() -> PathBuf {
    root_path("direct-apps.txt")
}
pub fn tray_ini_path() -> PathBuf {
    root_path("tray.ini")
}
pub fn settings_path() -> PathBuf {
    root_path("settings.json")
}
fn state_path() -> PathBuf {
    root_path("state.json")
}

fn ensure_root_dirs() {
    let r = root_dir();
    let sb = r.join("sing-box");
    let _ = fs::create_dir_all(&r);
    let _ = fs::create_dir_all(&sb);
    let _ = fs::set_permissions(&r, fs::Permissions::from_mode(0o700));
    let _ = fs::set_permissions(&sb, fs::Permissions::from_mode(0o700));
}

fn try_write_utf8(path: &Path, s: &str) -> Result<(), String> {
    if let Some(p) = path.parent() {
        fs::create_dir_all(p).map_err(|e| e.to_string())?;
        let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o700));
    }
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_extension(format!("tmp.{}.{}", std::process::id(), seq));
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| e.to_string())?;
    if let Err(e) = f.write_all(s.as_bytes()).and_then(|_| f.flush()) {
        drop(f);
        let _ = fs::remove_file(&tmp);
        return Err(e.to_string());
    }
    drop(f);
    let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e.to_string());
    }
    Ok(())
}

fn write_utf8(path: &Path, s: &str) {
    let _ = try_write_utf8(path, s);
}

pub fn open_path_in_shell(path: &Path, _is_dir: bool) -> std::io::Result<()> {
    Command::new("xdg-open")
        .arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(|_| ())
}

// ---------------- настройки ----------------

fn default_true() -> bool {
    true
}

/// Исключение РФ-трафика включено в настройках; заодно регистрирует каталог баз
/// `ruleset/` и запускает их фоновую загрузку.
fn ru_bypass() -> bool {
    let on = load_settings().bypass_ru;
    crate::vpn::set_ru_ruleset_dir(root_path("ruleset"));
    if on {
        crate::vpn::prefetch_ru_rulesets();
    }
    on
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct AppSettings {
    pub warp_endpoint: String,
    pub warp_sni: String,
    pub warp_http2: bool,
    pub watchdog_enabled: bool,
    pub log_rotation_enabled: bool,
    pub auto_update_subscription: bool,
    /// Акцентный цвет интерфейса в HEX (`#RRGGBB`); из него строится палитра.
    pub accent_color: String,
    /// Опциональный токен для заголовка `Authorization` при запросе подписки.
    pub subscription_token: String,
    /// Режим белого списка (`WLIST`): через VPN/WARP идут только выбранные
    /// приложения из списка, а весь остальной трафик идёт напрямую (`direct`).
    pub whitelist_mode: bool,
    /// Исключать РФ-трафик (домены `.ru`/`.рф`/`.su` и IP России) из VPN/WARP: `direct`.
    #[serde(default = "default_true")]
    pub bypass_ru: bool,
    /// Плавные анимации (бегущая строка и прокрутка списков); по умолчанию `false`
    /// — дискретный терминальный режим (по буквам / по строкам).
    pub smooth_animations: bool,
    /// Скрытие окна в трей по клику в невидимую зону правого верхнего угла.
    pub corner_hide: bool,
    /// Последний выбранный пользователем режим туннеля для главной кнопки (`"vpn"` или `"warp"`).
    pub last_tunnel_mode: String,
}

fn normalize_accent_hex(s: &str) -> Option<String> {
    let h = s.trim().strip_prefix('#').unwrap_or(s.trim());
    if h.len() == 6 && h.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(format!("#{}", h.to_ascii_uppercase()))
    } else {
        None
    }
}

fn normalize_tunnel_mode(s: &str) -> String {
    if s.trim().eq_ignore_ascii_case("warp") {
        "warp".to_string()
    } else {
        "vpn".to_string()
    }
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            warp_endpoint: "162.159.198.2".into(),
            warp_sni: "cloudflare.com".into(),
            warp_http2: false,
            watchdog_enabled: true,
            log_rotation_enabled: true,
            auto_update_subscription: true,
            accent_color: "#39FF14".into(),
            subscription_token: String::new(),
            whitelist_mode: false,
            bypass_ru: true,
            smooth_animations: false,
            corner_hide: true,
            last_tunnel_mode: "vpn".into(),
        }
    }
}

/// Атомарно записать `settings.json` (создав корневой каталог, права `0o600`).
fn write_settings_file(s: &AppSettings) -> Result<(), String> {
    ensure_root_dirs();
    let text = serde_json::to_string_pretty(s).map_err(|e| e.to_string())?;
    try_write_utf8(&settings_path(), &text).map_err(|e| format!("settings.json: {}", e))
}

fn load_settings_unlocked() -> AppSettings {
    let raw = match fs::read_to_string(settings_path()) {
        Ok(s) => Some(s),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // Чистый запуск: значения по умолчанию + создание файла.
            let d = AppSettings::default();
            let _ = write_settings_file(&d);
            return d;
        }
        Err(_) => None,
    };
    raw.and_then(|s| serde_json::from_str::<AppSettings>(&s).ok())
        .map(|mut s| {
            let ep = s.warp_endpoint.trim();
            if ep.parse::<std::net::Ipv4Addr>().is_err() {
                s.warp_endpoint = AppSettings::default().warp_endpoint;
            } else {
                s.warp_endpoint = ep.to_string();
            }
            let sni = s.warp_sni.trim();
            if !valid_host_like(sni) {
                s.warp_sni = AppSettings::default().warp_sni;
            } else {
                s.warp_sni = sni.to_string();
            }
            s.accent_color = normalize_accent_hex(&s.accent_color)
                .unwrap_or_else(|| AppSettings::default().accent_color);
            s.last_tunnel_mode = normalize_tunnel_mode(&s.last_tunnel_mode);
            s
        })
        .unwrap_or_default()
}

pub fn load_settings() -> AppSettings {
    let _guard = SETTINGS_LOCK.read().unwrap_or_else(|e| e.into_inner());
    load_settings_unlocked()
}

pub fn save_settings(s: &AppSettings) -> Result<(), String> {
    let _guard = SETTINGS_LOCK.write().unwrap_or_else(|e| e.into_inner());
    write_settings_file(s)
}

fn valid_host_like(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && !s.starts_with('.')
        && !s.ends_with('.')
        && !s.starts_with('-')
        && !s.ends_with('-')
        && !s.contains("..")
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
}

/// Применяет WARP-параметры: endpoint → config.json (endpoint_v4/endpoint_h2_v4),
/// SNI/HTTP2 сохраняются в settings.json (используются при запуске usque).
pub fn apply_warp_settings(s: &AppSettings) -> Result<(), String> {
    let endpoint = s.warp_endpoint.trim().to_string();
    if endpoint.parse::<std::net::Ipv4Addr>().is_err() {
        return Err("Endpoint: нужен корректный IPv4-адрес, например 162.159.198.2".into());
    }
    let sni = s.warp_sni.trim().to_string();
    if !valid_host_like(&sni) {
        return Err("SNI: допустимы латинские буквы, цифры, точка и дефис".into());
    }
    let cfg_path = root_path("config.json");
    let cfg_text = fs::read_to_string(&cfg_path).map_err(|e| format!("config.json: {}", e))?;
    let mut v: serde_json::Value =
        serde_json::from_str(&cfg_text).map_err(|e| format!("config.json: {}", e))?;
    let obj = v
        .as_object_mut()
        .ok_or_else(|| "config.json: неожиданный формат".to_string())?;
    obj.insert(
        "endpoint_v4".into(),
        serde_json::Value::String(endpoint.clone()),
    );
    obj.insert(
        "endpoint_h2_v4".into(),
        serde_json::Value::String(endpoint.clone()),
    );
    let cfg_new = serde_json::to_string(&v).map_err(|e| e.to_string())?;
    try_write_utf8(&cfg_path, &cfg_new).map_err(|e| format!("config.json: {}", e))?;

    // Обновляем в settings.json только WARP-поля, чтобы не затереть
    // параллельно изменённые в UI цвет акцента, переключатели или токен.
    let _guard = SETTINGS_LOCK.write().unwrap_or_else(|e| e.into_inner());
    let mut merged = load_settings_unlocked();
    merged.warp_endpoint = endpoint;
    merged.warp_sni = sni;
    merged.warp_http2 = s.warp_http2;
    write_settings_file(&merged)
}

/// Перерегистрирует WARP (`usque register -a`), затем заново применяет
/// сохранённые endpoint/SNI/HTTP2 к новому config.json.
pub fn warp_reregister(s: &AppSettings) -> Result<(), String> {
    if s.warp_endpoint.trim().parse::<std::net::Ipv4Addr>().is_err() {
        return Err("Endpoint: нужен корректный IPv4-адрес, например 162.159.198.2".into());
    }
    if !valid_host_like(s.warp_sni.trim()) {
        return Err("SNI: допустимы латинские буквы, цифры, точка и дефис".into());
    }
    let bin = our_bin("usque");
    if !bin.exists() {
        return Err(format!(
            "не найден {}: запустите scripts/install-linux.sh",
            bin.display()
        ));
    }
    ensure_root_dirs();
    let cfg = root_path("config.json");
    let bak = root_path("config.json.bak");
    let had_cfg = cfg.exists();
    if had_cfg {
        let _ = fs::remove_file(&bak);
        fs::rename(&cfg, &bak).map_err(|e| format!("config.json: {}", e))?;
    }
    let mut cmd = Command::new(&bin);
    cmd.current_dir(root_dir())
        .args(["-c", "config.json", "register", "-a"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if port_open(1080) {
        cmd.env("HTTPS_PROXY", "socks5://127.0.0.1:1080")
            .env("HTTP_PROXY", "socks5://127.0.0.1:1080");
    }
    let out = cmd.output();
    let ok = matches!(&out, Ok(o) if o.status.success());
    if !ok {
        let _ = fs::remove_file(&cfg);
        if had_cfg {
            let _ = fs::rename(&bak, &cfg);
        }
        let text = match &out {
            Ok(o) => {
                let err = String::from_utf8_lossy(&o.stderr).trim().to_string();
                if err.is_empty() {
                    String::from_utf8_lossy(&o.stdout).trim().to_string()
                } else {
                    err
                }
            }
            Err(e) => format!("usque: {}", e),
        };
        let line = text
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("не удалось")
            .trim()
            .to_string();
        return Err(format!("Перерегистрация WARP: {}", line));
    }
    let _ = fs::set_permissions(&cfg, fs::Permissions::from_mode(0o600));
    let _ = fs::remove_file(&bak);
    apply_warp_settings(s)
}

/// `true`, если `config.json` WARP существует и содержит все обязательные учётные данные.
fn warp_config_ready() -> bool {
    fs::read_to_string(root_path("config.json"))
        .map(|t| crate::vpn::warp_config_text_valid(&t))
        .unwrap_or(false)
}

/// Автоматическая первичная регистрация WARP: если `config.json` отсутствует или неполон,
/// выполняется ровно одна попытка регистрации (с текущими endpoint/SNI/HTTP2 из settings.json).
fn ensure_warp_config() -> Result<(), String> {
    if warp_config_ready() {
        return Ok(());
    }
    warp_reregister(&load_settings())
        .map_err(|e| format!("WARP: автоматическая регистрация не удалась ({})", e))?;
    if warp_config_ready() {
        Ok(())
    } else {
        Err("WARP: регистрация не создала валидный config.json".to_string())
    }
}

/// Перезапускает WARP, если его режимы включены (после смены параметров).
pub fn restart_warp_if_enabled() -> Result<(), String> {
    let _core = CORE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let warp_on = task_enabled(SOCKS_TASK) || task_enabled(TUN_TASK);
    if !warp_on {
        return Ok(());
    }
    stop_all_locked()?;
    start_warp_locked()
}

// ---------------- логи ----------------

const LOG_ROTATE_MAX: u64 = 2 * 1024 * 1024;
const LOG_ROTATE_KEEP: usize = 256 * 1024;

fn rotate_log_file(path: &Path) {
    let Ok(meta) = fs::metadata(path) else {
        return;
    };
    let file_len = meta.len();
    if file_len <= LOG_ROTATE_MAX {
        return;
    }
    let keep = LOG_ROTATE_KEEP as u64;
    let Ok(mut rf) = fs::File::open(path) else {
        return;
    };
    if rf.seek(SeekFrom::Start(file_len.saturating_sub(keep))).is_err() {
        return;
    }
    let mut data = Vec::with_capacity(LOG_ROTATE_KEEP);
    if rf.read_to_end(&mut data).is_err() || data.is_empty() {
        return;
    }
    drop(rf);
    let from = data
        .iter()
        .position(|&b| b == b'\n')
        .map(|i| i + 1)
        .unwrap_or(0);
    let tail = &data[from..];
    if let Ok(mut f) = fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(path)
    {
        let _ = f.write_all(tail);
        let _ = f.flush();
    }
}

pub fn rotate_logs_if_enabled() {
    if !load_settings().log_rotation_enabled {
        return;
    }
    for rel in ["usque-socks.log", "sing-box/sing-box.log", "vpn-tunnel.log"] {
        rotate_log_file(&root_path(rel));
    }
}

pub fn log_sizes_line() -> String {
    let mut parts: Vec<String> = Vec::new();
    for (label, rel) in [
        ("tun", "usque-socks.log"),
        ("sb", "sing-box/sing-box.log"),
        ("vpn", "vpn-tunnel.log"),
    ] {
        let size = fs::metadata(root_path(rel)).map(|m| m.len()).unwrap_or(0);
        let txt = if size >= 1024 * 1024 {
            format!("{:.1} МБ", size as f64 / (1024.0 * 1024.0))
        } else {
            format!("{} КБ", (size + 1023) / 1024)
        };
        parts.push(format!("{} {}", label, txt));
    }
    parts.join(" • ")
}

// ---------------- диагностика DNS ----------------

pub fn diagnostics_doh() -> String {
    let mut lines: Vec<String> = Vec::new();
    if let Ok(out) = Command::new("resolvectl").arg("status").output() {
        if out.status.success() {
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                let t = line.trim();
                if t.starts_with("Current DNS Server:")
                    || t.starts_with("DNS Servers:")
                    || t.starts_with("Current Scopes:")
                    || t.starts_with("DNS Domain:")
                {
                    lines.push(t.to_string());
                }
            }
        }
    }
    if lines.is_empty() {
        if let Ok(out) = Command::new("nmcli")
            .args(["-t", "-f", "IP4.DNS", "device", "show"])
            .output()
        {
            if out.status.success() {
                for line in String::from_utf8_lossy(&out.stdout).lines() {
                    let t = line.trim();
                    if !t.is_empty() && !lines.iter().any(|l| l.ends_with(t)) {
                        lines.push(format!("nmcli: {}", t));
                    }
                }
            }
        }
    }
    if lines.is_empty() {
        if let Ok(text) = fs::read_to_string("/etc/resolv.conf") {
            for raw in text.lines() {
                let t = raw.split('#').next().unwrap_or(raw).trim();
                if let Some(ns) = t.strip_prefix("nameserver") {
                    let ns = ns.trim();
                    if !ns.is_empty() {
                        lines.push(format!("resolv.conf: {}", ns));
                    }
                }
            }
        }
    }
    let res = lines.join("; ");
    if res.trim().is_empty() {
        "нет данных".into()
    } else {
        res
    }
}

/// Форматирует компактную строку возможных конфликтов со сторонними
/// VPN/прокси-клиентами для экрана `# ДИАГНОСТИКА`.
pub fn format_conflicts_line(
    env_proxies: &[String],
    foreign_tuns: &[String],
    port_1080_busy: bool,
) -> String {
    let mut parts: Vec<String> = Vec::new();
    if !env_proxies.is_empty() {
        parts.push(format!("прокси окружения: {}", env_proxies.join(", ")));
    }
    if !foreign_tuns.is_empty() {
        parts.push(format!("TUN/WG: {}", foreign_tuns.join(", ")));
    }
    if port_1080_busy {
        parts.push("порт 1080 занят".to_string());
    }
    if parts.is_empty() {
        "не обнаружены".to_string()
    } else {
        parts.join("; ")
    }
}

fn detect_linux_env_proxies() -> Vec<String> {
    let mut out = Vec::new();
    for key in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"] {
        let val = std::env::var(key)
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                std::env::var(key.to_ascii_lowercase())
                    .ok()
                    .filter(|s| !s.trim().is_empty())
            });
        if let Some(v) = val {
            out.push(format!("{}={}", key, v.trim()));
        }
    }
    out
}

fn detect_linux_foreign_tuns() -> Vec<String> {
    let Ok(entries) = fs::read_dir("/sys/class/net") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        let low = name.to_ascii_lowercase();
        if low == "singbox-tun" {
            continue;
        }
        if low.starts_with("tun") || low.starts_with("wg") {
            let state = fs::read_to_string(entry.path().join("operstate"))
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase();
            if state != "down" {
                out.push(name);
            }
        }
    }
    out.sort();
    out
}

/// Информационная проверка возможных конфликтов со сторонними
/// VPN/прокси-клиентами (без блокировки запуска).
pub fn diagnostics_conflicts() -> String {
    let env_proxies = detect_linux_env_proxies();
    let foreign_tuns = detect_linux_foreign_tuns();
    let port_1080_busy = !our_running("usque") && port_open(1080);
    format_conflicts_line(&env_proxies, &foreign_tuns, port_1080_busy)
}

// ---------------- буфер обмена ----------------

fn run_stdin(cmd: &str, args: &[&str], input: &str) -> Result<(), String> {
    let mut child = Command::new(cmd)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("{}: {}", cmd, e))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(input.as_bytes())
            .map_err(|e| format!("{}: {}", cmd, e))?;
    }
    let status = child.wait().map_err(|e| format!("{}: {}", cmd, e))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{}: код {}", cmd, status.code().unwrap_or(-1)))
    }
}

pub fn write_clipboard_text(text: &str) -> Result<(), String> {
    let mut last_err = String::new();
    for (cmd, args) in [
        ("wl-copy", &[][..]),
        ("xclip", &["-selection", "clipboard"][..]),
        ("xsel", &["--clipboard", "--input"][..]),
    ] {
        match run_stdin(cmd, args, text) {
            Ok(()) => return Ok(()),
            Err(e) => last_err = e,
        }
    }
    Err(format!(
        "Не удалось записать в буфер обмена ({})",
        if last_err.is_empty() {
            "нужен wl-clipboard или xclip".into()
        } else {
            last_err
        }
    ))
}

// ---------------- прямые приложения / VPN-файлы ----------------

fn same_direct_name(a: &str, b: &str) -> bool {
    a == b
}

pub fn is_reserved_process(name: &str) -> bool {
    INFRA_NAMES
        .iter()
        .chain(SELF_NAMES.iter())
        .any(|x| same_direct_name(x, name))
}

fn is_infra(name: &str) -> bool {
    is_reserved_process(name)
}

/// Заглушка выбора файла на Linux (диалог пока реализован только на Windows).
pub fn pick_app_file() -> Option<String> {
    None
}

pub fn get_direct_apps() -> Vec<String> {
    let _guard = DIRECT_APPS_LOCK.read().unwrap_or_else(|e| e.into_inner());
    let mut list: Vec<String> = Vec::new();
    if let Ok(text) = fs::read_to_string(direct_apps_path()) {
        for raw in text.lines() {
            let n = normalize_app_name(raw);
            if n.is_empty() || list.iter().any(|x| same_direct_name(x, &n)) {
                continue;
            }
            if is_infra(&n) {
                continue;
            }
            list.push(n);
        }
    }
    list
}

pub fn save_direct_apps(apps: &[String]) {
    let _guard = DIRECT_APPS_LOCK.write().unwrap_or_else(|e| e.into_inner());
    let mut list: Vec<String> = Vec::new();
    for raw in apps {
        let n = normalize_app_name(raw);
        if n.is_empty() || is_infra(&n) {
            continue;
        }
        if !list.iter().any(|x| same_direct_name(x, &n)) {
            list.push(n);
        }
    }
    list.sort_by(|a, b| {
        a.to_lowercase()
            .cmp(&b.to_lowercase())
            .then_with(|| a.cmp(b))
    });
    let text = if list.is_empty() {
        String::new()
    } else {
        list.join("\n") + "\n"
    };
    write_utf8(&direct_apps_path(), &text);
}

pub fn read_vpn_source() -> String {
    fs::read_to_string(vpn_source_path())
        .unwrap_or_default()
        .trim()
        .to_string()
}
pub fn save_vpn_source(s: &str) {
    write_utf8(&vpn_source_path(), s);
}
pub fn read_vpn_provider() -> String {
    fs::read_to_string(vpn_provider_path())
        .unwrap_or_default()
        .trim()
        .to_string()
}
pub fn save_vpn_provider(s: &str) {
    write_utf8(&vpn_provider_path(), s.trim());
}
pub fn load_vpn_servers() -> Vec<VpnServer> {
    let _guard = VPN_SERVERS_LOCK.read().unwrap_or_else(|e| e.into_inner());
    fs::read_to_string(vpn_servers_path())
        .ok()
        .and_then(|s| serde_json::from_str::<Vec<VpnServer>>(&s).ok())
        .unwrap_or_default()
}
pub fn save_vpn_servers(servers: &[VpnServer]) {
    let _guard = VPN_SERVERS_LOCK.write().unwrap_or_else(|e| e.into_inner());
    if let Ok(s) = serde_json::to_string(servers) {
        write_utf8(&vpn_servers_path(), &s);
    }
}
pub fn read_selected_server() -> String {
    fs::read_to_string(vpn_selected_path())
        .unwrap_or_default()
        .trim()
        .to_string()
}
pub fn save_selected_server(name: &str) {
    write_utf8(&vpn_selected_path(), name);
}
pub fn read_active_server() -> String {
    fs::read_to_string(vpn_active_path())
        .unwrap_or_default()
        .trim()
        .to_string()
}
fn save_active_server(name: &str) {
    if name.is_empty() {
        let _ = fs::remove_file(vpn_active_path());
    } else {
        write_utf8(&vpn_active_path(), name);
    }
}

/// Переименовывает маркер активного сервера, если сейчас активен `old_name`
/// (узел сменил имя в подписке, но туннель не перезапускался).
pub fn rename_active_server(old_name: &str, new_name: &str) {
    let old_name = old_name.trim();
    let new_name = new_name.trim();
    if old_name.is_empty() || new_name.is_empty() {
        return;
    }
    let cur = read_active_server();
    if !cur.is_empty()
        && cur.eq_ignore_ascii_case(old_name)
        && !cur.eq_ignore_ascii_case(new_name)
    {
        save_active_server(new_name);
    }
}

/// Постоянное хранилище метаданных подписки (`vpn-userinfo.json`):
/// `subscription-userinfo` (upload/download/total/expire), `profile-title`,
/// `announce`, `profile-update-interval` и `last_updated_at`.
fn load_subscription_meta_unlocked() -> SubscriptionMeta {
    let Ok(text) = fs::read_to_string(vpn_userinfo_path()) else {
        return SubscriptionMeta::default();
    };
    if let Ok(meta) = serde_json::from_str::<SubscriptionMeta>(&text) {
        return meta;
    }
    // Обратная совместимость со старым плоским форматом SubscriptionUserinfo.
    if let Ok(info) = serde_json::from_str::<SubscriptionUserinfo>(&text) {
        return SubscriptionMeta {
            userinfo: Some(info),
            ..Default::default()
        };
    }
    SubscriptionMeta::default()
}

pub fn load_subscription_meta() -> SubscriptionMeta {
    let _guard = SUB_META_LOCK.read().unwrap_or_else(|e| e.into_inner());
    load_subscription_meta_unlocked()
}

fn save_subscription_meta_unlocked(meta: &SubscriptionMeta) {
    if let Ok(text) = serde_json::to_string_pretty(meta) {
        write_utf8(&vpn_userinfo_path(), &text);
    }
}

pub fn save_subscription_meta(meta: &SubscriptionMeta) {
    let _guard = SUB_META_LOCK.write().unwrap_or_else(|e| e.into_inner());
    save_subscription_meta_unlocked(meta);
}

pub fn mark_subscription_updated() {
    let _guard = SUB_META_LOCK.write().unwrap_or_else(|e| e.into_inner());
    let mut meta = load_subscription_meta_unlocked();
    meta.last_updated_at = Some(subscription::now_unix());
    save_subscription_meta_unlocked(&meta);
}

pub fn load_pinned() -> bool {
    if let Ok(text) = fs::read_to_string(tray_ini_path()) {
        for line in text.lines() {
            if let Some(v) = line.trim().strip_prefix("Pinned=") {
                return v.trim() != "0";
            }
        }
    }
    true
}
// ---------------- флаги режимов и автозапуск ----------------

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct StateFlags {
    socks: bool,
    tun: bool,
    vpn: bool,
}

fn load_state() -> StateFlags {
    fs::read_to_string(state_path())
        .ok()
        .and_then(|s| serde_json::from_str::<StateFlags>(&s).ok())
        .unwrap_or_default()
}

fn save_state(st: &StateFlags) -> Result<(), String> {
    ensure_root_dirs();
    let text = serde_json::to_string_pretty(st).map_err(|e| e.to_string())?;
    try_write_utf8(&state_path(), &text).map_err(|e| format!("state.json: {}", e))
}

fn autostart_path() -> PathBuf {
    let base = std::env::var("XDG_CONFIG_HOME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var("HOME")
                .ok()
                .map(|h| PathBuf::from(h).join(".config"))
        })
        .unwrap_or_else(|| PathBuf::from("/tmp"));
    base.join("autostart").join("clix.desktop")
}

fn tray_autostart_enabled() -> bool {
    let p = autostart_path();
    match fs::read_to_string(&p) {
        Ok(text) => {
            let hidden = text.lines().any(|l| {
                let t = l.trim();
                t == "Hidden=true" || t == "X-GNOME-Autostart-enabled=false"
            });
            !hidden
        }
        Err(_) => false,
    }
}

fn quote_exec(path: &str) -> String {
    if path.contains(' ') || path.contains('"') {
        format!("\"{}\"", path.replace('"', "\\\""))
    } else {
        path.to_string()
    }
}

fn set_autostart(enabled: bool) -> Result<(), String> {
    let p = autostart_path();
    if !enabled {
        match fs::remove_file(&p) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(format!("autostart: {}", e)),
        }
    }
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("autostart: {}", e))?;
    }
    let exe = std::env::current_exe()
        .map(|e| e.to_string_lossy().into_owned())
        .unwrap_or_else(|_| "clix".into());
    let text = format!(
        "[Desktop Entry]\nType=Application\nName=CLIX\nComment=CLIX VPN & WARP widget\nExec={}\nIcon=clix\nTerminal=false\nCategories=Network;\nX-GNOME-Autostart-enabled=true\n",
        quote_exec(&exe)
    );
    fs::write(&p, text.as_bytes()).map_err(|e| format!("autostart: {}", e))
}

pub fn task_enabled(name: &str) -> bool {
    if name == TRAY_TASK {
        return tray_autostart_enabled();
    }
    let st = load_state();
    match name {
        SOCKS_TASK => st.socks,
        TUN_TASK => st.tun,
        VPN_TASK => st.vpn,
        _ => false,
    }
}

pub fn set_task_enabled(name: &str, enabled: bool) -> Result<(), String> {
    if name == TRAY_TASK {
        return set_autostart(enabled);
    }
    let mut st = load_state();
    match name {
        SOCKS_TASK => st.socks = enabled,
        TUN_TASK => st.tun = enabled,
        VPN_TASK => st.vpn = enabled,
        _ => return Err(format!("неизвестный режим: {}", name)),
    }
    save_state(&st)
}

// ---------------- процессы ----------------

fn proc_exe_path(pid: u32) -> Option<PathBuf> {
    if let Ok(p) = fs::read_link(format!("/proc/{}/exe", pid)) {
        return Some(p);
    }
    // sing-box запускается с файловыми capabilities (cap_net_admin, cap_net_raw),
    // поэтому он non-dumpable и /proc/<pid>/exe для него не читается из-под
    // обычного пользователя. Без fallback такие процессы не видны our_running()
    // и stop_core(), остаются сиротами и держат TUN (TUNSETIFF: device or resource busy).
    // cmdline[0] при этом читается и содержит абсолютный путь к бинарнику.
    let raw = fs::read(format!("/proc/{}/cmdline", pid)).ok()?;
    let first = raw.split(|&b| b == 0).find(|s| !s.is_empty())?;
    let path = PathBuf::from(String::from_utf8_lossy(first).into_owned());
    if path.is_absolute() {
        Some(path)
    } else {
        None
    }
}

fn strip_deleted(p: &Path) -> PathBuf {
    let s = p.to_string_lossy();
    if let Some(x) = s.strip_suffix(" (deleted)") {
        PathBuf::from(x)
    } else {
        p.to_path_buf()
    }
}

fn same_path(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    let ac = fs::canonicalize(a).unwrap_or_else(|_| a.to_path_buf());
    let bc = fs::canonicalize(b).unwrap_or_else(|_| b.to_path_buf());
    ac == bc
}

fn is_our_exe_path(exe: &Path, bin_name: &str) -> bool {
    let target = our_bin(bin_name);
    let exe = strip_deleted(exe);
    if same_path(&exe, &target) {
        return true;
    }
    // Страховка на случай симлинков/переноса root: <root>/bin/<bin_name>.
    if exe
        .file_name()
        .map(|f| f.to_string_lossy() == bin_name)
        .unwrap_or(false)
    {
        if let Some(parent) = exe.parent() {
            if same_path(parent, &root_dir().join("bin")) {
                return true;
            }
        }
    }
    false
}

fn our_bin_pids(bin_name: &str) -> Vec<u32> {
    let mut pids = Vec::new();
    let Ok(rd) = fs::read_dir("/proc") else {
        return pids;
    };
    for ent in rd.flatten() {
        let name = ent.file_name();
        let Some(s) = name.to_str() else { continue };
        let Ok(pid) = s.parse::<u32>() else { continue };
        if let Some(exe) = proc_exe_path(pid) {
            if is_our_exe_path(&exe, bin_name) {
                pids.push(pid);
            }
        }
    }
    pids
}

fn our_running(bin_name: &str) -> bool {
    !our_bin_pids(bin_name).is_empty()
}

#[derive(Clone, Debug)]
pub struct ProcInfo {
    pub pid: u32,
    pub exe: String,
}

/// Все доступные процессы текущего пользователя (basename исполняемого файла).
pub fn list_processes() -> Vec<ProcInfo> {
    let mut result = Vec::new();
    let Ok(rd) = fs::read_dir("/proc") else {
        return result;
    };
    for ent in rd.flatten() {
        let name = ent.file_name();
        let Some(s) = name.to_str() else { continue };
        let Ok(pid) = s.parse::<u32>() else { continue };
        let Some(exe_path) = proc_exe_path(pid) else {
            continue;
        };
        let exe_path = strip_deleted(&exe_path);
        let exe = exe_path
            .file_name()
            .map(|x| x.to_string_lossy().into_owned())
            .unwrap_or_default();
        if !exe.is_empty() {
            result.push(ProcInfo { pid, exe });
        }
    }
    result
}

fn kill_pid(pid: u32, sig: i32) {
    unsafe {
        libc::kill(pid as libc::pid_t, sig);
    }
}

fn pid_file_for(bin_name: &str) -> PathBuf {
    root_path(&format!("{}.pid", bin_name))
}

fn stop_our_bin(bin_name: &str, grace_ms: u64) {
    let pids = our_bin_pids(bin_name);
    for &pid in &pids {
        kill_pid(pid, libc::SIGTERM);
    }
    let mut stopped = if pids.is_empty() {
        true
    } else {
        wait_until(grace_ms, || !our_running(bin_name))
    };
    if !stopped {
        let pids = our_bin_pids(bin_name);
        for &pid in &pids {
            kill_pid(pid, libc::SIGKILL);
        }
        stopped = wait_until(1500, || !our_running(bin_name));
    }
    let _ = stopped;
    let _ = fs::remove_file(pid_file_for(bin_name));
}

fn wait_until<F: FnMut() -> bool>(ms: u64, mut f: F) -> bool {
    let start = Instant::now();
    loop {
        if f() {
            return true;
        }
        if start.elapsed().as_millis() >= ms as u128 {
            return false;
        }
        thread::sleep(Duration::from_millis(120));
    }
}

fn port_open(port: u16) -> bool {
    let addr = format!("127.0.0.1:{}", port);
    match addr.parse() {
        Ok(sa) => TcpStream::connect_timeout(&sa, Duration::from_millis(250)).is_ok(),
        Err(_) => false,
    }
}

fn spawn_logged(
    bin_name: &str,
    args: &[&str],
    log_path: &Path,
    pid_path: &Path,
) -> Result<u32, String> {
    let bin = our_bin(bin_name);
    if !bin.exists() {
        return Err(format!(
            "не найден {}: запустите scripts/install-linux.sh",
            bin.display()
        ));
    }
    if let Some(p) = log_path.parent() {
        let _ = fs::create_dir_all(p);
    }
    let log = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)
        .map_err(|e| format!("{}: {}", log_path.display(), e))?;
    let log_err = log
        .try_clone()
        .map_err(|e| format!("{}: {}", log_path.display(), e))?;
    let mut cmd = Command::new(&bin);
    cmd.args(args)
        .current_dir(root_dir())
        .stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(log_err));
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("{}: {}", bin.display(), e))?;
    let pid = child.id();
    let _ = fs::write(pid_path, format!("{}\n", pid));
    // Поток-жнец, чтобы процесс не оставался зомби после выхода/убийства.
    thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(pid)
}

fn spawn_usque() -> Result<u32, String> {
    let s = load_settings();
    let mut args: Vec<String> = vec![
        "-c".into(),
        "config.json".into(),
        "socks".into(),
        "-b".into(),
        "127.0.0.1".into(),
        "-p".into(),
        "1080".into(),
        "-s".into(),
        s.warp_sni.clone(),
    ];
    if s.warp_http2 {
        args.push("--http2".into());
    }
    args.push("--always-reconnect".into());
    let refs: Vec<&str> = args.iter().map(|a| a.as_str()).collect();
    spawn_logged(
        "usque",
        &refs,
        &root_path("usque-socks.log"),
        &pid_file_for("usque"),
    )
}

fn spawn_singbox(config_rel: &str, log_rel: &str, bin_name: &str) -> Result<u32, String> {
    let cfg = root_path(config_rel);
    if !cfg.exists() {
        return Err(format!("не найден конфиг {}", cfg.display()));
    }
    let cfg_s = cfg.to_string_lossy().into_owned();
    let args = ["run", "-c", cfg_s.as_str()];
    spawn_logged(
        "sing-box",
        &args,
        &root_path(log_rel),
        &pid_file_for(bin_name),
    )
}

fn wait_port_and_usque(port: u16, ms: u64) -> bool {
    let start = Instant::now();
    loop {
        if port_open(port) && our_running("usque") {
            thread::sleep(Duration::from_millis(400));
            return port_open(port) && our_running("usque");
        }
        let elapsed = start.elapsed().as_millis();
        if elapsed > 700 && !our_running("usque") {
            return false;
        }
        if elapsed >= ms as u128 {
            return false;
        }
        thread::sleep(Duration::from_millis(120));
    }
}

fn pid_exists(pid: u32) -> bool {
    Path::new(&format!("/proc/{}", pid)).exists()
}

/// Успел ли процесс не только стартовать, но и не упасть сразу (ошибка конфига/прав).
/// Если конкретный дочерний pid уже исчез (упал), не ждём впустую весь таймаут.
fn wait_stable(bin_name: &str, pid: u32, ms: u64) -> bool {
    let start = Instant::now();
    loop {
        let running = our_running(bin_name);
        if running {
            break;
        }
        if !pid_exists(pid) && start.elapsed().as_millis() > 150 {
            return false;
        }
        if start.elapsed().as_millis() >= ms as u128 {
            return false;
        }
        thread::sleep(Duration::from_millis(80));
    }
    thread::sleep(Duration::from_millis(400));
    our_running(bin_name)
}

/// Убрать ANSI-последовательности (sing-box раскрашивает FATAL/ERROR даже
/// при перенаправлении в файл) и управляющие символы.
fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if chars.peek() == Some(&'[') {
                chars.next();
                for n in chars.by_ref() {
                    if ('@'..='~').contains(&n) {
                        break;
                    }
                }
            }
            continue;
        }
        if c == '\r' || (c.is_control() && c != '\n' && c != '\t') {
            continue;
        }
        out.push(c);
    }
    out
}

/// Очистить строку вывода ядра: убрать уровень логгера (`FATAL[0000] `),
/// сжать пробелы и сократить путь к vpn-config.json.
fn clean_core_line(raw: &str) -> String {
    let stripped = strip_ansi(raw);
    let t = stripped.trim();
    let mut rest = t;
    for level in ["FATAL", "ERROR", "WARN", "INFO", "DEBUG", "TRACE"] {
        // Уровень может идти без префикса или после метки времени.
        if let Some(pos) = t.find(level) {
            if pos == 0 || t[..pos].ends_with(' ') || t[..pos].ends_with('\t') {
                let after = &t[pos + level.len()..];
                if after.starts_with('[') {
                    if let Some(end) = after.find(']') {
                        rest = after[end + 1..].trim_start();
                        break;
                    }
                } else if after.starts_with(' ') {
                    rest = after.trim_start();
                    break;
                }
            }
        }
    }
    let mut s = rest.split_whitespace().collect::<Vec<_>>().join(" ");
    if s.is_empty() {
        s = t.split_whitespace().collect::<Vec<_>>().join(" ");
    }
    if let Some(at) = s.find("decode config at ") {
        if let Some(rel) = s[at..].find(": ") {
            s = format!("конфиг: {}", &s[at + rel + 2..]);
        }
    } else if let Some(idx) = s.find("vpn-config.json: ") {
        s = format!("конфиг: {}", &s[idx + "vpn-config.json: ".len()..]);
    }
    const MAX_CHARS: usize = 220;
    if s.chars().count() > MAX_CHARS {
        s = s.chars().take(MAX_CHARS).collect::<String>() + "…";
    }
    s
}

fn has_level_token(t: &str, level: &str) -> bool {
    t.starts_with(level)
        || t.contains(&format!(" {}[", level))
        || t.contains(&format!("\t{}[", level))
}

fn is_core_error_line(clean: &str) -> bool {
    has_level_token(clean, "FATAL")
        || has_level_token(clean, "ERROR")
        || clean.starts_with("panic")
        || clean.contains("panic:")
        || clean.contains("decode config")
        || clean.contains("unknown field")
}

fn is_core_fatal_line(raw: &str) -> bool {
    let clean = strip_ansi(raw);
    let t = clean.trim();
    has_level_token(t, "FATAL") || t.starts_with("panic") || t.contains("panic:")
}

/// Самая понятная причина из вывода/лога ядра: последняя FATAL/ERROR-строка,
/// иначе последняя непустая строка.
fn core_failure_reason(text: &str) -> Option<String> {
    let mut err_line: Option<String> = None;
    let mut any_line: Option<String> = None;
    for raw in text.lines() {
        if raw.trim().is_empty() {
            continue;
        }
        let clean_raw = strip_ansi(raw);
        let clean = clean_core_line(raw);
        if clean.is_empty() {
            continue;
        }
        // Служебная метка обёртки `[дата время] starting sing-box` — не ошибка.
        if clean_raw.trim_start().starts_with('[') && clean_raw.contains("starting sing-box") {
            continue;
        }
        if is_core_error_line(clean_raw.trim()) {
            err_line = Some(clean.clone());
        }
        any_line = Some(clean);
    }
    err_line.or(any_line)
}

/// Причина фатального завершения ядра (FATAL/panic) в тексте лога.
fn core_fatal_reason(text: &str) -> Option<String> {
    let mut found: Option<String> = None;
    for raw in text.lines() {
        if is_core_fatal_line(raw) {
            let clean = clean_core_line(raw);
            if !clean.is_empty() {
                found = Some(clean);
            }
        }
    }
    found
}

/// Новое содержимое лога, дописанное после `offset` (читаем с позиции `Seek`,
/// не загружая весь файл в память).
fn read_log_since(path: &Path, offset: u64) -> String {
    let Ok(mut f) = fs::File::open(path) else {
        return String::new();
    };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let from = if offset <= len { offset } else { 0 };
    if f.seek(SeekFrom::Start(from)).is_err() {
        return String::new();
    }
    let mut bytes = Vec::new();
    let _ = f.take(1024 * 1024).read_to_end(&mut bytes);
    String::from_utf8_lossy(&bytes).into_owned()
}

/// Последняя непустая строка лога (для сообщения об ошибке запуска).
fn last_log_line(rel: &str) -> String {
    let text = fs::read_to_string(root_path(rel)).unwrap_or_default();
    text.lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .map(|l| clean_core_line(l))
        .unwrap_or_default()
}

/// Если sing-box не смог поднять TUN из-за отсутствия capabilities — подсказка
/// с точной командой setcap (иначе пользователь видит только «не запустился»).
fn singbox_fail_message(log_rel: &str, lead: &str) -> String {
    let last = last_log_line(log_rel);
    let low = last.to_lowercase();
    if low.contains("operation not permitted") || low.contains("permission denied") {
        format!(
            "Нет прав на TUN: выполните один раз sudo setcap cap_net_admin,cap_net_raw+ep {}",
            our_bin("sing-box").display()
        )
    } else if !last.is_empty() {
        let short: String = last.chars().take(140).collect();
        format!("{}: {}", lead, short)
    } else {
        format!("{}: см. {}", lead, log_rel)
    }
}

/// Проверка конфига ядром (`sing-box check -c`) до запуска: строгий декодер
/// 1.14 сразу скажет, какое поле/транспорт не подходит, вместо бесконечного
/// перезапуска и ложного «ПОДКЛЮЧЕНО».
fn check_vpn_config(cfg: &Path) -> Result<(), String> {
    let bin = our_bin("sing-box");
    if !bin.is_file() {
        return Err(format!(
            "не найден {}: запустите scripts/install-linux.sh",
            bin.display()
        ));
    }
    let cfg_s = cfg.to_string_lossy().into_owned();
    let out = Command::new(&bin)
        .args(["check", "-c", &cfg_s])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("проверка конфига sing-box: {}", e))?;
    if out.status.success() {
        return Ok(());
    }
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let reason = core_failure_reason(&text)
        .unwrap_or_else(|| format!("код возврата {}", out.status.code().unwrap_or(-1)));
    Err(format!("Ошибка конфига sing-box: {}", reason))
}

/// Провалить запуск VPN: погасить ядро, выключить задачу, сбросить активный
/// сервер и вернуть ошибку с причиной от ядра.
fn fail_vpn_start(msg: String) -> Result<(), String> {
    stop_our_bin("sing-box", 2500);
    let _ = set_task_enabled(VPN_TASK, false);
    save_active_server("");
    rotate_logs_if_enabled();
    Err(msg)
}

/// После запуска ядра убедиться, что процесс жив и трафик реально пошёл через
/// туннель: внешний IP сменился относительно IP до подключения. При ошибке
/// возвращаем причину от sing-box, а не ложный успех.
fn verify_vpn_tunnel(baseline_ip: &str, pid: u32, log_offset: u64) -> Result<String, String> {
    let log_path = root_path("vpn-tunnel.log");
    let deadline = Duration::from_millis(22000);
    let start = Instant::now();
    let mut seen_proc = false;
    let mut alive_since: Option<Instant> = None;
    let mut last_err = String::new();
    loop {
        if shutting_down() {
            return Err("приложение завершается".to_string());
        }
        let new_log = read_log_since(&log_path, log_offset);
        if let Some(reason) = core_fatal_reason(&new_log) {
            return Err(format!("sing-box не запустился: {}", reason));
        }
        let alive = our_running("sing-box");
        if alive {
            seen_proc = true;
            alive_since.get_or_insert_with(Instant::now);
        } else if seen_proc
            || (!pid_exists(pid) && start.elapsed() > Duration::from_millis(600))
        {
            let msg = match core_failure_reason(&new_log) {
                Some(reason) => format!("sing-box завершился: {}", reason),
                None => singbox_fail_message("vpn-tunnel.log", "sing-box не запустился"),
            };
            return Err(msg);
        }
        let settled = alive_since
            .map(|t| t.elapsed() >= Duration::from_millis(900))
            .unwrap_or(false);
        if alive && settled {
            let (ok, _warp, ip, _colo, _loc, err) = probe_trace();
            if ok && !ip.is_empty() {
                if baseline_ip.is_empty() || !ip.eq_ignore_ascii_case(baseline_ip) {
                    if our_running("sing-box") {
                        return Ok(ip);
                    }
                    let nl = read_log_since(&log_path, log_offset);
                    let msg = match core_failure_reason(&nl) {
                        Some(reason) => format!("sing-box завершился: {}", reason),
                        None => "sing-box завершился во время проверки туннеля".to_string(),
                    };
                    return Err(msg);
                }
                last_err = format!("внешний IP не изменился ({})", ip);
            } else if !err.is_empty() {
                last_err = format!("нет доступа в интернет через туннель ({})", err);
            }
        }
        if start.elapsed() >= deadline {
            break;
        }
        thread::sleep(Duration::from_millis(500));
    }
    let new_log = read_log_since(&log_path, log_offset);
    if let Some(reason) = core_fatal_reason(&new_log) {
        return Err(format!("sing-box не запустился: {}", reason));
    }
    if !our_running("sing-box") {
        return Err(singbox_fail_message("vpn-tunnel.log", "sing-box не запустился"));
    }
    if last_err.is_empty() {
        last_err = "туннель не ответил".to_string();
    }
    Err(format!("VPN не подключён: {}", last_err))
}

fn stop_core() {
    stop_our_bin("usque", 2000);
    stop_our_bin("sing-box", 2000);
    let _ = wait_until(5000, || {
        !our_running("usque") && !our_running("sing-box")
    });
    rotate_logs_if_enabled();
}

/// Адрес выбранного WARP endpoint'а, который нужно исключить из маршрутов
/// sing-box TUN, иначе HTTPS-соединение самого usque к Cloudflare зациклится
/// через собственный SOCKS-прокси.
fn warp_route_excludes() -> Vec<String> {
    let s = load_settings();
    let ep = s.warp_endpoint.trim();
    if ep.parse::<std::net::Ipv4Addr>().is_ok() {
        vec![format!("{}/32", ep)]
    } else {
        Vec::new()
    }
}

pub fn start_warp() -> Result<(), String> {
    let _core = CORE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    start_warp_locked()
}

fn start_warp_locked() -> Result<(), String> {
    abort_if_shutting_down()?;
    let _ = set_task_enabled(VPN_TASK, false);
    stop_core();
    abort_if_shutting_down()?;
    save_active_server("");
    ensure_warp_config()?;
    abort_if_shutting_down()?;
    let cfg = build_warp_config_with_excludes_mode(
        &get_direct_apps(),
        &warp_route_excludes(),
        load_settings().whitelist_mode,
        ru_bypass(),
    );
    write_utf8(&warp_config_path(), &cfg);
    let fail = |msg: String| -> Result<(), String> {
        stop_core();
        let _ = set_task_enabled(SOCKS_TASK, false);
        let _ = set_task_enabled(TUN_TASK, false);
        Err(msg)
    };
    set_task_enabled(SOCKS_TASK, true)?;
    if let Err(e) = set_task_enabled(TUN_TASK, true) {
        let _ = set_task_enabled(SOCKS_TASK, false);
        return Err(e);
    }
    if let Err(e) = abort_if_shutting_down() {
        return fail(e.to_string());
    }
    if let Err(e) = spawn_usque() {
        return fail(e);
    }
    if !wait_port_and_usque(1080, 9000) {
        return fail("usque не запустился или порт 1080 не открыт: см. usque-socks.log".into());
    }
    if let Err(e) = abort_if_shutting_down() {
        return fail(e.to_string());
    }
    let sb_pid = match spawn_singbox("sing-box/config.json", "sing-box/sing-box.log", "sing-box") {
        Ok(pid) => pid,
        Err(e) => return fail(e),
    };
    if !wait_stable("sing-box", sb_pid, 9000) {
        return fail(singbox_fail_message("sing-box/sing-box.log", "sing-box не запустился"));
    }
    if let Err(e) = abort_if_shutting_down() {
        return fail(e.to_string());
    }
    Ok(())
}

pub fn start_vpn(server: &VpnServer) -> Result<(), String> {
    let _core = CORE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    start_vpn_locked(server)
}

fn start_vpn_locked(server: &VpnServer) -> Result<(), String> {
    abort_if_shutting_down()?;
    ensure_root_dirs();
    let cfg = build_vpn_config_with_mode(server, &get_direct_apps(), load_settings().whitelist_mode, ru_bypass())?;
    // Проверяем конфиг ядром до остановки текущего туннеля (через уникальный
    // временный файл): при ошибке не рвём WARP и не затираем рабочий vpn-config.json.
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let check_cfg = root_path(&format!("vpn-config.check.{}.{}.json", std::process::id(), seq));
    try_write_utf8(&check_cfg, &cfg)
        .map_err(|e| format!("временный конфиг проверки: {}", e))?;
    let check_res = check_vpn_config(&check_cfg);
    let _ = fs::remove_file(&check_cfg);
    check_res?;
    abort_if_shutting_down()?;
    let _ = set_task_enabled(SOCKS_TASK, false);
    let _ = set_task_enabled(TUN_TASK, false);
    let _ = set_task_enabled(VPN_TASK, false);
    // Останавливаем предыдущий туннель СТРОГО ДО замера baseline_ip (как на Windows),
    // чтобы реконнект / hot-reload на том же VPS не путался со старым VPN-IP.
    stop_core();
    if let Err(e) = abort_if_shutting_down() {
        return fail_vpn_start(e);
    }
    let baseline_ip = probe_trace().2;
    if let Err(e) = abort_if_shutting_down() {
        return fail_vpn_start(e);
    }
    if let Err(e) = try_write_utf8(&vpn_config_path(), &cfg) {
        return fail_vpn_start(format!("vpn-config.json: {}", e));
    }
    save_active_server("");
    if let Err(e) = set_task_enabled(VPN_TASK, true) {
        return fail_vpn_start(e);
    }
    let log_offset = fs::metadata(root_path("vpn-tunnel.log"))
        .map(|m| m.len())
        .unwrap_or(0);
    let pid = match spawn_singbox("vpn-config.json", "vpn-tunnel.log", "sing-box") {
        Ok(pid) => pid,
        Err(e) => return fail_vpn_start(e),
    };
    match verify_vpn_tunnel(&baseline_ip, pid, log_offset) {
        Ok(_ip) => {
            if let Err(e) = abort_if_shutting_down() {
                return fail_vpn_start(e);
            }
            save_active_server(&server.name);
            rotate_logs_if_enabled();
            Ok(())
        }
        Err(e) => fail_vpn_start(e),
    }
}

pub fn disconnect_vpn() -> Result<(), String> {
    let _core = CORE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _ = set_task_enabled(VPN_TASK, false);
    stop_our_bin("sing-box", 2500);
    save_active_server("");
    rotate_logs_if_enabled();
    Ok(())
}

pub fn stop_all() -> Result<(), String> {
    let _core = CORE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    stop_all_locked()
}

fn stop_all_locked() -> Result<(), String> {
    let _ = set_task_enabled(VPN_TASK, false);
    let _ = set_task_enabled(TUN_TASK, false);
    let _ = set_task_enabled(SOCKS_TASK, false);
    stop_core();
    save_active_server("");
    Ok(())
}

pub fn apply_direct_apps() -> Result<(), String> {
    let _core = CORE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    abort_if_shutting_down()?;
    let apps = get_direct_apps();
    let whitelist = load_settings().whitelist_mode;
    let bypass_ru = ru_bypass();
    write_utf8(
        &warp_config_path(),
        &build_warp_config_with_excludes_mode(&apps, &warp_route_excludes(), whitelist, bypass_ru),
    );
    // Пересобираем vpn-config.json из активного VpnServer (работает и для
    // WireGuard в `endpoints`, где `outbounds[0]` — `direct`); если активный
    // сервер не найден в списке — фолбэк на `outbounds[0]`.
    let active_name = read_active_server();
    let rebuilt_from_active = if !active_name.trim().is_empty() {
        load_vpn_servers()
            .into_iter()
            .find(|s| s.name.eq_ignore_ascii_case(active_name.trim()))
            .and_then(|s| build_vpn_config_with_mode(&s, &apps, whitelist, bypass_ru).ok())
    } else {
        None
    };
    if let Some(cfg) = rebuilt_from_active {
        try_write_utf8(&vpn_config_path(), &cfg)
            .map_err(|e| format!("vpn-config.json: {}", e))?;
    } else if let Ok(text) = fs::read_to_string(vpn_config_path()) {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) {
            if let Some(ob) = v
                .get("outbounds")
                .and_then(|x| x.as_array())
                .and_then(|a| a.first())
            {
                if let Ok(cfg) = build_vpn_config_with_outbound_mode(ob, &apps, whitelist, bypass_ru) {
                    try_write_utf8(&vpn_config_path(), &cfg)
                        .map_err(|e| format!("vpn-config.json: {}", e))?;
                }
            }
        }
    }
    let warp_on = task_enabled(SOCKS_TASK) || task_enabled(TUN_TASK);
    let vpn_on = task_enabled(VPN_TASK);
    if vpn_on {
        stop_our_bin("sing-box", 2500);
        let pid = spawn_singbox("vpn-config.json", "vpn-tunnel.log", "sing-box")?;
        let _ = wait_stable("sing-box", pid, 10000);
    } else if warp_on {
        stop_our_bin("sing-box", 2500);
        let pid = spawn_singbox("sing-box/config.json", "sing-box/sing-box.log", "sing-box")?;
        let _ = wait_stable("sing-box", pid, 10000);
    }
    Ok(())
}

/// При старте приложения поднимает процессы, если режимы были включены
/// (автозапуск после перезагрузки/перезапуска приложения).
pub fn ensure_started() {
    ensure_started_inner();
    STARTUP_COMPLETE.store(true, Ordering::SeqCst);
}

fn ensure_started_inner() {
    let _core = CORE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if shutting_down() {
        return;
    }
    let vpn_on = task_enabled(VPN_TASK);
    if vpn_on {
        if !our_running("sing-box") {
            let active = read_active_server();
            let srv = load_vpn_servers()
                .into_iter()
                .find(|s| s.name.eq_ignore_ascii_case(&active));
            if let Some(s) = srv {
                if let Err(e) = start_vpn_locked(&s) {
                    eprintln!("CLIX: VPN автозапуск: {}", e);
                }
            }
        }
        return;
    }
    let warp_on = task_enabled(SOCKS_TASK) || task_enabled(TUN_TASK);
    if warp_on && !(our_running("usque") && port_open(1080) && our_running("sing-box")) {
        if let Err(e) = start_warp_locked() {
            eprintln!("CLIX: WARP автозапуск: {}", e);
        }
    }
}

// ---------------- приложения, окна, иконки ----------------

const SKIP_LINUX: &[&str] = &[
    "systemd",
    "systemd-user",
    "dbus-daemon",
    "dbus-broker",
    "pipewire",
    "pipewire-pulse",
    "wireplumber",
    "hyprland",
    "hyprpaper",
    "hypridle",
    "hyprlock",
    "hyprpolkitagent",
    "quickshell",
    "qs",
    "xdg-desktop-portal",
    "xdg-desktop-portal-hyprland",
    "xdg-desktop-portal-gtk",
    "xdg-desktop-portal-gnome",
    "xdg-desktop-portal-kde",
    "xdg-document-portal",
    "xdg-permission-store",
    "at-spi-bus-launcher",
    "at-spi2-registryd",
    "gvfsd",
    "gvfsd-fuse",
    "gvfs-udisks2-volume-monitor",
    "gnome-keyring-daemon",
    "ssh-agent",
    "gcr-ssh-agent",
    "kwalletd6",
    "kded6",
    "kglobalaccel6",
    "ksmserver",
    "plasmashell",
    "kwin_wayland",
    "kwin_x11",
    "sway",
    "swaybg",
    "waybar",
    "mako",
    "dunst",
    "fcitx5",
    "ibus-daemon",
    "Xwayland",
    "xwayland",
    "Xorg",
    "NetworkManager",
    "wpa_supplicant",
    "nm-applet",
    "blueman-applet",
    "polkit-gnome-authentication-agent-1",
    "polkit-kde-authentication-agent-1",
    "gnome-shell",
    "mutter",
    "xfce4-panel",
    "xfwm4",
    "openbox",
    "picom",
    "conky",
    "xsettingsd",
];

const HINTS: &[&str] = &[
    "discord",
    "telegram",
    "steam",
    "chrome",
    "chromium",
    "firefox",
    "zen",
    "brave",
    "vivaldi",
    "msedge",
    "browser",
    "game",
    "launcher",
    "battle",
    "riot",
    "epic",
    "xbox",
    "yandex",
    "opera",
    "zoom",
    "skype",
    "whatsapp",
    "obs",
    "spotify",
    "qbittorrent",
    "utorrent",
    "slack",
    "teams",
    "vlc",
    "mpv",
    "cod",
    "bootstrapper",
    "updater",
    "code",
    "vscode",
    "cursor",
    "thunderbird",
    "obsidian",
    "element",
    "vesktop",
    "armcord",
    "gimp",
    "krita",
    "blender",
    "libreoffice",
    "wine",
    "proton",
];

#[derive(Clone, Debug)]
pub struct AppEntry {
    pub exe: String,
    pub display: String,
    pub path: Option<String>,
}

fn hypr_window_pids() -> HashSet<u32> {
    let mut set = HashSet::new();
    if std::env::var_os("HYPRLAND_INSTANCE_SIGNATURE").is_none() {
        return set;
    }
    let out = Command::new("hyprctl")
        .args(["clients", "-j"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output();
    if let Ok(o) = out {
        if o.status.success() {
            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&o.stdout) {
                if let Some(arr) = v.as_array() {
                    for c in arr {
                        if let Some(pid) = c.get("pid").and_then(|p| p.as_u64()) {
                            set.insert(pid as u32);
                        }
                    }
                }
            }
        }
    }
    set
}

fn proc_has_display(pid: u32) -> bool {
    if let Ok(bytes) = fs::read(format!("/proc/{}/environ", pid)) {
        for entry in bytes.split(|&b| b == 0) {
            if entry.starts_with(b"WAYLAND_DISPLAY=") || entry.starts_with(b"DISPLAY=") {
                return true;
            }
        }
    }
    false
}

pub fn collect_apps() -> Vec<AppEntry> {
    let saved: Vec<String> = get_direct_apps();
    let procs = list_processes();
    let win_pids = hypr_window_pids();
    let hypr = std::env::var_os("HYPRLAND_INSTANCE_SIGNATURE").is_some();
    let mut map: HashMap<String, AppEntry> = HashMap::new();
    for s in &saved {
        if is_infra(s) {
            continue;
        }
        map.insert(
            s.clone(),
            AppEntry {
                exe: s.clone(),
                display: s.clone(),
                path: None,
            },
        );
    }
    for p in procs {
        let exe = p.exe.trim().to_string();
        let norm = normalize_app_name(&exe);
        if exe.is_empty() || norm.is_empty() {
            continue;
        }
        if is_infra(&norm)
            || SKIP_LINUX.iter().any(|x| x.eq_ignore_ascii_case(&exe))
            || SKIP_LINUX.iter().any(|x| x.eq_ignore_ascii_case(&norm))
        {
            continue;
        }
        let lower = exe.to_lowercase();
        let interesting = win_pids.contains(&p.pid)
            || HINTS.iter().any(|h| lower.contains(h))
            || saved.iter().any(|s| same_direct_name(s, &norm))
            || (!hypr && proc_has_display(p.pid));
        if !interesting {
            continue;
        }
        let exe_path = proc_exe_path(p.pid)
            .map(|pp| strip_deleted(&pp).to_string_lossy().into_owned());
        if let Some(entry) = map.get_mut(&norm) {
            if entry.path.is_none() {
                entry.path = exe_path;
            }
        } else {
            map.insert(
                norm.clone(),
                AppEntry {
                    exe: norm,
                    display: exe,
                    path: exe_path,
                },
            );
        }
    }
    let mut v: Vec<AppEntry> = map.into_values().collect();
    v.sort_by(|a, b| {
        a.display
            .to_lowercase()
            .cmp(&b.display.to_lowercase())
            .then_with(|| a.display.cmp(&b.display))
    });
    v
}

// ---- иконки приложений через .desktop и тему hicolor ----

#[derive(Clone, Debug)]
struct DesktopEntry {
    icon: String,
    exec_names: Vec<String>,
    exec_paths: Vec<String>,
    wm_class: String,
}

fn data_roots() -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    let mut push = |p: PathBuf| {
        if !p.as_os_str().is_empty() && !roots.contains(&p) {
            roots.push(p);
        }
    };
    if let Ok(x) = std::env::var("XDG_DATA_HOME") {
        if !x.trim().is_empty() {
            push(PathBuf::from(x));
        }
    } else if let Ok(h) = std::env::var("HOME") {
        if !h.trim().is_empty() {
            push(PathBuf::from(h).join(".local").join("share"));
        }
    }
    let dirs = std::env::var("XDG_DATA_DIRS").unwrap_or_else(|_| "/usr/local/share:/usr/share".into());
    for d in dirs.split(':') {
        if !d.trim().is_empty() {
            push(PathBuf::from(d));
        }
    }
    push(PathBuf::from("/var/lib/flatpak/exports/share"));
    if let Ok(h) = std::env::var("HOME") {
        if !h.trim().is_empty() {
            push(PathBuf::from(h).join(".local/share/flatpak/exports/share"));
        }
    }
    push(PathBuf::from("/usr/share"));
    roots
}

fn split_exec_tokens(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut esc = false;
    for ch in s.chars() {
        if esc {
            cur.push(ch);
            esc = false;
            continue;
        }
        if ch == '\\' {
            esc = true;
            continue;
        }
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            } else {
                cur.push(ch);
            }
            continue;
        }
        if ch == '"' || ch == '\'' {
            quote = Some(ch);
        } else if ch.is_whitespace() {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(ch);
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn parse_desktop_file(path: &Path, into: &mut Vec<DesktopEntry>) {
    let Ok(text) = fs::read_to_string(path) else {
        return;
    };
    let mut in_section = false;
    let mut icon = String::new();
    let mut exec = String::new();
    let mut wm_class = String::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.starts_with('[') && line.ends_with(']') {
            in_section = line == "[Desktop Entry]";
            continue;
        }
        if !in_section {
            continue;
        }
        if let Some(v) = line.strip_prefix("Icon=") {
            if icon.is_empty() {
                icon = v.trim().to_string();
            }
        } else if let Some(v) = line.strip_prefix("Exec=") {
            if exec.is_empty() {
                exec = v.trim().to_string();
            }
        } else if let Some(v) = line.strip_prefix("StartupWMClass=") {
            if wm_class.is_empty() {
                wm_class = v.trim().to_string();
            }
        }
    }
    if icon.is_empty() {
        return;
    }
    let mut exec_names: Vec<String> = Vec::new();
    let mut exec_paths: Vec<String> = Vec::new();
    let tokens = split_exec_tokens(&exec);
    let mut i = 0;
    if tokens
        .first()
        .map(|t| t == "env" || t.ends_with("/env"))
        .unwrap_or(false)
    {
        i = 1;
        while i < tokens.len() && tokens[i].contains('=') {
            i += 1;
        }
    }
    for (k, tok) in tokens.iter().enumerate().skip(i) {
        if tok.starts_with('%') {
            continue;
        }
        // --command=firefox / --branch=stable и т.п.
        let val = tok.rsplit('=').next().unwrap_or(tok);
        if val.is_empty() || val.starts_with('-') {
            continue;
        }
        if val.contains('/') {
            let pb = PathBuf::from(val);
            if k == i {
                exec_paths.push(val.to_string());
            }
            if let Some(name) = pb.file_name() {
                exec_names.push(name.to_string_lossy().into_owned());
            }
        } else if !val.starts_with('%') && !val.contains('@') {
            exec_names.push(val.to_string());
            if val.contains('.') {
                if let Some(last) = val.rsplit('.').next() {
                    if !last.is_empty() {
                        exec_names.push(last.to_string());
                    }
                }
            }
        }
    }
    if tokens.get(i).map(|s| s == "flatpak" || s.ends_with("/flatpak")).unwrap_or(false) {
        // Flatpak: имя приложения обычно org.vendor.App — пробуем и последний сегмент.
        for tok in tokens.iter().skip(i + 1) {
            if tok.contains('.') && !tok.starts_with('-') && !tok.starts_with('@') {
                if let Some(last) = tok.rsplit('.').next() {
                    if !last.is_empty() {
                        exec_names.push(last.to_string());
                    }
                }
            }
        }
    }
    into.push(DesktopEntry {
        icon,
        exec_names,
        exec_paths,
        wm_class,
    });
}

fn desktop_entries() -> &'static Vec<DesktopEntry> {
    static ENTRIES: OnceLock<Vec<DesktopEntry>> = OnceLock::new();
    ENTRIES.get_or_init(|| {
        let mut out = Vec::new();
        let mut seen: HashSet<PathBuf> = HashSet::new();
        for root in data_roots() {
            let dir = root.join("applications");
            let Ok(rd) = fs::read_dir(&dir) else {
                continue;
            };
            for ent in rd.flatten() {
                let p = ent.path();
                if p.extension().and_then(|e| e.to_str()) != Some("desktop") {
                    continue;
                }
                if seen.insert(p.clone()) {
                    parse_desktop_file(&p, &mut out);
                }
            }
        }
        out
    })
}

fn icon_lookup_paths(icon: &str) -> Option<PathBuf> {
    let icon = icon.trim();
    if icon.is_empty() {
        return None;
    }
    let p = PathBuf::from(icon);
    if p.is_absolute() {
        return if p.is_file() { Some(p) } else { None };
    }
    let name = icon
        .trim_end_matches(".png")
        .trim_end_matches(".svg")
        .trim_end_matches(".xpm");
    if name.is_empty() {
        return None;
    }
    let sizes = [
        "64x64", "48x48", "32x32", "128x128", "256x256", "96x96", "72x72", "24x24",
        "512x512", "22x22", "16x16",
    ];
    for root in data_roots() {
        for s in sizes {
            let cand = root
                .join("icons")
                .join("hicolor")
                .join(s)
                .join("apps")
                .join(format!("{}.png", name));
            if cand.is_file() {
                return Some(cand);
            }
        }
        for sub in ["pixmaps", "icons"] {
            let cand = root.join(sub).join(format!("{}.png", name));
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

fn decode_png_scaled(path: &Path, max_side: u32) -> Option<(u32, u32, Vec<u8>)> {
    let file = fs::File::open(path).ok()?;
    let mut decoder = png::Decoder::new(std::io::BufReader::new(file));
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = decoder.read_info().ok()?;
    // Проверяем габариты и размер буфера ДО аллокации, чтобы повреждённый или
    // намеренно гигантский PNG не вызвал OOM.
    let hdr = reader.info();
    if hdr.width == 0
        || hdr.height == 0
        || (hdr.width as u64).saturating_mul(hdr.height as u64) > 4_000_000
    {
        return None;
    }
    let buf_size = reader.output_buffer_size();
    if buf_size == 0 || buf_size > 16 * 1024 * 1024 {
        return None;
    }
    let mut buf = vec![0u8; buf_size];
    let info = reader.next_frame(&mut buf).ok()?;
    let w = info.width;
    let h = info.height;
    if w == 0 || h == 0 || (w as u64).saturating_mul(h as u64) > 4_000_000 {
        return None;
    }
    let bytes = &buf[..info.buffer_size()];
    let mut rgba: Vec<u8> = Vec::with_capacity((w * h * 4) as usize);
    match info.color_type {
        png::ColorType::Rgba => rgba.extend_from_slice(bytes),
        png::ColorType::Rgb => {
            for px in bytes.chunks_exact(3) {
                rgba.extend_from_slice(&[px[0], px[1], px[2], 255]);
            }
        }
        png::ColorType::GrayscaleAlpha => {
            for px in bytes.chunks_exact(2) {
                rgba.extend_from_slice(&[px[0], px[0], px[0], px[1]]);
            }
        }
        png::ColorType::Grayscale => {
            for &g in bytes {
                rgba.extend_from_slice(&[g, g, g, 255]);
            }
        }
        png::ColorType::Indexed => return None,
    }
    if rgba.len() != (w * h * 4) as usize {
        return None;
    }
    Some(downscale_rgba(w, h, rgba, max_side))
}

fn downscale_rgba(w: u32, h: u32, rgba: Vec<u8>, max_side: u32) -> (u32, u32, Vec<u8>) {
    if w <= max_side && h <= max_side {
        return (w, h, rgba);
    }
    let scale = (w.max(h) as f32) / (max_side as f32);
    let nw = ((w as f32) / scale).round().max(1.0) as u32;
    let nh = ((h as f32) / scale).round().max(1.0) as u32;
    let mut out = vec![0u8; (nw * nh * 4) as usize];
    for y in 0..nh {
        let sy = (((y as f32 + 0.5) * h as f32 / nh as f32) as u32).min(h - 1);
        for x in 0..nw {
            let sx = (((x as f32 + 0.5) * w as f32 / nw as f32) as u32).min(w - 1);
            let si = ((sy * w + sx) * 4) as usize;
            let di = ((y * nw + x) * 4) as usize;
            out[di..di + 4].copy_from_slice(&rgba[si..si + 4]);
        }
    }
    (nw, nh, out)
}

/// Иконка приложения по пути к исполняемому файлу (через .desktop → Icon= → PNG).
pub fn file_icon_rgba(path: &str) -> Option<(u32, u32, Vec<u8>)> {
    let p = Path::new(path);
    let base = p
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    if base.is_empty() {
        return None;
    }
    let lower_base = base.to_lowercase();
    let entries = desktop_entries();
    let mut icon_names: Vec<String> = Vec::new();
    for e in entries {
        let matches = e
            .exec_paths
            .iter()
            .any(|ep| Path::new(ep) == p || ep == path)
            || e.wm_class.to_lowercase() == lower_base
            || e.exec_names
                .iter()
                .any(|n| n.to_lowercase() == lower_base);
        if matches {
            icon_names.push(e.icon.clone());
            if icon_names.len() >= 6 {
                break;
            }
        }
    }
    // Фолбэк: некоторые приложения кладут иконку с именем исполняемого файла.
    icon_names.push(base.clone());
    let mut tried: HashSet<PathBuf> = HashSet::new();
    for icon in icon_names {
        if let Some(icon_path) = icon_lookup_paths(&icon) {
            if tried.insert(icon_path.clone()) {
                if let Some(rgba) = decode_png_scaled(&icon_path, 64) {
                    return Some(rgba);
                }
            }
        }
    }
    None
}

// ---------------- сеть: HTTP, ping, проверка WARP ----------------

struct CurlResponse {
    body: String,
    headers: String,
    status: u16,
}

/// Статус последнего HTTP-ответа в блоке заголовков (curl `-D -` / wget `-S`).
fn headers_status(headers: &str) -> u16 {
    let mut status = 0u16;
    for line in headers.lines() {
        let line = line.trim_start();
        if !line
            .get(..5)
            .is_some_and(|p| p.eq_ignore_ascii_case("HTTP/"))
        {
            continue;
        }
        if let Some(code) = line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
        {
            status = code;
        }
    }
    status
}

/// Делит вывод `curl -D -` на блоки HTTP-заголовков (включая редиректы) и тело.
fn split_curl_headers(raw: &str) -> (String, String) {
    let mut rest = raw;
    let mut headers = String::new();
    loop {
        if !rest.starts_with("HTTP/") {
            break;
        }
        let sep = rest
            .find("\r\n\r\n")
            .map(|i| (i, 4))
            .or_else(|| rest.find("\n\n").map(|i| (i, 2)));
        let Some((i, l)) = sep else {
            break;
        };
        let block = &rest[..i + l];
        headers.push_str(block);
        rest = &rest[i + l..];
        let status = block
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(200);
        if !(100..200).contains(&status) && !(300..400).contains(&status) {
            break;
        }
    }
    (headers, rest.to_string())
}

fn curl_config_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        if c.is_control() {
            continue;
        }
        if c == '\\' || c == '"' {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    out
}

/// Запрос через `curl` без `-f`: тело и заголовки доступны и для ответов
/// 403/429 (нужно для распознавания лимита устройств HWID и HTML-заглушек).
/// Чувствительные параметры (URL, прокси с паролем `control-in`, заголовки
/// `Authorization` / `X-HWID`) передаются через stdin (`-K -`), чтобы они не
/// светились в `/proc/<pid>/cmdline`.
fn curl_fetch(
    url: &str,
    timeout_ms: u32,
    ua: &str,
    headers: &[(String, String)],
    force_v4: bool,
    proxy: Option<&str>,
) -> Result<CurlResponse, String> {
    let secs = ((timeout_ms.max(500) as f64) / 1000.0).max(0.5);
    let secs_s = format!("{:.1}", secs);
    let mut args: Vec<String> = vec![
        "-sS".into(),
        "-L".into(),
        "--suppress-connect-headers".into(),
        "--max-filesize".into(),
        "8388608".into(),
        "--max-redirs".into(),
        "5".into(),
        "--proto".into(),
        "=http,https".into(),
        "--max-time".into(),
        secs_s,
        "-D".into(),
        "-".into(),
        "-K".into(),
        "-".into(),
    ];
    if proxy.is_none() {
        args.push("--noproxy".into());
        args.push("*".into());
    }
    if force_v4 {
        args.push("-4".into());
    }
    let mut cfg_stdin = String::new();
    cfg_stdin.push_str(&format!("user-agent = {}\n", curl_config_quote(ua)));
    if let Some(proxy) = proxy {
        // Управляющий канал control-in: локальный HTTP-прокси sing-box,
        // трафик которого уходит в direct мимо VPN-туннеля.
        cfg_stdin.push_str(&format!(
            "proxy = {}\n",
            curl_config_quote(&format!("http://{}", proxy))
        ));
    }
    for (k, v) in headers {
        let clean_v: String = v.chars().filter(|c| !c.is_control()).collect();
        cfg_stdin.push_str(&format!(
            "header = {}\n",
            curl_config_quote(&format!("{}: {}", k, clean_v))
        ));
    }
    cfg_stdin.push_str(&format!("url = {}\n", curl_config_quote(url)));

    let mut child = match Command::new("curl")
        .args(&args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return wget_fetch(url, timeout_ms, ua, headers, force_v4, proxy);
        }
        Err(e) => return Err(format!("curl: {}", e)),
    };
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(cfg_stdin.as_bytes());
    }
    let out = child.wait_with_output().map_err(|e| format!("curl: {}", e))?;
    if !out.status.success() {
        let code = out.status.code().unwrap_or(-1);
        let mut err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        if err.is_empty() {
            err = format!("curl: код {}", code);
        }
        let low = err.to_lowercase();
        return Err(
            if code == 28 || low.contains("timed out") || low.contains("timeout") {
                "таймаут".into()
            } else {
                err
            },
        );
    }
    let raw = String::from_utf8_lossy(&out.stdout).into_owned();
    let (headers_text, body) = split_curl_headers(&raw);
    let status = headers_status(&headers_text);
    Ok(CurlResponse {
        body,
        headers: headers_text,
        status,
    })
}

/// Резервный HTTP-клиент на случай отсутствия `curl`.
fn wget_fetch(
    url: &str,
    timeout_ms: u32,
    ua: &str,
    headers: &[(String, String)],
    force_v4: bool,
    proxy: Option<&str>,
) -> Result<CurlResponse, String> {
    let t = ((timeout_ms.max(500) as f64) / 1000.0).ceil().max(1.0) as u32;
    let mut args: Vec<String> = vec![
        "-nv".into(),
        "-O".into(),
        "-".into(),
        "--tries=1".into(),
        "--timeout".into(),
        t.to_string(),
        "-S".into(),
        format!("--user-agent={}", ua),
    ];
    if force_v4 {
        args.push("-4".into());
    }
    for (k, v) in headers {
        args.push(format!("--header={}: {}", k, v.replace(['\r', '\n'], " ")));
    }
    args.push(url.to_string());
    let mut cmd = Command::new("wget");
    cmd.args(&args).stdin(Stdio::null());
    if let Some(proxy) = proxy {
        let p = format!("http://{}", proxy);
        cmd.env("https_proxy", &p)
            .env("http_proxy", &p)
            .env("no_proxy", "");
    }
    let out = cmd.output().map_err(|e| format!("wget: {}", e))?;
    let body = String::from_utf8_lossy(&out.stdout).into_owned();
    let headers_text = String::from_utf8_lossy(&out.stderr).into_owned();
    let status = headers_status(&headers_text);
    if !out.status.success() && status == 0 {
        let err = headers_text.trim().to_string();
        return Err(if err.is_empty() {
            format!("wget: код {}", out.status.code().unwrap_or(-1))
        } else {
            err
        });
    }
    Ok(CurlResponse {
        body,
        headers: headers_text,
        status,
    })
}

fn http_get_impl(url: &str, timeout_ms: u32, force_v4: bool) -> Result<String, String> {
    let url = url.trim();
    let low = url.to_lowercase();
    if !(low.starts_with("http://") || low.starts_with("https://")) {
        return Err("неверный URL".into());
    }
    let mut last_err = String::new();
    for ua in subscription::SUBSCRIPTION_USER_AGENTS {
        match curl_fetch(url, timeout_ms, ua, &[], force_v4, None) {
            Ok(r) if (200..300).contains(&r.status) && !r.body.trim().is_empty() => {
                return Ok(r.body)
            }
            Ok(r) => last_err = format!("HTTP {}", r.status),
            Err(e) => last_err = e,
        }
    }
    Err(if last_err.is_empty() {
        "запрос не удался".into()
    } else {
        last_err
    })
}

/// Порт локального mixed-прокси `control-in` из активного конфига sing-box
/// Локальный управляющий прокси `control-in` (`[user:pass@]127.0.0.1:port`) из
/// активного конфига sing-box. Возвращает адрес, только если порт слушается.
fn control_proxy_addr() -> Option<String> {
    if !our_running("sing-box") {
        return None;
    }
    let path = if task_enabled(VPN_TASK) {
        vpn_config_path()
    } else if task_enabled(TUN_TASK) || task_enabled(SOCKS_TASK) {
        warp_config_path()
    } else {
        return None;
    };
    let text = fs::read_to_string(&path).ok()?;
    let v = serde_json::from_str::<serde_json::Value>(&text).ok()?;
    let inbound = v
        .get("inbounds")
        .and_then(|x| x.as_array())
        .and_then(|a| {
            a.iter().find(|i| {
                i.get("tag").and_then(|t| t.as_str()) == Some(CONTROL_INBOUND_TAG)
            })
        })?;
    let port = inbound
        .get("listen_port")
        .and_then(|p| p.as_u64())
        .and_then(|p| u16::try_from(p).ok())?;
    if !port_open(port) {
        return None;
    }
    let auth = inbound
        .get("users")
        .and_then(|u| u.as_array())
        .and_then(|a| a.first())
        .and_then(|u| {
            let user = u.get("username")?.as_str()?;
            let pass = u.get("password")?.as_str()?;
            Some(format!("{}:{}@", user, pass))
        })
        .unwrap_or_default();
    Some(format!("{}127.0.0.1:{}", auth, port))
}

fn fetch_subscription_via(
    url: &str,
    timeout_ms: u32,
    headers: &[(String, String)],
    proxy: Option<&str>,
) -> Result<SubscriptionFetch, SubscriptionError> {
    let mut last_err: Option<SubscriptionError> = None;
    let mut saw_html = false;
    let mut html_status = 0u16;
    for ua in subscription::SUBSCRIPTION_USER_AGENTS {
        match curl_fetch(url, timeout_ms, ua, headers, false, proxy) {
            Ok(r) => {
                if subscription::is_hwid_limit_response(r.status, &r.headers, &r.body) {
                    return Err(subscription::hwid_limit_error(r.status, &r.body));
                }
                if (200..300).contains(&r.status) {
                    if subscription::looks_like_html(&r.body) {
                        saw_html = true;
                        html_status = r.status;
                        continue;
                    }
                    if r.body.trim().is_empty() {
                        last_err =
                            Some(SubscriptionError::network("сервер вернул пустой ответ"));
                        continue;
                    }
                    let fetch = SubscriptionFetch {
                        body: r.body,
                        profile_title: subscription::header_value(&r.headers, "profile-title")
                            .and_then(|raw| crate::vpn::decode_profile_title(&raw)),
                        announce: subscription::extract_announce(&r.headers),
                        profile_update_interval: subscription::header_value(
                            &r.headers,
                            "profile-update-interval",
                        )
                        .and_then(|raw| subscription::parse_profile_update_interval(&raw)),
                        userinfo: subscription::header_value(&r.headers, "subscription-userinfo")
                            .and_then(|raw| crate::vpn::parse_subscription_userinfo(&raw)),
                    };
                    subscription::persist_fetch_meta(&fetch);
                    return Ok(fetch);
                }
                last_err = Some(SubscriptionError::http_status(r.status, &r.body));
            }
            Err(e) => last_err = Some(SubscriptionError::network(e)),
        }
    }
    if saw_html {
        Err(SubscriptionError::html_stub(html_status))
    } else {
        Err(last_err.unwrap_or_else(|| SubscriptionError::network("подписка недоступна")))
    }
}

/// Загрузка подписки вместе с метаданными из HTTP-заголовков ответа.
/// Отправляет телеметрию устройства (`X-HWID`, `X-Device-OS`, `X-Ver-OS`,
/// `X-Device-Model`), опциональный `Authorization` из настроек, перебирает
/// User-Agent'ы при HTML-заглушке и распознаёт лимит устройств HWID.
pub fn http_get_subscription(
    url: &str,
    timeout_ms: u32,
) -> Result<SubscriptionFetch, SubscriptionError> {
    let url = url.trim();
    let low = url.to_lowercase();
    if !(low.starts_with("http://") || low.starts_with("https://")) {
        return Err(SubscriptionError::invalid_url());
    }
    let token = load_settings().subscription_token;
    let headers = subscription::subscription_headers(&token);
    // Служебный запрос идёт через control-in (direct мимо туннеля), чтобы
    // импорт подписки не ломался при мёртвом VPN-узле. Если управляющий
    // прокси не ответил по сети — пробуем напрямую, как раньше.
    if let Some(proxy) = control_proxy_addr() {
        match fetch_subscription_via(url, timeout_ms, &headers, Some(&proxy)) {
            Ok(f) => return Ok(f),
            Err(e) if e.kind == SubscriptionErrorKind::Network || e.status == Some(407) => {}
            Err(e) => return Err(e),
        }
    }
    fetch_subscription_via(url, timeout_ms, &headers, None)
}

fn ping_via_socks5(
    proxy_addr: &str,
    host: &str,
    port: u16,
    timeout_ms: u64,
) -> Option<i32> {
    let host = host.trim().trim_start_matches('[').trim_end_matches(']');
    if host.is_empty()
        || port == 0
        || host.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Some(-1);
    }
    let (auth, hostport) = match proxy_addr.rsplit_once('@') {
        Some((cred, hp)) => (cred.split_once(':'), hp),
        None => (None, proxy_addr),
    };
    let sa: std::net::SocketAddr = hostport.parse().ok()?;
    let mut stream = TcpStream::connect_timeout(&sa, Duration::from_millis(300)).ok()?;
    let to = Duration::from_millis(timeout_ms.max(200));
    let _ = stream.set_read_timeout(Some(to));
    let _ = stream.set_write_timeout(Some(to));
    let _ = stream.set_nodelay(true);

    let auth_valid = auth.filter(|(u, p)| u.len() <= 255 && p.len() <= 255);
    let greeting: &[u8] = if auth_valid.is_some() {
        &[0x05, 0x02, 0x00, 0x02]
    } else {
        &[0x05, 0x01, 0x00]
    };
    if stream.write_all(greeting).is_err() {
        return Some(-1);
    }
    let mut method_resp = [0u8; 2];
    if stream.read_exact(&mut method_resp).is_err() || method_resp[0] != 0x05 {
        return Some(-1);
    }
    match method_resp[1] {
        0x00 => {}
        0x02 => {
            let Some((user, pass)) = auth_valid else {
                return Some(-1);
            };
            let mut auth_req = Vec::with_capacity(3 + user.len() + pass.len());
            auth_req.push(0x01);
            auth_req.push(user.len() as u8);
            auth_req.extend_from_slice(user.as_bytes());
            auth_req.push(pass.len() as u8);
            auth_req.extend_from_slice(pass.as_bytes());
            if stream.write_all(&auth_req).is_err() {
                return Some(-1);
            }
            let mut auth_resp = [0u8; 2];
            if stream.read_exact(&mut auth_resp).is_err()
                || auth_resp[0] != 0x01
                || auth_resp[1] != 0x00
            {
                return Some(-1);
            }
        }
        _ => return Some(-1),
    }

    let mut req = Vec::with_capacity(7 + host.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00]);
    if let Ok(v4) = host.parse::<std::net::Ipv4Addr>() {
        req.push(0x01);
        req.extend_from_slice(&v4.octets());
    } else if let Ok(v6) = host.parse::<std::net::Ipv6Addr>() {
        req.push(0x04);
        req.extend_from_slice(&v6.octets());
    } else {
        let hb = host.as_bytes();
        if hb.len() > 255 {
            return Some(-1);
        }
        req.push(0x03);
        req.push(hb.len() as u8);
        req.extend_from_slice(hb);
    }
    req.extend_from_slice(&port.to_be_bytes());

    let t0 = Instant::now();
    if stream.write_all(&req).is_err() {
        return Some(-1);
    }
    let mut hdr = [0u8; 4];
    if stream.read_exact(&mut hdr).is_err() {
        return Some(-1);
    }
    if hdr[0] == 0x05 && hdr[1] == 0x00 {
        Some(t0.elapsed().as_millis().max(1) as i32)
    } else {
        Some(-1)
    }
}

pub fn ping_server(host: &str, port: u16, timeout_ms: u64) -> i32 {
    let clean_host = host.trim().trim_start_matches('[').trim_end_matches(']');
    if clean_host.is_empty() || port == 0 {
        return -1;
    }
    if let Some(proxy) = control_proxy_addr() {
        if let Some(ms) = ping_via_socks5(&proxy, clean_host, port, timeout_ms) {
            return ms;
        }
    }
    let mut addrs = match (clean_host, port).to_socket_addrs() {
        Ok(a) => a.collect::<Vec<_>>(),
        Err(_) => return -1,
    };
    // Засекаем общий бюджет ПОСЛЕ DNS-резолва, чтобы медленный DNS не съедал таймаут TCP.
    let overall_start = Instant::now();
    let overall_budget = Duration::from_millis((timeout_ms * 2).max(1500));
    // Сначала пробуем IPv4, чтобы чёрная дыра по IPv6 не завышала пинг.
    addrs.sort_by_key(|a| if a.is_ipv4() { 0u8 } else { 1u8 });
    for addr in addrs.into_iter().take(4) {
        let rem = overall_budget.saturating_sub(overall_start.elapsed());
        if rem.is_zero() {
            break;
        }
        let step_to = rem.min(Duration::from_millis(timeout_ms));
        let t0 = Instant::now();
        if TcpStream::connect_timeout(&addr, step_to).is_ok() {
            return t0.elapsed().as_millis().max(1) as i32;
        }
    }
    -1
}

#[cfg(test)]
pub(crate) static TEST_ROOT_LOCK: Mutex<()> = Mutex::new(());

#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    pub warp_enabled: bool,
    pub vpn_enabled: bool,
    pub usque_proc: bool,
    pub singbox_proc: bool,
    pub probe_ok: bool,
    pub warp_on: bool,
    pub ip: String,
    pub colo: String,
    pub loc: String,
    pub probe_err: String,
    pub active_vpn_server: String,
    pub last_check: String,
}

pub fn now_hms() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let msk = (secs + 3 * 3600) % 86400;
    format!("{:02}:{:02}:{:02}", msk / 3600, (msk % 3600) / 60, msk % 60)
}

pub fn probe_trace() -> (bool, bool, String, String, String, String) {
    // Принудительно IPv4: sing-box TUN в этом проекте поднимает только IPv4
    // (address 172.30.0.1/30, без inet6_address). При выборе IPv6 (AAAA)
    // запрос уходит мимо WARP — например, в активный сторонний VPN,
    // и проба ошибочно видит "warp=off", из-за чего watchdog перезапускает WARP.
    match http_get_impl("https://www.cloudflare.com/cdn-cgi/trace", 3500, true) {
        Ok(text) => {
            let tr = crate::vpn::parse_cloudflare_trace(&text);
            (true, tr.warp_on, tr.ip, tr.colo, tr.loc, String::new())
        }
        Err(e) => {
            let mut msg = e;
            if msg.to_lowercase().contains("timeout") || msg.contains("12002") || msg.contains("12028") {
                msg = "таймаут".into();
            }
            (
                false,
                false,
                String::new(),
                String::new(),
                String::new(),
                msg,
            )
        }
    }
}

pub fn snapshot(warp_enabled: bool, vpn_enabled: bool) -> Snapshot {
    let usque_proc = our_running("usque");
    let singbox_proc = our_running("sing-box");
    let (ok, warp_on, ip, colo, loc, err) = probe_trace();
    Snapshot {
        warp_enabled,
        vpn_enabled,
        usque_proc,
        singbox_proc,
        probe_ok: ok,
        warp_on,
        ip,
        colo,
        loc,
        probe_err: err,
        active_vpn_server: read_active_server(),
        last_check: now_hms(),
    }
}

/// Суммарные счётчики принятых/переданных байт по физическим сетевым
/// интерфейсам (для скорости сети на главном экране).
pub fn read_net_bytes() -> (u64, u64) {
    let Ok(text) = fs::read_to_string("/proc/net/dev") else {
        return (0, 0);
    };
    let mut rx = 0u64;
    let mut tx = 0u64;
    for line in text.lines().skip(2) {
        let Some((iface, rest)) = line.split_once(':') else {
            continue;
        };
        let name = iface.trim();
        if name == "lo"
            || name == "singbox-tun"
            || name.starts_with("tun")
            || name.starts_with("utun")
            || name.starts_with("wg")
        {
            continue;
        }
        let mut it = rest.split_whitespace();
        if let Some(r) = it.next().and_then(|s| s.parse::<u64>().ok()) {
            rx = rx.saturating_add(r);
        }
        let tx_b = it.nth(7).and_then(|s| s.parse::<u64>().ok());
        if let Some(txb) = tx_b {
            tx = tx.saturating_add(txb);
        }
    }
    (rx, tx)
}

pub struct Shared {
    pub warp_enabled: AtomicBool,
    pub vpn_enabled: AtomicBool,
    pub tray_autostart: AtomicBool,
    pub busy: AtomicBool,
    pub show_requested: AtomicBool,
    pub window_hidden: AtomicBool,
    pub snap_epoch: AtomicU64,
}

impl Shared {
    pub fn new() -> Arc<Self> {
        let we = task_enabled(SOCKS_TASK) || task_enabled(TUN_TASK);
        let ve = task_enabled(VPN_TASK);
        let ta = task_enabled(TRAY_TASK);
        Arc::new(Self {
            warp_enabled: AtomicBool::new(we),
            vpn_enabled: AtomicBool::new(ve),
            tray_autostart: AtomicBool::new(ta),
            busy: AtomicBool::new(false),
            show_requested: AtomicBool::new(false),
            window_hidden: AtomicBool::new(false),
            snap_epoch: AtomicU64::new(0),
        })
    }
}
