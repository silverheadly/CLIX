//! Общая логика подписки: User-Agent'ы, обработка ответов панелей
//! (Remnawave / Marzban / 3x-ui / PasarGuard), типизированные ошибки,
//! метаданные и фоновое автообновление.

use crate::backend;
use crate::device;
use crate::vpn::{self, SubscriptionFetch, SubscriptionMeta};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Заголовок `profile-update-interval` задаёт интервал в часах (как в Happ);
/// если его нет — обновляем раз в 24 часа.
pub const DEFAULT_UPDATE_INTERVAL_SECS: u64 = 24 * 3600;

/// Порядок User-Agent'ов: `v2rayN` понимают Remnawave, Marzban, 3x-ui и
/// PasarGuard и отдают стандартные ссылки; `Happ` нужен фирменным
/// провайдерам, `ClashMeta` — панелям с Clash YAML.
/// При HTML-заглушке, пустом теле или ошибке статуса пробуем следующий UA.
pub const SUBSCRIPTION_USER_AGENTS: &[&str] = &[
    "v2rayN/6.45",
    "Happ/2.0.0",
    "ClashMeta/1.18.10",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SubscriptionErrorKind {
    HwidLimit,
    HttpStatus,
    HtmlStub,
    Network,
    Parse,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubscriptionError {
    pub kind: SubscriptionErrorKind,
    pub status: Option<u16>,
    pub detail: String,
}

impl SubscriptionError {
    pub fn network(detail: impl Into<String>) -> Self {
        Self {
            kind: SubscriptionErrorKind::Network,
            status: None,
            detail: detail.into(),
        }
    }

    pub fn parse(detail: impl Into<String>) -> Self {
        Self {
            kind: SubscriptionErrorKind::Parse,
            status: None,
            detail: detail.into(),
        }
    }

    pub fn invalid_url() -> Self {
        Self::network("неверный URL подписки")
    }

    pub fn http_status(status: u16, snippet: &str) -> Self {
        let snippet = clean_snippet(snippet);
        let detail = if snippet.is_empty() {
            format!("сервер вернул HTTP {}", status)
        } else {
            format!("сервер вернул HTTP {}: {}", status, snippet)
        };
        Self {
            kind: SubscriptionErrorKind::HttpStatus,
            status: Some(status),
            detail,
        }
    }

    pub fn html_stub(status: u16) -> Self {
        Self {
            kind: SubscriptionErrorKind::HtmlStub,
            status: (status != 0).then_some(status),
            detail: "сервер вернул HTML-страницу вместо конфигурации подписки \
                     (проверьте ссылку/токен или попробуйте другой User-Agent)"
                .to_string(),
        }
    }

    pub fn hwid_limit(status: u16, body: &str) -> Self {
        let snippet = clean_snippet(body);
        let mut detail = format!(
            "Превышен лимит устройств (HWID): сервер отклонил запрос (HTTP {}). \
             Отключите лишние устройства в панели или обновите список устройств.",
            status
        );
        if !snippet.is_empty() {
            detail.push_str(" Ответ сервера: ");
            detail.push_str(&snippet);
        }
        Self {
            kind: SubscriptionErrorKind::HwidLimit,
            status: Some(status),
            detail,
        }
    }

    pub fn is_hwid_limit(&self) -> bool {
        self.kind == SubscriptionErrorKind::HwidLimit
    }
}

impl std::fmt::Display for SubscriptionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.detail)
    }
}

impl std::error::Error for SubscriptionError {}

fn clean_snippet(body: &str) -> String {
    let plain: String = body
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let mut collapsed = String::new();
    let mut last_ws = false;
    for ch in plain.chars() {
        if ch.is_whitespace() {
            if !last_ws {
                collapsed.push(' ');
            }
            last_ws = true;
        } else {
            collapsed.push(ch);
            last_ws = false;
        }
    }
    let trimmed = collapsed.trim();
    if let Some((byte_idx, _)) = trimmed.char_indices().nth(180) {
        format!("{}…", &trimmed[..byte_idx])
    } else {
        trimmed.to_string()
    }
}

/// Похоже ли тело ответа на HTML-заглушку (страница портала/ошибки) вместо
/// конфигурации подписки.
pub fn looks_like_html(body: &str) -> bool {
    let trimmed = body.trim_start();
    if trimmed.is_empty() {
        return false;
    }
    let head: String = trimmed.chars().take(2048).collect::<String>().to_ascii_lowercase();
    if head.starts_with("<!doctype html")
        || head.starts_with("<html")
        || head.starts_with("<head")
        || head.starts_with("<body")
    {
        return true;
    }
    // Если ответ не начинается с тегов (например, BOM/XML-пролог/комментарий),
    // считаем его HTML только при наличии закрывающих HTML-тегов и отсутствии
    // явных признаков подписки (URI-ссылок или Clash YAML).
    let looks_like_sub = head.contains("://") || head.starts_with("proxies:") || head.starts_with('{');
    !looks_like_sub && (head.contains("<!doctype html") || (head.contains("<html") && head.contains("</html>")))
}

/// Признаки превышения лимита устройств для HTTP 403/429.
pub fn is_hwid_limit_response(status: u16, headers: &str, body: &str) -> bool {
    if status != 403 && status != 429 {
        return false;
    }
    let combined = format!("{}\n{}", headers, body).to_lowercase();
    let has_hwid = combined.contains("hwid")
        || combined.contains("device-id")
        || combined.contains("device_id")
        || combined.contains("deviceid");
    let has_device = combined.contains("device")
        || combined.contains("устройств")
        || combined.contains("client");
    let has_limit = combined.contains("limit")
        || combined.contains("exceed")
        || combined.contains("too many")
        || combined.contains("maximum")
        || combined.contains("max ")
        || combined.contains("превыш")
        || combined.contains("лимит")
        || combined.contains("максим");
    has_hwid || (has_device && has_limit)
}

pub fn hwid_limit_error(status: u16, body: &str) -> SubscriptionError {
    SubscriptionError::hwid_limit(status, body)
}

/// Заголовки HTTP-запроса подписки: телеметрия устройства + опциональный
/// `Authorization` из настроек профиля.
pub fn subscription_headers(token: &str) -> Vec<(String, String)> {
    let mut headers = device::device_headers();
    if let Some(auth) = device::authorization_header_value(token) {
        headers.push(("Authorization".to_string(), auth));
    }
    headers
}

/// Значение заголовка из блока HTTP-заголовков (последнее вхождение —
/// финальный ответ после редиректов). Используется Linux-бэкендом (curl/wget),
/// Windows разбирает заголовки через WinHTTP.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn header_value(headers: &str, name: &str) -> Option<String> {
    let mut found = None;
    for line in headers.lines() {
        let line = line.trim();
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        if key.trim().eq_ignore_ascii_case(name) {
            let v = value.trim().trim_matches('"').to_string();
            if !v.is_empty() {
                found = Some(v);
            }
        }
    }
    found
}

/// Разбирает заголовок `profile-update-interval`. Панели/Happ пишут число
/// часов (24), но поддерживаем и суффиксы `h`/`d`/`m`/`s`, а также большие
/// значения как секунды.
pub fn parse_profile_update_interval(raw: &str) -> Option<u64> {
    const MIN_INTERVAL_SECS: u64 = 60;
    const MAX_INTERVAL_SECS: u64 = 365 * 86400;
    let s = raw.trim().trim_matches('"').trim().to_ascii_lowercase();
    if s.is_empty() {
        return None;
    }
    let parse_pos = |x: &str| x.trim().parse::<u64>().ok().filter(|v| *v > 0);
    let secs = if let Some(v) = s.strip_suffix('d').and_then(parse_pos) {
        v.saturating_mul(86400)
    } else if let Some(v) = s.strip_suffix('h').and_then(parse_pos) {
        v.saturating_mul(3600)
    } else if let Some(v) = s.strip_suffix('m').and_then(parse_pos) {
        v.saturating_mul(60)
    } else if let Some(v) = s.strip_suffix('s').and_then(parse_pos) {
        v
    } else {
        let n = parse_pos(&s)?;
        if n <= 720 {
            n.saturating_mul(3600)
        } else {
            n
        }
    };
    Some(secs.clamp(MIN_INTERVAL_SECS, MAX_INTERVAL_SECS))
}

/// Декодирует текстовый заголовок (`announce` / `profile-title`):
/// поддерживает `base64:`-префикс, percent-кодирование и обычный текст.
pub fn decode_text_header(raw: &str) -> Option<String> {
    vpn::decode_profile_title(raw).or_else(|| {
        let t = raw.trim().trim_matches('"');
        if t.is_empty() {
            None
        } else {
            Some(t.to_string())
        }
    })
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn extract_announce(headers: &str) -> Option<String> {
    header_value(headers, "announce").and_then(|raw| decode_text_header(&raw))
}

/// Объединяет метаданные нового ответа подписки с уже сохранёнными:
/// заголовки, которых нет в текущем ответе, не затирают прошлые значения
/// (панели не всегда присылают их на каждом запросе).
pub fn merge_fetch_meta(meta: &mut SubscriptionMeta, fetch: &SubscriptionFetch) {
    if let Some(info) = fetch.userinfo.clone() {
        meta.userinfo = Some(info);
    }
    if let Some(title) = fetch
        .profile_title
        .as_ref()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        meta.profile_title = Some(title);
    }
    if let Some(announce) = fetch
        .announce
        .as_ref()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        meta.announce = Some(announce);
    }
    if let Some(interval) = fetch.profile_update_interval.filter(|v| *v > 0) {
        meta.profile_update_interval = Some(interval);
    }
}

/// Сохраняет метаданные успешного HTTP-запроса подписки единообразно на
/// всех платформах (Windows и Linux).
pub fn persist_fetch_meta(fetch: &SubscriptionFetch) {
    let mut meta = backend::load_subscription_meta();
    merge_fetch_meta(&mut meta, fetch);
    backend::save_subscription_meta(&meta);
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Истёк ли интервал автообновления относительно `last_updated_at`.
pub fn update_due(last_updated_at: Option<u64>, interval_secs: u64, now: u64) -> bool {
    match last_updated_at {
        None => true,
        Some(last) => {
            let interval = interval_secs.max(1);
            now < last || now >= last.saturating_add(interval)
        }
    }
}

/// Уведомление UI о результате фонового обновления подписки.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BackgroundNotice {
    pub revision: u64,
    pub servers_updated: bool,
    pub selected_server: Option<String>,
    pub selected_removed: bool,
    pub hot_reloaded: bool,
    pub reload_error: Option<String>,
    pub error: Option<SubscriptionError>,
}

static FORCE_CHECK: AtomicBool = AtomicBool::new(false);
static WORKER_STOP: AtomicBool = AtomicBool::new(false);
static WORKER_STARTED: OnceLock<()> = OnceLock::new();
static BG_REVISION: AtomicU64 = AtomicU64::new(0);
static BG_NOTICE: Mutex<Option<BackgroundNotice>> = Mutex::new(None);
static LAST_BG_ERROR: Mutex<Option<String>> = Mutex::new(None);
static UI_WAKE: Mutex<Option<Box<dyn Fn() + Send + Sync>>> = Mutex::new(None);

/// Зарегистрировать колбэк пробуждения UI (например, `ctx.request_repaint()`),
/// чтобы фоновое обновление сразу отображалось даже при свёрнутом/спящем окне.
pub fn set_ui_wake(wake: impl Fn() + Send + Sync + 'static) {
    if let Ok(mut slot) = UI_WAKE.lock() {
        *slot = Some(Box::new(wake));
    }
}

fn wake_ui() {
    if let Ok(slot) = UI_WAKE.lock() {
        if let Some(f) = slot.as_ref() {
            f();
        }
    }
}

/// Попросить фоновый воркер проверить подписку вне очереди (например, после
/// включения автообновления в настройках).
pub fn request_auto_update_now() {
    FORCE_CHECK.store(true, Ordering::SeqCst);
}

/// Остановить фоновый планировщик автообновления подписки (вызывается при
/// выходе из приложения): воркер завершит работу и не будет перезапускать VPN.
pub fn stop_auto_update_worker() {
    WORKER_STOP.store(true, Ordering::SeqCst);
    FORCE_CHECK.store(false, Ordering::SeqCst);
}

fn worker_stopped() -> bool {
    WORKER_STOP.load(Ordering::SeqCst)
}

/// Последнее фоновое уведомление (забирается UI один раз).
pub fn take_background_notice() -> Option<BackgroundNotice> {
    BG_NOTICE.lock().ok().and_then(|mut g| g.take())
}

fn publish_background_notice(mut notice: BackgroundNotice) {
    let rev = BG_REVISION.fetch_add(1, Ordering::SeqCst) + 1;
    notice.revision = rev;
    if let Ok(mut slot) = BG_NOTICE.lock() {
        *slot = Some(notice);
    }
    wake_ui();
}

fn record_worker_error(err: &SubscriptionError) {
    // Одинаковую ошибку не показываем повторно каждые 30 секунд. В UI
    // пробрасываем прежде всего типизированную ошибку лимита HWID.
    let first_time = match LAST_BG_ERROR.lock() {
        Ok(mut last) => {
            if last.as_deref() == Some(err.detail.as_str()) {
                false
            } else {
                *last = Some(err.detail.clone());
                true
            }
        }
        Err(_) => true,
    };
    if first_time && err.is_hwid_limit() {
        publish_background_notice(BackgroundNotice {
            error: Some(err.clone()),
            ..Default::default()
        });
    }
}

fn clear_worker_error() {
    if let Ok(mut last) = LAST_BG_ERROR.lock() {
        *last = None;
    }
}

/// Запускает фоновый планировщик автообновления подписки. Не зависит от
/// жизненного цикла UI-окна: поток живёт всё время работы приложения, при
/// старте сразу проверяет `last_updated_at`, а после сна/пробуждения системы
/// видит истёкший интервал и обновляет подписку немедленно.
pub fn spawn_auto_update_worker() {
    if WORKER_STARTED.set(()).is_err() {
        return;
    }
    thread::spawn(|| {
        // Дожидаемся завершения восстановления VPN-ядра при старте, чтобы
        // фоновое обновление не конфликтовало с `ensure_started`.
        for _ in 0..150 {
            if backend::startup_complete() || worker_stopped() {
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
        let mut fail_streak: u32 = 0;
        loop {
            if worker_stopped() {
                break;
            }
            // При старте forced = false: auto_update_tick сам обновит подписку,
            // если last_updated_at отсутствует или интервал уже истёк.
            let forced = FORCE_CHECK.swap(false, Ordering::SeqCst);
            let sleep_secs: u64 = match auto_update_tick(forced) {
                Ok(_) => {
                    fail_streak = 0;
                    30
                }
                Err(e) => {
                    fail_streak = fail_streak.saturating_add(1);
                    eprintln!("CLIX: фоновое автообновление подписки: {}", e);
                    record_worker_error(&e);
                    // Экспоненциальный backoff при ошибках (60с → 120с → 240с → … → 1ч),
                    // чтобы не долбить сервер каждые 30с при падении сети/лимите HWID.
                    60u64.saturating_mul(1u64 << fail_streak.saturating_sub(1).min(6)).min(3600)
                }
            };
            if worker_stopped() {
                break;
            }
            // Просыпаемся раз в секунду: так быстро реагируем на FORCE_CHECK и
            // замечаем скачок wall-clock после сна/гибернации.
            let mut prev_wall = SystemTime::now();
            for _ in 0..sleep_secs {
                if FORCE_CHECK.load(Ordering::SeqCst) || worker_stopped() {
                    break;
                }
                thread::sleep(Duration::from_secs(1));
                let now_wall = SystemTime::now();
                let jumped = now_wall
                    .duration_since(prev_wall)
                    .map(|d| d > Duration::from_secs(3))
                    .unwrap_or(true);
                prev_wall = now_wall;
                if jumped {
                    break;
                }
            }
        }
    });
}

/// Один тик фонового автообновления. Возвращает `Ok(true)`, если подписка
/// была фактически обновлена.
pub fn auto_update_tick(force: bool) -> Result<bool, SubscriptionError> {
    if worker_stopped() {
        return Ok(false);
    }
    let settings = backend::load_settings();
    if !settings.auto_update_subscription {
        return Ok(false);
    }
    let src = backend::read_vpn_source();
    let src = src.trim();
    if !(src.starts_with("http://") || src.starts_with("https://")) {
        return Ok(false);
    }
    let meta = backend::load_subscription_meta();
    let interval = meta
        .profile_update_interval
        .unwrap_or(DEFAULT_UPDATE_INTERVAL_SECS);
    if !force && !update_due(meta.last_updated_at, interval, now_unix()) {
        return Ok(false);
    }

    let resp = backend::http_get_subscription(src, 15000)?;
    // Приложение могли начать закрывать, пока шёл HTTP-запрос: не трогаем
    // сохранённые серверы и не перезапускаем туннель.
    if worker_stopped() {
        return Ok(false);
    }
    // Если пользователь вручную импортировал другой URL, пока шёл фоновый запрос —
    // отбрасываем устаревший результат, чтобы не затереть новую подписку.
    let current_src = backend::read_vpn_source();
    if current_src.trim() != src {
        return Ok(false);
    }
    let servers = vpn::parse(&resp.body).map_err(SubscriptionError::parse)?;
    if servers.is_empty() {
        return Err(SubscriptionError::parse("подписка не содержит серверов"));
    }

    let old_servers = backend::load_vpn_servers();
    let old_sel_name = backend::read_selected_server();
    let old_selected_idx = old_servers
        .iter()
        .position(|s| s.name.eq_ignore_ascii_case(old_sel_name.trim()))
        .unwrap_or(0);
    let old_selected = old_servers
        .get(old_selected_idx)
        .or_else(|| old_servers.first())
        .cloned();
    let (new_selected, removed) = vpn::choose_sticky_selection(old_selected.as_ref(), &servers);

    let vpn_active = backend::task_enabled(backend::VPN_TASK);
    let active_name = backend::read_active_server();
    let reload = vpn::hot_reload_server(
        &old_servers,
        old_selected_idx,
        &servers,
        new_selected,
        vpn_active,
        &active_name,
    );
    // Узел переименован, но параметры те же: туннель не рвём, только
    // обновляем маркер активного сервера.
    if vpn_active && reload.is_none() {
        if let Some(new_name) = vpn::active_server_rename(&old_servers, &active_name, &servers) {
            backend::rename_active_server(&active_name, &new_name);
        }
    }

    backend::save_vpn_servers(&servers);
    if let Some(s) = servers.get(new_selected) {
        backend::save_selected_server(&s.name);
    } else {
        backend::save_selected_server("");
    }
    let title = resp
        .profile_title
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| vpn::provider_from_source(src));
    backend::save_vpn_provider(&title);
    backend::mark_subscription_updated();

    let mut reload_error: Option<String> = None;
    let hot_reloaded = if let Some(target) = reload {
        if worker_stopped() || !backend::task_enabled(backend::VPN_TASK) {
            false
        } else {
            match backend::start_vpn(&target) {
                Ok(()) => true,
                Err(e) => {
                    reload_error = Some(e);
                    false
                }
            }
        }
    } else {
        false
    };
    clear_worker_error();
    publish_background_notice(BackgroundNotice {
        servers_updated: true,
        selected_server: servers.get(new_selected).map(|s| s.name.clone()),
        selected_removed: removed,
        hot_reloaded,
        reload_error: reload_error.clone(),
        ..Default::default()
    });
    if let Some(e) = reload_error {
        return Err(SubscriptionError::network(format!("перезапуск VPN: {}", e)));
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_html_stub_and_hwid_limit() {
        assert!(looks_like_html("  <!DOCTYPE html><html>...</html>"));
        assert!(looks_like_html("<html><body>portal</body></html>"));
        assert!(!looks_like_html("vless://uuid@example.com:443#Node"));
        assert!(!looks_like_html("proxies:\n  - name: A\n"));
        assert!(is_hwid_limit_response(
            403,
            "content-type: text/plain",
            "HWID limit exceeded: too many devices"
        ));
        assert!(is_hwid_limit_response(
            429,
            "x-device-limit: 1",
            ""
        ));
        assert!(!is_hwid_limit_response(403, "", "invalid token"));
        assert!(!is_hwid_limit_response(429, "", "rate limit exceeded"));
        let err = hwid_limit_error(403, "Device limit reached");
        assert!(err.is_hwid_limit());
        assert!(err.to_string().contains("HWID"));
    }

    #[test]
    fn parses_profile_update_interval_variants() {
        assert_eq!(parse_profile_update_interval("24"), Some(24 * 3600));
        assert_eq!(parse_profile_update_interval("12h"), Some(12 * 3600));
        assert_eq!(parse_profile_update_interval("2d"), Some(2 * 86400));
        assert_eq!(parse_profile_update_interval("3600"), Some(3600));
        assert_eq!(parse_profile_update_interval("0"), None);
        assert_eq!(parse_profile_update_interval(""), None);
        // Переполнение при умножении не паникует и ограничивается разумным диапазоном.
        assert_eq!(parse_profile_update_interval("999999999999999999d"), Some(365 * 86400));
        assert_eq!(parse_profile_update_interval("1s"), Some(60));
        // Кириллица < 180 символов не должна получать ложное многоточие.
        let ru = "Ошибка подключения к серверу подписки".to_string();
        assert_eq!(clean_snippet(&ru), ru);
        // Валидная ссылка с `<html` в имени узла не должна считаться HTML-заглушкой.
        assert!(!looks_like_html("vless://u@example.com:443#<html>node"));
    }

    #[test]
    fn update_due_uses_persisted_timestamp() {
        assert!(update_due(None, 86400, 1000));
        assert!(!update_due(Some(1000), 86400, 1000 + 86399));
        assert!(update_due(Some(1000), 86400, 1000 + 86400));
        // Скачок часов назад не должен «замораживать» обновление.
        assert!(update_due(Some(5000), 86400, 1000));
    }

    #[test]
    fn headers_include_device_telemetry_and_auth() {
        let h = subscription_headers("secret-token");
        let get = |name: &str| {
            h.iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str())
        };
        assert!(get("X-HWID").map(|v| v.len() == 64).unwrap_or(false));
        assert!(get("X-Device-OS").is_some());
        assert!(get("X-Ver-OS").is_some());
        assert!(get("X-Device-Model").is_some());
        assert_eq!(get("Authorization"), Some("Bearer secret-token"));
        let h2 = subscription_headers("");
        assert!(h2.iter().all(|(k, _)| !k.eq_ignore_ascii_case("Authorization")));
    }

    #[test]
    fn merge_fetch_meta_keeps_previous_values_and_updates_present_ones() {
        use crate::vpn::SubscriptionUserinfo;
        let mut meta = SubscriptionMeta {
            userinfo: Some(SubscriptionUserinfo {
                upload: Some(10),
                download: Some(20),
                total: Some(100),
                expire: Some(1_700_000_000),
            }),
            profile_title: Some("Old Title".into()),
            announce: Some("Old news".into()),
            profile_update_interval: Some(12 * 3600),
            last_updated_at: Some(12345),
        };
        // Ответ без заголовков не должен затирать ранее сохранённые метаданные.
        let empty = SubscriptionFetch {
            body: "vless://x".into(),
            ..Default::default()
        };
        merge_fetch_meta(&mut meta, &empty);
        assert_eq!(meta.profile_title.as_deref(), Some("Old Title"));
        assert_eq!(meta.announce.as_deref(), Some("Old news"));
        assert_eq!(meta.profile_update_interval, Some(12 * 3600));
        assert_eq!(meta.userinfo.as_ref().and_then(|u| u.total), Some(100));
        assert_eq!(meta.last_updated_at, Some(12345));

        // Присутствующие в ответе поля обновляются.
        let fresh = SubscriptionFetch {
            body: "vless://y".into(),
            profile_title: Some("  New Title  ".into()),
            announce: Some("New news".into()),
            profile_update_interval: Some(6 * 3600),
            userinfo: Some(SubscriptionUserinfo {
                upload: Some(11),
                download: Some(22),
                total: Some(200),
                expire: Some(1_800_000_000),
            }),
        };
        merge_fetch_meta(&mut meta, &fresh);
        assert_eq!(meta.profile_title.as_deref(), Some("New Title"));
        assert_eq!(meta.announce.as_deref(), Some("New news"));
        assert_eq!(meta.profile_update_interval, Some(6 * 3600));
        assert_eq!(meta.userinfo.as_ref().and_then(|u| u.total), Some(200));
        assert_eq!(meta.userinfo.as_ref().and_then(|u| u.upload), Some(11));
    }
}
