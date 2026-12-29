use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::HashSet;
use std::net::TcpListener;

/// Служебные процессы, которые нельзя отправлять в тоннель (иначе туннель
/// зациклится сам на себя). На Linux имена процессов — это basename
/// исполняемого файла без `.exe`, с сохранением регистра.
#[cfg(target_os = "linux")]
pub const INFRA_NAMES: &[&str] = &[
    "usque",
    "sing-box",
    "usque_tray",
    "usque-tray",
];

#[cfg(not(target_os = "linux"))]
pub const INFRA_NAMES: &[&str] = &[
    "tunnel.exe",
    "usque.exe",
    "sing-box.exe",
    "usquetray.exe",
    "usque_tray.exe",
    "cmd.exe",
    // Happ/xray обслуживают собственный туннель: их соединения с сервером
    // Happ не должны попадать в WARP, иначе при совместной работе возникнет петля.
    "happ.exe",
    "happd.exe",
    "xray.exe",
];

/// Имена процессов самого виджета. Их нельзя добавлять в исключения и
/// показывать в APPS: probe должен видеть выходной IP туннеля, поэтому в
/// process_name-правила direct они не попадают. Загрузка подписки при этом
/// идёт отдельным управляющим каналом `CONTROL_INBOUND_TAG` (mixed-proxy на
/// loopback, правило `control-in` → `control-direct` в обход туннеля).
#[cfg(target_os = "linux")]
pub const SELF_NAMES: &[&str] = &["clix"];

#[cfg(not(target_os = "linux"))]
pub const SELF_NAMES: &[&str] = &["clix.exe"];

/// Тег loopback mixed-прокси для служебных запросов приложения (подписка,
/// проверка обновлений). Его трафик в `build_config` маршрутизируется в
/// `control-direct` (direct + DoH `control-dns`), поэтому работает даже когда
/// выбранный VPN-узел мёртв и весь остальной трафик уходит в мёртвый proxy.
pub const CONTROL_INBOUND_TAG: &str = "control-in";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VpnServer {
    #[serde(rename = "Name")]
    pub name: String,
    #[serde(rename = "Type")]
    pub typ: String,
    #[serde(rename = "Host")]
    pub host: String,
    #[serde(rename = "Port")]
    pub port: u16,
    #[serde(rename = "OutboundJson")]
    pub outbound_json: String,
    #[serde(rename = "PingMs", default = "default_ping")]
    pub ping_ms: i32,
}

fn default_ping() -> i32 {
    -1
}

/// Разобранный HTTP-заголовок `subscription-userinfo` подписки.
/// Все поля опциональны: панели (Marzban/3X-UI/Remnawave) отдают разный набор.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SubscriptionUserinfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expire: Option<u64>,
}

/// Постоянно хранимые метаданные подписки (общие для всех платформ).
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SubscriptionMeta {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub userinfo: Option<SubscriptionUserinfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub announce: Option<String>,
    /// Интервал автообновления из заголовка `profile-update-interval` (в секундах).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_update_interval: Option<u64>,
    /// Unix-время последнего успешного обновления подписки (секунды).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_updated_at: Option<u64>,
}

/// Ответ на запрос подписки: тело и метаданные из HTTP-заголовков.
#[derive(Clone, Debug, Default)]
pub struct SubscriptionFetch {
    pub body: String,
    pub profile_title: Option<String>,
    pub announce: Option<String>,
    pub profile_update_interval: Option<u64>,
    pub userinfo: Option<SubscriptionUserinfo>,
}

/// Нормализует имя процесса для правил sing-box.
///
/// Windows: нижний регистр + расширение `.exe` (так устроен `process_name` в
/// sing-box для Windows). Linux: только basename без `.exe`, регистр
/// сохраняется — `process_name` в sing-box на Linux сравнивает имена
/// процессов (comm/exe basename) с учётом регистра.
#[cfg(target_os = "linux")]
pub fn normalize_app_name(name: &str) -> String {
    let t = name.trim();
    if t.is_empty() {
        return String::new();
    }
    let base = t.rsplit(['/', '\\']).next().unwrap_or(t).trim();
    if base.is_empty() {
        return String::new();
    }
    let bytes = base.as_bytes();
    if bytes.len() > 4 && bytes[bytes.len() - 4..].eq_ignore_ascii_case(b".exe") {
        base[..base.len() - 4].to_string()
    } else {
        base.to_string()
    }
}

#[cfg(not(target_os = "linux"))]
pub fn normalize_app_name(name: &str) -> String {
    let t = name.trim();
    if t.is_empty() {
        return String::new();
    }
    let base = t.rsplit(['/', '\\']).next().unwrap_or(t).trim();
    let mut n = base.to_lowercase();
    if n.is_empty() {
        return n;
    }
    if !n.ends_with(".exe") {
        n.push_str(".exe");
    }
    n
}

/// Сравнение имён приложений: на Windows без учёта регистра, на Linux точно.
#[cfg(target_os = "linux")]
fn same_app_name(a: &str, b: &str) -> bool {
    a == b
}

#[cfg(not(target_os = "linux"))]
fn same_app_name(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

fn b64_decode(s: &str) -> Option<Vec<u8>> {
    let cleaned: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if cleaned.is_empty() {
        return None;
    }
    let mut t = cleaned.replace('-', "+").replace('_', "/");
    match t.len() % 4 {
        2 => t.push_str("=="),
        3 => t.push('='),
        1 => return None,
        _ => {}
    }
    base64::engine::general_purpose::STANDARD.decode(t.as_bytes()).ok()
}

fn try_base64_text(s: &str) -> Option<String> {
    b64_decode(s).and_then(|b| String::from_utf8(b).ok())
}

fn pct_decode(s: &str, plus_as_space: bool) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let h = (bytes[i + 1] as char).to_digit(16);
                let l = (bytes[i + 2] as char).to_digit(16);
                if let (Some(h), Some(l)) = (h, l) {
                    out.push(((h << 4) | l) as u8);
                    i += 3;
                    continue;
                }
                out.push(bytes[i]);
                i += 1;
            }
            b'+' if plus_as_space => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn split_host_port(s: &str, default_port: u16) -> Option<(String, u16)> {
    let s = s.trim().trim_end_matches('/');
    if s.is_empty() {
        return None;
    }
    if let Some(rest) = s.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = rest[..end].trim();
        if host.is_empty() {
            return None;
        }
        let after = &rest[end + 1..];
        let port = if after.is_empty() {
            default_port
        } else if let Some(p) = after.strip_prefix(':') {
            let p = p.parse::<u16>().ok()?;
            if p == 0 {
                return None;
            }
            p
        } else {
            return None;
        };
        if port == 0 {
            return None;
        }
        return Some((host.to_string(), port));
    }
    // Незакавыченный IPv6 без порта (например `2001:db8::1`).
    if s.parse::<std::net::Ipv6Addr>().is_ok() {
        if default_port == 0 {
            return None;
        }
        return Some((s.to_string(), default_port));
    }
    if let Some((host, port)) = s.rsplit_once(':') {
        let host = host.trim();
        if host.is_empty() {
            return None;
        }
        let p = port.parse::<u16>().ok()?;
        if p == 0 {
            return None;
        }
        return Some((host.to_string(), p));
    }
    if default_port == 0 {
        return None;
    }
    Some((s.to_string(), default_port))
}

struct UriParts {
    userinfo: String,
    host: String,
    port: u16,
    fragment: String,
    query: Vec<(String, String)>,
}

fn parse_query(qs: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for part in qs.trim_start_matches('?').split('&') {
        if part.is_empty() {
            continue;
        }
        let (k, v) = match part.split_once('=') {
            Some((k, v)) => (k, v),
            None => (part, ""),
        };
        // RFC 3986: в query URI `+` — валидный символ (в т.ч. Base64-ключи WireGuard и пароли),
        // а не пробел; пробел кодируется как `%20`.
        out.push((pct_decode(k, false), pct_decode(v, false)));
    }
    out
}

fn q<'a>(parts: &'a UriParts, key: &str) -> &'a str {
    parts
        .query
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.as_str())
        .unwrap_or("")
}

fn q_all<'a>(parts: &'a UriParts, key: &str) -> Vec<&'a str> {
    parts
        .query
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.as_str())
        .collect()
}

fn qbool(parts: &UriParts, key: &str) -> bool {
    matches!(
        q(parts, key).to_ascii_lowercase().as_str(),
        "1" | "true" | "yes"
    )
}

/// Флаг небезопасного сертификата: провайдеры пишут `allowInsecure`,
/// `allow_insecure` или просто `insecure` (разные клиенты используют
/// разные варианты в одной и той же подписке).
fn qinsecure(parts: &UriParts) -> bool {
    qbool(parts, "allowInsecure") || qbool(parts, "allow_insecure") || qbool(parts, "insecure")
}

/// Явно заданная транспортная безопасность: если `security` не указана, но
/// передан публичный ключ Reality (`pbk`), считаем режим Reality.
fn qsecurity(parts: &UriParts) -> String {
    let mut security = q(parts, "security").to_ascii_lowercase();
    if security.is_empty() && !q(parts, "pbk").is_empty() {
        security = "reality".into();
    }
    security
}

fn qlist(parts: &UriParts, key: &str) -> Option<Vec<Value>> {
    let v = q(parts, key);
    if v.is_empty() {
        return None;
    }
    let vals: Vec<Value> = v
        .split(',')
        .map(|x| x.trim())
        .filter(|x| !x.is_empty())
        .map(|x| Value::String(x.to_string()))
        .collect();
    if vals.is_empty() {
        None
    } else {
        Some(vals)
    }
}

fn parse_uri_default(link: &str, scheme: &str, default_port: u16) -> Option<UriParts> {
    if !starts_ci(link, scheme) {
        return None;
    }
    let rest = &link[scheme.len()..];
    let (before_frag, frag) = match rest.split_once('#') {
        Some((a, b)) => (a, b),
        None => (rest, ""),
    };
    let (main, qs) = match before_frag.split_once('?') {
        Some((a, b)) => (a, b),
        None => (before_frag, ""),
    };
    let (userinfo, hostport_and_path) = match main.rsplit_once('@') {
        Some((a, b)) => (a, b),
        None => ("", main),
    };
    let hostport = hostport_and_path.split_once('/').map_or(hostport_and_path, |(h, _)| h);
    let userinfo = pct_decode(userinfo, false);
    let (host, port) = split_host_port(hostport, default_port)?;
    Some(UriParts {
        userinfo,
        host,
        port,
        fragment: pct_decode(frag, false),
        query: parse_query(qs),
    })
}

fn parse_uri(link: &str, scheme: &str) -> Option<UriParts> {
    parse_uri_default(link, scheme, 443)
}

fn make_outbound(typ: &str, host: &str, port: u16) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("type".into(), Value::String(typ.into()));
    m.insert("tag".into(), Value::String("proxy".into()));
    m.insert("server".into(), Value::String(host.into()));
    m.insert("server_port".into(), json!(port));
    m
}

// ---------------- нормализация схемы outbound под sing-box 1.14 ----------------
//
// Встроенный sing-box (1.14.x) декодирует JSON строго: любое неизвестное поле
// (`tls.reality.spider_x`, `protocol` у hysteria v1, `udp_timeout` и т.п.)
// приводит к `FATAL decode config ... unknown field` и ядро не стартует.
// Подписки (Xray/Happ/Clash/панели) содержат массу лишних/устаревших полей,
// поэтому каждый outbound перед сохранением и перед сборкой конфига проходит
// через этот нормализатор: оставляем только поля схемы sing-box 1.14, чиним
// типы, flow/transport/multiplex и убираем несовместимые параметры.

const UTLS_FINGERPRINTS: &[&str] = &[
    "chrome",
    "firefox",
    "edge",
    "safari",
    "360",
    "qq",
    "ios",
    "android",
    "random",
    "randomized",
];

const AWG_FIELDS: &[&str] = &["jc", "jmin", "jmax", "s1", "s2", "h1", "h2", "h3", "h4"];

fn nonempty_str(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => {
            let t = s.trim();
            if t.is_empty() {
                None
            } else {
                Some(t.to_string())
            }
        }
        _ => None,
    }
}

fn loose_u64(v: &Value) -> Option<u64> {
    match v {
        Value::Number(n) => n.as_u64().or_else(|| {
            n.as_f64()
                .filter(|f| *f >= 0.0 && f.fract() == 0.0 && *f <= u64::MAX as f64)
                .map(|f| f as u64)
        }),
        Value::String(s) => s.trim().parse::<u64>().ok(),
        _ => None,
    }
}

fn copy_str_field(src: &Map<String, Value>, dst: &mut Map<String, Value>, key: &str) {
    if let Some(s) = src.get(key).and_then(nonempty_str) {
        dst.insert(key.to_string(), Value::String(s));
    }
}

fn sanitize_headers(v: &Value) -> Option<Value> {
    let mut out = Map::new();
    match v {
        Value::Object(m) => {
            for (k, val) in m {
                let key = k.trim();
                if key.is_empty() {
                    continue;
                }
                let val_s = match val {
                    Value::String(s) => s.trim().to_string(),
                    Value::Number(n) => n.to_string(),
                    Value::Bool(b) => b.to_string(),
                    Value::Array(arr) => {
                        let items: Vec<String> = arr.iter().filter_map(nonempty_str).collect();
                        if items.is_empty() {
                            continue;
                        }
                        if items.len() == 1 {
                            items.into_iter().next().unwrap()
                        } else {
                            out.insert(
                                key.to_string(),
                                Value::Array(items.into_iter().map(Value::String).collect()),
                            );
                            continue;
                        }
                    }
                    _ => continue,
                };
                if !val_s.is_empty() {
                    out.insert(key.to_string(), Value::String(val_s));
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                if let Some(s) = item.as_str() {
                    if let Some((k, v)) = s.split_once(':') {
                        let k = k.trim();
                        let v = v.trim();
                        if !k.is_empty() && !v.is_empty() {
                            out.insert(k.to_string(), Value::String(v.to_string()));
                        }
                    }
                }
            }
        }
        _ => return None,
    }
    if out.is_empty() {
        None
    } else {
        Some(Value::Object(out))
    }
}

fn header_value<'a>(headers: &'a Map<String, Value>, name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .and_then(|(_, v)| v.as_str())
}

fn sanitize_transport(v: &Value) -> Result<Option<Value>, String> {
    let o = match v.as_object() {
        Some(o) => o,
        None => return Ok(None),
    };
    let raw = o
        .get("type")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let typ = match raw.as_str() {
        "websocket" => "ws".to_string(),
        "gun" => "grpc".to_string(),
        "h2" => "http".to_string(),
        other => other.to_string(),
    };
    if typ.is_empty() {
        return Ok(None);
    }
    if !matches!(
        typ.as_str(),
        "ws" | "grpc" | "http" | "httpupgrade" | "quic"
    ) {
        return Err(format!(
            "транспорт «{}» не поддерживается встроенным sing-box 1.14 (доступны ws, grpc, http, httpupgrade, quic)",
            typ
        ));
    }
    let path = o
        .get("path")
        .and_then(nonempty_str)
        .unwrap_or_else(|| "/".to_string());
    let mut headers = o.get("headers").and_then(sanitize_headers);
    let mut tr = Map::new();
    tr.insert("type".into(), Value::String(typ.clone()));
    match typ.as_str() {
        "ws" => {
            tr.insert("path".into(), Value::String(path));
            let top_host = match o.get("host") {
                Some(Value::String(s)) => nonempty_str(&Value::String(s.clone())),
                Some(Value::Array(a)) => a.iter().find_map(nonempty_str),
                _ => None,
            };
            if let Some(h) = top_host {
                let has_host = headers
                    .as_ref()
                    .and_then(|v| v.as_object())
                    .map(|m| header_value(m, "host").is_some())
                    .unwrap_or(false);
                if !has_host {
                    let mut hm = headers
                        .take()
                        .and_then(|v| v.as_object().cloned())
                        .unwrap_or_default();
                    hm.insert("Host".into(), Value::String(h));
                    headers = Some(Value::Object(hm));
                }
            }
            if let Some(h) = headers {
                tr.insert("headers".into(), h);
            }
            if let Some(ed) = o.get("max_early_data").and_then(loose_u64) {
                if ed > 0 {
                    tr.insert("max_early_data".into(), json!(ed));
                }
            }
            if tr.contains_key("max_early_data") {
                let name = o
                    .get("early_data_header_name")
                    .and_then(nonempty_str)
                    .unwrap_or_else(|| "Sec-WebSocket-Protocol".into());
                tr.insert("early_data_header_name".into(), Value::String(name));
            }
        }
        "grpc" => {
            if let Some(s) = o
                .get("service_name")
                .or_else(|| o.get("serviceName"))
                .and_then(nonempty_str)
            {
                tr.insert("service_name".into(), Value::String(s));
            }
            copy_str_field(o, &mut tr, "idle_timeout");
            copy_str_field(o, &mut tr, "ping_timeout");
            if let Some(b) = o.get("permit_without_stream").and_then(|x| x.as_bool()) {
                if b {
                    tr.insert("permit_without_stream".into(), Value::Bool(true));
                }
            }
        }
        "http" => {
            let hosts: Vec<Value> = match o.get("host") {
                Some(Value::String(s)) => s
                    .split(',')
                    .map(str::trim)
                    .filter(|x| !x.is_empty())
                    .map(|x| Value::String(x.to_string()))
                    .collect(),
                Some(Value::Array(a)) => a
                    .iter()
                    .filter_map(nonempty_str)
                    .map(Value::String)
                    .collect(),
                _ => Vec::new(),
            };
            if !hosts.is_empty() {
                tr.insert("host".into(), Value::Array(hosts));
            }
            tr.insert("path".into(), Value::String(path));
            copy_str_field(o, &mut tr, "method");
            copy_str_field(o, &mut tr, "idle_timeout");
            copy_str_field(o, &mut tr, "ping_timeout");
            if let Some(h) = headers {
                tr.insert("headers".into(), h);
            }
        }
        "httpupgrade" => {
            let mut top_host = match o.get("host") {
                Some(Value::String(s)) => nonempty_str(&Value::String(s.clone())),
                Some(Value::Array(a)) => a.iter().find_map(nonempty_str),
                _ => None,
            };
            if top_host.is_none() {
                if let Some(m) = headers.as_ref().and_then(|v| v.as_object()) {
                    top_host = header_value(m, "host").map(|s| s.to_string());
                }
            }
            if let Some(h) = top_host {
                tr.insert("host".into(), Value::String(h));
            }
            tr.insert("path".into(), Value::String(path));
            if let Some(h) = headers {
                tr.insert("headers".into(), h);
            }
        }
        _ => {}
    }
    Ok(Some(Value::Object(tr)))
}

fn sanitize_tls(v: &Value, allow_utls_reality: bool) -> Option<Value> {
    let o = v.as_object()?;
    let enabled = o.get("enabled").and_then(|x| x.as_bool()).unwrap_or(true);
    if !enabled {
        return None;
    }
    let mut t = Map::new();
    t.insert("enabled".into(), json!(true));
    if let Some(s) = o.get("server_name").and_then(nonempty_str) {
        t.insert("server_name".into(), Value::String(s));
    }
    for key in ["insecure", "disable_sni", "record_fragment"] {
        if let Some(b) = o.get(key).and_then(|x| x.as_bool()) {
            if b {
                t.insert(key.to_string(), Value::Bool(true));
            }
        }
    }
    if let Some(alpn) = o.get("alpn").and_then(|x| x.as_array()) {
        let items: Vec<Value> = alpn
            .iter()
            .filter_map(nonempty_str)
            .map(Value::String)
            .collect();
        if !items.is_empty() {
            t.insert("alpn".into(), Value::Array(items));
        }
    }
    for key in ["min_version", "max_version"] {
        copy_str_field(o, &mut t, key);
    }
    if let Some(cs) = o.get("cipher_suites").and_then(|x| x.as_array()) {
        let items: Vec<Value> = cs
            .iter()
            .filter_map(nonempty_str)
            .map(Value::String)
            .collect();
        if !items.is_empty() {
            t.insert("cipher_suites".into(), Value::Array(items));
        }
    }
    if allow_utls_reality {
        let mut reality_ok = false;
        if let Some(r) = o.get("reality").and_then(|x| x.as_object()) {
            let ren = r.get("enabled").and_then(|x| x.as_bool()).unwrap_or(true);
            if ren {
                if let Some(pbk) = r.get("public_key").and_then(nonempty_str) {
                    let mut rm = Map::new();
                    rm.insert("enabled".into(), json!(true));
                    rm.insert("public_key".into(), Value::String(pbk));
                    let sid = match r.get("short_id") {
                        Some(Value::String(s)) => s.trim().to_string(),
                        Some(Value::Number(n)) => n.to_string(),
                        _ => String::new(),
                    };
                    rm.insert("short_id".into(), Value::String(sid));
                    t.insert("reality".into(), Value::Object(rm));
                    // sing-box 1.14: `disable_sni` несовместим с включённым `reality`.
                    t.remove("disable_sni");
                    reality_ok = true;
                }
            }
        }
        let mut fp = o
            .get("utls")
            .and_then(|x| x.as_object())
            .filter(|u| u.get("enabled").and_then(|x| x.as_bool()).unwrap_or(true))
            .and_then(|u| u.get("fingerprint"))
            .and_then(nonempty_str)
            .map(|s| s.to_ascii_lowercase())
            .filter(|s| UTLS_FINGERPRINTS.contains(&s.as_str()));
        if fp.is_none() && reality_ok {
            // sing-box требует uTLS для Reality-клиента.
            fp = Some("chrome".into());
        }
        if let Some(fp) = fp {
            let mut u = Map::new();
            u.insert("enabled".into(), json!(true));
            u.insert("fingerprint".into(), Value::String(fp));
            t.insert("utls".into(), Value::Object(u));
        }
    }
    Some(Value::Object(t))
}

fn insert_tls(dst: &mut Map<String, Value>, mut tls: Value, server: &str) {
    if let Value::Object(ref mut t) = tls {
        let disable_sni = t
            .get("disable_sni")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if !disable_sni && !t.contains_key("server_name") && !server.is_empty() {
            t.insert("server_name".into(), Value::String(server.to_string()));
        }
    }
    dst.insert("tls".into(), tls);
}

fn sanitize_multiplex(v: &Value) -> Option<Value> {
    let o = v.as_object()?;
    let enabled = o.get("enabled").and_then(|x| x.as_bool()).unwrap_or(true);
    if !enabled {
        return None;
    }
    let proto_raw = o
        .get("protocol")
        .and_then(nonempty_str)
        .unwrap_or_else(|| "smux".into())
        .to_ascii_lowercase();
    let proto = match proto_raw.as_str() {
        "smux" | "h2mux" | "yamux" => proto_raw,
        _ => "smux".into(),
    };
    let mut m = Map::new();
    m.insert("enabled".into(), json!(true));
    m.insert("protocol".into(), Value::String(proto));
    for (src, dst) in [
        ("max_connections", "max_connections"),
        ("max-connections", "max_connections"),
        ("min_streams", "min_streams"),
        ("min-streams", "min_streams"),
    ] {
        if let Some(n) = o.get(src).and_then(loose_u64) {
            if n > 0 {
                m.insert(dst.to_string(), json!(n));
            }
        }
    }
    // В sing-box `max_streams` взаимоисключаем с `max_connections` и `min_streams`.
    if !m.contains_key("max_connections") && !m.contains_key("min_streams") {
        for src in ["max_streams", "max-streams"] {
            if let Some(n) = o.get(src).and_then(loose_u64) {
                if n > 0 {
                    m.insert("max_streams".into(), json!(n));
                    break;
                }
            }
        }
    }
    if o.get("padding").and_then(|x| x.as_bool()).unwrap_or(false) {
        m.insert("padding".into(), json!(true));
    }
    Some(Value::Object(m))
}

fn push_wg_address(out: &mut Vec<String>, raw: &str) {
    let a = raw.trim();
    if a.is_empty() || a == "0.0.0.0/0" || a == "::/0" {
        return;
    }
    let norm = if a.contains('/') {
        a.to_string()
    } else if a.contains(':') {
        format!("{}/128", a)
    } else {
        format!("{}/32", a)
    };
    if !out.iter().any(|x| x == &norm) {
        out.push(norm);
    }
}

/// Нормализует `server_ports` под строгий формат sing-box 1.14 (`"start:end"`):
/// заменяет `-` на `:`, отбрасывает одиночные порты без диапазона и возвращает
/// `(валидные_диапазоны, запасной_основной_порт)` для случая `server_port == 0`.
fn sanitize_server_ports(o: &Map<String, Value>) -> (Option<Vec<Value>>, Option<u16>) {
    let Some(v) = o.get("server_ports") else {
        return (None, None);
    };
    let mut raw_tokens: Vec<String> = Vec::new();
    match v {
        Value::String(s) => {
            for part in s.split(',') {
                let t = part.trim();
                if !t.is_empty() {
                    raw_tokens.push(t.to_string());
                }
            }
        }
        Value::Array(arr) => {
            for item in arr {
                if let Some(t) = nonempty_str(item) {
                    for part in t.split(',') {
                        let p = part.trim();
                        if !p.is_empty() {
                            raw_tokens.push(p.to_string());
                        }
                    }
                } else if let Some(n) = loose_u64(item).filter(|n| *n >= 1 && *n <= 65535) {
                    raw_tokens.push(n.to_string());
                }
            }
        }
        _ => {}
    }
    let mut ranges: Vec<Value> = Vec::new();
    let mut fallback_port: Option<u16> = None;
    for tok in raw_tokens {
        let norm = tok.replace('-', ":");
        if let Some((a_s, b_s)) = norm.split_once(':') {
            if let (Ok(start), Ok(end)) = (a_s.trim().parse::<u16>(), b_s.trim().parse::<u16>()) {
                if start > 0 && end >= start {
                    if fallback_port.is_none() {
                        fallback_port = Some(start);
                    }
                    let formatted = format!("{}:{}", start, end);
                    if !ranges.iter().any(|x| x.as_str() == Some(formatted.as_str())) {
                        ranges.push(Value::String(formatted));
                    }
                }
            }
        } else if let Ok(single) = norm.trim().parse::<u16>() {
            if single > 0 && fallback_port.is_none() {
                fallback_port = Some(single);
            }
        }
    }
    let ranges_opt = if ranges.is_empty() {
        None
    } else {
        Some(ranges)
    };
    (ranges_opt, fallback_port)
}

fn collect_wg_addresses(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::String(s) => {
            for part in s.split(',') {
                push_wg_address(out, part);
            }
        }
        Value::Array(items) => {
            for item in items {
                if let Some(s) = item.as_str() {
                    for part in s.split(',') {
                        push_wg_address(out, part);
                    }
                }
            }
        }
        Value::Null => {}
        _ => {}
    }
}

fn sanitize_outbound(outbound: &Value) -> Result<Value, String> {
    let o = outbound
        .as_object()
        .ok_or_else(|| "outbound не является JSON-объектом".to_string())?;
    let raw_type = o
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let typ = match raw_type.as_str() {
        "amneziawg" | "awg" => "wireguard",
        "ss" => "shadowsocks",
        "hy2" => "hysteria2",
        other => other,
    };
    if !matches!(
        typ,
        "vless" | "vmess" | "trojan" | "shadowsocks" | "hysteria" | "hysteria2" | "tuic" | "wireguard"
    ) {
        return Err(if raw_type.is_empty() {
            "не указан тип сервера".to_string()
        } else {
            format!("неподдерживаемый тип сервера «{}»", raw_type)
        });
    }
    let server = o
        .get("server")
        .and_then(nonempty_str)
        .ok_or_else(|| format!("{}: не указан адрес сервера", typ))?;
    let (hy_ports, hy_fallback_port) = if matches!(typ, "hysteria" | "hysteria2") {
        sanitize_server_ports(o)
    } else {
        (None, None)
    };
    let port_opt = o.get("server_port").and_then(loose_u64);
    let mut port: Option<u16> = if let Some(p) = port_opt {
        if p == 0 || p > 65535 {
            if hy_ports.is_none() && hy_fallback_port.is_none() {
                return Err(format!("{}: недопустимый порт {}", typ, p));
            }
            None
        } else {
            Some(p as u16)
        }
    } else if hy_ports.is_none() && hy_fallback_port.is_none() {
        return Err(format!("{}: не указан порт сервера", typ));
    } else {
        None
    };
    if port.is_none() {
        port = hy_fallback_port;
    }

    let mut m = Map::new();
    m.insert("type".into(), Value::String(typ.to_string()));
    m.insert("tag".into(), Value::String("proxy".into()));
    m.insert("server".into(), Value::String(server.clone()));
    if let Some(p) = port {
        m.insert("server_port".into(), json!(p));
    }
    if let Some(ports) = hy_ports {
        m.insert("server_ports".into(), Value::Array(ports));
    }

    if let Some(ct) = o.get("connect_timeout") {
        if let Some(s) = nonempty_str(ct) {
            m.insert("connect_timeout".into(), Value::String(s));
        } else if let Some(n) = loose_u64(ct) {
            if n > 0 {
                m.insert("connect_timeout".into(), Value::String(format!("{}s", n)));
            }
        }
    }
    for key in ["tcp_fast_open", "tcp_multi_path", "udp_fragment", "reuse_addr"] {
        if let Some(b) = o.get(key).and_then(|v| v.as_bool()) {
            if b {
                m.insert(key.to_string(), Value::Bool(true));
            }
        }
    }
    // `bind_interface` и `detour` из недоверенной подписки не переносим:
    // `bind_interface` позволяет привязать outbound к `singbox-tun` (петля) или чужому интерфейсу,
    // а `detour: "direct"` в sing-box 1.12+ вызывает фатальную ошибку запуска.

    match typ {
        "vless" => {
            let uuid = o
                .get("uuid")
                .and_then(nonempty_str)
                .ok_or_else(|| "vless: не указан uuid".to_string())?;
            m.insert("uuid".into(), Value::String(uuid));
            copy_str_field(o, &mut m, "packet_encoding");
            let transport = match o.get("transport") {
                Some(v) if !v.is_null() => sanitize_transport(v)?,
                _ => None,
            };
            let is_quic = transport
                .as_ref()
                .and_then(|tr| tr.get("type"))
                .and_then(|v| v.as_str())
                == Some("quic");
            let tls = o.get("tls").and_then(|v| sanitize_tls(v, !is_quic));
            if is_quic && tls.is_none() {
                return Err("vless: транспорт quic требует включённый TLS".to_string());
            }
            let tls_on = tls.is_some();
            let flow_raw = o
                .get("flow")
                .and_then(nonempty_str)
                .unwrap_or_default()
                .to_ascii_lowercase();
            // sing-box поддерживает flow только для VLESS поверх чистого TCP
            // с TLS/Reality. С ws/grpc/httpupgrade и без TLS flow недопустим.
            if transport.is_none()
                && tls_on
                && matches!(
                    flow_raw.as_str(),
                    "xtls-rprx-vision" | "xtls-rprx-vision-udp443"
                )
            {
                m.insert(
                    "flow".into(),
                    Value::String("xtls-rprx-vision".into()),
                );
            }
            if let Some(t) = tls {
                insert_tls(&mut m, t, &server);
            }
            if let Some(tr) = transport {
                m.insert("transport".into(), tr);
            }
            // sing-box запрещает multiplex одновременно с VLESS flow.
            if !m.contains_key("flow") {
                if let Some(mx) = o.get("multiplex").and_then(sanitize_multiplex) {
                    m.insert("multiplex".into(), mx);
                }
            }
        }
        "vmess" => {
            let uuid = o
                .get("uuid")
                .and_then(nonempty_str)
                .ok_or_else(|| "vmess: не указан uuid".to_string())?;
            m.insert("uuid".into(), Value::String(uuid));
            let sec = o
                .get("security")
                .and_then(nonempty_str)
                .unwrap_or_else(|| "auto".into())
                .to_ascii_lowercase();
            m.insert("security".into(), Value::String(sec));
            if let Some(a) = o.get("alter_id").and_then(loose_u64) {
                m.insert("alter_id".into(), json!(a));
            }
            for key in ["global_padding", "authenticated_length"] {
                if let Some(b) = o.get(key).and_then(|x| x.as_bool()) {
                    m.insert(key.to_string(), Value::Bool(b));
                }
            }
            copy_str_field(o, &mut m, "packet_encoding");
            let transport = match o.get("transport") {
                Some(v) if !v.is_null() => sanitize_transport(v)?,
                _ => None,
            };
            let is_quic = transport
                .as_ref()
                .and_then(|tr| tr.get("type"))
                .and_then(|v| v.as_str())
                == Some("quic");
            let tls = o.get("tls").and_then(|v| sanitize_tls(v, !is_quic));
            if is_quic && tls.is_none() {
                return Err("vmess: транспорт quic требует включённый TLS".to_string());
            }
            if let Some(t) = tls {
                insert_tls(&mut m, t, &server);
            }
            if let Some(tr) = transport {
                m.insert("transport".into(), tr);
            }
            if let Some(mx) = o.get("multiplex").and_then(sanitize_multiplex) {
                m.insert("multiplex".into(), mx);
            }
        }
        "trojan" => {
            let pw = o
                .get("password")
                .and_then(nonempty_str)
                .ok_or_else(|| "trojan: не указан пароль".to_string())?;
            m.insert("password".into(), Value::String(pw));
            let transport = match o.get("transport") {
                Some(v) if !v.is_null() => sanitize_transport(v)?,
                _ => None,
            };
            let is_quic = transport
                .as_ref()
                .and_then(|tr| tr.get("type"))
                .and_then(|v| v.as_str())
                == Some("quic");
            let tls = o.get("tls").and_then(|v| sanitize_tls(v, !is_quic));
            if is_quic && tls.is_none() {
                return Err("trojan: транспорт quic требует включённый TLS".to_string());
            }
            if let Some(t) = tls {
                insert_tls(&mut m, t, &server);
            }
            if let Some(tr) = transport {
                m.insert("transport".into(), tr);
            }
            if let Some(mx) = o.get("multiplex").and_then(sanitize_multiplex) {
                m.insert("multiplex".into(), mx);
            }
        }
        "shadowsocks" => {
            let method = o
                .get("method")
                .and_then(nonempty_str)
                .ok_or_else(|| "shadowsocks: не указан метод шифрования".to_string())?;
            let pw = o
                .get("password")
                .and_then(nonempty_str)
                .ok_or_else(|| "shadowsocks: не указан пароль".to_string())?;
            m.insert("method".into(), Value::String(method));
            m.insert("password".into(), Value::String(pw));
            copy_str_field(o, &mut m, "plugin");
            copy_str_field(o, &mut m, "plugin_opts");
            let mut uot_enabled = false;
            match o.get("udp_over_tcp") {
                Some(Value::Bool(true)) => {
                    m.insert("udp_over_tcp".into(), json!(true));
                    uot_enabled = true;
                }
                Some(Value::Object(uot)) => {
                    if uot.get("enabled").and_then(|x| x.as_bool()).unwrap_or(true) {
                        let mut um = Map::new();
                        um.insert("enabled".into(), json!(true));
                        if let Some(ver) = uot.get("version").and_then(loose_u64) {
                            if ver == 1 || ver == 2 {
                                um.insert("version".into(), json!(ver));
                            }
                        }
                        m.insert("udp_over_tcp".into(), Value::Object(um));
                        uot_enabled = true;
                    }
                }
                _ => {}
            }
            copy_str_field(o, &mut m, "network");
            // В sing-box `udp_over_tcp` несовместим с `multiplex`.
            if !uot_enabled {
                if let Some(mx) = o.get("multiplex").and_then(sanitize_multiplex) {
                    m.insert("multiplex".into(), mx);
                }
            }
        }
        "hysteria" => {
            copy_str_field(o, &mut m, "auth");
            copy_str_field(o, &mut m, "auth_str");
            // Hysteria v1 в sing-box требует up_mbps/down_mbps; при отсутствии
            // в ссылке подставляем разумные значения по умолчанию.
            let up = o
                .get("up_mbps")
                .and_then(loose_u64)
                .filter(|v| *v > 0)
                .unwrap_or(10);
            let down = o
                .get("down_mbps")
                .and_then(loose_u64)
                .filter(|v| *v > 0)
                .unwrap_or(50);
            m.insert("up_mbps".into(), json!(up));
            m.insert("down_mbps".into(), json!(down));
            // В sing-box `hysteria.obfs` — это пароль обфускации (не режим `"xplus"`).
            let obfs_pw = o
                .get("obfs_password")
                .or_else(|| o.get("obfsParam"))
                .and_then(nonempty_str);
            let obfs_raw = o.get("obfs").and_then(|v| match v {
                Value::String(s) => nonempty_str(&Value::String(s.clone())),
                Value::Object(map) => map
                    .get("password")
                    .and_then(nonempty_str)
                    .or_else(|| map.get("type").and_then(nonempty_str)),
                _ => None,
            });
            let obfs_final = match (obfs_raw.as_deref(), obfs_pw) {
                (_, Some(pw)) => Some(pw),
                (Some(raw), None)
                    if !raw.eq_ignore_ascii_case("none") && !raw.eq_ignore_ascii_case("xplus") =>
                {
                    Some(raw.to_string())
                }
                _ => None,
            };
            if let Some(obfs) = obfs_final {
                m.insert("obfs".into(), Value::String(obfs));
            }
            copy_str_field(o, &mut m, "hop_interval");
            let tls = o
                .get("tls")
                .and_then(|v| sanitize_tls(v, false))
                .unwrap_or_else(|| json!({"enabled": true}));
            insert_tls(&mut m, tls, &server);
        }
        "hysteria2" => {
            copy_str_field(o, &mut m, "password");
            if let Some(up) = o.get("up_mbps").and_then(loose_u64).filter(|v| *v > 0) {
                m.insert("up_mbps".into(), json!(up));
            }
            if let Some(down) = o.get("down_mbps").and_then(loose_u64).filter(|v| *v > 0) {
                m.insert("down_mbps".into(), json!(down));
            }
            let obfs_type = match o.get("obfs") {
                Some(Value::Object(map)) => map.get("type").and_then(nonempty_str),
                Some(Value::String(s)) => nonempty_str(&Value::String(s.clone())),
                _ => None,
            };
            if let Some(ot) = obfs_type {
                if !ot.eq_ignore_ascii_case("none") {
                    if !ot.eq_ignore_ascii_case("salamander") {
                        return Err(format!(
                            "hysteria2: неподдерживаемый тип obfs «{}» (sing-box поддерживает salamander)",
                            ot
                        ));
                    }
                    let opw = o
                        .get("obfs")
                        .and_then(|x| x.as_object())
                        .and_then(|x| x.get("password"))
                        .and_then(|v| v.as_str())
                        .or_else(|| o.get("obfs_password").and_then(|v| v.as_str()))
                        .unwrap_or("")
                        .trim();
                    // sing-box 1.14 отклоняет hysteria2 obfs с пустым паролем (`missing obfs password`).
                    if !opw.is_empty() {
                        let mut om = Map::new();
                        om.insert("type".into(), json!("salamander"));
                        om.insert("password".into(), Value::String(opw.to_string()));
                        m.insert("obfs".into(), Value::Object(om));
                    }
                }
            }
            copy_str_field(o, &mut m, "hop_interval");
            copy_str_field(o, &mut m, "network");
            if let Some(b) = o.get("brutal_debug").and_then(|x| x.as_bool()) {
                if b {
                    m.insert("brutal_debug".into(), json!(true));
                }
            }
            let tls = o
                .get("tls")
                .and_then(|v| sanitize_tls(v, false))
                .unwrap_or_else(|| json!({"enabled": true}));
            insert_tls(&mut m, tls, &server);
        }
        "tuic" => {
            let uuid = o
                .get("uuid")
                .and_then(nonempty_str)
                .ok_or_else(|| "tuic: не указан uuid".to_string())?;
            m.insert("uuid".into(), Value::String(uuid));
            if let Some(pw) = o.get("password").and_then(|v| v.as_str()) {
                if !pw.is_empty() {
                    m.insert("password".into(), Value::String(pw.to_string()));
                }
            }
            if let Some(cc) = o.get("congestion_control").and_then(nonempty_str) {
                m.insert(
                    "congestion_control".into(),
                    Value::String(cc.to_ascii_lowercase()),
                );
            }
            if let Some(urm) = o.get("udp_relay_mode").and_then(nonempty_str) {
                m.insert(
                    "udp_relay_mode".into(),
                    Value::String(urm.to_ascii_lowercase()),
                );
            }
            if let Some(b) = o.get("zero_rtt_handshake").and_then(|x| x.as_bool()) {
                if b {
                    m.insert("zero_rtt_handshake".into(), json!(true));
                }
            }
            copy_str_field(o, &mut m, "heartbeat");
            let tls = o
                .get("tls")
                .and_then(|v| sanitize_tls(v, false))
                .unwrap_or_else(|| json!({"enabled": true}));
            insert_tls(&mut m, tls, &server);
        }
        "wireguard" => {
            let private_key = o
                .get("private_key")
                .and_then(nonempty_str)
                .ok_or_else(|| "wireguard: не указан private_key".to_string())?;
            m.insert("private_key".into(), Value::String(private_key));
            if let Some(pk) = o
                .get("peer_public_key")
                .or_else(|| o.get("public_key"))
                .and_then(nonempty_str)
            {
                m.insert("peer_public_key".into(), Value::String(pk));
            }
            if let Some(psk) = o
                .get("pre_shared_key")
                .or_else(|| o.get("preshared_key"))
                .or_else(|| o.get("psk"))
                .and_then(nonempty_str)
            {
                m.insert("pre_shared_key".into(), Value::String(psk));
            }
            let mut addrs: Vec<String> = Vec::new();
            // `allowed_ip` — это маршрутизируемые подсети пира (`0.0.0.0/0`), а не локальный адрес интерфейса.
            for key in ["local_address", "address", "ip"] {
                if let Some(v) = o.get(key) {
                    collect_wg_addresses(v, &mut addrs);
                }
            }
            if addrs.is_empty() {
                addrs.push("172.16.0.2/32".into());
            }
            m.insert("local_address".into(), json!(addrs));
            if let Some(mtu) = o.get("mtu").and_then(loose_u64).filter(|v| *v > 0 && *v <= 65535) {
                m.insert("mtu".into(), json!(mtu));
            }
            if let Some(res) = o.get("reserved") {
                let mut nums: Vec<u8> = Vec::new();
                match res {
                    Value::Array(items) => {
                        let mut ok = true;
                        for item in items {
                            if let Some(n) = loose_u64(item).filter(|v| *v <= 255) {
                                nums.push(n as u8);
                            } else {
                                ok = false;
                                break;
                            }
                        }
                        if !ok {
                            nums.clear();
                        }
                    }
                    Value::String(s) => {
                        if let Some(parsed) = parse_reserved(s) {
                            nums = parsed;
                        }
                    }
                    _ => {}
                }
                // sing-box WireGuard требует ровно 3 байта в `reserved`.
                if nums.len() == 3 {
                    m.insert("reserved".into(), json!(nums));
                }
            }
            for key in AWG_FIELDS {
                if let Some(v) = o.get(*key).and_then(loose_u64) {
                    m.insert((*key).to_string(), json!(v));
                }
            }
        }
        _ => {}
    }
    Ok(Value::Object(m))
}

fn build_tls(
    enabled: bool,
    server_name: &str,
    insecure: bool,
    alpn: Option<Vec<Value>>,
    fp: &str,
    security: &str,
    parts: &UriParts,
) -> Value {
    let mut tls = Map::new();
    tls.insert("enabled".into(), json!(enabled));
    if !server_name.is_empty() {
        tls.insert("server_name".into(), Value::String(server_name.into()));
    }
    if insecure {
        tls.insert("insecure".into(), json!(true));
    }
    if let Some(alpn) = alpn {
        tls.insert("alpn".into(), Value::Array(alpn));
    }
    let mut fp_use = fp.to_string();
    if security.eq_ignore_ascii_case("reality") {
        let pbk = q(parts, "pbk");
        if !pbk.is_empty() {
            let mut r = Map::new();
            r.insert("enabled".into(), json!(true));
            r.insert("public_key".into(), Value::String(pbk.into()));
            r.insert("short_id".into(), Value::String(q(parts, "sid").into()));
            // sing-box (включая 1.14.x) не знает поля `spider_x` из Xray/
            // Happ-подписок: строгий JSON-декодер падает с
            // `unknown field "spider_x"` и ядро не стартует. В sing-box
            // spiderX не настраивается — параметр намеренно не выводим.
            tls.insert("reality".into(), Value::Object(r));
            if fp_use.is_empty() {
                fp_use = "chrome".into();
            }
        }
    }
    if !fp_use.is_empty() {
        let mut utls = Map::new();
        utls.insert("enabled".into(), json!(true));
        utls.insert("fingerprint".into(), Value::String(fp_use));
        tls.insert("utls".into(), Value::Object(utls));
    }
    Value::Object(tls)
}

fn build_transport(typ: &str, parts: &UriParts) -> Option<Value> {
    let typ = typ.to_ascii_lowercase();
    let path = q(parts, "path");
    let host = q(parts, "host");
    let service = q(parts, "serviceName");
    let header_type = q(parts, "headerType").to_ascii_lowercase();
    if typ == "ws" || typ == "websocket" {
        let mut tr = Map::new();
        tr.insert("type".into(), json!("ws"));
        tr.insert(
            "path".into(),
            Value::String(if path.is_empty() { "/".into() } else { path.into() }),
        );
        if !host.is_empty() {
            let mut headers = Map::new();
            headers.insert("Host".into(), Value::String(host.into()));
            tr.insert("headers".into(), Value::Object(headers));
        }
        if let Ok(ed) = q(parts, "ed").parse::<u64>() {
            if ed > 0 {
                tr.insert("max_early_data".into(), json!(ed));
                tr.insert(
                    "early_data_header_name".into(),
                    Value::String("Sec-WebSocket-Protocol".into()),
                );
            }
        }
        return Some(Value::Object(tr));
    }
    if typ == "grpc" || typ == "gun" {
        let mut tr = Map::new();
        tr.insert("type".into(), json!("grpc"));
        tr.insert(
            "service_name".into(),
            Value::String(if !service.is_empty() { service.into() } else { path.into() }),
        );
        return Some(Value::Object(tr));
    }
    if typ == "http" || typ == "h2" {
        let mut tr = Map::new();
        tr.insert("type".into(), json!("http"));
        if !host.is_empty() {
            tr.insert("host".into(), json!([host]));
        }
        tr.insert(
            "path".into(),
            Value::String(if path.is_empty() { "/".into() } else { path.into() }),
        );
        return Some(Value::Object(tr));
    }
    if typ == "httpupgrade" {
        let mut tr = Map::new();
        tr.insert("type".into(), json!("httpupgrade"));
        if !host.is_empty() {
            tr.insert("host".into(), Value::String(host.into()));
        }
        tr.insert(
            "path".into(),
            Value::String(if path.is_empty() { "/".into() } else { path.into() }),
        );
        return Some(Value::Object(tr));
    }
    if typ == "quic" {
        return Some(json!({"type": "quic"}));
    }
    if (typ == "tcp" || typ == "raw" || typ.is_empty()) && header_type == "http" {
        let mut tr = Map::new();
        tr.insert("type".into(), json!("http"));
        if !host.is_empty() {
            tr.insert("host".into(), json!([host]));
        }
        tr.insert(
            "path".into(),
            Value::String(if path.is_empty() { "/".into() } else { path.into() }),
        );
        return Some(Value::Object(tr));
    }
    if typ == "tcp" || typ == "raw" || typ.is_empty() {
        return None;
    }
    // Неизвестный/неподдерживаемый транспорт не выбрасываем молча (иначе
    // получится «голый» TCP к серверу, который слушает xhttp/kcp и т.п.), а
    // сохраняем маркер: при сборке конфига будет понятная ошибка.
    let mut tr = Map::new();
    tr.insert("type".into(), Value::String(typ));
    if !path.is_empty() {
        tr.insert("path".into(), Value::String(path.into()));
    }
    if !host.is_empty() {
        tr.insert("host".into(), Value::String(host.into()));
    }
    Some(Value::Object(tr))
}

/// Очищает имя сервера от эмодзи-флагов (пар Regional Indicator U+1F1E6..=U+1F1FF),
/// прочих эмодзи, пиктограмм и символов, отсутствующих в IBM Plex Mono (`??`).
/// Оставляет только буквы (латиница/кириллица), цифры, пробелы и базовую пунктуацию
/// `( ) [ ] - _ . / : , + &`, схлопывая повторные пробелы и обрезая края.
pub fn clean_server_name(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_space = true; // сразу обрезаем ведущие пробелы
    for ch in raw.chars() {
        let keep = ch.is_ascii_alphanumeric()
            || ('\u{0400}'..='\u{04FF}').contains(&ch)
            || matches!(
                ch,
                '(' | ')' | '[' | ']' | '-' | '_' | '.' | '/' | ':' | ',' | '+' | '&' | '\'' | '№'
            );
        if keep {
            out.push(ch);
            prev_space = false;
        } else if ch.is_whitespace() && !prev_space {
            out.push(' ');
            prev_space = true;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

fn make_server(typ: &str, name: &str, host: &str, port: u16, ob: Map<String, Value>) -> VpnServer {
    // Все источники (URI, Clash YAML, sing-box JSON) проходят через единый
    // нормализатор схемы: убираем неизвестные sing-box поля вроде
    // `tls.reality.spider_x`, чиним flow/транспорт/multiplex и типы полей.
    let raw = Value::Object(ob);
    let mut ob = match sanitize_outbound(&raw) {
        Ok(Value::Object(m)) => m,
        // Ошибку (неподдерживаемый транспорт и т.п.) сохраняем как есть:
        // она всплывёт понятным сообщением при сборке конфига.
        _ => match raw {
            Value::Object(m) => m,
            _ => Map::new(),
        },
    };
    let typ_clean = ob
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or(typ)
        .to_string();
    let host_clean = ob
        .get("server")
        .and_then(|v| v.as_str())
        .unwrap_or(host)
        .to_string();
    ob.insert("tag".into(), Value::String("proxy".into()));
    let cleaned_name = clean_server_name(name);
    VpnServer {
        name: if cleaned_name.is_empty() {
            format!("{} {}:{}", typ_clean, host_clean, port)
        } else {
            cleaned_name
        },
        typ: typ_clean,
        host: host_clean,
        port,
        outbound_json: Value::Object(ob).to_string(),
        ping_ms: -1,
    }
}

fn parse_vless(link: &str) -> Option<VpnServer> {
    let p = parse_uri(link, "vless://")?;
    if p.host.is_empty() || p.port == 0 || p.userinfo.trim().is_empty() {
        return None;
    }
    let security = qsecurity(&p);
    let typ = {
        let t = q(&p, "type");
        if t.is_empty() { "tcp" } else { t }
    };
    let tls_enabled = matches!(security.as_str(), "tls" | "reality" | "xtls");
    let mut sni = q(&p, "sni");
    if sni.is_empty() {
        sni = q(&p, "peer");
    }
    if sni.is_empty() {
        sni = q(&p, "host").split(',').next().map(str::trim).unwrap_or("");
    }
    if sni.is_empty() {
        sni = &p.host;
    }
    let mut ob = make_outbound("vless", &p.host, p.port);
    ob.insert("uuid".into(), Value::String(p.userinfo.clone()));
    let flow = q(&p, "flow");
    if !flow.is_empty() {
        ob.insert("flow".into(), Value::String(flow.into()));
    }
    if tls_enabled {
        ob.insert(
            "tls".into(),
            build_tls(
                true,
                sni,
                qinsecure(&p),
                qlist(&p, "alpn"),
                q(&p, "fp"),
                &security,
                &p,
            ),
        );
    }
    if let Some(tr) = build_transport(typ, &p) {
        ob.insert("transport".into(), tr);
    }
    Some(make_server("vless", &p.fragment, &p.host, p.port, ob))
}

fn parse_trojan(link: &str) -> Option<VpnServer> {
    let p = parse_uri(link, "trojan://")?;
    if p.host.is_empty() || p.port == 0 || p.userinfo.trim().is_empty() {
        return None;
    }
    let security = qsecurity(&p);
    let typ = {
        let t = q(&p, "type");
        if t.is_empty() { "tcp" } else { t }
    };
    let tls_enabled = security != "none";
    let mut sni = q(&p, "sni");
    if sni.is_empty() {
        sni = q(&p, "peer");
    }
    if sni.is_empty() {
        sni = q(&p, "host").split(',').next().map(str::trim).unwrap_or("");
    }
    if sni.is_empty() {
        sni = &p.host;
    }
    let mut ob = make_outbound("trojan", &p.host, p.port);
    ob.insert("password".into(), Value::String(p.userinfo.clone()));
    if tls_enabled {
        ob.insert(
            "tls".into(),
            build_tls(
                true,
                sni,
                qinsecure(&p),
                qlist(&p, "alpn"),
                q(&p, "fp"),
                &security,
                &p,
            ),
        );
    }
    if let Some(tr) = build_transport(typ, &p) {
        ob.insert("transport".into(), tr);
    }
    Some(make_server("trojan", &p.fragment, &p.host, p.port, ob))
}

fn jstr(v: &Value, key: &str) -> String {
    match v.get(key) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => b.to_string(),
        _ => String::new(),
    }
}

fn jint(v: &Value, key: &str, def: i64) -> i64 {
    match v.get(key) {
        Some(Value::Number(n)) => n.as_i64().unwrap_or(def),
        Some(Value::String(s)) => s.parse::<i64>().unwrap_or(def),
        _ => def,
    }
}

fn parse_vmess(link: &str) -> Option<VpnServer> {
    if !starts_ci(link, "vmess://") {
        return None;
    }
    let b64 = &link["vmess://".len()..];
    let b64 = b64.split('#').next().unwrap_or(b64);
    let json_text = try_base64_text(b64)?;
    let v: Value = serde_json::from_str(&json_text).ok()?;
    let host = jstr(&v, "add");
    let port_i = jint(&v, "port", 0);
    let port = u16::try_from(port_i).ok().filter(|p| *p > 0)?;
    let id = jstr(&v, "id");
    if host.is_empty() || id.is_empty() {
        return None;
    }
    let mut ob = make_outbound("vmess", &host, port);
    ob.insert("uuid".into(), Value::String(id));
    let scy = {
        let s = jstr(&v, "scy");
        if s.is_empty() { "auto".into() } else { s }
    };
    ob.insert("security".into(), Value::String(scy));
    ob.insert("alter_id".into(), json!(jint(&v, "aid", 0).max(0)));
    let net = jstr(&v, "net").to_ascii_lowercase();
    let header_type = jstr(&v, "type").to_ascii_lowercase();
    let tls_flag = jstr(&v, "tls").to_ascii_lowercase();
    let sni = jstr(&v, "sni");
    let host_header = jstr(&v, "host");
    let path = jstr(&v, "path");
    let mut fake_q = Vec::new();
    fake_q.push(("path".into(), path.clone()));
    fake_q.push(("host".into(), host_header.clone()));
    fake_q.push(("serviceName".into(), path.clone()));
    let fake_parts = UriParts {
        userinfo: String::new(),
        host: host.clone(),
        port,
        fragment: String::new(),
        query: fake_q,
    };
    if matches!(tls_flag.as_str(), "tls" | "true" | "1" | "yes") || !sni.is_empty() {
        let server_name = if !sni.is_empty() {
            sni.clone()
        } else if !host_header.is_empty() {
            host_header.clone()
        } else {
            host.clone()
        };
        let alpn = {
            let raw = jstr(&v, "alpn");
            if raw.is_empty() {
                None
            } else {
                Some(raw.split(',').map(|x| Value::String(x.trim().into())).collect())
            }
        };
        ob.insert(
            "tls".into(),
            build_tls(true, &server_name, false, alpn, &jstr(&v, "fp"), "", &fake_parts),
        );
    }
    let tr = if net.is_empty() || net == "tcp" || net == "raw" {
        if header_type == "http" {
            build_transport("http", &fake_parts)
        } else {
            None
        }
    } else if net == "h2" || net == "http" {
        build_transport("http", &fake_parts)
    } else {
        // ws / grpc / httpupgrade / quic; неизвестный транспорт вернётся
        // маркером и даст понятную ошибку при сборке конфига.
        build_transport(&net, &fake_parts)
    };
    if let Some(tr) = tr {
        ob.insert("transport".into(), tr);
    }
    Some(make_server("vmess", &jstr(&v, "ps"), &host, port, ob))
}

fn parse_ss(link: &str) -> Option<VpnServer> {
    if !starts_ci(link, "ss://") {
        return None;
    }
    let body = &link["ss://".len()..];
    let (body, frag) = match body.split_once('#') {
        Some((a, b)) => (a, pct_decode(b, false)),
        None => (body, String::new()),
    };
    let (body, query) = match body.split_once('?') {
        Some((a, b)) => (a, b),
        None => (body, ""),
    };
    let (userinfo, hostport) = match body.rsplit_once('@') {
        Some((u, h)) => {
            let mut u = pct_decode(u, false);
            if !u.contains(':') {
                if let Some(dec) = try_base64_text(&u) {
                    if dec.contains(':') {
                        u = dec;
                    }
                }
            }
            let h = h.split_once('/').map_or(h, |(hp, _)| hp);
            (u, h.to_string())
        }
        None => {
            let body_dec = pct_decode(body, false);
            let dec = try_base64_text(&body_dec)?;
            let (u, h) = dec.rsplit_once('@')?;
            let h = h.split_once('/').map_or(h, |(hp, _)| hp);
            (u.to_string(), h.to_string())
        }
    };
    let (method, password) = userinfo.split_once(':')?;
    if method.is_empty() || password.is_empty() {
        return None;
    }
    let (host, port) = split_host_port(&hostport, 443)?;
    if host.is_empty() || port == 0 {
        return None;
    }
    let mut ob = make_outbound("shadowsocks", &host, port);
    ob.insert("method".into(), Value::String(method.into()));
    ob.insert("password".into(), Value::String(password.into()));
    let qv = parse_query(query);
    let plugin = qv
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("plugin"))
        .map(|(_, v)| v.clone())
        .unwrap_or_default();
    if !plugin.is_empty() {
        let (mut pname, popts) = match plugin.split_once(';') {
            Some((a, b)) => (a.to_string(), b.to_string()),
            None => (plugin.clone(), String::new()),
        };
        if pname == "simple-obfs" {
            pname = "obfs-local".into();
        }
        ob.insert("plugin".into(), Value::String(pname));
        if !popts.is_empty() {
            ob.insert("plugin_opts".into(), Value::String(popts));
        }
    }
    Some(make_server("shadowsocks", &frag, &host, port, ob))
}

fn parse_hy2(link: &str) -> Option<VpnServer> {
    let scheme = if starts_ci(link, "hysteria2://") {
        "hysteria2://"
    } else {
        "hy2://"
    };
    let p = parse_uri(link, scheme)?;
    if p.host.is_empty() || p.port == 0 {
        return None;
    }
    let mut ob = make_outbound("hysteria2", &p.host, p.port);
    if !p.userinfo.is_empty() {
        ob.insert("password".into(), Value::String(p.userinfo.clone()));
    }
    let mut sni = q(&p, "sni");
    if sni.is_empty() {
        sni = q(&p, "peer");
    }
    if sni.is_empty() {
        sni = &p.host;
    }
    // QUIC-исходящий (hysteria2) в sing-box не поддерживает uTLS/Reality.
    ob.insert(
        "tls".into(),
        build_tls(true, sni, qinsecure(&p), qlist(&p, "alpn"), "", "", &p),
    );
    let obfs = q(&p, "obfs");
    if !obfs.is_empty() && !obfs.eq_ignore_ascii_case("none") {
        let mut opw = q(&p, "obfs-password");
        if opw.is_empty() {
            opw = q(&p, "obfs_password");
        }
        if !opw.trim().is_empty() {
            let mut o = Map::new();
            o.insert("type".into(), Value::String(obfs.into()));
            o.insert("password".into(), Value::String(opw.trim().into()));
            ob.insert("obfs".into(), Value::Object(o));
        }
    }
    Some(make_server("hysteria2", &p.fragment, &p.host, p.port, ob))
}

/// Hysteria v1 (`hysteria://host:port?auth=...&upmbps=...&downmbps=...`).
/// Генерирует sing-box outbound типа `hysteria` (не путать с `hysteria2`).
fn parse_hysteria(link: &str) -> Option<VpnServer> {
    let p = parse_uri(link, "hysteria://")?;
    if p.host.is_empty() || p.port == 0 {
        return None;
    }
    let mut ob = make_outbound("hysteria", &p.host, p.port);
    let mut auth = q(&p, "auth").to_string();
    if auth.is_empty() {
        auth = p.userinfo.clone();
    }
    if !auth.is_empty() {
        ob.insert("auth_str".into(), Value::String(auth));
    }
    // `protocol` из hysteria:// (udp/faketcp/wechat-video) — поле Xray-клиента;
    // в схеме sing-box 1.14 у outbound `hysteria` такого поля нет (строгий
    // декодер падает с unknown field), поэтому не переносим.
    for (param, field) in [
        ("upmbps", "up_mbps"),
        ("up_mbps", "up_mbps"),
        ("up", "up_mbps"),
        ("downmbps", "down_mbps"),
        ("down_mbps", "down_mbps"),
        ("down", "down_mbps"),
    ] {
        let raw = q(&p, param);
        if raw.is_empty() {
            continue;
        }
        // Допускаем значения вида "100" и "100 Mbps".
        let num = raw
            .trim()
            .trim_end_matches(|c: char| c.is_ascii_alphabetic() || c == ' ')
            .trim();
        if let Ok(v) = num.parse::<u64>() {
            if v > 0 {
                ob.insert(field.into(), json!(v));
            }
        }
    }
    // В Hysteria v1 `obfsParam`/`obfs-password` — пароль обфускации, а `obfs=xplus` — режим.
    let mut obfs_pw = q(&p, "obfsParam");
    if obfs_pw.is_empty() {
        obfs_pw = q(&p, "obfs-password");
    }
    if obfs_pw.is_empty() {
        obfs_pw = q(&p, "obfs_password");
    }
    let obfs = q(&p, "obfs");
    if !obfs_pw.is_empty() {
        ob.insert("obfs".into(), Value::String(obfs_pw.into()));
    } else if !obfs.is_empty()
        && !obfs.eq_ignore_ascii_case("none")
        && !obfs.eq_ignore_ascii_case("xplus")
    {
        ob.insert("obfs".into(), Value::String(obfs.into()));
    }
    let mut sni = q(&p, "peer");
    if sni.is_empty() {
        sni = q(&p, "sni");
    }
    if sni.is_empty() {
        sni = &p.host;
    }
    ob.insert(
        "tls".into(),
        build_tls(true, sni, qinsecure(&p), qlist(&p, "alpn"), "", "", &p),
    );
    Some(make_server("hysteria", &p.fragment, &p.host, p.port, ob))
}

fn parse_reserved(raw: &str) -> Option<Vec<u8>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let tokens: Vec<&str> = trimmed
        .split(|c: char| c == ',' || c == '-' || c == ' ' || c == ':' || c == ';')
        .map(str::trim)
        .filter(|x| !x.is_empty())
        .collect();
    if tokens.len() == 3 {
        let mut parts = Vec::with_capacity(3);
        let mut all_ok = true;
        for t in tokens {
            let v = t.parse::<u8>().ok().or_else(|| {
                t.strip_prefix("0x")
                    .or_else(|| t.strip_prefix("0X"))
                    .and_then(|h| u8::from_str_radix(h, 16).ok())
            });
            if let Some(b) = v {
                parts.push(b);
            } else {
                all_ok = false;
                break;
            }
        }
        if all_ok {
            return Some(parts);
        }
    }
    // Некоторые панели отдают reserved как base64 (например `AQID` → [1,2,3]).
    if let Some(bytes) = b64_decode(trimmed) {
        if bytes.len() == 3 {
            return Some(bytes);
        }
    }
    None
}

fn parse_wg_addresses(parts: &UriParts) -> Vec<String> {
    let mut out = Vec::new();
    for key in ["address", "local_address", "ip"] {
        for raw in q_all(parts, key) {
            for item in raw.split(',') {
                push_wg_address(&mut out, item);
            }
        }
    }
    if out.is_empty() {
        out.push("172.16.0.2/32".to_string());
    }
    out
}

/// WireGuard и AmneziaWG (`wireguard://` / `wg://`).
///
/// Поддерживаются оба распространённых формата: приватный ключ в userinfo
/// (`wireguard://<private-key>@host:port?public_key=...`) и в query
/// (`wireguard://host:port?private_key=...&peer_public_key=...`).
/// Параметры обфускации AmneziaWG (`jc`, `jmin`, `jmax`, `s1`, `s2`,
/// `h1`-`h4`) переносятся в outbound без потерь.
fn parse_wireguard(link: &str) -> Option<VpnServer> {
    let (scheme, default_port) = if starts_ci(link, "wireguard://") {
        ("wireguard://", 51820u16)
    } else if starts_ci(link, "wg://") {
        ("wg://", 51820u16)
    } else {
        return None;
    };
    let p = parse_uri_default(link, scheme, default_port)?;
    if p.host.is_empty() {
        return None;
    }
    let private_key = {
        let u = p.userinfo.trim();
        if !u.is_empty() {
            u.to_string()
        } else {
            let s = q(&p, "private_key");
            if s.is_empty() {
                q(&p, "privatekey").to_string()
            } else {
                s.to_string()
            }
        }
    };
    if private_key.is_empty() {
        return None;
    }
    let peer_public = {
        let mut v = String::new();
        for key in [
            "peer_public_key",
            "public_key",
            "publickey",
            "pubkey",
            "peer_pubkey",
        ] {
            let s = q(&p, key);
            if !s.is_empty() {
                v = s.to_string();
                break;
            }
        }
        v
    };

    let mut ob = make_outbound("wireguard", &p.host, p.port);
    ob.insert("private_key".into(), Value::String(private_key));
    if !peer_public.is_empty() {
        ob.insert("peer_public_key".into(), Value::String(peer_public));
    }
    for key in ["pre_shared_key", "preshared_key", "psk"] {
        let s = q(&p, key);
        if !s.is_empty() {
            ob.insert("pre_shared_key".into(), Value::String(s.to_string()));
            break;
        }
    }
    let addresses = parse_wg_addresses(&p);
    ob.insert("local_address".into(), json!(addresses));
    let mtu = q(&p, "mtu");
    if let Ok(v) = mtu.parse::<u32>() {
        if v > 0 {
            ob.insert("mtu".into(), json!(v));
        }
    }
    for key in ["reserved", "reserved_bytes"] {
        let raw = q(&p, key);
        if !raw.is_empty() {
            if let Some(bytes) = parse_reserved(raw) {
                ob.insert("reserved".into(), json!(bytes));
            }
        }
    }

    // AmneziaWG: параметры обфускации кладём в тот же outbound `wireguard`,
    // чтобы JSON оставался совместимым с sing-box и его AWG-сборками.
    for key in ["jc", "jmin", "jmax", "s1", "s2", "h1", "h2", "h3", "h4"] {
        let raw = q(&p, key);
        if raw.is_empty() {
            continue;
        }
        if let Ok(v) = raw.trim().parse::<u64>() {
            ob.insert(key.into(), json!(v));
        }
    }
    Some(make_server("wireguard", &p.fragment, &p.host, p.port, ob))
}

fn parse_tuic(link: &str) -> Option<VpnServer> {
    let p = parse_uri(link, "tuic://")?;
    if p.host.is_empty() || p.port == 0 {
        return None;
    }
    let (uuid, password) = match p.userinfo.split_once(':') {
        Some((u, pw)) => (u, pw),
        None => (p.userinfo.as_str(), ""),
    };
    if uuid.is_empty() {
        return None;
    }
    let mut ob = make_outbound("tuic", &p.host, p.port);
    ob.insert("uuid".into(), Value::String(uuid.into()));
    if !password.is_empty() {
        ob.insert("password".into(), Value::String(password.into()));
    }
    let cc = q(&p, "congestion_control");
    if !cc.is_empty() {
        ob.insert("congestion_control".into(), Value::String(cc.into()));
    }
    let urm = q(&p, "udp_relay_mode");
    if !urm.is_empty() {
        ob.insert("udp_relay_mode".into(), Value::String(urm.into()));
    }
    if qbool(&p, "reduce_rtt") || qbool(&p, "zero_rtt_handshake") {
        ob.insert("zero_rtt_handshake".into(), json!(true));
    }
    let hb = q(&p, "heartbeat");
    if !hb.is_empty() {
        ob.insert("heartbeat".into(), Value::String(hb.into()));
    }
    let mut sni = q(&p, "sni");
    if sni.is_empty() {
        sni = &p.host;
    }
    let alpn = qlist(&p, "alpn").unwrap_or_else(|| vec![Value::String("h3".into())]);
    let mut tls = build_tls(true, sni, qinsecure(&p), Some(alpn), "", "", &p);
    if qbool(&p, "disable_sni") {
        if let Value::Object(ref mut m) = tls {
            m.insert("disable_sni".into(), json!(true));
        }
    }
    ob.insert("tls".into(), tls);
    Some(make_server("tuic", &p.fragment, &p.host, p.port, ob))
}

fn starts_ci(s: &str, prefix: &str) -> bool {
    // Byte-wise comparison: never slices `s` by a char boundary, so arbitrary
    // non-ASCII input (e.g. pasted Cyrillic text) cannot trigger a panic.
    s.as_bytes()
        .get(..prefix.len())
        .map_or(false, |b| b.eq_ignore_ascii_case(prefix.as_bytes()))
}

fn parse_singbox_endpoint(item: &Value, out: &mut Vec<VpnServer>) {
    let Some(ep) = item.as_object() else {
        return;
    };
    let typ = ep
        .get("type")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if !matches!(typ.as_str(), "wireguard" | "amneziawg" | "awg") {
        return;
    }
    let Some(peer) = ep
        .get("peers")
        .and_then(|x| x.as_array())
        .and_then(|a| a.first())
        .and_then(|x| x.as_object())
    else {
        return;
    };
    let host = peer
        .get("address")
        .and_then(nonempty_str)
        .unwrap_or_default();
    let port = peer
        .get("port")
        .and_then(loose_u64)
        .and_then(|p| u16::try_from(p).ok())
        .unwrap_or(0);
    if host.is_empty() || port == 0 {
        return;
    }
    let mut ob = make_outbound("wireguard", &host, port);
    if let Some(pk) = ep.get("private_key").and_then(nonempty_str) {
        ob.insert("private_key".into(), Value::String(pk));
    } else {
        return;
    }
    if let Some(pubk) = peer.get("public_key").and_then(nonempty_str) {
        ob.insert("peer_public_key".into(), Value::String(pubk));
    }
    if let Some(psk) = peer.get("pre_shared_key").and_then(nonempty_str) {
        ob.insert("pre_shared_key".into(), Value::String(psk));
    }
    if let Some(addr) = ep.get("address") {
        ob.insert("local_address".into(), addr.clone());
    }
    if let Some(mtu) = ep.get("mtu").and_then(loose_u64) {
        if mtu > 0 {
            ob.insert("mtu".into(), json!(mtu));
        }
    }
    if let Some(res) = peer.get("reserved") {
        ob.insert("reserved".into(), res.clone());
    }
    let name = ep.get("tag").and_then(|x| x.as_str()).unwrap_or("");
    out.push(make_server("wireguard", name, &host, port, ob));
}

fn parse_singbox(v: &Value, out: &mut Vec<VpnServer>) {
    let mut handled = false;
    if let Some(arr) = v.get("endpoints").and_then(|x| x.as_array()) {
        handled = true;
        for item in arr {
            parse_singbox_endpoint(item, out);
        }
    }
    if let Some(arr) = v.get("outbounds").and_then(|x| x.as_array()) {
        handled = true;
        for item in arr {
            parse_singbox_outbound(item, out);
        }
    }
    if handled {
        return;
    }
    // JSON может содержать только сам outbound-объект с type/server.
    if v.get("type").is_some() && v.get("server").is_some() {
        parse_singbox_outbound(v, out);
    }
}

fn parse_singbox_outbound(item: &Value, out: &mut Vec<VpnServer>) {
    let ob = match item.as_object() {
        Some(o) => o,
        None => return,
    };
    let typ = ob
        .get("type")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if !matches!(
        typ.as_str(),
        "vless"
            | "vmess"
            | "trojan"
            | "shadowsocks"
            | "hysteria"
            | "hysteria2"
            | "tuic"
            | "wireguard"
            | "amneziawg"
            | "awg"
    ) {
        return;
    }
    let typ = if typ == "amneziawg" || typ == "awg" {
        "wireguard".to_string()
    } else {
        typ
    };
    let host = ob
        .get("server")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    // `server_port` в sing-box JSON — число; на всякий случай принимаем и
    // строку (некоторые панели отдают её как "443").
    let mut port = ob
        .get("server_port")
        .and_then(loose_u64)
        .and_then(|n| u16::try_from(n).ok())
        .unwrap_or(0);
    let (hy_ports, hy_fallback_port) = if matches!(typ.as_str(), "hysteria" | "hysteria2") {
        sanitize_server_ports(ob)
    } else {
        (None, None)
    };
    if port == 0 {
        if let Some(fp) = hy_fallback_port {
            port = fp;
        }
    }
    let has_hy_ports = hy_ports.is_some();
    if host.is_empty() || (port == 0 && !has_hy_ports) {
        return;
    }
    let mut clone = ob.clone();
    // Сохраняем все параметры TLS/Reality/transport/AmneziaWG как есть, но тег
    // нормализуем для sing-box конфига и тип приводим к нижнему регистру.
    clone.insert("type".into(), Value::String(typ.clone()));
    if port > 0 {
        clone.insert("server_port".into(), json!(port));
    }
    clone.insert("tag".into(), Value::String("proxy".into()));
    let name = ob.get("tag").and_then(|x| x.as_str()).unwrap_or("");
    let server_typ = typ;
    out.push(make_server(&server_typ, name, &host, port, clone));
}

fn unique_servers(mut items: Vec<VpnServer>) -> Vec<VpnServer> {
    let mut seen: HashSet<(String, String, u16, String)> = HashSet::with_capacity(items.len());
    let mut used_names: HashSet<String> = HashSet::with_capacity(items.len());
    let mut out = Vec::with_capacity(items.len());
    for mut s in items.drain(..) {
        let key = (s.typ.clone(), s.host.clone(), s.port, s.outbound_json.clone());
        if !seen.insert(key) {
            continue;
        }
        let cleaned = clean_server_name(&s.name);
        let base = if cleaned.is_empty() {
            format!("{} {}:{}", s.typ, s.host, s.port)
        } else {
            cleaned
        };
        let mut candidate = base.clone();
        let mut idx = 2usize;
        while !used_names.insert(candidate.to_ascii_lowercase()) {
            candidate = format!("{} ({})", base, idx);
            idx += 1;
        }
        s.name = candidate;
        out.push(s);
    }
    out
}

// ---------------------------------------------------------------------------
// Clash Meta / Mihomo YAML (минимальный встроенный парсер подмножества YAML)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum Yaml {
    Null,
    Scalar(String),
    Seq(Vec<Yaml>),
    Map(Vec<(String, Yaml)>),
}

impl Yaml {
    fn get(&self, key: &str) -> Option<&Yaml> {
        let Yaml::Map(entries) = self else {
            return None;
        };
        entries
            .iter()
            .find(|(k, _)| k == key)
            .or_else(|| {
                entries
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(key))
            })
            .map(|(_, v)| v)
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Yaml::Scalar(s) if !s.is_empty() => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_bool(&self) -> bool {
        match self {
            Yaml::Scalar(s) => matches!(
                s.trim().to_ascii_lowercase().as_str(),
                "true" | "yes" | "on" | "1"
            ),
            _ => false,
        }
    }

    fn as_i64(&self) -> Option<i64> {
        match self {
            Yaml::Scalar(s) => s.trim().parse::<i64>().ok(),
            _ => None,
        }
    }

    fn as_list(&self) -> &[Yaml] {
        match self {
            Yaml::Seq(v) => v.as_slice(),
            _ => &[],
        }
    }
}

struct YLine {
    indent: usize,
    text: String,
}

fn is_yaml_quote_boundary(prev: Option<char>) -> bool {
    matches!(prev, None | Some(' ' | '\t' | ':' | ',' | '[' | '{'))
}

fn strip_yaml_comment(line: &str) -> String {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut prev: Option<char> = None;
    for (i, ch) in line.char_indices() {
        if let Some(q) = quote {
            if q == '"' && escaped {
                escaped = false;
            } else if q == '"' && ch == '\\' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
            prev = Some(ch);
            continue;
        }
        match ch {
            '"' | '\'' if is_yaml_quote_boundary(prev) => {
                quote = Some(ch);
                escaped = false;
            }
            '#' if prev.map_or(true, |c| c.is_whitespace()) => {
                return line[..i].trim_end().to_string();
            }
            _ => {}
        }
        prev = Some(ch);
    }
    line.trim_end().to_string()
}

fn yaml_preprocess(content: &str) -> Vec<YLine> {
    let mut lines = Vec::new();
    for raw in content.lines() {
        if raw.trim().is_empty() {
            continue;
        }
        let mut indent = 0usize;
        for ch in raw.chars() {
            match ch {
                ' ' => indent += 1,
                '\t' => indent += 2,
                _ => break,
            }
        }
        let text = strip_yaml_comment(raw.trim());
        if text.is_empty() || text == "---" || text == "..." {
            continue;
        }
        lines.push(YLine { indent, text });
    }
    lines
}

/// Делит строку `key: value` на ключ и значение (двоеточие вне кавычек и вне `{}`/`[]`,
/// после которого идёт пробел или конец строки; `http://` ключом не считается).
fn split_yaml_kv(s: &str) -> Option<(String, String)> {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut depth = 0i32;
    let mut prev: Option<char> = None;
    let chars: Vec<char> = s.chars().collect();
    for (i, &ch) in chars.iter().enumerate() {
        if let Some(q) = quote {
            if q == '"' && escaped {
                escaped = false;
            } else if q == '"' && ch == '\\' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
            prev = Some(ch);
            continue;
        }
        match ch {
            '"' | '\'' if is_yaml_quote_boundary(prev) => {
                quote = Some(ch);
                escaped = false;
            }
            '{' | '[' => depth += 1,
            '}' | ']' => depth = (depth - 1).max(0),
            ':' if depth == 0 => {
                let next_ws_or_end = i + 1 >= chars.len() || chars[i + 1].is_whitespace();
                if next_ws_or_end && i > 0 {
                    let key: String = chars[..i].iter().collect();
                    let key = key.trim().trim_matches('"').trim_matches('\'').to_string();
                    let value: String = chars[i + 1..].iter().collect();
                    if !key.is_empty() {
                        return Some((key, value.trim().to_string()));
                    }
                }
            }
            _ => {}
        }
        prev = Some(ch);
    }
    None
}

fn split_flow_items(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut prev: Option<char> = None;
    for ch in s.chars() {
        if let Some(q) = quote {
            cur.push(ch);
            if q == '"' && escaped {
                escaped = false;
            } else if q == '"' && ch == '\\' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
            prev = Some(ch);
            continue;
        }
        match ch {
            '"' | '\'' if is_yaml_quote_boundary(prev) => {
                quote = Some(ch);
                escaped = false;
                cur.push(ch);
            }
            '[' | '{' => {
                depth += 1;
                cur.push(ch);
            }
            ']' | '}' => {
                depth = (depth - 1).max(0);
                cur.push(ch);
            }
            ',' if depth == 0 => {
                out.push(cur.trim().to_string());
                cur.clear();
            }
            _ => cur.push(ch),
        }
        prev = Some(ch);
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

const MAX_YAML_DEPTH: usize = 64;

fn parse_yaml_scalar(raw: &str, depth: usize) -> Result<Yaml, String> {
    if depth > MAX_YAML_DEPTH {
        return Err("Clash YAML: превышена максимальная глубина вложенности".into());
    }
    let s = raw.trim();
    if s.is_empty() || s == "~" || s.eq_ignore_ascii_case("null") {
        return Ok(Yaml::Null);
    }
    if s.starts_with('[') && s.ends_with(']') {
        let inner = &s[1..s.len() - 1];
        let mut items = Vec::new();
        for x in split_flow_items(inner) {
            items.push(parse_yaml_scalar(&x, depth + 1)?);
        }
        return Ok(Yaml::Seq(items));
    }
    if s.starts_with('{') && s.ends_with('}') {
        let inner = &s[1..s.len() - 1];
        let mut entries = Vec::new();
        for item in split_flow_items(inner) {
            if let Some((k, v)) = split_yaml_kv(&item) {
                entries.push((k, parse_yaml_scalar(&v, depth + 1)?));
            }
        }
        return Ok(Yaml::Map(entries));
    }
    if s.len() >= 2 {
        let bytes = s.as_bytes();
        if (bytes[0] == b'"' && bytes[s.len() - 1] == b'"')
            || (bytes[0] == b'\'' && bytes[s.len() - 1] == b'\'')
        {
            let q = bytes[0] as char;
            let inner = &s[1..s.len() - 1];
            if q == '"' {
                let mut out = String::new();
                let mut chars = inner.chars();
                while let Some(c) = chars.next() {
                    if c == '\\' {
                        match chars.next() {
                            Some('n') => out.push('\n'),
                            Some('r') => out.push('\r'),
                            Some('t') => out.push('\t'),
                            Some(other) => out.push(other),
                            None => out.push('\\'),
                        }
                    } else {
                        out.push(c);
                    }
                }
                return Ok(Yaml::Scalar(out));
            }
            return Ok(Yaml::Scalar(inner.replace("''", "'")));
        }
    }
    Ok(Yaml::Scalar(s.to_string()))
}

fn is_seq_line(text: &str) -> bool {
    text == "-" || text.starts_with("- ") || text.starts_with("-\t")
}

fn parse_yaml_block(lines: &[YLine], idx: &mut usize, indent: usize, depth: usize) -> Result<Yaml, String> {
    if depth > MAX_YAML_DEPTH {
        return Err("Clash YAML: превышена максимальная глубина вложенности".into());
    }
    if *idx >= lines.len() {
        return Ok(Yaml::Null);
    }
    if is_seq_line(&lines[*idx].text) {
        parse_yaml_seq(lines, idx, indent, depth + 1)
    } else {
        parse_yaml_map(lines, idx, indent, depth + 1)
    }
}

fn parse_yaml_seq(lines: &[YLine], idx: &mut usize, indent: usize, depth: usize) -> Result<Yaml, String> {
    if depth > MAX_YAML_DEPTH {
        return Err("Clash YAML: превышена максимальная глубина вложенности".into());
    }
    let mut items = Vec::new();
    while *idx < lines.len() && lines[*idx].indent == indent && is_seq_line(&lines[*idx].text) {
        let rest = lines[*idx].text[1..].trim_start().to_string();
        *idx += 1;
        if rest.is_empty() {
            if *idx < lines.len() && lines[*idx].indent > indent {
                let child_indent = lines[*idx].indent;
                items.push(parse_yaml_block(lines, idx, child_indent, depth + 1)?);
            } else {
                items.push(Yaml::Null);
            }
            continue;
        }
        if rest.starts_with('{') || rest.starts_with('[') {
            items.push(parse_yaml_scalar(&rest, depth + 1)?);
        } else if let Some((key, value)) = split_yaml_kv(&rest) {
            let mut entries: Vec<(String, Yaml)> = Vec::new();
            if value.is_empty() {
                if *idx < lines.len()
                    && (lines[*idx].indent > indent
                        || (lines[*idx].indent == indent && is_seq_line(&lines[*idx].text)))
                {
                    let child_indent = lines[*idx].indent;
                    entries.push((key, parse_yaml_block(lines, idx, child_indent, depth + 1)?));
                } else {
                    entries.push((key, Yaml::Null));
                }
            } else {
                entries.push((key, parse_yaml_scalar(&value, depth + 1)?));
            }
            // Продолжение mapping-элемента списка на следующей строке с отступом.
            if *idx < lines.len()
                && lines[*idx].indent > indent
                && !is_seq_line(&lines[*idx].text)
            {
                let entry_indent = lines[*idx].indent;
                if let Yaml::Map(more) = parse_yaml_map(lines, idx, entry_indent, depth + 1)? {
                    entries.extend(more);
                }
            }
            items.push(Yaml::Map(entries));
        } else {
            items.push(parse_yaml_scalar(&rest, depth + 1)?);
        }
    }
    Ok(Yaml::Seq(items))
}

fn parse_yaml_map(lines: &[YLine], idx: &mut usize, indent: usize, depth: usize) -> Result<Yaml, String> {
    if depth > MAX_YAML_DEPTH {
        return Err("Clash YAML: превышена максимальная глубина вложенности".into());
    }
    let mut entries = Vec::new();
    while *idx < lines.len() {
        let line = &lines[*idx];
        if line.indent < indent || is_seq_line(&line.text) {
            break;
        }
        if line.indent > indent {
            // Некорректный отступ — пропускаем строку, чтобы не зациклиться.
            *idx += 1;
            continue;
        }
        let Some((key, value)) = split_yaml_kv(&line.text) else {
            *idx += 1;
            continue;
        };
        *idx += 1;
        if value.is_empty() {
            if *idx < lines.len()
                && (lines[*idx].indent > indent
                    || (lines[*idx].indent == indent && is_seq_line(&lines[*idx].text)))
            {
                let child_indent = lines[*idx].indent;
                entries.push((key, parse_yaml_block(lines, idx, child_indent, depth + 1)?));
            } else {
                entries.push((key, Yaml::Null));
            }
        } else {
            entries.push((key, parse_yaml_scalar(&value, depth + 1)?));
        }
    }
    Ok(Yaml::Map(entries))
}

fn parse_yaml_document(content: &str) -> Result<Yaml, String> {
    let lines = yaml_preprocess(content);
    if lines.is_empty() {
        return Ok(Yaml::Null);
    }
    let mut idx = 0usize;
    let indent = lines[0].indent;
    parse_yaml_block(&lines, &mut idx, indent, 0)
}

fn y_str(node: &Yaml, keys: &[&str]) -> String {
    for key in keys {
        if let Some(s) = node.get(key).and_then(|x| x.as_str()) {
            let s = s.trim();
            if !s.is_empty() {
                return s.to_string();
            }
        }
    }
    String::new()
}

fn y_bool(node: &Yaml, keys: &[&str]) -> bool {
    keys.iter()
        .find_map(|k| node.get(k))
        .map(|v| v.as_bool())
        .unwrap_or(false)
}

fn y_int(node: &Yaml, keys: &[&str]) -> Option<i64> {
    keys.iter()
        .find_map(|k| node.get(k))
        .and_then(|v| v.as_i64())
}

fn y_list_strings(node: &Yaml, keys: &[&str]) -> Option<Vec<Value>> {
    let list = keys.iter().find_map(|k| node.get(k))?;
    let mut out = Vec::new();
    match list {
        Yaml::Seq(items) => {
            for item in items {
                if let Some(s) = item.as_str() {
                    let t = s.trim();
                    if !t.is_empty() {
                        out.push(Value::String(t.to_string()));
                    }
                }
            }
        }
        Yaml::Scalar(s) => {
            for item in s.split(',') {
                let t = item.trim();
                if !t.is_empty() {
                    out.push(Value::String(t.to_string()));
                }
            }
        }
        _ => {}
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

fn clash_tls(node: &Yaml, server: &str, default_enabled: bool) -> Option<Value> {
    let mut enabled = default_enabled;
    if let Some(t) = node.get("tls") {
        match t {
            Yaml::Scalar(_) => enabled = t.as_bool(),
            Yaml::Map(_) => {
                if t.get("enabled").is_some() {
                    enabled = y_bool(t, &["enabled"]);
                } else {
                    enabled = true;
                }
            }
            _ => {}
        }
    }
    let reality = node
        .get("reality-opts")
        .or_else(|| node.get("reality_opts"));
    let pbk = reality
        .map(|r| y_str(r, &["public-key", "public_key", "pbk"]))
        .unwrap_or_default();
    let has_reality = !pbk.is_empty();
    if has_reality {
        enabled = true;
    }
    if !enabled {
        return None;
    }
    let mut tls = Map::new();
    tls.insert("enabled".into(), json!(true));
    let mut sni = y_str(node, &["servername", "server_name", "sni", "peer", "servername_tls"]);
    if sni.is_empty() {
        sni = server.to_string();
    }
    if !sni.is_empty() {
        tls.insert("server_name".into(), Value::String(sni));
    }
    if y_bool(
        node,
        &[
            "skip-cert-verify",
            "skip_cert_verify",
            "allowInsecure",
            "allow_insecure",
            "insecure",
        ],
    ) {
        tls.insert("insecure".into(), json!(true));
    }
    if let Some(alpn) = y_list_strings(node, &["alpn"]) {
        tls.insert("alpn".into(), Value::Array(alpn));
    }
    if let Some(r) = reality {
        if has_reality {
            let mut rm = Map::new();
            rm.insert("enabled".into(), json!(true));
            rm.insert("public_key".into(), Value::String(pbk));
            let sid = y_str(r, &["short-id", "short_id", "sid"]);
            rm.insert("short_id".into(), Value::String(sid));
            // `spider-x` из Clash/Xray не поддерживается sing-box 1.14
            // (unknown field "spider_x") — намеренно не переносим.
            tls.insert("reality".into(), Value::Object(rm));
        }
    }
    let mut fp = y_str(
        node,
        &[
            "client-fingerprint",
            "client_fingerprint",
            "fingerprint",
            "fp",
        ],
    );
    if fp.is_empty() && has_reality {
        fp = "chrome".into();
    }
    if !fp.is_empty() {
        let mut utls = Map::new();
        utls.insert("enabled".into(), json!(true));
        utls.insert("fingerprint".into(), Value::String(fp));
        tls.insert("utls".into(), Value::Object(utls));
    }
    Some(Value::Object(tls))
}

fn clash_headers_map(opts: &Yaml) -> Option<Value> {
    let headers = opts.get("headers")?;
    let Yaml::Map(entries) = headers else {
        return None;
    };
    let mut hm = Map::new();
    for (k, v) in entries {
        let key = k.trim();
        let val = v.as_str().map(str::trim).unwrap_or("");
        if !key.is_empty() && !val.is_empty() {
            hm.insert(key.to_string(), Value::String(val.to_string()));
        }
    }
    if hm.is_empty() {
        None
    } else {
        Some(Value::Object(hm))
    }
}

fn clash_httpupgrade_transport(node: &Yaml, opts: Option<&Yaml>) -> Value {
    let mut tr = Map::new();
    tr.insert("type".into(), json!("httpupgrade"));
    let path = opts.map(|w| y_str(w, &["path"])).unwrap_or_default();
    tr.insert(
        "path".into(),
        Value::String(if path.is_empty() { "/".into() } else { path }),
    );
    let headers = opts.and_then(clash_headers_map);
    let mut host = opts.map(|w| y_str(w, &["host"])).unwrap_or_default();
    if host.is_empty() {
        if let Some(hm) = headers.as_ref().and_then(|v| v.as_object()) {
            host = header_value(hm, "host").unwrap_or("").to_string();
        }
    }
    if host.is_empty() {
        host = y_str(node, &["host"]);
    }
    if !host.is_empty() {
        tr.insert("host".into(), Value::String(host));
    }
    if let Some(h) = headers {
        tr.insert("headers".into(), h);
    }
    Value::Object(tr)
}

fn clash_multiplex(node: &Yaml) -> Option<Value> {
    let m = node.get("smux").or_else(|| node.get("multiplex"))?;
    let enabled = if m.get("enabled").is_some() {
        y_bool(m, &["enabled"])
    } else {
        m.as_bool()
    };
    if !enabled {
        return None;
    }
    let mut out = Map::new();
    out.insert("enabled".into(), json!(true));
    let proto = y_str(m, &["protocol"]).to_ascii_lowercase();
    if !proto.is_empty() {
        out.insert("protocol".into(), Value::String(proto));
    }
    for (keys, dst) in [
        (&["max-connections", "max_connections"][..], "max_connections"),
        (&["min-streams", "min_streams"][..], "min_streams"),
        (&["max-streams", "max_streams"][..], "max_streams"),
    ] {
        if let Some(n) = y_int(m, keys) {
            if n > 0 {
                out.insert(dst.to_string(), json!(n));
            }
        }
    }
    if y_bool(m, &["padding"]) {
        out.insert("padding".into(), json!(true));
    }
    Some(Value::Object(out))
}

fn clash_transport(node: &Yaml) -> Option<Value> {
    let network = y_str(node, &["network"]).to_ascii_lowercase();
    let ws = node.get("ws-opts").or_else(|| node.get("ws_opts"));
    let ws_httpupgrade = ws
        .map(|w| y_bool(w, &["v2ray-http-upgrade", "v2ray_http_upgrade"]))
        .unwrap_or(false);
    if (network == "ws" || (network.is_empty() && ws.is_some())) && ws_httpupgrade {
        return Some(clash_httpupgrade_transport(node, ws));
    }
    if network == "ws" || (network.is_empty() && ws.is_some()) {
        let mut tr = Map::new();
        tr.insert("type".into(), json!("ws"));
        let path = ws.map(|w| y_str(w, &["path"])).unwrap_or_default();
        tr.insert(
            "path".into(),
            Value::String(if path.is_empty() { "/".into() } else { path }),
        );
        if let Some(headers) = ws.and_then(clash_headers_map) {
            tr.insert("headers".into(), headers);
        }
        let ed = ws.and_then(|w| y_int(w, &["max-early-data", "max_early_data", "ed"]));
        if let Some(ed) = ed {
            if ed > 0 {
                tr.insert("max_early_data".into(), json!(ed));
                tr.insert(
                    "early_data_header_name".into(),
                    Value::String("Sec-WebSocket-Protocol".into()),
                );
            }
        }
        return Some(Value::Object(tr));
    }
    if network == "grpc" {
        let g = node.get("grpc-opts").or_else(|| node.get("grpc_opts"));
        let mut service = g
            .map(|x| y_str(x, &["grpc-service-name", "grpc_service_name", "serviceName"]))
            .unwrap_or_default();
        if service.is_empty() {
            service = y_str(node, &["serviceName", "service_name"]);
        }
        let mut tr = Map::new();
        tr.insert("type".into(), json!("grpc"));
        tr.insert("service_name".into(), Value::String(service));
        return Some(Value::Object(tr));
    }
    if network == "h2" || network == "http" {
        let h = node.get("h2-opts").or_else(|| node.get("http-opts"));
        let mut tr = Map::new();
        tr.insert("type".into(), json!("http"));
        if let Some(h) = h {
            let path = y_str(h, &["path"]);
            tr.insert(
                "path".into(),
                Value::String(if path.is_empty() { "/".into() } else { path }),
            );
            if let Some(hosts) = y_list_strings(h, &["host", "hosts"]) {
                tr.insert("host".into(), Value::Array(hosts));
            }
        } else {
            tr.insert("path".into(), Value::String("/".into()));
        }
        return Some(Value::Object(tr));
    }
    if network == "httpupgrade" || network == "http-upgrade" {
        let opts = node
            .get("http-upgrade-opts")
            .or_else(|| node.get("http_upgrade_opts"))
            .or_else(|| node.get("httpupgrade-opts"))
            .or_else(|| node.get("http-opts"))
            .or(ws);
        return Some(clash_httpupgrade_transport(node, opts));
    }
    if network.is_empty() || network == "tcp" || network == "raw" {
        return None;
    }
    // xhttp/splithttp/kcp и прочие транспорты sing-box 1.14 не поддерживает:
    // сохраняем маркер, чтобы сборка конфига вернула понятную ошибку, а не
    // молча подключилась «голым» TCP.
    let mut tr = Map::new();
    tr.insert("type".into(), Value::String(network.clone()));
    let opts = node
        .get("xhttp-opts")
        .or_else(|| node.get("xhttp_opts"))
        .or_else(|| node.get("splithttp-opts"))
        .or(ws);
    if let Some(o) = opts {
        let path = y_str(o, &["path"]);
        if !path.is_empty() {
            tr.insert("path".into(), Value::String(path));
        }
        let host = y_str(o, &["host"]);
        if !host.is_empty() {
            tr.insert("host".into(), Value::String(host));
        }
    }
    Some(Value::Object(tr))
}

fn clash_parse_mbps(node: &Yaml, keys: &[&str]) -> Option<u64> {
    let raw = y_str(node, keys);
    if raw.is_empty() {
        return None;
    }
    let num = raw
        .trim()
        .trim_end_matches(|c: char| c.is_ascii_alphabetic() || c == ' ')
        .trim();
    num.parse::<u64>().ok().filter(|v| *v > 0)
}

fn clash_proxy_to_server(node: &Yaml) -> Option<VpnServer> {
    let name = y_str(node, &["name"]);
    let typ_raw = y_str(node, &["type"]).to_ascii_lowercase();
    let mut host = y_str(node, &["server", "host"]);
    let mut port = y_int(node, &["port"])
        .and_then(|p| u16::try_from(p).ok())
        .unwrap_or(0);
    if typ_raw.is_empty() {
        return None;
    }

    // WireGuard/AmneziaWG в Clash хранит endpoint в первом peer'е.
    if typ_raw == "wireguard" || typ_raw == "amneziawg" || typ_raw == "awg" {
        let peers = node.get("peers").map(|p| p.as_list()).unwrap_or(&[]);
        let peer = peers.first();
        if host.is_empty() || port == 0 {
            if let Some(p) = peer {
                if host.is_empty() {
                    host = y_str(p, &["server", "host"]);
                }
                if port == 0 {
                    port = y_int(p, &["port"])
                        .and_then(|v| u16::try_from(v).ok())
                        .unwrap_or(0);
                }
            }
        }
        if port == 0 {
            port = 51820;
        }
    }
    if host.is_empty() || port == 0 {
        return None;
    }

    let sing_type = match typ_raw.as_str() {
        "ss" | "shadowsocks" => "shadowsocks",
        "hysteria2" | "hy2" => "hysteria2",
        "hysteria" | "hysteria1" => "hysteria",
        "vless" => "vless",
        "vmess" => "vmess",
        "trojan" => "trojan",
        "tuic" => "tuic",
        "wireguard" | "amneziawg" | "awg" => "wireguard",
        _ => return None,
    }
    .to_string();

    let mut ob = make_outbound(&sing_type, &host, port);
    let server_typ = sing_type.clone();

    match typ_raw.as_str() {
        "vless" => {
            let uuid = y_str(node, &["uuid", "id"]);
            if uuid.is_empty() {
                return None;
            }
            ob.insert("uuid".into(), Value::String(uuid));
            let flow = y_str(node, &["flow"]);
            if !flow.is_empty() {
                ob.insert("flow".into(), Value::String(flow));
            }
            if let Some(tls) = clash_tls(node, &host, false) {
                ob.insert("tls".into(), tls);
            }
            if let Some(tr) = clash_transport(node) {
                ob.insert("transport".into(), tr);
            }
        }
        "vmess" => {
            let uuid = y_str(node, &["uuid", "id"]);
            if uuid.is_empty() {
                return None;
            }
            ob.insert("uuid".into(), Value::String(uuid));
            let cipher = y_str(node, &["cipher", "security"]);
            ob.insert(
                "security".into(),
                Value::String(if cipher.is_empty() { "auto".into() } else { cipher }),
            );
            let alter_id = y_int(node, &["alterId", "alterid", "alter_id"]).unwrap_or(0);
            ob.insert("alter_id".into(), json!(alter_id));
            if let Some(tls) = clash_tls(node, &host, false) {
                ob.insert("tls".into(), tls);
            }
            if let Some(tr) = clash_transport(node) {
                ob.insert("transport".into(), tr);
            }
        }
        "trojan" => {
            let password = y_str(node, &["password"]);
            if password.is_empty() {
                return None;
            }
            ob.insert("password".into(), Value::String(password));
            if let Some(tls) = clash_tls(node, &host, true) {
                ob.insert("tls".into(), tls);
            }
            if let Some(tr) = clash_transport(node) {
                ob.insert("transport".into(), tr);
            }
        }
        "ss" | "shadowsocks" => {
            let cipher = y_str(node, &["cipher", "method"]);
            let password = y_str(node, &["password"]);
            if cipher.is_empty() || password.is_empty() {
                return None;
            }
            ob.insert("method".into(), Value::String(cipher));
            ob.insert("password".into(), Value::String(password));
            let plugin = y_str(node, &["plugin"]);
            if !plugin.is_empty() {
                let is_obfs = plugin.eq_ignore_ascii_case("obfs")
                    || plugin.eq_ignore_ascii_case("simple-obfs")
                    || plugin.eq_ignore_ascii_case("obfs-local");
                let sing_plugin = if is_obfs {
                    "obfs-local".to_string()
                } else {
                    plugin
                };
                ob.insert("plugin".into(), Value::String(sing_plugin));
                if let Some(opts) = node.get("plugin-opts").or_else(|| node.get("plugin_opts")) {
                    let mut parts = Vec::new();
                    if is_obfs {
                        let mode = y_str(opts, &["mode", "obfs"]);
                        if !mode.is_empty() {
                            parts.push(format!("obfs={}", mode));
                        }
                        let host = y_str(opts, &["host", "obfs-host"]);
                        if !host.is_empty() {
                            parts.push(format!("obfs-host={}", host));
                        }
                    } else {
                        for key in ["mode", "host", "path"] {
                            let val = y_str(opts, &[key]);
                            if !val.is_empty() {
                                parts.push(format!("{}={}", key, val));
                            }
                        }
                        for key in ["tls", "mux"] {
                            if y_bool(opts, &[key]) {
                                parts.push(key.to_string());
                            }
                        }
                    }
                    if !parts.is_empty() {
                        ob.insert("plugin_opts".into(), Value::String(parts.join(";")));
                    }
                }
            }
        }
        "hysteria2" | "hy2" => {
            let password = y_str(node, &["password", "auth", "auth-str", "auth_str"]);
            if !password.is_empty() {
                ob.insert("password".into(), Value::String(password));
            }
            if let Some(tls) = clash_tls(node, &host, true) {
                ob.insert("tls".into(), tls);
            }
            let obfs = y_str(node, &["obfs"]);
            if !obfs.is_empty() && !obfs.eq_ignore_ascii_case("none") {
                let opw = y_str(node, &["obfs-password", "obfs_password"]);
                if !opw.trim().is_empty() {
                    let mut om = Map::new();
                    om.insert("type".into(), Value::String(obfs));
                    om.insert("password".into(), Value::String(opw.trim().to_string()));
                    ob.insert("obfs".into(), Value::Object(om));
                }
            }
        }
        "hysteria" | "hysteria1" => {
            let auth = y_str(node, &["auth-str", "auth_str", "auth"]);
            if !auth.is_empty() {
                ob.insert("auth_str".into(), Value::String(auth));
            }
            let protocol = y_str(node, &["protocol"]);
            if !protocol.is_empty() {
                ob.insert("protocol".into(), Value::String(protocol));
            }
            if let Some(up) = clash_parse_mbps(node, &["up", "up-speed", "up_speed", "upmbps"]) {
                ob.insert("up_mbps".into(), json!(up));
            }
            if let Some(down) =
                clash_parse_mbps(node, &["down", "down-speed", "down_speed", "downmbps"])
            {
                ob.insert("down_mbps".into(), json!(down));
            }
            let obfs = y_str(node, &["obfs"]);
            if !obfs.is_empty() && !obfs.eq_ignore_ascii_case("none") {
                ob.insert("obfs".into(), Value::String(obfs));
                let op = y_str(node, &["obfs-password", "obfs_password", "obfsParam"]);
                if !op.is_empty() {
                    ob.insert("obfs_password".into(), Value::String(op));
                }
            }
            if let Some(tls) = clash_tls(node, &host, true) {
                ob.insert("tls".into(), tls);
            }
        }
        "tuic" => {
            let uuid = y_str(node, &["uuid"]);
            let password = y_str(node, &["password"]);
            if !uuid.is_empty() {
                ob.insert("uuid".into(), Value::String(uuid));
            }
            if !password.is_empty() {
                ob.insert("password".into(), Value::String(password));
            }
            for (keys, field) in [
                (&["congestion-controller", "congestion_controller"][..], "congestion_control"),
                (&["udp-relay-mode", "udp_relay_mode"][..], "udp_relay_mode"),
            ] {
                let v = y_str(node, keys);
                if !v.is_empty() {
                    ob.insert(field.into(), Value::String(v));
                }
            }
            if let Some(tls) = clash_tls(node, &host, true) {
                ob.insert("tls".into(), tls);
            }
        }
        "wireguard" | "amneziawg" | "awg" => {
            let private_key = y_str(node, &["private-key", "private_key"]);
            if private_key.is_empty() {
                return None;
            }
            ob.insert("private_key".into(), Value::String(private_key));
            let peers = node.get("peers").map(|p| p.as_list()).unwrap_or(&[]);
            let peer = peers.first();
            let mut peer_pub = y_str(node, &["public-key", "public_key", "peer_public_key"]);
            if peer_pub.is_empty() {
                if let Some(p) = peer {
                    peer_pub = y_str(p, &["public-key", "public_key"]);
                }
            }
            if !peer_pub.is_empty() {
                ob.insert("peer_public_key".into(), Value::String(peer_pub));
            }
            let mut psk = y_str(node, &["pre-shared-key", "pre_shared_key"]);
            if psk.is_empty() {
                if let Some(p) = peer {
                    psk = y_str(p, &["pre-shared-key", "pre_shared_key"]);
                }
            }
            if !psk.is_empty() {
                ob.insert("pre_shared_key".into(), Value::String(psk));
            }
            let mut addrs = Vec::new();
            let ip = y_str(node, &["ip"]);
            let ipv6 = y_str(node, &["ipv6"]);
            if !ip.is_empty() {
                addrs.push(if ip.contains('/') { ip } else { format!("{}/32", ip) });
            }
            if !ipv6.is_empty() {
                addrs.push(if ipv6.contains('/') { ipv6 } else { format!("{}/128", ipv6) });
            }
            if addrs.is_empty() {
                for key in ["local_address", "address"] {
                    if let Some(v) = y_list_strings(node, &[key]) {
                        for item in v {
                            if let Some(s) = item.as_str() {
                                push_wg_address(&mut addrs, s);
                            }
                        }
                        if !addrs.is_empty() {
                            break;
                        }
                    }
                }
            }
            if addrs.is_empty() {
                addrs.push("172.16.0.2/32".into());
            }
            ob.insert("local_address".into(), json!(addrs));
            if let Some(mtu) = y_int(node, &["mtu"]) {
                if mtu > 0 {
                    ob.insert("mtu".into(), json!(mtu));
                }
            }
            let mut reserved_node = node.get("reserved");
            if reserved_node.is_none() {
                reserved_node = peer.and_then(|p| p.get("reserved"));
            }
            if let Some(r) = reserved_node {
                let mut nums: Vec<u8> = Vec::new();
                match r {
                    Yaml::Seq(items) => {
                        let mut ok = true;
                        for item in items {
                            if let Some(n) = item.as_i64().filter(|v| (0..=255).contains(v)) {
                                nums.push(n as u8);
                            } else {
                                ok = false;
                                break;
                            }
                        }
                        if !ok {
                            nums.clear();
                        }
                    }
                    Yaml::Scalar(s) => {
                        if let Some(parsed) = parse_reserved(s) {
                            nums = parsed;
                        }
                    }
                    _ => {}
                }
                if nums.len() == 3 {
                    ob.insert("reserved".into(), json!(nums));
                }
            }
            let awg_holder = node
                .get("amnezia")
                .or_else(|| node.get("amneziawg"))
                .or_else(|| node.get("awg"))
                .unwrap_or(node);
            for key in ["jc", "jmin", "jmax", "s1", "s2", "h1", "h2", "h3", "h4"] {
                if let Some(v) = y_int(awg_holder, &[key]) {
                    ob.insert(key.into(), json!(v));
                }
            }
        }
        _ => {}
    }

    if matches!(
        sing_type.as_str(),
        "vless" | "vmess" | "trojan" | "shadowsocks"
    ) {
        if let Some(mx) = clash_multiplex(node) {
            ob.insert("multiplex".into(), mx);
        }
    }

    Some(make_server(&server_typ, &name, &host, port, ob))
}

/// Парсит Clash Meta / Mihomo YAML: секцию `proxies` (основные типы узлов)
/// и базовые `proxy-groups` (имена групп и порядок узлов в них).
fn parse_clash_yaml(content: &str) -> Result<Vec<VpnServer>, String> {
    let root = parse_yaml_document(content)?;
    let proxies = match root.get("proxies") {
        Some(Yaml::Seq(items)) => items,
        _ => return Err("Clash YAML: секция proxies не найдена или пуста".into()),
    };
    let mut servers: Vec<VpnServer> = Vec::new();
    for item in proxies {
        if let Some(s) = clash_proxy_to_server(item) {
            servers.push(s);
        }
    }
    if servers.is_empty() {
        return Err("Clash YAML: не найдено поддерживаемых узлов в proxies".into());
    }
    // Базовые proxy-groups: используем порядок участников групп как подсказку
    // для упорядочивания серверов; неизвестные/встроенные (DIRECT, REJECT)
    // просто игнорируются.
    if let Some(Yaml::Seq(groups)) = root.get("proxy-groups") {
        let mut ordered_names: Vec<String> = Vec::new();
        for group in groups {
            if let Some(Yaml::Seq(members)) = group.get("proxies") {
                for m in members {
                    if let Some(name) = m.as_str() {
                        let name = name.trim();
                        if !name.is_empty()
                            && !name.eq_ignore_ascii_case("DIRECT")
                            && !name.eq_ignore_ascii_case("REJECT")
                            && !ordered_names.iter().any(|x| x == name)
                        {
                            ordered_names.push(name.to_string());
                        }
                    }
                }
            }
        }
        if !ordered_names.is_empty() {
            let mut reordered: Vec<VpnServer> = Vec::new();
            for name in &ordered_names {
                if let Some(pos) = servers
                    .iter()
                    .position(|s| s.name.eq_ignore_ascii_case(name))
                {
                    reordered.push(servers.remove(pos));
                }
            }
            reordered.extend(servers);
            servers = reordered;
        }
    }
    Ok(servers)
}

fn parse_inner(content: &str, depth: usize) -> Result<Vec<VpnServer>, String> {
    let content = content.trim().trim_start_matches('\u{feff}').trim();
    if content.is_empty() {
        return Err("пустой конфиг".into());
    }
    let mut out = Vec::new();
    if content.starts_with('{') {
        if let Ok(v) = serde_json::from_str::<Value>(content) {
            if v.get("outbounds").is_some()
                || v.get("endpoints").is_some()
                || (v.get("type").is_some() && v.get("server").is_some())
            {
                parse_singbox(&v, &mut out);
                if !out.is_empty() {
                    return Ok(unique_servers(out));
                }
            }
        }
    }
    // Base64 subscription may be wrapped across several lines: `b64_decode`
    // strips all whitespace, so we no longer require single-line input.
    if depth < 2 && !content.contains("://") {
        if let Some(dec) = try_base64_text(content) {
            if dec.contains("://") || dec.trim_start().starts_with('{') || dec.to_ascii_lowercase().contains("proxies:") {
                if let Ok(inner) = parse_inner(&dec, depth + 1) {
                    if !inner.is_empty() {
                        return Ok(inner);
                    }
                }
            }
        }
    }
    let lower = content.to_ascii_lowercase();
    if !lower.trim_start().starts_with('{')
        && !looks_like_link_subscription(content)
        && (lower.starts_with("proxies:") || lower.contains("\nproxies:"))
    {
        if let Ok(servers) = parse_clash_yaml(content) {
            return Ok(unique_servers(servers));
        }
    }
    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let s = if starts_ci(line, "vless://") {
            parse_vless(line)
        } else if starts_ci(line, "vmess://") {
            parse_vmess(line)
        } else if starts_ci(line, "trojan://") {
            parse_trojan(line)
        } else if starts_ci(line, "ss://") {
            parse_ss(line)
        } else if starts_ci(line, "hysteria2://") || starts_ci(line, "hy2://") {
            parse_hy2(line)
        } else if starts_ci(line, "hysteria://") {
            parse_hysteria(line)
        } else if starts_ci(line, "wireguard://") || starts_ci(line, "wg://") {
            parse_wireguard(line)
        } else if starts_ci(line, "tuic://") {
            parse_tuic(line)
        } else {
            None
        };
        if let Some(s) = s {
            out.push(s);
        }
    }
    if out.is_empty() {
        if lower.contains("proxies:") {
            if let Ok(servers) = parse_clash_yaml(content) {
                if !servers.is_empty() {
                    return Ok(unique_servers(servers));
                }
            }
        }
        return Err("Не удалось распознать конфиг. Поддерживаются: ссылка подписки, base64-список, vless://, vmess://, trojan://, ss://, hysteria://, hysteria2://, wireguard://, tuic://, Clash YAML, sing-box JSON.".into());
    }
    Ok(unique_servers(out))
}

fn looks_like_link_subscription(content: &str) -> bool {
    content.lines().any(|raw| {
        let line = raw.trim();
        starts_ci(line, "vless://")
            || starts_ci(line, "vmess://")
            || starts_ci(line, "trojan://")
            || starts_ci(line, "ss://")
            || starts_ci(line, "hysteria://")
            || starts_ci(line, "hysteria2://")
            || starts_ci(line, "hy2://")
            || starts_ci(line, "wireguard://")
            || starts_ci(line, "wg://")
            || starts_ci(line, "tuic://")
    })
}

pub fn parse(content: &str) -> Result<Vec<VpnServer>, String> {
    parse_inner(content, 0)
}

/// Декодирует значение заголовка `profile-title`: поддерживает обычный текст,
/// percent-кодирование и префикс `base64:` (стандартный/URL-safe Base64).
pub fn decode_profile_title(raw: &str) -> Option<String> {
    let mut s = raw.trim().trim_matches('"').trim().to_string();
    if s.is_empty() {
        return None;
    }
    let low = s.to_ascii_lowercase();
    let mut from_b64 = false;
    for prefix in ["base64:", "base64,"] {
        if low.starts_with(prefix) {
            let payload = &s[prefix.len()..];
            s = try_base64_text(payload)?;
            from_b64 = true;
            break;
        }
    }
    if !from_b64 && s.contains('%') {
        s = pct_decode(&s, false);
    }
    let cleaned: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let normalized = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if normalized.is_empty() {
        None
    } else {
        Some(normalized)
    }
}

/// Вытаскивает `profile-title` из блока HTTP-заголовков ответа подписки
/// (последнее вхождение — финальный ответ после редиректов).
#[cfg(test)]
pub fn extract_profile_title(headers: &str) -> Option<String> {
    let mut found = None;
    for line in headers.lines() {
        let line = line.trim();
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        if key.trim().eq_ignore_ascii_case("profile-title") {
            if let Some(title) = decode_profile_title(value) {
                found = Some(title);
            }
        }
    }
    found
}

/// Разбирает значение заголовка `subscription-userinfo`:
/// `upload=123; download=456; total=789; expire=1700000000`.
/// Возвращает `None`, если не распознано ни одно поле.
pub fn parse_subscription_userinfo(raw: &str) -> Option<SubscriptionUserinfo> {
    let mut info = SubscriptionUserinfo::default();
    for part in raw.split(';') {
        let Some((key, value)) = part.split_once('=') else {
            continue;
        };
        let key = key.trim().to_ascii_lowercase();
        let value = value.trim().trim_matches('"');
        let Ok(num) = value.parse::<u64>() else {
            continue;
        };
        match key.as_str() {
            "upload" => info.upload = Some(num),
            "download" => info.download = Some(num),
            "total" => info.total = Some(num),
            "expire" => info.expire = Some(num),
            _ => {}
        }
    }
    // Нормализация `expire`: панели отдают как Unix-секунды (10 цифр), так и
    // миллисекунды (13 цифр, некоторые панели и старые клиенты). Приводим всё
    // к секундам, чтобы UI/сравнение срока действия были единообразны.
    if let Some(expire) = info.expire.as_mut() {
        while *expire > 10_000_000_000 {
            *expire /= 1000;
        }
    }
    if info.upload.is_none()
        && info.download.is_none()
        && info.total.is_none()
        && info.expire.is_none()
    {
        None
    } else {
        Some(info)
    }
}

/// Вытаскивает `subscription-userinfo` из блока(ов) HTTP-заголовков ответа.
/// Если заголовочных блоков несколько (редиректы + финальный ответ), берётся
/// последний — от финального ответа.
#[cfg(test)]
pub fn extract_subscription_userinfo(headers: &str) -> Option<SubscriptionUserinfo> {
    let mut found = None;
    for line in headers.lines() {
        let line = line.trim();
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        if key.trim().eq_ignore_ascii_case("subscription-userinfo") {
            if let Some(info) = parse_subscription_userinfo(value) {
                found = Some(info);
            }
        }
    }
    found
}

/// Запасное имя провайдера по домену ссылки подписки: `sub.example.com`
/// или `example.com` → `EXAMPLE`; IP-адрес возвращается как есть.
pub fn provider_from_url(url: &str) -> Option<String> {
    let s = url.trim();
    let rest = match s.split_once("://") {
        Some((_, r)) => r,
        None => s,
    };
    let authority = rest.split(['/', '?', '#']).next()?.trim();
    let hostport = authority.rsplit('@').next().unwrap_or(authority);
    let host = if hostport.starts_with('[') {
        match hostport.split_once(']') {
            Some((h, _)) => h.trim_start_matches('[').to_string(),
            None => String::new(),
        }
    } else {
        hostport.split(':').next().unwrap_or("").to_string()
    };
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty()
        || host
            .chars()
            .any(|c| !(c.is_alphanumeric() || c == '-' || c == '.' || c == ':'))
    {
        return None;
    }
    if host.parse::<std::net::IpAddr>().is_ok() {
        return Some(host.to_uppercase());
    }
    let labels: Vec<&str> = host.split('.').filter(|x| !x.is_empty()).collect();
    if labels.is_empty() {
        return None;
    }
    let names = if labels.len() > 1 && labels[0] == "www" {
        &labels[1..]
    } else {
        &labels[..]
    };
    let selected = if names.len() >= 3
        && matches!(
            names[names.len() - 2],
            "co" | "com" | "net" | "org" | "gov" | "edu" | "ac"
        )
    {
        names[names.len() - 3]
    } else if names.len() >= 2 {
        names[names.len() - 2]
    } else {
        names[0]
    };
    if selected.is_empty() {
        None
    } else {
        Some(selected.to_uppercase())
    }
}

/// Имя провайдера для сохранённого источника: домен ссылки либо пометка
/// локального конфига (без URL).
pub fn provider_from_source(source: &str) -> String {
    let s = source.trim();
    if s.is_empty() {
        return String::new();
    }
    let low = s.to_ascii_lowercase();
    if low.starts_with("http://") || low.starts_with("https://") {
        if let Some(p) = provider_from_url(s) {
            return p;
        }
    }
    "ЛОКАЛЬНЫЙ КОНФИГ".to_string()
}

/// Подсети Cloudflare WARP/DoH-endpoint'ов, которые нельзя заворачивать во
/// собственный TUN: usque сам ходит на endpoint по HTTPS, и если этот трафик
/// попадёт в sing-box -> SOCKS usque, получится петля (MASQUE-соединение уходит
/// само в себя, отсюда обрывы, «Martian packet… loopback» и нестабильный WARP).
const WARP_ENDPOINT_EXCLUDES: &[&str] = &[
    "162.159.192.0/24",
    "162.159.193.0/24",
    "162.159.195.0/24",
    "162.159.198.0/24",
    "162.159.204.0/24",
    "2606:4700:d0::/48",
    "2606:4700:d1::/48",
];

/// MTU TUN для WARP-режима. Внутри usque/MASQUE netstack работает с MTU
/// 1280 (и предупреждает, что любое другое значение приводит к потерям и
/// фрагментации); если отдавать приложениям 1400, крупные UDP-датаграммы
/// (видео, стримы) режутся/дропаются на пути WARP.
const TUN_MTU_WARP: u16 = 1280;
/// MTU TUN для VPN-режима (VLESS/VMess и т.п. через sing-box).
const TUN_MTU_VPN: u16 = 1400;

fn make_tun_inbound(mtu: u16, extra_excludes: &[String], exclude_warp_endpoints: bool) -> Value {
    let mut excludes: Vec<String> = [
        "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
        "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    if exclude_warp_endpoints {
        for e in WARP_ENDPOINT_EXCLUDES {
            if !excludes.iter().any(|x| x == e) {
                excludes.push((*e).to_string());
            }
        }
    }
    for e in extra_excludes {
        let e = e.trim();
        if !e.is_empty() && !excludes.iter().any(|x| x == e) {
            excludes.push(e.to_string());
        }
    }
    json!({
        "type": "tun",
        "tag": "tun-in",
        "interface_name": "singbox-tun",
        // Не 172.19.0.1/30: этот адрес занимает TUN-адаптер Happ
        // (happ-xray), и при одновременной работе sing-box падает с
        // «set ipv4 address: The object already exists».
        "address": ["172.30.0.1/30"],
        "mtu": mtu,
        "auto_route": true,
        "strict_route": false,
        "stack": "mixed",
        "route_exclude_address": excludes
    })
}

fn merged_direct_names(user_apps: &[String], builtin: &[&str]) -> Vec<Value> {
    let mut names: Vec<String> = Vec::new();
    for a in builtin
        .iter()
        .map(|s| s.to_string())
        .chain(user_apps.iter().cloned())
        .chain(INFRA_NAMES.iter().map(|s| s.to_string()))
    {
        let n = normalize_app_name(&a);
        if !n.is_empty() && !names.iter().any(|x| same_app_name(x, &n)) {
            names.push(n);
        }
    }
    names.into_iter().map(Value::String).collect()
}

fn infra_direct_names() -> Vec<Value> {
    let mut names: Vec<String> = Vec::new();
    for a in INFRA_NAMES {
        let n = normalize_app_name(a);
        if !n.is_empty() && !names.iter().any(|x| same_app_name(x, &n)) {
            names.push(n);
        }
    }
    names.into_iter().map(Value::String).collect()
}

/// Список процессов для маршрутизации в `final_out` при включённом режиме
/// белого списка (`WLIST`). Гарантирует:
/// - `INFRA_NAMES` никогда не попадают в список (идут строго в `direct`);
/// - добавляются `SELF_NAMES` (`clix.exe` / `clix`), чтобы `verify_vpn_tunnel`
///   и probe выходного IP проверяли реальный туннель на всех платформах
///   (загрузка подписки и пинг при этом идут через `control-in` → `control-direct`).
fn merged_whitelist_names(user_apps: &[String]) -> Vec<Value> {
    let infra: Vec<String> = INFRA_NAMES
        .iter()
        .map(|s| normalize_app_name(s))
        .filter(|s| !s.is_empty())
        .collect();
    let mut names: Vec<String> = Vec::new();
    for a in user_apps {
        let n = normalize_app_name(a);
        if n.is_empty()
            || infra.iter().any(|x| same_app_name(x, &n))
            || names.iter().any(|x| same_app_name(x, &n))
        {
            continue;
        }
        names.push(n);
    }
    for s in SELF_NAMES {
        let n = normalize_app_name(s);
        if !n.is_empty() && !names.iter().any(|x| same_app_name(x, &n)) {
            names.push(n);
        }
    }
    names.into_iter().map(Value::String).collect()
}

/// Свободный TCP-порт на loopback для управляющего inbound'а sing-box.
fn free_control_port() -> u16 {
    for _ in 0..8 {
        if let Some(p) = TcpListener::bind(("127.0.0.1", 0))
            .ok()
            .and_then(|l| l.local_addr().ok())
            .map(|a| a.port())
            .filter(|p| *p != 0 && *p != 1080 && *p != 10808)
        {
            return p;
        }
    }
    18391
}

fn os_random_bytes(buf: &mut [u8]) -> bool {
    #[cfg(windows)]
    {
        const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
        #[link(name = "bcrypt")]
        extern "system" {
            fn BCryptGenRandom(
                h_algorithm: *mut std::ffi::c_void,
                pb_buffer: *mut u8,
                cb_buffer: u32,
                dw_flags: u32,
            ) -> i32;
        }
        unsafe {
            BCryptGenRandom(
                std::ptr::null_mut(),
                buf.as_mut_ptr(),
                buf.len() as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            ) == 0
        }
    }
    #[cfg(target_os = "linux")]
    {
        let mut filled = 0usize;
        while filled < buf.len() {
            let n = unsafe {
                libc::getrandom(
                    buf[filled..].as_mut_ptr() as *mut libc::c_void,
                    buf.len() - filled,
                    0,
                )
            };
            if n > 0 {
                filled += n as usize;
            } else if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                break;
            } else {
                break;
            }
        }
        if filled == buf.len() {
            return true;
        }
        use std::io::Read as _;
        if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
            return f.read_exact(buf).is_ok();
        }
        false
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = buf;
        false
    }
}

/// Случайный пароль сессии для локального управляющего прокси `control-in`,
/// чтобы сторонние локальные процессы / браузерный SSRF не могли обойти VPN.
fn generate_control_password() -> String {
    let mut rnd = [0u8; 16];
    if os_random_bytes(&mut rnd) {
        let mut out = String::with_capacity(32);
        for b in rnd {
            out.push_str(&format!("{:02x}", b));
        }
        return out;
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let stack_addr = (&seq as *const u64) as usize;
    let seed = format!("clix-ctl:{}:{}:{}:{}", pid, nanos, seq, stack_addr);
    crate::device::sha256_hex(seed.as_bytes())[..32].to_string()
}

fn filter_happ_app_names(raw_names: &[String]) -> Vec<String> {
    let reserved: Vec<String> = INFRA_NAMES
        .iter()
        .chain(SELF_NAMES.iter())
        .map(|s| normalize_app_name(s))
        .filter(|s| !s.is_empty())
        .collect();
    let mut out: Vec<String> = Vec::new();
    for raw in raw_names {
        let trimmed = raw.trim();
        let norm = normalize_app_name(trimmed);
        if trimmed.is_empty()
            || norm.is_empty()
            || reserved.iter().any(|r| same_app_name(r, &norm))
            || out.iter().any(|x| same_app_name(x, trimmed))
        {
            continue;
        }
        out.push(trimmed.to_string());
    }
    out
}

/// РФ-суффиксы доменов, уходящие в `direct` при `bypass_ru` (мгновенные локальные правила).
const RU_DOMAIN_SUFFIXES: &[&str] = &[".ru", ".рф", ".su", ".xn--p1ai"];
pub const RU_GEOIP_TAG: &str = "geoip-ru";
pub const RU_GEOSITE_TAG: &str = "geosite-category-ru";

static RU_RULESET_DIR: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();

/// Каталог кеша `.srs`-баз РФ (`<root>/ruleset`); задаётся бэкендом один раз.
pub fn set_ru_ruleset_dir(dir: std::path::PathBuf) {
    let _ = RU_RULESET_DIR.set(dir);
}

/// Имя файла кеша для базы РФ (`geoip-ru.srs` / `geosite-category-ru.srs`).
pub fn ru_ruleset_file(tag: &str) -> Option<std::path::PathBuf> {
    RU_RULESET_DIR.get().map(|d| d.join(format!("{}.srs", tag)))
}

#[cfg(not(test))]
const RU_RULESET_URLS: &[(&str, &str)] = &[
    (
        RU_GEOIP_TAG,
        "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-ru.srs",
    ),
    (
        RU_GEOSITE_TAG,
        "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ru.srs",
    ),
];

/// Фоновая (best-effort) загрузка баз РФ в `ruleset/` напрямую (`curl`, мимо
/// конфигурации sing-box): раз в 7 дней, атомарно, с проверкой размера. Любая
/// ошибка молча игнорируется — конфиг без баз остаётся рабочим (`domain_suffix`).
/// Свежие базы подхватываются при следующем (пере)подключении туннеля.
#[cfg(not(test))]
pub fn prefetch_ru_rulesets() {
    use std::sync::atomic::{AtomicBool, Ordering};
    static BUSY: AtomicBool = AtomicBool::new(false);
    let Some(dir) = RU_RULESET_DIR.get().cloned() else {
        return;
    };
    if BUSY.swap(true, Ordering::SeqCst) {
        return;
    }
    std::thread::spawn(move || {
        let _ = std::fs::create_dir_all(&dir);
        for (tag, url) in RU_RULESET_URLS {
            let dst = dir.join(format!("{}.srs", tag));
            let fresh = std::fs::metadata(&dst)
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.elapsed().ok())
                .map(|e| e.as_secs() < 7 * 24 * 3600)
                .unwrap_or(false);
            if fresh {
                continue;
            }
            let tmp = dir.join(format!("{}.srs.part", tag));
            let mut cmd = std::process::Command::new("curl");
            cmd.args(["-fsSL", "--connect-timeout", "10", "--max-time", "90", "-o"])
                .arg(&tmp)
                .arg(url);
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
            }
            let ok = cmd.output().map(|o| o.status.success()).unwrap_or(false);
            let good = ok && std::fs::metadata(&tmp).map(|m| m.len() > 16).unwrap_or(false);
            if good {
                let _ = std::fs::rename(&tmp, &dst);
            } else {
                let _ = std::fs::remove_file(&tmp);
            }
        }
        BUSY.store(false, Ordering::SeqCst);
    });
}

#[cfg(test)]
pub fn prefetch_ru_rulesets() {}

/// Локальные rule_set РФ, подключаемые ТОЛЬКО если база уже скачана приложением
/// (`ruleset/*.srs`, скачивание — напрямую в фоне). Удалённый rule_set в конфиге
/// без кеша на холодном старте/без доступа к GitHub валит запуск `sing-box`
/// (`initial rule-set`), поэтому без кеша остаются только `domain_suffix`-правила.
fn ru_rule_sets() -> Vec<(&'static str, Value)> {
    let mut out = Vec::new();
    for tag in [RU_GEOIP_TAG, RU_GEOSITE_TAG] {
        if let Some(p) = ru_ruleset_file(tag) {
            if std::fs::metadata(&p).map(|m| m.len() > 16).unwrap_or(false) {
                out.push((
                    tag,
                    json!({"type": "local", "tag": tag, "format": "binary",
                           "path": p.to_string_lossy()}),
                ));
            }
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn build_config(
    mut outbounds: Vec<Value>,
    direct_names: Vec<Value>,
    final_out: &str,
    extra_excludes: &[String],
    exclude_warp_endpoints: bool,
    mtu: u16,
    happ_out: Option<(&str, &[String])>,
    whitelist_apps: Option<Vec<Value>>,
    bypass_ru: bool,
) -> Value {
    let happ_names: Vec<Value> = happ_out
        .map(|(_, via_happ)| {
            filter_happ_app_names(via_happ)
                .into_iter()
                .map(Value::String)
                .collect()
        })
        .unwrap_or_default();

    let is_whitelist = whitelist_apps.is_some();
    let route_final = if is_whitelist { "direct" } else { final_out };
    let dns_final = if is_whitelist {
        "local-dns"
    } else {
        "remote-dns"
    };

    // Новый синтаксис DNS sing-box 1.12–1.14+:
    // - remote-dns: DoH 1.1.1.1 через туннель (detour = proxy/warp);
    // - local-dns и control-dns: прямой DoH 1.1.1.1 (TCP/443) — стабильно работает
    //   рядом с Happ и не зависит от заблокированного/перехваченного UDP/53;
    // - strategy: "ipv4_only" исключает лишние AAAA-запросы;
    // - правило www.cloudflare.com → control-dns (без process_name, т.к. на
    //   Windows DNS отправляет svchost/Dnscache, а не clix.exe) не даёт probe
    //   виснуть на мёртвом прокси; сам HTTPS-трафик probe при этом идёт через proxy.
    let mut dns_servers = vec![
        json!({"tag": "remote-dns", "type": "https", "server": "1.1.1.1", "detour": final_out}),
        json!({"tag": "local-dns", "type": "https", "server": "1.1.1.1"}),
        json!({"tag": "control-dns", "type": "https", "server": "1.1.1.1"}),
    ];
    let mut dns_rules: Vec<Value> = Vec::new();
    dns_rules.push(json!({
        "domain": ["www.cloudflare.com"],
        "server": "control-dns"
    }));
    if !direct_names.is_empty() {
        dns_rules.push(json!({
            "process_name": direct_names.clone(),
            "server": "local-dns"
        }));
    }
    // РФ-домены резолвим напрямую через local-dns (локальные CDN-адреса).
    let ru_sets = if bypass_ru { ru_rule_sets() } else { Vec::new() };
    if bypass_ru {
        dns_rules.push(json!({"domain_suffix": RU_DOMAIN_SUFFIXES, "server": "local-dns"}));
        if ru_sets.iter().any(|(t, _)| *t == RU_GEOSITE_TAG) {
            dns_rules.push(json!({"rule_set": [RU_GEOSITE_TAG], "server": "local-dns"}));
        }
    }
    if let Some((tag, _)) = happ_out {
        if !happ_names.is_empty() {
            dns_servers.push(json!({
                "tag": "happ-dns",
                "type": "https",
                "server": "1.1.1.1",
                "detour": tag
            }));
            dns_rules.push(json!({
                "process_name": happ_names.clone(),
                "server": "happ-dns"
            }));
        }
    }
    if let Some(ref vpn_names) = whitelist_apps {
        if !vpn_names.is_empty() {
            dns_rules.push(json!({
                "process_name": vpn_names.clone(),
                "server": "remote-dns"
            }));
        }
    }
    let dns = json!({
        "servers": dns_servers,
        "rules": dns_rules,
        "strategy": "ipv4_only",
        "final": dns_final
    });
    // Управляющий канал (запросы подписки/обновлений из самого приложения):
    // loopback mixed-прокси с одноразовым паролем, трафик которого уходит в
    // control-direct мимо final_out, поэтому импорт подписки работает даже
    // когда выбранный VPN-узел мёртв.
    let control_port = free_control_port();
    let control_pass = generate_control_password();
    outbounds.push(json!({
        "type": "direct",
        "tag": "control-direct",
        "domain_resolver": "control-dns"
    }));
    let mut rules: Vec<Value> = Vec::new();
    // Правило control-in ставим ДО `sniff`/`hijack-dns`: без этого sing-box
    // запускает sniff на управляющем SOCKS5-соединении и отправляет ранний
    // ответ `05 00` до реального TCP-рукопожатия (давая ложный пинг 1ms).
    rules.push(json!({
        "inbound": [CONTROL_INBOUND_TAG],
        "outbound": "control-direct"
    }));
    rules.push(json!({"action": "sniff"}));
    rules.push(json!({"protocol": "dns", "action": "hijack-dns"}));
    // Правило `direct` (включающее INFRA_NAMES) стоит строго ДО `happ`, чтобы
    // инфраструктурные процессы никогда не попали в петлю маршрутизации через Happ.
    if !direct_names.is_empty() {
        rules.push(json!({"process_name": direct_names, "outbound": "direct"}));
    }
    // Исключение РФ-трафика: строго ПОСЛЕ control-in / sniff / hijack-dns / INFRA direct.
    if bypass_ru {
        rules.push(json!({"domain_suffix": RU_DOMAIN_SUFFIXES, "outbound": "direct"}));
        if !ru_sets.is_empty() {
            let tags: Vec<&str> = ru_sets.iter().map(|(t, _)| *t).collect();
            rules.push(json!({"rule_set": tags, "outbound": "direct"}));
        }
    }
    if let Some((tag, _)) = happ_out {
        if !happ_names.is_empty() {
            rules.push(json!({"process_name": happ_names, "outbound": tag}));
        }
    }
    rules.push(json!({"ip_is_private": true, "outbound": "direct"}));
    if let Some(vpn_names) = whitelist_apps {
        if !vpn_names.is_empty() {
            rules.push(json!({"process_name": vpn_names, "outbound": final_out}));
        }
    }
    let mut route = json!({
        "auto_detect_interface": true,
        "default_domain_resolver": "local-dns",
        "final": route_final,
        "rules": rules
    });
    if !ru_sets.is_empty() {
        route["rule_set"] = Value::Array(ru_sets.into_iter().map(|(_, v)| v).collect());
    }
    json!({
        "log": {"level": "warn", "timestamp": true},
        "dns": dns,
        "inbounds": [
            make_tun_inbound(mtu, extra_excludes, exclude_warp_endpoints),
            {
                "type": "mixed",
                "tag": CONTROL_INBOUND_TAG,
                "listen": "127.0.0.1",
                "listen_port": control_port,
                "users": [
                    {
                        "username": "clix",
                        "password": control_pass
                    }
                ]
            }
        ],
        "outbounds": outbounds,
        "route": route
    })
}

#[cfg(test)]
pub fn build_warp_config(user_apps: &[String]) -> String {
    build_warp_config_with_excludes(user_apps, &[])
}

/// Как `build_warp_config`, но с дополнительными адресами/подсетями, которые
/// должны идти мимо TUN (например, конкретный выбранный WARP endpoint).
#[cfg(test)]
pub fn build_warp_config_with_excludes(user_apps: &[String], extra_excludes: &[String]) -> String {
    build_warp_config_with_excludes_mode(user_apps, extra_excludes, false, false)
}

/// Как `build_warp_config_with_excludes`, но с поддержкой режима белого списка (`WLIST`).
#[cfg(any(test, target_os = "linux"))]
pub fn build_warp_config_with_excludes_mode(
    user_apps: &[String],
    extra_excludes: &[String],
    whitelist_mode: bool,
    bypass_ru: bool,
) -> String {
    build_warp_config_with_happ_mode(user_apps, extra_excludes, None, &[], whitelist_mode, bypass_ru)
}

/// Полный вариант WARP-конфига с опциональной передачей трафика в локальный
/// SOCKS-прокси Happ (`127.0.0.1:port`).
#[cfg(test)]
pub fn build_warp_config_full(
    user_apps: &[String],
    extra_excludes: &[String],
    happ_proxy_port: Option<u16>,
) -> String {
    build_warp_config_with_happ_mode(user_apps, extra_excludes, happ_proxy_port, &[], false, false)
}

/// Как `build_warp_config_full`, но с поддержкой режима белого списка (`WLIST`).
pub fn build_warp_config_full_mode(
    user_apps: &[String],
    extra_excludes: &[String],
    happ_proxy_port: Option<u16>,
    whitelist_mode: bool,
    bypass_ru: bool,
) -> String {
    build_warp_config_with_happ_mode(
        user_apps,
        extra_excludes,
        happ_proxy_port,
        &[],
        whitelist_mode,
        bypass_ru,
    )
}

/// WARP-конфиг с произвольным списком процессов, уходящих в локальный прокси
/// Happ (`via_happ_names`, например приложения, выбранные в настройках Happ).
#[cfg(test)]
pub fn build_warp_config_with_happ(
    user_apps: &[String],
    extra_excludes: &[String],
    happ_proxy_port: Option<u16>,
    via_happ_names: &[String],
) -> String {
    build_warp_config_with_happ_mode(
        user_apps,
        extra_excludes,
        happ_proxy_port,
        via_happ_names,
        false,
        false,
    )
}

/// Как `build_warp_config_with_happ`, но с поддержкой режима белого списка (`WLIST`).
pub fn build_warp_config_with_happ_mode(
    user_apps: &[String],
    extra_excludes: &[String],
    happ_proxy_port: Option<u16>,
    via_happ_names: &[String],
    whitelist_mode: bool,
    bypass_ru: bool,
) -> String {
    let mut outbounds = vec![json!({
        "type": "socks", "tag": "warp",
        "server": "127.0.0.1", "server_port": 1080, "version": "5"
    })];
    let filtered_happ = filter_happ_app_names(via_happ_names);
    let mut happ_out: Option<(&str, &[String])> = None;
    if let Some(port) = happ_proxy_port {
        if !filtered_happ.is_empty() {
            outbounds.push(json!({
                "type": "socks", "tag": "happ",
                "server": "127.0.0.1", "server_port": port, "version": "5"
            }));
            happ_out = Some(("happ", &filtered_happ));
        }
    }
    outbounds.push(json!({"type": "direct", "tag": "direct"}));
    let (direct, whitelist_apps) = if whitelist_mode {
        (infra_direct_names(), Some(merged_whitelist_names(user_apps)))
    } else {
        (merged_direct_names(user_apps, &[]), None)
    };
    build_config(
        outbounds,
        direct,
        "warp",
        extra_excludes,
        true,
        TUN_MTU_WARP,
        happ_out,
        whitelist_apps,
        bypass_ru,
    )
    .to_string()
}

/// Стабильный ключ сервера для sticky-selection:
/// `protocol + address + port + uuid/password`.
pub fn server_stable_key(s: &VpnServer) -> String {
    let ob: Value = serde_json::from_str(&s.outbound_json).unwrap_or(Value::Null);
    let cred = ["uuid", "password", "auth_str", "private_key"]
        .iter()
        .find_map(|k| ob.get(*k).and_then(|v| v.as_str()))
        .unwrap_or("");
    format!(
        "{}|{}|{}|{}",
        s.typ.trim().to_ascii_lowercase(),
        s.host.trim().to_ascii_lowercase(),
        s.port,
        cred
    )
}

/// Ищет старый сервер в новом списке: приоритет — точное совпадение параметров
/// outbound (исключает коллизии multi-path/multi-SNI CDN узлов), затем стабильный
/// ключ `(protocol, host, port, cred)`, затем fallback по имени/тегу.
pub fn find_matching_server(old: &VpnServer, list: &[VpnServer]) -> Option<usize> {
    if let Some(idx) = list.iter().position(|n| !outbound_params_changed(old, n)) {
        return Some(idx);
    }
    let key = server_stable_key(old);
    if let Some(idx) = list.iter().position(|n| server_stable_key(n) == key) {
        return Some(idx);
    }
    let name = old.name.trim();
    if !name.is_empty() {
        if let Some(idx) = list
            .iter()
            .position(|n| n.name.trim().eq_ignore_ascii_case(name))
        {
            return Some(idx);
        }
    }
    None
}

/// Выбирает индекс сохранённого сервера в новом списке.
/// Возвращает `(индекс, был_ли_удалён_выбранный_сервер)`.
pub fn choose_sticky_selection(old: Option<&VpnServer>, new: &[VpnServer]) -> (usize, bool) {
    if new.is_empty() {
        return (0, old.is_some());
    }
    if let Some(old) = old {
        if let Some(idx) = find_matching_server(old, new) {
            return (idx, false);
        }
        return (0, true);
    }
    (0, false)
}

/// Изменились ли сетевые/криптографические параметры узла (IP, порт, SNI,
/// Reality pbk/sid, транспорт и т.д.). Ping и имя узла не учитываются.
pub fn outbound_params_changed(old: &VpnServer, new: &VpnServer) -> bool {
    if old.typ != new.typ || old.host != new.host || old.port != new.port {
        return true;
    }
    let a = serde_json::from_str::<Value>(&old.outbound_json).ok();
    let b = serde_json::from_str::<Value>(&new.outbound_json).ok();
    match (a, b) {
        (Some(a), Some(b)) => a != b,
        _ => old.outbound_json != new.outbound_json,
    }
}

/// Определяет, нужно ли горячий перезапуск активного VPN-туннеля после
/// обновления списка серверов. Возвращает новый сервер для перезапуска.
pub fn hot_reload_server(
    old_servers: &[VpnServer],
    old_selected: usize,
    new_servers: &[VpnServer],
    new_selected: usize,
    vpn_active: bool,
    active_server_name: &str,
) -> Option<VpnServer> {
    if !vpn_active || new_servers.is_empty() {
        return None;
    }
    let active_name = active_server_name.trim();
    let old_active = old_servers
        .iter()
        .find(|s| !active_name.is_empty() && s.name.trim().eq_ignore_ascii_case(active_name))
        .or_else(|| old_servers.get(old_selected))?;
    match find_matching_server(old_active, new_servers) {
        Some(idx) => {
            if outbound_params_changed(old_active, &new_servers[idx]) {
                Some(new_servers[idx].clone())
            } else {
                None
            }
        }
        // Активный узел исчез из подписки — переключаем туннель на новый выбранный.
        None => new_servers.get(new_selected).cloned(),
    }
}

/// Если активный (подключённый) узел остался в новой подписке, но сменил имя
/// при тех же сетевых параметрах, возвращает его новое имя — чтобы обновить
/// маркер активного сервера без перезапуска туннеля.
pub fn active_server_rename(
    old_servers: &[VpnServer],
    active_name: &str,
    new_servers: &[VpnServer],
) -> Option<String> {
    let active_name = active_name.trim();
    if active_name.is_empty() {
        return None;
    }
    let old = old_servers
        .iter()
        .find(|s| s.name.trim().eq_ignore_ascii_case(active_name))?;
    let idx = find_matching_server(old, new_servers)?;
    let new_name = new_servers[idx].name.trim();
    if new_name.is_empty() || new_name.eq_ignore_ascii_case(active_name) {
        return None;
    }
    Some(new_name.to_string())
}

/// Литеральный IP сервера (не домен) — исключаем его из TUN-маршрутов, чтобы
/// соединение самого sing-box с сервером не могло уйти в собственный туннель.
fn literal_ip_cidr(host: &str) -> Option<String> {
    let host = host.trim().trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        return Some(format!("{}/32", ip));
    }
    if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
        return Some(format!("{}/128", ip));
    }
    None
}

/// WireGuard в sing-box 1.14 — это endpoint (`endpoints`), а не outbound.
/// Внутренний формат VpnServer.outbound_json остаётся outbound-подобным
/// (`server`, `peer_public_key`, `local_address`, ...), а здесь преобразуем его
/// в endpoint. AmneziaWG (jc/h1..h4/...) стоковый sing-box не поддерживает —
/// возвращаем понятную ошибку вместо `unknown field`.
fn wireguard_endpoint(ob: &Value) -> Result<Value, String> {
    if AWG_FIELDS
        .iter()
        .any(|k| ob.get(*k).map(|v| !v.is_null()).unwrap_or(false))
    {
        return Err(
            "сервер AmneziaWG (AWG): встроенный sing-box 1.14 не поддерживает обфускацию AmneziaWG (jc/h1..h4) — выберите обычный WireGuard/VLESS/Trojan узел"
                .to_string(),
        );
    }
    let private_key = ob
        .get("private_key")
        .and_then(nonempty_str)
        .ok_or_else(|| "wireguard: не указан private_key".to_string())?;
    let peer_public = ob
        .get("peer_public_key")
        .and_then(nonempty_str)
        .ok_or_else(|| "wireguard: не указан public_key пира".to_string())?;
    let address_host = ob
        .get("server")
        .and_then(nonempty_str)
        .ok_or_else(|| "wireguard: не указан адрес сервера".to_string())?;
    let port = ob
        .get("server_port")
        .and_then(loose_u64)
        .filter(|p| *p >= 1 && *p <= 65535)
        .ok_or_else(|| "wireguard: не указан порт сервера".to_string())?;
    let mut addresses: Vec<Value> = ob
        .get("local_address")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(nonempty_str).map(Value::String).collect())
        .unwrap_or_default();
    if addresses.is_empty() {
        addresses.push(Value::String("172.16.0.2/32".into()));
    }
    let mut peer = Map::new();
    peer.insert("address".into(), Value::String(address_host));
    peer.insert("port".into(), json!(port));
    peer.insert("public_key".into(), Value::String(peer_public));
    if let Some(psk) = ob.get("pre_shared_key").and_then(nonempty_str) {
        peer.insert("pre_shared_key".into(), Value::String(psk));
    }
    peer.insert(
        "allowed_ips".into(),
        json!(["0.0.0.0/0", "::/0"]),
    );
    if let Some(res) = ob.get("reserved").and_then(|v| v.as_array()) {
        if !res.is_empty() {
            peer.insert("reserved".into(), Value::Array(res.clone()));
        }
    }
    let mut ep = Map::new();
    ep.insert("type".into(), json!("wireguard"));
    ep.insert("tag".into(), json!("proxy"));
    ep.insert("private_key".into(), Value::String(private_key));
    ep.insert("address".into(), Value::Array(addresses));
    if let Some(mtu) = ob
        .get("mtu")
        .and_then(loose_u64)
        .filter(|m| *m > 0 && *m <= 65535)
    {
        ep.insert("mtu".into(), json!(mtu));
    }
    ep.insert("domain_resolver".into(), json!("local-dns"));
    ep.insert("peers".into(), json!([Value::Object(peer)]));
    Ok(Value::Object(ep))
}

pub fn build_vpn_config_with_outbound_mode(
    outbound: &Value,
    user_apps: &[String],
    whitelist_mode: bool,
    bypass_ru: bool,
) -> Result<String, String> {
    // Строгая нормализация под схему sing-box 1.14: убираем неизвестные поля
    // (spider_x и т.п.), чиним flow/транспорт/multiplex; неподдерживаемый
    // транспорт/тип даёт понятную ошибку до записи конфига.
    let mut ob = sanitize_outbound(outbound)?;
    let typ = ob
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let host = ob
        .get("server")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let mut excludes: Vec<String> = Vec::new();
    if let Some(cidr) = literal_ip_cidr(&host) {
        excludes.push(cidr);
    }
    if let Some(m) = ob.as_object_mut() {
        m.insert("tag".into(), Value::String("proxy".into()));
        if typ != "wireguard" {
            // Домен VPN-сервера должен резолвиться локальным DNS напрямую,
            // иначе получится петля: proxy-outbound пытается достучаться до
            // сервера через собственный TUN/DNS, который сам идёт через proxy.
            m.insert("domain_resolver".into(), Value::String("local-dns".into()));
        }
    }
    let tun_mtu = if typ == "wireguard" {
        let wg_mtu = ob
            .get("mtu")
            .and_then(loose_u64)
            .and_then(|v| u16::try_from(v).ok())
            .filter(|v| *v >= 576)
            .unwrap_or(1280);
        TUN_MTU_VPN.min(wg_mtu)
    } else {
        TUN_MTU_VPN
    };
    let endpoint = if typ == "wireguard" {
        Some(wireguard_endpoint(&ob)?)
    } else {
        None
    };
    let mut outbounds: Vec<Value> = Vec::new();
    if endpoint.is_none() {
        outbounds.push(ob);
    }
    outbounds.push(json!({"type": "direct", "tag": "direct"}));
    let (direct, whitelist_apps) = if whitelist_mode {
        (infra_direct_names(), Some(merged_whitelist_names(user_apps)))
    } else {
        (merged_direct_names(user_apps, &[]), None)
    };
    let mut cfg = build_config(
        outbounds,
        direct,
        "proxy",
        &excludes,
        false,
        tun_mtu,
        None,
        whitelist_apps,
        bypass_ru,
    );
    if let Some(ep) = endpoint {
        if let Value::Object(ref mut m) = cfg {
            m.insert("endpoints".into(), json!([ep]));
        }
    }
    Ok(cfg.to_string())
}

#[cfg(test)]
pub fn build_vpn_config(server: &VpnServer, user_apps: &[String]) -> Result<String, String> {
    build_vpn_config_with_mode(server, user_apps, false, false)
}

pub fn build_vpn_config_with_mode(
    server: &VpnServer,
    user_apps: &[String],
    whitelist_mode: bool,
    bypass_ru: bool,
) -> Result<String, String> {
    let ob: Value = serde_json::from_str(&server.outbound_json)
        .map_err(|e| format!("конфиг сервера повреждён: {}", e))?;
    build_vpn_config_with_outbound_mode(&ob, user_apps, whitelist_mode, bypass_ru)
}

/// Разобранный ответ `https://www.cloudflare.com/cdn-cgi/trace`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CloudflareTrace {
    pub warp_on: bool,
    pub ip: String,
    pub colo: String,
    pub loc: String,
}

/// Разбирает тело Cloudflare `/cdn-cgi/trace` (`warp=`, `ip=`, `colo=`, `loc=`).
pub fn parse_cloudflare_trace(body: &str) -> CloudflareTrace {
    let mut out = CloudflareTrace::default();
    for raw in body.lines() {
        let line = raw.trim();
        if let Some((k, v)) = line.split_once('=') {
            match k {
                "warp" => out.warp_on = v.trim() == "on",
                "ip" => out.ip = v.trim().to_string(),
                "colo" => out.colo = v.trim().to_string(),
                "loc" => out.loc = v.trim().to_ascii_uppercase(),
                _ => {}
            }
        }
    }
    out
}

/// Полное общепринятое название страны на русском языке (с заглавной буквы)
/// по двухбуквенному коду ISO 3166-1 alpha-2.
pub fn country_name_ru(code: &str) -> Option<&'static str> {
    let c = code.trim();
    if c.len() != 2 || !c.is_ascii() {
        return None;
    }
    let up = c.to_ascii_uppercase();
    match up.as_str() {
        "AD" => Some("Андорра"),
        "AE" => Some("Объединённые Арабские Эмираты"),
        "AF" => Some("Афганистан"),
        "AG" => Some("Антигуа и Барбуда"),
        "AI" => Some("Ангилья"),
        "AL" => Some("Албания"),
        "AM" => Some("Армения"),
        "AO" => Some("Ангола"),
        "AQ" => Some("Антарктида"),
        "AR" => Some("Аргентина"),
        "AS" => Some("Американское Самоа"),
        "AT" => Some("Австрия"),
        "AU" => Some("Австралия"),
        "AW" => Some("Аруба"),
        "AX" => Some("Аландские острова"),
        "AZ" => Some("Азербайджан"),
        "BA" => Some("Босния и Герцеговина"),
        "BB" => Some("Барбадос"),
        "BD" => Some("Бангладеш"),
        "BE" => Some("Бельгия"),
        "BF" => Some("Буркина-Фасо"),
        "BG" => Some("Болгария"),
        "BH" => Some("Бахрейн"),
        "BI" => Some("Бурунди"),
        "BJ" => Some("Бенин"),
        "BL" => Some("Сен-Бартелеми"),
        "BM" => Some("Бермудские острова"),
        "BN" => Some("Бруней"),
        "BO" => Some("Боливия"),
        "BQ" => Some("Бонэйр, Синт-Эстатиус и Саба"),
        "BR" => Some("Бразилия"),
        "BS" => Some("Багамские острова"),
        "BT" => Some("Бутан"),
        "BV" => Some("Остров Буве"),
        "BW" => Some("Ботсвана"),
        "BY" => Some("Беларусь"),
        "BZ" => Some("Белиз"),
        "CA" => Some("Канада"),
        "CC" => Some("Кокосовые острова"),
        "CD" => Some("Демократическая Республика Конго"),
        "CF" => Some("Центральноафриканская Республика"),
        "CG" => Some("Республика Конго"),
        "CH" => Some("Швейцария"),
        "CI" => Some("Кот-д'Ивуар"),
        "CK" => Some("Острова Кука"),
        "CL" => Some("Чили"),
        "CM" => Some("Камерун"),
        "CN" => Some("Китай"),
        "CO" => Some("Колумбия"),
        "CR" => Some("Коста-Рика"),
        "CU" => Some("Куба"),
        "CV" => Some("Кабо-Верде"),
        "CW" => Some("Кюрасао"),
        "CX" => Some("Остров Рождества"),
        "CY" => Some("Кипр"),
        "CZ" => Some("Чехия"),
        "DE" => Some("Германия"),
        "DJ" => Some("Джибути"),
        "DK" => Some("Дания"),
        "DM" => Some("Доминика"),
        "DO" => Some("Доминиканская Республика"),
        "DZ" => Some("Алжир"),
        "EC" => Some("Эквадор"),
        "EE" => Some("Эстония"),
        "EG" => Some("Египет"),
        "EH" => Some("Западная Сахара"),
        "ER" => Some("Эритрея"),
        "ES" => Some("Испания"),
        "ET" => Some("Эфиопия"),
        "FI" => Some("Финляндия"),
        "FJ" => Some("Фиджи"),
        "FK" => Some("Фолклендские острова"),
        "FM" => Some("Микронезия"),
        "FO" => Some("Фарерские острова"),
        "FR" => Some("Франция"),
        "GA" => Some("Габон"),
        "GB" => Some("Великобритания"),
        "GD" => Some("Гренада"),
        "GE" => Some("Грузия"),
        "GF" => Some("Французская Гвиана"),
        "GG" => Some("Гернси"),
        "GH" => Some("Гана"),
        "GI" => Some("Гибралтар"),
        "GL" => Some("Гренландия"),
        "GM" => Some("Гамбия"),
        "GN" => Some("Гвинея"),
        "GP" => Some("Гваделупа"),
        "GQ" => Some("Экваториальная Гвинея"),
        "GR" => Some("Греция"),
        "GS" => Some("Южная Георгия и Южные Сандвичевы острова"),
        "GT" => Some("Гватемала"),
        "GU" => Some("Гуам"),
        "GW" => Some("Гвинея-Бисау"),
        "GY" => Some("Гайана"),
        "HK" => Some("Гонконг"),
        "HM" => Some("Остров Херд и острова Макдональд"),
        "HN" => Some("Гондурас"),
        "HR" => Some("Хорватия"),
        "HT" => Some("Гаити"),
        "HU" => Some("Венгрия"),
        "ID" => Some("Индонезия"),
        "IE" => Some("Ирландия"),
        "IL" => Some("Израиль"),
        "IM" => Some("Остров Мэн"),
        "IN" => Some("Индия"),
        "IO" => Some("Британская территория в Индийском океане"),
        "IQ" => Some("Ирак"),
        "IR" => Some("Иран"),
        "IS" => Some("Исландия"),
        "IT" => Some("Италия"),
        "JE" => Some("Джерси"),
        "JM" => Some("Ямайка"),
        "JO" => Some("Иордания"),
        "JP" => Some("Япония"),
        "KE" => Some("Кения"),
        "KG" => Some("Кыргызстан"),
        "KH" => Some("Камбоджа"),
        "KI" => Some("Кирибати"),
        "KM" => Some("Коморы"),
        "KN" => Some("Сент-Китс и Невис"),
        "KP" => Some("Северная Корея"),
        "KR" => Some("Южная Корея"),
        "KW" => Some("Кувейт"),
        "KY" => Some("Каймановы острова"),
        "KZ" => Some("Казахстан"),
        "LA" => Some("Лаос"),
        "LB" => Some("Ливан"),
        "LC" => Some("Сент-Люсия"),
        "LI" => Some("Лихтенштейн"),
        "LK" => Some("Шри-Ланка"),
        "LR" => Some("Либерия"),
        "LS" => Some("Лесото"),
        "LT" => Some("Литва"),
        "LU" => Some("Люксембург"),
        "LV" => Some("Латвия"),
        "LY" => Some("Ливия"),
        "MA" => Some("Марокко"),
        "MC" => Some("Монако"),
        "MD" => Some("Молдова"),
        "ME" => Some("Черногория"),
        "MF" => Some("Сен-Мартен"),
        "MG" => Some("Мадагаскар"),
        "MH" => Some("Маршалловы Острова"),
        "MK" => Some("Северная Македония"),
        "ML" => Some("Мали"),
        "MM" => Some("Мьянма"),
        "MN" => Some("Монголия"),
        "MO" => Some("Макао"),
        "MP" => Some("Северные Марианские острова"),
        "MQ" => Some("Мартиника"),
        "MR" => Some("Мавритания"),
        "MS" => Some("Монтсеррат"),
        "MT" => Some("Мальта"),
        "MU" => Some("Маврикий"),
        "MV" => Some("Мальдивы"),
        "MW" => Some("Малави"),
        "MX" => Some("Мексика"),
        "MY" => Some("Малайзия"),
        "MZ" => Some("Мозамбик"),
        "NA" => Some("Намибия"),
        "NC" => Some("Новая Каледония"),
        "NE" => Some("Нигер"),
        "NF" => Some("Остров Норфолк"),
        "NG" => Some("Нигерия"),
        "NI" => Some("Никарагуа"),
        "NL" => Some("Нидерланды"),
        "NO" => Some("Норвегия"),
        "NP" => Some("Непал"),
        "NR" => Some("Науру"),
        "NU" => Some("Ниуэ"),
        "NZ" => Some("Новая Зеландия"),
        "OM" => Some("Оман"),
        "PA" => Some("Панама"),
        "PE" => Some("Перу"),
        "PF" => Some("Французская Полинезия"),
        "PG" => Some("Папуа — Новая Гвинея"),
        "PH" => Some("Филиппины"),
        "PK" => Some("Пакистан"),
        "PL" => Some("Польша"),
        "PM" => Some("Сен-Пьер и Микелон"),
        "PN" => Some("Острова Питкэрн"),
        "PR" => Some("Пуэрто-Рико"),
        "PS" => Some("Палестина"),
        "PT" => Some("Португалия"),
        "PW" => Some("Палау"),
        "PY" => Some("Парагвай"),
        "QA" => Some("Катар"),
        "RE" => Some("Реюньон"),
        "RO" => Some("Румыния"),
        "RS" => Some("Сербия"),
        "RU" => Some("Россия"),
        "RW" => Some("Руанда"),
        "SA" => Some("Саудовская Аравия"),
        "SB" => Some("Соломоновы Острова"),
        "SC" => Some("Сейшельские Острова"),
        "SD" => Some("Судан"),
        "SE" => Some("Швеция"),
        "SG" => Some("Сингапур"),
        "SH" => Some("Остров Святой Елены"),
        "SI" => Some("Словения"),
        "SJ" => Some("Шпицберген и Ян-Майен"),
        "SK" => Some("Словакия"),
        "SL" => Some("Сьерра-Леоне"),
        "SM" => Some("Сан-Марино"),
        "SN" => Some("Сенегал"),
        "SO" => Some("Сомали"),
        "SR" => Some("Суринам"),
        "SS" => Some("Южный Судан"),
        "ST" => Some("Сан-Томе и Принсипи"),
        "SV" => Some("Сальвадор"),
        "SX" => Some("Синт-Мартен"),
        "SY" => Some("Сирия"),
        "SZ" => Some("Эсватини"),
        "TC" => Some("Острова Тёркс и Кайкос"),
        "TD" => Some("Чад"),
        "TF" => Some("Французские Южные территории"),
        "TG" => Some("Того"),
        "TH" => Some("Таиланд"),
        "TJ" => Some("Таджикистан"),
        "TK" => Some("Токелау"),
        "TL" => Some("Восточный Тимор"),
        "TM" => Some("Туркменистан"),
        "TN" => Some("Тунис"),
        "TO" => Some("Тонга"),
        "TR" => Some("Турция"),
        "TT" => Some("Тринидад и Тобаго"),
        "TV" => Some("Тувалу"),
        "TW" => Some("Тайвань"),
        "TZ" => Some("Танзания"),
        "UA" => Some("Украина"),
        "UG" => Some("Уганда"),
        "UM" => Some("Внешние малые острова США"),
        "US" => Some("Соединённые Штаты"),
        "UY" => Some("Уругвай"),
        "UZ" => Some("Узбекистан"),
        "VA" => Some("Ватикан"),
        "VC" => Some("Сент-Винсент и Гренадины"),
        "VE" => Some("Венесуэла"),
        "VG" => Some("Британские Виргинские острова"),
        "VI" => Some("Американские Виргинские острова"),
        "VN" => Some("Вьетнам"),
        "VU" => Some("Вануату"),
        "WF" => Some("Уоллис и Футуна"),
        "WS" => Some("Самоа"),
        "XK" => Some("Косово"),
        "YE" => Some("Йемен"),
        "YT" => Some("Майотта"),
        "ZA" => Some("Южная Африка"),
        "ZM" => Some("Замбия"),
        "ZW" => Some("Зимбабве"),
        _ => None,
    }
}

/// Возвращает строку статуса страны для главного экрана в верхнем регистре:
/// - полное русское название страны капсом, если ISO-код найден (например `НИДЕРЛАНДЫ`);
/// - сам 2-буквенный код в верхнем регистре, если код неизвестен (например `XX`);
/// - `"ПОДКЛЮЧЕНО"`, пока страна ещё не определена (пустой `loc`).
pub fn country_display_ru(loc: &str) -> String {
    let trimmed = loc.trim();
    if trimmed.is_empty() {
        return "ПОДКЛЮЧЕНО".to_string();
    }
    if let Some(name) = country_name_ru(trimmed) {
        name.to_uppercase()
    } else {
        trimmed.to_ascii_uppercase()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_ascii_input_does_not_panic() {
        // Byte index 8 falls in the middle of a multi-byte Cyrillic letter.
        for text in [
            "test привет",
            "проверь ссылку",
            "ссылка на подписку или vless://...",
            "🔒🔒🔒🔒",
            "abc\u{00e9}defgh",
        ] {
            assert!(parse(text).is_err(), "unexpected parse of {:?}", text);
        }
    }

    #[test]
    fn parses_basic_links() {
        let text = "\
vless://11111111-2222-3333-4444-555555555555@example.com:443?security=reality&sni=example.com&pbk=abc&sid=01&type=tcp#Test%20Node
trojan://pass@example.org:8443?sni=example.org#Trojan
ss://YWVzLTI1Ni1nY206cGFzcw==@example.net:8388#SS
hy2://pw@example.io:443?sni=example.io#HY2
";
        let servers = parse(text).expect("links should parse");
        assert_eq!(servers.len(), 4);
        assert_eq!(servers[0].name, "Test Node");
        assert_eq!(servers[0].typ, "vless");
        assert_eq!(servers[1].typ, "trojan");
        assert_eq!(servers[2].typ, "shadowsocks");
        assert_eq!(servers[3].typ, "hysteria2");
        for s in &servers {
            let ob: Value = serde_json::from_str(&s.outbound_json).unwrap();
            assert_eq!(ob["tag"], "proxy");
            assert_eq!(ob["server"], s.host.as_str());
        }
    }

    #[test]
    fn parses_wrapped_base64_subscription() {
        let raw = "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls#A\ntrojan://pass@example.org:8443#B";
        let encoded = base64::engine::general_purpose::STANDARD.encode(raw);
        let wrapped: String = encoded
            .as_bytes()
            .chunks(20)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        let servers = parse(&wrapped).expect("wrapped base64 should parse");
        assert_eq!(servers.len(), 2);
    }

    #[test]
    fn parses_reality_query_params_and_url_encoded_names() {
        let link = "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=reality&pbk=PubKey_123-abc&sid=abcd&sni=www.example.com&fp=chrome&flow=xtls-rprx-vision&type=ws&path=%2Fws%3Fed%3D2048&host=cdn.example.com&serviceName=svc#%D0%A1%D0%B5%D1%80%D0%B2%D0%B5%D1%80%20%E2%84%96%201";
        let servers = parse(link).expect("reality link should parse");
        assert_eq!(servers.len(), 1);
        let s = &servers[0];
        assert_eq!(s.name, "Сервер № 1");
        assert_eq!(s.host, "example.com");
        assert_eq!(s.port, 443);
        let ob: Value = serde_json::from_str(&s.outbound_json).unwrap();
        assert_eq!(ob["type"], "vless");
        // flow допустим только для VLESS поверх TCP с TLS/Reality; на ws — снимаем.
        assert!(ob.get("flow").is_none());
        assert_eq!(ob["tls"]["server_name"], "www.example.com");
        assert_eq!(ob["tls"]["reality"]["enabled"], true);
        assert_eq!(ob["tls"]["reality"]["public_key"], "PubKey_123-abc");
        assert_eq!(ob["tls"]["reality"]["short_id"], "abcd");
        assert_eq!(ob["tls"]["utls"]["fingerprint"], "chrome");
        assert_eq!(ob["transport"]["type"], "ws");
        assert_eq!(ob["transport"]["path"], "/ws?ed=2048");
        assert_eq!(ob["transport"]["headers"]["Host"], "cdn.example.com");
    }

    #[test]
    fn parses_singbox_json_outbounds_with_reality_and_tls() {
        let cfg = r#"{
            "outbounds": [
                {
                    "type": "vless",
                    "tag": "Reality Node",
                    "server": "r.example.com",
                    "server_port": 443,
                    "uuid": "11111111-2222-3333-4444-555555555555",
                    "flow": "xtls-rprx-vision",
                    "tls": {
                        "enabled": true,
                        "server_name": "www.example.com",
                        "reality": {"enabled": true, "public_key": "pbk", "short_id": "01"},
                        "utls": {"enabled": true, "fingerprint": "chrome"}
                    }
                },
                {
                    "type": "trojan",
                    "tag": "Trojan TLS",
                    "server": "t.example.org",
                    "server_port": "8443",
                    "password": "pw",
                    "tls": {"enabled": true, "server_name": "t.example.org"}
                },
                {
                    "type": "hysteria2",
                    "tag": "HY2 Node",
                    "server": "h.example.io",
                    "server_port": 443,
                    "password": "pw",
                    "tls": {"enabled": true, "server_name": "h.example.io"}
                },
                {
                    "type": "shadowsocks",
                    "tag": "SS Node",
                    "server": "s.example.net",
                    "server_port": 8388,
                    "method": "aes-256-gcm",
                    "password": "pw"
                },
                {"type": "direct", "tag": "direct"}
            ]
        }"#;
        let servers = parse(cfg).expect("sing-box JSON should parse");
        assert_eq!(servers.len(), 4);
        let names: Vec<&str> = servers.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["Reality Node", "Trojan TLS", "HY2 Node", "SS Node"]);
        let types: Vec<&str> = servers.iter().map(|s| s.typ.as_str()).collect();
        assert_eq!(types, ["vless", "trojan", "hysteria2", "shadowsocks"]);
        let ob: Value = serde_json::from_str(&servers[0].outbound_json).unwrap();
        assert_eq!(ob["tag"], "proxy");
        assert_eq!(ob["server"], "r.example.com");
        assert_eq!(ob["tls"]["reality"]["public_key"], "pbk");
        assert_eq!(ob["tls"]["reality"]["short_id"], "01");
        let trojan: Value = serde_json::from_str(&servers[1].outbound_json).unwrap();
        assert_eq!(trojan["server_port"], 8443);
    }

    #[test]
    fn parses_base64_encoded_singbox_json() {
        let cfg = r#"{"outbounds":[{"type":"vless","tag":"B64 Node","server":"b.example.com","server_port":443,"uuid":"u","tls":{"enabled":true,"server_name":"b.example.com"}}]}"#;
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(cfg);
        let servers = parse(&encoded).expect("base64 sing-box JSON should parse");
        assert_eq!(servers.len(), 1);
        assert_eq!(servers[0].name, "B64 Node");
    }

    #[test]
    fn parses_hysteria2_uri_variants() {
        let text = "\
hy2://pw@h1.example.io:443?insecure=1&sni=h1.example.io&obfs=salamander&obfs-password=op#HY2%20One
hysteria2://pw@h2.example.io:8443/?allowInsecure=1&peer=h2.example.io#HY2%20Two";
        let servers = parse(text).expect("hy2 links should parse");
        assert_eq!(servers.len(), 2);
        assert_eq!(servers[0].name, "HY2 One");
        assert_eq!(servers[0].port, 443);
        assert_eq!(servers[1].name, "HY2 Two");
        assert_eq!(servers[1].port, 8443);
        let ob: Value = serde_json::from_str(&servers[0].outbound_json).unwrap();
        assert_eq!(ob["tls"]["server_name"], "h1.example.io");
        assert_eq!(ob["tls"]["insecure"], true);
        assert_eq!(ob["obfs"]["type"], "salamander");
        assert_eq!(ob["obfs"]["password"], "op");
    }

    #[test]
    fn warp_config_routes_user_and_infra_direct() {
        let cfg: Value = serde_json::from_str(&build_warp_config(&["firefox.exe".into()])).unwrap();
        let names = cfg["route"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .find_map(|r| r.get("process_name"))
            .expect("process_name rule");
        let names = names.as_array().unwrap();
        let names: Vec<&str> = names.iter().map(|v| v.as_str().unwrap()).collect();
        let (firefox, infra) = if cfg!(target_os = "linux") {
            ("firefox", "usque")
        } else {
            ("firefox.exe", "usque.exe")
        };
        assert!(names.contains(&firefox));
        assert!(names.contains(&infra));
        assert!(!names.iter().any(|n| n.eq_ignore_ascii_case("cod23-cod.exe")));
        if !cfg!(target_os = "linux") {
            // Виджет не исключается из туннеля: его probe должен видеть WARP on.
            assert!(!names.iter().any(|n| n.eq_ignore_ascii_case("clix.exe")));
            assert!(names.iter().any(|n| n.eq_ignore_ascii_case("tunnel.exe")));
        }
        assert_eq!(cfg["route"]["final"], "warp");
    }

    #[test]
    fn vpn_config_routes_user_and_infra_direct() {
        let server = VpnServer {
            name: "s".into(),
            typ: "vless".into(),
            host: "example.com".into(),
            port: 443,
            outbound_json: r#"{"type":"vless","tag":"proxy","server":"example.com","server_port":443,"uuid":"u"}"#.into(),
            ping_ms: -1,
        };
        let cfg: Value = serde_json::from_str(&build_vpn_config(&server, &["firefox.exe".into()]).unwrap()).unwrap();
        let names = cfg["route"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .find_map(|r| r.get("process_name"))
            .expect("process_name rule");
        let names = names.as_array().unwrap();
        let names: Vec<&str> = names.iter().map(|v| v.as_str().unwrap()).collect();
        let firefox = if cfg!(target_os = "linux") {
            "firefox"
        } else {
            "firefox.exe"
        };
        assert!(names.contains(&firefox));
        assert!(!names.iter().any(|n| n.eq_ignore_ascii_case("cod23-cod.exe")));
        if !cfg!(target_os = "linux") {
            assert!(!names.iter().any(|n| n.eq_ignore_ascii_case("clix.exe")));
        }
        assert_eq!(cfg["route"]["final"], "proxy");
    }

    #[test]
    fn vpn_config_uses_new_dns_and_drops_legacy_direct_dns() {
        let server = VpnServer {
            name: "s".into(),
            typ: "vless".into(),
            host: "example.com".into(),
            port: 443,
            outbound_json: r#"{"type":"vless","tag":"proxy","server":"example.com","server_port":443,"uuid":"u"}"#.into(),
            ping_ms: -1,
        };
        let cfg: Value =
            serde_json::from_str(&build_vpn_config(&server, &[]).unwrap()).unwrap();

        // DNS: новый синтаксис sing-box 1.12–1.14+, без устаревшего `address`.
        assert_eq!(cfg["dns"]["final"], "remote-dns");
        let servers = cfg["dns"]["servers"].as_array().unwrap();
        assert_eq!(servers.len(), 3);
        let remote = servers.iter().find(|s| s["tag"] == "remote-dns").unwrap();
        assert_eq!(remote["type"], "https");
        assert_eq!(remote["server"], "1.1.1.1");
        assert_eq!(remote["detour"], "proxy");
        assert!(remote.get("address").is_none());
        let local = servers.iter().find(|s| s["tag"] == "local-dns").unwrap();
        assert_eq!(local["type"], "https");
        assert_eq!(local["server"], "1.1.1.1");
        assert!(local.get("detour").is_none());
        assert!(local.get("address").is_none());
        assert_eq!(cfg["dns"]["strategy"], "ipv4_only");
        let control_dns = servers.iter().find(|s| s["tag"] == "control-dns").unwrap();
        assert_eq!(control_dns["type"], "https");
        assert_eq!(control_dns["server"], "1.1.1.1");
        assert!(control_dns.get("detour").is_none());

        // proxy-outbound: домен сервера резолвится локальным DNS без петли.
        let outbounds = cfg["outbounds"].as_array().unwrap();
        let proxy = outbounds.iter().find(|o| o["tag"] == "proxy").unwrap();
        assert_eq!(proxy["domain_resolver"], "local-dns");
        assert_eq!(proxy["server"], "example.com");

        // route.rules: control-in → sniff → hijack-dns в самом начале; DNS не уходит в direct.
        let rules = cfg["route"]["rules"].as_array().unwrap();
        assert_eq!(rules[0]["inbound"][0], CONTROL_INBOUND_TAG);
        assert_eq!(rules[1]["action"], "sniff");
        assert_eq!(rules[2]["protocol"], "dns");
        assert_eq!(rules[2]["action"], "hijack-dns");
        assert!(rules[2].get("outbound").is_none());
        assert!(!rules.iter().any(|r| r
            .get("ip_cidr")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().any(|x| x == "1.1.1.1/32" || x == "1.0.0.1/32"))
            .unwrap_or(false)));

        // TUN в VPN-режиме НЕ исключает подсети Cloudflare WARP.
        let excl = cfg["inbounds"][0]["route_exclude_address"]
            .as_array()
            .unwrap();
        let excl: Vec<&str> = excl.iter().map(|v| v.as_str().unwrap()).collect();
        assert!(excl.contains(&"192.168.0.0/16"));
        assert!(!excl.iter().any(|e| e.starts_with("162.159.")));
        assert_eq!(cfg["route"]["final"], "proxy");
        assert_eq!(cfg["route"]["default_domain_resolver"], "local-dns");
    }

    #[test]
    fn control_inbound_bypasses_tunnel_and_probe_dns_is_direct() {
        let server = VpnServer {
            name: "s".into(),
            typ: "vless".into(),
            host: "example.com".into(),
            port: 443,
            outbound_json: r#"{"type":"vless","tag":"proxy","server":"example.com","server_port":443,"uuid":"u"}"#.into(),
            ping_ms: -1,
        };
        let vpn: Value =
            serde_json::from_str(&build_vpn_config(&server, &[]).unwrap()).unwrap();
        let warp: Value = serde_json::from_str(&build_warp_config(&[])).unwrap();
        for cfg in [&vpn, &warp] {
            // TUN остаётся первым inbound'ом, управляющий mixed — вторым.
            assert_eq!(cfg["inbounds"][0]["type"], "tun");
            let ctl = &cfg["inbounds"][1];
            assert_eq!(ctl["type"], "mixed");
            assert_eq!(ctl["tag"], CONTROL_INBOUND_TAG);
            assert_eq!(ctl["listen"], "127.0.0.1");
            let port = ctl["listen_port"].as_u64().expect("control port");
            assert!(port > 0 && port <= 65535);
            assert_ne!(port, 10808, "не занимать порт Happ");
            if cfg!(target_os = "windows") {
                assert_ne!(port, 1080, "не занимать SOCKS usque");
            }

            // Правило control-in стоит первым (до sniff/hijack-dns) и ведёт
            // в отдельный direct-выход с DoH-резолвером, а не в final.
            let rules = cfg["route"]["rules"].as_array().unwrap();
            assert_eq!(rules[0]["inbound"][0], CONTROL_INBOUND_TAG);
            assert_eq!(rules[0]["outbound"], "control-direct");
            let outbounds = cfg["outbounds"].as_array().unwrap();
            let ctl_out = outbounds
                .iter()
                .find(|o| o["tag"] == "control-direct")
                .expect("control-direct outbound");
            assert_eq!(ctl_out["type"], "direct");
            assert_eq!(ctl_out["domain_resolver"], "control-dns");

            // DNS проверки туннеля идёт в прямой DoH, а не через прокси.
            let dns_rules = cfg["dns"]["rules"].as_array().unwrap();
            assert!(dns_rules.iter().any(|r| {
                r["server"] == "control-dns"
                    && r["domain"]
                        .as_array()
                        .map(|a| a.iter().any(|d| d == "www.cloudflare.com"))
                        .unwrap_or(false)
            }));
        }
        // В VPN-режиме proxy остаётся первым outbound'ом (его читает
        // apply_direct_apps при пересборке конфига).
        assert_eq!(vpn["outbounds"][0]["tag"], "proxy");
        assert_eq!(vpn["route"]["final"], "proxy");
        assert_eq!(warp["route"]["final"], "warp");
    }

    #[test]
    fn warp_config_keeps_warp_endpoint_excludes_and_dns_detour() {
        let cfg: Value = serde_json::from_str(&build_warp_config(&[])).unwrap();
        let excl = cfg["inbounds"][0]["route_exclude_address"]
            .as_array()
            .unwrap();
        let excl: Vec<&str> = excl.iter().map(|v| v.as_str().unwrap()).collect();
        assert!(excl.contains(&"162.159.198.0/24"));
        // В WARP-конфиге remote-dns идёт через warp-outbound, а не через proxy.
        let remote = cfg["dns"]["servers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["tag"] == "remote-dns")
            .unwrap();
        assert_eq!(remote["detour"], "warp");
        assert_eq!(cfg["dns"]["final"], "remote-dns");
        let warp = cfg["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "warp")
            .unwrap();
        assert!(warp.get("domain_resolver").is_none());
        let rules = cfg["route"]["rules"].as_array().unwrap();
        assert_eq!(rules[0]["inbound"][0], CONTROL_INBOUND_TAG);
        assert_eq!(rules[1]["action"], "sniff");
        assert_eq!(rules[2]["action"], "hijack-dns");
    }

    #[test]
    fn warp_tun_mtu_matches_usque_and_happ_proxy_routes_selected_apps() {
        // WARP: TUN MTU 1280 (как внутренний netstack usque), не 1400.
        let cfg: Value = serde_json::from_str(&build_warp_config(&[])).unwrap();
        assert_eq!(cfg["inbounds"][0]["mtu"], 1280);
        assert_eq!(cfg["inbounds"][0]["address"][0], "172.30.0.1/30");
        assert!(cfg["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .all(|o| o["tag"] != "happ"));
        assert!(cfg["route"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["outbound"] != "happ"));

        // Без выбранных приложений outbound happ не создаётся.
        let cfg: Value =
            serde_json::from_str(&build_warp_config_full(&[], &[], Some(10808))).unwrap();
        assert_eq!(cfg["inbounds"][0]["mtu"], 1280);
        assert!(cfg["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .all(|o| o["tag"] != "happ"));

        // Произвольный список процессов (например, выбранные в Happ Discord):
        // INFRA_NAMES и SELF_NAMES отфильтровываются, а правило direct стоит строго ДО happ.
        let via = vec![
            "Discord.exe".to_string(),
            "example-app.exe".to_string(),
            "sing-box.exe".to_string(),
            "clix.exe".to_string(),
        ];
        let cfg: Value =
            serde_json::from_str(&build_warp_config_with_happ(&[], &[], Some(10808), &via))
                .unwrap();
        let outbounds = cfg["outbounds"].as_array().unwrap();
        let happ = outbounds
            .iter()
            .find(|o| o["tag"] == "happ")
            .expect("happ outbound");
        assert_eq!(happ["type"], "socks");
        assert_eq!(happ["server"], "127.0.0.1");
        assert_eq!(happ["server_port"], 10808);
        let rules = cfg["route"]["rules"].as_array().unwrap();
        let happ_rule = rules.iter().find(|r| r["outbound"] == "happ").unwrap();
        let names: Vec<&str> = happ_rule["process_name"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(names, vec!["Discord.exe", "example-app.exe"]);
        let happ_pos = rules.iter().position(|r| r["outbound"] == "happ").unwrap();
        let direct_pos = rules
            .iter()
            .position(|r| r["outbound"] == "direct" && r.get("process_name").is_some())
            .unwrap();
        assert!(direct_pos < happ_pos);
        assert_eq!(cfg["route"]["final"], "warp");

        // VPN-режим: MTU не меняем (1400).
        let server = VpnServer {
            name: "s".into(),
            typ: "vless".into(),
            host: "example.com".into(),
            port: 443,
            outbound_json: r#"{"type":"vless","tag":"proxy","server":"example.com","server_port":443,"uuid":"u"}"#.into(),
            ping_ms: -1,
        };
        let vpn: Value =
            serde_json::from_str(&build_vpn_config(&server, &[]).unwrap()).unwrap();
        assert_eq!(vpn["inbounds"][0]["mtu"], 1400);
    }

    #[test]
    fn parses_subscription_userinfo_header() {
        let raw = "HTTP/1.1 302 Found\r\nlocation: https://sub.example.com/real\r\n\r\n\
HTTP/1.1 200 OK\r\nProfile-Title: My VPN\r\nSubscription-Userinfo: upload=1024; download=2048; total=10737418240; expire=1800000000\r\n\r\n";
        let info = extract_subscription_userinfo(raw).unwrap();
        assert_eq!(info.upload, Some(1024));
        assert_eq!(info.download, Some(2048));
        assert_eq!(info.total, Some(10737418240));
        assert_eq!(info.expire, Some(1800000000));
        let partial = parse_subscription_userinfo("upload=1; total=100; unknown=x").unwrap();
        assert_eq!(partial.upload, Some(1));
        assert_eq!(partial.download, None);
        assert_eq!(partial.total, Some(100));
        assert_eq!(partial.expire, None);
        // expire в миллисекундах нормализуется до секунд.
        let ms = parse_subscription_userinfo("upload=1; expire=1800000000000").unwrap();
        assert_eq!(ms.expire, Some(1800000000));
        assert!(parse_subscription_userinfo("garbage=1; foo=bar").is_none());
        assert!(extract_subscription_userinfo("content-type: text/plain\r\n").is_none());
    }

    #[test]
    fn parses_profile_title_header_variants() {
        let plain = "HTTP/2 200\r\nprofile-title: ExampleVPN\r\ncontent-type: text/plain\r\n\r\n";
        assert_eq!(extract_profile_title(plain).as_deref(), Some("ExampleVPN"));
        let encoded = base64::engine::general_purpose::STANDARD.encode("ExampleVPN Premium");
        let b64 = format!("HTTP/1.1 200 OK\r\nProfile-Title: base64:{}\r\n\r\n", encoded);
        assert_eq!(extract_profile_title(&b64).as_deref(), Some("ExampleVPN Premium"));
        let pct = "profile-title: %D0%9C%D0%BE%D0%B9%20VPN\r\n";
        assert_eq!(extract_profile_title(pct).as_deref(), Some("Мой VPN"));
        assert_eq!(extract_profile_title("content-type: text/plain\r\n"), None);
    }

    #[test]
    fn derives_provider_name_from_subscription_url() {
        assert_eq!(
            provider_from_url("https://example.com/api/sub/token?x=1").as_deref(),
            Some("EXAMPLE")
        );
        assert_eq!(
            provider_from_url("https://sub.example.com:8443/sub/abc").as_deref(),
            Some("EXAMPLE")
        );
        assert_eq!(
            provider_from_url("https://www.example.co.uk/sub").as_deref(),
            Some("EXAMPLE")
        );
        assert_eq!(
            provider_from_url("https://203.0.113.7/sub").as_deref(),
            Some("203.0.113.7")
        );
        assert_eq!(provider_from_url("not a url"), None);
        assert_eq!(provider_from_source("https://example.com/sub"), "EXAMPLE");
        assert_eq!(provider_from_source("vless://uuid@example.com:443"), "ЛОКАЛЬНЫЙ КОНФИГ");
    }

    #[test]
    fn linux_normalizes_process_names_case_sensitively() {
        #[cfg(target_os = "linux")]
        {
            assert_eq!(normalize_app_name("/usr/lib/firefox/firefox"), "firefox");
            assert_eq!(normalize_app_name("Firefox"), "Firefox");
            assert_eq!(normalize_app_name("firefox.exe"), "firefox");
            assert_eq!(normalize_app_name(r"C:\Apps\Discord.exe"), "Discord");
            assert_eq!(normalize_app_name("  "), "");
        }
        #[cfg(not(target_os = "linux"))]
        {
            assert_eq!(normalize_app_name("Firefox"), "firefox.exe");
        }
    }

    #[test]
    fn parses_clash_yaml_proxies_and_proxy_groups() {
        let yaml = r#"proxies:
  - name: "Germany Reality"
    type: vless
    server: de.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    network: ws
    tls: true
    servername: www.example.com
    client-fingerprint: chrome
    reality-opts:
      public-key: pbk123
      short-id: abcd
    ws-opts:
      path: /ws
      headers:
        Host: cdn.example.com
  - name: "Trojan TLS"
    type: trojan
    server: tr.example.org
    port: 8443
    password: secret
    sni: tr.example.org
    skip-cert-verify: true
  - name: "WG AWG"
    type: amneziawg
    private-key: privkey
    ip: 10.8.0.2
    mtu: 1280
    jc: 4
    jmin: 40
    jmax: 70
    s1: 10
    s2: 20
    h1: 100
    h2: 200
    h3: 300
    h4: 400
    peers:
      - server: wg.example.com
        port: 51820
        public-key: pubkey
        reserved: [1, 2, 3]
  - name: "SS Node"
    type: ss
    server: ss.example.net
    port: 8388
    cipher: aes-256-gcm
    password: pw
  - name: "HY2 Node"
    type: hysteria2
    server: hy.example.io
    port: 443
    password: pw
    obfs: salamander
    obfs-password: op
    sni: hy.example.io
proxy-groups:
  - name: Proxy
    type: select
    proxies:
      - WG AWG
      - DIRECT
      - Germany Reality
      - Trojan TLS
rules:
  - MATCH,Proxy
"#;
        let servers = parse(yaml).expect("Clash YAML should parse");
        assert_eq!(servers.len(), 5);
        // proxy-groups задают порядок узлов; SS/HY2 не упомянуты — идут в конце.
        let names: Vec<&str> = servers.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(
            names,
            ["WG AWG", "Germany Reality", "Trojan TLS", "SS Node", "HY2 Node"]
        );
        let by_name = |n: &str| servers.iter().find(|s| s.name == n).unwrap();

        let vless = by_name("Germany Reality");
        assert_eq!(vless.typ, "vless");
        assert_eq!(vless.host, "de.example.com");
        assert_eq!(vless.port, 443);
        let ob: Value = serde_json::from_str(&vless.outbound_json).unwrap();
        assert_eq!(ob["type"], "vless");
        assert_eq!(ob["uuid"], "11111111-2222-3333-4444-555555555555");
        assert_eq!(ob["tls"]["server_name"], "www.example.com");
        assert_eq!(ob["tls"]["reality"]["enabled"], true);
        assert_eq!(ob["tls"]["reality"]["public_key"], "pbk123");
        assert_eq!(ob["tls"]["reality"]["short_id"], "abcd");
        assert_eq!(ob["tls"]["utls"]["fingerprint"], "chrome");
        assert_eq!(ob["transport"]["type"], "ws");
        assert_eq!(ob["transport"]["path"], "/ws");
        assert_eq!(ob["transport"]["headers"]["Host"], "cdn.example.com");

        let trojan = by_name("Trojan TLS");
        assert_eq!(trojan.typ, "trojan");
        let ob: Value = serde_json::from_str(&trojan.outbound_json).unwrap();
        assert_eq!(ob["password"], "secret");
        assert_eq!(ob["tls"]["enabled"], true);
        assert_eq!(ob["tls"]["insecure"], true);
        assert_eq!(ob["tls"]["server_name"], "tr.example.org");

        let wg = by_name("WG AWG");
        assert_eq!(wg.typ, "wireguard");
        assert_eq!(wg.host, "wg.example.com");
        assert_eq!(wg.port, 51820);
        let ob: Value = serde_json::from_str(&wg.outbound_json).unwrap();
        assert_eq!(ob["type"], "wireguard");
        assert_eq!(ob["private_key"], "privkey");
        assert_eq!(ob["peer_public_key"], "pubkey");
        assert_eq!(ob["local_address"], json!(["10.8.0.2/32"]));
        assert_eq!(ob["mtu"], 1280);
        assert_eq!(ob["reserved"], json!([1, 2, 3]));
        for (k, v) in [
            ("jc", 4),
            ("jmin", 40),
            ("jmax", 70),
            ("s1", 10),
            ("s2", 20),
            ("h1", 100),
            ("h2", 200),
            ("h3", 300),
            ("h4", 400),
        ] {
            assert_eq!(ob[k], json!(v), "AWG param {}", k);
        }

        let hy2 = by_name("HY2 Node");
        assert_eq!(hy2.typ, "hysteria2");
        let ob: Value = serde_json::from_str(&hy2.outbound_json).unwrap();
        assert_eq!(ob["obfs"]["type"], "salamander");
        assert_eq!(ob["obfs"]["password"], "op");
    }

    #[test]
    fn clash_yaml_without_proxies_is_reported_as_error() {
        // Валидный YAML без proxies не должен приниматься как Clash-подписка.
        assert!(parse("proxies: []\nproxy-groups: []\n").is_err());
        assert!(parse("port: 7890\nmode: rule\n").is_err());
    }

    #[test]
    fn parses_wireguard_and_amneziawg_uris() {
        let uri = "wireguard://cHJpdmF0eWtleQ==@wg.example.com:51820?public_key=cHVibGlja2V5&address=10.0.0.2/32,fd00::2/128&mtu=1280&reserved=1,2,3&jc=4&jmin=40&jmax=70&s1=10&s2=20&h1=100&h2=200&h3=300&h4=400#WG%20Node";
        let servers = parse(uri).expect("wireguard:// should parse");
        assert_eq!(servers.len(), 1);
        let s = &servers[0];
        assert_eq!(s.name, "WG Node");
        assert_eq!(s.typ, "wireguard");
        assert_eq!(s.host, "wg.example.com");
        assert_eq!(s.port, 51820);
        let ob: Value = serde_json::from_str(&s.outbound_json).unwrap();
        assert_eq!(ob["type"], "wireguard");
        assert_eq!(ob["server"], "wg.example.com");
        assert_eq!(ob["server_port"], 51820);
        assert_eq!(ob["private_key"], "cHJpdmF0eWtleQ==");
        assert_eq!(ob["peer_public_key"], "cHVibGlja2V5");
        assert_eq!(ob["local_address"], json!(["10.0.0.2/32", "fd00::2/128"]));
        assert_eq!(ob["mtu"], 1280);
        assert_eq!(ob["reserved"], json!([1, 2, 3]));
        for (k, v) in [
            ("jc", 4),
            ("jmin", 40),
            ("jmax", 70),
            ("s1", 10),
            ("s2", 20),
            ("h1", 100),
            ("h2", 200),
            ("h3", 300),
            ("h4", 400),
        ] {
            assert_eq!(ob[k], json!(v), "AWG param {}", k);
        }

        // wg://: ключи в query, reserved как base64/hex, порт по умолчанию 51820.
        let wg = "wg://wg2.example.com?private_key=priv&peer_public_key=pub&reserved=AQID&pre_shared_key=psk&mtu=1420#WG2";
        let servers = parse(wg).expect("wg:// should parse");
        assert_eq!(servers.len(), 1);
        assert_eq!(servers[0].port, 51820);
        let ob: Value = serde_json::from_str(&servers[0].outbound_json).unwrap();
        assert_eq!(ob["private_key"], "priv");
        assert_eq!(ob["peer_public_key"], "pub");
        assert_eq!(ob["pre_shared_key"], "psk");
        assert_eq!(ob["reserved"], json!([1, 2, 3]));
        assert_eq!(ob["mtu"], 1420);

        let hex = "wg://wg3.example.com:51821?private_key=priv&public_key=pub&reserved=0x0a,0x0b,0x0c#WG3";
        let servers = parse(hex).expect("wg:// with hex reserved should parse");
        let ob: Value = serde_json::from_str(&servers[0].outbound_json).unwrap();
        assert_eq!(ob["reserved"], json!([10, 11, 12]));

        assert_eq!(parse_reserved("1,2,3"), Some(vec![1, 2, 3]));
        assert_eq!(parse_reserved("AQID"), Some(vec![1, 2, 3]));
        assert_eq!(parse_reserved("!!!not-base64!!!"), None);
    }

    #[test]
    fn parses_hysteria_v1_uri() {
        let uri = "hysteria://hy.example.com:8443?auth=secret&peer=cdn.example.com&upmbps=50&downmbps=100%20Mbps&protocol=udp&obfs=xplus&obfsParam=mysecret&alpn=h3&insecure=1#HY1%20Node";
        let servers = parse(uri).expect("hysteria:// should parse");
        assert_eq!(servers.len(), 1);
        let s = &servers[0];
        assert_eq!(s.name, "HY1 Node");
        assert_eq!(s.typ, "hysteria");
        assert_eq!(s.host, "hy.example.com");
        assert_eq!(s.port, 8443);
        let ob: Value = serde_json::from_str(&s.outbound_json).unwrap();
        assert_eq!(ob["type"], "hysteria");
        assert_eq!(ob["server"], "hy.example.com");
        assert_eq!(ob["server_port"], 8443);
        assert_eq!(ob["auth_str"], "secret");
        // `protocol` — поле Xray, в sing-box 1.14 у hysteria его нет.
        assert!(ob.get("protocol").is_none());
        assert_eq!(ob["up_mbps"], 50);
        assert_eq!(ob["down_mbps"], 100);
        // В sing-box `obfs` — это пароль обфускации (`obfsParam`), а не режим "xplus".
        assert_eq!(ob["obfs"], "mysecret");
        assert_eq!(ob["tls"]["enabled"], true);
        assert_eq!(ob["tls"]["server_name"], "cdn.example.com");
        assert_eq!(ob["tls"]["insecure"], true);
        assert_eq!(ob["tls"]["alpn"], json!(["h3"]));

        // `obfs=xplus` без пароля не должен уходить в sing-box как пароль "xplus".
        let s_nopw = parse("hysteria://hy.example.com:8443?auth=secret&obfs=xplus#NoPw").unwrap();
        let ob_nopw: Value = serde_json::from_str(&s_nopw[0].outbound_json).unwrap();
        assert!(ob_nopw.get("obfs").is_none());

        // userinfo как auth, sni из query, порт по умолчанию.
        let s2 = parse("hysteria://userpass@hy2.example.com?sni=sni.example.com#HY1b").unwrap();
        assert_eq!(s2.len(), 1);
        assert_eq!(s2[0].port, 443);
        let ob: Value = serde_json::from_str(&s2[0].outbound_json).unwrap();
        assert_eq!(ob["auth_str"], "userpass");
        assert_eq!(ob["tls"]["server_name"], "sni.example.com");
    }

    #[test]
    fn parses_singbox_hysteria_and_amneziawg_outbounds() {
        let cfg = r#"{
            "outbounds": [
                {
                    "type": "hysteria",
                    "tag": "HY1 SB",
                    "server": "h.example.com",
                    "server_port": 443,
                    "auth_str": "pw",
                    "up_mbps": 20,
                    "down_mbps": 50
                },
                {
                    "type": "amneziawg",
                    "tag": "AWG SB",
                    "server": "w.example.com",
                    "server_port": 51820,
                    "private_key": "priv",
                    "peer_public_key": "pub",
                    "local_address": ["10.0.0.2/32"],
                    "jc": 5,
                    "h1": 123
                },
                {"type": "direct", "tag": "direct"}
            ]
        }"#;
        let servers = parse(cfg).expect("sing-box JSON should parse");
        assert_eq!(servers.len(), 2);
        assert_eq!(servers[0].typ, "hysteria");
        assert_eq!(servers[1].typ, "wireguard");
        let ob: Value = serde_json::from_str(&servers[1].outbound_json).unwrap();
        assert_eq!(ob["type"], "wireguard");
        assert_eq!(ob["tag"], "proxy");
        assert_eq!(ob["jc"], 5);
        assert_eq!(ob["h1"], 123);
        assert!(ob.get("awg_type").is_none());
    }

    #[test]
    fn sticky_selection_matches_by_identity_then_name() {
        let make = |name: &str, host: &str, port: u16, uuid: &str| VpnServer {
            name: name.into(),
            typ: "vless".into(),
            host: host.into(),
            port,
            outbound_json: json!({
                "type": "vless",
                "tag": "proxy",
                "server": host,
                "server_port": port,
                "uuid": uuid
            })
            .to_string(),
            ping_ms: -1,
        };
        let old = make("Бывший Берлин", "de.example.com", 443, "uuid-1");
        // Сервер переименован, но протокол/адрес/порт/uuid те же — находим по ключу.
        let renamed = make("Berlin New", "de.example.com", 443, "uuid-1");
        let other = make("Другой", "nl.example.com", 443, "uuid-2");
        let new_list = vec![other.clone(), renamed.clone()];
        let (idx, removed) = choose_sticky_selection(Some(&old), &new_list);
        assert_eq!(idx, 1);
        assert!(!removed);

        // Другой uuid при том же адресе — это другой узел; остаётся fallback по имени.
        let same_host_other_uuid = make("Другой", "de.example.com", 443, "uuid-9");
        let new_list = vec![same_host_other_uuid, make("Бывший Берлин", "de2.example.com", 443, "uuid-5")];
        let (idx, removed) = choose_sticky_selection(Some(&old), &new_list);
        // Ключ не совпал, но имя совпало со вторым элементом.
        assert_eq!(idx, 1);
        assert!(!removed);

        // Совсем нет совпадений — первый доступный и флаг удаления.
        let new_list = vec![other.clone(), make("Третий", "fi.example.com", 443, "uuid-3")];
        let (idx, removed) = choose_sticky_selection(Some(&old), &new_list);
        assert_eq!(idx, 0);
        assert!(removed);
        assert_eq!(server_stable_key(&old), "vless|de.example.com|443|uuid-1");

        // Без старого выбора и на пустом списке.
        assert_eq!(choose_sticky_selection(None, &new_list), (0, false));
        assert_eq!(choose_sticky_selection(Some(&old), &[]), (0, true));
    }

    #[test]
    fn hot_reload_only_when_active_node_params_change() {
        let node = |name: &str, host: &str, sni: &str, pbk: &str, path: &str| VpnServer {
            name: name.into(),
            typ: "vless".into(),
            host: host.into(),
            port: 443,
            outbound_json: json!({
                "type": "vless",
                "tag": "proxy",
                "server": host,
                "server_port": 443,
                "uuid": "u-1",
                "tls": {
                    "enabled": true,
                    "server_name": sni,
                    "reality": {"enabled": true, "public_key": pbk, "short_id": "01"}
                },
                "transport": {"type": "ws", "path": path}
            })
            .to_string(),
            ping_ms: -1,
        };
        let old = node("Berlin", "de.example.com", "www.example.com", "pbk-old", "/ws");
        let old_list = vec![node("Amsterdam", "nl.example.com", "nl.example.com", "pbk-nl", "/"), old.clone()];

        // VPN выключен — перезапускать нечего.
        let changed = node("Berlin", "de2.example.com", "www.example.com", "pbk-old", "/ws");
        assert!(hot_reload_server(&old_list, 1, &[changed.clone()], 0, false, "Amsterdam").is_none());
        // Пустое имя активного узла — берётся старый выбранный (Berlin, индекс 1).
        assert!(hot_reload_server(&old_list, 1, &[changed.clone()], 0, true, "").is_some());

        // Активен другой узел (Amsterdam), его параметры не изменились — туннель не рвём,
        // даже если у выбранного Berlin изменился сервер.
        let new_list = vec![
            node("Amsterdam", "nl.example.com", "nl.example.com", "pbk-nl", "/"),
            changed.clone(),
        ];
        assert!(hot_reload_server(&old_list, 0, &new_list, 1, true, "Amsterdam").is_none());

        // Изменился только ping/имя — перезапуск не нужен.
        let mut renamed = old.clone();
        renamed.name = "Berlin (new)".to_string();
        renamed.ping_ms = 42;
        let new_list = vec![renamed.clone()];
        assert!(hot_reload_server(&old_list, 1, &new_list, 0, true, "Berlin").is_none());
        assert!(!outbound_params_changed(&old, &renamed));

        // Изменился IP активного узла.
        let new_list = vec![changed.clone()];
        let target = hot_reload_server(&old_list, 1, &new_list, 0, true, "Berlin").expect("reload");
        assert_eq!(target.host, "de2.example.com");
        assert!(outbound_params_changed(&old, &changed));

        // Изменились SNI / Reality pbk / путь транспорта — тоже перезапуск.
        for (sni, pbk, path) in [
            ("other.example.com", "pbk-old", "/ws"),
            ("www.example.com", "pbk-new", "/ws"),
            ("www.example.com", "pbk-old", "/ws2"),
        ] {
            let changed = node("Berlin", "de.example.com", sni, pbk, path);
            let new_list = vec![changed];
            let target = hot_reload_server(&old_list, 1, &new_list, 0, true, "Berlin").expect("reload");
            assert_eq!(target.typ, "vless");
        }

        // Активный узел удалён из подписки — переключаемся на новый выбранный.
        let new_list = vec![node("Amsterdam", "nl.example.com", "nl.example.com", "pbk-nl", "/")];
        let target = hot_reload_server(&old_list, 1, &new_list, 0, true, "Berlin").expect("reload");
        assert_eq!(target.name, "Amsterdam");
        // Пустой новый список — перезапускать не на чем.
        assert!(hot_reload_server(&old_list, 1, &[], 0, true, "Berlin").is_none());
    }

    #[test]
    fn active_server_rename_detects_renamed_but_unchanged_node() {
        let node = |name: &str, host: &str| VpnServer {
            name: name.into(),
            typ: "vless".into(),
            host: host.into(),
            port: 443,
            outbound_json: json!({
                "type": "vless",
                "tag": "proxy",
                "server": host,
                "server_port": 443,
                "uuid": "u-1"
            })
            .to_string(),
            ping_ms: -1,
        };
        let old_list = vec![node("Berlin", "de.example.com")];
        let renamed = vec![node("Berlin | DE", "de.example.com")];
        assert_eq!(
            active_server_rename(&old_list, "berlin", &renamed).as_deref(),
            Some("Berlin | DE")
        );
        // Имя не изменилось / активный узел исчез / имя пустое — None.
        assert!(active_server_rename(&old_list, "Berlin", &old_list).is_none());
        let gone = vec![node("Amsterdam", "nl.example.com")];
        assert!(active_server_rename(&old_list, "Berlin", &gone).is_none());
        assert!(active_server_rename(&old_list, "", &renamed).is_none());
        assert!(active_server_rename(&old_list, "Unknown", &renamed).is_none());
    }

    fn server_from_json(ob: Value) -> VpnServer {
        let typ = ob["type"].as_str().unwrap_or("").to_string();
        let host = ob["server"].as_str().unwrap_or("").to_string();
        let port = ob["server_port"].as_u64().unwrap_or(443) as u16;
        VpnServer {
            name: "test".into(),
            typ,
            host,
            port,
            outbound_json: ob.to_string(),
            ping_ms: -1,
        }
    }

    #[test]
    fn removes_spider_x_and_sanitizes_old_stored_reality_config() {
        // Старый сохранённый сервер в vpn-servers.json содержит spider_x.
        let server = server_from_json(json!({
            "type": "vless",
            "tag": "proxy",
            "server": "vpn.example.com",
            "server_port": 443,
            "uuid": "11111111-2222-3333-4444-555555555555",
            "flow": "xtls-rprx-vision",
            "tls": {
                "enabled": true,
                "server_name": "vpn.example.com",
                "reality": {
                    "enabled": true,
                    "public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                    "short_id": "0123456789abcdef",
                    "spider_x": "/"
                },
                "utls": {"enabled": true, "fingerprint": "firefox", "foo": 1},
                "unknown_tls": true
            }
        }));
        let cfg_text = build_vpn_config(&server, &[]).expect("config should build");
        assert!(!cfg_text.contains("spider_x"));
        let cfg: Value = serde_json::from_str(&cfg_text).unwrap();
        let proxy = cfg["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "proxy")
            .unwrap();
        assert_eq!(proxy["flow"], "xtls-rprx-vision");
        assert_eq!(proxy["domain_resolver"], "local-dns");
        assert_eq!(proxy["tls"]["reality"]["public_key"], "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
        assert!(proxy["tls"]["reality"].get("spider_x").is_none());
        assert!(proxy["tls"].get("unknown_tls").is_none());
        assert!(proxy["tls"]["utls"].get("foo").is_none());
        assert_eq!(proxy["tls"]["utls"]["fingerprint"], "firefox");

        // Парсинг sing-box JSON подписки тоже вычищает spider_x/лишние поля.
        let sub = r#"{"outbounds":[{"type":"vless","tag":"R","server":"r.example.com","server_port":443,"uuid":"u","tls":{"enabled":true,"server_name":"r.example.com","reality":{"enabled":true,"public_key":"pbk","short_id":"","spider_x":"/"}}}]}"#;
        let parsed = parse(sub).expect("parse");
        let ob: Value = serde_json::from_str(&parsed[0].outbound_json).unwrap();
        assert!(ob["tls"]["reality"].get("spider_x").is_none());
        assert_eq!(ob["tls"]["reality"]["short_id"], "");
        // Reality без uTLS в исходнике — добавляем chrome, иначе sing-box падает.
        assert_eq!(ob["tls"]["utls"]["fingerprint"], "chrome");

        // flow xtls-rprx-vision-udp443 (Xray) нормализуется в vision.
        let s = parse("vless://11111111-2222-3333-4444-555555555555@example.com:443?security=reality&pbk=abc&sid=01&flow=xtls-rprx-vision-udp443&sni=example.com#X").unwrap();
        let ob: Value = serde_json::from_str(&s[0].outbound_json).unwrap();
        assert_eq!(ob["flow"], "xtls-rprx-vision");
    }

    #[test]
    fn flow_only_for_tcp_tls_and_transports_are_normalized() {
        // TCP+TLS+flow — сохраняем.
        let s = parse("vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls&sni=example.com&type=tcp&flow=xtls-rprx-vision#TCP").unwrap();
        let ob: Value = serde_json::from_str(&s[0].outbound_json).unwrap();
        assert_eq!(ob["flow"], "xtls-rprx-vision");

        // ws + flow — flow снимаем.
        let s = parse("vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls&sni=example.com&type=ws&path=%2Fws&host=cdn.example.com&flow=xtls-rprx-vision#WS").unwrap();
        let ob: Value = serde_json::from_str(&s[0].outbound_json).unwrap();
        assert!(ob.get("flow").is_none());
        assert_eq!(ob["transport"]["type"], "ws");
        assert_eq!(ob["transport"]["headers"]["Host"], "cdn.example.com");

        // httpupgrade и quic поддерживаются.
        let s = parse("vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls&sni=example.com&type=httpupgrade&path=%2Fup&host=cdn.example.com#HU").unwrap();
        let ob: Value = serde_json::from_str(&s[0].outbound_json).unwrap();
        assert_eq!(ob["transport"]["type"], "httpupgrade");
        assert_eq!(ob["transport"]["host"], "cdn.example.com");
        assert_eq!(ob["transport"]["path"], "/up");
        let s = parse("vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls&sni=example.com&type=quic#Q").unwrap();
        let ob: Value = serde_json::from_str(&s[0].outbound_json).unwrap();
        assert_eq!(ob["transport"]["type"], "quic");

        // xhttp/splithttp неподдерживаемы: не молчим, а отдаём понятную ошибку.
        for net in ["xhttp", "splithttp"] {
            let uri = format!(
                "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls&sni=example.com&type={}#N",
                net
            );
            let s = parse(&uri).unwrap();
            let err = build_vpn_config(&s[0], &[]).expect_err("must fail");
            assert!(err.contains(net), "err = {}", err);
            assert!(err.contains("не поддерживается"), "err = {}", err);
        }

        // sing-box JSON: ws host переносится в headers, httpupgrade без max_early_data,
        // http host-строка становится массивом.
        let cfg = r#"{"outbounds":[
            {"type":"vless","tag":"W","server":"a.com","server_port":443,"uuid":"u","tls":{"enabled":true,"server_name":"a.com"},"transport":{"type":"ws","host":"cdn.a.com","path":"/w","headers":{"X-Test":"1"}},"flow":"xtls-rprx-vision"},
            {"type":"vless","tag":"H","server":"b.com","server_port":443,"uuid":"u","tls":{"enabled":true,"server_name":"b.com"},"transport":{"type":"httpupgrade","host":"cdn.b.com","path":"/h","max_early_data":2048}},
            {"type":"vless","tag":"P","server":"c.com","server_port":443,"uuid":"u","tls":{"enabled":true,"server_name":"c.com"},"transport":{"type":"http","host":"cdn.c.com","path":"/p"}}
        ]}"#;
        let parsed = parse(cfg).unwrap();
        let w: Value = serde_json::from_str(&parsed[0].outbound_json).unwrap();
        assert_eq!(w["transport"]["headers"]["Host"], "cdn.a.com");
        assert_eq!(w["transport"]["headers"]["X-Test"], "1");
        assert!(w.get("flow").is_none());
        let h: Value = serde_json::from_str(&parsed[1].outbound_json).unwrap();
        assert!(h["transport"].get("max_early_data").is_none());
        assert_eq!(h["transport"]["host"], "cdn.b.com");
        let p: Value = serde_json::from_str(&parsed[2].outbound_json).unwrap();
        assert_eq!(p["transport"]["host"], json!(["cdn.c.com"]));
    }

    #[test]
    fn sanitizes_multiplex_tls_and_hysteria_fields() {
        let cfg = r#"{
            "outbounds": [
                {
                    "type": "vless", "tag": "M", "server": "m.example.com", "server_port": 443, "uuid": "u",
                    "tls": {"enabled": true, "server_name": "m.example.com", "min_version": "1.2", "alpn": ["h2", "http/1.1"]},
                    "multiplex": {"enabled": true, "protocol": "h2mux", "max_connections": "8", "min_streams": 2, "max_streams": 100, "padding": true, "foo": 1}
                },
                {
                    "type": "vless", "tag": "M2", "server": "m2.example.com", "server_port": 443, "uuid": "u",
                    "multiplex": {"enabled": true, "protocol": "bogus"}
                },
                {
                    "type": "vless", "tag": "M3", "server": "m3.example.com", "server_port": 443, "uuid": "u",
                    "multiplex": {"enabled": false}
                },
                {
                    "type": "hysteria", "tag": "HY1", "server": "h.example.com", "server_port": 443, "auth_str": "pw",
                    "protocol": "udp", "obfs": "xplus", "obfs_password": "x",
                    "tls": {"enabled": true, "server_name": "h.example.com"}
                },
                {
                    "type": "hysteria2", "tag": "HY2", "server": "h2.example.com", "server_port": 443, "password": "pw",
                    "obfs": {"type": "salamander", "password": "op", "extra": 1},
                    "heartbeat": "10s", "up_mbps": "10",
                    "tls": {"enabled": true, "server_name": "h2.example.com"}
                }
            ]
        }"#;
        let parsed = parse(cfg).unwrap();
        assert_eq!(parsed.len(), 5);
        let m: Value = serde_json::from_str(&parsed[0].outbound_json).unwrap();
        assert_eq!(m["multiplex"]["protocol"], "h2mux");
        assert_eq!(m["multiplex"]["max_connections"], 8);
        assert_eq!(m["multiplex"]["min_streams"], 2);
        // В sing-box max_streams конфликтует с max_connections/min_streams и снимается.
        assert!(m["multiplex"].get("max_streams").is_none());
        assert_eq!(m["multiplex"]["padding"], true);
        assert!(m["multiplex"].get("foo").is_none());
        assert_eq!(m["tls"]["min_version"], "1.2");
        assert_eq!(m["tls"]["alpn"], json!(["h2", "http/1.1"]));

        let m2: Value = serde_json::from_str(&parsed[1].outbound_json).unwrap();
        assert_eq!(m2["multiplex"]["protocol"], "smux");
        let m3: Value = serde_json::from_str(&parsed[2].outbound_json).unwrap();
        assert!(m3.get("multiplex").is_none());

        let hy1: Value = serde_json::from_str(&parsed[3].outbound_json).unwrap();
        assert!(hy1.get("protocol").is_none());
        assert!(hy1.get("obfs_password").is_none());
        // В sing-box hysteria.obfs — пароль обфускации (`obfs_password`), а не режим "xplus".
        assert_eq!(hy1["obfs"], "x");
        assert_eq!(hy1["up_mbps"], 10);
        assert_eq!(hy1["down_mbps"], 50);
        assert_eq!(hy1["tls"]["enabled"], true);

        let hy2: Value = serde_json::from_str(&parsed[4].outbound_json).unwrap();
        assert_eq!(hy2["obfs"], json!({"type": "salamander", "password": "op"}));
        assert!(hy2.get("heartbeat").is_none());
        assert_eq!(hy2["up_mbps"], 10);

        // Неподдерживаемый obfs у hysteria2 — понятная ошибка сборки.
        let bad = server_from_json(json!({
            "type": "hysteria2", "server": "h.example.com", "server_port": 443, "password": "pw",
            "obfs": {"type": "bogus", "password": "p"},
            "tls": {"enabled": true, "server_name": "h.example.com"}
        }));
        let err = build_vpn_config(&bad, &[]).expect_err("must fail");
        assert!(err.contains("obfs"), "err = {}", err);
    }

    #[test]
    fn wireguard_outbound_becomes_endpoint_and_awg_is_rejected_clearly() {
        let wg = server_from_json(json!({
            "type": "wireguard",
            "tag": "proxy",
            "server": "wg.example.com",
            "server_port": 51820,
            "private_key": "cHJpdmF0ZX9rZXk=",
            "peer_public_key": "cHVibGljX2tleQ==",
            "pre_shared_key": "cHNr",
            "local_address": ["10.0.0.2/32"],
            "mtu": 1280,
            "reserved": [1, 2, 3]
        }));
        let cfg_text = build_vpn_config(&wg, &[]).expect("wg config should build");
        let cfg: Value = serde_json::from_str(&cfg_text).unwrap();
        assert!(cfg["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .all(|o| o["type"] != "wireguard"));
        assert_eq!(cfg["route"]["final"], "proxy");
        let ep = &cfg["endpoints"][0];
        assert_eq!(ep["type"], "wireguard");
        assert_eq!(ep["tag"], "proxy");
        assert_eq!(ep["private_key"], "cHJpdmF0ZX9rZXk=");
        assert_eq!(ep["address"], json!(["10.0.0.2/32"]));
        assert_eq!(ep["mtu"], 1280);
        assert_eq!(ep["domain_resolver"], "local-dns");
        assert_eq!(ep["peers"][0]["address"], "wg.example.com");
        assert_eq!(ep["peers"][0]["port"], 51820);
        assert_eq!(ep["peers"][0]["public_key"], "cHVibGljX2tleQ==");
        assert_eq!(ep["peers"][0]["pre_shared_key"], "cHNr");
        assert_eq!(ep["peers"][0]["reserved"], json!([1, 2, 3]));
        assert_eq!(
            ep["peers"][0]["allowed_ips"],
            json!(["0.0.0.0/0", "::/0"])
        );

        // AmneziaWG-параметры стоковый sing-box 1.14 не принимает.
        let awg = parse("wireguard://cHJpdmF0ZX9rZXk=@wg.example.com:51820?public_key=cHVibGljX2tleQ==&jc=4&h1=100#AWG").unwrap();
        assert_eq!(awg[0].typ, "wireguard");
        let err = build_vpn_config(&awg[0], &[]).expect_err("awg must fail");
        assert!(err.contains("AmneziaWG"), "err = {}", err);
    }

    #[test]
    fn clash_preserves_httpupgrade_and_smux_without_spider_x() {
        let yaml = r#"proxies:
  - name: "HU Reality"
    type: vless
    server: hu.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    network: httpupgrade
    tls: true
    servername: www.example.com
    client-fingerprint: chrome
    reality-opts:
      public-key: pbk123
      short-id: abcd
      spider-x: /
    http-upgrade-opts:
      path: /up
      host: cdn.example.com
      headers:
        X-Test: "1"
    smux:
      enabled: true
      protocol: smux
      max-connections: 4
      min-streams: 2
      max-streams: 64
      padding: true
  - name: "WS Upgrade"
    type: vless
    server: ws.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    network: ws
    tls: true
    ws-opts:
      path: /ws
      headers:
        Host: cdn2.example.com
      v2ray-http-upgrade: true
  - name: "XHTTP"
    type: vless
    server: x.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    network: xhttp
    tls: true
    xhttp-opts:
      path: /x
      host: cdn3.example.com
"#;
        let servers = parse(yaml).expect("clash parse");
        assert_eq!(servers.len(), 3);
        let hu: Value = serde_json::from_str(&servers[0].outbound_json).unwrap();
        assert!(hu["tls"]["reality"].get("spider_x").is_none());
        assert_eq!(hu["transport"]["type"], "httpupgrade");
        assert_eq!(hu["transport"]["path"], "/up");
        assert_eq!(hu["transport"]["host"], "cdn.example.com");
        assert_eq!(hu["transport"]["headers"]["X-Test"], "1");
        assert_eq!(hu["multiplex"]["protocol"], "smux");
        assert_eq!(hu["multiplex"]["max_connections"], 4);
        assert_eq!(hu["multiplex"]["min_streams"], 2);
        assert!(hu["multiplex"].get("max_streams").is_none());
        assert_eq!(hu["multiplex"]["padding"], true);
        let cfg_text = build_vpn_config(&servers[0], &[]).unwrap();
        assert!(!cfg_text.contains("spider_x"));

        let wsu: Value = serde_json::from_str(&servers[1].outbound_json).unwrap();
        assert_eq!(wsu["transport"]["type"], "httpupgrade");
        assert_eq!(wsu["transport"]["path"], "/ws");
        assert_eq!(wsu["transport"]["host"], "cdn2.example.com");

        let err = build_vpn_config(&servers[2], &[]).expect_err("xhttp must fail");
        assert!(err.contains("xhttp"), "err = {}", err);
    }

    #[test]
    fn vpn_tun_excludes_literal_server_ip_but_not_domains() {
        let ip_server = server_from_json(json!({
            "type": "vless", "server": "203.0.113.7", "server_port": 443, "uuid": "u",
            "tls": {"enabled": true, "server_name": "example.com"}
        }));
        let cfg: Value = serde_json::from_str(&build_vpn_config(&ip_server, &[]).unwrap()).unwrap();
        let excl = cfg["inbounds"][0]["route_exclude_address"].as_array().unwrap();
        assert!(excl.iter().any(|v| v == "203.0.113.7/32"));

        let domain_server = server_from_json(json!({
            "type": "vless", "server": "example.com", "server_port": 443, "uuid": "u",
            "tls": {"enabled": true, "server_name": "example.com"}
        }));
        let cfg: Value = serde_json::from_str(&build_vpn_config(&domain_server, &[]).unwrap()).unwrap();
        let excl = cfg["inbounds"][0]["route_exclude_address"].as_array().unwrap();
        assert!(!excl.iter().any(|v| v == "0.0.0.0/32"));
        assert_eq!(cfg["dns"]["servers"][0]["detour"], "proxy");
        assert_eq!(cfg["route"]["auto_detect_interface"], true);
    }

    #[test]
    fn portable_servers_build_and_pass_bundled_singbox_check() {
        let servers_path = std::path::Path::new("portable/vpn-servers.json");
        if !servers_path.is_file() {
            return;
        }
        let raw = std::fs::read_to_string(servers_path).unwrap();
        let servers: Vec<VpnServer> = serde_json::from_str(&raw).unwrap();
        assert!(!servers.is_empty());
        let exe = std::path::Path::new("portable/sing-box/sing-box.exe");
        let mut checked = 0usize;
        let mut errors: Vec<String> = Vec::new();
        for (i, s) in servers.iter().enumerate() {
            let cfg = match build_vpn_config(s, &[]) {
                Ok(c) => c,
                Err(e) => {
                    errors.push(format!("[{}] {}: build: {}", i, s.name, e));
                    continue;
                }
            };
            if cfg.contains("spider_x") {
                errors.push(format!("[{}] {}: spider_x остался в конфиге", i, s.name));
                continue;
            }
            if !exe.is_file() {
                checked += 1;
                continue;
            }
            let tmp = std::env::temp_dir().join(format!(
                "clix-check-{}-{}.json",
                std::process::id(),
                i
            ));
            std::fs::write(&tmp, cfg.as_bytes()).unwrap();
            let out = std::process::Command::new(exe)
                .args(["check", "-c", tmp.to_string_lossy().as_ref()])
                .output();
            let _ = std::fs::remove_file(&tmp);
            match out {
                Ok(o) if o.status.success() => checked += 1,
                Ok(o) => {
                    let txt = format!(
                        "{}{}",
                        String::from_utf8_lossy(&o.stdout),
                        String::from_utf8_lossy(&o.stderr)
                    );
                    errors.push(format!("[{}] {}: sing-box check: {}", i, s.name, txt.trim()));
                }
                Err(e) => errors.push(format!("[{}] {}: запуск sing-box: {}", i, s.name, e)),
            }
        }
        assert!(errors.is_empty(), "ошибки конфигов:\n{}", errors.join("\n"));
        assert_eq!(checked, servers.len());
    }

    #[test]
    fn tun_is_ipv4_only_with_direct_dns_and_control_auth() {
        let server = server_from_json(json!({
            "type": "vless", "server": "example.com", "server_port": 443, "uuid": "u",
            "tls": {"enabled": true, "server_name": "example.com"}
        }));
        let cfg: Value = serde_json::from_str(&build_vpn_config(&server, &["firefox.exe".into()]).unwrap()).unwrap();
        // TUN только IPv4 (без IPv6 ULA и лишних IPv6-исключений) + dns.strategy = ipv4_only.
        let addrs = cfg["inbounds"][0]["address"].as_array().unwrap();
        assert_eq!(addrs, &vec![json!("172.30.0.1/30")]);
        let excl = cfg["inbounds"][0]["route_exclude_address"].as_array().unwrap();
        assert!(excl.iter().all(|e| !e.as_str().unwrap_or("").contains(':')));
        assert_eq!(cfg["dns"]["strategy"], "ipv4_only");
        // Прямые приложения и служебные процессы получают прямой DNS (нет дедлока).
        let dns_rules = cfg["dns"]["rules"].as_array().unwrap();
        assert!(dns_rules.iter().any(|r| {
            r["server"] == "local-dns"
                && r["process_name"]
                    .as_array()
                    .map(|a| a.iter().any(|n| n == "firefox.exe" || n == "firefox"))
                    .unwrap_or(false)
        }));
        // control-in защищён одноразовым паролем.
        let users = cfg["inbounds"][1]["users"].as_array().expect("control-in users");
        assert_eq!(users.len(), 1);
        assert_eq!(users[0]["username"], "clix");
        assert!(users[0]["password"].as_str().unwrap().len() >= 16);
    }

    #[test]
    fn parses_clash_flow_style_zero_indent_and_ss_obfs() {
        let yaml = "\
proxies:
- {name: \"Mike's Flow\", type: vless, server: f.example.com, port: 443, uuid: 11111111-2222-3333-4444-555555555555, tls: true}
- name: Mike's Block # comment
  type: ss
  server: s.example.com
  port: 8388
  cipher: aes-256-gcm
  password: pw
  plugin: obfs
  plugin-opts:
    mode: http
    host: cdn.example.com
";
        let servers = parse(yaml).expect("clash flow & 0-indent should parse");
        assert_eq!(servers.len(), 2);
        assert_eq!(servers[0].name, "Mike's Flow");
        assert_eq!(servers[0].typ, "vless");
        assert_eq!(servers[1].name, "Mike's Block");
        let ss: Value = serde_json::from_str(&servers[1].outbound_json).unwrap();
        assert_eq!(ss["plugin"], "obfs-local");
        assert_eq!(ss["plugin_opts"], "obfs=http;obfs-host=cdn.example.com");
    }

    #[test]
    fn fixes_uri_query_plus_ss_pct_vmess_bool_tls_and_security_stripping() {
        // '+' в Base64 ключах WireGuard не превращается в пробел, allowed_ip не лезет в local_address.
        let wg = parse("wg://wg.example.com:51820?private_key=abc+def=&public_key=123+456=&address=10.0.0.2/32&allowed_ip=0.0.0.0/0&reserved=1,2,3#WG").unwrap();
        let ob: Value = serde_json::from_str(&wg[0].outbound_json).unwrap();
        assert_eq!(ob["private_key"], "abc+def=");
        assert_eq!(ob["peer_public_key"], "123+456=");
        assert_eq!(ob["local_address"], json!(["10.0.0.2/32"]));
        assert_eq!(ob["reserved"], json!([1, 2, 3]));
        let wg_cfg: Value = serde_json::from_str(&build_vpn_config(&wg[0], &[]).unwrap()).unwrap();
        assert_eq!(wg_cfg["inbounds"][0]["mtu"], 1280);
        // Round-trip modern sing-box JSON с `endpoints`.
        let rt = parse(&wg_cfg.to_string()).expect("parse sing-box endpoints");
        assert_eq!(rt.len(), 1);
        assert_eq!(rt[0].typ, "wireguard");

        // SIP002 ss:// с percent-encoded '=' (%3D).
        let ss = parse("ss://YWVzLTI1Ni1nY206cGFzcw%3D%3D@ss.example.com:8388#SSPct").unwrap();
        assert_eq!(ss.len(), 1);
        assert_eq!(ss[0].typ, "shadowsocks");

        // vmess:// с булевым `"tls": true`.
        let vm_json = r#"{"add":"v.example.com","port":443,"id":"u-1","tls":true,"ps":"VMBool"}"#;
        let vm_link = format!("VMess://{}", base64::engine::general_purpose::STANDARD.encode(vm_json));
        let vm = parse(&vm_link).unwrap();
        let vm_ob: Value = serde_json::from_str(&vm[0].outbound_json).unwrap();
        assert_eq!(vm_ob["tls"]["enabled"], true);

        // Невалидный bind_interface, detour: direct, flow+multiplex, utls на hy2 — вычищаются.
        let dirty = json!({
            "type": "vless",
            "server": "x.example.com",
            "server_port": 443,
            "uuid": "u",
            "bind_interface": "singbox-tun",
            "detour": "direct",
            "flow": "xtls-rprx-vision",
            "tls": {"enabled": true, "server_name": "x.example.com"},
            "multiplex": {"enabled": true, "protocol": "smux"}
        });
        let clean = sanitize_outbound(&dirty).unwrap();
        assert!(clean.get("bind_interface").is_none());
        assert!(clean.get("detour").is_none());
        assert_eq!(clean["flow"], "xtls-rprx-vision");
        assert!(clean.get("multiplex").is_none());

        let hy2_utls = json!({
            "type": "hysteria2",
            "server": "h.example.com",
            "server_port": 443,
            "password": "p",
            "tls": {"enabled": true, "server_name": "h.example.com", "utls": {"enabled": true, "fingerprint": "chrome"}}
        });
        let clean_hy2 = sanitize_outbound(&hy2_utls).unwrap();
        assert!(clean_hy2["tls"].get("utls").is_none());

        // IPv6 в provider_from_url.
        assert_eq!(provider_from_url("https://[2001:db8::1]:8443/sub").as_deref(), Some("2001:DB8::1"));
    }

    #[test]
    fn whitelist_mode_vpn_and_warp_configs_preserve_invariants_and_pass_singbox_check() {
        let server = VpnServer {
            name: "WLTest".into(),
            typ: "vless".into(),
            host: "203.0.113.10".into(),
            port: 443,
            outbound_json: json!({
                "type": "vless",
                "tag": "proxy",
                "server": "203.0.113.10",
                "server_port": 443,
                "uuid": "00000000-0000-0000-0000-000000000001",
                "tls": {
                    "enabled": true,
                    "server_name": "example.com",
                    "utls": {"enabled": true, "fingerprint": "chrome"}
                }
            })
            .to_string(),
            ping_ms: -1,
        };

        // 1. Включённый WLIST с пустым списком приложений.
        let vpn_empty_str = build_vpn_config_with_mode(&server, &[], true, false).unwrap();
        let vpn_empty: Value = serde_json::from_str(&vpn_empty_str).unwrap();
        assert_eq!(vpn_empty["route"]["final"], "direct");
        assert_eq!(vpn_empty["dns"]["final"], "local-dns");
        let rules = vpn_empty["route"]["rules"].as_array().unwrap();
        assert_eq!(rules[0]["inbound"], json!([CONTROL_INBOUND_TAG]));
        assert_eq!(rules[0]["outbound"], "control-direct");
        assert_eq!(rules[1]["action"], "sniff");
        assert_eq!(rules[2]["protocol"], "dns");
        assert_eq!(rules[2]["action"], "hijack-dns");
        assert_eq!(
            vpn_empty["dns"]["rules"][0],
            json!({"domain": ["www.cloudflare.com"], "server": "control-dns"})
        );
        // Ни одного правила с пустым process_name быть не должно.
        for r in rules {
            if let Some(arr) = r.get("process_name").and_then(|v| v.as_array()) {
                assert!(!arr.is_empty(), "empty process_name rule: {:?}", r);
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            // На Windows SELF_NAMES (clix.exe) направляется в proxy для verify_vpn_tunnel,
            // но НЕ в direct.
            let proxy_rule = rules
                .iter()
                .find(|r| r.get("outbound").and_then(|v| v.as_str()) == Some("proxy"))
                .expect("proxy rule for SELF_NAMES must exist");
            let pn = proxy_rule["process_name"].as_array().unwrap();
            assert!(pn.iter().any(|v| v == "clix.exe"));
            for r in rules {
                if r.get("outbound").and_then(|v| v.as_str()) == Some("direct") {
                    if let Some(arr) = r.get("process_name").and_then(|v| v.as_array()) {
                        assert!(!arr.iter().any(|v| v == "clix.exe"));
                    }
                }
            }
        }

        // 2. Включённый WLIST с пользовательскими приложениями (включая попытку протащить INFRA_NAMES).
        let user_apps = vec![
            r"C:\Program Files\Mozilla Firefox\firefox.exe".to_string(),
            r"C:\Apps\Demo\app.exe".to_string(),
            "sing-box.exe".to_string(),
            "tunnel.exe".to_string(),
            "FIREFOX.EXE".to_string(),
        ];
        let vpn_pop_str = build_vpn_config_with_mode(&server, &user_apps, true, false).unwrap();
        let vpn_pop: Value = serde_json::from_str(&vpn_pop_str).unwrap();
        let prules = vpn_pop["route"]["rules"].as_array().unwrap();
        let proxy_rule = prules
            .iter()
            .find(|r| r.get("outbound").and_then(|v| v.as_str()) == Some("proxy"))
            .expect("proxy rule must exist");
        let proxy_names: Vec<&str> = proxy_rule["process_name"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        #[cfg(not(target_os = "linux"))]
        {
            assert!(proxy_names.contains(&"firefox.exe"));
            assert!(proxy_names.contains(&"app.exe"));
            assert!(!proxy_names.contains(&"sing-box.exe"));
            assert!(!proxy_names.contains(&"tunnel.exe"));
            assert!(proxy_names.contains(&"clix.exe"));
            assert_eq!(
                proxy_names.iter().filter(|&&n| n == "firefox.exe").count(),
                1
            );
        }
        let direct_rule = prules
            .iter()
            .find(|r| {
                r.get("outbound").and_then(|v| v.as_str()) == Some("direct")
                    && r.get("process_name").is_some()
            })
            .expect("direct INFRA_NAMES rule must exist");
        let direct_names: Vec<&str> = direct_rule["process_name"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        for infra in INFRA_NAMES {
            assert!(
                direct_names.contains(&normalize_app_name(infra).as_str()),
                "missing infra name {} in {:?}",
                infra,
                direct_names
            );
        }

        // 3. WARP-конфиг в режиме WLIST (пустой и заполненный, с Happ и без).
        let warp_empty_str = build_warp_config_with_excludes_mode(&[], &[], true, false);
        let warp_empty: Value = serde_json::from_str(&warp_empty_str).unwrap();
        assert_eq!(warp_empty["route"]["final"], "direct");
        assert_eq!(warp_empty["dns"]["final"], "local-dns");
        let warp_happ_str = build_warp_config_with_happ_mode(
            &user_apps,
            &[],
            Some(10808),
            &["example-app.exe".to_string()],
            true,
            false,
        );
        let warp_happ: Value = serde_json::from_str(&warp_happ_str).unwrap();
        assert_eq!(warp_happ["route"]["final"], "direct");

        // 4. Проверка всех сгенерированных конфигов встроенным sing-box.exe check -c.
        let sb = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("portable")
            .join("sing-box")
            .join(if cfg!(windows) {
                "sing-box.exe"
            } else {
                "sing-box"
            });
        if sb.exists() {
            for (label, cfg_str) in [
                ("vpn-empty", &vpn_empty_str),
                ("vpn-pop", &vpn_pop_str),
                ("warp-empty", &warp_empty_str),
                ("warp-happ", &warp_happ_str),
            ] {
                let tmp = std::env::temp_dir().join(format!(
                    "clix-wl-test-{}-{}.json",
                    label,
                    std::process::id()
                ));
                std::fs::write(&tmp, cfg_str).unwrap();
                let out = std::process::Command::new(&sb)
                    .arg("check")
                    .arg("-c")
                    .arg(&tmp)
                    .output()
                    .expect("run sing-box check");
                let _ = std::fs::remove_file(&tmp);
                assert!(
                    out.status.success(),
                    "sing-box check failed for {}: {}",
                    label,
                    String::from_utf8_lossy(&out.stderr)
                );
            }
        }
    }

    #[test]
    fn bypass_ru_routes_ru_traffic_direct_in_order_and_passes_singbox_check() {
        let server = VpnServer {
            name: "RuTest".into(),
            typ: "vless".into(),
            host: "203.0.113.10".into(),
            port: 443,
            outbound_json: json!({
                "type": "vless", "tag": "proxy",
                "server": "203.0.113.10", "server_port": 443,
                "uuid": "00000000-0000-0000-0000-000000000001",
                "tls": {"enabled": true, "server_name": "example.com",
                        "utls": {"enabled": true, "fingerprint": "chrome"}}
            })
            .to_string(),
            ping_ms: -1,
        };
        let sb = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("portable")
            .join("sing-box")
            .join(if cfg!(windows) { "sing-box.exe" } else { "sing-box" });

        // Без скачанных баз: только domain_suffix-правила, rule_set отсутствует.
        let plain_str = build_vpn_config_with_mode(&server, &[], false, true).unwrap();
        let plain: Value = serde_json::from_str(&plain_str).unwrap();
        assert!(plain["route"].get("rule_set").is_none());

        // С локальными базами (компилируем крошечные .srs встроенным sing-box).
        let dir = std::env::temp_dir().join(format!("clix-ru-rs-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let mut with_sets = false;
        if sb.exists() {
            for (tag, src) in [
                (RU_GEOIP_TAG, json!({"version": 3, "rules": [{"ip_cidr": ["5.45.192.0/18"]}]})),
                (RU_GEOSITE_TAG, json!({"version": 3, "rules": [{"domain_suffix": ["yandex.net"]}]})),
            ] {
                let js = dir.join(format!("{}.json", tag));
                std::fs::write(&js, src.to_string()).unwrap();
                let st = std::process::Command::new(&sb)
                    .args(["rule-set", "compile", "-o"])
                    .arg(dir.join(format!("{}.srs", tag)))
                    .arg(&js)
                    .output()
                    .expect("sing-box rule-set compile");
                assert!(st.status.success(), "{}", String::from_utf8_lossy(&st.stderr));
            }
            set_ru_ruleset_dir(dir.clone());
            with_sets = ru_ruleset_file(RU_GEOIP_TAG).map(|p| p.starts_with(&dir)).unwrap_or(false);
        }

        let vpn_str = build_vpn_config_with_mode(&server, &["firefox.exe".into()], false, true).unwrap();
        let warp_str = build_warp_config_with_happ_mode(&[], &[], Some(10808), &["x.exe".into()], false, true);
        let wl_str = build_vpn_config_with_mode(&server, &["firefox.exe".into()], true, true).unwrap();
        let off_str = build_vpn_config_with_mode(&server, &[], false, false).unwrap();
        let off: Value = serde_json::from_str(&off_str).unwrap();
        assert!(!off["route"]["rules"].to_string().contains("\"xn--p1ai\"")
            && !off["route"]["rules"].to_string().contains(".xn--p1ai"));

        for (label, cfg_str) in [("vpn", &vpn_str), ("warp", &warp_str), ("wl", &wl_str)] {
            let cfg: Value = serde_json::from_str(cfg_str).unwrap();
            let rules = cfg["route"]["rules"].as_array().unwrap();
            assert_eq!(rules[0]["inbound"][0], CONTROL_INBOUND_TAG, "{}", label);
            assert_eq!(rules[1]["action"], "sniff");
            assert_eq!(rules[2]["action"], "hijack-dns");
            let infra = rules
                .iter()
                .position(|r| r.get("process_name").is_some() && r["outbound"] == "direct")
                .expect("infra direct rule");
            let ru = rules
                .iter()
                .position(|r| r.get("domain_suffix").is_some())
                .expect("ru rule");
            assert!(infra < ru, "{}: infra must precede ru", label);
            assert_eq!(rules[ru]["outbound"], "direct");
            let suffixes = rules[ru]["domain_suffix"].to_string();
            for s in [".ru", ".su", ".xn--p1ai"] {
                assert!(suffixes.contains(s));
            }
            let dns_rules = cfg["dns"]["rules"].as_array().unwrap();
            let dns_ru = dns_rules
                .iter()
                .find(|r| r.get("domain_suffix").is_some())
                .expect("ru dns rule");
            assert_eq!(dns_ru["server"], "local-dns");
            if with_sets {
                assert_eq!(cfg["route"]["rule_set"].as_array().unwrap().len(), 2);
                assert!(rules.iter().any(|r| r.get("rule_set").is_some() && r["outbound"] == "direct"));
            }
        }
        if sb.exists() {
            for (label, cfg_str) in [("ru-plain", &plain_str), ("ru-vpn", &vpn_str), ("ru-warp", &warp_str), ("ru-wl", &wl_str)] {
                let tmp = std::env::temp_dir().join(format!("clix-ru-{}-{}.json", label, std::process::id()));
                std::fs::write(&tmp, cfg_str).unwrap();
                let out = std::process::Command::new(&sb)
                    .arg("check")
                    .arg("-c")
                    .arg(&tmp)
                    .output()
                    .expect("run sing-box check");
                let _ = std::fs::remove_file(&tmp);
                assert!(
                    out.status.success(),
                    "sing-box check failed for {}: {}",
                    label,
                    String::from_utf8_lossy(&out.stderr)
                );
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn clean_server_name_strips_flags_and_emoji() {
        assert_eq!(clean_server_name("🇳🇱 Нидерланды ⚡"), "Нидерланды");
        assert_eq!(
            clean_server_name("  🇧🇬  Болгария (YouTube) 🚀  "),
            "Болгария (YouTube)"
        );
        assert_eq!(
            clean_server_name("🇨🇭 Швейцария [Торрент] 10Gbps + TLS/WS"),
            "Швейцария [Торрент] 10Gbps + TLS/WS"
        );
        assert_eq!(clean_server_name("🇺🇸🇩🇪🔥⚡"), "");
        assert_eq!(
            clean_server_name("DE-01_fast.node:443, v2 & Reality"),
            "DE-01_fast.node:443, v2 & Reality"
        );
    }

    #[test]
    fn edge_case_subscription_inputs_do_not_panic_or_corrupt() {
        // 1. Empty / whitespace / BOM-only inputs return Err cleanly.
        for empty in ["", "   \n\t\r\n  ", "\u{feff}   "] {
            assert!(parse(empty).is_err(), "expected Err for empty input");
        }

        // 2. Broken Base64 and garbage never panic and return Err.
        for garbage in [
            "!!!not-base64===",
            "aGVsbG8gd29ybGQ", // valid base64 of plain text ("hello world"), not a subscription
            "dGhpcyBpcyBub3QgYSBzdWI=",
            "{{{broken json",
            "proxies:\n  - [unclosed",
        ] {
            let _ = parse(garbage);
        }

        // 3. Invalid URIs mixed with valid URIs: invalid ones are skipped, valid ones parsed.
        let mixed = [
            "vless://",
            "vmess://not-valid-base64!!!",
            "trojan://",
            "ss://invalid",
            "hysteria2://",
            "vless://11111111-1111-1111-1111-111111111111@198.51.100.10:443?security=tls&sni=example.com#%F0%9F%87%B3%F0%9F%87%B1%20%D0%9D%D0%B8%D0%B4%D0%B5%D1%80%D0%BB%D0%B0%D0%BD%D0%B4%D1%8B%20%28YouTube%29",
            // Duplicate name with same host
            "vless://11111111-1111-1111-1111-111111111111@198.51.100.10:443?security=tls&sni=example.com#%F0%9F%87%B3%F0%9F%87%B1%20%D0%9D%D0%B8%D0%B4%D0%B5%D1%80%D0%BB%D0%B0%D0%BD%D0%B4%D1%8B%20%28YouTube%29",
            "trojan://secretpass@198.51.100.11:443?sni=node2.example.com#DE-02_%5B%D0%91%D1%8B%D1%81%D1%82%D1%80%D1%8B%D0%B9%5D%20%26%20TLS",
        ]
        .join("\n");
        let parsed = parse(&mixed).expect("mixed valid/invalid links should parse valid ones");
        assert!(parsed.len() >= 2, "expected at least 2 valid servers, got {}", parsed.len());
        assert_eq!(parsed[0].name, "Нидерланды (YouTube)");
        // Ensure unique_servers guarantees no duplicate display names.
        let names: std::collections::HashSet<&str> =
            parsed.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names.len(), parsed.len(), "server names must be unique after parse()");
    }

    #[test]
    fn yaml_parser_enforces_max_depth_limit() {
        let mut deep_block = String::from("proxies:\n");
        for i in 0..80 {
            deep_block.push_str(&"  ".repeat(i + 1));
            deep_block.push_str("k:\n");
        }
        assert!(parse_yaml_document(&deep_block).is_err());

        let deep_flow = format!("{}{}{}", "[".repeat(80), "1", "]".repeat(80));
        assert!(parse_yaml_scalar(&deep_flow, 0).is_err());
    }

    #[test]
    fn singbox_1_14_11_edge_cases_pass_bundled_check() {
        // 1. VLESS + Reality + disable_sni: disable_sni must be stripped.
        let vless_reality = server_from_json(json!({
            "type": "vless",
            "server": "example.com",
            "server_port": 443,
            "uuid": "11111111-2222-3333-4444-555555555555",
            "tls": {
                "enabled": true,
                "server_name": "example.com",
                "disable_sni": true,
                "reality": {
                    "enabled": true,
                    "public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                    "short_id": "01"
                },
                "utls": {"enabled": true, "fingerprint": "chrome"}
            }
        }));
        let cfg1 = build_vpn_config(&vless_reality, &[]).unwrap();
        let v1: Value = serde_json::from_str(&cfg1).unwrap();
        assert!(v1["outbounds"][0]["tls"].get("disable_sni").is_none());

        // 2. Hysteria2 with empty obfs password: obfs must be omitted.
        let hy2_empty_obfs = server_from_json(json!({
            "type": "hysteria2",
            "server": "example.com",
            "server_port": 443,
            "password": "secret",
            "obfs": {"type": "salamander", "password": "   "},
            "tls": {"enabled": true, "server_name": "example.com"}
        }));
        let cfg2 = build_vpn_config(&hy2_empty_obfs, &[]).unwrap();
        let v2: Value = serde_json::from_str(&cfg2).unwrap();
        assert!(v2["outbounds"][0].get("obfs").is_none());

        // 3. Hysteria2 with server_ports using '-', single port, and server_port = 0.
        let hy2_ports = server_from_json(json!({
            "type": "hysteria2",
            "server": "example.com",
            "server_port": 0,
            "server_ports": ["443", "20000-30000", "40000:40010"],
            "password": "secret",
            "tls": {"enabled": true, "server_name": "example.com"}
        }));
        let cfg3 = build_vpn_config(&hy2_ports, &[]).unwrap();
        let v3: Value = serde_json::from_str(&cfg3).unwrap();
        assert_eq!(v3["outbounds"][0]["server_port"], 443);
        assert_eq!(
            v3["outbounds"][0]["server_ports"],
            json!(["20000:30000", "40000:40010"])
        );

        let sb = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("portable")
            .join("sing-box")
            .join(if cfg!(windows) { "sing-box.exe" } else { "sing-box" });
        if sb.is_file() {
            for (name, cfg) in [("reality-sni", &cfg1), ("hy2-obfs", &cfg2), ("hy2-ports", &cfg3)] {
                let tmp = std::env::temp_dir().join(format!("clix-edge-{}-{}.json", name, std::process::id()));
                std::fs::write(&tmp, cfg).unwrap();
                let out = std::process::Command::new(&sb)
                    .args(["check", "-c", &tmp.to_string_lossy()])
                    .output()
                    .unwrap();
                let _ = std::fs::remove_file(&tmp);
                assert!(
                    out.status.success(),
                    "sing-box check failed for {}: {}",
                    name,
                    String::from_utf8_lossy(&out.stderr)
                );
            }
        }
    }

    #[test]
    fn cloudflare_trace_parser_extracts_loc_and_country_lookup_works() {
        let body = "fl=29f123\nh=www.cloudflare.com\nip=198.51.100.42\nts=1700000000.000\nvisit_scheme=https\nuag=v2rayN/6.45\ncolo=AMS\nsliver=none\nhttp=http/2\nloc=nl\ntls=TLSv1.3\nsni=plaintext\nwarp=on\ngateway=off\n";
        let tr = parse_cloudflare_trace(body);
        assert!(tr.warp_on);
        assert_eq!(tr.ip, "198.51.100.42");
        assert_eq!(tr.colo, "AMS");
        assert_eq!(tr.loc, "NL");

        assert_eq!(country_display_ru("NL"), "НИДЕРЛАНДЫ");
        assert_eq!(country_display_ru("de"), "ГЕРМАНИЯ");
        assert_eq!(country_display_ru("US"), "СОЕДИНЁННЫЕ ШТАТЫ");
        assert_eq!(country_display_ru("FI"), "ФИНЛЯНДИЯ");
        assert_eq!(country_display_ru("GB"), "ВЕЛИКОБРИТАНИЯ");
        assert_eq!(country_display_ru("SE"), "ШВЕЦИЯ");
        assert_eq!(country_display_ru("PL"), "ПОЛЬША");
        assert_eq!(country_display_ru("FR"), "ФРАНЦИЯ");
        assert_eq!(country_display_ru("JP"), "ЯПОНИЯ");
        assert_eq!(country_display_ru("AE"), "ОБЪЕДИНЁННЫЕ АРАБСКИЕ ЭМИРАТЫ");
        assert_eq!(country_display_ru("XX"), "XX");
        assert_eq!(country_display_ru("zz"), "ZZ");
        assert_eq!(country_display_ru(""), "ПОДКЛЮЧЕНО");
        assert_eq!(country_display_ru("   "), "ПОДКЛЮЧЕНО");
    }
}

/// Проверяет, что текст `config.json` WARP-клиента (`tunnel.exe` / `usque`) — валидный JSON-объект
/// со всеми обязательными учётными данными: `private_key`, `access_token` и идентификатором
/// устройства (`id`, либо `device_id`). Пустой/битый/неполный конфиг → `false`.
pub fn warp_config_text_valid(text: &str) -> bool {
    let Ok(v) = serde_json::from_str::<Value>(text.trim_start_matches('\u{feff}')) else {
        return false;
    };
    let Some(obj) = v.as_object() else {
        return false;
    };
    let has = |k: &str| {
        obj.get(k)
            .and_then(|x| x.as_str())
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false)
    };
    has("private_key") && has("access_token") && (has("id") || has("device_id"))
}

#[cfg(test)]
mod warp_config_validity_tests {
    use super::warp_config_text_valid;

    #[test]
    fn detects_missing_or_incomplete_warp_config() {
        assert!(!warp_config_text_valid(""));
        assert!(!warp_config_text_valid("   \n"));
        assert!(!warp_config_text_valid("{broken"));
        assert!(!warp_config_text_valid("[]"));
        assert!(!warp_config_text_valid("{}"));
        assert!(!warp_config_text_valid(r#"{"private_key":"k","access_token":"t"}"#));
        assert!(!warp_config_text_valid(r#"{"private_key":"","access_token":"t","id":"d"}"#));
        assert!(!warp_config_text_valid(r#"{"private_key":"k","access_token":" ","id":"d"}"#));
        assert!(!warp_config_text_valid(r#"{"private_key":1,"access_token":"t","id":"d"}"#));
        assert!(warp_config_text_valid(r#"{"private_key":"k","access_token":"t","id":"d"}"#));
        assert!(warp_config_text_valid(
            "\u{feff}{\"private_key\":\"k\",\"access_token\":\"t\",\"device_id\":\"d\"}"
        ));
    }
}
