//! Кроссплатформенный сбор телеметрии устройства для запросов подписки.
//!
//! HWID — детерминированный SHA-256 хеш аппаратного идентификатора ОС:
//!   * Windows — `MachineGuid` из реестра (`HKLM\SOFTWARE\Microsoft\Cryptography`);
//!   * Linux — `/etc/machine-id` или `/var/lib/dbus/machine-id`.
//!
//! Модуль не тянет внешних зависимостей: SHA-256 и чтение реестра/файлов
//! реализованы локально, поэтому одинаково доступен на всех платформах.

use std::sync::OnceLock;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceInfo {
    pub hwid: String,
    pub os: String,
    pub os_version: String,
    pub device_model: String,
}

/// Кешированная информация об устройстве (собирается один раз за процесс).
pub fn device_info() -> &'static DeviceInfo {
    static INFO: OnceLock<DeviceInfo> = OnceLock::new();
    INFO.get_or_init(collect_device_info)
}

fn collect_device_info() -> DeviceInfo {
    let raw_id = raw_hwid();
    let hwid = sha256_hex(raw_id.as_bytes());
    let (os, os_version) = platform_info();
    DeviceInfo {
        hwid,
        os: os.to_string(),
        os_version: normalize_field(&os_version, "unknown"),
        device_model: "CLIX Desktop".to_string(),
    }
}

fn normalize_field(value: &str, fallback: &str) -> String {
    let cleaned: String = value
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let trimmed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed
    }
}

/// Заголовки телеметрии устройства для HTTP-запроса подписки.
pub fn device_headers() -> Vec<(String, String)> {
    let info = device_info();
    vec![
        ("X-HWID".to_string(), info.hwid.clone()),
        ("X-Device-OS".to_string(), info.os.clone()),
        ("X-Ver-OS".to_string(), info.os_version.clone()),
        ("X-Device-Model".to_string(), "CLIX Desktop".to_string()),
    ]
}

/// Значение заголовка `Authorization` из токена в настройках профиля.
/// Если пользователь уже указал схему (`Bearer ...`, `Basic ...`), значение
/// используется как есть; иначе добавляется префикс `Bearer `.
/// Управляющие символы (`\r`, `\n`, `\0` и др.) вырезаются для защиты от
/// инъекции HTTP-заголовков (CRLF injection).
pub fn authorization_header_value(token: &str) -> Option<String> {
    let sanitized: String = token.chars().filter(|c| !c.is_control()).collect();
    let t = sanitized.trim();
    if t.is_empty() {
        return None;
    }
    let low = t.to_ascii_lowercase();
    if low.starts_with("bearer ")
        || low.starts_with("basic ")
        || low.starts_with("token ")
        || low.starts_with("digest ")
    {
        Some(t.to_string())
    } else {
        Some(format!("Bearer {}", t))
    }
}

// ---------------------------------------------------------------------------
// SHA-256 (FIPS 180-4), без внешних зависимостей.
// ---------------------------------------------------------------------------

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub fn sha256_hex(data: &[u8]) -> String {
    let digest = sha256(data);
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push_str(&format!("{:02x}", byte));
    }
    out
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, word) in chunk.chunks_exact(4).take(16).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

// ---------------------------------------------------------------------------
// Сбор платформенных данных
// ---------------------------------------------------------------------------

fn hostname_fallback() -> String {
    for key in ["COMPUTERNAME", "HOSTNAME", "USERDOMAIN"] {
        if let Ok(v) = std::env::var(key) {
            if !v.trim().is_empty() {
                return v.trim().to_string();
            }
        }
    }
    "clix-unknown-device".to_string()
}

#[cfg(windows)]
mod platform {
    use super::hostname_fallback;
    use std::ptr::null_mut;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_DWORD,
        REG_EXPAND_SZ, REG_SZ,
    };

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn reg_raw(root: HKEY, subkey: &str, value: &str) -> Option<(u32, Vec<u8>)> {
        unsafe {
            let mut hkey: HKEY = null_mut();
            let sub = wide(subkey);
            let rc = RegOpenKeyExW(root, sub.as_ptr(), 0, KEY_READ, &mut hkey);
            if rc != 0 {
                return None;
            }
            let val = wide(value);
            let mut ty: u32 = 0;
            let mut len: u32 = 0;
            let rc = RegQueryValueExW(
                hkey,
                val.as_ptr(),
                std::ptr::null(),
                &mut ty,
                null_mut(),
                &mut len,
            );
            if rc != 0 || len == 0 {
                RegCloseKey(hkey);
                return None;
            }
            let mut buf = vec![0u8; len as usize + 2];
            let rc = RegQueryValueExW(
                hkey,
                val.as_ptr(),
                std::ptr::null(),
                &mut ty,
                buf.as_mut_ptr(),
                &mut len,
            );
            RegCloseKey(hkey);
            if rc != 0 {
                return None;
            }
            buf.truncate(len as usize);
            Some((ty, buf))
        }
    }

    fn reg_string(root: HKEY, subkey: &str, value: &str) -> Option<String> {
        let (ty, buf) = reg_raw(root, subkey, value)?;
        if ty == REG_SZ || ty == REG_EXPAND_SZ {
            let words: Vec<u16> = buf
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .take_while(|&w| w != 0)
                .collect();
            let s = String::from_utf16_lossy(&words).trim().to_string();
            if s.is_empty() {
                None
            } else {
                Some(s)
            }
        } else {
            None
        }
    }

    fn reg_dword(root: HKEY, subkey: &str, value: &str) -> Option<u32> {
        let (ty, buf) = reg_raw(root, subkey, value)?;
        if ty == REG_DWORD && buf.len() >= 4 {
            Some(u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]))
        } else {
            None
        }
    }

    pub fn raw_hwid() -> String {
        const CRYPTO: &str = r"SOFTWARE\Microsoft\Cryptography";
        reg_string(HKEY_LOCAL_MACHINE, CRYPTO, "MachineGuid")
            .or_else(|| reg_string(HKEY_LOCAL_MACHINE, CRYPTO, "MachineId"))
            .unwrap_or_else(hostname_fallback)
    }

    pub fn platform_info() -> (&'static str, String) {
        const CV: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
        let major = reg_dword(HKEY_LOCAL_MACHINE, CV, "CurrentMajorVersionNumber").unwrap_or(10);
        let minor = reg_dword(HKEY_LOCAL_MACHINE, CV, "CurrentMinorVersionNumber").unwrap_or(0);
        let build = reg_string(HKEY_LOCAL_MACHINE, CV, "CurrentBuildNumber")
            .or_else(|| reg_string(HKEY_LOCAL_MACHINE, CV, "CurrentBuild"))
            .unwrap_or_default();
        let display = reg_string(HKEY_LOCAL_MACHINE, CV, "DisplayVersion")
            .or_else(|| reg_string(HKEY_LOCAL_MACHINE, CV, "ReleaseId"))
            .unwrap_or_default();
        let mut ver = format!("{}.{}", major, minor);
        if !build.is_empty() {
            ver.push_str(&format!(".{}", build));
        }
        if !display.is_empty() {
            ver.push_str(&format!(" ({})", display));
        }
        ("Windows", ver)
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use super::hostname_fallback;

    fn read_trim(path: &str) -> Option<String> {
        let text = std::fs::read(path).ok()?;
        let s = String::from_utf8_lossy(&text).trim().to_string();
        if s.is_empty() {
            None
        } else {
            Some(s)
        }
    }

    pub fn raw_hwid() -> String {
        read_trim("/etc/machine-id")
            .or_else(|| read_trim("/var/lib/dbus/machine-id"))
            .unwrap_or_else(hostname_fallback)
    }

    fn os_version() -> String {
        let text = std::fs::read_to_string("/etc/os-release")
            .or_else(|_| std::fs::read_to_string("/usr/lib/os-release"))
            .unwrap_or_default();
        let mut pretty = String::new();
        let mut version = String::new();
        let mut name = String::new();
        for line in text.lines() {
            let line = line.trim();
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let v = v.trim().trim_matches('"').to_string();
            match k {
                "PRETTY_NAME" => pretty = v,
                "VERSION_ID" => version = v,
                "NAME" => name = v,
                _ => {}
            }
        }
        let kernel = read_trim("/proc/sys/kernel/osrelease").unwrap_or_default();
        let base = if !pretty.is_empty() {
            pretty
        } else if !name.is_empty() && !version.is_empty() {
            format!("{} {}", name, version)
        } else if !name.is_empty() {
            name
        } else {
            "Linux".to_string()
        };
        if kernel.is_empty() {
            base
        } else {
            format!("{} (kernel {})", base, kernel)
        }
    }

    pub fn platform_info() -> (&'static str, String) {
        ("Linux", os_version())
    }
}

// Fallback для прочих платформ, чтобы модуль оставался кроссплатформенным.
#[cfg(not(any(windows, target_os = "linux")))]
mod platform {
    use super::hostname_fallback;

    pub fn raw_hwid() -> String {
        hostname_fallback()
    }

    pub fn platform_info() -> (&'static str, String) {
        (std::env::consts::OS, "unknown".to_string())
    }
}

fn raw_hwid() -> String {
    platform::raw_hwid()
}

fn platform_info() -> (&'static str, String) {
    platform::platform_info()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_standard_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn device_info_is_stable_and_populated() {
        let a = device_info();
        let b = device_info();
        assert_eq!(a, b);
        assert_eq!(a.hwid.len(), 64);
        assert!(a.hwid.chars().all(|c| c.is_ascii_hexdigit()));
        assert!(!a.os.is_empty());
        assert!(!a.os_version.is_empty());
        assert!(!a.device_model.is_empty());
    }

    #[test]
    fn authorization_header_variants() {
        assert_eq!(authorization_header_value(""), None);
        assert_eq!(authorization_header_value("  "), None);
        assert_eq!(
            authorization_header_value("abc").as_deref(),
            Some("Bearer abc")
        );
        assert_eq!(
            authorization_header_value("Bearer abc").as_deref(),
            Some("Bearer abc")
        );
        assert_eq!(
            authorization_header_value("Basic dXNlcjpwYXNz").as_deref(),
            Some("Basic dXNlcjpwYXNz")
        );
        // Защита от CRLF / NUL header injection.
        assert_eq!(
            authorization_header_value("abc\r\nX-Injected: 1\0").as_deref(),
            Some("Bearer abcX-Injected: 1")
        );
    }
}
