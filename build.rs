//! build.rs — программная генерация Win32-ресурсов (.res) на чистом Rust (std):
//!   • мультиразмерная иконка CLIX (16×16, 32×32, 48×48, 256×256, 32-bit RGBA DIB)
//!     в минималистичной CLI-эстетике: тёмный фон `#0D0D0D` + чёткий `>` и курсор `█`
//!     акцентного цвета `#39FF14`;
//!   • ресурс иконки приложения (RT_GROUP_ICON ID = 1);
//!   • блок VERSIONINFO (ProductName = "CLIX", FileDescription = "CLIX",
//!     OriginalFilename = "clix.exe").
//!
//! Работает без внешних утилит (`rc.exe` / `llvm-rc`) и без новых крейтов:
//! на Windows линковщик MSVC `link.exe` принимает готовый `.res`-файл нативно.

use std::env;
use std::fs;
use std::path::PathBuf;

const BG_R: u8 = 0x00;
const BG_G: u8 = 0x00;
const BG_B: u8 = 0x00;
const FG_R: u8 = 0xFF;
const FG_G: u8 = 0xFF;
const FG_B: u8 = 0xFF;

/// Проверка попадания точки (x, y) внутрь фирменного логотипа CLIX:
/// слева — чёткий шеврон `>`, справа — правая половина сигнала Wi-Fi
/// (полукруглая точка + 3 концентрические дуги со срезом под углом 27.3°).
/// Координаты привязаны к исходному векторному контуру логотипа (bbox 266×158).
fn inside_clix_logo(u: f32, v: f32) -> bool {
    const CX: f32 = 185.5;
    const CY: f32 = 132.5;
    const SCALE: f32 = 266.0 / 0.84;

    let x = CX + (u - 0.5) * SCALE;
    let y = CY + (v - 0.5) * SCALE;

    // 1. Шеврон `>` слева (остриё упирается в вертикальный срез Wi-Fi на x = 194).
    const X_LEFT: f32 = 53.0;
    const X_TIP: f32 = 194.0;
    const X_INNER: f32 = 132.0;
    const Y_MID: f32 = 138.5;
    const Y_OUT_HALF: f32 = 72.5; // 66.0..211.0
    const Y_IN_HALF: f32 = 40.5; // 98.0..179.0

    let dy = (y - Y_MID).abs();
    let in_chevron = if x >= X_LEFT && x <= X_TIP {
        let t_out = (X_TIP - x) / (X_TIP - X_LEFT);
        let outer_lim = Y_OUT_HALF * t_out;
        let inner_lim = if x < X_INNER {
            let t_in = (X_INNER - x) / (X_INNER - X_LEFT);
            Y_IN_HALF * t_in
        } else {
            0.0
        };
        dy <= outer_lim && dy >= inner_lim
    } else {
        false
    };
    if in_chevron {
        return true;
    }

    // 2. Правая половина сигнала Wi-Fi (центр окружностей x = 195, y = 192.5).
    const WX: f32 = 195.0;
    const WY: f32 = 192.5;
    const MIN_ANGLE_RAD: f32 = 27.3_f32 * std::f32::consts::PI / 180.0;

    if x >= WX {
        let dx = x - WX;
        let wdy = WY - y;
        let r = (dx * dx + wdy * wdy).sqrt();
        // Нижняя полукруглая точка (полная правая полусфера).
        if r <= 16.0 {
            return true;
        }
        // Три дуги верхне-правого сектора от 27.3° до 90°.
        if wdy >= 0.0 {
            let angle = wdy.atan2(dx);
            if angle >= MIN_ANGLE_RAD {
                let in_arc1 = (30.5..=53.5).contains(&r);
                let in_arc2 = (69.5..=95.5).contains(&r);
                let in_arc3 = (111.5..=138.0).contains(&r);
                if in_arc1 || in_arc2 || in_arc3 {
                    return true;
                }
            }
        }
    }
    false
}

/// Возвращает цвет RGBA для нормализованных координат (u, v) в [0, 1].
fn sample_icon(u: f32, v: f32, _size: u32) -> [u8; 4] {
    if inside_clix_logo(u, v) {
        [FG_R, FG_G, FG_B, 255]
    } else {
        [BG_R, BG_G, BG_B, 255]
    }
}

/// Генерирует 32-bit BGRA DIB (без BITMAPFILEHEADER) для `RT_ICON`.
/// Используется 2×2 суперсэмплинг для гладких краёв на всех размерах.
fn build_icon_dib(size: u32) -> Vec<u8> {
    let w = size as usize;
    let h = size as usize;
    let and_stride = ((w + 31) / 32) * 4;
    let xor_size = w * h * 4;
    let and_size = and_stride * h;
    let mut out = Vec::with_capacity(40 + xor_size + and_size);

    // BITMAPINFOHEADER (40 bytes)
    out.extend_from_slice(&40u32.to_le_bytes()); // biSize
    out.extend_from_slice(&(size as i32).to_le_bytes()); // biWidth
    out.extend_from_slice(&((size * 2) as i32).to_le_bytes()); // biHeight (XOR + AND)
    out.extend_from_slice(&1u16.to_le_bytes()); // biPlanes
    out.extend_from_slice(&32u16.to_le_bytes()); // biBitCount
    out.extend_from_slice(&0u32.to_le_bytes()); // biCompression = BI_RGB
    out.extend_from_slice(&(xor_size as u32).to_le_bytes()); // biSizeImage
    out.extend_from_slice(&0i32.to_le_bytes()); // biXPelsPerMeter
    out.extend_from_slice(&0i32.to_le_bytes()); // biYPelsPerMeter
    out.extend_from_slice(&0u32.to_le_bytes()); // biClrUsed
    out.extend_from_slice(&0u32.to_le_bytes()); // biClrImportant

    let ss = if size >= 128 { 2usize } else { 4usize };
    let inv_ss = 1.0 / ss as f32;
    let inv_n = 1.0 / (ss * ss) as f32;

    // Строки пикселей в DIB хранятся снизу вверх (BGRA).
    for y_rev in 0..h {
        let y = h - 1 - y_rev;
        for x in 0..w {
            let mut ar = 0.0f32;
            let mut ag = 0.0f32;
            let mut ab = 0.0f32;
            let mut aa = 0.0f32;
            for sy in 0..ss {
                for sx in 0..ss {
                    let u = (x as f32 + (sx as f32 + 0.5) * inv_ss) / w as f32;
                    let v = (y as f32 + (sy as f32 + 0.5) * inv_ss) / h as f32;
                    let c = sample_icon(u, v, size);
                    let a = c[3] as f32 / 255.0;
                    ar += c[0] as f32 * a;
                    ag += c[1] as f32 * a;
                    ab += c[2] as f32 * a;
                    aa += a;
                }
            }
            let a_out = aa * inv_n;
            let (r, g, b, a) = if a_out > 0.001 {
                let r = (ar * inv_n / a_out).round().clamp(0.0, 255.0) as u8;
                let g = (ag * inv_n / a_out).round().clamp(0.0, 255.0) as u8;
                let b = (ab * inv_n / a_out).round().clamp(0.0, 255.0) as u8;
                let a = (a_out * 255.0).round().clamp(0.0, 255.0) as u8;
                (r, g, b, a)
            } else {
                (0, 0, 0, 0)
            };
            out.push(b);
            out.push(g);
            out.push(r);
            out.push(a);
        }
    }

    // AND-маска: все нули (для 32-bit RGBA альфа-канал берётся из XOR-слоя).
    out.resize(out.len() + and_size, 0);
    out
}

fn build_group_icon(entries: &[(u32, u16, usize)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(6 + entries.len() * 14);
    out.extend_from_slice(&0u16.to_le_bytes()); // idReserved
    out.extend_from_slice(&1u16.to_le_bytes()); // idType (1 = icon)
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes()); // idCount
    for &(size, id, byte_len) in entries {
        let dim = if size >= 256 { 0u8 } else { size as u8 };
        out.push(dim); // bWidth
        out.push(dim); // bHeight
        out.push(0); // bColorCount
        out.push(0); // bReserved
        out.extend_from_slice(&1u16.to_le_bytes()); // wPlanes
        out.extend_from_slice(&32u16.to_le_bytes()); // wBitCount
        out.extend_from_slice(&(byte_len as u32).to_le_bytes()); // dwBytesInRes
        out.extend_from_slice(&id.to_le_bytes()); // nID
    }
    out
}

fn push_utf16z(buf: &mut Vec<u8>, s: &str) {
    for u in s.encode_utf16() {
        buf.extend_from_slice(&u.to_le_bytes());
    }
    buf.extend_from_slice(&0u16.to_le_bytes());
}

fn pad4(buf: &mut Vec<u8>) {
    while buf.len() % 4 != 0 {
        buf.push(0);
    }
}

fn build_string_block(key: &str, value: &str) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(&0u16.to_le_bytes()); // wLength placeholder
    let val_utf16_len = value.encode_utf16().count() + 1;
    buf.extend_from_slice(&(val_utf16_len as u16).to_le_bytes()); // wValueLength (in words)
    buf.extend_from_slice(&1u16.to_le_bytes()); // wType = 1 (text)
    push_utf16z(&mut buf, key);
    pad4(&mut buf);
    push_utf16z(&mut buf, value);
    let len = buf.len() as u16;
    buf[0..2].copy_from_slice(&len.to_le_bytes());
    buf
}

fn build_string_table(lang_cp: &str, pairs: &[(&str, &str)]) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(&0u16.to_le_bytes()); // wLength placeholder
    buf.extend_from_slice(&0u16.to_le_bytes()); // wValueLength
    buf.extend_from_slice(&1u16.to_le_bytes()); // wType = 1 (text)
    push_utf16z(&mut buf, lang_cp);
    pad4(&mut buf);
    for &(k, v) in pairs {
        pad4(&mut buf);
        let child = build_string_block(k, v);
        buf.extend_from_slice(&child);
    }
    let len = buf.len() as u16;
    buf[0..2].copy_from_slice(&len.to_le_bytes());
    buf
}

fn build_string_file_info(table: &[u8]) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(&0u16.to_le_bytes()); // wLength placeholder
    buf.extend_from_slice(&0u16.to_le_bytes()); // wValueLength
    buf.extend_from_slice(&1u16.to_le_bytes()); // wType = 1 (text)
    push_utf16z(&mut buf, "StringFileInfo");
    pad4(&mut buf);
    buf.extend_from_slice(table);
    let len = buf.len() as u16;
    buf[0..2].copy_from_slice(&len.to_le_bytes());
    buf
}

fn build_var_file_info() -> Vec<u8> {
    let mut var = Vec::new();
    var.extend_from_slice(&0u16.to_le_bytes()); // wLength placeholder
    var.extend_from_slice(&4u16.to_le_bytes()); // wValueLength = 4 bytes
    var.extend_from_slice(&0u16.to_le_bytes()); // wType = 0 (binary)
    push_utf16z(&mut var, "Translation");
    pad4(&mut var);
    var.extend_from_slice(&0x0409u16.to_le_bytes()); // English US
    var.extend_from_slice(&0x04B0u16.to_le_bytes()); // Unicode (1200)
    let vlen = var.len() as u16;
    var[0..2].copy_from_slice(&vlen.to_le_bytes());

    let mut buf = Vec::new();
    buf.extend_from_slice(&0u16.to_le_bytes()); // wLength placeholder
    buf.extend_from_slice(&0u16.to_le_bytes()); // wValueLength
    buf.extend_from_slice(&1u16.to_le_bytes()); // wType = 1 (text)
    push_utf16z(&mut buf, "VarFileInfo");
    pad4(&mut buf);
    buf.extend_from_slice(&var);
    let len = buf.len() as u16;
    buf[0..2].copy_from_slice(&len.to_le_bytes());
    buf
}

fn parse_version_parts(ver: &str) -> (u16, u16, u16, u16) {
    let mut parts = ver.split('.').map(|p| p.parse::<u16>().unwrap_or(0));
    (
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
    )
}

fn build_version_info(ver_str: &str) -> Vec<u8> {
    let (maj, min, pat, bld) = parse_version_parts(ver_str);
    let ver_ms = ((maj as u32) << 16) | (min as u32);
    let ver_ls = ((pat as u32) << 16) | (bld as u32);
    let full_ver = format!("{}.{}.{}.{}", maj, min, pat, bld);

    let mut buf = Vec::new();
    buf.extend_from_slice(&0u16.to_le_bytes()); // wLength placeholder
    buf.extend_from_slice(&52u16.to_le_bytes()); // wValueLength = sizeof(VS_FIXEDFILEINFO)
    buf.extend_from_slice(&0u16.to_le_bytes()); // wType = 0 (binary)
    push_utf16z(&mut buf, "VS_VERSION_INFO");
    pad4(&mut buf);

    // VS_FIXEDFILEINFO (52 bytes)
    buf.extend_from_slice(&0xFEEF04BDu32.to_le_bytes()); // dwSignature
    buf.extend_from_slice(&0x00010000u32.to_le_bytes()); // dwStrucVersion
    buf.extend_from_slice(&ver_ms.to_le_bytes()); // dwFileVersionMS
    buf.extend_from_slice(&ver_ls.to_le_bytes()); // dwFileVersionLS
    buf.extend_from_slice(&ver_ms.to_le_bytes()); // dwProductVersionMS
    buf.extend_from_slice(&ver_ls.to_le_bytes()); // dwProductVersionLS
    buf.extend_from_slice(&0x3Fu32.to_le_bytes()); // dwFileFlagsMask
    buf.extend_from_slice(&0u32.to_le_bytes()); // dwFileFlags
    buf.extend_from_slice(&0x00040004u32.to_le_bytes()); // dwFileOS (VOS_NT_WINDOWS32)
    buf.extend_from_slice(&0x00000001u32.to_le_bytes()); // dwFileType (VFT_APP)
    buf.extend_from_slice(&0u32.to_le_bytes()); // dwFileSubtype
    buf.extend_from_slice(&0u32.to_le_bytes()); // dwFileDateMS
    buf.extend_from_slice(&0u32.to_le_bytes()); // dwFileDateLS

    pad4(&mut buf);
    let table = build_string_table(
        "040904B0",
        &[
            ("CompanyName", "CLIX"),
            ("FileDescription", "CLIX"),
            ("FileVersion", &full_ver),
            ("InternalName", "clix.exe"),
            ("OriginalFilename", "clix.exe"),
            ("ProductName", "CLIX"),
            ("ProductVersion", &full_ver),
        ],
    );
    let sfi = build_string_file_info(&table);
    buf.extend_from_slice(&sfi);

    pad4(&mut buf);
    let vfi = build_var_file_info();
    buf.extend_from_slice(&vfi);

    let len = buf.len() as u16;
    buf[0..2].copy_from_slice(&len.to_le_bytes());
    buf
}

fn push_res_entry(
    out: &mut Vec<u8>,
    type_id: u16,
    name_id: u16,
    memory_flags: u16,
    lang_id: u16,
    data: &[u8],
) {
    out.extend_from_slice(&(data.len() as u32).to_le_bytes()); // DataSize
    out.extend_from_slice(&32u32.to_le_bytes()); // HeaderSize
    out.extend_from_slice(&0xFFFFu16.to_le_bytes()); // Numeric TYPE marker
    out.extend_from_slice(&type_id.to_le_bytes());
    out.extend_from_slice(&0xFFFFu16.to_le_bytes()); // Numeric NAME marker
    out.extend_from_slice(&name_id.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // DataVersion
    out.extend_from_slice(&memory_flags.to_le_bytes()); // MemoryFlags
    out.extend_from_slice(&lang_id.to_le_bytes()); // LanguageId
    out.extend_from_slice(&0u32.to_le_bytes()); // Version
    out.extend_from_slice(&0u32.to_le_bytes()); // Characteristics
    out.extend_from_slice(data);
    pad4(out);
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "windows" {
        return;
    }

    let pkg_ver = env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.1.0".to_string());
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR must be set"));
    let res_path = out_dir.join("clix.res");

    let mut res = Vec::new();
    // Пустой заголовок-маркер начала Win32 `.res`-файла (32 байта).
    push_res_entry(&mut res, 0, 0, 0, 0, &[]);

    let sizes: [u32; 4] = [16, 32, 48, 256];
    let mut group_entries = Vec::with_capacity(sizes.len());
    for (idx, &size) in sizes.iter().enumerate() {
        let icon_id = (idx + 1) as u16;
        let dib = build_icon_dib(size);
        group_entries.push((size, icon_id, dib.len()));
        // RT_ICON = 3
        push_res_entry(&mut res, 3, icon_id, 0x1010, 0x0409, &dib);
    }

    // RT_GROUP_ICON = 14, ID = 1
    let group_icon = build_group_icon(&group_entries);
    push_res_entry(&mut res, 14, 1, 0x1030, 0x0409, &group_icon);

    // RT_VERSION = 16, ID = 1
    let ver_info = build_version_info(&pkg_ver);
    push_res_entry(&mut res, 16, 1, 0x0030, 0x0409, &ver_info);

    fs::write(&res_path, &res).expect("failed to write clix.res");

    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_env == "gnu" {
        let obj_path = out_dir.join("clix_res.o");
        let target = env::var("TARGET").unwrap_or_else(|_| "x86_64-pc-windows-gnu".to_string());
        let mut windres_candidates: Vec<PathBuf> = vec![
            PathBuf::from("windres.exe"),
            PathBuf::from("windres"),
            PathBuf::from("x86_64-w64-mingw32-windres.exe"),
        ];
        if let Ok(rustc) = env::var("RUSTC") {
            if let Ok(out) = std::process::Command::new(rustc)
                .args(["--print", "sysroot"])
                .output()
            {
                if out.status.success() {
                    let sysroot = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    let self_contained = PathBuf::from(sysroot)
                        .join("lib")
                        .join("rustlib")
                        .join(&target)
                        .join("bin")
                        .join("self-contained")
                        .join("windres.exe");
                    windres_candidates.push(self_contained);
                }
            }
        }
        let mut converted = false;
        let mut last_err = String::new();
        for wr in &windres_candidates {
            match std::process::Command::new(wr)
                .args(["-i"])
                .arg(&res_path)
                .args(["-o"])
                .arg(&obj_path)
                .args(["-O", "coff"])
                .output()
            {
                Ok(out) if out.status.success() => {
                    converted = true;
                    break;
                }
                Ok(out) => {
                    last_err = format!(
                        "{}: {}",
                        wr.display(),
                        String::from_utf8_lossy(&out.stderr).trim()
                    );
                }
                Err(e) => {
                    last_err = format!("{}: {}", wr.display(), e);
                }
            }
        }
        if !converted {
            panic!("failed to convert clix.res to COFF via windres: {}", last_err);
        }
        println!("cargo:rustc-link-arg-bins={}", obj_path.display());
    } else {
        println!("cargo:rustc-link-arg-bins={}", res_path.display());
    }
}
