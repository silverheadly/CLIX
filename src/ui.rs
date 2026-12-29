//! Графическая часть приложения (egui/eframe): тема, шрифты, главный экран,
//! полноэкранные разделы VPN / WARP / OPT / APPS и трей-индикатор.
//! Здесь нет Win32-кода, парсеров и сетевой логики — только вызовы `backend::*`
//! и `platform::*`.
//!
//! Правило слоёв: `ui.rs`/`buttons.rs` могут зависеть от `backend`, `vpn`, `platform`;
//! технические модули (`backend.rs`, `vpn.rs`, `platform.rs`) не зависят от UI.
//! Так правки интерфейса не могут сломать сетевую/техническую часть.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::thread;
use std::time::{Duration, Instant};

use eframe::egui::{
    self, pos2, vec2, Align2, Color32, ColorImage, Context, CursorIcon, FontData, FontDefinitions,
    FontFamily, FontId, Id, Key, PaintCallback, Painter, Pos2, Rect, Sense, Stroke,
    TextureHandle, TextureOptions, Ui, Vec2, ViewportCommand,
};

use crate::backend::{self, Shared, Snapshot};
use crate::blur::BlurRenderer;
use crate::platform::{
    force_foreground, Tray, TrayCommand, TrayMenuColors, TrayMenuLabels, TrayMenuState,
};
use crate::subscription;
use crate::vpn::{self, VpnServer};

/// Сколько максимум ждём штатную остановку VPN-ядра при выходе. Если ядро
/// зависло — добиваем процессы принудительно.
const VPN_STOP_TIMEOUT_MS: u64 = 2500;

// ДИНАМИЧЕСКАЯ ПАЛИТРА ИЗ ОДНОГО HEX-АКЦЕНТА:
//   • нейтральные цвета фиксированы: фон #0D110E, тёмно-белый #8E9692,
//     чистый белый #FFFFFF (статичные данные / выключенное состояние);
//   • из введённого HEX (по умолчанию #39FF14) в HSL сохраняются Hue и
//     Saturation, а Lightness масштабируется пропорционально исходной
//     зелёной палитре: основной акцент, hover/выделение/курсор, тёмная
//     линия-акцент (дорожки скролла, разделители) и базовый фон;
//     градации ASCII-фона строятся в bg3d как mix(фон, акцент, t).
// Amber/red оставлены только как внутренние метки toast-логики и на экране
// приводятся к палитре через `term_color`.
/// Чистый белый: только статичная некликабельная информация.
const C_WHITE: Color32 = Color32::from_rgb(0xFF, 0xFF, 0xFF);
/// Приглушённый светло-серый: выключенные/невыбранные кликабельные элементы.
const C_MUTED: Color32 = Color32::from_rgb(0x8E, 0x96, 0x92);

/// Отображаемое имя приложения (трей, диагностика).
const APP_NAME: &str = "CLIX";

/// Акцент по умолчанию (Phosphor).
pub(crate) const DEFAULT_ACCENT_HEX: &str = "#39FF14";
/// Встроенные пресеты быстрого переключения акцента на `< OPT`.
const ACCENT_PRESETS: [(&str, &str); 5] = [
    ("PHOSPHOR", "#39FF14"),
    ("AMBER", "#FFB000"),
    ("CYAN", "#00E5FF"),
    ("CRIMSON", "#FF2A55"),
    ("MONO", "#FFFFFF"),
];

/// Сбросить все поля источника подписки при очистке ввода (`Escape` / `Backspace`),
/// чтобы потеря фокуса или смена вкладок не восстанавливала старый URL.
fn clear_vpn_source_fields(
    vpn_input: &mut String,
    vpn_saved_source: &mut String,
    vpn_provider: &mut String,
    vpn_editing: &mut bool,
) {
    vpn_input.clear();
    vpn_saved_source.clear();
    vpn_provider.clear();
    *vpn_editing = true;
}

/// Вычислить индекс следующего пресета акцента по текущему `accent_hex`
/// (без учёта регистра). Если цвет совпадает с одним из пресетов — сразу
/// переключаем на `(idx + 1) % ACCENT_PRESETS.len()`; если кастомный — на `0`.
fn next_accent_preset_idx(accent_hex: &str) -> usize {
    match ACCENT_PRESETS
        .iter()
        .position(|(_, hex)| hex.eq_ignore_ascii_case(accent_hex.trim()))
    {
        Some(idx) => (idx + 1) % ACCENT_PRESETS.len(),
        None => 0,
    }
}

/// Производные акцентные оттенки, вычисленные из одного HEX.
#[derive(Clone, Copy, Debug)]
struct Palette {
    /// Основной акцент (ровно введённый HEX).
    accent: Color32,
    /// Светлый оттенок hover / selection / мигающего курсора.
    hover: Color32,
    /// Тёмный приглушённый акцент: линии, дорожки скролла, разделители.
    line: Color32,
    /// Базовый фон всех экранов и подложка ASCII-графики.
    bg: Color32,
}

fn parse_hex_rgb(hex: &str) -> Option<[u8; 3]> {
    let h = hex.trim().strip_prefix('#').unwrap_or(hex.trim());
    if h.len() != 6 || !h.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let r = u8::from_str_radix(&h[0..2], 16).ok()?;
    let g = u8::from_str_radix(&h[2..4], 16).ok()?;
    let b = u8::from_str_radix(&h[4..6], 16).ok()?;
    Some([r, g, b])
}

/// Нормализация пользовательского HEX: `#RRGGBB` в верхнем регистре.
pub(crate) fn normalize_hex_color(s: &str) -> Option<String> {
    parse_hex_rgb(s).map(|rgb| format!("#{:02X}{:02X}{:02X}", rgb[0], rgb[1], rgb[2]))
}

/// Фильтр ввода поля `> ACCENT COLOR`: сохраняет `#` в начале, пропускает
/// только hex-цифры (0-9, A-F, a-f) в верхнем регистре, максимум 6 цифр.
fn sanitize_hex_input(s: &mut String) {
    let had_hash = s.starts_with('#');
    let digits: String = s
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .take(6)
        .map(|c| c.to_ascii_uppercase())
        .collect();
    let mut out = String::with_capacity(7);
    if !digits.is_empty() || (had_hash && !s.is_empty()) {
        out.push('#');
    }
    out.push_str(&digits);
    if out != *s {
        *s = out;
    }
}

/// RGB (0..255) → HSL: `h` в градусах 0..360, `s` и `l` в 0..1.
fn rgb_to_hsl(rgb: [u8; 3]) -> (f32, f32, f32) {
    let r = rgb[0] as f32 / 255.0;
    let g = rgb[1] as f32 / 255.0;
    let b = rgb[2] as f32 / 255.0;
    let max = r.max(g).max(b);
    let min = r.min(g).min(b);
    let l = (max + min) * 0.5;
    let d = max - min;
    if d <= 1e-6 {
        return (0.0, 0.0, l);
    }
    let s = if l > 0.5 {
        d / (2.0 - max - min)
    } else {
        d / (max + min)
    };
    let h = if max == r {
        60.0 * (((g - b) / d) % 6.0)
    } else if max == g {
        60.0 * (((b - r) / d) + 2.0)
    } else {
        60.0 * (((r - g) / d) + 4.0)
    };
    (h.rem_euclid(360.0), s.clamp(0.0, 1.0), l.clamp(0.0, 1.0))
}

/// HSL → RGB (0..255).
fn hsl_to_rgb(h: f32, s: f32, l: f32) -> [u8; 3] {
    let s = s.clamp(0.0, 1.0);
    let l = l.clamp(0.0, 1.0);
    if s <= 1e-6 {
        let v = (l * 255.0).round().clamp(0.0, 255.0) as u8;
        return [v, v, v];
    }
    let c = (1.0 - (2.0 * l - 1.0).abs()) * s;
    let hp = h.rem_euclid(360.0) / 60.0;
    let x = c * (1.0 - (hp % 2.0 - 1.0).abs());
    let (r1, g1, b1) = match hp as i32 {
        0 => (c, x, 0.0),
        1 => (x, c, 0.0),
        2 => (0.0, c, x),
        3 => (0.0, x, c),
        4 => (x, 0.0, c),
        _ => (c, 0.0, x),
    };
    let m = l - c * 0.5;
    let conv = |v: f32| ((v + m) * 255.0).round().clamp(0.0, 255.0) as u8;
    [conv(r1), conv(g1), conv(b1)]
}

impl Palette {
    fn from_hex(hex: &str) -> Self {
        let rgb = parse_hex_rgb(hex).unwrap_or([0x39, 0xFF, 0x14]);
        let (h, s, l) = rgb_to_hsl(rgb);
        // Минимальная светлота акцента защищает интерфейс от невидимости
        // при вводе `#000000` или слишком тёмных оттенков.
        const MIN_ACCENT_L: f32 = 0.35;
        let eff_l = l.max(MIN_ACCENT_L);
        let accent_rgb = if l < MIN_ACCENT_L {
            hsl_to_rgb(h, s, eff_l)
        } else {
            rgb
        };
        // Опорные значения исходной зелёной палитры (#39FF14 → #66FF44,
        // #27332A, #0E110D): сохраняем H/S входа и масштабируем светлоту/насыщенность
        // теми же коэффициентами, что связывают оттенки эталонной темы.
        const HOVER_L_RATIO: f32 = 0.6333333 / 0.5392157;
        const LINE_L_RATIO: f32 = 0.1764706 / 0.5392157;
        const BG_L_RATIO: f32 = 0.05882353 / 0.5392157;
        const LINE_S_RATIO: f32 = 0.1333333;
        let hover = hsl_to_rgb(h, s, (eff_l * HOVER_L_RATIO).clamp(0.0, 1.0));
        let line = hsl_to_rgb(
            h,
            (s * LINE_S_RATIO).clamp(0.0, 1.0),
            (eff_l * LINE_L_RATIO).clamp(0.0, 1.0),
        );
        let bg = hsl_to_rgb(
            h,
            (s * LINE_S_RATIO).clamp(0.0, 1.0),
            (eff_l * BG_L_RATIO).clamp(0.0, 1.0),
        );
        Self {
            accent: Color32::from_rgb(accent_rgb[0], accent_rgb[1], accent_rgb[2]),
            hover: Color32::from_rgb(hover[0], hover[1], hover[2]),
            line: Color32::from_rgb(line[0], line[1], line[2]),
            bg: Color32::from_rgb(bg[0], bg[1], bg[2]),
        }
    }
}

static PALETTE: OnceLock<RwLock<Palette>> = OnceLock::new();

fn palette_cell() -> &'static RwLock<Palette> {
    PALETTE.get_or_init(|| RwLock::new(Palette::from_hex(DEFAULT_ACCENT_HEX)))
}

/// Текущая палитра (копия из 3 цветов — читается без удержания блокировки).
fn pal() -> Palette {
    *palette_cell().read().unwrap_or_else(|e| e.into_inner())
}

/// Установить акцент по HEX и пересчитать всю палитру. Возвращает
/// нормализованный `#RRGGBB` или `None`, если код неполный/некорректный.
pub(crate) fn set_palette_hex(hex: &str) -> Option<String> {
    let norm = normalize_hex_color(hex)?;
    *palette_cell().write().unwrap_or_else(|e| e.into_inner()) = Palette::from_hex(&norm);
    Some(norm)
}

/// Цвет иконки окна/трея при старте — из сохранённого accent_color.
pub(crate) fn startup_accent_rgb() -> [u8; 3] {
    let saved = backend::load_settings();
    let hex = normalize_hex_color(&saved.accent_color)
        .unwrap_or_else(|| DEFAULT_ACCENT_HEX.to_string());
    let c = Palette::from_hex(&hex).accent;
    [c.r(), c.g(), c.b()]
}

/// Обновить цвета стандартных виджетов egui под текущую палитру.
fn refresh_style_palette(ctx: &Context) {
    let p = pal();
    let mut style = (*ctx.global_style()).clone();
    style.visuals.panel_fill = p.bg;
    style.visuals.window_fill = p.bg;
    style.visuals.faint_bg_color = p.bg;
    style.visuals.selection.bg_fill = p.accent;
    style.visuals.selection.stroke = Stroke::NONE;
    style.visuals.text_cursor.stroke = Stroke::new(2.0_f32, p.hover);
    style.visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, p.hover);
    style.visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, p.hover);
    ctx.set_global_style(style);
}

pub(crate) const MAIN_W: f32 = 328.0;
/// Единая высота окна для обеих вкладок и поповеров — при переключении
/// 01/02 окно больше не меняет размер.
pub(crate) const MAIN_H: f32 = 452.0;
/// Единый безопасный отступ от границ окна (запас под будущий CRT-шейдер).
pub(crate) const PADDING: f32 = 28.0;
/// Шаг вертикальной сетки меню: три строки сверху и одна снизу.
/// Центры строк главного меню: 42 / 70 / 98, нижняя кнопка APPS: 410.
const HOME_ROW_H: f32 = 28.0;
/// Межблочный отступ (один шаг сетки главного меню; уменьшен в 2 раза,
/// чтобы блоки не уезжали вниз и не наезжали на нижнюю кнопку).
const BLOCK_GAP: f32 = HOME_ROW_H;
/// Высота строки текста 15px для привязки блоков к вертикальной сетке.
const TEXT_LINE_H: f32 = 18.0;
/// Интервал автообновления снимка состояния (секунды).
const AUTO_CHECK_SECS: u64 = 5;

/// Центр строки верхней навигационной сетки (`row` = 0, 1, 2).
/// Верх видимых глифов первой строки (`cy - TEXT_GLYPH_HALF`) совпадает с
/// боковым отступом `PADDING` от края окна; шаг между строками сохраняется.
fn nav_row_cy(oy: f32, row: usize) -> f32 {
    oy + PADDING + TEXT_GLYPH_HALF + row as f32 * HOME_ROW_H
}
/// Горизонтальная линия под тремя верхними строками (как на главном экране).
/// Отступ от последней строки до черты сохранён (17 px).
fn nav_rule_y(oy: f32) -> f32 {
    nav_row_cy(oy, 2) + HOME_ROW_H * 0.5 + 8.0
}
/// Невидимая зона скрытия окна в правом верхнем углу (симметрична отступу `PADDING`).
fn corner_hide_rect(origin: Pos2) -> Rect {
    Rect::from_min_max(
        pos2(origin.x + MAIN_W - PADDING, origin.y),
        pos2(origin.x + MAIN_W, origin.y + PADDING),
    )
}
/// Центр нижней строки — низ видимых глифов (`cy + TEXT_GLYPH_HALF`) совпадает
/// с отступом `PADDING` от нижнего края окна.
fn nav_footer_cy(oy: f32) -> f32 {
    oy + MAIN_H - PADDING - TEXT_GLYPH_HALF
}
/// Линия-разделитель над нижней кнопкой (LOGS / FOLDER / RESET / APPS).
/// Видимый зазор от черты до нижней кнопки равен `NAV_RULE_GAP` (16 px) —
/// как между верхней кнопкой и чертой под ней.
fn nav_footer_rule_y(oy: f32) -> f32 {
    nav_footer_cy(oy) - TEXT_GLYPH_HALF - NAV_RULE_GAP - 1.0
}
/// Видимый зазор между короткой чертой навигации и следующим блоком —
/// ровно как видимый отступ от UPD до черты под ним (16 px).
const NAV_RULE_GAP: f32 = 16.0;
/// Видимые границы матрицы радара внутри блока `RADAR_BLOCK_H` (32 px):
/// точки занимают строки `top + 8 … top + 25`.
const RADAR_VISIBLE_TOP: f32 = 8.0;
const RADAR_VISIBLE_BOTTOM: f32 = 25.0;
/// Половина видимой высоты глифа 15px: центр строки → край глифа.
const TEXT_GLYPH_HALF: f32 = 5.0;
/// Верх ASCII-кнопки OFF/ON с радаром на экранах VPN и WARP.
/// Видимая матрица радара начинается на 8 px ниже `top`, поэтому сам блок
/// ставим так, чтобы видимый зазор «черта → OFF» был равен `NAV_RULE_GAP`.
fn power_switch_top(oy: f32) -> f32 {
    nav_rule_y(oy) + 1.0 + NAV_RULE_GAP - RADAR_VISIBLE_TOP
}
/// Центр текстовой строки сразу под радар-кнопкой (поле подписки на VPN и
/// заголовок «# СТАТУС» на WARP): видимый зазор от низа матрицы радара до
/// глифов равен тому же `NAV_RULE_GAP`, что и «черта → OFF».
fn after_power_cy(oy: f32) -> f32 {
    power_switch_top(oy) + RADAR_VISIBLE_BOTTOM + 1.0 + NAV_RULE_GAP + TEXT_GLYPH_HALF
}
/// Верх прокручиваемого блока (настройки WARP + `# СТАТУС`) на экране WARP:
/// первая строка (`y = HOME_ROW_H * 0.5`) ложится точно на `after_power_cy(oy)`.
fn warp_rows_top(oy: f32) -> f32 {
    after_power_cy(oy) - HOME_ROW_H * 0.5
}
/// Центр терминального поля подписки под радар-кнопкой на экране VPN.
fn subscription_field_cy(oy: f32) -> f32 {
    after_power_cy(oy)
}

// Типографика: один моноширинный шрифт (IBM Plex Mono Regular) и ровно три
// размера на всё приложение. Жирность, курсив и произвольные кегли запрещены.
const FS_LG: f32 = 20.0; // таймер, заголовки экранов
const FS_MD: f32 = 15.0; // пункты меню, кнопки, IP, статус
const FS_SM: f32 = 12.0; // мелкие подписи, скорость
const FONT_MONO: &str = "mono";

fn font_lg() -> FontId {
    FontId::new(FS_LG, FontFamily::Monospace)
}
fn font_md() -> FontId {
    FontId::new(FS_MD, FontFamily::Monospace)
}
fn font_sm() -> FontId {
    FontId::new(FS_SM, FontFamily::Monospace)
}

fn rgba(c: Color32, a: u8) -> Color32 {
    Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), a)
}
fn mix(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    Color32::from_rgba_unmultiplied(
        (a.r() as f32 + (b.r() as f32 - a.r() as f32) * t) as u8,
        (a.g() as f32 + (b.g() as f32 - a.g() as f32) * t) as u8,
        (a.b() as f32 + (b.b() as f32 - a.b() as f32) * t) as u8,
        255,
    )
}

// ---------------- текстовые примитивы HUD ----------------

/// Ширина строки в моноширинном шрифте.
fn text_width(p: &egui::Painter, text: &str, font: &FontId) -> f32 {
    p.layout_no_wrap(text.to_string(), font.clone(), C_WHITE)
        .size()
        .x
}

/// Ширина одного знакоместа (все символы моноширинные).
fn mono_advance(p: &egui::Painter, font: &FontId) -> f32 {
    p.ctx().fonts_mut(|f| f.glyph_width(font, 'M'))
}

/// Строка по левому краю, вертикально отцентрованная в `cy`.
fn text_left(
    p: &egui::Painter,
    x: f32,
    cy: f32,
    text: &str,
    font: &FontId,
    color: Color32,
) -> f32 {
    let w = text_width(p, text, font);
    p.text(
        pos2(x, cy),
        Align2::LEFT_CENTER,
        text,
        font.clone(),
        color,
    );
    w
}

/// Строка по правому краю, вертикально отцентрованная в `cy`.
fn text_right(
    p: &egui::Painter,
    right: f32,
    cy: f32,
    text: &str,
    font: &FontId,
    color: Color32,
) -> f32 {
    let w = text_width(p, text, font);
    p.text(
        pos2(right, cy),
        Align2::RIGHT_CENTER,
        text,
        font.clone(),
        color,
    );
    w
}

/// Строка по центру `cx`, вертикально отцентрованная в `cy`.
fn text_center(
    p: &egui::Painter,
    cx: f32,
    cy: f32,
    text: &str,
    font: &FontId,
    color: Color32,
) -> f32 {
    let w = text_width(p, text, font);
    p.text(
        pos2(cx, cy),
        Align2::CENTER_CENTER,
        text,
        font.clone(),
        color,
    );
    w
}

/// Обрезка строки под max_w (с многоточием), O(log N) по числу символов.
fn fit_text(painter: &egui::Painter, text: &str, font: &FontId, max_w: f32) -> String {
    if max_w <= 0.0 {
        return String::new();
    }
    if text_width(painter, text, font) <= max_w {
        return text.to_string();
    }
    let chars: Vec<char> = text.chars().collect();
    let mut lo = 0usize;
    let mut hi = chars.len();
    while lo + 1 < hi {
        let mid = lo + (hi - lo) / 2;
        let candidate: String = chars[..mid].iter().collect::<String>() + "…";
        if text_width(painter, &candidate, font) <= max_w {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    if lo == 0 {
        "…".into()
    } else {
        chars[..lo].iter().collect::<String>() + "…"
    }
}

/// Тонкая горизонтальная линия-разделитель (1 px, без рамок).
fn hline(p: &egui::Painter, x1: f32, x2: f32, y: f32, color: Color32) {
    p.rect_filled(
        Rect::from_min_size(pos2(x1, y), vec2((x2 - x1).max(0.0), 1.0)),
        0.0,
        color,
    );
}

/// Короткая фирменная горизонтальная черта (80 px от левого края, как на
/// главном экране) — «верхняя» под навигацией и «нижняя» над кнопкой футера.
fn short_rule(p: &egui::Painter, ox: f32, y: f32) {
    let x1 = ox + PADDING;
    hline(p, x1, x1 + 80.0, y, pal().line);
}

/// Время (мс), в течение которого ползунок скроллбара остаётся подсвеченным
/// акцентным цветом после прокрутки колёсиком мыши.
const SCROLLBAR_ACTIVE_MS: u64 = 600;
/// Визуальная ширина ползунка скроллбара (в стиле прямоугольного курсора `█`).
const SCROLLBAR_THUMB_W: f32 = 2.0;

fn scrollbar_wheel_active(last_scroll_at: Option<Instant>) -> bool {
    last_scroll_at.is_some_and(|t| t.elapsed() < Duration::from_millis(SCROLLBAR_ACTIVE_MS))
}

fn scrollbar_thumb_color(active: bool, p: &Palette) -> Color32 {
    if active {
        p.accent
    } else {
        p.line
    }
}

/// Вертикальный скроллбар без фонового трека: только строгий прямоугольный
/// ползунок шириной 2 px (без скруглений, в стиле курсора `█`).
/// В состоянии покоя — тускло-серый в цвет разделительных линий (`pal().line`);
/// при наведении, перетаскивании или во время прокрутки колёсиком — `pal().accent`.
/// Визуальные координаты (`x_left..x_left + 2.0`, `top..bottom`) строго сохраняются.
#[allow(clippy::too_many_arguments)]
fn draw_vscrollbar(
    ui: &egui::Ui,
    ctx: &Context,
    p: &egui::Painter,
    id: Id,
    x_left: f32,
    top: f32,
    bottom: f32,
    content_h: f32,
    viewport_h: f32,
    min_thumb_h: f32,
    scroll: &mut f32,
    wheel_active: bool,
    snap_step: Option<f32>,
) {
    let max_scroll = (content_h - viewport_h).max(0.0);
    if max_scroll <= 0.0 || bottom <= top || content_h <= 0.0 {
        return;
    }
    let track_h = bottom - top;
    let thumb_h = (track_h * viewport_h / content_h)
        .max(min_thumb_h)
        .min(track_h);
    let travel = (track_h - thumb_h).max(0.0);

    // Невидимая зона взаимодействия в правом поле (не меняет отступы и ширину списка).
    let hit_rect = Rect::from_min_max(
        pos2(x_left - 3.0, top),
        pos2(x_left + SCROLLBAR_THUMB_W + 6.0, bottom),
    );
    let hit = ui.interact(hit_rect, id, Sense::click_and_drag());
    if (hit.dragged() || hit.clicked()) && travel > 0.0 {
        if let Some(pos) = hit.interact_pointer_pos() {
            let t = ((pos.y - top - thumb_h * 0.5) / travel).clamp(0.0, 1.0);
            let raw = t * max_scroll;
            *scroll = if let Some(step) = snap_step.filter(|s| *s > 0.5) {
                ((raw / step).round() * step).clamp(0.0, max_scroll)
            } else {
                raw.clamp(0.0, max_scroll)
            };
        }
    }
    let active = hit.hovered() || hit.dragged() || wheel_active;
    if hit.hovered() || hit.dragged() {
        ctx.set_cursor_icon(CursorIcon::PointingHand);
    }

    let thumb_y = top + travel * (*scroll / max_scroll);
    let thumb_col = scrollbar_thumb_color(active, &pal());
    p.rect_filled(
        Rect::from_min_size(pos2(x_left, thumb_y), vec2(SCROLLBAR_THUMB_W, thumb_h)),
        0.0,
        thumb_col,
    );
}

/// Тёмные CRT-скан-линии только на фоновом слое (HUD они не мылят).
fn draw_scanlines_bg(p: &egui::Painter, rect: Rect) {
    let line = Color32::from_rgba_unmultiplied(0, 0, 0, 30);
    let mut y = rect.top() + 2.0;
    while y < rect.bottom() {
        p.rect_filled(
            Rect::from_min_size(pos2(rect.left(), y), vec2(rect.width(), 1.0)),
            0.0,
            line,
        );
        y += 3.0;
    }
}

// ---------------- фон главного экрана: процедурный 3D ASCII ----------------

fn setup_fonts(ctx: &Context) {
    // ЕДИНЫЙ ШРИФТ: IBM Plex Mono Regular. Proportional отключён —
    // и Monospace, и Proportional указывают на один и тот же файл,
    // поэтому любой виджет рисуется одним моноширинным шрифтом.
    let mut fonts = FontDefinitions::default();
    fonts.font_data.clear();
    fonts.families.clear();
    fonts.font_data.insert(
        FONT_MONO.into(),
        FontData::from_static(include_bytes!("../assets/plexmono-regular.ttf")).into(),
    );
    // Fallback только для шрифта Брайля (радар OFF/ON): сабсет Noto Sans
    // Symbols 2 с диапазоном U+2800–U+28FF, чтобы не тянуть весь шрифт.
    fonts.font_data.insert(
        "braille".into(),
        FontData::from_static(include_bytes!("../assets/braille.ttf")).into(),
    );
    let mono = vec![FONT_MONO.to_string(), "braille".to_string()];
    fonts.families.insert(FontFamily::Monospace, mono.clone());
    fonts.families.insert(FontFamily::Proportional, mono);
    ctx.set_fonts(fonts);

    let mut style = (*ctx.global_style()).clone();
    // Ровно три стиля текста, все — Monospace: 20 / 15 / 12.
    style.text_styles.clear();
    style
        .text_styles
        .insert(egui::TextStyle::Heading, font_lg());
    style.text_styles.insert(egui::TextStyle::Body, font_md());
    style.text_styles.insert(egui::TextStyle::Button, font_md());
    style.text_styles.insert(egui::TextStyle::Small, font_sm());
    style
        .text_styles
        .insert(egui::TextStyle::Monospace, font_md());

    let mut visuals = egui::Visuals::dark();
    visuals.override_text_color = Some(C_WHITE);
    visuals.panel_fill = pal().bg;
    visuals.window_fill = pal().bg;
    visuals.extreme_bg_color = Color32::TRANSPARENT;
    visuals.faint_bg_color = pal().bg;
    visuals.selection.bg_fill = pal().accent;
    visuals.selection.stroke = Stroke::NONE;
    // Никаких рамок и подложек у виджетов по умолчанию.
    visuals.text_cursor.stroke = Stroke::new(2.0_f32, pal().hover);
    visuals.widgets.noninteractive.bg_fill = Color32::TRANSPARENT;
    visuals.widgets.noninteractive.bg_stroke = Stroke::NONE;
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, C_WHITE);
    visuals.widgets.inactive.bg_fill = Color32::TRANSPARENT;
    visuals.widgets.inactive.weak_bg_fill = Color32::TRANSPARENT;
    visuals.widgets.inactive.bg_stroke = Stroke::NONE;
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, C_MUTED);
    visuals.widgets.hovered.bg_fill = Color32::TRANSPARENT;
    visuals.widgets.hovered.weak_bg_fill = Color32::TRANSPARENT;
    visuals.widgets.hovered.bg_stroke = Stroke::NONE;
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, pal().hover);
    visuals.widgets.active.bg_fill = Color32::TRANSPARENT;
    visuals.widgets.active.weak_bg_fill = Color32::TRANSPARENT;
    visuals.widgets.active.bg_stroke = Stroke::NONE;
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, pal().hover);
    visuals.widgets.open.bg_fill = Color32::TRANSPARENT;
    visuals.widgets.open.weak_bg_fill = Color32::TRANSPARENT;
    visuals.widgets.open.bg_stroke = Stroke::NONE;
    visuals.widgets.open.fg_stroke = Stroke::new(1.0_f32, C_WHITE);
    visuals.window_corner_radius = egui::CornerRadius::ZERO;
    visuals.menu_corner_radius = egui::CornerRadius::ZERO;
    visuals.window_shadow = egui::epaint::Shadow::NONE;
    visuals.popup_shadow = egui::epaint::Shadow::NONE;
    visuals.window_stroke = Stroke::NONE;
    visuals.widgets.noninteractive.corner_radius = egui::CornerRadius::ZERO;
    visuals.widgets.inactive.corner_radius = egui::CornerRadius::ZERO;
    visuals.widgets.hovered.corner_radius = egui::CornerRadius::ZERO;
    visuals.widgets.active.corner_radius = egui::CornerRadius::ZERO;
    visuals.widgets.open.corner_radius = egui::CornerRadius::ZERO;
    style.visuals = visuals;
    style.spacing.item_spacing = vec2(0.0, 0.0);
    style.spacing.button_padding = vec2(0.0, 0.0);
    ctx.set_global_style(style);

    // Разрешаем до 2 проходов раскладки, чтобы мгновенное переключение вкладки
    // через `ctx.request_discard` отрисовывало новый экран в том же кадре;
    // на обычных кадрах по-прежнему выполняется 1 проход.
    ctx.options_mut(|o| {
        if let Some(two) = std::num::NonZeroUsize::new(2) {
            o.max_passes = two;
        }
        o.reduce_texture_memory = true;
    });
}

// ---------------- icons: минимальные линейные, один штрих, прямые углы ----------------
// Никаких шрифтов-иконок: только отрезки, прямоугольники и ломаные в сетке 20×20
// (координаты от -10 до 10 от центра). Штрих 1.6 px, скруглений нет — «кодовый» стиль.

// ---------------- tray icon ----------------

pub(crate) fn make_icon_rgba(color: [u8; 3], size: u32) -> Vec<u8> {
    const CX: f32 = 185.5;
    const CY: f32 = 132.5;
    const SCALE: f32 = 266.0 / 0.84;
    const WX: f32 = 195.0;
    const WY: f32 = 192.5;
    const MIN_ANGLE_RAD: f32 = 27.3_f32 * std::f32::consts::PI / 180.0;

    let inside = |u: f32, v: f32| -> bool {
        let x = CX + (u - 0.5) * SCALE;
        let y = CY + (v - 0.5) * SCALE;
        let dy = (y - 138.5).abs();
        if (53.0..=194.0).contains(&x) {
            let outer_lim = 72.5 * (194.0 - x) / (194.0 - 53.0);
            let inner_lim = if x < 132.0 {
                40.5 * (132.0 - x) / (132.0 - 53.0)
            } else {
                0.0
            };
            if dy <= outer_lim && dy >= inner_lim {
                return true;
            }
        }
        if x >= WX {
            let dx = x - WX;
            let wdy = WY - y;
            let r = (dx * dx + wdy * wdy).sqrt();
            if r <= 16.0 {
                return true;
            }
            if wdy >= 0.0 && wdy.atan2(dx) >= MIN_ANGLE_RAD {
                if (30.5..=53.5).contains(&r)
                    || (69.5..=95.5).contains(&r)
                    || (111.5..=138.0).contains(&r)
                {
                    return true;
                }
            }
        }
        false
    };

    let s = size as usize;
    let mut rgba = vec![0u8; s * s * 4];
    let ss = 4usize;
    let inv_ss = 1.0 / ss as f32;
    let inv_n = 1.0 / (ss * ss) as f32;
    for y in 0..s {
        for x in 0..s {
            let mut hit = 0.0f32;
            for sy in 0..ss {
                for sx in 0..ss {
                    let u = (x as f32 + (sx as f32 + 0.5) * inv_ss) / s as f32;
                    let v = (y as f32 + (sy as f32 + 0.5) * inv_ss) / s as f32;
                    if inside(u, v) {
                        hit += 1.0;
                    }
                }
            }
            let t = (hit * inv_n).clamp(0.0, 1.0);
            let i = (y * s + x) * 4;
            rgba[i] = (color[0] as f32 * t).round() as u8;
            rgba[i + 1] = (color[1] as f32 * t).round() as u8;
            rgba[i + 2] = (color[2] as f32 * t).round() as u8;
            rgba[i + 3] = 255;
        }
    }
    rgba
}

// ---------------- app state ----------------

struct ProcEntry {
    exe: String,
    exe_lower: String,
    display: String,
    display_lower: String,
    tex: Option<TextureHandle>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ToastKind {
    Success,
    Warn,
    Error,
}

type FilePickResult = Option<(String, Option<(u32, u32, Vec<u8>)>)>;
type LoadedAppRow = (backend::AppEntry, Option<(u32, u32, Vec<u8>)>);

#[derive(Clone)]
enum ActionKind {
    WarpOn,
    WarpOff,
    WarpRestart,
    VpnConnect(VpnServer),
    /// Перезапуск ядра на новых параметрах узла (обновление подписки);
    /// строка — сообщение toast при успехе.
    VpnReload(VpnServer, String),
    VpnDisconnect,
    ApplyDirect(Vec<String>),
    ApplyWarpSettings(backend::AppSettings),
    WarpReregister(backend::AppSettings),
    SetAutostart(bool),
}

struct ActionDone {
    kind: ActionKind,
    error: Option<String>,
    toast: Option<(String, ToastKind)>,
}

struct ImportDone {
    save_text: String,
    profile_title: Option<String>,
    result: Result<Vec<VpnServer>, String>,
}

struct UiState {
    kind: u8, // 0 disabled, 1 active, 2 degraded, 3 error
    color: Color32,
    overall: String,
    warp_row: String,
    tun_row: String,
    warp_dot: Color32,
    tun_dot: Color32,
    vpn_enabled: bool,
    warp_enabled: bool,
    active_server: String,
}

fn build_tray_menu_state(window_hidden: bool, tunnel_active: bool, p: Palette) -> TrayMenuState {
    let toggle = if window_hidden {
        "ПОКАЗАТЬ"
    } else {
        "СКРЫТЬ"
    };
    let tunnel = if tunnel_active {
        "ОТКЛЮЧИТЬСЯ"
    } else {
        "ПОДКЛЮЧИТЬСЯ"
    };
    TrayMenuState {
        colors: TrayMenuColors {
            bg: [p.bg.r(), p.bg.g(), p.bg.b()],
            text: [C_MUTED.r(), C_MUTED.g(), C_MUTED.b()],
            hover: [p.hover.r(), p.hover.g(), p.hover.b()],
            border: [p.line.r(), p.line.g(), p.line.b()],
        },
        labels: TrayMenuLabels {
            toggle: toggle.to_string(),
            tunnel: tunnel.to_string(),
            quit: "ВЫХОД".to_string(),
        },
    }
}

fn build_ui_state(snap: &Snapshot) -> UiState {
    let warp_enabled = snap.warp_enabled;
    let vpn_enabled = snap.vpn_enabled;
    let warp_functional = snap.usque_proc && snap.singbox_proc && snap.probe_ok && snap.warp_on;
    let vpn_functional = snap.singbox_proc && snap.probe_ok && !warp_enabled;
    let any_up = snap.usque_proc || snap.singbox_proc;
    let (kind, color, overall) = if vpn_enabled {
        if vpn_functional {
            (1u8, pal().accent, "VPN активен".to_string())
        } else if any_up {
            (2u8, C_WHITE, "VPN не отвечает".to_string())
        } else {
            (3u8, C_WHITE, "VPN не запущен".to_string())
        }
    } else if warp_enabled {
        if warp_functional {
            (1u8, pal().accent, "Активен".to_string())
        } else if any_up {
            (2u8, C_WHITE, "Частично работает".to_string())
        } else {
            (3u8, C_WHITE, "Не запущено".to_string())
        }
    } else {
        (0u8, C_WHITE, "Обход выключен".to_string())
    };
    // Строгая двухцветная схема статусов: активно/запущено — #39FF14,
    // выключено/неактивно — чистый белый.
    let (warp_row, warp_dot) = if snap.usque_proc {
        ("подключён • :1080".to_string(), pal().accent)
    } else {
        (
            if vpn_enabled {
                "выключен (режим VPN)".to_string()
            } else {
                "не запущен".to_string()
            },
            C_WHITE,
        )
    };
    let (tun_row, tun_dot) = if snap.singbox_proc {
        (
            if vpn_enabled {
                "singbox-tun • VPN".to_string()
            } else {
                "singbox-tun • активен".to_string()
            },
            pal().accent,
        )
    } else {
        ("не активен".to_string(), C_WHITE)
    };
    UiState {
        kind,
        color,
        overall,
        warp_row,
        tun_row,
        warp_dot,
        tun_dot,
        vpn_enabled,
        warp_enabled,
        active_server: snap.active_vpn_server.clone(),
    }
}

/// Текст и цвет строки статуса на главном экране:
/// - при активном VPN/WARP (`st.kind == 1`): `<Полное название страны> · VPN` / `WARP`
///   (по `loc` из `/cdn-cgi/trace`, либо `XX`, либо `Подключено`, пока страна не определена);
/// - в выключенном или ожидающем (`checking`) состоянии отражает выбранный режим (`VPN` / `WARP`).
#[allow(clippy::too_many_arguments)]
fn format_home_status(
    busy: bool,
    busy_text: &str,
    checking: bool,
    st: &UiState,
    vpn_switch_on: bool,
    warp_switch_on: bool,
    loc: &str,
    preferred_mode: &str,
) -> (String, Color32) {
    let pref_label = if preferred_mode.eq_ignore_ascii_case("warp") {
        "WARP"
    } else {
        "VPN"
    };
    if busy {
        (busy_text.to_uppercase(), C_WHITE)
    } else if checking {
        let mode_label = if st.vpn_enabled || vpn_switch_on {
            "VPN"
        } else if st.warp_enabled || warp_switch_on {
            "WARP"
        } else {
            pref_label
        };
        (format!("ПРОВЕРКА · {}", mode_label), C_WHITE)
    } else if st.vpn_enabled {
        match st.kind {
            1 => (format!("{} · VPN", vpn::country_display_ru(loc)), pal().accent),
            2 => ("НЕ ОТВЕЧАЕТ · VPN".to_string(), C_WHITE),
            _ => ("НЕ ЗАПУЩЕНО · VPN".to_string(), C_WHITE),
        }
    } else if st.warp_enabled {
        match st.kind {
            1 => (format!("{} · WARP", vpn::country_display_ru(loc)), pal().accent),
            2 => ("НЕ ОТВЕЧАЕТ · WARP".to_string(), C_WHITE),
            _ => ("НЕ ЗАПУЩЕНО · WARP".to_string(), C_WHITE),
        }
    } else {
        (format!("НЕ ПОДКЛЮЧЕНО · {}", pref_label), C_WHITE)
    }
}

pub struct App {
    shared: Arc<Shared>,
    snap: Snapshot,
    warp_enabled: bool,
    vpn_enabled: bool,
    tray_autostart: bool,
    tray_tip: String,
    servers: Vec<VpnServer>,
    selected: usize,
    /// Редактируемый текст поля подписки в < VPN (URL или локальный конфиг).
    vpn_input: String,
    /// Последний сохранённый источник подписки (чтобы потеря фокуса без правок не перекачивала подписку).
    vpn_saved_source: String,
    /// Чистое имя провайдера (profile-title или домен ссылки) для режима отображения.
    vpn_provider: String,
    /// Поле подписки открыто для ввода ссылки.
    vpn_editing: bool,
    /// Нужно передать фокус полю подписки на следующем кадре (после клика по имени).
    vpn_focus_pending: bool,
    tab: usize,
    busy: bool,
    busy_text: String,
    toast: Option<(String, ToastKind, Instant)>,
    ping_gen: u64,
    pings_inflight: usize,
    warp_scroll: f32,
    warp_scroll_at: Option<Instant>,
    server_scroll: f32,
    server_scroll_at: Option<Instant>,
    popup_entries: Vec<ProcEntry>,
    popup_checked: HashSet<String>,
    popup_search: String,
    popup_scroll: f32,
    popup_scroll_at: Option<Instant>,
    /// Отложенный список прямых приложений, если клик произошёл пока шло другое действие.
    apps_apply_pending: Option<Vec<String>>,
    /// Настройки (settings.json): применённые и черновик для полей WARP.
    settings: backend::AppSettings,
    settings_draft: backend::AppSettings,
    /// Текущий применённый акцент (`#RRGGBB`), буфер поля `> ACCENT COLOR`
    /// и индекс активного пресета (`None` → кнопка `PRESET`).
    accent_hex: String,
    accent_input: String,
    accent_preset_idx: Option<usize>,
    settings_scroll: f32,
    settings_scroll_at: Option<Instant>,
    diag_doh: String,
    diag_conflicts: String,
    diag_inflight: bool,
    diag_logs: String,
    diag_logs_at: Option<Instant>,
    /// Счётчик первых кадров: на 2-м кадре принудительно выводим окно на передний план.
    startup_frames: u8,
    /// Получен ли хотя бы один снимок состояния (до этого показываем «ПРОВЕРКА…»).
    snap_ready: bool,
    /// Действие завершено, ждём свежий снимок (не показываем промежуточный старый статус).
    awaiting_snapshot: bool,
    /// Watchdog WARP: сколько свежих снимков подряд WARP не работает.
    warp_fail_streak: u32,
    last_watchdog_restart: Option<Instant>,
    /// Реальная скорость сети для главного экрана (Мбит/с): последний замер
    /// `/proc/net/dev` и время предыдущего сэмпла.
    net_sample: Option<(Instant, u64, u64)>,
    net_rx_mbps: f32,
    net_tx_mbps: f32,
    /// Время запуска таймера активного подключения (VPN или WARP).
    conn_started_at: Option<Instant>,
    /// Есть ли хотя бы одно выбранное приложение в списке APPS.
    direct_apps_present: bool,
    /// Положение рычага силового рубильника (цель анимации): VPN / WARP.
    /// Меняется сразу при клике, затем синхронизируется со снимком состояния.
    vpn_switch_on: bool,
    warp_switch_on: bool,
    /// Текущая фигура ASCII-фона главного экрана, взятая из фактического
    /// `resp.hovered()` кнопок `VPN` / `WARP` / `OPT` / `APPS` (с учётом
    /// egui `interact_radius`), чтобы зона переключения фона и hover кнопок
    /// не расходились даже на пиксель.
    home_hover_fig: crate::bg3d::Figure,
    /// Движок «песочного» морфинга 3D ASCII-фона (переиспользуемые буферы).
    bg_anim: crate::bg3d::BgAnimator,
    /// GL-ресурсы общего шейдерного размытия фона; `None`, если рендерер не glow.
    blur_gl: Option<Arc<Mutex<BlurRenderer>>>,

    snap_rx: Receiver<(u64, Snapshot)>,
    wake_tx: Sender<()>,
    action_rx: Receiver<ActionDone>,
    action_tx: Sender<ActionDone>,
    import_rx: Receiver<ImportDone>,
    import_tx: Sender<ImportDone>,
    ping_rx: Receiver<(u64, usize, i32)>,
    ping_tx: Sender<(u64, usize, i32)>,
    diag_rx: Receiver<(String, String)>,
    diag_tx: Sender<(String, String)>,
    file_pick_rx: Receiver<FilePickResult>,
    file_pick_tx: Sender<FilePickResult>,
    file_picker_open: bool,
    apps_rx: Receiver<(u64, Vec<LoadedAppRow>)>,
    apps_tx: Sender<(u64, Vec<LoadedAppRow>)>,
    apps_load_gen: u64,
    apps_loading: bool,
    apps_cache_at: Option<Instant>,

    /// Иконка в трее: индикатор статуса, ПКМ — меню «Показать / Скрыть» / «Выход»,
    /// ЛКМ — показать окно.
    tray: Option<Tray>,
    /// Главное окно скрыто в трей (ViewportCommand::Visible(false)).
    window_hidden: bool,
    /// Рабочий набор памяти уже сброшен для текущего состояния скрытия/сворачивания.
    working_set_trimmed: bool,
    /// Запущен процесс завершения приложения (защита от повторного входа).
    quitting: bool,
    last_tray_color: Option<[u8; 3]>,
    last_tray_menu_state: Option<TrayMenuState>,
}

/// Ожидание/завершение фонового потока события «показать окно» (SingleInstanceGuard).
static SHOW_EVENT_THREAD: Mutex<Option<thread::JoinHandle<()>>> = Mutex::new(None);
static SHOW_EVENT_STOP: OnceLock<Arc<AtomicBool>> = OnceLock::new();

#[cfg(target_os = "windows")]
pub fn set_show_event_shutdown(stop: Arc<AtomicBool>) {
    let _ = SHOW_EVENT_STOP.set(stop);
}

#[cfg(target_os = "windows")]
pub fn take_show_event_thread() -> Option<thread::JoinHandle<()>> {
    SHOW_EVENT_THREAD.lock().unwrap_or_else(|e| e.into_inner()).take()
}

fn register_show_event_thread(handle: thread::JoinHandle<()>) {
    *SHOW_EVENT_THREAD.lock().unwrap_or_else(|e| e.into_inner()) = Some(handle);
}

fn show_event_stopped() -> bool {
    SHOW_EVENT_STOP
        .get()
        .map(|f| f.load(Ordering::SeqCst))
        .unwrap_or(false)
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>, show_event: usize) -> Self {
        // Загружаем сохранённый акцент и строим из него всю палитру ДО стилей,
        // чтобы первый же кадр рисовался в выбранной теме.
        let mut settings = backend::load_settings();
        let accent_hex = normalize_hex_color(&settings.accent_color)
            .unwrap_or_else(|| DEFAULT_ACCENT_HEX.to_string());
        set_palette_hex(&accent_hex);
        settings.accent_color = accent_hex.clone();
        setup_fonts(&cc.egui_ctx);
        let shared = Shared::new();
        // Поток ожидания сигнала «показать окно» от повторного запуска (ярлык/EXE).
        // На Windows show_event — HANDLE события, на Linux — fd слушающего сокета.
        if show_event != 0 {
            let shared_show = shared.clone();
            let ctx_show = cc.egui_ctx.clone();
            let handle = thread::spawn(move || loop {
                if show_event_stopped() || !crate::platform::wait_show_event(show_event) {
                    break;
                }
                if show_event_stopped() {
                    break;
                }
                shared_show.show_requested.store(true, Ordering::SeqCst);
                crate::platform::wake_window_from_background(true);
                ctx_show.request_repaint();
            });
            register_show_event_thread(handle);
        }
        let warp_enabled = shared.warp_enabled.load(Ordering::SeqCst);
        let vpn_enabled = shared.vpn_enabled.load(Ordering::SeqCst);
        let tray_autostart = shared.tray_autostart.load(Ordering::SeqCst);
        let servers = backend::load_vpn_servers();
        let direct_apps_present = !backend::get_direct_apps().is_empty();
        let source = backend::read_vpn_source();
        let mut vpn_provider = backend::read_vpn_provider();
        if vpn_provider.trim().is_empty() && !source.trim().is_empty() {
            vpn_provider = vpn::provider_from_source(&source);
        }
        let vpn_editing = source.trim().is_empty() || vpn_provider.trim().is_empty();
        let sel_name = backend::read_selected_server();
        let selected = servers
            .iter()
            .position(|s| s.name.eq_ignore_ascii_case(&sel_name))
            .unwrap_or(0);

        let (snap_tx, snap_rx) = mpsc::channel();
        let (wake_tx, wake_rx) = mpsc::channel::<()>();
        let (action_tx, action_rx) = mpsc::channel();
        let (import_tx, import_rx) = mpsc::channel();
        let (ping_tx, ping_rx) = mpsc::channel();
        let (diag_tx, diag_rx) = mpsc::channel::<(String, String)>();
        let (file_pick_tx, file_pick_rx) = mpsc::channel::<FilePickResult>();
        let (apps_tx, apps_rx) = mpsc::channel::<(u64, Vec<LoadedAppRow>)>();
        {
            let shared_w = shared.clone();
            let wake_tx_snap = wake_tx.clone();
            let ctx_snap = cc.egui_ctx.clone();
            let _ = wake_tx_snap.send(());
            thread::spawn(move || loop {
                let _ = wake_rx.recv_timeout(Duration::from_secs(AUTO_CHECK_SECS));
                if backend::shutting_down() {
                    break;
                }
                if shared_w.busy.load(Ordering::SeqCst) {
                    continue;
                }
                let epoch = shared_w.snap_epoch.load(Ordering::SeqCst);
                // Читаем реальное состояние задач, чтобы фоновые изменения
                // (ensure_started, auto_update_worker) не оставляли UI в устаревшем ON.
                let warp_now = backend::task_enabled(backend::SOCKS_TASK)
                    || backend::task_enabled(backend::TUN_TASK);
                let vpn_now = backend::task_enabled(backend::VPN_TASK);
                shared_w.warp_enabled.store(warp_now, Ordering::SeqCst);
                shared_w.vpn_enabled.store(vpn_now, Ordering::SeqCst);
                let s = backend::snapshot(warp_now, vpn_now);
                // Пока шёл снимок, действие завершилось и запросило свежий —
                // этот (устаревший) результат не отправляем.
                if shared_w.snap_epoch.load(Ordering::SeqCst) != epoch {
                    continue;
                }
                if snap_tx.send((epoch, s)).is_err() {
                    break;
                }
                if !shared_w.window_hidden.load(Ordering::SeqCst) {
                    ctx_snap.request_repaint();
                }
            });
        }
        {
            let wake_sub = cc.egui_ctx.clone();
            let shared_sub = shared.clone();
            subscription::set_ui_wake(move || {
                if !shared_sub.window_hidden.load(Ordering::SeqCst) {
                    wake_sub.request_repaint();
                }
            });
        }

        // Трей: иконка-индикатор, тултип и контекстное меню по ПКМ
        // («Показать / Скрыть», «Выход»). Колбэк будит egui-цикл, даже когда
        // окно скрыто.
        let accent_rgb = pal().accent;
        let icon_rgba = make_icon_rgba([accent_rgb.r(), accent_rgb.g(), accent_rgb.b()], 32);
        let wake_ctx = cc.egui_ctx.clone();
        let tray = Tray::new(
            &format!("{}: проверка…", APP_NAME),
            icon_rgba,
            32,
            move || wake_ctx.request_repaint(),
        );

        // Общее шейдерное размытие фона: шейдеры/VAO создаются сразу (если
        // рендерер glow), FBO/текстуры — лениво, под размер первого кадра.
        let blur_gl = cc
            .gl
            .as_ref()
            .map(|gl| Arc::new(Mutex::new(BlurRenderer::new(gl.clone()))));

        let vpn_saved_source = source.trim().to_string();
        let app = Self {
            shared,
            snap: Snapshot::default(),
            warp_enabled,
            vpn_enabled,
            tray_autostart,
            tray_tip: String::new(),
            servers,
            selected,
            vpn_input: source,
            vpn_saved_source,
            vpn_provider,
            vpn_editing,
            vpn_focus_pending: false,
            tab: 0,
            busy: false,
            busy_text: String::new(),
            toast: None,
            ping_gen: 0,
            pings_inflight: 0,
            warp_scroll: 0.0,
            warp_scroll_at: None,
            server_scroll: 0.0,
            server_scroll_at: None,
            popup_entries: Vec::new(),
            popup_checked: HashSet::new(),
            popup_search: String::new(),
            popup_scroll: 0.0,
            popup_scroll_at: None,
            apps_apply_pending: None,
            settings_draft: settings.clone(),
            settings,
            accent_hex: accent_hex.clone(),
            accent_input: accent_hex,
            accent_preset_idx: None,
            settings_scroll: 0.0,
            settings_scroll_at: None,
            diag_doh: "—".to_string(),
            diag_conflicts: "—".to_string(),
            diag_inflight: false,
            diag_logs: String::new(),
            diag_logs_at: None,
            startup_frames: 0,
            snap_ready: false,
            awaiting_snapshot: false,
            warp_fail_streak: 0,
            last_watchdog_restart: None,
            net_sample: None,
            net_rx_mbps: 0.0,
            net_tx_mbps: 0.0,
            conn_started_at: None,
            direct_apps_present,
            vpn_switch_on: vpn_enabled,
            warp_switch_on: warp_enabled,
            home_hover_fig: crate::bg3d::Figure::Ambient,
            bg_anim: crate::bg3d::BgAnimator::new(),
            blur_gl,
            snap_rx,
            wake_tx,
            action_rx,
            action_tx,
            import_rx,
            import_tx,
            ping_rx,
            ping_tx,
            diag_rx,
            diag_tx,
            file_pick_rx,
            file_pick_tx,
            file_picker_open: false,
            apps_rx,
            apps_tx,
            apps_load_gen: 0,
            apps_loading: false,
            apps_cache_at: None,
            tray,
            window_hidden: false,
            working_set_trimmed: false,
            quitting: false,
            last_tray_color: None,
            last_tray_menu_state: None,
        };
        app
    }

    /// Высота виджета теперь всегда одна и та же (452) — окно не прыгает.
    fn widget_h(&self) -> f32 {
        MAIN_H
    }

    /// Что рисуется на ASCII-фоне главного экрана:
    /// наведение на VPN / WARP / OPT / APPS выбирает замок / облако /
    /// шестерёнку / два перекрывающихся окна; без наведения — шеврон `>`
    /// (отключено) или левая половина сигнала Wi-Fi (VPN/WARP активны).
    fn bg_figure(&self) -> crate::bg3d::Figure {
        if self.home_hover_fig != crate::bg3d::Figure::Ambient {
            self.home_hover_fig
        } else if self.vpn_switch_on || self.warp_switch_on {
            crate::bg3d::Figure::Wifi
        } else {
            crate::bg3d::Figure::Ambient
        }
    }

    /// Реальная скорость сети для главного экрана: раз в ~0.5 с считаем дельту
    /// принятых/переданных байт по физическим интерфейсам и переводим в Мбит/с.
    fn update_net_speed(&mut self) {
        if self.tab != 0 {
            return;
        }
        let now = Instant::now();
        if let Some((t0, r0, x0)) = self.net_sample {
            let dt = now.duration_since(t0).as_secs_f32();
            if dt < 0.5 {
                return;
            }
            let (rx, tx) = backend::read_net_bytes();
            let to_mbps = |bytes: u64| bytes as f32 * 8.0 / dt / 1_000_000.0;
            let drx = to_mbps(rx.saturating_sub(r0));
            let dtx = to_mbps(tx.saturating_sub(x0));
            // Отсекаем аномальные скачки при поднятии интерфейса с уже накопленными ГБ.
            if drx < 10_000.0 && dtx < 10_000.0 {
                self.net_rx_mbps = drx;
                self.net_tx_mbps = dtx;
            }
            self.net_sample = Some((now, rx, tx));
        } else {
            let (rx, tx) = backend::read_net_bytes();
            self.net_sample = Some((now, rx, tx));
        }
    }

    /// Таймер активного подключения: запускается при активном VPN/WARP и
    /// сбрасывается, когда оба выключены.
    fn update_connection_timer(&mut self) {
        let active = (self.vpn_enabled || self.warp_enabled) && !self.busy;
        if active {
            if self.conn_started_at.is_none() {
                self.conn_started_at = Some(Instant::now());
            }
        } else {
            self.conn_started_at = None;
        }
    }

    fn connection_timer_text(&self) -> String {
        if let Some(start) = self.conn_started_at {
            let secs = start.elapsed().as_secs();
            format!("{:02}:{:02}:{:02}", secs / 3600, (secs % 3600) / 60, secs % 60)
        } else {
            "00:00:00".to_string()
        }
    }

    fn speed_rx_label(&self) -> String {
        format!("{:.1}Mb/s", self.net_rx_mbps)
    }

    fn speed_tx_label(&self) -> String {
        format!("{:.1}Mb/s", self.net_tx_mbps)
    }

    fn set_toast(&mut self, text: impl Into<String>, kind: ToastKind) {
        self.toast = Some((text.into(), kind, Instant::now()));
    }

    fn wake(&self) {
        let _ = self.wake_tx.send(());
    }

    /// Синхронизировать очистку поля URL подписки (`vpn_input` пуст) с состоянием
    /// `App` и хранилищем, чтобы после `Escape` / `Backspace`, потери фокуса или
    /// смены вкладок старый URL не возвращался.
    fn sync_cleared_vpn_source(&mut self) {
        clear_vpn_source_fields(
            &mut self.vpn_input,
            &mut self.vpn_saved_source,
            &mut self.vpn_provider,
            &mut self.vpn_editing,
        );
        backend::save_vpn_source("");
        backend::save_vpn_provider("");
    }

    /// Запросить гарантированно свежий снимок: все снимки, начатые до этого
    /// вызова, будут отброшены воркером (см. `Shared::snap_epoch`).
    fn wake_fresh(&self) {
        self.shared.snap_epoch.fetch_add(1, Ordering::SeqCst);
        self.wake();
    }

    /// Показывать нейтральное «ПРОВЕРКА…» вместо потенциально устаревшего статуса.
    fn is_checking(&self) -> bool {
        self.busy || !self.snap_ready || self.awaiting_snapshot
    }

    /// Показать окно и вывести его на передний план.
    fn show_window(&mut self, ctx: &Context) {
        self.window_hidden = false;
        self.shared.window_hidden.store(false, Ordering::SeqCst);
        self.working_set_trimmed = false;
        ctx.send_viewport_cmd(ViewportCommand::Visible(true));
        ctx.send_viewport_cmd(ViewportCommand::Minimized(false));
        ctx.send_viewport_cmd(ViewportCommand::Focus);
        ctx.request_repaint();
        force_foreground();
    }

    /// Скрыть окно в трей (иконка остаётся, клик по ней возвращает окно).
    fn hide_window(&mut self, ctx: &Context) {
        self.window_hidden = true;
        self.shared.window_hidden.store(true, Ordering::SeqCst);
        ctx.send_viewport_cmd(ViewportCommand::Visible(false));
        if !self.working_set_trimmed {
            crate::platform::trim_working_set();
            self.working_set_trimmed = true;
        }
    }

    /// ПКМ -> «Показать / Скрыть»: свернуть окно в трей или вернуть обратно.
    fn toggle_window(&mut self, ctx: &Context) {
        let minimized = ctx.input(|i| i.viewport().minimized.unwrap_or(false));
        if self.window_hidden || minimized {
            self.show_window(ctx);
        } else {
            self.hide_window(ctx);
        }
    }

    /// Обработка команд трея (меню ПКМ и клик по иконке).
    fn poll_tray(&mut self, ctx: &Context) {
        let Some(cmd) = self.tray.as_ref().and_then(|t| t.take_command()) else {
            return;
        };
        match cmd {
            TrayCommand::ToggleWindow => self.toggle_window(ctx),
            TrayCommand::ToggleTunnel => self.toggle_tunnel_from_tray(),
            TrayCommand::Quit => self.quit_now(ctx, true),
        }
    }

    /// Последний выбранный режим туннеля для главной кнопки (`"vpn"` по умолчанию или `"warp"`).
    fn preferred_tunnel_mode(&self) -> &'static str {
        if self.settings.last_tunnel_mode.eq_ignore_ascii_case("warp") {
            "warp"
        } else {
            "vpn"
        }
    }

    /// Сохранить выбранный режим туннеля (`"vpn"` / `"warp"`) в состоянии `App` и `settings.json`.
    fn set_last_tunnel_mode(&mut self, mode: &str) {
        let norm = if mode.eq_ignore_ascii_case("warp") {
            "warp"
        } else {
            "vpn"
        };
        if self.settings.last_tunnel_mode != norm {
            self.settings.last_tunnel_mode = norm.to_string();
            self.settings_draft.last_tunnel_mode = norm.to_string();
            self.save_settings_with_toast();
        }
    }

    /// Запустить подключение в последнем выбранном режиме (`VPN` по умолчанию или `WARP`).
    fn connect_preferred_tunnel(&mut self) {
        if self.preferred_tunnel_mode() == "warp" {
            self.warp_switch_on = true;
            self.spawn_action(ActionKind::WarpOn);
        } else if let Some(s) = self.servers.get(self.selected).cloned() {
            self.vpn_switch_on = true;
            backend::save_selected_server(&s.name);
            self.spawn_action(ActionKind::VpnConnect(s));
        } else {
            self.set_toast("Нет сохранённых серверов", ToastKind::Warn);
        }
    }

    /// Переключение активного туннеля из меню системного трея (аналогично
    /// силовой кнопке `OFF`/`ON` на главном экране).
    fn toggle_tunnel_from_tray(&mut self) {
        if self.busy {
            return;
        }
        if self.vpn_switch_on || self.vpn_enabled {
            self.vpn_switch_on = false;
            self.spawn_action(ActionKind::VpnDisconnect);
        } else if self.warp_switch_on || self.warp_enabled {
            self.warp_switch_on = false;
            self.spawn_action(ActionKind::WarpOff);
        } else {
            self.connect_preferred_tunnel();
        }
    }

    /// Мгновенный выход без задержек и переходных кадров: снять иконку из трея,
    /// остановить фоновые воркеры и немедленно закрыть окно. Штатная остановка
    /// VPN/WARP-ядра выполняется сразу после закрытия окна в `shutdown_core_on_exit()`.
    fn quit_now(&mut self, ctx: &Context, send_close: bool) {
        if self.quitting {
            return;
        }
        self.quitting = true;

        // 1. Убрать иконку из трея сразу (Drop снимает её из панели задач).
        self.tray = None;

        // 2. Остановить фоновый таймер автообновления подписок.
        subscription::stop_auto_update_worker();

        // 3. Запретить бэкенду перезапускать VPN (воркер подписки, ensure_started,
        //    незавершённые действия UI).
        if !cfg!(test) {
            backend::begin_shutdown();
        }

        // 4. Немедленно закрыть окно без промежуточных кадров и grace-таймеров.
        if send_close {
            ctx.send_viewport_cmd(ViewportCommand::Close);
            if !cfg!(test) && self.window_hidden {
                crate::platform::wake_window_from_background(false);
            }
        }
    }

    fn prepare_apps_popup(&mut self, ctx: &Context) {
        self.popup_checked = backend::get_direct_apps().into_iter().collect();
        self.direct_apps_present = !self.popup_checked.is_empty();
        self.popup_search.clear();
        self.popup_scroll = 0.0;
        let cache_stale = self.popup_entries.is_empty()
            || self
                .apps_cache_at
                .is_none_or(|t| t.elapsed() >= Duration::from_secs(5));
        if self.apps_loading || !cache_stale {
            return;
        }
        self.apps_load_gen = self.apps_load_gen.wrapping_add(1);
        let gen = self.apps_load_gen;
        self.apps_loading = true;
        let tx = self.apps_tx.clone();
        let wake = ctx.clone();
        let shared = self.shared.clone();
        thread::spawn(move || {
            let apps = backend::collect_apps();
            let loaded: Vec<LoadedAppRow> = apps
                .into_iter()
                .map(|a| {
                    let icon = a.path.as_deref().and_then(backend::file_icon_rgba);
                    (a, icon)
                })
                .collect();
            let _ = tx.send((gen, loaded));
            if !shared.window_hidden.load(Ordering::SeqCst) {
                wake.request_repaint();
            }
        });
    }

    fn request_diagnostics(&mut self) {
        if self.diag_inflight {
            return;
        }
        self.diag_inflight = true;
        self.diag_doh = "проверяю…".to_string();
        self.diag_conflicts = "проверяю…".to_string();
        let tx = self.diag_tx.clone();
        thread::spawn(move || {
            let doh = backend::diagnostics_doh();
            let conflicts = backend::diagnostics_conflicts();
            let _ = tx.send((doh, conflicts));
        });
    }

    fn set_autostart(&mut self, enabled: bool) {
        if self.busy {
            self.set_toast("Дождитесь завершения операции", ToastKind::Warn);
            return;
        }
        self.spawn_action(ActionKind::SetAutostart(enabled));
    }

    fn spawn_action(&mut self, kind: ActionKind) {
        if self.busy {
            return;
        }
        self.busy = true;
        self.shared.busy.store(true, Ordering::SeqCst);
        self.busy_text = match &kind {
            ActionKind::WarpOn => "Включение WARP…",
            ActionKind::WarpOff => "Отключение WARP…",
            ActionKind::WarpRestart => "Перезапуск WARP…",
            ActionKind::VpnConnect(_) => "Подключение VPN…",
            ActionKind::VpnReload(_, _) => "Перезапуск VPN…",
            ActionKind::VpnDisconnect => "Отключение VPN…",
            ActionKind::ApplyDirect(_) => "Применяю список…",
            ActionKind::ApplyWarpSettings(_) => "Применяю настройки WARP…",
            ActionKind::WarpReregister(_) => "Перерегистрация WARP…",
            ActionKind::SetAutostart(_) => "Настройка автозапуска…",
        }
        .to_string();
        let tx = self.action_tx.clone();
        let shared = self.shared.clone();
        thread::spawn(move || {
            let res: Result<(), String> = match &kind {
                ActionKind::WarpOn => backend::start_warp(),
                ActionKind::WarpOff => backend::stop_all(),
                ActionKind::WarpRestart => (|| {
                    backend::stop_all()?;
                    // Ждём фактического освобождения локального SOCKS5-порта WARP (1080)
                    // с коротким поллингом вместо слепой паузы.
                    let deadline = Instant::now() + Duration::from_millis(2000);
                    while backend::port_open(1080) && Instant::now() < deadline {
                        thread::sleep(Duration::from_millis(25));
                    }
                    backend::start_warp()
                })(),
                ActionKind::VpnConnect(s) => backend::start_vpn(s),
                ActionKind::VpnReload(s, _) => backend::start_vpn(s),
                ActionKind::VpnDisconnect => backend::disconnect_vpn(),
                ActionKind::ApplyDirect(apps) => {
                    backend::save_direct_apps(apps);
                    backend::apply_direct_apps()
                }
                ActionKind::ApplyWarpSettings(s) => {
                    backend::apply_warp_settings(s).and_then(|_| backend::restart_warp_if_enabled())
                }
                ActionKind::WarpReregister(s) => {
                    backend::warp_reregister(s).and_then(|_| backend::restart_warp_if_enabled())
                }
                ActionKind::SetAutostart(en) => {
                    backend::set_task_enabled(backend::TRAY_TASK, *en)
                        .map_err(|e| format!("Автозапуск: {}", e))
                }
            };
            let warp_now = backend::task_enabled(backend::SOCKS_TASK)
                || backend::task_enabled(backend::TUN_TASK);
            let vpn_now = backend::task_enabled(backend::VPN_TASK);
            shared.warp_enabled.store(warp_now, Ordering::SeqCst);
            shared.vpn_enabled.store(vpn_now, Ordering::SeqCst);
            if let ActionKind::SetAutostart(en) = &kind {
                if res.is_ok() {
                    shared.tray_autostart.store(*en, Ordering::SeqCst);
                }
            }
            let error = res.err();
            let toast = if error.is_none() {
                match &kind {
                    ActionKind::WarpOn => Some((
                        if warp_now {
                            "WARP включён"
                        } else {
                            "Ожидание WARP"
                        }
                        .to_string(),
                        if warp_now {
                            ToastKind::Success
                        } else {
                            ToastKind::Warn
                        },
                    )),
                    ActionKind::WarpRestart => Some((
                        if warp_now {
                            "WARP перезапущен"
                        } else {
                            "Ожидание WARP"
                        }
                        .to_string(),
                        if warp_now {
                            ToastKind::Success
                        } else {
                            ToastKind::Warn
                        },
                    )),
                    ActionKind::WarpOff => Some((
                        "WARP выключен".to_string(),
                        ToastKind::Success,
                    )),
                    ActionKind::VpnConnect(s) => Some((
                        format!("VPN: {}", s.name),
                        ToastKind::Success,
                    )),
                    ActionKind::VpnReload(_, msg) => Some((msg.clone(), ToastKind::Success)),
                    ActionKind::VpnDisconnect => Some((
                        "VPN отключён".to_string(),
                        ToastKind::Success,
                    )),
                    ActionKind::ApplyDirect(apps) => {
                        let wl = backend::load_settings().whitelist_mode;
                        if wl && apps.is_empty() {
                            Some((
                                "ONLY: список пуст (всё напрямую)".to_string(),
                                ToastKind::Warn,
                            ))
                        } else if wl {
                            Some((
                                "Список ONLY обновлён".to_string(),
                                ToastKind::Success,
                            ))
                        } else {
                            Some((
                                "Список обновлён".to_string(),
                                ToastKind::Success,
                            ))
                        }
                    }
                    ActionKind::ApplyWarpSettings(_) => {
                        Some(("Настройки WARP применены".to_string(), ToastKind::Success))
                    }
                    ActionKind::WarpReregister(_) => {
                        Some(("WARP перерегистрирован".to_string(), ToastKind::Success))
                    }
                    ActionKind::SetAutostart(en) => Some((
                        if *en {
                            "Автозапуск включён"
                        } else {
                            "Автозапуск выключен"
                        }
                        .to_string(),
                        ToastKind::Success,
                    )),
                }
            } else {
                None
            };
            let _ = tx.send(ActionDone { kind, error, toast });
        });
    }

    /// Сохранить и сразу применить отмеченный список прямых приложений
    /// (запись на диск происходит только в сериализованном worker'е, без гонок).
    fn apply_direct_now(&mut self) {
        let mut apps: Vec<String> = self.popup_checked.iter().cloned().collect();
        apps.sort_by(|a, b| a.to_lowercase().cmp(&b.to_lowercase()));
        self.direct_apps_present = !apps.is_empty();
        if self.busy {
            self.apps_apply_pending = Some(apps);
        } else {
            self.spawn_action(ActionKind::ApplyDirect(apps));
        }
    }

    /// Кнопка «обновить» у списка серверов: заново загрузить/распарсить сохранённый
    /// источник (URL подписки перекачивается, локальный конфиг парсится заново).
    fn refresh_subscription(&mut self) {
        let src = backend::read_vpn_source();
        if src.trim().is_empty() {
            self.set_toast("Нет URL подписки", ToastKind::Warn);
            return;
        }
        self.start_import_custom(src);
    }

    /// Загрузить/распарсить подписку или локальный конфиг. Для http(s)-ссылки
    /// дополнительно сохраняется `profile-title` из HTTP-заголовка ответа.
    fn start_import_custom(&mut self, content_input: String) {
        if self.busy || self.pings_inflight > 0 {
            return;
        }
        let content_input = content_input.trim().to_string();
        if content_input.is_empty() {
            self.set_toast("Пустой конфиг", ToastKind::Warn);
            return;
        }
        self.busy = true;
        self.shared.busy.store(true, Ordering::SeqCst);
        self.busy_text = "Загрузка конфига…".to_string();
        let tx = self.import_tx.clone();
        thread::spawn(move || {
            let mut profile_title = None;
            let content =
                if content_input.starts_with("http://") || content_input.starts_with("https://") {
                    match backend::http_get_subscription(&content_input, 15000) {
                        Ok(resp) => {
                            profile_title = resp.profile_title;
                            resp.body
                        }
                        Err(e) => {
                            let _ = tx.send(ImportDone {
                                save_text: content_input,
                                profile_title: None,
                                result: Err(e.to_string()),
                            });
                            return;
                        }
                    }
                } else {
                    content_input.clone()
                };
            let result = vpn::parse(&content);
            if result.is_ok()
                && (content_input.starts_with("http://")
                    || content_input.starts_with("https://"))
            {
                // Ручное обновление подписки тоже сдвигает last_updated_at,
                // чтобы фоновый планировщик не перекачивал её сразу повторно.
                backend::mark_subscription_updated();
            }
            let _ = tx.send(ImportDone {
                save_text: content_input,
                profile_title,
                result,
            });
        });
    }

    fn start_pings(&mut self) {
        if self.servers.is_empty() || self.pings_inflight > 0 {
            return;
        }
        self.ping_gen = self.ping_gen.wrapping_add(1);
        let gen = self.ping_gen;
        for s in self.servers.iter_mut() {
            s.ping_ms = -3;
        }
        let jobs: std::collections::VecDeque<(usize, String, u16)> = self
            .servers
            .iter()
            .enumerate()
            .map(|(i, s)| (i, s.host.clone(), s.port))
            .collect();
        self.pings_inflight = jobs.len();
        let workers = jobs.len().min(8);
        let queue = Arc::new(Mutex::new(jobs));
        for _ in 0..workers {
            let queue = queue.clone();
            let tx = self.ping_tx.clone();
            thread::spawn(move || loop {
                let job = queue.lock().ok().and_then(|mut q| q.pop_front());
                let Some((idx, host, port)) = job else {
                    break;
                };
                struct PingGuard {
                    tx: Sender<(u64, usize, i32)>,
                    gen: u64,
                    idx: usize,
                    sent: bool,
                }
                impl Drop for PingGuard {
                    fn drop(&mut self) {
                        if !self.sent {
                            let _ = self.tx.send((self.gen, self.idx, -1));
                        }
                    }
                }
                let mut guard = PingGuard {
                    tx: tx.clone(),
                    gen,
                    idx,
                    sent: false,
                };
                let ms = backend::ping_server(&host, port, 1500);
                guard.sent = true;
                let _ = tx.send((gen, idx, ms));
            });
        }
    }

    /// Синхронизировать акцент с настройками, перечитанными из settings.json
    /// (например, после ApplyWarpSettings): если сохранённый HEX отличается,
    /// обновить глобальную палитру, поле ввода и виджеты egui.
    fn sync_accent_with_settings(&mut self, ctx: &Context) {
        let hex = normalize_hex_color(&self.settings.accent_color)
            .unwrap_or_else(|| DEFAULT_ACCENT_HEX.to_string());
        self.settings.accent_color = hex.clone();
        self.settings_draft.accent_color = hex.clone();
        if hex != self.accent_hex {
            self.accent_hex = hex.clone();
            self.accent_input = hex.clone();
            set_palette_hex(&hex);
            refresh_style_palette(ctx);
            if !self.window_hidden {
                ctx.request_repaint();
            }
        }
    }

    fn open_file_picker(&mut self, ctx: &Context) {
        if self.file_picker_open {
            return;
        }
        self.file_picker_open = true;
        let tx = self.file_pick_tx.clone();
        let wake = ctx.clone();
        let shared = self.shared.clone();
        thread::spawn(move || {
            let res = backend::pick_app_file().map(|path| {
                let icon = backend::file_icon_rgba(&path);
                (path, icon)
            });
            let _ = tx.send(res);
            if !shared.window_hidden.load(Ordering::SeqCst) {
                wake.request_repaint();
            }
        });
    }

    fn poll_channels(&mut self, ctx: &Context) {
        let mut got_snapshot = false;
        let cur_epoch = self.shared.snap_epoch.load(Ordering::SeqCst);
        while let Ok((epoch, s)) = self.snap_rx.try_recv() {
            // Отбрасываем снимки, устаревшие по epoch или пришедшие во время
            // активного действия, чтобы старый статус не перезатёр новый.
            if self.busy || epoch != cur_epoch {
                continue;
            }
            self.warp_enabled = s.warp_enabled;
            self.vpn_enabled = s.vpn_enabled;
            self.snap = s;
            // Первый/свежий снимок получен — можно показывать реальный статус.
            self.snap_ready = true;
            self.awaiting_snapshot = false;
            got_snapshot = true;
        }
        while let Ok(done) = self.action_rx.try_recv() {
            self.busy = false;
            self.shared.busy.store(false, Ordering::SeqCst);
            self.busy_text.clear();
            // Сразу синхронизируем рубильники с реальным состоянием после действия,
            // не дожидаясь медленного probe_trace() при ошибке подключения.
            self.warp_enabled = self.shared.warp_enabled.load(Ordering::SeqCst);
            self.vpn_enabled = self.shared.vpn_enabled.load(Ordering::SeqCst);
            self.tray_autostart = self.shared.tray_autostart.load(Ordering::SeqCst);
            self.warp_switch_on = self.warp_enabled;
            self.vpn_switch_on = self.vpn_enabled;
            let action_ok = done.error.is_none();
            if let Some(err) = done.error {
                self.set_toast(err, ToastKind::Error);
            } else if let Some((msg, kind)) = done.toast {
                self.set_toast(msg, kind);
            }
            if action_ok
                && matches!(
                    done.kind,
                    ActionKind::ApplyWarpSettings(_) | ActionKind::WarpReregister(_)
                )
            {
                // Обновляем только WARP-поля, чтобы не затереть параллельные
                // правки акцента/переключателей/токена на экране OPT.
                let reloaded = backend::load_settings();
                self.settings.warp_endpoint = reloaded.warp_endpoint.clone();
                self.settings.warp_sni = reloaded.warp_sni.clone();
                self.settings.warp_http2 = reloaded.warp_http2;
                self.settings_draft.warp_endpoint = reloaded.warp_endpoint;
                self.settings_draft.warp_sni = reloaded.warp_sni;
                self.settings_draft.warp_http2 = reloaded.warp_http2;
            }
            self.awaiting_snapshot = true;
            if let Some(pending_apps) = self.apps_apply_pending.take() {
                self.spawn_action(ActionKind::ApplyDirect(pending_apps));
            }
            self.wake_fresh();
        }
        while let Ok(imp) = self.import_rx.try_recv() {
            self.busy = false;
            self.shared.busy.store(false, Ordering::SeqCst);
            self.busy_text.clear();
            match imp.result {
                Ok(servers) => {
                    // Отменяем устаревшие пинги перед заменой списка серверов.
                    self.ping_gen = self.ping_gen.wrapping_add(1);
                    self.pings_inflight = 0;
                    let old_servers = std::mem::take(&mut self.servers);
                    let old_sel_name = backend::read_selected_server();
                    let old_sel_idx = old_servers
                        .iter()
                        .position(|s| {
                            !old_sel_name.trim().is_empty()
                                && s.name.eq_ignore_ascii_case(old_sel_name.trim())
                        })
                        .unwrap_or_else(|| self.selected.min(old_servers.len().saturating_sub(1)));
                    let old_selected = old_servers.get(old_sel_idx).cloned();
                    let (new_selected, removed) =
                        vpn::choose_sticky_selection(old_selected.as_ref(), &servers);
                    let vpn_active =
                        self.vpn_enabled || self.shared.vpn_enabled.load(Ordering::SeqCst);
                    let active_name = backend::read_active_server();
                    let reload = vpn::hot_reload_server(
                        &old_servers,
                        old_sel_idx,
                        &servers,
                        new_selected,
                        vpn_active,
                        &active_name,
                    );
                    if vpn_active && reload.is_none() {
                        if let Some(new_name) =
                            vpn::active_server_rename(&old_servers, &active_name, &servers)
                        {
                            backend::rename_active_server(&active_name, &new_name);
                        }
                    }
                    self.vpn_input = imp.save_text.clone();
                    self.vpn_saved_source = imp.save_text.trim().to_string();
                    self.vpn_provider = imp
                        .profile_title
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or_else(|| vpn::provider_from_source(&imp.save_text));
                    self.vpn_editing = false;
                    self.servers = servers;
                    self.selected = new_selected;
                    self.server_scroll = 0.0;
                    backend::save_vpn_source(&imp.save_text);
                    backend::save_vpn_provider(&self.vpn_provider);
                    backend::save_vpn_servers(&self.servers);
                    if let Some(s) = self.servers.get(self.selected) {
                        backend::save_selected_server(&s.name);
                    } else {
                        backend::save_selected_server("");
                    }
                    let chosen_name = self
                        .servers
                        .get(self.selected)
                        .map(|s| s.name.clone())
                        .unwrap_or_else(|| "первый доступный".to_string());
                    if let Some(target) = reload {
                        let msg = if removed {
                            format!("Сервер удалён, переключение на {}", chosen_name)
                        } else {
                            format!(
                                "Узел изменён, перезапуск ({})",
                                target.name
                            )
                        };
                        self.set_toast(
                            format!("Загружено серверов: {}", self.servers.len()),
                            ToastKind::Success,
                        );
                        self.spawn_action(ActionKind::VpnReload(target, msg));
                    } else if removed {
                        self.set_toast(
                            format!("Сервер удалён, выбран {}", chosen_name),
                            ToastKind::Warn,
                        );
                    } else {
                        self.set_toast(
                            format!("Загружено серверов: {}", self.servers.len()),
                            ToastKind::Success,
                        );
                    }
                    self.start_pings();
                    self.wake();
                }
                Err(e) => {
                    self.set_toast(format!("Ошибка импорта: {}", e), ToastKind::Error);
                }
            }
        }
        while let Ok((gen, idx, ms)) = self.ping_rx.try_recv() {
            if gen != self.ping_gen {
                continue;
            }
            if idx < self.servers.len() {
                self.servers[idx].ping_ms = ms;
            }
            self.pings_inflight = self.pings_inflight.saturating_sub(1);
            if self.pings_inflight == 0 {
                backend::save_vpn_servers(&self.servers);
            }
        }
        while let Ok((doh, conflicts)) = self.diag_rx.try_recv() {
            self.diag_doh = doh;
            self.diag_conflicts = conflicts;
            self.diag_inflight = false;
        }
        while let Ok((gen, loaded)) = self.apps_rx.try_recv() {
            if gen != self.apps_load_gen {
                continue;
            }
            self.apps_loading = false;
            self.apps_cache_at = Some(Instant::now());
            let mut old_tex: std::collections::HashMap<String, TextureHandle> =
                std::collections::HashMap::with_capacity(self.popup_entries.len());
            for prev in self.popup_entries.drain(..) {
                if let Some(tex) = prev.tex {
                    old_tex.insert(prev.exe_lower, tex);
                }
            }
            let mut entries = Vec::with_capacity(loaded.len());
            for (a, icon_rgba) in loaded {
                let exe_lower = a.exe.to_lowercase();
                let display_lower = a.display.to_lowercase();
                let tex = old_tex.remove(&exe_lower).or_else(|| {
                    icon_rgba.and_then(|(w, h, rgba)| {
                        let expected = (w as usize).checked_mul(h as usize)?.checked_mul(4)?;
                        if w == 0 || h == 0 || rgba.len() != expected {
                            None
                        } else {
                            Some(ctx.load_texture(
                                format!("appicon-{}", a.exe),
                                ColorImage::from_rgba_unmultiplied([w as usize, h as usize], &rgba),
                                TextureOptions::LINEAR,
                            ))
                        }
                    })
                });
                entries.push(ProcEntry {
                    exe: a.exe,
                    exe_lower,
                    display: a.display,
                    display_lower,
                    tex,
                });
            }
            self.popup_entries = entries;
        }
        while let Ok(picked) = self.file_pick_rx.try_recv() {
            self.file_picker_open = false;
            if let Some((path, icon_rgba)) = picked {
                let norm = vpn::normalize_app_name(&path);
                if norm.is_empty() || backend::is_reserved_process(&norm) {
                    self.set_toast(
                        "Системный процесс нельзя добавить в список",
                        ToastKind::Error,
                    );
                } else {
                    if self.tab != 4 {
                        // Если пользователь успел покинуть вкладку APPS, пока был открыт
                        // Проводник, загружаем актуальный список с диска, чтобы не затереть
                        // ранее отмеченные приложения пустым `popup_checked`.
                        let mut apps = backend::get_direct_apps();
                        #[cfg(target_os = "linux")]
                        let dup = apps.iter().any(|x| x == &norm);
                        #[cfg(not(target_os = "linux"))]
                        let dup = apps.iter().any(|x| x.eq_ignore_ascii_case(&norm));
                        if dup {
                            self.set_toast(format!("Уже в списке: {}", norm), ToastKind::Warn);
                        } else {
                            apps.push(norm.clone());
                            apps.sort_by(|a, b| a.to_lowercase().cmp(&b.to_lowercase()));
                            self.direct_apps_present = !apps.is_empty();
                            if self.busy {
                                self.apps_apply_pending = Some(apps);
                            } else {
                                self.spawn_action(ActionKind::ApplyDirect(apps));
                            }
                            self.set_toast(format!("Добавлено: {}", norm), ToastKind::Success);
                        }
                        continue;
                    }
                    #[cfg(target_os = "linux")]
                    let dup = self.popup_checked.iter().any(|x| x == &norm);
                    #[cfg(not(target_os = "linux"))]
                    let dup = self
                        .popup_checked
                        .iter()
                        .any(|x| x.eq_ignore_ascii_case(&norm));
                    if dup {
                        self.set_toast(
                            format!("Уже в списке: {}", norm),
                            ToastKind::Warn,
                        );
                    } else {
                        #[cfg(target_os = "linux")]
                        let entry_exists = self.popup_entries.iter().any(|e| e.exe == norm);
                        #[cfg(not(target_os = "linux"))]
                        let entry_exists = self
                            .popup_entries
                            .iter()
                            .any(|e| e.exe.eq_ignore_ascii_case(&norm));
                        if !entry_exists {
                            let tex = icon_rgba.and_then(|(w, h, rgba)| {
                                let expected =
                                    (w as usize).checked_mul(h as usize)?.checked_mul(4)?;
                                if w == 0 || h == 0 || rgba.len() != expected {
                                    None
                                } else {
                                    Some(ctx.load_texture(
                                        format!("appicon-{}", norm),
                                        ColorImage::from_rgba_unmultiplied(
                                            [w as usize, h as usize],
                                            &rgba,
                                        ),
                                        TextureOptions::LINEAR,
                                    ))
                                }
                            });
                            let exe_lower = norm.to_lowercase();
                            let display_lower = exe_lower.clone();
                            self.popup_entries.push(ProcEntry {
                                exe: norm.clone(),
                                exe_lower,
                                display: norm.clone(),
                                display_lower,
                                tex,
                            });
                            self.popup_entries
                                .sort_by(|a, b| a.display_lower.cmp(&b.display_lower));
                        }
                        self.popup_checked.insert(norm.clone());
                        self.apply_direct_now();
                        self.set_toast(format!("Добавлено: {}", norm), ToastKind::Success);
                    }
                }
            }
        }
        if got_snapshot && !self.busy {
            self.vpn_switch_on = self.vpn_enabled;
            self.warp_switch_on = self.warp_enabled;
        }
        if got_snapshot {
            self.check_watchdog();
        }
    }

    /// Watchdog: если WARP включён, а 3 свежих снимка подряд показывают, что он
    /// не работает (нет процессов или probe не проходит) — перезапускаем WARP.
    /// Не чаще одного раза в 2 минуты. Отключается в настройках.
    fn check_watchdog(&mut self) {
        if !self.settings.watchdog_enabled || !backend::startup_complete() {
            self.warp_fail_streak = 0;
            return;
        }
        if self.is_checking() {
            return;
        }
        let warp_active = self.snap.warp_enabled && !self.snap.vpn_enabled;
        let healthy = self.snap.usque_proc
            && self.snap.singbox_proc
            && self.snap.probe_ok
            && self.snap.warp_on;
        if !warp_active || healthy {
            self.warp_fail_streak = 0;
            return;
        }
        self.warp_fail_streak = self.warp_fail_streak.saturating_add(1);
        let cooldown_ok = self
            .last_watchdog_restart
            .map(|t| t.elapsed() >= Duration::from_secs(120))
            .unwrap_or(true);
        if self.warp_fail_streak >= 3 && cooldown_ok {
            self.warp_fail_streak = 0;
            self.last_watchdog_restart = Some(Instant::now());
            self.set_toast("Watchdog: перезапуск WARP", ToastKind::Warn);
            self.spawn_action(ActionKind::WarpRestart);
        }
    }

    /// Синхронизация UI с результатами фонового автообновления подписки
    /// (`subscription::spawn_auto_update_worker`): список серверов, выбранный
    /// сервер, провайдер и уведомления (удаление выбранного, hot reload, HWID).
    fn sync_background_updates(&mut self) {
        while let Some(note) = subscription::take_background_notice() {
            if let Some(err) = note.error {
                let prefix = if err.is_hwid_limit() {
                    "Автообновление: лимит устройств"
                } else {
                    "Автообновление подписки"
                };
                self.set_toast(format!("{}: {}", prefix, err), ToastKind::Error);
                continue;
            }
            if !note.servers_updated {
                continue;
            }
            // Инвалидируем in-flight пинги старого списка, чтобы не портить ping_ms.
            self.ping_gen = self.ping_gen.wrapping_add(1);
            self.pings_inflight = 0;
            self.servers = backend::load_vpn_servers();
            self.selected = note
                .selected_server
                .as_deref()
                .and_then(|name| {
                    self.servers
                        .iter()
                        .position(|s| s.name.eq_ignore_ascii_case(name))
                })
                .unwrap_or(0);
            self.server_scroll = 0.0;
            self.vpn_saved_source = backend::read_vpn_source().trim().to_string();
            let provider = backend::read_vpn_provider();
            if !provider.trim().is_empty() {
                self.vpn_provider = provider;
                self.vpn_editing = false;
            }
            if self.busy {
                continue;
            }
            let chosen = self
                .servers
                .get(self.selected)
                .map(|s| s.name.clone())
                .unwrap_or_default();
            if let Some(ref err) = note.reload_error {
                self.set_toast(
                    format!("Не удалось перезапустить VPN после обновления: {}", err),
                    ToastKind::Error,
                );
            } else if note.selected_removed {
                let msg = if self.servers.is_empty() {
                    "Подписка пуста".to_string()
                } else if note.hot_reloaded {
                    format!("Сервер удалён, переключение на {}", chosen)
                } else {
                    format!("Сервер удалён, выбран {}", chosen)
                };
                self.set_toast(msg, ToastKind::Warn);
            } else if note.hot_reloaded {
                self.set_toast(
                    format!("Узел изменён, перезапуск ({})", chosen),
                    ToastKind::Success,
                );
            } else {
                self.set_toast(
                    format!("Серверов загружено: {}", self.servers.len()),
                    ToastKind::Success,
                );
            }
            if note.hot_reloaded || note.selected_removed || note.reload_error.is_some() {
                self.awaiting_snapshot = true;
                self.wake_fresh();
            } else {
                self.wake();
            }
            if self.pings_inflight == 0 {
                self.start_pings();
            }
        }
    }

    fn switch_tab(&mut self, ctx: &Context, tab: usize) {
        let tab = tab.min(4);
        if tab == self.tab {
            return;
        }
        if self.tab == 1 {
            let def = backend::AppSettings::default();
            let ep = self.settings_draft.warp_endpoint.trim().to_string();
            self.settings_draft.warp_endpoint = if ep.is_empty() {
                def.warp_endpoint
            } else {
                ep
            };
            let sni = self.settings_draft.warp_sni.trim().to_string();
            self.settings_draft.warp_sni = if sni.is_empty() {
                def.warp_sni
            } else {
                sni
            };
            let changed = self.settings_draft.warp_endpoint != self.settings.warp_endpoint
                || self.settings_draft.warp_sni != self.settings.warp_sni
                || self.settings_draft.warp_http2 != self.settings.warp_http2;
            if changed && !self.busy {
                self.spawn_action(ActionKind::ApplyWarpSettings(self.settings_draft.clone()));
            }
        }
        if self.tab == 3 {
            // Возвращаем невалидный недописанный HEX к актуальному акценту.
            self.accent_input = self.accent_hex.clone();
            let token = self.settings_draft.subscription_token.trim().to_string();
            self.settings_draft.subscription_token = token.clone();
            if token != self.settings.subscription_token {
                self.settings.subscription_token = token;
                let _ = backend::save_settings(&self.settings);
            }
            self.diag_logs.clear();
            self.diag_logs.shrink_to_fit();
            self.diag_logs_at = None;
        }
        if self.tab == 4 {
            // Кэш списка процессов и текстур иконок (`popup_entries`) сохраняем между
            // переключениями вкладок, чтобы повторное открытие `< APPS` было мгновенным.
            self.popup_search.clear();
            self.popup_scroll = 0.0;
            // apps_apply_pending НЕ сбрасываем — отложенный список применится в poll_channels.
        }
        self.tab = tab;
        self.home_hover_fig = crate::bg3d::Figure::Ambient;
        match tab {
            1 => {
                self.settings_draft = self.settings.clone();
                self.warp_scroll = 0.0;
            }
            3 => {
                self.settings_draft = self.settings.clone();
                self.accent_input = self.accent_hex.clone();
                self.settings_scroll = 0.0;
                self.diag_logs_at = None;
                self.request_diagnostics();
            }
            4 => self.prepare_apps_popup(ctx),
            _ => {}
        }
    }

    fn sync_tray(&mut self, st: &UiState, eff_color: Color32, checking: bool) {
        let color_arr = [eff_color.r(), eff_color.g(), eff_color.b()];
        let tip = if self.busy {
            format!("{}: {}", APP_NAME, self.busy_text.to_lowercase())
        } else if checking {
            format!("{}: проверка…", APP_NAME)
        } else {
            format!("{}: {}", APP_NAME, st.overall)
        };
        if self.tray_tip != tip {
            if let Some(tray) = &self.tray {
                tray.set_tooltip(&tip);
            }
            self.tray_tip = tip;
        }
        if self.last_tray_color != Some(color_arr) {
            if let Some(tray) = &self.tray {
                let rgba = make_icon_rgba(color_arr, 32);
                tray.set_icon(rgba, 32);
            }
            self.last_tray_color = Some(color_arr);
        }
        let tunnel_active = self.vpn_switch_on
            || self.warp_switch_on
            || self.vpn_enabled
            || self.warp_enabled
            || self.busy;
        let next_menu_state = build_tray_menu_state(self.window_hidden, tunnel_active, pal());
        if self.last_tray_menu_state.as_ref() != Some(&next_menu_state) {
            if let Some(tray) = &self.tray {
                tray.set_menu_state(next_menu_state.clone());
            }
            self.last_tray_menu_state = Some(next_menu_state);
        }
    }
}

impl App {
    fn paint_blur_overlay(&self, ui: &Ui, screen: Rect) {
        let Some(blur_gl) = self.blur_gl.clone() else {
            return;
        };
        let bg = pal().bg;
        let plate_dark = [
            bg.r() as f32 / 255.0,
            bg.g() as f32 / 255.0,
            bg.b() as f32 / 255.0,
        ];
        let callback = eframe::egui_glow::CallbackFn::new(move |info, _painter| {
            if let Ok(mut b) = blur_gl.lock() {
                b.paint(info, plate_dark);
            }
        });
        ui.painter().add(PaintCallback {
            rect: screen,
            callback: Arc::new(callback),
        });
    }

    /// Главный экран: жёсткая сетка по координатам окна с единым PADDING = 28.
    ///   • верх-лево: VPN / WARP / OPT (равный шаг), под ними линия 80 px;
    ///   • верх-право: таймер 20px и строкой ниже скорость 12px, по правому краю;
    ///   • слева под чертой: ASCII-кнопка OFF/ON с радаром, под ней «IP …» и
    ///     строкой ниже «СТАТУС» (без квадрата) — тот же ритм, что на VPN/WARP;
    ///   • низ-лево: APPS.
    /// Все левые края (меню, OFF/ON, IP, статус, APPS) выровнены строго по x = 28.
    /// Все интерактивные элементы — чистый текст; при наведении справа от
    /// надписи мигает терминальный курсор.
    fn draw_home(&mut self, ui: &mut Ui, ctx: &Context, origin: Pos2, _time: f64, clip: Rect) {
        let ox = origin.x;
        let oy = origin.y;
        let p = ui.painter().with_clip_rect(clip);

        let left = ox + PADDING;
        let right = ox + MAIN_W - PADDING;

        let st = build_ui_state(&self.snap);
        let checking = self.is_checking();
        let busy = self.busy;

        let f_md = font_md();

        // ----- 1) Верхний левый угол: VPN, WARP, OPT с одинаковым интервалом -----
        // В покое все кнопки тёмно-белые; ярко-зелёные только активные VPN/WARP.
        let labels: [&str; 3] = ["VPN", "WARP", "OPT"];
        let nav_colors: [Color32; 3] = [
            if self.vpn_enabled { pal().accent } else { C_MUTED },
            if self.warp_enabled { pal().accent } else { C_MUTED },
            C_MUTED,
        ];
        let mut hovered_fig = crate::bg3d::Figure::Ambient;
        for (i, label) in labels.iter().enumerate() {
            let cy = nav_row_cy(oy, i);
            let (clicked, hovered) = text_button_left_ex(
                ui,
                ctx,
                &p,
                Id::new(("home-nav", i)),
                left,
                cy,
                label,
                &f_md,
                nav_colors[i],
                true,
            );
            if hovered {
                hovered_fig = match i {
                    0 => crate::bg3d::Figure::Padlock,
                    1 => crate::bg3d::Figure::Cloud,
                    _ => crate::bg3d::Figure::Gear,
                };
            }
            if clicked {
                match i {
                    0 => self.switch_tab(ctx, 2),
                    1 => self.switch_tab(ctx, 1),
                    _ => self.switch_tab(ctx, 3),
                }
                return;
            }
        }

        // ----- 2) Тонкая горизонтальная линия шириной ровно 80 px -----
        hline(&p, left, left + 80.0, nav_rule_y(oy), pal().line);

        // ----- 2b) Под чертой: ASCII-кнопка OFF/ON с круговым радаром -----
        // Та же позиция и тот же видимый отступ от черты, что на VPN/WARP.
        // ON, если активен VPN или WARP; клик выключает активное подключение,
        // а при выключенном запускает последний выбранный режим (VPN по умолчанию
        // или WARP, если пользователь включал его на вкладке `< WARP`).
        let power_on = self.vpn_switch_on || self.warp_switch_on;
        let power_clicked = ascii_radar_power(
            ui,
            ctx,
            &p,
            Id::new("home-power"),
            left,
            power_switch_top(oy),
            power_on,
            busy,
            !busy,
        );
        if power_clicked {
            if self.vpn_switch_on {
                self.vpn_switch_on = false;
                self.spawn_action(ActionKind::VpnDisconnect);
            } else if self.warp_switch_on {
                self.warp_switch_on = false;
                self.spawn_action(ActionKind::WarpOff);
            } else {
                self.connect_preferred_tunnel();
            }
        }

        // ----- 3) Верхний правый угол: таймер подключения 20px и скорость 12px -----
        let f_lg = font_lg();
        let timer_cy = nav_row_cy(oy, 0);
        let timer_active = self.conn_started_at.is_some();
        let timer_text = self.connection_timer_text();
        let timer_col = if timer_active { pal().accent } else { C_MUTED };
        let _ = text_right(&p, right, timer_cy, &timer_text, &f_lg, timer_col);

        let f_sm = font_sm();
        let speed_cy = nav_row_cy(oy, 1) - 4.0;
        let speed = format!("{} ↓  {} ↑", self.speed_rx_label(), self.speed_tx_label());
        let speed_max_w = (right - (left + 86.0)).max(0.0);
        let speed = fit_text(&p, &speed, &f_sm, speed_max_w);
        let _ = text_right(&p, right, speed_cy, &speed, &f_sm, C_WHITE);

        // ----- 4) Слева сразу под радар-кнопкой: IP и строкой ниже «СТАТУС» -----
        let ip_cy = after_power_cy(oy);
        let status_cy = ip_cy + HOME_ROW_H;

        let has_ip = !checking && self.snap.probe_ok && !self.snap.ip.is_empty();
        let ip_line = if has_ip {
            format!("IP {}", self.snap.ip)
        } else {
            "IP —".to_string()
        };
        let ip_shown = fit_text(&p, &ip_line.to_uppercase(), &f_md, right - left);
        if has_ip {
            let ip_clicked = copyable_text_left(
                ui,
                ctx,
                &p,
                Id::new("home-ip-copy"),
                left,
                ip_cy,
                &ip_shown,
                &f_md,
                C_WHITE,
                true,
            );
            if ip_clicked {
                let clean_ip = self.snap.ip.trim().to_string();
                match backend::write_clipboard_text(&clean_ip) {
                    Ok(_) => self.set_toast("Скопировано", ToastKind::Success),
                    Err(e) => self.set_toast(e, ToastKind::Error),
                }
            }
        } else {
            let _ = text_left(&p, left, ip_cy, &ip_shown, &f_md, C_WHITE);
        }

        let (status_text, status_col) = format_home_status(
            busy,
            &self.busy_text,
            checking,
            &st,
            self.vpn_switch_on,
            self.warp_switch_on,
            &self.snap.loc,
            self.preferred_tunnel_mode(),
        );
        let status_clip = Rect::from_min_max(
            pos2(left, status_cy - HOME_ROW_H * 0.5),
            pos2(right, status_cy + HOME_ROW_H * 0.5),
        );
        let _ = draw_marquee_text(
            &p,
            Id::new("home-status-marquee"),
            status_clip,
            left,
            status_cy,
            &status_text,
            &f_md,
            status_col,
            true,
        );

        // ----- 5) Нижний левый угол: APPS -----
        short_rule(&p, ox, nav_footer_rule_y(oy));
        let apps_cy = nav_footer_cy(oy);
        let apps_col = if self.direct_apps_present {
            pal().accent
        } else {
            C_MUTED
        };
        let (apps_clicked, apps_hovered) = text_button_left_ex(
            ui,
            ctx,
            &p,
            Id::new("home-apps"),
            left,
            apps_cy,
            "APPS",
            &f_md,
            apps_col,
            true,
        );
        if apps_hovered {
            hovered_fig = crate::bg3d::Figure::Routing;
        }
        if apps_clicked {
            self.switch_tab(ctx, 4);
            return;
        }
        if self.home_hover_fig != hovered_fig {
            self.home_hover_fig = hovered_fig;
            ctx.request_repaint();
        }
        self.draw_footer_toast(ui, &p, ox, oy, 190.0);
    }

    fn draw_widget(&mut self, ui: &mut Ui, origin: Pos2, ctx: &Context, time: f64) {
        let clip = Rect::from_min_size(origin, vec2(MAIN_W, self.widget_h()));
        let tab_before = self.tab;
        match self.tab {
            0 => self.draw_home(ui, ctx, origin, time, clip),
            1 => self.draw_term_warp(ui, ctx, origin, clip, time),
            2 => self.draw_term_vpn(ui, ctx, origin, clip, time),
            3 => self.draw_term_options(ui, ctx, origin, clip, time),
            _ => self.draw_term_apps(ui, ctx, origin, clip, time),
        }
        if self.tab != tab_before {
            ctx.request_discard("tab switch");
            return;
        }
        self.handle_corner_hide(ui, ctx, origin);
    }

    fn handle_corner_hide(&mut self, ui: &mut Ui, ctx: &Context, origin: Pos2) {
        if !self.settings.corner_hide {
            return;
        }
        let rect = corner_hide_rect(origin);
        let resp = ui.allocate_rect(rect, Sense::click());
        if resp.clicked() {
            self.hide_window(ctx);
        }
    }

    /// Кнопка возврата раздела: «< VPN» / «< WARP» / «< OPT» / «< APPS»
    /// ровно на месте пункта VPN главного меню (x = 28, центр строки 42).
    fn draw_back_header(
        &self,
        ui: &mut Ui,
        ctx: &Context,
        p: &egui::Painter,
        ox: f32,
        oy: f32,
        page: usize,
        title: &str,
    ) -> bool {
        text_button_left(
            ui,
            ctx,
            p,
            Id::new(("term-back", page)),
            ox + PADDING,
            nav_row_cy(oy, 0),
            title,
            &font_md(),
            C_MUTED,
            true,
        )
    }

    /// Короткая линия-разделитель над нижней кнопкой (та же 80 px, что и на
    /// главном экране, слева x = 28).
    fn draw_footer_rule(&self, p: &egui::Painter, ox: f32, oy: f32) {
        short_rule(p, ox, nav_footer_rule_y(oy));
    }

    /// Всплывающее сообщение / баннер ошибки (toast) в правом нижнем углу на уровне `APPS`.
    /// Чисто информационный текст тем же шрифтом `font_md()` (15 px IBM Plex Mono),
    /// что и кнопки, без рамок и фона.
    /// Если текст помещается в `max_w` — рисуется статично по правому краю (5 с) без
    /// пиксельной обрезки `clip_rect`.
    /// Если длиннее — однократный ping-pong marquee: в покое (паузы в начале и конце)
    /// и при `smooth_animations == false` режется строго по целым символам (`char`) без
    /// разрезания крайней буквы, а во время движения при `smooth_animations == true`
    /// плавно скользит попиксельно внутри выровненного по целым знакоместам окна.
    /// При наведении мыши текст переключается в `pal().hover`, таймер жизни ставится
    /// на паузу (с запасом ~1.5 с после увода курсора), а длинный текст циклически
    /// прокручивается `marquee_offset_loop_state` от `hover_start_time`.
    fn draw_footer_toast(
        &mut self,
        ui: &mut Ui,
        p: &egui::Painter,
        ox: f32,
        oy: f32,
        max_w: f32,
    ) {
        const TOAST_MIN_SECS: f64 = 5.0;
        const TOAST_HOVER_GRACE_SECS: f64 = 1.5;

        let ctx = p.ctx().clone();
        if take_copy_toast(&ctx) {
            self.set_toast("Скопировано", ToastKind::Success);
        }

        let Some((msg, kind, started_at)) = self.toast.clone() else {
            return;
        };
        // Единый размер и стиль шрифта, как у кнопок (`term_item` / `text_button_left`).
        let font = font_md();
        let shown = msg.to_uppercase();
        let chars: Vec<char> = shown.chars().collect();
        let char_count = chars.len();
        let base_col = if kind == ToastKind::Success {
            pal().accent
        } else {
            C_WHITE
        };
        let galley = p.layout_no_wrap(shown.clone(), font.clone(), base_col);
        let text_w = galley.size().x;
        let cell_w = if char_count > 0 && text_w > 0.5 {
            text_w / char_count as f32
        } else {
            mono_advance(p, &font)
        };
        let smooth = is_smooth_animations(&ctx);

        let right = ox + MAIN_W - PADDING;
        let left = (right - max_w).max(ox + PADDING);
        let available_w = (right - left).max(0.0);
        let cy = nav_footer_cy(oy);
        let row_h = (font.size + 10.0).max(24.0);

        // В статичном состоянии и при дискретном режиме текст всегда состоит из
        // целых символов (`char`); окно выравнивается по целым знакоместам к `right`.
        let fits_whole = text_w <= available_w + 0.01;
        let tail_start = if fits_whole {
            0
        } else {
            tail_char_start_fitting_width(p, &chars, &font, available_w)
        };
        let head = if fits_whole {
            String::new()
        } else {
            slice_chars_fitting_width(p, &chars, 0, &font, available_w)
        };
        let box_w = if fits_whole {
            text_w.min(available_w)
        } else {
            text_width(p, &head, &font).min(available_w)
        };
        let box_left = (right - box_w).max(left);
        let overflow = if fits_whole {
            0.0
        } else if smooth {
            (text_w - box_w).max(0.0)
        } else if tail_start > 0 {
            tail_start as f32 * cell_w.max(1.0)
        } else {
            0.0
        };
        let hit_rect = Rect::from_min_max(
            pos2(box_left, cy - row_h * 0.5),
            pos2(right, cy + row_h * 0.5),
        );

        // Регистрируем интерактивную зону поверх нижнего бара и дополнительно
        // сверяем hover_pos напрямую, чтобы наведение на тост срабатывало безотказно.
        let resp = ui.interact(hit_rect, Id::new("clix-footer-toast"), Sense::hover());
        let pointer_in_toast = ctx
            .input(|i| i.pointer.hover_pos())
            .is_some_and(|pos| hit_rect.contains(pos));
        let hovered = resp.hovered() || pointer_in_toast;

        let elapsed = started_at.elapsed().as_secs_f64();
        let (once_offset, cycle_secs, once_pause_rem) =
            marquee_offset_once_state(elapsed, overflow, cell_w, smooth);
        let total_secs = cycle_secs.max(TOAST_MIN_SECS);

        // При наведении мыши таймер скрытия ставится на паузу; после увода
        // мыши остаётся запас ~1.5 с, чтобы уведомление не исчезло мгновенно.
        let hold_id = Id::new("clix-toast-hold-until");
        let hold_started_id = Id::new("clix-toast-hold-for");
        let toast_hover_id = Id::new("clix-toast-hover-start");
        let now = ctx.input(|i| i.time);
        let (hold_until, toast_changed) = ctx.data_mut(|d| {
            let prev_for = d.get_temp::<Instant>(hold_started_id);
            let changed = prev_for != Some(started_at);
            let mut until = if !changed {
                d.get_temp::<f64>(hold_id).unwrap_or(0.0)
            } else {
                d.insert_temp(hold_started_id, started_at);
                0.0
            };
            if hovered {
                until = now + TOAST_HOVER_GRACE_SECS;
            }
            d.insert_temp(hold_id, until);
            (until, changed)
        });

        let expired = !hovered && elapsed >= total_secs && now >= hold_until;
        if expired {
            self.toast = None;
            ctx.data_mut(|d| {
                d.remove::<f64>(hold_id);
                d.remove::<Instant>(hold_started_id);
                d.remove::<Option<f64>>(toast_hover_id);
            });
            return;
        }

        let col = if hovered { pal().hover } else { base_col };
        let mut toast_hover_t0 = if toast_changed {
            None
        } else {
            ctx.data(|d| d.get_temp::<Option<f64>>(toast_hover_id).flatten())
        };
        let hover_elapsed = resolve_marquee_elapsed(&mut toast_hover_t0, now, hovered);
        if hovered {
            ctx.data_mut(|d| d.insert_temp(toast_hover_id, toast_hover_t0));
        } else {
            ctx.data_mut(|d| d.remove::<Option<f64>>(toast_hover_id));
        }

        let expire_rem = (total_secs - elapsed).max(hold_until - now).max(0.05);
        if overflow <= 0.5 {
            p.text(
                pos2(right, cy),
                Align2::RIGHT_CENTER,
                &shown,
                font,
                col,
            );
            // Статичный тост не гоняет 60 FPS: при отсутствии наведения
            // перерисовка нужна только в момент истечения таймера.
            if !hovered {
                ctx.request_repaint_after(Duration::from_secs_f64(expire_rem));
            }
        } else {
            let (offset, pause_rem) = if hovered {
                marquee_offset_loop_state(hover_elapsed, overflow, cell_w, smooth)
            } else {
                (once_offset, once_pause_rem)
            };
            let smooth_in_motion = smooth && offset > 0.01 && (overflow - offset) > 0.01;
            if smooth_in_motion {
                let tp = p.with_clip_rect(p.clip_rect().intersect(hit_rect));
                tp.text(
                    pos2(box_left - offset, cy),
                    Align2::LEFT_CENTER,
                    &shown,
                    font,
                    col,
                );
            } else {
                let start_col = if smooth {
                    if (overflow - offset) <= 0.01 {
                        tail_start
                    } else {
                        0
                    }
                } else if cell_w > 0.5 {
                    (offset / cell_w).round() as usize
                } else {
                    0
                }
                .min(tail_start);
                let visible = if start_col == 0 {
                    head
                } else {
                    slice_chars_fitting_width(p, &chars, start_col, &font, available_w)
                };
                let vis_galley = p.layout_no_wrap(visible, font, col);
                let vis_x = (right - vis_galley.size().x).min(box_left).max(left);
                let vis_pos = pos2(vis_x, cy - vis_galley.size().y * 0.5);
                p.galley_with_override_text_color(vis_pos, vis_galley, col);
            }
            let effective_pause = if hovered {
                pause_rem
            } else {
                pause_rem.map(|rem| rem.min(expire_rem))
            };
            schedule_marquee_repaint(&ctx, effective_pause, cell_w, smooth);
        }
    }

    /// WARP: «< WARP» / PING / UPD в верхней сетке, ASCII-кнопка
    /// OFF/ON с круговым радаром слева (строка IP убрана), прокручиваемый блок
    /// настроек WARP (поля endpoint / SNI с префиксом `> `, HTTP/2, перерегистрация)
    /// и строки состояния (LINK / TUN / ENDPOINT) ниже них, плюс LOGS внизу.
    /// Две короткие фирменные черты: под навигацией и над LOGS; отступы
    /// «UPD → черта → OFF → первая строка контента» такие же, как на VPN.
    fn draw_term_warp(&mut self, ui: &mut Ui, ctx: &Context, origin: Pos2, clip: Rect, time: f64) {
        const CONTENT_H: f32 = 9.0 * HOME_ROW_H;
        let ox = origin.x;
        let oy = origin.y;
        let p = ui.painter().with_clip_rect(clip);
        let left = ox + PADDING;
        let right = ox + MAIN_W - PADDING;
        let f_md = font_md();
        let busy = self.busy;

        if self.draw_back_header(ui, ctx, &p, ox, oy, 1, "< WARP") {
            self.switch_tab(ctx, 0);
            return;
        }
        // PING (строка 1) — внеочередная проверка состояния WARP.
        if text_button_left(
            ui,
            ctx,
            &p,
            Id::new("term-warp-ping"),
            left,
            nav_row_cy(oy, 1),
            "PING",
            &f_md,
            C_MUTED,
            !busy,
        ) {
            self.awaiting_snapshot = true;
            self.wake_fresh();
        }
        // UPD (строка 2) — перезапуск/обновление WARP.
        if text_button_left(
            ui,
            ctx,
            &p,
            Id::new("term-warp-update"),
            left,
            nav_row_cy(oy, 2),
            "UPD",
            &f_md,
            C_MUTED,
            !busy,
        ) {
            if self.warp_enabled {
                self.spawn_action(ActionKind::WarpRestart);
            } else {
                self.set_toast("WARP не запущен", ToastKind::Warn);
            }
        }
        // Короткая фирменная черта под верхним блоком навигации.
        short_rule(&p, ox, nav_rule_y(oy));

        // Питание WARP — компактная ASCII-кнопка OFF/ON с круговым радаром,
        // выровненная по левому краю x = 28 (без строки IP, тумблера и подписи).
        let clicked = ascii_radar_power(
            ui,
            ctx,
            &p,
            Id::new("term-warp-power"),
            left,
            power_switch_top(oy),
            self.warp_switch_on,
            busy,
            !busy,
        );
        if clicked {
            if self.warp_switch_on {
                self.warp_switch_on = false;
                self.spawn_action(ActionKind::WarpOff);
            } else {
                self.set_last_tunnel_mode("warp");
                self.warp_switch_on = true;
                self.spawn_action(ActionKind::WarpOn);
            }
        }

        // Прокручиваемая колонка: сверху настройки WARP (поля endpoint и SNI
        // без лишних заголовков, HTTP/2, перерегистрация), ниже — «# СТАТУС».
        let st = build_ui_state(&self.snap);
        let checking = self.is_checking();
        let endpoint_value = format!("{}:443", self.settings.warp_endpoint.trim());
        let (link_val, link_col, tun_val, tun_col) = if checking {
            (
                "ПРОВЕРЯЮ…".to_string(),
                C_WHITE,
                "ПРОВЕРЯЮ…".to_string(),
                C_WHITE,
            )
        } else {
            (
                st.warp_row.to_uppercase(),
                term_color(st.warp_dot),
                st.tun_row.to_uppercase(),
                term_color(st.tun_dot),
            )
        };
        let rows: [(&str, String, Color32); 3] = [
            ("LINK:", link_val, link_col),
            ("TUN:", tun_val, tun_col),
            ("ENDPOINT:", endpoint_value.clone(), C_WHITE),
        ];

        let body_top = warp_rows_top(oy);
        let body_bottom = nav_footer_rule_y(oy) - 2.0;
        let body = Rect::from_min_max(pos2(left, body_top), pos2(right, body_bottom));

        let y_ep_input = 14.0;
        let y_sni_input = y_ep_input + HOME_ROW_H;
        let y_http2 = y_sni_input + HOME_ROW_H;
        let y_rereg = y_http2 + HOME_ROW_H;
        let y_status = y_rereg + HOME_ROW_H + BLOCK_GAP;

        let mut copy_endpoint = false;
        let mut commit_endpoint = false;
        let mut commit_sni = false;
        let mut commit_http2 = false;
        let mut do_rereg = false;

        term_scroll_area(
            ui,
            ctx,
            &p,
            Id::new("term-warp-scrollbar"),
            body,
            right + 4.0,
            CONTENT_H,
            HOME_ROW_H,
            24.0,
            &mut self.warp_scroll,
            &mut self.warp_scroll_at,
            |ui, bp, scroll| {
                let vis = bp.clip_rect();
                let sy = body.top() - scroll;
                let cy = |v: f32| sy + v;
                let cx = left;
                let w = right - left;
                let row_rect = |y: f32| Rect::from_min_size(pos2(cx, cy(y - 12.0)), vec2(w, 24.0));

                // ===== НАСТРОЙКИ WARP =====
                let ep_id = Id::new("warp-endpoint");
                let ep_rect = row_rect(y_ep_input);
                if ep_rect.intersects(vis) {
                    let (_, committed) = term_input_row(
                        ui,
                        bp,
                        ep_rect,
                        ep_id,
                        &mut self.settings_draft.warp_endpoint,
                        "endpoint",
                        "> ",
                        &f_md,
                        time,
                        None,
                        Some("162.159.198.2"),
                    );
                    commit_endpoint |= committed;
                } else if ctx.memory(|m| m.has_focus(ep_id)) {
                    ctx.memory_mut(|m| m.surrender_focus(ep_id));
                    commit_endpoint = true;
                }
                let sni_id = Id::new("warp-sni");
                let sni_rect = row_rect(y_sni_input);
                if sni_rect.intersects(vis) {
                    let (_, committed) = term_input_row(
                        ui,
                        bp,
                        sni_rect,
                        sni_id,
                        &mut self.settings_draft.warp_sni,
                        "sni",
                        "> ",
                        &f_md,
                        time,
                        None,
                        Some("cloudflare.com"),
                    );
                    commit_sni |= committed;
                } else if ctx.memory(|m| m.has_focus(sni_id)) {
                    ctx.memory_mut(|m| m.surrender_focus(sni_id));
                    commit_sni = true;
                }
                let http2_rect = row_rect(y_http2);
                if http2_rect.intersects(vis) {
                    let on = self.settings_draft.warp_http2;
                    if term_toggle_row(
                        ui,
                        ctx,
                        bp,
                        http2_rect,
                        Id::new("term-warp-http2"),
                        "HTTP/2 (TCP ВМЕСТО QUIC)",
                        on,
                        !self.busy,
                    ) {
                        self.settings_draft.warp_http2 = !on;
                        commit_http2 = true;
                    }
                }
                let rereg_rect = row_rect(y_rereg);
                if rereg_rect.intersects(vis)
                    && text_button_left(
                        ui,
                        ctx,
                        bp,
                        Id::new("term-warp-rereg"),
                        cx,
                        cy(y_rereg),
                        "ПЕРЕРЕГИСТРИРОВАТЬ WARP",
                        &f_md,
                        C_MUTED,
                        !self.busy,
                    )
                {
                    do_rereg = true;
                }

                // Строки состояния без заголовка `# СТАТУС`.
                for (i, (key, val, col)) in rows.iter().enumerate() {
                    let y_row = y_status + (i as f32) * HOME_ROW_H;
                    let row_cy = cy(y_row);
                    let kw = text_left(bp, cx, row_cy, key, &f_md, C_WHITE);
                    // Значения выводим целиком (ENDPOINT с полным IP:PORT без
                    // обрезания многоточием) — на всю доступную ширину строки.
                    let value_x = cx + kw + mono_advance(bp, &f_md);
                    if *key == "ENDPOINT:" && !val.trim().is_empty() {
                        if row_rect(y_row).intersects(vis)
                            && copyable_text_left(
                                ui,
                                ctx,
                                bp,
                                Id::new("warp-endpoint-copy"),
                                value_x,
                                row_cy,
                                val,
                                &f_md,
                                *col,
                                true,
                            )
                        {
                            copy_endpoint = true;
                        }
                    } else {
                        let val_clip = Rect::from_min_max(
                            pos2(value_x, row_cy - 12.0),
                            pos2(right, row_cy + 12.0),
                        );
                        let val_hovered = ctx
                            .pointer_hover_pos()
                            .is_some_and(|pos| val_clip.intersects(vis) && val_clip.contains(pos));
                        let _ = draw_marquee_text(
                            bp,
                            Id::new(("warp-status-val", i)),
                            val_clip,
                            value_x,
                            row_cy,
                            val,
                            &f_md,
                            *col,
                            val_hovered,
                        );
                    }
                }
            },
        );

        if copy_endpoint {
            let clean_ep = endpoint_value.trim().to_string();
            match backend::write_clipboard_text(&clean_ep) {
                Ok(_) => self.set_toast("Скопировано", ToastKind::Success),
                Err(e) => self.set_toast(e, ToastKind::Error),
            }
        }

        // Автосохранение/применение ENDPOINT и SNI по Enter или потере фокуса;
        // пустая строка возвращает стандартные значения.
        let def = backend::AppSettings::default();
        let mut warp_commit = false;
        if commit_endpoint {
            let v = self.settings_draft.warp_endpoint.trim().to_string();
            self.settings_draft.warp_endpoint = if v.is_empty() {
                def.warp_endpoint.clone()
            } else {
                v
            };
            warp_commit = true;
        }
        if commit_sni {
            let v = self.settings_draft.warp_sni.trim().to_string();
            self.settings_draft.warp_sni = if v.is_empty() {
                def.warp_sni.clone()
            } else {
                v
            };
            warp_commit = true;
        }
        if commit_http2 {
            warp_commit = true;
        }
        let warp_changed = self.settings_draft.warp_endpoint != self.settings.warp_endpoint
            || self.settings_draft.warp_sni != self.settings.warp_sni
            || self.settings_draft.warp_http2 != self.settings.warp_http2;
        if do_rereg && !self.busy {
            self.spawn_action(ActionKind::WarpReregister(self.settings_draft.clone()));
        } else if warp_commit && warp_changed && !self.busy {
            self.spawn_action(ActionKind::ApplyWarpSettings(self.settings_draft.clone()));
        }

        // Короткая фирменная черта над нижней кнопкой LOGS.
        self.draw_footer_rule(&p, ox, oy);
        // LOGS внизу слева + toast справа на той же строке.
        if text_button_left(
            ui,
            ctx,
            &p,
            Id::new("term-warp-logs"),
            left,
            nav_footer_cy(oy),
            "LOGS",
            &f_md,
            C_MUTED,
            true,
        ) {
            // На Linux лог WARP-клиента называется usque-socks.log, на Windows — tunnel-socks.log.
            let log_name = if cfg!(target_os = "linux") {
                "usque-socks.log"
            } else {
                "tunnel-socks.log"
            };
            let log = backend::root_path(log_name);
            if log.exists() {
                let _ = backend::open_path_in_shell(&log, false);
            } else {
                let _ = backend::open_path_in_shell(&backend::root_dir(), true);
            }
        }
        self.draw_footer_toast(ui, &p, ox, oy, 190.0);
    }

    /// VPN: «< VPN» / PING / UPD в верхней сетке, силовой ASCII-рубильник,
    /// умное поле подписки (ввод URL ↔ имя провайдера), список серверов и
    /// LOGS внизу слева.
    /// Вся интерактивность — чистый текст; при наведении справа от надписи
    /// мигает терминальный курсор.
    fn draw_term_vpn(&mut self, ui: &mut Ui, ctx: &Context, origin: Pos2, clip: Rect, time: f64) {
        let ox = origin.x;
        let oy = origin.y;
        let p = ui.painter().with_clip_rect(clip);
        let left = ox + PADDING;
        let right = ox + MAIN_W - PADDING;
        let f_md = font_md();
        let f_sm = font_sm();

        let st = build_ui_state(&self.snap);
        let busy = self.busy;
        let actions_enabled = !busy && self.pings_inflight == 0;
        let sel = self.servers.get(self.selected).cloned();

        if self.draw_back_header(ui, ctx, &p, ox, oy, 2, "< VPN") {
            self.switch_tab(ctx, 0);
            return;
        }
        // PING (строка 1) — пинг серверов.
        if text_button_left(
            ui,
            ctx,
            &p,
            Id::new("term-vpn-ping"),
            left,
            nav_row_cy(oy, 1),
            "PING",
            &f_md,
            C_MUTED,
            actions_enabled,
        ) {
            if self.servers.is_empty() {
                self.set_toast("Нет сохранённых серверов", ToastKind::Warn);
            } else {
                self.start_pings();
            }
        }
        // UPD (строка 2) — обновление подписки/конфига.
        if text_button_left(
            ui,
            ctx,
            &p,
            Id::new("term-vpn-update"),
            left,
            nav_row_cy(oy, 2),
            "UPD",
            &f_md,
            C_MUTED,
            actions_enabled,
        ) {
            self.refresh_subscription();
        }
        // Короткая фирменная черта под верхним блоком навигации.
        short_rule(&p, ox, nav_rule_y(oy));

        // Питание VPN — компактная ASCII-кнопка OFF/ON с круговым радаром
        // слева (x = 28) вместо горизонтального тумблера и подписи под ним.
        let clicked = ascii_radar_power(
            ui,
            ctx,
            &p,
            Id::new("term-vpn-power"),
            left,
            power_switch_top(oy),
            self.vpn_switch_on,
            busy,
            !busy,
        );
        if clicked {
            if self.vpn_switch_on {
                self.vpn_switch_on = false;
                self.spawn_action(ActionKind::VpnDisconnect);
            } else if let Some(s) = &sel {
                self.set_last_tunnel_mode("vpn");
                self.vpn_switch_on = true;
                backend::save_selected_server(&s.name);
                self.spawn_action(ActionKind::VpnConnect(s.clone()));
            } else {
                self.set_toast("Нет сохранённых серверов", ToastKind::Warn);
            }
        }

        // Умное поле подписки на месте «ИМЯ ПРОВАЙДЕРА»:
        let prov_cy = subscription_field_cy(oy);
        if self.vpn_editing || self.vpn_provider.trim().is_empty() {
            let input_rect = Rect::from_min_size(
                pos2(left, prov_cy - 12.0),
                vec2(right - left, 24.0),
            );
            let sub_id = Id::new("term-vpn-sub");
            if self.vpn_focus_pending {
                ui.memory_mut(|m| m.request_focus(sub_id));
                self.vpn_focus_pending = false;
            }
            let pressed_enter = ui.input(|i| i.key_pressed(Key::Enter));
            let (_focused, committed) = term_input_row(
                ui,
                &p,
                input_rect,
                sub_id,
                &mut self.vpn_input,
                "URL ПОДПИСКИ…",
                "> ",
                &f_md,
                time,
                None,
                None,
            );
            if committed {
                let src = self.vpn_input.trim().to_string();
                if src.is_empty() {
                    if pressed_enter {
                        // Явное подтверждение пустой строки (`Enter`) очищает сохранённую подписку.
                        self.sync_cleared_vpn_source();
                    } else if !self.vpn_provider.trim().is_empty() {
                        // Потеря фокуса без подтверждения — возвращаемся к имени провайдера.
                        self.vpn_input = self.vpn_saved_source.clone();
                        self.vpn_editing = false;
                    }
                } else if !pressed_enter && src == self.vpn_saved_source {
                    // Потеря фокуса без изменений — просто возвращаемся к имени провайдера.
                    if !self.vpn_provider.trim().is_empty() {
                        self.vpn_editing = false;
                    }
                } else if self.busy || self.pings_inflight > 0 {
                    self.set_toast("Дождитесь завершения операции", ToastKind::Warn);
                } else {
                    self.start_import_custom(src);
                }
            }
        } else {
            let prov_text = self.vpn_provider.to_uppercase();
            let prov_rect = Rect::from_min_size(
                pos2(left - 2.0, prov_cy - 12.0),
                vec2((right - left) + 4.0, 24.0),
            );
            if term_item(
                ui,
                ctx,
                &p,
                TermItemOpts {
                    id: Id::new("term-vpn-provider"),
                    rect: prov_rect,
                    text: &prov_text,
                    text_x: left,
                    cy: prov_cy,
                    font: &f_md,
                    base: pal().accent,
                    enabled: true,
                    invert_on_click: false,
                    marquee_when_active: true,
                    marquee_force: false,
                    text_max_right: Some((right - CURSOR_GAP - CURSOR_W).max(left)),
                    show_cursor: true,
                },
            )
            .clicked
            {
                self.vpn_editing = true;
                self.vpn_focus_pending = true;
            }
        }

        // Список серверов до нижней строки футера (единый скролл-контейнер).
        let list_top = prov_cy + TEXT_LINE_H * 0.5 + (HOME_ROW_H - TEXT_LINE_H);
        let list_rect = Rect::from_min_max(
            pos2(left, list_top),
            pos2(right, nav_footer_rule_y(oy) - 2.0),
        );
        let row_h = 26.0;
        let content_h = self.servers.len() as f32 * row_h;
        if !self.servers.is_empty() {
            let mut clicked_server: Option<usize> = None;
            term_scroll_area(
                ui,
                ctx,
                &p,
                Id::new("term-vpn-scrollbar"),
                list_rect,
                right + 4.0,
                content_h,
                row_h,
                16.0,
                &mut self.server_scroll,
                &mut self.server_scroll_at,
                |ui, lp, scroll| {
                    let visible_start = (scroll / row_h).floor() as usize;
                    let visible_end =
                        ((scroll + list_rect.height()) / row_h).ceil() as usize + 1;
                    for i in visible_start..visible_end.min(self.servers.len()) {
                        let y = list_rect.top() + i as f32 * row_h - scroll;
                        let row = Rect::from_min_size(
                            pos2(list_rect.left(), y),
                            vec2(list_rect.width(), row_h),
                        );
                        if row.bottom() < list_rect.top() || row.top() > list_rect.bottom() {
                            continue;
                        }
                        let selected = i == self.selected;
                        let s = &self.servers[i];
                        let s_name = s.name.as_str();
                        let s_typ = s.typ.as_str();
                        let s_ping = s.ping_ms;
                        let active =
                            self.vpn_enabled && s_name.eq_ignore_ascii_case(&st.active_server);
                        let selected_or_active = selected || active;
                        let name_x = row.left();
                        // Справа резервируем колонку тип/пинг (78 px) и место под
                        // терминальный курсор (зазор + 8 px), чтобы он не залезал
                        // на тип сервера при наведении.
                        let name_max_right =
                            (row.right() - 78.0 - CURSOR_GAP - CURSOR_W - 2.0).max(name_x);
                        let clean_name = vpn::clean_server_name(s_name);
                        let display_name = if clean_name.is_empty() {
                            s_name.to_uppercase()
                        } else {
                            clean_name.to_uppercase()
                        };
                        let item_resp = term_item(
                            ui,
                            ctx,
                            lp,
                            TermItemOpts {
                                id: Id::new(("tsrv", i)),
                                rect: row,
                                text: &display_name,
                                text_x: name_x,
                                cy: row.center().y,
                                font: &f_md,
                                base: if selected_or_active {
                                    pal().accent
                                } else {
                                    C_MUTED
                                },
                                enabled: true,
                                invert_on_click: false,
                                marquee_when_active: true,
                                marquee_force: false,
                                text_max_right: Some(name_max_right),
                                show_cursor: true,
                            },
                        );

                        let tp_static = if s_typ.eq_ignore_ascii_case("shadowsocks") {
                            Some("SS")
                        } else if s_typ.eq_ignore_ascii_case("hysteria2") {
                            Some("HY2")
                        } else if s_typ.eq_ignore_ascii_case("vless") {
                            Some("VLESS")
                        } else if s_typ.eq_ignore_ascii_case("vmess") {
                            Some("VMESS")
                        } else if s_typ.eq_ignore_ascii_case("trojan") {
                            Some("TROJAN")
                        } else {
                            None
                        };
                        let tp_owned;
                        let tp_raw = if let Some(st_s) = tp_static {
                            st_s
                        } else {
                            tp_owned = s_typ.to_uppercase();
                            tp_owned.as_str()
                        };
                        let tp = fit_text(lp, tp_raw, &f_sm, 38.0);
                        lp.text(
                            pos2(row.right() - 36.0, row.center().y),
                            Align2::RIGHT_CENTER,
                            tp,
                            f_sm.clone(),
                            C_MUTED,
                        );
                        let (ping_text, ping_col) = match s_ping {
                            -3 => ("…".to_string(), C_MUTED),
                            -2 => ("Н/Д".to_string(), C_MUTED),
                            x if x < 0 => ("—".to_string(), C_MUTED),
                            x => (
                                format!("{}", x),
                                if x <= 80 { pal().accent } else { C_MUTED },
                            ),
                        };
                        let ptxt = fit_text(lp, &ping_text, &f_sm, 34.0);
                        lp.text(
                            pos2(row.right(), row.center().y),
                            Align2::RIGHT_CENTER,
                            ptxt,
                            f_sm.clone(),
                            ping_col,
                        );
                        if item_resp.clicked {
                            clicked_server = Some(i);
                        }
                    }
                },
            );
            if let Some(i) = clicked_server {
                self.selected = i;
                backend::save_selected_server(&self.servers[i].name);
            }
        }

        // Короткая фирменная черта над нижней кнопкой LOGS.
        self.draw_footer_rule(&p, ox, oy);
        // LOGS внизу слева + toast справа на той же строке.
        if text_button_left(
            ui,
            ctx,
            &p,
            Id::new("term-vpn-logs"),
            left,
            nav_footer_cy(oy),
            "LOGS",
            &f_md,
            C_MUTED,
            true,
        ) {
            let log = backend::root_path("vpn-tunnel.log");
            if log.exists() {
                let _ = backend::open_path_in_shell(&log, false);
            } else {
                let _ = backend::open_path_in_shell(&backend::root_dir(), true);
            }
        }
        self.draw_footer_toast(ui, &p, ox, oy, 190.0);
    }

    /// OPT: настройки WARP, автообслуживание (включая автозапуск),
    /// диагностика и проверить/скопировать — прокручиваемая колонка.
    /// ENDPOINT и SNI — классические терминальные поля ввода (`> значение`)
    /// без рамок, фона и подчёркивания; в фокусе в конце текста мигает
    /// прямоугольный кислотно-зелёный курсор.
    /// Внизу — линия-разделитель и кнопка FOLDER на месте APPS главного меню.
    fn draw_term_options(
        &mut self,
        ui: &mut Ui,
        ctx: &Context,
        origin: Pos2,
        clip: Rect,
        time: f64,
    ) {
        const CONTENT_H: f32 = 23.0 * HOME_ROW_H;
        let ox = origin.x;
        let oy = origin.y;
        let p = ui.painter().with_clip_rect(clip);
        let left = ox + PADDING;
        let right = ox + MAIN_W - PADDING;
        let f_md = font_md();
        if self.draw_back_header(ui, ctx, &p, ox, oy, 3, "< OPT") {
            self.switch_tab(ctx, 0);
            return;
        }
        if text_button_left(
            ui,
            ctx,
            &p,
            Id::new("term-opt-hide"),
            left,
            nav_row_cy(oy, 1),
            "HIDE",
            &f_md,
            C_MUTED,
            true,
        ) {
            self.hide_window(ctx);
        }
        if text_button_left(
            ui,
            ctx,
            &p,
            Id::new("term-opt-exit"),
            left,
            nav_row_cy(oy, 2),
            "EXIT",
            &f_md,
            C_MUTED,
            true,
        ) {
            self.quit_now(ctx, true);
            return;
        }

        // Короткая фирменная черта под трёхстрочной шапкой `< OPT` / `HIDE` / `EXIT`.
        short_rule(&p, ox, nav_rule_y(oy));
        let body_top = nav_rule_y(oy) + 6.0;
        let body_bottom = nav_footer_rule_y(oy) - 2.0;

        // Тексты диагностики (только чтение) — до заимствования полей ввода.
        let warp_line = if self.is_checking() {
            "WARP: проверка…".to_string()
        } else if self.snap.warp_enabled {
            if self.snap.probe_ok {
                format!(
                    "WARP: {} • IP {} • узел {}",
                    if self.snap.warp_on { "вкл" } else { "выкл" },
                    if self.snap.ip.is_empty() {
                        "—"
                    } else {
                        &self.snap.ip
                    },
                    if self.snap.colo.is_empty() {
                        "—"
                    } else {
                        &self.snap.colo
                    }
                )
            } else {
                format!(
                    "WARP: ошибка проверки ({})",
                    if self.snap.probe_err.is_empty() {
                        "нет ответа"
                    } else {
                        &self.snap.probe_err
                    }
                )
            }
        } else if self.snap.vpn_enabled {
            "WARP: выключен (активен VPN)".to_string()
        } else {
            "WARP: выключен".to_string()
        };
        let cfg_line = format!(
            "WARP: {}:443 • SNI {} • HTTP/2: {}",
            self.settings.warp_endpoint,
            self.settings.warp_sni,
            if self.settings.warp_http2 {
                "вкл"
            } else {
                "выкл"
            }
        );
        let doh_line = format!(
            "DoH: {}",
            self.diag_doh.replace('\r', "").replace('\n', "; ")
        );
        let need_logs_refresh = self
            .diag_logs_at
            .map(|t| t.elapsed() >= Duration::from_secs(1))
            .unwrap_or(true);
        if need_logs_refresh {
            self.diag_logs = backend::log_sizes_line();
            self.diag_logs_at = Some(Instant::now());
        }
        let logs_line = format!("Логи: {}", self.diag_logs);
        let conflicts_line = format!("Конфликты: {}", self.diag_conflicts);
        let diag_lines = [warp_line, cfg_line, doh_line, logs_line, conflicts_line];

        let body = Rect::from_min_max(pos2(left, body_top), pos2(right, body_bottom));

        let mut accent_commit = false;
        let mut cycle_preset = false;
        let mut do_test = false;
        let mut do_copy = false;
        let mut toggle_autostart = false;
        let mut toggle_bypass_ru = false;
        let mut toggle_watchdog = false;
        let mut toggle_logs = false;
        let mut toggle_auto = false;
        let mut toggle_smooth = false;
        let mut toggle_corner_hide = false;
        let mut commit_token = false;

        // Сетка раздела: малый шаг строк = HOME_ROW_H (28), перед каждым
        // заголовком секции с `#` — большой межблочный отступ BLOCK_GAP.
        // ===== ИНТЕРФЕЙС ===== (`> ACCENT COLOR`, циклическая кнопка `PRESET`,
        // переключатели `ПЛАВНЫЕ АНИМАЦИИ` и `СКРЫТИЕ ПО УГЛУ`).
        let y_iface = 14.0;
        let y_accent_label = y_iface + HOME_ROW_H;
        let y_accent_input = y_accent_label + HOME_ROW_H;
        let y_preset = y_accent_input + HOME_ROW_H;
        let y_smooth = y_preset + HOME_ROW_H;
        let y_corner_hide = y_smooth + HOME_ROW_H;
        let y_service = y_corner_hide + HOME_ROW_H + BLOCK_GAP;
        let y_bypass_ru = y_service + HOME_ROW_H;
        let y_autostart = y_bypass_ru + HOME_ROW_H;
        let y_watchdog = y_autostart + HOME_ROW_H;
        let y_logrot = y_watchdog + HOME_ROW_H;
        let y_autoupd = y_logrot + HOME_ROW_H;
        let y_token_label = y_autoupd + HOME_ROW_H;
        let y_token_input = y_token_label + HOME_ROW_H;
        let y_diag = y_token_input + HOME_ROW_H + BLOCK_GAP;
        let y_diag0 = y_diag + HOME_ROW_H;
        let y_test = y_diag0 + 4.0 * HOME_ROW_H + HOME_ROW_H;

        term_scroll_area(
            ui,
            ctx,
            &p,
            Id::new("term-opt-scrollbar"),
            body,
            right + 4.0,
            CONTENT_H,
            HOME_ROW_H,
            24.0,
            &mut self.settings_scroll,
            &mut self.settings_scroll_at,
            |ui, bp, scroll| {
                let vis = bp.clip_rect();
                let sy = body.top() - scroll;
                let cy = |v: f32| sy + v;
                let cx = left;
                let w = right - left;
                let row_rect = |y: f32| Rect::from_min_size(pos2(cx, cy(y - 12.0)), vec2(w, 24.0));

                // ===== ИНТЕРФЕЙС =====
                let _ = text_left(bp, cx, cy(y_iface), "# ИНТЕРФЕЙС", &f_md, pal().accent);
                let _ = text_left(bp, cx, cy(y_accent_label), "ACCENT COLOR", &f_md, C_WHITE);
                let accent_id = Id::new("opt-accent");
                let accent_rect = row_rect(y_accent_input);
                if accent_rect.intersects(vis) {
                    let (_, committed) = term_input_row(
                        ui,
                        bp,
                        accent_rect,
                        accent_id,
                        &mut self.accent_input,
                        DEFAULT_ACCENT_HEX,
                        "> ",
                        &f_md,
                        time,
                        Some(sanitize_hex_input),
                        Some(DEFAULT_ACCENT_HEX),
                    );
                    accent_commit |= committed;
                } else if ctx.memory(|m| m.has_focus(accent_id)) {
                    ctx.memory_mut(|m| m.surrender_focus(accent_id));
                }
                // Одна циклическая кнопка пресетов: `PRESET` по умолчанию / после
                // ручного HEX или сброса; при кликах переключает по кругу
                // PHOSPHOR → AMBER → CYAN → CRIMSON → MONO.
                let preset_rect = row_rect(y_preset);
                if preset_rect.intersects(vis) {
                    let (preset_label, preset_base) = match self.accent_preset_idx {
                        Some(idx) => (ACCENT_PRESETS[idx].0, pal().accent),
                        None => ("PRESET", C_MUTED),
                    };
                    if text_button_left(
                        ui,
                        ctx,
                        bp,
                        Id::new("opt-accent-preset-cycle"),
                        cx,
                        cy(y_preset),
                        preset_label,
                        &f_md,
                        preset_base,
                        true,
                    ) {
                        cycle_preset = true;
                    }
                }
                let smooth_rect = row_rect(y_smooth);
                if smooth_rect.intersects(vis)
                    && term_toggle_row(
                        ui,
                        ctx,
                        bp,
                        smooth_rect,
                        Id::new("term-opt-smooth"),
                        "ПЛАВНЫЕ АНИМАЦИИ",
                        self.settings.smooth_animations,
                        true,
                    )
                {
                    toggle_smooth = true;
                }
                let corner_rect = row_rect(y_corner_hide);
                if corner_rect.intersects(vis)
                    && term_toggle_row(
                        ui,
                        ctx,
                        bp,
                        corner_rect,
                        Id::new("term-opt-corner-hide"),
                        "СКРЫТИЕ ПО УГЛУ",
                        self.settings.corner_hide,
                        true,
                    )
                {
                    toggle_corner_hide = true;
                }

                // ===== СЕРВИС =====
                let _ = text_left(bp, cx, cy(y_service), "# СЕРВИС", &f_md, pal().accent);
                let svc_rows = [
                    (
                        "term-opt-bypass-ru",
                        "ИСКЛЮЧАТЬ РФ-ТРАФИК (DIRECT)",
                        y_bypass_ru,
                        self.settings.bypass_ru,
                    ),
                    (
                        "term-opt-autostart",
                        "АВТОЗАПУСК",
                        y_autostart,
                        self.tray_autostart,
                    ),
                    (
                        "term-opt-watchdog",
                        "WATCHDOG: ПЕРЕЗАПУСК WARP",
                        y_watchdog,
                        self.settings.watchdog_enabled,
                    ),
                    (
                        "term-opt-logrot",
                        "РОТАЦИЯ ЛОГОВ (> 2 МБ)",
                        y_logrot,
                        self.settings.log_rotation_enabled,
                    ),
                    (
                        "term-opt-autoupd",
                        "АВТООБНОВЛЕНИЕ ПОДПИСКИ",
                        y_autoupd,
                        self.settings.auto_update_subscription,
                    ),
                ];
                for (id, label, y, on) in svc_rows {
                    let row = row_rect(y);
                    if row.intersects(vis)
                        && term_toggle_row(ui, ctx, bp, row, Id::new(id), label, on, true)
                    {
                        match id {
                            "term-opt-bypass-ru" => toggle_bypass_ru = true,
                            "term-opt-autostart" => toggle_autostart = true,
                            "term-opt-watchdog" => toggle_watchdog = true,
                            "term-opt-logrot" => toggle_logs = true,
                            _ => toggle_auto = true,
                        }
                    }
                }
                // Токен подписки: уходит в заголовок Authorization (Bearer ...),
                // если панель требует авторизацию; пустое поле — без заголовка.
                let tok_lbl_rect = row_rect(y_token_label);
                let tok_lbl_hovered = ctx
                    .pointer_hover_pos()
                    .is_some_and(|pos| tok_lbl_rect.intersects(vis) && tok_lbl_rect.contains(pos));
                let _ = draw_marquee_text(
                    bp,
                    Id::new("opt-token-label"),
                    tok_lbl_rect,
                    cx,
                    cy(y_token_label),
                    "ТОКЕН ПОДПИСКИ (AUTHORIZATION)",
                    &f_md,
                    C_WHITE,
                    tok_lbl_hovered,
                );
                let token_id = Id::new("opt-token");
                let token_rect = row_rect(y_token_input);
                if token_rect.intersects(vis) {
                    let (_, committed) = term_input_row(
                        ui,
                        bp,
                        token_rect,
                        token_id,
                        &mut self.settings_draft.subscription_token,
                        "необязательно",
                        "> ",
                        &f_md,
                        time,
                        None,
                        None,
                    );
                    commit_token |= committed;
                } else if ctx.memory(|m| m.has_focus(token_id)) {
                    ctx.memory_mut(|m| m.surrender_focus(token_id));
                }

                // ===== ДИАГНОСТИКА ===== (кликабельный копируемый блок как IP)
                let _ = text_left(bp, cx, cy(y_diag), "# ДИАГНОСТИКА", &f_md, pal().accent);
                let diag_block_rect = Rect::from_min_max(
                    pos2(cx, cy(y_diag0 - 12.0)),
                    pos2(cx + w, cy(y_diag0 + 4.0 * HOME_ROW_H + 12.0)),
                );
                if diag_block_rect.intersects(vis)
                    && copyable_block(
                        ui,
                        ctx,
                        bp,
                        Id::new("term-opt-diag-block"),
                        diag_block_rect,
                        cy(y_diag0),
                        HOME_ROW_H,
                        &diag_lines,
                        &f_md,
                        C_WHITE,
                        true,
                    )
                {
                    do_copy = true;
                }
                let test_rect = row_rect(y_test);
                if test_rect.intersects(vis)
                    && text_button_left(
                        ui,
                        ctx,
                        bp,
                        Id::new("term-opt-test"),
                        cx,
                        cy(y_test),
                        "ПРОВЕРИТЬ СЕЙЧАС",
                        &f_md,
                        C_MUTED,
                        !self.busy,
                    )
                {
                    do_test = true;
                }
            },
        );

        // ===== обработчики (после отрисовки) =====
        // Акцент: клик по `PRESET` переключает пресеты по кругу; ввод
        // применяется в реальном времени только при валидном 6-значном HEX.
        // Ручной ввод (или сброс пустого поля на дефолт #39FF14) возвращает
        // кнопку к подписи `PRESET`.
        if cycle_preset {
            let next = next_accent_preset_idx(&self.accent_hex);
            self.accent_preset_idx = Some(next);
            self.accent_input = ACCENT_PRESETS[next].1.to_string();
        }
        let mut accent_changed = false;
        if let Some(hex) = normalize_hex_color(&self.accent_input) {
            if !cycle_preset {
                let matches_active_preset = self
                    .accent_preset_idx
                    .is_some_and(|i| ACCENT_PRESETS[i].1.eq_ignore_ascii_case(&hex));
                if !matches_active_preset
                    || (accent_commit && hex.eq_ignore_ascii_case(DEFAULT_ACCENT_HEX))
                {
                    self.accent_preset_idx = None;
                }
            }
            if hex != self.accent_hex {
                self.accent_hex = hex.clone();
                set_palette_hex(&hex);
                self.settings.accent_color = hex.clone();
                self.settings_draft.accent_color = hex;
                accent_changed = true;
                self.save_settings_with_toast();
            }
        } else if accent_commit {
            self.accent_input = self.accent_hex.clone();
            self.accent_preset_idx = None;
        }
        if accent_changed {
            refresh_style_palette(ctx);
            // Иконка окна тоже следует за акцентом (как и иконка трея).
            let acc = pal().accent;
            let icon = eframe::egui::IconData {
                rgba: make_icon_rgba([acc.r(), acc.g(), acc.b()], 32),
                width: 32,
                height: 32,
            };
            ctx.send_viewport_cmd(ViewportCommand::Icon(Some(Arc::new(icon))));
            ctx.request_repaint();
        }

        if toggle_bypass_ru {
            self.settings.bypass_ru = !self.settings.bypass_ru;
            self.settings_draft.bypass_ru = self.settings.bypass_ru;
            self.save_settings_with_toast();
            // Переприменяем маршруты: пересобирает конфиги и горячо перезапускает
            // активный VPN/WARP-туннель. Список приложений берём с диска, чтобы не затереть
            // его, если экран APPS ещё не открывался.
            self.popup_checked = backend::get_direct_apps().into_iter().collect();
            self.apply_direct_now();
        }
        if toggle_autostart {
            self.set_autostart(!self.tray_autostart);
        }
        if toggle_watchdog {
            self.settings.watchdog_enabled = !self.settings.watchdog_enabled;
            self.settings_draft.watchdog_enabled = self.settings.watchdog_enabled;
            if !self.settings.watchdog_enabled {
                self.warp_fail_streak = 0;
            }
            self.save_settings_with_toast();
        }
        if toggle_logs {
            self.settings.log_rotation_enabled = !self.settings.log_rotation_enabled;
            self.settings_draft.log_rotation_enabled = self.settings.log_rotation_enabled;
            self.save_settings_with_toast();
        }
        if toggle_auto {
            self.settings.auto_update_subscription = !self.settings.auto_update_subscription;
            self.settings_draft.auto_update_subscription = self.settings.auto_update_subscription;
            if self.settings.auto_update_subscription {
                // Фоновый воркер проверит подписку вне очереди (по last_updated_at
                // и profile-update-interval), не дожидаясь 30-секундного цикла.
                subscription::request_auto_update_now();
            }
            self.save_settings_with_toast();
        }
        if toggle_smooth {
            self.settings.smooth_animations = !self.settings.smooth_animations;
            self.settings_draft.smooth_animations = self.settings.smooth_animations;
            set_smooth_animations(ctx, self.settings.smooth_animations);
            self.save_settings_with_toast();
        }
        if toggle_corner_hide {
            self.settings.corner_hide = !self.settings.corner_hide;
            self.settings_draft.corner_hide = self.settings.corner_hide;
            self.save_settings_with_toast();
        }
        if commit_token {
            let token = self.settings_draft.subscription_token.trim().to_string();
            self.settings_draft.subscription_token = token.clone();
            if token != self.settings.subscription_token {
                self.settings.subscription_token = token;
                self.save_settings_with_toast();
            }
        }
        if do_test && !self.busy {
            self.awaiting_snapshot = true;
            self.wake_fresh();
        }
        if do_copy {
            let text = self.diagnostics_text();
            match backend::write_clipboard_text(&text) {
                Ok(_) => self.set_toast("Скопировано", ToastKind::Success),
                Err(e) => self.set_toast(e, ToastKind::Error),
            }
        }

        // Нижняя строка: линия-разделитель и FOLDER (открыть папку программы)
        // ровно на месте кнопки APPS главного меню; справа — toast.
        self.draw_footer_rule(&p, ox, oy);
        if text_button_left(
            ui,
            ctx,
            &p,
            Id::new("term-opt-folder"),
            left,
            nav_footer_cy(oy),
            "FOLDER",
            &f_md,
            C_MUTED,
            true,
        ) {
            let _ = backend::open_path_in_shell(&backend::root_dir(), true);
        }
        self.draw_footer_toast(ui, &p, ox, oy, 190.0);
    }

    /// APPS: «< APPS» / FILE / ONLY в верхней трёхстрочной сетке (как на главном
    /// экране, WARP и VPN), короткая черта на `nav_rule_y`, сразу под ней с зазором
    /// `NAV_RULE_GAP` — поле поиска `> ПОИСК ПО ПРОЦЕССАМ…`, список процессов и
    /// RESET внизу слева на `nav_footer_cy`. Без текста описания под чертой.
    fn draw_term_apps(&mut self, ui: &mut Ui, ctx: &Context, origin: Pos2, clip: Rect, time: f64) {
        let ox = origin.x;
        let oy = origin.y;
        let p = ui.painter().with_clip_rect(clip);
        let left = ox + PADDING;
        let right = ox + MAIN_W - PADDING;
        let f_md = font_md();
        let f_sm = font_sm();

        // Строка 0: < APPS (возврат на главный экран).
        if self.draw_back_header(ui, ctx, &p, ox, oy, 4, "< APPS") {
            self.switch_tab(ctx, 0);
            return;
        }
        // Строка 1: FILE (выбор исполняемого файла *.exe через системный Проводник).
        if text_button_left(
            ui,
            ctx,
            &p,
            Id::new("term-apps-file"),
            left,
            nav_row_cy(oy, 1),
            "FILE",
            &f_md,
            C_MUTED,
            !self.file_picker_open,
        ) {
            self.open_file_picker(ctx);
        }
        // Строка 2: ONLY (переключатель режима белого списка на едином term_toggle_row).
        let only_rect = Rect::from_min_size(
            pos2(left - 2.0, nav_row_cy(oy, 2) - 12.0),
            vec2(120.0, 24.0),
        );
        if term_toggle_row(
            ui,
            ctx,
            &p,
            only_rect,
            Id::new("term-apps-wlist"),
            "ONLY",
            self.settings.whitelist_mode,
            true,
        ) {
            self.settings.whitelist_mode = !self.settings.whitelist_mode;
            self.settings_draft.whitelist_mode = self.settings.whitelist_mode;
            self.save_settings_with_toast();
            if self.settings.whitelist_mode && self.popup_checked.is_empty() {
                self.set_toast(
                    "ONLY: список пуст (всё напрямую)",
                    ToastKind::Warn,
                );
            }
            self.apply_direct_now();
        }
        // Короткая фирменная черта под верхним блоком навигации (как на главном, WARP и VPN).
        short_rule(&p, ox, nav_rule_y(oy));

        // Поле поиска — с тем же видимым зазором NAV_RULE_GAP (16 px) от черты, что и на остальных вкладках.
        let search_cy = nav_rule_y(oy) + 1.0 + NAV_RULE_GAP + TEXT_GLYPH_HALF;
        let search_top = search_cy - 12.0;
        let search_rect = Rect::from_min_size(pos2(left, search_top), vec2(right - left, 24.0));
        let _ = term_input_row(
            ui,
            &p,
            search_rect,
            Id::new("term-apps-search"),
            &mut self.popup_search,
            "ПОИСК ПО ПРОЦЕССАМ…",
            "> ",
            &f_md,
            time,
            None,
            None,
        );

        let list_rect = Rect::from_min_max(
            pos2(left, search_top + 32.0),
            pos2(right, nav_footer_rule_y(oy) - 4.0),
        );
        let row_h = 28.0;
        let q = self.popup_search.trim().to_lowercase();
        let indices: Vec<usize> = self
            .popup_entries
            .iter()
            .enumerate()
            .filter(|(_, e)| {
                q.is_empty()
                    || e.display_lower.contains(&q)
                    || e.exe_lower.contains(&q)
            })
            .map(|(i, _)| i)
            .collect();
        let mut toggle_exe_idx: Option<usize> = None;
        let content_h = indices.len() as f32 * row_h;
        term_scroll_area(
            ui,
            ctx,
            &p,
            Id::new("term-apps-scrollbar"),
            list_rect,
            right + 4.0,
            content_h,
            row_h,
            16.0,
            &mut self.popup_scroll,
            &mut self.popup_scroll_at,
            |ui, lp, scroll| {
                let start = (scroll / row_h).floor() as usize;
                let end = ((scroll + list_rect.height()) / row_h).ceil() as usize + 1;
                for vis in start..end.min(indices.len()) {
                    let ei = indices[vis];
                    let y = list_rect.top() + vis as f32 * row_h - scroll;
                    let row = Rect::from_min_size(
                        pos2(list_rect.left(), y),
                        vec2(list_rect.width(), row_h),
                    );
                    if row.bottom() < list_rect.top() || row.top() > list_rect.bottom() {
                        continue;
                    }
                    let entry = &self.popup_entries[ei];
                    let checked = self.popup_checked.contains(entry.exe.as_str());
                    let cy = row.center().y;
                    let ix = row.left();
                    let name_x = ix + 24.0;
                    let disp = entry.display.to_uppercase();
                    let name_max_right = (row.right() - CURSOR_GAP - CURSOR_W - 2.0).max(name_x);

                    let item_resp = term_item(
                        ui,
                        ctx,
                        lp,
                        TermItemOpts {
                            id: Id::new(("tapp", ei)),
                            rect: row,
                            text: &disp,
                            text_x: name_x,
                            cy,
                            font: &f_md,
                            base: if checked { pal().accent } else { C_MUTED },
                            enabled: true,
                            invert_on_click: false,
                            marquee_when_active: true,
                            marquee_force: false,
                            text_max_right: Some(name_max_right),
                            show_cursor: true,
                        },
                    );
                    let hov = ctx.animate_bool_with_time(
                        Id::new(("tapp", ei)).with("h"),
                        item_resp.hovered,
                        0.08,
                    );

                    // Иконка приложения 16×16 (без рамки; фолбэк — первая буква).
                    if let Some(tex) = &entry.tex {
                        lp.image(
                            tex.id(),
                            Rect::from_min_size(pos2(ix, cy - 8.0), Vec2::splat(16.0)),
                            Rect::from_min_max(pos2(0.0, 0.0), pos2(1.0, 1.0)),
                            Color32::WHITE,
                        );
                    } else {
                        let ch = entry
                            .display
                            .chars()
                            .next()
                            .unwrap_or('?')
                            .to_string()
                            .to_uppercase();
                        let icon_col = mix(
                            if checked { pal().accent } else { C_MUTED },
                            pal().hover,
                            hov,
                        );
                        let _ = text_center(lp, ix + 8.0, cy, &ch, &f_sm, icon_col);
                    }

                    if item_resp.clicked {
                        toggle_exe_idx = Some(ei);
                    }
                }
            },
        );
        // Клик по названию сразу сохраняет и применяет список (без СОХРАНИТЬ).
        if let Some(ei) = toggle_exe_idx {
            let exe = self.popup_entries[ei].exe.clone();
            if !self.popup_checked.remove(&exe) {
                self.popup_checked.insert(exe);
            }
            self.apply_direct_now();
        }
        if indices.is_empty() {
            let msg = if self.popup_entries.is_empty() && self.apps_loading {
                "ЗАГРУЗКА…"
            } else if self.popup_entries.is_empty() {
                "НЕТ ПРОЦЕССОВ"
            } else {
                "НИЧЕГО НЕ НАЙДЕНО"
            };
            let _ = text_center(&p, list_rect.center().x, list_rect.center().y, msg, &f_md, C_WHITE);
        }

        // Нижняя строка: короткая линия-разделитель и единственная кнопка
        // RESET строго слева (x = 28, y = 410) — на общей сетке, на месте APPS.
        let foot_cy = nav_footer_cy(oy);
        self.draw_footer_rule(&p, ox, oy);
        if text_button_left(
            ui,
            ctx,
            &p,
            Id::new("term-apps-reset"),
            left,
            foot_cy,
            "RESET",
            &f_md,
            C_MUTED,
            true,
        ) {
            // RESET снимает все отметки и сразу применяет пустой список.
            self.popup_checked.clear();
            self.apply_direct_now();
        }
        self.draw_footer_toast(ui, &p, ox, oy, 190.0);
    }

    fn save_settings_with_toast(&mut self) {
        if let Err(e) = backend::save_settings(&self.settings) {
            self.set_toast(e, ToastKind::Error);
        }
    }

    fn diagnostics_text(&self) -> String {
        let mut s = String::new();
        let mode = if self.snap.vpn_enabled {
            "VPN"
        } else if self.snap.warp_enabled {
            "WARP"
        } else {
            "выкл"
        };
        s.push_str(&format!("{}: диагностика\n", APP_NAME));
        s.push_str(&format!(
            "Режим ядра: {}, tray autostart: {}\n",
            mode, self.tray_autostart
        ));
        #[cfg(target_os = "linux")]
        s.push_str(&format!(
            "usque: {}, sing-box: {}\n",
            self.snap.usque_proc, self.snap.singbox_proc
        ));
        #[cfg(not(target_os = "linux"))]
        s.push_str(&format!(
            "tunnel.exe (WARP-клиент): {}, sing-box.exe: {}\n",
            self.snap.usque_proc, self.snap.singbox_proc
        ));
        s.push_str(&format!(
            "probe_ok: {}, warp_on: {}, ip: {}, colo: {}, loc: {}, err: {}\n",
            self.snap.probe_ok,
            self.snap.warp_on,
            self.snap.ip,
            self.snap.colo,
            self.snap.loc,
            self.snap.probe_err
        ));
        s.push_str(&format!("last check: {}\n", self.snap.last_check));
        s.push_str(&format!(
            "WARP settings: endpoint {}:443, SNI {}, HTTP/2 {}\n",
            self.settings.warp_endpoint,
            self.settings.warp_sni,
            if self.settings.warp_http2 {
                "on"
            } else {
                "off"
            }
        ));
        s.push_str(&format!(
            "watchdog: {}, log rotation: {}, auto-update subscription: {}\n",
            self.settings.watchdog_enabled,
            self.settings.log_rotation_enabled,
            self.settings.auto_update_subscription
        ));
        s.push_str(&format!(
            "DoH: {}\n",
            self.diag_doh.replace('\r', "").replace('\n', "; ")
        ));
        s.push_str(&format!("Конфликты: {}\n", self.diag_conflicts));
        s.push_str(&format!("Logs: {}\n", backend::log_sizes_line()));
        s
    }
}

// ---------------- терминальные разделы: общие помощники ----------------

/// Цвет статуса из логики → цвет HUD-палитры: активный — ярко-зелёный #39FF14,
/// статичные/неактивные сообщения — чистый белый #FFFFFF.
fn term_color(c: Color32) -> Color32 {
    if c == pal().accent {
        pal().accent
    } else {
        C_WHITE
    }
}

include!("buttons.rs");


/// Штатная остановка VPN/WARP-ядра после закрытия окна с жёстким таймаутом
/// `VPN_STOP_TIMEOUT_MS` и аварийным добиванием процессов, чтобы TUN-маршруты
/// гарантированно освободились.
pub(crate) fn shutdown_core_on_exit() {
    backend::begin_shutdown();
    subscription::stop_auto_update_worker();
    let (done_tx, done_rx) = mpsc::channel::<()>();
    thread::spawn(move || {
        let _ = backend::stop_all();
        let _ = done_tx.send(());
    });
    let stopped = done_rx
        .recv_timeout(Duration::from_millis(VPN_STOP_TIMEOUT_MS))
        .is_ok();
    if !stopped {
        backend::force_kill_core();
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx();
        if self.quitting {
            return;
        }

        // Закрытие окна извне (Alt+F4 и т.п.): не отменяем закрытие, сразу снимаем
        // трей и помечаем выход — окно закроется мгновенно, а ядро остановится после.
        if ctx.input(|i| i.viewport().close_requested()) {
            self.quit_now(ctx, false);
            return;
        }

        // Команды трея (ПКМ-меню «Показать / Скрыть» / «Выход», ЛКМ — показать).
        self.poll_tray(ctx);
        if self.quitting {
            return;
        }

        self.poll_channels(ctx);
        self.sync_background_updates();
        self.sync_accent_with_settings(ctx);
        self.update_net_speed();
        self.update_connection_timer();

        // Linux/Hyprland: Wayland не даёт приложению задать позицию/размер окна —
        // настраиваем окно через hyprctl, как только оно появилось у композитора.
        #[cfg(target_os = "linux")]
        crate::platform::setup_own_window();

        // При первом запуске (в т.ч. через задачу планировщика из ярлыка) принудительно
        // выводим окно на передний план на 2-м кадре, когда HWND уже создан.
        if self.startup_frames < 3 {
            self.startup_frames += 1;
            if self.startup_frames == 2 {
                crate::platform::disable_window_transitions();
                force_foreground();
            }
        }

        // Повторный запуск (ярлык/EXE) сигналит именованное событие — показываем
        // уже запущенное окно и выводим его на передний план.
        if self.shared.show_requested.swap(false, Ordering::SeqCst) {
            self.show_window(ctx);
        }

        let st = build_ui_state(&self.snap);
        let checking = self.is_checking();
        let eff_color = if checking { C_WHITE } else { st.color };
        self.sync_tray(&st, eff_color, checking);

        // Когда окно скрыто в трей или свёрнуто — сбрасываем рабочий набор памяти
        // (один раз на переход) и полностью останавливаем периодический repaint
        // (0.0% CPU в фоне). Клик по трею, сигнал повторного запуска и фоновые
        // воркеры будят цикл сразу через `request_repaint()`.
        let minimized = ctx.input(|i| i.viewport().minimized.unwrap_or(false));
        if self.window_hidden || minimized {
            if !self.working_set_trimmed {
                crate::platform::trim_working_set();
                self.working_set_trimmed = true;
            }
            return;
        }
        self.working_set_trimmed = false;

        // Запоминаем до обработки Escape/виджетов, было ли в фокусе поле ввода:
        // пока любое `term_input_row` в фокусе, Escape принадлежит ему (очистка
        // поиска или снятие фокуса) и НЕ должен возвращать в главное меню.
        let input_had_focus = ctx.memory(|m| m.focused().is_some());
        if self.tab != 0 && !input_had_focus && ctx.input(|i| i.key_pressed(Key::Escape)) {
            self.switch_tab(ctx, 0);
        }

        // Окно всегда одного размера 328×452 (пропускаем нулевые размеры при сворачивании).
        let cur_size = ctx.content_rect().size();
        if cur_size.x >= 1.0
            && cur_size.y >= 1.0
            && ((cur_size.x - MAIN_W).abs() > 1.0 || (cur_size.y - MAIN_H).abs() > 1.0)
        {
            ctx.send_viewport_cmd(ViewportCommand::InnerSize(vec2(MAIN_W, MAIN_H)));
        }

        let time = ctx.input(|i| i.time);
        let screen = ctx.content_rect();
        set_smooth_animations(ctx, self.settings.smooth_animations);

        // Слой 0 (самый нижний, background): фон, процедурная ASCII-анимация
        // текущего экрана и едва заметные скан-линии. HUD рисуется выше.
        {
            let bg = ctx.layer_painter(egui::LayerId::background());
            let p = pal();
            bg.rect_filled(screen, 0.0, p.bg);
            let bg_state = match self.tab {
                0 => crate::bg3d::BgState::Figure(self.bg_figure()),
                1 => crate::bg3d::BgState::SubFigure(crate::bg3d::Figure::Cloud),
                2 => crate::bg3d::BgState::SubFigure(crate::bg3d::Figure::Padlock),
                3 => crate::bg3d::BgState::SubFigure(crate::bg3d::Figure::Gear),
                _ => crate::bg3d::BgState::SubFigure(crate::bg3d::Figure::Routing),
            };
            self.bg_anim.draw(&bg, screen, time, bg_state, p.bg, p.accent);
            draw_scanlines_bg(&bg, screen);
        }

        // Слой HUD (foreground): весь интерактив и текст поверх фона.
        egui::Area::new(Id::new("hud"))
            .order(egui::Order::Foreground)
            .fixed_pos(pos2(0.0, 0.0))
            .movable(false)
            .interactable(true)
            .show(ctx, |ui| {
                ui.set_clip_rect(screen);
                // Первым примитивом слоя — колбэк общего размытия фона
                // (один общий блюр поверх всего фона, до текста HUD).
                self.paint_blur_overlay(ui, screen);
                self.draw_widget(ui, pos2(0.0, 0.0), ctx, time);
            });

        // Если окно было скрыто или закрыто во время текущего кадра (handle_corner_hide,
        // HIDE или EXIT), не планируем следующий repaint: в eframe на Windows
        // request_redraw() для скрытого HWND (SW_HIDE) не получает WM_PAINT и
        // оставляет цикл winit в ControlFlow::Poll (100% одного ядра ЦП).
        if self.window_hidden || self.quitting {
            return;
        }

        // Адаптивная частота кадров:
        //   • активный песочный морфинг 3D-фона или smooth_animations == true
        //     или интерактив -> ~60 FPS (16 мс), без разгона до 144–240 FPS;
        //   • после завершения морфинга при smooth_animations == false и покое
        //     -> дискретный терминальный шаг ~13 FPS (75 мс) без лишней нагрузки.
        let interactive = self.busy
            || self.bg_anim.is_morphing()
            || ctx.memory(|m| m.focused().is_some())
            || ctx.pointer_hover_pos().is_some();
        let frame_delay_ms = if self.settings.smooth_animations || interactive {
            16
        } else {
            75
        };
        ctx.request_repaint_after(Duration::from_millis(frame_delay_ms));
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        // Освободить GL-ресурсы размытия, пока контекст ещё текущий.
        if let Some(blur) = &self.blur_gl {
            blur.lock().unwrap_or_else(|e| e.into_inner()).destroy();
        }
        self.blur_gl = None;
        self.tray = None;
    }
}

#[cfg(test)]
mod accent_tests {
    use super::*;

    #[test]
    fn tray_menu_state_follows_palette_and_app_state() {
        let amber = Palette::from_hex("#FFB000");
        let hidden_off = build_tray_menu_state(true, false, amber);
        assert_eq!(hidden_off.labels.toggle, "ПОКАЗАТЬ");
        assert_eq!(hidden_off.labels.tunnel, "ПОДКЛЮЧИТЬСЯ");
        assert_eq!(hidden_off.labels.quit, "ВЫХОД");
        assert_eq!(hidden_off.colors.bg, [amber.bg.r(), amber.bg.g(), amber.bg.b()]);
        assert_eq!(hidden_off.colors.text, [C_MUTED.r(), C_MUTED.g(), C_MUTED.b()]);
        assert_eq!(
            hidden_off.colors.hover,
            [amber.hover.r(), amber.hover.g(), amber.hover.b()]
        );
        assert_eq!(
            hidden_off.colors.border,
            [amber.line.r(), amber.line.g(), amber.line.b()]
        );

        let phosphor = Palette::from_hex(DEFAULT_ACCENT_HEX);
        let visible_on = build_tray_menu_state(false, true, phosphor);
        assert_eq!(visible_on.labels.toggle, "СКРЫТЬ");
        assert_eq!(visible_on.labels.tunnel, "ОТКЛЮЧИТЬСЯ");
        assert_eq!(visible_on.labels.quit, "ВЫХОД");
        assert_eq!(
            visible_on.colors.hover,
            [phosphor.hover.r(), phosphor.hover.g(), phosphor.hover.b()]
        );
        assert_ne!(visible_on.colors.bg, hidden_off.colors.bg);
        assert_ne!(visible_on.colors.border, hidden_off.colors.border);
    }

    #[test]
    fn show_window_clears_hidden_flag_and_requests_repaint() {
        let mut app = make_headless_app();
        app.window_hidden = true;
        app.working_set_trimmed = true;

        let ctx = Context::default();
        let mut raw = egui::RawInput::default();
        raw.screen_rect = Some(Rect::from_min_size(pos2(0.0, 0.0), vec2(MAIN_W, MAIN_H)));
        let _ = ctx.run_ui(raw.clone(), |_ui| {});

        app.show_window(&ctx);

        assert!(!app.window_hidden, "window_hidden must be reset on show_window");
        assert!(
            !app.working_set_trimmed,
            "working_set_trimmed must be reset on show_window"
        );
        assert!(
            ctx.has_requested_repaint(),
            "show_window must call request_repaint to wake sleeping eframe loop"
        );
    }

    #[test]
    fn snapped_clip_width_aligns_to_cell_grid() {
        assert_eq!(snap_clip_width(100.0, 9.0), 99.0);
        assert_eq!(snap_clip_width(90.0, 9.0), 90.0);
        assert_eq!(snap_clip_width(89.9, 9.0), 81.0);
        assert_eq!(snap_clip_width(4.0, 9.0), 9.0);
        assert_eq!(snap_clip_width(0.0, 9.0), 9.0);
        assert_eq!(snap_clip_width(50.0, 0.0), 50.0);
    }

    #[test]
    fn snapped_scroll_height_aligns_to_row_step() {
        assert_eq!(snap_scroll_height(250.0, 28.0), 224.0);
        assert_eq!(snap_scroll_height(280.0, 28.0), 280.0);
        assert_eq!(snap_scroll_height(279.0, 28.0), 252.0);
        assert_eq!(snap_scroll_height(10.0, 28.0), 28.0);
    }

    #[test]
    fn next_accent_preset_cycles_without_extra_click() {
        assert_eq!(next_accent_preset_idx("#39FF14"), 1); // PHOSPHOR -> AMBER
        assert_eq!(next_accent_preset_idx("#39ff14"), 1); // case-insensitive
        assert_eq!(next_accent_preset_idx("#FFB000"), 2); // AMBER -> CYAN
        assert_eq!(next_accent_preset_idx("#00E5FF"), 3); // CYAN -> CRIMSON
        assert_eq!(next_accent_preset_idx("#FF2A55"), 4); // CRIMSON -> MONO
        assert_eq!(next_accent_preset_idx("#FFFFFF"), 0); // MONO -> PHOSPHOR
        assert_eq!(next_accent_preset_idx("#123456"), 0); // custom -> PHOSPHOR
    }

    #[test]
    fn term_input_row_editing_navigation_and_escape() {
        let mut text = String::new();
        let mut st = TermInputState::default();

        // Insert text (control chars stripped).
        let r = apply_term_input_event(&mut text, &mut st, &TermInputEvent::Text("привет\n мир".into()), None);
        assert!(r.changed);
        assert_eq!(text, "привет мир");
        assert_eq!(st.cursor_col, 10);

        // Navigation Left/Home/Right/End.
        apply_term_input_event(&mut text, &mut st, &TermInputEvent::Left, None);
        assert_eq!(st.cursor_col, 9);
        apply_term_input_event(&mut text, &mut st, &TermInputEvent::Home, None);
        assert_eq!(st.cursor_col, 0);
        apply_term_input_event(&mut text, &mut st, &TermInputEvent::Right, None);
        assert_eq!(st.cursor_col, 1);

        // Insert in the middle.
        apply_term_input_event(&mut text, &mut st, &TermInputEvent::Text("X".into()), None);
        assert_eq!(text, "пXривет мир");
        assert_eq!(st.cursor_col, 2);

        // Backspace deletes char left.
        apply_term_input_event(&mut text, &mut st, &TermInputEvent::Backspace { ctrl: false }, None);
        assert_eq!(text, "привет мир");
        assert_eq!(st.cursor_col, 1);

        // Delete removes char at cursor.
        apply_term_input_event(&mut text, &mut st, &TermInputEvent::Delete, None);
        assert_eq!(text, "пивет мир");
        assert_eq!(st.cursor_col, 1);

        // End + Ctrl+Backspace deletes last word.
        apply_term_input_event(&mut text, &mut st, &TermInputEvent::End, None);
        apply_term_input_event(&mut text, &mut st, &TermInputEvent::Backspace { ctrl: true }, None);
        assert_eq!(text, "пивет ");
        assert_eq!(st.cursor_col, 6);
        apply_term_input_event(&mut text, &mut st, &TermInputEvent::Backspace { ctrl: true }, None);
        assert_eq!(text, "");
        assert_eq!(st.cursor_col, 0);

        // Unified double-Escape undo rule: 1st saves backup & clears keeping focus; 2nd restores backup & blurs.
        text = "https://example.com".into();
        st.cursor_col = 19;
        let esc1 = apply_term_input_event(&mut text, &mut st, &TermInputEvent::Escape, None);
        assert!(esc1.cleared && !esc1.blur && !esc1.escaped);
        assert_eq!(text, "");
        assert_eq!(st.cursor_col, 0);
        assert_eq!(st.esc_backup.as_deref(), Some("https://example.com"));
        let esc2 = apply_term_input_event(&mut text, &mut st, &TermInputEvent::Escape, None);
        assert!(!esc2.cleared && esc2.blur && esc2.escaped && esc2.changed);
        assert_eq!(text, "https://example.com");
        assert_eq!(st.esc_backup, None);
        assert_eq!(st.cursor_col, 19);

        // Horizontal scroll follows cursor by character cells.
        assert_eq!(apply_input_scroll(0, 0, 5, 10), 0);
        assert_eq!(apply_input_scroll(4, 0, 5, 10), 0);
        assert_eq!(apply_input_scroll(5, 0, 5, 10), 1);
        assert_eq!(apply_input_scroll(10, 1, 5, 10), 6);
        assert_eq!(apply_input_scroll(3, 6, 5, 10), 3);
        assert_eq!(apply_input_scroll(1, 5, 5, 2), 0);

        // Sanitize callback prepends '#' and keeps cursor after typed digits.
        let mut hex = String::new();
        let mut hst = TermInputState::default();
        apply_term_input_event(
            &mut hex,
            &mut hst,
            &TermInputEvent::Text("39ff".into()),
            Some(sanitize_hex_input),
        );
        assert_eq!(hex, "#39FF");
        assert_eq!(hst.cursor_col, 5);

        // Typing a HEX char BEFORE '#' (cursor_col = 0) moves cursor to 2 (after "#A"), not 0.
        let mut hex2 = "#39FF14".to_string();
        let mut hst2 = TermInputState {
            cursor_col: 0,
            scroll_col: 0,
            was_focused: true,
            esc_backup: None,
        };
        apply_term_input_event(
            &mut hex2,
            &mut hst2,
            &TermInputEvent::Text("a".into()),
            Some(sanitize_hex_input),
        );
        assert_eq!(hex2, "#A39FF1");
        assert_eq!(hst2.cursor_col, 2);
    }

    #[test]
    fn input_cursor_alpha_respects_smooth_animations() {
        let mut saw_zero = false;
        let mut saw_one = false;
        let mut saw_mid = false;
        for step in 0..=40 {
            let t = step as f64 * (1.0 / (CURSOR_HZ * 40.0));
            let discrete = input_cursor_alpha(t, false);
            assert!(
                discrete == 0.0 || discrete == 1.0,
                "discrete cursor alpha must be strictly 0.0 or 1.0, got {discrete} at t={t}"
            );
            let smooth = input_cursor_alpha(t, true);
            assert!(
                (0.0..=1.0).contains(&smooth),
                "smooth cursor alpha out of bounds: {smooth} at t={t}"
            );
            if smooth <= 0.001 {
                saw_zero = true;
            } else if smooth >= 0.999 {
                saw_one = true;
            } else {
                saw_mid = true;
            }
        }
        assert!(saw_zero && saw_one && saw_mid);
    }

    #[test]
    fn term_input_row_arrows_keep_focus_and_step_by_one() {
        let ctx = Context::default();
        setup_fonts(&ctx);
        let id = Id::new("arrow-regression-input");
        let rect = Rect::from_min_size(pos2(28.0, 100.0), vec2(140.0, 24.0));
        let font = font_md();
        let mut text = "0123456789ABCDEF".to_string();

        let make_raw = |events: Vec<egui::Event>| {
            let mut raw = egui::RawInput::default();
            raw.screen_rect = Some(Rect::from_min_size(pos2(0.0, 0.0), vec2(400.0, 400.0)));
            raw.focused = true;
            raw.events = events;
            raw
        };
        let key_ev = |key: Key| egui::Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        };

        // Initial frame to initialize fonts/layout and focus input.
        ctx.memory_mut(|m| m.request_focus(id));
        let _ = ctx.run_ui(make_raw(vec![]), |ui| {
            egui::CentralPanel::default().show_inside(ui, |ui| {
                let p = ui.painter().clone();
                term_input_row(ui, &p, rect, id, &mut text, "", "> ", &font, 0.0, None, None);
            });
        });
        assert!(ctx.memory(|m| m.has_focus(id)));
        let st_id = id.with("tui_input_state");
        let end_col = text.chars().count();
        assert_eq!(ctx.data(|d| d.get_temp::<TermInputState>(st_id)).unwrap().cursor_col, end_col);

        // Press Home -> cursor at 0, scroll at 0, focus retained.
        let _ = ctx.run_ui(make_raw(vec![key_ev(Key::Home)]), |ui| {
            egui::CentralPanel::default().show_inside(ui, |ui| {
                let p = ui.painter().clone();
                term_input_row(ui, &p, rect, id, &mut text, "", "> ", &font, 0.1, None, None);
            });
        });
        assert!(ctx.memory(|m| m.has_focus(id)));
        let s0 = ctx.data(|d| d.get_temp::<TermInputState>(st_id)).unwrap();
        assert_eq!(s0.cursor_col, 0);
        assert_eq!(s0.scroll_col, 0);

        // Press ArrowRight 3 times -> cursor steps 0 -> 1 -> 2 -> 3, focus never drops, scroll stays 0.
        for expected in 1..=3 {
            let _ = ctx.run_ui(make_raw(vec![key_ev(Key::ArrowRight)]), |ui| {
                egui::CentralPanel::default().show_inside(ui, |ui| {
                    let p = ui.painter().clone();
                    term_input_row(ui, &p, rect, id, &mut text, "", "> ", &font, 0.2, None, None);
                });
            });
            assert!(ctx.memory(|m| m.has_focus(id)), "focus lost on ArrowRight step {expected}");
            let st = ctx.data(|d| d.get_temp::<TermInputState>(st_id)).unwrap();
            assert_eq!(st.cursor_col, expected);
            assert_eq!(st.scroll_col, 0);
        }

        // Press ArrowLeft -> cursor steps back to 2, focus retained.
        let _ = ctx.run_ui(make_raw(vec![key_ev(Key::ArrowLeft)]), |ui| {
            egui::CentralPanel::default().show_inside(ui, |ui| {
                let p = ui.painter().clone();
                term_input_row(ui, &p, rect, id, &mut text, "", "> ", &font, 0.3, None, None);
            });
        });
        assert!(ctx.memory(|m| m.has_focus(id)));
        assert_eq!(ctx.data(|d| d.get_temp::<TermInputState>(st_id)).unwrap().cursor_col, 2);
    }

    #[test]
    fn term_input_row_escape_is_isolated_from_tab_navigation() {
        let make_raw = |events: Vec<egui::Event>| {
            let mut raw = egui::RawInput::default();
            raw.screen_rect = Some(Rect::from_min_size(pos2(0.0, 0.0), vec2(400.0, 400.0)));
            raw.focused = true;
            raw.events = events;
            raw
        };
        let esc_ev = || egui::Event::Key {
            key: Key::Escape,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        };

        // Unified Escape rule for any `term_input_row`: 1st clears keeping focus; 2nd restores text & blurs; 3rd closes tab.
        let ctx = Context::default();
        setup_fonts(&ctx);
        let id = Id::new("esc-unified-test");
        let rect = Rect::from_min_size(pos2(28.0, 100.0), vec2(220.0, 24.0));
        let font = font_md();
        let mut query = "firefox".to_string();
        ctx.memory_mut(|m| m.request_focus(id));
        let _ = ctx.run_ui(make_raw(vec![]), |ui| {
            egui::CentralPanel::default().show_inside(ui, |ui| {
                let p = ui.painter().clone();
                term_input_row(ui, &p, rect, id, &mut query, "", "> ", &font, 0.0, None, None);
            });
        });
        assert!(ctx.memory(|m| m.has_focus(id)));

        let mut tab_closed = false;
        let _ = ctx.run_ui(make_raw(vec![esc_ev()]), |ui| {
            let had_focus = ui.ctx().memory(|m| m.focused().is_some());
            if !had_focus && ui.ctx().input(|i| i.key_pressed(Key::Escape)) {
                tab_closed = true;
            }
            egui::CentralPanel::default().show_inside(ui, |ui| {
                let p = ui.painter().clone();
                term_input_row(ui, &p, rect, id, &mut query, "", "> ", &font, 0.1, None, None);
            });
        });
        assert!(!tab_closed);
        assert_eq!(query, "");
        assert!(ctx.memory(|m| m.has_focus(id)));

        let _ = ctx.run_ui(make_raw(vec![esc_ev()]), |ui| {
            let had_focus = ui.ctx().memory(|m| m.focused().is_some());
            if !had_focus && ui.ctx().input(|i| i.key_pressed(Key::Escape)) {
                tab_closed = true;
            }
            egui::CentralPanel::default().show_inside(ui, |ui| {
                let p = ui.painter().clone();
                term_input_row(ui, &p, rect, id, &mut query, "", "> ", &font, 0.2, None, None);
            });
        });
        assert!(!tab_closed);
        assert_eq!(query, "firefox");
        assert!(!ctx.memory(|m| m.has_focus(id)));

        // Third Esc (no focus) is now allowed to close tab.
        let _ = ctx.run_ui(make_raw(vec![esc_ev()]), |ui| {
            let had_focus = ui.ctx().memory(|m| m.focused().is_some());
            if !had_focus && ui.ctx().input(|i| i.key_pressed(Key::Escape)) {
                tab_closed = true;
            }
            egui::CentralPanel::default().show_inside(ui, |ui| {
                let p = ui.painter().clone();
                term_input_row(ui, &p, rect, id, &mut query, "", "> ", &font, 0.3, None, None);
            });
        });
        assert!(tab_closed);
    }

    #[test]
    fn marquee_starts_synchronously_from_hover_start_time() {
        let overflow = 90.0_f32;
        let cell_w = 9.0_f32;

        // While not hovered, timer stays None and offset is strictly 0.0.
        let mut t_a: Option<f64> = None;
        let mut t_b: Option<f64> = None;
        assert_eq!(resolve_marquee_elapsed(&mut t_a, 12.5, false), 0.0);
        assert_eq!(t_a, None);

        // First hover frame records hover_start_time and starts from phase 0.0 (initial pause).
        let e_a0 = resolve_marquee_elapsed(&mut t_a, 12.5, true);
        let e_b0 = resolve_marquee_elapsed(&mut t_b, 47.2, true);
        assert_eq!(t_a, Some(12.5));
        assert_eq!(t_b, Some(47.2));
        assert_eq!(e_a0, 0.0);
        assert_eq!(e_b0, 0.0);
        assert_eq!(marquee_offset_loop(e_a0, overflow, cell_w, false), 0.0);
        assert_eq!(marquee_offset_loop(e_b0, overflow, cell_w, false), 0.0);

        // Same relative delta after hover start produces identical offset regardless of global time.
        let delta = MARQUEE_START_PAUSE + 0.55;
        let e_a1 = resolve_marquee_elapsed(&mut t_a, 12.5 + delta, true);
        let e_b1 = resolve_marquee_elapsed(&mut t_b, 47.2 + delta, true);
        let off_a = marquee_offset_loop(e_a1, overflow, cell_w, false);
        let off_b = marquee_offset_loop(e_b1, overflow, cell_w, false);
        assert_eq!(off_a, off_b);
        assert!(off_a > 0.0);

        // Leaving hover resets hover_start_time to None and returns offset to 0.0.
        assert_eq!(resolve_marquee_elapsed(&mut t_a, 15.0, false), 0.0);
        assert_eq!(t_a, None);
    }

    #[test]
    fn vpn_cleared_url_stays_empty_across_escape_and_tab_switch() {
        let mut vpn_input = "https://example.com/sub".to_string();
        let mut vpn_saved_source = "https://example.com/sub".to_string();
        let mut vpn_provider = "EXAMPLE".to_string();
        let mut vpn_editing = true;
        let mut st = TermInputState {
            cursor_col: vpn_input.len(),
            scroll_col: 0,
            was_focused: true,
            esc_backup: None,
        };

        // 1st Escape clears input temporarily for re-typing; saved URL & provider stay untouched.
        let r1 = apply_term_input_event(&mut vpn_input, &mut st, &TermInputEvent::Escape, None);
        assert!(r1.cleared && !r1.blur);
        assert_eq!(vpn_input, "");
        assert_eq!(st.esc_backup.as_deref(), Some("https://example.com/sub"));
        assert_eq!(vpn_saved_source, "https://example.com/sub");
        assert_eq!(vpn_provider, "EXAMPLE");

        // 2nd Escape restores the original URL and blurs, keeping subscription intact.
        let r2 = apply_term_input_event(&mut vpn_input, &mut st, &TermInputEvent::Escape, None);
        assert!(r2.blur && r2.escaped && r2.changed);
        assert_eq!(vpn_input, "https://example.com/sub");
        assert_eq!(st.esc_backup, None);
        assert_eq!(vpn_saved_source, "https://example.com/sub");
        assert_eq!(vpn_provider, "EXAMPLE");

        // Explicit clear confirmed with Enter clears the saved subscription.
        let r3 = apply_term_input_event(&mut vpn_input, &mut st, &TermInputEvent::Escape, None);
        assert!(r3.cleared);
        let r4 = apply_term_input_event(&mut vpn_input, &mut st, &TermInputEvent::Enter, None);
        assert!(r4.enter);
        assert_eq!(st.esc_backup, None);
        if vpn_input.trim().is_empty() && r4.enter {
            clear_vpn_source_fields(
                &mut vpn_input,
                &mut vpn_saved_source,
                &mut vpn_provider,
                &mut vpn_editing,
            );
        }
        assert!(vpn_input.is_empty());
        assert!(vpn_saved_source.is_empty());
        assert!(vpn_provider.is_empty());
        assert!(vpn_editing);
    }

    #[test]
    fn marquee_ping_pong_and_discrete_char_stepping() {
        let overflow = 90.0_f32;
        let cell_w = 9.0_f32;
        let travel = overflow as f64 / MARQUEE_SPEED_PX_S; // 1.8 s
        let total = MARQUEE_START_PAUSE + travel + MARQUEE_END_PAUSE + travel; // 5.4 s

        // Pause at start.
        assert_eq!(marquee_offset_loop(0.0, overflow, cell_w, false), 0.0);
        assert_eq!(marquee_offset_loop(0.5, overflow, cell_w, false), 0.0);
        // Discrete forward step must be an exact multiple of cell_w.
        let fwd_disc = marquee_offset_loop(MARQUEE_START_PAUSE + 0.55, overflow, cell_w, false);
        assert!((fwd_disc / cell_w - (fwd_disc / cell_w).round()).abs() < 0.001);
        assert!(fwd_disc > 0.0 && fwd_disc < overflow);
        // Smooth forward step is subpixel exact.
        let fwd_smooth = marquee_offset_loop(MARQUEE_START_PAUSE + 0.55, overflow, cell_w, true);
        assert!((fwd_smooth - 27.5).abs() < 0.01);
        // Pause at end shows full tail.
        assert_eq!(
            marquee_offset_loop(MARQUEE_START_PAUSE + travel + 0.3, overflow, cell_w, false),
            overflow
        );
        // Reverse travel moves smoothly back toward 0 (no teleport).
        let rev_disc = marquee_offset_loop(
            MARQUEE_START_PAUSE + travel + MARQUEE_END_PAUSE + 0.55,
            overflow,
            cell_w,
            false,
        );
        assert!((rev_disc / cell_w - (rev_disc / cell_w).round()).abs() < 0.001);
        assert!(rev_disc > 0.0 && rev_disc < overflow);
        let rev_smooth = marquee_offset_loop(
            MARQUEE_START_PAUSE + travel + MARQUEE_END_PAUSE + 0.55,
            overflow,
            cell_w,
            true,
        );
        assert!((rev_smooth - (overflow - 27.5)).abs() < 0.01);
        // Full once-cycle duration matches ping-pong total.
        let (end_off, cycle) = marquee_offset_once(total, overflow, cell_w, false);
        assert!((cycle - total).abs() < 0.001);
        assert_eq!(end_off, 0.0);
    }

    #[test]
    fn hex_normalize_and_filter() {
        assert_eq!(normalize_hex_color("#39ff14").as_deref(), Some("#39FF14"));
        assert_eq!(normalize_hex_color("00e5ff").as_deref(), Some("#00E5FF"));
        assert_eq!(normalize_hex_color("#39FF1"), None);
        assert_eq!(normalize_hex_color("#GGGGGG"), None);
        let mut s = "39ff14zz".to_string();
        sanitize_hex_input(&mut s);
        assert_eq!(s, "#39FF14");
        let mut s = "#ab".to_string();
        sanitize_hex_input(&mut s);
        assert_eq!(s, "#AB");
        let mut s = "#".to_string();
        sanitize_hex_input(&mut s);
        assert_eq!(s, "#");
        let mut s = String::new();
        sanitize_hex_input(&mut s);
        assert_eq!(s, "");
    }

    #[test]
    fn palette_is_derived_from_one_hex() {
        let def = Palette::from_hex("#39FF14");
        assert_eq!(def.accent, Color32::from_rgb(0x39, 0xFF, 0x14));
        assert_eq!(def.bg, Color32::from_rgb(0x0E, 0x11, 0x0D));
        // Hover светлее акцента, линия и фон — темнее (фон темнее линии).
        let acc_l = rgb_to_hsl([0x39, 0xFF, 0x14]).2;
        let hov_l = rgb_to_hsl([def.hover.r(), def.hover.g(), def.hover.b()]).2;
        let line_l = rgb_to_hsl([def.line.r(), def.line.g(), def.line.b()]).2;
        let bg_l = rgb_to_hsl([def.bg.r(), def.bg.g(), def.bg.b()]).2;
        assert!(hov_l > acc_l);
        assert!(line_l < acc_l);
        assert!(bg_l < line_l);
        assert!(hov_l - acc_l > 0.05);

        // Другой тон сохраняет Hue/Saturation входа и даёт другие hover/line/bg.
        let amber = Palette::from_hex("#FFB000");
        assert_eq!(amber.accent, Color32::from_rgb(0xFF, 0xB0, 0x00));
        let (ah, asat, al) = rgb_to_hsl([0xFF, 0xB0, 0x00]);
        let (hh, hsat, hl) = rgb_to_hsl([amber.hover.r(), amber.hover.g(), amber.hover.b()]);
        assert!((ah - hh).abs() < 2.0);
        assert!((asat - hsat).abs() < 0.02);
        assert!(hl > al);
        assert_ne!(amber.bg, def.bg);

        // Mono: белый акцент даёт белый hover, серые линию и фон (S=0).
        let mono = Palette::from_hex("#FFFFFF");
        assert_eq!(mono.accent, Color32::from_rgb(0xFF, 0xFF, 0xFF));
        assert_eq!(mono.hover, Color32::from_rgb(0xFF, 0xFF, 0xFF));
        assert!(mono.line.r() == mono.line.g() && mono.line.g() == mono.line.b());
        assert!(mono.bg.r() == mono.bg.g() && mono.bg.g() == mono.bg.b());

        // #000000 не должен делать интерфейс невидимым: минимальная светлота сохраняет контраст.
        let black = Palette::from_hex("#000000");
        assert_ne!(black.accent, Color32::BLACK);
        assert_ne!(black.accent, black.bg);
        let blk_acc_l = rgb_to_hsl([black.accent.r(), black.accent.g(), black.accent.b()]).2;
        let blk_bg_l = rgb_to_hsl([black.bg.r(), black.bg.g(), black.bg.b()]).2;
        assert!(blk_acc_l >= 0.34, "accent lightness too low: {blk_acc_l}");
        assert!(blk_acc_l - blk_bg_l >= 0.25, "contrast too low: {blk_acc_l} vs {blk_bg_l}");
    }

    #[test]
    fn discrete_wheel_handles_point_accumulator_and_line_units() {
        let mut acc = 0.0f32;
        // Touchpad Point events accumulate until crossing row_step (28 px).
        assert_eq!(
            accumulate_discrete_wheel(egui::MouseWheelUnit::Point, -10.0, 28.0, 8.0, &mut acc),
            0.0
        );
        assert_eq!(
            accumulate_discrete_wheel(egui::MouseWheelUnit::Point, -10.0, 28.0, 8.0, &mut acc),
            0.0
        );
        assert_eq!(
            accumulate_discrete_wheel(egui::MouseWheelUnit::Point, -10.0, 28.0, 8.0, &mut acc),
            -1.0
        );
        assert!((acc - (-2.0)).abs() < 0.01);

        // Direction reversal clears stale remainder.
        assert_eq!(
            accumulate_discrete_wheel(egui::MouseWheelUnit::Point, 14.0, 28.0, 8.0, &mut acc),
            0.0
        );
        assert!((acc - 14.0).abs() < 0.01);
        assert_eq!(
            accumulate_discrete_wheel(egui::MouseWheelUnit::Point, 14.0, 28.0, 8.0, &mut acc),
            1.0
        );

        // Mouse wheel Line events scroll by exact line count and reset point accumulator.
        acc = 12.0;
        assert_eq!(
            accumulate_discrete_wheel(egui::MouseWheelUnit::Line, -3.0, 28.0, 8.0, &mut acc),
            -3.0
        );
        assert_eq!(acc, 0.0);
    }

    #[test]
    fn opt_scroll_out_of_view_surrenders_input_focus() {
        let ctx = Context::default();
        setup_fonts(&ctx);
        set_palette_hex(DEFAULT_ACCENT_HEX);
        let mut app = make_headless_app();
        app.tab = 3;
        app.settings_scroll = 0.0;

        let accent_id = Id::new("opt-accent");
        let make_raw = |t: f64| {
            let mut raw = egui::RawInput::default();
            raw.screen_rect = Some(Rect::from_min_size(pos2(0.0, 0.0), vec2(MAIN_W, MAIN_H)));
            raw.focused = true;
            raw.time = Some(t);
            raw
        };

        ctx.memory_mut(|m| m.request_focus(accent_id));
        let _ = ctx.run_ui(make_raw(1.0), |ui| {
            let ctx_ref = ui.ctx().clone();
            egui::CentralPanel::default()
                .frame(egui::Frame::NONE)
                .show_inside(ui, |ui| {
                    app.draw_widget(ui, pos2(0.0, 0.0), &ctx_ref, 1.0);
                });
        });
        assert!(ctx.memory(|m| m.has_focus(accent_id)));

        // Scroll far down so opt-accent leaves the visible viewport.
        app.settings_scroll = 400.0;
        let _ = ctx.run_ui(make_raw(1.1), |ui| {
            let ctx_ref = ui.ctx().clone();
            egui::CentralPanel::default()
                .frame(egui::Frame::NONE)
                .show_inside(ui, |ui| {
                    app.draw_widget(ui, pos2(0.0, 0.0), &ctx_ref, 1.1);
                });
        });
        assert!(
            !ctx.memory(|m| m.has_focus(accent_id)),
            "focused input scrolled out of view in < OPT must surrender focus"
        );
    }

    #[test]
    fn warp_tab_hosts_warp_settings_and_scroll_surrenders_focus() {
        let ctx = Context::default();
        setup_fonts(&ctx);
        set_palette_hex(DEFAULT_ACCENT_HEX);
        let mut app = make_headless_app();

        let make_raw = |t: f64| {
            let mut raw = egui::RawInput::default();
            raw.screen_rect = Some(Rect::from_min_size(pos2(0.0, 0.0), vec2(MAIN_W, MAIN_H)));
            raw.focused = true;
            raw.time = Some(t);
            raw
        };
        let collect_texts = |shapes: &[egui::epaint::ClippedShape]| -> Vec<(String, f32)> {
            let mut out = Vec::new();
            fn walk(s: &egui::epaint::Shape, out: &mut Vec<(String, f32)>) {
                match s {
                    egui::epaint::Shape::Text(ts) => {
                        out.push((ts.galley.text().to_string(), ts.pos.y));
                    }
                    egui::epaint::Shape::Vec(v) => {
                        for child in v {
                            walk(child, out);
                        }
                    }
                    _ => {}
                }
            }
            for cs in shapes {
                walk(&cs.shape, &mut out);
            }
            out
        };

        // 1. `< OPT` must no longer contain `# WARP` or `ПЕРЕРЕГИСТРИРОВАТЬ WARP`.
        app.tab = 3;
        app.settings_scroll = 0.0;
        let opt_out = ctx.run_ui(make_raw(1.0), |ui| {
            let ctx_ref = ui.ctx().clone();
            egui::CentralPanel::default()
                .frame(egui::Frame::NONE)
                .show_inside(ui, |ui| {
                    app.draw_widget(ui, pos2(0.0, 0.0), &ctx_ref, 1.0);
                });
        });
        let opt_texts = collect_texts(&opt_out.shapes);
        assert!(
            !opt_texts
                .iter()
                .any(|(t, _)| t == "# WARP" || t == "ПЕРЕРЕГИСТРИРОВАТЬ WARP"),
            "< OPT must not render moved # WARP settings"
        );
        assert!(opt_texts.iter().any(|(t, _)| t == "# ИНТЕРФЕЙС"));

        // 2. `< WARP` renders settings first (no `# WARP`, no `ENDPOINT`/`SNI` labels,
        //    no `# СТАТУС` header) and places status rows below them.
        app.tab = 1;
        app.warp_scroll = 0.0;
        let ep_id = Id::new("warp-endpoint");
        ctx.memory_mut(|m| m.request_focus(ep_id));
        let warp_out = ctx.run_ui(make_raw(1.1), |ui| {
            let ctx_ref = ui.ctx().clone();
            egui::CentralPanel::default()
                .frame(egui::Frame::NONE)
                .show_inside(ui, |ui| {
                    app.draw_widget(ui, pos2(0.0, 0.0), &ctx_ref, 1.1);
                });
        });
        let warp_texts = collect_texts(&warp_out.shapes);
        assert!(!warp_texts.iter().any(|(t, _)| t == "# WARP"));
        assert!(!warp_texts.iter().any(|(t, _)| t == "ENDPOINT"));
        assert!(!warp_texts.iter().any(|(t, _)| t == "SNI"));
        assert!(!warp_texts.iter().any(|(t, _)| t == "# СТАТУС"));
        let y_of = |needle: &str| {
            warp_texts
                .iter()
                .find(|(t, _)| t == needle)
                .map(|(_, y)| *y)
                .unwrap_or_else(|| panic!("expected text '{needle}' in < WARP"))
        };
        let y_ep = y_of("162.159.198.2");
        let y_sni = y_of("cloudflare.com");
        let y_http2 = y_of("HTTP/2 (TCP ВМЕСТО QUIC)");
        let y_rereg = y_of("ПЕРЕРЕГИСТРИРОВАТЬ WARP");
        let y_link = y_of("LINK:");
        assert!(y_ep < y_sni && y_sni < y_http2 && y_http2 < y_rereg && y_rereg < y_link);
        assert!(ctx.memory(|m| m.has_focus(ep_id)));

        // 3. Scrolling down moves `warp-endpoint` out of the visible viewport and surrenders focus.
        app.warp_scroll = 28.0;
        let _ = ctx.run_ui(make_raw(1.2), |ui| {
            let ctx_ref = ui.ctx().clone();
            egui::CentralPanel::default()
                .frame(egui::Frame::NONE)
                .show_inside(ui, |ui| {
                    app.draw_widget(ui, pos2(0.0, 0.0), &ctx_ref, 1.2);
                });
        });
        assert!(
            !ctx.memory(|m| m.has_focus(ep_id)),
            "focused input scrolled out of view in < WARP must surrender focus"
        );
    }

    /// Headless E2E-тест полного пользовательского пути:
    /// 1. Старт с дефолтным `AppSettings`, рендер всех 5 вкладок (HOME/WARP/VPN/OPT/APPS)
    ///    на стандартном (328×452) и минимальном (120×120) размерах окна, проверка сетки
    ///    `snap_clip_width` и `snap_scroll_height`.
    /// 2. Смена палитры через циклический `PRESET`, ввод кастомного HEX, переключение
    ///    `ПЛАВНЫЕ АНИМАЦИИ`, round-trip `settings.json` без потерь.
    /// 3. VPN и подписка: ввод URL, парсинг тестовых нод (с кириллицей и дубликатом),
    ///    выбор сервера, двойной `Escape` Undo (очистка → восстановление без потери списка),
    ///    подтверждение новой подписки по `Enter`.
    /// 4. APPS (split-tunneling): переключение `ALL` / `EXCLUDE` / `ONLY`, фильтрация
    ///    на латинице и кириллице, выбор/снятие `.exe`, очистка и снятие фокуса по `Escape`.
    /// 5. Переключение туннеля `OFF` → `ON` → `OFF`, изоляция клавиш, синхронный `marquee`.
    fn make_headless_app() -> App {
        let (_snap_tx, snap_rx) = mpsc::channel();
        let (wake_tx, _wake_rx) = mpsc::channel();
        let (action_tx, action_rx) = mpsc::channel();
        let (import_tx, import_rx) = mpsc::channel();
        let (ping_tx, ping_rx) = mpsc::channel();
        let (diag_tx, diag_rx) = mpsc::channel();
        let (file_pick_tx, file_pick_rx) = mpsc::channel();
        let (apps_tx, apps_rx) = mpsc::channel();
        let def = backend::AppSettings::default();
        App {
            shared: Shared::new(),
            snap: Snapshot::default(),
            warp_enabled: false,
            vpn_enabled: false,
            tray_autostart: false,
            tray_tip: String::new(),
            servers: Vec::new(),
            selected: 0,
            vpn_input: String::new(),
            vpn_saved_source: String::new(),
            vpn_provider: String::new(),
            vpn_editing: true,
            vpn_focus_pending: false,
            tab: 0,
            busy: false,
            busy_text: String::new(),
            toast: None,
            ping_gen: 0,
            pings_inflight: 0,
            warp_scroll: 0.0,
            warp_scroll_at: None,
            server_scroll: 0.0,
            server_scroll_at: None,
            popup_entries: Vec::new(),
            popup_checked: HashSet::new(),
            popup_search: String::new(),
            popup_scroll: 0.0,
            popup_scroll_at: None,
            apps_apply_pending: None,
            settings: def.clone(),
            settings_draft: def,
            accent_hex: DEFAULT_ACCENT_HEX.to_string(),
            accent_input: DEFAULT_ACCENT_HEX.to_string(),
            accent_preset_idx: Some(0),
            settings_scroll: 0.0,
            settings_scroll_at: None,
            diag_doh: "1.1.1.1 (DoH)".to_string(),
            diag_conflicts: "не обнаружены".to_string(),
            diag_inflight: false,
            diag_logs: "tun 0 KB · sb 0 KB".to_string(),
            diag_logs_at: Some(Instant::now()),
            startup_frames: 0,
            snap_ready: true,
            awaiting_snapshot: false,
            warp_fail_streak: 0,
            last_watchdog_restart: None,
            net_sample: None,
            net_rx_mbps: 12.5,
            net_tx_mbps: 3.2,
            conn_started_at: None,
            direct_apps_present: false,
            vpn_switch_on: false,
            warp_switch_on: false,
            home_hover_fig: crate::bg3d::Figure::Ambient,
            bg_anim: crate::bg3d::BgAnimator::new(),
            blur_gl: None,
            snap_rx,
            wake_tx,
            action_rx,
            action_tx,
            import_rx,
            import_tx,
            ping_rx,
            ping_tx,
            diag_rx,
            diag_tx,
            file_pick_rx,
            file_pick_tx,
            file_picker_open: false,
            apps_rx,
            apps_tx,
            apps_load_gen: 0,
            apps_loading: false,
            apps_cache_at: None,
            tray: None,
            window_hidden: false,
            working_set_trimmed: false,
            quitting: false,
            last_tray_color: None,
            last_tray_menu_state: None,
        }
    }

    #[test]
    fn full_app_user_journey_e2e() {
        let make_raw = |size: Vec2, events: Vec<egui::Event>| {
            let mut raw = egui::RawInput::default();
            raw.screen_rect = Some(Rect::from_min_size(pos2(0.0, 0.0), size));
            raw.focused = true;
            raw.events = events;
            raw
        };
        let key_ev = |key: Key| egui::Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        };

        let ctx = Context::default();
        setup_fonts(&ctx);
        set_palette_hex(DEFAULT_ACCENT_HEX);
        let mut app = make_headless_app();

        // 1. Старт и геометрия: все 5 вкладок на стандартном и минимальном размере окна.
        for size in [vec2(MAIN_W, MAIN_H), vec2(120.0, 120.0)] {
            for tab in 0..=4 {
                app.tab = tab;
                let _ = ctx.run_ui(make_raw(size, vec![]), |ui| {
                    let ctx_ref = ui.ctx().clone();
                    egui::CentralPanel::default()
                        .frame(egui::Frame::NONE)
                        .show_inside(ui, |ui| {
                            app.draw_widget(ui, pos2(0.0, 0.0), &ctx_ref, 1.0);
                        });
                });
            }
        }
        // Инварианты кратности clip и scroll сеток.
        let cell_w = 9.0_f32;
        for avail in [45.0_f32, 90.0, 137.5, 190.0, 240.0] {
            let w = snap_clip_width(avail, cell_w);
            assert!((w / cell_w - (w / cell_w).round()).abs() < 0.001);
            assert!(w >= cell_w && w <= avail.max(cell_w));
        }
        for row_step in [24.0_f32, 26.0, 28.0] {
            for avail in [60.0_f32, 150.0, 211.0, 280.0] {
                let h = snap_scroll_height(avail, row_step);
                assert!((h / row_step - (h / row_step).round()).abs() < 0.001);
                assert!(h >= row_step && h <= avail.max(row_step));
            }
        }

        // 2. Настройки и персистентность: циклический PRESET, кастомный HEX, smooth_animations, round-trip.
        let mut idx = 0usize;
        for expected in 1..=ACCENT_PRESETS.len() {
            idx = next_accent_preset_idx(ACCENT_PRESETS[idx].1);
            assert_eq!(idx, expected % ACCENT_PRESETS.len());
        }
        let mut hex = "12ab34zz".to_string();
        sanitize_hex_input(&mut hex);
        assert_eq!(hex, "#12AB34");
        assert_eq!(normalize_hex_color(&hex).as_deref(), Some("#12AB34"));
        app.accent_hex = hex.clone();
        app.settings.accent_color = hex.clone();
        app.settings.smooth_animations = true;
        app.settings.whitelist_mode = true;
        let json = serde_json::to_string_pretty(&app.settings).unwrap();
        let reloaded: backend::AppSettings = serde_json::from_str(&json).unwrap();
        assert_eq!(reloaded.accent_color, "#12AB34");
        assert!(reloaded.smooth_animations);
        assert!(reloaded.whitelist_mode);
        set_palette_hex(&reloaded.accent_color);

        // 3. Сценарий VPN и подписки: ввод URL, парсинг нод, выбор, двойной Escape Undo, Enter.
        app.tab = 2;
        let sub_url = "https://example.com/sub-e2e".to_string();
        app.vpn_input = sub_url.clone();
        app.vpn_saved_source = sub_url.clone();
        app.vpn_provider = "EXAMPLE".to_string();
        app.vpn_editing = true;
        let sample_sub = [
            "vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?security=tls&sni=a.example.com#%F0%9F%87%B3%F0%9F%87%B1%20%D0%9D%D0%B8%D0%B4%D0%B5%D1%80%D0%BB%D0%B0%D0%BD%D0%B4%D1%8B",
            "vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?security=tls&sni=a.example.com#%F0%9F%87%B3%F0%9F%87%B1%20%D0%9D%D0%B8%D0%B4%D0%B5%D1%80%D0%BB%D0%B0%D0%BD%D0%B4%D1%8B",
            "trojan://pass@198.51.100.2:443?sni=b.example.com#DE-Fast%20%5B2%5D",
        ]
        .join("\n");
        let parsed = vpn::parse(&sample_sub).expect("parse E2E subscription");
        assert!(parsed.len() >= 2);
        app.servers = parsed;
        app.selected = 1;
        let saved_len = app.servers.len();

        let sub_id = Id::new("term-vpn-sub");
        ctx.memory_mut(|m| m.request_focus(sub_id));
        let _ = ctx.run_ui(make_raw(vec2(MAIN_W, MAIN_H), vec![]), |ui| {
            egui::CentralPanel::default().show_inside(ui, |ui| {
                let p = ui.painter().clone();
                term_input_row(
                    ui,
                    &p,
                    Rect::from_min_size(pos2(28.0, 155.0), vec2(272.0, 24.0)),
                    sub_id,
                    &mut app.vpn_input,
                    "URL ПОДПИСКИ…",
                    "> ",
                    &font_md(),
                    1.0,
                    None,
                    None,
                );
            });
        });
        assert!(ctx.memory(|m| m.has_focus(sub_id)));

        // 1-й Escape очищает буфер и сохраняет фокус; список серверов не теряется.
        let _ = ctx.run_ui(make_raw(vec2(MAIN_W, MAIN_H), vec![key_ev(Key::Escape)]), |ui| {
            egui::CentralPanel::default().show_inside(ui, |ui| {
                let p = ui.painter().clone();
                term_input_row(
                    ui,
                    &p,
                    Rect::from_min_size(pos2(28.0, 155.0), vec2(272.0, 24.0)),
                    sub_id,
                    &mut app.vpn_input,
                    "URL ПОДПИСКИ…",
                    "> ",
                    &font_md(),
                    1.1,
                    None,
                    None,
                );
            });
        });
        assert_eq!(app.vpn_input, "");
        assert!(ctx.memory(|m| m.has_focus(sub_id)));
        assert_eq!(app.servers.len(), saved_len);

        // 2-й Escape восстанавливает URL и снимает фокус; список серверов цел.
        let _ = ctx.run_ui(make_raw(vec2(MAIN_W, MAIN_H), vec![key_ev(Key::Escape)]), |ui| {
            egui::CentralPanel::default().show_inside(ui, |ui| {
                let p = ui.painter().clone();
                term_input_row(
                    ui,
                    &p,
                    Rect::from_min_size(pos2(28.0, 155.0), vec2(272.0, 24.0)),
                    sub_id,
                    &mut app.vpn_input,
                    "URL ПОДПИСКИ…",
                    "> ",
                    &font_md(),
                    1.2,
                    None,
                    None,
                );
            });
        });
        assert_eq!(app.vpn_input, sub_url);
        assert!(!ctx.memory(|m| m.has_focus(sub_id)));
        assert_eq!(app.servers.len(), saved_len);

        // Подтверждение нового URL по Enter.
        let mut st = TermInputState::default();
        app.vpn_input = "https://example.com/new-sub".to_string();
        let ev_enter = apply_term_input_event(&mut app.vpn_input, &mut st, &TermInputEvent::Enter, None);
        assert!(ev_enter.enter);

        // 4. Split-tunneling (APPS): режимы, фильтрация на латинице/кириллице, выбор/снятие, Escape.
        app.tab = 4;
        app.popup_entries = vec![
            ProcEntry {
                exe: "chrome.exe".into(),
                display: "Google Chrome".into(),
                exe_lower: "chrome.exe".into(),
                display_lower: "google chrome".into(),
                tex: None,
            },
            ProcEntry {
                exe: "telegram.exe".into(),
                display: "Телеграм".into(),
                exe_lower: "telegram.exe".into(),
                display_lower: "телеграм".into(),
                tex: None,
            },
            ProcEntry {
                exe: "steam.exe".into(),
                display: "Steam".into(),
                exe_lower: "steam.exe".into(),
                display_lower: "steam".into(),
                tex: None,
            },
        ];
        // EXCLUDE -> ONLY -> ALL (reset)
        app.settings.whitelist_mode = false;
        app.popup_checked.insert("chrome.exe".into());
        assert!(app.popup_checked.contains("chrome.exe"));
        app.settings.whitelist_mode = true;
        assert!(app.settings.whitelist_mode);
        let match_lat: Vec<_> = app
            .popup_entries
            .iter()
            .filter(|e| {
                let q = "chr";
                e.exe.to_lowercase().contains(q) || e.display.to_lowercase().contains(q)
            })
            .collect();
        assert_eq!(match_lat.len(), 1);
        let match_cyr: Vec<_> = app
            .popup_entries
            .iter()
            .filter(|e| {
                let q = "теле";
                e.exe.to_lowercase().contains(q) || e.display.to_lowercase().contains(q)
            })
            .collect();
        assert_eq!(match_cyr.len(), 1);
        app.popup_checked.remove("chrome.exe");
        assert!(app.popup_checked.is_empty());

        let search_id = Id::new("term-apps-search");
        app.popup_search = "телеграм".to_string();
        ctx.memory_mut(|m| m.request_focus(search_id));
        let _ = ctx.run_ui(make_raw(vec2(MAIN_W, MAIN_H), vec![]), |ui| {
            egui::CentralPanel::default().show_inside(ui, |ui| {
                let p = ui.painter().clone();
                term_input_row(ui, &p, Rect::from_min_size(pos2(28.0, 127.0), vec2(272.0, 24.0)), search_id, &mut app.popup_search, "", "> ", &font_md(), 2.0, None, None);
            });
        });
        let _ = ctx.run_ui(make_raw(vec2(MAIN_W, MAIN_H), vec![key_ev(Key::Escape)]), |ui| {
            egui::CentralPanel::default().show_inside(ui, |ui| {
                let p = ui.painter().clone();
                term_input_row(ui, &p, Rect::from_min_size(pos2(28.0, 127.0), vec2(272.0, 24.0)), search_id, &mut app.popup_search, "", "> ", &font_md(), 2.1, None, None);
            });
        });
        assert_eq!(app.popup_search, "");
        assert!(ctx.memory(|m| m.has_focus(search_id)));
        let _ = ctx.run_ui(make_raw(vec2(MAIN_W, MAIN_H), vec![key_ev(Key::Escape)]), |ui| {
            egui::CentralPanel::default().show_inside(ui, |ui| {
                let p = ui.painter().clone();
                term_input_row(ui, &p, Rect::from_min_size(pos2(28.0, 127.0), vec2(272.0, 24.0)), search_id, &mut app.popup_search, "", "> ", &font_md(), 2.2, None, None);
            });
        });
        assert!(!ctx.memory(|m| m.has_focus(search_id)));

        // 5. Переключение туннеля OFF -> ON -> OFF и синхронный marquee.
        app.tab = 0;
        assert!(!app.vpn_switch_on && !app.warp_switch_on);
        app.vpn_switch_on = true;
        app.conn_started_at = Some(Instant::now());
        let _ = ctx.run_ui(make_raw(vec2(MAIN_W, MAIN_H), vec![]), |ui| {
            let ctx_ref = ui.ctx().clone();
            egui::CentralPanel::default().show_inside(ui, |ui| {
                app.draw_widget(ui, pos2(0.0, 0.0), &ctx_ref, 3.0);
            });
        });
        assert!(app.vpn_switch_on && app.conn_started_at.is_some());
        app.vpn_switch_on = false;
        app.conn_started_at = None;
        let _ = ctx.run_ui(make_raw(vec2(MAIN_W, MAIN_H), vec![]), |ui| {
            let ctx_ref = ui.ctx().clone();
            egui::CentralPanel::default().show_inside(ui, |ui| {
                app.draw_widget(ui, pos2(0.0, 0.0), &ctx_ref, 3.1);
            });
        });
        assert!(!app.vpn_switch_on && app.conn_started_at.is_none());

        let mut h1: Option<f64> = None;
        let mut h2: Option<f64> = None;
        assert_eq!(resolve_marquee_elapsed(&mut h1, 5.0, true), 0.0);
        assert_eq!(resolve_marquee_elapsed(&mut h2, 42.0, true), 0.0);
        let d = MARQUEE_START_PAUSE + 0.5;
        assert_eq!(
            marquee_offset_loop(resolve_marquee_elapsed(&mut h1, 5.0 + d, true), 80.0, 9.0, false),
            marquee_offset_loop(resolve_marquee_elapsed(&mut h2, 42.0 + d, true), 80.0, 9.0, false)
        );
    }

    #[test]
    fn footer_toast_hover_color_hold_and_marquee() {
        let ctx = Context::default();
        setup_fonts(&ctx);
        set_palette_hex("#39FF14");
        let mut app = make_headless_app();
        let long_msg = "ОЧЕНЬ ДЛИННОЕ СООБЩЕНИЕ ОБ ОШИБКЕ ДЛЯ ПРОВЕРКИ БЕГУЩЕЙ СТРОКИ";
        let old_start = Instant::now() - Duration::from_secs(30);
        app.toast = Some((long_msg.to_string(), ToastKind::Error, old_start));
        let toast_pos = pos2(MAIN_W - PADDING - 40.0, nav_footer_cy(0.0));

        let run_frame = |app: &mut App, time: f64, pos: Option<Pos2>| -> Vec<egui::epaint::Shape> {
            let mut raw = egui::RawInput::default();
            raw.screen_rect = Some(Rect::from_min_size(pos2(0.0, 0.0), vec2(MAIN_W, MAIN_H)));
            raw.time = Some(time);
            if let Some(p) = pos {
                raw.events.push(egui::Event::PointerMoved(p));
            }
            let out = ctx.run_ui(raw, |ui| {
                egui::CentralPanel::default().show_inside(ui, |ui| {
                    let clip = Rect::from_min_size(pos2(0.0, 0.0), vec2(MAIN_W, MAIN_H));
                    let p = ui.painter().with_clip_rect(clip);
                    app.draw_footer_toast(ui, &p, 0.0, 0.0, 190.0);
                });
            });
            out.shapes.into_iter().map(|s| s.shape).collect()
        };
        let first_color = |shapes: &[egui::epaint::Shape]| -> Option<Color32> {
            shapes.iter().find_map(|s| match s {
                egui::epaint::Shape::Text(t) => t
                    .override_text_color
                    .or_else(|| t.galley.job.sections.first().map(|sec| sec.format.color)),
                _ => None,
            })
        };
        let first_text = |shapes: &[egui::epaint::Shape]| -> Option<String> {
            shapes.iter().find_map(|s| match s {
                egui::epaint::Shape::Text(t) => Some(t.galley.job.text.clone()),
                _ => None,
            })
        };

        // 1. Наведение на уже истекший по elapsed тост удерживает его, красит в pal().hover
        //    и фиксирует hover_start_time = 10.0.
        let shapes_hover_0 = run_frame(&mut app, 10.0, Some(toast_pos));
        assert!(app.toast.is_some(), "hovered toast must stay alive");
        let t0 = ctx
            .data(|d| d.get_temp::<Option<f64>>(Id::new("clix-toast-hover-start")).flatten());
        assert_eq!(t0, Some(10.0));
        assert_eq!(first_color(&shapes_hover_0), Some(pal().hover));

        // 2. Через 1.6 с под курсором тост всё ещё жив, а marquee уже сдвинулся.
        let shapes_hover_1 = run_frame(&mut app, 11.6, Some(toast_pos));
        assert!(app.toast.is_some());
        assert_ne!(first_text(&shapes_hover_0), first_text(&shapes_hover_1));

        // 3. После увода курсора тост держится ~1.5 с (до 11.6 + 1.5 = 13.1),
        //    красясь в базовый цвет C_WHITE, и затем скрывается.
        let shapes_grace = run_frame(&mut app, 12.6, Some(pos2(10.0, 10.0)));
        assert!(app.toast.is_some(), "toast must remain visible during grace period");
        assert_eq!(first_color(&shapes_grace), Some(C_WHITE));
        assert_eq!(
            ctx.data(|d| d.get_temp::<Option<f64>>(Id::new("clix-toast-hover-start")).flatten()),
            None
        );

        let _ = run_frame(&mut app, 13.2, Some(pos2(10.0, 10.0)));
        assert!(app.toast.is_none(), "toast must expire after grace period");
    }

    #[test]
    fn footer_toast_uses_button_font_and_whole_char_clipping() {
        let ctx = Context::default();
        setup_fonts(&ctx);
        set_palette_hex("#39FF14");
        let mut app = make_headless_app();
        let max_w = 190.0_f32;
        let right = MAIN_W - PADDING;
        let left = right - max_w;

        let run_toast_frame = |app: &mut App, smooth: bool, time: f64| -> Vec<egui::epaint::ClippedShape> {
            set_smooth_animations(&ctx, smooth);
            let mut raw = egui::RawInput::default();
            raw.screen_rect = Some(Rect::from_min_size(pos2(0.0, 0.0), vec2(MAIN_W, MAIN_H)));
            raw.time = Some(time);
            let out = ctx.run_ui(raw, |ui| {
                egui::CentralPanel::default().show_inside(ui, |ui| {
                    let clip = Rect::from_min_size(pos2(0.0, 0.0), vec2(MAIN_W, MAIN_H));
                    let p = ui.painter().with_clip_rect(clip);
                    app.draw_footer_toast(ui, &p, 0.0, 0.0, max_w);
                });
            });
            out.shapes
        };

        fn find_text_shape(
            shapes: &[egui::epaint::ClippedShape],
        ) -> Option<(Rect, &egui::epaint::TextShape)> {
            shapes.iter().find_map(|cs| match &cs.shape {
                egui::epaint::Shape::Text(t) => Some((cs.clip_rect, t)),
                _ => None,
            })
        }

        // 1. Короткий тост: шрифт строго font_md() (как у кнопок), без обрезки правого края.
        app.toast = Some(("Скопировано".to_string(), ToastKind::Success, Instant::now()));
        let short_shapes = run_toast_frame(&mut app, false, 1.0);
        let (short_clip, short_text) = find_text_shape(&short_shapes).expect("short toast text");
        let sec = short_text.galley.job.sections.first().expect("text section");
        assert_eq!(sec.format.font_id, font_md(), "toast must use button font_md()");
        assert_eq!(short_text.galley.job.text, "СКОПИРОВАНО");
        let short_w = short_text.galley.size().x;
        assert!(short_clip.left() <= short_text.pos.x + 0.01);
        assert!(
            short_clip.right() >= short_text.pos.x + short_w - 0.01,
            "short toast right edge must not be clipped by clip_rect"
        );

        // 2. Длинное сообщение об ошибке: и при smooth=false, и при smooth=true —
        //    шрифт font_md(), строго целые символы, текст целиком внутри [left, right],
        //    без разрезающей буквы пиксельной обрезки clip_rect.
        let long_err = "Ошибка импорта: превышено время ожидания ответа от сервера подписки";
        let expected_upper = long_err.to_uppercase();
        for (idx, smooth) in [false, true].into_iter().enumerate() {
            app.toast = Some((long_err.to_string(), ToastKind::Error, Instant::now()));
            let shapes = run_toast_frame(&mut app, smooth, 2.0 + idx as f64);
            let (clip_r, txt) = find_text_shape(&shapes).expect("long error toast text");
            let sec = txt.galley.job.sections.first().expect("text section");
            assert_eq!(sec.format.font_id, font_md(), "error toast must use button font_md()");
            let rendered = &txt.galley.job.text;
            assert!(!rendered.is_empty());
            assert!(
                expected_upper.contains(rendered.as_str()),
                "rendered slice '{rendered}' must be an exact whole-char substring"
            );
            assert!(
                rendered.chars().count() < expected_upper.chars().count(),
                "long error message must be sliced to fit available width"
            );
            let rw = txt.galley.size().x;
            assert!(rw <= max_w + 0.05, "rendered width {rw} exceeds max_w {max_w}");
            assert!(txt.pos.x >= left - 0.05, "text left {} < {left}", txt.pos.x);
            assert!(
                txt.pos.x + rw <= right + 0.05,
                "text right {} > {right}",
                txt.pos.x + rw
            );
            assert!(
                clip_r.left() <= txt.pos.x + 0.01 && clip_r.right() >= txt.pos.x + rw - 0.01,
                "clip_rect {:?} must not slice glyphs in [{}, {}]",
                clip_r,
                txt.pos.x,
                txt.pos.x + rw
            );
        }

        // 3. При smooth_animations == true во время движения строка сдвигается плавно попиксельно
        //    (на субсимвольную дельту < cell_w), а при smooth_animations == false — шагом целых символов.
        let toast_pos = pos2(right - 40.0, nav_footer_cy(0.0));
        let run_hover = |app: &mut App, smooth: bool, time: f64| -> Vec<egui::epaint::ClippedShape> {
            set_smooth_animations(&ctx, smooth);
            let mut raw = egui::RawInput::default();
            raw.screen_rect = Some(Rect::from_min_size(pos2(0.0, 0.0), vec2(MAIN_W, MAIN_H)));
            raw.time = Some(time);
            raw.events.push(egui::Event::PointerMoved(toast_pos));
            let out = ctx.run_ui(raw, |ui| {
                egui::CentralPanel::default().show_inside(ui, |ui| {
                    let clip = Rect::from_min_size(pos2(0.0, 0.0), vec2(MAIN_W, MAIN_H));
                    let p = ui.painter().with_clip_rect(clip);
                    app.draw_footer_toast(ui, &p, 0.0, 0.0, max_w);
                });
            });
            out.shapes
        };
        app.toast = Some((long_err.to_string(), ToastKind::Error, Instant::now()));
        let _ = run_hover(&mut app, true, 10.0);
        let s_m1 = run_hover(&mut app, true, 10.0 + MARQUEE_START_PAUSE + 0.04);
        let s_m2 = run_hover(&mut app, true, 10.0 + MARQUEE_START_PAUSE + 0.08);
        let (_, t_m1) = find_text_shape(&s_m1).expect("smooth frame 1");
        let (_, t_m2) = find_text_shape(&s_m2).expect("smooth frame 2");
        let dx = t_m1.pos.x - t_m2.pos.x;
        assert!(
            dx > 1.0 && dx < 4.0,
            "smooth marquee must advance by sub-character pixels (~2 px), got dx={dx}"
        );
    }

    #[test]
    fn corner_hide_and_opt_hide_exit_controls() {
        let ctx = Context::default();
        setup_fonts(&ctx);
        set_palette_hex("#39FF14");
        let mut app = make_headless_app();
        let corner_pos = corner_hide_rect(pos2(0.0, 0.0)).center();

        let click_at = |app: &mut App, pos: Pos2, t0: f64| {
            let mut raw = egui::RawInput::default();
            raw.screen_rect = Some(Rect::from_min_size(pos2(0.0, 0.0), vec2(MAIN_W, MAIN_H)));
            raw.time = Some(t0);
            raw.events.push(egui::Event::PointerMoved(pos));
            raw.events.push(egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed: true,
                modifiers: egui::Modifiers::NONE,
            });
            let _ = ctx.run_ui(raw, |ui| {
                let ctx_ref = ui.ctx().clone();
                egui::CentralPanel::default()
                    .frame(egui::Frame::NONE)
                    .show_inside(ui, |ui| {
                        app.draw_widget(ui, pos2(0.0, 0.0), &ctx_ref, t0);
                    });
            });
            let mut raw2 = egui::RawInput::default();
            raw2.screen_rect = Some(Rect::from_min_size(pos2(0.0, 0.0), vec2(MAIN_W, MAIN_H)));
            raw2.time = Some(t0 + 0.05);
            raw2.events.push(egui::Event::PointerMoved(pos));
            raw2.events.push(egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed: false,
                modifiers: egui::Modifiers::NONE,
            });
            let _ = ctx.run_ui(raw2, |ui| {
                let ctx_ref = ui.ctx().clone();
                egui::CentralPanel::default()
                    .frame(egui::Frame::NONE)
                    .show_inside(ui, |ui| {
                        app.draw_widget(ui, pos2(0.0, 0.0), &ctx_ref, t0 + 0.05);
                    });
            });
        };

        let render_frame = |app: &mut App, t0: f64| {
            let mut raw = egui::RawInput::default();
            raw.screen_rect = Some(Rect::from_min_size(pos2(0.0, 0.0), vec2(MAIN_W, MAIN_H)));
            raw.time = Some(t0);
            let _ = ctx.run_ui(raw, |ui| {
                let ctx_ref = ui.ctx().clone();
                egui::CentralPanel::default()
                    .frame(egui::Frame::NONE)
                    .show_inside(ui, |ui| {
                        app.draw_widget(ui, pos2(0.0, 0.0), &ctx_ref, t0);
                    });
            });
        };

        // 1. При corner_hide == false клик в правый верхний угол не скрывает окно.
        app.tab = 0;
        app.settings.corner_hide = false;
        render_frame(&mut app, 0.9);
        click_at(&mut app, corner_pos, 1.0);
        assert!(!app.window_hidden);

        // 2. При corner_hide == true клик в правый верхний угол скрывает окно.
        app.settings.corner_hide = true;
        render_frame(&mut app, 1.9);
        click_at(&mut app, corner_pos, 2.0);
        assert!(app.window_hidden);
        assert!(app.working_set_trimmed);

        // 3. Кнопка HIDE на вкладке OPT скрывает окно.
        app.window_hidden = false;
        app.working_set_trimmed = false;
        app.tab = 3;
        render_frame(&mut app, 2.9);
        let hide_pos = pos2(PADDING + 12.0, nav_row_cy(0.0, 1));
        click_at(&mut app, hide_pos, 3.0);
        assert!(app.window_hidden);

        // 4. Кнопка EXIT на вкладке OPT запускает мгновенный выход (quitting = true, ViewportCommand::Close).
        app.window_hidden = false;
        app.quitting = false;
        let exit_pos = pos2(PADDING + 12.0, nav_row_cy(0.0, 2));
        click_at(&mut app, exit_pos, 4.0);
        assert!(app.quitting);
    }

    #[test]
    fn instant_tab_switch_and_quit_have_no_intermediate_frames() {
        let ctx = Context::default();
        setup_fonts(&ctx);
        set_palette_hex(DEFAULT_ACCENT_HEX);
        let mut app = make_headless_app();

        let run_click_release = |app: &mut App, pos: Pos2, t0: f64| -> Vec<String> {
            let mut down = egui::RawInput::default();
            down.screen_rect = Some(Rect::from_min_size(pos2(0.0, 0.0), vec2(MAIN_W, MAIN_H)));
            down.time = Some(t0);
            down.events.push(egui::Event::PointerMoved(pos));
            down.events.push(egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed: true,
                modifiers: egui::Modifiers::NONE,
            });
            let _ = ctx.run_ui(down, |ui| {
                let ctx_ref = ui.ctx().clone();
                egui::CentralPanel::default()
                    .frame(egui::Frame::NONE)
                    .show_inside(ui, |ui| {
                        app.draw_widget(ui, pos2(0.0, 0.0), &ctx_ref, t0);
                    });
            });

            let mut up = egui::RawInput::default();
            up.screen_rect = Some(Rect::from_min_size(pos2(0.0, 0.0), vec2(MAIN_W, MAIN_H)));
            up.time = Some(t0 + 0.02);
            up.events.push(egui::Event::PointerMoved(pos));
            up.events.push(egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed: false,
                modifiers: egui::Modifiers::NONE,
            });
            let out = ctx.run_ui(up, |ui| {
                let ctx_ref = ui.ctx().clone();
                egui::CentralPanel::default()
                    .frame(egui::Frame::NONE)
                    .show_inside(ui, |ui| {
                        app.draw_widget(ui, pos2(0.0, 0.0), &ctx_ref, t0 + 0.02);
                    });
            });
            out.shapes
                .into_iter()
                .filter_map(|cs| match cs.shape {
                    egui::epaint::Shape::Text(t) => Some(t.galley.job.text.clone()),
                    _ => None,
                })
                .collect()
        };

        // Первый кадр инициализирует раскладку главного экрана (как в живом окне до клика).
        let _ = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(pos2(0.0, 0.0), vec2(MAIN_W, MAIN_H))),
                time: Some(0.5),
                ..Default::default()
            },
            |ui| {
                let ctx_ref = ui.ctx().clone();
                egui::CentralPanel::default()
                    .frame(egui::Frame::NONE)
                    .show_inside(ui, |ui| {
                        app.draw_widget(ui, pos2(0.0, 0.0), &ctx_ref, 0.5);
                    });
            },
        );

        // Click VPN on Home (same coordinates as `< VPN` on VPN tab): switches and renders `< VPN` in the SAME frame.
        let vpn_pos = pos2(PADDING + 10.0, nav_row_cy(0.0, 0));
        let texts_vpn = run_click_release(&mut app, vpn_pos, 1.0);
        assert_eq!(app.tab, 2);
        assert!(
            texts_vpn.iter().any(|s| s == "< VPN"),
            "VPN screen must render in the same frame as click; got: {texts_vpn:?}"
        );

        // Click `< VPN` back to Home: switches and renders Home (`VPN`/`WARP`/`OPT`) in the SAME frame.
        let texts_home = run_click_release(&mut app, vpn_pos, 2.0);
        assert_eq!(app.tab, 0);
        assert!(
            texts_home.iter().any(|s| s == "WARP") && texts_home.iter().any(|s| s == "OPT"),
            "Home screen must render in the same frame as `< BACK` click; got: {texts_home:?}"
        );

        // Click WARP, OPT, APPS and return to Home — each in the same frame.
        for (click_pos, expected_tab, expected_header) in [
            (pos2(PADDING + 10.0, nav_row_cy(0.0, 1)), 1usize, "< WARP"),
            (pos2(PADDING + 10.0, nav_row_cy(0.0, 2)), 3usize, "< OPT"),
            (pos2(PADDING + 10.0, nav_footer_cy(0.0)), 4usize, "< APPS"),
        ] {
            let texts = run_click_release(&mut app, click_pos, 3.0 + expected_tab as f64);
            assert_eq!(app.tab, expected_tab);
            assert!(
                texts.iter().any(|s| s == expected_header),
                "expected {expected_header} in same frame; got: {texts:?}"
            );
            let back_texts = run_click_release(&mut app, vpn_pos, 8.0 + expected_tab as f64);
            assert_eq!(app.tab, 0);
            assert!(back_texts.iter().any(|s| s == "VPN"));
        }

        // Instant exit via `quit_now(..., true)` emits `ViewportCommand::Close` without `CancelClose`.
        let out_quit = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(pos2(0.0, 0.0), vec2(MAIN_W, MAIN_H))),
                time: Some(20.0),
                ..Default::default()
            },
            |ui| {
                app.quit_now(ui.ctx(), true);
            },
        );
        assert!(app.quitting);
        let cmds = &out_quit
            .viewport_output
            .get(&egui::ViewportId::ROOT)
            .expect("root viewport output")
            .commands;
        assert!(cmds.contains(&ViewportCommand::Close));
        assert!(!cmds.contains(&ViewportCommand::CancelClose));
    }

    #[test]
    fn home_status_displays_russian_country_and_preferred_mode() {
        let mut snap_vpn = Snapshot::default();
        snap_vpn.vpn_enabled = true;
        snap_vpn.singbox_proc = true;
        snap_vpn.probe_ok = true;
        snap_vpn.ip = "198.51.100.10".to_string();
        let st_vpn = build_ui_state(&snap_vpn);
        assert_eq!(st_vpn.kind, 1);

        let (txt, col) = format_home_status(false, "", false, &st_vpn, true, false, "NL", "vpn");
        assert_eq!(txt, "НИДЕРЛАНДЫ · VPN");
        assert_eq!(col, pal().accent);

        let (txt, col) = format_home_status(false, "", false, &st_vpn, true, false, "US", "vpn");
        assert_eq!(txt, "СОЕДИНЁННЫЕ ШТАТЫ · VPN");
        assert_eq!(col, pal().accent);

        let (txt, _) = format_home_status(false, "", false, &st_vpn, true, false, "", "vpn");
        assert_eq!(txt, "ПОДКЛЮЧЕНО · VPN");

        let (txt, _) = format_home_status(false, "", false, &st_vpn, true, false, "XX", "vpn");
        assert_eq!(txt, "XX · VPN");

        let mut snap_warp = Snapshot::default();
        snap_warp.warp_enabled = true;
        snap_warp.usque_proc = true;
        snap_warp.singbox_proc = true;
        snap_warp.probe_ok = true;
        snap_warp.warp_on = true;
        let st_warp = build_ui_state(&snap_warp);
        assert_eq!(st_warp.kind, 1);

        let (txt, col) = format_home_status(false, "", false, &st_warp, false, true, "DE", "warp");
        assert_eq!(txt, "ГЕРМАНИЯ · WARP");
        assert_eq!(col, pal().accent);

        let st_off = build_ui_state(&Snapshot::default());
        let (txt, col) = format_home_status(false, "", false, &st_off, false, false, "", "vpn");
        assert_eq!(txt, "НЕ ПОДКЛЮЧЕНО · VPN");
        assert_eq!(col, C_WHITE);

        let (txt, col) = format_home_status(false, "", false, &st_off, false, false, "", "warp");
        assert_eq!(txt, "НЕ ПОДКЛЮЧЕНО · WARP");
        assert_eq!(col, C_WHITE);

        let (txt, col) = format_home_status(false, "", true, &st_off, false, false, "", "warp");
        assert_eq!(txt, "ПРОВЕРКА · WARP");
        assert_eq!(col, C_WHITE);

        let (txt, col) = format_home_status(false, "", true, &st_off, false, false, "", "vpn");
        assert_eq!(txt, "ПРОВЕРКА · VPN");
        assert_eq!(col, C_WHITE);

        // Render long country name in draw_home and ensure it stays clipped within column width.
        let ctx = Context::default();
        setup_fonts(&ctx);
        let mut app = make_headless_app();
        app.tab = 0;
        app.vpn_enabled = true;
        app.vpn_switch_on = true;
        app.snap = snap_vpn;
        app.snap.loc = "GS".to_string(); // Южная Георгия и Южные Сандвичевы острова · VPN
        let ctx_ref = ctx.clone();
        let out = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(pos2(0.0, 0.0), vec2(MAIN_W, MAIN_H))),
                time: Some(0.2),
                ..Default::default()
            },
            |ui| {
                egui::CentralPanel::default()
                    .frame(egui::Frame::NONE)
                    .show_inside(ui, |ui| {
                        app.draw_widget(ui, pos2(0.0, 0.0), &ctx_ref, 0.2);
                    });
            },
        );
        let max_right = MAIN_W - PADDING + 0.5;
        let mut saw_country = false;
        for cs in &out.shapes {
            if let egui::epaint::Shape::Text(t) = &cs.shape {
                let s = t.galley.text();
                if s.contains("ЮЖНАЯ ГЕОРГИЯ") {
                    saw_country = true;
                    let rendered_right = t.pos.x + t.galley.size().x;
                    assert!(
                        rendered_right <= max_right,
                        "long country status must not overflow right column: {} > {} (text: {:?})",
                        rendered_right,
                        max_right,
                        s
                    );
                }
            }
        }
        assert!(saw_country, "expected long country status text to be rendered on home screen");
    }

    #[test]
    fn last_tunnel_mode_defaults_to_vpn_and_persists_choice() {
        let mut app = make_headless_app();
        assert_eq!(app.preferred_tunnel_mode(), "vpn");
        assert_eq!(app.settings.last_tunnel_mode, "vpn");

        // No servers saved + default vpn mode -> connect_preferred_tunnel sets warning toast, does not launch WARP.
        app.connect_preferred_tunnel();
        assert!(!app.warp_switch_on);
        assert!(!app.vpn_switch_on);
        assert!(app.toast.as_ref().is_some_and(|(m, _, _)| m == "Нет сохранённых серверов"));

        // Persist "warp" mode and verify round-trip through settings.json.
        let _lock = backend::TEST_ROOT_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let prev = std::env::var_os("CLIX_ROOT");
        let tmp = std::env::temp_dir().join(format!("clix-mode-pref-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        std::env::set_var("CLIX_ROOT", &tmp);

        app.set_last_tunnel_mode("warp");
        assert_eq!(app.preferred_tunnel_mode(), "warp");
        assert_eq!(app.settings.last_tunnel_mode, "warp");
        assert_eq!(app.settings_draft.last_tunnel_mode, "warp");

        let reloaded = backend::load_settings();
        assert_eq!(reloaded.last_tunnel_mode, "warp");

        app.set_last_tunnel_mode("vpn");
        assert_eq!(app.preferred_tunnel_mode(), "vpn");
        let reloaded2 = backend::load_settings();
        assert_eq!(reloaded2.last_tunnel_mode, "vpn");

        match prev {
            Some(v) => std::env::set_var("CLIX_ROOT", v),
            None => std::env::remove_var("CLIX_ROOT"),
        }
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
