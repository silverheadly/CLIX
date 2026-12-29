/// Терминальные примитивы HUD: чистый кликабельный текст без рамок, подложек
/// и всплывающих подсказок. При наведении цвет текста становится кислотно-
/// светло-зелёным (`pal().hover`), а вплотную справа от последней буквы (зазор
/// ровно 3 px) рисуется прямоугольный терминальный курсор того же оттенка,
/// который плавно мигает с частотой ~2 Гц.

/// Размер терминального курсора, зазор от текста и частота мигания.
const CURSOR_W: f32 = 8.0;
const CURSOR_GAP: f32 = 3.0;
const CURSOR_HZ: f64 = 2.0;
/// Инвертированный цвет текста поверх сплошного акцентного выделения (#0D0D0D).
const C_TERM_INV_FG: Color32 = Color32::from_rgb(0x0D, 0x0D, 0x0D);
/// Длительность краткой вспышки инверсии при клике по копируемому элементу (сек).
const COPY_FLASH_SECS: f64 = 0.150;
/// Параметры единого терминального marquee (пауза в начале, сдвиг, пауза в конце).
const MARQUEE_START_PAUSE: f64 = 0.8;
const MARQUEE_END_PAUSE: f64 = 1.0;
const MARQUEE_SPEED_PX_S: f64 = 50.0;

fn smooth_animations_id() -> Id {
    Id::new("clix-smooth-animations")
}

/// Сохранить флаг плавных анимаций (`settings.smooth_animations`) в текущем `Context`.
fn set_smooth_animations(ctx: &Context, smooth: bool) {
    ctx.data_mut(|d| d.insert_temp(smooth_animations_id(), smooth));
}

/// Прочитать текущий режим анимаций: `false` (по умолчанию) — дискретный терминальный шаг.
fn is_smooth_animations(ctx: &Context) -> bool {
    ctx.data(|d| d.get_temp::<bool>(smooth_animations_id()).unwrap_or(false))
}

/// Квантование смещения бегущей строки: в дискретном режиме шаг кратен ширине
/// одного моноширинного символа `cell_w`; в плавном — без округления.
fn snap_marquee_offset(raw: f32, overflow: f32, cell_w: f32, smooth: bool) -> f32 {
    if smooth || cell_w <= 0.5 {
        raw.clamp(0.0, overflow)
    } else {
        ((raw / cell_w).round() * cell_w).clamp(0.0, overflow)
    }
}

/// Полный цикл ping-pong («туда-обратно» без телепорта):
///   1) пауза в начале (~0.8 с);
///   2) проезд влево до полного появления конца строки;
///   3) пауза в конце (~1.0 с);
///   4) обратный проезд вправо до исходного положения.
/// Возвращает `(raw_offset, total_secs, pause_remaining_secs)`.
fn marquee_ping_pong_raw(elapsed: f64, overflow: f32) -> (f32, f64, Option<f64>) {
    if overflow <= 0.5 {
        return (0.0, 0.0, Some(f64::INFINITY));
    }
    let travel = overflow as f64 / MARQUEE_SPEED_PX_S;
    let total = MARQUEE_START_PAUSE + travel + MARQUEE_END_PAUSE + travel;
    let e = elapsed.max(0.0);
    let t_end_fwd = MARQUEE_START_PAUSE + travel;
    let t_end_pause = t_end_fwd + MARQUEE_END_PAUSE;
    if e < MARQUEE_START_PAUSE {
        (0.0, total, Some(MARQUEE_START_PAUSE - e))
    } else if e < t_end_fwd {
        let raw = ((e - MARQUEE_START_PAUSE) * MARQUEE_SPEED_PX_S) as f32;
        (raw, total, None)
    } else if e < t_end_pause {
        (overflow, total, Some(t_end_pause - e))
    } else if e < total {
        let back = ((e - t_end_pause) * MARQUEE_SPEED_PX_S) as f32;
        ((overflow - back).max(0.0), total, None)
    } else {
        (0.0, total, Some(f64::INFINITY))
    }
}

/// Вычислить смещение однократного ping-pong marquee, длительность цикла и
/// остаток статичной паузы (если строка сейчас неподвижна).
fn marquee_offset_once_state(
    elapsed: f64,
    overflow: f32,
    cell_w: f32,
    smooth: bool,
) -> (f32, f64, Option<f64>) {
    let (raw, total, pause_rem) = marquee_ping_pong_raw(elapsed, overflow);
    let offset = if pause_rem.is_some() {
        raw
    } else {
        snap_marquee_offset(raw, overflow, cell_w, smooth)
    };
    (offset, total, pause_rem)
}

/// Вычислить смещение однократного ping-pong marquee и полную длительность цикла (сек).
#[cfg(test)]
fn marquee_offset_once(elapsed: f64, overflow: f32, cell_w: f32, smooth: bool) -> (f32, f64) {
    let (offset, total, _) = marquee_offset_once_state(elapsed, overflow, cell_w, smooth);
    (offset, total)
}

/// Вычислить смещение зацикленного ping-pong marquee и остаток статичной паузы.
fn marquee_offset_loop_state(
    elapsed: f64,
    overflow: f32,
    cell_w: f32,
    smooth: bool,
) -> (f32, Option<f64>) {
    if overflow <= 0.5 {
        return (0.0, Some(f64::INFINITY));
    }
    let travel = overflow as f64 / MARQUEE_SPEED_PX_S;
    let total = MARQUEE_START_PAUSE + travel + MARQUEE_END_PAUSE + travel;
    let phase = elapsed.max(0.0).rem_euclid(total);
    let (raw, _, pause_rem) = marquee_ping_pong_raw(phase, overflow);
    let offset = if pause_rem.is_some() {
        raw
    } else {
        snap_marquee_offset(raw, overflow, cell_w, smooth)
    };
    (offset, pause_rem)
}

/// Вычислить смещение зацикленного ping-pong marquee (туда-обратно без скачка).
#[cfg(test)]
fn marquee_offset_loop(elapsed: f64, overflow: f32, cell_w: f32, smooth: bool) -> f32 {
    marquee_offset_loop_state(elapsed, overflow, cell_w, smooth).0
}

/// Запланировать перерисовку бегущей строки без холостых 60 FPS во время статичных пауз.
fn schedule_marquee_repaint(ctx: &Context, pause_rem: Option<f64>, cell_w: f32, smooth: bool) {
    if let Some(rem) = pause_rem {
        if rem.is_finite() {
            ctx.request_repaint_after(Duration::from_secs_f64(rem.max(0.016)));
        }
    } else if smooth {
        ctx.request_repaint_after(Duration::from_millis(16));
    } else {
        let step_secs = ((cell_w.max(1.0) as f64 / MARQUEE_SPEED_PX_S) * 0.5).clamp(0.016, 0.08);
        ctx.request_repaint_after(Duration::from_secs_f64(step_secs));
    }
}

/// Выровнять доступную ширину вниз до целого числа моноширинных знакомест `cell_w`.
fn snap_clip_width(available_w: f32, cell_w: f32) -> f32 {
    if cell_w <= 0.5 {
        return available_w.max(0.0);
    }
    (available_w / cell_w).floor().max(1.0) * cell_w
}

/// Выровнять высоту области прокрутки вниз до целого числа строк `row_step`.
fn snap_scroll_height(avail_height: f32, row_step: f32) -> f32 {
    let step = row_step.max(1.0);
    let visible_rows = (avail_height / step).floor().max(1.0);
    visible_rows * step
}

/// Вычислить относительное время `elapsed` бегущей строки от момента старта
/// наведения `hover_start_time`. Пока `active == false`, состояние сбрасывается
/// в `None` и возвращается `0.0` (строка стоит строго в позиции 0.0).
fn resolve_marquee_elapsed(
    hover_start_time: &mut Option<f64>,
    now: f64,
    active: bool,
) -> f64 {
    if active {
        let t0 = *hover_start_time.get_or_insert(now);
        (now - t0).max(0.0)
    } else {
        *hover_start_time = None;
        0.0
    }
}

/// Вырезать подстроку из целых символов (`char`), начиная с `start_col`,
/// гарантированно помещающуюся в `max_w` по фактической ширине `text_width`.
/// Никогда не режет буквы пополам и не требует пиксельной обрезки `clip_rect`.
fn slice_chars_fitting_width(
    p: &Painter,
    chars: &[char],
    start_col: usize,
    font: &FontId,
    max_w: f32,
) -> String {
    if start_col >= chars.len() || max_w <= 0.0 {
        return String::new();
    }
    let rest = &chars[start_col..];
    let cell_w = mono_advance(p, font);
    let mut end = if cell_w > 0.5 {
        ((max_w / cell_w).floor() as usize).min(rest.len())
    } else {
        rest.len()
    };
    let mut out: String = rest[..end].iter().collect();
    while end < rest.len() {
        let mut next = out.clone();
        next.push(rest[end]);
        if text_width(p, &next, font) <= max_w + 0.01 {
            out = next;
            end += 1;
        } else {
            break;
        }
    }
    while end > 0 && text_width(p, &out, font) > max_w + 0.01 {
        end -= 1;
        out.pop();
    }
    out
}

/// Найти минимальный индекс символа `tail_start`, начиная с которого хвост
/// `chars[tail_start..]` полностью помещается в `max_w` по целым `char`.
fn tail_char_start_fitting_width(
    p: &Painter,
    chars: &[char],
    font: &FontId,
    max_w: f32,
) -> usize {
    if chars.is_empty() || max_w <= 0.0 {
        return chars.len();
    }
    let cell_w = mono_advance(p, font);
    let est_cols = if cell_w > 0.5 {
        ((max_w / cell_w).floor() as usize).min(chars.len())
    } else {
        chars.len()
    };
    let mut start = chars.len().saturating_sub(est_cols);
    while start > 0 {
        let cand: String = chars[start - 1..].iter().collect();
        if text_width(p, &cand, font) <= max_w + 0.01 {
            start -= 1;
        } else {
            break;
        }
    }
    while start < chars.len() {
        let cand: String = chars[start..].iter().collect();
        if text_width(p, &cand, font) <= max_w + 0.01 {
            break;
        }
        start += 1;
    }
    start
}

/// Единый текстовый примитив с бегущей строкой (ping-pong marquee) вместо обрезки `...`.
/// В покое (включая паузы в начале и конце цикла) и при `smooth_animations == false`
/// текст обрезается строго по целым символам (`char`) без пиксельной обрезки `clip_rect`,
/// чтобы крайняя буква никогда не разрезалась пополам. Если строка не помещается и
/// `active == true`, она ездит туда-обратно от относительного момента `hover_start_time`:
/// дискретно по целым символам при `smooth_animations == false` и плавно попиксельно
/// (внутри выровненного по целым знакоместам окна) во время движения при `true`.
/// Возвращает `(text_right_x_clamped, is_overflowing)`.
#[allow(clippy::too_many_arguments)]
fn draw_marquee_text(
    p: &Painter,
    id: Id,
    clip: Rect,
    x: f32,
    cy: f32,
    text: &str,
    font: &FontId,
    color: Color32,
    active: bool,
) -> (f32, bool) {
    let ctx = p.ctx();
    let smooth = is_smooth_animations(ctx);
    let galley = p.layout_no_wrap(text.to_string(), font.clone(), color);
    let tw = galley.size().x;
    let chars: Vec<char> = text.chars().collect();
    let char_count = chars.len();
    let cell_w = if char_count > 0 && tw > 0.5 {
        tw / char_count as f32
    } else {
        mono_advance(p, font)
    };
    let available_w = (clip.right() - x).max(0.0);
    let fits_whole = tw <= available_w + 0.01;
    let tail_start = if fits_whole {
        0
    } else {
        tail_char_start_fitting_width(p, &chars, font, available_w)
    };
    let head = if fits_whole {
        String::new()
    } else {
        slice_chars_fitting_width(p, &chars, 0, font, available_w)
    };
    let head_w = if fits_whole {
        tw.min(available_w)
    } else {
        text_width(p, &head, font).min(available_w)
    };
    let clip_right = (x + head_w).min(clip.right());
    let overflow = if fits_whole {
        0.0
    } else if smooth {
        (tw - head_w).max(0.0)
    } else if tail_start > 0 && cell_w > 0.5 {
        tail_start as f32 * cell_w
    } else {
        0.0
    };
    let timer_id = id.with("hover_start_time");
    let mut hover_start_time = ctx.data(|d| d.get_temp::<Option<f64>>(timer_id).flatten());
    let running = active && overflow > 0.5;
    let offset = if running {
        let now = ctx.input(|i| i.time);
        let elapsed = resolve_marquee_elapsed(&mut hover_start_time, now, true);
        ctx.data_mut(|d| d.insert_temp(timer_id, hover_start_time));
        let (off, pause_rem) = marquee_offset_loop_state(elapsed, overflow, cell_w, smooth);
        schedule_marquee_repaint(ctx, pause_rem, cell_w, smooth);
        off
    } else {
        let _ = resolve_marquee_elapsed(&mut hover_start_time, 0.0, false);
        ctx.data_mut(|d| d.remove::<Option<f64>>(timer_id));
        0.0
    };
    let smooth_in_motion = smooth && running && offset > 0.01 && (overflow - offset) > 0.01;
    if fits_whole {
        let vis_pos = pos2(x, cy - galley.size().y * 0.5);
        p.galley_with_override_text_color(vis_pos, galley, color);
        ((x + tw).min(clip.right()), false)
    } else if smooth_in_motion {
        let snapped_clip = Rect::from_min_max(pos2(x, clip.top()), pos2(clip_right, clip.bottom()));
        let tp = p.with_clip_rect(p.clip_rect().intersect(snapped_clip));
        tp.text(
            pos2(x - offset, cy),
            Align2::LEFT_CENTER,
            text,
            font.clone(),
            color,
        );
        ((x + tw).min(clip_right), overflow > 0.5)
    } else {
        let start_col = if !running {
            0
        } else if smooth {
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
            slice_chars_fitting_width(p, &chars, start_col, font, available_w)
        };
        let vis_galley = p.layout_no_wrap(visible, font.clone(), color);
        let vis_w = vis_galley.size().x;
        let vis_pos = pos2(x, cy - vis_galley.size().y * 0.5);
        p.galley_with_override_text_color(vis_pos, vis_galley, color);
        ((x + vis_w).min(clip.right()), overflow > 0.5)
    }
}

/// Единая обработка хитбокса с учётом `ui.clip_rect()` и плавной hover-анимации.
/// Невидимые элементы за пределами скролл-контейнера не получают hover и click.
fn term_interact_clipped(
    ui: &mut Ui,
    ctx: &Context,
    id: Id,
    rect: Rect,
    enabled: bool,
) -> (egui::Response, bool, f32) {
    let hit_rect = rect.intersect(ui.clip_rect());
    let has_hit = hit_rect.width() > 0.0 && hit_rect.height() > 0.0;
    let resp = ui.interact(
        hit_rect,
        id,
        if enabled && has_hit {
            Sense::click()
        } else {
            Sense::hover()
        },
    );
    let hovered = enabled && has_hit && resp.hovered();
    if hovered {
        ctx.set_cursor_icon(CursorIcon::PointingHand);
    }
    let t = ctx.animate_bool_with_time(id.with("h"), hovered, 0.08);
    (resp, hovered, t)
}

/// Отслеживание краткой вспышки терминальной инверсии (~150 мс) при клике.
fn term_copy_flash(
    ctx: &Context,
    id: Id,
    time: f64,
    clicked: bool,
    pressed: bool,
    enabled: bool,
) -> bool {
    let flash_id = id.with("copy_flash");
    if clicked {
        ctx.data_mut(|d| d.insert_temp(flash_id, time));
    }
    let flash_start = ctx.data(|d| d.get_temp::<f64>(flash_id));
    let flashing = enabled
        && (pressed
            || flash_start.is_some_and(|t0| {
                let dt = time - t0;
                dt >= 0.0 && dt < COPY_FLASH_SECS
            }));
    if flashing {
        ctx.request_repaint();
    } else if flash_start.is_some() {
        ctx.data_mut(|d| d.remove::<f64>(flash_id));
    }
    flashing
}

fn copy_toast_flag_id() -> Id {
    Id::new("clix-copy-toast-flag")
}

/// Запланировать показ единого тоста «Скопировано» в текущем кадре.
fn request_copy_toast(ctx: &Context) {
    ctx.data_mut(|d| d.insert_temp(copy_toast_flag_id(), true));
}

/// Забрать флаг показа тоста «Скопировано» (если был выставлен в этом кадре).
fn take_copy_toast(ctx: &Context) -> bool {
    ctx.data_mut(|d| {
        let id = copy_toast_flag_id();
        let flag = d.get_temp::<bool>(id).unwrap_or(false);
        if flag {
            d.remove::<bool>(id);
        }
        flag
    })
}

/// Состояние курсора и горизонтального скролла единого поля ввода `term_input_row`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct TermInputState {
    cursor_col: usize,
    scroll_col: usize,
    was_focused: bool,
    /// Сохранённое значение до 1-го `Escape` (восстанавливается на 2-м `Escape`).
    esc_backup: Option<String>,
}

/// Абстрактное событие редактирования для чистой тестируемой логики `term_input_row`.
#[derive(Clone, Debug, PartialEq, Eq)]
enum TermInputEvent {
    Text(String),
    Backspace { ctrl: bool },
    Delete,
    Left,
    Right,
    Home,
    End,
    Enter,
    Escape,
}

/// Итог обработки одного события редактирования.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct TermInputEditResult {
    changed: bool,
    enter: bool,
    blur: bool,
    escaped: bool,
    cleared: bool,
}

fn char_to_byte(s: &str, char_idx: usize) -> usize {
    s.char_indices()
        .nth(char_idx)
        .map(|(i, _)| i)
        .unwrap_or(s.len())
}

/// Удалить слово слева от `cursor_col` (стандартное поведение `Ctrl+Backspace`).
fn delete_word_left(text: &mut String, cursor_col: &mut usize) -> bool {
    if *cursor_col == 0 || text.is_empty() {
        return false;
    }
    let chars: Vec<char> = text.chars().collect();
    let orig = (*cursor_col).min(chars.len());
    let mut start = orig;
    while start > 0 && chars[start - 1].is_whitespace() {
        start -= 1;
    }
    while start > 0 && !chars[start - 1].is_whitespace() {
        start -= 1;
    }
    if start == orig {
        return false;
    }
    let sb = char_to_byte(text, start);
    let eb = char_to_byte(text, orig);
    text.drain(sb..eb);
    *cursor_col = start;
    true
}

/// Авто-прокрутка текста по сетке `cell_w` вслед за курсором.
fn apply_input_scroll(
    cursor_col: usize,
    scroll_col: usize,
    visible_cols: usize,
    total_chars: usize,
) -> usize {
    let vis = visible_cols.max(1);
    let mut s = scroll_col;
    if cursor_col < s {
        s = cursor_col;
    } else if cursor_col >= s + vis {
        s = cursor_col + 1 - vis;
    }
    let max_scroll = total_chars.saturating_sub(vis.saturating_sub(1));
    s.min(max_scroll)
}

/// Чистая логика редактирования текста в `term_input_row`.
/// Единое правило двойного `Escape` для всех полей ввода:
///   • 1-й `Escape` на непустой строке сохраняет текст в `state.esc_backup`,
///     очищает поле и оставляет фокус (для нового ввода или подтверждения `Enter`);
///   • 2-й `Escape` на пустой строке восстанавливает `esc_backup` (если есть)
///     и снимает фокус.
fn apply_term_input_event(
    text: &mut String,
    state: &mut TermInputState,
    ev: &TermInputEvent,
    sanitize: Option<fn(&mut String)>,
) -> TermInputEditResult {
    let mut res = TermInputEditResult::default();
    let len = text.chars().count();
    state.cursor_col = state.cursor_col.min(len);

    match ev {
        TermInputEvent::Text(raw) => {
            let clean: String = raw
                .chars()
                .filter(|c| !c.is_control())
                .collect();
            if !clean.is_empty() {
                state.esc_backup = None;
                let b = char_to_byte(text, state.cursor_col);
                text.insert_str(b, &clean);
                state.cursor_col += clean.chars().count();
                res.changed = true;
            }
        }
        TermInputEvent::Backspace { ctrl } => {
            if *ctrl {
                if delete_word_left(text, &mut state.cursor_col) {
                    state.esc_backup = None;
                    res.changed = true;
                }
            } else if state.cursor_col > 0 {
                state.esc_backup = None;
                let sb = char_to_byte(text, state.cursor_col - 1);
                let eb = char_to_byte(text, state.cursor_col);
                text.drain(sb..eb);
                state.cursor_col -= 1;
                res.changed = true;
            }
        }
        TermInputEvent::Delete => {
            if state.cursor_col < len {
                state.esc_backup = None;
                let sb = char_to_byte(text, state.cursor_col);
                let eb = char_to_byte(text, state.cursor_col + 1);
                text.drain(sb..eb);
                res.changed = true;
            }
        }
        TermInputEvent::Left => {
            state.cursor_col = state.cursor_col.saturating_sub(1);
        }
        TermInputEvent::Right => {
            state.cursor_col = (state.cursor_col + 1).min(len);
        }
        TermInputEvent::Home => {
            state.cursor_col = 0;
        }
        TermInputEvent::End => {
            state.cursor_col = len;
        }
        TermInputEvent::Enter => {
            state.esc_backup = None;
            res.enter = true;
        }
        TermInputEvent::Escape => {
            if !text.is_empty() {
                state.esc_backup = Some(text.clone());
                text.clear();
                state.cursor_col = 0;
                state.scroll_col = 0;
                res.changed = true;
                res.cleared = true;
            } else {
                if let Some(saved) = state.esc_backup.take() {
                    *text = saved;
                    state.cursor_col = text.chars().count();
                    state.scroll_col = 0;
                    res.changed = true;
                }
                res.blur = true;
                res.escaped = true;
            }
        }
    }

    if res.changed {
        if let Some(filter) = sanitize {
            // Прогоняем префикс до курсора через тот же санитайзер: так курсор
            // точно следует за вставленными/отфильтрованными символами (в т.ч.
            // при вводе HEX-цифры перед `#` — позиция становится `2`, а не `0`).
            let mut prefix_probe: String = text.chars().take(state.cursor_col).collect();
            filter(&mut prefix_probe);
            filter(text);
            let post_len = text.chars().count();
            state.cursor_col = prefix_probe.chars().count().min(post_len);
        }
    }
    res
}

/// Единый интерактивный TUI-виджет строки ввода (`term_input_row`):
///   • одиночный клик по строке мгновенно активирует фокус, ставит курсор в
///     конец строки и включает мигающий блок-курсор;
///   • ширина клип-зоны текста выравнивается вниз до целого числа знакомест
///     `cell_w` (`snap_clip_width`), чтобы текст и курсор никогда не резались
///     пополам на правом краю;
///   • 3-слойная отрисовка курсора с настоящей TUI-инверсией символа:
///       1) строка цветом `pal().accent`;
///       2) прямоугольник курсора (`cell_w × line_h`) цветом `pal().accent`;
///       3) ровно один символ под курсором поверх блока цветом `pal().bg`
///          (в конце строки — пустой акцентный блок);
///   • поддерживаются `Event::Text`, `Event::Paste`, `Event::Copy`,
///     `Backspace` / `Ctrl+Backspace`, `Delete`, `Left`/`Right`/`Home`/`End`
///     с авто-прокруткой по шагу `cell_w`, `Enter` и единый `Escape`
///     (первое нажатие очищает непустую строку, второе снимает фокус).
/// Возвращает `(focused, committed)`.
#[allow(clippy::too_many_arguments)]
fn term_input_row(
    ui: &mut Ui,
    p: &Painter,
    rect: Rect,
    id: Id,
    text: &mut String,
    hint: &str,
    prefix: &str,
    font: &FontId,
    time: f64,
    sanitize: Option<fn(&mut String)>,
    default_value: Option<&str>,
) -> (bool, bool) {
    let ctx = ui.ctx().clone();
    let p_cur = pal();
    let state_id = id.with("tui_input_state");
    let mut state = ctx.data(|d| d.get_temp::<TermInputState>(state_id).unwrap_or_default());

    let hit_rect = rect.intersect(ui.clip_rect());
    let has_hit = hit_rect.width() > 0.0 && hit_rect.height() > 0.0;
    let resp = ui.interact(
        hit_rect,
        id,
        if has_hit {
            Sense::click()
        } else {
            Sense::hover()
        },
    );
    let hovered = has_hit && resp.hovered();
    if hovered {
        ctx.set_cursor_icon(CursorIcon::Text);
    }
    let hov = ctx.animate_bool_with_time(id.with("h"), hovered, 0.08);

    let total_chars = text.chars().count();
    let prefix_w = if prefix.is_empty() {
        0.0
    } else {
        text_width(p, prefix, font)
    };
    let cell_w = mono_advance(p, font).max(1.0);
    let inner_left = rect.left() + prefix_w;
    let available_w = (rect.right() - inner_left).max(0.0);
    let snapped_w = snap_clip_width(available_w, cell_w);
    let clip_right = (inner_left + snapped_w).min(rect.right());
    let visible_cols = ((clip_right - inner_left) / cell_w).floor().max(1.0) as usize;

    let was_focused = ctx.memory(|m| m.has_focus(id));
    let mut just_focused = false;
    let mut lost_focus = false;

    if resp.clicked() {
        if was_focused {
            if let Some(pos) = resp.interact_pointer_pos() {
                let rel_col = ((pos.x - inner_left) / cell_w).round().max(0.0) as usize;
                state.cursor_col = (state.scroll_col + rel_col).min(total_chars);
            }
        } else {
            ctx.memory_mut(|m| m.request_focus(id));
            state.cursor_col = total_chars;
            just_focused = true;
        }
    } else if was_focused {
        let clicked_outside = ui.input(|i| {
            i.pointer.any_pressed()
                && i.pointer
                    .press_origin()
                    .is_some_and(|pos| !rect.contains(pos))
        });
        if clicked_outside {
            state.esc_backup = None;
            ctx.memory_mut(|m| m.surrender_focus(id));
            lost_focus = true;
        }
    }

    let mut focused = ctx.memory(|m| m.has_focus(id));
    if focused && !state.was_focused {
        // Первый вход в фокус (кликом или программным request_focus) —
        // всегда ставим курсор в конец строки и сбрасываем прошлый esc_backup.
        state.cursor_col = total_chars;
        state.esc_backup = None;
        just_focused = true;
    }

    // Блокируем перехват стрелок и Escape встроенной навигацией фокуса egui,
    // пока курсор находится внутри `term_input_row`.
    if focused && !lost_focus {
        ui.memory_mut(|m| {
            m.set_focus_lock_filter(
                id,
                egui::EventFilter {
                    horizontal_arrows: true,
                    vertical_arrows: true,
                    tab: false,
                    escape: true,
                },
            );
        });
    }

    let mut pressed_enter = false;
    let mut escaped = false;
    let mut consumed_esc = false;
    if focused && !lost_focus {
        let events = ui.input(|i| i.events.clone());
        let mut copy_requested = false;
        for ev in events {
            let mapped = match ev {
                egui::Event::Text(s) => Some(TermInputEvent::Text(s)),
                egui::Event::Paste(s) => Some(TermInputEvent::Text(s)),
                egui::Event::Copy => {
                    copy_requested = true;
                    None
                }
                egui::Event::Key {
                    key,
                    pressed: true,
                    modifiers,
                    ..
                } => match key {
                    Key::Backspace => Some(TermInputEvent::Backspace {
                        ctrl: modifiers.ctrl || modifiers.command,
                    }),
                    Key::Delete => Some(TermInputEvent::Delete),
                    Key::ArrowLeft => Some(TermInputEvent::Left),
                    Key::ArrowRight => Some(TermInputEvent::Right),
                    Key::Home => Some(TermInputEvent::Home),
                    Key::End => Some(TermInputEvent::End),
                    Key::Enter => Some(TermInputEvent::Enter),
                    Key::Escape => Some(TermInputEvent::Escape),
                    _ => None,
                },
                _ => None,
            };
            if let Some(tev) = mapped {
                let r = apply_term_input_event(text, &mut state, &tev, sanitize);
                if matches!(tev, TermInputEvent::Escape) {
                    consumed_esc = true;
                }
                if r.enter {
                    pressed_enter = true;
                }
                if r.escaped {
                    escaped = true;
                }
                if r.blur {
                    ctx.memory_mut(|m| m.surrender_focus(id));
                    focused = false;
                    break;
                }
            }
        }
        if consumed_esc {
            ui.input_mut(|i| {
                i.consume_key(egui::Modifiers::NONE, Key::Escape);
            });
        }
        if copy_requested && !text.is_empty() && backend::write_clipboard_text(text).is_ok() {
            request_copy_toast(&ctx);
        }
    }

    let total_chars = text.chars().count();
    state.cursor_col = state.cursor_col.min(total_chars);
    state.scroll_col = apply_input_scroll(state.cursor_col, state.scroll_col, visible_cols, total_chars);
    state.was_focused = focused;

    ctx.data_mut(|d| d.insert_temp(state_id, state.clone()));

    let cy = rect.center().y;
    let prefix_clip = Rect::from_min_max(
        pos2(rect.left(), rect.top()),
        pos2(inner_left.min(rect.right()), rect.bottom()),
    )
    .intersect(p.clip_rect());
    let inner_clip = Rect::from_min_max(
        pos2(inner_left, rect.top()),
        pos2(clip_right, rect.bottom()),
    )
    .intersect(p.clip_rect());

    // Префикс `> `: приглушённый только для пустого нефокусированного поля.
    if !prefix.is_empty() {
        let prefix_base = if text.is_empty() && !focused {
            C_MUTED
        } else {
            p_cur.accent
        };
        let prefix_col = mix(prefix_base, p_cur.hover, hov);
        p.with_clip_rect(prefix_clip).text(
            pos2(rect.left(), cy),
            Align2::LEFT_CENTER,
            prefix,
            font.clone(),
            prefix_col,
        );
    }

    let cur_h = (font.size * 1.05).round().clamp(11.0, 18.0);
    let tp = p.with_clip_rect(inner_clip);

    if text.is_empty() && !focused {
        let hint_col = mix(C_MUTED, p_cur.hover, hov);
        tp.text(
            pos2(inner_left, cy),
            Align2::LEFT_CENTER,
            hint,
            font.clone(),
            hint_col,
        );
        if hov > 0.001 {
            let hint_w = text_width(p, hint, font).min((clip_right - inner_left - CURSOR_GAP - CURSOR_W).max(0.0));
            draw_block_cursor_h(p, inner_left + hint_w, cy, cur_h, time, hov, p_cur.hover);
        }
    } else {
        let visible_start_b = char_to_byte(text, state.scroll_col);
        let visible_text = &text[visible_start_b..];
        let value_col = if focused {
            p_cur.accent
        } else {
            mix(p_cur.accent, p_cur.hover, hov)
        };

        let galley = p.layout_no_wrap(visible_text.to_string(), font.clone(), value_col);
        let gh = galley.size().y;
        let galley_pos = pos2(inner_left, cy - gh * 0.5);

        if focused && ui.input(|i| i.focused) {
            let (cur_top, cur_bottom) =
                terminal_cursor_y_bounds(p, galley_pos.y, &galley, font, cy, cur_h);
            let local_col = state.cursor_col.saturating_sub(state.scroll_col);
            let visible_len = visible_text.chars().count();
            let c0 = egui::text::CCursor::new(local_col.min(visible_len));
            let x0 = galley_pos.x + galley.pos_from_cursor(c0).min.x;
            let x1 = if local_col < visible_len {
                let c1 = egui::text::CCursor::new((local_col + 1).min(visible_len));
                let raw_x1 = galley_pos.x + galley.pos_from_cursor(c1).min.x;
                raw_x1.max(x0 + 1.0)
            } else {
                x0 + cell_w
            };

            // Режим мигания зависит от глобального флага `smooth_animations`:
            //   • false (по умолчанию) — дискретное TUI-мигание (жёсткое вкл/выкл,
            //     без полупрозрачности), в активной фазе символ под курсором
            //     подменяется пробелом `' '` в 1-м слое;
            //   • true — плавная синусоида alpha ∈ [0.0, 1.0]: базовый символ
            //     в 1-м слое рисуется с инверсной альфой `1.0 - alpha`, блок
            //     курсора и инвертированный символ 3-го слоя — с альфой `alpha`,
            //     что исключает двоение на промежуточных кадрах.
            let smooth = is_smooth_animations(&ctx);
            let alpha = input_cursor_alpha(time, smooth);
            if alpha > 0.001 {
                let cursor_a = (255.0 * alpha).round().clamp(0.0, 255.0) as u8;
                let inv_a = (255.0 * (1.0 - alpha)).round().clamp(0.0, 255.0) as u8;
                let cursor_ch = text.chars().nth(state.cursor_col);
                let mut ch_buf = [0u8; 4];
                let ch_str: Option<&str> = cursor_ch.map(|ch| &*ch.encode_utf8(&mut ch_buf));

                // Слой 1: строка с пробелом на позиции `cursor_col`.
                let base_galley = if local_col < visible_len {
                    let masked: String = visible_text
                        .chars()
                        .enumerate()
                        .map(|(i, ch)| if i == local_col { ' ' } else { ch })
                        .collect();
                    p.layout_no_wrap(masked, font.clone(), value_col)
                } else {
                    galley.clone()
                };
                tp.galley_with_override_text_color(galley_pos, base_galley, value_col);

                // Плавный режим: базовый символ под курсором с инверсной альфой `1.0 - alpha`
                // в тех же точных координатах `pos2(x0, cy)` (без двоения).
                if inv_a > 0 {
                    if let Some(s) = ch_str {
                        tp.text(
                            pos2(x0, cy),
                            Align2::LEFT_CENTER,
                            s,
                            font.clone(),
                            rgba(value_col, inv_a),
                        );
                    }
                }

                // Слой 2: прямоугольник курсора точно от x0 до x1 из Galley.
                let ppp = p.ctx().pixels_per_point().max(1.0);
                let px_left = (x0 * ppp).floor() / ppp;
                let px_right = (x1 * ppp).ceil() / ppp;
                let px_top = (cur_top * ppp).floor() / ppp;
                let px_bot = (cur_bottom * ppp).ceil() / ppp;
                tp.rect_filled(
                    Rect::from_min_max(pos2(px_left, px_top), pos2(px_right, px_bot)),
                    0.0,
                    if cursor_a == 255 {
                        p_cur.accent
                    } else {
                        rgba(p_cur.accent, cursor_a)
                    },
                );

                // Слой 3: ровно один инвертированный символ строго в pos2(x0, cy)
                // с тем же Align2::LEFT_CENTER и FontId, что и вся строка.
                if let Some(s) = ch_str {
                    tp.text(
                        pos2(x0, cy),
                        Align2::LEFT_CENTER,
                        s,
                        font.clone(),
                        if cursor_a == 255 {
                            p_cur.bg
                        } else {
                            rgba(p_cur.bg, cursor_a)
                        },
                    );
                }
            } else {
                // Погасшая фаза курсора: обычная строка без наложений.
                tp.galley_with_override_text_color(galley_pos, galley, value_col);
            }
        } else {
            tp.galley_with_override_text_color(galley_pos, galley, value_col);
            if hov > 0.001 && !just_focused {
                let shown_w = text_width(p, visible_text, font)
                    .min((clip_right - inner_left - CURSOR_GAP - CURSOR_W).max(0.0));
                draw_block_cursor_h(p, inner_left + shown_w, cy, cur_h, time, hov, p_cur.hover);
            }
        }
    }

    let commit = !escaped && (lost_focus || (focused && pressed_enter));
    if commit && text.trim().is_empty() {
        if let Some(def) = default_value {
            *text = def.to_string();
            state.cursor_col = text.chars().count();
            state.scroll_col = 0;
            state.esc_backup = None;
            ctx.data_mut(|d| d.insert_temp(state_id, state.clone()));
        }
    }
    (focused, commit)
}

/// Куда красится текст при наведении: всегда кислотно-светло-зелёный,
/// совпадающий с цветом терминального курсора на пике непрозрачности.
fn hover_target_color(_base: Color32) -> Color32 {
    pal().hover
}

/// Плавная (синус + smoothstep) прозрачность курсора: 2 Гц, без резких скачков.
fn cursor_blink(time: f64) -> f32 {
    let phase = 0.5 + 0.5 * (time * CURSOR_HZ * std::f64::consts::TAU).sin();
    let smooth = phase * phase * (3.0 - 2.0 * phase);
    (0.16 + 0.84 * smooth) as f32
}

/// Альфа-канал курсора поля ввода `term_input_row` в диапазоне `0.0..=1.0`:
///   • `smooth == false` — дискретное вкл/выкл (`1.0` / `0.0`);
///   • `smooth == true` — гладкая синусоида с smoothstep по всей шкале `0.0..=1.0`.
fn input_cursor_alpha(time: f64, smooth: bool) -> f32 {
    if smooth {
        let phase = 0.5 + 0.5 * (time * CURSOR_HZ * std::f64::consts::TAU).sin();
        let s = phase * phase * (3.0 - 2.0 * phase);
        s.clamp(0.0, 1.0) as f32
    } else if (time * CURSOR_HZ).rem_euclid(1.0) < 0.55 {
        1.0
    } else {
        0.0
    }
}

/// Вычислить стабильные вертикальные границы `(top, bottom)` блочного курсора
/// по эталонному набору самых высоких/низких глифов шрифта и фактическим глифам
/// строки `galley` (относительно `galley_pos_y`). Высота не прыгает при движении
/// курсора между строчными и заглавными буквами и накрывает выносные элементы
/// `Й`, `Ё`, `Y`, `Q`, `y`, `p`, `g`, `q`, `_`.
fn terminal_cursor_y_bounds(
    p: &Painter,
    galley_pos_y: f32,
    galley: &egui::Galley,
    font: &FontId,
    fallback_cy: f32,
    fallback_h: f32,
) -> (f32, f32) {
    let mut min_y = f32::INFINITY;
    let mut max_y = f32::NEG_INFINITY;
    let mut include_row = |row: &egui::epaint::text::Row| {
        for g in &row.glyphs {
            if !g.uv_rect.is_nothing() {
                let top = g.pos.y + g.uv_rect.offset.y;
                let bot = top + g.uv_rect.size.y;
                min_y = min_y.min(top);
                max_y = max_y.max(bot);
            }
        }
    };
    let ref_galley = p.layout_no_wrap("ЙЁYQypgq_".to_string(), font.clone(), C_WHITE);
    if let Some(ref_row) = ref_galley.rows.first() {
        include_row(ref_row);
    }
    if let Some(row) = galley.rows.first() {
        include_row(row);
    }
    if min_y.is_finite() && max_y.is_finite() && max_y > min_y {
        (galley_pos_y + min_y, galley_pos_y + max_y)
    } else {
        (fallback_cy - fallback_h * 0.5, fallback_cy + fallback_h * 0.5)
    }
}

/// Нарисовать прямоугольный терминальный курсор заданной ширины и вертикальных
/// границ `[top_y, bottom_y]` с левым краем `left_x` (округление наружу к сетке
/// физических пикселей с учётом DPI), с плавным миганием 2 Гц.
#[allow(clippy::too_many_arguments)]
fn draw_block_cursor_rect(
    p: &Painter,
    left_x: f32,
    width: f32,
    top_y: f32,
    bottom_y: f32,
    time: f64,
    strength: f32,
    color: Color32,
) {
    if strength <= 0.001 {
        return;
    }
    let alpha = (255.0 * strength.clamp(0.0, 1.0) * cursor_blink(time)).round();
    let alpha = alpha.clamp(0.0, 255.0) as u8;
    if alpha == 0 {
        return;
    }
    let ppp = p.ctx().pixels_per_point().max(1.0);
    let left = (left_x * ppp).floor() / ppp;
    let right = ((left_x + width) * ppp).ceil() / ppp;
    let top = (top_y * ppp).floor() / ppp;
    let bottom = (bottom_y * ppp).ceil() / ppp;
    p.rect_filled(
        Rect::from_min_max(pos2(left, top), pos2(right.max(left + width), bottom.max(top))),
        0.0,
        rgba(color, alpha),
    );
}

/// Нарисовать прямоугольный терминальный курсор указанного цвета вплотную
/// справа от текста (зазор 3 px), с плавным миганием 2 Гц.
fn draw_block_cursor_h(
    p: &Painter,
    text_right_x: f32,
    cy: f32,
    h: f32,
    time: f64,
    strength: f32,
    color: Color32,
) {
    draw_block_cursor_rect(
        p,
        text_right_x + CURSOR_GAP,
        CURSOR_W,
        cy - h * 0.5,
        cy + h * 0.5,
        time,
        strength,
        color,
    );
}

/// Нарисовать hover-курсор вплотную справа от текста (зазор 3 px).
fn draw_term_cursor(
    p: &Painter,
    text_right_x: f32,
    cy: f32,
    font: &FontId,
    time: f64,
    hover_t: f32,
) {
    let h = (font.size * 1.05).round().clamp(11.0, 18.0);
    draw_block_cursor_h(p, text_right_x, cy, h, time, hover_t, pal().hover);
}

/// Параметры единого интерактивного терминального элемента (`term_item`).
struct TermItemOpts<'a> {
    id: Id,
    rect: Rect,
    text: &'a str,
    text_x: f32,
    cy: f32,
    font: &'a FontId,
    base: Color32,
    enabled: bool,
    /// Краткая терминальная инверсия при клике (акцентный фон + #0D0D0D).
    invert_on_click: bool,
    /// Включить marquee при нехватке ширины внутри `text_clip_right`.
    marquee_when_active: bool,
    /// Внешний флаг активности marquee (например, выбранный/активный сервер).
    marquee_force: bool,
    /// Правая граница текстовой области (по умолчанию `rect.right() - CURSOR_GAP - CURSOR_W`).
    text_max_right: Option<f32>,
    /// Показывать ли мигающий блок-курсор `█` справа при наведении.
    show_cursor: bool,
}

/// Результат взаимодействия с единым примитивом `term_item`.
struct TermItemResponse {
    clicked: bool,
    hovered: bool,
}

/// ЕДИНЫЙ базовый движок для всех кнопок, переключателей (`ONLY`, `АВТОЗАПУСК`,
/// пресеты `ACCENT_PRESETS`, строки списков) и копируемых элементов (`IP`, `ENDPOINT`).
/// Обеспечивает: хитбокс с учётом `ui.clip_rect()`, анимацию hover, мигающий
/// курсор `█`, опциональную бегущую строку и вспышку инверсии при клике.
fn term_item(
    ui: &mut Ui,
    ctx: &Context,
    p: &Painter,
    opts: TermItemOpts<'_>,
) -> TermItemResponse {
    let (resp, hovered, t) = term_interact_clipped(ui, ctx, opts.id, opts.rect, opts.enabled);
    let clicked = opts.enabled && resp.clicked();
    let time = ui.input(|i| i.time);
    let flashing = if opts.invert_on_click {
        term_copy_flash(
            ctx,
            opts.id,
            time,
            clicked,
            resp.is_pointer_button_down_on(),
            opts.enabled,
        )
    } else {
        false
    };

    let text_right_limit = opts
        .text_max_right
        .unwrap_or_else(|| opts.rect.right() - CURSOR_GAP - CURSOR_W)
        .max(opts.text_x);
    let text_clip = Rect::from_min_max(
        pos2(opts.text_x, opts.rect.top()),
        pos2(text_right_limit, opts.rect.bottom()),
    )
    .intersect(p.clip_rect());

    let galley = p.layout_no_wrap(opts.text.to_string(), opts.font.clone(), opts.base);
    let tw = galley.size().x;
    let gh = galley.size().y;
    let galley_pos = pos2(opts.text_x, opts.cy - gh * 0.5);
    let cur_h = (opts.font.size * 1.05).round().clamp(11.0, 18.0);
    let (cur_top, cur_bottom) =
        terminal_cursor_y_bounds(p, galley_pos.y, &galley, opts.font, opts.cy, cur_h);
    let ppp = p.ctx().pixels_per_point().max(1.0);

    let available_w = (text_right_limit - opts.text_x).max(0.0);

    if flashing {
        let (flash_galley, flash_w) = if tw > available_w + 0.01 {
            let chars: Vec<char> = opts.text.chars().collect();
            let visible = slice_chars_fitting_width(p, &chars, 0, opts.font, available_w);
            let fg = p.layout_no_wrap(visible, opts.font.clone(), C_TERM_INV_FG);
            let fw = fg.size().x;
            (fg, fw)
        } else {
            (galley, tw)
        };
        let flash_pos = pos2(opts.text_x, opts.cy - flash_galley.size().y * 0.5);
        let px_left = (opts.text_x * ppp).floor() / ppp;
        let px_right = ((opts.text_x + flash_w).min(text_right_limit) * ppp).ceil() / ppp;
        let px_top = (cur_top * ppp).floor() / ppp;
        let px_bot = (cur_bottom * ppp).ceil() / ppp;
        p.rect_filled(
            Rect::from_min_max(pos2(px_left, px_top), pos2(px_right, px_bot)),
            0.0,
            pal().accent,
        );
        p.galley_with_override_text_color(flash_pos, flash_galley, C_TERM_INV_FG);
    } else {
        let (col, cursor_t) = if opts.enabled {
            (mix(opts.base, hover_target_color(opts.base), t), t)
        } else {
            (C_MUTED, 0.0)
        };
        let right_x = if opts.marquee_when_active {
            let (rx, _overflowing) = draw_marquee_text(
                p,
                opts.id,
                text_clip,
                opts.text_x,
                opts.cy,
                opts.text,
                opts.font,
                col,
                hovered || opts.marquee_force,
            );
            rx
        } else if tw > available_w + 0.01 {
            let chars: Vec<char> = opts.text.chars().collect();
            let visible = slice_chars_fitting_width(p, &chars, 0, opts.font, available_w);
            let vis_galley = p.layout_no_wrap(visible, opts.font.clone(), col);
            let vis_w = vis_galley.size().x;
            let vis_pos = pos2(opts.text_x, opts.cy - vis_galley.size().y * 0.5);
            p.galley_with_override_text_color(vis_pos, vis_galley, col);
            (opts.text_x + vis_w).min(text_right_limit)
        } else {
            p.galley_with_override_text_color(galley_pos, galley, col);
            (opts.text_x + tw).min(text_right_limit)
        };
        if opts.show_cursor && cursor_t > 0.001 {
            draw_block_cursor_rect(
                p,
                right_x + CURSOR_GAP,
                CURSOR_W,
                cur_top,
                cur_bottom,
                time,
                cursor_t,
                pal().hover,
            );
        }
    }

    TermItemResponse { clicked, hovered }
}

/// Текстовая кнопка с левым выравниванием (обёртка над единым `term_item`).
/// Возвращает `(clicked, hovered)` по фактическому `Response` от egui.
#[allow(clippy::too_many_arguments)]
fn text_button_left_ex(
    ui: &mut Ui,
    ctx: &Context,
    p: &Painter,
    id: Id,
    x: f32,
    cy: f32,
    text: &str,
    font: &FontId,
    base: Color32,
    enabled: bool,
) -> (bool, bool) {
    let tw = text_width(p, text, font);
    let row_h = (font.size + 10.0).max(24.0);
    let rect = Rect::from_min_size(
        pos2(x - 2.0, cy - row_h * 0.5),
        vec2(tw + CURSOR_GAP + CURSOR_W + 8.0, row_h),
    );
    let r = term_item(
        ui,
        ctx,
        p,
        TermItemOpts {
            id,
            rect,
            text,
            text_x: x,
            cy,
            font,
            base,
            enabled,
            invert_on_click: false,
            marquee_when_active: false,
            marquee_force: false,
            text_max_right: Some(x + tw + 1.0),
            show_cursor: true,
        },
    );
    (r.clicked, r.hovered)
}

/// Текстовая кнопка с левым выравниванием (обёртка над `text_button_left_ex`).
#[allow(clippy::too_many_arguments)]
fn text_button_left(
    ui: &mut Ui,
    ctx: &Context,
    p: &Painter,
    id: Id,
    x: f32,
    cy: f32,
    text: &str,
    font: &FontId,
    base: Color32,
    enabled: bool,
) -> bool {
    text_button_left_ex(ui, ctx, p, id, x, cy, text, font, base, enabled).0
}

/// Единый терминальный копируемый текст (обёртка над `term_item` с `invert_on_click`).
/// Возвращает `true`, если был клик.
#[allow(clippy::too_many_arguments)]
fn copyable_text_left(
    ui: &mut Ui,
    ctx: &Context,
    p: &Painter,
    id: Id,
    x: f32,
    cy: f32,
    text: &str,
    font: &FontId,
    base: Color32,
    enabled: bool,
) -> bool {
    let tw = text_width(p, text, font);
    let row_h = (font.size + 10.0).max(24.0);
    let max_right = ui.clip_rect().right().max(x + 1.0);
    let shown_w = tw.min((max_right - x - CURSOR_GAP - CURSOR_W).max(0.0));
    let rect = Rect::from_min_size(
        pos2(x - 2.0, cy - row_h * 0.5),
        vec2(shown_w + CURSOR_GAP + CURSOR_W + 8.0, row_h),
    );
    term_item(
        ui,
        ctx,
        p,
        TermItemOpts {
            id,
            rect,
            text,
            text_x: x,
            cy,
            font,
            base,
            enabled,
            invert_on_click: true,
            marquee_when_active: true,
            marquee_force: false,
            text_max_right: Some((max_right - CURSOR_GAP - CURSOR_W).max(x)),
            show_cursor: true,
        },
    )
    .clicked
}

/// Многострочный копируемый блок (диагностика в `OPT`): использует те же
/// механизмы хитбокса с `clip_rect`, hover-подсветки, мигающего `█`,
/// бегущей строки для длинных строк и вспышки инверсии (`pal().accent` + `#0D0D0D`).
#[allow(clippy::too_many_arguments)]
fn copyable_block(
    ui: &mut Ui,
    ctx: &Context,
    p: &Painter,
    id: Id,
    rect: Rect,
    line_y0: f32,
    line_step: f32,
    lines: &[String],
    font: &FontId,
    base: Color32,
    enabled: bool,
) -> bool {
    let (resp, hovered, t) = term_interact_clipped(ui, ctx, id, rect, enabled);
    let clicked = enabled && resp.clicked();
    let time = ui.input(|i| i.time);
    let flashing = term_copy_flash(
        ctx,
        id,
        time,
        clicked,
        resp.is_pointer_button_down_on(),
        enabled,
    );

    let text_right_limit = (rect.right() - CURSOR_GAP - CURSOR_W).max(rect.left());
    let text_clip = Rect::from_min_max(
        pos2(rect.left(), rect.top()),
        pos2(text_right_limit, rect.bottom()),
    )
    .intersect(p.clip_rect());
    let ppp = p.ctx().pixels_per_point().max(1.0);
    let cur_h = (font.size * 1.05).round().clamp(11.0, 18.0);
    let col = if enabled {
        mix(base, hover_target_color(base), t)
    } else {
        C_MUTED
    };

    let mut last_right_x = rect.left();
    let mut last_cur = (line_y0 - cur_h * 0.5, line_y0 + cur_h * 0.5);

    for (i, line) in lines.iter().enumerate() {
        let lcy = line_y0 + i as f32 * line_step;
        let galley = p.layout_no_wrap(line.clone(), font.clone(), base);
        let tw = galley.size().x;
        let gh = galley.size().y;
        let galley_pos = pos2(rect.left(), lcy - gh * 0.5);
        let (cur_top, cur_bottom) =
            terminal_cursor_y_bounds(p, galley_pos.y, &galley, font, lcy, cur_h);
        if flashing {
            let available_w = (text_right_limit - rect.left()).max(0.0);
            let (flash_galley, flash_w) = if tw > available_w + 0.01 {
                let chars: Vec<char> = line.chars().collect();
                let visible = slice_chars_fitting_width(p, &chars, 0, font, available_w);
                let fg = p.layout_no_wrap(visible, font.clone(), C_TERM_INV_FG);
                let fw = fg.size().x;
                (fg, fw)
            } else {
                (galley, tw)
            };
            let px_left = (rect.left() * ppp).floor() / ppp;
            let px_right = ((rect.left() + flash_w).min(text_right_limit) * ppp).ceil() / ppp;
            let px_top = (cur_top * ppp).floor() / ppp;
            let px_bot = (cur_bottom * ppp).ceil() / ppp;
            p.rect_filled(
                Rect::from_min_max(pos2(px_left, px_top), pos2(px_right, px_bot)),
                0.0,
                pal().accent,
            );
            p.galley_with_override_text_color(
                pos2(rect.left(), lcy - flash_galley.size().y * 0.5),
                flash_galley,
                C_TERM_INV_FG,
            );
        } else {
            let (rx, _overflowing) = draw_marquee_text(
                p,
                id.with(("ln", i)),
                text_clip,
                rect.left(),
                lcy,
                line,
                font,
                col,
                hovered,
            );
            last_right_x = rx;
        }
        last_cur = (cur_top, cur_bottom);
    }

    if !flashing && enabled && t > 0.001 {
        draw_block_cursor_rect(
            p,
            last_right_x + CURSOR_GAP,
            CURSOR_W,
            last_cur.0,
            last_cur.1,
            time,
            t,
            pal().hover,
        );
    }
    clicked
}

/// Строка-тумблер (обёртка над единым `term_item`): состояние задаётся только
/// цветом текста (включено — `pal().accent`, выключено — `C_MUTED`), длинные
/// подписи прокручиваются ping-pong marquee при наведении.
#[allow(clippy::too_many_arguments)]
fn term_toggle_row(
    ui: &mut Ui,
    ctx: &Context,
    p: &Painter,
    rect: Rect,
    id: Id,
    label: &str,
    on: bool,
    enabled: bool,
) -> bool {
    let font = font_md();
    let upper = label.to_uppercase();
    let label_base = if on { pal().accent } else { C_MUTED };
    term_item(
        ui,
        ctx,
        p,
        TermItemOpts {
            id,
            rect,
            text: &upper,
            text_x: rect.left(),
            cy: rect.center().y,
            font: &font,
            base: label_base,
            enabled,
            invert_on_click: false,
            marquee_when_active: true,
            marquee_force: false,
            text_max_right: Some((rect.right() - CURSOR_GAP - CURSOR_W - 2.0).max(rect.left())),
            show_cursor: true,
        },
    )
    .clicked
}

/// Пересчёт события `MouseWheel` в целое число дискретных строк с
/// аккумулятором пикселей для тачпада (`MouseWheelUnit::Point`) и прямым
/// шагом по строкам для колёсика мыши (`MouseWheelUnit::Line`).
fn accumulate_discrete_wheel(
    unit: egui::MouseWheelUnit,
    delta_y: f32,
    step: f32,
    page_rows: f32,
    pt_acc: &mut f32,
) -> f32 {
    if delta_y == 0.0 {
        return 0.0;
    }
    let step = step.max(1.0);
    match unit {
        egui::MouseWheelUnit::Line => {
            *pt_acc = 0.0;
            let r = delta_y.round();
            if r == 0.0 {
                delta_y.signum()
            } else {
                r
            }
        }
        egui::MouseWheelUnit::Page => {
            *pt_acc = 0.0;
            let r = (delta_y * page_rows.max(1.0)).round();
            if r == 0.0 {
                delta_y.signum()
            } else {
                r
            }
        }
        egui::MouseWheelUnit::Point => {
            if *pt_acc * delta_y < 0.0 {
                *pt_acc = 0.0;
            }
            *pt_acc += delta_y;
            let whole = (*pt_acc / step).trunc();
            if whole != 0.0 {
                *pt_acc -= whole * step;
            }
            whole
        }
    }
}

/// ЕДИНЫЙ скролл-контейнер для всех прокручиваемых списков (`VPN`, `OPT`, `APPS`):
/// единый `clip_rect`, скорость прокрутки колёсиком, отсечение кликов невидимых
/// элементов за границей списка и тонкий 2 px ползунок без фонового трека.
/// В дискретном режиме (`smooth_animations == false`, по умолчанию) прокрутка
/// колёсиком и ползунком квантуется строго по высоте одной строки (`row_step`).
#[allow(clippy::too_many_arguments)]
fn term_scroll_area<R>(
    ui: &mut Ui,
    ctx: &Context,
    p: &Painter,
    id: Id,
    body: Rect,
    scrollbar_x: f32,
    content_h: f32,
    row_step: f32,
    min_thumb_h: f32,
    scroll: &mut f32,
    scroll_at: &mut Option<Instant>,
    add_contents: impl FnOnce(&mut Ui, &Painter, f32) -> R,
) -> R {
    let smooth = is_smooth_animations(ctx);
    let step = row_step.max(1.0);
    let snapped_height = snap_scroll_height(body.height(), step);
    let snapped_body = Rect::from_min_size(body.min, vec2(body.width(), snapped_height));
    let raw_max_scroll = (content_h - snapped_body.height()).max(0.0);
    let max_scroll = if smooth || raw_max_scroll <= 0.0 {
        raw_max_scroll
    } else {
        (raw_max_scroll / step).ceil() * step
    };
    let effective_content_h = if smooth || raw_max_scroll <= 0.0 {
        content_h
    } else {
        snapped_body.height() + max_scroll
    };
    if let Some(pos) = ctx.pointer_hover_pos() {
        if snapped_body.contains(pos) && max_scroll > 0.0 {
            if smooth {
                let delta = ui.input(|i| i.smooth_scroll_delta.y);
                if delta != 0.0 {
                    *scroll = (*scroll - delta).clamp(0.0, max_scroll);
                    *scroll_at = Some(Instant::now());
                }
            } else {
                let acc_id = id.with("wheel_pt_acc");
                let mut pt_acc = ctx.data(|d| d.get_temp::<f32>(acc_id).unwrap_or(0.0));
                let page_rows = (snapped_body.height() / step).floor().max(1.0);
                let mut rows = 0.0f32;
                ui.input(|i| {
                    for e in &i.events {
                        if let egui::Event::MouseWheel { unit, delta, .. } = e {
                            rows += accumulate_discrete_wheel(
                                *unit,
                                delta.y,
                                step,
                                page_rows,
                                &mut pt_acc,
                            );
                        }
                    }
                });
                ctx.data_mut(|d| d.insert_temp(acc_id, pt_acc));
                if rows != 0.0 {
                    let target = *scroll - rows * step;
                    *scroll = ((target / step).round() * step).clamp(0.0, max_scroll);
                    *scroll_at = Some(Instant::now());
                }
            }
        }
    }
    *scroll = if smooth {
        scroll.clamp(0.0, max_scroll)
    } else {
        ((*scroll / step).round() * step).clamp(0.0, max_scroll)
    };
    let current_scroll = *scroll;
    let res = ui
        .scope(|ui| {
            ui.shrink_clip_rect(snapped_body);
            let bp = p.with_clip_rect(snapped_body);
            add_contents(ui, &bp, current_scroll)
        })
        .inner;
    draw_vscrollbar(
        ui,
        ctx,
        p,
        id,
        scrollbar_x,
        snapped_body.top(),
        snapped_body.bottom(),
        effective_content_h,
        snapped_body.height(),
        min_thumb_h,
        scroll,
        scrollbar_wheel_active(*scroll_at),
        if smooth { None } else { Some(step) },
    );
    res
}

// ---------------- ASCII-кнопка OFF / ON с круговым радаром ----------------

/// Высота блока радара 2×2 символа Брайля (матрица точек 4×4).
const RADAR_BLOCK_H: f32 = 32.0;
/// Горизонтальный зазор между блоком радара и подписью `OFF` / `ON`.
const RADAR_TEXT_GAP: f32 = 9.0;
/// Шаг между двумя знаками Брайля по горизонтали: шрифт 20px, точки внутри
/// знака разнесены на 5 px, поэтому два знака дают ровные 4 столбца точек.
const RADAR_COL_SHIFT: f32 = 10.7;
/// Сдвиг второй строки знаков Брайля по вертикали (два ряда точек = 10 px).
const RADAR_ROW_SHIFT: f32 = 10.0;
/// Ширина блока радара для раскладки (крайние точки + их диаметр).
const RADAR_W: f32 = 22.0;

/// Свечение одной точки матрицы 4×4 от виртуального луча радара.
/// `beam` растёт по часовой стрелке; `delta` — насколько точка уже пройдена
/// лучом, поэтому за лучом тянется плавно затухающий шлейф.
fn radar_dot_glow(row: usize, col: usize, beam: f32, trail: f32) -> f32 {
    let dx = col as f32 - 1.5;
    let dy = row as f32 - 1.5;
    let ang = dy.atan2(dx);
    let delta = (beam - ang).rem_euclid(std::f32::consts::TAU);
    let tail = (1.0 - delta / trail).clamp(0.0, 1.0);
    tail.powf(1.75)
}

/// Компактная ASCII-кнопка питания в одну строку (левый край `x`):
/// слева квадратный блок 2×2 символов Брайля (матрица точек 4×4), справа
/// подпись `OFF` / `ON` (`INIT` при подключении). Луч радара вращается по
/// часовой стрелке, оставляя за собой светящийся затухающий шлейф:
///   • выключено — очень медленное тусклое сканирование, всё `#8E9692`;
///   • подключение — быстрое вращение с ярким хвостом, `INIT`;
///   • включено — плавное непрерывное вращение с зелёным шлейфом, `ON`,
///     всё ярко-зелёное `#39FF14`.
/// При наведении кнопка подсвечивается кислотно-зелёным `#66FF44`, а справа
/// от подписи мигает терминальный курсор. Клик возвращает `true`.
#[allow(clippy::too_many_arguments)]
fn ascii_radar_power(
    ui: &mut Ui,
    ctx: &Context,
    p: &Painter,
    id: Id,
    x: f32,
    top: f32,
    on: bool,
    busy: bool,
    enabled: bool,
) -> bool {
    let font = font_md();
    let time = ui.input(|i| i.time);
    let connecting = busy && on;
    let label = if connecting {
        "INIT"
    } else if on {
        "ON"
    } else {
        "OFF"
    };
    let label_w = text_width(p, label, &font);
    let radar_font = font_lg();
    let text_x = x + RADAR_W + RADAR_TEXT_GAP;
    let cy = top + RADAR_BLOCK_H * 0.5;

    let hit = Rect::from_min_max(
        pos2(x - 4.0, top - 2.0),
        pos2(
            text_x + label_w + CURSOR_GAP + CURSOR_W + 8.0,
            top + RADAR_BLOCK_H + 2.0,
        ),
    );
    let resp = ui.interact(
        hit,
        id,
        if enabled {
            Sense::click()
        } else {
            Sense::hover()
        },
    );
    if enabled && resp.hovered() {
        ctx.set_cursor_icon(CursorIcon::PointingHand);
    }
    let hov = ctx.animate_bool_with_time(id.with("h"), enabled && resp.hovered(), 0.08);

    // Базовый цвет состояния: OFF — #8E9692, ON/INIT — #39FF14;
    // hover плавно переводит всё в кислотно-зелёный #66FF44.
    let state_col = if on { pal().accent } else { C_MUTED };
    let col = if enabled {
        mix(state_col, pal().hover, hov)
    } else {
        state_col
    };
    // Выключенный радар светится тускло; на hover яркость тоже растёт.
    let state_scale = if on { 1.0 } else { 0.66 + 0.34 * hov };

    // Скорость луча и длина шлейфа по состояниям.
    let (speed, trail) = if connecting {
        (8.0_f64, 3.9_f32)
    } else if on {
        (3.4_f64, 2.8_f32)
    } else {
        (0.55_f64, 1.8_f32)
    };
    let beam = -std::f32::consts::FRAC_PI_2
        + (time * speed).rem_euclid(std::f64::consts::TAU) as f32;

    // 2×2 символа Брайля = матрица точек 4×4: в каждом знаке используем
    // верхние 2×2 точки (биты 0x01, 0x02, 0x08, 0x10). Шрифт Брайля 20px,
    // сдвиги 10.7 px / 10 px дают ровную квадратную сетку 4×4 (~18×18 px).
    let cell_full = char::from_u32(0x2800 + 0x1b).unwrap_or(' ');
    // Верхняя строка знаков и вторая строка ниже на два ряда точек (10 px).
    // В egui строка с Align2::LEFT_CENTER визуально садится чуть ниже якоря,
    // поэтому обе строки сдвинуты вниз, чтобы центр матрицы совпал с центром
    // подписи OFF / ON (а не висел выше неё).
    let row_ys = [cy + 2.0, cy + 2.0 + RADAR_ROW_SHIFT];
    for (cr, &py) in row_ys.iter().enumerate() {
        for cc in 0..2 {
            let px = x + cc as f32 * RADAR_COL_SHIFT;
            let mut trail_bits = 0_u8;
            let mut max_glow = 0.0_f32;
            for lr in 0..2 {
                for lc in 0..2 {
                    let row = cr * 2 + lr;
                    let colm = cc * 2 + lc;
                    let g = radar_dot_glow(row, colm, beam, trail);
                    if g > 0.05 {
                        let bit = match (lr, lc) {
                            (0, 0) => 0x01,
                            (1, 0) => 0x02,
                            (0, 1) => 0x08,
                            _ => 0x10,
                        };
                        trail_bits |= bit;
                        if g > max_glow {
                            max_glow = g;
                        }
                    }
                }
            }
            // Тусклая базовая сетка из всех 4 точек.
            let base_t = 0.18 * state_scale;
            p.text(
                pos2(px, py),
                Align2::LEFT_CENTER,
                cell_full,
                radar_font.clone(),
                mix(pal().bg, col, base_t.clamp(0.0, 1.0)),
            );
            // Светящиеся точки в пределах шлейфа луча.
            if trail_bits != 0 {
                let ch = char::from_u32(0x2800 + trail_bits as u32).unwrap_or(' ');
                let t = ((0.30 + 0.70 * max_glow) * state_scale).clamp(0.0, 1.0);
                p.text(
                    pos2(px, py),
                    Align2::LEFT_CENTER,
                    ch,
                    radar_font.clone(),
                    mix(pal().bg, col, t),
                );
            }
        }
    }

    p.text(
        pos2(text_x, cy),
        Align2::LEFT_CENTER,
        label,
        font.clone(),
        col,
    );
    draw_term_cursor(
        p,
        text_x + label_w,
        cy,
        &font,
        time,
        if enabled { hov } else { 0.0 },
    );

    enabled && resp.clicked()
}
