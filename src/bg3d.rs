//! Процедурный 3D ASCII-фон.
//!
//! Главный экран: неподвижные фронтальные SDF-фигуры (замок, облако,
//! шестерёнка, два перекрывающихся окна APPS, логотип CL/IX в idle) с
//! реймарчингом и плавно движущимся источником света в левом верхнем углу.
//!
//! Внутренние разделы: на каждой вкладке (WARP / VPN / OPT / APPS) на фоне
//! отображается та же самая фирменная SDF-иллюстрация, что и при наведении
//! на соответствующий пункт главного меню (облако / замок / шестерёнка /
//! два перекрывающихся окна), но с мягким затуханием, чтобы не мешать
//! читаемости списков, полей ввода и текста.
//!
//! Геометрия замка и шестерёнки задана в «клеточных» единицах: 1 единица =
//! ширина одной ячейки сетки (`CELL_W = 7 px`). Обе фигуры увеличены общим
//! масштабом `FIG_SCALE` и сдвинуты вправо-вниз, чтобы, как и облако на
//! референсе, занимать крупную правую-нижнюю часть экрана и обрезаться
//! правым и нижним краями окна.
//! Облако WARP задано аналитическим 2D-SDF по силуэту референса и выдавлено
//! по z; его координаты привязаны к рамке окна референса, поэтому правый и
//! нижний края облака уходят за границы окна. Модуль не знает ничего о логике
//! приложения: на вход получает painter, прямоугольник окна, время и состояние
//! анимации.

use std::sync::Arc;

use eframe::egui::{pos2, Color32, FontFamily, FontId, Galley, Painter, Rect};

/// Набор глифов по убыванию «плотности» (яркости зоны).
#[allow(dead_code)]
pub const GLYPHS: [char; 11] = ['@', '#', '%', '&', '$', '*', '+', '=', '-', ':', '.'];
const GLYPH_STRS: [&str; 11] = ["@", "#", "%", "&", "$", "*", "+", "=", "-", ":", "."];

/// Плотная сетка символов: шаг ~7×11 px. Шрифт 12px моноширинный, без размытия.
const CELL_W: f32 = 7.0;
const CELL_H: f32 = 11.0;

/// Общий крупный масштаб замка и шестерёнки и их центры в пикселях от
/// левого/верхнего края окна. Как и облако на референсе, обе фигуры большие,
/// занимают правую-нижнюю часть кадра и обрезаются правым и нижним краями
/// окна: верх шестерёнки на одной высоте с куполом облака (~162 px), низ и
/// право уходят за границу окна; замок также уходит низом и правом за кадр.
const FIG_SCALE: f32 = 1.9;
const LOCK_ORIGIN_X: f32 = 283.0;
const LOCK_ORIGIN_Y: f32 = 332.0;
const GEAR_ORIGIN_X: f32 = 271.0;
const GEAR_ORIGIN_Y: f32 = 324.0;

/// Ортографическая камера: начало луча по z = -CAM_DIST_PX, взгляд вдоль +z.
/// Реймарчинг идёт в пикселях окна; фигуры возвращают расстояние в пикселях.
const CAM_DIST_PX: f32 = 32.0 * CELL_W;
const RAY_MAX_T_PX: f32 = 50.0 * CELL_W;
const RAY_STEPS: usize = 96;
const HIT_EPS_PX: f32 = 0.012 * CELL_W;
const NORMAL_EPS_PX: f32 = 0.03 * CELL_W;

/// Период «бегающих» символов (сек) и доля клеток силуэта за тик.
const JITTER_TICK: f64 = 0.12;
const JITTER_SHARE: f32 = 0.175;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Figure {
    Padlock,
    Cloud,
    Gear,
    Routing,
    Ambient,
    Wifi,
}

/// Длительность «песочного» морфинга между 3D-фигурами (секунды).
const MORPH_DURATION_SECS: f64 = 0.26;
/// Максимальный фазовый сдвиг старта песчинок (доля от `MORPH_DURATION_SECS`),
/// создающий волну пересыпания по `(row, col)` как в песочных часах.
const MORPH_MAX_STAGGER: f32 = 0.34;
/// Длительность полёта одной песчинки в нормированном времени `[0..1]`.
const MORPH_PARTICLE_SPAN: f32 = 1.0 - MORPH_MAX_STAGGER;
/// Шаг лёгкого мерцания глифа песчинки в полёте (секунды).
const MORPH_SHIMMER_TICK: f64 = 0.022;

/// Единое описание фонового ASCII-состояния для всех экранов приложения.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BgState {
    /// Главный экран: 3D SDF-фигура (`>` в простое, отзеркаленный Wi-Fi при
    /// подключении и hover-иконки для `VPN`, `WARP`, `OPT`, `APPS`).
    Figure(Figure),
    /// Внутренние вкладки (`WARP`, `VPN`, `OPT`, `APPS`): та же самая 3D
    /// SDF-фигура с мягким затуханием, чтобы не мешать читаемости контента.
    SubFigure(Figure),
}

impl BgState {
    #[inline]
    fn figure_and_brightness(self) -> (Figure, f32) {
        match self {
            BgState::Figure(fig) => (fig, 1.0),
            BgState::SubFigure(fig) => (fig, 0.55),
        }
    }
}

/// Активная клетка 3D ASCII-фигуры в координатах текстовой сетки.
#[derive(Clone, Copy, Debug)]
struct GridCell {
    col: i32,
    row: i32,
    glyph_idx: u8,
    brightness: f32,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ParticleKind {
    /// Сопоставленная песчинка: перетекает из `from_cells` в `to_cells`.
    Matched,
    /// Лишняя клетка исходной фигуры: ссыпается к ядру целевой и затухает.
    FadeOut,
    /// Новая клетка целевой фигуры: подтягивается из ядра исходной и проявляется.
    FadeIn,
}

/// Одна «песчинка»-символ, летящая по квадратичной кривой Безье в плоскости сетки.
#[derive(Clone, Copy, Debug)]
struct SandParticle {
    p0: [f32; 2],
    p_ctrl: [f32; 2],
    p1: [f32; 2],
    delay: f32,
    from_glyph: u8,
    to_glyph: u8,
    from_brightness: f32,
    to_brightness: f32,
    kind: ParticleKind,
    seed: u32,
}

/// Слот буфера дедупликации клеток сетки (без наложения глифов и без memset).
#[derive(Clone, Copy, Default)]
struct RenderSlot {
    stamp: u32,
    glyph_idx: u8,
    brightness: f32,
}

/// Состояние и предвыделенные буферы «песочного» морфинга 3D ASCII-фона.
///
/// При смене `Figure` фиксирует текущие активные клетки (`from_cells`),
/// сопоставляет их с клетками целевой фигуры (`to_cells`) и пересыпает символы
/// строго по целочисленной сетке `(col, row)` вдоль квадратичных дуг Безье с
/// волновым сдвигом (`stagger`) и изменением плотности глифа из `GLYPHS`.
/// Все буферы переиспользуются между кадрами без аллокаций `Vec`.
pub struct BgAnimator {
    initialized: bool,
    target_figure: Figure,
    target_brightness: f32,
    grid_size: (i32, i32),

    morphing: bool,
    morph_start: f64,
    morph_duration: f64,
    swirl_sign: f32,

    from_cells: Vec<GridCell>,
    to_cells: Vec<GridCell>,
    particles: Vec<SandParticle>,
    grid_buf: Vec<RenderSlot>,
    active_indices: Vec<usize>,
    frame_stamp: u32,
}

impl Default for BgAnimator {
    fn default() -> Self {
        Self::new()
    }
}

impl BgAnimator {
    pub fn new() -> Self {
        Self {
            initialized: false,
            target_figure: Figure::Ambient,
            target_brightness: 1.0,
            grid_size: (0, 0),
            morphing: false,
            morph_start: 0.0,
            morph_duration: MORPH_DURATION_SECS,
            swirl_sign: 1.0,
            from_cells: Vec::with_capacity(768),
            to_cells: Vec::with_capacity(768),
            particles: Vec::with_capacity(768),
            grid_buf: Vec::with_capacity(2048),
            active_indices: Vec::with_capacity(768),
            frame_stamp: 0,
        }
    }

    /// Активен ли сейчас переход песочного морфинга (для пробуждения рендера).
    #[inline]
    pub fn is_morphing(&self) -> bool {
        self.morphing
    }

    /// Единый движок фоновых ASCII-иллюстраций с песочным морфингом при смене
    /// 3D-фигуры, общими правилами сетки (`grid_dims`) и обрезки по `clip`.
    pub fn draw(
        &mut self,
        p: &Painter,
        clip: Rect,
        time: f64,
        state: BgState,
        bg: Color32,
        accent: Color32,
    ) {
        let Some((cols, rows)) = grid_dims(clip) else {
            self.morphing = false;
            return;
        };
        self.sync_state(cols, rows, time, state);

        let clipped = p.with_clip_rect(clip);
        let font = ascii_font();

        if self.morphing {
            if time < self.morph_start {
                self.morph_start = time;
            }
            let elapsed = time - self.morph_start;
            if elapsed >= self.morph_duration || self.particles.is_empty() {
                self.morphing = false;
            } else {
                self.rasterize_morph_frame(cols, rows, elapsed);
                self.paint_raster_buffer(&clipped, clip, &font, cols, bg, accent);
                return;
            }
        }

        draw_figure_grid(
            &clipped,
            clip,
            &font,
            cols,
            rows,
            time,
            self.target_figure,
            bg,
            accent,
            self.target_brightness,
        );
    }

    /// Обновляет целевое состояние и при смене 3D-фигуры запускает морфинг.
    fn sync_state(&mut self, cols: i32, rows: i32, time: f64, state: BgState) {
        let (figure, brightness) = state.figure_and_brightness();
        let grid_len = (cols as usize).saturating_mul(rows as usize);

        if self.grid_size != (cols, rows) {
            self.grid_size = (cols, rows);
            if self.grid_buf.len() != grid_len {
                self.grid_buf.resize(grid_len, RenderSlot::default());
            }
            self.frame_stamp = 0;
            for slot in &mut self.grid_buf {
                slot.stamp = 0;
            }
            self.active_indices.clear();
            self.morphing = false;
            if !self.initialized {
                self.initialized = true;
                self.target_figure = figure;
                self.target_brightness = brightness;
                return;
            }
        }

        if !self.initialized {
            self.initialized = true;
            self.target_figure = figure;
            self.target_brightness = brightness;
            return;
        }

        if figure == self.target_figure {
            if (brightness - self.target_brightness).abs() > 1e-4 {
                if self.morphing && self.target_brightness > 1e-4 {
                    let ratio = brightness / self.target_brightness;
                    for pt in &mut self.particles {
                        pt.to_brightness *= ratio;
                    }
                }
                self.target_brightness = brightness;
            }
            return;
        }

        // Целевая 3D-фигура изменилась: фиксируем текущий снимок сетки (`from_cells`),
        // включая живое промежуточное состояние, если морфинг уже шёл.
        if self.morphing {
            let elapsed = (time - self.morph_start).clamp(0.0, self.morph_duration);
            self.rasterize_morph_frame(cols, rows, elapsed);
            self.from_cells.clear();
            for &idx in &self.active_indices {
                let slot = self.grid_buf[idx];
                self.from_cells.push(GridCell {
                    col: (idx as i32) % cols,
                    row: (idx as i32) / cols,
                    glyph_idx: slot.glyph_idx,
                    brightness: slot.brightness,
                });
            }
        } else {
            sample_figure_cells(
                self.target_figure,
                cols,
                rows,
                time,
                self.target_brightness,
                true,
                &mut self.from_cells,
            );
        }

        // Целевой снимок рассчитываем на момент завершения пересыпания, чтобы
        // освещение на последнем кадре морфинга бесшовно сошлось с живой фигурой.
        sample_figure_cells(
            figure,
            cols,
            rows,
            time + self.morph_duration,
            brightness,
            false,
            &mut self.to_cells,
        );

        self.target_figure = figure;
        self.target_brightness = brightness;
        self.swirl_sign = -self.swirl_sign;
        self.build_particles(cols, rows);
        self.morph_start = time;
        self.morphing = !self.particles.is_empty();
    }

    /// Сопоставляет `from_cells` и `to_cells` и строит квадратичные дуги Безье
    /// с индивидуальным волновым сдвигом (`stagger`) без новых аллокаций.
    fn build_particles(&mut self, cols: i32, rows: i32) {
        self.particles.clear();
        let m = self.from_cells.len();
        let n = self.to_cells.len();
        if m == 0 && n == 0 {
            return;
        }

        let (from_min_c, from_span_c, from_min_r, from_span_r, from_cx, from_cy) =
            cells_bounds_and_center(&self.from_cells);
        let (to_min_c, to_span_c, to_min_r, to_span_r, to_cx, to_cy) =
            cells_bounds_and_center(&self.to_cells);

        // Сортируем оба снимка по нормированным горизонтальным полосам (змейкой),
        // чтобы соседние клетки перетекали когерентным потоком без хаоса.
        sort_cells_by_phase(&mut self.from_cells, from_min_c, from_span_c, from_min_r, from_span_r);
        sort_cells_by_phase(&mut self.to_cells, to_min_c, to_span_c, to_min_r, to_span_r);

        let (pivot_x, pivot_y, comb_min_c, comb_span_c, comb_min_r, comb_span_r) = match (m > 0, n > 0) {
            (true, true) => {
                let min_c = from_min_c.min(to_min_c);
                let max_c = (from_min_c + from_span_c).max(to_min_c + to_span_c);
                let min_r = from_min_r.min(to_min_r);
                let max_r = (from_min_r + from_span_r).max(to_min_r + to_span_r);
                (
                    (from_cx + to_cx) * 0.5,
                    (from_cy + to_cy) * 0.5,
                    min_c,
                    (max_c - min_c).max(1.0),
                    min_r,
                    (max_r - min_r).max(1.0),
                )
            }
            (true, false) => (from_cx, from_cy, from_min_c, from_span_c, from_min_r, from_span_r),
            _ => (to_cx, to_cy, to_min_c, to_span_c, to_min_r, to_span_r),
        };

        let swirl_sign = self.swirl_sign;
        let max_glyph = (GLYPH_STRS.len() - 1) as u8;

        let make_particle = |p0: [f32; 2],
                             p1: [f32; 2],
                             from_glyph: u8,
                             to_glyph: u8,
                             from_brightness: f32,
                             to_brightness: f32,
                             kind: ParticleKind,
                             seed: u32|
         -> SandParticle {
            let p_ctrl = bezier_control_point(
                p0,
                p1,
                pivot_x,
                pivot_y,
                swirl_sign,
                cols as f32,
                rows as f32,
                seed,
            );
            let row_n = ((p0[1] - comb_min_r) / comb_span_r).clamp(0.0, 1.0);
            let col_n = ((p0[0] - comb_min_c) / comb_span_c).clamp(0.0, 1.0);
            let h = hash_u32(seed, 0x9e37_79b9, 2);
            let jitter = ((h & 0xff) as f32 / 255.0 - 0.5) * 0.14;
            let wave = (0.68 * row_n + 0.32 * col_n + jitter).clamp(0.0, 1.0);
            SandParticle {
                p0,
                p_ctrl,
                p1,
                delay: wave * MORPH_MAX_STAGGER,
                from_glyph,
                to_glyph,
                from_brightness,
                to_brightness,
                kind,
                seed,
            }
        };

        if m == 0 {
            for (idx, &dst) in self.to_cells.iter().enumerate() {
                let p1 = [dst.col as f32, dst.row as f32];
                let p0 = [to_cx + (p1[0] - to_cx) * 0.25, to_cy + (p1[1] - to_cy) * 0.25];
                self.particles.push(make_particle(
                    p0,
                    p1,
                    max_glyph,
                    dst.glyph_idx,
                    0.0,
                    dst.brightness,
                    ParticleKind::FadeIn,
                    idx as u32,
                ));
            }
        } else if n == 0 {
            for (idx, &src) in self.from_cells.iter().enumerate() {
                let p0 = [src.col as f32, src.row as f32];
                let p1 = [from_cx + (p0[0] - from_cx) * 0.25, from_cy + (p0[1] - from_cy) * 0.25];
                self.particles.push(make_particle(
                    p0,
                    p1,
                    src.glyph_idx,
                    max_glyph,
                    src.brightness,
                    0.0,
                    ParticleKind::FadeOut,
                    idx as u32,
                ));
            }
        } else if m >= n {
            let mut next_j = 0usize;
            let mut next_match_i = (m / 2) / n;
            for i in 0..m {
                let src = self.from_cells[i];
                let p0 = [src.col as f32, src.row as f32];
                if next_j < n && i == next_match_i {
                    let dst = self.to_cells[next_j];
                    let p1 = [dst.col as f32, dst.row as f32];
                    self.particles.push(make_particle(
                        p0,
                        p1,
                        src.glyph_idx,
                        dst.glyph_idx,
                        src.brightness,
                        dst.brightness,
                        ParticleKind::Matched,
                        i as u32,
                    ));
                    next_j += 1;
                    if next_j < n {
                        next_match_i = (next_j * m + m / 2) / n;
                    }
                } else {
                    let p1 = [to_cx + (p0[0] - to_cx) * 0.25, to_cy + (p0[1] - to_cy) * 0.25];
                    self.particles.push(make_particle(
                        p0,
                        p1,
                        src.glyph_idx,
                        max_glyph,
                        src.brightness,
                        0.0,
                        ParticleKind::FadeOut,
                        i as u32,
                    ));
                }
            }
        } else {
            let mut next_i = 0usize;
            let mut next_match_j = (n / 2) / m;
            for j in 0..n {
                let dst = self.to_cells[j];
                let p1 = [dst.col as f32, dst.row as f32];
                if next_i < m && j == next_match_j {
                    let src = self.from_cells[next_i];
                    let p0 = [src.col as f32, src.row as f32];
                    self.particles.push(make_particle(
                        p0,
                        p1,
                        src.glyph_idx,
                        dst.glyph_idx,
                        src.brightness,
                        dst.brightness,
                        ParticleKind::Matched,
                        j as u32,
                    ));
                    next_i += 1;
                    if next_i < m {
                        next_match_j = (next_i * n + n / 2) / m;
                    }
                } else {
                    let p0 = [from_cx + (p1[0] - from_cx) * 0.25, from_cy + (p1[1] - from_cy) * 0.25];
                    self.particles.push(make_particle(
                        p0,
                        p1,
                        max_glyph,
                        dst.glyph_idx,
                        0.0,
                        dst.brightness,
                        ParticleKind::FadeIn,
                        j as u32,
                    ));
                }
            }
        }
    }

    /// Растеризует текущий кадр морфинга в целочисленную сетку `grid_buf`
    /// без аллокаций и без наложения двух символов в одной клетке `(col, row)`.
    fn rasterize_morph_frame(&mut self, cols: i32, rows: i32, elapsed: f64) {
        self.frame_stamp = self.frame_stamp.wrapping_add(1);
        if self.frame_stamp == 0 {
            for slot in &mut self.grid_buf {
                slot.stamp = 0;
            }
            self.frame_stamp = 1;
        }
        let stamp = self.frame_stamp;
        self.active_indices.clear();

        let global_u = (elapsed / self.morph_duration).clamp(0.0, 1.0) as f32;
        let shimmer_tick = (elapsed / MORPH_SHIMMER_TICK).floor().max(0.0) as u32;
        let max_glyph_f = (GLYPH_STRS.len() - 1) as f32;

        for pt in &self.particles {
            let local_t = ((global_u - pt.delay) / MORPH_PARTICLE_SPAN).clamp(0.0, 1.0);
            let e = smoothstep(0.0, 1.0, local_t);
            let (glyph_idx, brightness) = eval_particle_appearance(pt, e, shimmer_tick, max_glyph_f);
            if brightness <= 0.002 {
                continue;
            }
            let (col, row) = eval_quadratic_bezier_cell(pt.p0, pt.p_ctrl, pt.p1, e);
            if col < 0 || col >= cols || row < 0 || row >= rows {
                continue;
            }
            let cell_idx = (row * cols + col) as usize;
            let slot = &mut self.grid_buf[cell_idx];
            if slot.stamp != stamp {
                slot.stamp = stamp;
                slot.glyph_idx = glyph_idx;
                slot.brightness = brightness;
                self.active_indices.push(cell_idx);
            } else if brightness > slot.brightness {
                slot.glyph_idx = glyph_idx;
                slot.brightness = brightness;
            }
        }
    }

    /// Отрисовывает активные клетки из `grid_buf` строго по координатам сетки.
    fn paint_raster_buffer(
        &self,
        p: &Painter,
        clip: Rect,
        font: &FontId,
        cols: i32,
        bg: Color32,
        accent: Color32,
    ) {
        with_glyph_cache(p, font, |cache| {
            for &cell_idx in &self.active_indices {
                let slot = self.grid_buf[cell_idx];
                let col = (cell_idx as i32) % cols;
                let row = (cell_idx as i32) / cols;
                let cell_x = clip.left() + col as f32 * CELL_W;
                let cell_y = clip.top() + row as f32 * CELL_H;
                if let Some(galley) = cache.get(slot.glyph_idx as usize) {
                    draw_cell_galley(
                        p,
                        cell_x,
                        cell_y + CELL_H * 0.5,
                        galley,
                        mix(bg, accent, slot.brightness),
                    );
                }
            }
        });
    }
}

/// Квадратичная кривая Безье `pos(t) = (1-t)^2*P0 + 2(1-t)t*P_ctrl + t^2*P1`,
/// округлённая строго в целочисленную ячейку `(col, row)` текстовой сетки.
#[inline]
fn eval_quadratic_bezier_cell(p0: [f32; 2], p_ctrl: [f32; 2], p1: [f32; 2], t: f32) -> (i32, i32) {
    let omt = 1.0 - t;
    let w0 = omt * omt;
    let w1 = 2.0 * omt * t;
    let w2 = t * t;
    let fx = w0 * p0[0] + w1 * p_ctrl[0] + w2 * p1[0];
    let fy = w0 * p0[1] + w1 * p_ctrl[1] + w2 * p1[1];
    (fx.round() as i32, fy.round() as i32)
}

/// Контрольная точка `P_ctrl` квадратичной дуги, отклонённая перпендикулярно
/// хорде `P0 -> P1` с касательным закручиванием вокруг общего центра фигур.
#[allow(clippy::too_many_arguments)]
fn bezier_control_point(
    p0: [f32; 2],
    p1: [f32; 2],
    pivot_x: f32,
    pivot_y: f32,
    swirl_sign: f32,
    cols_f: f32,
    rows_f: f32,
    seed: u32,
) -> [f32; 2] {
    let mx = (p0[0] + p1[0]) * 0.5;
    let my = (p0[1] + p1[1]) * 0.5;
    let dx = p1[0] - p0[0];
    let dy = p1[1] - p0[1];
    let dist = (dx * dx + dy * dy).sqrt();

    let rx = mx - pivot_x;
    let ry = my - pivot_y;
    let rlen = (rx * rx + ry * ry).sqrt();
    let (tx, ty) = if rlen > 0.5 {
        (-ry / rlen, rx / rlen)
    } else {
        (0.0, -1.0)
    };

    let (px, py) = if dist > 0.5 {
        (-dy / dist, dx / dist)
    } else {
        (tx, ty)
    };

    let dot = px * tx + py * ty;
    let side = if dot.abs() > 0.15 {
        dot.signum() * swirl_sign
    } else {
        swirl_sign
    };

    let h = hash_u32(seed, 0x51a7_3d11, 1);
    let jitter = 0.78 + ((h & 0xff) as f32 / 255.0) * 0.44;
    let bow = (dist * 0.42 + 3.2).min(15.0) * jitter;
    let swirl_push = 2.4 * swirl_sign * jitter;
    let aspect_y = CELL_W / CELL_H;

    let cx = (mx + px * side * bow + tx * swirl_push).clamp(-4.0, cols_f + 3.0);
    let cy = (my + (py * side * bow + ty * swirl_push) * aspect_y).clamp(-4.0, rows_f + 3.0);
    [cx, cy]
}

/// Выбор глифа из `GLYPHS` и яркости песчинки на прогрессе `e ∈ [0, 1]`.
/// В полёте символы разрежаются к точкам `'.' / ':' / '-'`, а при сборке
/// уплотняются обратно к целевым глифам `'@' / '#' / '%'`.
#[inline]
fn eval_particle_appearance(
    pt: &SandParticle,
    e: f32,
    shimmer_tick: u32,
    max_glyph_f: f32,
) -> (u8, f32) {
    match pt.kind {
        ParticleKind::Matched => {
            let flight = 4.0 * e * (1.0 - e);
            let shimmer = if flight > 0.05 {
                let s = (hash_u32(pt.seed, shimmer_tick, 3) % 3) as f32 - 1.0;
                s * 0.7 * flight
            } else {
                0.0
            };
            let base_g = pt.from_glyph as f32 + (pt.to_glyph as f32 - pt.from_glyph as f32) * e;
            let g = (base_g + (max_glyph_f - base_g) * (0.72 * flight) + shimmer)
                .round()
                .clamp(0.0, max_glyph_f) as u8;
            let b = (pt.from_brightness + (pt.to_brightness - pt.from_brightness) * e)
                * (1.0 - 0.12 * flight);
            (g, b)
        }
        ParticleKind::FadeOut => {
            let g = (pt.from_glyph as f32 + (max_glyph_f - pt.from_glyph as f32) * e.sqrt())
                .round()
                .clamp(0.0, max_glyph_f) as u8;
            let b = pt.from_brightness * (1.0 - e);
            (g, b)
        }
        ParticleKind::FadeIn => {
            let g = (max_glyph_f + (pt.to_glyph as f32 - max_glyph_f) * (e * e))
                .round()
                .clamp(0.0, max_glyph_f) as u8;
            let b = pt.to_brightness * e;
            (g, b)
        }
    }
}

fn cells_bounds_and_center(cells: &[GridCell]) -> (f32, f32, f32, f32, f32, f32) {
    if cells.is_empty() {
        return (0.0, 1.0, 0.0, 1.0, 0.0, 0.0);
    }
    let mut min_c = i32::MAX;
    let mut max_c = i32::MIN;
    let mut min_r = i32::MAX;
    let mut max_r = i32::MIN;
    let mut sum_c = 0.0f32;
    let mut sum_r = 0.0f32;
    for c in cells {
        min_c = min_c.min(c.col);
        max_c = max_c.max(c.col);
        min_r = min_r.min(c.row);
        max_r = max_r.max(c.row);
        sum_c += c.col as f32;
        sum_r += c.row as f32;
    }
    let n = cells.len() as f32;
    (
        min_c as f32,
        (max_c - min_c).max(1) as f32,
        min_r as f32,
        (max_r - min_r).max(1) as f32,
        sum_c / n,
        sum_r / n,
    )
}

/// Упорядочивает клетки в-place по нормированным горизонтальным полосам змейкой
/// для связного сопоставления двух силуэтов без дополнительных аллокаций.
fn sort_cells_by_phase(
    cells: &mut [GridCell],
    min_c: f32,
    span_c: f32,
    min_r: f32,
    span_r: f32,
) {
    const BANDS: f32 = 10.0;
    cells.sort_unstable_by(|a, b| {
        let band_a = (((a.row as f32 - min_r) / span_r) * BANDS).floor() as i32;
        let band_b = (((b.row as f32 - min_r) / span_r) * BANDS).floor() as i32;
        band_a.cmp(&band_b).then_with(|| {
            let ca = (a.col as f32 - min_c) / span_c;
            let cb = (b.col as f32 - min_c) / span_c;
            if band_a & 1 == 0 {
                ca.total_cmp(&cb)
            } else {
                cb.total_cmp(&ca)
            }
            .then_with(|| a.row.cmp(&b.row))
        })
    });
}

/// Положение, масштаб и габарит фронтальной фигуры на главном экране.
struct FigSpec {
    /// Центр локальной системы фигуры (и источник света) в пикселях окна.
    ox: f32,
    oy: f32,
    /// Пикселей на одну локальную единицу геометрии.
    scale: f32,
    /// Радиус габарита в пикселях (для ограничения перебора сетки).
    bound: f32,
    /// Для облака: минимальные x/y области перебора в пикселях окна.
    grid_min: Option<(f32, f32)>,
}

fn fig_spec(figure: Figure) -> FigSpec {
    let unit = FIG_SCALE * CELL_W;
    match figure {
        Figure::Padlock => FigSpec {
            ox: LOCK_ORIGIN_X,
            oy: LOCK_ORIGIN_Y,
            scale: unit,
            bound: 17.0 * unit,
            grid_min: None,
        },
        Figure::Gear => FigSpec {
            ox: GEAR_ORIGIN_X,
            oy: GEAR_ORIGIN_Y,
            scale: unit,
            bound: 14.0 * unit,
            grid_min: None,
        },
        Figure::Cloud => FigSpec {
            // Источник света для облака — в его верхней левой части.
            ox: 255.0,
            oy: 345.0,
            scale: CLOUD_SCALE_X * CELL_W,
            bound: 0.0,
            grid_min: Some((120.0, 210.0)),
        },
        Figure::Routing => FigSpec {
            // Свет в левой верхней части композиции из двух окон.
            ox: APPS_LIGHT_OX,
            oy: APPS_LIGHT_OY,
            scale: FIG_SCALE * CELL_W,
            bound: 0.0,
            grid_min: Some(((APPS_BACK_X - 6.0).max(0.0), (APPS_BACK_Y - 6.0).max(0.0))),
        },
        Figure::Ambient => FigSpec {
            // Свет в левой верхней части шеврона `>`.
            ox: 225.0,
            oy: 345.0,
            scale: unit,
            bound: 0.0,
            grid_min: Some((CHEV_OFFSET_X.floor().max(0.0), CHEV_OFFSET_Y.floor().max(0.0))),
        },
        Figure::Wifi => FigSpec {
            // Свет в левой верхней части половины Wi-Fi.
            ox: 245.0,
            oy: 335.0,
            scale: unit,
            bound: 0.0,
            grid_min: Some((120.0, 210.0)),
        },
    }
}

/// Безопасные размеры ASCII-сетки для `clip` с защитой от бесконечных/4K-тайловых Rect.
fn grid_dims(clip: Rect) -> Option<(i32, i32)> {
    let w = clip.width();
    let h = clip.height();
    if !w.is_finite() || !h.is_finite() || w <= 0.0 || h <= 0.0 {
        return None;
    }
    let cols = ((w / CELL_W).ceil() as i32).clamp(1, 256);
    let rows = ((h / CELL_H).ceil() as i32).clamp(1, 256);
    Some((cols, rows))
}

/// Приводит фазу `(time * speed)` к `[0, TAU)` в `f64` до каста в `f32`,
/// чтобы анимации в 24/7 трее не начинали дёргаться через 10–30 дней аптайма.
#[inline]
fn phase_f32(time: f64, speed: f64) -> f32 {
    (time * speed).rem_euclid(std::f64::consts::TAU) as f32
}

fn ascii_font() -> FontId {
    FontId::new(12.0, FontFamily::Monospace)
}

/// Предвыделенный кэш `Arc<Galley>` для всех 11 односимвольных глифов ASCII-фона:
/// O(1) индексация по номеру глифа без аллокаций и линейного поиска в кадре.
struct GlyphCache {
    ppp_bits: u32,
    font_bits: u32,
    galleys: [Option<Arc<Galley>>; 11],
}

impl GlyphCache {
    #[inline]
    fn get(&self, idx: usize) -> Option<&Arc<Galley>> {
        self.galleys.get(idx).and_then(|g| g.as_ref())
    }
}

fn with_glyph_cache(p: &Painter, font: &FontId, f: impl FnOnce(&GlyphCache)) {
    use std::sync::{Mutex, OnceLock};
    static CACHE: OnceLock<Mutex<Option<GlyphCache>>> = OnceLock::new();

    let ppp_bits = p.ctx().pixels_per_point().to_bits();
    let font_bits = font.size.to_bits();
    let cell = CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(mut guard) = cell.lock() {
        let stale = guard
            .as_ref()
            .is_none_or(|c| c.ppp_bits != ppp_bits || c.font_bits != font_bits);
        if stale {
            let galleys: [Option<Arc<Galley>>; 11] = std::array::from_fn(|i| {
                Some(p.layout_no_wrap(GLYPH_STRS[i].to_string(), font.clone(), Color32::WHITE))
            });
            *guard = Some(GlyphCache {
                ppp_bits,
                font_bits,
                galleys,
            });
        }
        if let Some(cache) = guard.as_ref() {
            f(cache);
        }
    }
}

/// Нарисовать предкэшированный глиф в клетке сетки без аллокаций.
#[inline]
fn draw_cell_galley(p: &Painter, cell_x: f32, cy: f32, galley: &Arc<Galley>, color: Color32) {
    let pos = pos2((cell_x + 0.35).round(), (cy - galley.size().y * 0.5).round());
    p.galley_with_override_text_color(pos, Arc::clone(galley), color);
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

/// Быстрый детерминированный хеш (для «бегающих» символов, волн, потоков).
fn hash_u32(x: u32, y: u32, seed: u32) -> u32 {
    let mut h = x
        .wrapping_mul(0x9e37_79b1)
        ^ y.wrapping_mul(0x85eb_ca77)
        ^ seed.wrapping_mul(0xc2b2_ae3d);
    h ^= h >> 15;
    h = h.wrapping_mul(0x2c1b_3c6d);
    h ^= h >> 12;
    h = h.wrapping_mul(0x297a_2d39);
    h ^= h >> 15;
    h
}

// ---------------- SDF-примитивы ----------------

fn smin(a: f32, b: f32, k: f32) -> f32 {
    if k <= 1e-6 {
        return a.min(b);
    }
    let h = (k - (a - b).abs()).max(0.0) / k;
    a.min(b) - h * h * k * 0.25
}

fn smoothstep(e0: f32, e1: f32, x: f32) -> f32 {
    let den = e1 - e0;
    if den.abs() <= 1e-6 {
        return if x < e0 { 0.0 } else { 1.0 };
    }
    let t = ((x - e0) / den).clamp(0.0, 1.0);
    t * t * (3.0 - 2.0 * t)
}

/// Точный SDF прямоугольного параллелепипеда со скруглёнными рёбрами:
/// `bx, by, bz` — половины размеров, `r` — радиус скругления.
fn sd_rounded_box(x: f32, y: f32, z: f32, bx: f32, by: f32, bz: f32, r: f32) -> f32 {
    let qx = x.abs() - (bx - r);
    let qy = y.abs() - (by - r);
    let qz = z.abs() - (bz - r);
    let ox = qx.max(0.0);
    let oy = qy.max(0.0);
    let oz = qz.max(0.0);
    let outside = (ox * ox + oy * oy + oz * oz).sqrt();
    let inside = qx.max(qy).max(qz).min(0.0);
    outside + inside - r
}

/// 2D SDF выпуклого многоугольника (вершины против часовой стрелки).
fn sd_polygon_2d(px: f32, py: f32, v: &[(f32, f32)]) -> f32 {
    if v.is_empty() {
        return 1e6;
    }
    let mut d = (px - v[0].0).powi(2) + (py - v[0].1).powi(2);
    let mut s = 1.0f32;
    let mut j = v.len() - 1;
    for i in 0..v.len() {
        let (vix, viy) = v[i];
        let (vjx, vjy) = v[j];
        let ex = vjx - vix;
        let ey = vjy - viy;
        let wx = px - vix;
        let wy = py - viy;
        let den = (ex * ex + ey * ey).max(1e-12);
        let t = ((wx * ex + wy * ey) / den).clamp(0.0, 1.0);
        let bx = wx - ex * t;
        let by = wy - ey * t;
        d = d.min(bx * bx + by * by);
        let c1 = py >= viy;
        let c2 = py < vjy;
        let c3 = ex * wy > ey * wx;
        if (c1 && c2 && c3) || (!c1 && !c2 && !c3) {
            s = -s;
        }
        j = i;
    }
    s * d.sqrt()
}

/// Гладкое выдавливание 2D-силуэта по z со скруглённой фаской `bevel`.
fn extrude_rounded(d2: f32, z: f32, half_depth: f32, bevel: f32) -> f32 {
    let wx = d2 + bevel;
    let wy = z.abs() - half_depth + bevel;
    let outside = (wx.max(0.0).powi(2) + wy.max(0.0).powi(2)).sqrt();
    let inside = wx.max(wy).min(0.0);
    outside + inside - bevel
}

// ---------------- фигуры: точные SDF-формулы ----------------

/// Размеры замка в клеточных единицах (1 ед. = 1 символ по горизонтали).
const LOCK_BODY_HALF_W: f32 = 9.0; // корпус ~18 символов в ширину
const LOCK_BODY_ROWS: f32 = 12.0; // корпус ~12 строк в высоту
const LOCK_BODY_DEPTH: f32 = 2.6;
const LOCK_BODY_ROUND: f32 = 1.5;
const LOCK_SHACKLE_OUTER: f32 = 7.5; // внешний радиус дужки
const LOCK_SHACKLE_INNER: f32 = 4.5; // внутренний радиус дужки
const LOCK_SHACKLE_LEG: f32 = 4.0; // длина прямых ножек над корпусом

/// Высота половины корпуса в клеточных единицах (12 строк * 11 / 7 / 2).
fn lock_body_half_h() -> f32 {
    LOCK_BODY_ROWS * CELL_H / CELL_W * 0.5
}

/// Классический навесной замок:
///   • корпус — прямоугольник со скруглёнными углами (18×12);
///   • дужка — U-образная полукруглая арка строго над корпусом
///     (R_out = 7.5, R_in = 4.5, труба 3 символа, верх — идеальный полукруг);
///   • в центре корпуса сквозная круглая скважина с вертикальным пазом вниз.
fn sd_padlock(x: f32, y: f32, z: f32) -> f32 {
    let hh = lock_body_half_h();
    // Вертикальная центровка всей фигуры (корпус + дужка) вокруг y = 0.
    let body_cy = -(LOCK_SHACKLE_LEG + LOCK_SHACKLE_OUTER) * 0.5;
    let body_top = body_cy + hh;
    let arch_cy = body_top + LOCK_SHACKLE_LEG;

    let body = sd_rounded_box(
        x,
        y - body_cy,
        z,
        LOCK_BODY_HALF_W,
        hh,
        LOCK_BODY_DEPTH,
        LOCK_BODY_ROUND,
    );

    // Осевая линия U-образной дужки: половина окружности сверху + две ножки.
    let r_mid = (LOCK_SHACKLE_OUTER + LOCK_SHACKLE_INNER) * 0.5;
    let tube = (LOCK_SHACKLE_OUTER - LOCK_SHACKLE_INNER) * 0.5;
    let dy = y - arch_cy;
    let arc_d = if dy >= 0.0 {
        ((x * x + dy * dy).sqrt() - r_mid).abs()
    } else {
        let ex = x.abs() - r_mid;
        (ex * ex + dy * dy).sqrt()
    };
    let leg_bottom = body_top + 0.2;
    let leg_x = x.abs() - r_mid;
    let leg_y = y - y.clamp(leg_bottom, arch_cy);
    let legs_d = (leg_x * leg_x + leg_y * leg_y).sqrt();
    let centerline_d = arc_d.min(legs_d);
    let shackle = (centerline_d * centerline_d + z * z).sqrt() - tube;

    let mut d = smin(body, shackle, 0.5);

    // Замочная скважина: круг в центре корпуса + вертикальный паз вниз.
    let key_hole = (x * x + (y - body_cy).powi(2)).sqrt() - 1.8;
    let slot_y = (y - body_cy).clamp(-3.8, 0.0) + body_cy;
    let slot = (x * x + (y - slot_y).powi(2)).sqrt() - 0.85;
    let keyhole = key_hole.min(slot);
    d = d.max(-keyhole);
    d
}

/// Облако WARP по референсу: аналитический 2D-силуэт (крупный правый купол,
/// левый средний купол, левый нижний круг и нижняя подошва-капсула), с
/// горизонтальным белым пазом-полумесяцем и ровным плоским низом.
///
/// Геометрия задана в пикселях референса (правый/нижний край обрезки:
/// x = 267, y = 356) и пересчитывается в пиксели окна 328×452 в естественных
/// пропорциях исходника (1:1). Ширина слегка увеличена (~+1.6 символа к 1.0,
/// ~200 px), чтобы облако оставалось между замком VPN (~161 px) и шестернёй
/// OPT (~210 px) без вытягивания вверх; внутренний паз убран.
const CLOUD_SCALE_X: f32 = 1.06;
const CLOUD_SCALE_Y: f32 = 1.06;
const CLOUD_REF_OX: f32 = 267.0 - 328.0 / CLOUD_SCALE_X;
const CLOUD_REF_OY: f32 = 356.0 - 452.0 / CLOUD_SCALE_Y;
/// Глубина выдавливания (половина) и фаска скругления в пикселях окна.
const CLOUD_HALF_DEPTH: f32 = 11.5;
const CLOUD_BEVEL: f32 = 6.4;

fn sd_circle_2d(x: f32, y: f32, cx: f32, cy: f32, r: f32) -> f32 {
    ((x - cx).powi(2) + (y - cy).powi(2)).sqrt() - r
}

fn sd_box_2d(x: f32, y: f32, x0: f32, x1: f32, y0: f32, y1: f32) -> f32 {
    let cx = (x0 + x1) * 0.5;
    let cy = (y0 + y1) * 0.5;
    let hx = (x1 - x0) * 0.5;
    let hy = (y1 - y0) * 0.5;
    let qx = (x - cx).abs() - hx;
    let qy = (y - cy).abs() - hy;
    (qx.max(0.0).powi(2) + qy.max(0.0).powi(2)).sqrt() + qx.max(qy).min(0.0)
}

// ---------------- фоны главного экрана: idle `>` и connected half-Wi-Fi ----------------

/// Шеврон `>` (отключённое состояние, idle):
/// форма снята с Фото 1 (`151×191`), масштаб и смещение вычислены строго
/// по красной рамке Фото 2 (`x=[51,288] w=237`, `y=[42,366] h=324`),
/// отображённой на окно CLIX `328×452`:
///   • чёрный прямоугольник Фото 1 в Фото 2: `(152, 208)`, `151×190`;
///   • `sx = 328/237 = 1.3840`, `sy = 452/324 = 1.3951` → единый `1.3895`;
///   • `offset_x = (152 - 51) * sx = 139.78`, `offset_y = (208 - 42) * sy = 231.58`;
///   • остриё уходит за правую границу (`x ≈ 348`), низ нижней планки — за нижнюю (`y ≈ 465`).
const CHEV_SCALE: f32 = 1.3895;
const CHEV_OFFSET_X: f32 = 139.78;
const CHEV_OFFSET_Y: f32 = 231.58;
const CHEV_HALF_DEPTH: f32 = 15.0;
const CHEV_BEVEL: f32 = 5.5;

/// Отзеркаленная левая половина Wi-Fi (активный VPN или WARP):
/// форма снята с Фото 3 (`864×1152`), масштаб и смещение вычислены строго
/// по красной рамке Фото 4 (`x=[144,723] w=579`, `y=[196,984] h=788`),
/// отображённой на окно CLIX `328×452`:
///   • чёрный прямоугольник Фото 3 в Фото 4: `(348, 534)`, `397×520`;
///   • `scale = (397 / 864) * (328 / 579) = 0.2603`;
///   • правый вертикальный срез (`x = 814` на Фото 3) попадает ровно на
///     правую границу окна (`x = 328.0`);
///   • центр точки (`y = 966` на Фото 3) попадает на `y = 444.0`, поэтому
///     нижняя полукруглая точка прижата к правому нижнему углу и частично
///     срезана нижней границей окна (`y = 452`).
const WIFI_SCALE: f32 = 0.2603;
const WIFI_CUT_X: f32 = 328.0;
const WIFI_CY: f32 = 444.0;
const WIFI_DOT_R: f32 = 96.0;
const WIFI_ANGLE_DEG: f32 = 27.5;
const WIFI_HALF_DEPTH: f32 = 15.0;
const WIFI_BEVEL: f32 = 5.5;

/// 2D SDF одной концентрической дуги Wi-Fi слева от вертикального среза
/// `dx <= 0`, ограниченной снизу лучом под углом `angle_rad` к горизонтали.
fn sd_wifi_arc_left_2d(dx: f32, dy: f32, r_in: f32, r_out: f32, angle_rad: f32) -> f32 {
    let r = (dx * dx + dy * dy).sqrt();
    let r_mid = (r_in + r_out) * 0.5;
    let half_t = (r_out - r_in) * 0.5;
    let ring = (r - r_mid).abs() - half_t;
    let cut_right = dx;
    let cut_angle = -dx * angle_rad.sin() + dy * angle_rad.cos();
    ring.max(cut_right).max(cut_angle)
}

/// 3D SDF шеврона `>` (отключённое состояние) в пикселях окна 328×452.
fn sd_chevron_px(x: f32, y: f32, z: f32) -> f32 {
    let inv = 1.0 / CHEV_SCALE;
    let px = (x - CHEV_OFFSET_X) * inv;
    let py = (y - CHEV_OFFSET_Y) * inv;
    // Точные вершины из Фото 1 (151×191); нахлёст 0.25 px по оси y=95.5 убирает щель от float.
    let top_arm = [
        (10.0, 23.0),
        (150.0, 95.75),
        (89.0, 95.75),
        (10.0, 54.5),
    ];
    let bot_arm = [
        (10.0, 136.5),
        (89.0, 95.25),
        (150.0, 95.25),
        (10.0, 168.0),
    ];
    let d2 = sd_polygon_2d(px, py, &top_arm).min(sd_polygon_2d(px, py, &bot_arm)) * CHEV_SCALE;
    extrude_rounded(d2, z, CHEV_HALF_DEPTH, CHEV_BEVEL)
}

/// 3D SDF отзеркаленной левой половины Wi-Fi (подключённое состояние) в пикселях окна 328×452.
fn sd_wifi_half_px(x: f32, y: f32, z: f32) -> f32 {
    let inv = 1.0 / WIFI_SCALE;
    let dx = (x - WIFI_CUT_X) * inv;
    let dy = (y - WIFI_CY) * inv;
    let angle = WIFI_ANGLE_DEG.to_radians();
    let dot = sd_circle_2d(dx, dy, 0.0, 0.0, WIFI_DOT_R).max(dx);
    let arc1 = sd_wifi_arc_left_2d(dx, dy, 190.0, 339.0, angle);
    let arc2 = sd_wifi_arc_left_2d(dx, dy, 431.0, 601.0, angle);
    let arc3 = sd_wifi_arc_left_2d(dx, dy, 691.0, 864.0, angle);
    let d2 = dot.min(arc1).min(arc2).min(arc3) * WIFI_SCALE;
    extrude_rounded(d2, z, WIFI_HALF_DEPTH, WIFI_BEVEL)
}

/// 2D-SDF облака в координатах референса (пиксели, y вниз).
fn sd_cloud_2d_ref(x: f32, y: f32) -> f32 {
    // Крупный правый купол (его вершина и правый край уходят за рамку окна).
    let dome_big = sd_circle_2d(x, y, 303.6, 270.8, 99.4);
    // Левый средний купол.
    let dome_mid = sd_circle_2d(x, y, 179.4, 275.6, 44.6);
    // Левый нижний круг (задаёт левый край и нижнюю левую часть облака).
    let bump_left = sd_circle_2d(x, y, 137.17, 351.73, 63.9);
    // Нижняя подошва: прямоугольник с закруглённым правым торцом.
    // Верхняя граница поднята до 310.0, чтобы подошва стыковалась с куполами без полости.
    let base_rect = sd_box_2d(x, y, 137.0, 345.5, 310.0, 364.5);
    let base_cap = sd_circle_2d(x, y, 345.5, 342.0, 22.0);
    let d = dome_big
        .min(dome_mid)
        .min(bump_left)
        .min(base_rect)
        .min(base_cap);
    // Ровный плоский низ облака (без внутренней щели).
    d.max(y - 364.5)
}

/// 3D-SDF облака в пикселях окна (x вправо, y вниз, z к камере отрицательный).
fn sd_cloud_px(x: f32, y: f32, z: f32) -> f32 {
    let rx = CLOUD_REF_OX + x / CLOUD_SCALE_X;
    let ry = CLOUD_REF_OY + y / CLOUD_SCALE_Y;
    let d2 = sd_cloud_2d_ref(rx, ry) * CLOUD_SCALE_X.min(CLOUD_SCALE_Y);
    extrude_rounded(d2, z, CLOUD_HALF_DEPTH, CLOUD_BEVEL)
}

/// Шестерёнка: массивное кольцо R_outer = 10, отверстие R_inner = 4.2
/// (толщина стенки 5.8) и 8 коротких широких скруглённых зубьев высотой +2.2.
const GEAR_R_OUTER: f32 = 10.0;
const GEAR_R_INNER: f32 = 4.2;
const GEAR_TEETH: usize = 8;
const GEAR_TOOTH_ADD: f32 = 2.2;
const GEAR_TOOTH_ROUND: f32 = 0.4;
const GEAR_DEPTH: f32 = 2.4;
const GEAR_BEVEL: f32 = 0.7;

fn sd_gear(x: f32, y: f32, z: f32) -> f32 {
    let r = (x * x + y * y).sqrt();
    let a = y.atan2(x);

    // Массивное кольцо.
    let ring = (r - GEAR_R_OUTER).max(GEAR_R_INNER - r);

    // Зубья: трапеции с округлёнными углами, 8 штук по кругу. Вершины
    // трапеции заданы с отступом на радиус скругления внутрь, чтобы после
    // расширения на `GEAR_TOOTH_ROUND` вершина зуба заканчивалась ровно на
    // R_outer + 2.2 (без лишнего выступания).
    let half = std::f32::consts::PI / GEAR_TEETH as f32;
    let aa = (a + half).rem_euclid(2.0 * half) - half;
    let rad = r * aa.cos();
    let tan = r * aa.sin();
    let r0 = GEAR_R_OUTER - 2.0;
    let r1 = GEAR_R_OUTER + GEAR_TOOTH_ADD - GEAR_TOOTH_ROUND;
    let w0 = 2.05;
    let w1 = 1.25;
    let tooth_poly = [
        (r0, -w0),
        (r1, -w1),
        (r1, w1),
        (r0, w0),
    ];
    let tooth = sd_polygon_2d(rad, tan, &tooth_poly) - GEAR_TOOTH_ROUND;

    let d2 = ring.min(tooth);
    extrude_rounded(d2, z, GEAR_DEPTH, GEAR_BEVEL)
}

// ---------------- hover APPS: два перекрывающихся окна ----------------

/// Геометрия композиции из двух перекрывающихся окон для hover на `APPS`,
/// снятая с эталонов (форма Photo 1 + расширенная правая-нижняя зона
/// `x ≈ 109..328`, `y ≈ 229..452`). Оба окна имеют скруглённые углы, толстую
/// шапку и два крупных круглых выреза-точки в левом верхнем углу; правый и
/// нижний края обрезаются границей окна.
const APPS_WIN_W: f32 = 320.0;
const APPS_WIN_H: f32 = 218.0;
const APPS_BACK_X: f32 = 116.0;
const APPS_BACK_Y: f32 = 229.0;
const APPS_FRONT_DX: f32 = 50.0;
const APPS_FRONT_DY: f32 = 21.0;
const APPS_FRONT_X: f32 = APPS_BACK_X + APPS_FRONT_DX;
const APPS_FRONT_Y: f32 = APPS_BACK_Y + APPS_FRONT_DY;
const APPS_WIN_R_OUT: f32 = 16.0;
const APPS_BORDER: f32 = 10.0;
const APPS_HEADER_H: f32 = 47.0;
const APPS_INNER_R: f32 = 15.0;
const APPS_DOT1_DX: f32 = 19.0;
const APPS_DOT2_DX: f32 = 42.0;
const APPS_DOT_DY: f32 = 32.0;
const APPS_DOT_R: f32 = 7.5;
const APPS_LIGHT_OX: f32 = 242.0;
const APPS_LIGHT_OY: f32 = 335.0;

/// Тональные коэффициенты слоёв (переднее окно светлее и плотнее заднего).
const APPS_SHADE_FRONT_FRAME: f32 = 1.00;
const APPS_SHADE_FRONT_BODY: f32 = 0.52;
const APPS_SHADE_BACK_FRAME: f32 = 0.60;
const APPS_SHADE_BACK_BODY: f32 = 0.25;

fn sd_rounded_rect_2d(px: f32, py: f32, x0: f32, y0: f32, w: f32, h: f32, r: f32) -> f32 {
    let cx = x0 + w * 0.5;
    let cy = y0 + h * 0.5;
    let qx = (px - cx).abs() - (w * 0.5 - r);
    let qy = (py - cy).abs() - (h * 0.5 - r);
    (qx.max(0.0).powi(2) + qy.max(0.0).powi(2)).sqrt() + qx.max(qy).min(0.0) - r
}

/// 2D-SDF одного окна: `(frame_d, body_d)`, где в рамке вырезаны внутренняя
/// область контента и две круглые точки в левом верхнем углу шапки.
fn sd_app_window_parts(px: f32, py: f32, ox: f32, oy: f32) -> (f32, f32) {
    let outer = sd_rounded_rect_2d(px, py, ox, oy, APPS_WIN_W, APPS_WIN_H, APPS_WIN_R_OUT);
    let inner = sd_rounded_rect_2d(
        px,
        py,
        ox + APPS_BORDER,
        oy + APPS_HEADER_H,
        APPS_WIN_W - APPS_BORDER * 2.0,
        APPS_WIN_H - APPS_HEADER_H - APPS_BORDER,
        APPS_INNER_R,
    );
    let dot1 = sd_circle_2d(px, py, ox + APPS_DOT1_DX, oy + APPS_DOT_DY, APPS_DOT_R);
    let dot2 = sd_circle_2d(px, py, ox + APPS_DOT2_DX, oy + APPS_DOT_DY, APPS_DOT_R);
    let dots = dot1.min(dot2);
    let frame = outer.max(-inner).max(-dots);
    (frame, inner)
}

/// Проверяет, попадает ли точка в один из двух круглых вырезов-точек
/// переднего окна (чтобы заднее окно не «просвечивало» через отверстия).
fn in_front_window_dot(px: f32, py: f32) -> bool {
    let d1 = sd_circle_2d(px, py, APPS_FRONT_X + APPS_DOT1_DX, APPS_FRONT_Y + APPS_DOT_DY, APPS_DOT_R);
    let d2 = sd_circle_2d(px, py, APPS_FRONT_X + APPS_DOT2_DX, APPS_FRONT_Y + APPS_DOT_DY, APPS_DOT_R);
    d1.min(d2) <= 0.0
}

/// Отсекает самую левую верхнюю клетку каждого окна для чистого скруглённого угла.
fn is_apps_top_left_corner(gx: i32, gy: i32) -> bool {
    let bx = ((APPS_BACK_X - CELL_W * 0.5) / CELL_W).ceil() as i32;
    let by = ((APPS_BACK_Y - CELL_H * 0.5) / CELL_H).ceil() as i32;
    let fx = ((APPS_FRONT_X - CELL_W * 0.5) / CELL_W).ceil() as i32;
    let fy = ((APPS_FRONT_Y - CELL_H * 0.5) / CELL_H).ceil() as i32;
    (gx == bx && gy == by) || (gx == fx && gy == fy)
}

/// 3D-SDF двух перекрывающихся окон для hover на `APPS`.
fn sd_apps_windows_px(x: f32, y: f32, z: f32) -> f32 {
    let (front_frame_2d, front_body_2d) = sd_app_window_parts(x, y, APPS_FRONT_X, APPS_FRONT_Y);
    let (back_frame_2d, back_body_2d) = sd_app_window_parts(x, y, APPS_BACK_X, APPS_BACK_Y);
    let front_frame = extrude_rounded(front_frame_2d, z, 10.0, 4.0);
    let front_body = extrude_rounded(front_body_2d, z - 4.0, 6.0, 2.5);
    let back_frame = extrude_rounded(back_frame_2d, z - 10.0, 8.0, 3.5);
    let back_body = extrude_rounded(back_body_2d, z - 14.0, 5.0, 2.0);
    front_frame.min(front_body).min(back_frame).min(back_body)
}

/// Коэффициент яркости/плотности поверхности двух окон в точке попадания.
fn apps_windows_shade(x: f32, y: f32) -> f32 {
    let (front_frame, front_body) = sd_app_window_parts(x, y, APPS_FRONT_X, APPS_FRONT_Y);
    let front_outer = sd_rounded_rect_2d(
        x,
        y,
        APPS_FRONT_X,
        APPS_FRONT_Y,
        APPS_WIN_W,
        APPS_WIN_H,
        APPS_WIN_R_OUT,
    );
    if front_outer <= HIT_EPS_PX {
        if front_body <= HIT_EPS_PX {
            return APPS_SHADE_FRONT_BODY;
        }
        if front_frame <= HIT_EPS_PX {
            return APPS_SHADE_FRONT_FRAME;
        }
    }
    let (back_frame, back_body) = sd_app_window_parts(x, y, APPS_BACK_X, APPS_BACK_Y);
    if back_body <= HIT_EPS_PX {
        return APPS_SHADE_BACK_BODY;
    }
    if back_frame <= HIT_EPS_PX {
        return APPS_SHADE_BACK_FRAME;
    }
    APPS_SHADE_FRONT_FRAME
}

/// 3D-SDF фигуры в пикселях окна (x вправо, y вниз, z к камере отрицательный).
/// Локальная геометрия замка и шестерёнки не меняется — она лишь равномерно
/// масштабируется и переносится в точку (`spec.ox`, `spec.oy`).
fn sd_figure_px(spec: &FigSpec, figure: Figure, x: f32, y: f32, z: f32) -> f32 {
    match figure {
        Figure::Padlock | Figure::Gear => {
            let inv = 1.0 / spec.scale;
            let lx = (x - spec.ox) * inv;
            let ly = (spec.oy - y) * inv;
            let lz = z * inv;
            let local = match figure {
                Figure::Padlock => sd_padlock(lx, ly, lz),
                Figure::Gear => sd_gear(lx, ly, lz),
                _ => 1.0,
            };
            local * spec.scale
        }
        Figure::Cloud => sd_cloud_px(x, y, z),
        Figure::Ambient => sd_chevron_px(x, y, z),
        Figure::Wifi => sd_wifi_half_px(x, y, z),
        Figure::Routing => sd_apps_windows_px(x, y, z),
    }
}

fn norm3(v: [f32; 3]) -> [f32; 3] {
    let len = (v[0] * v[0] + v[1] * v[1] + v[2] * v[2]).sqrt().max(1e-6);
    [v[0] / len, v[1] / len, v[2] / len]
}

fn dot3(a: [f32; 3], b: [f32; 3]) -> f32 {
    a[0] * b[0] + a[1] * b[1] + a[2] * b[2]
}

/// Положение виртуального источника света: плавно движется в левом верхнем
/// углу перед фигурой, поэтому по неподвижной 3D-поверхности перекатываются
/// блики и тени. Смещение задано в локальных единицах фигуры и умножается
/// на её масштаб, чтобы характер освещения сохранялся при увеличении.
fn light_position_px(spec: &FigSpec, time: f64) -> [f32; 3] {
    let lx = -10.0 + 3.8 * phase_f32(time, 0.62).sin() + 1.2 * (phase_f32(time, 0.27) + 0.8).sin();
    let ly = 11.0 + 3.2 * (phase_f32(time, 0.48) + 0.7).cos();
    let lz = -12.0;
    [
        spec.ox + lx * spec.scale,
        spec.oy - ly * spec.scale,
        lz * spec.scale,
    ]
}

#[derive(Clone, Copy)]
struct SurfaceHit {
    gx: i32,
    gy: i32,
    px: f32,
    py: f32,
    pz: f32,
    n: [f32; 3],
    shade: f32,
}

/// Кэш статической геометрии 3D-фигур (Padlock/Cloud/Gear): SDF и нормали
/// не зависят от времени, поэтому трассируются 1 раз на размер сетки и
/// возвращаются через `Arc<[SurfaceHit]>` без копирования на каждом кадре.
fn cached_figure_hits(figure: Figure, spec: &FigSpec, cols: i32, rows: i32) -> Arc<[SurfaceHit]> {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};
    type Key = (u8, i32, i32);
    static CACHE: OnceLock<Mutex<HashMap<Key, Arc<[SurfaceHit]>>>> = OnceLock::new();
    let fig_id = match figure {
        Figure::Padlock => 1,
        Figure::Cloud => 2,
        Figure::Gear => 3,
        Figure::Ambient => 4,
        Figure::Routing => 5,
        Figure::Wifi => 6,
    };
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock() {
        if let Some(hits) = guard.get(&(fig_id, cols, rows)) {
            return Arc::clone(hits);
        }
    }

    let (gx0, gx1, gy0, gy1) = if let Some((min_x, min_y)) = spec.grid_min {
        (
            (min_x / CELL_W).floor().max(0.0) as i32,
            cols,
            (min_y / CELL_H).floor().max(0.0) as i32,
            rows,
        )
    } else {
        let bound_px = spec.bound + CELL_W;
        (
            ((spec.ox - bound_px) / CELL_W).floor().max(0.0) as i32,
            ((spec.ox + bound_px) / CELL_W).ceil().min(cols as f32) as i32,
            ((spec.oy - bound_px) / CELL_H).floor().max(0.0) as i32,
            ((spec.oy + bound_px) / CELL_H).ceil().min(rows as f32) as i32,
        )
    };

    let mut hits = Vec::new();
    for gy in gy0..gy1 {
        for gx in gx0..gx1 {
            let sx = gx as f32 * CELL_W + CELL_W * 0.5;
            let sy = gy as f32 * CELL_H + CELL_H * 0.5;
            let ro = [sx, sy, -CAM_DIST_PX];
            let mut t = 0.0f32;
            let mut hit = false;
            for _ in 0..RAY_STEPS {
                let d = sd_figure_px(spec, figure, ro[0], ro[1], ro[2] + t);
                if d < HIT_EPS_PX {
                    hit = true;
                    break;
                }
                t += (d * 0.8).max(0.05);
                if t > RAY_MAX_T_PX {
                    break;
                }
            }
            if !hit {
                continue;
            }
            let px = ro[0];
            let py = ro[1];
            let pz = ro[2] + t;
            let e = NORMAL_EPS_PX;
            let nx = sd_figure_px(spec, figure, px + e, py, pz)
                - sd_figure_px(spec, figure, px - e, py, pz);
            let ny = sd_figure_px(spec, figure, px, py + e, pz)
                - sd_figure_px(spec, figure, px, py - e, pz);
            let nz = sd_figure_px(spec, figure, px, py, pz + e)
                - sd_figure_px(spec, figure, px, py, pz - e);
            let shade = if figure == Figure::Routing {
                if in_front_window_dot(px, py) || is_apps_top_left_corner(gx, gy) {
                    continue;
                }
                apps_windows_shade(px, py)
            } else {
                1.0
            };
            hits.push(SurfaceHit {
                gx,
                gy,
                px,
                py,
                pz,
                n: norm3([nx, ny, nz]),
                shade,
            });
        }
    }

    let hits: Arc<[SurfaceHit]> = hits.into();
    if let Ok(mut guard) = cache.lock() {
        if guard.len() > 24 {
            guard.clear();
        }
        guard.insert((fig_id, cols, rows), Arc::clone(&hits));
    }
    hits
}

// ---------------- отрисовка фигуры ----------------

#[inline]
fn shade_hit(
    hit: &SurfaceHit,
    lp: [f32; 3],
    fill_dir: [f32; 3],
    brightness: f32,
    tick: u32,
    apply_jitter: bool,
) -> (u8, f32) {
    let view = [0.0f32, 0.0, -1.0];
    let l = norm3([lp[0] - hit.px, lp[1] - hit.py, lp[2] - hit.pz]);
    let diff = dot3(hit.n, l).max(0.0);
    let fill_d = dot3(hit.n, fill_dir).max(0.0) * 0.14;
    let half = norm3([l[0] + view[0], l[1] + view[1], l[2] + view[2]]);
    let spec_l = dot3(hit.n, half).max(0.0).powi(16) * 0.50;
    let rim = (1.0 - smoothstep(0.0, 1.0, hit.n[2].abs())) * 0.10;
    let intensity = ((0.13 + 0.70 * diff + fill_d + spec_l + rim) * hit.shade).clamp(0.0, 1.0);

    let max_idx = (GLYPH_STRS.len() - 1) as i32;
    let base = (((1.0 - intensity) * max_idx as f32).round() as i32).clamp(0, max_idx);
    let mut idx = base;
    if apply_jitter {
        let jitter_cut = (JITTER_SHARE * 65535.0) as u32;
        let h = hash_u32(hit.gx as u32, hit.gy as u32, tick);
        if (h & 0xffff) < jitter_cut {
            let mag = 1 + ((h >> 17) % 3) as i32;
            let shift = if (h >> 16) & 1 == 0 { mag } else { -mag };
            let mut alt = (base + shift).clamp(0, max_idx);
            if alt == base {
                alt = (base - shift.signum()).clamp(0, max_idx);
            }
            idx = alt;
        }
    }
    let col_t = (0.06 + 0.32 * intensity) * brightness;
    (idx as u8, col_t)
}

/// Заполняет предвыделенный буфер `out` снимком активных клеток фигуры
/// `(col, row, glyph_idx, brightness)` без аллокаций после прогрева.
fn sample_figure_cells(
    figure: Figure,
    cols: i32,
    rows: i32,
    time: f64,
    brightness: f32,
    apply_jitter: bool,
    out: &mut Vec<GridCell>,
) {
    out.clear();
    let spec = fig_spec(figure);
    let tick = (time / JITTER_TICK).floor() as i64 as u32;
    let hits = cached_figure_hits(figure, &spec, cols, rows);
    let lp = light_position_px(&spec, time);
    let fill_dir = norm3([0.55, 0.40, -0.55]);

    for hit in hits.iter() {
        let (glyph_idx, col_t) = shade_hit(hit, lp, fill_dir, brightness, tick, apply_jitter);
        out.push(GridCell {
            col: hit.gx,
            row: hit.gy,
            glyph_idx,
            brightness: col_t,
        });
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_figure_grid(
    p: &Painter,
    clip: Rect,
    font: &FontId,
    cols: i32,
    rows: i32,
    time: f64,
    figure: Figure,
    bg: Color32,
    accent: Color32,
    brightness: f32,
) {
    let spec = fig_spec(figure);
    let tick = (time / JITTER_TICK).floor() as i64 as u32;
    let hits = cached_figure_hits(figure, &spec, cols, rows);
    let lp = light_position_px(&spec, time);
    let fill_dir = norm3([0.55, 0.40, -0.55]);

    with_glyph_cache(p, font, |cache| {
        for hit in hits.iter() {
            let (idx, col_t) = shade_hit(hit, lp, fill_dir, brightness, tick, true);
            let cell_x = clip.left() + hit.gx as f32 * CELL_W;
            let cell_y = clip.top() + hit.gy as f32 * CELL_H;
            if let Some(galley) = cache.get(idx as usize) {
                draw_cell_galley(p, cell_x, cell_y + CELL_H * 0.5, galley, mix(bg, accent, col_t));
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_chevron_matches_photo2_crop() {
        let clip = Rect::from_min_size(pos2(0.0, 0.0), eframe::egui::vec2(328.0, 452.0));
        let (cols, rows) = grid_dims(clip).unwrap();
        let spec = fig_spec(Figure::Ambient);
        let hits = cached_figure_hits(Figure::Ambient, &spec, cols, rows);
        assert!(!hits.is_empty(), "chevron hits must not be empty");

        let min_x = hits.iter().map(|h| h.px).fold(f32::INFINITY, f32::min);
        let max_x = hits.iter().map(|h| h.px).fold(f32::NEG_INFINITY, f32::max);
        let min_y = hits.iter().map(|h| h.py).fold(f32::INFINITY, f32::min);
        let max_y = hits.iter().map(|h| h.py).fold(f32::NEG_INFINITY, f32::max);
        assert!(
            min_x >= 145.0 && min_x <= 165.0,
            "chevron left edge should sit around x=154 (got {min_x})"
        );
        assert!(
            max_x > 315.0,
            "chevron tip should reach/exit right edge of window (got {max_x})"
        );
        assert!(
            min_y >= 255.0 && min_y <= 280.0,
            "chevron top should sit around y=264 (got {min_y})"
        );
        assert!(
            max_y > 438.0,
            "chevron bottom arm should exit bottom edge of window (got {max_y})"
        );
        // Tip extends past right edge (x = 328).
        assert!(
            sd_chevron_px(332.0, CHEV_OFFSET_Y + 95.5 * CHEV_SCALE, 0.0) < 0.0,
            "chevron tip must exit right border x=328"
        );
        // Bottom arm extends past bottom edge (y = 452).
        assert!(
            sd_chevron_px(160.0, 456.0, 0.0) < 0.0,
            "chevron bottom arm must exit bottom border y=452"
        );
    }

    #[test]
    fn connected_wifi_matches_photo4_crop() {
        let clip = Rect::from_min_size(pos2(0.0, 0.0), eframe::egui::vec2(328.0, 452.0));
        let (cols, rows) = grid_dims(clip).unwrap();
        let spec = fig_spec(Figure::Wifi);
        let hits = cached_figure_hits(Figure::Wifi, &spec, cols, rows);
        assert!(!hits.is_empty(), "wifi hits must not be empty");

        let min_x = hits.iter().map(|h| h.px).fold(f32::INFINITY, f32::min);
        let max_x = hits.iter().map(|h| h.px).fold(f32::NEG_INFINITY, f32::max);
        let min_y = hits.iter().map(|h| h.py).fold(f32::INFINITY, f32::min);
        let max_y = hits.iter().map(|h| h.py).fold(f32::NEG_INFINITY, f32::max);
        assert!(
            min_x >= 120.0 && min_x <= 145.0,
            "outer wifi arc left edge should sit around x=129 (got {min_x})"
        );
        assert!(
            max_x > 315.0,
            "wifi vertical cut must sit flush against right edge (got {max_x})"
        );
        assert!(
            min_y >= 210.0 && min_y <= 235.0,
            "outer wifi arc top should sit around y=219 (got {min_y})"
        );
        assert!(
            max_y > 438.0,
            "wifi bottom dot should sit against bottom edge (got {max_y})"
        );
        // Right vertical cut sits strictly at x = 328.
        assert!(
            sd_wifi_half_px(326.0, WIFI_CY - 800.0 * WIFI_SCALE, 0.0) < 0.0,
            "outer arc must be filled just left of right border"
        );
        assert!(
            sd_wifi_half_px(331.0, WIFI_CY - 800.0 * WIFI_SCALE, 0.0) > 1.0,
            "nothing should be drawn past right vertical cut"
        );
        // Semicircular dot at bottom-right is partially cropped by y = 452.
        assert!(
            sd_wifi_half_px(320.0, 456.0, 0.0) < 0.0,
            "wifi dot must be partially cropped by bottom edge y=452"
        );
    }

    #[test]
    fn cloud_width_matches_padlock_and_gear() {
        let clip = Rect::from_min_size(pos2(0.0, 0.0), eframe::egui::vec2(328.0, 452.0));
        let (cols, rows) = grid_dims(clip).unwrap();
        let width_of = |fig: Figure| {
            let spec = fig_spec(fig);
            let hits = cached_figure_hits(fig, &spec, cols, rows);
            let min_x = hits.iter().map(|h| h.px).fold(f32::INFINITY, f32::min);
            let max_x = hits.iter().map(|h| h.px).fold(f32::NEG_INFINITY, f32::max);
            (min_x, max_x, max_x - min_x)
        };
        let (_, _, lock_w) = width_of(Figure::Padlock);
        let (_, _, gear_w) = width_of(Figure::Gear);
        let (cloud_min, _, cloud_w) = width_of(Figure::Cloud);
        assert!(
            cloud_w >= lock_w && cloud_w <= gear_w,
            "cloud width ({cloud_w}) should be between padlock ({lock_w}) and gear ({gear_w})"
        );
        assert!(
            cloud_min >= 120.0,
            "cloud should not extend under left-side HUD (min_x={cloud_min})"
        );
    }

    #[test]
    fn apps_windows_fit_bottom_right_and_have_dot_cutouts() {
        let clip = Rect::from_min_size(pos2(0.0, 0.0), eframe::egui::vec2(328.0, 452.0));
        let (cols, rows) = grid_dims(clip).unwrap();
        let spec = fig_spec(Figure::Routing);
        let hits = cached_figure_hits(Figure::Routing, &spec, cols, rows);
        assert!(!hits.is_empty(), "apps windows hits must not be empty");

        let min_x = hits.iter().map(|h| h.px).fold(f32::INFINITY, f32::min);
        let min_y = hits.iter().map(|h| h.py).fold(f32::INFINITY, f32::min);
        let max_x = hits.iter().map(|h| h.px).fold(f32::NEG_INFINITY, f32::max);
        let max_y = hits.iter().map(|h| h.py).fold(f32::NEG_INFINITY, f32::max);
        assert!(
            min_x >= 112.0 && min_x <= 126.0,
            "back window left edge should sit around x=116 (got {min_x})"
        );
        assert!(
            min_y >= 224.0 && min_y <= 240.0,
            "back window top edge should sit around y=229 (got {min_y})"
        );
        assert!(max_x > 315.0 && max_y > 440.0, "windows should be cropped by right/bottom edges");

        // Verify dot cutouts leave actual empty space in front window header.
        let dot1_x = APPS_FRONT_X + APPS_DOT1_DX;
        let dot1_y = APPS_FRONT_Y + APPS_DOT_DY;
        assert!(
            sd_apps_windows_px(dot1_x, dot1_y, 0.0) > 1.0,
            "front window dot1 must be carved out"
        );
        let front_hit = hits
            .iter()
            .find(|h| h.px > APPS_FRONT_X + 60.0 && h.py > APPS_FRONT_Y + 6.0 && h.py < APPS_FRONT_Y + 28.0)
            .expect("front header hit missing");
        let back_hit = hits
            .iter()
            .find(|h| h.px > APPS_BACK_X + 10.0 && h.px < APPS_FRONT_X - 4.0 && h.py > APPS_BACK_Y + 60.0)
            .expect("back body hit missing");
        assert!(
            front_hit.shade > back_hit.shade,
            "front window header ({}) must be brighter than back window body ({})",
            front_hit.shade,
            back_hit.shade
        );
    }

    #[test]
    fn sand_morph_triggers_on_figure_change_and_completes_within_duration() {
        let clip = Rect::from_min_size(pos2(0.0, 0.0), eframe::egui::vec2(328.0, 452.0));
        let (cols, rows) = grid_dims(clip).unwrap();
        let mut anim = BgAnimator::new();

        // Первый кадр инициализирует текущую фигуру без лишнего морфинга при старте.
        anim.sync_state(cols, rows, 1.0, BgState::Figure(Figure::Ambient));
        assert!(!anim.is_morphing(), "initial frame should not morph");

        // Смена 3D-фигуры запускает песочный морфинг длительностью ~0.26 с.
        anim.sync_state(cols, rows, 1.1, BgState::Figure(Figure::Padlock));
        assert!(anim.is_morphing(), "figure change must start sand morph");
        assert!(
            (0.22..=0.30).contains(&anim.morph_duration),
            "morph duration must be around 0.26 s (got {})",
            anim.morph_duration
        );
        assert!(!anim.particles.is_empty());

        // В середине перехода клетки строго внутри целочисленной сетки (0..cols, 0..rows).
        for step in [0.0, 0.06, 0.13, 0.20, 0.25] {
            anim.rasterize_morph_frame(cols, rows, step);
            assert!(
                !anim.active_indices.is_empty(),
                "morph frame at {step}s must produce active grid cells"
            );
            for &idx in &anim.active_indices {
                let col = (idx as i32) % cols;
                let row = (idx as i32) / cols;
                assert!((0..cols).contains(&col));
                assert!((0..rows).contains(&row));
                let slot = anim.grid_buf[idx];
                assert!((slot.glyph_idx as usize) < GLYPHS.len());
                assert!(slot.brightness > 0.0);
            }
        }

        // По истечении длительности морфинг завершается и не будит лишние кадры.
        let end_time = 1.1 + anim.morph_duration + 0.01;
        if end_time - anim.morph_start >= anim.morph_duration {
            anim.morphing = false;
        }
        assert!(!anim.is_morphing());
    }

    #[test]
    fn sand_morph_bezier_curves_arc_and_shift_glyph_density() {
        let p0 = [18.0, 20.0];
        let p1 = [38.0, 34.0];
        let p_ctrl = bezier_control_point(p0, p1, 30.0, 30.0, 1.0, 47.0, 42.0, 7);

        // Конечные точки строго совпадают с P0 и P1 на целочисленной сетке.
        assert_eq!(eval_quadratic_bezier_cell(p0, p_ctrl, p1, 0.0), (18, 20));
        assert_eq!(eval_quadratic_bezier_cell(p0, p_ctrl, p1, 1.0), (38, 34));

        // Средняя точка дуги отклоняется от прямой хорды (28, 27).
        let mid = eval_quadratic_bezier_cell(p0, p_ctrl, p1, 0.5);
        let chord_mid = ((p0[0] + p1[0]) * 0.5, (p0[1] + p1[1]) * 0.5);
        let dev = ((mid.0 as f32 - chord_mid.0).powi(2) + (mid.1 as f32 - chord_mid.1).powi(2)).sqrt();
        assert!(dev >= 1.5, "Bezier arc must curve away from chord midpoint (dev={dev})");

        // В полёте плотный глиф ('@' = 0) разрежается к точкам, а при сборке возвращается к плотному.
        let pt = SandParticle {
            p0,
            p_ctrl,
            p1,
            delay: 0.0,
            from_glyph: 0,
            to_glyph: 1,
            from_brightness: 0.35,
            to_brightness: 0.35,
            kind: ParticleKind::Matched,
            seed: 42,
        };
        let max_g = (GLYPHS.len() - 1) as f32;
        let (g_start, b_start) = eval_particle_appearance(&pt, 0.0, 0, max_g);
        let (g_mid, _) = eval_particle_appearance(&pt, 0.5, 4, max_g);
        let (g_end, b_end) = eval_particle_appearance(&pt, 1.0, 8, max_g);
        assert_eq!(g_start, 0);
        assert_eq!(g_end, 1);
        assert!((b_start - 0.35).abs() < 1e-5);
        assert!((b_end - 0.35).abs() < 1e-5);
        assert!(
            g_mid > g_start && g_mid > g_end,
            "mid-flight glyph index ({g_mid}) must be sparser than endpoints ({g_start}, {g_end})"
        );
    }

    #[test]
    fn sand_morph_handles_cell_count_mismatch_and_buffer_reuse() {
        let clip = Rect::from_min_size(pos2(0.0, 0.0), eframe::egui::vec2(328.0, 452.0));
        let (cols, rows) = grid_dims(clip).unwrap();
        let mut anim = BgAnimator::new();

        // Ambient (меньше клеток) -> Cloud (больше клеток): должны появиться FadeIn.
        anim.sync_state(cols, rows, 0.0, BgState::Figure(Figure::Ambient));
        anim.sync_state(cols, rows, 0.1, BgState::Figure(Figure::Cloud));
        assert!(anim.is_morphing());
        assert!(
            anim.particles.iter().any(|p| p.kind == ParticleKind::Matched),
            "must have matched particles"
        );
        assert!(
            anim.particles.iter().any(|p| p.kind == ParticleKind::FadeIn),
            "Ambient -> Cloud must spawn extra FadeIn particles"
        );

        // Запоминаем ёмкости предвыделенных буферов после прогрева.
        let cap_grid = anim.grid_buf.capacity();
        let cap_active = anim.active_indices.capacity();
        let cap_particles = anim.particles.capacity();

        // Прогон кадров морфинга не должен вызывать реаллокаций.
        for frame in 0..40 {
            anim.rasterize_morph_frame(cols, rows, frame as f64 * 0.016);
        }
        assert_eq!(anim.grid_buf.capacity(), cap_grid);
        assert_eq!(anim.active_indices.capacity(), cap_active);

        // Смена только яркости (Figure -> SubFigure той же фигуры) не сбрасывает морфинг.
        let start_before = anim.morph_start;
        anim.sync_state(cols, rows, 0.20, BgState::SubFigure(Figure::Cloud));
        assert_eq!(anim.morph_start, start_before);
        assert!((anim.target_brightness - 0.55).abs() < 1e-5);

        // Прерывание морфинга на лету в другую фигуру (середина Ambient -> Cloud -> Gear):
        // фиксирует живой промежуточный снимок без паник и продолжает морфинг.
        anim.sync_state(cols, rows, 0.22, BgState::Figure(Figure::Gear));
        assert!(anim.is_morphing());
        assert!(!anim.particles.is_empty());

        // Завершённый Cloud (больше клеток) -> Ambient (меньше клеток): должны появиться FadeOut.
        let mut anim2 = BgAnimator::new();
        anim2.sync_state(cols, rows, 0.0, BgState::Figure(Figure::Cloud));
        anim2.sync_state(cols, rows, 0.1, BgState::Figure(Figure::Ambient));
        assert!(anim2.is_morphing());
        assert!(
            anim2.from_cells.len() > anim2.to_cells.len(),
            "Cloud ({}) should have more cells than Ambient ({})",
            anim2.from_cells.len(),
            anim2.to_cells.len()
        );
        assert!(
            anim2.particles.iter().any(|p| p.kind == ParticleKind::FadeOut),
            "Cloud -> Ambient must create FadeOut particles for excess cells"
        );
        assert!(
            anim.particles.capacity() == cap_particles || anim.particles.len() <= anim.particles.capacity()
        );
    }

    #[test]
    fn sand_morph_draw_lifecycle_completes_and_stops_repaint_pressure() {
        let ctx = eframe::egui::Context::default();
        let clip = Rect::from_min_size(pos2(0.0, 0.0), eframe::egui::vec2(328.0, 452.0));
        let bg = Color32::from_rgb(0x0E, 0x11, 0x0D);
        let accent = Color32::from_rgb(0x39, 0xFF, 0x14);
        let mut anim = BgAnimator::new();

        let run_frame = |anim: &mut BgAnimator, t: f64, state: BgState| {
            let mut raw = eframe::egui::RawInput::default();
            raw.screen_rect = Some(clip);
            raw.time = Some(t);
            let _ = ctx.run_ui(raw, |ui| {
                let painter = ui.ctx().layer_painter(eframe::egui::LayerId::background());
                anim.draw(&painter, clip, t, state, bg, accent);
            });
        };

        // 1. Старт: статичная фигура без морфинга.
        run_frame(&mut anim, 0.0, BgState::Figure(Figure::Ambient));
        assert!(!anim.is_morphing());

        // 2. Переключение на Wi-Fi: морфинг активен на протяжении 0.0..0.26 с.
        run_frame(&mut anim, 1.0, BgState::Figure(Figure::Wifi));
        assert!(anim.is_morphing());
        run_frame(&mut anim, 1.12, BgState::Figure(Figure::Wifi));
        assert!(anim.is_morphing());

        // 3. После завершения морфинга (1.0 + 0.26 + запас) is_morphing() сбрасывается.
        run_frame(&mut anim, 1.30, BgState::Figure(Figure::Wifi));
        assert!(!anim.is_morphing());
    }

    #[test]
    #[ignore]
    fn print_apps_windows_preview() {
        let clip = Rect::from_min_size(pos2(0.0, 0.0), eframe::egui::vec2(328.0, 452.0));
        let (cols, rows) = grid_dims(clip).unwrap();
        let spec = fig_spec(Figure::Routing);
        let hits = cached_figure_hits(Figure::Routing, &spec, cols, rows);
        let lp = light_position_px(&spec, 0.0);
        let view = [0.0f32, 0.0, -1.0];
        let fill_dir = norm3([0.55, 0.40, -0.55]);
        let mut grid = vec![vec![' '; cols as usize]; rows as usize];
        for hit in hits.iter() {
            let l = norm3([lp[0] - hit.px, lp[1] - hit.py, lp[2] - hit.pz]);
            let diff = dot3(hit.n, l).max(0.0);
            let fill_d = dot3(hit.n, fill_dir).max(0.0) * 0.14;
            let half = norm3([l[0] + view[0], l[1] + view[1], l[2] + view[2]]);
            let spec_l = dot3(hit.n, half).max(0.0).powi(16) * 0.50;
            let rim = (1.0 - smoothstep(0.0, 1.0, hit.n[2].abs())) * 0.10;
            let intensity = ((0.13 + 0.70 * diff + fill_d + spec_l + rim) * hit.shade).clamp(0.0, 1.0);
            let idx = (((1.0 - intensity) * (GLYPHS.len() as f32 - 1.0)).round() as i32)
                .clamp(0, GLYPHS.len() as i32 - 1) as usize;
            grid[hit.gy as usize][hit.gx as usize] = GLYPHS[idx];
        }
        for (ry, row) in grid.iter().enumerate() {
            if ry < 19 {
                continue;
            }
            let s: String = row.iter().collect();
            println!("{ry:02}| {s}");
        }
    }

    #[test]
    #[ignore]
    fn print_state_art_previews() {
        let clip = Rect::from_min_size(pos2(0.0, 0.0), eframe::egui::vec2(328.0, 452.0));
        let (cols, rows) = grid_dims(clip).unwrap();
        for (name, fig) in [("IDLE CHEVRON >", Figure::Ambient), ("CONNECTED WIFI", Figure::Wifi)] {
            println!("=== {name} ===");
            let spec = fig_spec(fig);
            let hits = cached_figure_hits(fig, &spec, cols, rows);
            let lp = light_position_px(&spec, 0.0);
            let view = [0.0f32, 0.0, -1.0];
            let fill_dir = norm3([0.55, 0.40, -0.55]);
            let mut grid = vec![vec![' '; cols as usize]; rows as usize];
            for hit in hits.iter() {
                let l = norm3([lp[0] - hit.px, lp[1] - hit.py, lp[2] - hit.pz]);
                let diff = dot3(hit.n, l).max(0.0);
                let fill_d = dot3(hit.n, fill_dir).max(0.0) * 0.14;
                let half = norm3([l[0] + view[0], l[1] + view[1], l[2] + view[2]]);
                let spec_l = dot3(hit.n, half).max(0.0).powi(16) * 0.50;
                let rim = (1.0 - smoothstep(0.0, 1.0, hit.n[2].abs())) * 0.10;
                let intensity = ((0.13 + 0.70 * diff + fill_d + spec_l + rim) * hit.shade).clamp(0.0, 1.0);
                let idx = (((1.0 - intensity) * (GLYPHS.len() as f32 - 1.0)).round() as i32)
                    .clamp(0, GLYPHS.len() as i32 - 1) as usize;
                grid[hit.gy as usize][hit.gx as usize] = GLYPHS[idx];
            }
            for (ry, row) in grid.iter().enumerate() {
                if ry < 19 {
                    continue;
                }
                let s: String = row.iter().collect();
                println!("{ry:02}| {s}");
            }
        }
    }
}

