//! Шейдерное размытие фонового ASCII-слоя (один общий блюр поверх всего фона).
//!
//! Реализовано на OpenGL через `egui_glow::CallbackFn` (`eframe::egui_glow` +
//! `eframe::glow`) и `egui::PaintCallback`. Конвейер одного кадра:
//!
//!   1. `App::update` рисует чёткий фон (ASCII-анимация + скан-линии) в
//!      `LayerId::background()` основного фреймбуфера — как обычно.
//!   2. Первым примитивом HUD-слоя (до любого текста) ставится `PaintCallback`.
//!      В момент отрисовки он копирует (blit, `GL_LINEAR`) уже нарисованный фон
//!      из основного фреймбуфера в offscreen FBO `A` половинного разрешения
//!      (Texture2D `tex_a`).
//!   3. Двухпроходное гауссово размытие (горизонталь, затем вертикаль) в
//!      half-res FBO `A` ↔ `B`: радиус 8 half-res текселей = 16 px окна,
//!      сигма 4 текселя = 8 px окна.
//!   4. Композитный проход на основной фреймбуфер по всему экрану: один общий
//!      блюр `mix(blurred, vec3(0.04, 0.05, 0.045), 0.45)` поверх всего фона,
//!      но с прозрачностью `BLUR_STRENGTH = 1 / 2.5 = 0.4` (premultiplied
//!      alpha, блендинг `ONE, ONE_MINUS_SRC_ALPHA`) — эффект ослаблен в 2.5
//!      раза относительно прежних плашек, сквозь него виден чёткий фон.
//!   5. Поверх колбэка egui рисует текст HUD стандартным паинтером.
//!
//! FBO/текстуры пересоздаются при изменении размера кадра
//! (`PaintCallbackInfo::screen_size_px`) и удаляются в `App::on_exit`.

use std::num::NonZeroU32;
use std::sync::Arc;

use eframe::egui::PaintCallbackInfo;
use eframe::glow::{self, HasContext};

// ---------------- GLSL ----------------

const FULLSCREEN_VS: &str = r#"out vec2 v_uv;
void main() {
    // Один большой треугольник на весь экран (без VBO, по gl_VertexID).
    vec2 p = vec2(
        (gl_VertexID == 1) ? 3.0 : -1.0,
        (gl_VertexID == 2) ? 3.0 : -1.0
    );
    gl_Position = vec4(p, 0.0, 1.0);
    v_uv = p * 0.5 + 0.5;
}
"#;

const BLUR_FS: &str = r#"in vec2 v_uv;
out vec4 f_color;
uniform sampler2D u_tex;
uniform vec2 u_texel; // 1 / размер half-res текстуры
uniform vec2 u_dir;   // (1,0) — горизонтальный проход, (0,1) — вертикальный

// Радиус 8 half-res текселей = 16 px окна; сигма 4 текселя = 8 px окна.
// Предвычисленные веса exp(-0.5 * i^2 / 16.0), нормированные на сумму.
const float W[9] = float[9](
    0.10435228,
    0.10114275,
    0.09209052,
    0.07877293,
    0.06329972,
    0.04778152,
    0.03388101,
    0.02256734,
    0.01412296
);

void main() {
    vec3 sum = texture(u_tex, v_uv).rgb * W[0];
    for (int i = 1; i <= 8; i++) {
        vec2 off = u_texel * u_dir * float(i);
        sum += (texture(u_tex, v_uv + off).rgb + texture(u_tex, v_uv - off).rgb) * W[i];
    }
    f_color = vec4(sum, 1.0);
}
"#;

const COMPOSITE_FS: &str = r#"in vec2 v_uv;
out vec4 f_color;
uniform sampler2D u_tex; // размытый фон (half-res)
uniform vec3 u_plate_dark; // цвет базового фона текущей палитры (0..1)

const float PLATE_MIX = 0.45;
// Сила общего блюра: 1 / 2.5 = 0.4 — эффект ослаблен в 2.5 раза
// (заодно во столько же раз ослаблено лёгкое затемнение).
const float BLUR_STRENGTH = 0.4;

void main() {
    vec3 blurred = texture(u_tex, v_uv).rgb;
    vec3 plate = mix(blurred, u_plate_dark, PLATE_MIX);
    // Premultiplied alpha: плавно накладывается на чёткий фон под ним.
    f_color = vec4(plate * BLUR_STRENGTH, BLUR_STRENGTH);
}
"#;

/// Заголовок GLSL под текущий контекст. `None` — контекст слишком старый
/// (нужен OpenGL 3.0+ / GLES 3.0+), тогда размытие просто отключается.
fn glsl_header(gl: &glow::Context) -> Option<&'static str> {
    let v = gl.version();
    if v.is_embedded {
        if v.major >= 3 {
            Some("#version 300 es\nprecision highp float;\nprecision highp int;\n")
        } else {
            None
        }
    } else if v.major > 3 || (v.major == 3 && v.minor >= 2) {
        Some("#version 150\n")
    } else if v.major == 3 && v.minor == 1 {
        Some("#version 140\n")
    } else if v.major == 3 {
        Some("#version 130\n")
    } else {
        None
    }
}

unsafe fn compile_shader(gl: &glow::Context, kind: u32, source: &str) -> Option<glow::Shader> {
    let shader = match gl.create_shader(kind) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("[blur] create_shader: {e}");
            return None;
        }
    };
    gl.shader_source(shader, source);
    gl.compile_shader(shader);
    if !gl.get_shader_compile_status(shader) {
        eprintln!("[blur] ошибка компиляции шейдера: {}", gl.get_shader_info_log(shader));
        gl.delete_shader(shader);
        return None;
    }
    Some(shader)
}

unsafe fn build_program(
    gl: &glow::Context,
    header: &str,
    vs_body: &str,
    fs_body: &str,
    name: &str,
) -> Option<glow::Program> {
    let vs_src = format!("{header}{vs_body}");
    let fs_src = format!("{header}{fs_body}");
    let vs = compile_shader(gl, glow::VERTEX_SHADER, &vs_src)?;
    let Some(fs) = compile_shader(gl, glow::FRAGMENT_SHADER, &fs_src) else {
        gl.delete_shader(vs);
        return None;
    };
    let program = match gl.create_program() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("[blur] create_program ({name}): {e}");
            gl.delete_shader(vs);
            gl.delete_shader(fs);
            return None;
        }
    };
    gl.attach_shader(program, vs);
    gl.attach_shader(program, fs);
    gl.link_program(program);
    let linked = gl.get_program_link_status(program);
    gl.detach_shader(program, vs);
    gl.detach_shader(program, fs);
    gl.delete_shader(vs);
    gl.delete_shader(fs);
    if !linked {
        eprintln!("[blur] ошибка линковки программы {name}: {}", gl.get_program_info_log(program));
        gl.delete_program(program);
        return None;
    }
    Some(program)
}

// ---------------- GL-ресурсы ----------------

/// GL-ресурсы размытия: две half-res цели `A`/`B` (FBO + Texture2D),
/// шейдеры размытия и композита, пустой VAO для fullscreen-треугольника.
pub struct BlurRenderer {
    gl: Arc<glow::Context>,
    program_blur: Option<glow::Program>,
    program_composite: Option<glow::Program>,
    u_blur_tex: Option<glow::UniformLocation>,
    u_blur_texel: Option<glow::UniformLocation>,
    u_blur_dir: Option<glow::UniformLocation>,
    u_comp_tex: Option<glow::UniformLocation>,
    u_comp_plate_dark: Option<glow::UniformLocation>,
    vao: Option<glow::VertexArray>,
    /// FBO `A` + текстура `A`: приёмник blit-копии фона и результата
    /// вертикального прохода (её и сэмплит композит).
    fbo_a: Option<glow::Framebuffer>,
    tex_a: Option<glow::Texture>,
    /// FBO `B` + текстура `B`: результат горизонтального прохода.
    fbo_b: Option<glow::Framebuffer>,
    tex_b: Option<glow::Texture>,
    /// Размер основного кадра (физические пиксели), под который созданы цели.
    fb_w: i32,
    fb_h: i32,
    /// Размер half-res целей.
    half_w: i32,
    half_h: i32,
    max_tex_size: i32,
    /// Последний размер, для которого не удалось создать FBO (чтобы не
    /// спамить пересозданием 60 раз/сек при сбое контекста).
    failed_size: Option<(i32, i32)>,
    /// Шейдеры и VAO созданы, размытие доступно.
    ok: bool,
}

impl BlurRenderer {
    pub fn new(gl: Arc<glow::Context>) -> Self {
        let mut this = Self {
            gl,
            program_blur: None,
            program_composite: None,
            u_blur_tex: None,
            u_blur_texel: None,
            u_blur_dir: None,
            u_comp_tex: None,
            u_comp_plate_dark: None,
            vao: None,
            fbo_a: None,
            tex_a: None,
            fbo_b: None,
            tex_b: None,
            fb_w: 0,
            fb_h: 0,
            half_w: 0,
            half_h: 0,
            max_tex_size: 4096,
            failed_size: None,
            ok: false,
        };
        this.init();
        this
    }

    /// Скомпилировать шейдеры и создать VAO (один раз за жизнь окна).
    fn init(&mut self) {
        let Some(header) = glsl_header(&self.gl) else {
            eprintln!(
                "[blur] нужен OpenGL 3.0+ / GLES 3.0+ (контекст {:?}) — шейдерное размытие отключено",
                self.gl.version()
            );
            return;
        };
        unsafe {
            let max_tex = self.gl.get_parameter_i32(glow::MAX_TEXTURE_SIZE);
            if max_tex >= 64 {
                self.max_tex_size = max_tex;
            }
            let Some(blur) = build_program(&self.gl, header, FULLSCREEN_VS, BLUR_FS, "blur") else {
                return;
            };
            let Some(comp) =
                build_program(&self.gl, header, FULLSCREEN_VS, COMPOSITE_FS, "composite")
            else {
                self.gl.delete_program(blur);
                return;
            };
            match self.gl.create_vertex_array() {
                Ok(vao) => {
                    self.u_blur_tex = self.gl.get_uniform_location(blur, "u_tex");
                    self.u_blur_texel = self.gl.get_uniform_location(blur, "u_texel");
                    self.u_blur_dir = self.gl.get_uniform_location(blur, "u_dir");
                    self.u_comp_tex = self.gl.get_uniform_location(comp, "u_tex");
                    self.u_comp_plate_dark = self.gl.get_uniform_location(comp, "u_plate_dark");
                    self.program_blur = Some(blur);
                    self.program_composite = Some(comp);
                    self.vao = Some(vao);
                    self.ok = true;
                }
                Err(e) => {
                    eprintln!("[blur] create_vertex_array: {e}");
                    self.gl.delete_program(blur);
                    self.gl.delete_program(comp);
                }
            }
        }
    }

    /// Создать FBO с RGBA8-текстурой заданного размера и проверить полноту.
    unsafe fn create_target(&self, w: i32, h: i32) -> Option<(glow::Framebuffer, glow::Texture)> {
        let gl = &self.gl;
        // Сбрасываем накопленные ошибки GL перед выделением текстуры.
        while gl.get_error() != glow::NO_ERROR {}
        let tex = match gl.create_texture() {
            Ok(t) => t,
            Err(e) => {
                eprintln!("[blur] create_texture: {e}");
                return None;
            }
        };
        gl.bind_texture(glow::TEXTURE_2D, Some(tex));
        gl.tex_image_2d(
            glow::TEXTURE_2D,
            0,
            glow::RGBA8 as i32,
            w,
            h,
            0,
            glow::RGBA,
            glow::UNSIGNED_BYTE,
            glow::PixelUnpackData::Slice(None),
        );
        if gl.get_error() != glow::NO_ERROR {
            gl.bind_texture(glow::TEXTURE_2D, None);
            gl.delete_texture(tex);
            return None;
        }
        gl.tex_parameter_i32(glow::TEXTURE_2D, glow::TEXTURE_MIN_FILTER, glow::LINEAR as i32);
        gl.tex_parameter_i32(glow::TEXTURE_2D, glow::TEXTURE_MAG_FILTER, glow::LINEAR as i32);
        gl.tex_parameter_i32(glow::TEXTURE_2D, glow::TEXTURE_WRAP_S, glow::CLAMP_TO_EDGE as i32);
        gl.tex_parameter_i32(glow::TEXTURE_2D, glow::TEXTURE_WRAP_T, glow::CLAMP_TO_EDGE as i32);
        let fbo = match gl.create_framebuffer() {
            Ok(f) => f,
            Err(e) => {
                eprintln!("[blur] create_framebuffer: {e}");
                gl.bind_texture(glow::TEXTURE_2D, None);
                gl.delete_texture(tex);
                return None;
            }
        };
        gl.bind_framebuffer(glow::FRAMEBUFFER, Some(fbo));
        gl.framebuffer_texture_2d(
            glow::FRAMEBUFFER,
            glow::COLOR_ATTACHMENT0,
            glow::TEXTURE_2D,
            Some(tex),
            0,
        );
        let status = gl.check_framebuffer_status(glow::FRAMEBUFFER);
        if status != glow::FRAMEBUFFER_COMPLETE {
            eprintln!("[blur] FBO неполный: 0x{status:x}");
            gl.bind_framebuffer(glow::FRAMEBUFFER, None);
            gl.bind_texture(glow::TEXTURE_2D, None);
            gl.delete_framebuffer(fbo);
            gl.delete_texture(tex);
            return None;
        }
        gl.bind_texture(glow::TEXTURE_2D, None);
        Some((fbo, tex))
    }

    /// Пересоздать FBO/текстуры, если размер кадра изменился (или они ещё не
    /// созданы). Возвращает `true`, если цели готовы и соответствуют размеру.
    fn ensure_size(&mut self, fb_w: i32, fb_h: i32) -> bool {
        if !self.ok || fb_w < 2 || fb_h < 2 {
            return false;
        }
        if self.fbo_a.is_some() && self.fb_w == fb_w && self.fb_h == fb_h {
            return true;
        }
        if self.failed_size == Some((fb_w, fb_h)) {
            return false;
        }
        self.destroy_targets();
        let half_w = (fb_w / 2).clamp(1, self.max_tex_size);
        let half_h = (fb_h / 2).clamp(1, self.max_tex_size);
        unsafe {
            let Some((fbo_a, tex_a)) = self.create_target(half_w, half_h) else {
                self.failed_size = Some((fb_w, fb_h));
                return false;
            };
            let Some((fbo_b, tex_b)) = self.create_target(half_w, half_h) else {
                self.gl.delete_framebuffer(fbo_a);
                self.gl.delete_texture(tex_a);
                self.failed_size = Some((fb_w, fb_h));
                return false;
            };
            self.gl.bind_texture(glow::TEXTURE_2D, None);
            self.fbo_a = Some(fbo_a);
            self.tex_a = Some(tex_a);
            self.fbo_b = Some(fbo_b);
            self.tex_b = Some(tex_b);
            self.fb_w = fb_w;
            self.fb_h = fb_h;
            self.half_w = half_w;
            self.half_h = half_h;
            self.failed_size = None;
        }
        true
    }

    /// Удалить только FBO/текстуры (при изменении размера или выходе).
    fn destroy_targets(&mut self) {
        unsafe {
            let gl = &self.gl;
            if let Some(f) = self.fbo_a.take() {
                gl.delete_framebuffer(f);
            }
            if let Some(f) = self.fbo_b.take() {
                gl.delete_framebuffer(f);
            }
            if let Some(t) = self.tex_a.take() {
                gl.delete_texture(t);
            }
            if let Some(t) = self.tex_b.take() {
                gl.delete_texture(t);
            }
        }
        self.fb_w = 0;
        self.fb_h = 0;
        self.half_w = 0;
        self.half_h = 0;
    }

    /// Полностью освободить GL-ресурсы (вызывается из `App::on_exit`, когда
    /// контекст ещё текущий).
    pub fn destroy(&mut self) {
        self.destroy_targets();
        unsafe {
            if let Some(p) = self.program_blur.take() {
                self.gl.delete_program(p);
            }
            if let Some(p) = self.program_composite.take() {
                self.gl.delete_program(p);
            }
            if let Some(v) = self.vao.take() {
                self.gl.delete_vertex_array(v);
            }
            // Снять привязки, которые могли остаться после удаления объектов.
            self.gl.use_program(None);
            self.gl.bind_vertex_array(None);
            self.gl.active_texture(glow::TEXTURE0);
            self.gl.bind_texture(glow::TEXTURE_2D, None);
        }
        self.ok = false;
    }

    /// Выполнить blit + два прохода размытия + композит поверх всего экрана.
    pub fn paint(&mut self, info: PaintCallbackInfo, plate_dark: [f32; 3]) {
        if !self.ok {
            return;
        }
        let fb_w = info.screen_size_px[0] as i32;
        let fb_h = info.screen_size_px[1] as i32;
        if fb_w < 2 || fb_h < 2 {
            return;
        }

        // Сохраняем привязки FBO и viewport ДО `ensure_size()`, т.к. создание FBO
        // переключает `GL_FRAMEBUFFER`.
        let (draw_fbo, read_fbo, prev_viewport, sample_buffers) = unsafe {
            let gl = &self.gl;
            let draw_fbo: Option<glow::Framebuffer> =
                NonZeroU32::new(gl.get_parameter_i32(glow::DRAW_FRAMEBUFFER_BINDING) as u32)
                    .map(glow::NativeFramebuffer);
            let read_fbo: Option<glow::Framebuffer> =
                NonZeroU32::new(gl.get_parameter_i32(glow::READ_FRAMEBUFFER_BINDING) as u32)
                    .map(glow::NativeFramebuffer);
            let mut prev_viewport = [0_i32; 4];
            gl.get_parameter_i32_slice(glow::VIEWPORT, &mut prev_viewport);
            let sample_buffers = gl.get_parameter_i32(glow::SAMPLE_BUFFERS);
            (draw_fbo, read_fbo, prev_viewport, sample_buffers)
        };

        // OpenGL запрещает glBlitFramebuffer с GL_LINEAR и разными размерами из
        // MSAA-фреймбуфера (GL_INVALID_OPERATION): аккуратно пропускаем блюр.
        if sample_buffers > 0 {
            return;
        }

        if !self.ensure_size(fb_w, fb_h) {
            unsafe {
                self.gl.bind_framebuffer(glow::READ_FRAMEBUFFER, read_fbo);
                self.gl.bind_framebuffer(glow::DRAW_FRAMEBUFFER, draw_fbo);
                self.gl.bind_texture(glow::TEXTURE_2D, None);
            }
            return;
        }
        let (Some(fbo_a), Some(fbo_b)) = (self.fbo_a, self.fbo_b) else {
            return;
        };
        let (Some(tex_a), Some(tex_b)) = (self.tex_a, self.tex_b) else {
            return;
        };
        let (Some(program_blur), Some(program_composite), Some(vao)) =
            (self.program_blur, self.program_composite, self.vao)
        else {
            return;
        };
        let (half_w, half_h) = (self.half_w, self.half_h);
        let gl = &self.gl;

        unsafe {
            gl.disable(glow::SCISSOR_TEST);
            gl.disable(glow::BLEND);
            gl.disable(glow::DEPTH_TEST);
            gl.disable(glow::CULL_FACE);

            // 1) Копия чёткого фона из `draw_fbo` (куда egui_glow только что
            //    нарисовал фон) в half-res FBO A.
            gl.bind_framebuffer(glow::READ_FRAMEBUFFER, draw_fbo);
            gl.bind_framebuffer(glow::DRAW_FRAMEBUFFER, Some(fbo_a));
            gl.blit_framebuffer(
                0,
                0,
                fb_w,
                fb_h,
                0,
                0,
                half_w,
                half_h,
                glow::COLOR_BUFFER_BIT,
                glow::LINEAR,
            );

            // 2) Двухпроходное размытие по Гауссу: A -> B (горизонталь), B -> A
            //    (вертикаль). Результат остаётся в tex_a.
            gl.bind_vertex_array(Some(vao));
            gl.viewport(0, 0, half_w, half_h);
            gl.use_program(Some(program_blur));
            gl.active_texture(glow::TEXTURE0);
            gl.bind_texture(glow::TEXTURE_2D, Some(tex_a));
            gl.uniform_1_i32(self.u_blur_tex.as_ref(), 0);
            gl.uniform_2_f32(
                self.u_blur_texel.as_ref(),
                1.0 / half_w as f32,
                1.0 / half_h as f32,
            );
            let blur_pass = |fbo: glow::Framebuffer, src_tex: glow::Texture, dx: f32, dy: f32| {
                gl.bind_framebuffer(glow::FRAMEBUFFER, Some(fbo));
                gl.bind_texture(glow::TEXTURE_2D, Some(src_tex));
                gl.uniform_2_f32(self.u_blur_dir.as_ref(), dx, dy);
                gl.draw_arrays(glow::TRIANGLES, 0, 3);
            };
            blur_pass(fbo_b, tex_a, 1.0, 0.0);
            blur_pass(fbo_a, tex_b, 0.0, 1.0);

            // 3) Один общий композит на основной фреймбуфер по всему экрану:
            //    полупрозрачный слой поверх уже нарисованного чёткого фона.
            gl.bind_framebuffer(glow::DRAW_FRAMEBUFFER, draw_fbo);
            gl.viewport(0, 0, fb_w, fb_h);
            gl.enable(glow::BLEND);
            gl.blend_equation(glow::FUNC_ADD);
            gl.blend_func(glow::ONE, glow::ONE_MINUS_SRC_ALPHA);
            gl.use_program(Some(program_composite));
            gl.bind_texture(glow::TEXTURE_2D, Some(tex_a));
            gl.uniform_1_i32(self.u_comp_tex.as_ref(), 0);
            gl.uniform_3_f32(
                self.u_comp_plate_dark.as_ref(),
                plate_dark[0],
                plate_dark[1],
                plate_dark[2],
            );
            gl.draw_arrays(glow::TRIANGLES, 0, 3);

            // 4) Вернуть привязки и viewport (egui_glow переключит свои VAO,
            //    программу, blend и scissor сам сразу после колбэка).
            gl.bind_texture(glow::TEXTURE_2D, None);
            gl.bind_vertex_array(None);
            gl.use_program(None);
            gl.bind_framebuffer(glow::READ_FRAMEBUFFER, read_fbo);
            gl.bind_framebuffer(glow::DRAW_FRAMEBUFFER, draw_fbo);
            gl.viewport(
                prev_viewport[0],
                prev_viewport[1],
                prev_viewport[2],
                prev_viewport[3],
            );
        }
    }
}

impl Drop for BlurRenderer {
    fn drop(&mut self) {
        if self.ok {
            #[cfg(debug_assertions)]
            eprintln!("[blur] предупреждение: BlurRenderer удалён без вызова destroy()");
        }
    }
}
