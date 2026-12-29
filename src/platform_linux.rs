//! Платформенный слой (Linux): один экземпляр через Unix-сокет, рабочая область
//! и позиционирование окна в Hyprland (Wayland не даёт приложению двигать своё
//! окно, поэтому используем Lua-диспетчеры `hyprctl`), трей через
//! StatusNotifierItem (ksni, чистый D-Bus — без GTK).
//! Не зависит от UI-кода (egui).

use std::env;
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use ksni::blocking::{Handle as KsniHandle, TrayMethods};
use ksni::Tray as KsniTray;

// ---------------- один экземпляр (Unix-сокет) ----------------

fn socket_path() -> PathBuf {
    if let Ok(p) = env::var("CLIX_SHOW_SOCK") {
        if !p.trim().is_empty() {
            return PathBuf::from(p);
        }
    }
    if let Ok(dir) = env::var("XDG_RUNTIME_DIR") {
        if !dir.trim().is_empty() {
            return PathBuf::from(dir).join("clix.sock");
        }
    }
    let uid = unsafe { libc::getuid() };
    PathBuf::from(format!("/tmp/clix-{}.sock", uid))
}

/// Если приложение уже запущено — шлём ему "show" и возвращаем true.
pub fn signal_existing_instance() -> bool {
    let path = socket_path();
    match UnixStream::connect(&path) {
        Ok(mut s) => {
            let _ = s.set_write_timeout(Some(Duration::from_millis(500)));
            let ok = s.write_all(b"show\n").is_ok();
            let _ = s.flush();
            ok
        }
        Err(_) => false,
    }
}

/// Создаёт слушающий сокет для сигнала «показать окно». Если сокет уже занят
/// живым экземпляром — возвращает None; устаревший файл сокета удаляет.
pub fn create_show_listener() -> Option<UnixListener> {
    let path = socket_path();
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    match UnixListener::bind(&path) {
        Ok(l) => {
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
            Some(l)
        }
        Err(_) => {
            // Живой экземпляр или гонка запуска?
            if UnixStream::connect(&path).is_ok() {
                return None;
            }
            let _ = fs::remove_file(&path);
            match UnixListener::bind(&path) {
                Ok(l) => {
                    let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
                    Some(l)
                }
                Err(_) => None,
            }
        }
    }
}

/// Блокирующее ожидание очередного сигнала «показать окно» (fd — сырой дескриптор
/// слушающего UnixListener). Возвращает false при фатальной ошибке сокета.
pub fn wait_show_event(fd: usize) -> bool {
    if fd == 0 {
        return false;
    }
    let lfd = fd as libc::c_int;
    loop {
        let c = unsafe { libc::accept(lfd, std::ptr::null_mut(), std::ptr::null_mut()) };
        if c < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return false;
        }
        let mut buf = [0u8; 64];
        let n = unsafe { libc::read(c, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        unsafe { libc::close(c) };
        if n > 0 {
            let text = String::from_utf8_lossy(&buf[..n as usize]);
            if text.contains("show") {
                return true;
            }
        }
    }
}

// ---------------- Hyprland / рабочая область ----------------

fn hyprland_active() -> bool {
    env::var_os("HYPRLAND_INSTANCE_SIGNATURE").is_some()
}

fn hyprctl(args: &[&str]) -> Option<String> {
    let out = Command::new("hyprctl")
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn hyprctl_json(args: &[&str]) -> Option<serde_json::Value> {
    let text = hyprctl(args)?;
    serde_json::from_str(&text).ok()
}

fn hypr_dispatch(expr: &str) -> bool {
    if !hyprland_active() {
        return false;
    }
    match Command::new("hyprctl")
        .args(["dispatch", expr])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    {
        Ok(out) => {
            if !out.status.success() {
                return false;
            }
            let stdout = String::from_utf8_lossy(&out.stdout);
            let t = stdout.trim();
            t == "ok" || t.is_empty()
        }
        Err(_) => false,
    }
}

fn monitors() -> Option<Vec<serde_json::Value>> {
    hyprctl_json(&["monitors", "-j"])?.as_array().cloned()
}

fn monitor_work_area(m: &serde_json::Value) -> Option<(f32, f32, f32, f32)> {
    let x = m.get("x")?.as_f64()? as f32;
    let y = m.get("y")?.as_f64()? as f32;
    let w = m.get("width")?.as_f64()? as f32;
    let h = m.get("height")?.as_f64()? as f32;
    let res = m.get("reserved").and_then(|r| r.as_array());
    let rv = |i: usize| -> f32 {
        res.and_then(|r| r.get(i))
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0) as f32
    };
    // Hyprland: reserved = [left, top, right, bottom]
    Some((x + rv(0), y + rv(1), x + w - rv(2), y + h - rv(3)))
}

fn clients() -> Option<Vec<serde_json::Value>> {
    hyprctl_json(&["clients", "-j"])?.as_array().cloned()
}

fn own_client() -> Option<serde_json::Value> {
    if !hyprland_active() {
        return None;
    }
    let pid = std::process::id() as u64;
    let cs = clients()?;
    cs.into_iter()
        .find(|c| c.get("pid").and_then(|p| p.as_u64()) == Some(pid))
}

/// Рабочая область основного (focused) монитора в координатах Hyprland.
pub fn work_area() -> (f32, f32, f32, f32) {
    if hyprland_active() {
        if let Some(ms) = monitors() {
            let focused = ms
                .iter()
                .find(|m| m.get("focused").and_then(|v| v.as_bool()).unwrap_or(false))
                .or_else(|| ms.first());
            if let Some(m) = focused {
                if let Some(r) = monitor_work_area(m) {
                    return r;
                }
            }
        }
    }
    (0.0, 0.0, 1920.0, 1080.0)
}

/// В Hyprland координаты `hyprctl` уже логические — winit/egui работают в тех же
/// единицах при масштабе 1.
pub fn dpi_scale() -> f32 {
    1.0
}

// ---------------- позиционирование окна в Hyprland ----------------

static INITIAL_GEOM: OnceLock<Mutex<Option<(f32, f32, f32, f32)>>> = OnceLock::new();
static SETUP_DONE: AtomicBool = AtomicBool::new(false);
static SETUP_ATTEMPTS: AtomicU32 = AtomicU32::new(0);

/// Начальная геометрия окна (вычисляется в main до создания окна).
pub fn set_initial_geometry(x: f32, y: f32, w: f32, h: f32) {
    let m = INITIAL_GEOM.get_or_init(|| Mutex::new(None));
    if let Ok(mut g) = m.lock() {
        *g = Some((x, y, w, h));
    }
}

fn initial_geometry() -> Option<(f32, f32, f32, f32)> {
    let m = INITIAL_GEOM.get_or_init(|| Mutex::new(None));
    m.lock().ok().and_then(|g| *g)
}

fn set_own_window_geometry(x: f32, y: f32, w: f32, h: f32) -> bool {
    if !hyprland_active() {
        return false;
    }
    let Some(c) = own_client() else {
        return false;
    };
    let sel = format!("pid:{}", std::process::id());
    let floating = c
        .get("floating")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let fullscreen = c.get("fullscreen").and_then(|v| v.as_i64()).unwrap_or(0);
    // Снять maximized/fullscreen — иначе resize/move отклоняются Hyprland'ом.
    if fullscreen != 0 {
        let mode = if fullscreen == 2 { "fullscreen" } else { "maximized" };
        let _ = hypr_dispatch(&format!(
            "hl.dsp.window.fullscreen({{ mode = \"{mode}\", action = \"unset\", window = \"{sel}\" }})"
        ));
    }
    // ВАЖНО: в Hyprland 0.57 Lua-диспетчер `window.float` игнорирует action и
    // всегда переключает floating. Поэтому вызываем его только когда окно
    // действительно тайловое — иначе окно уйдёт в тайл при каждом открытии поповера.
    if !floating {
        let _ = hypr_dispatch(&format!(
            "hl.dsp.window.float({{ action = \"set\", window = \"{sel}\" }})"
        ));
    }
    let wi = w.round().max(1.0) as i32;
    let hi = h.round().max(1.0) as i32;
    let xi = x.round() as i32;
    let yi = y.round() as i32;
    let _ = hypr_dispatch(&format!(
        "hl.dsp.window.resize({{ x = {wi}, y = {hi}, window = \"{sel}\" }})"
    ));
    // Явный move после resize: Hyprland при изменении размера сохраняет центр.
    let _ = hypr_dispatch(&format!(
        "hl.dsp.window.move({{ x = {xi}, y = {yi}, window = \"{sel}\" }})"
    ));
    let moved = hypr_dispatch(&format!(
        "hl.dsp.window.move({{ x = {xi}, y = {yi}, window = \"{sel}\" }})"
    ));
    moved
}

fn pin_own_window(on: bool) {
    if !hyprland_active() {
        return;
    }
    let sel = format!("pid:{}", std::process::id());
    let action = if on { "set" } else { "unset" };
    let _ = hypr_dispatch(&format!(
        "hl.dsp.window.pin({{ action = \"{action}\", window = \"{sel}\" }})"
    ));
}

/// Первичная настройка окна виджета в Hyprland: floating, нужный размер,
/// позиция в правом нижнем углу рабочей области, закрепление (tray.ini Pinned=1).
/// Вызывается каждый кадр до успеха (пока окно не появилось в `hyprctl clients`).
pub fn setup_own_window() {
    if SETUP_DONE.load(Ordering::SeqCst) {
        return;
    }
    if !hyprland_active() {
        SETUP_DONE.store(true, Ordering::SeqCst);
        return;
    }
    let attempt = SETUP_ATTEMPTS.fetch_add(1, Ordering::SeqCst);
    if attempt > 150 {
        SETUP_DONE.store(true, Ordering::SeqCst);
        return;
    }
    if own_client().is_none() {
        return;
    }
    let (x, y, w, h) = initial_geometry().unwrap_or_else(|| {
        let (wl, wt, wr, wb) = work_area();
        (
            (wr - 328.0 - 12.0).max(wl),
            (wb - 452.0 - 12.0).max(wt),
            328.0,
            452.0,
        )
    });
    if set_own_window_geometry(x, y, w, h) {
        let want_pin = crate::backend::load_pinned();
        let pinned = own_client()
            .and_then(|c| c.get("pinned").and_then(|v| v.as_bool()))
            .unwrap_or(false);
        if want_pin && !pinned {
            pin_own_window(true);
        } else if !want_pin && pinned {
            pin_own_window(false);
        }
        force_foreground();
        SETUP_DONE.store(true, Ordering::SeqCst);
    }
}

/// Вывести окно виджета на передний план.
pub fn force_foreground() {
    if !hyprland_active() {
        return;
    }
    let sel = format!("pid:{}", std::process::id());
    let _ = hypr_dispatch(&format!("hl.dsp.focus({{ window = \"{sel}\" }})"));
    // Поднять окно в слое floating (если диспетчер доступен в данной версии).
    let _ = hypr_dispatch(&format!(
        "hl.dsp.window.alter_zorder({{ mode = \"top\", window = \"{sel}\" }})"
    ));
}

// ---------------- трей (StatusNotifierItem через ksni) ----------------

const CMD_TOGGLE: u8 = 1;
const CMD_TUNNEL: u8 = 4;
const CMD_QUIT: u8 = 8;

/// Команда, пришедшая из трея (пункт контекстного меню или клик по иконке).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrayCommand {
    /// ПКМ -> «СКРЫТЬ» / «ПОКАЗАТЬ» (равносильно ЛКМ по иконке).
    ToggleWindow,
    /// ПКМ -> «ПОДКЛЮЧИТЬСЯ» / «ОТКЛЮЧИТЬСЯ».
    ToggleTunnel,
    /// ПКМ -> «ВЫХОД» — полное завершение приложения.
    Quit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrayMenuColors {
    pub bg: [u8; 3],
    pub text: [u8; 3],
    pub hover: [u8; 3],
    pub border: [u8; 3],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrayMenuLabels {
    pub toggle: String,
    pub tunnel: String,
    pub quit: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrayMenuState {
    pub colors: TrayMenuColors,
    pub labels: TrayMenuLabels,
}

impl Default for TrayMenuState {
    fn default() -> Self {
        Self {
            colors: TrayMenuColors {
                bg: [0x0E, 0x11, 0x0D],
                text: [0x8E, 0x96, 0x92],
                hover: [0x39, 0xFF, 0x14],
                border: [0x27, 0x33, 0x2A],
            },
            labels: TrayMenuLabels {
                toggle: "СКРЫТЬ".to_string(),
                tunnel: "ПОДКЛЮЧИТЬСЯ".to_string(),
                quit: "ВЫХОД".to_string(),
            },
        }
    }
}

struct TrayItem {
    tip: String,
    rgba: Vec<u8>,
    size: u32,
    menu_state: TrayMenuState,
    pending: Arc<AtomicU8>,
    wake: Arc<dyn Fn() + Send + Sync>,
}

impl TrayItem {
    fn push(&self, cmd: u8) {
        self.pending.fetch_or(cmd, Ordering::SeqCst);
        (self.wake)();
    }
}

impl KsniTray for TrayItem {
    fn id(&self) -> String {
        "clix".to_string()
    }

    fn title(&self) -> String {
        self.tip.clone()
    }

    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        // ksni ожидает ARGB32 в сетевом порядке байт; исходник — RGBA.
        let mut data = self.rgba.clone();
        for px in data.chunks_exact_mut(4) {
            px.rotate_right(1);
        }
        vec![ksni::Icon {
            width: self.size as i32,
            height: self.size as i32,
            data,
        }]
    }

    fn tool_tip(&self) -> ksni::ToolTip {
        ksni::ToolTip {
            title: self.tip.clone(),
            ..Default::default()
        }
    }

    fn activate(&mut self, _x: i32, _y: i32, _xdg_token: Option<String>) {
        self.push(CMD_TOGGLE);
    }

    fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
        use ksni::menu::StandardItem;
        vec![
            StandardItem {
                label: self.menu_state.labels.toggle.clone(),
                activate: Box::new(|this: &mut Self, _| this.push(CMD_TOGGLE)),
                ..Default::default()
            }
            .into(),
            StandardItem {
                label: self.menu_state.labels.tunnel.clone(),
                activate: Box::new(|this: &mut Self, _| this.push(CMD_TUNNEL)),
                ..Default::default()
            }
            .into(),
            ksni::MenuItem::Separator,
            StandardItem {
                label: self.menu_state.labels.quit.clone(),
                icon_name: "application-exit".into(),
                activate: Box::new(|this: &mut Self, _| this.push(CMD_QUIT)),
                ..Default::default()
            }
            .into(),
        ]
    }
}

/// Обёртка над треем с тем же набором методов, что и Windows TrayIcon:
/// иконка + тултип + контекстное меню (ПКМ) и клик по иконке.
pub struct Tray {
    handle: KsniHandle<TrayItem>,
    pending: Arc<AtomicU8>,
}

impl Tray {
    /// `wake` вызывается из callback'а ksni, чтобы разбудить UI-цикл
    /// (в том числе когда главное окно скрыто).
    pub fn new(
        tip: &str,
        rgba: Vec<u8>,
        size: u32,
        wake: impl Fn() + Send + Sync + 'static,
    ) -> Option<Self> {
        let pending = Arc::new(AtomicU8::new(0));
        let item = TrayItem {
            tip: tip.to_string(),
            rgba,
            size,
            menu_state: TrayMenuState::default(),
            pending: pending.clone(),
            wake: Arc::new(wake),
        };
        match item.spawn() {
            Ok(handle) => Some(Self { handle, pending }),
            Err(e) => {
                eprintln!("CLIX: трей недоступен: {}", e);
                None
            }
        }
    }

    pub fn set_menu_state(&self, state: TrayMenuState) {
        let _ = self.handle.update(move |t| {
            t.menu_state = state;
        });
    }

    pub fn set_tooltip(&self, tip: &str) {
        let tip = tip.to_string();
        let _ = self.handle.update(move |t| {
            t.tip = tip;
        });
    }

    pub fn set_icon(&self, rgba: Vec<u8>, size: u32) {
        let _ = self.handle.update(move |t| {
            t.rgba = rgba;
            t.size = size;
        });
    }

    /// Забрать накопившуюся команду трея (если была).
    pub fn take_command(&self) -> Option<TrayCommand> {
        let bits = self.pending.swap(0, Ordering::SeqCst);
        if bits == 0 {
            return None;
        }
        if bits & CMD_QUIT != 0 {
            Some(TrayCommand::Quit)
        } else if bits & CMD_TUNNEL != 0 {
            Some(TrayCommand::ToggleTunnel)
        } else if bits & CMD_TOGGLE != 0 {
            Some(TrayCommand::ToggleWindow)
        } else {
            None
        }
    }
}

impl Drop for Tray {
    fn drop(&mut self) {
        // Ставим в очередь остановку D-Bus-сервиса SNI (без блокирующего
        // ожидания): сервис закроет соединение и иконка исчезнет из трея.
        let _ = self.handle.shutdown();
    }
}

/// На Linux нет прямого аналога WinAPI `SetProcessWorkingSetSize`.
pub fn trim_working_set() {}

/// На Linux пробуждение выполняется напрямую через `egui::Context::request_repaint()`.
pub fn wake_window_from_background(_reveal_if_hidden: bool) {}

/// На Linux системные DWM-анимации окна отсутствуют.
pub fn disable_window_transitions() {}
