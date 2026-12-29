#![cfg_attr(
    all(not(debug_assertions), target_os = "windows"),
    windows_subsystem = "windows"
)]

//! CLIX — точка входа и сборка окна.

#[cfg(target_os = "windows")]
mod backend;
#[cfg(target_os = "windows")]
mod platform;

#[cfg(target_os = "linux")]
#[path = "backend_linux.rs"]
mod backend;
#[cfg(target_os = "linux")]
#[path = "platform_linux.rs"]
mod platform;

mod bg3d;
mod blur;
mod device;
mod subscription;
mod ui;
mod vpn;

use eframe::egui::ViewportBuilder;

#[cfg(target_os = "windows")]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(target_os = "windows")]
use std::sync::Arc;

#[cfg(target_os = "windows")]
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS,
};
#[cfg(target_os = "windows")]
use windows_sys::Win32::System::Threading::{CreateMutexW, SetEvent};
#[cfg(target_os = "windows")]
use windows_sys::Win32::UI::Shell::ShellExecuteW;
#[cfg(target_os = "windows")]
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

/// Экранирует аргумент командной строки по правилам Win32 `CommandLineToArgvW`
/// (пробелы, табуляция, кавычки и завершающие обратные слэши).
#[cfg(target_os = "windows")]
fn quote_win_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.chars().any(|c| c == ' ' || c == '\t' || c == '"') {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => {
                backslashes += 1;
            }
            '"' => {
                for _ in 0..backslashes * 2 + 1 {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            }
            _ => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(ch);
            }
        }
    }
    for _ in 0..backslashes * 2 {
        out.push('\\');
    }
    out.push('"');
    out
}

#[cfg(target_os = "windows")]
struct SingleInstanceGuard {
    event: windows_sys::Win32::Foundation::HANDLE,
    mutex: windows_sys::Win32::Foundation::HANDLE,
    shutdown: Arc<AtomicBool>,
}

#[cfg(target_os = "windows")]
impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        backend::begin_shutdown();
        subscription::stop_auto_update_worker();
        unsafe {
            if !self.event.is_null() {
                SetEvent(self.event);
            }
        }
        // Дожидаемся завершения потока wait_show_event строго ДО CloseHandle(event).
        if let Some(handle) = ui::take_show_event_thread() {
            let _ = handle.join();
        }
        unsafe {
            if !self.event.is_null() {
                CloseHandle(self.event);
            }
            if !self.mutex.is_null() {
                CloseHandle(self.mutex);
            }
        }
    }
}

#[cfg(target_os = "windows")]
fn main() -> eframe::Result<()> {
    if platform::signal_existing_instance() {
        return Ok(());
    }
    if !platform::is_elevated() {
        if let Ok(exe) = std::env::current_exe() {
            let verb = platform::wide_z("runas");
            let file = platform::wide_z(&exe.to_string_lossy());
            let args: Vec<String> = std::env::args_os()
                .skip(1)
                .map(|a| quote_win_arg(&a.to_string_lossy()))
                .collect();
            let params_s = args.join(" ");
            let params_w = if params_s.is_empty() {
                None
            } else {
                Some(platform::wide_z(&params_s))
            };
            let cwd_w = std::env::current_dir()
                .ok()
                .map(|d| platform::wide_z(&d.to_string_lossy()));
            let rc = unsafe {
                ShellExecuteW(
                    std::ptr::null_mut(),
                    verb.as_ptr(),
                    file.as_ptr(),
                    params_w.as_ref().map_or(std::ptr::null(), |v| v.as_ptr()),
                    cwd_w.as_ref().map_or(std::ptr::null(), |v| v.as_ptr()),
                    SW_SHOWNORMAL,
                )
            } as isize;
            if rc <= 32 {
                eprintln!(
                    "CLIX: не удалось перезапуститься с правами администратора (ShellExecuteW rc={})",
                    rc
                );
            }
        }
        return Ok(());
    }

    let shutdown = Arc::new(AtomicBool::new(false));
    let guard = unsafe {
        let ev = platform::create_show_event();
        let mname = platform::wide_z("Local\\ClixApp");
        let mutex = CreateMutexW(std::ptr::null(), 0, mname.as_ptr());
        let err = GetLastError();
        let already_exists =
            err == ERROR_ALREADY_EXISTS || (mutex.is_null() && err == ERROR_ACCESS_DENIED);
        if already_exists {
            if !ev.is_null() {
                SetEvent(ev);
                CloseHandle(ev);
            }
            if !mutex.is_null() {
                CloseHandle(mutex);
            }
            return Ok(());
        }
        SingleInstanceGuard {
            event: ev,
            mutex,
            shutdown: shutdown.clone(),
        }
    };
    ui::set_show_event_shutdown(shutdown);
    let show_event_usize = guard.event as usize;

    let (wl, wt, wr, wb) = platform::work_area();
    let scale = platform::dpi_scale();
    let x = ((wr / scale) - ui::MAIN_W - 12.0).max(wl / scale);
    let y = ((wb / scale) - ui::MAIN_H - 12.0).max(wt / scale);
    let icon = eframe::egui::IconData {
        rgba: ui::make_icon_rgba(ui::startup_accent_rgb(), 32),
        width: 32,
        height: 32,
    };
    let options = eframe::NativeOptions {
        viewport: ViewportBuilder::default()
            .with_title(platform::WINDOW_TITLE)
            .with_inner_size([ui::MAIN_W, ui::MAIN_H])
            .with_min_inner_size([120.0, 120.0])
            .with_decorations(false)
            .with_resizable(true)
            .with_taskbar(false)
            .with_position([x, y])
            .with_icon(icon),
        ..Default::default()
    };

    std::thread::spawn(backend::ensure_started);
    subscription::spawn_auto_update_worker();
    let res = eframe::run_native(
        platform::WINDOW_TITLE,
        options,
        Box::new(move |cc| Ok(Box::new(ui::App::new(cc, show_event_usize)))),
    );
    ui::shutdown_core_on_exit();
    // Drop guard выставит shutdown=true, разбудит wait_show_event через SetEvent,
    // дождётся JoinHandle::join() и только затем закроет Win32 handle.
    drop(guard);
    res
}

#[cfg(target_os = "linux")]
fn main() -> eframe::Result<()> {
    use std::os::unix::io::AsRawFd;

    if platform::signal_existing_instance() {
        return Ok(());
    }
    let listener = match platform::create_show_listener() {
        Some(l) => l,
        None => {
            platform::signal_existing_instance();
            return Ok(());
        }
    };
    let show_fd = listener.as_raw_fd() as usize;

    let (wl, wt, wr, wb) = platform::work_area();
    let scale = platform::dpi_scale();
    let x = ((wr / scale) - ui::MAIN_W - 12.0).max(wl / scale);
    let y = ((wb / scale) - ui::MAIN_H - 12.0).max(wt / scale);
    let icon = eframe::egui::IconData {
        rgba: ui::make_icon_rgba(ui::startup_accent_rgb(), 32),
        width: 32,
        height: 32,
    };
    let options = eframe::NativeOptions {
        viewport: ViewportBuilder::default()
            .with_title("CLIX")
            .with_app_id("clix")
            .with_inner_size([ui::MAIN_W, ui::MAIN_H])
            .with_min_inner_size([120.0, 120.0])
            .with_decorations(false)
            .with_resizable(true)
            .with_taskbar(false)
            .with_position([x, y])
            .with_icon(icon),
        ..Default::default()
    };
    platform::set_initial_geometry(x, y, ui::MAIN_W, ui::MAIN_H);
    std::thread::spawn(backend::ensure_started);
    subscription::spawn_auto_update_worker();

    let result = eframe::run_native(
        "CLIX",
        options,
        Box::new(move |cc| Ok(Box::new(ui::App::new(cc, show_fd)))),
    );
    ui::shutdown_core_on_exit();
    drop(listener);
    result
}