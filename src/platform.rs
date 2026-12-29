//! Платформенный слой (Windows):DPI, рабочая область, права администратора,
//! один экземпляр (именованное событие «показать окно») и вывод окна на передний план.
//! Не зависит от UI-кода (egui) — только std + Win32.

use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;

use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE, HWND, LPARAM, RECT, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows_sys::Win32::Graphics::Dwm::{
    DwmSetWindowAttribute, DWMWA_BORDER_COLOR, DWMWA_TRANSITIONS_FORCEDISABLED,
    DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_DONOTROUND,
};
use windows_sys::Win32::Graphics::Gdi::{
    CreateFontW, CreatePen, CreateSolidBrush, DeleteObject, DrawTextW, FillRect, GetDC,
    GetDeviceCaps, GetWindowDC, InvalidateRect, LineTo, MoveToEx, ReleaseDC, SelectObject,
    SetBkMode, SetTextColor, CLEARTYPE_QUALITY, CLIP_DEFAULT_PRECIS, DEFAULT_CHARSET,
    DEFAULT_PITCH, DT_CALCRECT, DT_LEFT, DT_SINGLELINE, DT_VCENTER, FW_NORMAL, LOGPIXELSX,
    OUT_DEFAULT_PRECIS, PS_SOLID, TRANSPARENT,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenElevation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
    TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows_sys::Win32::Storage::FileSystem::SYNCHRONIZE;
use windows_sys::Win32::System::Threading::{
    AttachThreadInput, CreateEventW, GetCurrentProcess, GetCurrentProcessId, GetCurrentThreadId,
    OpenEventW, OpenProcessToken, SetEvent, SetProcessWorkingSetSize, WaitForSingleObject,
    EVENT_MODIFY_STATE,
};
use windows_sys::Win32::UI::Controls::{DRAWITEMSTRUCT, MEASUREITEMSTRUCT, ODS_SELECTED};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::SetFocus;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, BringWindowToTop, CallNextHookEx, CallWindowProcW, CreatePopupMenu,
    CreateWindowExW, DefWindowProcW, DestroyMenu, DestroyWindow, EnumWindows, GetClassNameW,
    GetClientRect, GetCursorPos, GetForegroundWindow, GetWindowLongPtrW, GetWindowRect,
    GetWindowTextW, GetWindowThreadProcessId, IsIconic, IsWindow, IsWindowVisible, PostMessageW,
    RegisterClassW, SetForegroundWindow, SetMenuInfo, SetWindowLongPtrW, SetWindowPos,
    SetWindowsHookExW, ShowWindow, SystemParametersInfoW, TrackPopupMenu, UnhookWindowsHookEx,
    CWPSTRUCT, GWL_EXSTYLE, GWL_STYLE, GWLP_USERDATA, GWLP_WNDPROC, HHOOK, MENUINFO, MF_OWNERDRAW,
    MIM_BACKGROUND, MIM_STYLE, MNS_NOCHECK, SPI_GETWORKAREA, SWP_FRAMECHANGED, SWP_NOACTIVATE,
    SWP_NOMOVE, SWP_NOSIZE, SWP_NOZORDER, SW_RESTORE, SW_SHOW, TPM_BOTTOMALIGN, TPM_NOANIMATION,
    TPM_NONOTIFY, TPM_RETURNCMD, TPM_RIGHTBUTTON, WH_CALLWNDPROC, WM_DRAWITEM, WM_ERASEBKGND, WM_MEASUREITEM,
    WM_NCCALCSIZE, WM_NCPAINT, WM_NULL, WM_PRINT, WM_WINDOWPOSCHANGING, WNDCLASSW, WNDPROC,
    WS_BORDER, WS_DLGFRAME, WS_EX_CLIENTEDGE, WS_EX_DLGMODALFRAME, WS_EX_STATICEDGE,
    WS_EX_WINDOWEDGE, WS_THICKFRAME,
};

/// Заголовок окна приложения (по нему ищется HWND для показа/фокуса).
pub const WINDOW_TITLE: &str = "CLIX";
/// Имя auto-reset события «показать окно уже запущенного экземпляра».
pub const SHOW_EVENT_NAME: &str = "Local\\ClixShow";

pub fn wide_z(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Рабочая область основного монитора (в физических пикселях).
pub fn work_area() -> (f32, f32, f32, f32) {
    unsafe {
        let mut r: RECT = std::mem::zeroed();
        if SystemParametersInfoW(SPI_GETWORKAREA, 0, &mut r as *mut _ as *mut std::ffi::c_void, 0) != 0 {
            (r.left as f32, r.top as f32, r.right as f32, r.bottom as f32)
        } else {
            (0.0, 0.0, 1920.0, 1040.0)
        }
    }
}

/// Масштаб DPI окна (per-monitor DPI на Windows 10/11): если окно уже создано,
/// вызываем `GetDpiForWindow(hwnd)` из `user32.dll`, иначе `GetDpiForSystem()`;
/// при отсутствии API (старые Windows) откатываемся на `GetDC`/`GetDeviceCaps`.
pub fn dpi_scale() -> f32 {
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};

    type GetDpiForWindowFn = unsafe extern "system" fn(HWND) -> u32;
    type GetDpiForSystemFn = unsafe extern "system" fn() -> u32;

    unsafe {
        let user32_name = wide_z("user32.dll");
        let hmod = GetModuleHandleW(user32_name.as_ptr());
        if !hmod.is_null() {
            let hwnd = find_own_window();
            if !hwnd.is_null() {
                if let Some(proc) = GetProcAddress(hmod, b"GetDpiForWindow\0".as_ptr()) {
                    let f: GetDpiForWindowFn = std::mem::transmute(proc);
                    let dpi = f(hwnd);
                    if dpi > 0 {
                        return dpi as f32 / 96.0;
                    }
                }
            }
            if let Some(proc) = GetProcAddress(hmod, b"GetDpiForSystem\0".as_ptr()) {
                let f: GetDpiForSystemFn = std::mem::transmute(proc);
                let dpi = f();
                if dpi > 0 {
                    return dpi as f32 / 96.0;
                }
            }
        }
        let hdc = GetDC(std::ptr::null_mut());
        if hdc.is_null() {
            return 1.0;
        }
        let dpi = GetDeviceCaps(hdc, LOGPIXELSX as i32);
        ReleaseDC(std::ptr::null_mut(), hdc);
        if dpi > 0 { dpi as f32 / 96.0 } else { 1.0 }
    }
}

pub fn is_elevated() -> bool {
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return true;
        }
        let mut elev: TOKEN_ELEVATION = std::mem::zeroed();
        let mut len: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elev as *mut _ as *mut std::ffi::c_void,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        );
        CloseHandle(token);
        ok != 0 && elev.TokenIsElevated != 0
    }
}

/// Находит главное окно **текущего процесса** с заголовком `WINDOW_TITLE`
/// (через `EnumWindows` + проверку PID, чтобы не спутать с окном Проводника папки проекта).
fn find_own_window() -> HWND {
    struct Ctx {
        pid: u32,
        target: Vec<u16>,
        found: HWND,
    }
    unsafe extern "system" fn enum_cb(hwnd: HWND, lparam: LPARAM) -> i32 {
        let ctx = &mut *(lparam as *mut Ctx);
        let mut pid: u32 = 0;
        GetWindowThreadProcessId(hwnd, &mut pid);
        if pid != ctx.pid {
            return 1;
        }
        let mut buf = [0u16; 128];
        let n = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
        if n > 0 && &buf[..n as usize] == ctx.target.as_slice() {
            ctx.found = hwnd;
            return 0;
        }
        1
    }
    unsafe {
        let mut ctx = Ctx {
            pid: GetCurrentProcessId(),
            target: WINDOW_TITLE.encode_utf16().collect(),
            found: std::ptr::null_mut(),
        };
        EnumWindows(Some(enum_cb), &mut ctx as *mut Ctx as LPARAM);
        ctx.found
    }
}

/// Принудительно показывает/поднимает окно виджета на передний план (в т.ч. когда
/// оно запущено задачей планировщика или скрыто в системный трей и Windows не
/// даёт ему фокус автоматически).
pub fn force_foreground() {
    unsafe {
        let hwnd = find_own_window();
        if hwnd.is_null() {
            return;
        }
        if IsWindowVisible(hwnd) == 0 {
            ShowWindow(hwnd, SW_SHOW);
        }
        if IsIconic(hwnd) != 0 {
            ShowWindow(hwnd, SW_RESTORE);
        }
        let fg = GetForegroundWindow();
        let fg_tid = if fg.is_null() {
            0
        } else {
            GetWindowThreadProcessId(fg, std::ptr::null_mut())
        };
        let cur_tid = GetCurrentThreadId();
        let attached =
            fg_tid != 0 && fg_tid != cur_tid && AttachThreadInput(fg_tid, cur_tid, 1) != 0;
        BringWindowToTop(hwnd);
        SetForegroundWindow(hwnd);
        SetFocus(hwnd);
        if attached {
            AttachThreadInput(fg_tid, cur_tid, 0);
        }
    }
}

/// Отключает системные DWM-анимации (fade/zoom) при показе, скрытии и закрытии окна.
pub fn disable_window_transitions() {
    unsafe {
        let hwnd = find_own_window();
        if hwnd.is_null() {
            return;
        }
        let disable: i32 = 1;
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_TRANSITIONS_FORCEDISABLED as u32,
            &disable as *const _ as *const _,
            std::mem::size_of::<i32>() as u32,
        );
    }
}

/// Будит цикл сообщений `winit`/`eframe` из фонового потока или колбэка трея.
/// Если `reveal_if_hidden == true` и окно скрыто (`SW_HIDE`) или свёрнуто,
/// сразу вызывает `ShowWindow(hwnd, SW_SHOW / SW_RESTORE)`, чтобы Windows
/// доставила `WM_PAINT` и цикл `update()` не оставался спящим.
pub fn wake_window_from_background(reveal_if_hidden: bool) {
    unsafe {
        let hwnd = find_own_window();
        if !hwnd.is_null() {
            if reveal_if_hidden {
                if IsWindowVisible(hwnd) == 0 {
                    ShowWindow(hwnd, SW_SHOW);
                }
                if IsIconic(hwnd) != 0 {
                    ShowWindow(hwnd, SW_RESTORE);
                }
            }
            InvalidateRect(hwnd, std::ptr::null(), 0);
            PostMessageW(hwnd, WM_NULL, 0, 0);
        }
    }
}

/// Создаёт auto-reset событие «показать окно», доступное для `SetEvent`
/// не-повышенным процессам того же интерактивного сеанса (Medium IL),
/// чтобы повторный запуск `clix.exe` показывал окно без повторного UAC.
pub fn create_show_event() -> HANDLE {
    unsafe {
        let ename = wide_z(SHOW_EVENT_NAME);
        // DACL: SYSTEM + Administrators (Full), Interactive Users (SYNCHRONIZE|EVENT_MODIFY_STATE = 0x00100002)
        // SACL: Medium Mandatory Label (NO_WRITE_UP), чтобы Medium-IL процесс мог вызвать SetEvent.
        let sddl = wide_z("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00100002;;;IU)S:(ML;;NW;;;ME)");
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        ) != 0
            && !sd.is_null()
        {
            let sa = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd,
                bInheritHandle: 0,
            };
            let ev = CreateEventW(&sa, 0, 0, ename.as_ptr());
            LocalFree(sd as _);
            if !ev.is_null() {
                return ev;
            }
        }
        CreateEventW(std::ptr::null(), 0, 0, ename.as_ptr())
    }
}

/// Если приложение уже запущено — сигналим именованному событию «показать окно»
/// и возвращаем true.
pub fn signal_existing_instance() -> bool {
    unsafe {
        let name = wide_z(SHOW_EVENT_NAME);
        let h = OpenEventW(SYNCHRONIZE | EVENT_MODIFY_STATE, 0, name.as_ptr());
        if h.is_null() {
            return false;
        }
        let ok = SetEvent(h) != 0;
        CloseHandle(h);
        ok
    }
}

/// Ожидание сигнала «показать окно» с периодической проверкой завершения
/// процесса (избегаем Win32 UB от `CloseHandle` во время бесконечного `WaitForSingleObject`).
pub fn wait_show_event(ev: usize) -> bool {
    if ev == 0 {
        return false;
    }
    loop {
        if crate::backend::shutting_down() {
            return false;
        }
        let rc = unsafe { WaitForSingleObject(ev as HANDLE, 400) };
        if rc == WAIT_OBJECT_0 {
            return !crate::backend::shutting_down();
        }
        if rc == WAIT_TIMEOUT {
            continue;
        }
        return false;
    }
}

// ---------------- трей (Windows, tray-icon + owner-draw Win32 меню) ----------------

const CMD_TOGGLE: u8 = 1;
const CMD_TUNNEL: u8 = 4;
const CMD_QUIT: u8 = 8;

const ID_MENU_TOGGLE: usize = 1;
const ID_MENU_TUNNEL: usize = 2;
const ID_MENU_QUIT: usize = 3;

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

/// Цвета owner-draw меню трея, синхронизированные 1 в 1 с активной палитрой `pal()`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrayMenuColors {
    /// Фон меню и всех пунктов (включая наведение).
    pub bg: [u8; 3],
    /// Обычный цвет текста кнопок (`C_MUTED`).
    pub text: [u8; 3],
    /// Цвет текста при наведении (`pal().hover`).
    pub hover: [u8; 3],
    /// Цвет 1px рамки меню (`pal().line`).
    pub border: [u8; 3],
}

/// Динамические подписи 3 пунктов меню трея.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrayMenuLabels {
    pub toggle: String,
    pub tunnel: String,
    pub quit: String,
}

/// Актуальное состояние owner-draw меню трея.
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
                hover: [0x66, 0xFF, 0x44],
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

#[inline]
fn colorref(rgb: [u8; 3]) -> u32 {
    (rgb[0] as u32) | ((rgb[1] as u32) << 8) | ((rgb[2] as u32) << 16)
}

const MENU_PAD_X: i32 = 12;
const MENU_CURSOR_W: i32 = 8;
const MENU_CURSOR_GAP: i32 = 4;

struct MenuDrawCtx {
    state: TrayMenuState,
    font: windows_sys::Win32::Graphics::Gdi::HFONT,
    bg_brush: windows_sys::Win32::Graphics::Gdi::HBRUSH,
    hover_brush: windows_sys::Win32::Graphics::Gdi::HBRUSH,
    border_pen: windows_sys::Win32::Graphics::Gdi::HPEN,
}

impl MenuDrawCtx {
    fn label_for_id(&self, id: usize) -> &str {
        match id {
            ID_MENU_TOGGLE => &self.state.labels.toggle,
            ID_MENU_TUNNEL => &self.state.labels.tunnel,
            ID_MENU_QUIT => &self.state.labels.quit,
            _ => "",
        }
    }
}

struct ActiveMenuHook {
    hook: std::cell::Cell<HHOOK>,
    bg_brush: windows_sys::Win32::Graphics::Gdi::HBRUSH,
    border_pen: windows_sys::Win32::Graphics::Gdi::HPEN,
    border_colorref: u32,
    popup_hwnd: std::cell::Cell<HWND>,
    orig_wndproc: std::cell::Cell<WNDPROC>,
}

thread_local! {
    static ACTIVE_MENU_HOOK: std::cell::Cell<*const ActiveMenuHook> =
        const { std::cell::Cell::new(std::ptr::null()) };
}

unsafe fn draw_menu_1px_border(
    hdc: windows_sys::Win32::Graphics::Gdi::HDC,
    w: i32,
    h: i32,
    border_pen: windows_sys::Win32::Graphics::Gdi::HPEN,
) {
    if hdc.is_null() || w <= 1 || h <= 1 {
        return;
    }
    let old_pen = SelectObject(hdc, border_pen as _);
    let r = w - 1;
    let b = h - 1;
    MoveToEx(hdc, 0, 0, std::ptr::null_mut());
    LineTo(hdc, r, 0);
    LineTo(hdc, r, b);
    LineTo(hdc, 0, b);
    LineTo(hdc, 0, 0);
    SelectObject(hdc, old_pen);
}

unsafe extern "system" fn tray_popup_subclass_proc(
    hwnd: HWND,
    msg: u32,
    wparam: usize,
    lparam: isize,
) -> isize {
    let hook_ptr = ACTIVE_MENU_HOOK.with(|c| c.get());
    let matched = if !hook_ptr.is_null() {
        let state = &*hook_ptr;
        if hwnd == state.popup_hwnd.get() {
            Some((state.bg_brush, state.border_pen, state.orig_wndproc.get()))
        } else {
            None
        }
    } else {
        None
    };
    if let Some((bg_brush, border_pen, orig_wndproc)) = matched {
        if msg == WM_NCCALCSIZE {
            // Обнуляем системную неклиентскую рамку окна меню (#32768),
            // чтобы вся площадь окна совпадала с клиентской областью.
            return 0;
        }
        if msg == WM_ERASEBKGND {
            let hdc = wparam as windows_sys::Win32::Graphics::Gdi::HDC;
            let mut rc: RECT = std::mem::zeroed();
            GetClientRect(hwnd, &mut rc);
            FillRect(hdc, &rc, bg_brush);
            return 1;
        }
        if msg == WM_NCPAINT {
            let mut wrc: RECT = std::mem::zeroed();
            GetWindowRect(hwnd, &mut wrc);
            let hdc = GetWindowDC(hwnd);
            if !hdc.is_null() {
                let w = wrc.right - wrc.left;
                let h = wrc.bottom - wrc.top;
                draw_menu_1px_border(hdc, w, h, border_pen);
                ReleaseDC(hwnd, hdc);
            }
            return 0;
        }
        if msg == WM_PRINT {
            let res = CallWindowProcW(orig_wndproc, hwnd, msg, wparam, lparam);
            let mut wrc: RECT = std::mem::zeroed();
            GetWindowRect(hwnd, &mut wrc);
            let hdc = wparam as windows_sys::Win32::Graphics::Gdi::HDC;
            let w = wrc.right - wrc.left;
            let h = wrc.bottom - wrc.top;
            draw_menu_1px_border(hdc, w, h, border_pen);
            return res;
        }
        return CallWindowProcW(orig_wndproc, hwnd, msg, wparam, lparam);
    }
    DefWindowProcW(hwnd, msg, wparam, lparam)
}

unsafe extern "system" fn tray_menu_hook_proc(code: i32, wparam: usize, lparam: isize) -> isize {
    let hook_ptr = ACTIVE_MENU_HOOK.with(|c| c.get());
    if code >= 0 && !hook_ptr.is_null() {
        let (hhook, need_attach, border_colorref) = {
            let state = &*hook_ptr;
            (
                state.hook.get(),
                state.popup_hwnd.get().is_null(),
                state.border_colorref,
            )
        };
        if need_attach {
            let cwp = &*(lparam as *const CWPSTRUCT);
            if cwp.message == WM_WINDOWPOSCHANGING
                || cwp.message == WM_NCCALCSIZE
                || cwp.message == WM_ERASEBKGND
            {
                let mut cls = [0u16; 32];
                let n = GetClassNameW(cwp.hwnd, cls.as_mut_ptr(), cls.len() as i32);
                if n == 6
                    && &cls[..6]
                        == [
                            b'#' as u16,
                            b'3' as u16,
                            b'2' as u16,
                            b'7' as u16,
                            b'6' as u16,
                            b'8' as u16,
                        ]
                {
                    let popup_hwnd = cwp.hwnd;
                    {
                        let state = &*hook_ptr;
                        state.popup_hwnd.set(popup_hwnd);
                    }
                    // Снимаем системные светло-серые рамки окна меню (#32768).
                    let style = GetWindowLongPtrW(popup_hwnd, GWL_STYLE) as u32;
                    let new_style = style & !(WS_BORDER | WS_DLGFRAME | WS_THICKFRAME);
                    SetWindowLongPtrW(popup_hwnd, GWL_STYLE, new_style as isize);
                    let ex_style = GetWindowLongPtrW(popup_hwnd, GWL_EXSTYLE) as u32;
                    let new_ex = ex_style
                        & !(WS_EX_DLGMODALFRAME
                            | WS_EX_WINDOWEDGE
                            | WS_EX_CLIENTEDGE
                            | WS_EX_STATICEDGE);
                    SetWindowLongPtrW(popup_hwnd, GWL_EXSTYLE, new_ex as isize);

                    // На Windows 11 отключаем скругления, DWM-анимации перехода и красим бордер в pal().line.
                    let corner: i32 = DWMWCP_DONOTROUND;
                    let _ = DwmSetWindowAttribute(
                        popup_hwnd,
                        DWMWA_WINDOW_CORNER_PREFERENCE as u32,
                        &corner as *const _ as *const _,
                        std::mem::size_of::<i32>() as u32,
                    );
                    let disable_trans: i32 = 1;
                    let _ = DwmSetWindowAttribute(
                        popup_hwnd,
                        DWMWA_TRANSITIONS_FORCEDISABLED as u32,
                        &disable_trans as *const _ as *const _,
                        std::mem::size_of::<i32>() as u32,
                    );
                    let bcol: u32 = border_colorref;
                    let _ = DwmSetWindowAttribute(
                        popup_hwnd,
                        DWMWA_BORDER_COLOR as u32,
                        &bcol as *const _ as *const _,
                        std::mem::size_of::<u32>() as u32,
                    );

                    // Сабклассинг #32768 для обнуления NC-рамки (WM_NCCALCSIZE), заливки фона
                    // pal().bg и единой 1px рамки pal().line.
                    let prev = SetWindowLongPtrW(
                        popup_hwnd,
                        GWLP_WNDPROC,
                        tray_popup_subclass_proc as *const () as usize as isize,
                    );
                    {
                        let state = &*hook_ptr;
                        state
                            .orig_wndproc
                            .set(std::mem::transmute::<isize, WNDPROC>(prev));
                    }

                    // Форсируем пересчёт неклиентской рамки (вызывает WM_NCCALCSIZE -> 0).
                    // Никаких активных ссылок на ActiveMenuHook в момент вызова нет.
                    SetWindowPos(
                        popup_hwnd,
                        std::ptr::null_mut(),
                        0,
                        0,
                        0,
                        0,
                        SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
                    );
                }
            }
        }
        return CallNextHookEx(hhook, code, wparam, lparam);
    }
    CallNextHookEx(std::ptr::null_mut(), code, wparam, lparam)
}

unsafe extern "system" fn tray_menu_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: usize,
    lparam: isize,
) -> isize {
    let ctx_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const MenuDrawCtx;
    if !ctx_ptr.is_null() {
        let ctx = &*ctx_ptr;
        if msg == WM_MEASUREITEM {
            let mis = &mut *(lparam as *mut MEASUREITEMSTRUCT);
            let hdc = GetDC(hwnd);
            if !hdc.is_null() {
                let old_font = SelectObject(hdc, ctx.font as _);
                let mut max_w = 104i32;
                let mut item_h = 28i32;
                for label in [
                    &ctx.state.labels.toggle,
                    &ctx.state.labels.tunnel,
                    &ctx.state.labels.quit,
                ] {
                    let wide: Vec<u16> = label.encode_utf16().collect();
                    let mut rc = RECT {
                        left: 0,
                        top: 0,
                        right: 0,
                        bottom: 0,
                    };
                    DrawTextW(
                        hdc,
                        wide.as_ptr(),
                        wide.len() as i32,
                        &mut rc,
                        DT_CALCRECT | DT_SINGLELINE,
                    );
                    max_w = max_w.max(rc.right - rc.left);
                    item_h = item_h.max((rc.bottom - rc.top) + 12);
                }
                SelectObject(hdc, old_font);
                ReleaseDC(hwnd, hdc);
                mis.itemWidth = (MENU_PAD_X + max_w + MENU_CURSOR_GAP + MENU_CURSOR_W + MENU_PAD_X) as u32;
                mis.itemHeight = item_h as u32;
            }
            return 1;
        }
        if msg == WM_DRAWITEM {
            let dis = &*(lparam as *const DRAWITEMSTRUCT);
            let hdc = dis.hDC;
            // Фон меню и пунктов всегда строго pal().bg — без подсветки при наведении.
            FillRect(hdc, &dis.rcItem, ctx.bg_brush);

            let selected = (dis.itemState & ODS_SELECTED) != 0;
            let fg = if selected {
                colorref(ctx.state.colors.hover)
            } else {
                colorref(ctx.state.colors.text)
            };
            SetBkMode(hdc, TRANSPARENT as i32);
            SetTextColor(hdc, fg);
            let old_font = SelectObject(hdc, ctx.font as _);
            let label = ctx.label_for_id(dis.itemID as usize);
            let wide: Vec<u16> = label.encode_utf16().collect();
            let mut trc = dis.rcItem;
            trc.left += MENU_PAD_X;
            trc.right -= MENU_PAD_X + MENU_CURSOR_GAP + MENU_CURSOR_W;
            DrawTextW(
                hdc,
                wide.as_ptr(),
                wide.len() as i32,
                &mut trc,
                DT_LEFT | DT_VCENTER | DT_SINGLELINE,
            );
            // Статичный прямоугольный TUI-блок-курсор вплотную справа от последней буквы,
            // как у текстовых кнопок в самом приложении.
            if selected {
                let mut mrc = RECT {
                    left: 0,
                    top: 0,
                    right: 0,
                    bottom: 0,
                };
                DrawTextW(
                    hdc,
                    wide.as_ptr(),
                    wide.len() as i32,
                    &mut mrc,
                    DT_CALCRECT | DT_SINGLELINE,
                );
                let text_right = trc.left + (mrc.right - mrc.left);
                let cy = (dis.rcItem.top + dis.rcItem.bottom) / 2;
                let cur_rc = RECT {
                    left: text_right + MENU_CURSOR_GAP,
                    top: cy - 7,
                    right: text_right + MENU_CURSOR_GAP + MENU_CURSOR_W,
                    bottom: cy + 8,
                };
                FillRect(hdc, &cur_rc, ctx.hover_brush);
            }
            SelectObject(hdc, old_font);

            // Всегда восстанавливаем 1px рамку pal().line по периметру пункта после FillRect,
            // чтобы перерисовка кнопки при наведении не затирала границу окна меню.
            let old_pen = SelectObject(hdc, ctx.border_pen as _);
            let l = dis.rcItem.left;
            let r = dis.rcItem.right - 1;
            let t = dis.rcItem.top;
            let b = dis.rcItem.bottom - 1;
            MoveToEx(hdc, l, t, std::ptr::null_mut());
            LineTo(hdc, l, b + 1);
            MoveToEx(hdc, r, t, std::ptr::null_mut());
            LineTo(hdc, r, b + 1);
            if dis.itemID as usize == ID_MENU_TOGGLE {
                MoveToEx(hdc, l, t, std::ptr::null_mut());
                LineTo(hdc, r + 1, t);
            }
            if dis.itemID as usize == ID_MENU_QUIT {
                MoveToEx(hdc, l, b, std::ptr::null_mut());
                LineTo(hdc, r + 1, b);
            }
            SelectObject(hdc, old_pen);
            return 1;
        }
    }
    DefWindowProcW(hwnd, msg, wparam, lparam)
}

fn show_owner_draw_tray_menu(events: Arc<TrayEvents>) {
    // Защита от реентерабельного открытия меню, пока предыдущее ещё активно.
    if !ACTIVE_MENU_HOOK.with(|c| c.get().is_null()) {
        return;
    }
    let state = events
        .menu_state
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    unsafe {
        let class_name = wide_z("ClixTrayMenuHost");
        let hinst = windows_sys::Win32::System::LibraryLoader::GetModuleHandleW(std::ptr::null());
        let wc = WNDCLASSW {
            style: 0,
            lpfnWndProc: Some(tray_menu_wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinst,
            hIcon: std::ptr::null_mut(),
            hCursor: std::ptr::null_mut(),
            hbrBackground: std::ptr::null_mut(),
            lpszMenuName: std::ptr::null(),
            lpszClassName: class_name.as_ptr(),
        };
        RegisterClassW(&wc);

        let hwnd = CreateWindowExW(
            0,
            class_name.as_ptr(),
            wide_z("").as_ptr(),
            0,
            0,
            0,
            0,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            hinst,
            std::ptr::null(),
        );
        if hwnd.is_null() {
            return;
        }

        let font_name = wide_z("Consolas");
        let font = CreateFontW(
            -15,
            0,
            0,
            0,
            FW_NORMAL as i32,
            0,
            0,
            0,
            DEFAULT_CHARSET as u32,
            OUT_DEFAULT_PRECIS as u32,
            CLIP_DEFAULT_PRECIS as u32,
            CLEARTYPE_QUALITY as u32,
            DEFAULT_PITCH as u32,
            font_name.as_ptr(),
        );
        let bg_brush = CreateSolidBrush(colorref(state.colors.bg));
        let hover_brush = CreateSolidBrush(colorref(state.colors.hover));
        let border_colorref = colorref(state.colors.border);
        let border_pen = CreatePen(PS_SOLID as i32, 1, border_colorref);

        let draw_ctx = MenuDrawCtx {
            state,
            font,
            bg_brush,
            hover_brush,
            border_pen,
        };
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, &draw_ctx as *const MenuDrawCtx as isize);

        let hook_state = ActiveMenuHook {
            hook: std::cell::Cell::new(std::ptr::null_mut()),
            bg_brush,
            border_pen,
            border_colorref,
            popup_hwnd: std::cell::Cell::new(std::ptr::null_mut()),
            orig_wndproc: std::cell::Cell::new(None),
        };
        let hhook = SetWindowsHookExW(
            WH_CALLWNDPROC,
            Some(tray_menu_hook_proc),
            std::ptr::null_mut(),
            GetCurrentThreadId(),
        );
        hook_state.hook.set(hhook);
        ACTIVE_MENU_HOOK.with(|c| c.set(&hook_state as *const ActiveMenuHook));

        let hmenu = CreatePopupMenu();
        if !hmenu.is_null() {
            let mi = MENUINFO {
                cbSize: std::mem::size_of::<MENUINFO>() as u32,
                fMask: MIM_BACKGROUND | MIM_STYLE,
                dwStyle: MNS_NOCHECK,
                cyMax: 0,
                hbrBack: bg_brush,
                dwContextHelpID: 0,
                dwMenuData: 0,
            };
            SetMenuInfo(hmenu, &mi);
            AppendMenuW(hmenu, MF_OWNERDRAW, ID_MENU_TOGGLE, ID_MENU_TOGGLE as *const u16);
            AppendMenuW(hmenu, MF_OWNERDRAW, ID_MENU_TUNNEL, ID_MENU_TUNNEL as *const u16);
            AppendMenuW(hmenu, MF_OWNERDRAW, ID_MENU_QUIT, ID_MENU_QUIT as *const u16);

            let mut pt = windows_sys::Win32::Foundation::POINT { x: 0, y: 0 };
            GetCursorPos(&mut pt);
            SetForegroundWindow(hwnd);
            let cmd = TrackPopupMenu(
                hmenu,
                TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON | TPM_BOTTOMALIGN | TPM_NOANIMATION,
                pt.x,
                pt.y,
                0,
                hwnd,
                std::ptr::null(),
            ) as usize;
            PostMessageW(hwnd, WM_NULL, 0, 0);
            DestroyMenu(hmenu);

            match cmd {
                ID_MENU_TOGGLE => events.push(CMD_TOGGLE),
                ID_MENU_TUNNEL => events.push(CMD_TUNNEL),
                ID_MENU_QUIT => events.push(CMD_QUIT),
                _ => {}
            }
        }

        let installed_hook = hook_state.hook.get();
        if !installed_hook.is_null() {
            UnhookWindowsHookEx(installed_hook);
        }
        let popup_hwnd = hook_state.popup_hwnd.get();
        let orig_wndproc = hook_state.orig_wndproc.get();
        if !popup_hwnd.is_null() && IsWindow(popup_hwnd) != 0 {
            if let Some(orig) = orig_wndproc {
                let prev_ptr = orig as usize as isize;
                SetWindowLongPtrW(popup_hwnd, GWLP_WNDPROC, prev_ptr);
            }
        }
        ACTIVE_MENU_HOOK.with(|c| c.set(std::ptr::null()));

        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        DestroyWindow(hwnd);
        DeleteObject(font as _);
        DeleteObject(bg_brush as _);
        DeleteObject(hover_brush as _);
        DeleteObject(border_pen as _);
    }
}

struct TrayEvents {
    pending: AtomicU8,
    menu_state: std::sync::Mutex<TrayMenuState>,
    wake: Box<dyn Fn() + Send + Sync>,
}

impl TrayEvents {
    fn push(&self, cmd: u8) {
        self.pending.fetch_or(cmd, Ordering::SeqCst);
        // eframe 0.29 / winit на Windows при скрытом окне (SW_HIDE) и остановленном
        // request_repaint_after не просыпается от одного request_repaint().
        // При команде показа/переключения явно поднимаем скрытое окно,
        // инвалидируем область и отправляем WM_NULL в цикл окна.
        let reveal = (cmd & CMD_TOGGLE) != 0;
        wake_window_from_background(reveal);
        (self.wake)();
    }
}

/// Обёртка над `tray-icon` с owner-draw контекстным меню (ПКМ) и тем же
/// интерфейсом, что и Linux-трей (ksni).
pub struct Tray {
    _icon: tray_icon::TrayIcon,
    events: Arc<TrayEvents>,
}

impl Tray {
    /// `wake` вызывается из обработчика события трея, чтобы разбудить UI-цикл
    /// (в том числе когда главное окно скрыто).
    pub fn new(
        tip: &str,
        rgba: Vec<u8>,
        size: u32,
        wake: impl Fn() + Send + Sync + 'static,
    ) -> Option<Self> {
        let icon = tray_icon::Icon::from_rgba(rgba, size, size)
            .ok()
            .or_else(|| tray_icon::Icon::from_rgba(vec![0, 0, 0, 0], 1, 1).ok())?;

        let events = Arc::new(TrayEvents {
            pending: AtomicU8::new(0),
            menu_state: std::sync::Mutex::new(TrayMenuState::default()),
            wake: Box::new(wake),
        });

        let tray_events = events.clone();
        tray_icon::TrayIconEvent::set_event_handler(Some(
            move |event: tray_icon::TrayIconEvent| {
                if let tray_icon::TrayIconEvent::Click {
                    button,
                    button_state: tray_icon::MouseButtonState::Up,
                    ..
                } = event
                {
                    match button {
                        tray_icon::MouseButton::Left => tray_events.push(CMD_TOGGLE),
                        tray_icon::MouseButton::Right => {
                            show_owner_draw_tray_menu(tray_events.clone())
                        }
                        _ => {}
                    }
                }
            },
        ));

        let tray = tray_icon::TrayIconBuilder::new()
            .with_tooltip(tip)
            .with_icon(icon)
            .build()
            .ok()?;
        Some(Self {
            _icon: tray,
            events,
        })
    }

    pub fn set_menu_state(&self, state: TrayMenuState) {
        if let Ok(mut guard) = self.events.menu_state.lock() {
            *guard = state;
        }
    }

    pub fn set_tooltip(&self, tip: &str) {
        let _ = self._icon.set_tooltip(Some(tip));
    }

    pub fn set_icon(&self, rgba: Vec<u8>, size: u32) {
        if let Ok(icon) = tray_icon::Icon::from_rgba(rgba, size, size) {
            let _ = self._icon.set_icon(Some(icon));
        }
    }

    /// Забрать накопившуюся команду трея (если была).
    pub fn take_command(&self) -> Option<TrayCommand> {
        let bits = self.events.pending.swap(0, Ordering::SeqCst);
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

/// Сбросить неактивные страницы рабочего набора процесса при сворачивании в трей,
/// чтобы в фоновом режиме CLIX занимал минимум ОЗУ.
pub fn trim_working_set() {
    unsafe {
        let _ = SetProcessWorkingSetSize(GetCurrentProcess(), usize::MAX, usize::MAX);
    }
}
