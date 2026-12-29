use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::fs;
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::mem::{size_of, zeroed};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Globalization::{MultiByteToWideChar, CP_OEMCP};
use windows_sys::Win32::Graphics::Gdi::*;
use windows_sys::Win32::Networking::WinHttp::*;
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SetNamedSecurityInfoW, SDDL_REVISION_1,
    SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, GetSecurityDescriptorDacl, LookupPrivilegeValueW, ACL,
    DACL_SECURITY_INFORMATION, LUID_AND_ATTRIBUTES, PROTECTED_DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES,
    TOKEN_QUERY,
};
use windows_sys::Win32::System::Com::{CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED};
use windows_sys::Win32::System::Diagnostics::ToolHelp::*;
use windows_sys::Win32::System::SystemInformation::GetLocalTime;
use windows_sys::Win32::System::Threading::*;
use windows_sys::Win32::UI::Shell::*;
use windows_sys::Win32::UI::WindowsAndMessaging::*;

use crate::subscription::{self, SubscriptionError, SubscriptionErrorKind};
use crate::vpn::{
    build_vpn_config_with_mode, build_vpn_config_with_outbound_mode, build_warp_config_full_mode,
    build_warp_config_with_happ_mode, normalize_app_name, CONTROL_INBOUND_TAG,
    SubscriptionFetch, SubscriptionMeta, SubscriptionUserinfo, VpnServer, INFRA_NAMES, SELF_NAMES,
};

pub const SOCKS_TASK: &str = "ClixWarpSocks";
pub const TUN_TASK: &str = "ClixSplitTunnel";
pub const TRAY_TASK: &str = "ClixTray";
pub const VPN_TASK: &str = "ClixVpnTunnel";
const CREATE_NO_WINDOW: u32 = 0x08000000;
const CREATE_SUSPENDED: u32 = 0x00000004;
const STARTF_USESTDHANDLES: u32 = 0x00000100;
const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x00002000;
const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: i32 = 9;

const CORE_MODE_NONE: u8 = 0;
const CORE_MODE_WARP: u8 = 1;
const CORE_MODE_VPN: u8 = 2;

static CORE_MODE: AtomicU8 = AtomicU8::new(CORE_MODE_NONE);

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct JobIoCounters {
    read_operation_count: u64,
    write_operation_count: u64,
    other_operation_count: u64,
    read_transfer_count: u64,
    write_transfer_count: u64,
    other_transfer_count: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct JobObjectBasicLimitInformation {
    per_process_user_time_limit: i64,
    per_job_user_time_limit: i64,
    limit_flags: u32,
    minimum_working_set_size: usize,
    maximum_working_set_size: usize,
    active_process_limit: u32,
    affinity: usize,
    priority_class: u32,
    scheduling_class: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct JobObjectExtendedLimitInformation {
    basic_limit_information: JobObjectBasicLimitInformation,
    io_info: JobIoCounters,
    process_memory_limit: usize,
    job_memory_limit: usize,
    peak_process_memory_used: usize,
    peak_job_memory_used: usize,
}

#[link(name = "kernel32")]
extern "system" {
    fn CreateJobObjectW(
        lp_job_attributes: *const windows_sys::Win32::Security::SECURITY_ATTRIBUTES,
        lp_name: *const u16,
    ) -> HANDLE;
    fn SetInformationJobObject(
        h_job: HANDLE,
        job_object_information_class: i32,
        lp_job_information: *const c_void,
        cb_job_information_length: u32,
    ) -> BOOL;
    fn AssignProcessToJobObject(h_job: HANDLE, h_process: HANDLE) -> BOOL;
    fn TerminateJobObject(h_job: HANDLE, u_exit_code: u32) -> BOOL;
}

struct SendHandle(HANDLE);
unsafe impl Send for SendHandle {}
unsafe impl Sync for SendHandle {}

/// Глобальный Win32 Job Object с флагом `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
/// Все процессы `sing-box.exe` и `tunnel.exe` привязываются к нему сразу после
/// создания: при любом завершении `clix.exe` (включая принудительное через
/// Диспетчер задач) ядро Windows мгновенно завершает все дочерние процессы.
fn core_job_object() -> Option<HANDLE> {
    static JOB: OnceLock<Option<SendHandle>> = OnceLock::new();
    JOB.get_or_init(|| unsafe {
        let h = CreateJobObjectW(null(), null());
        if h.is_null() {
            return None;
        }
        let mut info: JobObjectExtendedLimitInformation = zeroed();
        info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let ok = SetInformationJobObject(
            h,
            JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
            &info as *const _ as *const c_void,
            size_of::<JobObjectExtendedLimitInformation>() as u32,
        );
        if ok == 0 {
            CloseHandle(h);
            return None;
        }
        Some(SendHandle(h))
    })
    .as_ref()
    .map(|s| s.0)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CoreSlot {
    WarpSocks,
    WarpTun,
    VpnTun,
}

impl CoreSlot {
    fn index(self) -> usize {
        match self {
            CoreSlot::WarpSocks => 0,
            CoreSlot::WarpTun => 1,
            CoreSlot::VpnTun => 2,
        }
    }
}

struct ManagedProc {
    stop: Arc<AtomicBool>,
    child_handle: Arc<Mutex<Option<SendHandle>>>,
    thread: Option<thread::JoinHandle<()>>,
}

static MANAGED_PROCS: OnceLock<Mutex<[Option<ManagedProc>; 3]>> = OnceLock::new();

fn managed_procs() -> &'static Mutex<[Option<ManagedProc>; 3]> {
    MANAGED_PROCS.get_or_init(|| Mutex::new([None, None, None]))
}

fn format_local_timestamp() -> String {
    unsafe {
        let mut st = zeroed();
        GetLocalTime(&mut st);
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond
        )
    }
}

fn append_log_line(path: &Path, line: &str) {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(path) {
        let _ = f.write_all(line.as_bytes());
        let _ = f.write_all(b"\r\n");
        let _ = f.flush();
    }
}

fn open_inheritable_log(path: &Path) -> HANDLE {
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_APPEND_DATA, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, OPEN_ALWAYS,
    };
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: 1,
    };
    let wide = to_wide(&path.to_string_lossy());
    unsafe {
        let h = CreateFileW(
            wide.as_ptr(),
            FILE_APPEND_DATA | windows_sys::Win32::Storage::FileSystem::SYNCHRONIZE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            &sa,
            OPEN_ALWAYS,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        );
        if h == INVALID_HANDLE_VALUE {
            null_mut()
        } else {
            h
        }
    }
}

fn quote_arg_win(arg: &str) -> String {
    if !arg.is_empty() && !arg.chars().any(|c| c == ' ' || c == '\t' || c == '"') {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                out.extend(std::iter::repeat('\\').take(backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            _ => {
                out.extend(std::iter::repeat('\\').take(backslashes));
                backslashes = 0;
                out.push(ch);
            }
        }
    }
    out.extend(std::iter::repeat('\\').take(backslashes * 2));
    out.push('"');
    out
}

/// Запускает `exe` напрямую через Win32 `CreateProcessW` с `CREATE_NO_WINDOW` и
/// мгновенно привязывает его к глобальному Job Object (`CREATE_SUSPENDED` →
/// `AssignProcessToJobObject` → `ResumeThread`). Возвращает `HANDLE` процесса.
/// Использует `STARTUPINFOEXW` + `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`, чтобы
/// дочерний процесс наследовал строго только `log_h` (без утечки чужих pipe'ов).
fn spawn_in_job(
    exe: &Path,
    args: &[String],
    cwd: &Path,
    log_path: &Path,
) -> Result<HANDLE, String> {
    if !exe.is_file() {
        return Err(format!("не найден исполняемый файл: {}", exe.display()));
    }
    let mut cmdline = quote_arg_win(&exe.to_string_lossy());
    for a in args {
        cmdline.push(' ');
        cmdline.push_str(&quote_arg_win(a));
    }
    let exe_w = to_wide(&exe.to_string_lossy());
    let mut cmd_w = to_wide(&cmdline);
    let cwd_w = to_wide(&cwd.to_string_lossy());
    let log_h = open_inheritable_log(log_path);

    unsafe {
        let mut attr_buf: Vec<u8> = Vec::new();
        let mut attr_list: LPPROC_THREAD_ATTRIBUTE_LIST = null_mut();
        let mut handle_list = [log_h];
        let mut use_handle_list = false;

        if !log_h.is_null() {
            let mut size: usize = 0;
            let _ = InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut size);
            if size > 0 {
                attr_buf.resize(size, 0);
                let ptr = attr_buf.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST;
                if InitializeProcThreadAttributeList(ptr, 1, 0, &mut size) != 0 {
                    if UpdateProcThreadAttribute(
                        ptr,
                        0,
                        PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                        handle_list.as_mut_ptr() as *const c_void,
                        size_of::<[HANDLE; 1]>(),
                        null_mut(),
                        null_mut(),
                    ) != 0
                    {
                        attr_list = ptr;
                        use_handle_list = true;
                    } else {
                        DeleteProcThreadAttributeList(ptr);
                    }
                }
            }
        }

        let mut pi: PROCESS_INFORMATION = zeroed();
        let ok = if use_handle_list {
            let mut si_ex: STARTUPINFOEXW = zeroed();
            si_ex.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
            si_ex.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
            si_ex.StartupInfo.hStdInput = null_mut();
            si_ex.StartupInfo.hStdOutput = log_h;
            si_ex.StartupInfo.hStdError = log_h;
            si_ex.lpAttributeList = attr_list;
            let flags = CREATE_NO_WINDOW | CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT;
            CreateProcessW(
                exe_w.as_ptr(),
                cmd_w.as_mut_ptr(),
                null(),
                null(),
                1,
                flags,
                null(),
                cwd_w.as_ptr(),
                &si_ex.StartupInfo,
                &mut pi,
            )
        } else {
            // Без явного PROC_THREAD_ATTRIBUTE_HANDLE_LIST никогда не включаем
            // наследование дескрипторов (`bInheritHandles = 0`).
            let mut si: STARTUPINFOW = zeroed();
            si.cb = size_of::<STARTUPINFOW>() as u32;
            let flags = CREATE_NO_WINDOW | CREATE_SUSPENDED;
            CreateProcessW(
                exe_w.as_ptr(),
                cmd_w.as_mut_ptr(),
                null(),
                null(),
                0,
                flags,
                null(),
                cwd_w.as_ptr(),
                &si,
                &mut pi,
            )
        };

        if !attr_list.is_null() {
            DeleteProcThreadAttributeList(attr_list);
        }
        if !log_h.is_null() {
            CloseHandle(log_h);
        }
        if ok == 0 {
            let err = GetLastError();
            return Err(format!("Ошибка запуска {}: код {}", exe.display(), err));
        }
        if let Some(job) = core_job_object() {
            if AssignProcessToJobObject(job, pi.hProcess) == 0 {
                let err = GetLastError();
                let _ = TerminateProcess(pi.hProcess, 1);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
                return Err(format!("Ошибка привязки процесса: код {}", err));
            }
        }
        ResumeThread(pi.hThread);
        CloseHandle(pi.hThread);
        Ok(pi.hProcess)
    }
}

fn start_managed_proc(
    slot: CoreSlot,
    exe: PathBuf,
    args: Vec<String>,
    cwd: PathBuf,
    log_path: PathBuf,
    banner: Option<&'static str>,
) {
    stop_managed_proc(slot);
    let stop = Arc::new(AtomicBool::new(false));
    let child_handle: Arc<Mutex<Option<SendHandle>>> = Arc::new(Mutex::new(None));
    let stop_bg = stop.clone();
    let handle_bg = child_handle.clone();
    let thread = thread::spawn(move || {
        while !stop_bg.load(Ordering::SeqCst) && !shutting_down() {
            if let Some(label) = banner {
                append_log_line(
                    &log_path,
                    &format!("[{}] {}", format_local_timestamp(), label),
                );
            }
            match spawn_in_job(&exe, &args, &cwd, &log_path) {
                Ok(hproc) => {
                    {
                        let mut g = handle_bg.lock().unwrap_or_else(|e| e.into_inner());
                        *g = Some(SendHandle(hproc));
                    }
                    // Ожидаем завершения процесса короткими интервалами, чтобы
                    // остановка или выключение реагировали мгновенно.
                    loop {
                        if stop_bg.load(Ordering::SeqCst) || shutting_down() {
                            break;
                        }
                        let rc = unsafe { WaitForSingleObject(hproc, 200) };
                        if rc == WAIT_OBJECT_0 || rc != WAIT_TIMEOUT {
                            break;
                        }
                    }
                    let taken = {
                        let mut g = handle_bg.lock().unwrap_or_else(|e| e.into_inner());
                        g.take()
                    };
                    if let Some(sh) = taken {
                        unsafe {
                            if stop_bg.load(Ordering::SeqCst) || shutting_down() {
                                let _ = TerminateProcess(sh.0, 0);
                                let _ = WaitForSingleObject(sh.0, 1500);
                            }
                            CloseHandle(sh.0);
                        }
                    }
                }
                Err(e) => {
                    append_log_line(
                        &log_path,
                        &format!("[{}] ERROR {}", format_local_timestamp(), e),
                    );
                }
            }
            if stop_bg.load(Ordering::SeqCst) || shutting_down() {
                break;
            }
            // Пауза 2 с перед автоперезапуском (прерывается по stop_bg за ≤100 мс).
            for _ in 0..20 {
                if stop_bg.load(Ordering::SeqCst) || shutting_down() {
                    break;
                }
                thread::sleep(Duration::from_millis(100));
            }
        }
    });
    let mut slots = managed_procs().lock().unwrap_or_else(|e| e.into_inner());
    slots[slot.index()] = Some(ManagedProc {
        stop,
        child_handle,
        thread: Some(thread),
    });
}

fn stop_managed_proc(slot: CoreSlot) {
    let mp = {
        let mut slots = managed_procs().lock().unwrap_or_else(|e| e.into_inner());
        slots[slot.index()].take()
    };
    if let Some(mut mp) = mp {
        mp.stop.store(true, Ordering::SeqCst);
        {
            let g = mp.child_handle.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(sh) = g.as_ref() {
                unsafe {
                    let _ = TerminateProcess(sh.0, 0);
                }
            }
        }
        if let Some(th) = mp.thread.take() {
            let _ = th.join();
        }
    }
}

fn signal_stop_all_managed_nowait() {
    if let Ok(slots) = managed_procs().try_lock() {
        for mp in slots.iter().flatten() {
            mp.stop.store(true, Ordering::SeqCst);
            if let Ok(g) = mp.child_handle.try_lock() {
                if let Some(sh) = g.as_ref() {
                    unsafe {
                        let _ = TerminateProcess(sh.0, 0);
                    }
                }
            }
        }
    }
}

static STARTUP_COMPLETE: AtomicBool = AtomicBool::new(false);
static SHUTTING_DOWN: AtomicBool = AtomicBool::new(false);
static CORE_LOCK: Mutex<()> = Mutex::new(());
static SETTINGS_LOCK: RwLock<()> = RwLock::new(());
static DIRECT_APPS_LOCK: RwLock<()> = RwLock::new(());
static VPN_SERVERS_LOCK: RwLock<()> = RwLock::new(());
static SUB_META_LOCK: RwLock<()> = RwLock::new(());
static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Завершено ли стартовое восстановление VPN-ядра (`ensure_started`).
pub fn startup_complete() -> bool {
    STARTUP_COMPLETE.load(Ordering::SeqCst)
}

/// Приложение начинает завершаться: запрещаем запуск/перезапуск VPN-ядра
/// (фоновый воркер подписки, незавершённые действия UI, `ensure_started`).
pub fn begin_shutdown() {
    SHUTTING_DOWN.store(true, Ordering::SeqCst);
}

pub fn shutting_down() -> bool {
    SHUTTING_DOWN.load(Ordering::SeqCst)
}

fn abort_if_shutting_down() -> Result<(), String> {
    if shutting_down() {
        Err("приложение завершается".to_string())
    } else {
        Ok(())
    }
}

/// Защищает файл или каталог на NTFS от перезаписи не-повышенными (Medium IL) процессами:
/// `admin_only = true` — только SYSTEM + Administrators (временные XML задач);
/// `admin_only = false` — SYSTEM + Administrators (Full), Authenticated Users (Read+Execute),
/// чтобы не-админские процессы не могли подменить `.exe` или подложить DLL в рабочий каталог
/// и повысить привилегии до High IL / SYSTEM.
/// На FAT32/exFAT ошибка игнорируется (best-effort).
fn harden_file_dacl(path: &Path, admin_only: bool) {
    if !path.exists() {
        return;
    }
    let is_dir = path.is_dir();
    let sddl = match (admin_only, is_dir) {
        (true, true) => "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",
        (true, false) => "D:P(A;;FA;;;SY)(A;;FA;;;BA)",
        (false, true) => "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;AU)",
        (false, false) => "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;AU)",
    };
    let sddl_w = to_wide(sddl);
    let mut path_w = to_wide(&path.to_string_lossy());
    unsafe {
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            null_mut(),
        ) == 0
            || sd.is_null()
        {
            return;
        }
        let mut dacl_present: BOOL = 0;
        let mut dacl_defaulted: BOOL = 0;
        let mut dacl: *mut ACL = null_mut();
        if GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted) != 0
            && dacl_present != 0
        {
            let _ = SetNamedSecurityInfoW(
                path_w.as_mut_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                dacl,
                null_mut(),
            );
        }
        LocalFree(sd as _);
    }
}

/// Аварийное добивание VPN-ядра при выходе по таймауту (без захвата CORE_LOCK).
pub fn force_kill_core() {
    CORE_MODE.store(CORE_MODE_NONE, Ordering::SeqCst);
    signal_stop_all_managed_nowait();
    if let Some(job) = core_job_object() {
        unsafe {
            let _ = TerminateJobObject(job, 0);
        }
    }
    kill_our_image(&singbox_bin());
    kill_our_image(&root_path("tunnel.exe"));
}

/// Файл-маркер рядом с `clix.exe`, включающий portable-режим: все данные
/// (настройки, подписка, логи, конфиги, обёртки) хранятся в каталоге exe,
/// а не в `%APPDATA%\CLIX`.
pub const PORTABLE_MARKER: &str = "portable.txt";

/// Каталог exe, если рядом лежит маркер `portable.txt`.
fn portable_dir() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    if dir.join(PORTABLE_MARKER).is_file() {
        Some(dir.to_path_buf())
    } else {
        None
    }
}

pub fn root_dir() -> PathBuf {
    if let Ok(v) = std::env::var("CLIX_ROOT") {
        let t = v.trim();
        if !t.is_empty() {
            return PathBuf::from(t);
        }
    }
    if let Some(dir) = portable_dir() {
        return dir;
    }
    if let Ok(appdata) = std::env::var("APPDATA") {
        if !appdata.trim().is_empty() {
            return PathBuf::from(appdata).join("CLIX");
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            return dir.to_path_buf();
        }
    }
    PathBuf::from(".")
}

pub fn root_path(name: &str) -> PathBuf {
    root_dir().join(name)
}

fn ensure_root_dirs() {
    let r = root_dir();
    let sb_dir = r.join("sing-box");
    let _ = fs::create_dir_all(&r);
    let _ = fs::create_dir_all(&sb_dir);
    // Удаляем устаревшие .cmd-обёртки, если остались от предыдущих версий.
    for old in [
        r.join("tunnel-socks-run.cmd"),
        r.join(r"sing-box\sing-box-run.cmd"),
        r.join("vpn-run.cmd"),
    ] {
        if old.exists() {
            let _ = fs::remove_file(&old);
        }
    }
    // Закрываем запись в рабочие каталоги и бинарники для не-повышенных процессов
    // (защита от LPE Medium-IL → High-IL через подмену exe или DLL hijacking).
    if r.parent().is_some() {
        harden_file_dacl(&r, false);
    }
    harden_file_dacl(&sb_dir, false);
    if let Ok(exe) = std::env::current_exe() {
        harden_file_dacl(&exe, false);
    }
    for p in [&r.join("tunnel.exe"), &r.join(r"sing-box\sing-box.exe")] {
        harden_file_dacl(p, false);
    }
}

pub fn open_path_in_shell(path: &Path, is_dir: bool) -> std::io::Result<()> {
    let exe = if is_dir { "explorer.exe" } else { "notepad.exe" };
    Command::new(exe).arg(path).spawn().map(|_| ())
}

pub fn warp_config_path() -> PathBuf {
    root_path(r"sing-box\config.json")
}
pub fn vpn_config_path() -> PathBuf {
    root_path("vpn-config.json")
}
pub fn vpn_servers_path() -> PathBuf {
    root_path("vpn-servers.json")
}
pub fn vpn_source_path() -> PathBuf {
    root_path("vpn-source.txt")
}
pub fn vpn_provider_path() -> PathBuf {
    root_path("vpn-provider.txt")
}
pub fn vpn_active_path() -> PathBuf {
    root_path("vpn-active-server.txt")
}
pub fn vpn_selected_path() -> PathBuf {
    root_path("vpn-selected.txt")
}
pub fn vpn_userinfo_path() -> PathBuf {
    root_path("vpn-userinfo.json")
}
pub fn direct_apps_path() -> PathBuf {
    root_path("direct-apps.txt")
}
pub fn settings_path() -> PathBuf {
    root_path("settings.json")
}

fn default_true() -> bool {
    true
}

/// Исключение РФ-трафика включено в настройках; заодно регистрирует каталог баз
/// `ruleset/` и запускает их фоновую загрузку.
fn ru_bypass() -> bool {
    let on = load_settings().bypass_ru;
    crate::vpn::set_ru_ruleset_dir(root_path("ruleset"));
    if on {
        crate::vpn::prefetch_ru_rulesets();
    }
    on
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct AppSettings {
    pub warp_endpoint: String,
    pub warp_sni: String,
    pub warp_http2: bool,
    pub watchdog_enabled: bool,
    pub log_rotation_enabled: bool,
    pub auto_update_subscription: bool,
    pub accent_color: String,
    /// Опциональный токен для заголовка `Authorization` при запросе подписки.
    pub subscription_token: String,
    /// Режим белого списка (`WLIST`): через VPN/WARP идут только выбранные
    /// приложения из списка, а весь остальной трафик идёт напрямую (`direct`).
    pub whitelist_mode: bool,
    /// Исключать РФ-трафик (домены `.ru`/`.рф`/`.su` и IP России) из VPN/WARP: `direct`.
    #[serde(default = "default_true")]
    pub bypass_ru: bool,
    /// Плавные анимации (бегущая строка и прокрутка списков); по умолчанию `false`
    /// — дискретный терминальный режим (по буквам / по строкам).
    pub smooth_animations: bool,
    /// Скрытие окна в трей по клику в невидимую зону правого верхнего угла.
    pub corner_hide: bool,
    /// Последний выбранный пользователем режим туннеля для главной кнопки (`"vpn"` или `"warp"`).
    pub last_tunnel_mode: String,
}

fn normalize_accent_hex(s: &str) -> Option<String> {
    let h = s.trim().strip_prefix('#').unwrap_or(s.trim());
    if h.len() == 6 && h.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(format!("#{}", h.to_ascii_uppercase()))
    } else {
        None
    }
}

fn normalize_tunnel_mode(s: &str) -> String {
    if s.trim().eq_ignore_ascii_case("warp") {
        "warp".to_string()
    } else {
        "vpn".to_string()
    }
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            warp_endpoint: "162.159.198.2".into(),
            warp_sni: "cloudflare.com".into(),
            warp_http2: false,
            watchdog_enabled: true,
            log_rotation_enabled: true,
            auto_update_subscription: true,
            accent_color: "#39FF14".into(),
            subscription_token: String::new(),
            whitelist_mode: false,
            bypass_ru: true,
            smooth_animations: false,
            corner_hide: true,
            last_tunnel_mode: "vpn".into(),
        }
    }
}

/// Атомарно записать `settings.json` (создав корневой каталог при необходимости).
fn write_settings_file(s: &AppSettings) -> Result<(), String> {
    ensure_root_dirs();
    let text = serde_json::to_string_pretty(s).map_err(|e| e.to_string())?;
    let path = settings_path();
    try_write_utf8(&path, &text).map_err(|e| format!("settings.json: {}", e))?;
    harden_file_dacl(&path, false);
    Ok(())
}

fn load_settings_unlocked() -> AppSettings {
    let raw = match fs::read_to_string(settings_path()) {
        Ok(s) => Some(s),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // Чистый запуск: инициализируем значениями по умолчанию и создаём файл.
            let d = AppSettings::default();
            let _ = write_settings_file(&d);
            return d;
        }
        Err(_) => None,
    };
    raw.and_then(|s| serde_json::from_str::<AppSettings>(&s).ok())
        .map(|mut s| {
            let ep = s.warp_endpoint.trim();
            if ep.parse::<std::net::Ipv4Addr>().is_err() {
                s.warp_endpoint = AppSettings::default().warp_endpoint;
            } else {
                s.warp_endpoint = ep.to_string();
            }
            let sni = s.warp_sni.trim();
            if !valid_host_like(sni) {
                s.warp_sni = AppSettings::default().warp_sni;
            } else {
                s.warp_sni = sni.to_string();
            }
            s.accent_color = normalize_accent_hex(&s.accent_color)
                .unwrap_or_else(|| AppSettings::default().accent_color);
            s.last_tunnel_mode = normalize_tunnel_mode(&s.last_tunnel_mode);
            s
        })
        .unwrap_or_default()
}

pub fn load_settings() -> AppSettings {
    let _guard = SETTINGS_LOCK.read().unwrap_or_else(|e| e.into_inner());
    load_settings_unlocked()
}

pub fn save_settings(s: &AppSettings) -> Result<(), String> {
    let _guard = SETTINGS_LOCK.write().unwrap_or_else(|e| e.into_inner());
    write_settings_file(s)
}

fn valid_host_like(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && !s.starts_with('.')
        && !s.ends_with('.')
        && !s.starts_with('-')
        && !s.ends_with('-')
        && !s.contains("..")
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
}

pub fn apply_warp_settings(s: &AppSettings) -> Result<(), String> {
    let endpoint = s.warp_endpoint.trim().to_string();
    if endpoint.parse::<std::net::Ipv4Addr>().is_err() {
        return Err("Endpoint: нужен корректный IPv4-адрес, например 162.159.198.2".into());
    }
    let sni = s.warp_sni.trim().to_string();
    if !valid_host_like(&sni) {
        return Err("SNI: допустимы латинские буквы, цифры, точка и дефис".into());
    }
    ensure_root_dirs();
    let cfg_path = root_path("config.json");
    let cfg_text = fs::read_to_string(&cfg_path).map_err(|e| format!("config.json: {}", e))?;
    let mut v: serde_json::Value =
        serde_json::from_str(&cfg_text).map_err(|e| format!("config.json: {}", e))?;
    let obj = v
        .as_object_mut()
        .ok_or_else(|| "config.json: неожиданный формат".to_string())?;
    obj.insert(
        "endpoint_v4".into(),
        serde_json::Value::String(endpoint.clone()),
    );
    obj.insert(
        "endpoint_h2_v4".into(),
        serde_json::Value::String(endpoint.clone()),
    );
    let cfg_new = serde_json::to_string(&v).map_err(|e| e.to_string())?;
    try_write_utf8(&cfg_path, &cfg_new).map_err(|e| format!("config.json: {}", e))?;

    // Обновляем в settings.json только WARP-поля, чтобы не затереть
    // параллельно изменённые в UI цвет акцента, переключатели или токен.
    let _guard = SETTINGS_LOCK.write().unwrap_or_else(|e| e.into_inner());
    let mut merged = load_settings_unlocked();
    merged.warp_endpoint = endpoint;
    merged.warp_sni = sni;
    merged.warp_http2 = s.warp_http2;
    write_settings_file(&merged)
}

pub fn warp_reregister(s: &AppSettings) -> Result<(), String> {
    abort_if_shutting_down()?;
    if s.warp_endpoint.trim().parse::<std::net::Ipv4Addr>().is_err() {
        return Err("Endpoint: нужен корректный IPv4-адрес, например 162.159.198.2".into());
    }
    if !valid_host_like(s.warp_sni.trim()) {
        return Err("SNI: допустимы латинские буквы, цифры, точка и дефис".into());
    }
    ensure_root_dirs();
    let root = root_dir();
    let cfg = root.join("config.json");
    let bak = root.join("config.json.bak");
    let had_cfg = cfg.exists();
    if had_cfg {
        let _ = fs::remove_file(&bak);
        fs::rename(&cfg, &bak).map_err(|e| format!("config.json: {}", e))?;
    }
    let restore_bak = || {
        let _ = fs::remove_file(&cfg);
        if had_cfg {
            let _ = fs::rename(&bak, &cfg);
        }
    };
    let mut cmd = Command::new(root.join("tunnel.exe"));
    cmd.current_dir(&root)
        .args(["-c", "config.json", "register", "-a"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW);
    if port_open(1080) {
        cmd.env("HTTPS_PROXY", "socks5://127.0.0.1:1080")
            .env("HTTP_PROXY", "socks5://127.0.0.1:1080");
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            restore_bak();
            return Err(format!("Перерегистрация WARP: tunnel.exe: {}", e));
        }
    };
    // Дренируем stdout и stderr в отдельных потоках ДО ожидания завершения,
    // чтобы заполнение буфера pipe не вызвало дедлок с дочерним процессом.
    let stdout_handle = child.stdout.take().map(|mut out| {
        thread::spawn(move || {
            let mut s = String::new();
            let _ = out.read_to_string(&mut s);
            s
        })
    });
    let stderr_handle = child.stderr.take().map(|mut err| {
        thread::spawn(move || {
            let mut s = String::new();
            let _ = err.read_to_string(&mut s);
            s
        })
    });
    let deadline = Duration::from_secs(30);
    let started = Instant::now();
    let status = loop {
        if shutting_down() {
            let _ = child.kill();
            let _ = child.wait();
            if let Some(h) = stdout_handle {
                let _ = h.join();
            }
            if let Some(h) = stderr_handle {
                let _ = h.join();
            }
            restore_bak();
            return Err("приложение завершается".to_string());
        }
        match child.try_wait() {
            Ok(Some(st)) => break Ok(st),
            Ok(None) => {
                if started.elapsed() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break Err("таймаут ожидания tunnel.exe (30 с)".to_string());
                }
                thread::sleep(Duration::from_millis(100));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                break Err(format!("tunnel.exe: {}", e));
            }
        }
    };
    let stdout_s = stdout_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let stderr_s = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    match status {
        Ok(st) if st.success() => {}
        Ok(_) => {
            restore_bak();
            let text = if stderr_s.trim().is_empty() {
                stdout_s.trim()
            } else {
                stderr_s.trim()
            };
            let line = text
                .lines()
                .rev()
                .find(|l| !l.trim().is_empty())
                .unwrap_or("не удалось")
                .trim();
            return Err(format!("Перерегистрация WARP: {}", line));
        }
        Err(msg) => {
            restore_bak();
            return Err(format!("Перерегистрация WARP: {}", msg));
        }
    }
    // Удаляем резервную копию только ПОСЛЕ успешной проверки/обновления нового config.json.
    harden_file_dacl(&cfg, true);
    match apply_warp_settings(s) {
        Ok(()) => {
            harden_file_dacl(&cfg, true);
            let _ = fs::remove_file(&bak);
            Ok(())
        }
        Err(e) => {
            restore_bak();
            Err(format!("Перерегистрация WARP: {}", e))
        }
    }
}

/// `true`, если `config.json` WARP существует и содержит все обязательные учётные данные.
fn warp_config_ready() -> bool {
    fs::read_to_string(root_path("config.json"))
        .map(|t| crate::vpn::warp_config_text_valid(&t))
        .unwrap_or(false)
}

/// Автоматическая первичная регистрация WARP: если `config.json` отсутствует или неполон,
/// выполняется ровно одна попытка регистрации (с текущими endpoint/SNI/HTTP2 из settings.json).
fn ensure_warp_config() -> Result<(), String> {
    if warp_config_ready() {
        return Ok(());
    }
    warp_reregister(&load_settings())
        .map_err(|e| format!("WARP: автоматическая регистрация не удалась ({})", e))?;
    if warp_config_ready() {
        Ok(())
    } else {
        Err("WARP: регистрация не создала валидный config.json".to_string())
    }
}

pub fn restart_warp_if_enabled() -> Result<(), String> {
    let _core = CORE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let warp_on = task_enabled(SOCKS_TASK) || task_enabled(TUN_TASK);
    if !warp_on {
        return Ok(());
    }
    stop_all_locked()?;
    start_warp_locked()
}

const LOG_ROTATE_MAX: u64 = 2 * 1024 * 1024;
const LOG_ROTATE_KEEP: usize = 256 * 1024;

fn rotate_log_file(path: &Path) {
    let Ok(meta) = fs::metadata(path) else {
        return;
    };
    let file_len = meta.len();
    if file_len <= LOG_ROTATE_MAX {
        return;
    }
    let keep = LOG_ROTATE_KEEP as u64;
    let Ok(mut rf) = fs::File::open(path) else {
        return;
    };
    if rf.seek(SeekFrom::Start(file_len.saturating_sub(keep))).is_err() {
        return;
    }
    let mut data = Vec::with_capacity(LOG_ROTATE_KEEP);
    if rf.read_to_end(&mut data).is_err() || data.is_empty() {
        return;
    }
    drop(rf);
    let from = data
        .iter()
        .position(|&b| b == b'\n')
        .map(|i| i + 1)
        .unwrap_or(0);
    let tail = &data[from..];
    if let Ok(mut f) = fs::OpenOptions::new().write(true).truncate(true).open(path) {
        let _ = f.write_all(tail);
        let _ = f.flush();
    }
}

pub fn rotate_logs_if_enabled() {
    if shutting_down() || !load_settings().log_rotation_enabled {
        return;
    }
    for rel in ["tunnel-socks.log", r"sing-box\sing-box.log", "vpn-tunnel.log"] {
        rotate_log_file(&root_path(rel));
    }
}

pub fn log_sizes_line() -> String {
    let mut parts: Vec<String> = Vec::new();
    for (label, rel) in [
        ("tun", "tunnel-socks.log"),
        ("sb", r"sing-box\sing-box.log"),
        ("vpn", "vpn-tunnel.log"),
    ] {
        let size = fs::metadata(root_path(rel)).map(|m| m.len()).unwrap_or(0);
        let txt = if size >= 1024 * 1024 {
            format!("{:.1} МБ", size as f64 / (1024.0 * 1024.0))
        } else {
            format!("{} КБ", (size + 1023) / 1024)
        };
        parts.push(format!("{} {}", label, txt));
    }
    parts.join(" • ")
}

pub fn diagnostics_doh() -> String {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST,
        GAA_FLAG_SKIP_UNICAST, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN};

    let flags = GAA_FLAG_SKIP_UNICAST | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    let mut buf_len: u32 = 16 * 1024;
    let mut buf: Vec<u8> = vec![0u8; buf_len as usize];
    let rc = unsafe {
        let rc = GetAdaptersAddresses(
            AF_INET as u32,
            flags,
            null_mut(),
            buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
            &mut buf_len,
        );
        if rc == ERROR_BUFFER_OVERFLOW && buf_len > 0 && buf_len <= 4 * 1024 * 1024 {
            buf.resize(buf_len as usize, 0);
            GetAdaptersAddresses(
                AF_INET as u32,
                flags,
                null_mut(),
                buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut buf_len,
            )
        } else {
            rc
        }
    };
    if rc != 0 || buf.is_empty() {
        return "нет данных".into();
    }

    let mut lines: Vec<String> = Vec::new();
    unsafe {
        let mut cur = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !cur.is_null() {
            let adapter = &*cur;
            let mut addrs: Vec<String> = Vec::new();
            let mut dns = adapter.FirstDnsServerAddress;
            while !dns.is_null() {
                let sa = (*dns).Address.lpSockaddr;
                if !sa.is_null() && (*sa).sa_family == AF_INET {
                    let sin = &*(sa as *const SOCKADDR_IN);
                    let octets = sin.sin_addr.S_un.S_addr.to_ne_bytes();
                    addrs.push(std::net::Ipv4Addr::from(octets).to_string());
                }
                dns = (*dns).Next;
            }
            if !addrs.is_empty() && !adapter.FriendlyName.is_null() {
                let mut len = 0usize;
                while *adapter.FriendlyName.add(len) != 0 && len < 256 {
                    len += 1;
                }
                let alias = String::from_utf16_lossy(std::slice::from_raw_parts(
                    adapter.FriendlyName,
                    len,
                ));
                let alias = alias.trim();
                if !alias.is_empty() {
                    lines.push(format!("{}: {}", alias, addrs.join(", ")));
                }
            }
            cur = adapter.Next;
        }
    }
    if lines.is_empty() {
        "нет данных".into()
    } else {
        lines.join("\n")
    }
}

/// Форматирует компактную строку возможных конфликтов со сторонними
/// VPN/прокси-клиентами для экрана `# ДИАГНОСТИКА`.
pub fn format_conflicts_line(
    system_proxy: Option<&str>,
    foreign_tuns: &[String],
    port_1080_busy: bool,
) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(proxy) = system_proxy.map(str::trim).filter(|s| !s.is_empty()) {
        parts.push(format!("системный прокси {}", proxy));
    }
    if !foreign_tuns.is_empty() {
        parts.push(format!("TUN/TAP: {}", foreign_tuns.join(", ")));
    }
    if port_1080_busy {
        parts.push("порт 1080 занят".to_string());
    }
    if parts.is_empty() {
        "не обнаружены".to_string()
    } else {
        parts.join("; ")
    }
}

fn read_hkcu_internet_setting(name: &str) -> Option<(u32, Vec<u8>)> {
    use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_ANY};
    let sub: Vec<u16> = "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let val: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        let mut typ: u32 = 0;
        let mut size: u32 = 0;
        let rc = RegGetValueW(
            HKEY_CURRENT_USER,
            sub.as_ptr(),
            val.as_ptr(),
            RRF_RT_ANY,
            &mut typ,
            null_mut(),
            &mut size,
        );
        if rc != 0 || size == 0 {
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        let rc = RegGetValueW(
            HKEY_CURRENT_USER,
            sub.as_ptr(),
            val.as_ptr(),
            RRF_RT_ANY,
            &mut typ,
            buf.as_mut_ptr() as *mut c_void,
            &mut size,
        );
        if rc != 0 {
            return None;
        }
        buf.truncate(size as usize);
        Some((typ, buf))
    }
}

fn decode_reg_string(bytes: &[u8]) -> String {
    let words: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let end = words.iter().position(|&w| w == 0).unwrap_or(words.len());
    String::from_utf16_lossy(&words[..end]).trim().to_string()
}

fn detect_windows_system_proxy() -> Option<String> {
    const REG_DWORD: u32 = 4;
    let (typ, bytes) = read_hkcu_internet_setting("ProxyEnable")?;
    let enabled = if typ == REG_DWORD && bytes.len() >= 4 {
        u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) != 0
    } else {
        false
    };
    if !enabled {
        return None;
    }
    let server = read_hkcu_internet_setting("ProxyServer")
        .map(|(_, b)| decode_reg_string(&b))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "вкл".to_string());
    Some(server)
}

fn read_wide_cstr(ptr: *const u16, max_len: usize) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    unsafe {
        while len < max_len && *ptr.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
            .trim()
            .to_string()
    }
}

fn is_foreign_tun_adapter(friendly: &str, description: &str, if_type: u32) -> bool {
    const IF_TYPE_PROP_VIRTUAL: u32 = 53;
    const IF_TYPE_TUNNEL: u32 = 131;
    let f_low = friendly.to_ascii_lowercase();
    let d_low = description.to_ascii_lowercase();
    if f_low.contains("singbox-tun") || d_low.contains("singbox-tun") {
        return false;
    }
    if if_type == IF_TYPE_TUNNEL || if_type == IF_TYPE_PROP_VIRTUAL {
        return true;
    }
    ["tun", "tap", "wintun", "wireguard", "happ-xray", "xray"]
        .iter()
        .any(|k| f_low.contains(k) || d_low.contains(k))
}

fn detect_foreign_tun_adapters() -> Vec<String> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
        GAA_FLAG_SKIP_MULTICAST, GAA_FLAG_SKIP_UNICAST, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;

    let flags = GAA_FLAG_SKIP_UNICAST
        | GAA_FLAG_SKIP_ANYCAST
        | GAA_FLAG_SKIP_MULTICAST
        | GAA_FLAG_SKIP_DNS_SERVER;
    let mut buf_len: u32 = 16 * 1024;
    let mut buf: Vec<u8> = vec![0u8; buf_len as usize];
    let rc = unsafe {
        let rc = GetAdaptersAddresses(
            AF_UNSPEC as u32,
            flags,
            null_mut(),
            buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
            &mut buf_len,
        );
        if rc == ERROR_BUFFER_OVERFLOW && buf_len > 0 && buf_len <= 4 * 1024 * 1024 {
            buf.resize(buf_len as usize, 0);
            GetAdaptersAddresses(
                AF_UNSPEC as u32,
                flags,
                null_mut(),
                buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut buf_len,
            )
        } else {
            rc
        }
    };
    if rc != 0 || buf.is_empty() {
        return Vec::new();
    }

    let mut found: Vec<String> = Vec::new();
    unsafe {
        let mut cur = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !cur.is_null() {
            let adapter = &*cur;
            if adapter.OperStatus == IfOperStatusUp {
                let friendly = read_wide_cstr(adapter.FriendlyName, 256);
                let desc = read_wide_cstr(adapter.Description, 256);
                if is_foreign_tun_adapter(&friendly, &desc, adapter.IfType) {
                    let label = if !friendly.is_empty() {
                        friendly
                    } else {
                        desc
                    };
                    if !label.is_empty()
                        && !found.iter().any(|x| x.eq_ignore_ascii_case(&label))
                    {
                        found.push(label);
                    }
                }
            }
            cur = adapter.Next;
        }
    }
    found
}

/// Информационная проверка возможных конфликтов со сторонними
/// VPN/прокси-клиентами (без блокировки запуска).
pub fn diagnostics_conflicts() -> String {
    let sys_proxy = detect_windows_system_proxy();
    let foreign_tuns = detect_foreign_tun_adapters();
    let port_1080_busy = !running_our_tunnel() && port_open(1080);
    format_conflicts_line(sys_proxy.as_deref(), &foreign_tuns, port_1080_busy)
}

pub fn write_clipboard_text(text: &str) -> Result<(), String> {
    use windows_sys::Win32::Foundation::GlobalFree;
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
    };
    use windows_sys::Win32::System::Memory::{
        GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE,
    };
    const CF_UNICODETEXT: u32 = 13;
    let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    let bytes = wide.len() * 2;
    unsafe {
        if OpenClipboard(null_mut()) == 0 {
            return Err("Не удалось открыть буфер обмена".into());
        }
        let _ = EmptyClipboard();
        let h = GlobalAlloc(GMEM_MOVEABLE, bytes);
        if h.is_null() {
            CloseClipboard();
            return Err("Не удалось выделить память для буфера обмена".into());
        }
        let ptr = GlobalLock(h) as *mut u16;
        if ptr.is_null() {
            GlobalFree(h);
            CloseClipboard();
            return Err("Не удалось заблокировать буфер обмена".into());
        }
        std::ptr::copy_nonoverlapping(wide.as_ptr(), ptr, wide.len());
        GlobalUnlock(h);
        if SetClipboardData(CF_UNICODETEXT, h as HANDLE).is_null() {
            GlobalFree(h);
            CloseClipboard();
            return Err("Не удалось записать буфер обмена".into());
        }
        CloseClipboard();
    }
    Ok(())
}

fn try_write_utf8(path: &Path, s: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_extension(format!("tmp.{}.{}", std::process::id(), seq));
    if let Err(e) = fs::write(&tmp, s.as_bytes()) {
        let _ = fs::remove_file(&tmp);
        return Err(e.to_string());
    }
    let mut last_err = None;
    for attempt in 0..5 {
        match fs::rename(&tmp, path) {
            Ok(()) => return Ok(()),
            Err(e) => {
                last_err = Some(e);
                if attempt < 4 {
                    thread::sleep(Duration::from_millis(25));
                }
            }
        }
    }
    let _ = fs::remove_file(&tmp);
    Err(last_err
        .map(|e| e.to_string())
        .unwrap_or_else(|| "не удалось атомарно заменить файл".to_string()))
}

fn write_utf8(path: &Path, s: &str) {
    let _ = try_write_utf8(path, s);
}

/// Служебные процессы и сам виджет: не показываются в APPS и не попадают в
/// пользовательский список исключений. В direct-правила sing-box идут только
/// `INFRA_NAMES`; трафик `SELF_NAMES` (clix.exe) должен проходить через
/// туннель, иначе probe и загрузка подписки всегда идут мимо VPN/WARP.
pub fn is_reserved_process(name: &str) -> bool {
    INFRA_NAMES
        .iter()
        .chain(SELF_NAMES.iter())
        .any(|x| x.eq_ignore_ascii_case(name))
}

pub fn get_direct_apps() -> Vec<String> {
    let _guard = DIRECT_APPS_LOCK.read().unwrap_or_else(|e| e.into_inner());
    let mut list: Vec<String> = Vec::new();
    if let Ok(text) = fs::read_to_string(direct_apps_path()) {
        for raw in text.lines() {
            let n = normalize_app_name(raw);
            if n.is_empty() || list.iter().any(|x| x.eq_ignore_ascii_case(&n)) {
                continue;
            }
            if is_reserved_process(&n) {
                continue;
            }
            list.push(n);
        }
    }
    list
}

pub fn save_direct_apps(apps: &[String]) {
    let _guard = DIRECT_APPS_LOCK.write().unwrap_or_else(|e| e.into_inner());
    let mut list: Vec<String> = Vec::new();
    for raw in apps {
        let n = normalize_app_name(raw);
        if n.is_empty() || is_reserved_process(&n) {
            continue;
        }
        if !list.iter().any(|x| x.eq_ignore_ascii_case(&n)) {
            list.push(n);
        }
    }
    list.sort_by(|a, b| a.to_lowercase().cmp(&b.to_lowercase()));
    let text = if list.is_empty() {
        String::new()
    } else {
        list.join("\n") + "\n"
    };
    write_utf8(&direct_apps_path(), &text);
}

pub fn read_vpn_source() -> String {
    fs::read_to_string(vpn_source_path())
        .unwrap_or_default()
        .trim()
        .to_string()
}
pub fn save_vpn_source(s: &str) {
    write_utf8(&vpn_source_path(), s);
}
pub fn read_vpn_provider() -> String {
    fs::read_to_string(vpn_provider_path())
        .unwrap_or_default()
        .trim()
        .to_string()
}
pub fn save_vpn_provider(s: &str) {
    write_utf8(&vpn_provider_path(), s.trim());
}
pub fn load_vpn_servers() -> Vec<VpnServer> {
    let _guard = VPN_SERVERS_LOCK.read().unwrap_or_else(|e| e.into_inner());
    fs::read_to_string(vpn_servers_path())
        .ok()
        .and_then(|s| serde_json::from_str::<Vec<VpnServer>>(&s).ok())
        .unwrap_or_default()
}
pub fn save_vpn_servers(servers: &[VpnServer]) {
    let _guard = VPN_SERVERS_LOCK.write().unwrap_or_else(|e| e.into_inner());
    if let Ok(s) = serde_json::to_string(servers) {
        write_utf8(&vpn_servers_path(), &s);
    }
}
pub fn read_selected_server() -> String {
    fs::read_to_string(vpn_selected_path())
        .unwrap_or_default()
        .trim()
        .to_string()
}
pub fn save_selected_server(name: &str) {
    write_utf8(&vpn_selected_path(), name);
}
pub fn read_active_server() -> String {
    fs::read_to_string(vpn_active_path())
        .unwrap_or_default()
        .trim()
        .to_string()
}
/// Постоянное хранилище метаданных подписки (`vpn-userinfo.json`):
/// `subscription-userinfo` (upload/download/total/expire), `profile-title`,
/// `announce`, `profile-update-interval` и `last_updated_at`.
fn load_subscription_meta_unlocked() -> SubscriptionMeta {
    let Ok(text) = fs::read_to_string(vpn_userinfo_path()) else {
        return SubscriptionMeta::default();
    };
    if let Ok(meta) = serde_json::from_str::<SubscriptionMeta>(&text) {
        return meta;
    }
    // Обратная совместимость со старым плоским форматом SubscriptionUserinfo.
    if let Ok(info) = serde_json::from_str::<SubscriptionUserinfo>(&text) {
        return SubscriptionMeta {
            userinfo: Some(info),
            ..Default::default()
        };
    }
    SubscriptionMeta::default()
}

pub fn load_subscription_meta() -> SubscriptionMeta {
    let _guard = SUB_META_LOCK.read().unwrap_or_else(|e| e.into_inner());
    load_subscription_meta_unlocked()
}

fn save_subscription_meta_unlocked(meta: &SubscriptionMeta) {
    if let Ok(text) = serde_json::to_string_pretty(meta) {
        write_utf8(&vpn_userinfo_path(), &text);
    }
}

pub fn save_subscription_meta(meta: &SubscriptionMeta) {
    let _guard = SUB_META_LOCK.write().unwrap_or_else(|e| e.into_inner());
    save_subscription_meta_unlocked(meta);
}

pub fn mark_subscription_updated() {
    let _guard = SUB_META_LOCK.write().unwrap_or_else(|e| e.into_inner());
    let mut meta = load_subscription_meta_unlocked();
    meta.last_updated_at = Some(subscription::now_unix());
    save_subscription_meta_unlocked(&meta);
}
fn save_active_server(name: &str) {
    if name.is_empty() {
        let _ = fs::remove_file(vpn_active_path());
    } else {
        write_utf8(&vpn_active_path(), name);
    }
}

/// Переименовывает маркер активного сервера, если сейчас активен `old_name`
/// (узел сменил имя в подписке, но туннель не перезапускался).
pub fn rename_active_server(old_name: &str, new_name: &str) {
    let old_name = old_name.trim();
    let new_name = new_name.trim();
    if old_name.is_empty() || new_name.is_empty() {
        return;
    }
    let cur = read_active_server();
    if !cur.is_empty()
        && cur.eq_ignore_ascii_case(old_name)
        && !cur.eq_ignore_ascii_case(new_name)
    {
        save_active_server(new_name);
    }
}

fn run_hidden(exe: &str, args: &[&str]) -> Result<std::process::Output, String> {
    Command::new(exe)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("{}: {}", exe, e))
}

/// Декодировать вывод консольных утилит Windows (`schtasks.exe` пишет в OEM CP866).
fn decode_oem(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
        let words: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&words);
    }
    unsafe {
        let needed = MultiByteToWideChar(
            CP_OEMCP,
            0,
            bytes.as_ptr(),
            bytes.len() as i32,
            null_mut(),
            0,
        );
        if needed > 0 {
            let mut wide = vec![0u16; needed as usize];
            let got = MultiByteToWideChar(
                CP_OEMCP,
                0,
                bytes.as_ptr(),
                bytes.len() as i32,
                wide.as_mut_ptr(),
                needed,
            );
            if got > 0 {
                return String::from_utf16_lossy(&wide[..got as usize]);
            }
        }
    }
    String::from_utf8_lossy(bytes).into_owned()
}

/// Проверяет `<Enabled>` строго внутри блока `<Settings>...</Settings>`
/// (а не в триггерах `<BootTrigger>`/`<LogonTrigger>`).
fn xml_settings_enabled(xml: &str) -> bool {
    let section = match (xml.find("<Settings>"), xml.find("</Settings>")) {
        (Some(a), Some(b)) if b > a => &xml[a..b],
        _ => xml,
    };
    !section.contains("<Enabled>false</Enabled>")
}

fn xml_unescape(s: &str) -> String {
    s.replace("&apos;", "'")
        .replace("&quot;", "\"")
        .replace("&gt;", ">")
        .replace("&lt;", "<")
        .replace("&amp;", "&")
}

fn xml_tag_value(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{}>", tag);
    let close = format!("</{}>", tag);
    let a = xml.find(&open)? + open.len();
    let b = xml[a..].find(&close)? + a;
    Some(xml_unescape(xml[a..b].trim()))
}

pub fn task_enabled(name: &str) -> bool {
    match name {
        VPN_TASK => CORE_MODE.load(Ordering::SeqCst) == CORE_MODE_VPN,
        SOCKS_TASK | TUN_TASK => CORE_MODE.load(Ordering::SeqCst) == CORE_MODE_WARP,
        _ => match task_xml(name) {
            Some(s) => xml_settings_enabled(&s),
            None => false,
        },
    }
}

/// XML существующей задачи планировщика (`None`, если задачи нет).
fn task_xml(name: &str) -> Option<String> {
    match run_hidden("schtasks.exe", &["/Query", "/TN", name, "/XML"]) {
        Ok(out) if out.status.success() => Some(decode_oem(&out.stdout)),
        _ => None,
    }
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// Создаёт новый файл сразу с защищённым Admin/SYSTEM-only DACL через
/// `CreateFileW` (`CREATE_NEW`, `dwShareMode = 0`), исключая окно TOCTOU между
/// созданием файла и последующим `SetNamedSecurityInfoW`.
fn create_admin_only_file(path: &Path) -> Result<fs::File, String> {
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_TEMPORARY,
    };

    let sddl_w = to_wide("D:P(A;;FA;;;SY)(A;;FA;;;BA)");
    let path_w = to_wide(&path.to_string_lossy());
    unsafe {
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            null_mut(),
        ) == 0
            || sd.is_null()
        {
            return Err(format!("SDDL error {}", GetLastError()));
        }
        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let h = CreateFileW(
            path_w.as_ptr(),
            GENERIC_WRITE,
            0,
            &sa,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_ATTRIBUTE_TEMPORARY,
            null_mut(),
        );
        let err = GetLastError();
        LocalFree(sd as _);
        if h == INVALID_HANDLE_VALUE || h.is_null() {
            return Err(format!("CreateFileW error {}", err));
        }
        Ok(fs::File::from_raw_handle(h as _))
    }
}

/// Зарегистрировать (пере)создать задачу из XML (`schtasks /Create /XML /F`).
/// XML создаётся сразу с Admin/SYSTEM-only DACL через `SECURITY_ATTRIBUTES`
/// (`CREATE_NEW`, `dwShareMode = 0`), без окна TOCTOU и коллизий потоков.
fn register_task_xml(name: &str, xml: &str) -> Result<(), String> {
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let rand_hex = &crate::device::sha256_hex(
        format!("xml:{}:{}:{}:{}", std::process::id(), seq, nanos, name).as_bytes(),
    )[..16];
    let dir = root_dir();
    let _ = fs::create_dir_all(&dir);
    let path = dir.join(format!(".clix-task-{}.xml", rand_hex));
    // schtasks /XML требует Unicode-файл: пишем UTF-16LE с BOM.
    let mut bytes = vec![0xFFu8, 0xFE];
    for u in xml.encode_utf16() {
        bytes.extend_from_slice(&u.to_le_bytes());
    }
    let mut file =
        create_admin_only_file(&path).map_err(|e| format!("schtasks {}: {}", name, e))?;
    if let Err(e) = file.write_all(&bytes).and_then(|_| file.flush()) {
        drop(file);
        let _ = fs::remove_file(&path);
        return Err(format!("schtasks {}: {}", name, e));
    }
    drop(file);
    let out = run_hidden(
        "schtasks.exe",
        &[
            "/Create",
            "/TN",
            name,
            "/XML",
            &path.to_string_lossy(),
            "/F",
        ],
    );
    let _ = fs::remove_file(&path);
    let out = out?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "schtasks /Create {}: {}",
            name,
            decode_oem(&out.stderr).trim()
        ))
    }
}

/// Привести задачу автозапуска трея к текущему `clix.exe` и удалить устаревшие
/// `.cmd`-обёртки (если остались от прошлых версий).
fn sync_core_tasks() {
    ensure_root_dirs();
    if let Err(e) = ensure_tray_task(false) {
        eprintln!("CLIX: {}", e);
    }
    // Лучшим усилием отключаем старые задачи планировщика ядра, если они остались
    // от предыдущих версий CLIX, чтобы они не конфликтовали с Job Object.
    for old_task in [SOCKS_TASK, TUN_TASK, VPN_TASK] {
        if task_xml(old_task).is_some() {
            let _ = run_hidden("schtasks.exe", &["/Change", "/TN", old_task, "/DISABLE"]);
            let _ = run_hidden("schtasks.exe", &["/End", "/TN", old_task]);
        }
    }
}

/// XML задачи автозапуска трея для текущего пользователя (Interactive, Highest).
fn tray_task_xml(exe: &Path, enabled: bool) -> Result<String, String> {
    let dir = exe
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(root_dir);
    let user = match (std::env::var("USERDOMAIN"), std::env::var("USERNAME")) {
        (Ok(d), Ok(u)) if !d.trim().is_empty() && !u.trim().is_empty() => {
            format!(r"{}\{}", d.trim(), u.trim())
        }
        _ => return Err("autostart: не удалось определить пользователя".into()),
    };
    Ok(format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.3" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>CLIX: автозапуск виджета при входе в систему</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>{user}</UserId>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>{user}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>{enabled}</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{exe}</Command>
      <WorkingDirectory>{dir}</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
"#,
        user = xml_escape(&user),
        enabled = if enabled { "true" } else { "false" },
        exe = xml_escape(&exe.to_string_lossy()),
        dir = xml_escape(&dir.to_string_lossy()),
    ))
}

/// Привести задачу автозапуска трея `ClixTray` к текущему `clix.exe`.
/// `enable = true` — создать/включить (тумблер автозапуска в UI);
/// `enable = false` — только обновить путь у существующей задачи, сохранив
/// её состояние Enabled (вызывается при старте приложения, в т.ч. portable).
fn ensure_tray_task(enable_if_missing: bool) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("autostart: {}", e))?;
    let exe_s = exe.to_string_lossy().to_string();
    match task_xml(TRAY_TASK) {
        Some(xml) => {
            let cur_cmd = xml_tag_value(&xml, "Command").unwrap_or_default();
            if cur_cmd.trim_matches('"').eq_ignore_ascii_case(&exe_s) {
                return Ok(());
            }
            let was_enabled = xml_settings_enabled(&xml);
            register_task_xml(TRAY_TASK, &tray_task_xml(&exe, was_enabled || enable_if_missing)?)
        }
        None => {
            if enable_if_missing {
                register_task_xml(TRAY_TASK, &tray_task_xml(&exe, true)?)
            } else {
                Ok(())
            }
        }
    }
}

pub fn set_task_enabled(name: &str, enabled: bool) -> Result<(), String> {
    if name != TRAY_TASK {
        // Фоновые процессы ядра больше не управляются Планировщиком задач.
        return Ok(());
    }
    if enabled {
        ensure_tray_task(true)?;
    }
    let flag = if enabled { "/ENABLE" } else { "/DISABLE" };
    let out = run_hidden("schtasks.exe", &["/Change", "/TN", name, flag])?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "schtasks {}: {}",
            name,
            decode_oem(&out.stderr).trim()
        ))
    }
}

fn norm_win_path(p: &Path) -> String {
    let s = fs::canonicalize(p)
        .unwrap_or_else(|_| p.to_path_buf())
        .to_string_lossy()
        .to_string();
    s.strip_prefix(r"\\?\")
        .unwrap_or(&s)
        .replace('/', "\\")
        .to_lowercase()
}

/// Включает `SeDebugPrivilege` в токене текущего elevated-процесса (один раз),
/// чтобы `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` мог читать путь у
/// `sing-box.exe` / `tunnel.exe`, запущенных планировщиком от `NT AUTHORITY\SYSTEM`.
fn enable_debug_privilege() {
    static ONCE: OnceLock<()> = OnceLock::new();
    ONCE.get_or_init(|| unsafe {
        let mut token: HANDLE = null_mut();
        if OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        ) == 0
            || token.is_null()
        {
            return;
        }
        let priv_name = to_wide("SeDebugPrivilege");
        let mut luid: LUID = zeroed();
        if LookupPrivilegeValueW(null(), priv_name.as_ptr(), &mut luid) != 0 {
            let tp = TOKEN_PRIVILEGES {
                PrivilegeCount: 1,
                Privileges: [LUID_AND_ATTRIBUTES {
                    Luid: luid,
                    Attributes: SE_PRIVILEGE_ENABLED,
                }],
            };
            let _ = AdjustTokenPrivileges(token, 0, &tp, 0, null_mut(), null_mut());
        }
        CloseHandle(token);
    });
}

enum ExePathStatus {
    Found(String),
    AccessDenied,
    Unavailable,
}

fn exe_path_status(pid: u32) -> ExePathStatus {
    enable_debug_privilege();
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return if GetLastError() == ERROR_ACCESS_DENIED {
                ExePathStatus::AccessDenied
            } else {
                ExePathStatus::Unavailable
            };
        }
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len);
        CloseHandle(h);
        if ok != 0 {
            ExePathStatus::Found(String::from_utf16_lossy(&buf[..len as usize]))
        } else {
            ExePathStatus::Unavailable
        }
    }
}

/// PID'ы процессов, запущенных именно из нашего бинарника `bin_path`
/// (не трогаем и не путаем чужие `sing-box.exe` от Happ/v2rayN/Hiddify).
/// При `ERROR_ACCESS_DENIED` считаем процесс НЕ нашим (`false`), чтобы не
/// вмешиваться в чужие системные процессы `sing-box.exe` / `tunnel.exe`.
fn our_pids(bin_path: &Path) -> Vec<u32> {
    let want = norm_win_path(bin_path);
    let base = bin_path
        .file_name()
        .map(|s| s.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    if base.is_empty() {
        return Vec::new();
    }
    list_processes()
        .into_iter()
        .filter(|p| p.exe.eq_ignore_ascii_case(&base))
        .filter(|p| match exe_path_status(p.pid) {
            ExePathStatus::Found(ep) => norm_win_path(Path::new(&ep)) == want,
            ExePathStatus::AccessDenied | ExePathStatus::Unavailable => false,
        })
        .map(|p| p.pid)
        .collect()
}

fn running_our_singbox() -> bool {
    !our_pids(&singbox_bin()).is_empty()
}

fn running_our_tunnel() -> bool {
    !our_pids(&root_path("tunnel.exe")).is_empty()
}

fn kill_our_image(bin_path: &Path) {
    for pid in our_pids(bin_path) {
        let pid_s = pid.to_string();
        let _ = run_hidden("taskkill.exe", &["/F", "/PID", &pid_s, "/T"]);
    }
}

fn start_warp_socks_proc() {
    let s = load_settings();
    let safe_sni = if valid_host_like(s.warp_sni.trim()) {
        s.warp_sni.trim().to_string()
    } else {
        "cloudflare.com".to_string()
    };
    let mut args = vec![
        "-c".to_string(),
        "config.json".to_string(),
        "socks".to_string(),
        "-b".to_string(),
        "127.0.0.1".to_string(),
        "-p".to_string(),
        "1080".to_string(),
        "-s".to_string(),
        safe_sni,
    ];
    if s.warp_http2 {
        args.push("--http2".to_string());
    }
    args.push("--always-reconnect".to_string());
    let root = root_dir();
    start_managed_proc(
        CoreSlot::WarpSocks,
        root.join("tunnel.exe"),
        args,
        root.clone(),
        root.join("tunnel-socks.log"),
        None,
    );
}

fn start_warp_tun_proc() {
    let sb_dir = root_dir().join("sing-box");
    start_managed_proc(
        CoreSlot::WarpTun,
        sb_dir.join("sing-box.exe"),
        vec!["run".to_string(), "-c".to_string(), "config.json".to_string()],
        sb_dir.clone(),
        sb_dir.join("sing-box.log"),
        None,
    );
}

fn start_vpn_tun_proc() {
    let root = root_dir();
    start_managed_proc(
        CoreSlot::VpnTun,
        singbox_bin(),
        vec!["run".to_string(), "-c".to_string(), "vpn-config.json".to_string()],
        root.clone(),
        root.join("vpn-tunnel.log"),
        Some("starting sing-box"),
    );
}

fn wait_until<F: FnMut() -> bool>(ms: u64, mut f: F) -> bool {
    let start = Instant::now();
    while start.elapsed().as_millis() < ms as u128 {
        if f() {
            return true;
        }
        thread::sleep(Duration::from_millis(200));
    }
    false
}

pub fn port_open(port: u16) -> bool {
    let sa = SocketAddr::from(([127, 0, 0, 1], port));
    TcpStream::connect_timeout(&sa, Duration::from_millis(250)).is_ok()
}

/// Локальный mixed-прокси Happ (SOCKS5/HTTP на 127.0.0.1:10808).
const HAPP_LOCAL_PROXY_PORT: u16 = 10808;

#[cfg(target_os = "windows")]
fn happ_per_app_reg_value(name: &str) -> Option<(u32, Vec<u8>)> {
    use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_ANY};
    let sub: Vec<u16> = "Software\\Happ\\OrganizationDefaults\\Preferences\\TunnelSettings\\PerAppProxy"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let val: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        let mut typ: u32 = 0;
        let mut size: u32 = 0;
        let rc = RegGetValueW(
            HKEY_CURRENT_USER,
            sub.as_ptr(),
            val.as_ptr(),
            RRF_RT_ANY,
            &mut typ,
            std::ptr::null_mut(),
            &mut size,
        );
        if rc != 0 || size == 0 {
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        let rc = RegGetValueW(
            HKEY_CURRENT_USER,
            sub.as_ptr(),
            val.as_ptr(),
            RRF_RT_ANY,
            &mut typ,
            buf.as_mut_ptr() as *mut c_void,
            &mut size,
        );
        if rc != 0 {
            return None;
        }
        buf.truncate(size as usize);
        Some((typ, buf))
    }
}

/// Приложения, выбранные пользователем в интерфейсе Happ в режиме «Прокси
/// только для выбранных приложений». Читаем настройку Happ из HKCU, чтобы
/// добавление приложения (например, Discord) в Happ автоматически уводило его
/// через локальный прокси Happ и в WARP-режиме CLIX.
#[cfg(target_os = "windows")]
fn happ_selected_app_names() -> Vec<String> {
    use windows_sys::Win32::System::Registry::{REG_DWORD, REG_SZ};
    let Some((typ, bytes)) = happ_per_app_reg_value("appList") else {
        return Vec::new();
    };
    if typ != 3 {
        // REG_BINARY; другой формат — не рискуем.
        return Vec::new();
    }
    // enabled: REG_SZ "true" (или DWORD != 0)
    let enabled = match happ_per_app_reg_value("enabled") {
        Some((t, b)) if t == REG_SZ => {
            let s: Vec<u16> = b
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .take_while(|&c| c != 0)
                .collect();
            String::from_utf16_lossy(&s).trim().eq_ignore_ascii_case("true")
        }
        Some((t, b)) if t == REG_DWORD && b.len() >= 4 => {
            u32::from_le_bytes([b[0], b[1], b[2], b[3]]) != 0
        }
        _ => false,
    };
    // mode = 2: «Прокси только для выбранных приложений».
    let mode = match happ_per_app_reg_value("mode") {
        Some((t, b)) if t == REG_DWORD && b.len() >= 4 => {
            u32::from_le_bytes([b[0], b[1], b[2], b[3]])
        }
        _ => 0,
    };
    if !enabled || mode != 2 {
        return Vec::new();
    }
    parse_happ_app_list(&bytes)
        .into_iter()
        .filter(|n| !is_reserved_process(n))
        .collect()
}

fn extract_happ_exe_names(text: &str, out: &mut Vec<String>) {
    let chars: Vec<(usize, char)> = text.char_indices().collect();
    let mut i = 0usize;
    while i + 2 < chars.len() {
        let drive = chars[i].1.is_ascii_alphabetic()
            && chars[i + 1].1 == ':'
            && (chars[i + 2].1 == '\\' || chars[i + 2].1 == '/');
        if !drive {
            i += 1;
            continue;
        }
        let mut j = i + 3;
        let mut end = None;
        while j + 3 < chars.len() {
            if chars[j].1 == '.'
                && chars[j + 1].1.eq_ignore_ascii_case(&'e')
                && chars[j + 2].1.eq_ignore_ascii_case(&'x')
                && chars[j + 3].1.eq_ignore_ascii_case(&'e')
            {
                // Если сразу после `.exe` идёт разделитель каталогов или точка — это имя папки.
                let next_continues = chars
                    .get(j + 4)
                    .map(|(_, c)| *c == '\\' || *c == '/' || *c == '.')
                    .unwrap_or(false);
                if !next_continues {
                    let end_byte = chars
                        .get(j + 4)
                        .map(|(b, _)| *b)
                        .unwrap_or(text.len());
                    end = Some((j + 4, end_byte));
                    break;
                }
            }
            j += 1;
        }
        if let Some((next_i, end_byte)) = end {
            let start_byte = chars[i].0;
            let path = &text[start_byte..end_byte];
            if let Some(base) = path.rsplit(['\\', '/']).next() {
                let base = normalize_app_name(base);
                if !base.is_empty() && !out.iter().any(|x| x.eq_ignore_ascii_case(&base)) {
                    out.push(base);
                }
            }
            i = next_i;
        } else {
            i += 1;
        }
    }
}

/// Достаёт имена процессов из значения `appList` реестра Happ (сериализованный
/// Qt QVariant): декодируем UTF-16LE и UTF-16BE, чтобы не портить кириллицу
/// и поддерживать пути с `\` и `/`.
#[cfg(any(target_os = "windows", test))]
fn parse_happ_app_list(bytes: &[u8]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for le in [true, false] {
        let words: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|c| {
                if le {
                    u16::from_le_bytes([c[0], c[1]])
                } else {
                    u16::from_be_bytes([c[0], c[1]])
                }
            })
            .collect();
        let text: String = String::from_utf16_lossy(&words)
            .chars()
            .map(|c| if c.is_control() { '\n' } else { c })
            .collect();
        extract_happ_exe_names(&text, &mut out);
        if !out.is_empty() {
            return out;
        }
    }
    // Фолбэк для чисто ASCII/UTF-8 вкраплений.
    let text = String::from_utf8_lossy(bytes);
    extract_happ_exe_names(&text, &mut out);
    out
}

/// Адрес выбранного WARP endpoint'а, который нужно исключить из маршрутов
/// sing-box TUN, чтобы трафик `tunnel.exe` к кастомному endpoint'у не зациклился.
fn warp_route_excludes() -> Vec<String> {
    let s = load_settings();
    let ep = s.warp_endpoint.trim();
    if ep.parse::<std::net::Ipv4Addr>().is_ok() {
        vec![format!("{}/32", ep)]
    } else {
        Vec::new()
    }
}

/// WARP-конфиг с учётом окружения: если Happ запущен и его локальный прокси
/// слушает 127.0.0.1:10808, приложения, выбранные в Happ («Прокси только для
/// выбранных приложений»), отправляются через Happ, остальной трафик — в WARP.
fn warp_config_auto(apps: &[String], whitelist_mode: bool, bypass_ru: bool) -> String {
    let excludes = warp_route_excludes();
    let happ_port = if port_open(HAPP_LOCAL_PROXY_PORT) {
        Some(HAPP_LOCAL_PROXY_PORT)
    } else {
        None
    };
    if happ_port.is_none() {
        return build_warp_config_full_mode(apps, &excludes, None, whitelist_mode, bypass_ru);
    }
    let mut via_happ: Vec<String> = Vec::new();
    #[cfg(target_os = "windows")]
    for n in happ_selected_app_names() {
        if !is_reserved_process(&n) && !via_happ.iter().any(|x| x.eq_ignore_ascii_case(&n)) {
            via_happ.push(n);
        }
    }
    build_warp_config_with_happ_mode(apps, &excludes, happ_port, &via_happ, whitelist_mode, bypass_ru)
}

fn stop_core_locked() {
    CORE_MODE.store(CORE_MODE_NONE, Ordering::SeqCst);
    clear_control_proxy_cache();
    stop_managed_proc(CoreSlot::VpnTun);
    stop_managed_proc(CoreSlot::WarpTun);
    stop_managed_proc(CoreSlot::WarpSocks);
    kill_our_image(&singbox_bin());
    kill_our_image(&root_path("tunnel.exe"));
    wait_until(5000, || !running_our_singbox() && !running_our_tunnel());
    rotate_logs_if_enabled();
}

fn fail_warp_start_locked(msg: String) -> Result<(), String> {
    stop_core_locked();
    Err(msg)
}

pub fn start_warp() -> Result<(), String> {
    let _core = CORE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    start_warp_locked()
}

fn start_warp_locked() -> Result<(), String> {
    abort_if_shutting_down()?;
    ensure_root_dirs();
    stop_core_locked();
    abort_if_shutting_down()?;
    save_active_server("");
    ensure_warp_config()?;
    abort_if_shutting_down()?;
    let cfg = warp_config_auto(&get_direct_apps(), load_settings().whitelist_mode, ru_bypass());
    try_write_utf8(&warp_config_path(), &cfg)
        .map_err(|e| format!("sing-box\\config.json: {}", e))?;
    if shutting_down() {
        return fail_warp_start_locked("приложение завершается".to_string());
    }
    CORE_MODE.store(CORE_MODE_WARP, Ordering::SeqCst);
    clear_control_proxy_cache();
    let tunnel_log = root_path("tunnel-socks.log");
    let tunnel_off = fs::metadata(&tunnel_log).map(|m| m.len()).unwrap_or(0);
    start_warp_socks_proc();
    let socks_ok = wait_until(9000, || {
        shutting_down() || (running_our_tunnel() && port_open(1080))
    });
    if let Err(e) = abort_if_shutting_down() {
        return fail_warp_start_locked(e);
    }
    if !socks_ok {
        let tail = read_log_since(&tunnel_log, tunnel_off);
        let reason = core_failure_reason(&tail)
            .unwrap_or_else(|| "WARP не поднял SOCKS 127.0.0.1:1080: см. tunnel-socks.log".into());
        return fail_warp_start_locked(format!("WARP: {}", reason));
    }
    let sb_log = root_path(r"sing-box\sing-box.log");
    let sb_off = fs::metadata(&sb_log).map(|m| m.len()).unwrap_or(0);
    start_warp_tun_proc();
    let tun_ok = wait_until(9000, || shutting_down() || running_our_singbox());
    if let Err(e) = abort_if_shutting_down() {
        return fail_warp_start_locked(e);
    }
    if !tun_ok {
        let tail = read_log_since(&sb_log, sb_off);
        let reason = core_failure_reason(&tail)
            .unwrap_or_else(|| "sing-box не запустился: см. sing-box\\sing-box.log".into());
        return fail_warp_start_locked(format!("WARP TUN: {}", reason));
    }
    Ok(())
}

fn singbox_bin() -> PathBuf {
    root_path(r"sing-box\sing-box.exe")
}

/// Убрать ANSI-последовательности (sing-box раскрашивает FATAL/ERROR даже
/// при перенаправлении в файл) и управляющие символы.
fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if chars.peek() == Some(&'[') {
                chars.next();
                for n in chars.by_ref() {
                    if ('@'..='~').contains(&n) {
                        break;
                    }
                }
            }
            continue;
        }
        if c == '\r' || (c.is_control() && c != '\n' && c != '\t') {
            continue;
        }
        out.push(c);
    }
    out
}

/// Очистить строку вывода ядра: убрать уровень логгера (`FATAL[0000] `),
/// сжать пробелы и сократить путь к vpn-config.json.
fn clean_core_line(raw: &str) -> String {
    let stripped = strip_ansi(raw);
    let t = stripped.trim();
    let mut rest = t;
    for level in ["FATAL", "ERROR", "WARN", "INFO", "DEBUG", "TRACE"] {
        // Уровень может идти без префикса или после метки времени.
        if let Some(pos) = t.find(level) {
            if pos == 0 || t[..pos].ends_with(' ') || t[..pos].ends_with('\t') {
                let after = &t[pos + level.len()..];
                if after.starts_with('[') {
                    if let Some(end) = after.find(']') {
                        rest = after[end + 1..].trim_start();
                        break;
                    }
                } else if after.starts_with(' ') {
                    rest = after.trim_start();
                    break;
                }
            }
        }
    }
    let mut s = rest.split_whitespace().collect::<Vec<_>>().join(" ");
    if s.is_empty() {
        s = t.split_whitespace().collect::<Vec<_>>().join(" ");
    }
    if let Some(at) = s.find("decode config at ") {
        if let Some(rel) = s[at..].find(": ") {
            s = format!("конфиг: {}", &s[at + rel + 2..]);
        }
    } else if let Some(idx) = s.find("vpn-config.json: ") {
        s = format!("конфиг: {}", &s[idx + "vpn-config.json: ".len()..]);
    }
    const MAX_CHARS: usize = 220;
    if s.chars().count() > MAX_CHARS {
        s = s.chars().take(MAX_CHARS).collect::<String>() + "…";
    }
    s
}

fn has_level_token(t: &str, level: &str) -> bool {
    t.starts_with(level)
        || t.contains(&format!(" {}[", level))
        || t.contains(&format!("\t{}[", level))
}

fn is_core_error_line(clean: &str) -> bool {
    has_level_token(clean, "FATAL")
        || has_level_token(clean, "ERROR")
        || clean.starts_with("panic")
        || clean.contains("panic:")
        || clean.contains("decode config")
        || clean.contains("unknown field")
}

fn is_core_fatal_line(raw: &str) -> bool {
    let clean = strip_ansi(raw);
    let t = clean.trim();
    has_level_token(t, "FATAL") || t.starts_with("panic") || t.contains("panic:")
}

/// Самя понятная причина из вывода/лога ядра: последняя FATAL/ERROR-строка,
/// иначе последняя непустая строка.
fn core_failure_reason(text: &str) -> Option<String> {
    let mut err_line: Option<String> = None;
    let mut any_line: Option<String> = None;
    for raw in text.lines() {
        if raw.trim().is_empty() {
            continue;
        }
        let clean_raw = strip_ansi(raw);
        let clean = clean_core_line(raw);
        if clean.is_empty() {
            continue;
        }
        // Служебная метка обёртки `[дата время] starting sing-box` — не ошибка.
        if clean_raw.trim_start().starts_with('[') && clean_raw.contains("starting sing-box") {
            continue;
        }
        if is_core_error_line(clean_raw.trim()) {
            err_line = Some(clean.clone());
        }
        any_line = Some(clean);
    }
    err_line.or(any_line)
}

/// Причина фатального завершения ядра (FATAL/panic) в тексте лога.
fn core_fatal_reason(text: &str) -> Option<String> {
    let mut found: Option<String> = None;
    for raw in text.lines() {
        if is_core_fatal_line(raw) {
            let clean = clean_core_line(raw);
            if !clean.is_empty() {
                found = Some(clean);
            }
        }
    }
    found
}

/// Новое содержимое лога, дописанное после `offset` (читаем с позиции `Seek`,
/// не загружая весь файл в память).
fn read_log_since(path: &Path, offset: u64) -> String {
    let Ok(mut f) = fs::File::open(path) else {
        return String::new();
    };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let from = if offset <= len { offset } else { 0 };
    if f.seek(SeekFrom::Start(from)).is_err() {
        return String::new();
    }
    let mut bytes = Vec::new();
    // Ограничиваем чтение 1 МБ, чтобы случайно не раздуть память.
    let _ = f.take(1024 * 1024).read_to_end(&mut bytes);
    String::from_utf8_lossy(&bytes).into_owned()
}

/// Проверка конфига ядром (`sing-box check -c`) до запуска: строгий декодер
/// 1.14 сразу скажет, какое поле/транспорт не подходит, вместо бесконечного
/// цикла обёртки и ложного «ПОДКЛЮЧЕНО».
fn check_vpn_config(cfg: &Path) -> Result<(), String> {
    let exe = singbox_bin();
    if !exe.is_file() {
        return Err(format!("не найден sing-box: {}", exe.display()));
    }
    let exe_s = exe.to_string_lossy().into_owned();
    let cfg_s = cfg.to_string_lossy().into_owned();
    let out = run_hidden(&exe_s, &["check", "-c", &cfg_s])
        .map_err(|e| format!("проверка конфига sing-box: {}", e))?;
    if out.status.success() {
        return Ok(());
    }
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let reason = core_failure_reason(&text)
        .unwrap_or_else(|| format!("код возврата {}", out.status.code().unwrap_or(-1)));
    Err(format!("Ошибка конфига sing-box: {}", reason))
}

/// Провалить запуск VPN: погасить ядро/watchdog, сбросить
/// активный сервер и вернуть ошибку с причиной от ядра.
fn fail_vpn_start_locked(msg: String) -> Result<(), String> {
    CORE_MODE.store(CORE_MODE_NONE, Ordering::SeqCst);
    stop_managed_proc(CoreSlot::VpnTun);
    kill_our_image(&singbox_bin());
    let _ = wait_until(3000, || !running_our_singbox());
    save_active_server("");
    rotate_logs_if_enabled();
    Err(msg)
}

/// Один быстрый запрос к Cloudflare trace (без перебора User-Agent'ов, как в
/// `http_get`): возвращает внешний IP или короткую причину ошибки. Нужен для
/// частых повторов проверки сразу после старта TUN.
fn probe_exit_ip(timeout_ms: u32) -> Result<String, String> {
    match winhttp_get(
        "https://www.cloudflare.com/cdn-cgi/trace",
        timeout_ms,
        "v2rayN/6.45",
        &[],
    ) {
        Ok(r) if (200..300).contains(&r.status) => {
            for raw in r.body.lines() {
                if let Some(ip) = raw.trim().strip_prefix("ip=") {
                    if !ip.is_empty() {
                        return Ok(ip.to_string());
                    }
                }
            }
            Err("в ответе нет IP".into())
        }
        Ok(r) => Err(format!("HTTP {}", r.status)),
        Err(e) => {
            let low = e.to_lowercase();
            if low.contains("timeout") || e.contains("12002") || e.contains("12028") {
                Err("таймаут".into())
            } else {
                Err(e)
            }
        }
    }
}

/// После запуска ядра убедиться, что процесс жив и трафик реально пошёл через
/// туннель: внешний IP сменился относительно IP до подключения. При ошибке
/// возвращаем причину от sing-box, а не ложный успех.
fn verify_vpn_tunnel(baseline_ip: &str, log_offset: u64) -> Result<String, String> {
    let log_path = root_path("vpn-tunnel.log");
    let log_rel = "vpn-tunnel.log";
    let deadline = Duration::from_millis(22000);
    let start = Instant::now();
    let mut seen_proc = false;
    let mut alive_since: Option<Instant> = None;
    let mut last_err = String::new();
    loop {
        if shutting_down() {
            return Err("приложение завершается".to_string());
        }
        let new_log = read_log_since(&log_path, log_offset);
        // Ядро не должно писать FATAL (упавший конфиг/сервис): сразу отдаём
        // причину, не дожидаясь таймаута и перезапуска обёрткой.
        if let Some(reason) = core_fatal_reason(&new_log) {
            return Err(format!("sing-box не запустился: {}", reason));
        }
        let alive = running_our_singbox();
        if alive {
            seen_proc = true;
            alive_since.get_or_insert_with(Instant::now);
        } else if seen_proc {
            let msg = match core_failure_reason(&new_log) {
                Some(reason) => format!("sing-box завершился: {}", reason),
                None => "sing-box завершился сразу после запуска: см. vpn-tunnel.log".to_string(),
            };
            return Err(msg);
        }
        // Даём TUN интерфейсу подняться (обычно 1–2 с), затем проверяем IP.
        let settled = alive_since
            .map(|t| t.elapsed() >= Duration::from_millis(900))
            .unwrap_or(false);
        if alive && settled {
            match probe_exit_ip(2500) {
                Ok(ip) if baseline_ip.is_empty() || !ip.eq_ignore_ascii_case(baseline_ip) => {
                    if running_our_singbox() {
                        return Ok(ip);
                    }
                    let nl = read_log_since(&log_path, log_offset);
                    let msg = match core_failure_reason(&nl) {
                        Some(reason) => format!("sing-box завершился: {}", reason),
                        None => "sing-box завершился во время проверки туннеля".to_string(),
                    };
                    return Err(msg);
                }
                Ok(ip) => last_err = format!("внешний IP не изменился ({})", ip),
                Err(err) => {
                    last_err = format!("нет доступа в интернет через туннель ({})", err)
                }
            }
        }
        if start.elapsed() >= deadline {
            break;
        }
        thread::sleep(Duration::from_millis(500));
    }
    let new_log = read_log_since(&log_path, log_offset);
    if let Some(reason) = core_fatal_reason(&new_log) {
        return Err(format!("sing-box не запустился: {}", reason));
    }
    if !running_our_singbox() {
        return Err(format!("sing-box не запустился: см. {}", log_rel));
    }
    if last_err.is_empty() {
        last_err = "туннель не ответил".to_string();
    }
    Err(format!("VPN не подключён: {}", last_err))
}

pub fn start_vpn(server: &VpnServer) -> Result<(), String> {
    let _core = CORE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    start_vpn_locked(server)
}

fn start_vpn_locked(server: &VpnServer) -> Result<(), String> {
    abort_if_shutting_down()?;
    ensure_root_dirs();
    let cfg = build_vpn_config_with_mode(server, &get_direct_apps(), load_settings().whitelist_mode, ru_bypass())?;
    // Проверяем конфиг ядром до остановки текущего туннеля (через уникальный
    // временный файл): при ошибке не рвём WARP и не затираем vpn-config.json.
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let check_cfg = root_path(&format!("vpn-config.check.{}.{}.json", std::process::id(), seq));
    try_write_utf8(&check_cfg, &cfg)
        .map_err(|e| format!("временный конфиг проверки: {}", e))?;
    let check_res = check_vpn_config(&check_cfg);
    let _ = fs::remove_file(&check_cfg);
    check_res?;
    if let Err(e) = abort_if_shutting_down() {
        return Err(e);
    }
    stop_core_locked();
    if let Err(e) = abort_if_shutting_down() {
        return fail_vpn_start_locked(e);
    }
    // Замеряем прямой IP провайдера ПОСЛЕ остановки предыдущего туннеля (быстрый
    // одиночный запрос), чтобы реконнект / hot-reload / переключение протокола
    // на том же VPS не путались с предыдущим VPN-IP.
    let baseline_ip = probe_exit_ip(2500).unwrap_or_default();
    if let Err(e) = abort_if_shutting_down() {
        return fail_vpn_start_locked(e);
    }
    if let Err(e) = try_write_utf8(&vpn_config_path(), &cfg) {
        return fail_vpn_start_locked(format!("vpn-config.json: {}", e));
    }
    save_active_server("");
    let log_offset = fs::metadata(root_path("vpn-tunnel.log"))
        .map(|m| m.len())
        .unwrap_or(0);
    CORE_MODE.store(CORE_MODE_VPN, Ordering::SeqCst);
    clear_control_proxy_cache();
    start_vpn_tun_proc();
    match verify_vpn_tunnel(&baseline_ip, log_offset) {
        Ok(_ip) => {
            if let Err(e) = abort_if_shutting_down() {
                return fail_vpn_start_locked(e);
            }
            save_active_server(&server.name);
            Ok(())
        }
        Err(e) => fail_vpn_start_locked(e),
    }
}

pub fn disconnect_vpn() -> Result<(), String> {
    let _core = CORE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    CORE_MODE.store(CORE_MODE_NONE, Ordering::SeqCst);
    clear_control_proxy_cache();
    stop_managed_proc(CoreSlot::VpnTun);
    kill_our_image(&singbox_bin());
    let _ = wait_until(5000, || !running_our_singbox());
    save_active_server("");
    rotate_logs_if_enabled();
    Ok(())
}

pub fn stop_all() -> Result<(), String> {
    let _core = CORE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    stop_all_locked()
}

fn stop_all_locked() -> Result<(), String> {
    CORE_MODE.store(CORE_MODE_NONE, Ordering::SeqCst);
    clear_control_proxy_cache();
    stop_managed_proc(CoreSlot::VpnTun);
    stop_managed_proc(CoreSlot::WarpTun);
    stop_managed_proc(CoreSlot::WarpSocks);
    kill_our_image(&singbox_bin());
    kill_our_image(&root_path("tunnel.exe"));
    let _ = wait_until(5000, || !running_our_singbox() && !running_our_tunnel());
    save_active_server("");
    rotate_logs_if_enabled();
    Ok(())
}

pub fn ensure_started() {
    ensure_started_inner();
    STARTUP_COMPLETE.store(true, Ordering::SeqCst);
}

fn ensure_started_inner() {
    let _core = CORE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if shutting_down() {
        return;
    }
    // Portable-папку могли перенести — переписываем пути в задачах на текущий
    // каталог (в обычном режиме это no-op, если задачи уже настроены).
    sync_core_tasks();
    if shutting_down() {
        return;
    }
    let vpn_on = task_enabled(VPN_TASK);
    if vpn_on {
        if !running_our_singbox() {
            let active = read_active_server();
            let srv = load_vpn_servers()
                .into_iter()
                .find(|s| s.name.eq_ignore_ascii_case(&active));
            if let Some(s) = srv {
                if let Err(e) = start_vpn_locked(&s) {
                    eprintln!("CLIX: VPN автозапуск: {}", e);
                }
            }
        }
        return;
    }
    let warp_on = task_enabled(SOCKS_TASK) || task_enabled(TUN_TASK);
    if warp_on && !(running_our_tunnel() && port_open(1080) && running_our_singbox()) {
        if let Err(e) = start_warp_locked() {
            eprintln!("CLIX: WARP автозапуск: {}", e);
        }
    }
}

pub fn apply_direct_apps() -> Result<(), String> {
    let _core = CORE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    abort_if_shutting_down()?;
    let apps = get_direct_apps();
    let whitelist = load_settings().whitelist_mode;
    let bypass_ru = ru_bypass();
    try_write_utf8(&warp_config_path(), &warp_config_auto(&apps, whitelist, bypass_ru))
        .map_err(|e| format!("sing-box\\config.json: {}", e))?;
    // Пересобираем vpn-config.json из активного VpnServer (работает и для
    // WireGuard в `endpoints`, где `outbounds[0]` — `direct`); если активный
    // сервер не найден в списке — фолбэк на `outbounds[0]`.
    let active_name = read_active_server();
    let rebuilt_from_active = if !active_name.trim().is_empty() {
        load_vpn_servers()
            .into_iter()
            .find(|s| s.name.eq_ignore_ascii_case(active_name.trim()))
            .and_then(|s| build_vpn_config_with_mode(&s, &apps, whitelist, bypass_ru).ok())
    } else {
        None
    };
    if let Some(cfg) = rebuilt_from_active {
        try_write_utf8(&vpn_config_path(), &cfg)
            .map_err(|e| format!("vpn-config.json: {}", e))?;
    } else if let Ok(text) = fs::read_to_string(vpn_config_path()) {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) {
            if let Some(ob) = v
                .get("outbounds")
                .and_then(|x| x.as_array())
                .and_then(|a| a.first())
            {
                if let Ok(cfg) = build_vpn_config_with_outbound_mode(ob, &apps, whitelist, bypass_ru) {
                    try_write_utf8(&vpn_config_path(), &cfg)
                        .map_err(|e| format!("vpn-config.json: {}", e))?;
                }
            }
        }
    }
    abort_if_shutting_down()?;
    let warp_on = task_enabled(SOCKS_TASK) || task_enabled(TUN_TASK);
    let vpn_on = task_enabled(VPN_TASK);
    if vpn_on {
        clear_control_proxy_cache();
        stop_managed_proc(CoreSlot::VpnTun);
        kill_our_image(&singbox_bin());
        let _ = wait_until(5000, || !running_our_singbox());
        abort_if_shutting_down()?;
        let log_path = root_path("vpn-tunnel.log");
        let log_off = fs::metadata(&log_path).map(|m| m.len()).unwrap_or(0);
        start_vpn_tun_proc();
        let started = wait_until(10000, || shutting_down() || running_our_singbox());
        if shutting_down() {
            stop_managed_proc(CoreSlot::VpnTun);
            CORE_MODE.store(CORE_MODE_NONE, Ordering::SeqCst);
            save_active_server("");
            return Err("приложение завершается".to_string());
        }
        if !started {
            stop_managed_proc(CoreSlot::VpnTun);
            CORE_MODE.store(CORE_MODE_NONE, Ordering::SeqCst);
            save_active_server("");
            let tail = read_log_since(&log_path, log_off);
            let reason = core_failure_reason(&tail)
                .unwrap_or_else(|| "sing-box не перезапустился: см. vpn-tunnel.log".into());
            return Err(format!("Применение исключений: {}", reason));
        }
    } else if warp_on {
        clear_control_proxy_cache();
        stop_managed_proc(CoreSlot::WarpTun);
        kill_our_image(&singbox_bin());
        let _ = wait_until(5000, || !running_our_singbox());
        abort_if_shutting_down()?;
        let log_path = root_path(r"sing-box\sing-box.log");
        let log_off = fs::metadata(&log_path).map(|m| m.len()).unwrap_or(0);
        start_warp_tun_proc();
        let started = wait_until(10000, || shutting_down() || running_our_singbox());
        if shutting_down() {
            stop_managed_proc(CoreSlot::WarpTun);
            stop_managed_proc(CoreSlot::WarpSocks);
            CORE_MODE.store(CORE_MODE_NONE, Ordering::SeqCst);
            return Err("приложение завершается".to_string());
        }
        if !started {
            stop_managed_proc(CoreSlot::WarpTun);
            stop_managed_proc(CoreSlot::WarpSocks);
            CORE_MODE.store(CORE_MODE_NONE, Ordering::SeqCst);
            let tail = read_log_since(&log_path, log_off);
            let reason = core_failure_reason(&tail)
                .unwrap_or_else(|| "sing-box не перезапустился: см. sing-box\\sing-box.log".into());
            return Err(format!("Применение исключений: {}", reason));
        }
    }
    Ok(())
}

#[derive(Clone, Debug)]
pub struct ProcInfo {
    pub pid: u32,
    pub exe: String,
}

pub fn list_processes() -> Vec<ProcInfo> {
    let mut result = Vec::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap.is_null() || snap == INVALID_HANDLE_VALUE {
            return result;
        }
        let mut pe: PROCESSENTRY32W = zeroed();
        pe.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snap, &mut pe) != 0 {
            loop {
                let len = pe
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(pe.szExeFile.len());
                let exe = String::from_utf16_lossy(&pe.szExeFile[..len]);
                result.push(ProcInfo {
                    pid: pe.th32ProcessID,
                    exe,
                });
                if Process32NextW(snap, &mut pe) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
    result
}

fn exe_path(pid: u32) -> Option<String> {
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return None;
        }
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len);
        CloseHandle(h);
        if ok != 0 {
            Some(String::from_utf16_lossy(&buf[..len as usize]))
        } else {
            None
        }
    }
}

unsafe extern "system" fn enum_visible_window(hwnd: HWND, lparam: LPARAM) -> BOOL {
    if IsWindowVisible(hwnd) != 0 && GetWindowTextLengthW(hwnd) > 0 {
        let mut pid: u32 = 0;
        GetWindowThreadProcessId(hwnd, &mut pid);
        if pid != 0 {
            let set = &mut *(lparam as *mut HashSet<u32>);
            set.insert(pid);
        }
    }
    1
}

fn windowed_pids() -> HashSet<u32> {
    let mut set: HashSet<u32> = HashSet::new();
    unsafe {
        EnumWindows(Some(enum_visible_window), &mut set as *mut _ as LPARAM);
    }
    set
}

#[derive(Clone, Debug)]
pub struct AppEntry {
    pub exe: String,
    pub display: String,
    pub path: Option<String>,
}

const SKIP: &[&str] = &[
    "system",
    "idle",
    "registry",
    "memory compression",
    "secure system",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "dwm.exe",
    "fontdrvhost.exe",
    "winlogon.exe",
    "spoolsv.exe",
    "sihost.exe",
    "taskhostw.exe",
    "ctfmon.exe",
    "runtimebroker.exe",
    "searchindexer.exe",
    "searchhost.exe",
    "startmenuexperiencehost.exe",
    "shellexperiencehost.exe",
    "textinputhost.exe",
    "applicationframehost.exe",
    "systemsettings.exe",
    "lockapp.exe",
    "smartscreen.exe",
    "wmiprvse.exe",
    "backgroundtaskhost.exe",
    "conhost.exe",
    "openconsole.exe",
    "dllhost.exe",
    "unsecapp.exe",
    "wudfhost.exe",
    "sppsvc.exe",
    "msmpeng.exe",
    "nissrv.exe",
    "securityhealthservice.exe",
    "securityhealthsystray.exe",
    "gameinputsvc.exe",
    "gameinputredistservice.exe",
    "searchprotocolhost.exe",
    "searchfilterhost.exe",
    "taskmgr.exe",
    "usocoreworker.exe",
    "compattelrunner.exe",
    "backgroundtransferhost.exe",
    "musnotification.exe",
    "widgets.exe",
    "widgetservice.exe",
];

const HINTS: &[&str] = &[
    "discord",
    "telegram",
    "steam",
    "chrome",
    "firefox",
    "msedge",
    "browser",
    "game",
    "launcher",
    "battle",
    "riot",
    "epic",
    "xbox",
    "yandex",
    "opera",
    "zoom",
    "skype",
    "whatsapp",
    "obs",
    "spotify",
    "qbittorrent",
    "utorrent",
    "slack",
    "teams",
    "vlc",
    "cod",
    "bootstrapper",
    "updater",
];

pub fn collect_apps() -> Vec<AppEntry> {
    let saved: Vec<String> = get_direct_apps();
    let procs = list_processes();
    let win_pids = windowed_pids();
    let mut map: HashMap<String, AppEntry> = HashMap::new();
    for s in &saved {
        if is_reserved_process(s) {
            continue;
        }
        map.insert(
            s.clone(),
            AppEntry {
                exe: s.clone(),
                display: s.clone(),
                path: None,
            },
        );
    }
    for p in procs {
        let lower = p.exe.to_lowercase();
        let norm = normalize_app_name(&lower);
        if lower.is_empty()
            || SKIP.contains(&lower.as_str())
            || is_reserved_process(&norm)
        {
            continue;
        }
        let interesting = win_pids.contains(&p.pid)
            || HINTS.iter().any(|h| lower.contains(h))
            || saved.iter().any(|s| s.eq_ignore_ascii_case(&norm));
        if !interesting {
            continue;
        }
        let entry = map.entry(norm.clone()).or_insert_with(|| AppEntry {
            exe: norm.clone(),
            display: p.exe.clone(),
            path: None,
        });
        if entry.path.is_none() {
            entry.path = exe_path(p.pid);
        }
    }
    let mut v: Vec<AppEntry> = map.into_values().collect();
    v.sort_by(|a, b| a.display.to_lowercase().cmp(&b.display.to_lowercase()));
    v
}

struct GdiBitmapGuard(HBITMAP);

impl Drop for GdiBitmapGuard {
    fn drop(&mut self) {
        unsafe {
            if !self.0.is_null() {
                DeleteObject(self.0 as HGDIOBJ);
            }
        }
    }
}

struct ComGuard(bool);
impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.0 {
            unsafe {
                CoUninitialize();
            }
        }
    }
}

#[repr(C)]
#[allow(non_snake_case)]
struct OpenFileNameW {
    lStructSize: u32,
    hwndOwner: *mut std::ffi::c_void,
    hInstance: *mut std::ffi::c_void,
    lpstrFilter: *const u16,
    lpstrCustomFilter: *mut u16,
    nMaxCustFilter: u32,
    nFilterIndex: u32,
    lpstrFile: *mut u16,
    nMaxFile: u32,
    lpstrFileTitle: *mut u16,
    nMaxFileTitle: u32,
    lpstrInitialDir: *const u16,
    lpstrTitle: *const u16,
    Flags: u32,
    nFileOffset: u16,
    nFileExtension: u16,
    lpstrDefExt: *const u16,
    lCustData: isize,
    lpfnHook: *const std::ffi::c_void,
    lpTemplateName: *const u16,
    pvReserved: *mut std::ffi::c_void,
    dwReserved: u32,
    FlagsEx: u32,
}

#[link(name = "comdlg32")]
extern "system" {
    fn GetOpenFileNameW(lpofn: *mut OpenFileNameW) -> i32;
}

/// Открывает нативный системный диалог Windows выбора `*.exe` через
/// `GetOpenFileNameW` (без `powershell.exe` и без новых зависимостей).
/// Вызывать только из фонового потока, чтобы не блокировать UI.
pub fn pick_app_file() -> Option<String> {
    const OFN_HIDEREADONLY: u32 = 0x0000_0004;
    const OFN_NOCHANGEDIR: u32 = 0x0000_0008;
    const OFN_PATHMUSTEXIST: u32 = 0x0000_0800;
    const OFN_FILEMUSTEXIST: u32 = 0x0000_1000;
    const OFN_EXPLORER: u32 = 0x0008_0000;
    const OFN_DONTADDTORECENT: u32 = 0x0200_0000;

    let filter: Vec<u16> = "Приложения (*.exe)\0*.exe\0Все файлы (*.*)\0*.*\0\0"
        .encode_utf16()
        .collect();
    let title: Vec<u16> = "Выберите приложение (*.exe)\0".encode_utf16().collect();
    let init_dir: Vec<u16> = "C:\\Program Files\0".encode_utf16().collect();
    let def_ext: Vec<u16> = "exe\0".encode_utf16().collect();
    let mut file_buf = vec![0u16; 4096];

    unsafe {
        let hr = CoInitializeEx(null_mut(), COINIT_APARTMENTTHREADED as u32);
        let _com = ComGuard(hr == S_OK || hr == S_FALSE);

        let mut ofn: OpenFileNameW = zeroed();
        ofn.lStructSize = std::mem::size_of::<OpenFileNameW>() as u32;
        ofn.hwndOwner = null_mut();
        ofn.lpstrFilter = filter.as_ptr();
        ofn.nFilterIndex = 1;
        ofn.lpstrFile = file_buf.as_mut_ptr();
        ofn.nMaxFile = file_buf.len() as u32;
        ofn.lpstrInitialDir = init_dir.as_ptr();
        ofn.lpstrTitle = title.as_ptr();
        ofn.lpstrDefExt = def_ext.as_ptr();
        ofn.Flags = OFN_EXPLORER
            | OFN_FILEMUSTEXIST
            | OFN_PATHMUSTEXIST
            | OFN_HIDEREADONLY
            | OFN_NOCHANGEDIR
            | OFN_DONTADDTORECENT;

        if GetOpenFileNameW(&mut ofn) != 0 {
            let end = file_buf
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(file_buf.len());
            if end > 0 {
                let path = String::from_utf16_lossy(&file_buf[..end]);
                let trimmed = path.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_string());
                }
            }
        }
    }
    None
}

pub fn file_icon_rgba(path: &str) -> Option<(u32, u32, Vec<u8>)> {
    let wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        // SHGetFileInfoW требует инициализации COM на вызывающем потоке.
        let hr = CoInitializeEx(null_mut(), COINIT_APARTMENTTHREADED as u32);
        let _com = ComGuard(hr == S_OK || hr == S_FALSE);
        let mut shfi: SHFILEINFOW = zeroed();
        let r = SHGetFileInfoW(
            wide.as_ptr(),
            0,
            &mut shfi,
            size_of::<SHFILEINFOW>() as u32,
            SHGFI_ICON | SHGFI_LARGEICON,
        );
        if r == 0 || shfi.hIcon.is_null() {
            return None;
        }
        let res = hicon_to_rgba(shfi.hIcon);
        DestroyIcon(shfi.hIcon);
        res
    }
}

fn hicon_to_rgba(hicon: HICON) -> Option<(u32, u32, Vec<u8>)> {
    unsafe {
        let mut ii: ICONINFO = zeroed();
        if GetIconInfo(hicon, &mut ii) == 0 {
            return None;
        }
        let _mask_guard = GdiBitmapGuard(ii.hbmMask);
        if ii.hbmColor.is_null() {
            return None;
        }
        let _color_guard = GdiBitmapGuard(ii.hbmColor);
        let mut bmp: BITMAP = zeroed();
        if GetObjectW(
            ii.hbmColor,
            size_of::<BITMAP>() as i32,
            &mut bmp as *mut _ as *mut c_void,
        ) == 0
        {
            return None;
        }
        if bmp.bmWidth <= 0 || bmp.bmHeight <= 0 || bmp.bmWidth > 512 || bmp.bmHeight > 512 {
            return None;
        }
        let w = bmp.bmWidth;
        let h = bmp.bmHeight;
        let buf_len = (w as usize).checked_mul(h as usize)?.checked_mul(4)?;
        let hdc = GetDC(null_mut());
        if hdc.is_null() {
            return None;
        }
        let memdc = CreateCompatibleDC(hdc);
        if memdc.is_null() {
            ReleaseDC(null_mut(), hdc);
            return None;
        }
        // По контракту Win32 GetDIBits битмап НЕ должен быть выбран в DC.
        let mut bi: BITMAPINFO = zeroed();
        bi.bmiHeader.biSize = size_of::<BITMAPINFOHEADER>() as u32;
        bi.bmiHeader.biWidth = w;
        bi.bmiHeader.biHeight = -h;
        bi.bmiHeader.biPlanes = 1;
        bi.bmiHeader.biBitCount = 32;
        bi.bmiHeader.biCompression = BI_RGB;
        let mut buf = vec![0u8; buf_len];
        let lines = GetDIBits(
            memdc,
            ii.hbmColor,
            0,
            h as u32,
            buf.as_mut_ptr() as *mut c_void,
            &mut bi,
            DIB_RGB_COLORS,
        );
        let mut has_alpha = false;
        if lines > 0 {
            for px in buf.chunks_exact_mut(4) {
                px.swap(0, 2);
                if px[3] != 0 {
                    has_alpha = true;
                }
            }
            if !has_alpha {
                // Legacy-иконки без альфа-канала хранят прозрачность в `hbmMask`
                // (белый пиксель в маске = прозрачный, чёрный = непрозрачный).
                let mut mask_applied = false;
                if !ii.hbmMask.is_null() {
                    let mut mask_buf = vec![0u8; buf_len];
                    let mlines = GetDIBits(
                        memdc,
                        ii.hbmMask,
                        0,
                        h as u32,
                        mask_buf.as_mut_ptr() as *mut c_void,
                        &mut bi,
                        DIB_RGB_COLORS,
                    );
                    if mlines > 0 {
                        for (px, mpx) in buf.chunks_exact_mut(4).zip(mask_buf.chunks_exact(4)) {
                            px[3] = if mpx[0] > 127 { 0 } else { 255 };
                        }
                        mask_applied = true;
                    }
                }
                if !mask_applied {
                    for px in buf.chunks_exact_mut(4) {
                        px[3] = 255;
                    }
                }
            }
        }
        DeleteDC(memdc);
        ReleaseDC(null_mut(), hdc);
        if lines == 0 {
            return None;
        }
        Some((w as u32, h as u32, buf))
    }
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn parse_http_url(url: &str) -> Option<(bool, String, u16, String)> {
    let url = url.trim();
    let (https, rest) = if url.len() >= 8 && url.as_bytes()[..8].eq_ignore_ascii_case(b"https://") {
        (true, &url[8..])
    } else if url.len() >= 7 && url.as_bytes()[..7].eq_ignore_ascii_case(b"http://") {
        (false, &url[7..])
    } else {
        return None;
    };
    let rest = rest.split('#').next().unwrap_or(rest);
    let (authority, pathpart) = match rest.find(|c| c == '/' || c == '?') {
        Some(i) => {
            let tail = &rest[i..];
            if tail.starts_with('?') {
                (&rest[..i], format!("/{}", tail))
            } else {
                (&rest[..i], tail.to_string())
            }
        }
        None => (rest, "/".to_string()),
    };
    let hostport = authority.rsplit('@').next().unwrap_or(authority).trim();
    if hostport.is_empty() {
        return None;
    }
    let default_port = if https { 443 } else { 80 };
    let (host, port) = if let Some(after_open) = hostport.strip_prefix('[') {
        let close = after_open.find(']')?;
        let h = after_open[..close].trim();
        if h.is_empty() {
            return None;
        }
        let after = &after_open[close + 1..];
        let p = if after.is_empty() {
            default_port
        } else if let Some(ps) = after.strip_prefix(':') {
            ps.parse::<u16>().ok().filter(|v| *v > 0)?
        } else {
            return None;
        };
        (format!("[{}]", h), p)
    } else if let Some((h, p)) = hostport.rsplit_once(':') {
        let h = h.trim();
        if h.is_empty() {
            return None;
        }
        let port = p.parse::<u16>().ok().filter(|v| *v > 0)?;
        (h.to_string(), port)
    } else {
        (hostport.to_string(), default_port)
    };
    let path = if pathpart.is_empty() {
        "/".to_string()
    } else {
        pathpart
    };
    Some((https, host, port, path))
}

fn winhttp_query_header(req: *mut c_void, name: &str) -> Option<String> {
    let wname = to_wide(name);
    let mut len: u32 = 0;
    unsafe {
        WinHttpQueryHeaders(
            req,
            WINHTTP_QUERY_CUSTOM,
            wname.as_ptr(),
            null_mut(),
            &mut len,
            null_mut(),
        );
    }
    if len == 0 {
        return None;
    }
    let mut buf = vec![0u16; ((len as usize) + 1) / 2 + 1];
    let mut idx: u32 = 0;
    let ok = unsafe {
        WinHttpQueryHeaders(
            req,
            WINHTTP_QUERY_CUSTOM,
            wname.as_ptr(),
            buf.as_mut_ptr() as *mut c_void,
            &mut len,
            &mut idx,
        )
    };
    if ok == 0 {
        return None;
    }
    let n = ((len as usize) / 2).min(buf.len());
    let s = String::from_utf16_lossy(&buf[..n]);
    let s = s
        .trim_matches(|c: char| c == '\0' || c.is_whitespace())
        .to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

struct HttpFetch {
    body: String,
    profile_title: Option<String>,
    announce: Option<String>,
    profile_update_interval: Option<u64>,
    userinfo: Option<SubscriptionUserinfo>,
    status: u16,
    headers: String,
}

fn winhttp_query_wide(req: *mut c_void, level: u32, name: &str) -> Option<String> {
    let wname = to_wide(name);
    let mut len: u32 = 0;
    unsafe {
        WinHttpQueryHeaders(
            req,
            level,
            wname.as_ptr(),
            null_mut(),
            &mut len,
            null_mut(),
        );
    }
    if len == 0 {
        return None;
    }
    let mut buf = vec![0u16; ((len as usize) + 1) / 2 + 1];
    let mut idx: u32 = 0;
    let ok = unsafe {
        WinHttpQueryHeaders(
            req,
            level,
            wname.as_ptr(),
            buf.as_mut_ptr() as *mut c_void,
            &mut len,
            &mut idx,
        )
    };
    if ok == 0 {
        return None;
    }
    let n = ((len as usize) / 2).min(buf.len());
    let s = String::from_utf16_lossy(&buf[..n]);
    let s = s.trim_matches('\0').to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn winhttp_status(req: *mut c_void) -> u16 {
    let mut status: u32 = 0;
    let mut len = size_of::<u32>() as u32;
    let ok = unsafe {
        WinHttpQueryHeaders(
            req,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            null(),
            &mut status as *mut u32 as *mut c_void,
            &mut len,
            null_mut(),
        )
    };
    if ok == 0 || status > u16::MAX as u32 {
        0
    } else {
        status as u16
    }
}

/// Короткое понятное описание ошибки WinHTTP с числовым кодом: без
/// внутренних имён Win32-функций.
fn winhttp_error_text(_phase: &str, code: u32) -> String {
    let reason = match code {
        12002 => "Таймаут ожидания ответа",
        12007 => "Не удалось разрешить домен",
        12017 => "Операция отменена",
        12028 => "Истёк таймаут запроса",
        12029 => "Нет соединения с сервером",
        12030 => "Соединение с сервером прервано",
        12037 => "Истёк срок действия сертификата сервера",
        12175 => "Ошибка TLS-соединения",
        _ => "Сетевая ошибка",
    };
    format!("{} (код {})", reason, code)
}

fn winhttp_get(
    url: &str,
    timeout_ms: u32,
    user_agent: &str,
    headers: &[(String, String)],
) -> Result<HttpFetch, String> {
    winhttp_get_via(url, timeout_ms, user_agent, headers, None, None)
}

/// RAII-обёртка над `HINTERNET` WinHTTP: гарантированно вызывает `WinHttpCloseHandle`.
struct WinHttpHandle(*mut c_void);

impl Drop for WinHttpHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                WinHttpCloseHandle(self.0);
            }
        }
    }
}

/// `winhttp_get` с опциональным именованным прокси (`127.0.0.1:<порт>`) и
/// Basic-аутентификацией прокси (`control-in`).
fn winhttp_get_via(
    url: &str,
    timeout_ms: u32,
    user_agent: &str,
    headers: &[(String, String)],
    proxy: Option<&str>,
    proxy_auth: Option<(&str, &str)>,
) -> Result<HttpFetch, String> {
    let (https, host, port, path) =
        parse_http_url(url).ok_or_else(|| "неверный URL".to_string())?;
    unsafe {
        let agent = to_wide(user_agent);
        let proxy_w = proxy.map(to_wide);
        let (access_type, proxy_ptr) = match proxy_w.as_ref() {
            Some(p) => (WINHTTP_ACCESS_TYPE_NAMED_PROXY, p.as_ptr()),
            None => (WINHTTP_ACCESS_TYPE_NO_PROXY, null()),
        };
        let session = WinHttpHandle(WinHttpOpen(agent.as_ptr(), access_type, proxy_ptr, null(), 0));
        if session.0.is_null() {
            return Err(winhttp_error_text("WinHttpOpen", GetLastError()));
        }
        let t = timeout_ms as i32;
        WinHttpSetTimeouts(session.0, t, t, t, t);
        // Разрешаем редиректы (в т.ч. HTTP→HTTPS), но запрещаем downgrade HTTPS→HTTP,
        // чтобы Authorization и X-HWID не утекли в открытом виде.
        let redirect_policy: u32 = WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP;
        WinHttpSetOption(
            session.0,
            WINHTTP_OPTION_REDIRECT_POLICY,
            &redirect_policy as *const u32 as *const c_void,
            size_of::<u32>() as u32,
        );
        let max_redirects: u32 = 10;
        WinHttpSetOption(
            session.0,
            WINHTTP_OPTION_MAX_HTTP_AUTOMATIC_REDIRECTS,
            &max_redirects as *const u32 as *const c_void,
            size_of::<u32>() as u32,
        );
        let hostw = to_wide(&host);
        let conn = WinHttpHandle(WinHttpConnect(session.0, hostw.as_ptr(), port, 0));
        if conn.0.is_null() {
            return Err(winhttp_error_text("WinHttpConnect", GetLastError()));
        }
        let verb = to_wide("GET");
        let pathw = to_wide(&path);
        let flags = if https { WINHTTP_FLAG_SECURE } else { 0 };
        let req = WinHttpHandle(WinHttpOpenRequest(
            conn.0,
            verb.as_ptr(),
            pathw.as_ptr(),
            null(),
            null(),
            null(),
            flags,
        ));
        if req.0.is_null() {
            return Err(winhttp_error_text("WinHttpOpenRequest", GetLastError()));
        }
        let req = req.0;
        if let Some((user, pass)) = proxy_auth {
            let uw = to_wide(user);
            let pw = to_wide(pass);
            let _ = WinHttpSetCredentials(
                req,
                WINHTTP_AUTH_TARGET_PROXY,
                WINHTTP_AUTH_SCHEME_BASIC,
                uw.as_ptr(),
                pw.as_ptr(),
                null_mut(),
            );
        }
        if !headers.is_empty() {
            let mut block = String::new();
            for (k, v) in headers {
                let clean_v: String = v.chars().filter(|c| !c.is_control()).collect();
                block.push_str(&format!("{}: {}\r\n", k, clean_v));
            }
            let hw = to_wide(&block);
            WinHttpAddRequestHeaders(
                req,
                hw.as_ptr(),
                u32::MAX,
                WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE,
            );
        }
        let mut result: Result<HttpFetch, String> = Err("Запрос не удался".into());
        let mut received = false;
        let mut net_err: Option<String> = None;
        for attempt in 0..2 {
            let sent = WinHttpSendRequest(req, null(), 0, null_mut(), 0, 0, 0) != 0;
            if sent {
                if WinHttpReceiveResponse(req, null_mut()) != 0 {
                    // WinHTTP для HTTPS CONNECT через локальный прокси с Basic-auth
                    // может вернуть 407 на первой попытке и ожидать повтор после
                    // WinHttpSetCredentials.
                    if attempt == 0 && winhttp_status(req) == 407 {
                        if let Some((user, pass)) = proxy_auth {
                            let uw = to_wide(user);
                            let pw = to_wide(pass);
                            let _ = WinHttpSetCredentials(
                                req,
                                WINHTTP_AUTH_TARGET_PROXY,
                                WINHTTP_AUTH_SCHEME_BASIC,
                                uw.as_ptr(),
                                pw.as_ptr(),
                                null_mut(),
                            );
                            continue;
                        }
                    }
                    received = true;
                    break;
                } else {
                    let code = GetLastError();
                    net_err = Some(winhttp_error_text("WinHttpReceiveResponse", code));
                    break;
                }
            } else {
                let code = GetLastError();
                net_err = Some(winhttp_error_text("WinHttpSendRequest", code));
                break;
            }
        }
        if received {
            let mut data: Vec<u8> = Vec::new();
            let mut buf = [0u8; 8192];
            let mut read_err: Option<String> = None;
            loop {
                let mut avail: u32 = 0;
                if WinHttpQueryDataAvailable(req, &mut avail) == 0 {
                    read_err = Some(winhttp_error_text(
                        "WinHttpQueryDataAvailable",
                        GetLastError(),
                    ));
                    break;
                }
                if avail == 0 {
                    break;
                }
                let want = avail.min(buf.len() as u32);
                let mut read: u32 = 0;
                if WinHttpReadData(req, buf.as_mut_ptr() as *mut c_void, want, &mut read) == 0 {
                    read_err = Some(winhttp_error_text("WinHttpReadData", GetLastError()));
                    break;
                }
                if read == 0 {
                    break;
                }
                data.extend_from_slice(&buf[..read as usize]);
                if data.len() > 8 * 1024 * 1024 {
                    read_err = Some("ответ сервера превышает 8 МБ".into());
                    break;
                }
            }
            if let Some(err) = read_err {
                result = Err(err);
            } else {
                let profile_title = winhttp_query_header(req, "profile-title")
                    .and_then(|raw| crate::vpn::decode_profile_title(&raw));
                let announce = winhttp_query_header(req, "announce")
                    .and_then(|raw| subscription::decode_text_header(&raw));
                let profile_update_interval = winhttp_query_header(req, "profile-update-interval")
                    .and_then(|raw| subscription::parse_profile_update_interval(&raw));
                let userinfo = winhttp_query_header(req, "subscription-userinfo")
                    .and_then(|raw| crate::vpn::parse_subscription_userinfo(&raw));
                let status = winhttp_status(req);
                let raw_headers =
                    winhttp_query_wide(req, WINHTTP_QUERY_RAW_HEADERS_CRLF, "").unwrap_or_default();
                result = Ok(HttpFetch {
                    body: String::from_utf8_lossy(&data).into_owned(),
                    profile_title,
                    announce,
                    profile_update_interval,
                    userinfo,
                    status,
                    headers: raw_headers,
                });
            }
        } else if let Some(err) = net_err {
            result = Err(err);
        }
        result
    }
}

/// Порт и учётные данные локального mixed-прокси `control-in` из активного
/// конфига нашего запущенного `sing-box.exe`. Если наш `sing-box` не запущен,
/// возвращает `None`, чтобы не отправить токен постороннему локальному процессу,
/// занявшему старый эфемерный порт.
fn control_proxy_endpoint() -> Option<(u16, Option<(String, String)>)> {
    if !running_our_singbox() {
        return None;
    }
    let path = if task_enabled(VPN_TASK) {
        vpn_config_path()
    } else if task_enabled(TUN_TASK) || task_enabled(SOCKS_TASK) {
        warp_config_path()
    } else {
        return None;
    };
    let text = fs::read_to_string(&path).ok()?;
    let v = serde_json::from_str::<serde_json::Value>(&text).ok()?;
    let inbound = v
        .get("inbounds")
        .and_then(|x| x.as_array())
        .and_then(|a| {
            a.iter()
                .find(|i| i.get("tag").and_then(|t| t.as_str()) == Some(CONTROL_INBOUND_TAG))
        })?;
    let port = inbound
        .get("listen_port")
        .and_then(|p| p.as_u64())
        .and_then(|p| u16::try_from(p).ok())?;
    if !port_open(port) {
        return None;
    }
    let auth = inbound
        .get("users")
        .and_then(|u| u.as_array())
        .and_then(|a| a.first())
        .and_then(|u| {
            let user = u.get("username")?.as_str()?.to_string();
            let pass = u.get("password")?.as_str()?.to_string();
            Some((user, pass))
        });
    Some((port, auth))
}

fn fetch_subscription_via(
    url: &str,
    timeout_ms: u32,
    headers: &[(String, String)],
    proxy: Option<&str>,
    proxy_auth: Option<(&str, &str)>,
) -> Result<SubscriptionFetch, SubscriptionError> {
    let mut last_err: Option<SubscriptionError> = None;
    let mut saw_html = false;
    let mut html_status = 0u16;
    for ua in subscription::SUBSCRIPTION_USER_AGENTS {
        match winhttp_get_via(url, timeout_ms, ua, headers, proxy, proxy_auth) {
            Ok(r) => {
                if subscription::is_hwid_limit_response(r.status, &r.headers, &r.body) {
                    return Err(subscription::hwid_limit_error(r.status, &r.body));
                }
                if (200..300).contains(&r.status) {
                    if subscription::looks_like_html(&r.body) {
                        saw_html = true;
                        html_status = r.status;
                        continue;
                    }
                    if r.body.trim().is_empty() {
                        last_err = Some(SubscriptionError::network("сервер вернул пустой ответ"));
                        continue;
                    }
                    let fetch = SubscriptionFetch {
                        body: r.body,
                        profile_title: r.profile_title,
                        announce: r.announce,
                        profile_update_interval: r.profile_update_interval,
                        userinfo: r.userinfo,
                    };
                    subscription::persist_fetch_meta(&fetch);
                    return Ok(fetch);
                }
                last_err = Some(SubscriptionError::http_status(r.status, &r.body));
            }
            Err(e) => last_err = Some(SubscriptionError::network(e)),
        }
    }
    if saw_html {
        Err(SubscriptionError::html_stub(html_status))
    } else {
        Err(last_err.unwrap_or_else(|| SubscriptionError::network("подписка недоступна")))
    }
}

pub fn http_get_subscription(
    url: &str,
    timeout_ms: u32,
) -> Result<SubscriptionFetch, SubscriptionError> {
    let url = url.trim();
    if parse_http_url(url).is_none() {
        return Err(SubscriptionError::invalid_url());
    }
    let token = load_settings().subscription_token;
    let headers = subscription::subscription_headers(&token);
    if let Some((port, auth)) = control_proxy_endpoint() {
        let proxy = format!("127.0.0.1:{}", port);
        let auth_ref = auth.as_ref().map(|(u, p)| (u.as_str(), p.as_str()));
        match fetch_subscription_via(url, timeout_ms, &headers, Some(&proxy), auth_ref) {
            Ok(f) => return Ok(f),
            Err(e) if e.kind == SubscriptionErrorKind::Network || e.status == Some(407) => {}
            Err(e) => return Err(e),
        }
    }
    fetch_subscription_via(url, timeout_ms, &headers, None, None)
}

type ControlProxyInfo = (u16, Option<(String, String)>);

fn control_proxy_cache() -> &'static Mutex<Option<(Instant, Option<ControlProxyInfo>)>> {
    static CACHE: OnceLock<Mutex<Option<(Instant, Option<ControlProxyInfo>)>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(None))
}

fn clear_control_proxy_cache() {
    if let Ok(mut g) = control_proxy_cache().lock() {
        *g = None;
    }
}

fn cached_control_proxy_endpoint() -> Option<ControlProxyInfo> {
    if let Ok(g) = control_proxy_cache().lock() {
        if let Some((at, ref val)) = *g {
            if at.elapsed() < Duration::from_secs(2) {
                return val.clone();
            }
        }
    }
    let fresh = control_proxy_endpoint();
    if let Ok(mut g) = control_proxy_cache().lock() {
        *g = Some((Instant::now(), fresh.clone()));
    }
    fresh
}

/// Пинг через управляющий SOCKS5-прокси `control-in` (`control-direct`, в обход
/// TUN): локальный TCP-стек `singbox-tun` иначе мгновенно отвечает SYN-ACK и
/// все серверы показывают ложные `1ms`. HTTP `CONNECT` на `mixed` в sing-box
/// тоже отвечает `200 Connection established` оптимистично до dial, тогда как
/// SOCKS5 `CONNECT` ждёт реального TCP-рукопожатия и возвращает `0x05 0x00`
/// только после успешного подключения к удалённому серверу.
fn ping_via_socks5(
    proxy_port: u16,
    auth: Option<(&str, &str)>,
    host: &str,
    port: u16,
    timeout_ms: u64,
) -> Option<i32> {
    let host = host.trim().trim_start_matches('[').trim_end_matches(']');
    if host.is_empty()
        || port == 0
        || host.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Some(-1);
    }
    let sa = SocketAddr::from(([127, 0, 0, 1], proxy_port));
    let mut stream = TcpStream::connect_timeout(&sa, Duration::from_millis(300)).ok()?;
    let to = Duration::from_millis(timeout_ms.max(200));
    let _ = stream.set_read_timeout(Some(to));
    let _ = stream.set_write_timeout(Some(to));
    let _ = stream.set_nodelay(true);

    // 1. SOCKS5 greeting (RFC 1928)
    let auth_valid = auth.filter(|(u, p)| u.len() <= 255 && p.len() <= 255);
    let greeting: &[u8] = if auth_valid.is_some() {
        &[0x05, 0x02, 0x00, 0x02]
    } else {
        &[0x05, 0x01, 0x00]
    };
    if stream.write_all(greeting).is_err() {
        return Some(-1);
    }
    let mut method_resp = [0u8; 2];
    if stream.read_exact(&mut method_resp).is_err() || method_resp[0] != 0x05 {
        return Some(-1);
    }
    match method_resp[1] {
        0x00 => {}
        0x02 => {
            // 2. Username/password auth (RFC 1929)
            let Some((user, pass)) = auth_valid else {
                return Some(-1);
            };
            let mut auth_req = Vec::with_capacity(3 + user.len() + pass.len());
            auth_req.push(0x01);
            auth_req.push(user.len() as u8);
            auth_req.extend_from_slice(user.as_bytes());
            auth_req.push(pass.len() as u8);
            auth_req.extend_from_slice(pass.as_bytes());
            if stream.write_all(&auth_req).is_err() {
                return Some(-1);
            }
            let mut auth_resp = [0u8; 2];
            if stream.read_exact(&mut auth_resp).is_err()
                || auth_resp[0] != 0x01
                || auth_resp[1] != 0x00
            {
                return Some(-1);
            }
        }
        _ => return Some(-1),
    }

    // 3. SOCKS5 CONNECT request
    let mut req = Vec::with_capacity(7 + host.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00]);
    if let Ok(v4) = host.parse::<std::net::Ipv4Addr>() {
        req.push(0x01);
        req.extend_from_slice(&v4.octets());
    } else if let Ok(v6) = host.parse::<std::net::Ipv6Addr>() {
        req.push(0x04);
        req.extend_from_slice(&v6.octets());
    } else {
        let hb = host.as_bytes();
        if hb.len() > 255 {
            return Some(-1);
        }
        req.push(0x03);
        req.push(hb.len() as u8);
        req.extend_from_slice(hb);
    }
    req.extend_from_slice(&port.to_be_bytes());

    let t0 = Instant::now();
    if stream.write_all(&req).is_err() {
        return Some(-1);
    }
    let mut hdr = [0u8; 4];
    if stream.read_exact(&mut hdr).is_err() {
        return Some(-1);
    }
    if hdr[0] == 0x05 && hdr[1] == 0x00 {
        Some(t0.elapsed().as_millis().max(1) as i32)
    } else {
        Some(-1)
    }
}

/// Суммарные счётчики принятых/переданных байт по физическим сетевым
/// интерфейсам (`GetIfTable2`), без loopback, TUN и NDIS-фильтров.
/// В `MIB_IF_ROW2.InterfaceAndOperStatusFlags`:
/// bit 0 (`0x01`) = `HardwareInterface`, bit 1 (`0x02`) = `FilterInterface`,
/// bit 2 (`0x04`) = `ConnectorPresent`.
pub fn read_net_bytes() -> (u64, u64) {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIfTable2, IF_TYPE_SOFTWARE_LOOPBACK, IF_TYPE_TUNNEL, MIB_IF_ROW2,
        MIB_IF_TABLE2,
    };
    const IF_OPER_STATUS_UP: i32 = 1;
    let mut rx = 0u64;
    let mut tx = 0u64;
    unsafe {
        let mut table: *mut MIB_IF_TABLE2 = null_mut();
        if GetIfTable2(&mut table) != 0 || table.is_null() {
            return (0, 0);
        }
        let n = std::ptr::addr_of!((*table).NumEntries).read() as usize;
        let first = std::ptr::addr_of!((*table).Table).cast::<MIB_IF_ROW2>();
        for i in 0..n {
            let row = &*first.add(i);
            if row.Type == IF_TYPE_SOFTWARE_LOOPBACK || row.Type == IF_TYPE_TUNNEL {
                continue;
            }
            if row.OperStatus != IF_OPER_STATUS_UP {
                continue;
            }
            let flags = row.InterfaceAndOperStatusFlags._bitfield;
            let is_hw = (flags & 0x01) != 0;
            let is_filter = (flags & 0x02) != 0;
            if !is_hw || is_filter {
                continue;
            }
            rx = rx.saturating_add(row.InOctets);
            tx = tx.saturating_add(row.OutOctets);
        }
        FreeMibTable(table as *const c_void);
    }
    (rx, tx)
}

/// Индекс физического IPv4-интерфейса с маршрутом по умолчанию (`0.0.0.0/0` и
/// ненулевой шлюз `NextHop != 0.0.0.0`), чтобы обходить сторонние TUN-адаптеры
/// (например, `happ-xray`), отвечающие локальным SYN-ACK за 1ms.
fn physical_default_ipv4_if_index() -> Option<u32> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIfEntry2, GetIpForwardTable2, GetIpInterfaceEntry,
        IF_TYPE_SOFTWARE_LOOPBACK, IF_TYPE_TUNNEL, MIB_IF_ROW2, MIB_IPFORWARD_ROW2,
        MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    const IF_OPER_STATUS_UP: i32 = 1;
    unsafe {
        let mut table: *mut MIB_IPFORWARD_TABLE2 = null_mut();
        if GetIpForwardTable2(AF_INET, &mut table) != 0 || table.is_null() {
            return None;
        }
        let n = std::ptr::addr_of!((*table).NumEntries).read() as usize;
        let first = std::ptr::addr_of!((*table).Table).cast::<MIB_IPFORWARD_ROW2>();
        // Сортируем кандидатов: сначала аппаратные интерфейсы (is_hw && !is_filter),
        // затем по минимальной суммарной метрике (route.Metric + iface.Metric).
        let mut best: Option<(u8, u64, u32)> = None;
        for i in 0..n {
            let row = &*first.add(i);
            if row.DestinationPrefix.PrefixLength != 0 {
                continue;
            }
            if row.DestinationPrefix.Prefix.si_family != AF_INET {
                continue;
            }
            if row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr != 0 {
                continue;
            }
            if row.NextHop.si_family != AF_INET {
                continue;
            }
            // Пропускаем On-link / TUN маршруты с нулевым шлюзом (0.0.0.0).
            if row.NextHop.Ipv4.sin_addr.S_un.S_addr == 0 {
                continue;
            }
            let if_idx = row.InterfaceIndex;
            if if_idx == 0 {
                continue;
            }
            let mut if_row: MIB_IF_ROW2 = zeroed();
            if_row.InterfaceLuid = row.InterfaceLuid;
            if GetIfEntry2(&mut if_row) != 0 {
                continue;
            }
            if if_row.OperStatus != IF_OPER_STATUS_UP {
                continue;
            }
            if if_row.Type == IF_TYPE_SOFTWARE_LOOPBACK || if_row.Type == IF_TYPE_TUNNEL {
                continue;
            }
            // В MIB_IF_ROW2.InterfaceAndOperStatusFlags (netioapi.h):
            // bit 0 (0x01) = HardwareInterface, bit 1 (0x02) = FilterInterface,
            // bit 2 (0x04) = ConnectorPresent.
            let flags = if_row.InterfaceAndOperStatusFlags._bitfield;
            let is_hw = (flags & 0x01) != 0;
            let is_filter = (flags & 0x02) != 0;
            if is_filter {
                continue;
            }
            let mut ip_if: MIB_IPINTERFACE_ROW = zeroed();
            ip_if.Family = AF_INET;
            ip_if.InterfaceLuid = row.InterfaceLuid;
            let iface_metric = if GetIpInterfaceEntry(&mut ip_if) == 0 {
                ip_if.Metric as u64
            } else {
                0
            };
            let total_metric = (row.Metric as u64).saturating_add(iface_metric);
            let tier = if is_hw { 0u8 } else { 1u8 };
            let cand = (tier, total_metric, if_idx);
            if best.map_or(true, |b| (cand.0, cand.1) < (b.0, b.1)) {
                best = Some(cand);
            }
        }
        FreeMibTable(table as *const c_void);
        best.map(|(_, _, idx)| idx)
    }
}

fn cached_physical_default_ipv4_if_index() -> Option<u32> {
    static CACHE: Mutex<Option<(Instant, Option<u32>)>> = Mutex::new(None);
    if let Ok(g) = CACHE.lock() {
        if let Some((at, val)) = *g {
            if at.elapsed() < Duration::from_secs(2) {
                return val;
            }
        }
    }
    let fresh = physical_default_ipv4_if_index();
    if let Ok(mut g) = CACHE.lock() {
        *g = Some((Instant::now(), fresh));
    }
    fresh
}

fn ensure_winsock_ready() -> bool {
    use windows_sys::Win32::Networking::WinSock::{WSAStartup, WSADATA};
    static READY: OnceLock<bool> = OnceLock::new();
    *READY.get_or_init(|| unsafe {
        let mut data: WSADATA = zeroed();
        WSAStartup(0x0202, &mut data) == 0
    })
}

/// Неблокирующий TCP-connect на IPv4 с привязкой к физическому интерфейсу через
/// `IP_UNICAST_IF` (network byte order `if_index.to_be()`).
///
/// Возвращает:
/// - `Ok(ms)` (`ms >= 1`) при успешном рукопожатии;
/// - `Ok(-1)` при таймауте/отказе/недоступности узла на физическом интерфейсе;
/// - `Err(())` только при ошибке инициализации сокета или `setsockopt(IP_UNICAST_IF)`,
///   чтобы вызывающий код безопасно откатился на `TcpStream::connect_timeout`.
fn connect_ipv4_via_interface(
    addr: std::net::SocketAddrV4,
    if_index: u32,
    timeout: Duration,
) -> Result<i32, ()> {
    use windows_sys::Win32::Networking::WinSock::{
        closesocket, connect, getsockopt, ioctlsocket, select, setsockopt, socket,
        WSAGetLastError, AF_INET, FD_SET, FIONBIO, INVALID_SOCKET, IN_ADDR, IN_ADDR_0,
        IPPROTO_IP, IPPROTO_TCP, IP_UNICAST_IF, SOCKADDR, SOCKADDR_IN, SOCKET, SOCK_STREAM,
        SOL_SOCKET, SO_ERROR, TIMEVAL, WSAEINPROGRESS, WSAEWOULDBLOCK,
    };

    struct SocketGuard(SOCKET);
    impl Drop for SocketGuard {
        fn drop(&mut self) {
            unsafe {
                closesocket(self.0);
            }
        }
    }

    if !ensure_winsock_ready() {
        return Err(());
    }
    unsafe {
        let sock = socket(AF_INET as i32, SOCK_STREAM, IPPROTO_TCP);
        if sock == INVALID_SOCKET {
            return Err(());
        }
        let _guard = SocketGuard(sock);

        // WinSock IP_UNICAST_IF ожидает индекс интерфейса в network byte order.
        let if_be: u32 = if_index.to_be();
        if setsockopt(
            sock,
            IPPROTO_IP,
            IP_UNICAST_IF,
            (&if_be as *const u32).cast::<u8>(),
            size_of::<u32>() as i32,
        ) != 0
        {
            return Err(());
        }

        let mut nonblocking: u32 = 1;
        if ioctlsocket(sock, FIONBIO, &mut nonblocking) != 0 {
            return Err(());
        }

        let sa = SOCKADDR_IN {
            sin_family: AF_INET,
            sin_port: addr.port().to_be(),
            sin_addr: IN_ADDR {
                S_un: IN_ADDR_0 {
                    S_addr: u32::from_ne_bytes(addr.ip().octets()),
                },
            },
            sin_zero: [0; 8],
        };

        // Замеряем RTT строго после DNS-резолва, непосредственно перед connect.
        let t0 = Instant::now();
        let rc = connect(
            sock,
            (&sa as *const SOCKADDR_IN).cast::<SOCKADDR>(),
            size_of::<SOCKADDR_IN>() as i32,
        );
        if rc == 0 {
            return Ok(t0.elapsed().as_millis().max(1) as i32);
        }
        let err = WSAGetLastError();
        if err != WSAEWOULDBLOCK && err != WSAEINPROGRESS {
            return Ok(-1);
        }

        let mut write_fds: FD_SET = zeroed();
        write_fds.fd_count = 1;
        write_fds.fd_array[0] = sock;
        let mut except_fds: FD_SET = zeroed();
        except_fds.fd_count = 1;
        except_fds.fd_array[0] = sock;
        let tv = TIMEVAL {
            tv_sec: timeout.as_secs().min(i32::MAX as u64) as i32,
            tv_usec: timeout.subsec_micros() as i32,
        };
        let sel = select(0, null_mut(), &mut write_fds, &mut except_fds, &tv);
        if sel <= 0 || except_fds.fd_count > 0 || write_fds.fd_count == 0 {
            return Ok(-1);
        }

        let mut so_err: i32 = 0;
        let mut so_len: i32 = size_of::<i32>() as i32;
        if getsockopt(
            sock,
            SOL_SOCKET,
            SO_ERROR,
            (&mut so_err as *mut i32).cast::<u8>(),
            &mut so_len,
        ) != 0
            || so_err != 0
        {
            return Ok(-1);
        }
        Ok(t0.elapsed().as_millis().max(1) as i32)
    }
}

/// Индекс физического IPv6-интерфейса с маршрутом по умолчанию (`::/0` и
/// ненулевой шлюз `NextHop != ::`), чтобы IPv6-пинг тоже привязывался к WAN.
fn physical_default_ipv6_if_index() -> Option<u32> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIfEntry2, GetIpForwardTable2, GetIpInterfaceEntry,
        IF_TYPE_SOFTWARE_LOOPBACK, IF_TYPE_TUNNEL, MIB_IF_ROW2, MIB_IPFORWARD_ROW2,
        MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET6;

    const IF_OPER_STATUS_UP: i32 = 1;
    unsafe {
        let mut table: *mut MIB_IPFORWARD_TABLE2 = null_mut();
        if GetIpForwardTable2(AF_INET6, &mut table) != 0 || table.is_null() {
            return None;
        }
        let n = std::ptr::addr_of!((*table).NumEntries).read() as usize;
        let first = std::ptr::addr_of!((*table).Table).cast::<MIB_IPFORWARD_ROW2>();
        let mut best: Option<(u8, u64, u32)> = None;
        for i in 0..n {
            let row = &*first.add(i);
            if row.DestinationPrefix.PrefixLength != 0 {
                continue;
            }
            if row.DestinationPrefix.Prefix.si_family != AF_INET6 {
                continue;
            }
            if row.DestinationPrefix.Prefix.Ipv6.sin6_addr.u.Byte != [0u8; 16] {
                continue;
            }
            if row.NextHop.si_family != AF_INET6 {
                continue;
            }
            if row.NextHop.Ipv6.sin6_addr.u.Byte == [0u8; 16] {
                continue;
            }
            let if_idx = row.InterfaceIndex;
            if if_idx == 0 {
                continue;
            }
            let mut if_row: MIB_IF_ROW2 = zeroed();
            if_row.InterfaceLuid = row.InterfaceLuid;
            if GetIfEntry2(&mut if_row) != 0 {
                continue;
            }
            if if_row.OperStatus != IF_OPER_STATUS_UP {
                continue;
            }
            if if_row.Type == IF_TYPE_SOFTWARE_LOOPBACK || if_row.Type == IF_TYPE_TUNNEL {
                continue;
            }
            let flags = if_row.InterfaceAndOperStatusFlags._bitfield;
            let is_hw = (flags & 0x01) != 0;
            let is_filter = (flags & 0x02) != 0;
            if is_filter {
                continue;
            }
            let mut ip_if: MIB_IPINTERFACE_ROW = zeroed();
            ip_if.Family = AF_INET6;
            ip_if.InterfaceLuid = row.InterfaceLuid;
            let iface_metric = if GetIpInterfaceEntry(&mut ip_if) == 0 {
                ip_if.Metric as u64
            } else {
                0
            };
            let total_metric = (row.Metric as u64).saturating_add(iface_metric);
            let tier = if is_hw { 0u8 } else { 1u8 };
            let cand = (tier, total_metric, if_idx);
            if best.map_or(true, |b| (cand.0, cand.1) < (b.0, b.1)) {
                best = Some(cand);
            }
        }
        FreeMibTable(table as *const c_void);
        best.map(|(_, _, idx)| idx)
    }
}

fn cached_physical_default_ipv6_if_index() -> Option<u32> {
    static CACHE: Mutex<Option<(Instant, Option<u32>)>> = Mutex::new(None);
    if let Ok(g) = CACHE.lock() {
        if let Some((at, val)) = *g {
            if at.elapsed() < Duration::from_secs(2) {
                return val;
            }
        }
    }
    let fresh = physical_default_ipv6_if_index();
    if let Ok(mut g) = CACHE.lock() {
        *g = Some((Instant::now(), fresh));
    }
    fresh
}

/// Неблокирующий TCP-connect на IPv6 с привязкой к физическому WAN-интерфейсу
/// через `IPV6_UNICAST_IF` (WinSock ожидает индекс интерфейса в host byte order).
fn connect_ipv6_via_interface(
    addr: std::net::SocketAddrV6,
    if_index: u32,
    timeout: Duration,
) -> Result<i32, ()> {
    use windows_sys::Win32::Networking::WinSock::{
        closesocket, connect, getsockopt, ioctlsocket, select, setsockopt, socket,
        WSAGetLastError, AF_INET6, FD_SET, FIONBIO, INVALID_SOCKET, IN6_ADDR, IN6_ADDR_0,
        IPPROTO_IPV6, IPPROTO_TCP, IPV6_UNICAST_IF, SOCKADDR, SOCKADDR_IN6, SOCKADDR_IN6_0,
        SOCKET, SOCK_STREAM, SOL_SOCKET, SO_ERROR, TIMEVAL, WSAEINPROGRESS, WSAEWOULDBLOCK,
    };

    struct SocketGuard(SOCKET);
    impl Drop for SocketGuard {
        fn drop(&mut self) {
            unsafe {
                closesocket(self.0);
            }
        }
    }

    if !ensure_winsock_ready() {
        return Err(());
    }
    unsafe {
        let sock = socket(AF_INET6 as i32, SOCK_STREAM, IPPROTO_TCP);
        if sock == INVALID_SOCKET {
            return Err(());
        }
        let _guard = SocketGuard(sock);

        // WinSock IPV6_UNICAST_IF ожидает индекс интерфейса в host byte order.
        let if_host: u32 = if_index;
        if setsockopt(
            sock,
            IPPROTO_IPV6,
            IPV6_UNICAST_IF,
            (&if_host as *const u32).cast::<u8>(),
            size_of::<u32>() as i32,
        ) != 0
        {
            return Err(());
        }

        let mut nonblocking: u32 = 1;
        if ioctlsocket(sock, FIONBIO, &mut nonblocking) != 0 {
            return Err(());
        }

        let sa = SOCKADDR_IN6 {
            sin6_family: AF_INET6,
            sin6_port: addr.port().to_be(),
            sin6_flowinfo: addr.flowinfo(),
            sin6_addr: IN6_ADDR {
                u: IN6_ADDR_0 {
                    Byte: addr.ip().octets(),
                },
            },
            Anonymous: SOCKADDR_IN6_0 {
                sin6_scope_id: addr.scope_id(),
            },
        };

        let t0 = Instant::now();
        let rc = connect(
            sock,
            (&sa as *const SOCKADDR_IN6).cast::<SOCKADDR>(),
            size_of::<SOCKADDR_IN6>() as i32,
        );
        if rc == 0 {
            return Ok(t0.elapsed().as_millis().max(1) as i32);
        }
        let err = WSAGetLastError();
        if err != WSAEWOULDBLOCK && err != WSAEINPROGRESS {
            return Ok(-1);
        }

        let mut write_fds: FD_SET = zeroed();
        write_fds.fd_count = 1;
        write_fds.fd_array[0] = sock;
        let mut except_fds: FD_SET = zeroed();
        except_fds.fd_count = 1;
        except_fds.fd_array[0] = sock;
        let tv = TIMEVAL {
            tv_sec: timeout.as_secs().min(i32::MAX as u64) as i32,
            tv_usec: timeout.subsec_micros() as i32,
        };
        let sel = select(0, null_mut(), &mut write_fds, &mut except_fds, &tv);
        if sel <= 0 || except_fds.fd_count > 0 || write_fds.fd_count == 0 {
            return Ok(-1);
        }

        let mut so_err: i32 = 0;
        let mut so_len: i32 = size_of::<i32>() as i32;
        if getsockopt(
            sock,
            SOL_SOCKET,
            SO_ERROR,
            (&mut so_err as *mut i32).cast::<u8>(),
            &mut so_len,
        ) != 0
            || so_err != 0
        {
            return Ok(-1);
        }
        Ok(t0.elapsed().as_millis().max(1) as i32)
    }
}

pub fn ping_server(host: &str, port: u16, timeout_ms: u64) -> i32 {
    let clean_host = host.trim().trim_start_matches('[').trim_end_matches(']');
    if clean_host.is_empty() || port == 0 {
        return -1;
    }
    if let Some((proxy_port, auth)) = cached_control_proxy_endpoint() {
        let auth_ref = auth.as_ref().map(|(u, p)| (u.as_str(), p.as_str()));
        if let Some(ms) = ping_via_socks5(proxy_port, auth_ref, clean_host, port, timeout_ms) {
            return ms;
        }
    }
    let mut addrs = match (clean_host, port).to_socket_addrs() {
        Ok(a) => a.collect::<Vec<_>>(),
        Err(_) => return -1,
    };
    // Засекаем общий бюджет ПОСЛЕ DNS-резолва, чтобы медленный DNS не съедал таймаут TCP.
    let overall_start = Instant::now();
    let overall_budget = Duration::from_millis((timeout_ms * 2).max(1500));
    // Сначала пробуем IPv4, чтобы чёрная дыра по IPv6 не завышала пинг.
    addrs.sort_by_key(|a| if a.is_ipv4() { 0u8 } else { 1u8 });
    let phys_if_v4 = cached_physical_default_ipv4_if_index();
    let phys_if_v6 = cached_physical_default_ipv6_if_index();
    for addr in addrs.into_iter().take(4) {
        let rem = overall_budget.saturating_sub(overall_start.elapsed());
        if rem.is_zero() {
            break;
        }
        let step_to = rem.min(Duration::from_millis(timeout_ms));
        match addr {
            SocketAddr::V4(v4) if !v4.ip().is_loopback() => {
                if let Some(if_idx) = phys_if_v4 {
                    match connect_ipv4_via_interface(v4, if_idx, step_to) {
                        Ok(ms) if ms > 0 => return ms,
                        Ok(_) => continue,
                        Err(()) => {}
                    }
                }
            }
            SocketAddr::V6(v6) if !v6.ip().is_loopback() => {
                if let Some(if_idx6) = phys_if_v6 {
                    match connect_ipv6_via_interface(v6, if_idx6, step_to) {
                        Ok(ms) if ms > 0 => return ms,
                        Ok(_) => continue,
                        Err(()) => {}
                    }
                } else if phys_if_v4.is_some() {
                    // Нет физического IPv6 WAN-шлюза, но есть физический IPv4:
                    // не обходим привязку к WAN через несвязанный connect (иначе TUN даст 1 ms).
                    continue;
                }
            }
            _ => {}
        }
        let t0 = Instant::now();
        if TcpStream::connect_timeout(&addr, step_to).is_ok() {
            return t0.elapsed().as_millis().max(1) as i32;
        }
    }
    -1
}

#[cfg(test)]
pub(crate) static TEST_ROOT_LOCK: Mutex<()> = Mutex::new(());

#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    pub warp_enabled: bool,
    pub vpn_enabled: bool,
    pub usque_proc: bool,
    pub singbox_proc: bool,
    pub probe_ok: bool,
    pub warp_on: bool,
    pub ip: String,
    pub colo: String,
    pub loc: String,
    pub probe_err: String,
    pub active_vpn_server: String,
    pub last_check: String,
}

pub fn now_hms() -> String {
    unsafe {
        let mut st: SYSTEMTIME = zeroed();
        GetLocalTime(&mut st);
        format!("{:02}:{:02}:{:02}", st.wHour, st.wMinute, st.wSecond)
    }
}

pub fn probe_trace() -> (bool, bool, String, String, String, String) {
    match winhttp_get(
        "https://www.cloudflare.com/cdn-cgi/trace",
        3500,
        "v2rayN/6.45",
        &[],
    ) {
        Ok(r) if (200..300).contains(&r.status) && !r.body.trim().is_empty() => {
            let tr = crate::vpn::parse_cloudflare_trace(&r.body);
            (true, tr.warp_on, tr.ip, tr.colo, tr.loc, String::new())
        }
        Ok(r) => (
            false,
            false,
            String::new(),
            String::new(),
            String::new(),
            format!("HTTP {}", r.status),
        ),
        Err(e) => {
            let mut msg = e;
            if msg.to_lowercase().contains("timeout")
                || msg.contains("12002")
                || msg.contains("12028")
            {
                msg = "таймаут".into();
            }
            (
                false,
                false,
                String::new(),
                String::new(),
                String::new(),
                msg,
            )
        }
    }
}

pub fn snapshot(warp_enabled: bool, vpn_enabled: bool) -> Snapshot {
    let usque_proc = running_our_tunnel();
    let singbox_proc = running_our_singbox();
    let (ok, warp_on, ip, colo, loc, err) = probe_trace();
    Snapshot {
        warp_enabled,
        vpn_enabled,
        usque_proc,
        singbox_proc,
        probe_ok: ok,
        warp_on,
        ip,
        colo,
        loc,
        probe_err: err,
        active_vpn_server: read_active_server(),
        last_check: now_hms(),
    }
}

pub struct Shared {
    pub warp_enabled: AtomicBool,
    pub vpn_enabled: AtomicBool,
    pub tray_autostart: AtomicBool,
    pub busy: AtomicBool,
    pub show_requested: AtomicBool,
    pub window_hidden: AtomicBool,
    pub snap_epoch: AtomicU64,
}

impl Shared {
    pub fn new() -> Arc<Self> {
        let we = task_enabled(SOCKS_TASK) || task_enabled(TUN_TASK);
        let ve = task_enabled(VPN_TASK);
        let ta = task_enabled(TRAY_TASK);
        Arc::new(Self {
            warp_enabled: AtomicBool::new(we),
            vpn_enabled: AtomicBool::new(ve),
            tray_autostart: AtomicBool::new(ta),
            busy: AtomicBool::new(false),
            show_requested: AtomicBool::new(false),
            window_hidden: AtomicBool::new(false),
            snap_epoch: AtomicU64::new(0),
        })
    }
}

#[cfg(all(test, not(target_os = "linux")))]
mod core_log_tests {
    use super::{clean_core_line, core_failure_reason, core_fatal_reason};

    #[test]
    fn extracts_core_reason_from_fatal_with_ansi_and_path() {
        let raw = "\x1b[31mFATAL\x1b[0m[0000] decode config at C:\\Apps\\Demo\\vpn-config.json: outbounds[0].tls.reality.spider_x: json: unknown field \"spider_x\"\r\n";
        assert_eq!(
            clean_core_line(raw),
            "конфиг: outbounds[0].tls.reality.spider_x: json: unknown field \"spider_x\""
        );
        let reason = core_failure_reason(raw).expect("reason");
        assert_eq!(
            reason,
            "конфиг: outbounds[0].tls.reality.spider_x: json: unknown field \"spider_x\""
        );
        assert!(core_fatal_reason(raw).is_some());
    }

    #[test]
    fn ignores_wrapper_timestamp_and_prefers_error_line() {
        let log = "[12/28/2026 10:00:00.00] starting sing-box\r\n\
                   \x1b[33mWARN\x1b[0m[0000] dns: something\r\n\
                   \x1b[31mFATAL\x1b[0m[0001] start service: CreateTUN: access denied\r\n";
        assert_eq!(
            core_failure_reason(log).as_deref(),
            Some("start service: CreateTUN: access denied")
        );
        // Без FATAL/ERROR остаётся только служебная метка обёртки — причины нет.
        assert!(core_failure_reason("[12/28/2026 10:00:00.00] starting sing-box\r\n").is_none());
    }

    #[test]
    fn fatal_with_timestamp_prefix_is_still_detected() {
        let raw = "2026-12-28 17:00:00 FATAL[0001] start inbound/tun[0]: configure tun interface: access is denied\n";
        assert!(core_fatal_reason(raw).is_some());
        assert_eq!(
            clean_core_line(raw),
            "start inbound/tun[0]: configure tun interface: access is denied"
        );
        assert_eq!(
            core_failure_reason(raw).as_deref(),
            Some("start inbound/tun[0]: configure tun interface: access is denied")
        );
    }

    #[test]
    fn normal_fatal_without_config_path_keeps_message() {
        let raw = "FATAL[0002] start inbound/tun[0]: configure tun interface: access is denied.\n";
        assert_eq!(
            core_fatal_reason(raw).as_deref(),
            Some("start inbound/tun[0]: configure tun interface: access is denied.")
        );
        assert!(core_fatal_reason("INFO[0000] sing-box started\n").is_none());
    }
}

#[cfg(all(test, not(target_os = "linux")))]
mod happ_list_tests {
    use super::parse_happ_app_list;

    #[test]
    fn extracts_exe_names_from_qvariant_registry_blob() {
        // Похожий на реестровый QVariant поток: имена разделены "matchModepath",
        // перед путём может стоять служебный байт ('~'), между буквами — NUL.
        let raw = b"@Variant(matchModepathpathC:\\Apps\\Demo\\app.exematchModepathpathC:\\Apps\\Discord Helper (Crash Handler).exematchModepathpath~C:\\Apps\\Discord.exe)";
        let mut blob = Vec::new();
        for b in raw {
            blob.push(*b);
            blob.push(0);
        }
        let names = parse_happ_app_list(&blob);
        assert_eq!(
            names,
            vec![
                "app.exe".to_string(),
                "discord helper (crash handler).exe".to_string(),
                "discord.exe".to_string(),
            ]
        );
    }

    #[test]
    fn validates_sni_url_xml_and_happ_forward_slashes() {
        use super::{parse_http_url, valid_host_like, xml_settings_enabled};
        assert!(valid_host_like("cloudflare.com"));
        assert!(!valid_host_like("-flag"));
        assert!(!valid_host_like("a.com&calc.exe"));
        assert!(!valid_host_like("a..b"));

        let xml_trigger_off = "<Task><Triggers><BootTrigger><Enabled>false</Enabled></BootTrigger></Triggers><Settings><Enabled>true</Enabled></Settings></Task>";
        assert!(xml_settings_enabled(xml_trigger_off));
        let xml_settings_off = "<Task><Triggers><BootTrigger><Enabled>true</Enabled></BootTrigger></Triggers><Settings><Enabled>false</Enabled></Settings></Task>";
        assert!(!xml_settings_enabled(xml_settings_off));

        assert_eq!(
            parse_http_url("HTTPS://user:pass@[2001:db8::1]:8443/sub?x=1"),
            Some((true, "[2001:db8::1]".into(), 8443, "/sub?x=1".into()))
        );
        assert_eq!(
            parse_http_url("https://[::1]/sub"),
            Some((true, "[::1]".into(), 443, "/sub".into()))
        );
        assert!(parse_http_url("https:///path").is_none());

        // Forward-slash Qt path and folder containing `.exe` in its name.
        let qt = "C:/Apps/my.exe.dir/RealApp.exe";
        let mut blob = Vec::new();
        for u in qt.encode_utf16() {
            blob.extend_from_slice(&u.to_le_bytes());
        }
        assert_eq!(parse_happ_app_list(&blob), vec!["realapp.exe".to_string()]);
    }

    #[test]
    fn ping_via_socks5_handles_success_auth_and_failure() {
        use super::ping_via_socks5;
        use std::io::{Read, Write};
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            for rep_code in [0x00u8, 0x01u8] {
                let (mut s, _) = listener.accept().unwrap();
                let mut g = [0u8; 4];
                s.read_exact(&mut g).unwrap();
                assert_eq!(g, [0x05, 0x02, 0x00, 0x02]);
                s.write_all(&[0x05, 0x02]).unwrap();

                let mut ah = [0u8; 2];
                s.read_exact(&mut ah).unwrap();
                assert_eq!(ah[0], 0x01);
                let mut user = vec![0u8; ah[1] as usize];
                s.read_exact(&mut user).unwrap();
                assert_eq!(&user, b"clix");
                let mut plen = [0u8; 1];
                s.read_exact(&mut plen).unwrap();
                let mut pass = vec![0u8; plen[0] as usize];
                s.read_exact(&mut pass).unwrap();
                assert_eq!(&pass, b"pass");
                s.write_all(&[0x01, 0x00]).unwrap();

                let mut req_hdr = [0u8; 5];
                s.read_exact(&mut req_hdr).unwrap();
                assert_eq!(&req_hdr[..4], &[0x05, 0x01, 0x00, 0x03]);
                let mut domain = vec![0u8; req_hdr[4] as usize];
                s.read_exact(&mut domain).unwrap();
                assert_eq!(&domain, b"example.com");
                let mut dst_port = [0u8; 2];
                s.read_exact(&mut dst_port).unwrap();
                assert_eq!(u16::from_be_bytes(dst_port), 443);

                std::thread::sleep(std::time::Duration::from_millis(15));
                let _ = s.write_all(&[0x05, rep_code, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
            }
        });
        let ms_ok = ping_via_socks5(port, Some(("clix", "pass")), "example.com", 443, 1500);
        assert!(
            ms_ok.unwrap_or(-1) >= 10,
            "expected real RTT >= 10ms, got {:?}",
            ms_ok
        );
        let ms_bad = ping_via_socks5(port, Some(("clix", "pass")), "example.com", 443, 1500);
        assert_eq!(ms_bad, Some(-1));
        server.join().unwrap();

        // Также проверяем IPv4 ATYP=0x01 без авторизации и отказ авторизации.
        let listener2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let port2 = listener2.local_addr().unwrap().port();
        let server2 = std::thread::spawn(move || {
            // 1) No-auth + IPv4 literal
            let (mut s, _) = listener2.accept().unwrap();
            let mut g = [0u8; 3];
            s.read_exact(&mut g).unwrap();
            assert_eq!(g, [0x05, 0x01, 0x00]);
            s.write_all(&[0x05, 0x00]).unwrap();
            let mut req = [0u8; 10];
            s.read_exact(&mut req).unwrap();
            assert_eq!(&req, &[0x05, 0x01, 0x00, 0x01, 1, 1, 1, 1, 0x01, 0xBB]);
            std::thread::sleep(std::time::Duration::from_millis(12));
            let _ = s.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);

            // 2) Auth rejected
            let (mut s2, _) = listener2.accept().unwrap();
            let mut g2 = [0u8; 4];
            s2.read_exact(&mut g2).unwrap();
            s2.write_all(&[0x05, 0x02]).unwrap();
            let mut buf = [0u8; 64];
            let _ = s2.read(&mut buf);
            let _ = s2.write_all(&[0x01, 0x01]);
        });
        let ms_v4 = ping_via_socks5(port2, None, "1.1.1.1", 443, 1500);
        assert!(ms_v4.unwrap_or(-1) >= 8, "expected IPv4 RTT >= 8ms, got {:?}", ms_v4);
        let ms_auth_fail = ping_via_socks5(port2, Some(("clix", "wrong")), "1.1.1.1", 443, 1500);
        assert_eq!(ms_auth_fail, Some(-1));
        server2.join().unwrap();
    }

    #[test]
    fn clean_start_creates_settings_json_with_defaults() {
        use super::{load_settings, save_settings, settings_path, AppSettings, TEST_ROOT_LOCK};
        let _lock = TEST_ROOT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let prev = std::env::var_os("CLIX_ROOT");
        let tmp = std::env::temp_dir().join(format!("clix-clean-settings-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::env::set_var("CLIX_ROOT", tmp.join("nested"));

        let existed_before = settings_path().exists();
        let loaded = load_settings();
        let created = settings_path().exists();
        let defaults = AppSettings::default();

        // Повторная чистая загрузка + сохранение режима туннеля без ошибки.
        let _ = std::fs::remove_file(settings_path());
        let mut s = load_settings();
        s.last_tunnel_mode = "warp".into();
        let save_res = save_settings(&s);
        let reloaded = load_settings();

        match prev {
            Some(v) => std::env::set_var("CLIX_ROOT", v),
            None => std::env::remove_var("CLIX_ROOT"),
        }
        let _ = std::fs::remove_dir_all(&tmp);

        assert!(!existed_before);
        assert!(created, "settings.json must be auto-created");
        assert_eq!(loaded.warp_endpoint, defaults.warp_endpoint);
        assert_eq!(loaded.last_tunnel_mode, "vpn");
        assert!(save_res.is_ok(), "{:?}", save_res);
        assert_eq!(reloaded.last_tunnel_mode, "warp");
    }

    #[test]
    fn save_and_load_settings_does_not_deadlock() {
        use super::{load_settings, save_settings, AppSettings, TEST_ROOT_LOCK};
        let _lock = TEST_ROOT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let prev = std::env::var_os("CLIX_ROOT");
        let tmp = std::env::temp_dir().join(format!("clix-settings-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::env::set_var("CLIX_ROOT", &tmp);

        let mut s = AppSettings::default();
        s.accent_color = "#FFB000".to_string();
        let res = save_settings(&s);
        let loaded = load_settings();

        match prev {
            Some(v) => std::env::set_var("CLIX_ROOT", v),
            None => std::env::remove_var("CLIX_ROOT"),
        }
        let _ = std::fs::remove_dir_all(&tmp);

        assert!(res.is_ok(), "save_settings failed: {:?}", res);
        assert_eq!(loaded.accent_color, "#FFB000");
    }

    #[test]
    #[ignore]
    fn live_ping_and_vpn_tunnel_smoke() {
        use crate::vpn::build_vpn_config;
        use super::{
            load_vpn_servers, physical_default_ipv4_if_index, ping_server,
            ping_via_socks5, winhttp_get_via, CONTROL_INBOUND_TAG,
        };
        use std::net::TcpListener;
        use std::process::{Command, Stdio};

        // Тестовые хосты задаются через переменные окружения, чтобы в репозитории
        // не хранились приватные домены/серверы:
        //   CLIX_TEST_HOST_1 — обязательный живой хост (иначе тест пропускается)
        //   CLIX_TEST_HOST_2 — опциональный второй хост
        //   CLIX_TEST_PORT   — порт (по умолчанию 443)
        let host1 = match std::env::var("CLIX_TEST_HOST_1") {
            Ok(v) if !v.trim().is_empty() => v.trim().to_string(),
            _ => {
                eprintln!(
                    "SKIP live_ping_and_vpn_tunnel_smoke: set CLIX_TEST_HOST_1 (and optional CLIX_TEST_HOST_2)"
                );
                return;
            }
        };
        let host2 = std::env::var("CLIX_TEST_HOST_2")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());
        let test_port: u16 = std::env::var("CLIX_TEST_PORT")
            .ok()
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(443);

        // 1. Без запущенного sing-box: прямой пинг через физический IP_UNICAST_IF.
        let phys_if = physical_default_ipv4_if_index();
        println!("PHYSICAL_IF_INDEX={:?}", phys_if);
        assert!(phys_if.is_some(), "expected physical IPv4 interface");

        let direct_1 = ping_server(&host1, test_port, 2000);
        let direct_2 = host2
            .as_deref()
            .map(|h| ping_server(h, test_port, 2000));
        let direct_dead = ping_server("203.0.113.1", 443, 1200);
        println!(
            "NO_SINGBOX_PING: host1={}ms host2={:?}ms dead_203_0_113_1={}ms",
            direct_1, direct_2, direct_dead
        );
        assert!(direct_1 > 1, "host1 direct ping must be real RTT > 1ms, got {}", direct_1);
        if let Some(d2) = direct_2 {
            assert!(d2 > 1, "host2 direct ping must be real RTT > 1ms, got {}", d2);
        }
        assert_eq!(direct_dead, -1, "unreachable host must return -1, not fake 1ms");

        // 2. С запущенным sing-box (конфиг из build_vpn_config для реального сервера).
        let servers = load_vpn_servers();
        let srv = match servers
            .iter()
            .find(|s| s.host == host1)
            .or_else(|| servers.first())
        {
            Some(s) => s,
            None => {
                eprintln!(
                    "SKIP sing-box tunnel check: portable/vpn-servers.json has no servers"
                );
                return;
            }
        };
        let full_cfg_str = build_vpn_config(srv, &[]).expect("build_vpn_config");

        let sb = super::singbox_bin();
        let tmp_dir = std::env::temp_dir();
        let full_cfg_path = tmp_dir.join("clix-smoke-full.json");
        std::fs::write(&full_cfg_path, &full_cfg_str).unwrap();
        let chk = Command::new(&sb)
            .args(["check", "-c", &full_cfg_path.to_string_lossy()])
            .output()
            .unwrap();
        let _ = std::fs::remove_file(&full_cfg_path);
        assert!(
            chk.status.success(),
            "sing-box check failed: {}",
            String::from_utf8_lossy(&chk.stderr)
        );
        println!("SINGBOX_CHECK_FULL_VPN_CONFIG=OK ({})", srv.name);

        // Заменяем только tun-in на тестовый mixed-inbound (чтобы тест работал без UAC),
        // оставляя без изменений dns, control-in, outbounds (proxy/direct/control-direct) и route.
        let mut cfg: serde_json::Value = serde_json::from_str(&full_cfg_str).unwrap();
        let proxy_test_port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        cfg["inbounds"][0] = serde_json::json!({
            "type": "mixed",
            "tag": "tun-in",
            "listen": "127.0.0.1",
            "listen_port": proxy_test_port
        });
        let ctl = cfg["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["tag"] == CONTROL_INBOUND_TAG)
            .unwrap()
            .clone();
        let ctl_port = ctl["listen_port"].as_u64().unwrap() as u16;
        let ctl_user = ctl["users"][0]["username"].as_str().unwrap().to_string();
        let ctl_pass = ctl["users"][0]["password"].as_str().unwrap().to_string();

        let run_cfg_path = tmp_dir.join("clix-smoke-run.json");
        std::fs::write(&run_cfg_path, cfg.to_string()).unwrap();
        let mut child = Command::new(&sb)
            .args(["run", "-c", &run_cfg_path.to_string_lossy()])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn sing-box");
        std::thread::sleep(std::time::Duration::from_millis(800));

        let sb_1 = ping_via_socks5(
            ctl_port,
            Some((&ctl_user, &ctl_pass)),
            &host1,
            test_port,
            3000,
        )
        .unwrap_or(-1);
        let sb_2 = host2.as_deref().map(|h| {
            ping_via_socks5(ctl_port, Some((&ctl_user, &ctl_pass)), h, test_port, 3000)
                .unwrap_or(-1)
        });
        let sb_dead = ping_via_socks5(
            ctl_port,
            Some((&ctl_user, &ctl_pass)),
            "203.0.113.1",
            443,
            1500,
        )
        .unwrap_or(-1);
        println!(
            "WITH_SINGBOX_SOCKS5_PING: host1={}ms host2={:?}ms dead_203_0_113_1={}ms",
            sb_1, sb_2, sb_dead
        );

        // Реальное HTTPS-соединение через VLESS+Reality туннель vs прямой control-direct.
        let ctl_proxy = format!("127.0.0.1:{}", ctl_port);
        let vpn_proxy = format!("127.0.0.1:{}", proxy_test_port);
        let trace_direct = winhttp_get_via(
            "https://www.cloudflare.com/cdn-cgi/trace",
            5000,
            "v2rayN/6.45",
            &[],
            Some(&ctl_proxy),
            Some((&ctl_user, &ctl_pass)),
        );
        let trace_vpn = winhttp_get_via(
            "https://www.cloudflare.com/cdn-cgi/trace",
            8000,
            "v2rayN/6.45",
            &[],
            Some(&vpn_proxy),
            None,
        );
        let parse_trace = |r: Result<super::HttpFetch, String>| -> String {
            match r {
                Ok(resp) => {
                    let ip = resp
                        .body
                        .lines()
                        .find_map(|l| l.trim().strip_prefix("ip="))
                        .unwrap_or("?");
                    let loc = resp
                        .body
                        .lines()
                        .find_map(|l| l.trim().strip_prefix("loc="))
                        .unwrap_or("?");
                    let colo = resp
                        .body
                        .lines()
                        .find_map(|l| l.trim().strip_prefix("colo="))
                        .unwrap_or("?");
                    format!("HTTP {} ip={} loc={} colo={}", resp.status, ip, loc, colo)
                }
                Err(e) => format!("ERR {}", e),
            }
        };
        let d_info = parse_trace(trace_direct);
        let v_info = parse_trace(trace_vpn);
        println!("TRACE_DIRECT={}", d_info);
        println!("TRACE_VPN({})={}", srv.host, v_info);

        let _ = child.kill();
        let out = child.wait_with_output().unwrap();
        let _ = std::fs::remove_file(&run_cfg_path);
        let err_s = String::from_utf8_lossy(&out.stderr);
        if !err_s.trim().is_empty() {
            println!("SINGBOX_STDERR:\n{}", err_s);
        }

        assert!(sb_1 > 1, "host1 socks5 ping must be real RTT > 1ms, got {}", sb_1);
        if let Some(s2) = sb_2 {
            assert!(s2 > 1, "host2 socks5 ping must be real RTT > 1ms, got {}", s2);
        }
        assert_eq!(sb_dead, -1, "unreachable host via socks5 must return -1");
        assert!(v_info.starts_with("HTTP 200"), "VPN trace failed: {}", v_info);
        assert_ne!(d_info, v_info, "VPN exit IP/loc should differ from direct");
    }

    #[test]
    fn open_file_name_w_abi_size_and_whitelist_default() {
        #[cfg(target_pointer_width = "64")]
        assert_eq!(std::mem::size_of::<super::OpenFileNameW>(), 152);
        let def = super::AppSettings::default();
        assert!(!def.whitelist_mode);
        assert!(def.bypass_ru, "bypass_ru must be enabled by default");
        let old: super::AppSettings = serde_json::from_str("{}").unwrap();
        assert!(!old.whitelist_mode);
        assert!(old.bypass_ru, "legacy settings.json without bypass_ru => true");
        let off: super::AppSettings = serde_json::from_str(r#"{"bypass_ru":false}"#).unwrap();
        assert!(!off.bypass_ru);
        let cfg = crate::vpn::build_warp_config_full_mode(&[], &[], None, false, def.bypass_ru);
        assert!(cfg.contains("xn--p1ai"));
        let on: super::AppSettings = serde_json::from_str(r#"{"whitelist_mode":true}"#).unwrap();
        assert!(on.whitelist_mode);
    }

    #[test]
    fn corrupted_and_empty_configs_fallback_safely() {
        use super::{
            load_settings, load_vpn_servers, read_vpn_source, save_settings, AppSettings,
            TEST_ROOT_LOCK,
        };
        let _lock = TEST_ROOT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let prev = std::env::var_os("CLIX_ROOT");
        let tmp = std::env::temp_dir().join(format!("clix-corrupt-cfg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        std::env::set_var("CLIX_ROOT", &tmp);

        let def = AppSettings::default();

        // 1. Empty settings.json -> safe default
        std::fs::write(tmp.join("settings.json"), "").unwrap();
        let s_empty = load_settings();
        assert_eq!(s_empty.accent_color, def.accent_color);
        assert_eq!(s_empty.warp_endpoint, def.warp_endpoint);
        assert_eq!(s_empty.warp_sni, def.warp_sni);
        assert!(!s_empty.smooth_animations);
        assert!(!s_empty.whitelist_mode);
        assert!(s_empty.corner_hide);
        assert!(def.corner_hide);
        assert_eq!(s_empty.last_tunnel_mode, "vpn");
        assert_eq!(def.last_tunnel_mode, "vpn");

        // 2. Corrupted JSON settings.json -> safe default
        std::fs::write(tmp.join("settings.json"), "{broken json!!!").unwrap();
        let s_bad = load_settings();
        assert_eq!(s_bad.accent_color, def.accent_color);
        assert_eq!(s_bad.warp_endpoint, def.warp_endpoint);
        assert_eq!(s_bad.last_tunnel_mode, "vpn");

        // 3. Invalid fields inside valid JSON -> field-level fallback to defaults
        std::fs::write(
            tmp.join("settings.json"),
            r#"{"warp_endpoint":"not-an-ip","warp_sni":"bad sni!","accent_color":"zzzzzz","smooth_animations":true,"last_tunnel_mode":"unknown"}"#,
        )
        .unwrap();
        let s_partial = load_settings();
        assert_eq!(s_partial.warp_endpoint, def.warp_endpoint);
        assert_eq!(s_partial.warp_sni, def.warp_sni);
        assert_eq!(s_partial.accent_color, def.accent_color);
        assert!(s_partial.smooth_animations);
        assert_eq!(s_partial.last_tunnel_mode, "vpn");

        // 4. Empty vpn-source.txt & corrupted vpn-servers.json -> safe empty fallback
        std::fs::write(tmp.join("vpn-source.txt"), "   \n  ").unwrap();
        std::fs::write(tmp.join("vpn-servers.json"), "[not-valid-json").unwrap();
        std::fs::write(tmp.join("vpn-userinfo.json"), "{not-valid").unwrap();
        assert_eq!(read_vpn_source(), "");
        assert!(load_vpn_servers().is_empty());

        // 5. Full AppSettings round-trip
        let mut custom = AppSettings::default();
        custom.accent_color = "#00E5FF".to_string();
        custom.smooth_animations = true;
        custom.whitelist_mode = true;
        custom.corner_hide = false;
        custom.last_tunnel_mode = "warp".to_string();
        custom.warp_endpoint = "162.159.192.1".to_string();
        custom.warp_sni = "engage.cloudflareclient.com".to_string();
        custom.warp_http2 = true;
        save_settings(&custom).expect("save_settings round-trip");
        let reloaded = load_settings();
        assert_eq!(reloaded.accent_color, "#00E5FF");
        assert!(reloaded.smooth_animations);
        assert!(reloaded.whitelist_mode);
        assert!(!reloaded.corner_hide);
        assert_eq!(reloaded.last_tunnel_mode, "warp");
        assert_eq!(reloaded.warp_endpoint, "162.159.192.1");
        assert_eq!(reloaded.warp_sni, "engage.cloudflareclient.com");
        assert!(reloaded.warp_http2);

        match prev {
            Some(v) => std::env::set_var("CLIX_ROOT", v),
            None => std::env::remove_var("CLIX_ROOT"),
        }
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn diagnostics_conflicts_formatting_and_adapter_filter() {
        use super::{format_conflicts_line, is_foreign_tun_adapter};

        assert_eq!(format_conflicts_line(None, &[], false), "не обнаружены");
        assert_eq!(
            format_conflicts_line(Some("127.0.0.1:10809"), &[], false),
            "системный прокси 127.0.0.1:10809"
        );
        let tuns = vec!["happ-xray".to_string()];
        assert_eq!(
            format_conflicts_line(None, &tuns, true),
            "TUN/TAP: happ-xray; порт 1080 занят"
        );
        assert_eq!(
            format_conflicts_line(Some("127.0.0.1:7890"), &tuns, true),
            "системный прокси 127.0.0.1:7890; TUN/TAP: happ-xray; порт 1080 занят"
        );

        assert!(!is_foreign_tun_adapter("singbox-tun", "Wintun Userspace Tunnel", 53));
        assert!(is_foreign_tun_adapter("happ-xray", "Wintun Userspace Tunnel", 53));
        assert!(is_foreign_tun_adapter("wg0", "WireGuard Tunnel", 1));
        assert!(!is_foreign_tun_adapter("Ethernet", "Intel(R) Ethernet Connection", 6));
    }
}