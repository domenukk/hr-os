use crate::{
    ipc::hr_user_port_send,
    process::hr_user_getpid,
    syscall::{syscall1, SYS_GUI_INFO, SYS_SHMAT},
};

pub const GUI_MSG_CREATE_WINDOW: i64 = 300;
pub const GUI_MSG_DRAW_RECT: i64 = 301;
pub const GUI_MSG_DRAW_TEXT: i64 = 302;
pub const GUI_MSG_GET_EVENT: i64 = 303;
pub const GUI_MSG_UPDATE: i64 = 304;
pub const GUI_MSG_CREATE_BUTTON: i64 = 305;
pub const GUI_MSG_CREATE_LABEL: i64 = 306;
pub const GUI_MSG_GET_VALUE: i64 = 307;
pub const GUI_MSG_BLIT: i64 = 308;
pub const GUI_MSG_DRAW: i64 = 309;

/// Query GUI server IPC port, capability token, and shared framebuffer ID.
///
/// # Safety
/// Each non-null output pointer (`out_port`, `out_cap`, `out_shm_id`) must point to a writable `i64`.
#[no_mangle]
pub unsafe extern "C" fn hr_user_gui_get_info(
    out_port: *mut i64,
    out_cap: *mut i64,
    out_shm_id: *mut i64,
) {
    unsafe {
        if !out_port.is_null() {
            *out_port = syscall1(SYS_GUI_INFO, 0);
        }
        if !out_cap.is_null() {
            *out_cap = syscall1(SYS_GUI_INFO, 1);
        }
        if !out_shm_id.is_null() {
            *out_shm_id = syscall1(SYS_GUI_INFO, 2);
        }
    }
}

pub fn gui_get_info() -> (i64, i64, i64) {
    let mut port = 0;
    let mut cap = 0;
    let mut shm_id = 0;
    unsafe { hr_user_gui_get_info(&mut port, &mut cap, &mut shm_id) };
    (port, cap, shm_id)
}

/// Create a GUI window via IPC.
///
/// # Safety
/// Must be called in an HR-OS userspace context with a valid GUI server port.
#[no_mangle]
pub unsafe extern "C" fn hr_user_gui_create_window(x: i64, y: i64, w: i64, h: i64) -> i64 {
    gui_create_window(x, y, w, h)
}

pub fn gui_create_window(x: i64, y: i64, w: i64, h: i64) -> i64 {
    let (port, cap, _) = gui_get_info();
    unsafe {
        let pid = hr_user_getpid();
        hr_user_port_send(port, pid, cap, GUI_MSG_CREATE_WINDOW, x, y, w, h)
    }
}

/// Map the GUI shared-memory framebuffer into the caller's address space.
///
/// # Safety
/// `shm_id` must identify a valid shared-memory framebuffer segment in HR-OS.
#[no_mangle]
pub unsafe extern "C" fn hr_user_gui_map_framebuffer(shm_id: i64) -> *mut u8 {
    gui_map_framebuffer(shm_id)
}

pub fn gui_map_framebuffer(shm_id: i64) -> *mut u8 {
    unsafe {
        let res = syscall1(SYS_SHMAT, shm_id);
        if res < 0 && res > -4096 {
            core::ptr::null_mut()
        } else {
            res as *mut u8
        }
    }
}

/// Flush GUI updates via IPC.
///
/// # Safety
/// Must be called in an HR-OS userspace context with a valid GUI server port.
#[no_mangle]
pub unsafe extern "C" fn hr_user_gui_update() -> i64 {
    gui_update()
}

pub fn gui_update() -> i64 {
    let (port, cap, _) = gui_get_info();
    unsafe {
        let pid = hr_user_getpid();
        hr_user_port_send(port, pid, cap, GUI_MSG_UPDATE, 0, 0, 0, 0)
    }
}

/// Blit a rectangular region of the GUI surface via IPC.
///
/// # Safety
/// Must be called in an HR-OS userspace context with a valid GUI server port.
#[no_mangle]
pub unsafe extern "C" fn hr_user_gui_blit(x: i64, y: i64, w: i64, h: i64) -> i64 {
    gui_blit(x, y, w, h)
}

pub fn gui_blit(x: i64, y: i64, w: i64, h: i64) -> i64 {
    let (port, cap, _) = gui_get_info();
    unsafe {
        let pid = hr_user_getpid();
        hr_user_port_send(port, pid, cap, GUI_MSG_BLIT, x, y, w, h)
    }
}

pub fn gui_draw(x: i64, y: i64, w: i64, h: i64) -> i64 {
    let (port, cap, _) = gui_get_info();
    unsafe {
        let pid = hr_user_getpid();
        hr_user_port_send(port, pid, cap, GUI_MSG_DRAW, x, y, w, h)
    }
}

/// Draw a filled rectangle via GUI IPC.
///
/// # Safety
/// Must be called in an HR-OS userspace context with a valid GUI server port.
#[no_mangle]
pub unsafe extern "C" fn hr_user_gui_draw_rect(x: i64, y: i64, w: i64, h: i64, color: i64) -> i64 {
    gui_draw_rect(x, y, w, h, color)
}

pub fn gui_draw_rect(x: i64, y: i64, w: i64, h: i64, color: i64) -> i64 {
    let (port, cap, _) = gui_get_info();
    unsafe {
        let pid = hr_user_getpid();
        let packed_wh = (w << 16) | (h & 0xFFFF);
        hr_user_port_send(port, pid, cap, GUI_MSG_DRAW_RECT, x, y, packed_wh, color)
    }
}

/// Draw text at `(x, y)` via GUI IPC.
///
/// # Safety
/// `text_addr` must point to a valid null-terminated string accessible by the GUI server.
#[no_mangle]
pub unsafe extern "C" fn hr_user_gui_draw_text(x: i64, y: i64, text_addr: i64, color: i64) -> i64 {
    gui_draw_text(x, y, text_addr, color)
}

pub fn gui_draw_text(x: i64, y: i64, text_addr: i64, color: i64) -> i64 {
    let (port, cap, _) = gui_get_info();
    unsafe {
        let pid = hr_user_getpid();
        hr_user_port_send(port, pid, cap, GUI_MSG_DRAW_TEXT, x, y, text_addr, color)
    }
}

/// Poll the next GUI event via IPC.
///
/// # Safety
/// Must be called in an HR-OS userspace context with a valid GUI server port.
#[no_mangle]
pub unsafe extern "C" fn hr_user_gui_get_event() -> i64 {
    gui_get_event()
}

pub fn gui_get_event() -> i64 {
    let (port, cap, _) = gui_get_info();
    unsafe {
        let pid = hr_user_getpid();
        hr_user_port_send(port, pid, cap, GUI_MSG_GET_EVENT, 0, 0, 0, 0)
    }
}

/// Create a button widget via GUI IPC.
///
/// # Safety
/// Must be called in an HR-OS userspace context with a valid GUI server port.
#[no_mangle]
pub unsafe extern "C" fn hr_user_gui_create_button(x: i64, y: i64, w: i64, h: i64) -> i64 {
    gui_create_button(x, y, w, h)
}

pub fn gui_create_button(x: i64, y: i64, w: i64, h: i64) -> i64 {
    let (port, cap, _) = gui_get_info();
    unsafe {
        let pid = hr_user_getpid();
        hr_user_port_send(port, pid, cap, GUI_MSG_CREATE_BUTTON, x, y, w, h)
    }
}

/// Create a label widget via GUI IPC.
///
/// # Safety
/// Must be called in an HR-OS userspace context with a valid GUI server port.
#[no_mangle]
pub unsafe extern "C" fn hr_user_gui_create_label(
    x: i64,
    y: i64,
    color: i64,
    bg_color: i64,
) -> i64 {
    gui_create_label(x, y, color, bg_color)
}

pub fn gui_create_label(x: i64, y: i64, color: i64, bg_color: i64) -> i64 {
    let (port, cap, _) = gui_get_info();
    unsafe {
        let pid = hr_user_getpid();
        hr_user_port_send(port, pid, cap, GUI_MSG_CREATE_LABEL, x, y, color, bg_color)
    }
}

/// Query a widget's current value via GUI IPC.
///
/// # Safety
/// Must be called in an HR-OS userspace context with a valid GUI server port.
#[no_mangle]
pub unsafe extern "C" fn hr_user_gui_get_value(widget_id: i64) -> i64 {
    gui_get_value(widget_id)
}

pub fn gui_get_value(widget_id: i64) -> i64 {
    let (port, cap, _) = gui_get_info();
    unsafe {
        let pid = hr_user_getpid();
        hr_user_port_send(port, pid, cap, GUI_MSG_GET_VALUE, widget_id, 0, 0, 0)
    }
}
