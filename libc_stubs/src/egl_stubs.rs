//! Minimal EGL implementation for bare-metal HR-OS.
//!
//! Surfman loads EGL functions via `dlsym`. This module provides stub
//! implementations that return valid-looking handles and success codes,
//! enabling surfman to create a "software rendering context" on bare-metal.
//!
//! The GL calls themselves are handled by `gl_stubs.rs` which provides a
//! minimal software rasterizer that WebRender can render into.

use core::ffi::c_void;

// =========================================================================
// EGL constants (matching khronos EGL 1.5 headers)
// =========================================================================
pub const EGL_TRUE: u32 = 1;
pub const EGL_FALSE: u32 = 0;
pub const EGL_SUCCESS: u32 = 0x3000;
pub const EGL_OPENGL_API: u32 = 0x30A2;
pub const EGL_OPENGL_ES_API: u32 = 0x30A0;
pub const EGL_NONE: i32 = 0x3038;
pub const EGL_PBUFFER_BIT: i32 = 0x0001;
pub const EGL_RENDERABLE_TYPE: i32 = 0x3040;
pub const EGL_SURFACE_TYPE: i32 = 0x3033;
pub const EGL_OPENGL_BIT: i32 = 0x0008;
pub const EGL_OPENGL_ES2_BIT: i32 = 0x0004;
pub const EGL_RED_SIZE: i32 = 0x3024;
pub const EGL_GREEN_SIZE: i32 = 0x3023;
pub const EGL_BLUE_SIZE: i32 = 0x3022;
pub const EGL_ALPHA_SIZE: i32 = 0x3021;
pub const EGL_DEPTH_SIZE: i32 = 0x3025;
pub const EGL_STENCIL_SIZE: i32 = 0x3026;
pub const EGL_CONFIG_ID: i32 = 0x3028;
pub const EGL_NATIVE_VISUAL_ID: i32 = 0x302E;
pub const EGL_WIDTH: i32 = 0x3057;
pub const EGL_HEIGHT: i32 = 0x3056;
pub const EGL_CONTEXT_MAJOR_VERSION: i32 = 0x3098;
pub const EGL_CONTEXT_MINOR_VERSION: i32 = 0x30FB;

// Fake handles — non-null pointers that surfman will pass around opaquely
const FAKE_DISPLAY: usize = 0x1000_0001;
const FAKE_CONFIG: usize = 0x2000_0001;
const FAKE_CONTEXT: usize = 0x3000_0001;
const FAKE_SURFACE: usize = 0x4000_0001;

// =========================================================================
// EGL function stubs
// =========================================================================

/// eglGetPlatformDisplay(platform, native_display, attribs) -> EGLDisplay
///
/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), export_name = "eglGetPlatformDisplay")]
pub unsafe extern "C" fn c_abi_egl_get_platform_display(
    _platform: u32,
    _native_display: *mut c_void,
    _attrib_list: *const isize,
) -> *const c_void {
    crate::serial_log(b"[EGL] GetPlatformDisplay -> fake display");
    FAKE_DISPLAY as *const c_void
}

/// eglGetDisplay(native_display) -> EGLDisplay
///
/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), export_name = "eglGetDisplay")]
pub unsafe extern "C" fn c_abi_egl_get_display(_native_display: *mut c_void) -> *const c_void {
    crate::serial_log(b"[EGL] GetDisplay -> fake display");
    FAKE_DISPLAY as *const c_void
}

/// eglInitialize(display, major, minor) -> EGLBoolean
///
/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), export_name = "eglInitialize")]
pub unsafe extern "C" fn c_abi_egl_initialize(
    _display: *const c_void,
    major: *mut i32,
    minor: *mut i32,
) -> u32 {
    if !major.is_null() {
        *major = 1;
    }
    if !minor.is_null() {
        *minor = 5;
    }
    crate::serial_log(b"[EGL] Initialize -> EGL 1.5");
    EGL_TRUE
}

/// eglTerminate(display) -> EGLBoolean
///
/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "eglTerminate")]
pub unsafe extern "C" fn c_abi_egl_terminate(_display: *const c_void) -> u32 {
    EGL_TRUE
}

/// eglGetError() -> EGLint
///
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "eglGetError")]
pub unsafe extern "C" fn c_abi_egl_get_error() -> u32 {
    EGL_SUCCESS
}

/// eglBindAPI(api) -> EGLBoolean
///
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "eglBindAPI")]
pub unsafe extern "C" fn c_abi_egl_bind_api(_api: u32) -> u32 {
    crate::serial_log(b"[EGL] BindAPI -> success");
    EGL_TRUE
}

/// eglChooseConfig(display, attribs, configs, config_size, num_config) -> EGLBoolean
///
/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), export_name = "eglChooseConfig")]
pub unsafe extern "C" fn c_abi_egl_choose_config(
    _display: *const c_void,
    _attrib_list: *const i32,
    configs: *mut *const c_void,
    config_size: i32,
    num_config: *mut i32,
) -> u32 {
    if !configs.is_null() && config_size > 0 {
        *configs = FAKE_CONFIG as *const c_void;
    }
    if !num_config.is_null() {
        *num_config = 1;
    }
    crate::serial_log(b"[EGL] ChooseConfig -> 1 config");
    EGL_TRUE
}

/// eglGetConfigAttrib(display, config, attribute, value) -> EGLBoolean
///
/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), export_name = "eglGetConfigAttrib")]
pub unsafe extern "C" fn c_abi_egl_get_config_attrib(
    _display: *const c_void,
    _config: *const c_void,
    attribute: i32,
    value: *mut i32,
) -> u32 {
    if value.is_null() {
        return EGL_FALSE;
    }
    *value = match attribute {
        EGL_RED_SIZE | EGL_GREEN_SIZE | EGL_BLUE_SIZE | EGL_ALPHA_SIZE => 8,
        EGL_DEPTH_SIZE => 24,
        EGL_STENCIL_SIZE => 8,
        EGL_SURFACE_TYPE => EGL_PBUFFER_BIT,
        EGL_RENDERABLE_TYPE => EGL_OPENGL_BIT | EGL_OPENGL_ES2_BIT,
        EGL_CONFIG_ID => 1,
        EGL_NATIVE_VISUAL_ID => 0,
        _ => 0,
    };
    EGL_TRUE
}

/// eglCreateContext(display, config, share_context, attribs) -> EGLContext
///
/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "eglCreateContext")]
pub unsafe extern "C" fn c_abi_egl_create_context(
    _display: *const c_void,
    _config: *const c_void,
    _share_context: *const c_void,
    _attrib_list: *const i32,
) -> *const c_void {
    crate::serial_log(b"[EGL] CreateContext -> fake context");
    FAKE_CONTEXT as *const c_void
}

/// eglDestroyContext(display, context) -> EGLBoolean
///
/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "eglDestroyContext")]
pub unsafe extern "C" fn c_abi_egl_destroy_context(
    _display: *const c_void,
    _context: *const c_void,
) -> u32 {
    EGL_TRUE
}

/// eglCreatePbufferSurface(display, config, attribs) -> EGLSurface
///
/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "eglCreatePbufferSurface")]
pub unsafe extern "C" fn c_abi_egl_create_pbuffer_surface(
    _display: *const c_void,
    _config: *const c_void,
    _attrib_list: *const i32,
) -> *const c_void {
    crate::serial_log(b"[EGL] CreatePbufferSurface -> fake surface");
    FAKE_SURFACE as *const c_void
}

/// eglDestroySurface(display, surface) -> EGLBoolean
///
/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "eglDestroySurface")]
pub unsafe extern "C" fn c_abi_egl_destroy_surface(
    _display: *const c_void,
    _surface: *const c_void,
) -> u32 {
    EGL_TRUE
}

/// eglMakeCurrent(display, draw, read, context) -> EGLBoolean
///
/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "eglMakeCurrent")]
pub unsafe extern "C" fn c_abi_egl_make_current(
    _display: *const c_void,
    _draw: *const c_void,
    _read: *const c_void,
    _context: *const c_void,
) -> u32 {
    EGL_TRUE
}

/// eglSwapBuffers(display, surface) -> EGLBoolean
///
/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "eglSwapBuffers")]
pub unsafe extern "C" fn c_abi_egl_swap_buffers(
    _display: *const c_void,
    _surface: *const c_void,
) -> u32 {
    EGL_TRUE
}

/// eglGetProcAddress(procname) -> function pointer
/// This is the key function — WebRender and gleam use it to load GL functions.
/// We return our own GL stub implementations.
///
/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "eglGetProcAddress")]
pub unsafe extern "C" fn c_abi_egl_get_proc_address(procname: *const u8) -> *const c_void {
    if procname.is_null() {
        return core::ptr::null();
    }
    let name = cstr_bytes(procname);
    let ptr = crate::gl_stubs::lookup_gl_function_bytes(name);
    if ptr.is_null() {
        crate::serial_write(b"[EGL] GetProcAddress(");
        crate::serial_write(name);
        crate::serial_write(b") -> null\r\n");
    }
    ptr
}

/// eglQueryString(display, name) -> const char*
///
/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "eglQueryString")]
pub unsafe extern "C" fn c_abi_egl_query_string(_display: *const c_void, name: i32) -> *const u8 {
    const EGL_VENDOR: i32 = 0x3053;
    const EGL_VERSION: i32 = 0x3054;
    const EGL_EXTENSIONS: i32 = 0x3055;
    const EGL_CLIENT_APIS: i32 = 0x308D;

    match name {
        EGL_VENDOR => match crate::gl_stubs::active_gpu_backend_kind() {
            3..=5 => c"HR-OS VirtIO-GPU".as_ptr().cast::<u8>(),
            _ => c"HR-OS".as_ptr().cast::<u8>(),
        },
        EGL_VERSION => c"1.5 HR-OS".as_ptr().cast::<u8>(),
        EGL_EXTENSIONS => c"EGL_MESA_platform_surfaceless EGL_KHR_surfaceless_context"
            .as_ptr()
            .cast::<u8>(),
        EGL_CLIENT_APIS => c"OpenGL".as_ptr().cast::<u8>(),
        _ => c"".as_ptr().cast::<u8>(),
    }
}

/// eglReleaseThread() -> EGLBoolean
///
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "eglReleaseThread")]
pub unsafe extern "C" fn c_abi_egl_release_thread() -> u32 {
    EGL_TRUE
}

/// eglQueryContext(display, ctx, attribute, value) -> EGLBoolean
///
/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), export_name = "eglQueryContext")]
pub unsafe extern "C" fn c_abi_egl_query_context(
    _display: *const c_void,
    _ctx: *const c_void,
    attribute: i32,
    value: *mut i32,
) -> u32 {
    if !value.is_null() {
        *value = match attribute {
            EGL_CONTEXT_MAJOR_VERSION => 3,
            EGL_CONTEXT_MINOR_VERSION => 2,
            _ => 0,
        };
    }
    EGL_TRUE
}

/// eglQuerySurface(display, surface, attribute, value) -> EGLBoolean
///
/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), export_name = "eglQuerySurface")]
pub unsafe extern "C" fn c_abi_egl_query_surface(
    _display: *const c_void,
    _surface: *const c_void,
    attribute: i32,
    value: *mut i32,
) -> u32 {
    if !value.is_null() {
        *value = match attribute {
            EGL_WIDTH => 800,
            EGL_HEIGHT => 600,
            _ => 0,
        };
    }
    EGL_TRUE
}

/// eglGetCurrentContext() -> EGLContext
///
/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "eglGetCurrentContext")]
pub unsafe extern "C" fn c_abi_egl_get_current_context() -> *const c_void {
    FAKE_CONTEXT as *const c_void
}

/// eglGetCurrentDisplay() -> EGLDisplay
///
/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "eglGetCurrentDisplay")]
pub unsafe extern "C" fn c_abi_egl_get_current_display() -> *const c_void {
    FAKE_DISPLAY as *const c_void
}

/// eglGetCurrentSurface(readdraw) -> EGLSurface
///
/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "eglGetCurrentSurface")]
pub unsafe extern "C" fn c_abi_egl_get_current_surface(_readdraw: i32) -> *const c_void {
    FAKE_SURFACE as *const c_void
}

/// eglWaitGL() -> EGLBoolean
///
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "eglWaitGL")]
pub unsafe extern "C" fn c_abi_egl_wait_gl() -> u32 {
    EGL_TRUE
}

/// eglWaitNative(engine) -> EGLBoolean
///
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "eglWaitNative")]
pub unsafe extern "C" fn c_abi_egl_wait_native(_engine: i32) -> u32 {
    EGL_TRUE
}

/// eglSwapInterval(display, interval) -> EGLBoolean
///
/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "eglSwapInterval")]
pub unsafe extern "C" fn c_abi_egl_swap_interval(_display: *const c_void, _interval: i32) -> u32 {
    EGL_TRUE
}

/// eglSurfaceAttrib(display, surface, attribute, value) -> EGLBoolean
///
/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "eglSurfaceAttrib")]
pub unsafe extern "C" fn c_abi_egl_surface_attrib(
    _display: *const c_void,
    _surface: *const c_void,
    _attribute: i32,
    _value: i32,
) -> u32 {
    EGL_TRUE
}

/// eglGetConfigs(display, configs, config_size, num_config) -> EGLBoolean
///
/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), export_name = "eglGetConfigs")]
pub unsafe extern "C" fn c_abi_egl_get_configs(
    _display: *const c_void,
    configs: *mut *const c_void,
    config_size: i32,
    num_config: *mut i32,
) -> u32 {
    if !configs.is_null() && config_size > 0 {
        *configs = FAKE_CONFIG as *const c_void;
    }
    if !num_config.is_null() {
        *num_config = 1;
    }
    EGL_TRUE
}

// =========================================================================
// Helper: convert a C string to a &str
// =========================================================================
unsafe fn cstr_bytes<'a>(ptr: *const u8) -> &'a [u8] {
    let mut len = 0;
    while *ptr.add(len) != 0 {
        len += 1;
        if len >= 256 {
            break;
        }
    }
    core::slice::from_raw_parts(ptr, len)
}

// =========================================================================
// dlsym dispatcher for EGL
// =========================================================================

/// Look up an EGL function by name. Called from `dl.rs` when `dlsym` is used
/// on a handle that was opened for `libEGL.so`.
pub fn lookup_egl_function(name: &str) -> *const c_void {
    match name {
        "eglGetPlatformDisplay" => c_abi_egl_get_platform_display as *const c_void,
        "eglGetDisplay" => c_abi_egl_get_display as *const c_void,
        "eglInitialize" => c_abi_egl_initialize as *const c_void,
        "eglTerminate" => c_abi_egl_terminate as *const c_void,
        "eglGetError" => c_abi_egl_get_error as *const c_void,
        "eglBindAPI" => c_abi_egl_bind_api as *const c_void,
        "eglChooseConfig" => c_abi_egl_choose_config as *const c_void,
        "eglGetConfigAttrib" => c_abi_egl_get_config_attrib as *const c_void,
        "eglGetConfigs" => c_abi_egl_get_configs as *const c_void,
        "eglCreateContext" => c_abi_egl_create_context as *const c_void,
        "eglDestroyContext" => c_abi_egl_destroy_context as *const c_void,
        "eglCreatePbufferSurface" => c_abi_egl_create_pbuffer_surface as *const c_void,
        "eglDestroySurface" => c_abi_egl_destroy_surface as *const c_void,
        "eglMakeCurrent" => c_abi_egl_make_current as *const c_void,
        "eglSwapBuffers" => c_abi_egl_swap_buffers as *const c_void,
        "eglGetProcAddress" => c_abi_egl_get_proc_address as *const c_void,
        "eglQueryString" => c_abi_egl_query_string as *const c_void,
        "eglReleaseThread" => c_abi_egl_release_thread as *const c_void,
        "eglQueryContext" => c_abi_egl_query_context as *const c_void,
        "eglQuerySurface" => c_abi_egl_query_surface as *const c_void,
        "eglGetCurrentContext" => c_abi_egl_get_current_context as *const c_void,
        "eglGetCurrentDisplay" => c_abi_egl_get_current_display as *const c_void,
        "eglGetCurrentSurface" => c_abi_egl_get_current_surface as *const c_void,
        "eglWaitGL" => c_abi_egl_wait_gl as *const c_void,
        "eglWaitNative" => c_abi_egl_wait_native as *const c_void,
        "eglSwapInterval" => c_abi_egl_swap_interval as *const c_void,
        "eglSurfaceAttrib" => c_abi_egl_surface_attrib as *const c_void,
        _ => core::ptr::null(),
    }
}
