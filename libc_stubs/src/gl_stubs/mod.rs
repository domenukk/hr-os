//! Minimal software OpenGL stub for bare-metal HR-OS.
//!
//! Provides the subset of OpenGL 3.2 functions that WebRender needs.
//! This is NOT a full GL implementation — it's a software rasterizer that
//! handles framebuffer objects, textures, shaders (as no-ops), and
//! `glReadPixels` to produce RGBA pixel output.
//!
//! The rendering approach:
//! - WebRender calls `glClear` → fills the software framebuffer
//! - WebRender calls `glDrawArrays`/`glDrawElements` → no-op (we rely on
//!   the clear color and basic operations)
//! - WebRender calls `glReadPixels` → returns our software framebuffer
//!
//! For a full Servo port, this would be replaced by swgl or llvmpipe.

use core::ffi::c_void;

// =========================================================================
// Software framebuffer state
// =========================================================================

/// Maximum framebuffer size: 800×600 RGBA
const MAX_FB_WIDTH: usize = 1024;
const MAX_FB_HEIGHT: usize = 768;
const MAX_FB_PIXELS: usize = MAX_FB_WIDTH * MAX_FB_HEIGHT * 4;

/// The software framebuffer pixel data
static mut FB_PIXELS: [u8; MAX_FB_PIXELS] = [0u8; MAX_FB_PIXELS];
static mut FB_WIDTH: i32 = 800;
static mut FB_HEIGHT: i32 = 600;

/// Current clear color
static mut CLEAR_R: f32 = 0.0;
static mut CLEAR_G: f32 = 0.0;
static mut CLEAR_B: f32 = 0.0;
static mut CLEAR_A: f32 = 1.0;

/// Current viewport
static mut VIEWPORT_X: i32 = 0;
static mut VIEWPORT_Y: i32 = 0;
static mut VIEWPORT_W: i32 = 800;
static mut VIEWPORT_H: i32 = 600;

/// Next ID counters for GL objects
pub(crate) static mut NEXT_TEXTURE_ID: u32 = 1;
static mut NEXT_BUFFER_ID: u32 = 1;
static mut NEXT_FRAMEBUFFER_ID: u32 = 1;
static mut NEXT_RENDERBUFFER_ID: u32 = 1;
static mut NEXT_SHADER_ID: u32 = 1;
static mut NEXT_PROGRAM_ID: u32 = 1;
static mut NEXT_VAO_ID: u32 = 1;
pub(crate) static mut NEXT_QUERY_ID: u32 = 1;

/// Current bound framebuffer (0 = default)
static mut BOUND_FRAMEBUFFER: u32 = 0;
static mut BOUND_READ_FRAMEBUFFER: u32 = 0;
static mut BOUND_DRAW_FRAMEBUFFER: u32 = 0;

// GL constants
pub const GL_NO_ERROR: u32 = 0;
pub const GL_FRAMEBUFFER: u32 = 0x8D40;
pub const GL_READ_FRAMEBUFFER: u32 = 0x8CA8;
pub const GL_DRAW_FRAMEBUFFER: u32 = 0x8CA9;
pub const GL_FRAMEBUFFER_COMPLETE: u32 = 0x8CD5;
pub const GL_RGBA: u32 = 0x1908;
pub const GL_RGBA8: u32 = 0x8058;
pub const GL_UNSIGNED_BYTE: u32 = 0x1401;
pub const GL_COLOR_BUFFER_BIT: u32 = 0x4000;
pub const GL_DEPTH_BUFFER_BIT: u32 = 0x0100;
pub const GL_STENCIL_BUFFER_BIT: u32 = 0x0400;
pub const GL_TEXTURE_2D: u32 = 0x0DE1;
pub const GL_RENDERBUFFER: u32 = 0x8D41;
pub const GL_COLOR_ATTACHMENT0: u32 = 0x8CE0;
pub const GL_DEPTH_ATTACHMENT: u32 = 0x8D00;
pub const GL_DEPTH_COMPONENT24: u32 = 0x81A6;
pub const GL_VENDOR: u32 = 0x1F00;
pub const GL_RENDERER: u32 = 0x1F01;
pub const GL_VERSION: u32 = 0x1F02;
pub const GL_SHADING_LANGUAGE_VERSION: u32 = 0x8B8C;
pub const GL_EXTENSIONS: u32 = 0x1F03;
pub const GL_MAX_TEXTURE_SIZE: u32 = 0x0D33;
pub const GL_MAX_RENDERBUFFER_SIZE: u32 = 0x84E8;
pub const GL_MAX_VIEWPORT_DIMS: u32 = 0x0D3A;
pub const GL_MAX_TEXTURE_IMAGE_UNITS: u32 = 0x8872;
pub const GL_MAX_COMBINED_TEXTURE_IMAGE_UNITS: u32 = 0x8B4D;
pub const GL_MAX_VERTEX_ATTRIBS: u32 = 0x8869;
pub const GL_MAX_VERTEX_TEXTURE_IMAGE_UNITS: u32 = 0x8B4C;
pub const GL_MAX_VERTEX_UNIFORM_COMPONENTS: u32 = 0x8B4A;
pub const GL_MAX_FRAGMENT_UNIFORM_COMPONENTS: u32 = 0x8B49;
pub const GL_MAX_VARYING_FLOATS: u32 = 0x8B4B;
pub const GL_MAX_COLOR_ATTACHMENTS: u32 = 0x8CDF;
pub const GL_MAX_DRAW_BUFFERS: u32 = 0x8824;
pub const GL_MAX_SAMPLES: u32 = 0x8D57;
pub const GL_NUM_EXTENSIONS: u32 = 0x821D;
pub const GL_COMPILE_STATUS: u32 = 0x8B81;
pub const GL_LINK_STATUS: u32 = 0x8B82;
pub const GL_VALIDATE_STATUS: u32 = 0x8B83;
pub const GL_INFO_LOG_LENGTH: u32 = 0x8B84;
pub const GL_DELETE_STATUS: u32 = 0x8B80;
pub const GL_ACTIVE_UNIFORMS: u32 = 0x8B86;
pub const GL_ACTIVE_ATTRIBUTES: u32 = 0x8B89;
pub const GL_ATTACHED_SHADERS: u32 = 0x8B85;
pub const GL_TRUE: u8 = 1;

// =========================================================================
// GL function implementations
// =========================================================================

// --- Error & State ---

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glGetError")]
pub unsafe extern "C" fn c_abi_gl_get_error() -> u32 {
    GL_NO_ERROR
}

#[cfg(target_os = "none")]
core::arch::global_asm!(".weak hr_gpu_backend_kind", ".weak hr_gpu_flush_rect");

#[cfg(target_os = "none")]
extern "C" {
    #[linkage = "weak"]
    static hr_gpu_backend_kind: *const u8;
    #[linkage = "weak"]
    static hr_gpu_flush_rect: *const u8;
}

pub(crate) unsafe fn active_gpu_backend_kind() -> i64 {
    #[cfg(target_os = "none")]
    {
        let addr = core::ptr::read_volatile(&raw const hr_gpu_backend_kind) as usize;
        if addr != 0 {
            let f: unsafe extern "C" fn() -> i64 = core::mem::transmute(addr);
            return f();
        }
    }
    0
}

pub(crate) unsafe fn flush_active_gpu_viewport() {
    #[cfg(target_os = "none")]
    {
        let addr = core::ptr::read_volatile(&raw const hr_gpu_flush_rect) as usize;
        if addr != 0 && VIEWPORT_W > 0 && VIEWPORT_H > 0 {
            let f: unsafe extern "C" fn(i64, i64, i64, i64) -> i64 = core::mem::transmute(addr);
            let rc = f(
                i64::from(VIEWPORT_X.max(0)),
                i64::from(VIEWPORT_Y.max(0)),
                i64::from(VIEWPORT_W),
                i64::from(VIEWPORT_H),
            );
            if rc < 0 && crate::is_serial_verbose() {
                crate::serial_log(b"[GL] hr_gpu_flush_rect failed");
            }
        }
    }
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "glGetString")]
pub unsafe extern "C" fn c_abi_gl_get_string(name: u32) -> *const u8 {
    let backend = active_gpu_backend_kind();
    match name {
        GL_VENDOR => match backend {
            3..=5 => c"HR-OS VirtIO-GPU".as_ptr().cast::<u8>(),
            _ => c"HR-OS Software Renderer".as_ptr().cast::<u8>(),
        },
        GL_RENDERER => match backend {
            5 => c"HR-OS VirtIO-GPU (Venus/Vulkan)".as_ptr().cast::<u8>(),
            4 => c"HR-OS VirtIO-GPU (Virgl3D)".as_ptr().cast::<u8>(),
            3 => c"HR-OS VirtIO-GPU 2D + SWGL".as_ptr().cast::<u8>(),
            _ => c"HR-OS SWGL".as_ptr().cast::<u8>(),
        },
        GL_VERSION => c"3.2 HR-OS".as_ptr().cast::<u8>(),
        GL_SHADING_LANGUAGE_VERSION => c"1.50".as_ptr().cast::<u8>(),
        GL_EXTENSIONS => c"".as_ptr().cast::<u8>(),
        _ => c"".as_ptr().cast::<u8>(),
    }
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "glGetStringi")]
pub unsafe extern "C" fn c_abi_gl_get_stringi(name: u32, _index: u32) -> *const u8 {
    c_abi_gl_get_string(name)
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "glGetIntegerv")]
pub unsafe extern "C" fn c_abi_gl_get_integerv(pname: u32, params: *mut i32) {
    if params.is_null() {
        return;
    }
    *params = match pname {
        GL_MAX_TEXTURE_SIZE => 4096,
        GL_MAX_RENDERBUFFER_SIZE => 4096,
        GL_MAX_TEXTURE_IMAGE_UNITS => 16,
        GL_MAX_COMBINED_TEXTURE_IMAGE_UNITS => 48,
        GL_MAX_VERTEX_ATTRIBS => 16,
        GL_MAX_VERTEX_TEXTURE_IMAGE_UNITS => 16,
        GL_MAX_VERTEX_UNIFORM_COMPONENTS => 1024,
        GL_MAX_FRAGMENT_UNIFORM_COMPONENTS => 1024,
        GL_MAX_VARYING_FLOATS => 64,
        GL_MAX_COLOR_ATTACHMENTS => 8,
        GL_MAX_DRAW_BUFFERS => 8,
        GL_MAX_SAMPLES => 4,
        GL_NUM_EXTENSIONS => 0,
        GL_MAX_VIEWPORT_DIMS => {
            *params = MAX_FB_WIDTH as i32;
            *params.add(1) = MAX_FB_HEIGHT as i32;
            return;
        }
        GL_FRAMEBUFFER => BOUND_FRAMEBUFFER as i32,
        _ => 0,
    };
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "glGetFloatv")]
pub unsafe extern "C" fn c_abi_gl_get_floatv(_pname: u32, params: *mut f32) {
    if !params.is_null() {
        *params = 0.0;
    }
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "glGetBooleanv")]
pub unsafe extern "C" fn c_abi_gl_get_booleanv(_pname: u32, params: *mut u8) {
    if !params.is_null() {
        *params = 0;
    }
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glIsEnabled")]
pub unsafe extern "C" fn c_abi_gl_is_enabled(_cap: u32) -> u8 {
    0
}

// --- Viewport & Scissor ---

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glViewport")]
pub unsafe extern "C" fn c_abi_gl_viewport(x: i32, y: i32, width: i32, height: i32) {
    VIEWPORT_X = x;
    VIEWPORT_Y = y;
    VIEWPORT_W = width;
    VIEWPORT_H = height;
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glScissor")]
pub unsafe extern "C" fn c_abi_gl_scissor(_x: i32, _y: i32, _w: i32, _h: i32) {}

// --- Clear ---

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glClearColor")]
pub unsafe extern "C" fn c_abi_gl_clear_color(r: f32, g: f32, b: f32, a: f32) {
    static mut LOG_COUNT: u32 = 0;
    if LOG_COUNT < 5 {
        crate::serial_write(b"[GL] glClearColor(");
        let mut buf = [0u8; 10];
        let s = crate::format_u32((r * 255.0) as u32, &mut buf);
        crate::serial_write(s);
        crate::serial_write(b",");
        let s = crate::format_u32((g * 255.0) as u32, &mut buf);
        crate::serial_write(s);
        crate::serial_write(b",");
        let s = crate::format_u32((b * 255.0) as u32, &mut buf);
        crate::serial_write(s);
        crate::serial_write(b",");
        let s = crate::format_u32((a * 255.0) as u32, &mut buf);
        crate::serial_write(s);
        crate::serial_write(b")\r\n");
        LOG_COUNT += 1;
    }
    CLEAR_R = r;
    CLEAR_G = g;
    CLEAR_B = b;
    CLEAR_A = a;
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glClear")]
pub unsafe extern "C" fn c_abi_gl_clear(mask: u32) {
    static mut LOG_COUNT: u32 = 0;
    if mask & GL_COLOR_BUFFER_BIT != 0 {
        if LOG_COUNT < 5 {
            crate::serial_write(b"[GL] glClear(COLOR) r=");
            let mut buf = [0u8; 10];
            let s = crate::format_u32((CLEAR_R * 255.0) as u32, &mut buf);
            crate::serial_write(s);
            crate::serial_write(b" g=");
            let s = crate::format_u32((CLEAR_G * 255.0) as u32, &mut buf);
            crate::serial_write(s);
            crate::serial_write(b" b=");
            let s = crate::format_u32((CLEAR_B * 255.0) as u32, &mut buf);
            crate::serial_write(s);
            crate::serial_write(b" fb=");
            let s = crate::format_u32(BOUND_FRAMEBUFFER, &mut buf);
            crate::serial_write(s);
            crate::serial_write(b"\r\n");
            LOG_COUNT += 1;
        }
        let r = (CLEAR_R * 255.0) as u8;
        let g = (CLEAR_G * 255.0) as u8;
        let b = (CLEAR_B * 255.0) as u8;
        let a = (CLEAR_A * 255.0) as u8;
        let w = FB_WIDTH as usize;
        let h = FB_HEIGHT as usize;
        for y in 0..h {
            for x in 0..w {
                let off = (y * w + x) * 4;
                if off + 3 < MAX_FB_PIXELS {
                    FB_PIXELS[off] = r;
                    FB_PIXELS[off + 1] = g;
                    FB_PIXELS[off + 2] = b;
                    FB_PIXELS[off + 3] = a;
                }
            }
        }
    }
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glClearDepthf")]
pub unsafe extern "C" fn c_abi_gl_clear_depthf(_depth: f32) {}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glClearDepth")]
pub unsafe extern "C" fn c_abi_gl_clear_depth(_depth: f64) {}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glClearStencil")]
pub unsafe extern "C" fn c_abi_gl_clear_stencil(_s: i32) {}

// --- Framebuffer ---

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "glGenFramebuffers")]
pub unsafe extern "C" fn c_abi_gl_gen_framebuffers(n: i32, framebuffers: *mut u32) {
    for i in 0..n {
        *framebuffers.add(i as usize) = NEXT_FRAMEBUFFER_ID;
        NEXT_FRAMEBUFFER_ID += 1;
    }
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "glDeleteFramebuffers")]
pub unsafe extern "C" fn c_abi_gl_delete_framebuffers(_n: i32, _framebuffers: *const u32) {}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glBindFramebuffer")]
pub unsafe extern "C" fn c_abi_gl_bind_framebuffer(target: u32, framebuffer: u32) {
    match target {
        GL_FRAMEBUFFER => {
            BOUND_FRAMEBUFFER = framebuffer;
            BOUND_READ_FRAMEBUFFER = framebuffer;
            BOUND_DRAW_FRAMEBUFFER = framebuffer;
        }
        GL_READ_FRAMEBUFFER => BOUND_READ_FRAMEBUFFER = framebuffer,
        GL_DRAW_FRAMEBUFFER => BOUND_DRAW_FRAMEBUFFER = framebuffer,
        _ => BOUND_FRAMEBUFFER = framebuffer,
    }
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glCheckFramebufferStatus")]
pub unsafe extern "C" fn c_abi_gl_check_framebuffer_status(_target: u32) -> u32 {
    GL_FRAMEBUFFER_COMPLETE
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glFramebufferTexture2D")]
pub unsafe extern "C" fn c_abi_gl_framebuffer_texture2_d(
    _target: u32,
    _attachment: u32,
    _textarget: u32,
    _texture: u32,
    _level: i32,
) {
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glFramebufferRenderbuffer")]
pub unsafe extern "C" fn c_abi_gl_framebuffer_renderbuffer(
    _target: u32,
    _attachment: u32,
    _renderbuffer_target: u32,
    _renderbuffer: u32,
) {
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glBlitFramebuffer")]
pub unsafe extern "C" fn c_abi_gl_blit_framebuffer(
    _src_x0: i32,
    _src_y0: i32,
    _src_x1: i32,
    _src_y1: i32,
    _dst_x0: i32,
    _dst_y0: i32,
    _dst_x1: i32,
    _dst_y1: i32,
    _mask: u32,
    _filter: u32,
) {
}

// --- ReadPixels (critical: this is how Servo captures the rendered image) ---

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "glReadPixels")]
pub unsafe extern "C" fn c_abi_gl_read_pixels(
    x: i32,
    y: i32,
    width: i32,
    height: i32,
    _format: u32,
    _type: u32,
    pixels: *mut c_void,
) {
    if pixels.is_null() || width <= 0 || height <= 0 {
        return;
    }
    static mut LOG_COUNT: u32 = 0;
    if LOG_COUNT < 3 {
        crate::serial_write(b"[GL] glReadPixels x=");
        let mut buf = [0u8; 10];
        let s = crate::format_u32(x as u32, &mut buf);
        crate::serial_write(s);
        crate::serial_write(b" y=");
        let s = crate::format_u32(y as u32, &mut buf);
        crate::serial_write(s);
        crate::serial_write(b" w=");
        let s = crate::format_u32(width as u32, &mut buf);
        crate::serial_write(s);
        crate::serial_write(b" h=");
        let s = crate::format_u32(height as u32, &mut buf);
        crate::serial_write(s);
        crate::serial_write(b" fb=");
        let s = crate::format_u32(BOUND_READ_FRAMEBUFFER, &mut buf);
        crate::serial_write(s);
        // Show first 4 pixel values from FB_PIXELS
        crate::serial_write(b" px0=[");
        for (i, &px) in FB_PIXELS[..4].iter().enumerate() {
            let s = crate::format_u32(px as u32, &mut buf);
            crate::serial_write(s);
            if i < 3 {
                crate::serial_write(b",");
            }
        }
        crate::serial_write(b"]\r\n");
        LOG_COUNT += 1;
    }
    let dst = pixels as *mut u8;
    let fb_w = FB_WIDTH as usize;
    let fb_h = FB_HEIGHT as usize;
    let fb_pitch = fb_w * 4; // row pitch in bytes

    // Read from the software framebuffer with OpenGL bottom-up Y coordinate origin inversion
    let h_usize = height as usize;
    let w_usize = width as usize;
    for row in 0..h_usize {
        // Bottom-up Y coordinate origin inversion: OpenGL bottom row corresponds to top of source region
        let inv_row = if h_usize > 0 { h_usize - 1 - row } else { 0 };
        let src_y = (y as usize + inv_row).min(fb_h.saturating_sub(1));
        for col in 0..w_usize {
            let src_x = (x as usize + col).min(fb_w.saturating_sub(1));
            let src_off = src_y * fb_pitch + src_x * 4;
            let dst_off = (row * w_usize + col) * 4;
            if src_off + 3 < MAX_FB_PIXELS {
                *dst.add(dst_off) = FB_PIXELS[src_off]; // R
                *dst.add(dst_off + 1) = FB_PIXELS[src_off + 1]; // G
                *dst.add(dst_off + 2) = FB_PIXELS[src_off + 2]; // B
                *dst.add(dst_off + 3) = FB_PIXELS[src_off + 3]; // A
            }
        }
    }
}

// --- Renderbuffer ---

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "glGenRenderbuffers")]
pub unsafe extern "C" fn c_abi_gl_gen_renderbuffers(n: i32, renderbuffers: *mut u32) {
    for i in 0..n {
        *renderbuffers.add(i as usize) = NEXT_RENDERBUFFER_ID;
        NEXT_RENDERBUFFER_ID += 1;
    }
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "glDeleteRenderbuffers")]
pub unsafe extern "C" fn c_abi_gl_delete_renderbuffers(_n: i32, _renderbuffers: *const u32) {}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glBindRenderbuffer")]
pub unsafe extern "C" fn c_abi_gl_bind_renderbuffer(_target: u32, _renderbuffer: u32) {}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glRenderbufferStorage")]
pub unsafe extern "C" fn c_abi_gl_renderbuffer_storage(
    _target: u32,
    _internal_format: u32,
    _width: i32,
    _height: i32,
) {
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glRenderbufferStorageMultisample")]
pub unsafe extern "C" fn c_abi_gl_renderbuffer_storage_multisample(
    _target: u32,
    _samples: i32,
    _internal_format: u32,
    _width: i32,
    _height: i32,
) {
}

// --- Textures ---

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "glGenTextures")]
pub unsafe extern "C" fn c_abi_gl_gen_textures(n: i32, textures: *mut u32) {
    for i in 0..n {
        *textures.add(i as usize) = NEXT_TEXTURE_ID;
        NEXT_TEXTURE_ID += 1;
    }
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "glDeleteTextures")]
pub unsafe extern "C" fn c_abi_gl_delete_textures(_n: i32, _textures: *const u32) {}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glBindTexture")]
pub unsafe extern "C" fn c_abi_gl_bind_texture(_target: u32, _texture: u32) {}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glActiveTexture")]
pub unsafe extern "C" fn c_abi_gl_active_texture(_texture: u32) {}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "glTexImage2D")]
pub unsafe extern "C" fn c_abi_gl_tex_image2_d(
    _target: u32,
    _level: i32,
    _internal_format: i32,
    _width: i32,
    _height: i32,
    _border: i32,
    _format: u32,
    _type: u32,
    _pixels: *const c_void,
) {
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "glTexSubImage2D")]
pub unsafe extern "C" fn c_abi_gl_tex_sub_image2_d(
    _target: u32,
    _level: i32,
    _xoffset: i32,
    _yoffset: i32,
    _width: i32,
    _height: i32,
    _format: u32,
    _type: u32,
    _pixels: *const c_void,
) {
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glTexParameteri")]
pub unsafe extern "C" fn c_abi_gl_tex_parameteri(_target: u32, _pname: u32, _param: i32) {}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glTexParameterf")]
pub unsafe extern "C" fn c_abi_gl_tex_parameterf(_target: u32, _pname: u32, _param: f32) {}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "glTexParameteriv")]
pub unsafe extern "C" fn c_abi_gl_tex_parameteriv(_target: u32, _pname: u32, _params: *const i32) {}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glPixelStorei")]
pub unsafe extern "C" fn c_abi_gl_pixel_storei(_pname: u32, _param: i32) {}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glGenerateMipmap")]
pub unsafe extern "C" fn c_abi_gl_generate_mipmap(_target: u32) {}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "glGetTexParameteriv")]
pub unsafe extern "C" fn c_abi_gl_get_tex_parameteriv(_target: u32, _pname: u32, params: *mut i32) {
    if !params.is_null() {
        *params = 0;
    }
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glCopyTexSubImage2D")]
pub unsafe extern "C" fn c_abi_gl_copy_tex_sub_image2_d(
    _target: u32,
    _level: i32,
    _xoffset: i32,
    _yoffset: i32,
    _x: i32,
    _y: i32,
    _width: i32,
    _height: i32,
) {
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glTexStorage2D")]
pub unsafe extern "C" fn c_abi_gl_tex_storage2_d(
    _target: u32,
    _levels: i32,
    _internal_format: u32,
    _width: i32,
    _height: i32,
) {
}

// --- Buffers ---

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "glGenBuffers")]
pub unsafe extern "C" fn c_abi_gl_gen_buffers(n: i32, buffers: *mut u32) {
    for i in 0..n {
        *buffers.add(i as usize) = NEXT_BUFFER_ID;
        NEXT_BUFFER_ID += 1;
    }
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "glDeleteBuffers")]
pub unsafe extern "C" fn c_abi_gl_delete_buffers(_n: i32, _buffers: *const u32) {}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glBindBuffer")]
pub unsafe extern "C" fn c_abi_gl_bind_buffer(_target: u32, _buffer: u32) {}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "glBufferData")]
pub unsafe extern "C" fn c_abi_gl_buffer_data(
    _target: u32,
    _size: isize,
    _data: *const c_void,
    _usage: u32,
) {
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "glBufferSubData")]
pub unsafe extern "C" fn c_abi_gl_buffer_sub_data(
    _target: u32,
    _offset: isize,
    _size: isize,
    _data: *const c_void,
) {
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "glMapBufferRange")]
pub unsafe extern "C" fn c_abi_gl_map_buffer_range(
    _target: u32,
    _offset: isize,
    _length: isize,
    _access: u32,
) -> *mut c_void {
    core::ptr::null_mut()
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glUnmapBuffer")]
pub unsafe extern "C" fn c_abi_gl_unmap_buffer(_target: u32) -> u8 {
    GL_TRUE
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glCopyBufferSubData")]
pub unsafe extern "C" fn c_abi_gl_copy_buffer_sub_data(
    _read_target: u32,
    _write_target: u32,
    _read_offset: isize,
    _write_offset: isize,
    _size: isize,
) {
}

// --- Vertex arrays ---

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "glGenVertexArrays")]
pub unsafe extern "C" fn c_abi_gl_gen_vertex_arrays(n: i32, arrays: *mut u32) {
    for i in 0..n {
        *arrays.add(i as usize) = NEXT_VAO_ID;
        NEXT_VAO_ID += 1;
    }
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "glDeleteVertexArrays")]
pub unsafe extern "C" fn c_abi_gl_delete_vertex_arrays(_n: i32, _arrays: *const u32) {}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glBindVertexArray")]
pub unsafe extern "C" fn c_abi_gl_bind_vertex_array(_array: u32) {}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glEnableVertexAttribArray")]
pub unsafe extern "C" fn c_abi_gl_enable_vertex_attrib_array(_index: u32) {}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glDisableVertexAttribArray")]
pub unsafe extern "C" fn c_abi_gl_disable_vertex_attrib_array(_index: u32) {}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "glVertexAttribPointer")]
pub unsafe extern "C" fn c_abi_gl_vertex_attrib_pointer(
    _index: u32,
    _size: i32,
    _type: u32,
    _normalized: u8,
    _stride: i32,
    _pointer: *const c_void,
) {
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "glVertexAttribIPointer")]
pub unsafe extern "C" fn c_abi_gl_vertex_attrib_i_pointer(
    _index: u32,
    _size: i32,
    _type: u32,
    _stride: i32,
    _pointer: *const c_void,
) {
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glVertexAttribDivisor")]
pub unsafe extern "C" fn c_abi_gl_vertex_attrib_divisor(_index: u32, _divisor: u32) {}

// --- Shaders ---

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glCreateShader")]
pub unsafe extern "C" fn c_abi_gl_create_shader(_type: u32) -> u32 {
    let id = NEXT_SHADER_ID;
    NEXT_SHADER_ID += 1;
    id
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glDeleteShader")]
pub unsafe extern "C" fn c_abi_gl_delete_shader(_shader: u32) {}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "glShaderSource")]
pub unsafe extern "C" fn c_abi_gl_shader_source(
    _shader: u32,
    _count: i32,
    _string: *const *const u8,
    _length: *const i32,
) {
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glCompileShader")]
pub unsafe extern "C" fn c_abi_gl_compile_shader(_shader: u32) {}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "glGetShaderiv")]
pub unsafe extern "C" fn c_abi_gl_get_shaderiv(_shader: u32, pname: u32, params: *mut i32) {
    if params.is_null() {
        return;
    }
    *params = match pname {
        GL_COMPILE_STATUS => 1, // GL_TRUE
        GL_INFO_LOG_LENGTH => 0,
        GL_DELETE_STATUS => 0,
        _ => 0,
    };
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "glGetShaderInfoLog")]
pub unsafe extern "C" fn c_abi_gl_get_shader_info_log(
    _shader: u32,
    _buf_size: i32,
    length: *mut i32,
    _info_log: *mut u8,
) {
    if !length.is_null() {
        *length = 0;
    }
}

// --- Programs ---

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glCreateProgram")]
pub unsafe extern "C" fn c_abi_gl_create_program() -> u32 {
    let id = NEXT_PROGRAM_ID;
    NEXT_PROGRAM_ID += 1;
    id
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glDeleteProgram")]
pub unsafe extern "C" fn c_abi_gl_delete_program(_program: u32) {}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glAttachShader")]
pub unsafe extern "C" fn c_abi_gl_attach_shader(_program: u32, _shader: u32) {}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glDetachShader")]
pub unsafe extern "C" fn c_abi_gl_detach_shader(_program: u32, _shader: u32) {}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glLinkProgram")]
pub unsafe extern "C" fn c_abi_gl_link_program(_program: u32) {}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glUseProgram")]
pub unsafe extern "C" fn c_abi_gl_use_program(_program: u32) {}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glValidateProgram")]
pub unsafe extern "C" fn c_abi_gl_validate_program(_program: u32) {}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "glGetProgramiv")]
pub unsafe extern "C" fn c_abi_gl_get_programiv(_program: u32, pname: u32, params: *mut i32) {
    if params.is_null() {
        return;
    }
    *params = match pname {
        GL_LINK_STATUS => 1,
        GL_VALIDATE_STATUS => 1,
        GL_INFO_LOG_LENGTH => 0,
        GL_ACTIVE_UNIFORMS => 16,
        GL_ACTIVE_ATTRIBUTES => 4,
        GL_ATTACHED_SHADERS => 0,
        GL_DELETE_STATUS => 0,
        _ => 0,
    };
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "glGetProgramInfoLog")]
pub unsafe extern "C" fn c_abi_gl_get_program_info_log(
    _program: u32,
    _buf_size: i32,
    length: *mut i32,
    _info_log: *mut u8,
) {
    if !length.is_null() {
        *length = 0;
    }
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "glGetUniformLocation")]
pub unsafe extern "C" fn c_abi_gl_get_uniform_location(_program: u32, _name: *const u8) -> i32 {
    // Return incrementing valid locations so WebRender proceeds with rendering.
    // -1 causes WebRender to skip all draw calls.
    static mut NEXT_LOC: i32 = 0;
    let loc = NEXT_LOC;
    NEXT_LOC += 1;
    loc
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "glGetAttribLocation")]
pub unsafe extern "C" fn c_abi_gl_get_attrib_location(_program: u32, _name: *const u8) -> i32 {
    static mut NEXT_ATTR: i32 = 0;
    let loc = NEXT_ATTR;
    NEXT_ATTR += 1;
    loc
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "glBindAttribLocation")]
pub unsafe extern "C" fn c_abi_gl_bind_attrib_location(
    _program: u32,
    _index: u32,
    _name: *const u8,
) {
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "glGetActiveUniform")]
pub unsafe extern "C" fn c_abi_gl_get_active_uniform(
    _program: u32,
    index: u32,
    buf_size: i32,
    length: *mut i32,
    size: *mut i32,
    type_: *mut u32,
    name: *mut u8,
) {
    // Return a fake uniform name like "u0", "u1", etc.
    if !size.is_null() {
        *size = 1;
    }
    if !type_.is_null() {
        *type_ = 0x8B5C;
    } // GL_FLOAT_VEC4
    if !name.is_null() && buf_size > 0 {
        let n = [b'u', b'0' + (index % 10) as u8, 0];
        let copy_len = core::cmp::min(buf_size as usize, 3);
        core::ptr::copy_nonoverlapping(n.as_ptr(), name, copy_len);
        if !length.is_null() {
            *length = (copy_len - 1) as i32;
        }
    }
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "glGetActiveAttrib")]
pub unsafe extern "C" fn c_abi_gl_get_active_attrib(
    _program: u32,
    index: u32,
    buf_size: i32,
    length: *mut i32,
    size: *mut i32,
    type_: *mut u32,
    name: *mut u8,
) {
    // Return a fake attribute name like "a0", "a1", etc.
    if !size.is_null() {
        *size = 1;
    }
    if !type_.is_null() {
        *type_ = 0x8B5C;
    } // GL_FLOAT_VEC4
    if !name.is_null() && buf_size > 0 {
        let n = [b'a', b'0' + (index % 10) as u8, 0];
        let copy_len = core::cmp::min(buf_size as usize, 3);
        core::ptr::copy_nonoverlapping(n.as_ptr(), name, copy_len);
        if !length.is_null() {
            *length = (copy_len - 1) as i32;
        }
    }
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "glGetUniformBlockIndex")]
pub unsafe extern "C" fn c_abi_gl_get_uniform_block_index(_program: u32, _name: *const u8) -> u32 {
    0xFFFFFFFF // GL_INVALID_INDEX
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glUniformBlockBinding")]
pub unsafe extern "C" fn c_abi_gl_uniform_block_binding(
    _program: u32,
    _block_index: u32,
    _block_binding: u32,
) {
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glBindBufferBase")]
pub unsafe extern "C" fn c_abi_gl_bind_buffer_base(_target: u32, _index: u32, _buffer: u32) {}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glBindBufferRange")]
pub unsafe extern "C" fn c_abi_gl_bind_buffer_range(
    _target: u32,
    _index: u32,
    _buffer: u32,
    _offset: isize,
    _size: isize,
) {
}

mod gl_draw_state;
pub use gl_draw_state::*;

mod gl_lookup;
pub use gl_lookup::{lookup_gl_function, lookup_gl_function_bytes};
