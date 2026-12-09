//! OpenGL uniform, draw-call, pipeline-state, query, sync, transform-feedback,
//! and sampler stubs for bare-metal WebRender compatibility.

use core::ffi::c_void;

use super::*;

// --- Uniforms ---

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glUniform1i")]
pub unsafe extern "C" fn c_abi_gl_uniform1i(_location: i32, _v0: i32) {}
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glUniform1f")]
pub unsafe extern "C" fn c_abi_gl_uniform1f(_location: i32, _v0: f32) {}
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glUniform2f")]
pub unsafe extern "C" fn c_abi_gl_uniform2f(_location: i32, _v0: f32, _v1: f32) {}
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glUniform3f")]
pub unsafe extern "C" fn c_abi_gl_uniform3f(_location: i32, _v0: f32, _v1: f32, _v2: f32) {}
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glUniform4f")]
pub unsafe extern "C" fn c_abi_gl_uniform4f(
    _location: i32,
    _v0: f32,
    _v1: f32,
    _v2: f32,
    _v3: f32,
) {
}
/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "glUniform1iv")]
pub unsafe extern "C" fn c_abi_gl_uniform1iv(_location: i32, _count: i32, _value: *const i32) {}
/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "glUniform2iv")]
pub unsafe extern "C" fn c_abi_gl_uniform2iv(_location: i32, _count: i32, _value: *const i32) {}
/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "glUniform3iv")]
pub unsafe extern "C" fn c_abi_gl_uniform3iv(_location: i32, _count: i32, _value: *const i32) {}
/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "glUniform4iv")]
pub unsafe extern "C" fn c_abi_gl_uniform4iv(_location: i32, _count: i32, _value: *const i32) {}
/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "glUniform1fv")]
pub unsafe extern "C" fn c_abi_gl_uniform1fv(_location: i32, _count: i32, _value: *const f32) {}
/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "glUniform2fv")]
pub unsafe extern "C" fn c_abi_gl_uniform2fv(_location: i32, _count: i32, _value: *const f32) {}
/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "glUniform3fv")]
pub unsafe extern "C" fn c_abi_gl_uniform3fv(_location: i32, _count: i32, _value: *const f32) {}
/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "glUniform4fv")]
pub unsafe extern "C" fn c_abi_gl_uniform4fv(_location: i32, _count: i32, _value: *const f32) {}
/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "glUniformMatrix2fv")]
pub unsafe extern "C" fn c_abi_gl_uniform_matrix2fv(
    _location: i32,
    _count: i32,
    _transpose: u8,
    _value: *const f32,
) {
}
/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "glUniformMatrix3fv")]
pub unsafe extern "C" fn c_abi_gl_uniform_matrix3fv(
    _location: i32,
    _count: i32,
    _transpose: u8,
    _value: *const f32,
) {
}
/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "glUniformMatrix4fv")]
pub unsafe extern "C" fn c_abi_gl_uniform_matrix4fv(
    _location: i32,
    _count: i32,
    _transpose: u8,
    _value: *const f32,
) {
}

// --- Drawing ---

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glDrawArrays")]
pub unsafe extern "C" fn c_abi_gl_draw_arrays(_mode: u32, _first: i32, _count: i32) {
    static mut DRAW_COUNT: u32 = 0;
    DRAW_COUNT += 1;
    if DRAW_COUNT <= 3 {
        crate::serial_write(b"[GL] glDrawArrays called\r\n");
    }
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "glDrawElements")]
pub unsafe extern "C" fn c_abi_gl_draw_elements(
    _mode: u32,
    _count: i32,
    _type: u32,
    _indices: *const c_void,
) {
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glDrawArraysInstanced")]
pub unsafe extern "C" fn c_abi_gl_draw_arrays_instanced(
    _mode: u32,
    _first: i32,
    _count: i32,
    _instance_count: i32,
) {
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "glDrawElementsInstanced")]
pub unsafe extern "C" fn c_abi_gl_draw_elements_instanced(
    _mode: u32,
    _count: i32,
    _type: u32,
    _indices: *const c_void,
    _instance_count: i32,
) {
}

// --- State ---

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glEnable")]
pub unsafe extern "C" fn c_abi_gl_enable(_cap: u32) {}
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glDisable")]
pub unsafe extern "C" fn c_abi_gl_disable(_cap: u32) {}
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glBlendFunc")]
pub unsafe extern "C" fn c_abi_gl_blend_func(_sfactor: u32, _dfactor: u32) {}
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glBlendFuncSeparate")]
pub unsafe extern "C" fn c_abi_gl_blend_func_separate(
    _src_rgb: u32,
    _dst_rgb: u32,
    _src_a: u32,
    _dst_a: u32,
) {
}
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glBlendEquation")]
pub unsafe extern "C" fn c_abi_gl_blend_equation(_mode: u32) {}
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glBlendEquationSeparate")]
pub unsafe extern "C" fn c_abi_gl_blend_equation_separate(_mode_rgb: u32, _mode_a: u32) {}
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glBlendColor")]
pub unsafe extern "C" fn c_abi_gl_blend_color(_r: f32, _g: f32, _b: f32, _a: f32) {}
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glDepthFunc")]
pub unsafe extern "C" fn c_abi_gl_depth_func(_func: u32) {}
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glDepthMask")]
pub unsafe extern "C" fn c_abi_gl_depth_mask(_flag: u8) {}
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glDepthRangef")]
pub unsafe extern "C" fn c_abi_gl_depth_rangef(_near: f32, _far: f32) {}
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glDepthRange")]
pub unsafe extern "C" fn c_abi_gl_depth_range(_near: f64, _far: f64) {}
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glStencilFunc")]
pub unsafe extern "C" fn c_abi_gl_stencil_func(_func: u32, _ref_: i32, _mask: u32) {}
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glStencilFuncSeparate")]
pub unsafe extern "C" fn c_abi_gl_stencil_func_separate(
    _face: u32,
    _func: u32,
    _ref_: i32,
    _mask: u32,
) {
}
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glStencilOp")]
pub unsafe extern "C" fn c_abi_gl_stencil_op(_sfail: u32, _dpfail: u32, _dppass: u32) {}
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glStencilOpSeparate")]
pub unsafe extern "C" fn c_abi_gl_stencil_op_separate(
    _face: u32,
    _sfail: u32,
    _dpfail: u32,
    _dppass: u32,
) {
}
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glStencilMask")]
pub unsafe extern "C" fn c_abi_gl_stencil_mask(_mask: u32) {}
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glStencilMaskSeparate")]
pub unsafe extern "C" fn c_abi_gl_stencil_mask_separate(_face: u32, _mask: u32) {}
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glColorMask")]
pub unsafe extern "C" fn c_abi_gl_color_mask(_r: u8, _g: u8, _b: u8, _a: u8) {}
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glCullFace")]
pub unsafe extern "C" fn c_abi_gl_cull_face(_mode: u32) {}
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glFrontFace")]
pub unsafe extern "C" fn c_abi_gl_front_face(_mode: u32) {}
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glPolygonOffset")]
pub unsafe extern "C" fn c_abi_gl_polygon_offset(_factor: f32, _units: f32) {}
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glPolygonMode")]
pub unsafe extern "C" fn c_abi_gl_polygon_mode(_face: u32, _mode: u32) {}
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glLineWidth")]
pub unsafe extern "C" fn c_abi_gl_line_width(_width: f32) {}
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glPointSize")]
pub unsafe extern "C" fn c_abi_gl_point_size(_size: f32) {}
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glSampleCoverage")]
pub unsafe extern "C" fn c_abi_gl_sample_coverage(_value: f32, _invert: u8) {}

// --- Draw buffers ---

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "glDrawBuffers")]
pub unsafe extern "C" fn c_abi_gl_draw_buffers(_n: i32, _bufs: *const u32) {}
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glReadBuffer")]
pub unsafe extern "C" fn c_abi_gl_read_buffer(_mode: u32) {}

// --- Queries ---

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "glGenQueries")]
pub unsafe extern "C" fn c_abi_gl_gen_queries(n: i32, ids: *mut u32) {
    for i in 0..n {
        *ids.add(i as usize) = NEXT_QUERY_ID;
        NEXT_QUERY_ID += 1;
    }
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "glDeleteQueries")]
pub unsafe extern "C" fn c_abi_gl_delete_queries(_n: i32, _ids: *const u32) {}
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glBeginQuery")]
pub unsafe extern "C" fn c_abi_gl_begin_query(_target: u32, _id: u32) {}
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glEndQuery")]
pub unsafe extern "C" fn c_abi_gl_end_query(_target: u32) {}
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "glGetQueryObjectuiv")]
pub unsafe extern "C" fn c_abi_gl_get_query_objectuiv(_id: u32, _pname: u32, params: *mut u32) {
    if !params.is_null() {
        *params = 0;
    }
}
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "glGetQueryObjectiv")]
pub unsafe extern "C" fn c_abi_gl_get_query_objectiv(_id: u32, _pname: u32, params: *mut i32) {
    if !params.is_null() {
        *params = 0;
    }
}

// --- Sync ---

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "glFenceSync")]
pub unsafe extern "C" fn c_abi_gl_fence_sync(_condition: u32, _flags: u32) -> *mut c_void {
    core::ptr::dangling_mut::<c_void>() // Non-null fake sync object
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "glDeleteSync")]
pub unsafe extern "C" fn c_abi_gl_delete_sync(_sync: *mut c_void) {}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "glClientWaitSync")]
pub unsafe extern "C" fn c_abi_gl_client_wait_sync(
    _sync: *mut c_void,
    _flags: u32,
    _timeout: u64,
) -> u32 {
    0x911D // GL_ALREADY_SIGNALED
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "glWaitSync")]
pub unsafe extern "C" fn c_abi_gl_wait_sync(_sync: *mut c_void, _flags: u32, _timeout: u64) {}

// --- Misc ---

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glFlush")]
pub unsafe extern "C" fn c_abi_gl_flush() {
    super::flush_active_gpu_viewport();
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glFinish")]
pub unsafe extern "C" fn c_abi_gl_finish() {
    super::flush_active_gpu_viewport();
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glHint")]
pub unsafe extern "C" fn c_abi_gl_hint(_target: u32, _mode: u32) {}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glColorP3ui")]
pub unsafe extern "C" fn c_abi_gl_color_p3ui(_type: u32, _color: u32) {}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "glGetFramebufferAttachmentParameteriv")]
pub unsafe extern "C" fn c_abi_gl_get_framebuffer_attachment_parameteriv(
    _target: u32,
    _attachment: u32,
    _pname: u32,
    params: *mut i32,
) {
    if !params.is_null() {
        *params = 0;
    }
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "glGetRenderbufferParameteriv")]
pub unsafe extern "C" fn c_abi_gl_get_renderbuffer_parameteriv(
    _target: u32,
    _pname: u32,
    params: *mut i32,
) {
    if !params.is_null() {
        *params = 0;
    }
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "glInvalidateFramebuffer")]
pub unsafe extern "C" fn c_abi_gl_invalidate_framebuffer(
    _target: u32,
    _n: i32,
    _attachments: *const u32,
) {
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glVertexAttrib4f")]
pub unsafe extern "C" fn c_abi_gl_vertex_attrib4f(_index: u32, _x: f32, _y: f32, _z: f32, _w: f32) {
}

// --- Transform feedback ---
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glBeginTransformFeedback")]
pub unsafe extern "C" fn c_abi_gl_begin_transform_feedback(_primitive_mode: u32) {}
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glEndTransformFeedback")]
pub unsafe extern "C" fn c_abi_gl_end_transform_feedback() {}
/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "glTransformFeedbackVaryings")]
pub unsafe extern "C" fn c_abi_gl_transform_feedback_varyings(
    _program: u32,
    _count: i32,
    _varyings: *const *const u8,
    _buffer_mode: u32,
) {
}

// --- Sampler ---
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "glGenSamplers")]
pub unsafe extern "C" fn c_abi_gl_gen_samplers(n: i32, samplers: *mut u32) {
    for i in 0..n {
        *samplers.add(i as usize) = NEXT_TEXTURE_ID;
        NEXT_TEXTURE_ID += 1;
    }
}
/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "glDeleteSamplers")]
pub unsafe extern "C" fn c_abi_gl_delete_samplers(_n: i32, _samplers: *const u32) {}
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glBindSampler")]
pub unsafe extern "C" fn c_abi_gl_bind_sampler(_unit: u32, _sampler: u32) {}
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glSamplerParameteri")]
pub unsafe extern "C" fn c_abi_gl_sampler_parameteri(_sampler: u32, _pname: u32, _param: i32) {}
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "glSamplerParameterf")]
pub unsafe extern "C" fn c_abi_gl_sampler_parameterf(_sampler: u32, _pname: u32, _param: f32) {}
