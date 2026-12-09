//! Static OpenGL and EGL symbol lookup table for `eglGetProcAddress` and `dlsym`.

use core::ffi::c_void;

use super::*;
use crate::egl_stubs::*;

macro_rules! gl_proc_table {
    ($(($name:literal, $sym:ident)),* $(,)?) => {
        &[ $(($name.as_bytes(), $sym as *const c_void)),* ]
    };
}

const GL_PROC_TABLE: &[(&[u8], *const c_void)] = gl_proc_table! {
    ("glGetError", c_abi_gl_get_error),
    ("glGetString", c_abi_gl_get_string),
    ("glGetStringi", c_abi_gl_get_stringi),
    ("glGetIntegerv", c_abi_gl_get_integerv),
    ("glGetFloatv", c_abi_gl_get_floatv),
    ("glGetBooleanv", c_abi_gl_get_booleanv),
    ("glIsEnabled", c_abi_gl_is_enabled),
    ("glViewport", c_abi_gl_viewport),
    ("glScissor", c_abi_gl_scissor),
    ("glClearColor", c_abi_gl_clear_color),
    ("glClear", c_abi_gl_clear),
    ("glClearDepthf", c_abi_gl_clear_depthf),
    ("glClearDepth", c_abi_gl_clear_depth),
    ("glClearStencil", c_abi_gl_clear_stencil),
    ("glGenFramebuffers", c_abi_gl_gen_framebuffers),
    ("glDeleteFramebuffers", c_abi_gl_delete_framebuffers),
    ("glBindFramebuffer", c_abi_gl_bind_framebuffer),
    ("glCheckFramebufferStatus", c_abi_gl_check_framebuffer_status),
    ("glFramebufferTexture2D", c_abi_gl_framebuffer_texture2_d),
    ("glFramebufferRenderbuffer", c_abi_gl_framebuffer_renderbuffer),
    ("glBlitFramebuffer", c_abi_gl_blit_framebuffer),
    ("glReadPixels", c_abi_gl_read_pixels),
    ("glGenRenderbuffers", c_abi_gl_gen_renderbuffers),
    ("glDeleteRenderbuffers", c_abi_gl_delete_renderbuffers),
    ("glBindRenderbuffer", c_abi_gl_bind_renderbuffer),
    ("glRenderbufferStorage", c_abi_gl_renderbuffer_storage),
    ("glRenderbufferStorageMultisample", c_abi_gl_renderbuffer_storage_multisample),
    ("glGenTextures", c_abi_gl_gen_textures),
    ("glDeleteTextures", c_abi_gl_delete_textures),
    ("glBindTexture", c_abi_gl_bind_texture),
    ("glActiveTexture", c_abi_gl_active_texture),
    ("glTexImage2D", c_abi_gl_tex_image2_d),
    ("glTexSubImage2D", c_abi_gl_tex_sub_image2_d),
    ("glTexParameteri", c_abi_gl_tex_parameteri),
    ("glTexParameterf", c_abi_gl_tex_parameterf),
    ("glTexParameteriv", c_abi_gl_tex_parameteriv),
    ("glPixelStorei", c_abi_gl_pixel_storei),
    ("glGenerateMipmap", c_abi_gl_generate_mipmap),
    ("glGetTexParameteriv", c_abi_gl_get_tex_parameteriv),
    ("glCopyTexSubImage2D", c_abi_gl_copy_tex_sub_image2_d),
    ("glTexStorage2D", c_abi_gl_tex_storage2_d),
    ("glGenBuffers", c_abi_gl_gen_buffers),
    ("glDeleteBuffers", c_abi_gl_delete_buffers),
    ("glBindBuffer", c_abi_gl_bind_buffer),
    ("glBufferData", c_abi_gl_buffer_data),
    ("glBufferSubData", c_abi_gl_buffer_sub_data),
    ("glMapBufferRange", c_abi_gl_map_buffer_range),
    ("glUnmapBuffer", c_abi_gl_unmap_buffer),
    ("glCopyBufferSubData", c_abi_gl_copy_buffer_sub_data),
    ("glGenVertexArrays", c_abi_gl_gen_vertex_arrays),
    ("glDeleteVertexArrays", c_abi_gl_delete_vertex_arrays),
    ("glBindVertexArray", c_abi_gl_bind_vertex_array),
    ("glEnableVertexAttribArray", c_abi_gl_enable_vertex_attrib_array),
    ("glDisableVertexAttribArray", c_abi_gl_disable_vertex_attrib_array),
    ("glVertexAttribPointer", c_abi_gl_vertex_attrib_pointer),
    ("glVertexAttribIPointer", c_abi_gl_vertex_attrib_i_pointer),
    ("glVertexAttribDivisor", c_abi_gl_vertex_attrib_divisor),
    ("glCreateShader", c_abi_gl_create_shader),
    ("glDeleteShader", c_abi_gl_delete_shader),
    ("glShaderSource", c_abi_gl_shader_source),
    ("glCompileShader", c_abi_gl_compile_shader),
    ("glGetShaderiv", c_abi_gl_get_shaderiv),
    ("glGetShaderInfoLog", c_abi_gl_get_shader_info_log),
    ("glCreateProgram", c_abi_gl_create_program),
    ("glDeleteProgram", c_abi_gl_delete_program),
    ("glAttachShader", c_abi_gl_attach_shader),
    ("glDetachShader", c_abi_gl_detach_shader),
    ("glLinkProgram", c_abi_gl_link_program),
    ("glUseProgram", c_abi_gl_use_program),
    ("glValidateProgram", c_abi_gl_validate_program),
    ("glGetProgramiv", c_abi_gl_get_programiv),
    ("glGetProgramInfoLog", c_abi_gl_get_program_info_log),
    ("glGetUniformLocation", c_abi_gl_get_uniform_location),
    ("glGetAttribLocation", c_abi_gl_get_attrib_location),
    ("glBindAttribLocation", c_abi_gl_bind_attrib_location),
    ("glGetActiveUniform", c_abi_gl_get_active_uniform),
    ("glGetActiveAttrib", c_abi_gl_get_active_attrib),
    ("glGetUniformBlockIndex", c_abi_gl_get_uniform_block_index),
    ("glUniformBlockBinding", c_abi_gl_uniform_block_binding),
    ("glBindBufferBase", c_abi_gl_bind_buffer_base),
    ("glBindBufferRange", c_abi_gl_bind_buffer_range),
    ("glUniform1i", c_abi_gl_uniform1i),
    ("glUniform1f", c_abi_gl_uniform1f),
    ("glUniform2f", c_abi_gl_uniform2f),
    ("glUniform3f", c_abi_gl_uniform3f),
    ("glUniform4f", c_abi_gl_uniform4f),
    ("glUniform1iv", c_abi_gl_uniform1iv),
    ("glUniform2iv", c_abi_gl_uniform2iv),
    ("glUniform3iv", c_abi_gl_uniform3iv),
    ("glUniform4iv", c_abi_gl_uniform4iv),
    ("glUniform1fv", c_abi_gl_uniform1fv),
    ("glUniform2fv", c_abi_gl_uniform2fv),
    ("glUniform3fv", c_abi_gl_uniform3fv),
    ("glUniform4fv", c_abi_gl_uniform4fv),
    ("glUniformMatrix2fv", c_abi_gl_uniform_matrix2fv),
    ("glUniformMatrix3fv", c_abi_gl_uniform_matrix3fv),
    ("glUniformMatrix4fv", c_abi_gl_uniform_matrix4fv),
    ("glDrawArrays", c_abi_gl_draw_arrays),
    ("glDrawElements", c_abi_gl_draw_elements),
    ("glDrawArraysInstanced", c_abi_gl_draw_arrays_instanced),
    ("glDrawElementsInstanced", c_abi_gl_draw_elements_instanced),
    ("glEnable", c_abi_gl_enable),
    ("glDisable", c_abi_gl_disable),
    ("glBlendFunc", c_abi_gl_blend_func),
    ("glBlendFuncSeparate", c_abi_gl_blend_func_separate),
    ("glBlendEquation", c_abi_gl_blend_equation),
    ("glBlendEquationSeparate", c_abi_gl_blend_equation_separate),
    ("glBlendColor", c_abi_gl_blend_color),
    ("glDepthFunc", c_abi_gl_depth_func),
    ("glDepthMask", c_abi_gl_depth_mask),
    ("glDepthRangef", c_abi_gl_depth_rangef),
    ("glDepthRange", c_abi_gl_depth_range),
    ("glStencilFunc", c_abi_gl_stencil_func),
    ("glStencilFuncSeparate", c_abi_gl_stencil_func_separate),
    ("glStencilOp", c_abi_gl_stencil_op),
    ("glStencilOpSeparate", c_abi_gl_stencil_op_separate),
    ("glStencilMask", c_abi_gl_stencil_mask),
    ("glStencilMaskSeparate", c_abi_gl_stencil_mask_separate),
    ("glColorMask", c_abi_gl_color_mask),
    ("glCullFace", c_abi_gl_cull_face),
    ("glFrontFace", c_abi_gl_front_face),
    ("glPolygonOffset", c_abi_gl_polygon_offset),
    ("glPolygonMode", c_abi_gl_polygon_mode),
    ("glLineWidth", c_abi_gl_line_width),
    ("glPointSize", c_abi_gl_point_size),
    ("glSampleCoverage", c_abi_gl_sample_coverage),
    ("glDrawBuffers", c_abi_gl_draw_buffers),
    ("glReadBuffer", c_abi_gl_read_buffer),
    ("glGenQueries", c_abi_gl_gen_queries),
    ("glDeleteQueries", c_abi_gl_delete_queries),
    ("glBeginQuery", c_abi_gl_begin_query),
    ("glEndQuery", c_abi_gl_end_query),
    ("glGetQueryObjectuiv", c_abi_gl_get_query_objectuiv),
    ("glGetQueryObjectiv", c_abi_gl_get_query_objectiv),
    ("glFenceSync", c_abi_gl_fence_sync),
    ("glDeleteSync", c_abi_gl_delete_sync),
    ("glClientWaitSync", c_abi_gl_client_wait_sync),
    ("glWaitSync", c_abi_gl_wait_sync),
    ("glFlush", c_abi_gl_flush),
    ("glFinish", c_abi_gl_finish),
    ("glHint", c_abi_gl_hint),
    ("glGetFramebufferAttachmentParameteriv", c_abi_gl_get_framebuffer_attachment_parameteriv),
    ("glGetRenderbufferParameteriv", c_abi_gl_get_renderbuffer_parameteriv),
    ("glInvalidateFramebuffer", c_abi_gl_invalidate_framebuffer),
    ("glVertexAttrib4f", c_abi_gl_vertex_attrib4f),
    ("glBeginTransformFeedback", c_abi_gl_begin_transform_feedback),
    ("glEndTransformFeedback", c_abi_gl_end_transform_feedback),
    ("glTransformFeedbackVaryings", c_abi_gl_transform_feedback_varyings),
    ("glGenSamplers", c_abi_gl_gen_samplers),
    ("glDeleteSamplers", c_abi_gl_delete_samplers),
    ("glBindSampler", c_abi_gl_bind_sampler),
    ("glSamplerParameteri", c_abi_gl_sampler_parameteri),
    ("glSamplerParameterf", c_abi_gl_sampler_parameterf),
    ("eglGetPlatformDisplay", c_abi_egl_get_platform_display),
    ("eglGetDisplay", c_abi_egl_get_display),
    ("eglInitialize", c_abi_egl_initialize),
    ("eglTerminate", c_abi_egl_terminate),
    ("eglGetError", c_abi_egl_get_error),
    ("eglBindAPI", c_abi_egl_bind_api),
    ("eglChooseConfig", c_abi_egl_choose_config),
    ("eglGetConfigAttrib", c_abi_egl_get_config_attrib),
    ("eglCreateContext", c_abi_egl_create_context),
    ("eglDestroyContext", c_abi_egl_destroy_context),
    ("eglCreatePbufferSurface", c_abi_egl_create_pbuffer_surface),
    ("eglDestroySurface", c_abi_egl_destroy_surface),
    ("eglMakeCurrent", c_abi_egl_make_current),
    ("eglSwapBuffers", c_abi_egl_swap_buffers),
    ("eglGetProcAddress", c_abi_egl_get_proc_address),
    ("eglQueryString", c_abi_egl_query_string),
    ("eglReleaseThread", c_abi_egl_release_thread),
    ("eglQueryContext", c_abi_egl_query_context),
    ("eglQuerySurface", c_abi_egl_query_surface),
    ("eglGetCurrentContext", c_abi_egl_get_current_context),
    ("eglGetCurrentDisplay", c_abi_egl_get_current_display),
    ("eglGetCurrentSurface", c_abi_egl_get_current_surface),
    ("eglWaitGL", c_abi_egl_wait_gl),
    ("eglWaitNative", c_abi_egl_wait_native),
    ("eglSwapInterval", c_abi_egl_swap_interval),
    ("eglSurfaceAttrib", c_abi_egl_surface_attrib),
    ("eglGetConfigs", c_abi_egl_get_configs),
};

pub fn lookup_gl_function_bytes(name: &[u8]) -> *const c_void {
    for &(sym_name, proc_addr) in GL_PROC_TABLE {
        if sym_name == name {
            return proc_addr;
        }
    }
    if matches!(name.get(..2), Some(b"gl" | b"GL"))
        || matches!(name.get(..3), Some(b"egl" | b"EGL"))
    {
        dummy_gl_stub as *const c_void
    } else {
        core::ptr::null()
    }
}

#[inline]
pub fn lookup_gl_function(name: &str) -> *const c_void {
    lookup_gl_function_bytes(name.as_bytes())
}

unsafe extern "C" fn dummy_gl_stub() -> usize {
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_gl_proc_table_exports_standard_gl_and_egl_symbol_names() {
        assert_eq!(GL_PROC_TABLE.len(), 180);
        for &(name, ptr) in GL_PROC_TABLE {
            assert!(!ptr.is_null());
            assert!(
                name.starts_with(b"gl") || name.starts_with(b"egl"),
                "non-standard GL/EGL symbol name: {:?}",
                core::str::from_utf8(name)
            );
        }
        for required in [
            b"glGetString".as_slice(),
            b"glGetError".as_slice(),
            b"glBlitFramebuffer".as_slice(),
            b"glReadPixels".as_slice(),
            b"glFinish".as_slice(),
            b"eglGetProcAddress".as_slice(),
            b"eglMakeCurrent".as_slice(),
        ] {
            assert!(!lookup_gl_function_bytes(required).is_null());
        }
        assert!(lookup_gl_function_bytes(b"c_abi_gl_get_string").is_null());
    }
}
