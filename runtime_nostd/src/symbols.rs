//! Compiler symbol table registration for JIT execution.

use crate::{
    allocator::{free, hr_alloc_activate_pages, hr_alloc_cleanup, malloc},
    c_runtime::{
        hr_avx2_stream_copy, hr_bool_to_str, hr_int_to_str, hr_memcpy, hr_str_concat, hr_str_dup,
        hr_str_eq, hr_str_free, hr_str_len,
    },
    hw_io::{
        hr_eprint_bool, hr_eprint_int, hr_eprint_str, hr_print_bool, hr_print_err_i64,
        hr_print_err_str, hr_print_int, hr_print_option, hr_print_result, hr_print_str,
        hr_put_bool, hr_put_int, hr_put_str,
    },
    net::{
        hr_loopback_available, hr_loopback_close, hr_loopback_is_loopback, hr_loopback_peer_closed,
        hr_loopback_recv, hr_loopback_send, hr_tcp_accept, hr_tcp_close, hr_tcp_connect,
        hr_tcp_connect_fd, hr_tcp_listen, hr_tcp_recv, hr_tcp_send,
    },
    rizz::{
        hr_rizz_ayo, hr_rizz_blank, hr_rizz_blank_full, hr_rizz_dump, hr_rizz_flex,
        hr_rizz_flex_raw, hr_rizz_put_on, hr_rizz_put_on_bool, hr_rizz_put_on_int,
        hr_rizz_put_on_str,
    },
    runtime_types::{
        hr_array_clear, hr_array_contains_int, hr_array_contains_str, hr_array_free,
        hr_array_from_ints, hr_array_get_i64, hr_array_get_int, hr_array_get_str, hr_array_len,
        hr_array_new_int, hr_array_new_str, hr_array_pop_int, hr_array_pop_str, hr_array_push_int,
        hr_array_push_str, hr_array_set_i64, hr_array_set_int, hr_array_set_str,
        hr_array_try_pop_int, hr_hashmap_clear, hr_hashmap_contains, hr_hashmap_contains_int,
        hr_hashmap_free, hr_hashmap_get, hr_hashmap_get_int_str, hr_hashmap_get_int_word,
        hr_hashmap_get_word, hr_hashmap_insert, hr_hashmap_insert_int_str,
        hr_hashmap_insert_int_word, hr_hashmap_insert_word, hr_hashmap_keys, hr_hashmap_keys_word,
        hr_hashmap_len, hr_hashmap_new, hr_hashmap_remove, hr_hashmap_remove_int,
        hr_hashmap_values, hr_hashmap_values_word, hr_int_array_slice, hr_struct_free,
        hr_thread_will_spawn,
    },
};

extern "C" {
    fn hr_runtime_init();
    fn hr_runtime_cleanup();
}

/// Helper to register a single symbol with the Cranelift compiler.
unsafe fn register_sym(name: &[u8], addr: u64) {
    hr_codegen_cl::hr_jit_register_symbol(name.as_ptr() as i64, name.len() as i64, addr as i64);
}

/// Initialize the Cranelift compiler's symbol table with all runtime functions.
/// Call this once during kernel boot, before any `compile` commands.
///
/// # Safety
/// Input pointer arguments must be non-null (unless documented nullable) and point to readable memory or a NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn hr_jit_init_symbols() {
    hr_alloc_activate_pages();

    // Console output
    register_sym(b"hr_print_str", hr_print_str as *const () as u64);
    register_sym(b"hr_print_int", hr_print_int as *const () as u64);
    register_sym(b"hr_print_bool", hr_print_bool as *const () as u64);
    register_sym(b"hr_print_option", hr_print_option as *const () as u64);
    register_sym(b"hr_print_result", hr_print_result as *const () as u64);
    register_sym(b"hr_put_str", hr_put_str as *const () as u64);
    register_sym(b"hr_put_int", hr_put_int as *const () as u64);
    register_sym(b"hr_put_bool", hr_put_bool as *const () as u64);
    register_sym(b"hr_print_err_str", hr_print_err_str as *const () as u64);
    register_sym(b"hr_print_err_i64", hr_print_err_i64 as *const () as u64);
    register_sym(b"hr_eprint_str", hr_eprint_str as *const () as u64);
    register_sym(b"hr_eprint_int", hr_eprint_int as *const () as u64);
    register_sym(b"hr_eprint_bool", hr_eprint_bool as *const () as u64);

    // Rizz template engine
    register_sym(b"hr_rizz_ayo", hr_rizz_ayo as *const () as u64);
    register_sym(b"hr_rizz_blank", hr_rizz_blank as *const () as u64);
    register_sym(
        b"hr_rizz_blank_full",
        hr_rizz_blank_full as *const () as u64,
    );
    register_sym(b"hr_rizz_put_on", hr_rizz_put_on as *const () as u64);
    register_sym(
        b"hr_rizz_put_on_str",
        hr_rizz_put_on_str as *const () as u64,
    );
    register_sym(
        b"hr_rizz_put_on_int",
        hr_rizz_put_on_int as *const () as u64,
    );
    register_sym(
        b"hr_rizz_put_on_bool",
        hr_rizz_put_on_bool as *const () as u64,
    );
    register_sym(b"hr_rizz_flex", hr_rizz_flex as *const () as u64);
    register_sym(b"hr_rizz_flex_raw", hr_rizz_flex_raw as *const () as u64);
    register_sym(b"hr_rizz_dump", hr_rizz_dump as *const () as u64);

    // Memory
    register_sym(b"hr_malloc", malloc as *const () as u64);
    register_sym(b"hr_free", free as *const () as u64);
    register_sym(b"hr_memcpy", hr_memcpy as *const () as u64);
    register_sym(
        b"hr_avx2_stream_copy",
        hr_avx2_stream_copy as *const () as u64,
    );

    // Strings & conversions
    register_sym(b"hr_str_concat", hr_str_concat as *const () as u64);
    register_sym(b"hr_str_len", hr_str_len as *const () as u64);
    register_sym(b"hr_str_dup", hr_str_dup as *const () as u64);
    register_sym(b"hr_str_free", hr_str_free as *const () as u64);
    register_sym(b"hr_str_eq", hr_str_eq as *const () as u64);
    register_sym(b"hr_int_to_str", hr_int_to_str as *const () as u64);
    register_sym(b"hr_bool_to_str", hr_bool_to_str as *const () as u64);

    // Arrays & HashMaps
    register_sym(b"hr_array_new_int", hr_array_new_int as *const () as u64);
    register_sym(b"hr_array_new_str", hr_array_new_str as *const () as u64);
    register_sym(b"hr_array_len", hr_array_len as *const () as u64);
    register_sym(b"hr_array_push_int", hr_array_push_int as *const () as u64);
    register_sym(b"hr_array_push_str", hr_array_push_str as *const () as u64);
    register_sym(b"hr_array_get_int", hr_array_get_int as *const () as u64);
    register_sym(b"hr_array_get_i64", hr_array_get_i64 as *const () as u64);
    register_sym(b"hr_array_get_str", hr_array_get_str as *const () as u64);
    register_sym(b"hr_array_set_int", hr_array_set_int as *const () as u64);
    register_sym(b"hr_array_set_i64", hr_array_set_i64 as *const () as u64);
    register_sym(b"hr_array_set_str", hr_array_set_str as *const () as u64);
    register_sym(b"hr_array_clear", hr_array_clear as *const () as u64);
    register_sym(b"hr_array_free", hr_array_free as *const () as u64);
    register_sym(b"hr_array_pop_int", hr_array_pop_int as *const () as u64);
    register_sym(b"hr_array_pop_str", hr_array_pop_str as *const () as u64);
    register_sym(
        b"hr_array_try_pop_int",
        hr_array_try_pop_int as *const () as u64,
    );
    register_sym(
        b"hr_array_from_ints",
        hr_array_from_ints as *const () as u64,
    );
    register_sym(
        b"hr_int_array_slice",
        hr_int_array_slice as *const () as u64,
    );
    register_sym(
        b"hr_thread_will_spawn",
        hr_thread_will_spawn as *const () as u64,
    );
    register_sym(b"hr_struct_free", hr_struct_free as *const () as u64);
    register_sym(b"hr_hashmap_free", hr_hashmap_free as *const () as u64);
    register_sym(
        b"hr_array_contains_int",
        hr_array_contains_int as *const () as u64,
    );
    register_sym(
        b"hr_array_contains_str",
        hr_array_contains_str as *const () as u64,
    );
    register_sym(b"hr_hashmap_new", hr_hashmap_new as *const () as u64);
    register_sym(b"hr_hashmap_insert", hr_hashmap_insert as *const () as u64);
    register_sym(
        b"hr_hashmap_insert_word",
        hr_hashmap_insert_word as *const () as u64,
    );
    register_sym(
        b"hr_hashmap_insert_int_str",
        hr_hashmap_insert_int_str as *const () as u64,
    );
    register_sym(
        b"hr_hashmap_insert_int_word",
        hr_hashmap_insert_int_word as *const () as u64,
    );
    register_sym(b"hr_hashmap_get", hr_hashmap_get as *const () as u64);
    register_sym(
        b"hr_hashmap_get_word",
        hr_hashmap_get_word as *const () as u64,
    );
    register_sym(
        b"hr_hashmap_get_int_str",
        hr_hashmap_get_int_str as *const () as u64,
    );
    register_sym(
        b"hr_hashmap_get_int_word",
        hr_hashmap_get_int_word as *const () as u64,
    );
    register_sym(
        b"hr_hashmap_contains",
        hr_hashmap_contains as *const () as u64,
    );
    register_sym(
        b"hr_hashmap_contains_int",
        hr_hashmap_contains_int as *const () as u64,
    );
    register_sym(b"hr_hashmap_remove", hr_hashmap_remove as *const () as u64);
    register_sym(
        b"hr_hashmap_remove_int",
        hr_hashmap_remove_int as *const () as u64,
    );
    register_sym(b"hr_hashmap_len", hr_hashmap_len as *const () as u64);
    register_sym(b"hr_hashmap_clear", hr_hashmap_clear as *const () as u64);
    register_sym(b"hr_hashmap_keys", hr_hashmap_keys as *const () as u64);
    register_sym(
        b"hr_hashmap_keys_word",
        hr_hashmap_keys_word as *const () as u64,
    );
    register_sym(b"hr_hashmap_values", hr_hashmap_values as *const () as u64);
    register_sym(
        b"hr_hashmap_values_word",
        hr_hashmap_values_word as *const () as u64,
    );

    // TCP networking
    register_sym(b"hr_tcp_listen", hr_tcp_listen as *const () as u64);
    register_sym(b"hr_tcp_accept", hr_tcp_accept as *const () as u64);
    register_sym(b"hr_tcp_send", hr_tcp_send as *const () as u64);
    register_sym(b"hr_tcp_recv", hr_tcp_recv as *const () as u64);
    register_sym(b"hr_tcp_close", hr_tcp_close as *const () as u64);

    // WebAssembly runtime (Cranelift JIT + WASI inside the OS)
    register_sym(
        b"hr_wasm_run",
        hr_wasm::runtime::hr_wasm_run as *const () as u64,
    );

    // Loopback TCP (in-OS inter-process communication)
    register_sym(b"hr_tcp_connect", hr_tcp_connect as *const () as u64);
    register_sym(b"hr_tcp_connect_fd", hr_tcp_connect_fd as *const () as u64);
    register_sym(b"hr_loopback_send", hr_loopback_send as *const () as u64);
    register_sym(b"hr_loopback_recv", hr_loopback_recv as *const () as u64);
    register_sym(
        b"hr_loopback_available",
        hr_loopback_available as *const () as u64,
    );
    register_sym(
        b"hr_loopback_is_loopback",
        hr_loopback_is_loopback as *const () as u64,
    );
    register_sym(
        b"hr_loopback_peer_closed",
        hr_loopback_peer_closed as *const () as u64,
    );
    register_sym(b"hr_loopback_close", hr_loopback_close as *const () as u64);

    // Runtime lifecycle
    register_sym(b"hr_runtime_init", hr_runtime_init as *const () as u64);
    register_sym(
        b"hr_runtime_cleanup",
        hr_runtime_cleanup as *const () as u64,
    );

    // Memory management (for post-execution cleanup)
    register_sym(b"hr_alloc_cleanup", hr_alloc_cleanup as *const () as u64);
}
