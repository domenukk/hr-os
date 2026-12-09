//! SpiderMonkey garbage-collection tracer, write-barrier, context, and rooted
//! vector ABI stubs for bare-metal Servo linking.

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZN2js2gc17TraceExternalEdgeEP8JSTracerPN2JS5ValueEPKc"]
pub unsafe extern "C" fn js_gc_trace_external_edge_val(
    _trc: *mut u8,
    _val: *mut u8,
    _name: *const u8,
) {
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZN2js2gc16TraceExternalEdgeEP8JSTracerPN2JS5ValueEPKc"]
pub unsafe extern "C" fn js_gc_trace_external_edge_val_alt(
    trc: *mut u8,
    val: *mut u8,
    name: *const u8,
) {
    js_gc_trace_external_edge_val(trc, val, name);
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZN2js2gc17TraceExternalEdgeEP8JSTracerPN2JS11PropertyKeyEPKc"]
pub unsafe extern "C" fn js_gc_trace_external_edge_id(
    _trc: *mut u8,
    _id: *mut u8,
    _name: *const u8,
) {
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZN2js2gc16TraceExternalEdgeEP8JSTracerPN2JS11PropertyKeyEPKc"]
pub unsafe extern "C" fn js_gc_trace_external_edge_id_alt(
    trc: *mut u8,
    id: *mut u8,
    name: *const u8,
) {
    js_gc_trace_external_edge_id(trc, id, name);
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZN2js2gc17TraceExternalEdgeEP8JSTracerPP8JSObjectPKc"]
pub unsafe extern "C" fn js_gc_trace_external_edge_obj(
    _trc: *mut u8,
    _obj: *mut *mut u8,
    _name: *const u8,
) {
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZN2js2gc16TraceExternalEdgeEP8JSTracerPP8JSObjectPKc"]
pub unsafe extern "C" fn js_gc_trace_external_edge_obj_alt(
    trc: *mut u8,
    obj: *mut *mut u8,
    name: *const u8,
) {
    js_gc_trace_external_edge_obj(trc, obj, name);
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZN2js2gc17TraceExternalEdgeEP8JSTracerPP8JSStringPKc"]
pub unsafe extern "C" fn js_gc_trace_external_edge_str(
    _trc: *mut u8,
    _str: *mut *mut u8,
    _name: *const u8,
) {
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZN2js2gc16TraceExternalEdgeEP8JSTracerPP8JSStringPKc"]
pub unsafe extern "C" fn js_gc_trace_external_edge_str_alt(
    trc: *mut u8,
    s: *mut *mut u8,
    name: *const u8,
) {
    js_gc_trace_external_edge_str(trc, s, name);
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZN2js2gc17TraceExternalEdgeEP8JSTracerPPN2JS6SymbolEPKc"]
pub unsafe extern "C" fn js_gc_trace_external_edge_sym(
    _trc: *mut u8,
    _sym: *mut *mut u8,
    _name: *const u8,
) {
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZN2js2gc16TraceExternalEdgeEP8JSTracerPPN2JS6SymbolEPKc"]
pub unsafe extern "C" fn js_gc_trace_external_edge_sym_alt(
    trc: *mut u8,
    sym: *mut *mut u8,
    name: *const u8,
) {
    js_gc_trace_external_edge_sym(trc, sym, name);
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZN2js2gc17TraceExternalEdgeEP8JSTracerPPN2JS6BigIntEPKc"]
pub unsafe extern "C" fn js_gc_trace_external_edge_bigint(
    _trc: *mut u8,
    _bi: *mut *mut u8,
    _name: *const u8,
) {
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZN2js2gc16TraceExternalEdgeEP8JSTracerPPN2JS6BigIntEPKc"]
pub unsafe extern "C" fn js_gc_trace_external_edge_bigint_alt(
    trc: *mut u8,
    bi: *mut *mut u8,
    name: *const u8,
) {
    js_gc_trace_external_edge_bigint(trc, bi, name);
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZN2js2gc17TraceExternalEdgeEP8JSTracerPP8JSScriptPKc"]
pub unsafe extern "C" fn js_gc_trace_external_edge_script(
    _trc: *mut u8,
    _script: *mut *mut u8,
    _name: *const u8,
) {
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZN2js2gc16TraceExternalEdgeEP8JSTracerPP8JSScriptPKc"]
pub unsafe extern "C" fn js_gc_trace_external_edge_script_alt(
    trc: *mut u8,
    sc: *mut *mut u8,
    name: *const u8,
) {
    js_gc_trace_external_edge_script(trc, sc, name);
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZN2js2gc17TraceExternalEdgeEP8JSTracerPP10JSFunctionPKc"]
pub unsafe extern "C" fn js_gc_trace_external_edge_fn(
    _trc: *mut u8,
    _f: *mut *mut u8,
    _name: *const u8,
) {
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZN2js2gc16TraceExternalEdgeEP8JSTracerPP10JSFunctionPKc"]
pub unsafe extern "C" fn js_gc_trace_external_edge_fn_alt(
    trc: *mut u8,
    f: *mut *mut u8,
    name: *const u8,
) {
    js_gc_trace_external_edge_fn(trc, f, name);
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZN2js32UnsafeTraceManuallyBarrieredEdgeEP8JSTracerPP8JSObjectPKc"]
pub unsafe extern "C" fn js_unsafe_trace_manually_barriered_edge(
    _trc: *mut u8,
    _obj: *mut *mut u8,
    _name: *const u8,
) {
}

#[export_name = "_ZN2js11MallocArenaE"]
pub static JS_MALLOC_ARENA: usize = 0;

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZN27JSAutoStructuredCloneBuffer5clearEv"]
pub unsafe extern "C" fn js_auto_structured_clone_buffer_clear(_this: *mut u8) {}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZN26JSAutoStructuredCloneBuffer5clearEv"]
pub unsafe extern "C" fn js_auto_structured_clone_buffer_clear_alt(this: *mut u8) {
    js_auto_structured_clone_buffer_clear(this);
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZN21JSStructuredCloneDataD1Ev"]
pub unsafe extern "C" fn js_structured_clone_data_dtor(_this: *mut u8) {}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZN21JSStructuredCloneDataD2Ev"]
pub unsafe extern "C" fn js_structured_clone_data_dtor_alt(this: *mut u8) {
    js_structured_clone_data_dtor(this);
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_Z22JS_GetEmptyStringValueP9JSContext"]
pub unsafe extern "C" fn js_get_empty_string_val(_cx: *mut u8) -> u64 {
    0xFFF8000000000000
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZN2JS14GetRegExpFlagsEP9JSContextNS_6HandleIP8JSObjectEE"]
pub unsafe extern "C" fn js_get_regexp_flags(_cx: *mut u8, _obj: *const u8) -> u32 {
    0
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZN2JS16GetModulePrivateEP8JSObject"]
pub unsafe extern "C" fn js_get_module_private(_obj: *mut u8) -> u64 {
    0xFFF8000000000000
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[export_name = "_ZN2JS16GetPromiseResultENS_6HandleIP8JSObjectEE"]
pub unsafe extern "C" fn js_get_promise_result(_obj: *const u8) -> u64 {
    0xFFF8000000000000
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZN2JS16GetScriptPrivateEP8JSScript"]
pub unsafe extern "C" fn js_get_script_private(_s: *mut u8) -> u64 {
    0xFFF8000000000000
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZN2js21MaybeGetScriptPrivateEP8JSObject"]
pub unsafe extern "C" fn js_maybe_get_script_private(_obj: *mut u8) -> u64 {
    0xFFF8000000000000
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZN2JS24GetScriptedCallerPrivateEP9JSContext"]
pub unsafe extern "C" fn js_get_scripted_caller_private(_cx: *mut u8) -> u64 {
    0xFFF8000000000000
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZN4glue20JS_ForOfIteratorNextEPN2JS13ForOfIteratorENS0_13MutableHandleINS0_5ValueEEEPb"]
pub unsafe extern "C" fn glue_js_for_of_iterator_next(
    _iter: *mut u8,
    _val: *mut u8,
    done: *mut bool,
) -> bool {
    if !done.is_null() {
        *done = true;
    }
    true
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[no_mangle]
pub unsafe extern "C" fn CallSymbolTracer(_trc: *mut u8, _sym: *mut *mut u8, _name: *const u8) {}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_Z16CallSymbolTracerP8JSTracerPPN2JS6SymbolEPKc"]
pub unsafe extern "C" fn call_symbol_tracer_mangled(
    _trc: *mut u8,
    _sym: *mut *mut u8,
    _name: *const u8,
) {
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[no_mangle]
pub unsafe extern "C" fn CallBigIntTracer(_trc: *mut u8, _bi: *mut *mut u8, _name: *const u8) {}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_Z16CallBigIntTracerP8JSTracerPPN2JS6BigIntEPKc"]
pub unsafe extern "C" fn call_bigint_tracer_mangled(
    _trc: *mut u8,
    _bi: *mut *mut u8,
    _name: *const u8,
) {
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZN2JS10LeaveRealmEP9JSContextPNS_5RealmE"]
pub unsafe extern "C" fn js_leave_realm(_cx: *mut u8, _realm: *mut u8) {}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZN2JS23HeapObjectWriteBarriersEPP8JSObjectS1_S1_"]
pub unsafe extern "C" fn js_heap_object_write_barriers(
    _ptr: *mut *mut u8,
    _prev: *mut u8,
    _next: *mut u8,
) {
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZN2JS23HeapStringWriteBarriersEPP8JSStringS1_S1_"]
pub unsafe extern "C" fn js_heap_string_write_barriers(
    _ptr: *mut *mut u8,
    _prev: *mut u8,
    _next: *mut u8,
) {
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZN2JS23HeapBigIntWriteBarriersEPPN2JS6BigIntES2_S2_"]
pub unsafe extern "C" fn js_heap_bigint_write_barriers(
    _ptr: *mut *mut u8,
    _prev: *mut u8,
    _next: *mut u8,
) {
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZN2JS23HeapScriptWriteBarriersEPP8JSScriptS1_S1_"]
pub unsafe extern "C" fn js_heap_script_write_barriers(
    _ptr: *mut *mut u8,
    _prev: *mut u8,
    _next: *mut u8,
) {
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZN2JS22HeapValueWriteBarriersEPNS_5ValueERKS0_S3_"]
pub unsafe extern "C" fn js_heap_value_write_barriers(
    _ptr: *mut u8,
    _prev: *const u8,
    _next: *const u8,
) {
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZN2JS13CurrentGlobalEP9JSContext"]
pub unsafe extern "C" fn js_current_global(_cx: *mut u8) -> *mut u8 {
    core::ptr::null_mut()
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZN2JS21GetCurrentRealmOrNullEP9JSContext"]
pub unsafe extern "C" fn js_get_current_realm_or_null(_cx: *mut u8) -> *mut u8 {
    core::ptr::null_mut()
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_Z13JS_GetRuntimeP9JSContext"]
pub unsafe extern "C" fn c_abi_js_get_runtime(_cx: *mut u8) -> *mut u8 {
    core::ptr::null_mut()
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_Z13JS_NewContextjP9JSRuntime"]
pub unsafe extern "C" fn c_abi_js_new_context(_maxbytes: u32, _parent_rt: *mut u8) -> *mut u8 {
    core::ptr::null_mut()
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_Z18JS_SetGCParameterP9JSContext14JSGCParamKeyj"]
pub unsafe extern "C" fn c_abi_js_set_gc_parameter(_cx: *mut u8, _key: u32, _val: u32) {}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_Z24JS_AddExtraGCRootsTracerP9JSContextPFvP8JSTracerPvES3_"]
pub unsafe extern "C" fn c_abi_js_add_extra_gc_roots_tracer(
    _cx: *mut u8,
    _tracer: *const u8,
    _data: *mut u8,
) {
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_Z23JS_SetNativeStackQuotaP9JSContextmmm"]
pub unsafe extern "C" fn c_abi_js_set_native_stack_quota(
    _cx: *mut u8,
    _system_code_stack_quota: usize,
    _trusted_script_stack_quota: usize,
    _untrusted_script_stack_quota: usize,
) {
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[export_name = "_ZN4glue30JS_ForOfIteratorValueIsIterableEPKN2JS13ForOfIteratorE"]
pub unsafe extern "C" fn glue_js_for_of_iterator_value_is_iterable(_iter: *const u8) -> bool {
    false
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZN4glue19JS_ForOfIteratorInitEPN2JS13ForOfIteratorENS0_6HandleINS0_5ValueEEENS2_19NonIterableBehaviorE"]
pub unsafe extern "C" fn glue_js_for_of_iterator_init(
    _iter: *mut u8,
    _val: *const u8,
    _behavior: u32,
) -> bool {
    true
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZN2JS18InitSelfHostedCodeEP9JSContextN7mozilla4SpanIKhmEEPFbS1_S4_E"]
pub unsafe extern "C" fn js_init_self_hosted_code(
    _cx: *mut u8,
    _data: *const u8,
    _callback: *const u8,
) -> bool {
    true
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZN2JS18SetWarningReporterEP9JSContextPFvS1_P13JSErrorReportE"]
pub unsafe extern "C" fn js_set_warning_reporter(_cx: *mut u8, _reporter: *const u8) {}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_Z27JS_RequestInterruptCallbackP9JSContext"]
pub unsafe extern "C" fn c_abi_js_request_interrupt_callback(_cx: *mut u8) {}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_Z34JS_RequestInterruptCallbackCanWaitP9JSContext"]
pub unsafe extern "C" fn c_abi_js_request_interrupt_callback_can_wait(_cx: *mut u8) {}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_Z22CreateRootedObjectVectorP9JSContext"]
pub unsafe extern "C" fn c_abi_create_rooted_object_vector(_cx: *mut u8) -> *mut u8 {
    core::ptr::null_mut()
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_Z26AppendToRootedObjectVectorPvN2JS6HandleIP8JSObjectEE"]
pub unsafe extern "C" fn c_abi_append_to_rooted_object_vector(
    _vec: *mut u8,
    _obj: *const u8,
) -> bool {
    true
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_Z22GetObjectVectorAddressPv"]
pub unsafe extern "C" fn c_abi_get_object_vector_address(_vec: *mut u8) -> *mut u8 {
    core::ptr::null_mut()
}

#[export_name = "_ZN2JS15NullHandleValueE"]
pub static JS_NULL_HANDLE_VALUE: u64 = 0xFFF8000000000000;

#[export_name = "_ZN2JS20UndefinedHandleValueE"]
pub static JS_UNDEFINED_HANDLE_VALUE: u64 = 0xFFF8000000000000;

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_Z17NewCompileOptionsP9JSContext"]
pub unsafe extern "C" fn c_abi_new_compile_options(_cx: *mut u8) -> *mut u8 {
    core::ptr::null_mut()
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_Z30NewJSAutoStructuredCloneBufferP9JSContext"]
pub unsafe extern "C" fn c_abi_new_js_auto_structured_clone_buffer(_cx: *mut u8) -> *mut u8 {
    core::ptr::null_mut()
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_Z18GetIdVectorAddressPv"]
pub unsafe extern "C" fn c_abi_get_id_vector_address(_vec: *mut u8) -> *mut u8 {
    core::ptr::null_mut()
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_Z18CreateRootedIdVectorP9JSContext"]
pub unsafe extern "C" fn c_abi_create_rooted_id_vector(_cx: *mut u8) -> *mut u8 {
    core::ptr::null_mut()
}
