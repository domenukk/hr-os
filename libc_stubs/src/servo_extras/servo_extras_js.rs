// ==========================================================================
// SpiderMonkey BaseProxyHandler and PropertyDescriptor stubs
// ==========================================================================

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZN2JS18PropertyDescriptor5traceEP8JSTracer"]
pub unsafe extern "C" fn js_property_descriptor_trace(_this: *mut u8, _trc: *mut u8) {}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZN2JS22FromPropertyDescriptorEP9JSContextNS_6HandleIN7mozilla5MaybeINS_18PropertyDescriptorEEEEENS_13MutableHandleINS_5ValueEEE"]
pub unsafe extern "C" fn js_from_property_descriptor(
    _cx: *mut u8,
    _desc: *const u8,
    _vp: *mut u8,
) -> bool {
    true
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZN2js11ProxyObject5renewEPKNS_16BaseProxyHandlerERKN2JS5ValueE"]
pub unsafe extern "C" fn js_proxy_object_renew(
    _this: *mut u8,
    _handler: *const u8,
    _priv: *const u8,
) {
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZN2js14NewProxyObjectEP9JSContextPKNS_16BaseProxyHandlerEN2JS6HandleINS5_5ValueEEEP8JSObjectRKNS_12ProxyOptionsE"]
pub unsafe extern "C" fn js_new_proxy_object(
    _cx: *mut u8,
    _handler: *const u8,
    _priv: *const u8,
    _proto: *mut u8,
    _options: *const u8,
) -> *mut u8 {
    core::ptr::null_mut()
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZNK2js16BaseProxyHandler10isCallableEP8JSObject"]
pub unsafe extern "C" fn js_bph_is_callable(_this: *const u8, _obj: *mut u8) -> bool {
    false
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZNK2js16BaseProxyHandler13isConstructorEP8JSObject"]
pub unsafe extern "C" fn js_bph_is_constructor(_this: *const u8, _obj: *mut u8) -> bool {
    false
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZNK2js16BaseProxyHandler11objectMovedEP8JSObjectS2_"]
pub unsafe extern "C" fn js_bph_object_moved(_this: *const u8, _obj: *mut u8, _old: *mut u8) {}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZNK2js16BaseProxyHandler8finalizeEPN2JS9GCContextEP8JSObject"]
pub unsafe extern "C" fn js_bph_finalize(_this: *const u8, _gc: *mut u8, _obj: *mut u8) {}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZNK2js16BaseProxyHandler5traceEP8JSTracerP8JSObject"]
pub unsafe extern "C" fn js_bph_trace(_this: *const u8, _trc: *mut u8, _obj: *mut u8) {}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZNK2js16BaseProxyHandler16boxedValue_unboxEP9JSContextN2JS6HandleIP8JSObjectEENS3_13MutableHandleINS3_5ValueEEE"]
pub unsafe extern "C" fn js_bph_boxed_value_unbox(
    _this: *const u8,
    _cx: *mut u8,
    _obj: *const u8,
    _vp: *mut u8,
) -> bool {
    true
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZNK2js16BaseProxyHandler12fun_toStringEP9JSContextN2JS6HandleIP8JSObjectEEb"]
pub unsafe extern "C" fn js_bph_fun_to_string(
    _this: *const u8,
    _cx: *mut u8,
    _obj: *const u8,
    _is_lambda: bool,
) -> *mut u8 {
    core::ptr::null_mut()
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZNK2js16BaseProxyHandler9classNameEP9JSContextN2JS6HandleIP8JSObjectEE"]
pub unsafe extern "C" fn js_bph_class_name(
    _this: *const u8,
    _cx: *mut u8,
    _obj: *const u8,
) -> *const u8 {
    c"Object".as_ptr().cast::<u8>()
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZNK2js16BaseProxyHandler10nativeCallEP9JSContextPFbN2JS6HandleINS3_5ValueEEEEPFbS2_RKNS3_8CallArgsEESB_"]
pub unsafe extern "C" fn js_bph_native_call(
    _this: *const u8,
    _cx: *mut u8,
    _test: *const u8,
    _impl: *const u8,
    _args: *const u8,
) -> bool {
    true
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZNK2js16BaseProxyHandler28getOwnEnumerablePropertyKeysEP9JSContextN2JS6HandleIP8JSObjectEENS3_13MutableHandleINS3_13StackGCVectorINS3_11PropertyKeyENS_15TempAllocPolicyEEEEE"]
pub unsafe extern "C" fn js_bph_get_own_enumerable_prop_keys(
    _this: *const u8,
    _cx: *mut u8,
    _obj: *const u8,
    _props: *mut u8,
) -> bool {
    true
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZNK2js16BaseProxyHandler9enumerateEP9JSContextN2JS6HandleIP8JSObjectEENS3_13MutableHandleINS3_13StackGCVectorINS3_11PropertyKeyENS_15TempAllocPolicyEEEEE"]
pub unsafe extern "C" fn js_bph_enumerate(
    _this: *const u8,
    _cx: *mut u8,
    _obj: *const u8,
    _props: *mut u8,
) -> bool {
    true
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZNK2js16BaseProxyHandler9constructEP9JSContextN2JS6HandleIP8JSObjectEERKNS3_8CallArgsE"]
pub unsafe extern "C" fn js_bph_construct(
    _this: *const u8,
    _cx: *mut u8,
    _obj: *const u8,
    _args: *const u8,
) -> bool {
    true
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZNK2js16BaseProxyHandler4callEP9JSContextN2JS6HandleIP8JSObjectEERKNS3_8CallArgsE"]
pub unsafe extern "C" fn js_bph_call(
    _this: *const u8,
    _cx: *mut u8,
    _obj: *const u8,
    _args: *const u8,
) -> bool {
    true
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZNK2js16BaseProxyHandler3setEP9JSContextN2JS6HandleIP8JSObjectEENS4_INS3_11PropertyKeyEEENS4_INS3_5ValueEEESB_RNS3_14ObjectOpResultE"]
pub unsafe extern "C" fn js_bph_set(
    _this: *const u8,
    _cx: *mut u8,
    _obj: *const u8,
    _id: *const u8,
    _v: *const u8,
    _receiver: *const u8,
    _result: *mut u8,
) -> bool {
    true
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZNK2js16BaseProxyHandler3getEP9JSContextN2JS6HandleIP8JSObjectEENS4_INS3_5ValueEEENS4_INS3_11PropertyKeyEEENS3_13MutableHandleIS8_EE"]
pub unsafe extern "C" fn js_bph_get(
    _this: *const u8,
    _cx: *mut u8,
    _obj: *const u8,
    _receiver: *const u8,
    _id: *const u8,
    _vp: *mut u8,
) -> bool {
    true
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZNK2js16BaseProxyHandler3hasEP9JSContextN2JS6HandleIP8JSObjectEENS4_INS3_11PropertyKeyEEEPb"]
pub unsafe extern "C" fn js_bph_has(
    _this: *const u8,
    _cx: *mut u8,
    _obj: *const u8,
    _id: *const u8,
    _bp: *mut bool,
) -> bool {
    if !_bp.is_null() {
        *_bp = false;
    }
    true
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZNK2js16BaseProxyHandler6hasOwnEP9JSContextN2JS6HandleIP8JSObjectEENS4_INS3_11PropertyKeyEEEPb"]
pub unsafe extern "C" fn js_bph_has_own(
    _this: *const u8,
    _cx: *mut u8,
    _obj: *const u8,
    _id: *const u8,
    _bp: *mut bool,
) -> bool {
    if !_bp.is_null() {
        *_bp = false;
    }
    true
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZNK2js16BaseProxyHandler21setImmutablePrototypeEP9JSContextN2JS6HandleIP8JSObjectEEPb"]
pub unsafe extern "C" fn js_bph_set_immutable_prototype(
    _this: *const u8,
    _cx: *mut u8,
    _obj: *const u8,
    _succeeded: *mut bool,
) -> bool {
    if !_succeeded.is_null() {
        *_succeeded = true;
    }
    true
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZNK2js16BaseProxyHandler12setPrototypeEP9JSContextN2JS6HandleIP8JSObjectEES7_RNS3_14ObjectOpResultE"]
pub unsafe extern "C" fn js_bph_set_prototype(
    _this: *const u8,
    _cx: *mut u8,
    _obj: *const u8,
    _proto: *const u8,
    _result: *mut u8,
) -> bool {
    true
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZNK2js16BaseProxyHandler12getPrototypeEP9JSContextN2JS6HandleIP8JSObjectEENS3_13MutableHandleIS6_EE"]
pub unsafe extern "C" fn js_bph_get_prototype(
    _this: *const u8,
    _cx: *mut u8,
    _obj: *const u8,
    _protop: *mut u8,
) -> bool {
    true
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZNK2js16BaseProxyHandler11getElementsEP9JSContextN2JS6HandleIP8JSObjectEEjjPNS_12ElementAdderE"]
pub unsafe extern "C" fn js_bph_get_elements(
    _this: *const u8,
    _cx: *mut u8,
    _obj: *const u8,
    _begin: u32,
    _count: u32,
    _adder: *mut u8,
) -> bool {
    true
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZNK2js16BaseProxyHandler15getBuiltinClassEP9JSContextN2JS6HandleIP8JSObjectEEPNS_7ESClassE"]
pub unsafe extern "C" fn js_bph_get_builtin_class(
    _this: *const u8,
    _cx: *mut u8,
    _obj: *const u8,
    _cls: *mut u32,
) -> bool {
    if !_cls.is_null() {
        *_cls = 0; // Other
    }
    true
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZNK2js16BaseProxyHandler15regexp_toSharedEP9JSContextN2JS6HandleIP8JSObjectEE"]
pub unsafe extern "C" fn js_bph_regexp_to_shared(
    _this: *const u8,
    _cx: *mut u8,
    _obj: *const u8,
) -> *mut u8 {
    core::ptr::null_mut()
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZNK2js16BaseProxyHandler7isArrayEP9JSContextN2JS6HandleIP8JSObjectEEPNS3_13IsArrayAnswerE"]
pub unsafe extern "C" fn js_bph_is_array(
    _this: *const u8,
    _cx: *mut u8,
    _obj: *const u8,
    _ans: *mut u32,
) -> bool {
    if !_ans.is_null() {
        *_ans = 0; // NotArray
    }
    true
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZNK2js16BaseProxyHandler5enterEP9JSContextN2JS6HandleIP8JSObjectEENS4_INS3_11PropertyKeyEEEjbPb"]
pub unsafe extern "C" fn js_bph_enter(
    _this: *const u8,
    _cx: *mut u8,
    _obj: *const u8,
    _id: *const u8,
    _act: u32,
    _may_ex: bool,
    _allowed: *mut bool,
) -> bool {
    if !_allowed.is_null() {
        *_allowed = true;
    }
    true
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[export_name = "_ZN2JS6detail25InitWithFailureDiagnosticEbNS0_12FrontendOnlyE"]
pub unsafe extern "C" fn js_detail_init_diagnostic(_arg1: bool, _arg2: u32) -> *const u8 {
    core::ptr::null()
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZN2JS20OwningCompileOptionsC1EP9JSContext"]
pub unsafe extern "C" fn js_owning_compile_options_ctor(_this: *mut u8, _cx: *mut u8) {
    if !_this.is_null() {
        core::ptr::write_bytes(_this, 0, 128);
    }
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZN2JS20OwningCompileOptionsC2EP9JSContext"]
pub unsafe extern "C" fn js_owning_compile_options_ctor2(_this: *mut u8, _cx: *mut u8) {
    js_owning_compile_options_ctor(_this, _cx);
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZN2JS20OwningCompileOptionsD1Ev"]
pub unsafe extern "C" fn js_owning_compile_options_dtor(_this: *mut u8) {}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZN2JS20OwningCompileOptionsD2Ev"]
pub unsafe extern "C" fn js_owning_compile_options_dtor2(_this: *mut u8) {
    js_owning_compile_options_dtor(_this);
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZN2JS20OwningCompileOptions4copyEP9JSContextRKNS_22ReadOnlyCompileOptionsE"]
pub unsafe extern "C" fn js_owning_compile_options_copy(
    _this: *mut u8,
    _cx: *mut u8,
    _src: *const u8,
) -> bool {
    true
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZN2JS20OwningCompileOptions4copyEP9JSContextRKNS_19ReadOnlyCompileOptionsE"]
pub unsafe extern "C" fn js_owning_compile_options_copy2(
    _this: *mut u8,
    _cx: *mut u8,
    _src: *const u8,
) -> bool {
    js_owning_compile_options_copy(_this, _cx, _src)
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_Z24JS_GetPropertyDescriptorP9JSContextN2JS6HandleIP8JSObjectEEPKcNS1_13MutableHandleIN7mozilla5MaybeINS1_18PropertyDescriptorEEEEENS8_IS4_EE"]
pub unsafe extern "C" fn c_abi_js_get_property_descriptor(
    _cx: *mut u8,
    _obj: *const u8,
    _name: *const u8,
    _desc: *mut u8,
    _holder: *mut u8,
) -> bool {
    true
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_Z24JS_GetPropertyDescriptorP9JSContextN2JS6HandleIP8JSObjectEEPKcNS1_13MutableHandleIN7mozilla5MaybeINS1_18PropertyDescriptorEEEEENS6_IS4_EE"]
pub unsafe extern "C" fn js_get_property_descriptor2(
    _cx: *mut u8,
    _obj: *const u8,
    _name: *const u8,
    _desc: *mut u8,
    _holder: *mut u8,
) -> bool {
    c_abi_js_get_property_descriptor(_cx, _obj, _name, _desc, _holder)
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_Z31JS_GetOwnPropertyDescriptorByIdP9JSContextN2JS6HandleIP8JSObjectEENS2_INS1_11PropertyKeyEEENS1_13MutableHandleIN7mozilla5MaybeINS1_18PropertyDescriptorEEEEE"]
pub unsafe extern "C" fn c_abi_js_get_own_property_descriptor_by_id(
    _cx: *mut u8,
    _obj: *const u8,
    _id: *const u8,
    _desc: *mut u8,
) -> bool {
    true
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZN2js24GetOwnPropertyDescriptorEP9JSContextN2JS6HandleIP8JSObjectEENS3_INS2_11PropertyKeyEEENS2_13MutableHandleIN7mozilla5MaybeINS2_18PropertyDescriptorEEEEE"]
pub unsafe extern "C" fn js_get_own_property_descriptor_by_id2(
    _cx: *mut u8,
    _obj: *const u8,
    _id: *const u8,
    _desc: *mut u8,
) -> bool {
    c_abi_js_get_own_property_descriptor_by_id(_cx, _obj, _id, _desc)
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_Z27JS_GetOwnPropertyDescriptorP9JSContextN2JS6HandleIP8JSObjectEEPKcNS1_13MutableHandleIN7mozilla5MaybeINS1_18PropertyDescriptorEEEEE"]
pub unsafe extern "C" fn c_abi_js_get_own_property_descriptor(
    _cx: *mut u8,
    _obj: *const u8,
    _name: *const u8,
    _desc: *mut u8,
) -> bool {
    true
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_Z29JS_GetOwnUCPropertyDescriptorP9JSContextN2JS6HandleIP8JSObjectEEPKDsmNS1_13MutableHandleIN7mozilla5MaybeINS1_18PropertyDescriptorEEEEE"]
pub unsafe extern "C" fn c_abi_js_get_own_uc_property_descriptor(
    _cx: *mut u8,
    _obj: *const u8,
    _name: *const u16,
    _len: usize,
    _desc: *mut u8,
) -> bool {
    true
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_Z28JS_GetPropertyDescriptorByIdP9JSContextN2JS6HandleIP8JSObjectEENS2_INS1_11PropertyKeyEEENS1_13MutableHandleIN7mozilla5MaybeINS1_18PropertyDescriptorEEEEENS8_IS4_EE"]
pub unsafe extern "C" fn c_abi_js_get_property_descriptor_by_id(
    _cx: *mut u8,
    _obj: *const u8,
    _id: *const u8,
    _desc: *mut u8,
    _holder: *mut u8,
) -> bool {
    true
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_Z26JS_GetUCPropertyDescriptorP9JSContextN2JS6HandleIP8JSObjectEEPKDsmNS1_13MutableHandleIN7mozilla5MaybeINS1_18PropertyDescriptorEEEEENS8_IS4_EE"]
pub unsafe extern "C" fn c_abi_js_get_uc_property_descriptor(
    _cx: *mut u8,
    _obj: *const u8,
    _name: *const u16,
    _len: usize,
    _desc: *mut u8,
    _holder: *mut u8,
) -> bool {
    true
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZN2JS11CreateErrorEP9JSContext9JSExnTypeNS_6HandleIP8JSObjectEENS3_IP8JSStringEEjNS_21ColumnNumberOneOriginEP13JSErrorReportS9_NS3_IN7mozilla5MaybeINS_5ValueEEEEENS_13MutableHandleISF_EE"]
pub unsafe extern "C" fn js_create_error(
    _cx: *mut u8,
    _type: u32,
    _obj: *const u8,
    _msg: *const u8,
    _line: u32,
    _col: u32,
    _report: *mut u8,
    _stack: *const u8,
    _cause: *const u8,
    _rval: *mut u8,
) -> bool {
    true
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZN2JS11CreateErrorEP9JSContext9JSExnTypeNS_6HandleIP8JSObjectEENS3_IP8JSStringEEjNS_20ColumnNumberOneOriginEP13JSErrorReportS8_NS3_IN7mozilla5MaybeINS_5ValueEEEEENS_13MutableHandleISF_EE"]
pub unsafe extern "C" fn js_create_error2(
    _cx: *mut u8,
    _type: u32,
    _obj: *const u8,
    _msg: *const u8,
    _line: u32,
    _col: u32,
    _report: *mut u8,
    _stack: *const u8,
    _cause: *const u8,
    _rval: *mut u8,
) -> bool {
    js_create_error(
        _cx, _type, _obj, _msg, _line, _col, _report, _stack, _cause, _rval,
    )
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[export_name = "_Z15JS_GetErrorTypeRKN2JS5ValueE"]
pub unsafe extern "C" fn c_abi_js_get_error_type(_val: *const u8) -> u32 {
    0
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_Z19JS_ReportErrorASCIIP9JSContextPKcz"]
pub unsafe extern "C" fn c_abi_js_report_error_ascii(_cx: *mut u8, _fmt: *const u8) {}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_Z18JS_ReportErrorASCIIP9JSContextPKcz"]
pub unsafe extern "C" fn js_report_error_ascii2(_cx: *mut u8, _fmt: *const u8) {
    c_abi_js_report_error_ascii(_cx, _fmt);
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_Z18JS_ReportErrorUTF8P9JSContextPKcz"]
pub unsafe extern "C" fn c_abi_js_report_error_utf8(_cx: *mut u8, _fmt: *const u8) {}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_Z17JS_ReportErrorUTF8P9JSContextPKcz"]
pub unsafe extern "C" fn js_report_error_utf82(_cx: *mut u8, _fmt: *const u8) {
    c_abi_js_report_error_utf8(_cx, _fmt);
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZN2JS14AddServoSizeOfEP9JSContextPFmPKvEPNS_20ObjectPrivateVisitorEPNS_10ServoSizesE"]
pub unsafe extern "C" fn js_add_servo_size_of(
    _cx: *mut u8,
    _malloc_size_of: *const u8,
    _opv: *mut u8,
    _sizes: *mut u8,
) {
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZN2JS16AddServoSizeOfEP9JSContextPFmPKvEPNS_20ObjectPrivateVisitorEPNS_10ServoSizesE"]
pub unsafe extern "C" fn js_add_servo_size_of2(
    _cx: *mut u8,
    _malloc_size_of: *const u8,
    _opv: *mut u8,
    _sizes: *mut u8,
) {
    js_add_servo_size_of(_cx, _malloc_size_of, _opv, _sizes);
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZN2js15TempAllocPolicy13onOutOfMemoryEmNS_13AllocFunctionEmPv"]
pub unsafe extern "C" fn js_tap_oom(
    _bytes: usize,
    _alloc_func: u32,
    _tag: usize,
    _cx: *mut u8,
) -> *mut u8 {
    core::ptr::null_mut()
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[export_name = "_ZNK2js15TempAllocPolicy19reportAllocOverflowEv"]
pub unsafe extern "C" fn js_tap_overflow(_this: *const u8) {}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZN2js30SetPropertyIgnoringNamedGetterEP9JSContextN2JS6HandleIP8JSObjectEENS3_INS2_11PropertyKeyEEENS3_INS2_5ValueEEESA_NS3_IN7mozilla5MaybeINS2_18PropertyDescriptorEEEEERNS2_14ObjectOpResultE"]
pub unsafe extern "C" fn js_set_prop_ignoring_getter(
    _cx: *mut u8,
    _obj: *const u8,
    _id: *const u8,
    _v: *const u8,
    _rec: *const u8,
    _desc: *const u8,
    _res: *mut u8,
) -> bool {
    true
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZN2JS14CompileOptionsC1EP9JSContext"]
pub unsafe extern "C" fn js_compile_options_ctor(_this: *mut u8, _cx: *mut u8) {
    if !_this.is_null() {
        core::ptr::write_bytes(_this, 0, 128);
    }
}
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZN2JS14CompileOptionsC2EP9JSContext"]
pub unsafe extern "C" fn js_compile_options_ctor2(_this: *mut u8, _cx: *mut u8) {
    js_compile_options_ctor(_this, _cx);
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZN2JS18FirstSubsumedFrameC1EP9JSContextb"]
pub unsafe extern "C" fn js_first_subsumed_frame_ctor(_this: *mut u8, _cx: *mut u8, _arg: bool) {}
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZN2JS18FirstSubsumedFrameC2EP9JSContextb"]
pub unsafe extern "C" fn js_first_subsumed_frame_ctor2(_this: *mut u8, _cx: *mut u8, _arg: bool) {}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_Z17JS_DropPrincipalsP9JSContextP12JSPrincipals"]
pub unsafe extern "C" fn c_abi_js_drop_principals(_cx: *mut u8, _principals: *mut u8) {}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZN2JS22NewExternalArrayBufferEP9JSContextmN7mozilla9UniquePtrIvNS_21BufferContentsDeleterEEE"]
pub unsafe extern "C" fn js_new_external_array_buffer(
    _cx: *mut u8,
    _len: usize,
    _ptr: *mut u8,
) -> *mut u8 {
    core::ptr::null_mut()
}
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZN2JS21NewExternalArrayBufferEP9JSContextmN7mozilla9UniquePtrIvNS_21BufferContentsDeleterEEE"]
pub unsafe extern "C" fn js_new_external_array_buffer2(
    _cx: *mut u8,
    _len: usize,
    _ptr: *mut u8,
) -> *mut u8 {
    core::ptr::null_mut()
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZN2JS26NewArrayBufferWithContentsEP9JSContextmN7mozilla9UniquePtrIvNS_10FreePolicyEEE"]
pub unsafe extern "C" fn js_new_array_buffer_with_contents(
    _cx: *mut u8,
    _len: usize,
    _ptr: *mut u8,
) -> *mut u8 {
    core::ptr::null_mut()
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZN2JS13ForOfIterator4initENS_6HandleINS_5ValueEEENS0_19NonIterableBehaviorE"]
pub unsafe extern "C" fn js_for_of_iterator_init(
    _this: *mut u8,
    _val: *const u8,
    _behavior: u32,
) -> bool {
    true
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZN2JS13ForOfIterator4nextENS_13MutableHandleINS_5ValueEEEPb"]
pub unsafe extern "C" fn js_for_of_iterator_next(
    _this: *mut u8,
    _val: *mut u8,
    _done: *mut bool,
) -> bool {
    if !_done.is_null() {
        *_done = true;
    }
    true
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZN2JS17GetExceptionCauseEP8JSObject"]
pub unsafe extern "C" fn js_get_exception_cause(_obj: *mut u8) -> *mut u8 {
    core::ptr::null_mut()
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_Z26JS_GetTypedArraySharednessP8JSObject"]
pub unsafe extern "C" fn c_abi_js_get_typed_array_sharedness(_obj: *mut u8) -> bool {
    false
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZN2js28SetScriptEnvironmentPreparerEP9JSContextPNS_25ScriptEnvironmentPreparerE"]
pub unsafe extern "C" fn js_set_script_env_preparer(_cx: *mut u8, _preparer: *mut u8) {}
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZN2js28SetScriptEnvironmentPreparerEP9JSContextPNS_24ScriptEnvironmentPreparerE"]
pub unsafe extern "C" fn js_set_script_env_preparer2(_cx: *mut u8, _preparer: *mut u8) {}

#[export_name = "_ZN2js23CrossCompartmentWrapper9singletonE"]
pub static JS_CCW_SINGLETON: [u8; 64] = [0; 64];

#[export_name = "_ZN2js10ProxyClassE"]
pub static JS_PROXY_CLASS: [u8; 64] = [0; 64];

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZN2js6detail15SetValueInProxyEPN2JS5ValueERKS2_"]
pub unsafe extern "C" fn js_set_value_in_proxy(_slot: *mut u8, _val: *const u8) {}
/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZN2js6detail16SetValueInProxyEPN2JS5ValueERKS2_"]
pub unsafe extern "C" fn js_set_value_in_proxy2(_slot: *mut u8, _val: *const u8) {}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[export_name = "_ZN2JS11PropertyKey16fromPinnedStringEP8JSString"]
pub unsafe extern "C" fn js_prop_key_from_pinned_string(_str: *mut u8) -> u64 {
    (_str as usize as u64) | 0x2
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZN2JS9TraceRootEP8JSTracerPNS_11PropertyKeyEPKc"]
pub unsafe extern "C" fn js_trace_root_prop_key(_trc: *mut u8, _key: *mut u8, _name: *const u8) {}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZN2JS9TraceRootEP8JSTracerPNS_5ValueEPKc"]
pub unsafe extern "C" fn js_trace_root_value(_trc: *mut u8, _val: *mut u8, _name: *const u8) {}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZN2JS9TraceRootEP8JSTracerPP8JSObjectPKc"]
pub unsafe extern "C" fn js_trace_root_obj(_trc: *mut u8, _obj: *mut *mut u8, _name: *const u8) {}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZN2JS9TraceRootEP8JSTracerPP8JSStringPKc"]
pub unsafe extern "C" fn js_trace_root_str(_trc: *mut u8, _str: *mut *mut u8, _name: *const u8) {}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZN2JS9TraceRootEP8JSTracerPP8JSGCThingPKc"]
pub unsafe extern "C" fn js_trace_root_gcthing(
    _trc: *mut u8,
    _thing: *mut *mut u8,
    _name: *const u8,
) {
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZN2js15GetErrorMessageEPvj"]
pub unsafe extern "C" fn js_get_error_message(_user_ref: *mut u8, _error_number: u32) -> *const u8 {
    core::ptr::null()
}
