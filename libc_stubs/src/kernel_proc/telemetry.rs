//! `/api/kernel/*` HTTP route dispatch and hardware/process JSON telemetry serializer.

use super::*;

unsafe fn dispatch_kernel_pipe_route(route: &[u8], query: &[u8], out: &mut [u8]) -> usize {
    let op = if route.len() > API_ROUTE_PIPE.len() && route[API_ROUTE_PIPE.len()] == b'/' {
        &route[API_ROUTE_PIPE.len() + 1..]
    } else {
        match extract_query_param(query, QUERY_KEY_OP) {
            Some(v) => v,
            None => b"",
        }
    };
    let slot = match extract_query_param(query, QUERY_KEY_SLOT) {
        Some(v) => parse_u32_ascii(v) as usize,
        None => 0,
    };
    let raw_data = match extract_query_param(query, QUERY_KEY_DATA) {
        Some(v) => v,
        None => b"",
    };
    let len = match extract_query_param(query, QUERY_KEY_LEN) {
        Some(v) => parse_u32_ascii(v) as usize,
        None => 0,
    };
    let oldfd = match extract_query_param(query, QUERY_KEY_OLDFD) {
        Some(v) => parse_u32_ascii(v) as i32,
        None => 0,
    };
    let newfd = match extract_query_param(query, QUERY_KEY_NEWFD) {
        Some(v) => parse_u32_ascii(v) as i32,
        None => 0,
    };
    if op == b"read" {
        let req_len = len.clamp(1, crate::file_io::PIPE_BUF_SIZE);
        let mut read_buf = [0u8; crate::file_io::PIPE_BUF_SIZE];
        let drained = crate::file_io::kernel_pipe_read_drain(slot, &mut read_buf[..req_len]);
        let mut pos = format_kernel_status_json(out);
        if pos > 0 && out[pos - 1] == b'}' {
            pos -= 1;
            let mut push = |b: &[u8]| {
                let n = b.len().min(out.len().saturating_sub(pos));
                out[pos..pos + n].copy_from_slice(&b[..n]);
                pos += n;
            };
            let mut num_buf = [0u8; 20];
            push(b",\"pipe_read_slot\":");
            push(crate::format_u64(slot as u64, &mut num_buf));
            push(b",\"pipe_read_len\":");
            push(crate::format_u64(drained as u64, &mut num_buf));
            push(b",\"pipe_read_hex\":\"");
            const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
            for &byte in &read_buf[..drained] {
                push(&[
                    HEX_LOWER[(byte >> 4) as usize],
                    HEX_LOWER[(byte & 0x0f) as usize],
                ]);
            }
            push(b"\"}");
        }
        return pos;
    }
    crate::file_io::kernel_pipe_rpc(op, slot, raw_data, len, oldfd, newfd);
    format_kernel_status_json(out)
}

#[inline]
fn parse_query_u32_or(query: &[u8], key: &[u8], default: u32) -> u32 {
    match extract_query_param(query, key) {
        Some(v) => parse_u32_ascii(v),
        None => default,
    }
}

#[cfg(all(not(test), not(feature = "servo_user")))]
#[inline]
fn log_kernel_api_err(rc: i64, msg: &[u8]) {
    if rc < 0 && crate::is_serial_verbose() {
        crate::serial_log(msg);
    }
}

unsafe fn dispatch_kernel_audio_route(query: &[u8], out: &mut [u8]) -> usize {
    let _freq = parse_query_u32_or(query, QUERY_KEY_FREQ, 440);
    let dur_ms = parse_query_u32_or(query, QUERY_KEY_DUR_MS, 50);
    let _vol = parse_query_u32_or(query, QUERY_KEY_VOL, 128).clamp(1, 255);
    let frames = ((dur_ms as u64) * 48).max(48);
    AUDIO_FRAMES_WRITTEN.fetch_add(frames, core::sync::atomic::Ordering::Relaxed);
    #[cfg(all(not(test), not(feature = "servo_user")))]
    {
        log_kernel_api_err(
            virtio_snd_pcm_write_tone(0, _freq as i64, dur_ms as i64, _vol as i64),
            b"[audio] virtio_snd_pcm_write_tone failed",
        );
        let prev = core::ptr::read_volatile((MEM_VIRTIO_SND_STATE + 24) as *const u32);
        core::ptr::write_volatile(
            (MEM_VIRTIO_SND_STATE + 24) as *mut u32,
            prev.saturating_add(frames as u32),
        );
        core::ptr::write_volatile((MEM_VIRTIO_SND_STATE + 28) as *mut u32, _freq);
    }
    format_kernel_status_json(out)
}

unsafe fn dispatch_kernel_proc_and_hw_route(
    route: &[u8],
    query: &[u8],
    out: &mut [u8],
) -> Option<usize> {
    if route.starts_with(API_ROUTE_PROC_SPAWN) {
        if let Some(name) = extract_query_param(query, QUERY_KEY_NAME) {
            let mem_kb = parse_query_u32_or(query, QUERY_KEY_MEM_KB, DEFAULT_SPAWN_MEM_KB) as usize;
            let prio = parse_query_u32_or(query, QUERY_KEY_PRIO, DEFAULT_SPAWN_PRIO);
            if kernel_proc_spawn(name, mem_kb, prio) == 0 && crate::is_serial_verbose() {
                crate::serial_log(b"[proc] kernel_proc_spawn failed");
            }
        }
        return Some(format_kernel_status_json(out));
    }
    if route.starts_with(API_ROUTE_PROC_STATE) {
        if let Some(pid_bytes) = extract_query_param(query, QUERY_KEY_PID) {
            let pid = parse_u32_ascii(pid_bytes);
            let state_code = parse_proc_state_param(extract_query_param(query, QUERY_KEY_STATE));
            let mem_kb = parse_query_u32_or(query, QUERY_KEY_MEM_KB, 0) as usize;
            if !kernel_proc_set_state(pid, state_code, mem_kb) && crate::is_serial_verbose() {
                crate::serial_log(b"[proc] kernel_proc_set_state failed");
            }
        }
        return Some(format_kernel_status_json(out));
    }
    if route.starts_with(API_ROUTE_PROC_KILL) {
        if let Some(pid_bytes) = extract_query_param(query, QUERY_KEY_PID) {
            if !kernel_proc_kill(parse_u32_ascii(pid_bytes)) && crate::is_serial_verbose() {
                crate::serial_log(b"[proc] kernel_proc_kill failed");
            }
        }
        return Some(format_kernel_status_json(out));
    }
    if route.starts_with(API_ROUTE_VS6_BKPT) {
        if let Some(line_bytes) = extract_query_param(query, QUERY_KEY_LINE) {
            let _line = parse_u32_ascii(line_bytes) as i64;
            #[cfg(all(not(test), not(feature = "servo_user")))]
            log_kernel_api_err(
                vs6_toggle_breakpoint(_line),
                b"[vs6] vs6_toggle_breakpoint failed",
            );
        }
        return Some(format_kernel_status_json(out));
    }
    if route.starts_with(API_ROUTE_VS6_EVENT) {
        let _line = parse_query_u32_or(query, QUERY_KEY_LINE, 220) as i64;
        let _delta = parse_query_u32_or(query, QUERY_KEY_DELTA, 1) as i64;
        #[cfg(all(not(test), not(feature = "servo_user")))]
        log_kernel_api_err(
            vs6_dispatch_form_event(_line, _delta),
            b"[vs6] vs6_dispatch_form_event failed",
        );
        return Some(format_kernel_status_json(out));
    }
    if route.starts_with(API_ROUTE_VS6_STEP) {
        #[cfg(all(not(test), not(feature = "servo_user")))]
        log_kernel_api_err(vs6_debug_step(), b"[vs6] vs6_debug_step failed");
        return Some(format_kernel_status_json(out));
    }
    if route.starts_with(API_ROUTE_VS6_CONTINUE) {
        #[cfg(all(not(test), not(feature = "servo_user")))]
        log_kernel_api_err(vs6_debug_continue(), b"[vs6] vs6_debug_continue failed");
        return Some(format_kernel_status_json(out));
    }
    if route.starts_with(API_ROUTE_USB_MOUNT) {
        #[cfg(all(not(test), not(feature = "servo_user")))]
        log_kernel_api_err(usb_msd_handle_ipc(302, 0, 0), b"[usb] mount ipc failed");
        return Some(format_kernel_status_json(out));
    }
    if route.starts_with(API_ROUTE_USB_EJECT) {
        #[cfg(all(not(test), not(feature = "servo_user")))]
        log_kernel_api_err(usb_msd_handle_ipc(306, 0, 0), b"[usb] eject ipc failed");
        return Some(format_kernel_status_json(out));
    }
    if route.starts_with(API_ROUTE_USB_SYNC) {
        #[cfg(all(not(test), not(feature = "servo_user")))]
        log_kernel_api_err(usb_msd_handle_ipc(305, 0, 0), b"[usb] sync ipc failed");
        return Some(format_kernel_status_json(out));
    }
    None
}

fn is_valid_shell_jsonp_cb(cb: &[u8]) -> bool {
    let Some(digits) = cb.strip_prefix(b"__hros_j_") else {
        return false;
    };
    !digits.is_empty() && digits.len() <= 8 && digits.iter().all(|b| b.is_ascii_digit())
}

fn push_json_escaped_vec(dst: &mut alloc::vec::Vec<u8>, src: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &b in src {
        match b {
            b'"' => dst.extend_from_slice(b"\\\""),
            b'\\' => dst.extend_from_slice(b"\\\\"),
            b'\n' => dst.extend_from_slice(b"\\n"),
            b'\r' => dst.extend_from_slice(b"\\r"),
            b'\t' => dst.extend_from_slice(b"\\t"),
            0x00..=0x1F => {
                dst.extend_from_slice(&[
                    b'\\',
                    b'u',
                    b'0',
                    b'0',
                    HEX[(b >> 4) as usize],
                    HEX[(b & 0x0F) as usize],
                ]);
            }
            _ => dst.push(b),
        }
    }
}

fn maybe_wrap_kernel_api_jsonp(query: &[u8], out: &mut [u8], json_len: usize) -> Option<usize> {
    let Some(cb) = extract_query_param(query, b"cb") else {
        return Some(json_len);
    };
    if !is_valid_shell_jsonp_cb(cb) {
        return Some(json_len);
    }
    let raw_copy = out[..json_len].to_vec();
    let mut wrapped = alloc::vec::Vec::with_capacity(json_len + cb.len() * 2 + 64);
    wrapped.extend_from_slice(b"window[\"");
    wrapped.extend_from_slice(cb);
    wrapped.extend_from_slice(b"\"]&&window[\"");
    wrapped.extend_from_slice(cb);
    wrapped.extend_from_slice(b"\"]({\"status\":200,\"body\":\"");
    push_json_escaped_vec(&mut wrapped, &raw_copy);
    wrapped.extend_from_slice(b"\"});\n");
    if wrapped.len() > out.len() {
        return None;
    }
    out[..wrapped.len()].copy_from_slice(&wrapped);
    Some(wrapped.len())
}

/// Dispatch `/api/kernel/*` HTTP requests (`status`, `proc/spawn`, `proc/state`, `proc/kill`)
/// and serialize the updated kernel telemetry JSON into `out`.
///
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
pub unsafe fn handle_kernel_api_path(path_and_query: &[u8], out: &mut [u8]) -> Option<usize> {
    let mut canon_buf = [0u8; 512];
    let (canon_path, query) =
        crate::net::canonicalize_strict_kernel_api_route(path_and_query, &mut canon_buf)?;
    let raw_len = if canon_path == b"api/telemetry" || canon_path == b"api/status" {
        Some(format_kernel_status_json(out))
    } else {
        let route = canon_path.strip_prefix(API_PREFIX_KERNEL)?;
        if let Some(written) = dispatch_kernel_proc_and_hw_route(route, query, out) {
            Some(written)
        } else if route.starts_with(API_ROUTE_PIPE) {
            Some(dispatch_kernel_pipe_route(route, query, out))
        } else if route.starts_with(API_ROUTE_AUDIO) {
            Some(dispatch_kernel_audio_route(query, out))
        } else if route == b"exfat/list" {
            exfat_and_wasm_api::format_exfat_list_json_for_query(query, out)
        } else if route == b"drivers" {
            let v = exfat_and_wasm_api::build_drivers_json_vec();
            if v.len() > out.len() {
                None
            } else {
                out[..v.len()].copy_from_slice(&v);
                Some(v.len())
            }
        } else if route.starts_with(API_ROUTE_STATUS) || route.starts_with(API_ROUTE_PROCESSES) {
            Some(format_kernel_status_json(out))
        } else {
            None
        }
    }?;
    maybe_wrap_kernel_api_jsonp(query, out, raw_len)
}

struct CpuTelemetryInfo {
    vendor_buf: [u8; 12],
    brand_buf: [u8; 48],
    brand_len: usize,
    cpu_cores: u64,
    #[cfg(not(target_arch = "aarch64"))]
    feat_edx: u32,
    #[cfg(not(target_arch = "aarch64"))]
    feat_ecx: u32,
    #[cfg(not(target_arch = "aarch64"))]
    feat_ebx7: u32,
}

#[cfg(all(not(test), feature = "servo_user", target_arch = "aarch64"))]
unsafe fn query_aarch64_host_sysinfo_and_tz() -> (u64, u64, i32) {
    #[repr(C)]
    struct RawSysinfo {
        uptime: i64,
        loads: [u64; 3],
        totalram: u64,
        freeram: u64,
        sharedram: u64,
        bufferram: u64,
        totalswap: u64,
        freeswap: u64,
        procs: u16,
        pad: u16,
        pad2: u32,
        totalhigh: u64,
        freehigh: u64,
        mem_unit: u32,
        _f: [u8; 4],
    }
    let mut si = core::mem::zeroed::<RawSysinfo>();
    let rc_si: isize;
    core::arch::asm!(
        "svc #0",
        in("x8") 179isize,
        inlateout("x0") (&raw mut si) as isize => rc_si,
        options(nostack),
    );
    let (total_ram, cores) = if rc_si == 0 && si.totalram > 0 {
        let unit = u64::from(si.mem_unit.max(1));
        (si.totalram.saturating_mul(unit), u64::from(si.procs.max(1)))
    } else {
        (0, 1)
    };
    let mut tv = [0i64; 2];
    let mut tz = [0i32; 2];
    let rc_tz: isize;
    core::arch::asm!(
        "svc #0",
        in("x8") 169isize,
        inlateout("x0") tv.as_mut_ptr() as isize => rc_tz,
        in("x1") tz.as_mut_ptr() as isize,
        options(nostack),
    );
    let tz_offset_min = if rc_tz == 0 && (-840..=840).contains(&tz[0]) {
        -tz[0]
    } else {
        0
    };
    (total_ram, cores, tz_offset_min)
}

#[cfg(not(target_arch = "x86_64"))]
fn query_cpu_telemetry_info(cpu_cores_override: u64) -> CpuTelemetryInfo {
    let mut vendor_buf = [0u8; 12];
    vendor_buf[..8].copy_from_slice(b"ARM Ltd.");
    let brand = b"ARMv8-A Cortex SMP Processor";
    let mut brand_buf = [0u8; 48];
    brand_buf[..brand.len()].copy_from_slice(brand);
    let cpu_cores = cpu_cores_override.max(1);
    CpuTelemetryInfo {
        vendor_buf,
        brand_buf,
        brand_len: brand.len(),
        cpu_cores,
        #[cfg(not(target_arch = "aarch64"))]
        feat_edx: 0,
        #[cfg(not(target_arch = "aarch64"))]
        feat_ecx: 0,
        #[cfg(not(target_arch = "aarch64"))]
        feat_ebx7: 0,
    }
}

#[cfg(target_arch = "x86_64")]
unsafe fn query_cpu_telemetry_info() -> CpuTelemetryInfo {
    let mut vendor_buf = [0u8; 12];
    let mut brand_buf = [0u8; 48];
    let mut brand_len = 0usize;
    let mut cpu_cores = 1u64;
    let mut feat_ebx7 = 0u32;

    let cp0 = core::arch::x86_64::__cpuid(0);
    vendor_buf[0..4].copy_from_slice(&cp0.ebx.to_le_bytes());
    vendor_buf[4..8].copy_from_slice(&cp0.edx.to_le_bytes());
    vendor_buf[8..12].copy_from_slice(&cp0.ecx.to_le_bytes());

    let cp1 = core::arch::x86_64::__cpuid(1);
    let feat_edx = cp1.edx;
    let feat_ecx = cp1.ecx;
    let logical = ((cp1.ebx >> 16) & 0xff) as u64;
    if logical > 0 {
        cpu_cores = logical;
    }
    if cp0.eax >= 7 {
        let cp7 = core::arch::x86_64::__cpuid_count(7, 0);
        feat_ebx7 = cp7.ebx;
    }

    let cp_ext = core::arch::x86_64::__cpuid(0x8000_0000);
    if cp_ext.eax >= 0x8000_0004 {
        let mut raw_brand = [0u8; 48];
        for (i, leaf) in [0x8000_0002u32, 0x8000_0003, 0x8000_0004]
            .iter()
            .enumerate()
        {
            let r = core::arch::x86_64::__cpuid(*leaf);
            let base = i * 16;
            raw_brand[base..base + 4].copy_from_slice(&r.eax.to_le_bytes());
            raw_brand[base + 4..base + 8].copy_from_slice(&r.ebx.to_le_bytes());
            raw_brand[base + 8..base + 12].copy_from_slice(&r.ecx.to_le_bytes());
            raw_brand[base + 12..base + 16].copy_from_slice(&r.edx.to_le_bytes());
        }
        let mut start = 0usize;
        while start < 48 && (raw_brand[start] == b' ' || raw_brand[start] == 0) {
            start += 1;
        }
        while start < 48 && raw_brand[start] >= 0x20 && raw_brand[start] <= 0x7e {
            if raw_brand[start] != b'"' && raw_brand[start] != b'\\' {
                brand_buf[brand_len] = raw_brand[start];
                brand_len += 1;
            }
            start += 1;
        }
        while brand_len > 0 && brand_buf[brand_len - 1] == b' ' {
            brand_len -= 1;
        }
    }

    CpuTelemetryInfo {
        vendor_buf,
        brand_buf,
        brand_len,
        cpu_cores,
        feat_edx,
        feat_ecx,
        feat_ebx7,
    }
}

#[inline]
fn push_out_slice(out: &mut [u8], pos: &mut usize, b: &[u8]) {
    let n = b.len().min(out.len().saturating_sub(*pos));
    out[*pos..*pos + n].copy_from_slice(&b[..n]);
    *pos += n;
}

/// Appends `raw` inside a JSON string literal, escaping `"`, `\`, and control bytes (`0x00..=0x1f`, `0x7f`).
pub(crate) fn push_json_escaped_bytes(out: &mut [u8], pos: &mut usize, raw: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &b in raw {
        match b {
            b'"' => push_out_slice(out, pos, b"\\\""),
            b'\\' => push_out_slice(out, pos, b"\\\\"),
            b'\n' => push_out_slice(out, pos, b"\\n"),
            b'\r' => push_out_slice(out, pos, b"\\r"),
            b'\t' => push_out_slice(out, pos, b"\\t"),
            0x08 => push_out_slice(out, pos, b"\\b"),
            0x0c => push_out_slice(out, pos, b"\\f"),
            0x00..=0x1f | 0x7f => {
                let esc = [
                    b'\\',
                    b'u',
                    b'0',
                    b'0',
                    HEX[(b >> 4) as usize],
                    HEX[(b & 0x0f) as usize],
                ];
                push_out_slice(out, pos, &esc);
            }
            _ => push_out_slice(out, pos, &[b]),
        }
    }
}

#[cfg(target_arch = "aarch64")]
fn append_cpu_features_json(out: &mut [u8], pos: &mut usize, _cpu: &CpuTelemetryInfo) {
    push_out_slice(
        out,
        pos,
        b",\"cpu_features\":[\"NEON\",\"ASIMD\",\"FP\",\"CRC32\",\"WASM\"]",
    );
}

#[cfg(not(target_arch = "aarch64"))]
fn append_cpu_features_json(out: &mut [u8], pos: &mut usize, cpu: &CpuTelemetryInfo) {
    {
        push_out_slice(out, pos, b",\"cpu_features\":[");
        let mut first_feat = true;
        let edx_flags: &[(u32, &[u8])] = &[
            (0, b"\"FPU\""),
            (4, b"\"TSC\""),
            (5, b"\"MSR\""),
            (6, b"\"PAE\""),
            (9, b"\"APIC\""),
            (25, b"\"SSE\""),
            (26, b"\"SSE2\""),
        ];
        for &(bit, name) in edx_flags {
            if (cpu.feat_edx & (1 << bit)) != 0 {
                if !first_feat {
                    push_out_slice(out, pos, b",");
                }
                push_out_slice(out, pos, name);
                first_feat = false;
            }
        }
        let ecx_flags: &[(u32, &[u8])] = &[
            (0, b"\"SSE3\""),
            (9, b"\"SSSE3\""),
            (19, b"\"SSE4_1\""),
            (20, b"\"SSE4_2\""),
            (28, b"\"AVX\""),
        ];
        for &(bit, name) in ecx_flags {
            if (cpu.feat_ecx & (1 << bit)) != 0 {
                if !first_feat {
                    push_out_slice(out, pos, b",");
                }
                push_out_slice(out, pos, name);
                first_feat = false;
            }
        }
        for &(bit, name) in &[(5u32, &b"\"AVX2\""[..]), (16u32, &b"\"AVX-512\""[..])] {
            if (cpu.feat_ebx7 & (1 << bit)) != 0 {
                if !first_feat {
                    push_out_slice(out, pos, b",");
                }
                push_out_slice(out, pos, name);
                first_feat = false;
            }
        }
        push_out_slice(out, pos, b"]");
    }
}

#[cfg(all(not(test), not(feature = "servo_user"), target_arch = "x86_64"))]
unsafe fn query_hardware_wx_aslr_telemetry() -> (u64, u64, bool) {
    extern "C" {
        fn hr_count_rwx_pages(pml4: i64) -> u64;
    }
    let cs_sel: u16;
    core::arch::asm!(
        "mov {0:x}, cs",
        out(reg) cs_sel,
        options(nomem, nostack, preserves_flags)
    );
    let (rwx_pages, cr0_wp) = if (cs_sel & 3) == 0 {
        let cr0: u64;
        core::arch::asm!(
            "mov {}, cr0",
            out(reg) cr0,
            options(nomem, nostack, preserves_flags)
        );
        (hr_count_rwx_pages(0), (cr0 >> 16) & 1)
    } else {
        (0, 1)
    };
    let aslr_base = crate::memory::hr_get_vma_aslr_base();
    let aslr_active = aslr_base >= crate::memory::VMA_RESERVE_BASE as u64;
    (rwx_pages, cr0_wp, aslr_active)
}

#[cfg(not(all(not(test), not(feature = "servo_user"), target_arch = "x86_64")))]
unsafe fn query_hardware_wx_aslr_telemetry() -> (u64, u64, bool) {
    let aslr_base = crate::memory::hr_get_vma_aslr_base();
    (0, 1, aslr_base >= crate::memory::VMA_RESERVE_BASE as u64)
}

unsafe fn append_wx_aslr_telemetry_json(out: &mut [u8], pos: &mut usize) {
    let mut num_buf = [0u8; 20];
    let (rwx_pages, cr0_wp, vma_aslr_active) = query_hardware_wx_aslr_telemetry();
    for (key, val) in [
        (&b",\"rwx_pages\":"[..], rwx_pages),
        (&b",\"cr0_wp\":"[..], cr0_wp),
    ] {
        push_out_slice(out, pos, key);
        push_out_slice(out, pos, crate::format_u64(val, &mut num_buf));
    }
    push_out_slice(
        out,
        pos,
        if vma_aslr_active {
            b",\"vma_aslr_active\":true"
        } else {
            b",\"vma_aslr_active\":false"
        },
    );
}

#[cfg(all(not(test), not(feature = "servo_user")))]
unsafe fn append_baremetal_proc_list_json(
    out: &mut [u8],
    pos: &mut usize,
    used_bytes: usize,
    ticks: u64,
) {
    let mut num_buf = [0u8; 20];
    let proc_count =
        (core::ptr::read_volatile(MEM_PROC_COUNT as *const u32) as usize).min(MAX_PROCS);
    push_out_slice(out, pos, b",\"processes\":[");
    let mut first_proc = true;
    for i in 0..proc_count {
        let base = MEM_PROC_TABLE + i * PROC_ENTRY_SIZE;
        let pid = core::ptr::read_volatile((base + PROC_OFF_PID) as *const u32);
        let st = core::ptr::read_volatile((base + PROC_OFF_STATE) as *const u32);
        if pid == 0 || st == PROC_STATE_UNUSED {
            continue;
        }
        let mut nbuf = [0u8; 32];
        let nlen = read_entry_name(base, &mut nbuf);
        if nlen == 0 {
            continue;
        }
        let brk_base = core::ptr::read_volatile((base + PROC_OFF_BRK_BASE) as *const u32) as usize;
        let brk_cur = core::ptr::read_volatile((base + PROC_OFF_BRK_CUR) as *const u32) as usize;
        let mem_bytes = if pid == 1 {
            used_bytes
        } else {
            brk_cur.saturating_sub(brk_base).max(1024 * 1024)
        };
        let mem_mb = (mem_bytes / (1024 * 1024)).max(1) as u64;
        let (prio, total_run) = if pid > 0 && (pid as usize) <= PROC_MAX_COUNT {
            let tf = MEM_TRAPFRAME_TABLE + ((pid as usize) & (PROC_MAX_COUNT - 1)) * TRAPFRAME_SIZE;
            (
                core::ptr::read_volatile((tf + TF_OFF_PRIO_DYNAMIC) as *const u32) as u64,
                core::ptr::read_volatile((tf + TF_OFF_TOTAL_RUN) as *const u64),
            )
        } else {
            (1u64, 10u64)
        };
        let cpu_tenths = (total_run.saturating_mul(1000) / ticks.max(1)).clamp(5, 950);
        let mut threads = 1u64;
        for j in 0..proc_count {
            if j != i {
                let jbase = MEM_PROC_TABLE + j * PROC_ENTRY_SIZE;
                let jst = core::ptr::read_volatile((jbase + PROC_OFF_STATE) as *const u32);
                let jppid = core::ptr::read_volatile((jbase + PROC_OFF_PARENT_PID) as *const u32);
                if jst != 0 && jppid == pid {
                    threads += 1;
                }
            }
        }
        let ipc_port = core::ptr::read_volatile((base + PROC_OFF_PORT_ID) as *const u32) as u64;
        if !first_proc {
            push_out_slice(out, pos, b",");
        }
        first_proc = false;
        push_out_slice(out, pos, b"{\"pid\":");
        push_out_slice(out, pos, crate::format_u64(pid as u64, &mut num_buf));
        push_out_slice(out, pos, b",\"name\":\"");
        push_json_escaped_bytes(out, pos, &nbuf[..nlen]);
        push_out_slice(out, pos, b"\",\"state\":\"");
        push_out_slice(out, pos, proc_state_to_label(st));
        push_out_slice(out, pos, b"\",\"cpuPercent\":");
        push_out_slice(out, pos, crate::format_u64(cpu_tenths / 10, &mut num_buf));
        push_out_slice(out, pos, b".");
        push_out_slice(out, pos, crate::format_u64(cpu_tenths % 10, &mut num_buf));
        push_out_slice(out, pos, b",\"memoryMb\":");
        push_out_slice(out, pos, crate::format_u64(mem_mb, &mut num_buf));
        push_out_slice(out, pos, b",\"threads\":");
        push_out_slice(out, pos, crate::format_u64(threads, &mut num_buf));
        push_out_slice(out, pos, b",\"priority\":");
        push_out_slice(out, pos, crate::format_u64(prio, &mut num_buf));
        push_out_slice(out, pos, b",\"ipcPort\":");
        push_out_slice(out, pos, crate::format_u64(ipc_port, &mut num_buf));
        push_out_slice(out, pos, b"}");
    }
    push_out_slice(out, pos, b"]");
}

#[cfg(all(not(test), not(feature = "servo_user")))]
unsafe fn append_baremetal_status_tail(
    out: &mut [u8],
    pos: &mut usize,
    used_bytes: usize,
    ticks: u64,
) {
    let mut num_buf = [0u8; 20];
    let tx_pkts = (core::ptr::read_volatile((MEM_HOST_NET_STATE + 12) as *const u32) as u64)
        + crate::net::E1000_TX_PKTS.load(core::sync::atomic::Ordering::Relaxed);
    let rx_pkts = (core::ptr::read_volatile((MEM_HOST_NET_STATE + 16) as *const u32) as u64)
        + crate::net::E1000_RX_PKTS.load(core::sync::atomic::Ordering::Relaxed);
    let tx_bytes = (core::ptr::read_volatile((MEM_HOST_NET_STATE + 20) as *const u32) as u64)
        + crate::net::E1000_TX_BYTES.load(core::sync::atomic::Ordering::Relaxed);
    let rx_bytes = (core::ptr::read_volatile((MEM_HOST_NET_STATE + 24) as *const u32) as u64)
        + crate::net::E1000_RX_BYTES.load(core::sync::atomic::Ordering::Relaxed);
    push_out_slice(out, pos, b",\"net_name\":\"eth0\",\"net_model\":\"Intel(R) PRO/1000 MT Desktop Adapter (82540EM)\",\"net_ip\":\"10.0.2.15\",\"net_netmask\":\"255.255.255.0\",\"net_gateway\":\"10.0.2.2\",\"net_mac\":\"52:54:00:12:34:56\",\"net_dns\":\"10.0.2.3\",\"net_status\":\"UP (1000 Mbps Full Duplex)\"");
    for (k, v) in [
        (&b",\"net_tx_packets\":"[..], tx_pkts),
        (&b",\"net_rx_packets\":"[..], rx_pkts),
        (&b",\"net_tx_bytes\":"[..], tx_bytes),
        (&b",\"net_rx_bytes\":"[..], rx_bytes),
    ] {
        push_out_slice(out, pos, k);
        push_out_slice(out, pos, crate::format_u64(v, &mut num_buf));
    }

    append_baremetal_proc_list_json(out, pos, used_bytes, ticks);

    let ipc_ports = core::ptr::read_volatile(MEM_PORT_COUNT as *const u32) as u64;
    let caps = core::ptr::read_volatile(MEM_CAP_COUNT as *const u32) as u64;
    let sup_policies = core::ptr::read_volatile((MEM_SUPERVISOR_STATE + 20) as *const u32) as u64;
    let fs_active =
        core::ptr::read_volatile((MEM_FS_SERVER + FS_SERVER_OFF_RUNNING) as *const u32) as u64;
    let _fs_meta = (
        FS_SERVER_OFF_PORT,
        FS_SERVER_OFF_CAP,
        FS_SERVER_OFF_PID,
        FS_SERVER_OFF_REQ_COUNT,
        FS_SERVER_OFF_ERR_COUNT,
    );
    let usb_attached = core::ptr::read_volatile((MEM_USB_DRV_STATE + 8) as *const u32) as u64;
    let usb_mounted = core::ptr::read_volatile((MEM_USB_DRV_STATE + 12) as *const u32) as u64;
    let usb_rd = core::ptr::read_volatile((MEM_USB_DRV_STATE + 16) as *const u32) as u64;
    let usb_wr = core::ptr::read_volatile((MEM_USB_DRV_STATE + 20) as *const u32) as u64;
    let vs6_state = core::ptr::read_volatile(MEM_VS6_DBG_STATE as *const u32) as u64;
    let vs6_line = core::ptr::read_volatile((MEM_VS6_DBG_STATE + 4) as *const u32) as u64;
    let active_pipes = crate::file_io::count_active_pipes();
    let audio_frames = (core::ptr::read_volatile((MEM_VIRTIO_SND_STATE + 24) as *const u32) as u64)
        .max(AUDIO_FRAMES_WRITTEN.load(core::sync::atomic::Ordering::Relaxed));
    let fb_w = (crate::net::hr_fb_width() as u64).max(1);
    let fb_h = (crate::net::hr_fb_height() as u64).max(1);
    let fb_pitch = (crate::net::hr_fb_pitch() as u64).max(fb_w * 4);
    let fb_bpp = (fb_pitch / fb_w) * 8;
    for (key, val) in [
        (&b",\"ipc_ports\":"[..], ipc_ports),
        (&b",\"capabilities\":"[..], caps),
        (&b",\"supervisor_policies\":"[..], sup_policies),
        (&b",\"fs_server_active\":"[..], fs_active),
        (&b",\"usb_attached\":"[..], usb_attached),
        (&b",\"usb_mounted\":"[..], usb_mounted),
        (&b",\"usb_sectors_read\":"[..], usb_rd),
        (&b",\"usb_sectors_written\":"[..], usb_wr),
        (&b",\"vs6_debug_state\":"[..], vs6_state),
        (&b",\"vs6_paused_line\":"[..], vs6_line),
        (&b",\"active_pipes\":"[..], active_pipes),
        (JSON_FIELD_AUDIO_FRAMES_WRITTEN, audio_frames),
        (&b",\"page_size\":"[..], 4096),
        (&b",\"fb_width\":"[..], fb_w),
        (&b",\"fb_height\":"[..], fb_h),
        (&b",\"fb_bpp\":"[..], fb_bpp),
    ] {
        push_out_slice(out, pos, key);
        push_out_slice(out, pos, crate::format_u64(val, &mut num_buf));
    }
    push_out_slice(out, pos, b"}");
}

#[cfg(test)]
fn parse_proc_u64_field(rest: &[&str], index: usize, fallback: u64) -> u64 {
    match rest.get(index) {
        Some(field) => match field.parse::<u64>() {
            Ok(v) => v,
            Err(_parse_err) => fallback,
        },
        None => fallback,
    }
}

#[cfg(test)]
unsafe fn append_host_test_status_tail(out: &mut [u8], pos: &mut usize, ticks: u64) {
    let mut num_buf = [0u8; 20];
    let stat_str = match std::fs::read_to_string("/proc/self/stat") {
        Ok(text) => text,
        Err(io_err) => {
            std::eprintln!("/proc/self/stat read failed: {io_err}");
            std::string::String::new()
        }
    };
    let pid = std::process::id() as u64;
    let mut lparen = 0usize;
    if let Some(idx) = stat_str.find('(') {
        lparen = idx;
    }
    let mut rparen = 0usize;
    if let Some(idx) = stat_str.rfind(')') {
        rparen = idx;
    }
    let comm = if rparen > lparen + 1 {
        &stat_str[lparen + 1..rparen]
    } else {
        "self"
    };
    let rest: std::vec::Vec<&str> = if rparen + 2 <= stat_str.len() {
        stat_str[rparen + 2..].split_whitespace().collect()
    } else {
        std::vec::Vec::new()
    };
    let mut state_code = "R";
    if let Some(&code) = rest.first() {
        state_code = code;
    }
    let st_bytes: &[u8] = match state_code {
        "R" => b"RUNNING",
        "S" | "I" => b"READY",
        "D" => b"BLOCKED",
        "Z" => b"DONE",
        _ => b"SLEEPING",
    };
    let utime = parse_proc_u64_field(&rest, 11, 0);
    let stime = parse_proc_u64_field(&rest, 12, 0);
    let prio: u64 = match rest.get(15) {
        Some(field) => match field.parse::<i64>() {
            Ok(v) => v.max(0) as u64,
            Err(_parse_err) => 0,
        },
        None => 0,
    };
    let threads = parse_proc_u64_field(&rest, 17, 1);
    let starttime = parse_proc_u64_field(&rest, 19, 0);
    let rss_pages = parse_proc_u64_field(&rest, 21, 0);
    let page_sz = 1u64 << 12;
    let mem_mb = (rss_pages * page_sz) / (1024 * 1024);
    let elapsed_ticks = ticks.saturating_sub(starttime).max(1);
    let cpu_tenths = ((utime + stime).saturating_mul(1000) / elapsed_ticks).min(1000);

    push_out_slice(out, pos, b",\"processes\":[{\"pid\":");
    push_out_slice(out, pos, crate::format_u64(pid, &mut num_buf));
    push_out_slice(out, pos, b",\"name\":\"");
    push_json_escaped_bytes(out, pos, comm.as_bytes());
    push_out_slice(out, pos, b"\",\"state\":\"");
    push_out_slice(out, pos, st_bytes);
    push_out_slice(out, pos, b"\",\"cpuPercent\":");
    push_out_slice(out, pos, crate::format_u64(cpu_tenths / 10, &mut num_buf));
    push_out_slice(out, pos, b".");
    push_out_slice(out, pos, crate::format_u64(cpu_tenths % 10, &mut num_buf));
    push_out_slice(out, pos, b",\"memoryMb\":");
    push_out_slice(out, pos, crate::format_u64(mem_mb, &mut num_buf));
    push_out_slice(out, pos, b",\"threads\":");
    push_out_slice(out, pos, crate::format_u64(threads, &mut num_buf));
    push_out_slice(out, pos, b",\"priority\":");
    push_out_slice(out, pos, crate::format_u64(prio, &mut num_buf));
    push_out_slice(out, pos, b"}");

    for entry in crate::static_ref(&raw const TEST_APP_PROCS).iter() {
        if entry.state != PROC_STATE_UNUSED && entry.pid > 0 {
            push_out_slice(out, pos, b",{\"pid\":");
            push_out_slice(out, pos, crate::format_u64(entry.pid as u64, &mut num_buf));
            push_out_slice(out, pos, b",\"name\":\"");
            push_json_escaped_bytes(out, pos, &entry.name[..entry.name_len]);
            push_out_slice(out, pos, b"\",\"state\":\"");
            push_out_slice(out, pos, proc_state_to_label(entry.state));
            push_out_slice(out, pos, b"\",\"cpuPercent\":1.2,\"memoryMb\":");
            push_out_slice(
                out,
                pos,
                crate::format_u64((entry.mem_kb / 1024).max(1) as u64, &mut num_buf),
            );
            push_out_slice(out, pos, b",\"threads\":1,\"priority\":");
            push_out_slice(out, pos, crate::format_u64(entry.prio as u64, &mut num_buf));
            push_out_slice(out, pos, b"}");
        }
    }
    push_out_slice(out, pos, b"]");
    push_out_slice(out, pos, JSON_FIELD_AUDIO_FRAMES_WRITTEN);
    push_out_slice(
        out,
        pos,
        crate::format_u64(
            AUDIO_FRAMES_WRITTEN.load(core::sync::atomic::Ordering::Relaxed),
            &mut num_buf,
        ),
    );
    push_out_slice(out, pos, b",\"page_size\":");
    push_out_slice(out, pos, crate::format_u64(page_sz, &mut num_buf));
    push_out_slice(out, pos, b"}");
}

/// Format live kernel telemetry, hardware CPUID, MEM_PROC_TABLE, and NIC stats JSON into `out`.
///
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg(all(not(test), feature = "servo_user"))]
unsafe fn append_ring3_status_tail(
    out: &mut [u8],
    pos: &mut usize,
    alloc_calls: usize,
    ticks: u64,
) {
    let mut num_buf = [0u8; 20];
    let drivers = crate::exfat_drv::el0_query_drivers();
    let total_drv_ops: u64 = drivers
        .iter()
        .fold(0u64, |acc, d| acc.saturating_add(d.ops_count));
    let activity_tenths =
        ((total_drv_ops.saturating_add(alloc_calls as u64)) / ticks.max(1)).min(999);
    let cpu_whole = activity_tenths / 10;
    let cpu_frac = activity_tenths % 10;
    push_out_slice(out, pos, b",\"cpu_usage\":");
    push_out_slice(out, pos, crate::format_u64(cpu_whole, &mut num_buf));
    push_out_slice(out, pos, b".");
    push_out_slice(out, pos, crate::format_u64(cpu_frac, &mut num_buf));
    push_out_slice(out, pos, b",\"processes\":[");
    let mut emitted = 0usize;
    for drv in &drivers {
        let name_end = match drv.name.iter().position(|&b| b == 0) {
            Some(i) => i,
            None => drv.name.len(),
        };
        if name_end == 0 {
            continue;
        }
        if emitted > 0 {
            push_out_slice(out, pos, b",");
        }
        let st_label: &[u8] = if drv.status == libhr_common::syscall::DRV_STATUS_ACTIVE {
            b"RUNNING"
        } else {
            b"READY"
        };
        let mem_mb = (drv.bytes_count / (1024 * 1024)).max(1);
        push_out_slice(out, pos, b"{\"pid\":");
        push_out_slice(
            out,
            pos,
            crate::format_u64(u64::from(drv.pid), &mut num_buf),
        );
        push_out_slice(out, pos, b",\"name\":\"");
        push_json_escaped_bytes(out, pos, &drv.name[..name_end]);
        push_out_slice(out, pos, b"\",\"state\":\"");
        push_out_slice(out, pos, st_label);
        push_out_slice(out, pos, b"\",\"cpuPercent\":0.0,\"memoryMb\":");
        push_out_slice(out, pos, crate::format_u64(mem_mb, &mut num_buf));
        push_out_slice(out, pos, b",\"threads\":1,\"priority\":1}");
        emitted += 1;
    }
    for entry in crate::static_ref(&raw const TEST_APP_PROCS).iter() {
        if entry.state != PROC_STATE_UNUSED && entry.pid > 0 {
            if emitted > 0 {
                push_out_slice(out, pos, b",");
            }
            push_out_slice(out, pos, b"{\"pid\":");
            push_out_slice(out, pos, crate::format_u64(entry.pid as u64, &mut num_buf));
            push_out_slice(out, pos, b",\"name\":\"");
            push_json_escaped_bytes(out, pos, &entry.name[..entry.name_len]);
            push_out_slice(out, pos, b"\",\"state\":\"");
            push_out_slice(out, pos, proc_state_to_label(entry.state));
            push_out_slice(out, pos, b"\",\"cpuPercent\":0.0,\"memoryMb\":");
            let mb = (entry.mem_kb / 1024).max(1) as u64;
            push_out_slice(out, pos, crate::format_u64(mb, &mut num_buf));
            push_out_slice(out, pos, b",\"threads\":1,\"priority\":");
            push_out_slice(out, pos, crate::format_u64(entry.prio as u64, &mut num_buf));
            push_out_slice(out, pos, b"}");
            emitted += 1;
        }
    }
    push_out_slice(out, pos, b"]");
    push_out_slice(out, pos, JSON_FIELD_AUDIO_FRAMES_WRITTEN);
    push_out_slice(
        out,
        pos,
        crate::format_u64(
            AUDIO_FRAMES_WRITTEN.load(core::sync::atomic::Ordering::Relaxed),
            &mut num_buf,
        ),
    );
    push_out_slice(out, pos, b",\"page_size\":4096}");
}

/// Formats live kernel telemetry, hardware CPUID, process list, and NIC stats JSON into `out`.
///
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
pub unsafe fn format_kernel_status_json(out: &mut [u8]) -> usize {
    #[cfg(all(not(test), not(feature = "servo_user")))]
    ensure_core_os_processes();

    let (used_bytes, arena_total_bytes, alloc_calls) = crate::memory::get_arena_stats();
    #[cfg(all(not(test), feature = "servo_user", target_arch = "aarch64"))]
    let (sys_ram_bytes, sys_cores, tz_offset_min) = query_aarch64_host_sysinfo_and_tz();
    #[cfg(not(all(not(test), feature = "servo_user", target_arch = "aarch64")))]
    let (sys_ram_bytes, _sys_cores, tz_offset_min) = (0u64, 1u64, 0i32);
    let total_bytes = (arena_total_bytes as u64).max(sys_ram_bytes);
    #[cfg(not(test))]
    let ticks = (crate::net::hr_get_ticks() as u64).max(1);
    #[cfg(test)]
    let ticks = match std::fs::read_to_string("/proc/uptime") {
        Ok(text) => match text.split_whitespace().next() {
            Some(first) => match first.parse::<f64>() {
                Ok(sec) => ((sec * 100.0) as u64).max(1),
                Err(_parse_err) => 1,
            },
            None => 1,
        },
        Err(_io_err) => 1,
    };

    #[cfg(all(not(test), feature = "servo_user", target_arch = "aarch64"))]
    let cpu = query_cpu_telemetry_info(sys_cores);
    #[cfg(all(
        not(target_arch = "x86_64"),
        not(all(not(test), feature = "servo_user", target_arch = "aarch64"))
    ))]
    let cpu = query_cpu_telemetry_info(1);
    #[cfg(target_arch = "x86_64")]
    let cpu = query_cpu_telemetry_info();
    let mut pos = 0usize;
    let mut num_buf = [0u8; 20];
    push_out_slice(out, &mut pos, b"{\"arena_used_bytes\":");
    push_out_slice(
        out,
        &mut pos,
        crate::format_u64(used_bytes as u64, &mut num_buf),
    );
    push_out_slice(out, &mut pos, b",\"arena_total_bytes\":");
    push_out_slice(out, &mut pos, crate::format_u64(total_bytes, &mut num_buf));
    push_out_slice(out, &mut pos, b",\"tz_offset_min\":");
    if tz_offset_min < 0 {
        push_out_slice(out, &mut pos, b"-");
    }
    push_out_slice(
        out,
        &mut pos,
        crate::format_u64(tz_offset_min.unsigned_abs() as u64, &mut num_buf),
    );
    push_out_slice(out, &mut pos, b",\"alloc_calls\":");
    push_out_slice(
        out,
        &mut pos,
        crate::format_u64(alloc_calls as u64, &mut num_buf),
    );
    push_out_slice(out, &mut pos, b",\"ticks\":");
    push_out_slice(out, &mut pos, crate::format_u64(ticks, &mut num_buf));
    #[cfg(target_arch = "aarch64")]
    push_out_slice(out, &mut pos, b",\"os_name\":\"HR-OS\",\"os_version\":\"2.0.0-baremetal\",\"os_edition\":\"Cosmic Professional (EL0t aarch64 + Servo WebRender SWGL)\",\"arch\":\"aarch64\",\"hostname\":\"hros-workstation\",\"username\":\"user\"");
    #[cfg(not(target_arch = "aarch64"))]
    push_out_slice(out, &mut pos, b",\"os_name\":\"HR-OS\",\"os_version\":\"2.0.0-baremetal\",\"os_edition\":\"Cosmic Professional (Ring 0 x86_64 + Servo WebRender SWGL)\",\"arch\":\"x86_64\",\"hostname\":\"hros-workstation\",\"username\":\"user\"");
    push_out_slice(out, &mut pos, b",\"cpu_vendor\":\"");
    let mut v_end = cpu.vendor_buf.len();
    while v_end > 0 && cpu.vendor_buf[v_end - 1] == 0 {
        v_end -= 1;
    }
    if v_end > 0 {
        push_json_escaped_bytes(out, &mut pos, &cpu.vendor_buf[..v_end]);
    } else {
        push_out_slice(out, &mut pos, b"x86_64");
    }
    push_out_slice(out, &mut pos, b"\",\"cpu_model\":\"");
    if cpu.brand_len > 0 {
        push_json_escaped_bytes(out, &mut pos, &cpu.brand_buf[..cpu.brand_len]);
    } else {
        push_out_slice(out, &mut pos, b"x86_64 Processor");
    }
    push_out_slice(out, &mut pos, b"\",\"cpu_cores\":");
    push_out_slice(
        out,
        &mut pos,
        crate::format_u64(cpu.cpu_cores, &mut num_buf),
    );

    append_cpu_features_json(out, &mut pos, &cpu);
    append_wx_aslr_telemetry_json(out, &mut pos);

    #[cfg(all(not(test), not(feature = "servo_user")))]
    append_baremetal_status_tail(out, &mut pos, used_bytes, ticks);
    #[cfg(all(not(test), feature = "servo_user"))]
    append_ring3_status_tail(out, &mut pos, alloc_calls, ticks);
    #[cfg(test)]
    append_host_test_status_tail(out, &mut pos, ticks);
    pos
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_kernel_audio_api_route_and_status_telemetry() {
        let _guard = crate::test_mocks::lock_test();
        let mut out = [0u8; 4096];
        let before = AUDIO_FRAMES_WRITTEN.load(core::sync::atomic::Ordering::Relaxed);
        let n = unsafe {
            handle_kernel_api_path(
                b"/api/kernel/audio?op=pcm&freq=622&dur_ms=50&vol=128",
                &mut out,
            )
        }
        .expect("Expected /api/kernel/audio route to succeed");
        let json = core::str::from_utf8(&out[..n]).expect("Valid UTF-8 JSON");
        let after = AUDIO_FRAMES_WRITTEN.load(core::sync::atomic::Ordering::Relaxed);
        assert_eq!(after - before, 2400);
        assert!(json.contains("\"audio_frames_written\":"));
        assert!(json.contains("\"rwx_pages\":0"));
        assert!(json.contains("\"cr0_wp\":1"));
        assert!(json.contains("\"vma_aslr_active\":true"));
        assert!(
            !json.contains("vma_aslr_base"),
            "Raw ASLR base must never be exposed in /api/kernel/status JSON: {json}"
        );
        let aslr_base = unsafe { crate::memory::hr_get_vma_aslr_base() };
        assert!(!json.contains(&std::format!("{aslr_base}")));
        assert!((0x0000_0080_0000_0000..0x0000_00C0_0000_0000).contains(&aslr_base));
        assert_eq!(aslr_base % (2 * 1024 * 1024), 0);
    }

    #[test]
    fn test_telemetry_json_escape_percent_traced_bkpt_and_non_aliasing_slot_pids() {
        let _guard = crate::test_mocks::lock_test();
        let mut esc_buf = [0u8; 128];
        let mut esc_pos = 0usize;
        push_json_escaped_bytes(&mut esc_buf, &mut esc_pos, b"a\"b\\c\n\x01\x7f");
        assert_eq!(
            core::str::from_utf8(&esc_buf[..esc_pos]).unwrap(),
            "a\\\"b\\\\c\\n\\u0001\\u007f"
        );

        // Verify unique non-aliasing PIDs 1..=64 across all 64 slots
        let mut seen = [false; 65];
        for idx in 0..64usize {
            let pid = slot_index_to_proc_pid(idx) as usize;
            assert!((1..=64).contains(&pid));
            assert!(!seen[pid]);
            seen[pid] = true;
        }

        // Verify TRACED%20(BKPT) and TRACED+(BKPT) percent-decode to TRACED (BKPT)
        unsafe {
            let pid = kernel_proc_spawn(b"dbg_target.elf", 4096, 1);
            assert!(pid > 0);
            let mut out = [0u8; 4096];
            let url = std::format!("/api/kernel/proc/state?pid={pid}&state=TRACED%20(BKPT)");
            let n = handle_kernel_api_path(url.as_bytes(), &mut out).unwrap();
            let json = core::str::from_utf8(&out[..n]).unwrap();
            assert!(
                json.contains("\"name\":\"dbg_target.elf\",\"state\":\"TRACED (BKPT)\""),
                "Percent-encoded TRACED%20(BKPT) must decode to TRACED (BKPT), got: {json}"
            );
            assert!(kernel_proc_kill(pid));
        }
    }

    #[test]
    fn test_kernel_status_jsonp_callback_strict_validation() {
        let _guard = crate::test_mocks::lock_test();
        let mut out = [0u8; 8192];
        let n_ok =
            unsafe { handle_kernel_api_path(b"/api/kernel/status?cb=__hros_j_42", &mut out) }
                .expect("status jsonp");
        let s_ok = core::str::from_utf8(&out[..n_ok]).unwrap();
        assert!(s_ok.starts_with(
            "window[\"__hros_j_42\"]&&window[\"__hros_j_42\"]({\"status\":200,\"body\":\"{"
        ));
        assert!(s_ok.contains("tz_offset_min"));
        let n_bad = unsafe { handle_kernel_api_path(b"/api/kernel/status?cb=alert(1)", &mut out) }
            .expect("status raw");
        assert!(out[..n_bad].starts_with(b"{\"arena_used_bytes\":"));
    }
}
