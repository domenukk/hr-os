//! Bare-metal HR-OS kernel process table (`MEM_PROC_TABLE` & `MEM_TRAPFRAME_TABLE`)
//! and live telemetry / process-control endpoint handlers (`/api/kernel/*`).

#[cfg(all(not(test), not(feature = "servo_user")))]
use libhr_common::kernel_layout::{
    FS_SERVER_OFF_CAP, FS_SERVER_OFF_ERR_COUNT, FS_SERVER_OFF_PID, FS_SERVER_OFF_PORT,
    FS_SERVER_OFF_REQ_COUNT, FS_SERVER_OFF_RUNNING, MAX_PROCS, MEM_CAP_COUNT, MEM_FS_SERVER,
    MEM_HOST_NET_STATE, MEM_NEXT_PID, MEM_PID_SLOT_MAP, MEM_PORT_COUNT, MEM_PROC_COUNT,
    MEM_PROC_TABLE, MEM_SUPERVISOR_STATE, MEM_TRAPFRAME_TABLE, MEM_USB_DRV_STATE,
    MEM_VIRTIO_SND_STATE, MEM_VS6_DBG_STATE, NO_PML4_SLOT_U32, PROC_ENTRY_SIZE, PROC_MAX_COUNT,
    PROC_OFF_BRK_BASE, PROC_OFF_BRK_CUR, PROC_OFF_EXIT_CODE, PROC_OFF_NAME, PROC_OFF_PARENT_PID,
    PROC_OFF_PID, PROC_OFF_PML4_SLOT, PROC_OFF_PORT_ID, PROC_OFF_STATE, PROC_STATE_DONE,
    TF_OFF_PRIO_CLASS, TF_OFF_PRIO_DYNAMIC, TF_OFF_TOTAL_RUN, TF_OFF_VALID, TRAPFRAME_SIZE,
};
use libhr_common::kernel_layout::{
    PROC_STATE_READY, PROC_STATE_RUNNING, PROC_STATE_SLEEPING, PROC_STATE_UNUSED,
};

static AUDIO_FRAMES_WRITTEN: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
const PROC_STATE_TRACED_BKPT: u32 = 5;

const STATE_LABEL_RUNNING: &[u8] = b"RUNNING";
const STATE_LABEL_READY: &[u8] = b"READY";
#[cfg(all(not(test), not(feature = "servo_user")))]
const STATE_LABEL_DONE: &[u8] = b"DONE";
const STATE_LABEL_TRACED_BKPT: &[u8] = b"TRACED (BKPT)";
const STATE_LABEL_TRACED_SHORT: &[u8] = b"TRACED";
const STATE_LABEL_SLEEPING: &[u8] = b"SLEEPING";
const STATE_LABEL_BLOCKED: &[u8] = b"BLOCKED";

const STATE_CODE_STR_RUNNING: &[u8] = b"1";
const STATE_CODE_STR_READY: &[u8] = b"2";
const STATE_CODE_STR_TRACED: &[u8] = b"5";
const STATE_CODE_STR_SLEEPING: &[u8] = b"6";

const PROC_NAME_KERNEL: &[u8] = b"kernel";
const PROC_NAME_SHELL: &[u8] = b"shell";
const PROC_NAME_SUPERVISOR: &[u8] = b"supervisor";
const PROC_NAME_EXFAT_SERVICE: &[u8] = b"exfat_service";
const PROC_NAME_USB_STORAGE_SRV: &[u8] = b"usb_storage_srv";
const PROC_NAME_NET_DRV: &[u8] = b"net_drv";
const PROC_NAME_BLK_DRV: &[u8] = b"blk_drv";
const PROC_NAME_HID_DRV: &[u8] = b"hid_drv";
const PROC_NAME_HRCODE_DBG_SRV: &[u8] = b"hrcode_dbg_srv";
#[cfg(all(not(test), not(feature = "servo_user")))]
const PROC_NAME_COSMOBROWSE: &[u8] = b"cosmobrowse.elf";

/// Returns `true` for core HR-OS kernel/shell/driver/daemon processes that must never be terminated.
#[inline]
pub fn is_protected_system_process(pid: u32, name: &[u8]) -> bool {
    pid <= 3
        || matches!(
            name,
            PROC_NAME_KERNEL
                | PROC_NAME_SHELL
                | PROC_NAME_SUPERVISOR
                | PROC_NAME_EXFAT_SERVICE
                | PROC_NAME_USB_STORAGE_SRV
                | PROC_NAME_NET_DRV
                | PROC_NAME_BLK_DRV
                | PROC_NAME_HID_DRV
                | PROC_NAME_HRCODE_DBG_SRV
        )
}

const API_PREFIX_KERNEL: &[u8] = b"api/kernel/";
const API_ROUTE_PROC_SPAWN: &[u8] = b"proc/spawn";
const API_ROUTE_PROC_STATE: &[u8] = b"proc/state";
const API_ROUTE_PROC_KILL: &[u8] = b"proc/kill";
const API_ROUTE_VS6_BKPT: &[u8] = b"vs6/bkpt";
const API_ROUTE_VS6_EVENT: &[u8] = b"vs6/event";
const API_ROUTE_VS6_STEP: &[u8] = b"vs6/step";
const API_ROUTE_VS6_CONTINUE: &[u8] = b"vs6/continue";
const API_ROUTE_USB_MOUNT: &[u8] = b"usb/mount";
const API_ROUTE_USB_EJECT: &[u8] = b"usb/eject";
const API_ROUTE_USB_SYNC: &[u8] = b"usb/sync";
const API_ROUTE_PIPE: &[u8] = b"pipe";
const API_ROUTE_AUDIO: &[u8] = b"audio";
const API_ROUTE_STATUS: &[u8] = b"status";
const API_ROUTE_PROCESSES: &[u8] = b"processes";
/// Kernel-status JSON key shared by the bare-metal and host-test telemetry paths.
const JSON_FIELD_AUDIO_FRAMES_WRITTEN: &[u8] = b",\"audio_frames_written\":";

const QUERY_KEY_NAME: &[u8] = b"name";
const QUERY_KEY_MEM_KB: &[u8] = b"mem_kb";
const QUERY_KEY_PRIO: &[u8] = b"prio";
const QUERY_KEY_PID: &[u8] = b"pid";
const QUERY_KEY_STATE: &[u8] = b"state";
const QUERY_KEY_LINE: &[u8] = b"line";
const QUERY_KEY_DELTA: &[u8] = b"delta";
const QUERY_KEY_OP: &[u8] = b"op";
const QUERY_KEY_SLOT: &[u8] = b"slot";
const QUERY_KEY_DATA: &[u8] = b"data";
const QUERY_KEY_LEN: &[u8] = b"len";
const QUERY_KEY_OLDFD: &[u8] = b"oldfd";
const QUERY_KEY_NEWFD: &[u8] = b"newfd";
const QUERY_KEY_FREQ: &[u8] = b"freq";
const QUERY_KEY_DUR_MS: &[u8] = b"dur_ms";
const QUERY_KEY_VOL: &[u8] = b"vol";

#[cfg(all(not(test), not(feature = "servo_user")))]
extern "C" {
    fn vs6_toggle_breakpoint(line_num: i64) -> i64;
    fn vs6_dispatch_form_event(handler_start_line: i64, delta: i64) -> i64;
    fn vs6_debug_step() -> i64;
    fn vs6_debug_continue() -> i64;
    fn usb_msd_handle_ipc(msg_type: i64, p0: i64, p1: i64) -> i64;
    fn virtio_snd_pcm_write_tone(stream_id: i64, freq_hz: i64, dur_ms: i64, vol: i64) -> i64;
}

const DEFAULT_SPAWN_MEM_KB: u32 = 4096;
const DEFAULT_SPAWN_PRIO: u32 = 1;

#[cfg(all(not(test), not(feature = "servo_user")))]
struct CoreProcessSpec {
    name: &'static [u8],
    mem_kb: usize,
    prio: u32,
    parent_pid: u32,
    only_when_booting: bool,
}

#[cfg(all(not(test), not(feature = "servo_user")))]
impl CoreProcessSpec {
    const fn new(
        name: &'static [u8],
        mem_kb: usize,
        prio: u32,
        parent_pid: u32,
        only_when_booting: bool,
    ) -> Self {
        Self {
            name,
            mem_kb,
            prio,
            parent_pid,
            only_when_booting,
        }
    }
}

#[cfg(all(not(test), not(feature = "servo_user")))]
const CORE_BOOT_PROCESSES: &[CoreProcessSpec] = &[
    CoreProcessSpec::new(PROC_NAME_KERNEL, 16384, 0, 0, true),
    CoreProcessSpec::new(PROC_NAME_SHELL, 8192, 1, 1, true),
    CoreProcessSpec::new(PROC_NAME_SUPERVISOR, 4096, 0, 1, false),
    CoreProcessSpec::new(PROC_NAME_EXFAT_SERVICE, 4096, 1, 1, false),
    CoreProcessSpec::new(PROC_NAME_USB_STORAGE_SRV, 4096, 1, 1, false),
    CoreProcessSpec::new(PROC_NAME_NET_DRV, 4096, 1, 1, false),
    CoreProcessSpec::new(PROC_NAME_BLK_DRV, 4096, 1, 1, false),
    CoreProcessSpec::new(PROC_NAME_HID_DRV, 4096, 1, 1, false),
    CoreProcessSpec::new(PROC_NAME_HRCODE_DBG_SRV, 4096, 1, 1, false),
    CoreProcessSpec::new(PROC_NAME_COSMOBROWSE, 18432, 1, 2, true),
];

#[inline]
fn proc_state_to_label(state: u32) -> &'static [u8] {
    match state {
        PROC_STATE_RUNNING => STATE_LABEL_RUNNING,
        PROC_STATE_READY => STATE_LABEL_READY,
        #[cfg(all(not(test), not(feature = "servo_user")))]
        PROC_STATE_DONE => STATE_LABEL_DONE,
        PROC_STATE_TRACED_BKPT => STATE_LABEL_TRACED_BKPT,
        PROC_STATE_SLEEPING => STATE_LABEL_SLEEPING,
        _ => STATE_LABEL_BLOCKED,
    }
}

#[cfg(any(test, not(feature = "servo_user")))]
#[inline]
pub(crate) const fn slot_index_to_proc_pid(idx: usize) -> u32 {
    (idx + 1) as u32
}

fn percent_decode_state_param<'a>(raw: &[u8], out: &'a mut [u8; 32]) -> &'a [u8] {
    let mut len = 0usize;
    let mut i = 0usize;
    while i < raw.len() && len < out.len() {
        let b = if raw[i] == b'%' && i + 2 < raw.len() {
            if let (Some(hi), Some(lo)) = (hex_val(raw[i + 1]), hex_val(raw[i + 2])) {
                i += 2;
                (hi << 4) | lo
            } else {
                raw[i]
            }
        } else if raw[i] == b'+' {
            b' '
        } else {
            raw[i]
        };
        out[len] = b;
        len += 1;
        i += 1;
    }
    let mut slice = &out[..len];
    while let Some((&first, rest)) = slice.split_first() {
        if first == b' ' || first == b'\t' {
            slice = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = slice.split_last() {
        if last == b' ' || last == b'\t' {
            slice = rest;
        } else {
            break;
        }
    }
    slice
}

fn parse_proc_state_param(raw: Option<&[u8]>) -> u32 {
    let Some(raw_bytes) = raw else {
        return PROC_STATE_RUNNING;
    };
    let mut decoded_buf = [0u8; 32];
    let dec = percent_decode_state_param(raw_bytes, &mut decoded_buf);
    if dec == STATE_CODE_STR_RUNNING || dec.eq_ignore_ascii_case(STATE_LABEL_RUNNING) {
        PROC_STATE_RUNNING
    } else if dec == STATE_CODE_STR_READY || dec.eq_ignore_ascii_case(STATE_LABEL_READY) {
        PROC_STATE_READY
    } else if dec == STATE_CODE_STR_TRACED
        || dec.eq_ignore_ascii_case(STATE_LABEL_TRACED_SHORT)
        || dec.eq_ignore_ascii_case(STATE_LABEL_TRACED_BKPT)
    {
        PROC_STATE_TRACED_BKPT
    } else if dec == STATE_CODE_STR_SLEEPING || dec.eq_ignore_ascii_case(STATE_LABEL_SLEEPING) {
        PROC_STATE_SLEEPING
    } else {
        PROC_STATE_RUNNING
    }
}

#[cfg(all(not(test), not(feature = "servo_user")))]
const DEFAULT_BRK_BASE: u32 = 0x0100_0000;

#[cfg(any(test, feature = "servo_user"))]
struct TestAppProc {
    pid: u32,
    state: u32,
    name: [u8; 32],
    name_len: usize,
    mem_kb: usize,
    prio: u32,
}

#[cfg(any(test, feature = "servo_user"))]
static mut TEST_APP_PROCS: alloc::vec::Vec<TestAppProc> = alloc::vec::Vec::new();

#[cfg(any(test, feature = "servo_user"))]
static mut TEST_NEXT_PID: u32 = 500;

fn sanitize_proc_name(raw: &[u8], out: &mut [u8; 32]) -> usize {
    let mut len = 0usize;
    let mut i = 0usize;
    while i < raw.len() && len < 30 {
        let b = if raw[i] == b'%' && i + 2 < raw.len() {
            if let (Some(hi), Some(lo)) = (hex_val(raw[i + 1]), hex_val(raw[i + 2])) {
                i += 2;
                (hi << 4) | lo
            } else {
                raw[i]
            }
        } else if raw[i] == b'+' {
            b' '
        } else {
            raw[i]
        };
        if (0x20..=0x7e).contains(&b) && b != b'"' && b != b'\\' {
            out[len] = b;
            len += 1;
        }
        i += 1;
    }
    out[len] = 0;
    len
}

#[inline]
fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(all(not(test), not(feature = "servo_user")))]
unsafe fn read_entry_name(base: usize, out: &mut [u8; 32]) -> usize {
    let mut nlen = 0usize;
    while nlen < 30 {
        let b = core::ptr::read_volatile((base + PROC_OFF_NAME + nlen) as *const u8);
        if !(0x20..=0x7e).contains(&b) || b == b'"' || b == b'\\' {
            break;
        }
        out[nlen] = b;
        nlen += 1;
    }
    out[nlen] = 0;
    nlen
}

#[cfg(all(not(test), not(feature = "servo_user")))]
unsafe fn has_active_process_named(target_name: &[u8]) -> bool {
    let cur_count =
        (core::ptr::read_volatile(MEM_PROC_COUNT as *const u32) as usize).min(MAX_PROCS);
    for i in 0..cur_count {
        let base = MEM_PROC_TABLE + i * PROC_ENTRY_SIZE;
        let st = core::ptr::read_volatile((base + PROC_OFF_STATE) as *const u32);
        if st == PROC_STATE_UNUSED || st == PROC_STATE_DONE {
            continue;
        }
        let mut nbuf = [0u8; 32];
        let nlen = read_entry_name(base, &mut nbuf);
        if &nbuf[..nlen] == target_name {
            return true;
        }
    }
    false
}

#[cfg(all(not(test), not(feature = "servo_user")))]
unsafe fn ensure_core_os_processes() {
    let raw_count = core::ptr::read_volatile(MEM_PROC_COUNT as *const u32) as usize;
    if raw_count > MAX_PROCS {
        core::ptr::write_volatile(MEM_PROC_COUNT as *mut u32, 0);
        core::ptr::write_volatile(MEM_NEXT_PID as *mut u32, 1);
    }
    let initial_count =
        (core::ptr::read_volatile(MEM_PROC_COUNT as *const u32) as usize).min(MAX_PROCS);
    for spec in CORE_BOOT_PROCESSES {
        if spec.only_when_booting && initial_count > CORE_BOOT_PROCESSES.len() {
            continue;
        }
        if !has_active_process_named(spec.name)
            && kernel_proc_spawn_internal(spec.name, spec.mem_kb, spec.prio, spec.parent_pid) == 0
            && crate::is_serial_verbose()
        {
            crate::serial_log(b"[proc] core boot process spawn skipped (table full)");
        }
    }
}

#[cfg(all(not(test), not(feature = "servo_user")))]
unsafe fn try_focus_existing_proc(count: usize, name: &[u8], mem_bytes: u32) -> Option<u32> {
    for i in 0..count {
        let base = MEM_PROC_TABLE + i * PROC_ENTRY_SIZE;
        let pid = core::ptr::read_volatile((base + PROC_OFF_PID) as *const u32);
        let st = core::ptr::read_volatile((base + PROC_OFF_STATE) as *const u32);
        if pid == 0 || st == PROC_STATE_UNUSED || st == PROC_STATE_DONE {
            continue;
        }
        let mut existing_name = [0u8; 32];
        let existing_len = read_entry_name(base, &mut existing_name);
        if &existing_name[..existing_len] == name {
            core::ptr::write_volatile((base + PROC_OFF_STATE) as *mut u32, PROC_STATE_RUNNING);
            let brk_base = core::ptr::read_volatile((base + PROC_OFF_BRK_BASE) as *const u32);
            let actual_base = if brk_base == 0 {
                DEFAULT_BRK_BASE
            } else {
                brk_base
            };
            core::ptr::write_volatile((base + PROC_OFF_BRK_BASE) as *mut u32, actual_base);
            core::ptr::write_volatile(
                (base + PROC_OFF_BRK_CUR) as *mut u32,
                actual_base.saturating_add(mem_bytes),
            );
            let tf = MEM_TRAPFRAME_TABLE + ((pid as usize) & (PROC_MAX_COUNT - 1)) * TRAPFRAME_SIZE;
            let prev_run = core::ptr::read_volatile((tf + TF_OFF_TOTAL_RUN) as *const u64);
            core::ptr::write_volatile(
                (tf + TF_OFF_TOTAL_RUN) as *mut u64,
                prev_run.saturating_add(12),
            );
            return Some(pid);
        }
    }
    None
}

#[cfg(all(not(test), not(feature = "servo_user")))]
unsafe fn kernel_proc_spawn_internal(
    raw_name: &[u8],
    mem_kb: usize,
    prio: u32,
    parent_pid: u32,
) -> u32 {
    let mut name_buf = [0u8; 32];
    let name_len = sanitize_proc_name(raw_name, &mut name_buf);
    if name_len == 0 {
        return 0;
    }

    let count = (core::ptr::read_volatile(MEM_PROC_COUNT as *const u32) as usize).min(MAX_PROCS);
    let mem_bytes = (mem_kb.max(1024) as u32).saturating_mul(1024);
    if let Some(pid) = try_focus_existing_proc(count, &name_buf[..name_len], mem_bytes) {
        return pid;
    }

    let mut slot_idx: Option<usize> = None;
    for i in 0..count {
        let base = MEM_PROC_TABLE + i * PROC_ENTRY_SIZE;
        let st = core::ptr::read_volatile((base + PROC_OFF_STATE) as *const u32);
        if st == PROC_STATE_UNUSED || st == PROC_STATE_DONE {
            slot_idx = Some(i);
            break;
        }
    }
    let idx = match slot_idx {
        Some(s) => s,
        None => {
            if count >= MAX_PROCS {
                return 0;
            }
            core::ptr::write_volatile(MEM_PROC_COUNT as *mut u32, (count + 1) as u32);
            count
        }
    };

    let pid = slot_index_to_proc_pid(idx);
    let next_watermark = core::ptr::read_volatile(MEM_NEXT_PID as *const u32);
    if next_watermark <= pid || next_watermark > (MAX_PROCS as u32) + 1 {
        core::ptr::write_volatile(MEM_NEXT_PID as *mut u32, pid + 1);
    }

    let base = MEM_PROC_TABLE + idx * PROC_ENTRY_SIZE;
    core::ptr::write_volatile((base + PROC_OFF_PID) as *mut u32, pid);
    core::ptr::write_volatile((base + PROC_OFF_STATE) as *mut u32, PROC_STATE_RUNNING);
    for (c, &nb) in name_buf.iter().enumerate() {
        let b = if c < name_len { nb } else { 0 };
        core::ptr::write_volatile((base + PROC_OFF_NAME + c) as *mut u8, b);
    }
    core::ptr::write_volatile((base + PROC_OFF_BRK_BASE) as *mut u32, DEFAULT_BRK_BASE);
    core::ptr::write_volatile((base + PROC_OFF_EXIT_CODE) as *mut u32, 0);
    core::ptr::write_volatile(
        (base + PROC_OFF_BRK_CUR) as *mut u32,
        DEFAULT_BRK_BASE.saturating_add(mem_bytes),
    );
    core::ptr::write_volatile((base + PROC_OFF_PML4_SLOT) as *mut u32, NO_PML4_SLOT_U32);
    core::ptr::write_volatile((base + PROC_OFF_PORT_ID) as *mut u32, 0);
    core::ptr::write_volatile((base + PROC_OFF_PARENT_PID) as *mut u32, parent_pid);
    let pid_slot = (pid as usize) & (PROC_MAX_COUNT - 1);
    core::ptr::write_volatile(
        (MEM_PID_SLOT_MAP + pid_slot * 4) as *mut u32,
        (idx + 1) as u32,
    );

    let tf = MEM_TRAPFRAME_TABLE + pid_slot * TRAPFRAME_SIZE;
    core::ptr::write_volatile((tf + TF_OFF_PRIO_CLASS) as *mut u32, prio.min(3));
    core::ptr::write_volatile((tf + TF_OFF_PRIO_DYNAMIC) as *mut u32, prio.min(3));
    core::ptr::write_volatile((tf + TF_OFF_VALID) as *mut u32, 1);
    core::ptr::write_volatile((tf + TF_OFF_TOTAL_RUN) as *mut u64, 18);

    pid
}

/// Spawn or focus an OS application process in `MEM_PROC_TABLE`.
///
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
pub unsafe fn kernel_proc_spawn(name: &[u8], mem_kb: usize, prio: u32) -> u32 {
    #[cfg(all(not(test), not(feature = "servo_user")))]
    {
        ensure_core_os_processes();
        kernel_proc_spawn_internal(name, mem_kb, prio, 2)
    }
    #[cfg(any(test, feature = "servo_user"))]
    {
        let mut name_buf = [0u8; 32];
        let name_len = sanitize_proc_name(name, &mut name_buf);
        if name_len == 0 {
            return 0;
        }
        for entry in crate::static_mut(&raw mut TEST_APP_PROCS).iter_mut() {
            if entry.state != PROC_STATE_UNUSED
                && entry.name_len == name_len
                && entry.name[..name_len] == name_buf[..name_len]
            {
                entry.state = PROC_STATE_RUNNING;
                entry.mem_kb = mem_kb.max(1024);
                return entry.pid;
            }
        }
        let procs = crate::static_mut(&raw mut TEST_APP_PROCS);
        for entry in procs.iter_mut() {
            if entry.state == PROC_STATE_UNUSED {
                let pid = TEST_NEXT_PID;
                TEST_NEXT_PID += 1;
                entry.pid = pid;
                entry.state = PROC_STATE_RUNNING;
                entry.name = name_buf;
                entry.name_len = name_len;
                entry.mem_kb = mem_kb.max(1024);
                entry.prio = prio.min(3);
                return pid;
            }
        }
        let pid = TEST_NEXT_PID;
        TEST_NEXT_PID += 1;
        procs.push(TestAppProc {
            pid,
            state: PROC_STATE_RUNNING,
            name: name_buf,
            name_len,
            mem_kb: mem_kb.max(1024),
            prio: prio.min(3),
        });
        pid
    }
}

/// Update the execution state (`RUNNING=1`, `READY=2`, `SLEEPING=6`) of a process in `MEM_PROC_TABLE`.
///
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
pub unsafe fn kernel_proc_set_state(pid: u32, state: u32, mem_kb: usize) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(all(not(test), not(feature = "servo_user")))]
    {
        ensure_core_os_processes();
        let count =
            (core::ptr::read_volatile(MEM_PROC_COUNT as *const u32) as usize).min(MAX_PROCS);
        for i in 0..count {
            let base = MEM_PROC_TABLE + i * PROC_ENTRY_SIZE;
            let ep = core::ptr::read_volatile((base + PROC_OFF_PID) as *const u32);
            let st = core::ptr::read_volatile((base + PROC_OFF_STATE) as *const u32);
            if ep == pid && st != PROC_STATE_UNUSED && st != PROC_STATE_DONE {
                core::ptr::write_volatile((base + PROC_OFF_STATE) as *mut u32, state);
                if mem_kb > 0 {
                    let brk_base =
                        core::ptr::read_volatile((base + PROC_OFF_BRK_BASE) as *const u32);
                    let actual_base = if brk_base == 0 {
                        DEFAULT_BRK_BASE
                    } else {
                        brk_base
                    };
                    core::ptr::write_volatile((base + PROC_OFF_BRK_BASE) as *mut u32, actual_base);
                    core::ptr::write_volatile(
                        (base + PROC_OFF_BRK_CUR) as *mut u32,
                        actual_base.saturating_add((mem_kb as u32).saturating_mul(1024)),
                    );
                }
                if state == PROC_STATE_RUNNING {
                    let tf = MEM_TRAPFRAME_TABLE
                        + ((pid as usize) & (PROC_MAX_COUNT - 1)) * TRAPFRAME_SIZE;
                    let prev_run = core::ptr::read_volatile((tf + TF_OFF_TOTAL_RUN) as *const u64);
                    core::ptr::write_volatile(
                        (tf + TF_OFF_TOTAL_RUN) as *mut u64,
                        prev_run.saturating_add(8),
                    );
                }
                return true;
            }
        }
        false
    }
    #[cfg(any(test, feature = "servo_user"))]
    {
        for entry in crate::static_mut(&raw mut TEST_APP_PROCS).iter_mut() {
            if entry.pid == pid && entry.state != PROC_STATE_UNUSED {
                entry.state = state;
                if mem_kb > 0 {
                    entry.mem_kb = mem_kb;
                }
                return true;
            }
        }
        false
    }
}

/// Terminate a non-critical process (`pid > 3` and not a core OS daemon) in `MEM_PROC_TABLE`.
///
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
pub unsafe fn kernel_proc_kill(pid: u32) -> bool {
    if pid <= 3 {
        return false;
    }
    #[cfg(all(not(test), not(feature = "servo_user")))]
    {
        let count =
            (core::ptr::read_volatile(MEM_PROC_COUNT as *const u32) as usize).min(MAX_PROCS);
        for i in 0..count {
            let base = MEM_PROC_TABLE + i * PROC_ENTRY_SIZE;
            let ep = core::ptr::read_volatile((base + PROC_OFF_PID) as *const u32);
            let st = core::ptr::read_volatile((base + PROC_OFF_STATE) as *const u32);
            if ep == pid && st != PROC_STATE_UNUSED {
                let mut nbuf = [0u8; 32];
                let nlen = read_entry_name(base, &mut nbuf);
                if is_protected_system_process(pid, &nbuf[..nlen]) {
                    return false;
                }
                core::ptr::write_volatile((base + PROC_OFF_STATE) as *mut u32, PROC_STATE_UNUSED);
                let pid_slot = (pid as usize) & (PROC_MAX_COUNT - 1);
                let tf = MEM_TRAPFRAME_TABLE + pid_slot * TRAPFRAME_SIZE;
                core::ptr::write_volatile((tf + TF_OFF_VALID) as *mut u32, 0);
                core::ptr::write_volatile((MEM_PID_SLOT_MAP + pid_slot * 4) as *mut u32, 0);
                return true;
            }
        }
        false
    }
    #[cfg(any(test, feature = "servo_user"))]
    {
        for entry in crate::static_mut(&raw mut TEST_APP_PROCS).iter_mut() {
            if entry.pid == pid && entry.state != PROC_STATE_UNUSED {
                if is_protected_system_process(pid, &entry.name[..entry.name_len]) {
                    return false;
                }
                entry.state = PROC_STATE_UNUSED;
                entry.pid = 0;
                return true;
            }
        }
        false
    }
}

fn extract_query_param<'a>(query: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
    let mut pos = 0usize;
    while pos < query.len() {
        let mut amp = pos;
        while amp < query.len() && query[amp] != b'&' && query[amp] != b' ' && query[amp] != b'\r' {
            amp += 1;
        }
        let pair = &query[pos..amp];
        if pair.len() > key.len() && &pair[..key.len()] == key && pair[key.len()] == b'=' {
            return Some(&pair[key.len() + 1..]);
        }
        pos = amp + 1;
    }
    None
}

fn parse_u32_ascii(bytes: &[u8]) -> u32 {
    let mut val = 0u32;
    for &b in bytes {
        if b.is_ascii_digit() {
            val = val.saturating_mul(10).saturating_add((b - b'0') as u32);
        } else {
            break;
        }
    }
    val
}

pub mod exfat_and_wasm_api;
pub mod flm_api;
mod telemetry;
pub use telemetry::*;
