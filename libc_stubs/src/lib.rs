//! # libc_stubs
//!
//! Provides the `#![no_std]` C, POSIX, pthread, signal, and math runtime symbols
//! linked with Servo (`libhros_servo.a`) and SpiderMonkey in the HR-OS bare-metal
//! kernel (`x86_64` and `aarch64`):
//! - Memory & virtual address space (`memory`): `BUMP_LOCK`-protected segregated
//!   freelist over `MMAP_ARENA` (`1,400 MiB`) + `HIGH_ARENA_BASE` (`720 MiB`), plus
//!   demand-backed `PML4[1]` (`512 GiB`) W^X `mmap`/`mprotect`/`munmap` for JIT and Wasm
//! - Threading & synchronization (`pthread`): 48-slot cooperative pthread scheduler,
//!   Variant-II `%fs` ELF TLS, and blocking mutex/rwlock/condvar/futex primitives
//! - Hardware trap & signal delivery (`signal`): `IST3` exception hook dispatching
//!   `SA_SIGINFO` (`SIGSEGV`/`SIGILL`/`SIGFPE`) with `siginfo_t` and `ucontext_t`
//! - Math (`libm`), file I/O, TLS 1.3 networking, and C++/FreeType/fontconfig/zlib shims

#![no_std]
#![cfg_attr(target_os = "none", feature(linkage))]

extern crate alloc;
#[cfg(test)]
extern crate std;

/// Converts a synchronized static const pointer into a shared reference without triggering
/// `static_mut_refs` or `clippy::deref_addrof`.
///
/// # Safety
/// Caller must ensure `ptr` is valid, aligned, initialized, and free of concurrent mutable aliases.
#[inline]
pub(crate) unsafe fn static_ref<'a, T>(ptr: *const T) -> &'a T {
    &*ptr
}

/// Converts a synchronized static mut pointer into an exclusive reference without triggering
/// `static_mut_refs` or `clippy::deref_addrof`.
///
/// # Safety
/// Caller must ensure `ptr` is valid, aligned, initialized, and exclusively accessed for `'a`.
#[inline]
pub(crate) unsafe fn static_mut<'a, T>(ptr: *mut T) -> &'a mut T {
    &mut *ptr
}

#[cfg(test)]
pub mod test_mocks {
    use std::sync::{Mutex, MutexGuard};

    static TEST_SERIAL_LOCK: Mutex<()> = Mutex::new(());

    pub fn lock_test() -> MutexGuard<'static, ()> {
        TEST_SERIAL_LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[export_name = "__tdata_start"]
    pub static MOCK_TDATA_START: u8 = 0;
    #[export_name = "__tdata_end"]
    pub static MOCK_TDATA_END: u8 = 0;
    #[export_name = "__tbss_start"]
    pub static MOCK_TBSS_START: u8 = 0;
    #[export_name = "__tbss_end"]
    pub static MOCK_TBSS_END: u8 = 0;

    pub const MAX_MOCK_EXFAT_FILES: usize = 16;

    #[derive(Copy, Clone)]
    pub struct MockExfatEntry {
        pub active: bool,
        pub name: [u8; 128],
        pub name_len: usize,
        pub data: [u8; 4096],
        pub data_len: usize,
    }

    pub const EMPTY_MOCK_EXFAT_ENTRY: MockExfatEntry = MockExfatEntry {
        active: false,
        name: [0u8; 128],
        name_len: 0,
        data: [0u8; 4096],
        data_len: 0,
    };

    pub static mut MOCK_EXFAT_FILES: [MockExfatEntry; MAX_MOCK_EXFAT_FILES] =
        [EMPTY_MOCK_EXFAT_ENTRY; MAX_MOCK_EXFAT_FILES];
    pub static mut LAST_FOUND_IDX: Option<usize> = None;
    pub static mut MOCK_EXFAT_FIND_COUNT: usize = 0;

    fn strip_mock_prefix(mut s: &[u8]) -> &[u8] {
        if s.starts_with(b"/mnt/exfat/") {
            s = &s[11..];
        } else if s.starts_with(b"/disk/") {
            s = &s[6..];
        }
        while let Some((&b'/', rest)) = s.split_first() {
            s = rest;
        }
        s
    }

    unsafe fn find_mock_slot(raw_query: &[u8]) -> Option<usize> {
        let query = strip_mock_prefix(raw_query);
        if query.is_empty() {
            return None;
        }
        for (i, entry) in crate::static_ref(&raw const MOCK_EXFAT_FILES)
            .iter()
            .enumerate()
        {
            if entry.active && &entry.name[..entry.name_len] == query {
                return Some(i);
            }
        }
        if let Some(pos) = query.iter().rposition(|&b| b == b'/') {
            let query_base = &query[pos + 1..];
            for (i, entry) in crate::static_ref(&raw const MOCK_EXFAT_FILES)
                .iter()
                .enumerate()
            {
                let ent_name = &entry.name[..entry.name_len];
                if entry.active && !ent_name.contains(&b'/') && ent_name == query_base {
                    return Some(i);
                }
            }
        }
        None
    }

    /// # Safety
    /// Mutates global test-only `MOCK_EXFAT_FILES` under `TEST_SERIAL_LOCK`.
    pub unsafe fn set_mock_exfat_file(name: &[u8], data: &[u8]) {
        let norm = strip_mock_prefix(name);
        let nlen = norm.len().min(127);
        let dlen = data.len().min(4096);
        let mut target = None;
        for (i, entry) in crate::static_ref(&raw const MOCK_EXFAT_FILES)
            .iter()
            .enumerate()
        {
            if entry.active && entry.name[..entry.name_len] == norm[..nlen] {
                target = Some(i);
                break;
            }
            if !entry.active && target.is_none() {
                target = Some(i);
            }
        }
        let mut idx = 0usize;
        if let Some(i) = target {
            idx = i;
        }
        MOCK_EXFAT_FILES[idx] = EMPTY_MOCK_EXFAT_ENTRY;
        MOCK_EXFAT_FILES[idx].active = true;
        MOCK_EXFAT_FILES[idx].name[..nlen].copy_from_slice(&norm[..nlen]);
        MOCK_EXFAT_FILES[idx].name_len = nlen;
        MOCK_EXFAT_FILES[idx].data[..dlen].copy_from_slice(&data[..dlen]);
        MOCK_EXFAT_FILES[idx].data_len = dlen;
        LAST_FOUND_IDX = Some(idx);
    }

    /// # Safety
    /// Mutates global test-only `MOCK_EXFAT_FILES` under `TEST_SERIAL_LOCK`.
    pub unsafe fn remove_mock_exfat_file(name: &[u8]) {
        let norm = strip_mock_prefix(name);
        for (i, entry) in crate::static_mut(&raw mut MOCK_EXFAT_FILES)
            .iter_mut()
            .enumerate()
        {
            if entry.active && &entry.name[..entry.name_len] == norm {
                *entry = EMPTY_MOCK_EXFAT_ENTRY;
                if LAST_FOUND_IDX == Some(i) {
                    LAST_FOUND_IDX = None;
                }
            }
        }
    }

    /// # Safety
    /// Resets global test-only `MOCK_EXFAT_FILES` under `TEST_SERIAL_LOCK`.
    pub unsafe fn clear_mock_exfat_file() {
        MOCK_EXFAT_FILES = [EMPTY_MOCK_EXFAT_ENTRY; MAX_MOCK_EXFAT_FILES];
        LAST_FOUND_IDX = None;
        MOCK_EXFAT_FIND_COUNT = 0;
    }

    #[no_mangle]
    pub extern "C" fn vfs_mount_exfat() -> i32 {
        0
    }

    /// # Safety
    /// `name` must be null or point to a NUL-terminated path in test mode.
    #[no_mangle]
    pub unsafe extern "C" fn exfat_find_file(name: *const u8) -> i32 {
        MOCK_EXFAT_FIND_COUNT += 1;
        if name.is_null() {
            return -1;
        }
        let mut len = 0;
        while *name.add(len) != 0 && len < 128 {
            len += 1;
        }
        let query = core::slice::from_raw_parts(name, len);
        if let Some(idx) = find_mock_slot(query) {
            LAST_FOUND_IDX = Some(idx);
            0
        } else {
            LAST_FOUND_IDX = None;
            -1
        }
    }

    /// # Safety
    /// Reads test-only `MOCK_EXFAT_FILES` under `TEST_SERIAL_LOCK`.
    #[no_mangle]
    pub unsafe extern "C" fn exfat_get_found_size() -> u32 {
        if let Some(idx) = LAST_FOUND_IDX {
            if idx < MAX_MOCK_EXFAT_FILES && MOCK_EXFAT_FILES[idx].active {
                return MOCK_EXFAT_FILES[idx].data_len as u32;
            }
        }
        0
    }

    /// # Safety
    /// `name_ptr` must be null or NUL-terminated; `buf_addr` must be 0 or writable for `max_len` bytes.
    #[no_mangle]
    pub unsafe extern "C" fn exfat_read_file(
        name_ptr: *const u8,
        buf_addr: usize,
        max_len: usize,
    ) -> usize {
        let slot = if !name_ptr.is_null() {
            let mut len = 0;
            while *name_ptr.add(len) != 0 && len < 128 {
                len += 1;
            }
            find_mock_slot(core::slice::from_raw_parts(name_ptr, len)).or(LAST_FOUND_IDX)
        } else {
            LAST_FOUND_IDX
        };
        if let Some(idx) = slot {
            if idx < MAX_MOCK_EXFAT_FILES && MOCK_EXFAT_FILES[idx].active {
                let to_copy = MOCK_EXFAT_FILES[idx].data_len.min(max_len);
                if to_copy > 0 && buf_addr != 0 {
                    core::ptr::copy_nonoverlapping(
                        MOCK_EXFAT_FILES[idx].data.as_ptr(),
                        buf_addr as *mut u8,
                        to_copy,
                    );
                }
                return to_copy;
            }
        }
        0
    }

    #[no_mangle]
    pub extern "C" fn hr_get_active_pml4() -> i64 {
        0
    }
    #[no_mangle]
    pub extern "C" fn hr_set_page_wx(_pml4: i64, _vaddr: u64, _len: usize, _executable: bool) {}
    #[no_mangle]
    pub extern "C" fn hr_pml4_create(_pool_base: i64, _slot: i64) -> i64 {
        0x1000
    }
    #[no_mangle]
    pub extern "C" fn hr_pml4_destroy(_pml4: i64, _buddy_meta: i64) {}
    #[no_mangle]
    pub extern "C" fn hr_page_map(
        _pml4: i64,
        _virt: i64,
        _phys: i64,
        _flags: i64,
        _buddy_meta: i64,
    ) -> i64 {
        0
    }
    #[no_mangle]
    pub extern "C" fn hr_guard_page_set(_pml4: i64, _vaddr: i64) {}
    #[no_mangle]
    pub extern "C" fn hr_switch_cr3(_pml4_addr: i64) {}
    #[no_mangle]
    pub extern "C" fn hr_buddy_alloc(_meta_base: i64, _order: i64) -> i64 {
        0
    }
    #[no_mangle]
    pub extern "C" fn hr_thread_launch(_entry_rip: u64, _user_rsp: u64, _user_rdi: u64) {}
    #[no_mangle]
    pub extern "C" fn hr_thread_launch_slot(
        _slot: i64,
        _entry_rip: u64,
        _user_rsp: u64,
        _user_rdi: u64,
    ) -> i64 {
        0
    }
    pub(crate) static mut MOCK_LAST_RETURN_SLOT: Option<(i64, i64)> = None;
    pub(crate) static MOCK_SMAP_DEPTH: core::sync::atomic::AtomicI64 =
        core::sync::atomic::AtomicI64::new(0);
    pub(crate) static MOCK_SMAP_TOTAL_STAC: core::sync::atomic::AtomicU64 =
        core::sync::atomic::AtomicU64::new(0);
    pub(crate) static MOCK_USER_FS_BASE: core::sync::atomic::AtomicU64 =
        core::sync::atomic::AtomicU64::new(0);

    /// # Safety
    /// Mutates global test-only `MOCK_LAST_RETURN_SLOT` under `TEST_SERIAL_LOCK`.
    #[no_mangle]
    pub unsafe extern "C" fn hr_thread_return_slot(slot: i64, exit_code: i64) {
        MOCK_LAST_RETURN_SLOT = Some((slot, exit_code));
    }

    #[no_mangle]
    pub extern "C" fn hr_smap_stac() {
        MOCK_SMAP_TOTAL_STAC.fetch_add(1, core::sync::atomic::Ordering::AcqRel);
        MOCK_SMAP_DEPTH.fetch_add(1, core::sync::atomic::Ordering::AcqRel);
    }

    #[no_mangle]
    pub extern "C" fn hr_smap_clac() {
        MOCK_SMAP_DEPTH.fetch_sub(1, core::sync::atomic::Ordering::AcqRel);
    }

    /// # Safety
    /// Copies `len` bytes from `usrc` to `kdst` after `access_ok_read` in test mode.
    #[no_mangle]
    pub unsafe extern "C" fn hr_copy_from_user(kdst: i64, usrc: i64, len: i64) -> i64 {
        if len < 0 {
            return -(crate::errno_impl::EINVAL as i64);
        }
        if len == 0 {
            return 0;
        }
        if kdst == 0 || !crate::process::access_ok_read(usrc as u64, len as u64) {
            return -(crate::errno_impl::EFAULT as i64);
        }
        hr_smap_stac();
        core::ptr::copy_nonoverlapping(usrc as *const u8, kdst as *mut u8, len as usize);
        hr_smap_clac();
        0
    }

    /// # Safety
    /// Copies `len` bytes from `ksrc` to `udst` after `access_ok_write` in test mode.
    #[no_mangle]
    pub unsafe extern "C" fn hr_copy_to_user(udst: i64, ksrc: i64, len: i64) -> i64 {
        if len < 0 {
            return -(crate::errno_impl::EINVAL as i64);
        }
        if len == 0 {
            return 0;
        }
        if ksrc == 0 || !crate::process::access_ok_write(udst as u64, len as u64) {
            return -(crate::errno_impl::EFAULT as i64);
        }
        hr_smap_stac();
        core::ptr::copy_nonoverlapping(ksrc as *const u8, udst as *mut u8, len as usize);
        hr_smap_clac();
        0
    }

    #[no_mangle]
    pub extern "C" fn hr_get_user_fs_base() -> u64 {
        MOCK_USER_FS_BASE.load(core::sync::atomic::Ordering::Acquire)
    }

    #[no_mangle]
    pub extern "C" fn hr_set_user_fs_base(addr: u64) -> i64 {
        if (addr >> 47) != 0 {
            return -(crate::errno_impl::EINVAL as i64);
        }
        MOCK_USER_FS_BASE.store(addr, core::sync::atomic::Ordering::Release);
        0
    }

    #[no_mangle]
    pub extern "C" fn hr_hw_entropy_u64() -> i64 {
        0x5A5A_C3C3_9696_6969u64 as i64
    }

    #[no_mangle]
    pub extern "C" fn hr_hw_fence() {
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    }

    pub static mut MOCK_TCP_PAYLOAD_SENDS: usize = 0;
    pub(crate) static mut MOCK_FIN_ACK_COUNT: usize = 0;
    pub(crate) static mut MOCK_LAST_FIN_SEQ: u32 = 0;
    pub(crate) static mut MOCK_LAST_FIN_ACK: u32 = 0;
    pub(crate) static mut MOCK_LAST_FIN_PORTS: (u16, u16) = (0, 0);
    pub(crate) static mut MOCK_LAST_E1000_TX: (usize, usize) = (0, 0);
    static mut MOCK_HTTP_ARMED: bool = false;
    static mut MOCK_HTTP_RESP: [u8; 1024] = [0u8; 1024];
    static mut MOCK_HTTP_RESP_LEN: usize = 0;
    static mut MOCK_HTTP_RESP2: [u8; 1024] = [0u8; 1024];
    static mut MOCK_HTTP_RESP2_LEN: usize = 0;
    static mut MOCK_HTTP_SKIP_BODY_SEND: bool = false;
    static mut MOCK_RX_FRAME: [u8; 1514] = [0u8; 1514];
    static mut MOCK_RX_FRAME_LEN: usize = 0;
    pub(crate) static mut MOCK_AUTO_ACK_ALL_SENDS: bool = false;
    pub(crate) static mut MOCK_SENT_TCP_BYTES: usize = 0;
    pub(crate) static mut MOCK_SENT_TCP_BUF: [u8; 8192] = [0u8; 8192];

    /// # Safety
    /// Mutates test-only `MOCK_HTTP_RESP` under `TEST_SERIAL_LOCK`.
    pub unsafe fn arm_mock_http_response(raw_http: &[u8]) {
        let n = raw_http
            .len()
            .min(crate::static_ref(&raw const MOCK_HTTP_RESP).len());
        MOCK_HTTP_RESP[..n].copy_from_slice(&raw_http[..n]);
        MOCK_HTTP_RESP_LEN = n;
        MOCK_HTTP_RESP2_LEN = 0;
        MOCK_HTTP_SKIP_BODY_SEND = false;
        MOCK_RX_FRAME_LEN = 0;
        MOCK_HTTP_ARMED = true;
    }

    /// # Safety
    /// Arms a 2-connection mock HTTP exchange (e.g. `302`/`303` redirect followed by `200 OK`).
    pub(crate) unsafe fn arm_mock_http_two_hop(hop1: &[u8], hop2: &[u8], hop1_has_body: bool) {
        let n1 = hop1
            .len()
            .min(crate::static_ref(&raw const MOCK_HTTP_RESP).len());
        let n2 = hop2
            .len()
            .min(crate::static_ref(&raw const MOCK_HTTP_RESP2).len());
        MOCK_HTTP_RESP[..n1].copy_from_slice(&hop1[..n1]);
        MOCK_HTTP_RESP_LEN = n1;
        MOCK_HTTP_RESP2[..n2].copy_from_slice(&hop2[..n2]);
        MOCK_HTTP_RESP2_LEN = n2;
        MOCK_HTTP_SKIP_BODY_SEND = hop1_has_body;
        MOCK_RX_FRAME_LEN = 0;
        MOCK_SENT_TCP_BYTES = 0;
        MOCK_TCP_PAYLOAD_SENDS = 0;
        MOCK_HTTP_ARMED = true;
    }

    /// # Safety
    /// Resets test-only `MOCK_HTTP_RESP` state under `TEST_SERIAL_LOCK`.
    pub unsafe fn clear_mock_http_response() {
        MOCK_HTTP_ARMED = false;
        MOCK_AUTO_ACK_ALL_SENDS = false;
        MOCK_HTTP_RESP_LEN = 0;
        MOCK_HTTP_RESP2_LEN = 0;
        MOCK_HTTP_SKIP_BODY_SEND = false;
        MOCK_RX_FRAME_LEN = 0;
        MOCK_TCP_PAYLOAD_SENDS = 0;
        MOCK_SENT_TCP_BYTES = 0;
        MOCK_FIN_ACK_COUNT = 0;
        MOCK_LAST_FIN_SEQ = 0;
        MOCK_LAST_FIN_ACK = 0;
        MOCK_LAST_FIN_PORTS = (0, 0);
        MOCK_LAST_E1000_TX = (0, 0);
        crate::net::net_http_pool::close_all_pooled_http_sockets();
    }

    pub(crate) unsafe fn queue_mock_tcp_frame_from_ip(
        src_ip: [u8; 4],
        src_port: u16,
        dst_port: u16,
        seq: u32,
        ack: u32,
        tcp_flags: u8,
        payload: &[u8],
    ) {
        let plen = payload.len().min(1400);
        let ip_total = (20 + 20 + plen) as u16;
        MOCK_RX_FRAME[..54].fill(0);
        MOCK_RX_FRAME[12] = 0x08;
        MOCK_RX_FRAME[13] = 0x00;
        MOCK_RX_FRAME[14] = 0x45;
        MOCK_RX_FRAME[16..18].copy_from_slice(&ip_total.to_be_bytes());
        MOCK_RX_FRAME[23] = 6;
        MOCK_RX_FRAME[26..30].copy_from_slice(&src_ip);
        MOCK_RX_FRAME[30..34].copy_from_slice(&[10, 0, 2, 15]);
        MOCK_RX_FRAME[34..36].copy_from_slice(&src_port.to_be_bytes());
        MOCK_RX_FRAME[36..38].copy_from_slice(&dst_port.to_be_bytes());
        MOCK_RX_FRAME[38..42].copy_from_slice(&seq.to_be_bytes());
        MOCK_RX_FRAME[42..46].copy_from_slice(&ack.to_be_bytes());
        MOCK_RX_FRAME[46] = 0x50;
        MOCK_RX_FRAME[47] = tcp_flags;
        MOCK_RX_FRAME[48..50].copy_from_slice(&65535u16.to_be_bytes());
        MOCK_RX_FRAME[54..54 + plen].copy_from_slice(&payload[..plen]);
        let ip_ck = crate::net::compute_ipv4_header_checksum_slice(&MOCK_RX_FRAME[14..34]);
        MOCK_RX_FRAME[24..26].copy_from_slice(&ip_ck.to_be_bytes());
        let tcp_ck = crate::net::compute_tcp_checksum_slice(
            src_ip,
            [10, 0, 2, 15],
            &MOCK_RX_FRAME[34..54 + plen],
        );
        MOCK_RX_FRAME[50..52].copy_from_slice(&tcp_ck.to_be_bytes());
        MOCK_RX_FRAME_LEN = 54 + plen;
    }

    /// # Safety
    /// `buf` must be 0 or map to a writable test packet buffer of at least `MOCK_RX_FRAME_LEN` bytes.
    #[no_mangle]
    pub unsafe extern "C" fn e1000_recv(buf: i64) -> i64 {
        if MOCK_RX_FRAME_LEN > 0 && buf != 0 {
            let n = MOCK_RX_FRAME_LEN;
            MOCK_RX_FRAME_LEN = 0;
            let dst = crate::net::map_kern_addr_for_test(buf as usize) as *mut u8;
            core::ptr::copy_nonoverlapping((&raw const MOCK_RX_FRAME).cast(), dst, n);
            return n as i64;
        }
        0
    }
    /// # Safety
    /// Updates global test-only `MOCK_LAST_E1000_TX` under `TEST_SERIAL_LOCK`.
    #[no_mangle]
    pub unsafe extern "C" fn e1000_send(buf: i64, len: i64) -> i64 {
        MOCK_LAST_E1000_TX = (buf as usize, len.max(0) as usize);
        0
    }
    /// # Safety
    /// Updates test-only mock TCP state under `TEST_SERIAL_LOCK`.
    #[no_mangle]
    pub unsafe extern "C" fn tcp_send_response(
        pkt: i64,
        src: i64,
        dst: i64,
        seq: i64,
        ack: i64,
        flags: i64,
        payload: i64,
        payload_len: i64,
    ) {
        if flags == 0x11 {
            MOCK_FIN_ACK_COUNT += 1;
            MOCK_LAST_FIN_SEQ = seq as u32;
            MOCK_LAST_FIN_ACK = ack as u32;
            MOCK_LAST_FIN_PORTS = (src as u16, dst as u16);
        }
        let peer_ip = if pkt != 0 {
            let p = crate::net::map_kern_addr_for_test(pkt as usize) as *const u8;
            let cand = [*p.add(26), *p.add(27), *p.add(28), *p.add(29)];
            if cand != [0, 0, 0, 0] {
                cand
            } else {
                [93, 184, 216, 34]
            }
        } else {
            [93, 184, 216, 34]
        };
        if payload_len > 0 {
            MOCK_TCP_PAYLOAD_SENDS += 1;
            if payload != 0 {
                let plen = (payload_len as usize).min(
                    crate::static_ref(&raw const MOCK_SENT_TCP_BUF).len() - MOCK_SENT_TCP_BYTES,
                );
                if plen > 0 {
                    core::ptr::copy_nonoverlapping(
                        payload as *const u8,
                        (&raw mut MOCK_SENT_TCP_BUF)
                            .cast::<u8>()
                            .add(MOCK_SENT_TCP_BYTES),
                        plen,
                    );
                    MOCK_SENT_TCP_BYTES += plen;
                }
            }
        }
        if MOCK_AUTO_ACK_ALL_SENDS && (flags & 0x08) != 0 && payload_len > 0 {
            queue_mock_tcp_frame_from_ip(
                peer_ip,
                dst as u16,
                src as u16,
                1001,
                (seq as u32).wrapping_add(payload_len as u32),
                0x10,
                &[],
            );
            return;
        }
        if !MOCK_HTTP_ARMED {
            return;
        }
        if flags == 2 {
            queue_mock_tcp_frame_from_ip(
                peer_ip,
                dst as u16,
                src as u16,
                1000,
                (seq as u32).wrapping_add(1),
                0x12,
                &[],
            );
        } else if (flags & 0x08) != 0 && payload_len > 0 {
            if MOCK_HTTP_SKIP_BODY_SEND {
                MOCK_HTTP_SKIP_BODY_SEND = false;
                queue_mock_tcp_frame_from_ip(
                    peer_ip,
                    dst as u16,
                    src as u16,
                    1001,
                    (seq as u32).wrapping_add(payload_len as u32),
                    0x10,
                    &[],
                );
                return;
            }
            let n = MOCK_HTTP_RESP_LEN;
            let mut tmp = [0u8; 1024];
            tmp[..n].copy_from_slice(&MOCK_HTTP_RESP[..n]);
            if MOCK_HTTP_RESP2_LEN > 0 {
                let n2 = MOCK_HTTP_RESP2_LEN;
                let resp2_ptr = (&raw const MOCK_HTTP_RESP2).cast::<u8>();
                let resp1_ptr = (&raw mut MOCK_HTTP_RESP).cast::<u8>();
                core::ptr::copy_nonoverlapping(resp2_ptr, resp1_ptr, n2);
                MOCK_HTTP_RESP_LEN = n2;
                MOCK_HTTP_RESP2_LEN = 0;
            } else {
                MOCK_HTTP_ARMED = false;
            }
            queue_mock_tcp_frame_from_ip(
                peer_ip,
                dst as u16,
                src as u16,
                1001,
                (seq as u32).wrapping_add(payload_len as u32),
                0x19,
                &tmp[..n],
            );
        }
    }
    #[no_mangle]
    pub extern "C" fn hr_get_ticks() -> u64 {
        0
    }
}

pub mod cpp_string_stubs;
pub mod cpp_stubs;
pub mod ctype;
pub mod dl;
pub mod egl_stubs;
pub mod env;
pub mod errno_impl;
pub mod exception;
pub mod exfat_drv;
pub mod file_io;
pub mod fontconfig_stubs;
pub mod freetype_stubs;
pub mod gl_stubs;
pub mod kernel_proc;
pub mod math;
pub mod memory;
pub mod net;
pub mod posix_extra_stubs;
pub mod process;
pub mod pthread;
pub mod servo_extras;
pub mod signal;
pub mod string;
pub mod time;
pub mod tls_client;
pub mod unwind;
pub mod zlib_stubs;

#[cfg(test)]
mod a3_security_perf_tests;

// Re-export errno location so all modules can use it.
pub use errno_impl::__errno_location;

// ==========================================================================
// Serial output for debugging (port 0x3F8)
// ==========================================================================

/// Controls verbose hot-path UART debug logs (`dlsym`, `pthread`, `futex`, `yield`, `arena`).
pub static SERIAL_VERBOSE_LOG: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Returns `true` when verbose hot-path UART debug logging is enabled.
#[inline]
pub fn is_serial_verbose() -> bool {
    SERIAL_VERBOSE_LOG.load(core::sync::atomic::Ordering::Relaxed)
}

/// Emit a hot-path debug string to the serial port only when `SERIAL_VERBOSE_LOG` is enabled.
#[inline]
pub fn serial_debug_log(msg: &[u8]) {
    if is_serial_verbose() {
        serial_write(msg);
    }
}

#[cfg(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    feature = "servo_user",
    not(test)
))]
#[inline]
unsafe fn servo_user_sys_write_stdout(buf: &[u8]) {
    if buf.is_empty() {
        return;
    }
    let mut _ret: isize;
    #[cfg(target_arch = "x86_64")]
    core::arch::asm!(
        "syscall",
        inlateout("rax") 1isize => _ret,
        in("rdi") 1usize,
        in("rsi") buf.as_ptr(),
        in("rdx") buf.len(),
        lateout("rcx") _,
        lateout("r11") _,
        options(readonly, nostack),
    );
    #[cfg(target_arch = "aarch64")]
    core::arch::asm!(
        "svc #0",
        in("x8") 64isize,
        inlateout("x0") 1isize => _ret,
        in("x1") buf.as_ptr(),
        in("x2") buf.len(),
        options(readonly, nostack),
    );
}

/// Write a single byte to the serial port (Ring-0 UART or Ring-3 `SYS_write`).
#[cfg(not(test))]
#[inline(always)]
pub fn serial_putchar(b: u8) {
    #[cfg(all(target_arch = "x86_64", not(feature = "servo_user")))]
    unsafe {
        core::arch::asm!(
            "out dx, al",
            in("dx") 0x3F8u16,
            in("al") b,
            options(nomem, nostack, preserves_flags),
        );
    }
    #[cfg(all(
        any(target_arch = "x86_64", target_arch = "aarch64"),
        feature = "servo_user"
    ))]
    unsafe {
        let single = [b];
        servo_user_sys_write_stdout(&single);
    }
    #[cfg(all(target_arch = "aarch64", not(feature = "servo_user")))]
    unsafe {
        let ptr = 0x09000000 as *mut u8;
        core::ptr::write_volatile(ptr, b);
    }
}

/// Write a single byte to the serial port (no-op under host unit tests).
#[cfg(test)]
#[inline(always)]
pub fn serial_putchar(_b: u8) {}

/// Write a byte slice to the serial port (Ring-0 UART or batched Ring-3 `SYS_write`).
pub fn serial_write(buf: &[u8]) {
    #[cfg(all(
        any(target_arch = "x86_64", target_arch = "aarch64"),
        feature = "servo_user",
        not(test)
    ))]
    unsafe {
        servo_user_sys_write_stdout(buf);
    }
    #[cfg(not(all(
        any(target_arch = "x86_64", target_arch = "aarch64"),
        feature = "servo_user",
        not(test)
    )))]
    for &b in buf {
        serial_putchar(b);
    }
}

/// Write a null-terminated C string to serial.
///
/// # Safety
/// `s` must be a valid pointer to a null-terminated string.
pub unsafe fn serial_write_cstr(s: *const u8) {
    if s.is_null() {
        return;
    }
    let mut i = 0;
    loop {
        let b = *s.add(i);
        if b == 0 {
            break;
        }
        serial_putchar(b);
        i += 1;
    }
}

/// Write the `"[libc_stubs] "` prefix and `msg` to the serial port.
pub fn serial_log(msg: &[u8]) {
    serial_write(b"[libc_stubs] ");
    serial_write(msg);
    serial_write(b"\r\n");
}

pub fn format_hex(mut val: u64, buf: &mut [u8; 16]) -> &[u8] {
    let hex = b"0123456789abcdef";
    for i in (0..16).rev() {
        buf[i] = hex[(val & 0xF) as usize];
        val >>= 4;
    }
    buf
}

/// # Safety
/// `name`, when non-null, must point to a NUL-terminated C string.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn log_pointer(name: *const u8, ptr: *const u8) {
    if !name.is_null() {
        serial_write_cstr(name);
        serial_write(b": 0x");
        let mut buf = [0u8; 16];
        serial_write(format_hex(ptr as usize as u64, &mut buf));
        serial_write(b"\r\n");
    }
}

/// # Safety
/// `msg`, when non-null, must point to a NUL-terminated C string.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn hr_debug_log(msg: *const u8) {
    serial_write_cstr(msg);
    serial_write(b"\r\n");
}

/// Issues a single CPU spin-wait hint (`pause` on `x86_64`, `yield` on `aarch64`).
///
/// # Safety
/// Safe unprivileged hint instruction on all supported targets.
#[inline(always)]
pub unsafe fn cpu_relax() {
    #[cfg(target_arch = "x86_64")]
    core::arch::asm!("pause", options(nomem, nostack));
    #[cfg(target_arch = "aarch64")]
    core::arch::asm!("yield", options(nomem, nostack));
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    core::hint::spin_loop();
}

/// Terminates or halts the current execution context (`hlt` in Ring 0, `exit_group` in Ring 3).
///
/// # Safety
/// Diverges permanently; never emits privileged `hlt` when compiled with `servo_user`.
#[inline(always)]
pub unsafe fn cpu_halt() -> ! {
    #[cfg(all(target_arch = "x86_64", feature = "servo_user", not(test)))]
    {
        let mut _ret: isize;
        core::arch::asm!(
            "syscall",
            inlateout("rax") 231isize => _ret,
            in("rdi") 1usize,
            lateout("rcx") _,
            lateout("r11") _,
            options(nomem, nostack),
        );
    }
    #[cfg(all(target_arch = "aarch64", feature = "servo_user", not(test)))]
    {
        let mut _ret: isize;
        core::arch::asm!(
            "svc #0",
            in("x8") 94isize,
            inlateout("x0") 1isize => _ret,
            options(nomem, nostack),
        );
    }
    loop {
        #[cfg(all(target_arch = "x86_64", not(feature = "servo_user")))]
        core::arch::asm!("hlt", options(nomem, nostack));
        #[cfg(all(target_arch = "x86_64", feature = "servo_user"))]
        core::arch::asm!("pause", options(nomem, nostack));
        #[cfg(target_arch = "aarch64")]
        core::arch::asm!("wfe", options(nomem, nostack));
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        {}
    }
}

/// Reads the current hardware stack pointer (`rsp` on `x86_64`, `sp` on `aarch64`).
///
/// # Safety
/// Safe read-only register snapshot.
#[inline(always)]
pub unsafe fn get_sp() -> usize {
    let sp: usize;
    #[cfg(target_arch = "x86_64")]
    core::arch::asm!("mov {}, rsp", out(reg) sp);
    #[cfg(target_arch = "aarch64")]
    core::arch::asm!("mov {}, sp", out(reg) sp);
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        sp = 0;
    }
    sp
}

// ==========================================================================
// Panic handler
// ==========================================================================

#[cfg(not(test))]
#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    serial_write(b"\r\n!!! PANIC in libc_stubs: ");
    if let Some(location) = info.location() {
        serial_write(location.file().as_bytes());
        serial_putchar(b':');
        // Print line number
        let line = location.line();
        let mut buf = [0u8; 10];
        let s = format_u32(line, &mut buf);
        serial_write(s);
    }
    serial_write(b" !!!\r\n");
    unsafe {
        cpu_halt();
    }
}

/// Format a u32 into a decimal string in the provided buffer.
/// Returns the slice of the buffer containing the formatted number.
pub fn format_u32(mut val: u32, buf: &mut [u8; 10]) -> &[u8] {
    if val == 0 {
        buf[0] = b'0';
        return &buf[..1];
    }
    let mut i = 10;
    while val > 0 {
        i -= 1;
        buf[i] = b'0' + (val % 10) as u8;
        val /= 10;
    }
    &buf[i..]
}

pub fn format_u64(mut val: u64, buf: &mut [u8; 20]) -> &[u8] {
    if val == 0 {
        buf[0] = b'0';
        return &buf[..1];
    }
    let mut i = 20;
    while val > 0 {
        i -= 1;
        buf[i] = b'0' + (val % 10) as u8;
        val /= 10;
    }
    &buf[i..]
}

// ==========================================================================
// Global statics (stdin/stdout/stderr, environ, __dso_handle)
// ==========================================================================

/// Fake FILE structures for stdin/stdout/stderr.
/// These are opaque pointers; Servo code just passes them around.
static mut STDIN_BUF: [u8; 8] = [0; 8];
static mut STDOUT_BUF: [u8; 8] = [1; 8];
static mut STDERR_BUF: [u8; 8] = [2; 8];

#[cfg_attr(not(test), export_name = "stdin")]
pub static mut C_STDIN: *mut u8 = (&raw mut STDIN_BUF).cast::<u8>();
#[cfg_attr(not(test), export_name = "stdout")]
pub static mut C_STDOUT: *mut u8 = (&raw mut STDOUT_BUF).cast::<u8>();
#[cfg_attr(not(test), export_name = "stderr")]
pub static mut C_STDERR: *mut u8 = (&raw mut STDERR_BUF).cast::<u8>();

pub use self::{C_STDERR as stderr, C_STDIN as stdin, C_STDOUT as stdout};

/// Empty environment.
static mut ENVIRON_DATA: [*const u8; 1] = [core::ptr::null()];

#[cfg_attr(not(test), export_name = "environ")]
pub static mut C_ENVIRON: *mut *const u8 = (&raw mut ENVIRON_DATA).cast::<*const u8>();
pub use self::C_ENVIRON as environ;

/// DSO handle (used by __cxa_atexit).
/// Wrap in a Sync newtype to satisfy static requirements.
/// Sync wrapper for raw pointers — used by `__dso_handle`.
/// The inner field is intentionally never read (opaque DSO handle).
pub struct SyncPtr(pub *mut u8);
unsafe impl Sync for SyncPtr {}

#[cfg(not(test))]
#[export_name = "__dso_handle"]
pub static C_DSO_HANDLE: SyncPtr = SyncPtr(core::ptr::null_mut());

// ==========================================================================
// Global allocator
// ==========================================================================
// This is a simple bump allocator for internal Rust allocations within this
// crate. The real malloc/free stubs in memory.rs also use this. When linked
// with the kernel, the kernel's allocator will be used instead (since the
// kernel provides the #[global_allocator] and its own malloc/free symbols).
//
// Since this staticlib will be linked together with runtime_nostd which
// already defines a #[global_allocator], we use a fallback: a large static
// arena for any allocations that happen before the kernel allocator is
// available.

#[cfg(not(test))]
use core::alloc::{GlobalAlloc, Layout};

#[cfg(not(test))]
pub struct StubAllocator;

#[cfg(not(test))]
unsafe impl GlobalAlloc for StubAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        crate::memory::bump_alloc(layout.size(), layout.align().max(16))
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        crate::memory::bump_alloc_zeroed(layout.size(), layout.align().max(16))
    }

    unsafe fn dealloc(&self, ptr: *mut u8, _layout: Layout) {
        if !ptr.is_null() {
            crate::memory::freelist_free(ptr);
        }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        crate::memory::rust_realloc_impl(ptr, layout.size(), layout.align(), new_size)
    }
}

#[cfg(not(test))]
#[global_allocator]
static ALLOCATOR: StubAllocator = StubAllocator;

/// # Safety
/// `align` must be a power of two.
#[cfg_attr(not(test), export_name = "__wrap___rg_alloc")]
pub unsafe extern "C" fn c_abi_wrap_rg_alloc(size: usize, align: usize) -> *mut u8 {
    crate::memory::bump_alloc(size, align.max(16))
}

/// # Safety
/// `ptr` must be null or a pointer previously allocated by `libc_stubs::memory`.
#[cfg_attr(not(test), export_name = "__wrap___rg_dealloc")]
pub unsafe extern "C" fn c_abi_wrap_rg_dealloc(ptr: *mut u8, _size: usize, _align: usize) {
    if !ptr.is_null() {
        crate::memory::freelist_free(ptr);
    }
}

/// # Safety
/// `ptr` must be null or a live allocation with alignment `align`.
#[cfg_attr(not(test), export_name = "__wrap___rg_realloc")]
pub unsafe extern "C" fn c_abi_wrap_rg_realloc(
    ptr: *mut u8,
    old_size: usize,
    align: usize,
    new_size: usize,
) -> *mut u8 {
    crate::memory::rust_realloc_impl(ptr, old_size, align, new_size)
}

/// # Safety
/// `align` must be a power of two.
#[cfg_attr(not(test), export_name = "__wrap___rg_alloc_zeroed")]
pub unsafe extern "C" fn c_abi_wrap_rg_alloc_zeroed(size: usize, align: usize) -> *mut u8 {
    crate::memory::bump_alloc_zeroed(size, align.max(16))
}

#[cfg(test)]
mod wave_security_tests;
