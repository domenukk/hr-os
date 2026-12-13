//! Lock-serialized `vn_ring` shared-memory ring, indirect CS upload shmem, and reply shmem.
//!
//! Mirrors Mesa `vn_ring.c` + `vn_instance.c`:
//! - Layout: 64B-aligned `head`, `tail`, `status`, followed by a `128 KiB` power-of-two ring buffer
//!   and `64` bytes of `extra` storage inside a `HOST3D` `blob_id = 0` SHM BAR mapping.
//! - Commands `<= 16 KiB` write directly into the ring buffer; larger commands (such as multi-hundred-KiB
//!   `vkCreateShaderModule` SPIR-V payloads) copy into the `2 MiB` CS upload shmem and execute via
//!   `vkExecuteCommandStreamsMESA`.
//! - Replies land at offset `0` of the `64 KiB` reply shmem (`vkSeekReplyCommandStreamMESA(0)`).

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use super::{
    syscalls::{MappedBlobInfo, VenusSyscallError, VenusTransport},
    wire::{
        self, RingLayoutSpec, VK_RING_STATUS_FATAL_BIT_MESA, VK_RING_STATUS_IDLE_BIT_MESA,
        VnDecoder, VnEncoder, WireDecodeError,
    },
};

const RING_HEADER_STRIDE: usize = 64;
const RING_HEAD_OFFSET: usize = 0;
const RING_TAIL_OFFSET: usize = RING_HEADER_STRIDE;
const RING_STATUS_OFFSET: usize = RING_HEADER_STRIDE * 2;
const RING_BUFFER_OFFSET: usize = RING_HEADER_STRIDE * 3;
const RING_BUFFER_SIZE: usize = 128 * 1024;
const RING_BUFFER_MASK: u32 = (RING_BUFFER_SIZE as u32) - 1;
const RING_EXTRA_OFFSET: usize = RING_BUFFER_OFFSET + RING_BUFFER_SIZE;
const RING_EXTRA_SIZE: usize = 64;
const RING_TOTAL_SHMEM_SIZE: usize = (RING_EXTRA_OFFSET + RING_EXTRA_SIZE + 4095) & !4095;

const REPLY_SHMEM_SIZE: usize = 64 * 1024;
const UPLOAD_SHMEM_SIZE: usize = 2 * 1024 * 1024;
const INLINE_RING_CMD_LIMIT: usize = 16 * 1024;
const MAX_RING_SPIN_ITERS: usize = 50_000_000;
const RING_ID_MAGIC: u64 = 0x4852_4F53_564E_0001;
pub(crate) static VENUS_NONFATAL_TEARDOWN_NOTES: AtomicU64 = AtomicU64::new(0);

/// Errors raised by [`VenusRing`] transport operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VenusRingError {
    Syscall(VenusSyscallError),
    Wire(WireDecodeError),
    CommandTooLarge(usize),
    RendererFatalStatus(u32),
    RingTimeout,
}

impl core::fmt::Display for VenusRingError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Syscall(e) => write!(f, "Venus syscall error: {e}"),
            Self::Wire(e) => write!(f, "Venus wire error: {e}"),
            Self::CommandTooLarge(sz) => {
                write!(
                    f,
                    "Venus command ({sz} B) exceeds {UPLOAD_SHMEM_SIZE} B upload shmem"
                )
            }
            Self::RendererFatalStatus(st) => {
                write!(f, "Venus host ring entered fatal status {st:#x}")
            }
            Self::RingTimeout => write!(f, "timed out waiting for Venus host ring advancement"),
        }
    }
}

impl From<VenusSyscallError> for VenusRingError {
    fn from(val: VenusSyscallError) -> Self {
        Self::Syscall(val)
    }
}

impl From<WireDecodeError> for VenusRingError {
    fn from(val: WireDecodeError) -> Self {
        Self::Wire(val)
    }
}

/// RAII wrapper for a mapped `HOST3D` or `GUEST` blob resource.
#[derive(Debug)]
pub struct OwnedMappedBlob {
    transport: Arc<dyn VenusTransport>,
    info: MappedBlobInfo,
    is_guest_shmem: bool,
    released: AtomicBool,
}

impl OwnedMappedBlob {
    pub fn alloc_host3d(
        transport: &Arc<dyn VenusTransport>,
        ctx_id: u32,
        blob_id: u64,
        byte_len: usize,
    ) -> Result<Self, VenusSyscallError> {
        let aligned = (byte_len + 4095) & !4095;
        let info = transport.create_and_map_host3d_blob(ctx_id, blob_id, aligned)?;
        Ok(Self {
            transport: Arc::clone(transport),
            info,
            is_guest_shmem: false,
            released: AtomicBool::new(false),
        })
    }

    pub fn alloc_control_shmem(
        transport: &Arc<dyn VenusTransport>,
        ctx_id: u32,
        byte_len: usize,
        supports_blob_id_0: bool,
    ) -> Result<Self, VenusSyscallError> {
        if supports_blob_id_0 {
            Self::alloc_host3d(transport, ctx_id, 0, byte_len)
        } else {
            let aligned = (byte_len + 4095) & !4095;
            let info = transport.create_guest_shmem_blob(ctx_id, aligned)?;
            Ok(Self {
                transport: Arc::clone(transport),
                info,
                is_guest_shmem: true,
                released: AtomicBool::new(false),
            })
        }
    }

    pub fn release_now(&self) {
        if !self.released.swap(true, Ordering::AcqRel) {
            if self.is_guest_shmem {
                self.transport.destroy_guest_shmem_blob(self.info);
            } else {
                self.transport.unmap_and_destroy_blob(self.info.res_id);
            }
        }
    }

    #[must_use]
    pub const fn res_id(&self) -> u32 {
        self.info.res_id
    }

    #[must_use]
    pub const fn user_va(&self) -> u64 {
        self.info.user_va
    }

    #[must_use]
    pub const fn byte_len(&self) -> usize {
        self.info.byte_len
    }

    #[must_use]
    pub const fn as_mut_ptr(&self) -> *mut u8 {
        self.info.user_va as usize as *mut u8
    }

    #[must_use]
    pub const fn as_ptr(&self) -> *const u8 {
        self.info.user_va as usize as *const u8
    }
}

impl Drop for OwnedMappedBlob {
    fn drop(&mut self) {
        self.release_now();
    }
}

#[derive(Debug)]
struct RingMutableState {
    cur: u32,
    ring_blob: OwnedMappedBlob,
    reply_blob: OwnedMappedBlob,
    upload_blob: OwnedMappedBlob,
    notify_enc: VnEncoder,
}

/// Thread-safe Venus shared-memory ring and object-ID allocator for one VirtIO-GPU Venus context.
#[derive(Debug)]
pub struct VenusRing {
    transport: Arc<dyn VenusTransport>,
    ctx_id: u32,
    ring_id: u64,
    next_obj_id: AtomicU64,
    state: Mutex<RingMutableState>,
}

impl VenusRing {
    /// Creates a Venus context, allocates and maps the ring/reply/upload `HOST3D` blobs, starts
    /// the host `vkr_ring` thread via `vkCreateRingMESA`, and binds the reply stream.
    ///
    /// # Errors
    /// Returns [`VenusRingError`] if any syscall or initial ring roundtrip fails.
    pub fn connect(
        transport: Arc<dyn VenusTransport>,
        supports_blob_id_0: bool,
    ) -> Result<Self, VenusRingError> {
        let ctx_id = transport.create_venus_ctx()?;
        let init_res = (|| -> Result<RingMutableState, VenusRingError> {
            let ring_blob = OwnedMappedBlob::alloc_control_shmem(
                &transport,
                ctx_id,
                RING_TOTAL_SHMEM_SIZE,
                supports_blob_id_0,
            )?;
            let reply_blob = OwnedMappedBlob::alloc_control_shmem(
                &transport,
                ctx_id,
                REPLY_SHMEM_SIZE,
                supports_blob_id_0,
            )?;
            let upload_blob = OwnedMappedBlob::alloc_control_shmem(
                &transport,
                ctx_id,
                UPLOAD_SHMEM_SIZE,
                supports_blob_id_0,
            )?;

            // SAFETY: `ring_blob`, `reply_blob`, and `upload_blob` are newly mapped writable VMAs.
            unsafe {
                core::ptr::write_bytes(ring_blob.as_mut_ptr(), 0, RING_TOTAL_SHMEM_SIZE);
                core::ptr::write_bytes(reply_blob.as_mut_ptr(), 0, REPLY_SHMEM_SIZE);
            }

            let spec = RingLayoutSpec {
                res_id: ring_blob.res_id(),
                total_size: RING_TOTAL_SHMEM_SIZE,
                head_offset: RING_HEAD_OFFSET,
                tail_offset: RING_TAIL_OFFSET,
                status_offset: RING_STATUS_OFFSET,
                buffer_offset: RING_BUFFER_OFFSET,
                buffer_size: RING_BUFFER_SIZE,
                extra_offset: RING_EXTRA_OFFSET,
                extra_size: RING_EXTRA_SIZE,
            };
            let mut create_enc = VnEncoder::with_capacity(160);
            wire::encode_create_ring_mesa(&mut create_enc, RING_ID_MAGIC, &spec);
            transport.submit_3d_sync(ctx_id, create_enc.as_bytes())?;

            Ok(RingMutableState {
                cur: 0,
                ring_blob,
                reply_blob,
                upload_blob,
                notify_enc: VnEncoder::with_capacity(32),
            })
        })();

        let state = match init_res {
            Ok(s) => s,
            Err(err) => {
                transport.destroy_ctx(ctx_id);
                return Err(err);
            }
        };

        let ring = Self {
            transport,
            ctx_id,
            ring_id: RING_ID_MAGIC,
            next_obj_id: AtomicU64::new(1),
            state: Mutex::new(state),
        };

        // Bind `reply_blob` as the active reply command stream on the ring.
        let reply_res_id = {
            let guard = ring.lock_state();
            guard.reply_blob.res_id()
        };
        let mut set_reply = VnEncoder::with_capacity(48);
        wire::encode_set_reply_stream_mesa(&mut set_reply, reply_res_id, REPLY_SHMEM_SIZE);
        ring.submit_async(set_reply.as_bytes())?;
        Ok(ring)
    }

    #[must_use]
    pub const fn ctx_id(&self) -> u32 {
        self.ctx_id
    }

    #[must_use]
    pub const fn transport(&self) -> &Arc<dyn VenusTransport> {
        &self.transport
    }

    /// Allocates a fresh non-zero client-chosen Vulkan `vn_object_id`.
    #[must_use]
    pub fn alloc_object_id(&self) -> u64 {
        self.next_obj_id.fetch_add(1, Ordering::Relaxed)
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, RingMutableState> {
        match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    fn load_head(ring_base: *const u8) -> u32 {
        // SAFETY: `RING_HEAD_OFFSET` is 64-byte aligned inside `ring_blob`.
        let atom = unsafe { &*(ring_base.add(RING_HEAD_OFFSET).cast::<AtomicU32>()) };
        atom.load(Ordering::Acquire)
    }

    fn store_tail(ring_base: *const u8, val: u32) {
        // SAFETY: `RING_TAIL_OFFSET` is 64-byte aligned inside `ring_blob`.
        let atom = unsafe { &*(ring_base.add(RING_TAIL_OFFSET).cast::<AtomicU32>()) };
        atom.store(val, Ordering::Release);
    }

    fn load_status(ring_base: *const u8) -> u32 {
        // SAFETY: `RING_STATUS_OFFSET` is 64-byte aligned inside `ring_blob`.
        let atom = unsafe { &*(ring_base.add(RING_STATUS_OFFSET).cast::<AtomicU32>()) };
        atom.load(Ordering::SeqCst)
    }

    fn wait_until_consumed(
        &self,
        st: &mut RingMutableState,
        target_seq: u32,
    ) -> Result<(), VenusRingError> {
        let base = st.ring_blob.as_ptr();
        for iter in 0..MAX_RING_SPIN_ITERS {
            let status = Self::load_status(base);
            if (status & VK_RING_STATUS_FATAL_BIT_MESA) != 0 {
                return Err(VenusRingError::RendererFatalStatus(status));
            }
            let head = Self::load_head(base);
            if head.wrapping_sub(target_seq) < (RING_BUFFER_SIZE as u32) {
                return Ok(());
            }
            if iter > 0 && (iter & 0x3FFF) == 0 && (status & VK_RING_STATUS_IDLE_BIT_MESA) != 0 {
                st.notify_enc.clear();
                wire::encode_notify_ring_mesa(&mut st.notify_enc, self.ring_id, st.cur);
                self.transport
                    .submit_3d_sync(self.ctx_id, st.notify_enc.as_bytes())?;
            }
            core::hint::spin_loop();
            if iter > 256 {
                std::thread::yield_now();
            }
        }
        Err(VenusRingError::RingTimeout)
    }

    fn write_ring_and_kick(
        &self,
        st: &mut RingMutableState,
        bytes: &[u8],
    ) -> Result<u32, VenusRingError> {
        let len_u32 = bytes.len() as u32;
        let base = st.ring_blob.as_mut_ptr();
        for _ in 0..MAX_RING_SPIN_ITERS {
            let status = Self::load_status(base);
            if (status & VK_RING_STATUS_FATAL_BIT_MESA) != 0 {
                return Err(VenusRingError::RendererFatalStatus(status));
            }
            let head = Self::load_head(base);
            if st.cur.wrapping_add(len_u32).wrapping_sub(head) <= (RING_BUFFER_SIZE as u32) {
                let offset = (st.cur & RING_BUFFER_MASK) as usize;
                // SAFETY: `RING_BUFFER_OFFSET + RING_BUFFER_SIZE <= RING_TOTAL_SHMEM_SIZE` and space was verified.
                unsafe {
                    let ring_buf = base.add(RING_BUFFER_OFFSET);
                    if offset + bytes.len() <= RING_BUFFER_SIZE {
                        core::ptr::copy_nonoverlapping(
                            bytes.as_ptr(),
                            ring_buf.add(offset),
                            bytes.len(),
                        );
                    } else {
                        let first = RING_BUFFER_SIZE - offset;
                        core::ptr::copy_nonoverlapping(bytes.as_ptr(), ring_buf.add(offset), first);
                        core::ptr::copy_nonoverlapping(
                            bytes.as_ptr().add(first),
                            ring_buf,
                            bytes.len() - first,
                        );
                    }
                }
                st.cur = st.cur.wrapping_add(len_u32);
                Self::store_tail(base, st.cur);
                core::sync::atomic::fence(Ordering::SeqCst);
                let post_status = Self::load_status(base);
                if (post_status & VK_RING_STATUS_FATAL_BIT_MESA) != 0 {
                    return Err(VenusRingError::RendererFatalStatus(post_status));
                }
                if (post_status & VK_RING_STATUS_IDLE_BIT_MESA) != 0 {
                    st.notify_enc.clear();
                    wire::encode_notify_ring_mesa(&mut st.notify_enc, self.ring_id, st.cur);
                    self.transport
                        .submit_3d_sync(self.ctx_id, st.notify_enc.as_bytes())?;
                }
                return Ok(st.cur);
            }
            std::thread::yield_now();
        }
        Err(VenusRingError::RingTimeout)
    }

    fn emit_payload(
        &self,
        st: &mut RingMutableState,
        cmd_bytes: &[u8],
    ) -> Result<u32, VenusRingError> {
        if cmd_bytes.len() > UPLOAD_SHMEM_SIZE {
            return Err(VenusRingError::CommandTooLarge(cmd_bytes.len()));
        }
        if cmd_bytes.len() <= INLINE_RING_CMD_LIMIT {
            return self.write_ring_and_kick(st, cmd_bytes);
        }
        // Drain any pending ring commands before overwriting `upload_blob[0..len]`.
        let cur_seq = st.cur;
        self.wait_until_consumed(st, cur_seq)?;
        // SAFETY: `cmd_bytes.len() <= UPLOAD_SHMEM_SIZE` and previous indirect submits are retired.
        unsafe {
            core::ptr::copy_nonoverlapping(
                cmd_bytes.as_ptr(),
                st.upload_blob.as_mut_ptr(),
                cmd_bytes.len(),
            );
        }
        core::sync::atomic::fence(Ordering::Release);
        let upload_res = st.upload_blob.res_id();
        let mut exec_enc = VnEncoder::with_capacity(80);
        wire::encode_execute_command_stream_mesa(&mut exec_enc, upload_res, 0, cmd_bytes.len());
        let seq = self.write_ring_and_kick(st, exec_enc.as_bytes())?;
        self.wait_until_consumed(st, seq)?;
        Ok(seq)
    }

    /// Submits a fire-and-forget (no-reply) Venus command stream onto the ring and waits until consumed.
    ///
    /// # Errors
    /// Returns [`VenusRingError`] if ring submission or consumption fails.
    pub fn submit_async(&self, cmd_bytes: &[u8]) -> Result<(), VenusRingError> {
        let mut st = self.lock_state();
        let seq = self.emit_payload(&mut st, cmd_bytes)?;
        self.wait_until_consumed(&mut st, seq)
    }

    /// Rewinds the reply stream to offset `0`, submits `cmd_bytes` (which must carry
    /// `VK_COMMAND_GENERATE_REPLY_BIT_EXT`), waits for host completion, and decodes the reply.
    ///
    /// # Errors
    /// Returns [`VenusRingError`] on transport, ring, or reply decode failure.
    pub fn call_sync<R, F>(&self, cmd_bytes: &[u8], decode_fn: F) -> Result<R, VenusRingError>
    where
        F: FnOnce(&mut VnDecoder<'_>) -> Result<R, WireDecodeError>,
    {
        let mut st = self.lock_state();
        let drain_seq = st.cur;
        self.wait_until_consumed(&mut st, drain_seq)?;

        let mut seek_enc = VnEncoder::with_capacity(24);
        wire::encode_seek_reply_stream_mesa(&mut seek_enc, 0);
        let _seek_seq = self.write_ring_and_kick(&mut st, seek_enc.as_bytes())?;

        let cmd_seq = self.emit_payload(&mut st, cmd_bytes)?;
        self.wait_until_consumed(&mut st, cmd_seq)?;
        core::sync::atomic::fence(Ordering::Acquire);

        // SAFETY: Host ring thread has retired `cmd_seq`, so `reply_blob[0..REPLY_SHMEM_SIZE]` is quiescent.
        let reply_slice =
            unsafe { core::slice::from_raw_parts(st.reply_blob.as_ptr(), REPLY_SHMEM_SIZE) };
        let mut dec = VnDecoder::new(reply_slice);
        let out = decode_fn(&mut dec)?;
        Ok(out)
    }
}

impl Drop for VenusRing {
    fn drop(&mut self) {
        let mut enc = VnEncoder::with_capacity(24);
        wire::encode_destroy_ring_mesa(&mut enc, self.ring_id);
        match self.transport.submit_3d_sync(self.ctx_id, enc.as_bytes()) {
            Ok(()) => {}
            Err(_teardown_err) => {
                VENUS_NONFATAL_TEARDOWN_NOTES.fetch_add(1, Ordering::Relaxed);
            }
        }
        let st = self.lock_state();
        st.upload_blob.release_now();
        st.reply_blob.release_now();
        st.ring_blob.release_now();
        drop(st);
        self.transport.destroy_ctx(self.ctx_id);
    }
}
