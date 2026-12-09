//! Lockless io_uring Asynchronous I/O Engine (MK-09 & M2).

use core::sync::atomic::{AtomicU32, Ordering};

pub use libhr_common::{
    ioring::{
        IoUringCqe, IoUringSqe, IORING_CQE_F_BUFFER, IORING_CQE_F_MORE, IORING_ENTER_GETEVENTS,
        IORING_OP_BLK_READ, IORING_OP_BLK_WRITE, IORING_OP_COMPOSITE_BLIT, IORING_OP_FSYNC,
        IORING_OP_IRQ_WAIT, IORING_OP_NET_RECV, IORING_OP_NET_SEND, IORING_OP_NOP, IORING_OP_POLL,
        IORING_OP_READ, IORING_OP_VMO_LOAN, IORING_OP_VMO_MAP, IORING_OP_VMO_RECLAIM,
        IORING_OP_WRITE, IORING_REGISTER_BUFFERS, IORING_REGISTER_IRQ, IORING_SETUP_COALESCE,
        IORING_SETUP_IOPOLL, IORING_SETUP_MPSC, IORING_SETUP_SQPOLL, IORING_UNREGISTER_BUFFERS,
    },
    kernel_layout::{
        MEM_IORING_BUF_COUNT, MEM_IORING_BUF_TABLE, MEM_IORING_CQ_TABLE, MEM_IORING_FENCE_WORD,
        MEM_IORING_SQ_TABLE,
    },
};

use crate::syscall::{
    syscall2, syscall3, syscall4, SYS_IORING_ENTER, SYS_IORING_REGISTER, SYS_IORING_SETUP,
};

/// Safe user-space abstraction for an io_uring instance.
pub struct IoUring {
    ring_id: u32,
    capacity: u32,
    sq_head: *const AtomicU32,
    sq_tail: *const AtomicU32,
    sq_entries: *mut IoUringSqe,
    cq_head: *const AtomicU32,
    cq_tail: *const AtomicU32,
    cq_entries: *const IoUringCqe,
}

unsafe impl Send for IoUring {}
unsafe impl Sync for IoUring {}

impl IoUring {
    /// Setup a new io_uring instance with `entries` queue depth.
    pub fn new(entries: u32, flags: u32) -> Result<Self, i64> {
        let ring_id = unsafe { syscall2(SYS_IORING_SETUP, entries as i64, flags as i64) };
        if ring_id < 0 {
            return Err(ring_id);
        }
        let ring_id = ring_id as u32;
        let slot = (ring_id.wrapping_sub(100)) as usize % 16;

        let sq_desc = MEM_IORING_SQ_TABLE + slot * 64;
        let cq_desc = MEM_IORING_CQ_TABLE + slot * 64;

        let cap = unsafe { *((sq_desc + 8) as *const u32) };
        if cap == 0 {
            return Err(-22); // EINVAL
        }
        let sq_buf = unsafe { *((sq_desc + 24) as *const u64) as *mut IoUringSqe };
        let cq_buf = unsafe { *((cq_desc + 24) as *const u64) as *const IoUringCqe };

        let sq_head = (sq_desc + 12) as *const AtomicU32;
        let sq_tail = (sq_desc + 16) as *const AtomicU32;
        let cq_head = (cq_desc + 12) as *const AtomicU32;
        let cq_tail = (cq_desc + 16) as *const AtomicU32;

        Ok(Self {
            ring_id,
            capacity: cap,
            sq_head,
            sq_tail,
            sq_entries: sq_buf,
            cq_head,
            cq_tail,
            cq_entries: cq_buf,
        })
    }

    /// Return the ring identifier.
    #[inline]
    pub const fn ring_id(&self) -> u32 {
        self.ring_id
    }

    /// Return the ring queue capacity.
    #[inline]
    pub const fn capacity(&self) -> u32 {
        self.capacity
    }

    /// Push an SQE into the Submission Queue.
    pub fn push_sqe(&mut self, sqe: IoUringSqe) -> Result<(), i64> {
        if self.capacity == 0 {
            return Err(-22); // EINVAL
        }
        let tail = unsafe { (*self.sq_tail).load(Ordering::Relaxed) };
        let head = unsafe { (*self.sq_head).load(Ordering::Acquire) };

        if tail.wrapping_sub(head) >= self.capacity {
            return Err(-12); // ENOMEM / EBUSY full
        }

        let idx = (tail % self.capacity) as usize;
        unsafe {
            let dest = self.sq_entries.add(idx);
            core::ptr::write_volatile(dest, sqe);
            (*self.sq_tail).store(tail.wrapping_add(1), Ordering::Release);
        }
        Ok(())
    }

    /// Submit pending SQEs to the kernel.
    pub fn submit(&mut self) -> Result<usize, i64> {
        let tail = unsafe { (*self.sq_tail).load(Ordering::Relaxed) };
        let head = unsafe { (*self.sq_head).load(Ordering::Relaxed) };
        let to_submit = tail.wrapping_sub(head);
        if to_submit == 0 {
            return Ok(0);
        }
        let res = unsafe {
            syscall4(
                SYS_IORING_ENTER,
                self.ring_id as i64,
                to_submit as i64,
                0,
                0,
            )
        };
        if res < 0 {
            Err(res)
        } else {
            Ok(res as usize)
        }
    }

    /// Submit pending SQEs and wait for at least `min_complete` completions.
    pub fn submit_and_wait(&mut self, min_complete: u32) -> Result<usize, i64> {
        let tail = unsafe { (*self.sq_tail).load(Ordering::Relaxed) };
        let head = unsafe { (*self.sq_head).load(Ordering::Relaxed) };
        let to_submit = tail.wrapping_sub(head);

        let res = unsafe {
            syscall4(
                SYS_IORING_ENTER,
                self.ring_id as i64,
                to_submit as i64,
                min_complete as i64,
                1, // IORING_ENTER_GETEVENTS
            )
        };
        if res < 0 {
            Err(res)
        } else {
            Ok(res as usize)
        }
    }

    /// Peek for an available completion in the Completion Queue.
    pub fn peek_cqe(&self) -> Option<IoUringCqe> {
        if self.capacity == 0 {
            return None;
        }
        let tail = unsafe { (*self.cq_tail).load(Ordering::Acquire) };
        let head = unsafe { (*self.cq_head).load(Ordering::Relaxed) };

        if head == tail {
            None
        } else {
            let idx = (head % self.capacity) as usize;
            let cqe = unsafe { core::ptr::read_volatile(self.cq_entries.add(idx)) };
            Some(cqe)
        }
    }

    /// Advance CQ head past consumed completions.
    pub fn cq_advance(&self, count: u32) {
        let head = unsafe { (*self.cq_head).load(Ordering::Relaxed) };
        unsafe {
            (*self.cq_head).store(head.wrapping_add(count), Ordering::Release);
        }
    }

    /// Register a physical memory buffer for zero-copy operations.
    pub fn register_buffer(&self, phys_addr: u64, size: usize) -> Result<u32, i64> {
        let res = unsafe {
            syscall3(
                SYS_IORING_REGISTER,
                IORING_REGISTER_BUFFERS,
                phys_addr as i64,
                size as i64,
            )
        };
        if res <= 0 {
            Err(res)
        } else {
            Ok(res as u32)
        }
    }

    /// Unregister a pinned buffer.
    pub fn unregister_buffer(&self, buf_id: u32) -> Result<(), i64> {
        let res = unsafe {
            syscall3(
                SYS_IORING_REGISTER,
                IORING_UNREGISTER_BUFFERS,
                buf_id as i64,
                0,
            )
        };
        if res < 0 {
            Err(res)
        } else {
            Ok(())
        }
    }

    /// Bind a hardware IRQ to this ring for interrupt coalescing.
    pub fn register_irq(&self, irq_num: u32) -> Result<(), i64> {
        let res = unsafe {
            syscall3(
                SYS_IORING_REGISTER,
                IORING_REGISTER_IRQ,
                self.ring_id as i64,
                irq_num as i64,
            )
        };
        if res < 0 {
            Err(res)
        } else {
            Ok(())
        }
    }
}

// ── Raw C FFI Exports ─────────────────────────────────────────────────────────

/// Setup io_uring.
///
/// # Safety
/// Must be called in an HR-OS userspace context where `SYS_IORING_SETUP` is valid.
#[no_mangle]
pub unsafe extern "C" fn hr_user_ioring_setup(entries: i64, flags: i64) -> i64 {
    syscall2(SYS_IORING_SETUP, entries, flags)
}

/// Enter io_uring.
///
/// # Safety
/// `ring_id` must identify a valid io_uring instance and any queued SQEs must reference valid memory.
#[no_mangle]
pub unsafe extern "C" fn hr_user_ioring_enter(
    ring_id: i64,
    to_submit: i64,
    min_complete: i64,
    flags: i64,
) -> i64 {
    syscall4(SYS_IORING_ENTER, ring_id, to_submit, min_complete, flags)
}

/// Register io_uring buffers / IRQ.
///
/// # Safety
/// `arg1` and `arg2` must satisfy the memory/IRQ invariants of the given `IORING_REGISTER_*` `opcode`.
#[no_mangle]
pub unsafe extern "C" fn hr_user_ioring_register(opcode: i64, arg1: i64, arg2: i64) -> i64 {
    syscall3(SYS_IORING_REGISTER, opcode, arg1, arg2)
}
