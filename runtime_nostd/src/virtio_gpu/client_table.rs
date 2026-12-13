//! Microkernel per-PID GPU context and resource ownership table with strict quota enforcement
//! and deterministic teardown on Ring-3 process exit or fault.

use alloc::vec::Vec;

use libhr_common::syscall::{EACCES, EINVAL, ENOENT, ENOMEM};

/// Reserved kernel-owned resource/context IDs (never assignable to unprivileged Ring-3 clients).
pub(crate) const KERNEL_SCANOUT_FRONT_RES_ID: u32 = 1;
pub(crate) const KERNEL_SCANOUT_BACK_RES_ID: u32 = 2;
pub(crate) const KERNEL_SELFTEST_CTX_ID: u32 = 1;
pub(crate) const KERNEL_SELFTEST_RT_RES_ID: u32 = 4;
pub(crate) const KERNEL_SELFTEST_VBO_RES_ID: u32 = 5;

const FIRST_CLIENT_CTX_ID: u32 = 16;
const FIRST_CLIENT_RES_ID: u32 = 16;

pub(crate) const MAX_GPU_CONTEXTS_PER_PID: usize = 8;
pub(crate) const MAX_GPU_RESOURCES_PER_PID: usize = 256;
pub(crate) const MAX_TOTAL_GPU_CONTEXTS: usize = 64;
pub(crate) const MAX_TOTAL_GPU_RESOURCES: usize = 512;
pub(crate) const MAX_GPU_PINNED_BYTES_PER_PID: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone)]
pub(crate) struct GpuContextEntry {
    pub ctx_id: u32,
    pub owner_pid: u64,
    pub capset_id: u32,
}

#[derive(Debug, Clone)]
pub(crate) struct GpuResourceEntry {
    pub res_id: u32,
    pub owner_pid: u64,
    pub attached_ctx_id: Option<u32>,
    pub kind: u32,
    pub width: u32,
    pub height: u32,
    pub depth: u32,
    pub byte_len: usize,
    pub has_backing: bool,
    pub pinned_frames: Vec<u64>,
}

/// Tracks all Ring-3 client GPU contexts and DMA-pinned resources isolated strictly by `owner_pid`.
#[derive(Debug)]
pub(crate) struct GpuClientTable {
    next_ctx_id: u32,
    next_res_id: u32,
    contexts: Vec<GpuContextEntry>,
    resources: Vec<GpuResourceEntry>,
}

impl Default for GpuClientTable {
    fn default() -> Self {
        Self::new()
    }
}

impl GpuClientTable {
    pub(crate) const fn new() -> Self {
        Self {
            next_ctx_id: FIRST_CLIENT_CTX_ID,
            next_res_id: FIRST_CLIENT_RES_ID,
            contexts: Vec::new(),
            resources: Vec::new(),
        }
    }

    pub(crate) fn reserve_context_id(&mut self, pid: u64) -> Result<u32, i64> {
        if pid == 0 {
            return Err(-EINVAL);
        }
        if self.contexts.len() >= MAX_TOTAL_GPU_CONTEXTS {
            return Err(-ENOMEM);
        }
        let pid_count = self.contexts.iter().filter(|c| c.owner_pid == pid).count();
        if pid_count >= MAX_GPU_CONTEXTS_PER_PID {
            return Err(-ENOMEM);
        }
        let id = self.next_ctx_id;
        self.next_ctx_id = self.next_ctx_id.checked_add(1).ok_or(-ENOMEM)?;
        Ok(id)
    }

    pub(crate) fn insert_context(&mut self, entry: GpuContextEntry) {
        self.contexts.push(entry);
    }

    pub(crate) fn check_resource_quota(&self, pid: u64, byte_len: usize) -> Result<(), i64> {
        if pid == 0 {
            return Err(-EINVAL);
        }
        if self.resources.len() >= MAX_TOTAL_GPU_RESOURCES {
            return Err(-ENOMEM);
        }
        let mut pid_count = 0usize;
        let mut pid_bytes = 0usize;
        for r in &self.resources {
            if r.owner_pid == pid {
                pid_count += 1;
                if !r.pinned_frames.is_empty() {
                    pid_bytes = pid_bytes.saturating_add(r.byte_len);
                }
            }
        }
        if pid_count >= MAX_GPU_RESOURCES_PER_PID {
            return Err(-ENOMEM);
        }
        if pid_bytes
            .checked_add(byte_len)
            .is_none_or(|total| total > MAX_GPU_PINNED_BYTES_PER_PID)
        {
            return Err(-ENOMEM);
        }
        Ok(())
    }

    pub(crate) fn alloc_resource_id(&mut self) -> Result<u32, i64> {
        let id = self.next_res_id;
        self.next_res_id = self.next_res_id.checked_add(1).ok_or(-ENOMEM)?;
        Ok(id)
    }

    pub(crate) fn insert_resource(&mut self, entry: GpuResourceEntry) {
        self.resources.push(entry);
    }

    pub(crate) fn verify_context_owner(
        &self,
        pid: u64,
        ctx_id: u32,
    ) -> Result<&GpuContextEntry, i64> {
        let Some(entry) = self.contexts.iter().find(|c| c.ctx_id == ctx_id) else {
            return Err(-ENOENT);
        };
        if entry.owner_pid != pid {
            return Err(-EACCES);
        }
        Ok(entry)
    }

    pub(crate) fn verify_resource_owner(
        &self,
        pid: u64,
        res_id: u32,
    ) -> Result<&GpuResourceEntry, i64> {
        let Some(entry) = self.resources.iter().find(|r| r.res_id == res_id) else {
            return Err(-ENOENT);
        };
        if entry.owner_pid != pid {
            return Err(-EACCES);
        }
        Ok(entry)
    }

    pub(crate) fn remove_resource(
        &mut self,
        pid: u64,
        res_id: u32,
    ) -> Result<GpuResourceEntry, i64> {
        let Some(pos) = self.resources.iter().position(|r| r.res_id == res_id) else {
            return Err(-ENOENT);
        };
        if self.resources[pos].owner_pid != pid {
            return Err(-EACCES);
        }
        Ok(self.resources.swap_remove(pos))
    }

    pub(crate) fn remove_context(
        &mut self,
        pid: u64,
        ctx_id: u32,
    ) -> Result<(GpuContextEntry, Vec<u32>), i64> {
        let Some(pos) = self.contexts.iter().position(|c| c.ctx_id == ctx_id) else {
            return Err(-ENOENT);
        };
        if self.contexts[pos].owner_pid != pid {
            return Err(-EACCES);
        }
        let ctx = self.contexts.swap_remove(pos);
        let mut detached_res_ids = Vec::new();
        for r in &mut self.resources {
            if r.owner_pid == pid && r.attached_ctx_id == Some(ctx_id) {
                r.attached_ctx_id = None;
                detached_res_ids.push(r.res_id);
            }
        }
        Ok((ctx, detached_res_ids))
    }

    pub(crate) fn take_pid_objects(&mut self, pid: u64) -> (Vec<GpuResourceEntry>, Vec<u32>) {
        let mut owned_res = Vec::new();
        let mut idx = 0usize;
        while idx < self.resources.len() {
            if self.resources[idx].owner_pid == pid {
                owned_res.push(self.resources.swap_remove(idx));
            } else {
                idx += 1;
            }
        }
        let mut owned_ctx = Vec::new();
        idx = 0;
        while idx < self.contexts.len() {
            if self.contexts[idx].owner_pid == pid {
                owned_ctx.push(self.contexts.swap_remove(idx).ctx_id);
            } else {
                idx += 1;
            }
        }
        (owned_res, owned_ctx)
    }

    pub(crate) fn context_count(&self) -> usize {
        self.contexts.len()
    }

    pub(crate) fn resource_count(&self) -> usize {
        self.resources.len()
    }
}
