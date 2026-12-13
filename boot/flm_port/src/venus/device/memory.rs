//! `DEVICE_LOCAL` VRAM and coherent SHM BAR slab allocator, reusable transfer staging buffer,
//! and [`VenusBuffer`] (`impl DeviceBuffer`) for [`super::HrosVenusDevice`].
//!
//! On discrete GPUs (such as AMD Radeon Pro W6400), non-`host_visible` buffers (model weights,
//! KV-cache, and compute activations) allocate directly in pure `VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT`
//! VRAM without consuming any VirtIO-GPU PCI SHM BAR (`MAP_BLOB`) aperture, streaming host uploads
//! and readbacks in `4 MiB` chunks through a reusable `HOST_VISIBLE | HOST_COHERENT` SHM staging
//! buffer via `vkCmdCopyBuffer`.

use core::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use gpu_compute::{BufferHandle, DeviceBuffer, DeviceError};

use super::{
    super::{
        ring::OwnedMappedBlob,
        wire::{
            self, VK_ACCESS_HOST_READ_BIT, VK_ACCESS_HOST_WRITE_BIT,
            VK_ACCESS_INDIRECT_COMMAND_READ_BIT, VK_ACCESS_SHADER_READ_BIT,
            VK_ACCESS_SHADER_WRITE_BIT, VK_ACCESS_TRANSFER_READ_BIT, VK_ACCESS_TRANSFER_WRITE_BIT,
            VK_ACCESS_UNIFORM_READ_BIT, VK_BUFFER_USAGE_TRANSFER_DST_BIT,
            VK_BUFFER_USAGE_TRANSFER_SRC_BIT, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT,
            VK_PIPELINE_STAGE_HOST_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT, VnEncoder,
        },
    },
    DESCRIPTOR_POOL_MAX_SETS, PooledCmdSlot, VenusCore, record_teardown_result,
};

#[derive(Debug, Clone, Copy)]
pub(crate) struct DescriptorPoolSlab {
    pub pool_id: u64,
    pub in_flight_sets: u32,
    pub max_sets: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AllocatedDescSet {
    pub pool_id: u64,
    pub set_id: u64,
}

impl VenusCore {
    pub(crate) fn acquire_descriptor_pool_slot(&self) -> Result<u64, DeviceError> {
        let mut pools = match self.desc_pools.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        for slab in pools.iter_mut() {
            if slab.in_flight_sets < slab.max_sets {
                slab.in_flight_sets += 1;
                return Ok(slab.pool_id);
            }
        }
        let fresh_pool_id = self.ring.alloc_object_id();
        let mut enc = VnEncoder::with_capacity(96);
        wire::encode_create_descriptor_pool(
            &mut enc,
            self.device_id,
            DESCRIPTOR_POOL_MAX_SETS,
            fresh_pool_id,
        );
        self.ring
            .call_sync(enc.as_bytes(), |dec| {
                dec.expect_cmd_vk_ok(wire::CMD_CREATE_DESCRIPTOR_POOL, "vkCreateDescriptorPool")
            })
            .map_err(|e| DeviceError::Backend {
                message: format!("failed growing VkDescriptorPool slab: {e}"),
            })?;
        pools.push(DescriptorPoolSlab {
            pool_id: fresh_pool_id,
            in_flight_sets: 1,
            max_sets: DESCRIPTOR_POOL_MAX_SETS,
        });
        Ok(fresh_pool_id)
    }

    pub(crate) fn release_descriptor_pool_counts(&self, released: &[AllocatedDescSet]) {
        if released.is_empty() {
            return;
        }
        let mut pools = match self.desc_pools.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        for item in released {
            if let Some(slab) = pools.iter_mut().find(|s| s.pool_id == item.pool_id) {
                slab.in_flight_sets = slab.in_flight_sets.saturating_sub(1);
            }
        }
    }
}

pub(crate) const SHM_ARENA_SLAB_BYTES: usize = 16 * 1024 * 1024;
pub(crate) const SHM_SUBALLOC_THRESHOLD: usize = 4 * 1024 * 1024;
pub(crate) const VRAM_ARENA_SLAB_BYTES: usize = 64 * 1024 * 1024;
pub(crate) const VRAM_SUBALLOC_THRESHOLD: usize = 16 * 1024 * 1024;
pub(crate) const STAGING_BUFFER_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FreeSpan {
    pub offset: usize,
    pub len: usize,
}

#[derive(Debug)]
pub(crate) struct VenusArenaSlab {
    pub mem_id: u64,
    pub mem_type_idx: u32,
    pub capacity_bytes: usize,
    pub blob: Option<OwnedMappedBlob>,
    pub used: usize,
    pub free_spans: Vec<FreeSpan>,
}

impl VenusArenaSlab {
    #[must_use]
    pub(crate) const fn is_host_mapped(&self) -> bool {
        self.blob.is_some()
    }

    #[must_use]
    pub(crate) fn base_user_va(&self) -> Option<u64> {
        self.blob.as_ref().map(OwnedMappedBlob::user_va)
    }

    pub(crate) fn release_host_blob_now(&self) {
        if let Some(blob) = &self.blob {
            blob.release_now();
        }
    }

    pub(crate) fn alloc_aligned(&mut self, need: usize, align: usize) -> Option<usize> {
        let mut best_idx: Option<usize> = None;
        let mut best_aligned_off = 0usize;
        let mut best_span_len = usize::MAX;
        for (i, span) in self.free_spans.iter().enumerate() {
            let aligned_off = (span.offset + align - 1) & !(align - 1);
            let pad = aligned_off - span.offset;
            if span.len >= pad.saturating_add(need) && span.len < best_span_len {
                best_idx = Some(i);
                best_aligned_off = aligned_off;
                best_span_len = span.len;
            }
        }
        if let Some(idx) = best_idx {
            let span = self.free_spans.remove(idx);
            let pad = best_aligned_off - span.offset;
            let tail_off = best_aligned_off + need;
            let tail_len = (span.offset + span.len).saturating_sub(tail_off);
            let mut insert_at = idx;
            if pad > 0 {
                self.free_spans.insert(
                    insert_at,
                    FreeSpan {
                        offset: span.offset,
                        len: pad,
                    },
                );
                insert_at += 1;
            }
            if tail_len > 0 {
                self.free_spans.insert(
                    insert_at,
                    FreeSpan {
                        offset: tail_off,
                        len: tail_len,
                    },
                );
            }
            return Some(best_aligned_off);
        }
        let aligned_off = (self.used + align - 1) & !(align - 1);
        let end = aligned_off.checked_add(need)?;
        if end <= self.capacity_bytes {
            let pad = aligned_off - self.used;
            if pad > 0 {
                self.free_spans.push(FreeSpan {
                    offset: self.used,
                    len: pad,
                });
            }
            self.used = end;
            Some(aligned_off)
        } else {
            None
        }
    }

    pub(crate) fn free_span(&mut self, offset: usize, len: usize) {
        if len == 0 {
            return;
        }
        let pos = self.free_spans.partition_point(|s| s.offset < offset);
        self.free_spans.insert(pos, FreeSpan { offset, len });
        if pos + 1 < self.free_spans.len()
            && self.free_spans[pos].offset + self.free_spans[pos].len
                == self.free_spans[pos + 1].offset
        {
            self.free_spans[pos].len += self.free_spans[pos + 1].len;
            self.free_spans.remove(pos + 1);
        }
        if pos > 0
            && self.free_spans[pos - 1].offset + self.free_spans[pos - 1].len
                == self.free_spans[pos].offset
        {
            self.free_spans[pos - 1].len += self.free_spans[pos].len;
            self.free_spans.remove(pos);
        }
        while let Some(last) = self.free_spans.last() {
            if last.offset + last.len == self.used {
                self.used = last.offset;
                self.free_spans.pop();
            } else {
                break;
            }
        }
    }
}

/// Reusable `4 MiB` coherent SHM-mapped `VkBuffer` for staging uploads/downloads to `DEVICE_LOCAL` VRAM.
#[derive(Debug)]
pub(crate) struct StagingBuffer {
    pub buf_id: u64,
    pub slab: VenusArenaSlab,
    pub mapped_va: u64,
    pub cap_bytes: usize,
}

impl VenusCore {
    pub(crate) fn ensure_staging_locked<'a>(
        &self,
        guard: &'a mut Option<StagingBuffer>,
    ) -> Result<&'a mut StagingBuffer, DeviceError> {
        if guard.is_none() {
            let usage = VK_BUFFER_USAGE_TRANSFER_SRC_BIT | VK_BUFFER_USAGE_TRANSFER_DST_BIT;
            let buf_id = self.ring.alloc_object_id();
            let mut enc = VnEncoder::with_capacity(96);
            wire::encode_create_buffer(
                &mut enc,
                self.device_id,
                STAGING_BUFFER_BYTES as u64,
                usage,
                buf_id,
            );
            self.ring
                .call_sync(enc.as_bytes(), |dec| {
                    dec.expect_cmd_vk_ok(wire::CMD_CREATE_BUFFER, "vkCreateBuffer(staging)")
                })
                .map_err(|e| DeviceError::AllocationFailed {
                    size_bytes: STAGING_BUFFER_BYTES as u64,
                    reason: e.to_string(),
                })?;

            enc.clear();
            wire::encode_get_buffer_memory_requirements(&mut enc, self.device_id, buf_id);
            let reqs = match self
                .ring
                .call_sync(enc.as_bytes(), wire::decode_get_buffer_memory_requirements)
            {
                Ok(r) => r,
                Err(e) => {
                    let mut clean = VnEncoder::with_capacity(32);
                    wire::encode_destroy_buffer(&mut clean, self.device_id, buf_id);
                    record_teardown_result(self.ring.submit_async(clean.as_bytes()));
                    return Err(DeviceError::AllocationFailed {
                        size_bytes: STAGING_BUFFER_BYTES as u64,
                        reason: e.to_string(),
                    });
                }
            };
            let Some(mem_type_idx) = self.find_coherent_memory_type(reqs.memory_type_bits) else {
                let mut clean = VnEncoder::with_capacity(32);
                wire::encode_destroy_buffer(&mut clean, self.device_id, buf_id);
                record_teardown_result(self.ring.submit_async(clean.as_bytes()));
                return Err(DeviceError::AllocationFailed {
                    size_bytes: STAGING_BUFFER_BYTES as u64,
                    reason: format!(
                        "no HOST_VISIBLE|HOST_COHERENT staging memory in mask {:#x}",
                        reqs.memory_type_bits
                    ),
                });
            };
            let need = (reqs.size as usize).max(STAGING_BUFFER_BYTES);
            let slab = match self.allocate_raw_slab(mem_type_idx, need, true) {
                Ok(s) => s,
                Err(err) => {
                    let mut clean = VnEncoder::with_capacity(32);
                    wire::encode_destroy_buffer(&mut clean, self.device_id, buf_id);
                    record_teardown_result(self.ring.submit_async(clean.as_bytes()));
                    return Err(err);
                }
            };
            let Some(mapped_va) = slab.base_user_va() else {
                slab.release_host_blob_now();
                let mut clean = VnEncoder::with_capacity(64);
                wire::encode_destroy_buffer(&mut clean, self.device_id, buf_id);
                wire::encode_free_memory(&mut clean, self.device_id, slab.mem_id);
                record_teardown_result(self.ring.submit_async(clean.as_bytes()));
                return Err(DeviceError::AllocationFailed {
                    size_bytes: STAGING_BUFFER_BYTES as u64,
                    reason: "staging slab missing mapped user_va".to_owned(),
                });
            };

            enc.clear();
            wire::encode_bind_buffer_memory(&mut enc, self.device_id, buf_id, slab.mem_id, 0);
            if let Err(e) = self.ring.call_sync(enc.as_bytes(), |dec| {
                dec.expect_cmd_vk_ok(wire::CMD_BIND_BUFFER_MEMORY, "vkBindBufferMemory(staging)")
            }) {
                slab.release_host_blob_now();
                let mut clean = VnEncoder::with_capacity(64);
                wire::encode_destroy_buffer(&mut clean, self.device_id, buf_id);
                wire::encode_free_memory(&mut clean, self.device_id, slab.mem_id);
                record_teardown_result(self.ring.submit_async(clean.as_bytes()));
                return Err(DeviceError::AllocationFailed {
                    size_bytes: STAGING_BUFFER_BYTES as u64,
                    reason: e.to_string(),
                });
            }

            *guard = Some(StagingBuffer {
                buf_id,
                slab,
                mapped_va,
                cap_bytes: STAGING_BUFFER_BYTES,
            });
        }
        match guard.as_mut() {
            Some(st) => Ok(st),
            None => Err(DeviceError::Backend {
                message: "staging buffer initialization unreachable state".to_owned(),
            }),
        }
    }

    fn run_blocking_copy(
        &self,
        src_buf_id: u64,
        src_offset: u64,
        dst_buf_id: u64,
        dst_offset: u64,
        byte_len: u64,
        is_upload: bool,
    ) -> Result<(), DeviceError> {
        let mut enc = VnEncoder::with_capacity(256);
        let (cmd_buf_id, fence_id) = match self.acquire_cmd_slot() {
            Some(slot) => {
                wire::encode_reset_command_buffer(&mut enc, slot.cmd_buf_id);
                wire::encode_reset_fences(&mut enc, self.device_id, slot.fence_id);
                (slot.cmd_buf_id, slot.fence_id)
            }
            None => {
                let cb = self.ring.alloc_object_id();
                let f = self.ring.alloc_object_id();
                wire::encode_allocate_command_buffer(
                    &mut enc,
                    self.device_id,
                    self.cmd_pool_id,
                    cb,
                );
                wire::encode_create_fence(&mut enc, self.device_id, f);
                (cb, f)
            }
        };
        wire::encode_begin_command_buffer(&mut enc, cmd_buf_id);
        if is_upload {
            wire::encode_cmd_memory_barrier(
                &mut enc,
                cmd_buf_id,
                VK_PIPELINE_STAGE_HOST_BIT,
                VK_PIPELINE_STAGE_TRANSFER_BIT,
                VK_ACCESS_HOST_WRITE_BIT,
                VK_ACCESS_TRANSFER_READ_BIT,
            );
        } else {
            wire::encode_cmd_memory_barrier(
                &mut enc,
                cmd_buf_id,
                VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT | VK_PIPELINE_STAGE_TRANSFER_BIT,
                VK_PIPELINE_STAGE_TRANSFER_BIT,
                VK_ACCESS_SHADER_WRITE_BIT | VK_ACCESS_TRANSFER_WRITE_BIT,
                VK_ACCESS_TRANSFER_READ_BIT,
            );
        }
        wire::encode_cmd_copy_buffer(
            &mut enc, cmd_buf_id, src_buf_id, src_offset, dst_buf_id, dst_offset, byte_len,
        );
        if is_upload {
            wire::encode_cmd_memory_barrier(
                &mut enc,
                cmd_buf_id,
                VK_PIPELINE_STAGE_TRANSFER_BIT,
                VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT | VK_PIPELINE_STAGE_TRANSFER_BIT,
                VK_ACCESS_TRANSFER_WRITE_BIT,
                VK_ACCESS_SHADER_READ_BIT
                    | VK_ACCESS_SHADER_WRITE_BIT
                    | VK_ACCESS_UNIFORM_READ_BIT
                    | VK_ACCESS_INDIRECT_COMMAND_READ_BIT
                    | VK_ACCESS_TRANSFER_READ_BIT,
            );
        } else {
            wire::encode_cmd_memory_barrier(
                &mut enc,
                cmd_buf_id,
                VK_PIPELINE_STAGE_TRANSFER_BIT,
                VK_PIPELINE_STAGE_HOST_BIT,
                VK_ACCESS_TRANSFER_WRITE_BIT,
                VK_ACCESS_HOST_READ_BIT,
            );
        }
        wire::encode_end_command_buffer(&mut enc, cmd_buf_id);
        self.ring
            .submit_async(enc.as_bytes())
            .map_err(|e| DeviceError::ExecutionFailed {
                reason: e.to_string(),
            })?;

        let mut sub_enc = VnEncoder::with_capacity(96);
        wire::encode_queue_submit(&mut sub_enc, self.queue_id, cmd_buf_id, fence_id);
        self.ring
            .call_sync(sub_enc.as_bytes(), |dec| {
                dec.expect_cmd_vk_ok(wire::CMD_QUEUE_SUBMIT, "vkQueueSubmit(staging)")
            })
            .map_err(|e| DeviceError::ExecutionFailed {
                reason: e.to_string(),
            })?;
        self.wait_fence_blocking(fence_id)?;
        if !self.release_cmd_slot(PooledCmdSlot {
            cmd_buf_id,
            fence_id,
        }) {
            let mut clean = VnEncoder::with_capacity(64);
            wire::encode_free_command_buffer(
                &mut clean,
                self.device_id,
                self.cmd_pool_id,
                cmd_buf_id,
            );
            wire::encode_destroy_fence(&mut clean, self.device_id, fence_id);
            record_teardown_result(self.ring.submit_async(clean.as_bytes()));
        }
        Ok(())
    }

    pub(crate) fn stage_upload(
        &self,
        dst_buf_id: u64,
        dst_offset: u64,
        data: &[u8],
    ) -> Result<(), DeviceError> {
        let mut guard = match self.staging.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let (staging_buf_id, staging_va, cap) = {
            let st = self.ensure_staging_locked(&mut guard)?;
            (st.buf_id, st.mapped_va, st.cap_bytes)
        };
        let mut done = 0usize;
        while done < data.len() {
            let chunk_len = (data.len() - done).min(cap);
            let dst_ptr = staging_va as usize as *mut u8;
            // SAFETY: `[staging_va, staging_va + cap)` is exclusively locked by `self.staging`.
            unsafe {
                core::ptr::copy_nonoverlapping(data[done..].as_ptr(), dst_ptr, chunk_len);
            }
            core::sync::atomic::fence(Ordering::Release);
            self.run_blocking_copy(
                staging_buf_id,
                0,
                dst_buf_id,
                dst_offset + (done as u64),
                chunk_len as u64,
                true,
            )?;
            done += chunk_len;
        }
        Ok(())
    }

    pub(crate) fn stage_download(
        &self,
        src_buf_id: u64,
        src_offset: u64,
        out: &mut [u8],
    ) -> Result<(), DeviceError> {
        let mut guard = match self.staging.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let (staging_buf_id, staging_va, cap) = {
            let st = self.ensure_staging_locked(&mut guard)?;
            (st.buf_id, st.mapped_va, st.cap_bytes)
        };
        let mut done = 0usize;
        while done < out.len() {
            let chunk_len = (out.len() - done).min(cap);
            self.run_blocking_copy(
                src_buf_id,
                src_offset + (done as u64),
                staging_buf_id,
                0,
                chunk_len as u64,
                false,
            )?;
            core::sync::atomic::fence(Ordering::Acquire);
            let src_ptr = staging_va as usize as *const u8;
            // SAFETY: `[staging_va, staging_va + cap)` is exclusively locked and fence-retired.
            unsafe {
                core::ptr::copy_nonoverlapping(src_ptr, out[done..].as_mut_ptr(), chunk_len);
            }
            done += chunk_len;
        }
        Ok(())
    }
}

#[derive(Debug)]
pub(crate) struct VenusBufferOwner {
    pub core: Arc<VenusCore>,
    pub buf_id: u64,
    pub alloc_bytes: usize,
    pub slab: Arc<Mutex<VenusArenaSlab>>,
    pub slab_offset: usize,
    pub dedicated: bool,
}

impl Drop for VenusBufferOwner {
    fn drop(&mut self) {
        let mut enc = VnEncoder::with_capacity(64);
        wire::encode_destroy_buffer(&mut enc, self.core.device_id, self.buf_id);
        if self.dedicated {
            let slab_guard = match self.slab.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            slab_guard.release_host_blob_now();
            wire::encode_free_memory(&mut enc, self.core.device_id, slab_guard.mem_id);
        } else {
            let mut slab_guard = match self.slab.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            slab_guard.free_span(self.slab_offset, self.alloc_bytes);
        }
        record_teardown_result(self.core.ring.submit_async(enc.as_bytes()));
    }
}

/// `VkBuffer` backed by either unmapped `DEVICE_LOCAL` VRAM (staged over SHM) or a coherent
/// SHM-mapped `HOST_VISIBLE` slab on HR-OS VirtIO-GPU Venus.
#[derive(Debug)]
pub struct VenusBuffer {
    pub(crate) core: Arc<VenusCore>,
    pub(crate) buf_id: u64,
    pub(crate) size_bytes: u64,
    pub(crate) slab_offset: usize,
    pub(crate) mapped_va: Option<u64>,
    pub(crate) owner: Option<Arc<VenusBufferOwner>>,
}

impl VenusBuffer {
    fn sync_pending_gpu_work(&self) -> Result<(), DeviceError> {
        let pending = match self.core.last_submitted_fence.lock() {
            Ok(g) => *g,
            Err(p) => *p.into_inner(),
        };
        if let Some(fence_id) = pending {
            self.core.wait_fence_blocking(fence_id)?;
        }
        Ok(())
    }
}

impl DeviceBuffer for VenusBuffer {
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }

    fn handle(&self) -> BufferHandle {
        BufferHandle(self.buf_id)
    }

    fn size_bytes(&self) -> u64 {
        self.size_bytes
    }

    fn write_bytes(&self, offset: u64, data: &[u8]) -> Result<(), DeviceError> {
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or(DeviceError::OutOfBounds {
                offset,
                size: data.len() as u64,
                buffer_size: self.size_bytes,
            })?;
        if end > self.size_bytes {
            return Err(DeviceError::OutOfBounds {
                offset,
                size: data.len() as u64,
                buffer_size: self.size_bytes,
            });
        }
        if data.is_empty() {
            return Ok(());
        }
        if let Some(base_va) = self.mapped_va {
            self.sync_pending_gpu_work()?;
            let dst = (base_va + offset) as usize as *mut u8;
            // SAFETY: `[base_va, base_va + size_bytes)` is a live writable coherent SHM BAR VMA.
            unsafe {
                core::ptr::copy_nonoverlapping(data.as_ptr(), dst, data.len());
            }
            core::sync::atomic::fence(Ordering::Release);
            Ok(())
        } else {
            self.sync_pending_gpu_work()?;
            self.core.stage_upload(self.buf_id, offset, data)
        }
    }

    fn read_bytes(&self, offset: u64, out: &mut [u8]) -> Result<(), DeviceError> {
        let end = offset
            .checked_add(out.len() as u64)
            .ok_or(DeviceError::OutOfBounds {
                offset,
                size: out.len() as u64,
                buffer_size: self.size_bytes,
            })?;
        if end > self.size_bytes {
            return Err(DeviceError::OutOfBounds {
                offset,
                size: out.len() as u64,
                buffer_size: self.size_bytes,
            });
        }
        if out.is_empty() {
            return Ok(());
        }
        self.sync_pending_gpu_work()?;
        if let Some(base_va) = self.mapped_va {
            core::sync::atomic::fence(Ordering::Acquire);
            let src = (base_va + offset) as usize as *const u8;
            // SAFETY: `[base_va, base_va + size_bytes)` is a live readable coherent SHM BAR VMA.
            unsafe {
                core::ptr::copy_nonoverlapping(src, out.as_mut_ptr(), out.len());
            }
            Ok(())
        } else {
            self.core.stage_download(self.buf_id, offset, out)
        }
    }

    fn host_ptr(&self, offset: u64) -> Option<*mut u8> {
        let base_va = self.mapped_va?;
        if offset > self.size_bytes {
            None
        } else {
            Some((base_va + offset) as usize as *mut u8)
        }
    }

    fn suballocation_offset_bytes(&self) -> u64 {
        self.slab_offset as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arena_slab_coalesces_adjacent_and_trailing_spans() {
        let mut slab = VenusArenaSlab {
            mem_id: 1,
            mem_type_idx: 0,
            capacity_bytes: 4096,
            blob: None,
            used: 0,
            free_spans: Vec::new(),
        };
        assert!(!slab.is_host_mapped());
        assert_eq!(slab.alloc_aligned(512, 256), Some(0));
        assert_eq!(slab.alloc_aligned(512, 256), Some(512));
        assert_eq!(slab.alloc_aligned(512, 256), Some(1024));
        assert_eq!(slab.used, 1536);

        slab.free_span(0, 512);
        slab.free_span(512, 512);
        assert_eq!(
            slab.free_spans,
            vec![FreeSpan {
                offset: 0,
                len: 1024
            }]
        );
        assert_eq!(slab.alloc_aligned(768, 256), Some(0));

        slab.free_span(0, 768);
        slab.free_span(1024, 512);
        assert_eq!(slab.used, 0);
        assert!(slab.free_spans.is_empty());
    }
}
