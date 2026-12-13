//! `VenusKernel`, `VenusRecorder`, and `VenusSubmission` execution types for [`super::HrosVenusDevice`].

use std::sync::Arc;

use gpu_compute::{
    BufferRef, ComputeKernel, DeviceError, Dispatch, KernelId,
    layout::BindingType,
    recorder::{
        CommandRecorder, INDIRECT_DISPATCH_ALIGNMENT, INDIRECT_DISPATCH_ARGS_BYTES, Stage,
        Submission,
    },
    reflect::BindingInfo,
};

use super::{
    super::wire::{
        self, DescriptorBufferWrite, VK_ACCESS_HOST_READ_BIT, VK_ACCESS_HOST_WRITE_BIT,
        VK_ACCESS_INDIRECT_COMMAND_READ_BIT, VK_ACCESS_SHADER_READ_BIT, VK_ACCESS_SHADER_WRITE_BIT,
        VK_ACCESS_TRANSFER_READ_BIT, VK_ACCESS_TRANSFER_WRITE_BIT, VK_ACCESS_UNIFORM_READ_BIT,
        VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER,
        VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT, VK_PIPELINE_STAGE_HOST_BIT,
        VK_PIPELINE_STAGE_TRANSFER_BIT, VnEncoder,
    },
    AllocatedDescSet, PooledCmdSlot, VenusBuffer, VenusBufferOwner, VenusCore,
    record_teardown_result,
};

#[derive(Debug)]
pub(crate) struct VenusKernelOwner {
    core: Arc<VenusCore>,
    shader_id: u64,
    set_layout_id: u64,
    pipe_layout_id: u64,
    pipeline_id: u64,
}

impl Drop for VenusKernelOwner {
    fn drop(&mut self) {
        let mut enc = VnEncoder::with_capacity(128);
        wire::encode_destroy_pipeline(&mut enc, self.core.device_id, self.pipeline_id);
        wire::encode_destroy_pipeline_layout(&mut enc, self.core.device_id, self.pipe_layout_id);
        wire::encode_destroy_descriptor_set_layout(
            &mut enc,
            self.core.device_id,
            self.set_layout_id,
        );
        wire::encode_destroy_shader_module(&mut enc, self.core.device_id, self.shader_id);
        record_teardown_result(self.core.ring.submit_async(enc.as_bytes()));
    }
}

/// Compiled Vulkan compute pipeline over VirtIO-GPU Venus.
#[derive(Debug)]
pub struct VenusKernel {
    owner: Arc<VenusKernelOwner>,
    id: KernelId,
    binding_types: Vec<BindingType>,
    bindings_info: Vec<BindingInfo>,
    workgroup_size: [u32; 3],
    push_constant_size: u32,
}

pub(crate) struct VenusKernelCreateSpec<'a> {
    pub id: KernelId,
    pub entry_point: &'a str,
    pub spirv_words: &'a [u32],
    pub binding_types: &'a [BindingType],
    pub bindings_info: Vec<BindingInfo>,
    pub workgroup_size: [u32; 3],
    pub push_constant_size: u32,
}

impl VenusKernel {
    pub(crate) fn from_spirv(
        core: Arc<VenusCore>,
        spec: VenusKernelCreateSpec<'_>,
    ) -> Result<Arc<Self>, DeviceError> {
        let VenusKernelCreateSpec {
            id,
            entry_point,
            spirv_words,
            binding_types,
            bindings_info,
            workgroup_size,
            push_constant_size,
        } = spec;
        let shader_id = core.ring.alloc_object_id();
        let mut enc = VnEncoder::with_capacity(spirv_words.len() * 4 + 128);
        wire::encode_create_shader_module(&mut enc, core.device_id, spirv_words, shader_id);
        core.ring
            .call_sync(enc.as_bytes(), |dec| {
                dec.expect_cmd_vk_ok(wire::CMD_CREATE_SHADER_MODULE, "vkCreateShaderModule")
            })
            .map_err(|e| DeviceError::CompilationFailed {
                id,
                reason: e.to_string(),
            })?;

        let set_layout_id = core.ring.alloc_object_id();
        enc.clear();
        wire::encode_create_descriptor_set_layout(
            &mut enc,
            core.device_id,
            binding_types,
            set_layout_id,
        );
        if let Err(e) = core.ring.call_sync(enc.as_bytes(), |dec| {
            dec.expect_cmd_vk_ok(
                wire::CMD_CREATE_DESCRIPTOR_SET_LAYOUT,
                "vkCreateDescriptorSetLayout",
            )
        }) {
            let mut clean = VnEncoder::with_capacity(32);
            wire::encode_destroy_shader_module(&mut clean, core.device_id, shader_id);
            record_teardown_result(core.ring.submit_async(clean.as_bytes()));
            return Err(DeviceError::CompilationFailed {
                id,
                reason: e.to_string(),
            });
        }

        let pipe_layout_id = core.ring.alloc_object_id();
        enc.clear();
        wire::encode_create_pipeline_layout(
            &mut enc,
            core.device_id,
            set_layout_id,
            push_constant_size,
            pipe_layout_id,
        );
        if let Err(e) = core.ring.call_sync(enc.as_bytes(), |dec| {
            dec.expect_cmd_vk_ok(wire::CMD_CREATE_PIPELINE_LAYOUT, "vkCreatePipelineLayout")
        }) {
            let mut clean = VnEncoder::with_capacity(64);
            wire::encode_destroy_descriptor_set_layout(&mut clean, core.device_id, set_layout_id);
            wire::encode_destroy_shader_module(&mut clean, core.device_id, shader_id);
            record_teardown_result(core.ring.submit_async(clean.as_bytes()));
            return Err(DeviceError::CompilationFailed {
                id,
                reason: e.to_string(),
            });
        }

        let pipeline_id = core.ring.alloc_object_id();
        let ep = if entry_point.is_empty() {
            "main"
        } else {
            entry_point
        };
        enc.clear();
        wire::encode_create_compute_pipeline(
            &mut enc,
            core.device_id,
            shader_id,
            ep,
            pipe_layout_id,
            pipeline_id,
        );
        if let Err(e) = core.ring.call_sync(enc.as_bytes(), |dec| {
            dec.expect_cmd_vk_ok(
                wire::CMD_CREATE_COMPUTE_PIPELINES,
                "vkCreateComputePipelines",
            )
        }) {
            let mut clean = VnEncoder::with_capacity(96);
            wire::encode_destroy_pipeline_layout(&mut clean, core.device_id, pipe_layout_id);
            wire::encode_destroy_descriptor_set_layout(&mut clean, core.device_id, set_layout_id);
            wire::encode_destroy_shader_module(&mut clean, core.device_id, shader_id);
            record_teardown_result(core.ring.submit_async(clean.as_bytes()));
            return Err(DeviceError::CompilationFailed {
                id,
                reason: e.to_string(),
            });
        }

        Ok(Arc::new(Self {
            owner: Arc::new(VenusKernelOwner {
                core,
                shader_id,
                set_layout_id,
                pipe_layout_id,
                pipeline_id,
            }),
            id,
            binding_types: binding_types.to_vec(),
            bindings_info,
            workgroup_size,
            push_constant_size,
        }))
    }
}

impl ComputeKernel for VenusKernel {
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }

    fn id(&self) -> KernelId {
        self.id
    }

    fn workgroup_size(&self) -> [u32; 3] {
        self.workgroup_size
    }

    fn bindings(&self) -> &[BindingInfo] {
        &self.bindings_info
    }

    fn binding_count(&self) -> usize {
        self.binding_types.len()
    }

    fn push_constant_size(&self) -> u32 {
        self.push_constant_size
    }
}

fn stage_masks(stage: Stage, is_dst: bool) -> (u32, u32) {
    match (stage, is_dst) {
        (Stage::Compute, false) => (
            VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT,
            VK_ACCESS_SHADER_WRITE_BIT,
        ),
        (Stage::Compute, true) => (
            VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT,
            VK_ACCESS_SHADER_READ_BIT
                | VK_ACCESS_SHADER_WRITE_BIT
                | VK_ACCESS_UNIFORM_READ_BIT
                | VK_ACCESS_INDIRECT_COMMAND_READ_BIT,
        ),
        (Stage::Transfer, false) => (VK_PIPELINE_STAGE_TRANSFER_BIT, VK_ACCESS_TRANSFER_WRITE_BIT),
        (Stage::Transfer, true) => (
            VK_PIPELINE_STAGE_TRANSFER_BIT,
            VK_ACCESS_TRANSFER_READ_BIT | VK_ACCESS_TRANSFER_WRITE_BIT,
        ),
        (Stage::Host, false) => (VK_PIPELINE_STAGE_HOST_BIT, VK_ACCESS_HOST_WRITE_BIT),
        (Stage::Host, true) => (
            VK_PIPELINE_STAGE_HOST_BIT,
            VK_ACCESS_HOST_READ_BIT | VK_ACCESS_HOST_WRITE_BIT,
        ),
    }
}

/// Command recorder batching Venus compute dispatches, barriers, and copies into one `VkCommandBuffer`.
#[derive(Debug)]
pub struct VenusRecorder {
    core: Arc<VenusCore>,
    cmd_buf_id: u64,
    pooled_fence_id: Option<u64>,
    enc: VnEncoder,
    allocated_sets: Vec<AllocatedDescSet>,
    retained_kernels: Vec<Arc<VenusKernelOwner>>,
    retained_buffers: Vec<Arc<VenusBufferOwner>>,
    submitted: bool,
}

impl VenusRecorder {
    pub(crate) fn new(core: Arc<VenusCore>) -> Result<Self, DeviceError> {
        let mut enc = VnEncoder::with_capacity(4096);
        let (cmd_buf_id, pooled_fence_id) = match core.acquire_cmd_slot() {
            Some(slot) => {
                wire::encode_reset_command_buffer(&mut enc, slot.cmd_buf_id);
                wire::encode_reset_fences(&mut enc, core.device_id, slot.fence_id);
                (slot.cmd_buf_id, Some(slot.fence_id))
            }
            None => {
                let id = core.ring.alloc_object_id();
                wire::encode_allocate_command_buffer(
                    &mut enc,
                    core.device_id,
                    core.cmd_pool_id,
                    id,
                );
                (id, None)
            }
        };
        wire::encode_begin_command_buffer(&mut enc, cmd_buf_id);
        Ok(Self {
            core,
            cmd_buf_id,
            pooled_fence_id,
            enc,
            allocated_sets: Vec::new(),
            retained_kernels: Vec::new(),
            retained_buffers: Vec::new(),
            submitted: false,
        })
    }

    fn record_bind_state(
        &mut self,
        vkernel: &VenusKernel,
        bindings: &[BufferRef<'_>],
        params: &[u8],
    ) -> Result<(), DeviceError> {
        if bindings.len() != vkernel.binding_types.len() {
            return Err(DeviceError::Backend {
                message: format!(
                    "kernel {} expected {} bindings, got {}",
                    vkernel.id,
                    vkernel.binding_types.len(),
                    bindings.len()
                ),
            });
        }
        if (params.len() as u32) > vkernel.push_constant_size {
            return Err(DeviceError::ParamsSizeExceeded {
                actual: params.len(),
                max: vkernel.push_constant_size as usize,
            });
        }

        self.retained_kernels.push(Arc::clone(&vkernel.owner));
        wire::encode_cmd_bind_pipeline(&mut self.enc, self.cmd_buf_id, vkernel.owner.pipeline_id);

        if !bindings.is_empty() {
            let pool_id = self.core.acquire_descriptor_pool_slot()?;
            let set_id = self.core.ring.alloc_object_id();
            self.allocated_sets
                .push(AllocatedDescSet { pool_id, set_id });
            wire::encode_allocate_descriptor_set(
                &mut self.enc,
                self.core.device_id,
                pool_id,
                vkernel.owner.set_layout_id,
                set_id,
            );
            let mut writes = Vec::with_capacity(bindings.len());
            for (idx, (bref, &bkind)) in bindings.iter().zip(&vkernel.binding_types).enumerate() {
                let Some(vbuf) = bref.buffer.as_any().downcast_ref::<VenusBuffer>() else {
                    return Err(DeviceError::Backend {
                        message: "dispatch received a foreign DeviceBuffer".to_owned(),
                    });
                };
                if let Some(owner) = &vbuf.owner {
                    self.retained_buffers.push(Arc::clone(owner));
                }
                let end = bref.offset_bytes.checked_add(bref.len_bytes).ok_or(
                    DeviceError::OutOfBounds {
                        offset: bref.offset_bytes,
                        size: bref.len_bytes,
                        buffer_size: vbuf.size_bytes,
                    },
                )?;
                if end > vbuf.size_bytes {
                    return Err(DeviceError::OutOfBounds {
                        offset: bref.offset_bytes,
                        size: bref.len_bytes,
                        buffer_size: vbuf.size_bytes,
                    });
                }
                let descriptor_type = match bkind {
                    BindingType::Uniform => VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER,
                    BindingType::Storage | BindingType::StorageReadOnly => {
                        VK_DESCRIPTOR_TYPE_STORAGE_BUFFER
                    }
                    other => {
                        return Err(DeviceError::Backend {
                            message: format!(
                                "VenusRecorder::dispatch only binds buffer descriptors, got {other:?}"
                            ),
                        });
                    }
                };
                writes.push(DescriptorBufferWrite {
                    binding: idx as u32,
                    descriptor_type,
                    buffer_id: vbuf.buf_id,
                    offset: bref.offset_bytes,
                    range: bref.len_bytes.max(4),
                });
            }
            wire::encode_update_descriptor_set(&mut self.enc, self.core.device_id, set_id, &writes);
            wire::encode_cmd_bind_descriptor_set(
                &mut self.enc,
                self.cmd_buf_id,
                vkernel.owner.pipe_layout_id,
                set_id,
            );
        }

        if !params.is_empty() {
            wire::encode_cmd_push_constants(
                &mut self.enc,
                self.cmd_buf_id,
                vkernel.owner.pipe_layout_id,
                params,
            );
        }
        Ok(())
    }
}

impl CommandRecorder for VenusRecorder {
    fn dispatch(
        &mut self,
        kernel: &dyn ComputeKernel,
        grid: Dispatch,
        bindings: &[BufferRef<'_>],
        params: &[u8],
    ) -> Result<(), DeviceError> {
        let Some(vkernel) = kernel.as_any().downcast_ref::<VenusKernel>() else {
            return Err(DeviceError::Backend {
                message: "dispatch received a foreign ComputeKernel".to_owned(),
            });
        };
        if grid.x == 0 || grid.y == 0 || grid.z == 0 {
            return Ok(());
        }
        self.record_bind_state(vkernel, bindings, params)?;
        wire::encode_cmd_dispatch(&mut self.enc, self.cmd_buf_id, grid.x, grid.y, grid.z);
        Ok(())
    }

    fn dispatch_indirect(
        &mut self,
        kernel: &dyn ComputeKernel,
        bindings: &[BufferRef<'_>],
        params: &[u8],
        indirect: BufferRef<'_>,
    ) -> Result<(), DeviceError> {
        let Some(vkernel) = kernel.as_any().downcast_ref::<VenusKernel>() else {
            return Err(DeviceError::Backend {
                message: "dispatch_indirect received a foreign ComputeKernel".to_owned(),
            });
        };
        let Some(ind_buf) = indirect.buffer.as_any().downcast_ref::<VenusBuffer>() else {
            return Err(DeviceError::Backend {
                message: "dispatch_indirect received a foreign indirect DeviceBuffer".to_owned(),
            });
        };
        if !indirect
            .offset_bytes
            .is_multiple_of(INDIRECT_DISPATCH_ALIGNMENT)
        {
            return Err(DeviceError::UnalignedOffset {
                offset: indirect.offset_bytes,
                required_alignment: INDIRECT_DISPATCH_ALIGNMENT,
            });
        }
        let end = indirect
            .offset_bytes
            .checked_add(INDIRECT_DISPATCH_ARGS_BYTES)
            .ok_or(DeviceError::OutOfBounds {
                offset: indirect.offset_bytes,
                size: INDIRECT_DISPATCH_ARGS_BYTES,
                buffer_size: ind_buf.size_bytes,
            })?;
        if indirect.len_bytes < INDIRECT_DISPATCH_ARGS_BYTES || end > ind_buf.size_bytes {
            return Err(DeviceError::OutOfBounds {
                offset: indirect.offset_bytes,
                size: INDIRECT_DISPATCH_ARGS_BYTES,
                buffer_size: ind_buf.size_bytes,
            });
        }
        if let Some(owner) = &ind_buf.owner {
            self.retained_buffers.push(Arc::clone(owner));
        }
        self.record_bind_state(vkernel, bindings, params)?;
        wire::encode_cmd_dispatch_indirect(
            &mut self.enc,
            self.cmd_buf_id,
            ind_buf.buf_id,
            indirect.offset_bytes,
        );
        Ok(())
    }

    fn barrier(&mut self, src: Stage, dst: Stage) -> Result<(), DeviceError> {
        let (src_stage, src_access) = stage_masks(src, false);
        let (dst_stage, dst_access) = stage_masks(dst, true);
        wire::encode_cmd_memory_barrier(
            &mut self.enc,
            self.cmd_buf_id,
            src_stage,
            dst_stage,
            src_access,
            dst_access,
        );
        Ok(())
    }

    fn copy(&mut self, src: BufferRef<'_>, dst: BufferRef<'_>) -> Result<(), DeviceError> {
        let (Some(sbuf), Some(dbuf)) = (
            src.buffer.as_any().downcast_ref::<VenusBuffer>(),
            dst.buffer.as_any().downcast_ref::<VenusBuffer>(),
        ) else {
            return Err(DeviceError::Backend {
                message: "copy received a foreign DeviceBuffer".to_owned(),
            });
        };
        if src.len_bytes != dst.len_bytes {
            return Err(DeviceError::Backend {
                message: format!(
                    "copy length mismatch: src {} vs dst {}",
                    src.len_bytes, dst.len_bytes
                ),
            });
        }
        if src.len_bytes == 0 {
            return Ok(());
        }
        if src.offset_bytes.saturating_add(src.len_bytes) > sbuf.size_bytes {
            return Err(DeviceError::OutOfBounds {
                offset: src.offset_bytes,
                size: src.len_bytes,
                buffer_size: sbuf.size_bytes,
            });
        }
        if dst.offset_bytes.saturating_add(dst.len_bytes) > dbuf.size_bytes {
            return Err(DeviceError::OutOfBounds {
                offset: dst.offset_bytes,
                size: dst.len_bytes,
                buffer_size: dbuf.size_bytes,
            });
        }
        if let Some(owner) = &sbuf.owner {
            self.retained_buffers.push(Arc::clone(owner));
        }
        if let Some(owner) = &dbuf.owner {
            self.retained_buffers.push(Arc::clone(owner));
        }
        wire::encode_cmd_copy_buffer(
            &mut self.enc,
            self.cmd_buf_id,
            sbuf.buf_id,
            src.offset_bytes,
            dbuf.buf_id,
            dst.offset_bytes,
            src.len_bytes,
        );
        Ok(())
    }

    fn submit(mut self: Box<Self>) -> Result<Box<dyn Submission>, DeviceError> {
        // Ensure device writes are visible to coherent host SHM reads once the fence signals.
        wire::encode_cmd_memory_barrier(
            &mut self.enc,
            self.cmd_buf_id,
            VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT | VK_PIPELINE_STAGE_TRANSFER_BIT,
            VK_PIPELINE_STAGE_HOST_BIT,
            VK_ACCESS_SHADER_WRITE_BIT | VK_ACCESS_TRANSFER_WRITE_BIT,
            VK_ACCESS_HOST_READ_BIT,
        );
        wire::encode_end_command_buffer(&mut self.enc, self.cmd_buf_id);

        let fence_id = match self.pooled_fence_id {
            Some(existing) => existing,
            None => {
                let fresh = self.core.ring.alloc_object_id();
                wire::encode_create_fence(&mut self.enc, self.core.device_id, fresh);
                fresh
            }
        };
        self.core
            .ring
            .submit_async(self.enc.as_bytes())
            .map_err(|e| DeviceError::ExecutionFailed {
                reason: e.to_string(),
            })?;

        let mut submit_enc = VnEncoder::with_capacity(96);
        wire::encode_queue_submit(
            &mut submit_enc,
            self.core.queue_id,
            self.cmd_buf_id,
            fence_id,
        );
        self.core
            .ring
            .call_sync(submit_enc.as_bytes(), |dec| {
                dec.expect_cmd_vk_ok(wire::CMD_QUEUE_SUBMIT, "vkQueueSubmit")
            })
            .map_err(|e| DeviceError::ExecutionFailed {
                reason: e.to_string(),
            })?;

        match self.core.last_submitted_fence.lock() {
            Ok(mut g) => *g = Some(fence_id),
            Err(p) => *p.into_inner() = Some(fence_id),
        }
        self.submitted = true;
        let sets = core::mem::take(&mut self.allocated_sets);
        let retained_kernels = core::mem::take(&mut self.retained_kernels);
        let retained_buffers = core::mem::take(&mut self.retained_buffers);
        Ok(Box::new(VenusSubmission {
            core: Arc::clone(&self.core),
            cmd_buf_id: self.cmd_buf_id,
            fence_id,
            allocated_sets: sets,
            retained_kernels,
            retained_buffers,
            retired: false,
        }))
    }
}

impl Drop for VenusRecorder {
    fn drop(&mut self) {
        if !self.submitted && !self.allocated_sets.is_empty() {
            self.core
                .release_descriptor_pool_counts(&self.allocated_sets);
        }
    }
}

/// Active GPU submission backed by a Venus `VkFence`.
#[derive(Debug)]
pub struct VenusSubmission {
    core: Arc<VenusCore>,
    cmd_buf_id: u64,
    fence_id: u64,
    allocated_sets: Vec<AllocatedDescSet>,
    retained_kernels: Vec<Arc<VenusKernelOwner>>,
    retained_buffers: Vec<Arc<VenusBufferOwner>>,
    retired: bool,
}

#[derive(Debug, PartialEq, Eq)]
struct PoolSetBatch {
    pool_id: u64,
    set_ids: Vec<u64>,
}

fn group_sets_by_pool(sets: &[AllocatedDescSet]) -> Vec<PoolSetBatch> {
    let mut grouped: Vec<PoolSetBatch> = Vec::new();
    for item in sets {
        if let Some(batch) = grouped.iter_mut().find(|b| b.pool_id == item.pool_id) {
            batch.set_ids.push(item.set_id);
        } else {
            grouped.push(PoolSetBatch {
                pool_id: item.pool_id,
                set_ids: vec![item.set_id],
            });
        }
    }
    grouped
}

impl VenusSubmission {
    fn retire_resources(&mut self) {
        if self.retired {
            return;
        }
        self.retired = true;
        {
            let mut last = match self.core.last_submitted_fence.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            if *last == Some(self.fence_id) {
                *last = None;
            }
        }
        let mut enc = VnEncoder::with_capacity(128 + self.allocated_sets.len() * 12);
        for batch in group_sets_by_pool(&self.allocated_sets) {
            wire::encode_free_descriptor_sets(
                &mut enc,
                self.core.device_id,
                batch.pool_id,
                &batch.set_ids,
            );
        }
        self.core
            .release_descriptor_pool_counts(&self.allocated_sets);
        let pooled = self.core.release_cmd_slot(PooledCmdSlot {
            cmd_buf_id: self.cmd_buf_id,
            fence_id: self.fence_id,
        });
        if !pooled {
            wire::encode_free_command_buffer(
                &mut enc,
                self.core.device_id,
                self.core.cmd_pool_id,
                self.cmd_buf_id,
            );
            wire::encode_destroy_fence(&mut enc, self.core.device_id, self.fence_id);
        }
        if !enc.as_bytes().is_empty() {
            record_teardown_result(self.core.ring.submit_async(enc.as_bytes()));
        }
        self.retained_buffers.clear();
        self.retained_kernels.clear();
    }
}

impl Submission for VenusSubmission {
    fn wait(&mut self) -> Result<(), DeviceError> {
        if self.retired {
            return Ok(());
        }
        self.core.wait_fence_blocking(self.fence_id)?;
        self.retire_resources();
        Ok(())
    }

    fn is_complete(&self) -> Result<bool, DeviceError> {
        if self.retired {
            return Ok(true);
        }
        let mut enc = VnEncoder::with_capacity(32);
        wire::encode_get_fence_status(&mut enc, self.core.device_id, self.fence_id);
        self.core
            .ring
            .call_sync(enc.as_bytes(), wire::decode_get_fence_status)
            .map_err(|e| DeviceError::Backend {
                message: e.to_string(),
            })
    }
}

impl Drop for VenusSubmission {
    fn drop(&mut self) {
        if !self.retired {
            match self.core.wait_fence_blocking(self.fence_id) {
                Ok(()) => self.retire_resources(),
                Err(_wait_err) => {
                    super::super::ring::VENUS_NONFATAL_TEARDOWN_NOTES
                        .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_sets_by_pool_partitions_multi_slab_allocations() {
        let sets = [
            AllocatedDescSet {
                pool_id: 10,
                set_id: 101,
            },
            AllocatedDescSet {
                pool_id: 20,
                set_id: 201,
            },
            AllocatedDescSet {
                pool_id: 10,
                set_id: 102,
            },
        ];
        let buckets = group_sets_by_pool(&sets);
        assert_eq!(buckets.len(), 2);
        assert_eq!(
            buckets[0],
            PoolSetBatch {
                pool_id: 10,
                set_ids: vec![101, 102],
            }
        );
        assert_eq!(
            buckets[1],
            PoolSetBatch {
                pool_id: 20,
                set_ids: vec![201],
            }
        );
    }
}
