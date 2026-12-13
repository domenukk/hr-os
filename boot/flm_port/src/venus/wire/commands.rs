//! Logical device, memory, buffer, shader, pipeline, command buffer, and fence wire encoders.

use gpu_compute::layout::BindingType;

use super::*;

// ─── Logical Device, Memory, Buffer, Pipeline, Command & Sync Encoders ──────

#[derive(Debug, Clone, Copy, Default)]
pub struct DeviceFeatureSelection {
    pub storage_16bit: bool,
    pub shader_f16: bool,
}

pub fn encode_create_device(
    enc: &mut VnEncoder,
    phys_dev_id: u64,
    queue_family_idx: u32,
    features: DeviceFeatureSelection,
    device_id: u64,
) {
    enc.cmd_hdr(CMD_CREATE_DEVICE, VK_COMMAND_GENERATE_REPLY_BIT_EXT);
    enc.u64(phys_dev_id);
    enc.ptr(true);
    enc.i32(VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO);
    if features.shader_f16 {
        enc.ptr(true);
        enc.i32(VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SHADER_FLOAT16_INT8_FEATURES);
        enc.ptr(features.storage_16bit);
        if features.storage_16bit {
            enc.i32(VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_16BIT_STORAGE_FEATURES);
            enc.ptr(false);
            enc.u32(1); // storageBuffer16BitAccess
            enc.u32(1); // uniformAndStorageBuffer16BitAccess
            enc.u32(0); // storagePushConstant16
            enc.u32(0); // storageInputOutput16
        }
        enc.u32(1); // shaderFloat16
        enc.u32(0); // shaderInt8
    } else if features.storage_16bit {
        enc.ptr(true);
        enc.i32(VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_16BIT_STORAGE_FEATURES);
        enc.ptr(false);
        enc.u32(1); // storageBuffer16BitAccess
        enc.u32(1); // uniformAndStorageBuffer16BitAccess
        enc.u32(0); // storagePushConstant16
        enc.u32(0); // storageInputOutput16
    } else {
        enc.ptr(false);
    }
    enc.u32(0); // flags
    enc.u32(1); // queueCreateInfoCount
    enc.array_size(1);
    enc.i32(VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO);
    enc.ptr(false);
    enc.u32(0); // flags
    enc.u32(queue_family_idx);
    enc.u32(1); // queueCount
    enc.array_size(1);
    enc.f32(1.0);
    enc.u32(0); // enabledLayerCount
    enc.array_size(0);
    enc.u32(0); // enabledExtensionCount
    enc.array_size(0);
    enc.ptr(true); // pEnabledFeatures (all zeroed 55 VkBool32s)
    for _ in 0..PHYSICAL_DEVICE_FEATURES_BOOL_COUNT {
        enc.u32(0);
    }
    enc.ptr(false); // pAllocator
    enc.ptr(true);
    enc.u64(device_id);
}

pub fn encode_destroy_device(enc: &mut VnEncoder, device_id: u64) {
    enc.cmd_hdr(CMD_DESTROY_DEVICE, 0);
    enc.u64(device_id);
    enc.ptr(false);
}

pub fn encode_get_device_queue2(
    enc: &mut VnEncoder,
    device_id: u64,
    queue_family_idx: u32,
    ring_idx: u32,
    queue_id: u64,
) {
    enc.cmd_hdr(CMD_GET_DEVICE_QUEUE2, VK_COMMAND_GENERATE_REPLY_BIT_EXT);
    enc.u64(device_id);
    enc.ptr(true); // pQueueInfo
    enc.i32(VK_STRUCTURE_TYPE_DEVICE_QUEUE_INFO_2);
    enc.ptr(true); // pNext -> VkDeviceQueueTimelineInfoMESA
    enc.i32(VK_STRUCTURE_TYPE_DEVICE_QUEUE_TIMELINE_INFO_MESA);
    enc.ptr(false); // pNext = NULL
    enc.u32(ring_idx);
    enc.u32(0); // flags
    enc.u32(queue_family_idx);
    enc.u32(0); // queueIndex
    enc.ptr(true); // pQueue
    enc.u64(queue_id);
}

pub fn encode_wait_for_fences(enc: &mut VnEncoder, device_id: u64, fence_id: u64, timeout_ns: u64) {
    enc.cmd_hdr(CMD_WAIT_FOR_FENCES, VK_COMMAND_GENERATE_REPLY_BIT_EXT);
    enc.u64(device_id);
    enc.u32(1); // fenceCount
    enc.array_size(1);
    enc.u64(fence_id);
    enc.u32(1); // waitAll = VK_TRUE
    enc.u64(timeout_ns);
}

pub fn encode_reset_fences(enc: &mut VnEncoder, device_id: u64, fence_id: u64) {
    enc.cmd_hdr(CMD_RESET_FENCES, 0);
    enc.u64(device_id);
    enc.u32(1);
    enc.array_size(1);
    enc.u64(fence_id);
}

pub fn encode_reset_command_buffer(enc: &mut VnEncoder, cmd_buf_id: u64) {
    enc.cmd_hdr(CMD_RESET_COMMAND_BUFFER, 0);
    enc.u64(cmd_buf_id);
    enc.u32(0);
}

pub fn encode_allocate_memory(
    enc: &mut VnEncoder,
    device_id: u64,
    size: u64,
    memory_type_idx: u32,
    mem_id: u64,
) {
    enc.cmd_hdr(CMD_ALLOCATE_MEMORY, VK_COMMAND_GENERATE_REPLY_BIT_EXT);
    enc.u64(device_id);
    enc.ptr(true);
    enc.i32(VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO);
    enc.ptr(false);
    enc.u64(size);
    enc.u32(memory_type_idx);
    enc.ptr(false); // pAllocator
    enc.ptr(true);
    enc.u64(mem_id);
}

pub fn encode_free_memory(enc: &mut VnEncoder, device_id: u64, mem_id: u64) {
    enc.cmd_hdr(CMD_FREE_MEMORY, 0);
    enc.u64(device_id);
    enc.u64(mem_id);
    enc.ptr(false);
}

pub fn encode_create_buffer(
    enc: &mut VnEncoder,
    device_id: u64,
    size: u64,
    usage: u32,
    buf_id: u64,
) {
    enc.cmd_hdr(CMD_CREATE_BUFFER, VK_COMMAND_GENERATE_REPLY_BIT_EXT);
    enc.u64(device_id);
    enc.ptr(true);
    enc.i32(VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO);
    enc.ptr(false);
    enc.u32(0); // flags
    enc.u64(size);
    enc.u32(usage);
    enc.i32(VK_SHARING_MODE_EXCLUSIVE);
    enc.u32(0); // queueFamilyIndexCount
    enc.array_size(0);
    enc.ptr(false); // pAllocator
    enc.ptr(true);
    enc.u64(buf_id);
}

pub fn encode_destroy_buffer(enc: &mut VnEncoder, device_id: u64, buf_id: u64) {
    enc.cmd_hdr(CMD_DESTROY_BUFFER, 0);
    enc.u64(device_id);
    enc.u64(buf_id);
    enc.ptr(false);
}

pub fn encode_get_buffer_memory_requirements(enc: &mut VnEncoder, device_id: u64, buf_id: u64) {
    enc.cmd_hdr(
        CMD_GET_BUFFER_MEMORY_REQUIREMENTS,
        VK_COMMAND_GENERATE_REPLY_BIT_EXT,
    );
    enc.u64(device_id);
    enc.u64(buf_id);
    enc.ptr(true);
}

pub fn decode_get_buffer_memory_requirements(
    dec: &mut VnDecoder<'_>,
) -> Result<MemoryRequirements, WireDecodeError> {
    dec.expect_cmd(CMD_GET_BUFFER_MEMORY_REQUIREMENTS)?;
    if dec.u64()? == 0 {
        return Err(WireDecodeError::NullReplyPointer("pMemoryRequirements"));
    }
    Ok(MemoryRequirements {
        size: dec.u64()?,
        alignment: dec.u64()?,
        memory_type_bits: dec.u32()?,
    })
}

pub fn encode_bind_buffer_memory(
    enc: &mut VnEncoder,
    device_id: u64,
    buf_id: u64,
    mem_id: u64,
    offset: u64,
) {
    enc.cmd_hdr(CMD_BIND_BUFFER_MEMORY, VK_COMMAND_GENERATE_REPLY_BIT_EXT);
    enc.u64(device_id);
    enc.u64(buf_id);
    enc.u64(mem_id);
    enc.u64(offset);
}

pub fn encode_create_shader_module(
    enc: &mut VnEncoder,
    device_id: u64,
    spirv_words: &[u32],
    shader_id: u64,
) {
    let byte_len = spirv_words.len() * 4;
    enc.cmd_hdr(CMD_CREATE_SHADER_MODULE, VK_COMMAND_GENERATE_REPLY_BIT_EXT);
    enc.u64(device_id);
    enc.ptr(true);
    enc.i32(VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO);
    enc.ptr(false);
    enc.u32(0); // flags
    enc.u64(byte_len as u64);
    enc.array_size(spirv_words.len());
    enc.u32_slice(spirv_words);
    enc.ptr(false); // pAllocator
    enc.ptr(true);
    enc.u64(shader_id);
}

pub fn encode_destroy_shader_module(enc: &mut VnEncoder, device_id: u64, shader_id: u64) {
    enc.cmd_hdr(CMD_DESTROY_SHADER_MODULE, 0);
    enc.u64(device_id);
    enc.u64(shader_id);
    enc.ptr(false);
}

pub fn encode_create_descriptor_set_layout(
    enc: &mut VnEncoder,
    device_id: u64,
    bindings: &[BindingType],
    set_layout_id: u64,
) {
    enc.cmd_hdr(
        CMD_CREATE_DESCRIPTOR_SET_LAYOUT,
        VK_COMMAND_GENERATE_REPLY_BIT_EXT,
    );
    enc.u64(device_id);
    enc.ptr(true);
    enc.i32(VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO);
    enc.ptr(false);
    enc.u32(0); // flags
    enc.u32(bindings.len() as u32);
    enc.array_size(bindings.len());
    for (idx, kind) in bindings.iter().enumerate() {
        let vk_ty = match kind {
            BindingType::Uniform => VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER,
            BindingType::Storage | BindingType::StorageReadOnly => {
                VK_DESCRIPTOR_TYPE_STORAGE_BUFFER
            }
            BindingType::StorageImage2D => VK_DESCRIPTOR_TYPE_STORAGE_IMAGE,
            BindingType::SampledImage2D | BindingType::SampledImage3D => {
                VK_DESCRIPTOR_TYPE_SAMPLED_IMAGE
            }
            BindingType::Sampler => VK_DESCRIPTOR_TYPE_SAMPLER,
        };
        enc.u32(idx as u32);
        enc.i32(vk_ty);
        enc.u32(1); // descriptorCount
        enc.u32(VK_SHADER_STAGE_COMPUTE_BIT);
        enc.array_size(0); // pImmutableSamplers = NULL
    }
    enc.ptr(false); // pAllocator
    enc.ptr(true);
    enc.u64(set_layout_id);
}

pub fn encode_destroy_descriptor_set_layout(
    enc: &mut VnEncoder,
    device_id: u64,
    set_layout_id: u64,
) {
    enc.cmd_hdr(CMD_DESTROY_DESCRIPTOR_SET_LAYOUT, 0);
    enc.u64(device_id);
    enc.u64(set_layout_id);
    enc.ptr(false);
}

pub fn encode_create_pipeline_layout(
    enc: &mut VnEncoder,
    device_id: u64,
    set_layout_id: u64,
    push_constant_size: u32,
    pipe_layout_id: u64,
) {
    enc.cmd_hdr(
        CMD_CREATE_PIPELINE_LAYOUT,
        VK_COMMAND_GENERATE_REPLY_BIT_EXT,
    );
    enc.u64(device_id);
    enc.ptr(true);
    enc.i32(VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO);
    enc.ptr(false);
    enc.u32(0); // flags
    enc.u32(1); // setLayoutCount
    enc.array_size(1);
    enc.u64(set_layout_id);
    if push_constant_size > 0 {
        enc.u32(1);
        enc.array_size(1);
        enc.u32(VK_SHADER_STAGE_COMPUTE_BIT);
        enc.u32(0); // offset
        enc.u32(push_constant_size);
    } else {
        enc.u32(0);
        enc.array_size(0);
    }
    enc.ptr(false);
    enc.ptr(true);
    enc.u64(pipe_layout_id);
}

pub fn encode_destroy_pipeline_layout(enc: &mut VnEncoder, device_id: u64, pipe_layout_id: u64) {
    enc.cmd_hdr(CMD_DESTROY_PIPELINE_LAYOUT, 0);
    enc.u64(device_id);
    enc.u64(pipe_layout_id);
    enc.ptr(false);
}

pub fn encode_create_compute_pipeline(
    enc: &mut VnEncoder,
    device_id: u64,
    shader_id: u64,
    entry_point: &str,
    pipe_layout_id: u64,
    pipeline_id: u64,
) {
    enc.cmd_hdr(
        CMD_CREATE_COMPUTE_PIPELINES,
        VK_COMMAND_GENERATE_REPLY_BIT_EXT,
    );
    enc.u64(device_id);
    enc.u64(0); // pipelineCache = VK_NULL_HANDLE
    enc.u32(1); // createInfoCount
    enc.array_size(1);
    enc.i32(VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO);
    enc.ptr(false);
    enc.u32(0); // flags
    enc.i32(VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO);
    enc.ptr(false);
    enc.u32(0); // stage flags
    enc.u32(VK_SHADER_STAGE_COMPUTE_BIT);
    enc.u64(shader_id);
    enc.c_str(entry_point);
    enc.ptr(false); // pSpecializationInfo = NULL
    enc.u64(pipe_layout_id);
    enc.u64(0); // basePipelineHandle
    enc.i32(-1); // basePipelineIndex
    enc.ptr(false); // pAllocator
    enc.array_size(1);
    enc.u64(pipeline_id);
}

pub fn encode_destroy_pipeline(enc: &mut VnEncoder, device_id: u64, pipeline_id: u64) {
    enc.cmd_hdr(CMD_DESTROY_PIPELINE, 0);
    enc.u64(device_id);
    enc.u64(pipeline_id);
    enc.ptr(false);
}

pub fn encode_create_descriptor_pool(
    enc: &mut VnEncoder,
    device_id: u64,
    max_sets: u32,
    pool_id: u64,
) {
    enc.cmd_hdr(
        CMD_CREATE_DESCRIPTOR_POOL,
        VK_COMMAND_GENERATE_REPLY_BIT_EXT,
    );
    enc.u64(device_id);
    enc.ptr(true);
    enc.i32(VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO);
    enc.ptr(false);
    enc.u32(VK_DESCRIPTOR_POOL_CREATE_FREE_DESCRIPTOR_SET_BIT);
    enc.u32(max_sets);
    enc.u32(2); // poolSizeCount
    enc.array_size(2);
    enc.i32(VK_DESCRIPTOR_TYPE_STORAGE_BUFFER);
    enc.u32(max_sets * 16);
    enc.i32(VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER);
    enc.u32(max_sets * 4);
    enc.ptr(false);
    enc.ptr(true);
    enc.u64(pool_id);
}

pub fn encode_destroy_descriptor_pool(enc: &mut VnEncoder, device_id: u64, pool_id: u64) {
    enc.cmd_hdr(CMD_DESTROY_DESCRIPTOR_POOL, 0);
    enc.u64(device_id);
    enc.u64(pool_id);
    enc.ptr(false);
}

pub fn encode_allocate_descriptor_set(
    enc: &mut VnEncoder,
    device_id: u64,
    pool_id: u64,
    set_layout_id: u64,
    set_id: u64,
) {
    enc.cmd_hdr(CMD_ALLOCATE_DESCRIPTOR_SETS, 0);
    enc.u64(device_id);
    enc.ptr(true);
    enc.i32(VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO);
    enc.ptr(false);
    enc.u64(pool_id);
    enc.u32(1);
    enc.array_size(1);
    enc.u64(set_layout_id);
    enc.array_size(1);
    enc.u64(set_id);
}

pub fn encode_free_descriptor_sets(
    enc: &mut VnEncoder,
    device_id: u64,
    pool_id: u64,
    sets: &[u64],
) {
    enc.cmd_hdr(CMD_FREE_DESCRIPTOR_SETS, 0);
    enc.u64(device_id);
    enc.u64(pool_id);
    enc.u32(sets.len() as u32);
    enc.array_size(sets.len());
    for &s in sets {
        enc.u64(s);
    }
}

pub fn encode_update_descriptor_set(
    enc: &mut VnEncoder,
    device_id: u64,
    set_id: u64,
    writes: &[DescriptorBufferWrite],
) {
    enc.cmd_hdr(CMD_UPDATE_DESCRIPTOR_SETS, 0);
    enc.u64(device_id);
    enc.u32(writes.len() as u32);
    enc.array_size(writes.len());
    for w in writes {
        enc.i32(VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET);
        enc.ptr(false);
        enc.u64(set_id);
        enc.u32(w.binding);
        enc.u32(0); // dstArrayElement
        enc.u32(1); // descriptorCount
        enc.i32(w.descriptor_type);
        enc.array_size(0); // pImageInfo = NULL
        enc.array_size(1); // pBufferInfo
        enc.u64(w.buffer_id);
        enc.u64(w.offset);
        enc.u64(w.range);
        enc.array_size(0); // pTexelBufferView = NULL
    }
    enc.u32(0); // descriptorCopyCount
    enc.array_size(0);
}

pub fn encode_create_command_pool(
    enc: &mut VnEncoder,
    device_id: u64,
    queue_family_idx: u32,
    pool_id: u64,
) {
    enc.cmd_hdr(CMD_CREATE_COMMAND_POOL, VK_COMMAND_GENERATE_REPLY_BIT_EXT);
    enc.u64(device_id);
    enc.ptr(true);
    enc.i32(VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO);
    enc.ptr(false);
    enc.u32(VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT);
    enc.u32(queue_family_idx);
    enc.ptr(false);
    enc.ptr(true);
    enc.u64(pool_id);
}

pub fn encode_destroy_command_pool(enc: &mut VnEncoder, device_id: u64, pool_id: u64) {
    enc.cmd_hdr(CMD_DESTROY_COMMAND_POOL, 0);
    enc.u64(device_id);
    enc.u64(pool_id);
    enc.ptr(false);
}

pub fn encode_allocate_command_buffer(
    enc: &mut VnEncoder,
    device_id: u64,
    pool_id: u64,
    cmd_buf_id: u64,
) {
    enc.cmd_hdr(CMD_ALLOCATE_COMMAND_BUFFERS, 0);
    enc.u64(device_id);
    enc.ptr(true);
    enc.i32(VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO);
    enc.ptr(false);
    enc.u64(pool_id);
    enc.i32(VK_COMMAND_BUFFER_LEVEL_PRIMARY);
    enc.u32(1);
    enc.array_size(1);
    enc.u64(cmd_buf_id);
}

pub fn encode_free_command_buffer(
    enc: &mut VnEncoder,
    device_id: u64,
    pool_id: u64,
    cmd_buf_id: u64,
) {
    enc.cmd_hdr(CMD_FREE_COMMAND_BUFFERS, 0);
    enc.u64(device_id);
    enc.u64(pool_id);
    enc.u32(1);
    enc.array_size(1);
    enc.u64(cmd_buf_id);
}

pub fn encode_begin_command_buffer(enc: &mut VnEncoder, cmd_buf_id: u64) {
    enc.cmd_hdr(CMD_BEGIN_COMMAND_BUFFER, 0);
    enc.u64(cmd_buf_id);
    enc.ptr(true);
    enc.i32(VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO);
    enc.ptr(false);
    enc.u32(VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT);
    enc.ptr(false); // pInheritanceInfo
}

pub fn encode_end_command_buffer(enc: &mut VnEncoder, cmd_buf_id: u64) {
    enc.cmd_hdr(CMD_END_COMMAND_BUFFER, 0);
    enc.u64(cmd_buf_id);
}

pub fn encode_cmd_bind_pipeline(enc: &mut VnEncoder, cmd_buf_id: u64, pipeline_id: u64) {
    enc.cmd_hdr(CMD_CMD_BIND_PIPELINE, 0);
    enc.u64(cmd_buf_id);
    enc.i32(VK_PIPELINE_BIND_POINT_COMPUTE);
    enc.u64(pipeline_id);
}

pub fn encode_cmd_bind_descriptor_set(
    enc: &mut VnEncoder,
    cmd_buf_id: u64,
    pipe_layout_id: u64,
    set_id: u64,
) {
    enc.cmd_hdr(CMD_CMD_BIND_DESCRIPTOR_SETS, 0);
    enc.u64(cmd_buf_id);
    enc.i32(VK_PIPELINE_BIND_POINT_COMPUTE);
    enc.u64(pipe_layout_id);
    enc.u32(0); // firstSet
    enc.u32(1); // descriptorSetCount
    enc.array_size(1);
    enc.u64(set_id);
    enc.u32(0); // dynamicOffsetCount
    enc.array_size(0);
}

pub fn encode_cmd_push_constants(
    enc: &mut VnEncoder,
    cmd_buf_id: u64,
    pipe_layout_id: u64,
    data: &[u8],
) {
    enc.cmd_hdr(CMD_CMD_PUSH_CONSTANTS, 0);
    enc.u64(cmd_buf_id);
    enc.u64(pipe_layout_id);
    enc.u32(VK_SHADER_STAGE_COMPUTE_BIT);
    enc.u32(0); // offset
    enc.u32(data.len() as u32);
    enc.array_size(data.len());
    enc.blob(data);
}

pub fn encode_cmd_dispatch(enc: &mut VnEncoder, cmd_buf_id: u64, x: u32, y: u32, z: u32) {
    enc.cmd_hdr(CMD_CMD_DISPATCH, 0);
    enc.u64(cmd_buf_id);
    enc.u32(x);
    enc.u32(y);
    enc.u32(z);
}

pub fn encode_cmd_dispatch_indirect(
    enc: &mut VnEncoder,
    cmd_buf_id: u64,
    buf_id: u64,
    offset: u64,
) {
    enc.cmd_hdr(CMD_CMD_DISPATCH_INDIRECT, 0);
    enc.u64(cmd_buf_id);
    enc.u64(buf_id);
    enc.u64(offset);
}

pub fn encode_cmd_memory_barrier(
    enc: &mut VnEncoder,
    cmd_buf_id: u64,
    src_stage: u32,
    dst_stage: u32,
    src_access: u32,
    dst_access: u32,
) {
    enc.cmd_hdr(CMD_CMD_PIPELINE_BARRIER, 0);
    enc.u64(cmd_buf_id);
    enc.u32(src_stage);
    enc.u32(dst_stage);
    enc.u32(0); // dependencyFlags
    enc.u32(1); // memoryBarrierCount
    enc.array_size(1);
    enc.i32(VK_STRUCTURE_TYPE_MEMORY_BARRIER);
    enc.ptr(false);
    enc.u32(src_access);
    enc.u32(dst_access);
    enc.u32(0); // bufferMemoryBarrierCount
    enc.array_size(0);
    enc.u32(0); // imageMemoryBarrierCount
    enc.array_size(0);
}

pub fn encode_cmd_copy_buffer(
    enc: &mut VnEncoder,
    cmd_buf_id: u64,
    src_buf_id: u64,
    src_offset: u64,
    dst_buf_id: u64,
    dst_offset: u64,
    size: u64,
) {
    enc.cmd_hdr(CMD_CMD_COPY_BUFFER, 0);
    enc.u64(cmd_buf_id);
    enc.u64(src_buf_id);
    enc.u64(dst_buf_id);
    enc.u32(1);
    enc.array_size(1);
    enc.u64(src_offset);
    enc.u64(dst_offset);
    enc.u64(size);
}

pub fn encode_create_fence(enc: &mut VnEncoder, device_id: u64, fence_id: u64) {
    enc.cmd_hdr(CMD_CREATE_FENCE, 0);
    enc.u64(device_id);
    enc.ptr(true);
    enc.i32(VK_STRUCTURE_TYPE_FENCE_CREATE_INFO);
    enc.ptr(false);
    enc.u32(0); // unsignaled
    enc.ptr(false);
    enc.ptr(true);
    enc.u64(fence_id);
}

pub fn encode_destroy_fence(enc: &mut VnEncoder, device_id: u64, fence_id: u64) {
    enc.cmd_hdr(CMD_DESTROY_FENCE, 0);
    enc.u64(device_id);
    enc.u64(fence_id);
    enc.ptr(false);
}

pub fn encode_get_fence_status(enc: &mut VnEncoder, device_id: u64, fence_id: u64) {
    enc.cmd_hdr(CMD_GET_FENCE_STATUS, VK_COMMAND_GENERATE_REPLY_BIT_EXT);
    enc.u64(device_id);
    enc.u64(fence_id);
}

pub fn decode_get_fence_status(dec: &mut VnDecoder<'_>) -> Result<bool, WireDecodeError> {
    dec.expect_cmd(CMD_GET_FENCE_STATUS)?;
    match dec.i32()? {
        VK_SUCCESS => Ok(true),
        VK_NOT_READY => Ok(false),
        code => Err(WireDecodeError::VkError {
            cmd: "vkGetFenceStatus",
            code,
        }),
    }
}

pub fn encode_queue_submit(enc: &mut VnEncoder, queue_id: u64, cmd_buf_id: u64, fence_id: u64) {
    enc.cmd_hdr(CMD_QUEUE_SUBMIT, VK_COMMAND_GENERATE_REPLY_BIT_EXT);
    enc.u64(queue_id);
    enc.u32(1); // submitCount
    enc.array_size(1);
    enc.i32(VK_STRUCTURE_TYPE_SUBMIT_INFO);
    enc.ptr(false);
    enc.u32(0); // waitSemaphoreCount
    enc.array_size(0); // pWaitSemaphores
    enc.array_size(0); // pWaitDstStageMask
    enc.u32(1); // commandBufferCount
    enc.array_size(1);
    enc.u64(cmd_buf_id);
    enc.u32(0); // signalSemaphoreCount
    enc.array_size(0);
    enc.u64(fence_id);
}
