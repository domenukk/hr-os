//! Bit-exact `VK_MESA_venus_protocol` wire command serializer and reply decoder for Vulkan compute.
//!
//! Matches the Mesa `venus-protocol` (`vn_protocol_driver_*.h`) encoding rules:
//! - Every scalar `u32`/`i32`/`f32` is 4-byte little-endian; `u64`/`usize`/`VkDeviceSize` and all
//!   Vulkan object handles (`vn_object_id`) are 8-byte little-endian.
//! - Non-array pointers (`vn_encode_simple_pointer`) encode `u64(1)` if non-null else `u64(0)`.
//! - Variable arrays and strings encode `u64(len)` (`vn_encode_array_size`) followed by payload
//!   padded to a 4-byte boundary (`(size + 3) & !3`).

mod commands;
pub use commands::*;

pub const VK_SUCCESS: i32 = 0;
pub const VK_NOT_READY: i32 = 1;

pub const VK_COMMAND_GENERATE_REPLY_BIT_EXT: u32 = 0x0000_0001;
pub const VK_RING_STATUS_IDLE_BIT_MESA: u32 = 0x0000_0001;
pub const VK_RING_STATUS_FATAL_BIT_MESA: u32 = 0x0000_0002;

pub const VK_API_VERSION_1_1: u32 = (1 << 22) | (1 << 12);
pub const VK_API_VERSION_1_2: u32 = (1 << 22) | (2 << 12);

pub const VK_MAX_PHYSICAL_DEVICE_NAME_SIZE: usize = 256;
pub const VK_UUID_SIZE: usize = 16;
pub const VK_MAX_MEMORY_TYPES: usize = 32;
pub const VK_MAX_MEMORY_HEAPS: usize = 16;
pub(super) const PHYSICAL_DEVICE_FEATURES_BOOL_COUNT: usize = 55;

// VkCommandTypeEXT discriminants (`vn_protocol_driver_defines.h`)
pub const CMD_CREATE_INSTANCE: i32 = 0;
pub const CMD_DESTROY_INSTANCE: i32 = 1;
pub const CMD_ENUMERATE_PHYSICAL_DEVICES: i32 = 2;
pub const CMD_GET_PHYSICAL_DEVICE_PROPERTIES: i32 = 6;
pub const CMD_GET_PHYSICAL_DEVICE_QUEUE_FAMILY_PROPERTIES: i32 = 7;
pub const CMD_GET_PHYSICAL_DEVICE_MEMORY_PROPERTIES: i32 = 8;
pub const CMD_CREATE_DEVICE: i32 = 11;
pub const CMD_DESTROY_DEVICE: i32 = 12;
pub const CMD_GET_DEVICE_QUEUE: i32 = 17;
pub const CMD_GET_DEVICE_QUEUE2: i32 = 155;
pub const CMD_QUEUE_SUBMIT: i32 = 18;
pub const CMD_ALLOCATE_MEMORY: i32 = 21;
pub const CMD_FREE_MEMORY: i32 = 22;
pub const CMD_BIND_BUFFER_MEMORY: i32 = 28;
pub const CMD_GET_BUFFER_MEMORY_REQUIREMENTS: i32 = 30;
pub const CMD_CREATE_FENCE: i32 = 35;
pub const CMD_DESTROY_FENCE: i32 = 36;
pub const CMD_RESET_FENCES: i32 = 37;
pub const CMD_GET_FENCE_STATUS: i32 = 38;
pub const CMD_WAIT_FOR_FENCES: i32 = 39;
pub const CMD_CREATE_BUFFER: i32 = 50;
pub const CMD_DESTROY_BUFFER: i32 = 51;
pub const CMD_CREATE_SHADER_MODULE: i32 = 59;
pub const CMD_DESTROY_SHADER_MODULE: i32 = 60;
pub const CMD_CREATE_COMPUTE_PIPELINES: i32 = 66;
pub const CMD_DESTROY_PIPELINE: i32 = 67;
pub const CMD_CREATE_PIPELINE_LAYOUT: i32 = 68;
pub const CMD_DESTROY_PIPELINE_LAYOUT: i32 = 69;
pub const CMD_CREATE_DESCRIPTOR_SET_LAYOUT: i32 = 72;
pub const CMD_DESTROY_DESCRIPTOR_SET_LAYOUT: i32 = 73;
pub const CMD_CREATE_DESCRIPTOR_POOL: i32 = 74;
pub const CMD_DESTROY_DESCRIPTOR_POOL: i32 = 75;
pub const CMD_ALLOCATE_DESCRIPTOR_SETS: i32 = 77;
pub const CMD_FREE_DESCRIPTOR_SETS: i32 = 78;
pub const CMD_UPDATE_DESCRIPTOR_SETS: i32 = 79;
pub const CMD_CREATE_COMMAND_POOL: i32 = 85;
pub const CMD_DESTROY_COMMAND_POOL: i32 = 86;
pub const CMD_ALLOCATE_COMMAND_BUFFERS: i32 = 88;
pub const CMD_FREE_COMMAND_BUFFERS: i32 = 89;
pub const CMD_BEGIN_COMMAND_BUFFER: i32 = 90;
pub const CMD_END_COMMAND_BUFFER: i32 = 91;
pub const CMD_RESET_COMMAND_BUFFER: i32 = 92;
pub const CMD_CMD_BIND_PIPELINE: i32 = 93;
pub const CMD_CMD_BIND_DESCRIPTOR_SETS: i32 = 103;
pub const CMD_CMD_DISPATCH: i32 = 110;
pub const CMD_CMD_DISPATCH_INDIRECT: i32 = 111;
pub const CMD_CMD_COPY_BUFFER: i32 = 112;
pub const CMD_CMD_PIPELINE_BARRIER: i32 = 126;
pub const CMD_CMD_PUSH_CONSTANTS: i32 = 132;
pub const CMD_ENUMERATE_INSTANCE_VERSION: i32 = 137;
pub const CMD_SET_REPLY_COMMAND_STREAM_MESA: i32 = 178;
pub const CMD_SEEK_REPLY_COMMAND_STREAM_MESA: i32 = 179;
pub const CMD_EXECUTE_COMMAND_STREAMS_MESA: i32 = 180;
pub const CMD_CREATE_RING_MESA: i32 = 188;
pub const CMD_DESTROY_RING_MESA: i32 = 189;
pub const CMD_NOTIFY_RING_MESA: i32 = 190;

// VkStructureType discriminants
pub(super) const VK_STRUCTURE_TYPE_APPLICATION_INFO: i32 = 0;
pub(super) const VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO: i32 = 1;
pub(super) const VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO: i32 = 2;
pub(super) const VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO: i32 = 3;
pub(super) const VK_STRUCTURE_TYPE_SUBMIT_INFO: i32 = 4;
pub(super) const VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO: i32 = 5;
pub(super) const VK_STRUCTURE_TYPE_FENCE_CREATE_INFO: i32 = 8;
pub(super) const VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO: i32 = 12;
pub(super) const VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO: i32 = 16;
pub(super) const VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO: i32 = 18;
pub(super) const VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO: i32 = 29;
pub(super) const VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO: i32 = 30;
pub(super) const VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO: i32 = 32;
pub(super) const VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO: i32 = 33;
pub(super) const VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO: i32 = 34;
pub(super) const VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET: i32 = 35;
pub(super) const VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO: i32 = 39;
pub(super) const VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO: i32 = 40;
pub(super) const VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO: i32 = 42;
pub(super) const VK_STRUCTURE_TYPE_MEMORY_BARRIER: i32 = 46;
pub(super) const VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SHADER_FLOAT16_INT8_FEATURES: i32 = 1000082000;
pub(super) const VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_16BIT_STORAGE_FEATURES: i32 = 1000083000;
pub(super) const VK_STRUCTURE_TYPE_DEVICE_QUEUE_INFO_2: i32 = 1000145003;
pub(super) const VK_STRUCTURE_TYPE_RING_CREATE_INFO_MESA: i32 = 1000384000;
pub(super) const VK_STRUCTURE_TYPE_DEVICE_QUEUE_TIMELINE_INFO_MESA: i32 = 1000384005;

// Vulkan flags & enums
pub const VK_QUEUE_COMPUTE_BIT: u32 = 0x0000_0002;
pub const VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT: u32 = 0x0000_0001;
pub const VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT: u32 = 0x0000_0002;
pub const VK_MEMORY_PROPERTY_HOST_COHERENT_BIT: u32 = 0x0000_0004;
pub const VK_MEMORY_PROPERTY_HOST_CACHED_BIT: u32 = 0x0000_0008;
pub const VK_MEMORY_HEAP_DEVICE_LOCAL_BIT: u32 = 0x0000_0001;

pub const VK_BUFFER_USAGE_TRANSFER_SRC_BIT: u32 = 0x0000_0001;
pub const VK_BUFFER_USAGE_TRANSFER_DST_BIT: u32 = 0x0000_0002;
pub const VK_BUFFER_USAGE_UNIFORM_BUFFER_BIT: u32 = 0x0000_0010;
pub const VK_BUFFER_USAGE_STORAGE_BUFFER_BIT: u32 = 0x0000_0020;
pub const VK_BUFFER_USAGE_INDIRECT_BUFFER_BIT: u32 = 0x0000_0100;
pub const VK_SHARING_MODE_EXCLUSIVE: i32 = 0;

pub const VK_DESCRIPTOR_TYPE_SAMPLER: i32 = 0;
pub const VK_DESCRIPTOR_TYPE_SAMPLED_IMAGE: i32 = 2;
pub const VK_DESCRIPTOR_TYPE_STORAGE_IMAGE: i32 = 3;
pub const VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER: i32 = 6;
pub const VK_DESCRIPTOR_TYPE_STORAGE_BUFFER: i32 = 7;
pub const VK_DESCRIPTOR_POOL_CREATE_FREE_DESCRIPTOR_SET_BIT: u32 = 0x0000_0001;

pub const VK_SHADER_STAGE_COMPUTE_BIT: u32 = 0x0000_0020;
pub const VK_PIPELINE_BIND_POINT_COMPUTE: i32 = 1;

pub const VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT: u32 = 0x0000_0002;
pub const VK_COMMAND_BUFFER_LEVEL_PRIMARY: i32 = 0;
pub const VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT: u32 = 0x0000_0001;

pub const VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT: u32 = 0x0000_0800;
pub const VK_PIPELINE_STAGE_TRANSFER_BIT: u32 = 0x0000_1000;
pub const VK_PIPELINE_STAGE_HOST_BIT: u32 = 0x0000_4000;

pub const VK_ACCESS_INDIRECT_COMMAND_READ_BIT: u32 = 0x0000_0001;
pub const VK_ACCESS_UNIFORM_READ_BIT: u32 = 0x0000_0008;
pub const VK_ACCESS_SHADER_READ_BIT: u32 = 0x0000_0020;
pub const VK_ACCESS_SHADER_WRITE_BIT: u32 = 0x0000_0040;
pub const VK_ACCESS_TRANSFER_READ_BIT: u32 = 0x0000_0800;
pub const VK_ACCESS_TRANSFER_WRITE_BIT: u32 = 0x0000_1000;
pub const VK_ACCESS_HOST_READ_BIT: u32 = 0x0000_2000;
pub const VK_ACCESS_HOST_WRITE_BIT: u32 = 0x0000_4000;

pub const VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU: i32 = 1;
pub const VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU: i32 = 2;
pub const VK_PHYSICAL_DEVICE_TYPE_VIRTUAL_GPU: i32 = 3;
pub const VK_PHYSICAL_DEVICE_TYPE_CPU: i32 = 4;

/// Venus wire command stream encoder (`4`-byte word aligned).
#[derive(Debug, Default)]
pub struct VnEncoder {
    buf: Vec<u8>,
}

impl VnEncoder {
    #[must_use]
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
        }
    }

    pub fn clear(&mut self) {
        self.buf.clear();
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf
    }

    pub fn u32(&mut self, val: u32) {
        self.buf.extend_from_slice(&val.to_le_bytes());
    }

    pub fn i32(&mut self, val: i32) {
        self.buf.extend_from_slice(&val.to_le_bytes());
    }

    pub fn u64(&mut self, val: u64) {
        self.buf.extend_from_slice(&val.to_le_bytes());
    }

    pub fn f32(&mut self, val: f32) {
        self.buf.extend_from_slice(&val.to_le_bytes());
    }

    pub fn ptr(&mut self, present: bool) {
        self.u64(u64::from(present));
    }

    pub fn array_size(&mut self, len: usize) {
        self.u64(len as u64);
    }

    pub fn cmd_hdr(&mut self, cmd_type: i32, cmd_flags: u32) {
        self.i32(cmd_type);
        self.u32(cmd_flags);
    }

    pub fn blob(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
        let rem = bytes.len() & 3;
        if rem != 0 {
            let pad = [0u8; 4];
            self.buf.extend_from_slice(&pad[..(4 - rem)]);
        }
    }

    pub fn c_str(&mut self, text: &str) {
        let len_with_nul = text.len() + 1;
        self.array_size(len_with_nul);
        self.buf.extend_from_slice(text.as_bytes());
        self.buf.push(0);
        let rem = len_with_nul & 3;
        if rem != 0 {
            let pad = [0u8; 4];
            self.buf.extend_from_slice(&pad[..(4 - rem)]);
        }
    }

    pub fn u32_slice(&mut self, words: &[u32]) {
        self.buf.reserve(words.len() * 4);
        for &w in words {
            self.u32(w);
        }
    }
}

/// Venus wire reply decoder with strict bounds and command-type checking.
#[derive(Debug)]
pub struct VnDecoder<'a> {
    bytes: &'a [u8],
    pos: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireDecodeError {
    UnexpectedEof {
        at: usize,
        need: usize,
        total: usize,
    },
    CommandMismatch {
        expected: i32,
        actual: i32,
    },
    VkError {
        cmd: &'static str,
        code: i32,
    },
    NullReplyPointer(&'static str),
}

impl core::fmt::Display for WireDecodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::UnexpectedEof { at, need, total } => {
                write!(f, "Venus reply EOF at {at} (need {need}, total {total})")
            }
            Self::CommandMismatch { expected, actual } => {
                write!(
                    f,
                    "Venus reply command mismatch: expected {expected}, got {actual}"
                )
            }
            Self::VkError { cmd, code } => write!(f, "{cmd} returned VkResult {code}"),
            Self::NullReplyPointer(what) => write!(f, "Venus reply returned null {what}"),
        }
    }
}

impl<'a> VnDecoder<'a> {
    #[must_use]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], WireDecodeError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(WireDecodeError::UnexpectedEof {
                at: self.pos,
                need: n,
                total: self.bytes.len(),
            })?;
        let Some(slice) = self.bytes.get(self.pos..end) else {
            return Err(WireDecodeError::UnexpectedEof {
                at: self.pos,
                need: n,
                total: self.bytes.len(),
            });
        };
        self.pos = end;
        Ok(slice)
    }

    pub fn skip(&mut self, n: usize) -> Result<(), WireDecodeError> {
        let _s = self.take(n)?;
        Ok(())
    }

    pub fn u32(&mut self) -> Result<u32, WireDecodeError> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn i32(&mut self) -> Result<i32, WireDecodeError> {
        let b = self.take(4)?;
        Ok(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn u64(&mut self) -> Result<u64, WireDecodeError> {
        let b = self.take(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    pub fn f32(&mut self) -> Result<f32, WireDecodeError> {
        let b = self.take(4)?;
        Ok(f32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn blob(&mut self, len: usize) -> Result<&'a [u8], WireDecodeError> {
        let padded = (len + 3) & !3;
        let full = self.take(padded)?;
        Ok(&full[..len])
    }

    pub fn expect_cmd(&mut self, expected: i32) -> Result<(), WireDecodeError> {
        let actual = self.i32()?;
        if actual != expected {
            Err(WireDecodeError::CommandMismatch { expected, actual })
        } else {
            Ok(())
        }
    }

    pub fn expect_cmd_vk_ok(
        &mut self,
        expected: i32,
        name: &'static str,
    ) -> Result<(), WireDecodeError> {
        self.expect_cmd(expected)?;
        let code = self.i32()?;
        if code != VK_SUCCESS {
            Err(WireDecodeError::VkError { cmd: name, code })
        } else {
            Ok(())
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct RingLayoutSpec {
    pub res_id: u32,
    pub total_size: usize,
    pub head_offset: usize,
    pub tail_offset: usize,
    pub status_offset: usize,
    pub buffer_offset: usize,
    pub buffer_size: usize,
    pub extra_offset: usize,
    pub extra_size: usize,
}

#[derive(Debug, Clone)]
pub struct PhysicalDeviceProps {
    pub api_version: u32,
    pub driver_version: u32,
    pub vendor_id: u32,
    pub device_id: u32,
    pub device_type: i32,
    pub device_name: String,
    pub max_uniform_buffer_range: u32,
    pub max_storage_buffer_range: u32,
    pub max_push_constants_size: u32,
    pub max_per_stage_storage_buffers: u32,
    pub max_per_stage_uniform_buffers: u32,
    pub max_compute_shared_memory_size: u32,
    pub max_compute_work_group_invocations: u32,
    pub min_uniform_buffer_offset_alignment: u64,
    pub min_storage_buffer_offset_alignment: u64,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct MemoryTypeEntry {
    pub property_flags: u32,
    pub heap_index: u32,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct MemoryHeapEntry {
    pub size: u64,
    pub flags: u32,
}

#[derive(Debug, Clone)]
pub struct PhysicalDeviceMemProps {
    pub types: Vec<MemoryTypeEntry>,
    pub heaps: Vec<MemoryHeapEntry>,
}

#[derive(Debug, Clone, Copy)]
pub struct QueueFamilyProps {
    pub queue_flags: u32,
    pub queue_count: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct MemoryRequirements {
    pub size: u64,
    pub alignment: u64,
    pub memory_type_bits: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct DescriptorBufferWrite {
    pub binding: u32,
    pub descriptor_type: i32,
    pub buffer_id: u64,
    pub offset: u64,
    pub range: u64,
}

// ─── Transport & Ring Encoders ───────────────────────────────────────────────

pub fn encode_create_ring_mesa(enc: &mut VnEncoder, ring_id: u64, spec: &RingLayoutSpec) {
    const IDLE_TIMEOUT_NS: u64 = 50_000_000;
    enc.cmd_hdr(CMD_CREATE_RING_MESA, 0);
    enc.u64(ring_id);
    enc.ptr(true);
    enc.i32(VK_STRUCTURE_TYPE_RING_CREATE_INFO_MESA);
    enc.ptr(false); // pNext = NULL
    enc.u32(0); // flags
    enc.u32(spec.res_id);
    enc.u64(0); // offset
    enc.u64(spec.total_size as u64);
    enc.u64(IDLE_TIMEOUT_NS);
    enc.u64(spec.head_offset as u64);
    enc.u64(spec.tail_offset as u64);
    enc.u64(spec.status_offset as u64);
    enc.u64(spec.buffer_offset as u64);
    enc.u64(spec.buffer_size as u64);
    enc.u64(spec.extra_offset as u64);
    enc.u64(spec.extra_size as u64);
}

pub fn encode_destroy_ring_mesa(enc: &mut VnEncoder, ring_id: u64) {
    enc.cmd_hdr(CMD_DESTROY_RING_MESA, 0);
    enc.u64(ring_id);
}

pub fn encode_notify_ring_mesa(enc: &mut VnEncoder, ring_id: u64, seqno: u32) {
    enc.cmd_hdr(CMD_NOTIFY_RING_MESA, 0);
    enc.u64(ring_id);
    enc.u32(seqno);
    enc.u32(0); // flags
}

pub fn encode_set_reply_stream_mesa(enc: &mut VnEncoder, res_id: u32, size: usize) {
    enc.cmd_hdr(CMD_SET_REPLY_COMMAND_STREAM_MESA, 0);
    enc.ptr(true);
    enc.u32(res_id);
    enc.u64(0); // offset
    enc.u64(size as u64);
}

pub fn encode_seek_reply_stream_mesa(enc: &mut VnEncoder, position: usize) {
    enc.cmd_hdr(CMD_SEEK_REPLY_COMMAND_STREAM_MESA, 0);
    enc.u64(position as u64);
}

pub fn encode_execute_command_stream_mesa(
    enc: &mut VnEncoder,
    res_id: u32,
    offset: usize,
    size: usize,
) {
    enc.cmd_hdr(CMD_EXECUTE_COMMAND_STREAMS_MESA, 0);
    enc.u32(1); // streamCount
    enc.array_size(1);
    enc.u32(res_id);
    enc.u64(offset as u64);
    enc.u64(size as u64);
    enc.array_size(0); // pReplyPositions = NULL
    enc.u32(0); // dependencyCount
    enc.array_size(0); // pDependencies = NULL
    enc.u32(0); // flags
}

// ─── Instance & Physical Device Encoders / Decoders ──────────────────────────

pub fn encode_enumerate_instance_version(enc: &mut VnEncoder) {
    enc.cmd_hdr(
        CMD_ENUMERATE_INSTANCE_VERSION,
        VK_COMMAND_GENERATE_REPLY_BIT_EXT,
    );
    enc.ptr(true);
}

pub fn decode_enumerate_instance_version(dec: &mut VnDecoder<'_>) -> Result<u32, WireDecodeError> {
    dec.expect_cmd_vk_ok(CMD_ENUMERATE_INSTANCE_VERSION, "vkEnumerateInstanceVersion")?;
    if dec.u64()? == 0 {
        return Err(WireDecodeError::NullReplyPointer("pApiVersion"));
    }
    dec.u32()
}

pub fn encode_create_instance(enc: &mut VnEncoder, api_version: u32, instance_id: u64) {
    enc.cmd_hdr(CMD_CREATE_INSTANCE, VK_COMMAND_GENERATE_REPLY_BIT_EXT);
    enc.ptr(true); // pCreateInfo
    enc.i32(VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO);
    enc.ptr(false); // pNext
    enc.u32(0); // flags
    enc.ptr(true); // pApplicationInfo
    enc.i32(VK_STRUCTURE_TYPE_APPLICATION_INFO);
    enc.ptr(false); // pNext
    enc.c_str("hros-flm");
    enc.u32(1);
    enc.c_str("ferrisLM");
    enc.u32(1);
    enc.u32(api_version);
    enc.u32(0); // enabledLayerCount
    enc.array_size(0);
    enc.u32(0); // enabledExtensionCount
    enc.array_size(0);
    enc.ptr(false); // pAllocator
    enc.ptr(true); // pInstance
    enc.u64(instance_id);
}

pub fn encode_destroy_instance(enc: &mut VnEncoder, instance_id: u64) {
    enc.cmd_hdr(CMD_DESTROY_INSTANCE, 0);
    enc.u64(instance_id);
    enc.ptr(false);
}

pub fn encode_enumerate_physical_devices(
    enc: &mut VnEncoder,
    instance_id: u64,
    handles: Option<&[u64]>,
) {
    enc.cmd_hdr(
        CMD_ENUMERATE_PHYSICAL_DEVICES,
        VK_COMMAND_GENERATE_REPLY_BIT_EXT,
    );
    enc.u64(instance_id);
    match handles {
        None => {
            enc.ptr(true);
            enc.u32(0);
            enc.array_size(0);
        }
        Some(ids) => {
            enc.ptr(true);
            enc.u32(ids.len() as u32);
            enc.array_size(ids.len());
            for &id in ids {
                enc.u64(id);
            }
        }
    }
}

pub fn decode_enumerate_physical_devices_count(
    dec: &mut VnDecoder<'_>,
) -> Result<u32, WireDecodeError> {
    dec.expect_cmd(CMD_ENUMERATE_PHYSICAL_DEVICES)?;
    let rc = dec.i32()?;
    if rc < 0 {
        return Err(WireDecodeError::VkError {
            cmd: "vkEnumeratePhysicalDevices",
            code: rc,
        });
    }
    if dec.u64()? == 0 {
        return Err(WireDecodeError::NullReplyPointer("pPhysicalDeviceCount"));
    }
    let count = dec.u32()?;
    let _arr = dec.u64()?;
    Ok(count)
}

pub fn encode_get_physical_device_properties(enc: &mut VnEncoder, phys_dev_id: u64) {
    enc.cmd_hdr(
        CMD_GET_PHYSICAL_DEVICE_PROPERTIES,
        VK_COMMAND_GENERATE_REPLY_BIT_EXT,
    );
    enc.u64(phys_dev_id);
    enc.ptr(true); // VkPhysicalDeviceProperties_partial encodes 0 trailing bytes
}

pub fn decode_get_physical_device_properties(
    dec: &mut VnDecoder<'_>,
) -> Result<PhysicalDeviceProps, WireDecodeError> {
    dec.expect_cmd(CMD_GET_PHYSICAL_DEVICE_PROPERTIES)?;
    if dec.u64()? == 0 {
        return Err(WireDecodeError::NullReplyPointer("pProperties"));
    }
    let api_version = dec.u32()?;
    let driver_version = dec.u32()?;
    let vendor_id = dec.u32()?;
    let device_id = dec.u32()?;
    let device_type = dec.i32()?;
    let name_len = dec.u64()? as usize;
    let raw_name = dec.blob(name_len)?;
    let nul_pos = match raw_name.iter().position(|&b| b == 0) {
        Some(idx) => idx,
        None => raw_name.len(),
    };
    let device_name = String::from_utf8_lossy(&raw_name[..nul_pos]).into_owned();
    let uuid_len = dec.u64()? as usize;
    let _uuid = dec.blob(uuid_len)?;

    // VkPhysicalDeviceLimits (verified 1-to-1 against `vn_decode_VkPhysicalDeviceLimits`)
    dec.skip(6 * 4)?; // maxImageDimension1D..maxTexelBufferElements (6 u32s)
    let max_uniform_buffer_range = dec.u32()?;
    let max_storage_buffer_range = dec.u32()?;
    let max_push_constants_size = dec.u32()?;
    dec.skip(2 * 4 + 2 * 8)?; // maxMemoryAllocationCount..sparseAddressSpaceSize
    let _max_bound_sets = dec.u32()?;
    let _max_stage_samplers = dec.u32()?;
    let max_per_stage_uniform_buffers = dec.u32()?;
    let max_per_stage_storage_buffers = dec.u32()?;
    dec.skip(34 * 4)?; // maxPerStageDescriptorSampledImages..maxFragmentCombinedOutputResources (34 u32s)
    let max_compute_shared_memory_size = dec.u32()?;
    let wg_count_len = dec.u64()? as usize;
    dec.skip(wg_count_len * 4)?;
    let max_compute_work_group_invocations = dec.u32()?;
    let wg_size_len = dec.u64()? as usize;
    dec.skip(wg_size_len * 4)?;
    dec.skip(8 * 4)?; // subPixelPrecisionBits..maxViewports (5 u32 + 2 f32 + 1 u32)
    let vp_dim_len = dec.u64()? as usize;
    dec.skip(vp_dim_len * 4)?;
    let vp_bounds_len = dec.u64()? as usize;
    dec.skip(vp_bounds_len * 4)?;
    let _vp_subpixel = dec.u32()?;
    let _min_mmap_align = dec.u64()?;
    let _min_texel_align = dec.u64()?;
    let min_uniform_buffer_offset_alignment = dec.u64()?;
    let min_storage_buffer_offset_alignment = dec.u64()?;

    Ok(PhysicalDeviceProps {
        api_version,
        driver_version,
        vendor_id,
        device_id,
        device_type,
        device_name,
        max_uniform_buffer_range,
        max_storage_buffer_range,
        max_push_constants_size,
        max_per_stage_storage_buffers,
        max_per_stage_uniform_buffers,
        max_compute_shared_memory_size,
        max_compute_work_group_invocations,
        min_uniform_buffer_offset_alignment,
        min_storage_buffer_offset_alignment,
    })
}

pub fn encode_get_physical_device_memory_properties(enc: &mut VnEncoder, phys_dev_id: u64) {
    enc.cmd_hdr(
        CMD_GET_PHYSICAL_DEVICE_MEMORY_PROPERTIES,
        VK_COMMAND_GENERATE_REPLY_BIT_EXT,
    );
    enc.u64(phys_dev_id);
    enc.ptr(true);
    // `VkPhysicalDeviceMemoryProperties_partial` encodes `VK_MAX_MEMORY_TYPES` + `VK_MAX_MEMORY_HEAPS`
    enc.array_size(VK_MAX_MEMORY_TYPES);
    enc.array_size(VK_MAX_MEMORY_HEAPS);
}

pub fn decode_get_physical_device_memory_properties(
    dec: &mut VnDecoder<'_>,
) -> Result<PhysicalDeviceMemProps, WireDecodeError> {
    dec.expect_cmd(CMD_GET_PHYSICAL_DEVICE_MEMORY_PROPERTIES)?;
    if dec.u64()? == 0 {
        return Err(WireDecodeError::NullReplyPointer("pMemoryProperties"));
    }
    let type_count = dec.u32()? as usize;
    let type_arr_len = dec.u64()? as usize;
    let mut types = Vec::with_capacity(type_count.min(type_arr_len));
    for i in 0..type_arr_len {
        let entry = MemoryTypeEntry {
            property_flags: dec.u32()?,
            heap_index: dec.u32()?,
        };
        if i < type_count {
            types.push(entry);
        }
    }
    let heap_count = dec.u32()? as usize;
    let heap_arr_len = dec.u64()? as usize;
    let mut heaps = Vec::with_capacity(heap_count.min(heap_arr_len));
    for i in 0..heap_arr_len {
        let entry = MemoryHeapEntry {
            size: dec.u64()?,
            flags: dec.u32()?,
        };
        if i < heap_count {
            heaps.push(entry);
        }
    }
    Ok(PhysicalDeviceMemProps { types, heaps })
}

pub fn encode_get_queue_family_properties(
    enc: &mut VnEncoder,
    phys_dev_id: u64,
    count: Option<u32>,
) {
    enc.cmd_hdr(
        CMD_GET_PHYSICAL_DEVICE_QUEUE_FAMILY_PROPERTIES,
        VK_COMMAND_GENERATE_REPLY_BIT_EXT,
    );
    enc.u64(phys_dev_id);
    match count {
        None => {
            enc.ptr(true);
            enc.u32(0);
            enc.array_size(0);
        }
        Some(n) => {
            enc.ptr(true);
            enc.u32(n);
            enc.array_size(n as usize);
        }
    }
}

pub fn decode_get_queue_family_properties(
    dec: &mut VnDecoder<'_>,
    want_items: bool,
) -> Result<(u32, Vec<QueueFamilyProps>), WireDecodeError> {
    dec.expect_cmd(CMD_GET_PHYSICAL_DEVICE_QUEUE_FAMILY_PROPERTIES)?;
    if dec.u64()? == 0 {
        return Err(WireDecodeError::NullReplyPointer(
            "pQueueFamilyPropertyCount",
        ));
    }
    let count = dec.u32()?;
    let arr_len = dec.u64()? as usize;
    let mut out = Vec::with_capacity(if want_items { arr_len } else { 0 });
    for _ in 0..arr_len {
        let queue_flags = dec.u32()?;
        let queue_count = dec.u32()?;
        let _ts_bits = dec.u32()?;
        let _gran_w = dec.u32()?;
        let _gran_h = dec.u32()?;
        let _gran_d = dec.u32()?;
        out.push(QueueFamilyProps {
            queue_flags,
            queue_count,
        });
    }
    Ok((count, out))
}
