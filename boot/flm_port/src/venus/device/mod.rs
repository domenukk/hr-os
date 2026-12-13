//! `HrosVenusDevice` implementing `gpu_compute::ComputeDevice` over HR-OS VirtIO-GPU Venus.

mod exec;
mod memory;

use core::sync::atomic::{AtomicUsize, Ordering};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use gpu_compute::{
    BackendKind, BufferDesc, ComputeDevice, ComputeKernel, DeviceBuffer, DeviceCaps, DeviceError,
    DeviceKindHint, KernelSource, KernelSpec, MailboxSupport, ReadbackTicket, SubgroupSupport,
    UploadStrategy,
    caps::GpuArchitecture,
    layout::BindingType,
    recorder::CommandRecorder,
    reflect::{BindingInfo, ReflectedType},
};

pub use exec::{VenusKernel, VenusRecorder, VenusSubmission};
pub use memory::VenusBuffer;
pub(crate) use memory::{
    AllocatedDescSet, DescriptorPoolSlab, SHM_ARENA_SLAB_BYTES, SHM_SUBALLOC_THRESHOLD,
    StagingBuffer, VRAM_ARENA_SLAB_BYTES, VRAM_SUBALLOC_THRESHOLD, VenusArenaSlab,
    VenusBufferOwner,
};

use super::{
    ring::{OwnedMappedBlob, VenusRing, VenusRingError},
    syscalls::{HrosSyscallTransport, VenusTransport},
    wire::{
        self, PhysicalDeviceMemProps, PhysicalDeviceProps, VK_API_VERSION_1_1, VK_API_VERSION_1_2,
        VK_BUFFER_USAGE_INDIRECT_BUFFER_BIT, VK_BUFFER_USAGE_STORAGE_BUFFER_BIT,
        VK_BUFFER_USAGE_TRANSFER_DST_BIT, VK_BUFFER_USAGE_TRANSFER_SRC_BIT,
        VK_BUFFER_USAGE_UNIFORM_BUFFER_BIT, VK_MEMORY_HEAP_DEVICE_LOCAL_BIT,
        VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT, VK_MEMORY_PROPERTY_HOST_CACHED_BIT,
        VK_MEMORY_PROPERTY_HOST_COHERENT_BIT, VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT,
        VK_PHYSICAL_DEVICE_TYPE_CPU, VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU,
        VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU, VK_PHYSICAL_DEVICE_TYPE_VIRTUAL_GPU,
        VK_QUEUE_COMPUTE_BIT, VnEncoder,
    },
};

pub(crate) const DESCRIPTOR_POOL_MAX_SETS: u32 = 4096;
const MIN_SUBALLOC_ALIGN: usize = 256;
const COMPUTE_QUEUE_RING_IDX: u32 = 1;
const FENCE_WAIT_SLICE_NS: u64 = 5_000_000;
const FENCE_WAIT_MAX_SLICES: usize = 2_000;
const MAX_POOLED_CMD_SLOTS: usize = 16;
const MIN_BUFFER_BYTES: u64 = 16;
const MIN_STORAGE_RANGE_BYTES: u64 = 128 * 1024 * 1024;

pub(crate) fn record_teardown_result<T>(res: Result<T, VenusRingError>) {
    match res {
        Ok(_val) => {}
        Err(_err) => {
            super::ring::VENUS_NONFATAL_TEARDOWN_NOTES.fetch_add(1, Ordering::Relaxed);
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct PooledCmdSlot {
    pub cmd_buf_id: u64,
    pub fence_id: u64,
}

fn physical_device_rank(device_type: i32) -> u8 {
    match device_type {
        VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU => 4,
        VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU => 3,
        VK_PHYSICAL_DEVICE_TYPE_VIRTUAL_GPU => 2,
        VK_PHYSICAL_DEVICE_TYPE_CPU => 1,
        _ => 0,
    }
}

/// Summary of the negotiated physical GPU discovered over VirtIO-GPU Venus.
#[derive(Debug, Clone)]
pub struct VenusInitReport {
    /// Physical GPU name reported by the host Vulkan ICD (e.g. `AMD Radeon PRO W6400`).
    pub device_name: String,
    /// PCI / Vulkan vendor ID.
    pub vendor_id: u32,
    /// PCI / Vulkan device ID.
    pub device_id: u32,
    /// Negotiated Vulkan API version.
    pub api_version: u32,
    /// Total `DEVICE_LOCAL` VRAM bytes reported by the host driver.
    pub vram_bytes: u64,
    /// Whether `VK_KHR_16bit_storage` features were enabled on the logical device.
    pub storage_16bit_enabled: bool,
    /// Whether `shaderFloat16` (`VK_KHR_shader_float16_int8` / Vulkan 1.2) was enabled.
    pub shader_f16_enabled: bool,
    /// Whether pure unmapped `DEVICE_LOCAL` VRAM + SHM staging is active.
    pub discrete_vram_staged: bool,
}

#[derive(Debug)]
pub(crate) struct PendingReadback {
    pub buffer: Arc<VenusBuffer>,
    pub offset: usize,
    pub len: usize,
    pub fence_id: Option<u64>,
}

#[derive(Debug)]
pub(crate) struct VenusCore {
    pub ring: VenusRing,
    pub instance_id: u64,
    pub device_id: u64,
    pub queue_id: u64,
    pub cmd_pool_id: u64,
    pub desc_pools: Mutex<Vec<DescriptorPoolSlab>>,
    pub allow_vk_wait_syncs: bool,
    pub mem_props: PhysicalDeviceMemProps,
    pub min_align: usize,
    pub slabs: Mutex<Vec<Arc<Mutex<VenusArenaSlab>>>>,
    pub staging: Mutex<Option<StagingBuffer>>,
    pub cmd_slots: Mutex<Vec<PooledCmdSlot>>,
    pub last_submitted_fence: Mutex<Option<u64>>,
    pub readbacks: Mutex<HashMap<u64, PendingReadback>>,
}

impl VenusCore {
    /// Selects a pure `DEVICE_LOCAL` memory type (`!HOST_VISIBLE`) on discrete GPUs so large
    /// weight/activation buffers live in full-bandwidth VRAM without consuming PCI SHM BAR space.
    pub(crate) fn find_pure_device_local_memory_type(&self, type_bits: u32) -> Option<u32> {
        let mask = VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT | VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT;
        for (idx, mt) in self.mem_props.types.iter().enumerate() {
            if (type_bits & (1u32 << idx)) != 0
                && (mt.property_flags & mask) == VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT
            {
                return Some(idx as u32);
            }
        }
        None
    }

    pub(crate) fn find_coherent_memory_type(&self, type_bits: u32) -> Option<u32> {
        let required = VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT;
        let preferred_uma =
            required | VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT | VK_MEMORY_PROPERTY_HOST_CACHED_BIT;
        let preferred_cached = required | VK_MEMORY_PROPERTY_HOST_CACHED_BIT;

        for target in [preferred_uma, preferred_cached, required] {
            for (idx, mt) in self.mem_props.types.iter().enumerate() {
                if (type_bits & (1u32 << idx)) != 0 && (mt.property_flags & target) == target {
                    return Some(idx as u32);
                }
            }
        }
        None
    }

    pub(crate) fn allocate_raw_slab(
        &self,
        mem_type_idx: u32,
        byte_len: usize,
        map_into_shm: bool,
    ) -> Result<VenusArenaSlab, DeviceError> {
        let aligned = (byte_len + 4095) & !4095;
        let mem_id = self.ring.alloc_object_id();
        let mut enc = VnEncoder::with_capacity(80);
        wire::encode_allocate_memory(
            &mut enc,
            self.device_id,
            aligned as u64,
            mem_type_idx,
            mem_id,
        );
        self.ring
            .call_sync(enc.as_bytes(), |dec| {
                dec.expect_cmd_vk_ok(wire::CMD_ALLOCATE_MEMORY, "vkAllocateMemory")
            })
            .map_err(|e| DeviceError::AllocationFailed {
                size_bytes: aligned as u64,
                reason: e.to_string(),
            })?;

        let (blob, capacity_bytes) = if map_into_shm {
            let mapped = match OwnedMappedBlob::alloc_host3d(
                self.ring.transport(),
                self.ring.ctx_id(),
                mem_id,
                aligned,
            ) {
                Ok(b) => b,
                Err(err) => {
                    let mut free_enc = VnEncoder::with_capacity(32);
                    wire::encode_free_memory(&mut free_enc, self.device_id, mem_id);
                    record_teardown_result(self.ring.submit_async(free_enc.as_bytes()));
                    return Err(DeviceError::AllocationFailed {
                        size_bytes: aligned as u64,
                        reason: err.to_string(),
                    });
                }
            };
            let cap = mapped.byte_len();
            (Some(mapped), cap)
        } else {
            (None, aligned)
        };

        Ok(VenusArenaSlab {
            mem_id,
            mem_type_idx,
            capacity_bytes,
            blob,
            used: 0,
            free_spans: Vec::new(),
        })
    }

    pub(crate) fn acquire_cmd_slot(&self) -> Option<PooledCmdSlot> {
        let mut pool = match self.cmd_slots.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        pool.pop()
    }

    pub(crate) fn release_cmd_slot(&self, slot: PooledCmdSlot) -> bool {
        let mut pool = match self.cmd_slots.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        if pool.len() < MAX_POOLED_CMD_SLOTS {
            pool.push(slot);
            true
        } else {
            false
        }
    }

    pub(crate) fn wait_fence_blocking(&self, fence_id: u64) -> Result<(), DeviceError> {
        const VK_SUCCESS: i32 = 0;
        const VK_TIMEOUT: i32 = 2;
        if self.allow_vk_wait_syncs {
            let mut enc = VnEncoder::with_capacity(48);
            wire::encode_wait_for_fences(&mut enc, self.device_id, fence_id, FENCE_WAIT_SLICE_NS);
            for _ in 0..FENCE_WAIT_MAX_SLICES {
                let code = self
                    .ring
                    .call_sync(enc.as_bytes(), |dec| {
                        dec.expect_cmd(wire::CMD_WAIT_FOR_FENCES)?;
                        dec.i32()
                    })
                    .map_err(|e| DeviceError::ExecutionFailed {
                        reason: e.to_string(),
                    })?;
                if code == VK_SUCCESS {
                    return Ok(());
                }
                if code != VK_TIMEOUT {
                    return Err(DeviceError::ExecutionFailed {
                        reason: format!("vkWaitForFences returned VkResult {code}"),
                    });
                }
            }
            return Err(DeviceError::ExecutionFailed {
                reason: "timed out waiting for Venus VkFence completion".to_owned(),
            });
        }
        const MAX_FENCE_POLLS: usize = 50_000_000;
        let mut enc = VnEncoder::with_capacity(32);
        wire::encode_get_fence_status(&mut enc, self.device_id, fence_id);
        for iter in 0..MAX_FENCE_POLLS {
            let ready = self
                .ring
                .call_sync(enc.as_bytes(), wire::decode_get_fence_status)
                .map_err(|e| DeviceError::ExecutionFailed {
                    reason: e.to_string(),
                })?;
            if ready {
                return Ok(());
            }
            if iter > 64 {
                std::thread::yield_now();
            } else {
                core::hint::spin_loop();
            }
        }
        Err(DeviceError::ExecutionFailed {
            reason: "timed out polling Venus VkFence completion".to_owned(),
        })
    }
}

impl Drop for VenusCore {
    fn drop(&mut self) {
        let staging_slot = match self.staging.lock() {
            Ok(mut g) => g.take(),
            Err(p) => p.into_inner().take(),
        };
        if let Some(st) = staging_slot {
            st.slab.release_host_blob_now();
            let mut enc = VnEncoder::with_capacity(64);
            wire::encode_destroy_buffer(&mut enc, self.device_id, st.buf_id);
            wire::encode_free_memory(&mut enc, self.device_id, st.slab.mem_id);
            record_teardown_result(self.ring.submit_async(enc.as_bytes()));
        }
        let pooled_slots: Vec<PooledCmdSlot> = match self.cmd_slots.lock() {
            Ok(mut g) => core::mem::take(&mut *g),
            Err(p) => core::mem::take(&mut *p.into_inner()),
        };
        if !pooled_slots.is_empty() {
            let mut enc = VnEncoder::with_capacity(pooled_slots.len() * 64);
            for slot in pooled_slots {
                wire::encode_free_command_buffer(
                    &mut enc,
                    self.device_id,
                    self.cmd_pool_id,
                    slot.cmd_buf_id,
                );
                wire::encode_destroy_fence(&mut enc, self.device_id, slot.fence_id);
            }
            record_teardown_result(self.ring.submit_async(enc.as_bytes()));
        }
        let slabs: Vec<Arc<Mutex<VenusArenaSlab>>> = match self.slabs.lock() {
            Ok(mut g) => core::mem::take(&mut *g),
            Err(p) => core::mem::take(&mut *p.into_inner()),
        };
        for slab_arc in slabs {
            let slab_guard = match slab_arc.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            slab_guard.release_host_blob_now();
            let mut enc = VnEncoder::with_capacity(32);
            wire::encode_free_memory(&mut enc, self.device_id, slab_guard.mem_id);
            record_teardown_result(self.ring.submit_async(enc.as_bytes()));
        }
        let desc_slabs: Vec<DescriptorPoolSlab> = match self.desc_pools.lock() {
            Ok(mut g) => core::mem::take(&mut *g),
            Err(p) => core::mem::take(&mut *p.into_inner()),
        };
        let mut enc = VnEncoder::with_capacity(128 + desc_slabs.len() * 32);
        for slab in desc_slabs {
            wire::encode_destroy_descriptor_pool(&mut enc, self.device_id, slab.pool_id);
        }
        wire::encode_destroy_command_pool(&mut enc, self.device_id, self.cmd_pool_id);
        wire::encode_destroy_device(&mut enc, self.device_id);
        wire::encode_destroy_instance(&mut enc, self.instance_id);
        record_teardown_result(self.ring.submit_async(enc.as_bytes()));
    }
}

/// Bare-metal VirtIO-GPU Venus [`ComputeDevice`] for HR-OS.
#[derive(Debug)]
pub struct HrosVenusDevice {
    pub(crate) core: Arc<VenusCore>,
    device_name: String,
    caps: DeviceCaps,
    compile_counter: AtomicUsize,
}

impl HrosVenusDevice {
    /// Attempts to initialize VirtIO-GPU Venus using [`HrosSyscallTransport`].
    ///
    /// # Errors
    /// Returns [`VenusRingError`] if HR-OS is not booted with a VirtIO-GPU Venus device or
    /// Vulkan device initialization fails.
    pub fn try_new_default() -> Result<(Arc<dyn ComputeDevice>, VenusInitReport), VenusRingError> {
        let (dev, report) = Self::new_with_transport(Arc::new(HrosSyscallTransport))?;
        Ok((dev, report))
    }

    /// Initializes VirtIO-GPU Venus over a caller-supplied [`VenusTransport`].
    ///
    /// # Errors
    /// Returns [`VenusRingError`] if transport probing or Vulkan setup fails.
    pub fn new_with_transport(
        transport: Arc<dyn VenusTransport>,
    ) -> Result<(Arc<Self>, VenusInitReport), VenusRingError> {
        let _gpu_info = transport.gpu_info()?;
        let capset = transport.query_venus_capset()?;
        let ring = VenusRing::connect(transport, capset.supports_blob_id_0 != 0)?;

        // 1. Query renderer Vulkan version and create VkInstance.
        let mut enc = VnEncoder::with_capacity(256);
        wire::encode_enumerate_instance_version(&mut enc);
        let inst_ver = ring.call_sync(enc.as_bytes(), wire::decode_enumerate_instance_version)?;
        let target_api = inst_ver
            .min(capset.vk_xml_version.max(VK_API_VERSION_1_1))
            .clamp(VK_API_VERSION_1_1, VK_API_VERSION_1_2);

        let instance_id = ring.alloc_object_id();
        enc.clear();
        wire::encode_create_instance(&mut enc, target_api, instance_id);
        ring.call_sync(enc.as_bytes(), |dec| {
            dec.expect_cmd_vk_ok(wire::CMD_CREATE_INSTANCE, "vkCreateInstance")
        })?;

        // 2. Enumerate physical devices.
        enc.clear();
        wire::encode_enumerate_physical_devices(&mut enc, instance_id, None);
        let phys_count = ring.call_sync(
            enc.as_bytes(),
            wire::decode_enumerate_physical_devices_count,
        )?;
        if phys_count == 0 {
            return Err(VenusRingError::Wire(wire::WireDecodeError::VkError {
                cmd: "vkEnumeratePhysicalDevices(0)",
                code: -3,
            }));
        }
        let phys_ids: Vec<u64> = (0..phys_count).map(|_| ring.alloc_object_id()).collect();
        enc.clear();
        wire::encode_enumerate_physical_devices(&mut enc, instance_id, Some(&phys_ids));
        ring.call_sync(enc.as_bytes(), |dec| {
            let _c = wire::decode_enumerate_physical_devices_count(dec)?;
            Ok(())
        })?;

        // 3. Rank physical devices (discrete > integrated > virtual > CPU) and query properties.
        let mut best: Option<(u8, u64, PhysicalDeviceProps)> = None;
        for &candidate_id in &phys_ids {
            enc.clear();
            wire::encode_get_physical_device_properties(&mut enc, candidate_id);
            let candidate_props: PhysicalDeviceProps =
                ring.call_sync(enc.as_bytes(), wire::decode_get_physical_device_properties)?;
            let rank = physical_device_rank(candidate_props.device_type);
            let better = match &best {
                Some((cur_rank, _, _)) => rank > *cur_rank,
                None => true,
            };
            if better {
                best = Some((rank, candidate_id, candidate_props));
            }
        }
        let Some((_rank, phys_dev_id, props)) = best else {
            return Err(VenusRingError::Wire(wire::WireDecodeError::VkError {
                cmd: "selectPhysicalDevice",
                code: -3,
            }));
        };

        enc.clear();
        wire::encode_get_physical_device_memory_properties(&mut enc, phys_dev_id);
        let mem_props: PhysicalDeviceMemProps = ring.call_sync(
            enc.as_bytes(),
            wire::decode_get_physical_device_memory_properties,
        )?;

        enc.clear();
        wire::encode_get_queue_family_properties(&mut enc, phys_dev_id, None);
        let (qf_count, _) = ring.call_sync(enc.as_bytes(), |dec| {
            wire::decode_get_queue_family_properties(dec, false)
        })?;
        enc.clear();
        wire::encode_get_queue_family_properties(&mut enc, phys_dev_id, Some(qf_count));
        let (_, qfs) = ring.call_sync(enc.as_bytes(), |dec| {
            wire::decode_get_queue_family_properties(dec, true)
        })?;
        let compute_qf = qfs
            .iter()
            .position(|q| (q.queue_flags & VK_QUEUE_COMPUTE_BIT) != 0 && q.queue_count > 0)
            .ok_or(VenusRingError::Wire(wire::WireDecodeError::VkError {
                cmd: "findComputeQueueFamily",
                code: -3,
            }))? as u32;

        // 4. Create logical VkDevice (3-tier feature negotiation: f16+storage16 -> storage16 -> baseline).
        let device_id = ring.alloc_object_id();
        let candidate_tiers = if target_api >= VK_API_VERSION_1_2 {
            [
                wire::DeviceFeatureSelection {
                    storage_16bit: true,
                    shader_f16: true,
                },
                wire::DeviceFeatureSelection {
                    storage_16bit: true,
                    shader_f16: false,
                },
                wire::DeviceFeatureSelection {
                    storage_16bit: false,
                    shader_f16: false,
                },
            ]
        } else {
            [
                wire::DeviceFeatureSelection {
                    storage_16bit: true,
                    shader_f16: false,
                },
                wire::DeviceFeatureSelection {
                    storage_16bit: false,
                    shader_f16: false,
                },
                wire::DeviceFeatureSelection {
                    storage_16bit: false,
                    shader_f16: false,
                },
            ]
        };
        let mut negotiated_features = wire::DeviceFeatureSelection::default();
        let mut created_device = false;
        let mut last_dev_err: Option<VenusRingError> = None;
        for tier in candidate_tiers {
            enc.clear();
            wire::encode_create_device(&mut enc, phys_dev_id, compute_qf, tier, device_id);
            match ring.call_sync(enc.as_bytes(), |dec| {
                dec.expect_cmd_vk_ok(wire::CMD_CREATE_DEVICE, "vkCreateDevice")
            }) {
                Ok(()) => {
                    negotiated_features = tier;
                    created_device = true;
                    break;
                }
                Err(err) => {
                    last_dev_err = Some(err);
                }
            }
        }
        if !created_device && let Some(err) = last_dev_err {
            return Err(err);
        }
        let storage_16bit_enabled = negotiated_features.storage_16bit;
        let shader_f16_enabled = negotiated_features.shader_f16;

        // 5. Retrieve compute VkQueue via vkGetDeviceQueue2 + VkDeviceQueueTimelineInfoMESA.
        let queue_id = ring.alloc_object_id();
        enc.clear();
        wire::encode_get_device_queue2(
            &mut enc,
            device_id,
            compute_qf,
            COMPUTE_QUEUE_RING_IDX,
            queue_id,
        );
        ring.call_sync(enc.as_bytes(), |dec| {
            dec.expect_cmd(wire::CMD_GET_DEVICE_QUEUE2)
        })?;

        let cmd_pool_id = ring.alloc_object_id();
        enc.clear();
        wire::encode_create_command_pool(&mut enc, device_id, compute_qf, cmd_pool_id);
        ring.call_sync(enc.as_bytes(), |dec| {
            dec.expect_cmd_vk_ok(wire::CMD_CREATE_COMMAND_POOL, "vkCreateCommandPool")
        })?;

        let desc_pool_id = ring.alloc_object_id();
        enc.clear();
        wire::encode_create_descriptor_pool(
            &mut enc,
            device_id,
            DESCRIPTOR_POOL_MAX_SETS,
            desc_pool_id,
        );
        ring.call_sync(enc.as_bytes(), |dec| {
            dec.expect_cmd_vk_ok(wire::CMD_CREATE_DESCRIPTOR_POOL, "vkCreateDescriptorPool")
        })?;

        let vram_bytes: u64 = mem_props
            .heaps
            .iter()
            .filter(|h| (h.flags & VK_MEMORY_HEAP_DEVICE_LOCAL_BIT) != 0)
            .map(|h| h.size)
            .sum();
        let discrete_mask =
            VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT | VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT;
        let discrete_vram_staged = mem_props
            .types
            .iter()
            .any(|mt| (mt.property_flags & discrete_mask) == VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);

        let architecture =
            GpuArchitecture::derive(props.vendor_id, props.device_id, &props.device_name);
        let kernel_tuning = architecture.kernel_tuning();
        let kind_hint = match props.device_type {
            VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU => DeviceKindHint::DiscreteGpu,
            VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU => DeviceKindHint::IntegratedGpu,
            VK_PHYSICAL_DEVICE_TYPE_VIRTUAL_GPU => DeviceKindHint::VirtualGpu,
            VK_PHYSICAL_DEVICE_TYPE_CPU => DeviceKindHint::Cpu,
            _ => DeviceKindHint::Other,
        };
        let min_storage_align = props.min_storage_buffer_offset_alignment.max(16);
        let min_uniform_align = props.min_uniform_buffer_offset_alignment.max(16);
        let min_align = (min_storage_align.max(min_uniform_align) as usize).max(MIN_SUBALLOC_ALIGN);

        let max_storage_range =
            u64::from(props.max_storage_buffer_range).max(MIN_STORAGE_RANGE_BYTES);
        let max_buffer_size = if discrete_vram_staged {
            (vram_bytes / 2).max(max_storage_range)
        } else {
            max_storage_range
        };
        let max_bindings = props.max_per_stage_storage_buffers.clamp(8, 32);
        let caps = DeviceCaps {
            subgroup: SubgroupSupport {
                subgroup_size: kernel_tuning.subgroup_size,
                supports_basic: false,
                supports_arithmetic: false,
            },
            max_storage_buffer_range: max_storage_range,
            max_buffer_size,
            min_storage_buffer_offset_alignment: min_storage_align,
            max_bindings_per_dispatch: max_bindings,
            max_push_constant_size: (props.max_push_constants_size as usize).max(128),
            // Keep `supports_f16` false unless `flm-ops/f16` storage layout is compiled in,
            // preventing `f16`/`f32` buffer stride mismatches in `VulkanPackedIntDotF16` shaders.
            supports_f16: false,
            supports_timestamps: false,
            supports_cooperative_matrix: false,
            supports_cooperative_matrix2: false,
            supports_shader_bfloat16: false,
            supports_metal_objects: false,
            has_integer_dot_product: false,
            max_workgroup_invocations: props.max_compute_work_group_invocations.max(256),
            supports_aliased_storage_bindings: true,
            upload_strategy: if discrete_vram_staged {
                UploadStrategy::StagingBufferCopy
            } else {
                UploadStrategy::DirectUnified
            },
            kind_hint,
            mailbox_support: MailboxSupport::PersistentlyMapped,
            vendor_id: props.vendor_id,
            device_id: props.device_id,
            driver_version: props.driver_version,
            architecture,
            kernel_tuning,
        };

        let report = VenusInitReport {
            device_name: props.device_name.clone(),
            vendor_id: props.vendor_id,
            device_id: props.device_id,
            api_version: target_api,
            vram_bytes,
            storage_16bit_enabled,
            shader_f16_enabled,
            discrete_vram_staged,
        };

        let initial_desc_pool = DescriptorPoolSlab {
            pool_id: desc_pool_id,
            in_flight_sets: 0,
            max_sets: DESCRIPTOR_POOL_MAX_SETS,
        };
        let core = Arc::new(VenusCore {
            ring,
            instance_id,
            device_id,
            queue_id,
            cmd_pool_id,
            desc_pools: Mutex::new(vec![initial_desc_pool]),
            allow_vk_wait_syncs: capset.allow_vk_wait_syncs != 0,
            mem_props,
            min_align,
            slabs: Mutex::new(Vec::new()),
            staging: Mutex::new(None),
            cmd_slots: Mutex::new(Vec::new()),
            last_submitted_fence: Mutex::new(None),
            readbacks: Mutex::new(HashMap::new()),
        });

        Ok((
            Arc::new(Self {
                core,
                device_name: props.device_name,
                caps,
                compile_counter: AtomicUsize::new(0),
            }),
            report,
        ))
    }

    fn alloc_venus_buffer(&self, desc: &BufferDesc) -> Result<Arc<VenusBuffer>, DeviceError> {
        let req_bytes = desc.size_bytes.max(MIN_BUFFER_BYTES);
        let usage = VK_BUFFER_USAGE_STORAGE_BUFFER_BIT
            | VK_BUFFER_USAGE_UNIFORM_BUFFER_BIT
            | VK_BUFFER_USAGE_INDIRECT_BUFFER_BIT
            | VK_BUFFER_USAGE_TRANSFER_SRC_BIT
            | VK_BUFFER_USAGE_TRANSFER_DST_BIT;

        let buf_id = self.core.ring.alloc_object_id();
        let mut enc = VnEncoder::with_capacity(96);
        wire::encode_create_buffer(&mut enc, self.core.device_id, req_bytes, usage, buf_id);
        self.core
            .ring
            .call_sync(enc.as_bytes(), |dec| {
                dec.expect_cmd_vk_ok(wire::CMD_CREATE_BUFFER, "vkCreateBuffer")
            })
            .map_err(|e| DeviceError::AllocationFailed {
                size_bytes: desc.size_bytes,
                reason: e.to_string(),
            })?;

        enc.clear();
        wire::encode_get_buffer_memory_requirements(&mut enc, self.core.device_id, buf_id);
        let mem_reqs = match self
            .core
            .ring
            .call_sync(enc.as_bytes(), wire::decode_get_buffer_memory_requirements)
        {
            Ok(r) => r,
            Err(e) => {
                let mut clean = VnEncoder::with_capacity(32);
                wire::encode_destroy_buffer(&mut clean, self.core.device_id, buf_id);
                record_teardown_result(self.core.ring.submit_async(clean.as_bytes()));
                return Err(DeviceError::AllocationFailed {
                    size_bytes: desc.size_bytes,
                    reason: e.to_string(),
                });
            }
        };

        let (mem_type_idx, map_into_shm) = if !desc.host_visible {
            if let Some(vram_idx) = self
                .core
                .find_pure_device_local_memory_type(mem_reqs.memory_type_bits)
            {
                (vram_idx, false)
            } else if let Some(coh_idx) = self
                .core
                .find_coherent_memory_type(mem_reqs.memory_type_bits)
            {
                (coh_idx, true)
            } else {
                let mut clean = VnEncoder::with_capacity(32);
                wire::encode_destroy_buffer(&mut clean, self.core.device_id, buf_id);
                record_teardown_result(self.core.ring.submit_async(clean.as_bytes()));
                return Err(DeviceError::AllocationFailed {
                    size_bytes: desc.size_bytes,
                    reason: format!(
                        "no compatible DEVICE_LOCAL or HOST_VISIBLE memory type in mask {:#x}",
                        mem_reqs.memory_type_bits
                    ),
                });
            }
        } else if let Some(coh_idx) = self
            .core
            .find_coherent_memory_type(mem_reqs.memory_type_bits)
        {
            (coh_idx, true)
        } else {
            let mut clean = VnEncoder::with_capacity(32);
            wire::encode_destroy_buffer(&mut clean, self.core.device_id, buf_id);
            record_teardown_result(self.core.ring.submit_async(clean.as_bytes()));
            return Err(DeviceError::AllocationFailed {
                size_bytes: desc.size_bytes,
                reason: format!(
                    "no HOST_VISIBLE|HOST_COHERENT memory type in mask {:#x}",
                    mem_reqs.memory_type_bits
                ),
            });
        };

        let (slab_default_bytes, suballoc_threshold) = if map_into_shm {
            (SHM_ARENA_SLAB_BYTES, SHM_SUBALLOC_THRESHOLD)
        } else {
            (VRAM_ARENA_SLAB_BYTES, VRAM_SUBALLOC_THRESHOLD)
        };

        let need = mem_reqs.size as usize;
        let align = (mem_reqs.alignment as usize).max(self.core.min_align);
        let (slab, slab_offset, dedicated) = if need > suballoc_threshold {
            let dedicated_slab = match self
                .core
                .allocate_raw_slab(mem_type_idx, need, map_into_shm)
            {
                Ok(s) => s,
                Err(err) => {
                    let mut clean = VnEncoder::with_capacity(32);
                    wire::encode_destroy_buffer(&mut clean, self.core.device_id, buf_id);
                    record_teardown_result(self.core.ring.submit_async(clean.as_bytes()));
                    return Err(err);
                }
            };
            (Arc::new(Mutex::new(dedicated_slab)), 0usize, true)
        } else {
            let mut pool = match self.core.slabs.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            let mut found = None;
            for candidate in pool.iter() {
                let mut sg = match candidate.lock() {
                    Ok(g) => g,
                    Err(p) => p.into_inner(),
                };
                if sg.mem_type_idx != mem_type_idx || sg.is_host_mapped() != map_into_shm {
                    continue;
                }
                if let Some(aligned_off) = sg.alloc_aligned(need, align) {
                    found = Some((Arc::clone(candidate), aligned_off));
                    break;
                }
            }
            match found {
                Some((s, off)) => (s, off, false),
                None => {
                    let mut fresh = match self.core.allocate_raw_slab(
                        mem_type_idx,
                        slab_default_bytes.max(need),
                        map_into_shm,
                    ) {
                        Ok(s) => s,
                        Err(err) => {
                            let mut clean = VnEncoder::with_capacity(32);
                            wire::encode_destroy_buffer(&mut clean, self.core.device_id, buf_id);
                            record_teardown_result(self.core.ring.submit_async(clean.as_bytes()));
                            return Err(err);
                        }
                    };
                    fresh.used = need;
                    let arc = Arc::new(Mutex::new(fresh));
                    pool.push(Arc::clone(&arc));
                    (arc, 0usize, false)
                }
            }
        };

        let (mem_id, base_va) = {
            let sg = match slab.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            (sg.mem_id, sg.base_user_va())
        };

        enc.clear();
        wire::encode_bind_buffer_memory(
            &mut enc,
            self.core.device_id,
            buf_id,
            mem_id,
            slab_offset as u64,
        );
        if let Err(e) = self.core.ring.call_sync(enc.as_bytes(), |dec| {
            dec.expect_cmd_vk_ok(wire::CMD_BIND_BUFFER_MEMORY, "vkBindBufferMemory")
        }) {
            let mut clean = VnEncoder::with_capacity(64);
            wire::encode_destroy_buffer(&mut clean, self.core.device_id, buf_id);
            if dedicated {
                let sg = match slab.lock() {
                    Ok(g) => g,
                    Err(p) => p.into_inner(),
                };
                sg.release_host_blob_now();
                wire::encode_free_memory(&mut clean, self.core.device_id, sg.mem_id);
            } else {
                let mut sg = match slab.lock() {
                    Ok(g) => g,
                    Err(p) => p.into_inner(),
                };
                sg.free_span(slab_offset, need);
            }
            record_teardown_result(self.core.ring.submit_async(clean.as_bytes()));
            return Err(DeviceError::AllocationFailed {
                size_bytes: desc.size_bytes,
                reason: e.to_string(),
            });
        }

        let owner = Arc::new(VenusBufferOwner {
            core: Arc::clone(&self.core),
            buf_id,
            alloc_bytes: need,
            slab,
            slab_offset,
            dedicated,
        });
        Ok(Arc::new(VenusBuffer {
            core: Arc::clone(&self.core),
            buf_id,
            size_bytes: desc.size_bytes,
            slab_offset,
            mapped_va: base_va.map(|va| va + (slab_offset as u64)),
            owner: Some(owner),
        }))
    }
}

impl ComputeDevice for HrosVenusDevice {
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }

    fn backend_kind(&self) -> BackendKind {
        BackendKind::Vulkan
    }

    fn supports_spirv(&self) -> bool {
        true
    }

    fn name(&self) -> &str {
        &self.device_name
    }

    fn caps(&self) -> &DeviceCaps {
        &self.caps
    }

    fn alloc(&self, desc: &BufferDesc) -> Result<Arc<dyn DeviceBuffer>, DeviceError> {
        let buf = self.alloc_venus_buffer(desc)?;
        Ok(buf)
    }

    fn compile(&self, spec: &KernelSpec<'_>) -> Result<Arc<dyn ComputeKernel>, DeviceError> {
        let compiled: Arc<VenusKernel> = match &spec.source {
            KernelSource::Spirv {
                words,
                bindings,
                workgroup_size,
                push_constant_size,
            } => {
                let reflected: Vec<BindingInfo> = bindings
                    .iter()
                    .map(|&b| BindingInfo {
                        name: None,
                        kind: b,
                        is_write: matches!(b, BindingType::Storage | BindingType::StorageImage2D),
                        ty: None,
                    })
                    .collect();
                VenusKernel::from_spirv(
                    Arc::clone(&self.core),
                    exec::VenusKernelCreateSpec {
                        id: spec.id,
                        entry_point: spec.entry_point,
                        spirv_words: words,
                        binding_types: bindings,
                        bindings_info: reflected,
                        workgroup_size: *workgroup_size,
                        push_constant_size: *push_constant_size,
                    },
                )?
            }
            KernelSource::Wgsl { source, template } => {
                let expanded_cow = match template {
                    Some(tpl) => tpl
                        .expand_for(wgsl_tmpl::TargetDialect::Vulkan)
                        .map(|s| s.as_ref().to_owned())
                        .map_err(|e| DeviceError::CompilationFailed {
                            id: spec.id,
                            reason: e.to_string(),
                        })?,
                    None => (*source).to_owned(),
                };
                let ep = if spec.entry_point.is_empty() {
                    None
                } else {
                    Some(spec.entry_point)
                };
                let (words, layout) =
                    gpu_compute::reflect::compile_wgsl_to_spirv(&expanded_cow, ep).map_err(
                        |e| DeviceError::CompilationFailed {
                            id: spec.id,
                            reason: e.to_string(),
                        },
                    )?;
                let binding_types: Vec<BindingType> =
                    layout.bindings.iter().map(|b| b.kind).collect();
                let pc_size = match layout.push_constants.as_ref().and_then(ReflectedType::size) {
                    Some(sz) => sz as u32,
                    None => 0,
                };
                VenusKernel::from_spirv(
                    Arc::clone(&self.core),
                    exec::VenusKernelCreateSpec {
                        id: spec.id,
                        entry_point: &layout.entry_point,
                        spirv_words: &words,
                        binding_types: &binding_types,
                        bindings_info: layout.bindings,
                        workgroup_size: layout.workgroup_size,
                        push_constant_size: pc_size,
                    },
                )?
            }
            other => {
                return Err(DeviceError::CompilationFailed {
                    id: spec.id,
                    reason: format!(
                        "HrosVenusDevice does not consume {} kernel sources",
                        other.format_name()
                    ),
                });
            }
        };
        self.compile_counter.fetch_add(1, Ordering::Relaxed);
        gpu_compute::device::record_pipeline_compile(&spec.id);
        Ok(compiled)
    }

    fn compile_count(&self) -> usize {
        self.compile_counter.load(Ordering::Relaxed)
    }

    fn is_pipeline_compilation_tracked(&self) -> bool {
        true
    }

    fn recorder(&self) -> Result<Box<dyn CommandRecorder>, DeviceError> {
        VenusRecorder::new(Arc::clone(&self.core)).map(|r| Box::new(r) as Box<dyn CommandRecorder>)
    }

    fn enqueue_read(
        &self,
        buffer: &dyn DeviceBuffer,
        offset: usize,
        len: usize,
    ) -> Result<ReadbackTicket, DeviceError> {
        let Some(vbuf) = buffer.as_any().downcast_ref::<VenusBuffer>() else {
            return Err(DeviceError::Backend {
                message: "enqueue_read received a foreign DeviceBuffer".to_owned(),
            });
        };
        let end = (offset as u64)
            .checked_add(len as u64)
            .ok_or(DeviceError::OutOfBounds {
                offset: offset as u64,
                size: len as u64,
                buffer_size: vbuf.size_bytes,
            })?;
        if end > vbuf.size_bytes {
            return Err(DeviceError::OutOfBounds {
                offset: offset as u64,
                size: len as u64,
                buffer_size: vbuf.size_bytes,
            });
        }
        let fence_id = match self.core.last_submitted_fence.lock() {
            Ok(g) => *g,
            Err(p) => *p.into_inner(),
        };
        let ticket = ReadbackTicket::next();
        let arc_buf = Arc::new(VenusBuffer {
            core: Arc::clone(&vbuf.core),
            buf_id: vbuf.buf_id,
            size_bytes: vbuf.size_bytes,
            slab_offset: vbuf.slab_offset,
            mapped_va: vbuf.mapped_va,
            owner: vbuf.owner.as_ref().map(Arc::clone),
        });
        let mut map = match self.core.readbacks.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        map.insert(
            ticket.id(),
            PendingReadback {
                buffer: arc_buf,
                offset,
                len,
                fence_id,
            },
        );
        Ok(ticket)
    }

    fn poll_read(&self, ticket: ReadbackTicket) -> Result<Option<Vec<u8>>, DeviceError> {
        struct ReadbackSnapshot {
            buffer: Arc<VenusBuffer>,
            offset: usize,
            len: usize,
            fence_id: Option<u64>,
        }
        let snap = {
            let map = match self.core.readbacks.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            let Some(p) = map.get(&ticket.id()) else {
                return Err(DeviceError::Backend {
                    message: format!("unknown ReadbackTicket({})", ticket.id()),
                });
            };
            ReadbackSnapshot {
                buffer: Arc::clone(&p.buffer),
                offset: p.offset,
                len: p.len,
                fence_id: p.fence_id,
            }
        };
        if let Some(fid) = snap.fence_id {
            let mut enc = VnEncoder::with_capacity(32);
            wire::encode_get_fence_status(&mut enc, self.core.device_id, fid);
            let ready = self
                .core
                .ring
                .call_sync(enc.as_bytes(), wire::decode_get_fence_status)
                .map_err(|e| DeviceError::Backend {
                    message: e.to_string(),
                })?;
            if !ready {
                return Ok(None);
            }
        }
        let mut map = match self.core.readbacks.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let _removed = map.remove(&ticket.id());
        drop(map);

        let mut out = vec![0u8; snap.len];
        if snap.len > 0 {
            snap.buffer.read_bytes(snap.offset as u64, &mut out)?;
        }
        Ok(Some(out))
    }
}
