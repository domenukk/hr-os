//! Gallium/Virgl3D wire packet encoder and double-buffered 3D surface bridge for HR-OS Servo.
//!
//! Emits standards-compliant little-endian dword command buffers consumed by upstream
//! `virglrenderer` through `hr_gpu_submit_3d` (Ring-3 `HROS_SYS_GPU_SUBMIT` / Ring-0 driver).

pub const VIRGL_OBJECT_NULL: u32 = 0;
pub const VIRGL_OBJECT_SURFACE: u32 = 8;
pub const VIRGL_CCMD_NOP: u32 = 0;
pub const VIRGL_CCMD_CREATE_OBJECT: u32 = 1;
pub const VIRGL_CCMD_DESTROY_OBJECT: u32 = 3;
pub const VIRGL_CCMD_SET_VIEWPORT_STATE: u32 = 4;
pub const VIRGL_CCMD_SET_FRAMEBUFFER_STATE: u32 = 5;
pub const VIRGL_CCMD_CLEAR: u32 = 7;
pub const VIRGL_CCMD_BLIT: u32 = 16;
pub const VIRGL_CCMD_RESOURCE_COPY_REGION: u32 = 17;
/// End-of-batch barrier paired with the VirtIO-GPU `SUBMIT_3D` completion fence (`NOP = 0`).
pub const VIRGL_CCMD_FINISH: u32 = VIRGL_CCMD_NOP;

pub const PIPE_TEXTURE_2D: u32 = 2;
pub const PIPE_CLEAR_COLOR0: u32 = 1 << 2;
pub const PIPE_MASK_RGBA: u32 = 0x0F;
pub const PIPE_TEX_FILTER_NEAREST: u32 = 0;
pub const PIPE_TEX_FILTER_LINEAR: u32 = 1;
pub const VIRGL_SCANOUT_SURFACE_BIND: u32 = (1 << 1) | (1 << 3) | (1 << 18);
pub const VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM: u32 = 1;
pub const VIRTIO_GPU_CAPSET_VIRGL2: u32 = 2;
pub const MAX_VIRGL_CMD_BYTES: usize = 64 * 1024;
pub const MAX_VIRGL_CMD_DWORDS: usize = MAX_VIRGL_CMD_BYTES / 4;
pub const VIRGL_MAX_COLOR_BUFS: usize = 8;
pub const MAX_VIRGL_CCMD_OPCODE: u32 = 64;

#[inline]
pub const fn virgl_cmd0(cmd: u32, obj: u32, payload_dwords: u32) -> u32 {
    (cmd & 0xFF) | ((obj & 0xFF) << 8) | ((payload_dwords & 0xFFFF) << 16)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VirglEncodeError {
    EmptyStream,
    UnalignedStream,
    BufferOverflow,
    InvalidDimensions,
    TooManyColorBuffers,
    InvalidRect,
    InvalidOpcode,
    TruncatedPacket,
    InvalidPayloadLength,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VirglRect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

impl VirglRect {
    #[inline]
    pub const fn new(x: u32, y: u32, width: u32, height: u32) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }
    #[inline]
    pub const fn is_empty(self) -> bool {
        self.width == 0 || self.height == 0
    }
    #[inline]
    pub fn clamp_to(self, bw: u32, bh: u32) -> Option<Self> {
        if self.is_empty() || self.x >= bw || self.y >= bh {
            return None;
        }
        let (w, h) = (self.width.min(bw - self.x), self.height.min(bh - self.y));
        (w > 0 && h > 0).then_some(Self::new(self.x, self.y, w, h))
    }
    #[inline]
    pub fn union(self, other: Self) -> Self {
        if self.is_empty() {
            return other;
        }
        if other.is_empty() {
            return self;
        }
        let (x0, y0) = (self.x.min(other.x), self.y.min(other.y));
        let x1 = self
            .x
            .saturating_add(self.width)
            .max(other.x.saturating_add(other.width));
        let y1 = self
            .y
            .saturating_add(self.height)
            .max(other.y.saturating_add(other.height));
        Self::new(x0, y0, x1.saturating_sub(x0), y1.saturating_sub(y0))
    }
}

pub fn merge_damage_rects(rects: &[VirglRect], bw: u32, bh: u32) -> Option<VirglRect> {
    rects
        .iter()
        .filter_map(|r| r.clamp_to(bw, bh))
        .reduce(VirglRect::union)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VirglBlitParams {
    pub dst_res: u32,
    pub src_res: u32,
    pub format: u32,
    pub dst_rect: VirglRect,
    pub src_rect: VirglRect,
    pub filter: u32,
    pub mask: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VirglCopyRegionParams {
    pub dst_res: u32,
    pub dst_x: u32,
    pub dst_y: u32,
    pub src_res: u32,
    pub src_rect: VirglRect,
}

#[derive(Clone, Debug, Default)]
pub struct Virgl3dEncoder {
    words: Vec<u32>,
}

impl Virgl3dEncoder {
    pub fn new() -> Self {
        Self {
            words: Vec::with_capacity(64),
        }
    }
    pub fn clear(&mut self) {
        self.words.clear();
    }
    #[inline]
    pub fn dwords(&self) -> &[u32] {
        &self.words
    }
    pub fn to_le_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.words.len() * 4);
        for &w in &self.words {
            out.extend_from_slice(&w.to_le_bytes());
        }
        out
    }
    fn push(&mut self, slice: &[u32]) -> Result<(), VirglEncodeError> {
        if self
            .words
            .len()
            .checked_add(slice.len())
            .is_none_or(|n| n > MAX_VIRGL_CMD_DWORDS)
        {
            return Err(VirglEncodeError::BufferOverflow);
        }
        self.words.extend_from_slice(slice);
        Ok(())
    }
    pub fn create_surface(
        &mut self,
        handle: u32,
        res: u32,
        fmt: u32,
    ) -> Result<(), VirglEncodeError> {
        if handle == 0 || res == 0 {
            return Err(VirglEncodeError::InvalidDimensions);
        }
        self.push(&[
            virgl_cmd0(VIRGL_CCMD_CREATE_OBJECT, VIRGL_OBJECT_SURFACE, 5),
            handle,
            res,
            fmt,
            0,
            0,
        ])
    }
    pub fn destroy_surface(&mut self, handle: u32) -> Result<(), VirglEncodeError> {
        if handle == 0 {
            return Err(VirglEncodeError::InvalidDimensions);
        }
        self.push(&[
            virgl_cmd0(VIRGL_CCMD_DESTROY_OBJECT, VIRGL_OBJECT_SURFACE, 1),
            handle,
        ])
    }
    pub fn set_framebuffer_state(
        &mut self,
        zsurf: u32,
        cbufs: &[u32],
    ) -> Result<(), VirglEncodeError> {
        if cbufs.len() > VIRGL_MAX_COLOR_BUFS {
            return Err(VirglEncodeError::TooManyColorBuffers);
        }
        let h = virgl_cmd0(
            VIRGL_CCMD_SET_FRAMEBUFFER_STATE,
            VIRGL_OBJECT_NULL,
            (2 + cbufs.len()) as u32,
        );
        self.push(&[h, cbufs.len() as u32, zsurf])?;
        self.push(cbufs)
    }
    pub fn set_viewport_state(
        &mut self,
        slot: u32,
        w: u32,
        h: u32,
    ) -> Result<(), VirglEncodeError> {
        if w == 0 || h == 0 {
            return Err(VirglEncodeError::InvalidDimensions);
        }
        let (hw, hh) = ((w as f32) * 0.5, (h as f32) * 0.5);
        self.push(&[
            virgl_cmd0(VIRGL_CCMD_SET_VIEWPORT_STATE, VIRGL_OBJECT_NULL, 7),
            slot,
            hw.to_bits(),
            (-hh).to_bits(),
            0.5f32.to_bits(),
            hw.to_bits(),
            hh.to_bits(),
            0.5f32.to_bits(),
        ])
    }
    pub fn clear_buffers(
        &mut self,
        mask: u32,
        c: [f32; 4],
        depth: f64,
        stencil: u32,
    ) -> Result<(), VirglEncodeError> {
        let db = depth.to_bits();
        self.push(&[
            virgl_cmd0(VIRGL_CCMD_CLEAR, VIRGL_OBJECT_NULL, 8),
            mask,
            c[0].to_bits(),
            c[1].to_bits(),
            c[2].to_bits(),
            c[3].to_bits(),
            db as u32,
            (db >> 32) as u32,
            stencil,
        ])
    }
    pub fn blit(&mut self, p: VirglBlitParams) -> Result<(), VirglEncodeError> {
        let (dr, sr) = (p.dst_rect, p.src_rect);
        if p.dst_res == 0
            || p.src_res == 0
            || dr.is_empty()
            || sr.is_empty()
            || dr.x.checked_add(dr.width).is_none()
            || dr.y.checked_add(dr.height).is_none()
            || sr.x.checked_add(sr.width).is_none()
            || sr.y.checked_add(sr.height).is_none()
        {
            return Err(VirglEncodeError::InvalidRect);
        }
        let s0 = (p.mask & 0xFF) | ((p.filter & 0x03) << 8);
        self.push(&[virgl_cmd0(VIRGL_CCMD_BLIT, VIRGL_OBJECT_NULL, 21), s0, 0, 0])?;
        self.push(&[
            p.dst_res, 0, p.format, dr.x, dr.y, 0, dr.width, dr.height, 1,
        ])?;
        self.push(&[
            p.src_res, 0, p.format, sr.x, sr.y, 0, sr.width, sr.height, 1,
        ])
    }
    pub fn resource_copy_region(
        &mut self,
        p: VirglCopyRegionParams,
    ) -> Result<(), VirglEncodeError> {
        let sr = p.src_rect;
        if p.dst_res == 0
            || p.src_res == 0
            || sr.is_empty()
            || p.dst_x.checked_add(sr.width).is_none()
            || p.dst_y.checked_add(sr.height).is_none()
            || sr.x.checked_add(sr.width).is_none()
            || sr.y.checked_add(sr.height).is_none()
        {
            return Err(VirglEncodeError::InvalidRect);
        }
        self.push(&[
            virgl_cmd0(VIRGL_CCMD_RESOURCE_COPY_REGION, VIRGL_OBJECT_NULL, 13),
            p.dst_res,
            0,
            p.dst_x,
            p.dst_y,
            0,
        ])?;
        self.push(&[p.src_res, 0, sr.x, sr.y, 0, sr.width, sr.height, 1])
    }
    pub fn finish(&mut self) -> Result<(), VirglEncodeError> {
        self.push(&[virgl_cmd0(VIRGL_CCMD_FINISH, VIRGL_OBJECT_NULL, 0)])
    }
}

pub fn validate_virgl_stream_bytes(bytes: &[u8]) -> Result<usize, VirglEncodeError> {
    if bytes.is_empty() {
        return Err(VirglEncodeError::EmptyStream);
    }
    if bytes.len() > MAX_VIRGL_CMD_BYTES {
        return Err(VirglEncodeError::BufferOverflow);
    }
    if (bytes.len() & 3) != 0 {
        return Err(VirglEncodeError::UnalignedStream);
    }
    let total = bytes.len() / 4;
    let dw = |i: usize| -> Result<u32, VirglEncodeError> {
        let b = bytes
            .get(i * 4..i * 4 + 4)
            .ok_or(VirglEncodeError::TruncatedPacket)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    let (mut idx, mut count) = (0usize, 0usize);
    while idx < total {
        let hdr = dw(idx)?;
        let (cmd, obj, len) = (hdr & 0xFF, (hdr >> 8) & 0xFF, (hdr >> 16) as usize);
        if cmd > MAX_VIRGL_CCMD_OPCODE {
            return Err(VirglEncodeError::InvalidOpcode);
        }
        let next = idx
            .checked_add(1)
            .and_then(|v| v.checked_add(len))
            .ok_or(VirglEncodeError::TruncatedPacket)?;
        if next > total {
            return Err(VirglEncodeError::TruncatedPacket);
        }
        let bad = match cmd {
            VIRGL_CCMD_CREATE_OBJECT => obj == 0 || len == 0,
            VIRGL_CCMD_DESTROY_OBJECT => len == 0,
            VIRGL_CCMD_SET_VIEWPORT_STATE => len < 7 || (len - 1) % 6 != 0,
            VIRGL_CCMD_SET_FRAMEBUFFER_STATE => {
                len < 2 || {
                    let n = dw(idx + 1)? as usize;
                    n > VIRGL_MAX_COLOR_BUFS || len < 2 + n
                }
            }
            VIRGL_CCMD_CLEAR => len != 8,
            VIRGL_CCMD_BLIT => len != 21,
            VIRGL_CCMD_RESOURCE_COPY_REGION => len != 13,
            _ => false,
        };
        if bad {
            return Err(VirglEncodeError::InvalidPayloadLength);
        }
        idx = next;
        count += 1;
    }
    Ok(count)
}

#[derive(Clone, Copy)]
pub enum VirglGpuOp<'a> {
    CreateCtx(u32, &'a [u8]),
    Import3d(u32, u32, u32, u32, u32, *mut u8, usize),
    Transfer3d(u32, u32, bool, VirglRect, u32),
    Submit3d(u32, &'a [u8]),
    WaitFence(u64),
    DestroyResource(u32),
    DestroyCtx(u32),
}

pub trait VirglGpuTransport {
    fn exec(&mut self, op: VirglGpuOp<'_>) -> Result<u64, i64>;
}

#[derive(Default)]
pub struct HrosGpuFfiTransport;

#[cfg(all(not(test), target_os = "none"))]
extern "C" {
    fn hr_gpu_ctx_create(capset: u32, name: *const u8, len: usize) -> i64;
    fn hr_gpu_import_3d(
        ctx: u32,
        tgt: u32,
        fmt: u32,
        bind: u32,
        w: u32,
        h: u32,
        p: *mut u8,
        n: usize,
    ) -> i64;
    fn hr_gpu_submit_3d(ctx: u32, cmd: *const u8, len: usize) -> i64;
    fn hr_gpu_transfer_3d(
        ctx: u32,
        res: u32,
        to_h: u32,
        x: u32,
        y: u32,
        w: u32,
        h: u32,
        stride: u32,
    ) -> i64;
    fn hr_gpu_wait_fence(fence_id: u64) -> i64;
    fn hr_gpu_destroy_resource(res_id: u32) -> i64;
    fn hr_gpu_destroy_ctx(ctx_id: u32) -> i64;
}

impl VirglGpuTransport for HrosGpuFfiTransport {
    fn exec(&mut self, _op: VirglGpuOp<'_>) -> Result<u64, i64> {
        #[cfg(all(not(test), target_os = "none"))]
        {
            let rc = unsafe {
                match _op {
                    VirglGpuOp::CreateCtx(cap, name) => {
                        hr_gpu_ctx_create(cap, name.as_ptr(), name.len())
                    }
                    VirglGpuOp::Import3d(c, f, b, w, h, p, n) => {
                        hr_gpu_import_3d(c, PIPE_TEXTURE_2D, f, b, w, h, p, n)
                    }
                    VirglGpuOp::Transfer3d(c, r, th, rc, st) => {
                        hr_gpu_transfer_3d(c, r, u32::from(th), rc.x, rc.y, rc.width, rc.height, st)
                    }
                    VirglGpuOp::Submit3d(c, cmd) => hr_gpu_submit_3d(c, cmd.as_ptr(), cmd.len()),
                    VirglGpuOp::WaitFence(f) => hr_gpu_wait_fence(f),
                    VirglGpuOp::DestroyResource(r) => hr_gpu_destroy_resource(r),
                    VirglGpuOp::DestroyCtx(c) => hr_gpu_destroy_ctx(c),
                }
            };
            return if rc >= 0 { Ok(rc as u64) } else { Err(rc) };
        }
        #[cfg(any(test, not(target_os = "none")))]
        Err(-38)
    }
}

/// Manages double-buffered Virgl3D surfaces and submits encoded Virgl3D streams on present/resize.
pub struct Virgl3dSurfaceBridge<T: VirglGpuTransport> {
    transport: T,
    ctx_id: u32,
    width: u32,
    height: u32,
    res_ids: [u32; 2],
    surface_handles: [u32; 2],
    next_handle: u32,
    front_slot: usize,
    buf_synced: [bool; 2],
    prev_damage: Option<VirglRect>,
    last_fence: u64,
    flip_count: u64,
    teardown_error_count: u64,
    encoder: Virgl3dEncoder,
    destroyed: bool,
}

impl<T: VirglGpuTransport> Virgl3dSurfaceBridge<T> {
    pub fn init(
        mut transport: T,
        width: u32,
        height: u32,
        backings: [(*mut u8, usize); 2],
    ) -> Result<Self, i64> {
        if width == 0 || height == 0 {
            return Err(-22);
        }
        let ctx_id = transport.exec(VirglGpuOp::CreateCtx(
            VIRTIO_GPU_CAPSET_VIRGL2,
            b"hros-servo-virgl",
        ))? as u32;
        if ctx_id == 0 {
            return Err(-22);
        }
        let mut br = Self {
            transport,
            ctx_id,
            width,
            height,
            res_ids: [0, 0],
            surface_handles: [0, 0],
            next_handle: 1,
            front_slot: 0,
            buf_synced: [false, false],
            prev_damage: None,
            last_fence: 0,
            flip_count: 0,
            teardown_error_count: 0,
            encoder: Virgl3dEncoder::new(),
            destroyed: false,
        };
        if let Err(err) = br.allocate_pair(width, height, backings) {
            br.teardown_all();
            return Err(err);
        }
        Ok(br)
    }

    fn alloc_handle(&mut self) -> u32 {
        let h = self.next_handle;
        self.next_handle = self.next_handle.wrapping_add(1).max(1);
        h
    }

    fn destroy_res(&mut self, res_id: u32) {
        if res_id != 0 {
            match self.transport.exec(VirglGpuOp::DestroyResource(res_id)) {
                Ok(_ok) => {}
                Err(_err) => {
                    self.teardown_error_count = self.teardown_error_count.saturating_add(1);
                }
            }
        }
    }

    fn submit_batch(
        &mut self,
        build: impl FnOnce(&mut Virgl3dEncoder) -> Result<(), VirglEncodeError>,
    ) -> Result<u64, i64> {
        self.encoder.clear();
        build(&mut self.encoder).map_err(|_enc_err| -22)?;
        self.encoder.finish().map_err(|_fin_err| -22)?;
        let wire = self.encoder.to_le_bytes();
        let fence = self
            .transport
            .exec(VirglGpuOp::Submit3d(self.ctx_id, &wire))?;
        if fence > 0 {
            let _waited = self.transport.exec(VirglGpuOp::WaitFence(fence))?;
            self.last_fence = self.last_fence.max(fence);
        }
        Ok(fence)
    }

    fn allocate_pair(
        &mut self,
        width: u32,
        height: u32,
        backings: [(*mut u8, usize); 2],
    ) -> Result<(), i64> {
        let mut new_res = [0u32; 2];
        for (slot, &(ptr, len)) in backings.iter().enumerate() {
            let op = VirglGpuOp::Import3d(
                self.ctx_id,
                VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM,
                VIRGL_SCANOUT_SURFACE_BIND,
                width,
                height,
                ptr,
                len,
            );
            match self.transport.exec(op) {
                Ok(id) if id > 0 => new_res[slot] = id as u32,
                Ok(_zero_id) => {
                    for &c in &new_res[..slot] {
                        self.destroy_res(c);
                    }
                    return Err(-22);
                }
                Err(err) => {
                    for &c in &new_res[..slot] {
                        self.destroy_res(c);
                    }
                    return Err(err);
                }
            }
        }
        let (h0, h1) = (self.alloc_handle(), self.alloc_handle());
        if let Err(err) = self.submit_batch(|enc| {
            enc.create_surface(h0, new_res[0], VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM)?;
            enc.create_surface(h1, new_res[1], VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM)?;
            enc.set_framebuffer_state(0, &[h0])?;
            enc.set_viewport_state(0, width, height)?;
            enc.clear_buffers(PIPE_CLEAR_COLOR0, [0.06, 0.09, 0.16, 1.0], 1.0, 0)
        }) {
            for r in new_res {
                self.destroy_res(r);
            }
            return Err(err);
        }
        self.width = width;
        self.height = height;
        self.res_ids = new_res;
        self.surface_handles = [h0, h1];
        self.front_slot = 0;
        self.buf_synced = [false, false];
        self.prev_damage = None;
        Ok(())
    }

    fn release_pair(&mut self) {
        let handles = self.surface_handles;
        self.surface_handles = [0, 0];
        if handles != [0, 0] {
            match self.submit_batch(|enc| {
                for h in handles {
                    if h != 0 {
                        enc.destroy_surface(h)?;
                    }
                }
                Ok(())
            }) {
                Ok(_fence) => {}
                Err(_err) => {
                    self.teardown_error_count = self.teardown_error_count.saturating_add(1);
                }
            }
        }
        for slot in 0..2 {
            let id = self.res_ids[slot];
            self.res_ids[slot] = 0;
            self.destroy_res(id);
        }
    }

    pub fn resize(
        &mut self,
        width: u32,
        height: u32,
        backings: [(*mut u8, usize); 2],
    ) -> Result<(), i64> {
        if width == 0 || height == 0 {
            return Err(-22);
        }
        if width == self.width && height == self.height && self.res_ids[0] != 0 {
            return Ok(());
        }
        self.release_pair();
        self.allocate_pair(width, height, backings)
    }

    pub fn present_damage(
        &mut self,
        rects: &[VirglRect],
        use_blit: bool,
    ) -> Result<Option<u64>, i64> {
        let Some(merged) = merge_damage_rects(rects, self.width, self.height) else {
            return Ok(None);
        };
        let back = self.front_slot ^ 1;
        let (front_res, back_res, back_h) = (
            self.res_ids[self.front_slot],
            self.res_ids[back],
            self.surface_handles[back],
        );
        if front_res == 0 || back_res == 0 || back_h == 0 {
            return Err(-19);
        }
        let sync = if !self.buf_synced[back] {
            VirglRect::new(0, 0, self.width, self.height)
        } else {
            self.prev_damage.map_or(merged, |p| p.union(merged))
        };
        let xf = self.transport.exec(VirglGpuOp::Transfer3d(
            self.ctx_id,
            back_res,
            true,
            sync,
            self.width.saturating_mul(4),
        ))?;
        self.last_fence = self.last_fence.max(xf);
        let (w, h) = (self.width, self.height);
        let fence = self.submit_batch(|enc| {
            enc.set_framebuffer_state(0, &[back_h])?;
            enc.set_viewport_state(0, w, h)?;
            if use_blit {
                enc.blit(VirglBlitParams {
                    dst_res: front_res,
                    src_res: back_res,
                    format: VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM,
                    dst_rect: sync,
                    src_rect: sync,
                    filter: PIPE_TEX_FILTER_NEAREST,
                    mask: PIPE_MASK_RGBA,
                })
            } else {
                enc.resource_copy_region(VirglCopyRegionParams {
                    dst_res: front_res,
                    dst_x: sync.x,
                    dst_y: sync.y,
                    src_res: back_res,
                    src_rect: sync,
                })
            }
        })?;
        self.front_slot = back;
        self.buf_synced[back] = true;
        self.prev_damage = Some(merged);
        self.flip_count = self.flip_count.saturating_add(1);
        Ok(Some(fence))
    }

    pub fn teardown_all(&mut self) {
        if self.destroyed {
            return;
        }
        self.destroyed = true;
        self.release_pair();
        if self.ctx_id != 0 {
            match self.transport.exec(VirglGpuOp::DestroyCtx(self.ctx_id)) {
                Ok(_ok) => {}
                Err(_err) => {
                    self.teardown_error_count = self.teardown_error_count.saturating_add(1);
                }
            }
            self.ctx_id = 0;
        }
    }

    pub fn front_slot(&self) -> usize {
        self.front_slot
    }
    pub fn front_resource_id(&self) -> u32 {
        self.res_ids[self.front_slot]
    }
    pub fn back_resource_id(&self) -> u32 {
        self.res_ids[self.front_slot ^ 1]
    }
    pub fn flip_count(&self) -> u64 {
        self.flip_count
    }
    pub fn dimensions(&self) -> (u32, u32) {
        (self.width, self.height)
    }
    pub fn teardown_error_count(&self) -> u64 {
        self.teardown_error_count
    }
    pub fn transport(&self) -> &T {
        &self.transport
    }
}

impl<T: VirglGpuTransport> Drop for Virgl3dSurfaceBridge<T> {
    fn drop(&mut self) {
        self.teardown_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockTransport {
        next_ctx: u32,
        next_res: u32,
        next_fence: u64,
        transfers: Vec<(u32, VirglRect)>,
        destroyed_res: Vec<u32>,
    }

    impl VirglGpuTransport for MockTransport {
        fn exec(&mut self, op: VirglGpuOp<'_>) -> Result<u64, i64> {
            match op {
                VirglGpuOp::CreateCtx(cap, _) => {
                    assert_eq!(cap, VIRTIO_GPU_CAPSET_VIRGL2);
                    self.next_ctx += 1;
                    Ok(u64::from(self.next_ctx))
                }
                VirglGpuOp::Import3d(_, fmt, bind, ..) => {
                    assert_eq!(
                        (fmt, bind),
                        (VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM, VIRGL_SCANOUT_SURFACE_BIND)
                    );
                    self.next_res += 1;
                    Ok(u64::from(self.next_res))
                }
                VirglGpuOp::Transfer3d(_, r, to_h, rc, _) => {
                    assert!(to_h);
                    self.transfers.push((r, rc));
                    self.next_fence += 1;
                    Ok(self.next_fence)
                }
                VirglGpuOp::Submit3d(_, cmd) => {
                    validate_virgl_stream_bytes(cmd).expect("valid Virgl3D wire stream");
                    self.next_fence += 1;
                    Ok(self.next_fence)
                }
                VirglGpuOp::WaitFence(_) | VirglGpuOp::DestroyCtx(_) => Ok(0),
                VirglGpuOp::DestroyResource(r) => {
                    self.destroyed_res.push(r);
                    Ok(0)
                }
            }
        }
    }

    #[test]
    fn virgl_packets_validation_bounds_and_double_buffer_flips() {
        let mut enc = Virgl3dEncoder::new();
        enc.create_surface(1, 32, 1).expect("surface");
        enc.set_framebuffer_state(0, &[1]).expect("fb");
        enc.set_viewport_state(0, 1280, 720).expect("vp");
        enc.clear_buffers(PIPE_CLEAR_COLOR0, [0.1, 0.2, 0.3, 1.0], 1.0, 0)
            .expect("clear");
        let r = VirglRect::new(10, 20, 100, 50);
        enc.blit(VirglBlitParams {
            dst_res: 32,
            src_res: 33,
            format: 1,
            dst_rect: r,
            src_rect: r,
            filter: PIPE_TEX_FILTER_LINEAR,
            mask: PIPE_MASK_RGBA,
        })
        .expect("blit");
        enc.resource_copy_region(VirglCopyRegionParams {
            dst_res: 32,
            dst_x: 0,
            dst_y: 0,
            src_res: 33,
            src_rect: VirglRect::new(0, 0, 64, 64),
        })
        .expect("copy");
        enc.finish().expect("finish");
        let d = enc.dwords();
        assert_eq!(
            (d[0], d[6], d[10], d[18], d[27], d[49], d[63]),
            (
                virgl_cmd0(VIRGL_CCMD_CREATE_OBJECT, VIRGL_OBJECT_SURFACE, 5),
                virgl_cmd0(VIRGL_CCMD_SET_FRAMEBUFFER_STATE, 0, 3),
                virgl_cmd0(VIRGL_CCMD_SET_VIEWPORT_STATE, 0, 7),
                virgl_cmd0(VIRGL_CCMD_CLEAR, 0, 8),
                virgl_cmd0(VIRGL_CCMD_BLIT, 0, 21),
                virgl_cmd0(VIRGL_CCMD_RESOURCE_COPY_REGION, 0, 13),
                virgl_cmd0(VIRGL_CCMD_FINISH, 0, 0),
            )
        );
        assert_eq!(validate_virgl_stream_bytes(&enc.to_le_bytes()), Ok(7));
        assert_eq!(
            validate_virgl_stream_bytes(&[0u8; 3]),
            Err(VirglEncodeError::UnalignedStream)
        );
        assert_eq!(
            validate_virgl_stream_bytes(&virgl_cmd0(VIRGL_CCMD_CLEAR, 0, 8).to_le_bytes()),
            Err(VirglEncodeError::TruncatedPacket)
        );
        assert_eq!(
            validate_virgl_stream_bytes(&virgl_cmd0(200, 0, 0).to_le_bytes()),
            Err(VirglEncodeError::InvalidOpcode)
        );
        assert_eq!(
            enc.set_framebuffer_state(0, &[1; 9]),
            Err(VirglEncodeError::TooManyColorBuffers)
        );

        let (mut b0, mut b1) = (vec![0u8; 800 * 600 * 4], vec![0u8; 800 * 600 * 4]);
        let mock = MockTransport {
            next_ctx: 15,
            next_res: 31,
            next_fence: 0,
            transfers: Vec::new(),
            destroyed_res: Vec::new(),
        };
        let mut br = Virgl3dSurfaceBridge::init(
            mock,
            800,
            600,
            [(b0.as_mut_ptr(), b0.len()), (b1.as_mut_ptr(), b1.len())],
        )
        .expect("init");
        assert_eq!(
            (
                br.front_slot(),
                br.front_resource_id(),
                br.back_resource_id()
            ),
            (0, 32, 33)
        );
        assert_eq!(br.present_damage(&[], false), Ok(None));
        assert!(br
            .present_damage(&[VirglRect::new(10, 20, 40, 30)], false)
            .expect("f1")
            .is_some());
        assert_eq!(
            (
                br.front_slot(),
                br.front_resource_id(),
                br.transport().transfers[0].1
            ),
            (1, 33, VirglRect::new(0, 0, 800, 600))
        );
        assert!(br
            .present_damage(
                &[
                    VirglRect::new(100, 50, 20, 20),
                    VirglRect::new(140, 60, 30, 40)
                ],
                true
            )
            .expect("f2")
            .is_some());
        assert!(br
            .present_damage(&[VirglRect::new(150, 80, 10, 10)], false)
            .expect("f3")
            .is_some());
        assert_eq!(
            (
                br.front_slot(),
                br.flip_count(),
                br.transport().transfers[2].1
            ),
            (1, 3, VirglRect::new(100, 50, 70, 50))
        );
        let (mut r0, mut r1) = (vec![0u8; 1024 * 768 * 4], vec![0u8; 1024 * 768 * 4]);
        br.resize(
            1024,
            768,
            [(r0.as_mut_ptr(), r0.len()), (r1.as_mut_ptr(), r1.len())],
        )
        .expect("resize");
        assert_eq!(
            (
                br.dimensions(),
                br.front_resource_id(),
                br.back_resource_id(),
                br.teardown_error_count()
            ),
            ((1024, 768), 34, 35, 0)
        );
        assert_eq!(br.transport().destroyed_res, vec![32, 33]);
    }
}
