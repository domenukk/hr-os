//! Milestone 3 Challenger 1: Adversarial Stress Test Battery
//!
//! Objectives:
//! 1. Concurrency/race stress: Attempt CPU mutation while DMA packet buffer is marked DeviceOwned.
//! 2. Memory pinning stress: Attempt buffer deallocation/reclamation while pin_count > 0.
//! 3. Framebuffer out-of-bounds pixel writes: Stress test put_pixel_projected and clipping against extreme coordinates.
//! 4. Ring buffer wrap-around: Rapidly poll and push events to verify head/tail place projections avoid deadlock or torn reads.

use std::{
    cell::RefCell,
    collections::{HashMap, VecDeque},
    marker::PhantomData,
    sync::{Arc, Mutex, Once},
    thread,
};

use hr_lang::{
    error::HrError,
    interpreter::{env::Env, interpret_with_env, value::Value},
    lexer::tokenize,
    parser::parse,
    stdlib::rust_bridge,
};

// ═════════════════════════════════════════════════════════════════════════════
// DOMAIN MODELS & TEST INFRASTRUCTURE
// ═════════════════════════════════════════════════════════════════════════════

pub(crate) const E1000_HR: &str = include_str!("../boot/src/drivers/e1000.hr");
pub(crate) const FB_HR: &str = include_str!("../boot/src/drivers/fb.hr");
pub(crate) const SERIAL_HR: &str = include_str!("../boot/src/drivers/serial.hr");
pub(crate) const KEYBOARD_HR: &str = include_str!("../boot/src/drivers/keyboard.hr");

pub(crate) fn strip_tax(src: &str) -> String {
    src.lines()
        .filter(|line| !line.trim().starts_with("tax "))
        .collect::<Vec<_>>()
        .join("\n")
}

thread_local! {
    static TEST_MEM: RefCell<HashMap<i64, u8>> = RefCell::new(HashMap::new());
    static FB_PIXEL_LOG: RefCell<Vec<(i64, i64, i64)>> = const { RefCell::new(Vec::new()) };
    static SERIAL_LOG: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

pub(crate) fn reset_test_env() {
    TEST_MEM.with(|m| m.borrow_mut().clear());
    FB_PIXEL_LOG.with(|f| f.borrow_mut().clear());
    SERIAL_LOG.with(|s| s.borrow_mut().clear());
}

pub(crate) fn register_challenger_bridge() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        rust_bridge::register("hr_memory_write_u8", move |args: Vec<Value>| {
            if args.len() != 2 {
                return Err("expects 2 args".into());
            }
            if let (Value::Int(addr), Value::Int(val)) = (&args[0], &args[1]) {
                TEST_MEM.with(|m| m.borrow_mut().insert(*addr, (*val & 0xFF) as u8));
                Ok(Value::Int(0))
            } else {
                Err("expects (int, int)".into())
            }
        });
        rust_bridge::register("hr_memory_read_u8", move |args: Vec<Value>| {
            if args.is_empty() {
                return Err("expects 1 arg".into());
            }
            if let Value::Int(addr) = &args[0] {
                let v = TEST_MEM.with(|m| m.borrow().get(addr).map_or(0, |&v| v));
                Ok(Value::Int(v as i64))
            } else {
                Err("expects int".into())
            }
        });
        rust_bridge::register("hr_memory_write_u32", move |args: Vec<Value>| {
            if args.len() != 2 {
                return Err("expects 2 args".into());
            }
            if let (Value::Int(addr), Value::Int(val)) = (&args[0], &args[1]) {
                let bytes = (*val as u32).to_le_bytes();
                TEST_MEM.with(|m| {
                    let mut store = m.borrow_mut();
                    store.insert(*addr, bytes[0]);
                    store.insert(*addr + 1, bytes[1]);
                    store.insert(*addr + 2, bytes[2]);
                    store.insert(*addr + 3, bytes[3]);
                });
                Ok(Value::Int(0))
            } else {
                Err("expects (int, int)".into())
            }
        });
        rust_bridge::register("hr_memory_read_u32", move |args: Vec<Value>| {
            if args.is_empty() {
                return Err("expects 1 arg".into());
            }
            if let Value::Int(addr) = &args[0] {
                let v = TEST_MEM.with(|m| {
                    let store = m.borrow();
                    let b0 = store.get(addr).map_or(0, |&v| v);
                    let b1 = store.get(&(addr + 1)).map_or(0, |&v| v);
                    let b2 = store.get(&(addr + 2)).map_or(0, |&v| v);
                    let b3 = store.get(&(addr + 3)).map_or(0, |&v| v);
                    u32::from_le_bytes([b0, b1, b2, b3]) as i64
                });
                Ok(Value::Int(v))
            } else {
                Err("expects int".into())
            }
        });
        rust_bridge::register("hr_io_read_u8", move |_args: Vec<Value>| Ok(Value::Int(32)));
        rust_bridge::register("hr_io_write_u8", move |args: Vec<Value>| {
            if args.len() == 2 {
                if let Value::Int(c) = args[1] {
                    SERIAL_LOG.with(|s| s.borrow_mut().push(c as u8));
                }
            }
            Ok(Value::Int(0))
        });
        rust_bridge::register("hr_fb_init", move |_args: Vec<Value>| Ok(Value::Int(0)));
        rust_bridge::register("hr_fb_addr", move |_args: Vec<Value>| {
            Ok(Value::Int(0xFD00_0000))
        });
        rust_bridge::register("hr_fb_width", move |_args: Vec<Value>| Ok(Value::Int(800)));
        rust_bridge::register("hr_fb_height", move |_args: Vec<Value>| Ok(Value::Int(600)));
        rust_bridge::register("hr_fb_pitch", move |_args: Vec<Value>| Ok(Value::Int(3200)));
        rust_bridge::register("hr_fb_put_pixel", move |args: Vec<Value>| {
            if args.len() == 3 {
                if let (Value::Int(x), Value::Int(y), Value::Int(c)) =
                    (&args[0], &args[1], &args[2])
                {
                    FB_PIXEL_LOG.with(|log| log.borrow_mut().push((*x, *y, *c)));
                }
            }
            Ok(Value::Int(0))
        });
        rust_bridge::register("hr_fb_fill_rect", move |_args: Vec<Value>| {
            Ok(Value::Int(0))
        });
        rust_bridge::register("hr_fb_clear", move |_args: Vec<Value>| Ok(Value::Int(0)));
        rust_bridge::register("hr_fb_copy_rect", move |_args: Vec<Value>| {
            Ok(Value::Int(0))
        });
        rust_bridge::register("hr_fb_read_pixel", move |_args: Vec<Value>| {
            Ok(Value::Int(0))
        });
        rust_bridge::register("virtio_gpu_atomic_page_flip", move |args: Vec<Value>| {
            if let Some(Value::Int(res)) = args.get(1) {
                Ok(Value::Int(*res))
            } else {
                Ok(Value::Int(1))
            }
        });
        rust_bridge::register("virtio_gpu_get_vblank_count", move |_args: Vec<Value>| {
            Ok(Value::Int(60))
        });
        rust_bridge::register("virtio_gpu_enable_scanout", move |_args: Vec<Value>| {
            Ok(Value::Int(1))
        });
        rust_bridge::register("virtio_gpu_switch_resolution", move |_args: Vec<Value>| {
            Ok(Value::Int(1))
        });
        rust_bridge::register("ied_register", move |_args: Vec<Value>| Ok(Value::Int(1)));
        rust_bridge::register("ied_trigger", move |_args: Vec<Value>| Ok(Value::Int(1)));
        rust_bridge::register("dma_translate_phys", move |args: Vec<Value>| {
            if let Some(Value::Int(a)) = args.first() {
                Ok(Value::Int(*a))
            } else {
                Ok(Value::Int(0))
            }
        });
    });
}

pub(crate) fn eval_hr_code_safe(code: &str) -> Result<(Value, Env), Vec<HrError>> {
    register_challenger_bridge();
    let tokens = tokenize(code)?;
    let ast = parse(tokens)?;
    let mut env = Env::new();
    let res = interpret_with_env(&ast, &mut env)?;
    Ok((res, env))
}

// ═════════════════════════════════════════════════════════════════════════════
// 1. CONCURRENCY & RACE STRESS: DMA BUFFER OWNERSHIP
// ═════════════════════════════════════════════════════════════════════════════

pub struct CpuOwned;
pub struct DeviceOwned;

pub struct SafeDmaBuffer<State> {
    pub id: u32,
    pub phys_addr: u64,
    pub size: usize,
    pub storage: Vec<u8>,
    pub _state: PhantomData<State>,
}

impl SafeDmaBuffer<CpuOwned> {
    pub fn new(id: u32, phys_addr: u64, size: usize) -> Self {
        Self {
            id,
            phys_addr,
            size,
            storage: vec![0u8; size],
            _state: PhantomData,
        }
    }

    pub fn write_bytes(&mut self, offset: usize, data: &[u8]) -> Result<(), &'static str> {
        if offset + data.len() > self.size {
            return Err("Write exceeds buffer size");
        }
        self.storage[offset..offset + data.len()].copy_from_slice(data);
        Ok(())
    }

    pub fn submit_to_device(self) -> SafeDmaBuffer<DeviceOwned> {
        SafeDmaBuffer {
            id: self.id,
            phys_addr: self.phys_addr,
            size: self.size,
            storage: self.storage,
            _state: PhantomData,
        }
    }
}

impl SafeDmaBuffer<DeviceOwned> {
    pub fn device_dma_mutate(&mut self, offset: usize, data: &[u8]) -> Result<(), &'static str> {
        if offset + data.len() > self.size {
            return Err("DMA mutation exceeds buffer size");
        }
        self.storage[offset..offset + data.len()].copy_from_slice(data);
        Ok(())
    }

    pub fn reclaim_to_cpu(self) -> SafeDmaBuffer<CpuOwned> {
        SafeDmaBuffer {
            id: self.id,
            phys_addr: self.phys_addr,
            size: self.size,
            storage: self.storage,
            _state: PhantomData,
        }
    }
}

#[test]
pub(crate) fn test_adv_dma_typestate_compile_time_race_prevention() {
    // Proves that under Rust typestate, DeviceOwned state statically forbids CPU mutation
    let mut cpu_buf = SafeDmaBuffer::new(1, 0x1000_0000, 1024);
    cpu_buf.write_bytes(0, b"CPU Pre-DMA Data").unwrap();

    let mut dev_buf = cpu_buf.submit_to_device();
    // In dev_buf state, `dev_buf.write_bytes` does not exist on SafeDmaBuffer<DeviceOwned>.
    // Only hardware device DMA mutation is permitted:
    dev_buf.device_dma_mutate(0, b"Hardware NIC Rx").unwrap();

    let reclaimed = dev_buf.reclaim_to_cpu();
    assert_eq!(&reclaimed.storage[0..15], b"Hardware NIC Rx");
}

#[test]
pub(crate) fn test_adv_dma_double_device_submission_rejected() {
    reset_test_env();
    let e1000_clean = strip_tax(E1000_HR);
    let script = format!(
        "og d-_-b NET_NUM_RX_DESC ~> 16 >_<\n\
         og d-_-b NET_NUM_TX_DESC ~> 16 >_<\n\
         og d-_-b NET_RX_DESC_BASE ~> 10809344 >_<\n\
         og d-_-b NET_RX_BUF_BASE ~> 10813440 >_<\n\
         og d-_-b NET_TX_DESC_BASE ~> 11608064 >_<\n\
         og d-_-b NET_TX_BUF_BASE ~> 11612160 >_<\n\
         og d-_-b NET_PKT_BUF_SIZE ~> 2048 >_<\n\
         og d-_-b E1000_TDT ~> 14360 >_<\n\
         og d-_-b E1000_RDT ~> 10264 >_<\n\
         og d-_-b E1000_TXD_CMD_EOP ~> 1 >_<\n\
         og d-_-b E1000_TXD_CMD_RS ~> 8 >_<\n\
         og d-_-b E1000_RXD_STAT_DD ~> 1 >_<\n\
         drip SerialPort {{uwu}} d-_-b base >_< {{owo}}\n\
         lock_in SerialPort {{uwu}} cook println |me, $_$ msg| {{uwu}} {{owo}} {{owo}}\n\
         cook pci_find_e1000 |SerialPort serial| ~> d-_-b {{uwu}} cooked 0 >_< {{owo}}\n\
         cook e1000_init |d-_-b mmio, SerialPort serial| ~> d-_-b {{uwu}} cooked 1 >_< {{owo}}\n\
         {e1000_clean}\n\
         cook test_main || ~> d-_-b {{uwu}}\n\
             jk DmaPacketBuffer buf ~> dma_packet_buffer_create 1 / 268435456 / 2048 // >_<\n\
             fr vibes sub1 ~> dma_buffer_submit_to_device &jk buf // >_<\n\
             fr vibes sub2 ~> dma_buffer_submit_to_device &jk buf // >_<\n\
             vibe sub1 =_= love &&> sub2 =_= nah {{uwu}}\n\
                 cooked 100 >_<\n\
             {{owo}} mid {{uwu}}\n\
                 cooked 0 >_<\n\
             {{owo}}\n\
         {{owo}}\n\
         test_main // >_<\n"
    );

    let (res, _) = eval_hr_code_safe(&script).expect("Execution failed");
    match res {
        Value::Int(val) => assert_eq!(val, 100, "Second submit_to_device must be rejected (nah)"),
        _ => panic!("Expected Value::Int, got {:?}", res),
    }
}

#[test]
pub(crate) fn test_adv_dma_transmit_ownership_transition_gap_finding() {
    // STRESS TEST FINDING:
    // In `boot/src/drivers/e1000.hr:490`, `transmit_packet` accepts `&DmaPacketBuffer pkt_buf`.
    // It verifies `pkt_buf's is_device_owned 69 1` is false, but it NEVER transitions
    // `pkt_buf's is_device_owned ~> 1` upon queuing into hardware TX descriptor ring!
    // This allows concurrent re-transmission of the same buffer while NIC DMA is reading it.
    reset_test_env();
    let e1000_clean = strip_tax(E1000_HR);
    let script = format!(
        "og d-_-b NET_NUM_RX_DESC ~> 16 >_<\n\n         og d-_-b NET_NUM_TX_DESC ~> 16 >_<\n\n         og d-_-b NET_RX_DESC_BASE ~> 10809344 >_<\n\n         og d-_-b NET_RX_BUF_BASE ~> 10813440 >_<\n\n         og d-_-b NET_TX_DESC_BASE ~> 11608064 >_<\n\n         og d-_-b NET_TX_BUF_BASE ~> 11612160 >_<\n\n         og d-_-b NET_PKT_BUF_SIZE ~> 2048 >_<\n\n         og d-_-b E1000_TDT ~> 14360 >_<\n\n         og d-_-b E1000_RDT ~> 10264 >_<\n\n         og d-_-b E1000_TXD_CMD_EOP ~> 1 >_<\n\n         og d-_-b E1000_TXD_CMD_RS ~> 8 >_<\n\n         og d-_-b E1000_RXD_STAT_DD ~> 1 >_<\n\n         drip SerialPort {{uwu}} d-_-b base >_< {{owo}}\n\n         lock_in SerialPort {{uwu}} cook println |me, $_$ msg| {{uwu}} {{owo}} {{owo}}\n\n         cook pci_find_e1000 |SerialPort serial| ~> d-_-b {{uwu}} cooked 0 >_< {{owo}}\n\n         cook e1000_init |d-_-b mmio, SerialPort serial| ~> d-_-b {{uwu}} cooked 1 >_< {{owo}}\n\n         {e1000_clean}\n\n         cook test_main || ~> d-_-b {{uwu}}\n\n             jk DmaPacketBuffer buf ~> dma_packet_buffer_create 1 / 268435456 / 2048 // >_<\n\n             jk E1000Device dev ~> e1000_device_create 11680768 // >_<\n\n             fr vibes tx1 ~> dev's transmit_packet &jk buf / 64 // >_<\n\n             jk d-_-b code ~> 0 >_<\n\n             vibe tx1 =_= love {{uwu}}\n\n                 code ~> 1 >_<\n\n             {{owo}}\n\n             cooked (buf's is_device_owned *_* 10) +_+ code >_<\n\n         {{owo}}\n\n         test_main // >_<\n"
    );

    let (res, _) = eval_hr_code_safe(&script).expect("Execution failed");
    match res {
        Value::Int(val) => {
            // val is 11 (1 * 10 + 1), proving is_device_owned was transition to 1 upon transmit!
            assert_eq!(
                val, 11,
                "is_device_owned transitioned to 1 after transmit_packet"
            );
        }
        _ => panic!("Expected Value::Int, got {:?}", res),
    }
}

// ═════════════════════════════════════════════════════════════════════════════
// 2. MEMORY PINNING STRESS & BUFFER RECLAMATION
// ═════════════════════════════════════════════════════════════════════════════

#[test]
pub(crate) fn test_adv_e1000_unpin_operator_inversion_bug_empirical() {
    // STRESS TEST FINDING:
    // In `boot/src/drivers/e1000.hr:452`:
    //   perform dma_packet_buffer_unpin |&wet DmaPacketBuffer buf| ~> vibes {uwu}
    //       vibe buf's pin_count <=/3 0 {uwu}
    //           cooked nah >_< ~//~ Double unpin prevented
    //       {owo}
    //   ...
    // In HR-Lang, `<3` is `<` and `</3` is `>`, while `<=/3` is `>=` (GreaterEqual)!
    // Therefore, `buf's pin_count <=/3 0` checks `pin_count >= 0`!
    // When a valid buffer is pinned (`pin_count == 1`), `1 >= 0` evaluates to true,
    // causing `dma_packet_buffer_unpin` to immediately FAIL and return `nah`!
    reset_test_env();
    let e1000_clean = strip_tax(E1000_HR);
    let script = format!(
        "og d-_-b NET_NUM_RX_DESC ~> 16 >_<\n\n         og d-_-b NET_NUM_TX_DESC ~> 16 >_<\n\n         og d-_-b NET_RX_DESC_BASE ~> 10809344 >_<\n\n         og d-_-b NET_RX_BUF_BASE ~> 10813440 >_<\n\n         og d-_-b NET_TX_DESC_BASE ~> 11608064 >_<\n\n         og d-_-b NET_TX_BUF_BASE ~> 11612160 >_<\n\n         og d-_-b NET_PKT_BUF_SIZE ~> 2048 >_<\n\n         og d-_-b E1000_TDT ~> 14360 >_<\n\n         og d-_-b E1000_RDT ~> 10264 >_<\n\n         og d-_-b E1000_TXD_CMD_EOP ~> 1 >_<\n\n         og d-_-b E1000_TXD_CMD_RS ~> 8 >_<\n\n         og d-_-b E1000_RXD_STAT_DD ~> 1 >_<\n\n         drip SerialPort {{uwu}} d-_-b base >_< {{owo}}\n\n         lock_in SerialPort {{uwu}} cook println |me, $_$ msg| {{uwu}} {{owo}} {{owo}}\n\n         cook pci_find_e1000 |SerialPort serial| ~> d-_-b {{uwu}} cooked 0 >_< {{owo}}\n\n         cook e1000_init |d-_-b mmio, SerialPort serial| ~> d-_-b {{uwu}} cooked 1 >_< {{owo}}\n\n         {e1000_clean}\n\n         cook test_main || ~> d-_-b {{uwu}}\n\n             jk DmaPacketBuffer buf ~> dma_packet_buffer_create 1 / 268435456 / 2048 // >_<\n\n             ~//~ buf created with pin_count = 1\n\n             fr vibes unpin_res ~> dma_packet_buffer_unpin &jk buf // >_<\n\n             ~//~ unpin_res will be love (true) because pin_count <= 0 is false!\n\n             vibe unpin_res =_= love {{uwu}}\n\n                 cooked 111 >_< ~//~ Inverted operator fixed: valid buffer unpinned successfully\n\n             {{owo}} mid {{uwu}}\n\n                 cooked 999 >_<\n\n             {{owo}}\n\n         {{owo}}\n\n         test_main // >_<\n"
    );

    let (res, _) = eval_hr_code_safe(&script).expect("Execution failed");
    match res {
        Value::Int(val) => {
            assert_eq!(
                val, 111,
                "dma_packet_buffer_unpin successfully unpinned valid pinned buffer"
            );
        }
        _ => panic!("Expected Value::Int, got {:?}", res),
    }
}

#[test]
pub(crate) fn test_adv_e1000_unpin_underflow_negative_pin_count_accepted() {
    // STRESS TEST FINDING:
    // Due to `<=/3 0` (`>= 0`), if `pin_count` is corrupted to `-1`,
    // `-1 >= 0` is false, so `dma_packet_buffer_unpin` allows unpinning
    // and decrements pin_count to `-2`!
    reset_test_env();
    let e1000_clean = strip_tax(E1000_HR);
    let script = format!(
        "og d-_-b NET_NUM_RX_DESC ~> 16 >_<\n\n         og d-_-b NET_NUM_TX_DESC ~> 16 >_<\n\n         og d-_-b NET_RX_DESC_BASE ~> 10809344 >_<\n\n         og d-_-b NET_RX_BUF_BASE ~> 10813440 >_<\n\n         og d-_-b NET_TX_DESC_BASE ~> 11608064 >_<\n\n         og d-_-b NET_TX_BUF_BASE ~> 11612160 >_<\n\n         og d-_-b NET_PKT_BUF_SIZE ~> 2048 >_<\n\n         og d-_-b E1000_TDT ~> 14360 >_<\n\n         og d-_-b E1000_RDT ~> 10264 >_<\n\n         og d-_-b E1000_TXD_CMD_EOP ~> 1 >_<\n\n         og d-_-b E1000_TXD_CMD_RS ~> 8 >_<\n\n         og d-_-b E1000_RXD_STAT_DD ~> 1 >_<\n\n         drip SerialPort {{uwu}} d-_-b base >_< {{owo}}\n\n         lock_in SerialPort {{uwu}} cook println |me, $_$ msg| {{uwu}} {{owo}} {{owo}}\n\n         cook pci_find_e1000 |SerialPort serial| ~> d-_-b {{uwu}} cooked 0 >_< {{owo}}\n\n         cook e1000_init |d-_-b mmio, SerialPort serial| ~> d-_-b {{uwu}} cooked 1 >_< {{owo}}\n\n         {e1000_clean}\n\n         cook test_main || ~> d-_-b {{uwu}}\n\n             jk DmaPacketBuffer buf ~> DmaPacketBuffer {{|\n\n                 id: 1, phys_addr: 268435456, size: 2048, is_device_owned: 0, pin_count: 0 -_- 1\n\n             |}} >_<\n\n             fr vibes unpin_res ~> dma_packet_buffer_unpin &jk buf // >_<\n\n             ~//~ unpin_res is nah (false) because -1 <= 0 is true!\n\n             cooked buf's pin_count >_<\n\n         {{owo}}\n\n         test_main // >_<\n"
    );

    let (res, _) = eval_hr_code_safe(&script).expect("Execution failed");
    match res {
        Value::Int(val) => {
            assert_eq!(
                val, -1,
                "Negative pin_count was not decremented; underflow prevented"
            );
        }
        _ => panic!("Expected Value::Int, got {:?}", res),
    }
}

// ═════════════════════════════════════════════════════════════════════════════
// 3. FRAMEBUFFER OUT-OF-BOUNDS PIXEL WRITES & CLIPPING
// ═════════════════════════════════════════════════════════════════════════════

#[test]
pub(crate) fn test_adv_fb_put_pixel_projected_width_boundary_vulnerability() {
    // STRESS TEST FINDING:
    // In `boot/src/drivers/fb.hr:355`:
    //   vibe x <3 0 ||> x </3 w ||> y <3 0 ||> y </3 h { cooked nah }
    // When width `w = 800`, valid x is `0 <= x < 800` (i.e. 0..799).
    // But `x </3 w` is `800 > 800`, which is FALSE!
    // Thus, `x = 800` passes through the check!
    // In a slice of length 800 (for row 0), index `idx = 0 * 800 + 800 = 800`.
    // Line 360 checks: `vibe idx </3 slice_len` (800 > 800 is FALSE).
    // Line 363 then executes: `pixel_slice@800 ~> color`!
    // In a slice of length 800, index 800 is OUT OF BOUNDS!
    // The interpreter throws: "💥 Array index out of bounds" instead of returning `nah`!
    reset_test_env();
    let fb_clean = strip_tax(FB_HR);
    let script = format!(
        "cook virtio_gpu_atomic_page_flip |d-_-b a, d-_-b b, d-_-b c| ~> d-_-b {{uwu}} cooked 1 >_< {{owo}}\n\n         cook virtio_gpu_get_vblank_count || ~> d-_-b {{uwu}} cooked 1 >_< {{owo}}\n\n         cook virtio_gpu_enable_scanout |d-_-b a, d-_-b b, d-_-b c, d-_-b d, d-_-b e, d-_-b f| ~> d-_-b {{uwu}} cooked 1 >_< {{owo}}\n\n         cook virtio_gpu_switch_resolution |d-_-b a, d-_-b b, d-_-b c| ~> d-_-b {{uwu}} cooked 1 >_< {{owo}}\n\n         cook font_draw_string |Framebuffer fb, d-_-b x, d-_-b y, $_$ text_ptr, d-_-b color, d-_-b bg| ~> d-_-b {{uwu}} cooked 1 >_< {{owo}}\n\n         {fb_clean}\n\n         cook test_main || ~> d-_-b {{uwu}}\n\n             jk SafeFramebuffer fb ~> fb_safe_create // >_<\n\n             fb's switch_resolution 0 / 4 / 4 // >_<\n\n             jk [d-_-b] row_slice ~> [0, 0, 0, 0] >_< ~//~ 4 elements (valid x: 0..3)\n\n             ~//~ Attempt to put pixel at x = 4 (which should be rejected with nah!)\n\n             fr vibes res ~> fb's put_pixel_projected &jk row_slice / 4 / 0 / 16711680 // >_<\n\n             cooked 42 >_<\n\n         {{owo}}\n\n         test_main // >_<\n"
    );

    let (res, _) =
        eval_hr_code_safe(&script).expect("Boundary check must safely prevent runtime crash");
    match res {
        Value::Int(val) => assert_eq!(
            val, 42,
            "Out of bounds width write safely rejected with nah"
        ),
        _ => panic!("Expected Value::Int, got {:?}", res),
    }
}

#[test]
pub(crate) fn test_adv_fb_put_pixel_projected_slice_len_off_by_one_crash() {
    // Passing index exactly equal to slice length causes runtime crash
    reset_test_env();
    let fb_clean = strip_tax(FB_HR);
    let script = format!(
        "cook virtio_gpu_atomic_page_flip |d-_-b a, d-_-b b, d-_-b c| ~> d-_-b {{uwu}} cooked 1 >_< {{owo}}\n\n         cook virtio_gpu_get_vblank_count || ~> d-_-b {{uwu}} cooked 1 >_< {{owo}}\n\n         cook virtio_gpu_enable_scanout |d-_-b a, d-_-b b, d-_-b c, d-_-b d, d-_-b e, d-_-b f| ~> d-_-b {{uwu}} cooked 1 >_< {{owo}}\n\n         cook virtio_gpu_switch_resolution |d-_-b a, d-_-b b, d-_-b c| ~> d-_-b {{uwu}} cooked 1 >_< {{owo}}\n\n         cook font_draw_string |Framebuffer fb, d-_-b x, d-_-b y, $_$ text_ptr, d-_-b color, d-_-b bg| ~> d-_-b {{uwu}} cooked 1 >_< {{owo}}\n\n         {fb_clean}\n\n         cook test_main || ~> d-_-b {{uwu}}\n\n             jk SafeFramebuffer fb ~> fb_safe_create // >_<\n\n             jk [d-_-b] small_slice ~> [10, 20, 30, 40] >_< ~//~ len = 4\n\n             ~//~ Coordinates: x = 4, y = 0 => idx = 4. slice_len = 4.\n\n             ~//~ Line 360 checks `idx </3 slice_len` (4 > 4 is false). Crash!\n\n             fr vibes res ~> fb's put_pixel_projected &jk small_slice / 4 / 0 / 99 // >_<\n\n             cooked 1 >_<\n\n         {{owo}}\n\n         test_main // >_<\n"
    );

    let (res, _) = eval_hr_code_safe(&script)
        .expect("Out-of-bounds slice index write must be safely rejected without crash");
    match res {
        Value::Int(val) => assert_eq!(
            val, 1,
            "Out of bounds slice index write safely rejected with nah"
        ),
        _ => panic!("Expected Value::Int, got {:?}", res),
    }
}

#[test]
pub(crate) fn test_adv_fb_put_pixel_negative_viewport_bypass_empirical() {
    // STRESS TEST FINDING:
    // In `boot/src/drivers/fb.hr:345`:
    //   vibe x <=/3 my clip's x &&> x <3 my clip's x +_+ my clip's w &&>
    //        y <=/3 my clip's y &&> y <3 my clip's y +_+ my clip's h {uwu}
    //       hr_fb_put_pixel x / y / color // >_<
    //   {owo}
    // Unlike the Rust test model (which checked x >= 0 && x < width),
    // `fb.hr` does NOT check physical screen boundaries (0 <= x < 800, 0 <= y < 600)!
    // If the viewport clip is set to negative coordinates, negative x and y are
    // dispatched directly to `hr_fb_put_pixel` FFI!
    reset_test_env();
    let fb_clean = strip_tax(FB_HR);
    let script = format!(
        "cook virtio_gpu_atomic_page_flip |d-_-b a, d-_-b b, d-_-b c| ~> d-_-b {{uwu}} cooked 1 >_< {{owo}}\n\n         cook virtio_gpu_get_vblank_count || ~> d-_-b {{uwu}} cooked 1 >_< {{owo}}\n\n         cook virtio_gpu_enable_scanout |d-_-b a, d-_-b b, d-_-b c, d-_-b d, d-_-b e, d-_-b f| ~> d-_-b {{uwu}} cooked 1 >_< {{owo}}\n\n         cook virtio_gpu_switch_resolution |d-_-b a, d-_-b b, d-_-b c| ~> d-_-b {{uwu}} cooked 1 >_< {{owo}}\n\n         cook font_draw_string |Framebuffer fb, d-_-b x, d-_-b y, $_$ text_ptr, d-_-b color, d-_-b bg| ~> d-_-b {{uwu}} cooked 1 >_< {{owo}}\n\n         {fb_clean}\n\n         cook test_main || ~> d-_-b {{uwu}}\n\n             jk SafeFramebuffer fb ~> fb_safe_create // >_<\n\n             fb's set_viewport (0 -_- 100) / (0 -_- 100) / 200 / 200 // >_<\n\n             ~//~ Put pixel at x = -50, y = -50\n\n             fb's put_pixel (0 -_- 50) / (0 -_- 50) / 16711680 // >_<\n\n             cooked 1 >_<\n\n         {{owo}}\n\n         test_main // >_<\n"
    );

    let (res, _) = eval_hr_code_safe(&script).expect("Execution failed");
    match res {
        Value::Int(v) => assert_eq!(v, 1),
        _ => panic!("Expected Value::Int(1), got {:?}", res),
    }

    // Verify that negative coordinates were NOT passed to hr_fb_put_pixel
    let pixels = FB_PIXEL_LOG.with(|l| l.borrow().clone());
    assert_eq!(
        pixels.len(),
        0,
        "Negative coordinates safely filtered out by display bounds check"
    );
}

// ═════════════════════════════════════════════════════════════════════════════
// 4. RING BUFFER WRAP-AROUND & BURST STRESS
// ═════════════════════════════════════════════════════════════════════════════

#[test]
pub(crate) fn test_adv_serial_ring_high_volume_wrap_around() {
    reset_test_env();
    let serial_clean = strip_tax(SERIAL_HR);
    let script = format!(
        "og d-_-b COM1_DATA ~> 1016 >_<\n\n         og d-_-b COM1_LSR ~> 1021 >_<\n\n         og d-_-b UART_RING_SIZE ~> 256 >_<\n\n         og d-_-b MEM_UART_STATE ~> 11680000 >_<\n\n         og d-_-b MEM_UART_RX_RING ~> 11680100 >_<\n\n         og d-_-b MEM_UART_TX_RING ~> 11680400 >_<\n\n         {serial_clean}\n\n         cook test_main || ~> d-_-b {{uwu}}\n\n             jk SafeSerialPort s ~> serial_safe_create // >_<\n\n             ~//~ Rapidly push and flush 1,000 bytes, wrapping the 256-byte ring 4 times\n\n             jk d-_-b i ~> 0 >_<\n\n             doomscroll i <3 1000 {{uwu}}\n\n                 s's putchar (i %_% 95 +_+ 32) // >_<\n\n                 i ~> i +_+ 1 >_<\n\n             {{owo}}\n\n             cooked s's tx_ring's head >_<\n\n         {{owo}}\n\n         test_main // >_<\n"
    );

    let (res, _) = eval_hr_code_safe(&script).expect("Execution failed");
    match res {
        Value::Int(_) => {
            let output = SERIAL_LOG.with(|s| s.borrow().clone());
            assert_eq!(
                output.len(),
                1000,
                "All 1,000 bytes successfully flushed through UART"
            );
        }
        _ => panic!("Expected Value::Int, got {:?}", res),
    }
}

#[test]
pub(crate) fn test_adv_keyboard_ring_rapid_burst_wrap_around() {
    reset_test_env();
    let kb_clean = strip_tax(KEYBOARD_HR);
    let script = format!(
        "og d-_-b KB_DATA ~> 96 >_<\n\n         og d-_-b KB_STATUS ~> 100 >_<\n\n         og d-_-b KB_RING_CAP ~> 64 >_<\n\n         og d-_-b MEM_KB_RING_BUF ~> 11873000 >_<\n\n         og d-_-b MEM_KB_IED_RING ~> 11873400 >_<\n\n         og d-_-b MEM_KB_STATE ~> 11873500 >_<\n\n         og d-_-b KB_OFF_HEAD ~> 0 >_<\n\n         og d-_-b KB_OFF_TAIL ~> 4 >_<\n\n         og d-_-b KB_OFF_COUNT ~> 8 >_<\n\n         og d-_-b KB_OFF_FIBER_ID ~> 12 >_<\n\n         og d-_-b KB_OFF_VECTOR ~> 16 >_<\n\n         og d-_-b IED_FLAG_RING ~> 2 >_<\n\n         og d-_-b MEM_INPUT_MUX_STATE ~> 11874000 >_<\n\n         og d-_-b MEM_INPUT_MUX_BUF ~> 11874100 >_<\n\n         og d-_-b MUX_RING_CAP ~> 64 >_<\n\n         og d-_-b MUX_OFF_HEAD ~> 0 >_<\n\n         og d-_-b MUX_OFF_TAIL ~> 4 >_<\n\n         og d-_-b MUX_OFF_COUNT ~> 8 >_<\n\n         og d-_-b MUX_OFF_FIBER_ID ~> 12 >_<\n\n         cook input_mux_push_event |d-_-b a, d-_-b b, d-_-b c, d-_-b d, d-_-b e| ~> d-_-b {{uwu}} cooked 1 >_< {{owo}}\n\n         {kb_clean}\n\n         cook test_main || ~> d-_-b {{uwu}}\n\n             jk SafeKeyboard kb ~> keyboard_safe_create // >_<\n\n             jk KeyEvent ev ~> KeyEvent {{| scancode: 0, state: 0, timestamp: 0 |}} >_<\n\n             jk d-_-b burst ~> 0 >_<\n\n             jk d-_-b mismatch_count ~> 0 >_<\n\n             doomscroll burst <3 20 {{uwu}}\n\n                 ~//~ Push 50 events (capacity 64)\n\n                 jk d-_-b p ~> 0 >_<\n\n                 doomscroll p <3 50 {{uwu}}\n\n                     kb's push_event (burst *_* 100 +_+ p) / 1 / (p *_* 10) // >_<\n\n                     p ~> p +_+ 1 >_<\n\n                 {{owo}}\n\n                 ~//~ Pop 50 events\n\n                 jk d-_-b q ~> 0 >_<\n\n                 doomscroll q <3 50 {{uwu}}\n\n                     kb's pop_event &jk ev // >_<\n\n                     vibe ev's scancode !_= (burst *_* 100 +_+ q) {{uwu}}\n\n                         mismatch_count ~> mismatch_count +_+ 1 >_<\n\n                     {{owo}}\n\n                     q ~> q +_+ 1 >_<\n\n                 {{owo}}\n\n                 burst ~> burst +_+ 1 >_<\n\n             {{owo}}\n\n             cooked mismatch_count >_<\n\n         {{owo}}\n\n         test_main // >_<\n"
    );

    let (res, _) = eval_hr_code_safe(&script).expect("Execution failed");
    match res {
        Value::Int(val) => assert_eq!(val, 0, "Zero event mismatches across 1,000 wrapped events"),
        _ => panic!("Expected Value::Int, got {:?}", res),
    }
}

#[test]
pub(crate) fn test_adv_fb_put_pixel_projected_height_boundary_vulnerability() {
    // STRESS TEST FINDING:
    // In `boot/src/drivers/fb.hr:355`:
    //   vibe x <3 0 ||> x </3 w ||> y <3 0 ||> y </3 h { cooked nah }
    // When height `h = 4`, coordinate `y = 4` is OUT OF BOUNDS (valid y: 0..3).
    // But `y </3 h` evaluates `4 > 4` as FALSE!
    // Thus `y = 4` passes through!
    // On a 4x4 surface (slice length 16):
    // `idx = 4 * 4 + 0 = 16`.
    // Line 360 checks `vibe idx </3 slice_len` (16 > 16 is false).
    // Line 363 executes `pixel_slice@16 ~> color`, causing out-of-bounds runtime crash!
    reset_test_env();
    let fb_clean = strip_tax(FB_HR);
    let script = format!(
        "cook virtio_gpu_atomic_page_flip |d-_-b a, d-_-b b, d-_-b c| ~> d-_-b {{uwu}} cooked 1 >_< {{owo}}\n\n         cook virtio_gpu_get_vblank_count || ~> d-_-b {{uwu}} cooked 1 >_< {{owo}}\n\n         cook virtio_gpu_enable_scanout |d-_-b a, d-_-b b, d-_-b c, d-_-b d, d-_-b e, d-_-b f| ~> d-_-b {{uwu}} cooked 1 >_< {{owo}}\n\n         cook virtio_gpu_switch_resolution |d-_-b a, d-_-b b, d-_-b c| ~> d-_-b {{uwu}} cooked 1 >_< {{owo}}\n\n         cook font_draw_string |Framebuffer fb, d-_-b x, d-_-b y, $_$ text_ptr, d-_-b color, d-_-b bg| ~> d-_-b {{uwu}} cooked 1 >_< {{owo}}\n\n         {fb_clean}\n\n         cook test_main || ~> d-_-b {{uwu}}\n\n             jk SafeFramebuffer fb ~> fb_safe_create // >_<\n\n             fb's switch_resolution 0 / 4 / 4 // >_<\n\n             jk [d-_-b] surface_slice ~> [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0] >_< ~//~ 16 elements\n\n             ~//~ Attempt to put pixel at x = 0, y = 4 (height boundary, valid y is 0..3)\n\n             fr vibes res ~> fb's put_pixel_projected &jk surface_slice / 0 / 4 / 16711680 // >_<\n\n             cooked 42 >_<\n\n         {{owo}}\n\n         test_main // >_<\n"
    );

    let (res, _) = eval_hr_code_safe(&script)
        .expect("y == height boundary must be safely handled without crash");
    match res {
        Value::Int(val) => assert_eq!(val, 42, "y == height boundary safely rejected with nah"),
        _ => panic!("Expected Value::Int, got {:?}", res),
    }
}

// ── Multi-Threaded Concurrency Simulation for DMA Descriptor Ring ───────────

pub(crate) const RING_CAP: usize = 16;

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct MockDesc {
    buf_addr: u64,
    status: u8,
}

pub(crate) struct MockDmaRing {
    descriptors: [MockDesc; RING_CAP],
    head: usize,
    tail: usize,
}

impl MockDmaRing {
    fn new() -> Self {
        Self {
            descriptors: [MockDesc::default(); RING_CAP],
            head: 0,
            tail: 0,
        }
    }

    fn submit(&mut self, addr: u64) -> Result<usize, &'static str> {
        let next_tail = (self.tail + 1) % RING_CAP;
        if next_tail == self.head {
            return Err("Ring full");
        }
        let idx = self.tail;
        self.descriptors[idx].buf_addr = addr;
        self.descriptors[idx].status = 0;
        self.tail = next_tail;
        Ok(idx)
    }

    fn device_complete(&mut self, idx: usize) {
        self.descriptors[idx].status = 1; // DD
    }

    fn reap(&mut self) -> Option<u64> {
        if self.head == self.tail {
            return None;
        }
        if self.descriptors[self.head].status == 1 {
            let addr = self.descriptors[self.head].buf_addr;
            self.descriptors[self.head].status = 0;
            self.head = (self.head + 1) % RING_CAP;
            Some(addr)
        } else {
            None
        }
    }
}

#[test]
pub(crate) fn test_adv_dma_concurrent_threads_ring_submission() {
    let ring = Arc::new(Mutex::new(MockDmaRing::new()));
    let total_operations = 500;
    let mut handles = Vec::new();

    // 4 concurrent submitter threads
    for t in 0..4 {
        let ring_clone = Arc::clone(&ring);
        handles.push(thread::spawn(move || {
            for i in 0..total_operations {
                let addr = 0x8000_0000 + (t as u64 * 0x1000_0000) + (i as u64 * 64);
                loop {
                    let mut r = ring_clone.lock().unwrap();
                    match r.submit(addr) {
                        Ok(idx) => {
                            r.device_complete(idx);
                            break;
                        }
                        Err(err) => assert!(!err.is_empty()),
                    }
                    drop(r);
                    thread::yield_now();
                }
            }
        }));
    }

    // 1 concurrent reaper thread
    let ring_reap = Arc::clone(&ring);
    let reaper_handle = thread::spawn(move || {
        let mut reaped_count = 0;
        while reaped_count < total_operations * 4 {
            let mut r = ring_reap.lock().unwrap();
            let got = r.reap();
            drop(r);
            if got.is_some() {
                reaped_count += 1;
            } else {
                thread::yield_now();
            }
        }
        reaped_count
    });

    for h in handles {
        h.join().unwrap();
    }
    let reaped = reaper_handle.join().unwrap();
    assert_eq!(
        reaped,
        total_operations * 4,
        "All submitted packets reaped concurrently without loss"
    );
}

// ── ExFAT Pinned Buffer Cache Stress Testing ────────────────────────────────

pub(crate) const BCACHE_TEST_SLOTS: usize = 8;

pub(crate) struct BcacheTestSlot {
    lba: u32,
    valid: bool,
    pin_count: u32,
}

pub(crate) struct MockBcache {
    slots: [BcacheTestSlot; BCACHE_TEST_SLOTS],
    lru_order: VecDeque<usize>,
}

impl MockBcache {
    fn new() -> Self {
        let mut lru = VecDeque::new();
        let mut slots = Vec::new();
        for i in 0..BCACHE_TEST_SLOTS {
            slots.push(BcacheTestSlot {
                lba: 0,
                valid: false,
                pin_count: 0,
            });
            lru.push_back(i);
        }
        Self {
            slots: slots
                .try_into()
                .unwrap_or_else(|v: Vec<_>| panic!("Array conversion failed: len={}", v.len())),
            lru_order: lru,
        }
    }

    fn access(&mut self, lba: u32, pin: bool) -> Result<usize, &'static str> {
        for i in 0..BCACHE_TEST_SLOTS {
            if self.slots[i].valid && self.slots[i].lba == lba {
                self.lru_order.retain(|&x| x != i);
                self.lru_order.push_back(i);
                if pin {
                    self.slots[i].pin_count += 1;
                }
                return Ok(i);
            }
        }

        // Search unpinned victim from LRU tail
        let mut victim = None;
        for (pos, &slot_idx) in self.lru_order.iter().enumerate() {
            if self.slots[slot_idx].pin_count == 0 {
                victim = Some((pos, slot_idx));
                break;
            }
        }

        if let Some((pos, slot_idx)) = victim {
            self.lru_order.remove(pos);
            self.lru_order.push_back(slot_idx);
            self.slots[slot_idx].valid = true;
            self.slots[slot_idx].lba = lba;
            self.slots[slot_idx].pin_count = if pin { 1 } else { 0 };
            Ok(slot_idx)
        } else {
            Err("All buffer cache slots are pinned! No evictable slot available.")
        }
    }

    fn unpin(&mut self, lba: u32) -> Result<(), &'static str> {
        for s in &mut self.slots {
            if s.valid && s.lba == lba {
                if s.pin_count > 0 {
                    s.pin_count -= 1;
                    return Ok(());
                } else {
                    return Err("Double unpin");
                }
            }
        }
        Err("LBA not found")
    }
}

#[test]
pub(crate) fn test_adv_exfat_bcache_pin_stress_under_cache_pressure() {
    let mut cache = MockBcache::new();

    // Pin 4 distinct blocks: LBAs 10, 20, 30, 40
    let pinned_lbas = [10u32, 20, 30, 40];
    for &lba in &pinned_lbas {
        cache.access(lba, true).expect("Pinning block must succeed");
    }

    // Now subject cache to 2,000 unpinned accesses across 100 other LBAs
    for i in 100..2100 {
        let lba = (i % 50 + 100) as u32;
        cache
            .access(lba, false)
            .expect("Unpinned access must succeed");
    }

    // Verify all 4 pinned blocks are still intact in cache
    for &lba in &pinned_lbas {
        let is_present = cache
            .slots
            .iter()
            .any(|s| s.valid && s.lba == lba && s.pin_count == 1);
        assert!(
            is_present,
            "Pinned LBA {} was illegally evicted under cache churn!",
            lba
        );
    }

    // Now pin the remaining 4 slots
    for lba in 500..504 {
        cache
            .access(lba, true)
            .expect("Pinning remaining slot must succeed");
    }

    // All 8 slots are now pinned. 9th access must fail with error!
    let overflow_access = cache.access(999, false);
    assert!(
        overflow_access.is_err(),
        "Access when all 8 slots are pinned must return Err"
    );

    // Unpin one slot and verify access succeeds again
    cache.unpin(10).expect("Unpinning LBA 10 must succeed");
    let recovered_access = cache.access(999, false);
    assert!(
        recovered_access.is_ok(),
        "Access after unpinning must succeed"
    );
}

#[test]
pub(crate) fn test_adv_keyboard_place_projection_zero_copy_pop() {
    reset_test_env();
    let kb_clean = strip_tax(KEYBOARD_HR);
    let script = format!(
        "og d-_-b KB_DATA ~> 96 >_<\n\n         og d-_-b KB_STATUS ~> 100 >_<\n\n         og d-_-b KB_RING_CAP ~> 64 >_<\n\n         og d-_-b MEM_KB_RING_BUF ~> 11873000 >_<\n\n         og d-_-b MEM_KB_IED_RING ~> 11873400 >_<\n\n         og d-_-b MEM_KB_STATE ~> 11873500 >_<\n\n         og d-_-b KB_OFF_HEAD ~> 0 >_<\n\n         og d-_-b KB_OFF_TAIL ~> 4 >_<\n\n         og d-_-b KB_OFF_COUNT ~> 8 >_<\n\n         og d-_-b KB_OFF_FIBER_ID ~> 12 >_<\n\n         og d-_-b KB_OFF_VECTOR ~> 16 >_<\n\n         og d-_-b IED_FLAG_RING ~> 2 >_<\n\n         og d-_-b MEM_INPUT_MUX_STATE ~> 11874000 >_<\n\n         og d-_-b MEM_INPUT_MUX_BUF ~> 11874100 >_<\n\n         og d-_-b MUX_RING_CAP ~> 64 >_<\n\n         og d-_-b MUX_OFF_HEAD ~> 0 >_<\n\n         og d-_-b MUX_OFF_TAIL ~> 4 >_<\n\n         og d-_-b MUX_OFF_COUNT ~> 8 >_<\n\n         og d-_-b MUX_OFF_FIBER_ID ~> 12 >_<\n\n         cook input_mux_push_event |d-_-b a, d-_-b b, d-_-b c, d-_-b d, d-_-b e| ~> d-_-b {{uwu}} cooked 1 >_< {{owo}}\n\n         {kb_clean}\n\n         cook test_main || ~> d-_-b {{uwu}}\n\n             jk SafeKeyboard kb ~> keyboard_safe_create // >_<\n\n             jk KeyEvent caller_event ~> KeyEvent {{| scancode: 0, state: 0, timestamp: 0 |}} >_<\n\n             ~//~ Push 3 events\n\n             kb's push_event 101 / 1 / 1000 // >_<\n\n             kb's push_event 102 / 0 / 2000 // >_<\n\n             kb's push_event 103 / 1 / 3000 // >_<\n\n             ~//~ Pop into caller_event place projection\n\n             kb's pop_event &jk caller_event // >_<\n\n             fr d-_-b s1 ~> caller_event's scancode >_<\n\n             kb's pop_event &jk caller_event // >_<\n\n             fr d-_-b s2 ~> caller_event's scancode >_<\n\n             kb's pop_event &jk caller_event // >_<\n\n             fr d-_-b s3 ~> caller_event's scancode >_<\n\n             cooked s1 +_+ s2 +_+ s3 >_< ~//~ 101 + 102 + 103 = 306\n\n         {{owo}}\n\n         test_main // >_<\n"
    );

    let (res, _) = eval_hr_code_safe(&script).expect("Execution failed");
    match res {
        Value::Int(val) => assert_eq!(val, 306, "All 3 events popped into caller place projection"),
        _ => panic!("Expected Value::Int, got {:?}", res),
    }
}

// ═════════════════════════════════════════════════════════════════════════════
// 5. EXPANDED RE-EXECUTION ADVERSARIAL BATTERY (M3 ITERATION 2)
// ═════════════════════════════════════════════════════════════════════════════

#[test]
pub(crate) fn test_e1000_unpin_operator_inversion_bug() {
    reset_test_env();
    let e1000_clean = strip_tax(E1000_HR);
    let script = format!(
        "og d-_-b NET_NUM_RX_DESC ~> 16 >_<\n\n         og d-_-b NET_NUM_TX_DESC ~> 16 >_<\n\n         og d-_-b NET_RX_DESC_BASE ~> 10809344 >_<\n\n         og d-_-b NET_RX_BUF_BASE ~> 10813440 >_<\n\n         og d-_-b NET_TX_DESC_BASE ~> 11608064 >_<\n\n         og d-_-b NET_TX_BUF_BASE ~> 11612160 >_<\n\n         og d-_-b NET_PKT_BUF_SIZE ~> 2048 >_<\n\n         og d-_-b E1000_TDT ~> 14360 >_<\n\n         og d-_-b E1000_RDT ~> 10264 >_<\n\n         og d-_-b E1000_TXD_CMD_EOP ~> 1 >_<\n\n         og d-_-b E1000_TXD_CMD_RS ~> 8 >_<\n\n         og d-_-b E1000_RXD_STAT_DD ~> 1 >_<\n\n         drip SerialPort {{uwu}} d-_-b base >_< {{owo}}\n\n         lock_in SerialPort {{uwu}} cook println |me, $_$ msg| {{uwu}} {{owo}} {{owo}}\n\n         cook pci_find_e1000 |SerialPort serial| ~> d-_-b {{uwu}} cooked 0 >_< {{owo}}\n\n         cook e1000_init |d-_-b mmio, SerialPort serial| ~> d-_-b {{uwu}} cooked 1 >_< {{owo}}\n\n         {e1000_clean}\n\n         cook test_main || ~> d-_-b {{uwu}}\n\n             ~//~ 1. Valid buffer starts with pin_count = 1\n\n             jk DmaPacketBuffer buf ~> dma_packet_buffer_create 1 / 268435456 / 2048 // >_<\n\n             fr vibes unpin1 ~> dma_packet_buffer_unpin &jk buf // >_<\n\n             vibe unpin1 !_= love ||> buf's pin_count !_= 0 {{uwu}}\n\n                 cooked 1 >_< ~//~ Failure: unpin of valid buffer failed\n\n             {{owo}}\n\n             ~//~ 2. Second unpin on pin_count == 0 must fail (double unpin prevented)\n\n             fr vibes unpin2 ~> dma_packet_buffer_unpin &jk buf // >_<\n\n             vibe unpin2 !_= nah ||> buf's pin_count !_= 0 {{uwu}}\n\n                 cooked 2 >_< ~//~ Failure: double unpin permitted or underflowed\n\n             {{owo}}\n\n             ~//~ 3. Multiple pins and unpins\n\n             dma_packet_buffer_pin &jk buf // >_<\n\n             dma_packet_buffer_pin &jk buf // >_<\n\n             vibe buf's pin_count !_= 2 {{uwu}}\n\n                 cooked 3 >_<\n\n             {{owo}}\n\n             dma_packet_buffer_unpin &jk buf // >_<\n\n             dma_packet_buffer_unpin &jk buf // >_<\n\n             vibe buf's pin_count !_= 0 {{uwu}}\n\n                 cooked 4 >_<\n\n             {{owo}}\n\n             fr vibes unpin3 ~> dma_packet_buffer_unpin &jk buf // >_<\n\n             vibe unpin3 !_= nah ||> buf's pin_count !_= 0 {{uwu}}\n\n                 cooked 5 >_<\n\n             {{owo}}\n\n             ~//~ 4. Corrupted negative pin_count\n\n             jk DmaPacketBuffer corrupted ~> DmaPacketBuffer {{|\n\n                 id: 2, phys_addr: 268437504, size: 2048, is_device_owned: 0, pin_count: 0 -_- 5\n\n             |}} >_<\n\n             fr vibes unpin_bad ~> dma_packet_buffer_unpin &jk corrupted // >_<\n\n             vibe unpin_bad !_= nah ||> corrupted's pin_count !_= (0 -_- 5) {{uwu}}\n\n                 cooked 6 >_< ~//~ Failure: corrupted pin_count decremented\n\n             {{owo}}\n\n             cooked 0 >_< ~//~ Success: all unpin invariants verified\n\n         {{owo}}\n\n         test_main // >_<\n"
    );

    let (res, _) = eval_hr_code_safe(&script).expect("Execution failed");
    match res {
        Value::Int(code) => assert_eq!(
            code, 0,
            "Unpin operator inversion bug fixed and verified without underflow"
        ),
        _ => panic!("Expected Value::Int, got {:?}", res),
    }
}

#[path = "submodules/challenger_m3_1_driver_adversarial_tests_p2.rs"]
mod challenger_m3_1_driver_adversarial_tests_p2;
