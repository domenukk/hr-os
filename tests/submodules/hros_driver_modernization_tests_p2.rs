use super::*;

#[test]
fn test_tier2_zero_length_dma_buffer() {
    let mut buf = DmaBuffer::new(0, 0x1000, 0);
    assert!(buf.read_bytes(0, 0).unwrap().is_empty());
    assert!(buf.write_bytes(0, &[1]).is_err());
    let dev_buf = buf.give_to_device();
    assert_eq!(dev_buf.size(), 0);
    let reclaimed = dev_buf.reclaim_from_device();
    assert_eq!(reclaimed.size(), 0);
}

#[test]
fn test_tier2_e1000_ring_full_rejection() {
    let mut ring = E1000RxRing::new();
    // E1000_RING_SIZE is 16; capacity is 15 descriptors
    for i in 0..E1000_RING_SIZE - 1 {
        let buf = DmaBuffer::new(i as u32, 0x1000 * (i as u64 + 1), 512).give_to_device();
        assert!(ring.submit_buffer(buf).is_ok());
    }

    // Next submit must error
    let extra = DmaBuffer::new(99, 0x9000, 512).give_to_device();
    let res = ring.submit_buffer(extra);
    assert!(res.is_err(), "Full ring must reject additional buffers");
}

#[test]
fn test_tier2_exfat_cache_all_slots_pinned_error() {
    let mut cache = ExfatBufferCache::new();
    // Pin all CACHE_SLOTS (8 slots)
    for lba in 0..CACHE_SLOTS {
        assert!(cache.pin_read(lba as u32).is_ok());
    }

    // 9th LBA allocation must return Err
    let res = cache.find_slot(999);
    assert!(res.is_err());
    assert!(res
        .unwrap_err()
        .contains("All buffer cache slots are pinned"));
}

#[test]
fn test_tier2_exfat_cache_double_unpin_protection() {
    let mut cache = ExfatBufferCache::new();
    assert!(cache.pin_read(5).is_ok());
    assert!(cache.unpin(5).is_ok());

    // Second unpin on unpinned block
    let second_unpin = cache.unpin(5);
    assert!(second_unpin.is_err());
    assert!(second_unpin.unwrap_err().contains("Double unpin"));
}

#[test]
fn test_tier2_capability_token_unregistered_id() {
    let cspace = CapabilitySpace::new();
    let fake_token = CapToken {
        cap_id: 9999,
        generation: 1,
        permissions: Permissions {
            read: true,
            write: true,
            execute: true,
        },
    };
    let res = cspace.validate(&fake_token);
    assert!(res.is_err());
    assert!(res.unwrap_err().contains("not registered"));
}

#[test]
fn test_tier2_framebuffer_out_of_bounds_projection() {
    let mut fb = SafeFramebuffer::new(800, 600);
    let mut pixel_slice = vec![0u32; 100]; // much smaller than 800*600

    let err1 = fb.put_pixel_projected(&mut pixel_slice, 900, 100, 0xFF);
    assert!(err1.is_err(), "Coordinates exceeding FB width must fail");

    let err2 = fb.put_pixel_projected(&mut pixel_slice, 50, 50, 0xFF);
    assert!(err2.is_err(), "Index exceeding slice size must fail");
}

#[test]
fn test_tier2_serial_ring_full_rejection() {
    let mut port = SafeSerialPort::new(0x3F8, 0x3FD);
    // Fill TX ring to capacity (256 - 1 = 255)
    for i in 0..UART_RING_SIZE - 1 {
        port.tx_ring.push((i % 255) as u8).unwrap();
    }
    let full_err = port.tx_ring.push(0xAA);
    assert!(full_err.is_err(), "Full serial ring must reject additions");
}

#[test]
fn test_tier2_keyboard_ring_empty_and_exhaustion() {
    let mut kb = SafeKeyboard::new(0x60, 0x64);
    let mut ev = KeyEvent::default();
    assert!(
        kb.pop_event(&mut ev).is_err(),
        "Popping empty keyboard ring must fail"
    );

    for i in 0..KB_RING_CAP - 1 {
        kb.push_event(i as u32, 1, i as u64).unwrap();
    }
    let overflow = kb.push_event(999, 1, 999);
    assert!(overflow.is_err(), "Full keyboard ring must reject events");
}

// ═════════════════════════════════════════════════════════════════════════════
// TIER 4: REAL-WORLD APPLICATION SCENARIOS (>=3 tests)
// ═════════════════════════════════════════════════════════════════════════════

#[test]
fn test_tier4_scenario1_high_concurrency_capability_ipc_stress() {
    let cspace = Arc::new(Mutex::new(CapabilitySpace::new()));
    let total_operations = 5000;

    // Simulate concurrent IPC workers minting, validating, and transferring linear capability tokens
    let cspace_clone1 = Arc::clone(&cspace);
    let handle1 = std::thread::spawn(move || {
        let mut tokens = Vec::with_capacity(total_operations / 2);
        for i in 0..(total_operations / 2) as u32 {
            let mut cs = cspace_clone1.lock().unwrap();
            let tok = cs.mint(
                i,
                Permissions {
                    read: true,
                    write: i % 2 == 0,
                    execute: false,
                },
            );
            tokens.push(tok);
        }
        // Validate all
        for tok in &tokens {
            let cs = cspace_clone1.lock().unwrap();
            assert!(cs.validate(tok).is_ok());
        }
        tokens
    });

    let cspace_clone2 = Arc::clone(&cspace);
    let handle2 = std::thread::spawn(move || {
        let base = (total_operations / 2) as u32;
        let mut tokens = Vec::with_capacity(total_operations / 2);
        for i in base..base + (total_operations / 2) as u32 {
            let mut cs = cspace_clone2.lock().unwrap();
            let tok = cs.mint(
                i,
                Permissions {
                    read: true,
                    write: false,
                    execute: i % 3 == 0,
                },
            );
            tokens.push(tok);
        }
        for tok in &tokens {
            let cs = cspace_clone2.lock().unwrap();
            assert!(cs.validate(tok).is_ok());
        }
        tokens
    });

    let tokens1 = handle1.join().unwrap();
    let tokens2 = handle2.join().unwrap();
    assert_eq!(tokens1.len() + tokens2.len(), total_operations);

    // Batch revoke first half and verify zero false positives
    {
        let mut cs = cspace.lock().unwrap();
        for tok in &tokens1 {
            cs.revoke(tok.cap_id);
        }
        for tok in &tokens1 {
            assert!(cs.validate(tok).is_err(), "Revoked token must be rejected");
        }
        for tok in &tokens2 {
            assert!(
                cs.validate(tok).is_ok(),
                "Unrevoked token must remain valid"
            );
        }
    }
}

#[test]
fn test_tier4_scenario2_exfat_buffer_cache_lru_dirty_flush_stress() {
    let mut cache = ExfatBufferCache::new();
    let num_accesses = 2000;

    // Simulate real-world sector access patterns:
    // Repeated accesses to hot sectors (0..4) and cold scans through sectors (10..500)
    for i in 0..num_accesses {
        let lba = if i % 4 == 0 {
            (i % 4) as u32 // Hot sector
        } else {
            ((i / 4) % 100 + 10) as u32 // Rotating cold sector
        };

        if i % 5 == 0 {
            // Write operation
            let block = cache.pin_write(lba).unwrap();
            block.data[0] = (i & 0xFF) as u8;
            cache.unpin(lba).unwrap();
        } else {
            // Read operation
            assert!(cache.pin_read(lba).is_ok());
            cache.unpin(lba).unwrap();
        }
    }

    assert!(
        cache.evictions > 0,
        "Evictions must occur during stress test"
    );
    assert!(
        cache.flushes > 0,
        "Dirty flushes must occur during stress test"
    );
    assert!(cache.evictions >= cache.flushes);
}

#[test]
fn test_tier4_scenario3_e1000_10000_packet_streaming_simulation() {
    let mut ring = E1000RxRing::new();
    let total_packets = 10000;
    let mut completed_packets = 0;

    // Pre-populate RX ring with initial DMA buffers
    for i in 0..E1000_RING_SIZE - 1 {
        let buf =
            DmaBuffer::new(i as u32, 0x1000_0000 + (i as u64 * 0x1000), 1518).give_to_device();
        ring.submit_buffer(buf).unwrap();
    }

    // Stream 10,000 packets through E1000 network interface simulation
    for seq in 0..total_packets {
        // 1. Device receives packet into head descriptor
        let mut packet_data = [0u8; 64];
        packet_data[0..4].copy_from_slice(&(seq as u32).to_le_bytes());
        let delivered = ring.simulate_device_rx(&packet_data);
        assert!(delivered, "Device delivery must succeed on non-empty ring");

        // 2. Kernel driver reaps completed packet
        let cpu_buf = ring.poll_reap().expect("Kernel must reap ready packet");
        let payload = cpu_buf.read_bytes(0, 4).unwrap();
        let received_seq = u32::from_le_bytes(payload.try_into().unwrap());
        assert_eq!(received_seq, seq as u32, "Sequence ordering integrity");
        completed_packets += 1;

        // 3. Zero-copy replenish: immediately return buffer back to device queue
        let recycled = cpu_buf.give_to_device();
        ring.submit_buffer(recycled)
            .expect("Replenishing buffer must succeed");
    }

    assert_eq!(completed_packets, total_packets);
}

#[test]
fn test_tier4_scenario4_framebuffer_multi_frame_render_stress() {
    let mut fb = SafeFramebuffer::new(800, 600);
    fb.set_viewport(50, 50, 700, 500);

    for frame in 0..500 {
        // Draw frame elements
        for i in 0..100 {
            let x = (frame * 3 + i * 7) % 800;
            let y = (frame * 2 + i * 5) % 600;
            let in_viewport = (50..750).contains(&x) && (50..550).contains(&y);
            assert_eq!(
                fb.put_pixel(x as i64, y as i64, 0x00FF_0000 | (frame as u32 & 0xFFFF)),
                in_viewport
            );
        }
        let active = fb.flip_page();
        assert!(active == 0 || active == 1);
    }
}

#[test]
fn test_tier4_scenario5_serial_high_throughput_streaming() {
    let mut port = SafeSerialPort::new(0x3F8, 0x3FD);
    let total_bytes = 20_000;

    for i in 0..total_bytes {
        let b = (i % 95 + 32) as u8;
        port.putchar(b).unwrap();
    }
    assert_eq!(port.tx_out.len(), total_bytes);
}

#[test]
fn test_tier4_scenario6_keyboard_event_burst_processing() {
    let mut kb = SafeKeyboard::new(0x60, 0x64);
    let total_bursts = 50;

    for b in 0..total_bursts {
        // Push 10 events
        for e in 0..10 {
            kb.push_event((b * 10 + e) as u32, (e % 2) as u32, (b * 100 + e) as u64)
                .unwrap();
        }
        // Pop 10 events
        for e in 0..10 {
            let mut out = KeyEvent::default();
            kb.pop_event(&mut out).unwrap();
            assert_eq!(out.scancode, (b * 10 + e) as u32);
            assert_eq!(out.state, (e % 2) as u32);
        }
    }
}

// ═════════════════════════════════════════════════════════════════════════════
// TIER 5: HR-LANG DRIVER INTEGRATION TESTS
// ═════════════════════════════════════════════════════════════════════════════

const E1000_HR: &str = include_str!("../../boot/src/drivers/e1000.hr");
const FB_HR: &str = include_str!("../../boot/src/drivers/fb.hr");
const SERIAL_HR: &str = include_str!("../../boot/src/drivers/serial.hr");
const KEYBOARD_HR: &str = include_str!("../../boot/src/drivers/keyboard.hr");

fn strip_tax(src: &str) -> String {
    src.lines()
        .filter(|line| !line.trim().starts_with("tax "))
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn test_hr_lang_e1000_safe_driver_execution() {
    reset_test_mem();
    let e1000_clean = strip_tax(E1000_HR);
    let script = format!(
        "og d-_-b NET_NUM_RX_DESC ~> 16 >_<\n\n         og d-_-b NET_NUM_TX_DESC ~> 16 >_<\n\n         og d-_-b NET_RX_DESC_BASE ~> 10809344 >_<\n\n         og d-_-b NET_RX_BUF_BASE ~> 10813440 >_<\n\n         og d-_-b NET_TX_DESC_BASE ~> 11608064 >_<\n\n         og d-_-b NET_TX_BUF_BASE ~> 11612160 >_<\n\n         og d-_-b NET_PKT_BUF_SIZE ~> 2048 >_<\n\n         og d-_-b E1000_TDT ~> 14360 >_<\n\n         og d-_-b E1000_RDT ~> 10264 >_<\n\n         og d-_-b E1000_TXD_CMD_EOP ~> 1 >_<\n\n         og d-_-b E1000_TXD_CMD_RS ~> 8 >_<\n\n         og d-_-b E1000_RXD_STAT_DD ~> 1 >_<\n\n         drip SerialPort {{uwu}} d-_-b base >_< {{owo}}\n\n         lock_in SerialPort {{uwu}} cook println |me, $_$ msg| {{uwu}} {{owo}} {{owo}}\n\n         cook pci_find_e1000 |SerialPort serial| ~> d-_-b {{uwu}} cooked 0 >_< {{owo}}\n\n         cook e1000_init |d-_-b mmio, SerialPort serial| ~> d-_-b {{uwu}} cooked 1 >_< {{owo}}\n\n         {e1000_clean}\n\n         cook test_main || ~> d-_-b {{uwu}}\n\n             jk DmaPacketBuffer buf ~> dma_packet_buffer_create 1 / 268435456 / 2048 // >_<\n\n             fr d-_-b pin_cnt ~> dma_packet_buffer_pin &jk buf // >_<\n\n             jk E1000Device dev ~> e1000_device_create 11680768 // >_<\n\n             fr vibes tx_ok ~> dev's transmit_packet &jk buf / 128 // >_<\n\n             cooked (pin_cnt *_* 1000) +_+ (dev's tx_tail) >_<\n\n         {{owo}}\n\n         test_main // >_<\n"
    );

    let (res, _) = eval_hr_driver_code(&script);
    match res {
        Value::Int(val) => assert_eq!(val, 2001, "pin_count (2) * 1000 + tx_tail (1) = 2001"),
        _ => panic!("Expected Value::Int, got {:?}", res),
    }
}

#[test]
fn test_hr_lang_fb_safe_driver_execution() {
    reset_test_mem();
    let fb_clean = strip_tax(FB_HR);
    let script = format!(
        "cook virtio_gpu_atomic_page_flip |d-_-b a, d-_-b b, d-_-b c| ~> d-_-b {{uwu}} cooked 1 >_< {{owo}}\n\n         cook virtio_gpu_get_vblank_count || ~> d-_-b {{uwu}} cooked 1 >_< {{owo}}\n\n         cook virtio_gpu_enable_scanout |d-_-b a, d-_-b b, d-_-b c, d-_-b d, d-_-b e, d-_-b f| ~> d-_-b {{uwu}} cooked 1 >_< {{owo}}\n\n         cook virtio_gpu_switch_resolution |d-_-b a, d-_-b b, d-_-b c| ~> d-_-b {{uwu}} cooked 1 >_< {{owo}}\n\n         cook font_draw_string |Framebuffer fb, d-_-b x, d-_-b y, $_$ text_ptr, d-_-b color, d-_-b bg| ~> d-_-b {{uwu}} cooked 1 >_< {{owo}}\n\n         {fb_clean}\n\n         cook test_main || ~> d-_-b {{uwu}}\n\n             jk SafeFramebuffer fb ~> fb_safe_create // >_<\n\n             fb's set_viewport 10 / 10 / 200 / 200 // >_<\n\n             fb's put_pixel 50 / 50 / 16711680 // >_<\n\n             jk [d-_-b] slice ~> [0, 0, 0, 0] >_<\n\n             fr vibes p_ok ~> fb's put_pixel_projected &jk slice / 0 / 0 / 255 // >_<\n\n             fr d-_-b flipped ~> fb's flip_page 1 // >_<\n\n             cooked (fb's clip's w) +_+ flipped >_<\n\n         {{owo}}\n\n         test_main // >_<\n"
    );

    let (res, _) = eval_hr_driver_code(&script);
    match res {
        Value::Int(val) => assert_eq!(val, 201, "clip width 200 + flip 1 = 201"),
        _ => panic!("Expected Value::Int, got {:?}", res),
    }
}

#[test]
fn test_hr_lang_serial_safe_driver_execution() {
    reset_test_mem();
    let serial_clean = strip_tax(SERIAL_HR);
    let script = format!(
        "og d-_-b COM1_DATA ~> 1016 >_<\n\n         og d-_-b COM1_LSR ~> 1021 >_<\n\n         og d-_-b UART_RING_SIZE ~> 256 >_<\n\n         og d-_-b MEM_UART_STATE ~> 11680000 >_<\n\n         og d-_-b MEM_UART_RX_RING ~> 11680100 >_<\n\n         og d-_-b MEM_UART_TX_RING ~> 11680400 >_<\n\n         {serial_clean}\n\n         cook test_main || ~> d-_-b {{uwu}}\n\n             jk SafeSerialPort s ~> serial_safe_create // >_<\n\n             s's print {{{{HR-OS Safe Driver}}}} // >_<\n\n             s's println {{{{ Verified!}}}} // >_<\n\n             cooked s's tx_ring's is_pinned >_<\n\n         {{owo}}\n\n         test_main // >_<\n"
    );

    let (res, _) = eval_hr_driver_code(&script);
    match res {
        Value::Int(val) => assert_eq!(val, 1, "is_pinned = 1"),
        _ => panic!("Expected Value::Int, got {:?}", res),
    }
    // Verify serial output received bytes
    let output = SERIAL_OUTPUT.with(|s| s.borrow().clone());
    assert!(!output.is_empty());
    assert!(String::from_utf8_lossy(&output).contains("HR-OS Safe Driver Verified!"));
}

#[test]
fn test_hr_lang_keyboard_safe_driver_execution() {
    reset_test_mem();
    let kb_clean = strip_tax(KEYBOARD_HR);
    let script = format!(
        "og d-_-b KB_DATA ~> 96 >_<\n\n         og d-_-b KB_STATUS ~> 100 >_<\n\n         og d-_-b KB_RING_CAP ~> 64 >_<\n\n         og d-_-b MEM_KB_RING_BUF ~> 11873000 >_<\n\n         og d-_-b MEM_KB_IED_RING ~> 11873400 >_<\n\n         og d-_-b MEM_KB_STATE ~> 11873500 >_<\n\n         og d-_-b KB_OFF_HEAD ~> 0 >_<\n\n         og d-_-b KB_OFF_TAIL ~> 4 >_<\n\n         og d-_-b KB_OFF_COUNT ~> 8 >_<\n\n         og d-_-b KB_OFF_FIBER_ID ~> 12 >_<\n\n         og d-_-b KB_OFF_VECTOR ~> 16 >_<\n\n         og d-_-b IED_FLAG_RING ~> 2 >_<\n\n         og d-_-b MEM_INPUT_MUX_STATE ~> 11874000 >_<\n\n         og d-_-b MEM_INPUT_MUX_BUF ~> 11874100 >_<\n\n         og d-_-b MUX_RING_CAP ~> 64 >_<\n\n         og d-_-b MUX_OFF_HEAD ~> 0 >_<\n\n         og d-_-b MUX_OFF_TAIL ~> 4 >_<\n\n         og d-_-b MUX_OFF_COUNT ~> 8 >_<\n\n         og d-_-b MUX_OFF_FIBER_ID ~> 12 >_<\n\n         cook input_mux_push_event |d-_-b a, d-_-b b, d-_-b c, d-_-b d, d-_-b e| ~> d-_-b {{uwu}} cooked 1 >_< {{owo}}\n\n         {kb_clean}\n\n         cook test_main || ~> d-_-b {{uwu}}\n\n             jk SafeKeyboard kb ~> keyboard_safe_create // >_<\n\n             kb's push_event 42 / 1 / 1000 // >_<\n\n             jk KeyEvent ev ~> KeyEvent {{| scancode: 0, state: 0, timestamp: 0 |}} >_<\n\n             fr vibes ok ~> kb's pop_event &jk ev // >_<\n\n             cooked (ev's scancode *_* 10) +_+ (ev's state) >_<\n\n         {{owo}}\n\n         test_main // >_<\n"
    );

    let (res, _) = eval_hr_driver_code(&script);
    match res {
        Value::Int(val) => assert_eq!(val, 421, "scancode (42) * 10 + state (1) = 421"),
        _ => panic!("Expected Value::Int, got {:?}", res),
    }
}
