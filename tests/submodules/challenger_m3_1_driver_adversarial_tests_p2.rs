use super::*;

#[test]
fn test_e1000_missing_dma_ownership_transition_on_transmit() {
    reset_test_env();
    let e1000_clean = strip_tax(E1000_HR);
    let script = format!(
        "og d-_-b NET_NUM_RX_DESC ~> 16 >_<\n\n         og d-_-b NET_NUM_TX_DESC ~> 16 >_<\n\n         og d-_-b NET_RX_DESC_BASE ~> 10809344 >_<\n\n         og d-_-b NET_RX_BUF_BASE ~> 10813440 >_<\n\n         og d-_-b NET_TX_DESC_BASE ~> 11608064 >_<\n\n         og d-_-b NET_TX_BUF_BASE ~> 11612160 >_<\n\n         og d-_-b NET_PKT_BUF_SIZE ~> 2048 >_<\n\n         og d-_-b E1000_TDT ~> 14360 >_<\n\n         og d-_-b E1000_RDT ~> 10264 >_<\n\n         og d-_-b E1000_TXD_CMD_EOP ~> 1 >_<\n\n         og d-_-b E1000_TXD_CMD_RS ~> 8 >_<\n\n         og d-_-b E1000_RXD_STAT_DD ~> 1 >_<\n\n         drip SerialPort {{uwu}} d-_-b base >_< {{owo}}\n\n         lock_in SerialPort {{uwu}} cook println |me, $_$ msg| {{uwu}} {{owo}} {{owo}}\n\n         cook pci_find_e1000 |SerialPort serial| ~> d-_-b {{uwu}} cooked 0 >_< {{owo}}\n\n         cook e1000_init |d-_-b mmio, SerialPort serial| ~> d-_-b {{uwu}} cooked 1 >_< {{owo}}\n\n         {e1000_clean}\n\n         cook test_main || ~> d-_-b {{uwu}}\n\n             jk DmaPacketBuffer buf ~> dma_packet_buffer_create 1 / 268435456 / 2048 // >_<\n\n             jk E1000Device dev ~> e1000_device_create 11680768 // >_<\n\n             ~//~ Initial state: is_device_owned == 0 (CPU owned)\n\n             vibe buf's is_device_owned !_= 0 {{uwu}}\n\n                 cooked 1 >_<\n\n             {{owo}}\n\n             ~//~ Transmit packet\n\n             fr vibes tx1 ~> dev's transmit_packet &jk buf / 128 // >_<\n\n             vibe tx1 !_= love {{uwu}}\n\n                 cooked 2 >_<\n\n             {{owo}}\n\n             ~//~ Verify buffer is now marked as DeviceOwned (is_device_owned == 1)\n\n             vibe buf's is_device_owned !_= 1 {{uwu}}\n\n                 cooked 3 >_< ~//~ Failure: is_device_owned was not set to 1 during transmit\n\n             {{owo}}\n\n             ~//~ Attempt to re-transmit while still device-owned must be rejected\n\n             fr vibes tx2 ~> dev's transmit_packet &jk buf / 128 // >_<\n\n             vibe tx2 !_= nah {{uwu}}\n\n                 cooked 4 >_< ~//~ Failure: double transmit permitted while device-owned\n\n             {{owo}}\n\n             ~//~ Reclaim from device once transmission finishes\n\n             fr vibes rec ~> dma_buffer_reclaim_from_device &jk buf // >_<\n\n             vibe rec !_= love ||> buf's is_device_owned !_= 0 {{uwu}}\n\n                 cooked 5 >_< ~//~ Failure: reclaim failed\n\n             {{owo}}\n\n             ~//~ Transmit again now succeeds\n\n             fr vibes tx3 ~> dev's transmit_packet &jk buf / 128 // >_<\n\n             vibe tx3 !_= love ||> buf's is_device_owned !_= 1 {{uwu}}\n\n                 cooked 6 >_<\n\n             {{owo}}\n\n             cooked 0 >_< ~//~ Success: DMA ownership transition fully verified\n\n         {{owo}}\n\n         test_main // >_<\n"
    );

    let (res, _) = eval_hr_code_safe(&script).expect("Execution failed");
    match res {
        Value::Int(code) => assert_eq!(code, 0, "DMA ownership transition on transmit verified"),
        _ => panic!("Expected Value::Int, got {:?}", res),
    }
}

#[test]
fn test_fb_off_by_one_heap_corruption_put_pixel_projected() {
    reset_test_env();
    let fb_clean = strip_tax(FB_HR);
    let script = format!(
        "cook virtio_gpu_atomic_page_flip |d-_-b a, d-_-b b, d-_-b c| ~> d-_-b {{uwu}} cooked 1 >_< {{owo}}\n\n         cook virtio_gpu_get_vblank_count || ~> d-_-b {{uwu}} cooked 1 >_< {{owo}}\n\n         cook virtio_gpu_enable_scanout |d-_-b a, d-_-b b, d-_-b c, d-_-b d, d-_-b e, d-_-b f| ~> d-_-b {{uwu}} cooked 1 >_< {{owo}}\n\n         cook virtio_gpu_switch_resolution |d-_-b a, d-_-b b, d-_-b c| ~> d-_-b {{uwu}} cooked 1 >_< {{owo}}\n\n         cook font_draw_string |Framebuffer fb, d-_-b x, d-_-b y, $_$ text_ptr, d-_-b color, d-_-b bg| ~> d-_-b {{uwu}} cooked 1 >_< {{owo}}\n\n         {fb_clean}\n\n         cook test_main || ~> d-_-b {{uwu}}\n\n             jk SafeFramebuffer fb ~> fb_safe_create // >_<\n\n             fb's switch_resolution 0 / 4 / 4 // >_< ~//~ 4x4 surface, 16 pixels\n\n             jk [d-_-b] slice16 ~> [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0] >_<\n\n             ~//~ 1. Boundary coordinates x == 4 (width) must return nah, not panic\n\n             fr vibes r1 ~> fb's put_pixel_projected &jk slice16 / 4 / 0 / 100 // >_<\n\n             vibe r1 !_= nah {{uwu}} cooked 1 >_< {{owo}}\n\n             ~//~ 2. Boundary coordinates y == 4 (height) must return nah, not panic\n\n             fr vibes r2 ~> fb's put_pixel_projected &jk slice16 / 0 / 4 / 100 // >_<\n\n             vibe r2 !_= nah {{uwu}} cooked 2 >_< {{owo}}\n\n             ~//~ 3. Boundary coordinates x == 4, y == 4 must return nah, not panic\n\n             fr vibes r3 ~> fb's put_pixel_projected &jk slice16 / 4 / 4 / 100 // >_<\n\n             vibe r3 !_= nah {{uwu}} cooked 3 >_< {{owo}}\n\n             ~//~ 4. Negative coordinates x == -1, y == 0 must return nah\n\n             fr vibes r4 ~> fb's put_pixel_projected &jk slice16 / (0 -_- 1) / 0 / 100 // >_<\n\n             vibe r4 !_= nah {{uwu}} cooked 4 >_< {{owo}}\n\n             ~//~ 5. Negative coordinates x == 0, y == -1 must return nah\n\n             fr vibes r5 ~> fb's put_pixel_projected &jk slice16 / 0 / (0 -_- 1) / 100 // >_<\n\n             vibe r5 !_= nah {{uwu}} cooked 5 >_< {{owo}}\n\n             ~//~ 6. Valid boundary (3, 3) must return love\n\n             fr vibes r6 ~> fb's put_pixel_projected &jk slice16 / 3 / 3 / 100 // >_<\n\n             vibe r6 !_= love ||> slice16@15 !_= 100 {{uwu}} cooked 6 >_< {{owo}}\n\n             ~//~ 7. Valid origin (0, 0) must return love\n\n             fr vibes r7 ~> fb's put_pixel_projected &jk slice16 / 0 / 0 / 200 // >_<\n\n             vibe r7 !_= love ||> slice16@0 !_= 200 {{uwu}} cooked 7 >_< {{owo}}\n\n             ~//~ 8. Truncated slice: 10 elements on 4x4 surface (valid indices 0..9)\n\n             jk [d-_-b] slice10 ~> [0, 0, 0, 0, 0, 0, 0, 0, 0, 0] >_<\n\n             ~//~ x=2, y=2 => idx = 2*4 + 2 = 10 == slice_len (out of bounds!)\n\n             fr vibes r8 ~> fb's put_pixel_projected &jk slice10 / 2 / 2 / 300 // >_<\n\n             vibe r8 !_= nah {{uwu}} cooked 8 >_< {{owo}}\n\n             ~//~ x=1, y=2 => idx = 2*4 + 1 = 9 < 10 (in bounds!)\n\n             fr vibes r9 ~> fb's put_pixel_projected &jk slice10 / 1 / 2 / 300 // >_<\n\n             vibe r9 !_= love ||> slice10@9 !_= 300 {{uwu}} cooked 9 >_< {{owo}}\n\n             cooked 0 >_< ~//~ Success: bounds checking prevents any panic or corruption\n\n         {{owo}}\n\n         test_main // >_<\n"
    );

    let (res, _) =
        eval_hr_code_safe(&script).expect("Pixel projection bounds check must not crash");
    match res {
        Value::Int(code) => assert_eq!(
            code, 0,
            "Pixel projection bounds check completely prevents off-by-one corruption"
        ),
        _ => panic!("Expected Value::Int, got {:?}", res),
    }
}

#[test]
fn test_fb_scissoring_negative_viewport_coordinates() {
    reset_test_env();
    let fb_clean = strip_tax(FB_HR);
    let script = format!(
        "cook virtio_gpu_atomic_page_flip |d-_-b a, d-_-b b, d-_-b c| ~> d-_-b {{uwu}} cooked 1 >_< {{owo}}\n\n         cook virtio_gpu_get_vblank_count || ~> d-_-b {{uwu}} cooked 1 >_< {{owo}}\n\n         cook virtio_gpu_enable_scanout |d-_-b a, d-_-b b, d-_-b c, d-_-b d, d-_-b e, d-_-b f| ~> d-_-b {{uwu}} cooked 1 >_< {{owo}}\n\n         cook virtio_gpu_switch_resolution |d-_-b a, d-_-b b, d-_-b c| ~> d-_-b {{uwu}} cooked 1 >_< {{owo}}\n\n         cook font_draw_string |Framebuffer fb, d-_-b x, d-_-b y, $_$ text_ptr, d-_-b color, d-_-b bg| ~> d-_-b {{uwu}} cooked 1 >_< {{owo}}\n\n         {fb_clean}\n\n         cook test_main || ~> d-_-b {{uwu}}\n\n             jk SafeFramebuffer fb ~> fb_safe_create // >_<\n\n             ~//~ Set viewport clip extending into negative coordinate space: [-100..100, -100..100]\n\n             fb's set_viewport (0 -_- 100) / (0 -_- 100) / 200 / 200 // >_<\n\n             ~//~ Negative coordinates inside viewport clip: must be rejected by display bounds\n\n             fb's put_pixel (0 -_- 50) / (0 -_- 50) / 1000 // >_<\n\n             fb's put_pixel (0 -_- 1) / 0 / 1001 // >_<\n\n             fb's put_pixel 0 / (0 -_- 1) / 1002 // >_<\n\n             ~//~ Positive coordinate inside viewport clip AND inside physical display: must succeed\n\n             fb's put_pixel 10 / 10 / 2000 // >_<\n\n             fb's put_pixel 0 / 0 / 2001 // >_<\n\n             ~//~ Coordinate outside viewport clip: must be rejected\n\n             fb's put_pixel 150 / 150 / 3000 // >_<\n\n             ~//~ Now test right/bottom boundary overflow\n\n             fb's set_viewport 750 / 550 / 100 / 100 // >_< ~//~ extends to 850x650 (display is 800x600)\n\n             fb's put_pixel 810 / 560 / 4000 // >_< ~//~ x >= 800: must be rejected\n\n             fb's put_pixel 760 / 610 / 4001 // >_< ~//~ y >= 600: must be rejected\n\n             fb's put_pixel 760 / 560 / 5000 // >_< ~//~ inside clip AND inside display: must succeed\n\n             cooked 0 >_<\n\n         {{owo}}\n\n         test_main // >_<\n"
    );

    let (res, _) = eval_hr_code_safe(&script).expect("Execution failed");
    match res {
        Value::Int(v) => assert_eq!(v, 0),
        _ => panic!("Expected Value::Int(0), got {:?}", res),
    }

    let pixels = FB_PIXEL_LOG.with(|l| l.borrow().clone());
    // Only (10, 10, 2000), (0, 0, 2001), and (760, 560, 5000) should be written!
    assert_eq!(
        pixels.len(),
        3,
        "Expected exactly 3 valid pixels written to display, got {:?}",
        pixels
    );
    assert!(pixels.contains(&(10, 10, 2000)));
    assert!(pixels.contains(&(0, 0, 2001)));
    assert!(pixels.contains(&(760, 560, 5000)));

    // Verify none of the pixels have negative or out-of-screen coordinates
    for (px, py, pc) in pixels {
        assert!(
            (0..800).contains(&px),
            "Pixel x={} out of physical screen bounds (color={})",
            px,
            pc
        );
        assert!(
            (0..600).contains(&py),
            "Pixel y={} out of physical screen bounds (color={})",
            py,
            pc
        );
    }
}
