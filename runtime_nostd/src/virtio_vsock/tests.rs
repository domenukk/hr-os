use alloc::vec;
use alloc::vec::Vec;

use super::desktop::{
    handle_tap, push_terminal_byte, render_desktop, set_network_card, DesktopAction,
    DesktopMetrics, DESKTOP_H, DESKTOP_W,
};
use super::protocol::{
    decode_rle32, encode_rect_rle32, AvfFbRectHdr, AvfFrameHdr, AvfHidPacket, VirtioVsockHdr,
    AVF_CH_CONSOLE, AVF_CH_HID_INPUT, AVF_CH_NET_RESP, AVF_FB_ENC_RLE32_BGRX, AVF_HID_KEY_CHAR,
    MAX_AVF_RX_FRAME_BYTES,
};
use super::{encode_telemetry_snapshot, ByteRing, StreamDemux};

#[test]
fn test_vsock_wire_header_sizes_and_roundtrip() {
    assert_eq!(core::mem::size_of::<VirtioVsockHdr>(), 44);
    let hdr = AvfFrameHdr {
        channel: AVF_CH_CONSOLE,
        flags: 0x05,
        seq: 0x1234,
        len: 0x0000_0400,
    };
    assert_eq!(AvfFrameHdr::from_le_bytes(hdr.to_le_bytes()), hdr);

    let rect = AvfFbRectHdr {
        x: 10,
        y: 20,
        width: 800,
        height: 150,
        fb_width: 800,
        fb_height: 600,
        encoding: AVF_FB_ENC_RLE32_BGRX,
        reserved: 0,
    };
    let rb = rect.to_le_bytes();
    assert_eq!(u16::from_le_bytes([rb[0], rb[1]]), 10);
    assert_eq!(u16::from_le_bytes([rb[4], rb[5]]), 800);
    assert_eq!(u16::from_le_bytes([rb[12], rb[13]]), AVF_FB_ENC_RLE32_BGRX);

    let hid = AvfHidPacket::from_le_bytes([AVF_HID_KEY_CHAR, b'x', 1, 0, 0x20, 0x01, 0x40, 0x02]);
    assert_eq!(hid.kind, AVF_HID_KEY_CHAR);
    assert_eq!(hid.code, b'x');
    assert_eq!(hid.buttons, 1);
    assert_eq!(hid.x, 0x0120);
    assert_eq!(hid.y, 0x0240);
}

#[test]
fn test_desktop_render_and_rle32_roundtrip_compression() {
    for &b in b"[HROS-AVF] virtio-vsock ready cid=14\nHR> netinfo\n" {
        push_terminal_byte(b);
    }
    set_network_card(
        "Android AVF wlan0 Active",
        b"wlan0: 192.168.1.42/24\nHTTP 200 OK",
    );

    let mut fb = vec![0u32; DESKTOP_W * DESKTOP_H];
    let metrics = DesktopMetrics {
        guest_cid: 14,
        ticks: 4200,
        heap_used: 512 * 1024,
        heap_total: 16 * 1024 * 1024,
        proc_count: 2,
        rx_bytes: 1024,
        tx_bytes: 65_536,
        frames_sent: 7,
        connected: true,
    };
    render_desktop(&mut fb, metrics);

    // Verify the Gouraud RGB triangle inside (680..766, 132..218) actually drew shaded pixels.
    let mut tri_lit = 0usize;
    for y in 142..208 {
        for x in 690..756 {
            let px = fb[y * DESKTOP_W + x] & 0x00FF_FFFF;
            if px != 0x000D_1429 && px != 0x00FF_FFFF {
                tri_lit += 1;
            }
        }
    }
    assert!(
        tri_lit > 1000,
        "expected Gouraud triangle pixels > 1000, got {tri_lit}"
    );

    let mut encoded = Vec::new();
    encode_rect_rle32(&fb, DESKTOP_W, 0, 0, DESKTOP_W, DESKTOP_H, &mut encoded);
    // Raw 800x600x4 is 1,920,000 bytes; RLE32 must compress the Cobalt Desktop below 120 KiB.
    assert!(
        encoded.len() < 120 * 1024,
        "expected strong RLE32 compression, got {} bytes",
        encoded.len()
    );

    let decoded = decode_rle32(&encoded, DESKTOP_W * DESKTOP_H);
    assert_eq!(decoded.len(), fb.len());
    for (idx, (&orig, &dec)) in fb.iter().zip(decoded.iter()).enumerate() {
        assert_eq!(orig & 0x00FF_FFFF, dec, "pixel mismatch at index {idx}");
    }

    let snap = encode_telemetry_snapshot(metrics);
    assert_eq!(u64::from_le_bytes(snap[0..8].try_into().unwrap()), 14);
    assert_eq!(u64::from_le_bytes(snap[40..48].try_into().unwrap()), 7);
}

#[test]
fn test_stream_demux_reassembles_fragmented_and_skips_oversized() {
    let mut demux = StreamDemux::new();
    let f1 = AvfFrameHdr {
        channel: AVF_CH_CONSOLE,
        flags: 0,
        seq: 1,
        len: 5,
    };
    let oversized = AvfFrameHdr {
        channel: AVF_CH_NET_RESP,
        flags: 0,
        seq: 2,
        len: (MAX_AVF_RX_FRAME_BYTES + 16) as u32,
    };
    let f3 = AvfFrameHdr {
        channel: AVF_CH_HID_INPUT,
        flags: 1,
        seq: 3,
        len: 0,
    };
    let f4 = AvfFrameHdr {
        channel: AVF_CH_CONSOLE,
        flags: 0,
        seq: 4,
        len: 4,
    };

    let mut stream = Vec::new();
    stream.extend_from_slice(&f1.to_le_bytes());
    stream.extend_from_slice(b"hello");
    stream.extend_from_slice(&oversized.to_le_bytes());
    stream.resize(stream.len() + MAX_AVF_RX_FRAME_BYTES + 16, 0xAA);
    stream.extend_from_slice(&f3.to_le_bytes());
    stream.extend_from_slice(&f4.to_le_bytes());
    stream.extend_from_slice(b"done");

    let mut received: Vec<(AvfFrameHdr, Vec<u8>)> = Vec::new();
    for chunk in stream.chunks(7) {
        demux.feed(chunk, |hdr, body| {
            received.push((hdr, body.to_vec()));
        });
    }

    assert_eq!(received.len(), 3);
    assert_eq!(received[0], (f1, b"hello".to_vec()));
    assert_eq!(received[1], (f3, Vec::new()));
    assert_eq!(received[2], (f4, b"done".to_vec()));
}

#[test]
fn test_byte_ring_wraparound_and_desktop_hit_testing() {
    let mut ring: ByteRing<4> = ByteRing::new();
    assert!(ring.is_empty());
    assert!(ring.push(1));
    assert!(ring.push(2));
    assert!(ring.push(3));
    assert!(ring.push(4));
    assert!(!ring.push(5));
    assert_eq!(ring.pop(), Some(1));
    assert_eq!(ring.pop(), Some(2));
    assert!(ring.push(5));
    assert!(ring.push(6));
    assert_eq!(ring.pop(), Some(3));
    assert_eq!(ring.pop(), Some(4));
    assert_eq!(ring.pop(), Some(5));
    assert_eq!(ring.pop(), Some(6));
    assert_eq!(ring.pop(), None);

    assert_eq!(handle_tap(40, 25), DesktopAction::RunSysInfo);
    assert_eq!(handle_tap(160, 25), DesktopAction::RunNetInfo);
    assert_eq!(handle_tap(260, 25), DesktopAction::FetchWeb);
    assert_eq!(handle_tap(380, 25), DesktopAction::RunDnsLookup);
    assert_eq!(handle_tap(480, 25), DesktopAction::Cycle3dShader);
    assert_eq!(handle_tap(590, 25), DesktopAction::ClearTerminal);
    assert_eq!(handle_tap(30, 580), DesktopAction::StartToggle);
    assert_eq!(handle_tap(50, 500), DesktopAction::FetchWeb);

    // Exercise `BridgeState::handle_demuxed_frame` across console, HID tap, and net response.
    let mut st = alloc::boxed::Box::new(super::BridgeState::new());
    st.handle_demuxed_frame(
        AvfFrameHdr {
            channel: AVF_CH_CONSOLE,
            flags: 0,
            seq: 1,
            len: 2,
        },
        b"hi",
    );
    assert_eq!(st.console_rx.pop(), Some(b'h'));
    assert_eq!(st.console_rx.pop(), Some(b'i'));

    let _mode_guard = acquire_servo_mode_guard(false);
    let tap_pkt = [super::protocol::AVF_HID_TOUCH_DOWN, 0, 1, 0, 40, 0, 25, 0];
    st.handle_demuxed_frame(
        AvfFrameHdr {
            channel: AVF_CH_HID_INPUT,
            flags: 0,
            seq: 2,
            len: 8,
        },
        &tap_pkt,
    );
    let mut cmd = Vec::new();
    while let Some(b) = st.console_rx.pop() {
        cmd.push(b);
    }
    assert_eq!(cmd, b"sysinfo\n");

    st.handle_demuxed_frame(
        AvfFrameHdr {
            channel: AVF_CH_NET_RESP,
            flags: 0,
            seq: 3,
            len: 7,
        },
        &[200, 0, 7, 0, b'o', b'k', b'!'],
    );
    assert!(st.net_resp.ready);
    assert_eq!(st.net_resp.status, 200);
    assert_eq!(st.net_resp.req_id, 7);
    assert_eq!(&st.net_resp.buf[..st.net_resp.len], b"ok!");
}

fn build_synthetic_pci_fdt(node_name: &[u8], compatible: &[u8], base: u64, size: u64) -> Vec<u8> {
    let mut strings = Vec::new();
    let compat_off = strings.len() as u32;
    strings.extend_from_slice(b"compatible\0");
    let reg_off = strings.len() as u32;
    strings.extend_from_slice(b"reg\0");

    let push_be32 = |out: &mut Vec<u8>, v: u32| out.extend_from_slice(&v.to_be_bytes());
    let push_padded = |out: &mut Vec<u8>, raw: &[u8]| {
        out.extend_from_slice(raw);
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
    };

    let mut st = Vec::new();
    // Root node "/"
    push_be32(&mut st, 1);
    push_padded(&mut st, b"\0");
    // Unrelated sibling "/chosen"
    push_be32(&mut st, 1);
    push_padded(&mut st, b"chosen\0");
    push_be32(&mut st, 2);
    // Target PCI node
    push_be32(&mut st, 1);
    let mut name_nul = Vec::from(node_name);
    name_nul.push(0);
    push_padded(&mut st, &name_nul);

    let mut compat_nul = Vec::from(compatible);
    compat_nul.push(0);
    push_be32(&mut st, 3);
    push_be32(&mut st, compat_nul.len() as u32);
    push_be32(&mut st, compat_off);
    push_padded(&mut st, &compat_nul);

    let mut reg_val = Vec::with_capacity(16);
    reg_val.extend_from_slice(&base.to_be_bytes());
    reg_val.extend_from_slice(&size.to_be_bytes());
    push_be32(&mut st, 3);
    push_be32(&mut st, reg_val.len() as u32);
    push_be32(&mut st, reg_off);
    push_padded(&mut st, &reg_val);

    push_be32(&mut st, 2); // end pci
    push_be32(&mut st, 2); // end root
    push_be32(&mut st, 9); // FDT_END

    let off_struct = 40u32;
    let size_struct = st.len() as u32;
    let off_strings = off_struct + size_struct;
    let size_strings = strings.len() as u32;
    let total_size = off_strings + size_strings;

    let mut dtb = Vec::with_capacity(total_size as usize);
    push_be32(&mut dtb, 0xD00D_FEED);
    push_be32(&mut dtb, total_size);
    push_be32(&mut dtb, off_struct);
    push_be32(&mut dtb, off_strings);
    push_be32(&mut dtb, 40); // off_mem_rsvmap
    push_be32(&mut dtb, 17); // version
    push_be32(&mut dtb, 16); // last_comp_version
    push_be32(&mut dtb, 0); // boot_cpuid_phys
    push_be32(&mut dtb, size_strings);
    push_be32(&mut dtb, size_struct);
    dtb.extend_from_slice(&st);
    dtb.extend_from_slice(&strings);
    dtb
}

#[test]
fn fdt_pci_discovery_handles_android17_cam_legacy_cam_and_ecam() {
    use super::fdt_pci::{parse_fdt_pci_host, FdtPciHostWindow, PciConfigKind};

    // Android 17 AVF crosvm layout: /pci pci-host-cam-generic @ 0x2E00_0000 (16 MiB)
    let dtb_a17 =
        build_synthetic_pci_fdt(b"pci", b"pci-host-cam-generic", 0x2E00_0000, 0x0100_0000);
    assert_eq!(
        parse_fdt_pci_host(&dtb_a17),
        Some(FdtPciHostWindow {
            cfg_phys: 0x2E00_0000,
            cfg_size: 0x0100_0000,
            kind: PciConfigKind::Cam,
        })
    );
    // Android 13 AVF crosvm layout: /pci pci-host-cam-generic @ 0x0001_0000 (16 MiB)
    let dtb_a13 =
        build_synthetic_pci_fdt(b"pci", b"pci-host-cam-generic", 0x0001_0000, 0x0100_0000);
    assert_eq!(
        parse_fdt_pci_host(&dtb_a13),
        Some(FdtPciHostWindow {
            cfg_phys: 0x0001_0000,
            cfg_size: 0x0100_0000,
            kind: PciConfigKind::Cam,
        })
    );
    // High-MMIO PCIe ECAM layout: /pcie@4010000000 pci-host-ecam-generic
    let dtb_ecam = build_synthetic_pci_fdt(
        b"pcie@4010000000",
        b"pci-host-ecam-generic",
        0x40_1000_0000,
        0x1000_0000,
    );
    assert_eq!(
        parse_fdt_pci_host(&dtb_ecam),
        Some(FdtPciHostWindow {
            cfg_phys: 0x40_1000_0000,
            cfg_size: 0x1000_0000,
            kind: PciConfigKind::Ecam,
        })
    );
    assert_eq!(
        PciConfigKind::Cam.bdf_offset(0, 3, 1, 0x15),
        (3 << 11) | (1 << 8) | 0x14
    );
    assert_eq!(
        PciConfigKind::Ecam.bdf_offset(0, 3, 1, 0x15),
        (3 << 15) | (1 << 12) | 0x14
    );
    // Reject truncated and wrong-magic buffers cleanly.
    assert_eq!(parse_fdt_pci_host(&dtb_a17[..32]), None);
    let mut bad_magic = dtb_a17.clone();
    bad_magic[0] = 0;
    assert_eq!(parse_fdt_pci_host(&bad_magic), None);
}

struct ServoModeTestGuard {
    prev: bool,
}

impl Drop for ServoModeTestGuard {
    fn drop(&mut self) {
        super::hid::set_servo_desktop_active(self.prev);
        TEST_SERVO_MODE_LOCK.store(false, core::sync::atomic::Ordering::Release);
    }
}

static TEST_SERVO_MODE_LOCK: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

fn acquire_servo_mode_guard(active: bool) -> ServoModeTestGuard {
    while TEST_SERVO_MODE_LOCK.compare_exchange_weak(
        false,
        true,
        core::sync::atomic::Ordering::Acquire,
        core::sync::atomic::Ordering::Relaxed,
    ) != Ok(false)
    {
        core::hint::spin_loop();
    }
    let prev = super::hid::is_servo_desktop_active();
    super::hid::set_servo_desktop_active(active);
    ServoModeTestGuard { prev }
}

#[test]
fn hid_drag_coalescing_wheel_viewport_and_text_utf8() {
    use super::hid;
    use super::protocol::{AvfChannel, AvfFrameHdr, AvfHidKind};

    let _mode_guard = acquire_servo_mode_guard(true);
    hid::kb_clear();
    while hid::mouse_has_event() {
        let _btns = hid::mouse_consume();
    }
    let _prev_w = hid::pop_wheel_delta();
    let _prev_r = hid::pop_viewport_resize();

    // Button-down at (10,20) followed by two drag moves must preserve (10,20) and coalesce moves to (50,60).
    hid::push_mouse_event(10, 20, 1);
    hid::push_mouse_event(30, 40, 1);
    hid::push_mouse_event(50, 60, 1);
    hid::push_mouse_event(50, 60, 0);

    assert!(hid::mouse_has_event());
    assert_eq!(
        (hid::mouse_x(), hid::mouse_y(), hid::mouse_consume()),
        (10, 20, 1)
    );
    assert!(hid::mouse_has_event());
    assert_eq!(
        (hid::mouse_x(), hid::mouse_y(), hid::mouse_consume()),
        (50, 60, 1)
    );
    assert!(hid::mouse_has_event());
    assert_eq!(
        (hid::mouse_x(), hid::mouse_y(), hid::mouse_consume()),
        (50, 60, 0)
    );
    assert!(!hid::mouse_has_event());

    // Wheel delta accumulates signed horizontal + vertical pixel offsets.
    hid::push_wheel_delta(-12, 48);
    hid::push_wheel_delta(4, 32);
    assert_eq!(hid::pop_wheel_delta(), Some((-8, 80)));
    assert_eq!(hid::pop_wheel_delta(), None);

    // Viewport resize supports full 1080p (16 MiB AVF window) plus foldable tablet & phone viewports.
    assert!(hid::apply_viewport_resize(1920, 1080));
    assert_eq!(hid::pop_viewport_resize(), Some((1920, 1080)));
    assert!(hid::apply_viewport_resize(1024, 1024));
    assert_eq!(hid::pop_viewport_resize(), Some((1024, 1024)));
    assert!(hid::apply_viewport_resize(776, 648));
    assert_eq!(hid::pop_viewport_resize(), Some((776, 648)));
    assert!(hid::apply_viewport_resize(512, 984));
    assert_eq!(hid::pop_viewport_resize(), Some((512, 984)));
    assert!(hid::apply_viewport_resize(800, 600));
    assert_eq!(hid::pop_viewport_resize(), Some((800, 600)));
    // Redundant same-size SET_VIEWPORT must be a no-op so it never wipes the live framebuffer.
    assert!(!hid::apply_viewport_resize(800, 600));
    assert_eq!(hid::pop_viewport_resize(), None);

    // TextUtf8 routes printable ASCII symbols, Latin-1, and normalized smart punctuation through
    // the direct char queue without emitting synthetic Shift scancodes or trailing Enter (0x1C).
    let mut st = super::BridgeState::new();
    let sample = "hi:!@#$%^&*()_+-=[]{}|;:'\",.<>/?~`“x”—ä…";
    let mut payload = Vec::from([AvfHidKind::TextUtf8 as u8, 0, 0, 0, 0, 0, 0, 0]);
    payload.extend_from_slice(sample.as_bytes());
    st.handle_demuxed_frame(
        AvfFrameHdr {
            channel: AvfChannel::HidInput.as_u8(),
            flags: 0,
            seq: 1,
            len: payload.len() as u32,
        },
        &payload,
    );
    assert!(
        !hid::kb_has_key(),
        "TextUtf8 must not inject fake Shift scancodes"
    );
    let mut chars = Vec::new();
    while let Some(c) = hid::pop_direct_char() {
        chars.push(c as u8);
    }
    assert_eq!(chars, b"hi:!@#$%^&*()_+-=[]{}|;:'\",.<>/?~`\"x\"-\xE4...");

    // ClockSync anchors CLOCK_REALTIME to monotonic counter and stores tz/RAM/CPU metadata.
    let mut sync_extra = [0u8; 20];
    let epoch_ms: u64 = 1_796_176_800_000; // 2026-12-02T02:00:00Z
    sync_extra[0..8].copy_from_slice(&epoch_ms.to_le_bytes());
    sync_extra[8..12].copy_from_slice(&60i32.to_le_bytes());
    sync_extra[12..16].copy_from_slice(&2016u32.to_le_bytes());
    sync_extra[16..20].copy_from_slice(&4u32.to_le_bytes());
    assert!(hid::apply_clock_sync(&sync_extra, 10_000_000_000));
    assert_eq!(
        hid::realtime_clock_ns(12_500_000_000),
        Some(epoch_ms * 1_000_000 + 2_500_000_000)
    );
    assert_eq!(hid::host_sync_snapshot(), (60, 2016, 4));
}

#[test]
fn hid_pinch_zoom_vsock_dispatch_coalesces_clamps_and_rejects_zero() {
    use super::hid;
    use super::protocol::{AvfChannel, AvfFrameHdr, AvfHidKind, AVF_HID_PINCH_ZOOM};

    let _mode_guard = acquire_servo_mode_guard(true);
    let _prev_pinch = hid::pop_pinch_zoom();
    assert_eq!(
        AvfHidKind::from_u8(AVF_HID_PINCH_ZOOM),
        Some(AvfHidKind::PinchZoom)
    );

    let mut st = super::BridgeState::new();
    let send_pinch = |bridge: &mut super::BridgeState, scale: u16, cx: u16, cy: u16| {
        let sb = scale.to_le_bytes();
        let xb = cx.to_le_bytes();
        let yb = cy.to_le_bytes();
        let payload = [
            AVF_HID_PINCH_ZOOM,
            0,
            sb[0],
            sb[1],
            xb[0],
            xb[1],
            yb[0],
            yb[1],
        ];
        bridge.handle_demuxed_frame(
            AvfFrameHdr {
                channel: AvfChannel::HidInput.as_u8(),
                flags: 0,
                seq: 1,
                len: payload.len() as u32,
            },
            &payload,
        );
    };

    // Malformed zero scale and neutral 1000 scale must be ignored cleanly.
    send_pinch(&mut st, 0, 100, 100);
    send_pinch(&mut st, 1000, 100, 100);
    assert_eq!(hid::pop_pinch_zoom(), None);

    // Consecutive zoom deltas compose multiplicatively (1.20 * 1.10 = 1.32 -> 1320) at latest center.
    send_pinch(&mut st, 1200, 320, 240);
    send_pinch(&mut st, 1100, 350, 260);
    assert_eq!(hid::pop_pinch_zoom(), Some((1320, 350, 260)));
    assert_eq!(hid::pop_pinch_zoom(), None);

    // Upper clamp (4.0x = 4000) and lower clamp (0.25x = 250) hold on extreme packets.
    send_pinch(&mut st, 9999, 400, 300);
    assert_eq!(hid::pop_pinch_zoom(), Some((4000, 400, 300)));
    send_pinch(&mut st, 50, 410, 310);
    assert_eq!(hid::pop_pinch_zoom(), Some((250, 410, 310)));

    // Exact inverse zoom (1.25 * 0.80 = 1.00) cancels back to neutral without emitting a no-op.
    send_pinch(&mut st, 1250, 200, 150);
    send_pinch(&mut st, 800, 200, 150);
    assert_eq!(hid::pop_pinch_zoom(), None);
}

#[test]
fn test_net_resp_multi_frame_reassembly_with_more_flag() {
    let mut st = super::BridgeState::new();
    let req_id: u16 = 42;
    let status: u16 = 200;
    let mut hdr4 = [0u8; 4];
    hdr4[0..2].copy_from_slice(&status.to_le_bytes());
    hdr4[2..4].copy_from_slice(&req_id.to_le_bytes());

    let mut chunk1 = Vec::from(hdr4);
    chunk1.extend_from_slice(b"HTTP/1.1 200 OK\r\n\r\nhello ");
    st.handle_demuxed_frame(
        AvfFrameHdr {
            channel: AVF_CH_NET_RESP,
            flags: super::protocol::AVF_FRAME_FLAG_MORE,
            seq: 10,
            len: chunk1.len() as u32,
        },
        &chunk1,
    );
    assert!(!st.net_resp.ready, "MORE frame must wait for final chunk");
    assert_eq!(st.net_resp.req_id, req_id);

    let mut chunk2 = Vec::from(hdr4);
    chunk2.extend_from_slice(b"world from chunked stream!");
    st.handle_demuxed_frame(
        AvfFrameHdr {
            channel: AVF_CH_NET_RESP,
            flags: 0,
            seq: 11,
            len: chunk2.len() as u32,
        },
        &chunk2,
    );
    assert!(st.net_resp.ready);
    assert_eq!(st.net_resp.status, 200);
    assert_eq!(
        st.net_resp.buf,
        b"HTTP/1.1 200 OK\r\n\r\nhello world from chunked stream!"
    );

    // Simulate intermediate-chunk OOM: trailing chunk must NOT deliver a corrupt partial body.
    st.net_resp.reset();
    st.net_resp.req_id = 43;
    st.net_resp.status = 507;
    st.net_resp.oom_failed = true;
    let mut oom_tail = Vec::from([200u8, 0, 43, 0]);
    oom_tail.extend_from_slice(b"corrupt_trailing_fragment");
    st.handle_demuxed_frame(
        AvfFrameHdr {
            channel: AVF_CH_NET_RESP,
            flags: 0,
            seq: 12,
            len: oom_tail.len() as u32,
        },
        &oom_tail,
    );
    assert!(st.net_resp.ready);
    assert_eq!(st.net_resp.status, 507);
    assert!(st.net_resp.buf.is_empty());
}

#[test]
fn test_vsock_credit_wait_policy_uses_timer_reprobe_and_timeout() {
    use super::protocol::{
        evaluate_credit_wait, CreditWaitAction, CREDIT_REPROBE_INTERVAL_TICKS,
        CREDIT_WAIT_MAX_SPINS, CREDIT_WAIT_TIMEOUT_TICKS,
    };

    let start = 1_000u64;
    // Previously 1_000_000 spin iterations timed out in ~15 ms on ARM64; timer-backed wait must continue.
    assert_eq!(
        evaluate_credit_wait(start, start, start + 15, 2_000_000),
        CreditWaitAction::Continue
    );
    // At the reprobe cadence (50 ms @ 1000 Hz), emit a fresh CreditRequest + rxq kick.
    assert_eq!(
        evaluate_credit_wait(
            start,
            start,
            start + CREDIT_REPROBE_INTERVAL_TICKS,
            2_500_000
        ),
        CreditWaitAction::Reprobe
    );
    // After reprobing, wait calmly again until the next interval.
    assert_eq!(
        evaluate_credit_wait(
            start,
            start + CREDIT_REPROBE_INTERVAL_TICKS,
            start + CREDIT_REPROBE_INTERVAL_TICKS + 10,
            3_000_000
        ),
        CreditWaitAction::Continue
    );
    // Wall-clock deadline and hard spin safety cap both cleanly terminate.
    assert_eq!(
        evaluate_credit_wait(start, start, start + CREDIT_WAIT_TIMEOUT_TICKS, 100),
        CreditWaitAction::Timeout
    );
    assert_eq!(
        evaluate_credit_wait(start, start, start + 1, CREDIT_WAIT_MAX_SPINS),
        CreditWaitAction::Timeout
    );
}
