//! DRV-10 VirtIO-SND / AC97 Hardware Audio Processing Engine & DMA Stream Scheduler Tests
//!
//! Tests for:
//! 1) VirtIO-Sound (virtio-snd) PCM control and tx/rx ring queue handling (VIRTIO_SND_R_PCM_INFO, VIRTIO_SND_R_PCM_SET_PARAMS, VIRTIO_SND_R_PCM_PREPARE, VIRTIO_SND_R_PCM_START, VIRTIO_SND_R_PCM_STOP).
//! 2) Circular DMA ring buffers with zero-copy buffer recycling and linear sample rate conversion (SRC 22050Hz/44100Hz -> 48000Hz).
//! 3) Multi-channel software stream mixer (24-bit/16-bit PCM attenuation, panning, and master volume control).
//! 4) PCI device discovery for VirtIO-Sound (pci_find_virtio_snd).

use std::{collections::HashMap, sync::Once};

use hr_lang::{
    interpreter::{env::Env, interpret_with_env, value::Value},
    lexer::tokenize,
    parser::parse,
    stdlib::rust_bridge,
};

std::thread_local! {
    static THREAD_MEM: std::cell::RefCell<HashMap<i64, u8>> = std::cell::RefCell::new(HashMap::new());
    static THREAD_IO: std::cell::RefCell<HashMap<i64, u8>> = std::cell::RefCell::new(HashMap::new());
}

fn reset_test_mem() {
    THREAD_MEM.with(|mem| mem.borrow_mut().clear());
    THREAD_IO.with(|io| io.borrow_mut().clear());
}

fn register_driver_bridge() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        rust_bridge::register("hr_memory_write_u8", move |args: Vec<Value>| {
            if args.len() != 2 {
                return Err(format!(
                    "hr_memory_write_u8 expects 2 args, got {}",
                    args.len()
                ));
            }
            match (&args[0], &args[1]) {
                (Value::Int(addr), Value::Int(val)) => {
                    THREAD_MEM.with(|mem| {
                        mem.borrow_mut().insert(*addr, (*val & 0xFF) as u8);
                    });
                    Ok(Value::Int(0))
                }
                _ => Err("hr_memory_write_u8 expects (int, int)".to_string()),
            }
        });

        rust_bridge::register("hr_memory_read_u8", move |args: Vec<Value>| {
            if args.len() != 1 {
                return Err(format!(
                    "hr_memory_read_u8 expects 1 arg, got {}",
                    args.len()
                ));
            }
            match &args[0] {
                Value::Int(addr) => {
                    let val = THREAD_MEM.with(|mem| mem.borrow().get(addr).map_or(0, |&v| v));
                    Ok(Value::Int(val as i64))
                }
                _ => Err("hr_memory_read_u8 expects int".to_string()),
            }
        });

        rust_bridge::register("hr_memory_write_u16", move |args: Vec<Value>| {
            if args.len() != 2 {
                return Err(format!(
                    "hr_memory_write_u16 expects 2 args, got {}",
                    args.len()
                ));
            }
            match (&args[0], &args[1]) {
                (Value::Int(addr), Value::Int(val)) => {
                    THREAD_MEM.with(|mem| {
                        let bytes = (*val as u16).to_le_bytes();
                        mem.borrow_mut().insert(*addr, bytes[0]);
                        mem.borrow_mut().insert(*addr + 1, bytes[1]);
                    });
                    Ok(Value::Int(0))
                }
                _ => Err("hr_memory_write_u16 expects (int, int)".to_string()),
            }
        });

        rust_bridge::register("hr_memory_read_u16", move |args: Vec<Value>| {
            if args.len() != 1 {
                return Err(format!(
                    "hr_memory_read_u16 expects 1 arg, got {}",
                    args.len()
                ));
            }
            match &args[0] {
                Value::Int(addr) => {
                    let val = THREAD_MEM.with(|mem| {
                        let b0 = mem.borrow().get(addr).map_or(0, |&v| v);
                        let b1 = mem.borrow().get(&(addr + 1)).map_or(0, |&v| v);
                        u16::from_le_bytes([b0, b1]) as i64
                    });
                    Ok(Value::Int(val))
                }
                _ => Err("hr_memory_read_u16 expects int".to_string()),
            }
        });

        rust_bridge::register("hr_memory_write_u32", move |args: Vec<Value>| {
            if args.len() != 2 {
                return Err(format!(
                    "hr_memory_write_u32 expects 2 args, got {}",
                    args.len()
                ));
            }
            match (&args[0], &args[1]) {
                (Value::Int(addr), Value::Int(val)) => {
                    THREAD_MEM.with(|mem| {
                        let bytes = (*val as u32).to_le_bytes();
                        let mut store = mem.borrow_mut();
                        store.insert(*addr, bytes[0]);
                        store.insert(*addr + 1, bytes[1]);
                        store.insert(*addr + 2, bytes[2]);
                        store.insert(*addr + 3, bytes[3]);
                    });
                    Ok(Value::Int(0))
                }
                _ => Err("hr_memory_write_u32 expects (int, int)".to_string()),
            }
        });

        rust_bridge::register("hr_memory_read_u32", move |args: Vec<Value>| {
            if args.len() != 1 {
                return Err(format!(
                    "hr_memory_read_u32 expects 1 arg, got {}",
                    args.len()
                ));
            }
            match &args[0] {
                Value::Int(addr) => {
                    let val = THREAD_MEM.with(|mem| {
                        let store = mem.borrow();
                        let b0 = store.get(addr).map_or(0, |&v| v) as u32;
                        let b1 = store.get(&(addr + 1)).map_or(0, |&v| v) as u32;
                        let b2 = store.get(&(addr + 2)).map_or(0, |&v| v) as u32;
                        let b3 = store.get(&(addr + 3)).map_or(0, |&v| v) as u32;
                        b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)
                    });
                    Ok(Value::Int(val as i64))
                }
                _ => Err("hr_memory_read_u32 expects int".to_string()),
            }
        });

        rust_bridge::register("hr_arch_id", move |_args: Vec<Value>| Ok(Value::Int(2)));
        rust_bridge::register("hr_save_cli", move |_args: Vec<Value>| Ok(Value::Int(0)));
        rust_bridge::register("hr_restore_flags", move |_args: Vec<Value>| {
            Ok(Value::Int(0))
        });
        rust_bridge::register("hr_pit_init", move |_args: Vec<Value>| Ok(Value::Int(0)));
        rust_bridge::register("hr_memcpy", move |args: Vec<Value>| {
            if args.len() == 3 {
                if let (Value::Int(dst), Value::Int(src), Value::Int(len)) =
                    (&args[0], &args[1], &args[2])
                {
                    THREAD_MEM.with(|mem| {
                        let mut store = mem.borrow_mut();
                        for i in 0..*len {
                            let val = store.get(&(src + i)).map_or(0, |&v| v);
                            store.insert(dst + i, val);
                        }
                    });
                }
            }
            Ok(Value::Int(0))
        });

        rust_bridge::register("hr_memset", move |args: Vec<Value>| {
            if args.len() == 3 {
                if let (Value::Int(dst), Value::Int(val), Value::Int(len)) =
                    (&args[0], &args[1], &args[2])
                {
                    THREAD_MEM.with(|mem| {
                        let mut store = mem.borrow_mut();
                        for i in 0..*len {
                            store.insert(dst + i, (*val & 0xFF) as u8);
                        }
                    });
                }
            }
            Ok(Value::Int(0))
        });

        rust_bridge::register("hr_io_write_u32", move |args: Vec<Value>| {
            if args.len() == 2 {
                if let (Value::Int(port), Value::Int(val)) = (&args[0], &args[1]) {
                    THREAD_IO.with(|io| {
                        let bytes = (*val as u32).to_le_bytes();
                        let mut store = io.borrow_mut();
                        store.insert(*port, bytes[0]);
                        store.insert(*port + 1, bytes[1]);
                        store.insert(*port + 2, bytes[2]);
                        store.insert(*port + 3, bytes[3]);
                    });
                }
            }
            Ok(Value::Int(0))
        });

        rust_bridge::register("hr_io_read_u32", move |args: Vec<Value>| {
            if args.len() == 1 {
                if let Value::Int(port) = &args[0] {
                    let val = THREAD_IO.with(|io| {
                        let store = io.borrow();
                        let b0 = store.get(port).map_or(0, |&v| v);
                        let b1 = store.get(&(port + 1)).map_or(0, |&v| v);
                        let b2 = store.get(&(port + 2)).map_or(0, |&v| v);
                        let b3 = store.get(&(port + 3)).map_or(0, |&v| v);
                        u32::from_le_bytes([b0, b1, b2, b3]) as i64
                    });
                    return Ok(Value::Int(val));
                }
            }
            Ok(Value::Int(0))
        });
    });
}

fn run_program_with_env(source: &str) -> Result<(Vec<String>, Env), String> {
    register_driver_bridge();
    let tokens = tokenize(source).map_err(|e| format!("Lexer error: {e:?}"))?;
    let program = parse(tokens).map_err(|e| format!("Parser error: {e:?}"))?;
    let mut env = Env::new();
    interpret_with_env(&program, &mut env).map_err(|e| format!("Interpreter error: {e:?}"))?;
    let output = env.get_output().to_vec();
    Ok((output, env))
}

fn strip_tax_imports(src: &str) -> String {
    src.lines()
        .filter(|line| !line.trim().starts_with("tax "))
        .collect::<Vec<_>>()
        .join("\n")
}

const CONSTANTS_HR: &str = include_str!("../boot/src/kernel/constants.hr");
const MEM_HR: &str = include_str!("../boot/src/kernel/mem.hr");
const PCI_HR: &str = include_str!("../boot/src/drivers/pci.hr");
const VIRTIO_RING_HR: &str = include_str!("../boot/src/drivers/virtio_ring.hr");
const VIRTIO_SND_HR: &str = include_str!("../boot/src/drivers/virtio_snd.hr");

const PREAMBLE: &str = r#"
og d-_-b E1000_VENDOR ~> 32902 >_<
og d-_-b E1000_DEVICE ~> 4100 >_<
og d-_-b COM1_DATA    ~> 1016 >_<
og d-_-b COM1_LSR     ~> 1021 >_<
og d-_-b PCI_CONFIG_ADDR ~> 3320 >_<
og d-_-b PCI_CONFIG_DATA ~> 3324 >_<

drip SerialPort {uwu}
    d-_-b port >_<
{owo}

drip SegmentStore {uwu}
    d-_-b base_x >_<
    d-_-b base_y >_<
{owo}
"#;

#[test]
fn test_virtio_snd_pcm_control_and_virtqueues() {
    reset_test_mem();
    let constants_clean = strip_tax_imports(CONSTANTS_HR);
    let mem_clean = strip_tax_imports(MEM_HR);
    let pci_clean = strip_tax_imports(PCI_HR);
    let ring_clean = strip_tax_imports(VIRTIO_RING_HR);
    let snd_clean = strip_tax_imports(VIRTIO_SND_HR);

    let code = format!(
        "{PREAMBLE}\n{constants_clean}\n{mem_clean}\n{pci_clean}\n{ring_clean}\n{snd_clean}\n\n        cook test_main || {{uwu}}\n\n            ~//~ 1. Initialize VirtIO-Sound Driver\n\n            fr d-_-b init_res ~> virtio_snd_init 268435456 / 4 // >_<\n\n            ngl init_res >_<\n\n            \n\n            ~//~ 2. Query PCM Info for Stream 0\n\n            fr d-_-b info_buf ~> 11886000 >_<\n\n            fr d-_-b info_res ~> virtio_snd_pcm_info 0 / info_buf // >_<\n\n            ngl info_res >_<\n\n            fr d-_-b ch_cnt ~> hr_memory_read_u32 (info_buf +_+ 4) // >_<\n\n            ngl ch_cnt >_<\n\n            \n\n            ~//~ 3. Set PCM Parameters (4096 buf, 1024 period, 2 ch, S16, 48000Hz)\n\n            fr d-_-b set_res ~> virtio_snd_pcm_set_params 0 / 4096 / 1024 / 2 / VIRTIO_SND_PCM_FMT_S16 / 48000 // >_<\n\n            ngl set_res >_<\n\n            \n\n            ~//~ 4. Prepare Stream 0\n\n            fr d-_-b prep_res ~> virtio_snd_pcm_prepare 0 // >_<\n\n            ngl prep_res >_<\n\n            \n\n            ~//~ 5. Start Stream 0\n\n            fr d-_-b start_res ~> virtio_snd_pcm_start 0 // >_<\n\n            ngl start_res >_<\n\n            \n\n            ~//~ 6. Push audio payload to TX VirtQueue\n\n            fr d-_-b pcm_data ~> 11887000 >_<\n\n            hr_memory_write_u32 pcm_data / 12345678 // >_<\n\n            fr d-_-b tx_desc ~> virtio_snd_tx_push 0 / pcm_data / 512 // >_<\n\n            ngl tx_desc >_<\n\n            \n\n            ~//~ 7. Stop Stream 0\n\n            fr d-_-b stop_res ~> virtio_snd_pcm_stop 0 // >_<\n\n            ngl stop_res >_<\n\n        {{owo}}\n\n        test_main // >_<\n"
    );

    let (output, _env) = run_program_with_env(&code).expect("Script execution failed");
    assert!(
        output.iter().any(|i: &String| i == "1"),
        "virtio_snd_init should return 1"
    );
    assert!(
        output.iter().any(|i: &String| i == "0"),
        "PCM control requests should return VIRTIO_SND_S_OK (0)"
    );
    assert!(
        output.iter().any(|i: &String| i == "2"),
        "PCM info should return 2 channels"
    );
}

#[test]
fn test_circular_dma_ring_buffer_and_src() {
    reset_test_mem();
    let constants_clean = strip_tax_imports(CONSTANTS_HR);
    let mem_clean = strip_tax_imports(MEM_HR);
    let pci_clean = strip_tax_imports(PCI_HR);
    let ring_clean = strip_tax_imports(VIRTIO_RING_HR);
    let snd_clean = strip_tax_imports(VIRTIO_SND_HR);

    let code = format!(
        "{PREAMBLE}\n{constants_clean}\n{mem_clean}\n{pci_clean}\n{ring_clean}\n{snd_clean}\n\n        cook test_main || {{uwu}}\n\n            ~//~ 1. Initialize VirtIO-Sound & DMA Recycle Pool\n\n            virtio_snd_init 268435456 / 4 // >_<\n\n            \n\n            ~//~ 2. Allocate zero-copy DMA buffer from pool\n\n            fr d-_-b pool_buf ~> dma_audio_ring_alloc_buf MEM_VIRTIO_SND_DMA_POOL // >_<\n\n            ngl pool_buf >_<\n\n            \n\n            ~//~ 3. Initialize circular DMA ring buffer\n\n            fr d-_-b ring_meta ~> 11888000 >_<\n\n            dma_audio_ring_init ring_meta / 1024 / MEM_VIRTIO_SND_DMA_POOL / pool_buf // >_<\n\n            \n\n            ~//~ 4. Write data into circular ring buffer\n\n            fr d-_-b src_data ~> 11888500 >_<\n\n            hr_memory_write_u32 src_data / 286331153 // >_<\n~//~ 0x11111111\n\n            hr_memory_write_u32 (src_data +_+ 4) / 572662306 // >_<\n~//~ 0x22222222\n\n            fr d-_-b bytes_written ~> dma_audio_ring_write ring_meta / src_data / 8 // >_<\n\n            ngl bytes_written >_<\n\n            \n\n            ~//~ 5. Read data back from circular ring buffer\n\n            fr d-_-b dst_data ~> 11888600 >_<\n\n            fr d-_-b bytes_read ~> dma_audio_ring_read ring_meta / dst_data / 8 // >_<\n\n            ngl bytes_read >_<\n\n            fr d-_-b val_read ~> hr_memory_read_u32 dst_data // >_<\n\n            ngl val_read >_<\n\n            \n\n            ~//~ 6. Free DMA buffer back to pool\n\n            fr d-_-b free_res ~> dma_audio_ring_free_buf MEM_VIRTIO_SND_DMA_POOL / pool_buf // >_<\n\n            ngl free_res >_<\n\n            \n\n            ~//~ 7. Linear Sample Rate Conversion (SRC 22050Hz -> 48000Hz)\n\n            fr d-_-b in_pcm ~> 11889000 >_<\n\n            jk d-_-b i ~> 0 >_<\n\n            doomscroll i <3 10 {{uwu}}\n\n                virtio_snd_write_s16 (in_pcm +_+ (i *_* 4)) / 1000 // >_<\n\n                virtio_snd_write_s16 (in_pcm +_+ (i *_* 4) +_+ 2) / (0 -_- 1000) // >_<\n\n                i ~> i +_+ 1 >_<\n\n            {{owo}}\n\n            fr d-_-b out_pcm ~> 11889500 >_<\n\n            fr d-_-b src_out_cnt ~> audio_src_convert_linear in_pcm / 10 / 22050 / out_pcm / 48000 / 2 // >_<\n\n            ngl src_out_cnt >_<\n\n        {{owo}}\n\n        test_main // >_<\n"
    );

    let (output, _env) = run_program_with_env(&code).expect("Script execution failed");
    assert!(
        output.iter().any(|i: &String| i == "8"),
        "Ring write and read should operate on 8 bytes"
    );
    assert!(
        output.iter().any(|i: &String| i == "286331153"),
        "Ring read data should match written data"
    );
    assert!(
        output.iter().any(|i: &String| i == "21"),
        "SRC 22050Hz -> 48000Hz should convert 10 frames into 21 frames"
    );
}

#[test]
fn test_multichannel_stream_mixer_16bit_24bit() {
    reset_test_mem();
    let constants_clean = strip_tax_imports(CONSTANTS_HR);
    let mem_clean = strip_tax_imports(MEM_HR);
    let pci_clean = strip_tax_imports(PCI_HR);
    let ring_clean = strip_tax_imports(VIRTIO_RING_HR);
    let snd_clean = strip_tax_imports(VIRTIO_SND_HR);

    let code = format!(
        "{PREAMBLE}\n{constants_clean}\n{mem_clean}\n{pci_clean}\n{ring_clean}\n{snd_clean}\n\n        cook test_main || {{uwu}}\n\n            ~//~ 1. Initialize driver & mixer\n\n            virtio_snd_init 268435456 / 4 // >_<\n\n            audio_mixer_set_master_volume 256 // >_<\n\n            \n\n            ~//~ 2. Config Stream 0: 16-bit PCM, 100% Volume, Center Pan\n\n            audio_mixer_config_stream 0 / 256 / 0 / VIRTIO_SND_PCM_FMT_S16 / 48000 // >_<\n\n            audio_mixer_enable_stream 0 / 1 // >_<\n\n            \n\n            ~//~ 3. Config Stream 1: 16-bit PCM, 50% Volume, Left Pan (-64 left)\n\n            audio_mixer_config_stream 1 / 128 / (0 -_- 64) / VIRTIO_SND_PCM_FMT_S16 / 48000 // >_<\n\n            audio_mixer_enable_stream 1 / 1 // >_<\n\n            \n\n            ~//~ 4. Populate Stream 0 PCM buffer (16-bit stereo: Left=5000, Right=-5000)\n\n            fr d-_-b st0_pcm ~> 11896000 >_<\n\n            virtio_snd_write_s16 st0_pcm / 5000 // >_<\n\n            virtio_snd_write_s16 (st0_pcm +_+ 2) / (0 -_- 5000) // >_<\n\n            \n\n            ~//~ 5. Populate Stream 1 PCM buffer (16-bit stereo: Left=10000, Right=-10000)\n\n            fr d-_-b st1_pcm ~> 11897000 >_<\n\n            virtio_snd_write_s16 st1_pcm / 10000 // >_<\n\n            virtio_snd_write_s16 (st1_pcm +_+ 2) / (0 -_- 10000) // >_<\n\n            \n\n            ~//~ 6. Set stream buffer address array\n\n            fr d-_-b st_ptrs ~> 11897500 >_<\n\n            hr_memory_write_u32 st_ptrs / st0_pcm // >_<\n\n            hr_memory_write_u32 (st_ptrs +_+ 4) / st1_pcm // >_<\n\n            \n\n            ~//~ 7. Mix streams\n\n            fr d-_-b out_pcm ~> 11898500 >_<\n\n            fr d-_-b mixed_cnt ~> audio_mixer_mix_streams st_ptrs / 2 / 1 / out_pcm // >_<\n\n            ngl mixed_cnt >_<\n\n            \n\n            fr d-_-b mixed_l ~> virtio_snd_read_s16 out_pcm // >_<\n\n            ngl mixed_l >_<\n\n            fr d-_-b mixed_r ~> virtio_snd_read_s16 (out_pcm +_+ 2) // >_<\n\n            ngl mixed_r >_<\n\n            \n\n            ~//~ 8. Test 24-bit PCM stream mixing\n\n            audio_mixer_config_stream 2 / 256 / 0 / VIRTIO_SND_PCM_FMT_S24 / 48000 // >_<\n\n            audio_mixer_enable_stream 0 / 0 // >_<\n\n            audio_mixer_enable_stream 1 / 0 // >_<\n\n            audio_mixer_enable_stream 2 / 1 // >_<\n\n            fr d-_-b st2_pcm ~> 11897800 >_<\n\n            virtio_snd_write_s24 st2_pcm / 1234567 // >_<\n\n            virtio_snd_write_s24 (st2_pcm +_+ 3) / (0 -_- 1234567) // >_<\n\n            hr_memory_write_u32 (st_ptrs +_+ 8) / st2_pcm // >_<\n\n            fr d-_-b out_pcm24 ~> 11899500 >_<\n\n            audio_mixer_mix_streams st_ptrs / 3 / 1 / out_pcm24 // >_<\n\n            fr d-_-b mixed24_l ~> virtio_snd_read_s24 out_pcm24 // >_<\n\n            ngl mixed24_l >_<\n\n        {{owo}}\n\n        test_main // >_<\n"
    );

    let (output, _env) = run_program_with_env(&code).expect("Script execution failed");
    assert!(
        output.iter().any(|i: &String| i == "1"),
        "Mixer should process 1 frame"
    );
    assert!(
        output.iter().any(|i: &String| i == "10000"),
        "Mixed left channel (5000 + 5000) should be 10000"
    );
    assert!(
        output.iter().any(|i: &String| i == "-7500"),
        "Mixed right channel (-5000 + -2500) should be -7500"
    );
    assert!(
        output.iter().any(|i: &String| i == "1234567"),
        "Mixed 24-bit left channel should match 1234567"
    );
}

#[test]
fn test_pci_virtio_snd_discovery() {
    reset_test_mem();
    let constants_clean = strip_tax_imports(CONSTANTS_HR);
    let mem_clean = strip_tax_imports(MEM_HR);
    let pci_clean = strip_tax_imports(PCI_HR);

    let code = format!(
        "{PREAMBLE}\n{constants_clean}\n{mem_clean}\n{pci_clean}\n\n        cook test_main || {{uwu}}\n\n            ~//~ Write PCI Vendor ID & Device ID into PCI config space for bus 0 dev 3\n\n            jk d-_-b ecam_addr ~> pci_get_ecam_addr 0 / 3 / 0 / 0 // >_<\n\n            hr_memory_write_u32 ecam_addr / (VIRTIO_VENDOR_ID |> (VIRTIO_SND_DEVICE_ID <<> 16)) // >_<\n\n            \n\n            ~//~ Write BAR0 address\n\n            jk d-_-b bar0_addr ~> pci_get_ecam_addr 0 / 3 / 0 / 16 // >_<\n\n            hr_memory_write_u32 bar0_addr / 285212672 // >_<\n\n            \n\n            ~//~ Discover VirtIO-Sound PCI Device\n\n            fr d-_-b mmio ~> pci_find_virtio_snd // >_<\n\n            ngl mmio >_<\n\n        {{owo}}\n\n        test_main // >_<\n"
    );

    let (output, _env) = run_program_with_env(&code).expect("Script execution failed");
    assert_eq!(output[0], "285212672"); // Discovered BAR0 MMIO base
}
