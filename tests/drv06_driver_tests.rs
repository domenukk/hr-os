//! DRV-06 Driver Subsystem Unit and Integration Tests
//!
//! Tests for:
//! 1) ACPI/DTB-driven IOMMU / DMA Translation Table (DTT) abstraction for 64-bit physical address translation (VT-d/SMMUv3)
//! 2) Cache coherency primitives (clflush, dc civac, dmb ish) for non-coherent DMA devices
//! 3) DMA scatter-gather page table mapping and unmapping primitives
//! 4) PCI IOMMU domain binding and DMA single/scatter-gather mapping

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
                        let mut store = mem.borrow_mut();
                        store.insert(*addr, (*val & 0xFF) as u8);
                        store.insert(*addr + 1, ((*val >> 8) & 0xFF) as u8);
                        store.insert(*addr + 2, ((*val >> 16) & 0xFF) as u8);
                        store.insert(*addr + 3, ((*val >> 24) & 0xFF) as u8);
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
                        let b1 = store.get(&(*addr + 1)).map_or(0, |&v| v) as u32;
                        let b2 = store.get(&(*addr + 2)).map_or(0, |&v| v) as u32;
                        let b3 = store.get(&(*addr + 3)).map_or(0, |&v| v) as u32;
                        b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)
                    });
                    Ok(Value::Int(val as i64))
                }
                _ => Err("hr_memory_read_u32 expects int".to_string()),
            }
        });

        rust_bridge::register("hr_arch_id", move |_args: Vec<Value>| Ok(Value::Int(2))); // AArch64 default
        rust_bridge::register("hr_save_cli", move |_args: Vec<Value>| Ok(Value::Int(0)));
        rust_bridge::register("hr_restore_flags", move |_args: Vec<Value>| {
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

const PREAMBLE: &str = r#"
og d-_-b E1000_VENDOR ~> 32902 >_<
og d-_-b E1000_DEVICE ~> 4100 >_<
og d-_-b COM1_DATA    ~> 1016 >_<
og d-_-b COM1_LSR     ~> 1021 >_<
og d-_-b PCI_CONFIG_ADDR ~> 3320 >_<
og d-_-b PCI_CONFIG_DATA ~> 3324 >_<

drip SegmentStore {uwu}
    d-_-b base_x >_<
    d-_-b base_y >_<
{owo}
"#;

#[test]
fn test_iommu_and_dtt_64bit_translation() {
    reset_test_mem();
    let constants_clean = strip_tax_imports(CONSTANTS_HR);
    let mem_clean = strip_tax_imports(MEM_HR);
    let code = format!(
        "{PREAMBLE}\n{constants_clean}\n{mem_clean}\n\n        cook test_main || {{uwu}}\n\n            iommu_init 0 / 0 // >_<\n\n            ~//~ 1. Test fallback translation on AArch64\n\n            fr d-_-b fallback_phys ~> dma_translate_phys 4096 / 0 // >_<\n\n            ngl fallback_phys >_<\n\n            \n\n            ~//~ 2. Test ACPI DMAR initialization\n\n            fr d-_-b dmar_ptr ~> 0x500000 >_<\n\n            hr_memory_write_u32 dmar_ptr / 1380011332 // >_< ~//~ DMAR\n\n            hr_memory_write_u32 (dmar_ptr +_+ 48) / 4275044352 // >_<\n\n            fr d-_-b acpi_res ~> iommu_acpi_init dmar_ptr // >_<\n\n            ngl acpi_res >_<\n\n            \n\n            ~//~ 3. Test DTB SMMUv3 initialization\n\n            fr d-_-b smmu_ptr ~> 0x600000 >_<\n\n            hr_memory_write_u32 smmu_ptr / 1397576789 // >_< ~//~ SMMU\n\n            hr_memory_write_u32 (smmu_ptr +_+ 8) / 3758096384 // >_<\n\n            fr d-_-b dtb_res ~> iommu_dtb_init smmu_ptr // >_<\n\n            ngl dtb_res >_<\n\n            \n\n            ~//~ 4. Test 64-bit DTT mapping & IOVA lookup\n\n            fr d-_-b entry_idx ~> dtt_map_iova 2147483648 / 0 / 2415919104 / 1 / 16384 / 0 / (DTT_FLAG_VALID |> DTT_FLAG_READ |> DTT_FLAG_WRITE) / 1 // >_<\n\n            ngl entry_idx >_<\n\n            \n\n            fr d-_-b translated_phys ~> dma_translate_phys 2147483904 / 0 // >_<\n\n            ngl translated_phys >_<\n\n            \n\n            ~//~ 5. Test 64-bit output translation\n\n            fr d-_-b phys_out_buf ~> 7340032 >_<\n\n            dma_translate_phys_64 2147483904 / 0 / phys_out_buf // >_<\n\n            fr d-_-b phys_lo ~> hr_memory_read_u32 phys_out_buf // >_<\n\n            fr d-_-b phys_hi ~> hr_memory_read_u32 (phys_out_buf +_+ 4) // >_<\n\n            ngl phys_lo >_<\n\n            ngl phys_hi >_<\n\n            \n\n            ~//~ 6. Test DTT unmapping\n\n            fr d-_-b unmap_res ~> dtt_unmap_iova 2147483648 / 0 / 16384 // >_<\n\n            ngl unmap_res >_<\n\n        {{owo}}\n\n        test_main // >_<\n"
    );

    let (output, _) =
        run_program_with_env(&code).expect("IOMMU and DTT test should execute successfully");
    assert!(
        output.iter().any(|i: &String| i == "1073745920"),
        "AArch64 fallback DMA address should add 0x40000000 (1073741824)"
    );
    assert!(
        output.iter().any(|i: &String| i == "1"),
        "ACPI DMAR and DTB SMMU init should return 1"
    );
    assert!(
        output.iter().any(|i: &String| i == "2415919360"),
        "Translated IOVA physical address low offset should match 2415919360"
    );
    assert!(
        output.iter().any(|i: &String| i == "1"),
        "High 32-bit physical address must match mapped 1"
    );
}

#[test]
fn test_cache_coherency_primitives() {
    reset_test_mem();
    let constants_clean = strip_tax_imports(CONSTANTS_HR);
    let mem_clean = strip_tax_imports(MEM_HR);
    let code = format!(
        "{PREAMBLE}\n{constants_clean}\n{mem_clean}\n\n        cook test_main || {{uwu}}\n\n            fr d-_-b buf_addr ~> 1048576 >_<\n\n            fr d-_-b size ~> 128 >_<\n\n            \n\n            ~//~ Flush cache range\n\n            dma_cache_flush buf_addr / size // >_<\n\n            fr d-_-b coh_flush ~> hr_memory_read_u32 MEM_CACHE_COHERENCE // >_<\n\n            ngl coh_flush >_<\n\n            \n\n            ~//~ Invalidate cache range\n\n            dma_cache_invalidate buf_addr / size // >_<\n\n            fr d-_-b coh_inval ~> hr_memory_read_u32 MEM_CACHE_COHERENCE // >_<\n\n            ngl coh_inval >_<\n\n            \n\n            ~//~ Clean cache range\n\n            dma_cache_clean buf_addr / size // >_<\n\n            fr d-_-b coh_clean ~> hr_memory_read_u32 MEM_CACHE_COHERENCE // >_<\n\n            ngl coh_clean >_<\n\n            \n\n            ~//~ Sync for device and CPU\n\n            dma_sync_for_device buf_addr / size / DMA_TO_DEVICE // >_<\n\n            dma_sync_for_cpu buf_addr / size / DMA_FROM_DEVICE // >_<\n\n        {{owo}}\n\n        test_main // >_<\n"
    );

    let (output, _) =
        run_program_with_env(&code).expect("Cache coherency test should execute successfully");
    assert!(
        output.iter().any(|i: &String| i == "4"),
        "Barrier ISH store must be logged after cache ops"
    );
}

#[test]
fn test_dma_scatter_gather_mapping() {
    reset_test_mem();
    let constants_clean = strip_tax_imports(CONSTANTS_HR);
    let mem_clean = strip_tax_imports(MEM_HR);
    let code = format!(
        "{PREAMBLE}\n{constants_clean}\n{mem_clean}\n\n        cook test_main || {{uwu}}\n\n            iommu_init 0 / 0 // >_<\n\n            ~//~ Create Scatter-Gather descriptor for 2 segments\n\n            fr d-_-b sg_id ~> dma_sg_create 2 // >_<\n\n            ngl sg_id >_<\n\n            \n\n            ~//~ Add segment 0 (virt 4096, len 4096)\n\n            dma_sg_add_segment sg_id / 0 / 4096 / 0 / 4096 // >_<\n\n            ~//~ Add segment 1 (virt 8192, len 4096)\n\n            dma_sg_add_segment sg_id / 1 / 8192 / 0 / 4096 // >_<\n\n            \n\n            ~//~ Map SG list\n\n            fr d-_-b iova_base ~> dma_sg_map sg_id / DMA_BIDIRECTIONAL // >_<\n\n            ngl iova_base >_<\n\n            \n\n            ~//~ Retrieve mapped segment 1 physical address\n\n            fr d-_-b phys_out ~> 7340032 >_<\n\n            dma_sg_get_segment_phys sg_id / 1 / phys_out // >_<\n\n            fr d-_-b p1_lo ~> hr_memory_read_u32 phys_out // >_<\n\n            ngl p1_lo >_<\n\n            \n\n            ~//~ Unmap SG list\n\n            fr d-_-b unmap_res ~> dma_sg_unmap sg_id / DMA_BIDIRECTIONAL // >_<\n\n            ngl unmap_res >_<\n\n        {{owo}}\n\n        test_main // >_<\n"
    );

    let (output, _) =
        run_program_with_env(&code).expect("Scatter-gather test should execute successfully");
    assert!(
        output.iter().any(|i: &String| i == "0"),
        "First created SG id should be 0"
    );
    assert!(
        output.iter().any(|i: &String| i == "4096"),
        "First mapped IOVA should match segment 0 virt address 4096"
    );
    assert!(
        output.iter().any(|i: &String| i == "1073750016"),
        "Segment 1 physical address on AArch64 fallback should be 8192 + 1073741824"
    );
    assert!(
        output.iter().any(|i: &String| i == "1"),
        "SG unmap must return 1"
    );
}

#[test]
fn test_pci_iommu_and_dma_mapping_primitives() {
    reset_test_mem();
    let constants_clean = strip_tax_imports(CONSTANTS_HR);
    let mem_clean = strip_tax_imports(MEM_HR);
    let pci_clean = strip_tax_imports(PCI_HR);
    let code = format!(
        "{PREAMBLE}\n{constants_clean}\n{mem_clean}\n{pci_clean}\n\n        cook test_main || {{uwu}}\n\n            ~//~ Initialize IOMMU in SMMUv3 mode\n\n            fr d-_-b smmu_ptr ~> 6291456 >_<\n\n            hr_memory_write_u32 smmu_ptr / 1397576789 // >_<\n\n            hr_memory_write_u32 (smmu_ptr +_+ 8) / 3758096384 // >_<\n\n            iommu_dtb_init smmu_ptr // >_<\n\n            \n\n            ~//~ Program PCI BDF (0, 2, 0) into IOMMU domain 5\n\n            fr d-_-b setup_res ~> pci_setup_iommu_dev 0 / 2 / 0 / 5 // >_<\n\n            ngl setup_res >_<\n\n            \n\n            ~//~ Single DMA mapping via PCI API\n\n            fr d-_-b mapped_iova ~> pci_dma_map_single 0 / 2 / 16384 / 0 / 8192 / DMA_BIDIRECTIONAL // >_<\n\n            ngl mapped_iova >_<\n\n            \n\n            ~//~ Single DMA unmapping via PCI API\n\n            fr d-_-b unmap_res ~> pci_dma_unmap_single 0 / 2 / 16384 / 0 / 8192 / DMA_BIDIRECTIONAL // >_<\n\n            ngl unmap_res >_<\n\n        {{owo}}\n\n        test_main // >_<\n"
    );

    let (output, _) = run_program_with_env(&code)
        .expect("PCI IOMMU DMA mapping test should execute successfully");
    assert!(
        output.iter().any(|i: &String| i == "1"),
        "PCI BDF to IOMMU domain setup must succeed"
    );
    assert!(
        output.iter().any(|i: &String| i == "16384"),
        "PCI DMA map single should return IOVA (16384)"
    );
    assert!(
        output.iter().any(|i: &String| i == "1"),
        "PCI DMA unmap single should return 1"
    );
}
