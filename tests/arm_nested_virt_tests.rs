//! Comprehensive Functional & Adversarial Tests for ARM Nested Virtualization.

use hr_os::arm_nv::{
    constants::*,
    page_table::{RadixError, Stage2RadixTable},
    shadow::{ShadowStage2Context, Stage2Fault},
};

#[test]
fn test_stage2_radix_4level_mapping() {
    let mut table = Stage2RadixTable::new(128);
    let ipa = 0x8000_1000;
    let pa = 0x9000_1000;

    table
        .map_page(ipa, pa, S2_AP_READ_WRITE, S2_ATTR_MEM_NORMAL_WB)
        .expect("mapping page");

    let desc = table.lookup(ipa).expect("lookup mapped page");
    assert!(desc.is_valid());
    assert!(desc.is_page());
    assert_eq!(desc.output_address(), pa);
    assert!(desc.is_writable());
    assert!(desc.is_readable());

    // Unmap page
    let unmapped = table.unmap_page(ipa).expect("unmap page");
    assert_eq!(unmapped, Some(pa));
    assert!(table.lookup(ipa).is_none());
}

#[test]
fn test_stage2_radix_quota_exhaustion_protection() {
    // Quota of only 2 tables (root + 1 intermediate)
    let mut table = Stage2RadixTable::new(2);
    let ipa = 0x8000_1000;
    let pa = 0x9000_1000;

    let res = table.map_page(ipa, pa, S2_AP_READ_WRITE, S2_ATTR_MEM_NORMAL_WB);
    // Needs Levels 0, 1, 2 (3 tables), so 2 must fail with QuotaExceeded
    assert!(matches!(res, Err(RadixError::QuotaExceeded { .. })));
}

#[test]
fn test_shadow_stage2_normal_translation() {
    let mut ctx = ShadowStage2Context::new(
        DEFAULT_L1_BASE_PA,
        DEFAULT_L1_LIMIT_PA,
        L0_HYP_PRIVATE_BASE,
        L0_HYP_PRIVATE_LIMIT,
    );

    let ipa = 0x1000_0000; // Guest L2 IPA
    let gpa = 0x8000_2000; // L1 GPA
    let pa = 0x8000_4000; // Host PA within L1 bounds [0x80000000..0xC0000000)

    // L1 S2 maps IPA -> GPA (RW)
    ctx.l1_s2_table
        .map_page(ipa, gpa, S2_AP_READ_WRITE, S2_ATTR_MEM_NORMAL_WB)
        .unwrap();

    // L0 S2 maps GPA -> Host PA (RW)
    ctx.l0_s2_table
        .map_page(gpa, pa, S2_AP_READ_WRITE, S2_ATTR_MEM_NORMAL_WB)
        .unwrap();

    let trans = ctx.resolve_translation(ipa).expect("resolve translation");
    assert_eq!(trans.ipa, ipa);
    assert_eq!(trans.gpa_l1, gpa);
    assert_eq!(trans.pa_host, pa);
    assert_eq!(trans.permissions, S2_AP_READ_WRITE);

    // Verify entry is cached in hardware shadow table (fast path)
    let cached = ctx.shadow_s2_table.lookup(ipa).expect("shadow lookup");
    assert_eq!(cached.output_address(), pa);
    assert!(cached.is_writable());
}

#[test]
fn test_shadow_stage2_isolation_boundary_violation_trapped() {
    let mut ctx = ShadowStage2Context::new(
        DEFAULT_L1_BASE_PA,
        DEFAULT_L1_LIMIT_PA,
        L0_HYP_PRIVATE_BASE,
        L0_HYP_PRIVATE_LIMIT,
    );

    let ipa = 0x1000_0000;
    let gpa = 0x8000_2000;
    // Malicious or misconfigured L0 mapping targeting out-of-bounds host physical frame
    let malicious_pa = 0xD000_0000; // Outside L1 limit 0xC000_0000

    ctx.l1_s2_table
        .map_page(ipa, gpa, S2_AP_READ_WRITE, S2_ATTR_MEM_NORMAL_WB)
        .unwrap();
    ctx.l0_s2_table
        .map_page(gpa, malicious_pa, S2_AP_READ_WRITE, S2_ATTR_MEM_NORMAL_WB)
        .unwrap();

    let res = ctx.resolve_translation(ipa);
    assert!(
        matches!(res, Err(Stage2Fault::IsolationViolation { .. })),
        "Access outside L1 bounds must trigger IsolationViolation"
    );
}

#[test]
fn test_shadow_stage2_hypervisor_private_memory_violation_trapped() {
    let mut ctx = ShadowStage2Context::new(
        0x0000_0000,
        0xFFFF_0000,
        L0_HYP_PRIVATE_BASE,  // 0x4000_0000
        L0_HYP_PRIVATE_LIMIT, // 0x5000_0000
    );

    let ipa = 0x1000_0000;
    let gpa = 0x2000_0000;
    let target_hyp_pa = 0x4000_4000; // Inside L0 private hypervisor memory!

    ctx.l1_s2_table
        .map_page(ipa, gpa, S2_AP_READ_WRITE, S2_ATTR_MEM_NORMAL_WB)
        .unwrap();
    ctx.l0_s2_table
        .map_page(gpa, target_hyp_pa, S2_AP_READ_WRITE, S2_ATTR_MEM_NORMAL_WB)
        .unwrap();

    let res = ctx.resolve_translation(ipa);
    assert!(
        matches!(
            res,
            Err(Stage2Fault::HypervisorProtectedMemoryAccess { .. })
        ),
        "Access to L0 hypervisor memory must trigger HypervisorProtectedMemoryAccess"
    );
}

#[test]
fn test_shadow_stage2_permission_monotonicity_intersection() {
    let mut ctx = ShadowStage2Context::new(
        DEFAULT_L1_BASE_PA,
        DEFAULT_L1_LIMIT_PA,
        L0_HYP_PRIVATE_BASE,
        L0_HYP_PRIVATE_LIMIT,
    );

    let ipa = 0x1000_0000;
    let gpa = 0x8000_2000;
    let pa = 0x8000_4000;

    // L1 requests RW, but L0 only grants RO
    ctx.l1_s2_table
        .map_page(ipa, gpa, S2_AP_READ_WRITE, S2_ATTR_MEM_NORMAL_WB)
        .unwrap();
    ctx.l0_s2_table
        .map_page(gpa, pa, S2_AP_READ_ONLY, S2_ATTR_MEM_NORMAL_WB)
        .unwrap();

    let trans = ctx.resolve_translation(ipa).expect("resolve");
    assert_eq!(
        trans.permissions, S2_AP_READ_ONLY,
        "Shadow permission must be intersection (RO)"
    );

    let cached = ctx.shadow_s2_table.lookup(ipa).unwrap();
    assert!(!cached.is_writable(), "Cached entry must not be writable");
}

#[test]
fn test_shadow_stage2_write_protection_trap() {
    let mut ctx = ShadowStage2Context::new(
        DEFAULT_L1_BASE_PA,
        DEFAULT_L1_LIMIT_PA,
        L0_HYP_PRIVATE_BASE,
        L0_HYP_PRIVATE_LIMIT,
    );

    let l1_pt_frame = 0x8000_2000;
    ctx.register_and_protect_l1_table(l1_pt_frame)
        .expect("register table");

    // Write attempt to L1 page table frame
    let res = ctx.handle_stage2_data_abort(l1_pt_frame, true);
    assert!(
        matches!(res, Err(Stage2Fault::WriteProtectTrap { frame_pa }) if frame_pa == l1_pt_frame),
        "Write to protected L1 page table must trigger WriteProtectTrap"
    );
    assert_eq!(ctx.stats.write_protect_traps, 1);
}

#[test]
fn test_shadow_stage2_tlb_invalidation() {
    let mut ctx = ShadowStage2Context::new(
        DEFAULT_L1_BASE_PA,
        DEFAULT_L1_LIMIT_PA,
        L0_HYP_PRIVATE_BASE,
        L0_HYP_PRIVATE_LIMIT,
    );

    let ipa = 0x1000_0000;
    let gpa = 0x8000_2000;
    let pa = 0x8000_4000;

    ctx.l1_s2_table
        .map_page(ipa, gpa, S2_AP_READ_WRITE, S2_ATTR_MEM_NORMAL_WB)
        .unwrap();
    ctx.l0_s2_table
        .map_page(gpa, pa, S2_AP_READ_WRITE, S2_ATTR_MEM_NORMAL_WB)
        .unwrap();

    ctx.resolve_translation(ipa).unwrap();
    assert!(ctx.shadow_s2_table.lookup(ipa).is_some());

    // Invalidate IPA
    let flushed = ctx.handle_tlb_invalidation(ipa).expect("tlb inval");
    assert!(flushed, "Shadow mapping was present and flushed");
    assert!(
        ctx.shadow_s2_table.lookup(ipa).is_none(),
        "Shadow mapping must be gone"
    );
}

#[test]
fn test_arm_nv_hr_file_tokenizes_and_parses() {
    let source = include_str!("../boot/src/kernel/arm_nv.hr");
    let tokens = hr_lang::lexer::tokenize(source).expect("tokenize arm_nv.hr");
    assert!(!tokens.is_empty(), "Tokens must not be empty");
    let ast = hr_lang::parser::parse(tokens).expect("parse arm_nv.hr");
    assert!(!ast.items.is_empty(), "AST items must not be empty");
}

#[test]
fn test_arm_nv_hr_evaluation() {
    use std::{cell::RefCell, collections::HashMap};

    use hr_lang::{
        interpreter::{env::Env, interpret_with_env, value::Value},
        lexer::tokenize,
        parser::parse,
        stdlib::rust_bridge,
    };

    thread_local! {
        static NV_SIM_MEM: RefCell<HashMap<i64, i64>> = RefCell::new(HashMap::new());
    }

    rust_bridge::register("hr_memory_write_u64", move |args: Vec<Value>| {
        if let (Value::Int(addr), Value::Int(val)) = (&args[0], &args[1]) {
            NV_SIM_MEM.with(|m| m.borrow_mut().insert(*addr, *val));
            Ok(Value::Int(0))
        } else {
            Err("hr_memory_write_u64 expects (int, int)".to_string())
        }
    });

    rust_bridge::register("hr_memory_read_u64", move |args: Vec<Value>| {
        if let Value::Int(addr) = &args[0] {
            let val = NV_SIM_MEM.with(|m| m.borrow().get(addr).map_or(0, |&v| v));
            Ok(Value::Int(val))
        } else {
            Err("hr_memory_read_u64 expects (int)".to_string())
        }
    });

    let constants_src = include_str!("../boot/src/kernel/constants.hr");
    let arm_nv_src = include_str!("../boot/src/kernel/arm_nv.hr");
    let cleaned_arm_nv = arm_nv_src.replace("tax kernel's constants >_<", "");

    let test_harness = format!(
        "{constants_src}\n{cleaned_arm_nv}\n\n        cook test_harness_entry || ~> d-_-b {{uwu}}\n\n            arm_nv_init // >_<\n\n            arm_nv_register_l1_table 2147487744 // >_<\n\n            fr d-_-b prot ~> arm_nv_is_l1_table_protected 2147487744 // >_<\n\n            cooked prot >_<\n\n        {{owo}}\n\n        test_harness_entry // >_<\n"
    );

    let tokens = tokenize(&test_harness).expect("tokenize combined arm_nv");
    let program = parse(tokens).expect("parse combined arm_nv");
    let mut env = Env::new();
    let res = interpret_with_env(&program, &mut env).expect("interpret arm_nv");
    assert!(
        matches!(res, Value::Int(1)),
        "L1 table must be protected and return 1, got {:?}",
        res
    );
}

#[test]
fn test_stage2_quota_reclamation_on_block_overwrite() {
    let mut table = Stage2RadixTable::new(64);
    assert_eq!(table.allocated_pages(), 1); // root table

    // Map a single 4KB page at 0x4000_0000 -> allocates Level 0(root), Level 1(+1), Level 2(+1), Level 3(+1) = 4 tables
    let ipa = 0x4000_0000u64;
    table
        .map_page(ipa, ipa, S2_AP_READ_WRITE, S2_ATTR_MEM_NORMAL_WB)
        .unwrap();
    assert_eq!(table.allocated_pages(), 4);

    // Overwrite the 2MB region with a 2MB Block mapping
    // This should displace the Level 3 PT table and reclaim its quota (allocated_pages drops from 4 to 3)
    table
        .map_block_2m(ipa, ipa, S2_AP_READ_WRITE, S2_ATTR_MEM_NORMAL_WB)
        .unwrap();
    assert_eq!(
        table.allocated_pages(),
        3,
        "Displaced L3 table must be reclaimed on 2MB block overwrite"
    );

    // Re-verify translation resolves to the block mapping
    let desc = table.lookup(ipa).expect("lookup 2MB block");
    assert_eq!(desc.output_address(), ipa);

    // Overwrite the 1GB region with a 1GB Block mapping
    // This should displace the Level 2 table and reclaim its quota (allocated_pages drops from 3 to 2)
    table
        .map_block_1g(ipa, ipa, S2_AP_READ_WRITE, S2_ATTR_MEM_NORMAL_WB)
        .unwrap();
    assert_eq!(
        table.allocated_pages(),
        2,
        "Displaced L2 table must be reclaimed on 1GB block overwrite"
    );

    // Clear all resets back to root
    table.clear_all();
    assert_eq!(table.allocated_pages(), 1);
}
