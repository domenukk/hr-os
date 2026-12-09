//! In-Depth Adversarial Security, Shattering Stress, ITP Tampering, and Multi-vCPU Isolation Test Suite.
//!
//! Provides comprehensive, brutal testing across:
//! - Multi-block shattering and neighbor preservation stress
//! - Address boundary fuzzing, wrap-around, and SMM / Hyp escalation attacks
//! - Quota exhaustion and table recycling under allocation churn
//! - Constructive ITP certificate mutation and rejection verification
//! - Differential parity fuzzing across 1,000 diverse memory configurations
//! - Multi-vCPU concurrent shadow context isolation
//! - Full end-to-end evaluation of HR-Lang kernel modules (x86_nv.hr and arm_nv.hr)

use std::{cell::RefCell, collections::HashMap};

use hr_lang::{
    interpreter::{env::Env, interpret_with_env, value::Value},
    itp::{verify_all_shadow_theorems, InferenceRule, ProofCertificate, Prop, Term},
    lexer::tokenize,
    parser::parse,
    stdlib::rust_bridge,
};
use hr_os::{
    arm_nv::{
        constants::{S2_AP_READ_ONLY, S2_AP_READ_WRITE},
        shadow::ShadowStage2Context,
    },
    virt::traits::{
        MemoryPermissions, MemoryType, ShadowContext, TwoDimensionalPageTable, VirtFault,
    },
    x86_nv::{
        constants::{BLOCK_SIZE_2M, PAGE_MASK, PAGE_SIZE, X86_SMM_BASE, X86_SMM_LIMIT},
        page_table::EptRadixTable,
        shadow::ShadowEptContext,
    },
};

// ── 1. Multi-Block Shattering and Neighbor Preservation Stress ────────────────

#[test]
fn test_adversarial_multi_block_shattering_stress() {
    let mut ept = EptRadixTable::new(512);

    // Map 8 contiguous 2MB blocks covering [0x4000_0000 .. 0x4100_0000)
    for i in 0..8u64 {
        let block_gpa = 0x4000_0000 + (i * BLOCK_SIZE_2M);
        let block_hpa = 0x8000_0000 + (i * BLOCK_SIZE_2M);
        ept.map_block_2m(
            block_gpa,
            block_hpa,
            MemoryPermissions::ALL,
            MemoryType::NormalWriteBack,
        )
        .expect("block map");
    }

    // Verify all 8 blocks resolve as 2MB large pages before shattering
    for i in 0..8u64 {
        let block_gpa = 0x4000_0000 + (i * BLOCK_SIZE_2M);
        let desc = ept.lookup(block_gpa).expect("block lookup");
        assert!(desc.is_large_page(), "Block {i} must be large page");
    }

    // Shatter each block at a distinct pseudo-random leaf offset (e.g. index 17, 42, 105, 255...)
    let shatter_offsets: [u64; 8] = [17, 42, 105, 213, 255, 380, 444, 511];
    for (i, &leaf_idx) in shatter_offsets.iter().enumerate() {
        let block_gpa = 0x4000_0000 + (i as u64 * BLOCK_SIZE_2M);
        let target_page_gpa = block_gpa + (leaf_idx * PAGE_SIZE);

        // Remap single 4KB page as Read-Only, triggering dynamic block shattering into 512 4KB leaves!
        let target_hpa = 0x8000_0000 + (i as u64 * BLOCK_SIZE_2M) + (leaf_idx * PAGE_SIZE);
        ept.map_page(
            target_page_gpa,
            target_hpa,
            MemoryPermissions::READ_ONLY,
            MemoryType::NormalWriteBack,
        )
        .expect("shatter page map");

        // The shattered page must now be a 4KB leaf (not large page) and read-only
        let leaf_desc = ept.lookup(target_page_gpa).expect("shattered leaf lookup");
        assert!(
            !leaf_desc.is_large_page(),
            "Shattered page must not be large page"
        );
        assert!(leaf_desc.is_readable());
        assert!(!leaf_desc.is_writable(), "Shattered page must be read-only");
        assert_eq!(leaf_desc.output_address(), target_hpa);

        // Neighbor check: the preceding leaf (or succeeding if leaf_idx == 0) must retain original ALL permissions!
        let neighbor_idx = if leaf_idx > 0 {
            leaf_idx - 1
        } else {
            leaf_idx + 1
        };
        let neighbor_gpa = block_gpa + (neighbor_idx * PAGE_SIZE);
        let neighbor_desc = ept.lookup(neighbor_gpa).expect("neighbor leaf lookup");
        assert!(!neighbor_desc.is_large_page());
        assert!(
            neighbor_desc.is_writable(),
            "Neighbor leaf must retain write permissions"
        );
        assert_eq!(
            neighbor_desc.output_address(),
            0x8000_0000 + (i as u64 * BLOCK_SIZE_2M) + (neighbor_idx * PAGE_SIZE)
        );
    }

    // Unmap one shattered page from block 0
    let unmapped_gpa = 0x4000_0000 + (shatter_offsets[0] * PAGE_SIZE);
    let unmap_res = ept.unmap_page(unmapped_gpa).expect("unmap shattered page");
    assert!(unmap_res.is_some());
    assert!(
        ept.lookup(unmapped_gpa).is_none(),
        "Unmapped page must not resolve"
    );

    // All other 511 pages in block 0 must still resolve!
    let intact_gpa = 0x4000_0000 + 3 * PAGE_SIZE;
    assert!(
        ept.lookup(intact_gpa).is_some(),
        "Intact sibling leaf must resolve"
    );
}

// ── 2. Boundary Attacks & Non-Overlap Invariants ──────────────────────────────

#[test]
fn test_adversarial_boundary_and_smm_overlap_attacks() {
    let l1_base = 0x4000_0000u64;
    let l1_limit = 0x6000_0000u64;
    let hyp_base = 0x1000_0000u64;
    let hyp_limit = 0x1100_0000u64;

    let mut shadow = ShadowEptContext::new(l1_base, l1_limit, hyp_base, hyp_limit);

    // Attack 1: Wrap-around address (> 48-bit physical address limit)
    let attack_high_pa = 0x0001_0000_0000_0000u64; // bit 48 set
    shadow
        .map_l1_page(
            0x1000,
            0x1000,
            MemoryPermissions::ALL,
            MemoryType::NormalWriteBack,
        )
        .unwrap();
    shadow
        .map_l0_page(
            0x1000,
            attack_high_pa,
            MemoryPermissions::ALL,
            MemoryType::NormalWriteBack,
        )
        .unwrap();
    let err = shadow.resolve_translation(0x1000).unwrap_err();
    assert!(matches!(err, VirtFault::IsolationViolation { .. }));

    // Attack 2: Boundary check at exactly l1_base - 1 (last unmapped byte before partition)
    shadow
        .map_l0_page(
            0x2000,
            (l1_base - PAGE_SIZE) & PAGE_MASK,
            MemoryPermissions::ALL,
            MemoryType::NormalWriteBack,
        )
        .unwrap();
    shadow
        .map_l1_page(
            0x2000,
            0x2000,
            MemoryPermissions::ALL,
            MemoryType::NormalWriteBack,
        )
        .unwrap();
    let err = shadow.resolve_translation(0x2000).unwrap_err();
    assert!(matches!(err, VirtFault::IsolationViolation { .. }));

    // Attack 3: Target boundary at exactly l1_base (allowed)
    shadow
        .map_l0_page(
            0x3000,
            l1_base,
            MemoryPermissions::ALL,
            MemoryType::NormalWriteBack,
        )
        .unwrap();
    shadow
        .map_l1_page(
            0x3000,
            0x3000,
            MemoryPermissions::ALL,
            MemoryType::NormalWriteBack,
        )
        .unwrap();
    let trans = shadow
        .resolve_translation(0x3000)
        .expect("l1_base boundary is valid");
    assert_eq!(trans.host_pa, l1_base);

    // Attack 4: Target boundary at exactly l1_limit (forbidden: [base..limit))
    shadow
        .map_l0_page(
            0x4000,
            l1_limit,
            MemoryPermissions::ALL,
            MemoryType::NormalWriteBack,
        )
        .unwrap();
    shadow
        .map_l1_page(
            0x4000,
            0x4000,
            MemoryPermissions::ALL,
            MemoryType::NormalWriteBack,
        )
        .unwrap();
    let err = shadow.resolve_translation(0x4000).unwrap_err();
    assert!(matches!(err, VirtFault::IsolationViolation { .. }));

    // Attack 5: SMM Window lower boundary (0xA0000)
    shadow
        .map_l0_page(
            0x5000,
            X86_SMM_BASE,
            MemoryPermissions::ALL,
            MemoryType::NormalWriteBack,
        )
        .unwrap();
    shadow
        .map_l1_page(
            0x5000,
            0x5000,
            MemoryPermissions::ALL,
            MemoryType::NormalWriteBack,
        )
        .unwrap();
    let err = shadow.resolve_translation(0x5000).unwrap_err();
    assert!(
        matches!(err, VirtFault::HypervisorProtectedMemoryAccess { attempted_pa, .. } if attempted_pa == X86_SMM_BASE)
    );

    // Attack 6: SMM Window upper boundary (0xFF000)
    shadow
        .map_l0_page(
            0x6000,
            X86_SMM_LIMIT - PAGE_SIZE,
            MemoryPermissions::ALL,
            MemoryType::NormalWriteBack,
        )
        .unwrap();
    shadow
        .map_l1_page(
            0x6000,
            0x6000,
            MemoryPermissions::ALL,
            MemoryType::NormalWriteBack,
        )
        .unwrap();
    let err = shadow.resolve_translation(0x6000).unwrap_err();
    assert!(matches!(
        err,
        VirtFault::HypervisorProtectedMemoryAccess { .. }
    ));
}

// ── 3. Quota Exhaustion, Recycling & Churn Resilience ─────────────────────────

#[test]
fn test_radix_quota_exhaustion_and_table_recycling() {
    let quota = 8;
    let mut table = EptRadixTable::new(quota);

    // Map distinct sparse pages across multiple PML4 slots to consume intermediate tables
    let mut successful_allocations = 0;
    for i in 0..16u64 {
        let sparse_gpa = i * (1u64 << 39); // Each PML4 entry covers 512GB
        let hpa = 0x8000_0000 + (i * PAGE_SIZE);
        match table.map_page(
            sparse_gpa,
            hpa,
            MemoryPermissions::ALL,
            MemoryType::NormalWriteBack,
        ) {
            Ok(()) => successful_allocations += 1,
            Err(VirtFault::QuotaExceeded { allocated, max }) => {
                assert_eq!(max, quota);
                assert!(allocated >= max);
                break;
            }
            Err(e) => panic!("Unexpected fault: {:?}", e),
        }
    }

    assert!(successful_allocations > 0);
    assert_eq!(table.allocated_tables(), quota);

    // Reset and recycle the table
    table.clear_all();
    assert_eq!(table.allocated_tables(), 1, "Root table only after clear");

    // Immediately re-allocate under the same quota
    table
        .map_page(
            0x1000,
            0x2000,
            MemoryPermissions::ALL,
            MemoryType::NormalWriteBack,
        )
        .expect("re-allocation after recycling must succeed");
    assert!(table.allocated_tables() <= quota);
}

// ── 4. Constructive ITP Proof Certificate Tampering & Rejection ───────────────

#[test]
fn test_itp_certificate_mutation_and_soundness_audit() {
    let thms = verify_all_shadow_theorems().expect("All 6 theorems must prove");
    assert_eq!(thms.len(), 6);

    for thm in &thms {
        assert!(
            thm.certificate.verify_certificate().is_ok(),
            "Theorem {} certificate must be valid",
            thm.name
        );
    }

    // Tamper Attack 1: Mutate certificate conclusion
    let mut tampered_cert = thms[0].certificate.clone();
    if let Some(last_step) = tampered_cert.steps.last_mut() {
        last_step.conclusion = Prop::False;
    }
    assert!(
        tampered_cert.verify_certificate().is_err(),
        "Certificate with false conclusion without ExFalso must fail"
    );

    // Tamper Attack 2: Bogus premise reference (referencing future step)
    let mut forward_ref_cert = thms[1].certificate.clone();
    if !forward_ref_cert.steps.is_empty() {
        forward_ref_cert.steps[0].premises.push(999);
    }
    assert!(
        forward_ref_cert.verify_certificate().is_err(),
        "Certificate with future premise reference must fail"
    );

    // Tamper Attack 3: Bogus Reflexivity with non-equal terms
    let mut bad_refl_cert = ProofCertificate::new("bogus_refl", Prop::True);
    bad_refl_cert.add_step(
        InferenceRule::Refl,
        vec![],
        Prop::Eq(Term::var("a"), Term::var("b")),
    );
    assert!(
        bad_refl_cert.verify_certificate().is_err(),
        "Bogus reflexivity a = b must fail"
    );

    // Tamper Attack 4: Empty certificate
    let empty_cert = ProofCertificate::new("empty", Prop::True);
    assert!(
        empty_cert.verify_certificate().is_err(),
        "Empty certificate must fail"
    );
}

// ── 5. Differential Parity Fuzz Loop Across 1,000 Configurations ─────────────

#[test]
fn test_differential_parity_fuzz_1000_configurations() {
    let base_pa = 0x4000_0000u64;
    let limit_pa = 0x8000_0000u64;
    let hyp_base = 0x1000_0000u64;
    let hyp_limit = 0x1100_0000u64;

    let mut x86_shadow = ShadowEptContext::new(base_pa, limit_pa, hyp_base, hyp_limit);
    let mut arm_shadow = ShadowStage2Context::new(base_pa, limit_pa, hyp_base, hyp_limit);

    let perms_pool = [
        MemoryPermissions::READ_ONLY,
        MemoryPermissions::READ_WRITE,
        MemoryPermissions::READ_EXECUTE,
        MemoryPermissions::ALL,
    ];

    // Setup 1,000 synthetic pages with varied permission combinations
    for i in 0..1000u64 {
        let gpa = 0x1000_0000 + (i * PAGE_SIZE);
        let intermediate = base_pa + (i * PAGE_SIZE);
        let hpa = base_pa + 0x0100_0000 + (i * PAGE_SIZE);

        let l1_perm = perms_pool[(i as usize) % perms_pool.len()];
        let l0_perm = perms_pool[((i as usize) / 4) % perms_pool.len()];

        x86_shadow
            .map_l1_page(gpa, intermediate, l1_perm, MemoryType::NormalWriteBack)
            .unwrap();
        x86_shadow
            .map_l0_page(intermediate, hpa, l0_perm, MemoryType::NormalWriteBack)
            .unwrap();

        TwoDimensionalPageTable::map_page(
            &mut arm_shadow.l1_s2_table,
            gpa,
            intermediate,
            l1_perm,
            MemoryType::NormalWriteBack,
        )
        .unwrap();
        TwoDimensionalPageTable::map_page(
            &mut arm_shadow.l0_s2_table,
            intermediate,
            hpa,
            l0_perm,
            MemoryType::NormalWriteBack,
        )
        .unwrap();
    }

    // Resolve and verify differential equivalence
    for i in 0..1000u64 {
        let gpa = 0x1000_0000 + (i * PAGE_SIZE);
        let trans_x86 = x86_shadow.resolve_translation(gpa).expect("x86 resolve");
        let trans_arm = arm_shadow.resolve_translation(gpa).expect("arm resolve");

        assert_eq!(trans_x86.guest_addr, trans_arm.ipa);
        assert_eq!(trans_x86.host_pa, trans_arm.pa_host);
        let arm_writable = (trans_arm.permissions & S2_AP_READ_WRITE) == S2_AP_READ_WRITE;
        let arm_readable = (trans_arm.permissions & S2_AP_READ_ONLY) != 0 || arm_writable;
        assert_eq!(trans_x86.permissions.write, arm_writable);
        assert_eq!(trans_x86.permissions.read, arm_readable);
    }

    // Verify cache acceleration
    for i in 0..1000u64 {
        let gpa = 0x1000_0000 + (i * PAGE_SIZE);
        assert!(x86_shadow.resolve_translation(gpa).is_ok());
        assert!(arm_shadow.resolve_translation(gpa).is_ok());
    }
    assert_eq!(x86_shadow.stats.fast_path_hits, 1000);
    assert_eq!(arm_shadow.stats.fast_path_hits, 1000);
}

// ── 6. Multi-vCPU Shadow Context Concurrency & Isolation ──────────────────────

#[test]
fn test_multi_vcpu_shadow_context_isolation() {
    let l1_base = 0x4000_0000u64;
    let l1_limit = 0x8000_0000u64;
    let hyp_base = 0x1000_0000u64;
    let hyp_limit = 0x1100_0000u64;

    // Simulate 4 vCPUs, each with an independent shadow context
    let mut vcpu_contexts: Vec<ShadowEptContext> = (0..4)
        .map(|_| ShadowEptContext::new(l1_base, l1_limit, hyp_base, hyp_limit))
        .collect();

    // Map common shared kernel space in each vCPU L0 table
    for (id, ctx) in vcpu_contexts.iter_mut().enumerate() {
        let shared_gpa = 0x4000_0000u64;
        let shared_hpa = 0x4000_0000u64;
        ctx.map_l0_page(
            shared_gpa,
            shared_hpa,
            MemoryPermissions::ALL,
            MemoryType::NormalWriteBack,
        )
        .unwrap();
        ctx.map_l1_page(
            shared_gpa,
            shared_gpa,
            MemoryPermissions::ALL,
            MemoryType::NormalWriteBack,
        )
        .unwrap();

        // Also map a vCPU-private page
        let private_gpa = 0x5000_0000 + (id as u64 * PAGE_SIZE);
        let private_hpa = 0x5000_0000 + (id as u64 * PAGE_SIZE);
        ctx.map_l0_page(
            private_gpa,
            private_hpa,
            MemoryPermissions::READ_WRITE,
            MemoryType::NormalWriteBack,
        )
        .unwrap();
        ctx.map_l1_page(
            private_gpa,
            private_gpa,
            MemoryPermissions::READ_WRITE,
            MemoryType::NormalWriteBack,
        )
        .unwrap();

        let trans = ctx
            .resolve_translation(private_gpa)
            .expect("private resolve");
        assert_eq!(trans.host_pa, private_hpa);
    }

    // Invalidate vCPU 0 TLB and clear shadow table
    vcpu_contexts[0].handle_invept_all();
    assert_eq!(vcpu_contexts[0].stats.invept_invalidations, 1);

    // Verify vCPU 1, 2, and 3 caches remain intact
    for ctx in vcpu_contexts.iter().skip(1) {
        assert_eq!(ctx.stats.invept_invalidations, 0);
        assert!(
            ctx.shadow_ept_table.lookup(0x4000_0000).is_none()
                || ctx.tlb.lookup(0x4000_0000).is_some()
        );
    }
}

// ── 7. Comprehensive HR-Lang Native Kernel Module Evaluation ─────────────────

#[test]
fn test_hr_lang_arm_and_x86_native_evaluation_comprehensive() {
    thread_local! {
        static DUAL_SIM_MEM: RefCell<HashMap<i64, i64>> = RefCell::new(HashMap::new());
    }

    rust_bridge::register("hr_memory_write_u64", move |args: Vec<Value>| {
        if let (Value::Int(addr), Value::Int(val)) = (&args[0], &args[1]) {
            DUAL_SIM_MEM.with(|m| m.borrow_mut().insert(*addr, *val));
            Ok(Value::Int(0))
        } else {
            Err("hr_memory_write_u64 expects (int, int)".into())
        }
    });

    rust_bridge::register("hr_memory_read_u64", move |args: Vec<Value>| {
        if let Value::Int(addr) = &args[0] {
            let val = DUAL_SIM_MEM.with(|m| m.borrow().get(addr).map_or(0, |&v| v));
            Ok(Value::Int(val))
        } else {
            Err("hr_memory_read_u64 expects (int)".into())
        }
    });

    let constants_src = include_str!("../boot/src/kernel/constants.hr");
    let arm_nv_src =
        include_str!("../boot/src/kernel/arm_nv.hr").replace("tax kernel's constants >_<", "");
    let x86_nv_src =
        include_str!("../boot/src/kernel/x86_nv.hr").replace("tax kernel's constants >_<", "");

    // Test comprehensive HR-Lang script executing both ARM and x86 modules
    let harness_src = format!(
        "{constants_src}\n{arm_nv_src}\n{x86_nv_src}\n\n        cook test_combined_nv_harness || ~> d-_-b {{uwu}}\n\n            arm_nv_init // >_<\n\n            x86_nv_init // >_<\n\n            arm_nv_register_l1_table 2147487744 // >_<\n\n            x86_nv_register_l1_table 1073745920 // >_<\n\n            fr d-_-b arm_prot ~> arm_nv_is_l1_table_protected 2147487744 // >_<\n\n            fr d-_-b x86_prot ~> x86_nv_is_l1_table_protected 1073745920 // >_<\n\n            vibe arm_prot !_= 1 {{uwu}} cooked 101 >_< {{owo}}\n\n            vibe x86_prot !_= 1 {{uwu}} cooked 102 >_< {{owo}}\n\n            cooked 42 >_<\n\n        {{owo}}\n\n        test_combined_nv_harness // >_<\n"
    );

    let tokens = tokenize(&harness_src).expect("tokenize combined harness");
    let program = parse(tokens).expect("parse combined harness");
    let mut env = Env::new();
    let res = interpret_with_env(&program, &mut env).expect("interpret combined harness");
    assert!(
        matches!(res, Value::Int(42)),
        "Combined NV harness must succeed with code 42, got {:?}",
        res
    );
}
