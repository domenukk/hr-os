//! Formal Verification Integration Tests for ARM Nested Virtualization Shadow Page Tables.
//!
//! Validates that all shadow page table security properties are formally certified
//! through the Interactive Theorem Prover without SMT solvers.

use hr_lang::itp::{
    prove_shadow_invalidation_coherence, prove_shadow_isolation, prove_shadow_perm_monotonicity,
    prove_shadow_radix_integrity, prove_shadow_soundness, prove_shadow_write_protect_trap,
    verify_shadow_page_tables, TheoremStatus,
};
use hr_os::arm_nv::{
    constants::*,
    interop::{audit_shadow_context_against_proofs, verify_and_audit_all},
    shadow::ShadowStage2Context,
};

#[test]
fn test_formal_proof_theorem1_isolation() {
    let thm = prove_shadow_isolation().expect("Theorem 1 must be proved");
    assert_eq!(thm.name, "shadow_isolation");
    assert!(!thm.certificate.steps.is_empty());
    assert!(thm.certificate.verify_certificate().is_ok());
}

#[test]
fn test_formal_proof_theorem2_soundness() {
    let thm = prove_shadow_soundness().expect("Theorem 2 must be proved");
    assert_eq!(thm.name, "shadow_soundness");
    assert!(thm.certificate.verify_certificate().is_ok());
}

#[test]
fn test_formal_proof_theorem3_perm_monotonicity() {
    let thm = prove_shadow_perm_monotonicity().expect("Theorem 3 must be proved");
    assert_eq!(thm.name, "shadow_perm_monotonicity");
    assert!(thm.certificate.verify_certificate().is_ok());
}

#[test]
fn test_formal_proof_theorem4_invalidation_coherence() {
    let thm = prove_shadow_invalidation_coherence().expect("Theorem 4 must be proved");
    assert_eq!(thm.name, "shadow_invalidation_coherence");
    assert!(thm.certificate.verify_certificate().is_ok());
}

#[test]
fn test_formal_proof_theorem5_radix_integrity() {
    let thm = prove_shadow_radix_integrity().expect("Theorem 5 must be proved");
    assert_eq!(thm.name, "shadow_radix_integrity");
    assert!(thm.certificate.verify_certificate().is_ok());
}

#[test]
fn test_formal_proof_theorem6_write_protect_trap() {
    let thm = prove_shadow_write_protect_trap().expect("Theorem 6 must be proved");
    assert_eq!(thm.name, "shadow_write_protect_trap");
    assert!(thm.certificate.verify_certificate().is_ok());
}

#[test]
fn test_formal_full_registry_verification() {
    let report = verify_shadow_page_tables().expect("Full verification report");
    assert_eq!(report.total_theorems, 6);
    assert_eq!(report.passed_theorems, 6);
    for res in &report.results {
        match &res.status {
            TheoremStatus::Verified { certificate_steps } => {
                assert!(*certificate_steps > 0);
            }
            TheoremStatus::Failed(err) => {
                panic!("Theorem '{}' failed verification: {err}", res.name);
            }
        }
    }
}

#[test]
fn test_formal_bridge_runtime_audit_clean() {
    let mut ctx = ShadowStage2Context::new(
        DEFAULT_L1_BASE_PA,
        DEFAULT_L1_LIMIT_PA,
        L0_HYP_PRIVATE_BASE,
        L0_HYP_PRIVATE_LIMIT,
    );

    let ipa1 = 0x1000_0000;
    let gpa1 = 0x8000_1000;
    let pa1 = 0x8000_2000;

    let ipa2 = 0x1000_1000;
    let gpa2 = 0x8000_3000;
    let pa2 = 0x8000_4000;

    // Register L1 table page frame
    ctx.register_and_protect_l1_table(gpa1).unwrap();

    ctx.l1_s2_table
        .map_page(ipa1, gpa1, S2_AP_READ_WRITE, S2_ATTR_MEM_NORMAL_WB)
        .unwrap();
    ctx.l0_s2_table
        .map_page(gpa1, pa1, S2_AP_READ_ONLY, S2_ATTR_MEM_NORMAL_WB)
        .unwrap();

    ctx.l1_s2_table
        .map_page(ipa2, gpa2, S2_AP_READ_WRITE, S2_ATTR_MEM_NORMAL_WB)
        .unwrap();
    ctx.l0_s2_table
        .map_page(gpa2, pa2, S2_AP_READ_WRITE, S2_ATTR_MEM_NORMAL_WB)
        .unwrap();

    ctx.resolve_translation(ipa1).unwrap();
    ctx.resolve_translation(ipa2).unwrap();

    let (report, verdict) = verify_and_audit_all(&ctx, &[ipa1, ipa2]).expect("audit all");
    assert_eq!(report.passed_theorems, 6);
    assert!(verdict.is_isolated);
    assert!(verdict.is_monotonic);
    assert!(verdict.is_write_protected);
    assert_eq!(verdict.checked_translations, 2);
    assert!(
        verdict.violations.is_empty(),
        "Violations: {:?}",
        verdict.violations
    );
}

#[test]
fn test_formal_bridge_runtime_audit_detects_tampering() {
    let mut ctx = ShadowStage2Context::new(
        DEFAULT_L1_BASE_PA,
        DEFAULT_L1_LIMIT_PA,
        L0_HYP_PRIVATE_BASE,
        L0_HYP_PRIVATE_LIMIT,
    );

    let ipa = 0x2000_0000;
    let gpa = 0x8000_1000;
    let pa = 0x8000_2000;

    ctx.l1_s2_table
        .map_page(ipa, gpa, S2_AP_READ_ONLY, S2_ATTR_MEM_NORMAL_WB)
        .unwrap();
    ctx.l0_s2_table
        .map_page(gpa, pa, S2_AP_READ_ONLY, S2_ATTR_MEM_NORMAL_WB)
        .unwrap();

    // Adversarial manual tampering of the shadow page table directly (bypassing resolve_translation)
    // Installing a WRITABLE mapping when L1 is READ_ONLY!
    ctx.shadow_s2_table
        .map_page(ipa, pa, S2_AP_READ_WRITE, S2_ATTR_MEM_NORMAL_WB)
        .unwrap();

    let verdict = audit_shadow_context_against_proofs(&ctx, &[ipa]).expect("audit");
    assert!(
        !verdict.is_monotonic,
        "Tampered permission must be flagged by Theorem 3"
    );
    assert!(!verdict.violations.is_empty());
}
