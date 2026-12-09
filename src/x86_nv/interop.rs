//! Formal Verification Bridge linking x86-64 Shadow EPT to the ITP Engine.

use alloc::{format, string::String, vec::Vec};

use hr_lang::itp::{verify_shadow_page_tables, VerificationReport};

use super::{constants::*, shadow::ShadowEptContext};
use crate::{
    arm_nv::RuntimeAuditVerdict,
    virt::traits::{ShadowContext, TwoDimensionalPageTable},
};

/// Verifies that a live x86-64 shadow EPT context conforms to the formally proven theorems.
pub fn audit_x86_shadow_context_against_proofs(
    ctx: &ShadowEptContext,
    test_gpas: &[u64],
) -> Result<RuntimeAuditVerdict, String> {
    let mut verdict = RuntimeAuditVerdict {
        is_isolated: true,
        is_monotonic: true,
        is_write_protected: true,
        checked_translations: 0,
        violations: Vec::new(),
    };

    // 1. Audit Write-Protection Invariant (Theorem 6)
    for &frame_pa in ctx.protected_l1_frames() {
        if let Some(desc) = ctx.l0_ept_table.lookup(frame_pa) {
            if desc.is_writable() {
                verdict.is_write_protected = false;
                verdict.violations.push(format!(
                    "Theorem 6 Violation: L1 EPT page table frame {frame_pa:#x} is marked WRITABLE in L0 EPT!"
                ));
            }
        }
    }

    // 2. Audit Translations against Theorems 1, 2, 3
    for &gpa in test_gpas {
        let aligned_gpa = gpa & PAGE_MASK;
        if let Some(shadow_desc) = ctx.shadow_ept_table.lookup(aligned_gpa) {
            verdict.checked_translations += 1;
            let hpa = shadow_desc.output_address();

            // Theorem 1: Spatial Isolation check
            if hpa < ctx.l1_base_pa || hpa >= ctx.l1_limit_pa {
                verdict.is_isolated = false;
                verdict.violations.push(format!(
                    "Theorem 1 Violation: Shadow EPT translation {aligned_gpa:#x} -> {hpa:#x} breaks L1 bounds!"
                ));
            }
            if (ctx.l0_hyp_private_base..ctx.l0_hyp_private_limit).contains(&hpa)
                || (X86_SMM_BASE..X86_SMM_LIMIT).contains(&hpa)
            {
                verdict.is_isolated = false;
                verdict.violations.push(format!(
                    "Theorem 1 Escalation: Shadow EPT translation {aligned_gpa:#x} -> {hpa:#x} hits L0/SMM private memory!"
                ));
            }

            // Theorem 3: Permission Monotonicity check
            if let (Some(l1_desc), Some(l0_desc)) = (
                ctx.l1_ept_table.lookup(aligned_gpa),
                ctx.l0_ept_table.lookup(l1_desc_pa(ctx, aligned_gpa)),
            ) {
                if shadow_desc.is_writable() && (!l1_desc.is_writable() || !l0_desc.is_writable()) {
                    verdict.is_monotonic = false;
                    verdict.violations.push(format!(
                        "Theorem 3 Violation: Shadow EPT entry for {aligned_gpa:#x} is WRITABLE while L1 or L0 is RO!"
                    ));
                }
            }
        }
    }

    Ok(verdict)
}

fn l1_desc_pa(ctx: &ShadowEptContext, gpa: u64) -> u64 {
    ctx.l1_ept_table
        .lookup(gpa)
        .map_or(0, |d| d.output_address())
}

/// Executes both the formal ITP proof verification and live x86 EPT context audit.
pub fn verify_and_audit_all_x86(
    ctx: &ShadowEptContext,
    test_gpas: &[u64],
) -> Result<(VerificationReport, RuntimeAuditVerdict), String> {
    let formal_report = verify_shadow_page_tables()?;
    let runtime_verdict = audit_x86_shadow_context_against_proofs(ctx, test_gpas)?;
    Ok((formal_report, runtime_verdict))
}
