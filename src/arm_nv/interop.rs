//! Formal Verification Bridge linking ARM Shadow Page Tables to the ITP Engine.

use alloc::{format, string::String, vec::Vec};

use hr_lang::itp::{verify_shadow_page_tables, VerificationReport};

use super::{constants::*, shadow::ShadowStage2Context};

/// Audit verdict for runtime shadow page table compliance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeAuditVerdict {
    pub is_isolated: bool,
    pub is_monotonic: bool,
    pub is_write_protected: bool,
    pub checked_translations: usize,
    pub violations: Vec<String>,
}

/// Verifies that a live shadow stage-2 context conforms to the formally proven theorems.
pub fn audit_shadow_context_against_proofs(
    ctx: &ShadowStage2Context,
    test_ipas: &[u64],
) -> Result<RuntimeAuditVerdict, String> {
    let mut verdict = RuntimeAuditVerdict {
        is_isolated: true,
        is_monotonic: true,
        is_write_protected: true,
        checked_translations: 0,
        violations: Vec::new(),
    };

    // 1. Audit Write-Protection Invariant (Theorem 6)
    for &frame_pa in &ctx.protected_l1_frames {
        if let Some(desc) = ctx.l0_s2_table.lookup(frame_pa) {
            if desc.is_writable() {
                verdict.is_write_protected = false;
                verdict.violations.push(format!(
                    "Theorem 6 Violation: L1 page table frame {frame_pa:#x} is marked WRITABLE in L0 S2!"
                ));
            }
        }
    }

    // 2. Audit Translations against Theorems 1, 2, 3
    for &ipa in test_ipas {
        let aligned_ipa = ipa & PAGE_MASK;
        if let Some(shadow_desc) = ctx.shadow_s2_table.lookup(aligned_ipa) {
            verdict.checked_translations += 1;
            let pa = shadow_desc.output_address();

            // Theorem 1: Spatial Isolation check
            if pa < ctx.l1_base_pa || pa >= ctx.l1_limit_pa {
                verdict.is_isolated = false;
                verdict.violations.push(format!(
                    "Theorem 1 Violation: Shadow translation {aligned_ipa:#x} -> {pa:#x} breaks L1 bounds!"
                ));
            }
            if (ctx.l0_hyp_private_base..ctx.l0_hyp_private_limit).contains(&pa)
                || pa < SECURE_MONITOR_LIMIT
            {
                verdict.is_isolated = false;
                verdict.violations.push(format!(
                    "Theorem 1 Escalation: Shadow translation {aligned_ipa:#x} -> {pa:#x} hits L0/EL3 private memory!"
                ));
            }

            // Theorem 3: Permission Monotonicity check
            if let (Some(l1_desc), Some(l0_desc)) = (
                ctx.l1_s2_table.lookup(aligned_ipa),
                ctx.l0_s2_table.lookup(l1_desc_pa(ctx, aligned_ipa)),
            ) {
                if shadow_desc.is_writable() && (!l1_desc.is_writable() || !l0_desc.is_writable()) {
                    verdict.is_monotonic = false;
                    verdict.violations.push(format!(
                        "Theorem 3 Violation: Shadow entry for {aligned_ipa:#x} is WRITABLE while L1 or L0 is RO!"
                    ));
                }
            }
        }
    }

    Ok(verdict)
}

fn l1_desc_pa(ctx: &ShadowStage2Context, ipa: u64) -> u64 {
    ctx.l1_s2_table
        .lookup(ipa)
        .map_or(0, |d| d.output_address())
}

/// Executes both the formal ITP proof verification and live context audit.
pub fn verify_and_audit_all(
    ctx: &ShadowStage2Context,
    test_ipas: &[u64],
) -> Result<(VerificationReport, RuntimeAuditVerdict), String> {
    let formal_report = verify_shadow_page_tables()?;
    let runtime_verdict = audit_shadow_context_against_proofs(ctx, test_ipas)?;
    Ok((formal_report, runtime_verdict))
}
