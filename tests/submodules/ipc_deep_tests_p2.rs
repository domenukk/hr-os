use super::*;

// ══════════════════════════════════════════════════════════════════════════
// 14. Send with wrong cap returns -3
// ══════════════════════════════════════════════════════════════════════════

#[test]
fn test_send_wrong_cap_returns_neg3() {
    let src = ipc_program(
        r#"
        port_init // >_<
        jk d-_-b owner ~> 1 >_<
        jk d-_-b port_id ~> port_create owner // >_<

        ~//~ Non-owner with wrong token
        jk d-_-b result ~> port_send port_id / 2 / 9999 / 1 / 0 / 0 / 0 / 0 // >_<
        ngl result >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "-3", "send with wrong cap returns -3");
}

// ══════════════════════════════════════════════════════════════════════════
// 15. Recv with wrong cap returns -3
// ══════════════════════════════════════════════════════════════════════════

#[test]
fn test_recv_wrong_cap_returns_neg3() {
    let scratch = SCRATCH_BASE;
    let src = ipc_program(&format!(
        r#"
        port_init // >_<
        jk d-_-b owner ~> 1 >_<
        jk d-_-b port_id ~> port_create owner // >_<
        jk d-_-b cap ~> port_get_cap port_id // >_<

        ~//~ Send a message so port is non-empty
        port_send port_id / owner / cap / 1 / 0 / 0 / 0 / 0 // >_<

        ~//~ Non-owner with wrong token tries to recv
        jk d-_-b result ~> port_recv port_id / 2 / 9999 / {ot} / {op0} / {op1} / {op2} / {op3} // >_<
        ngl result >_<
    "#,
        ot = scratch,
        op0 = scratch + 4,
        op1 = scratch + 8,
        op2 = scratch + 12,
        op3 = scratch + 16,
    ));
    let out = run_hr(&src);
    assert_eq!(out[0], "-3", "recv with wrong cap returns -3");
}

// ══════════════════════════════════════════════════════════════════════════
// 16. Unique capability tokens per port
// ══════════════════════════════════════════════════════════════════════════

#[test]
fn test_unique_cap_tokens() {
    let src = ipc_program(concat!(
        r#"
        port_init // >_<
        jk d-_-b pid ~> 1 >_<
        jk d-_-b p1 ~> port_create pid // >_<
        jk d-_-b p2 ~> port_create pid // >_<
        jk d-_-b p3 ~> port_create pid // >_<

        jk d-_-b c1 ~> port_get_cap p1 // >_<
        jk d-_-b c2 ~> port_get_cap p2 // >_<
        jk d-_-b c3 ~> port_get_cap p3 // >_<

        ~//~ All caps should be different
        ngl c1 "#,
        "!_=",
        r#" c2 >_<
        ngl c2 "#,
        "!_=",
        r#" c3 >_<
        ngl c1 "#,
        "!_=",
        r#" c3 >_<

        ~//~ Caps should be >= 1000 (starting value)
        ngl c1 >_<
        ngl c2 >_<
        ngl c3 >_<
    "#
    ));
    let out = run_hr(&src);
    assert_eq!(out[0], "love", "c1 != c2");
    assert_eq!(out[1], "love", "c2 != c3");
    assert_eq!(out[2], "love", "c1 != c3");
    let c1: i64 = out[3].parse().unwrap();
    let c2: i64 = out[4].parse().unwrap();
    let c3: i64 = out[5].parse().unwrap();
    assert!(c1 >= 1000 && c2 >= 1000 && c3 >= 1000, "caps >= 1000");
    assert_ne!(c2, c1 + 1, "caps must be non-sequential / unguessable");
    assert_ne!(c3, c2 + 1, "caps must be non-sequential / unguessable");
}

// ══════════════════════════════════════════════════════════════════════════
// 17. Send to nonexistent port returns -1
// ══════════════════════════════════════════════════════════════════════════

#[test]
fn test_send_to_nonexistent_port() {
    let src = ipc_program(
        r#"
        port_init // >_<
        jk d-_-b result ~> port_send 9999 / 1 / 0 / 1 / 0 / 0 / 0 / 0 // >_<
        ngl result >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "-1", "send to nonexistent port returns -1");
}

// ══════════════════════════════════════════════════════════════════════════
// 18. Multiple ports isolation — messages don't leak between ports
// ══════════════════════════════════════════════════════════════════════════

#[test]
fn test_port_isolation() {
    let scratch = SCRATCH_BASE;
    let src = ipc_program(&format!(
        r#"
        port_init // >_<
        jk d-_-b owner ~> 1 >_<
        jk d-_-b p1 ~> port_create owner // >_<
        jk d-_-b p2 ~> port_create owner // >_<
        jk d-_-b c1 ~> port_get_cap p1 // >_<
        jk d-_-b c2 ~> port_get_cap p2 // >_<

        ~//~ Send to p1 only
        port_send p1 / owner / c1 / 1 / 111 / 0 / 0 / 0 // >_<
        port_send p1 / owner / c1 / 2 / 222 / 0 / 0 / 0 // >_<

        ~//~ Send to p2 only
        port_send p2 / owner / c2 / 3 / 333 / 0 / 0 / 0 // >_<

        ngl port_msg_count p1 // >_<
        ngl port_msg_count p2 // >_<

        ~//~ Recv from p2 should get msg_type=3
        jk d-_-b s ~> port_recv p2 / owner / c2 / {ot} / {op0} / {op1} / {op2} / {op3} // >_<
        ngl hr_memory_read_u32 {ot} // >_<
        ngl hr_memory_read_u32 {op0} // >_<
    "#,
        ot = scratch,
        op0 = scratch + 4,
        op1 = scratch + 8,
        op2 = scratch + 12,
        op3 = scratch + 16,
    ));
    let out = run_hr(&src);
    assert_eq!(out[0], "2", "p1 has 2 messages");
    assert_eq!(out[1], "1", "p2 has 1 message");
    assert_eq!(out[2], "3", "p2 msg type = 3");
    assert_eq!(out[3], "333", "p2 msg p0 = 333");
}

// ══════════════════════════════════════════════════════════════════════════
// 19. Port get_state for nonexistent port returns FREE (0)
// ══════════════════════════════════════════════════════════════════════════

#[test]
fn test_get_state_nonexistent_returns_free() {
    let src = ipc_program(
        r#"
        port_init // >_<
        ngl port_get_state 9999 // >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "0", "nonexistent port state = FREE (0)");
}

// ══════════════════════════════════════════════════════════════════════════
// 20. Destroy nonexistent port returns -1
// ══════════════════════════════════════════════════════════════════════════

#[test]
fn test_destroy_nonexistent_port() {
    let src = ipc_program(
        r#"
        port_init // >_<
        jk d-_-b result ~> port_destroy 9999 / 1 // >_<
        ngl result >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "-1", "destroy nonexistent port returns -1");
}

// ══════════════════════════════════════════════════════════════════════════
// 21. Port init resets state (next_port_id starts at 1, count at 0)
// ══════════════════════════════════════════════════════════════════════════

#[test]
fn test_port_init_state() {
    let src = ipc_program(
        r#"
        port_init // >_<
        ~//~ After init, port count should be 0
        ngl hr_memory_read_u32 MEM_PORT_COUNT // >_<
        ~//~ Next port ID should be 1
        ngl hr_memory_read_u32 MEM_NEXT_PORT_ID // >_<
        ~//~ Next cap should be 1000
        ngl hr_memory_read_u32 MEM_NEXT_CAP // >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "0", "port count = 0 after init");
    assert_eq!(out[1], "1", "next port id = 1 after init");
    assert_eq!(out[2], "1000", "next cap = 1000 after init");
}

// ══════════════════════════════════════════════════════════════════════════
// 22. Port get_cap for nonexistent port returns CAP_TOKEN_NONE (0)
// ══════════════════════════════════════════════════════════════════════════

#[test]
fn test_get_cap_nonexistent_returns_none() {
    let src = ipc_program(
        r#"
        port_init // >_<
        ngl port_get_cap 9999 // >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "0", "get_cap nonexistent = CAP_TOKEN_NONE (0)");
}

// ══════════════════════════════════════════════════════════════════════════
// 23. Multiple create-destroy cycles verify state transitions
// ══════════════════════════════════════════════════════════════════════════

#[test]
fn test_create_destroy_cycles() {
    let src = ipc_program(
        r#"
        port_init // >_<
        jk d-_-b pid ~> 1 >_<

        jk d-_-b p1 ~> port_create pid // >_<
        ngl port_get_state p1 // >_<
        port_destroy p1 / pid // >_<
        ngl port_get_state p1 // >_<

        jk d-_-b p2 ~> port_create pid // >_<
        ngl port_get_state p2 // >_<
        port_destroy p2 / pid // >_<
        ngl port_get_state p2 // >_<

        jk d-_-b p3 ~> port_create pid // >_<
        ngl port_get_state p3 // >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "1", "p1 open");
    assert_eq!(out[1], "2", "p1 closed");
    assert_eq!(out[2], "1", "p2 open");
    assert_eq!(out[3], "2", "p2 closed");
    assert_eq!(out[4], "1", "p3 open");
}

// ══════════════════════════════════════════════════════════════════════════
// 24. Capability revocation and swap-and-pop compaction
// ══════════════════════════════════════════════════════════════════════════

#[test]
fn test_port_revoke_invalidates_token() {
    let src = ipc_program(
        r#"
        port_init // >_<
        jk d-_-b owner ~> 1 >_<
        jk d-_-b grantee ~> 2 >_<
        jk d-_-b port_id ~> port_create owner // >_<

        jk d-_-b token ~> port_grant_rights port_id / owner / 0 / grantee / RIGHT_ALL // >_<
        ngl port_send port_id / grantee / token / 1 / 42 / 0 / 0 / 0 // >_<

        ~//~ Revoke capability
        jk d-_-b rev_res ~> port_revoke port_id / token / owner // >_<
        ngl rev_res >_<

        ~//~ Grantee send with revoked token should fail (-3)
        ngl port_send port_id / grantee / token / 1 / 42 / 0 / 0 / 0 // >_<

        ~//~ Revoking already revoked token returns 0
        ngl port_revoke port_id / token / owner // >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "0", "send with valid token succeeds (0)");
    assert_eq!(out[1], "1", "port_revoke returns 1 (success)");
    assert_eq!(out[2], "-3", "send with revoked token fails (-3)");
    assert_eq!(out[3], "0", "revoking non-existent token returns 0");
}

#[test]
fn test_port_revoke_swap_and_pop_compaction() {
    let src = ipc_program(
        r#"
        port_init // >_<
        jk d-_-b owner ~> 1 >_<
        jk d-_-b grantee ~> 2 >_<
        jk d-_-b port_id ~> port_create owner // >_<

        jk d-_-b c1 ~> port_grant_rights port_id / owner / 0 / grantee / RIGHT_ALL // >_<
        jk d-_-b c2 ~> port_grant_rights port_id / owner / 0 / grantee / RIGHT_ALL // >_<
        jk d-_-b c3 ~> port_grant_rights port_id / owner / 0 / grantee / RIGHT_ALL // >_<

        ngl hr_memory_read_u32 MEM_CAP_COUNT // >_<

        ~//~ Revoke middle token (c2)
        port_revoke port_id / c2 / owner // >_<

        ngl hr_memory_read_u32 MEM_CAP_COUNT // >_<

        ~//~ c2 fails
        ngl port_send port_id / grantee / c2 / 1 / 100 / 0 / 0 / 0 // >_<
        ~//~ c1 and c3 still work
        ngl port_send port_id / grantee / c1 / 1 / 200 / 0 / 0 / 0 // >_<
        ngl port_send port_id / grantee / c3 / 1 / 300 / 0 / 0 / 0 // >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "3", "cap count initially 3");
    assert_eq!(out[1], "2", "cap count after revoke is 2");
    assert_eq!(out[2], "-3", "c2 send fails with -3");
    assert_eq!(out[3], "0", "c1 send succeeds with 0");
    assert_eq!(out[4], "0", "c3 send succeeds with 0");
}

#[test]
fn test_port_revoke_non_owner_fails() {
    let src = ipc_program(
        r#"
        port_init // >_<
        jk d-_-b owner ~> 1 >_<
        jk d-_-b grantee ~> 2 >_<
        jk d-_-b port_id ~> port_create owner // >_<

        jk d-_-b token ~> port_grant_rights port_id / owner / 0 / grantee / RIGHT_ALL // >_<

        ~//~ Non-owner tries to revoke -> returns -1
        ngl port_revoke port_id / token / grantee // >_<

        ~//~ Token should still be valid
        ngl port_send port_id / grantee / token / 1 / 42 / 0 / 0 / 0 // >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "-1", "non-owner revoke returns -1");
    assert_eq!(out[1], "0", "token remains valid");
}

#[test]
fn test_port_revoke_capacity_reuse() {
    let src = ipc_program(
        r#"
        port_init // >_<
        jk d-_-b owner ~> 1 >_<
        jk d-_-b port_id ~> port_create owner // >_<
        jk d-_-b last_tok ~> 0 >_<

        ~//~ Fill cap table (MAX_CAPS = 64)
        grind i <-- 0..64 {uwu}
            last_tok ~> port_grant_rights port_id / owner / 0 / (i +_+ 2) / RIGHT_ALL // >_<
        {owo}
        ngl hr_memory_read_u32 MEM_CAP_COUNT // >_<

        ~//~ 65th grant should fail (-1)
        ngl port_grant_rights port_id / owner / 0 / 99 / RIGHT_ALL // >_<

        ~//~ Revoke one token
        ngl port_revoke port_id / last_tok / owner // >_<
        ngl hr_memory_read_u32 MEM_CAP_COUNT // >_<

        ~//~ Now grant should succeed again
        jk d-_-b new_tok ~> port_grant_rights port_id / owner / 0 / 99 / RIGHT_ALL // >_<
        ngl new_tok >_<
        ngl hr_memory_read_u32 MEM_CAP_COUNT // >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "64", "cap count reaches 64");
    assert_eq!(out[1], "-1", "65th grant fails (-1)");
    assert_eq!(out[2], "1", "revoke returns 1");
    assert_eq!(out[3], "63", "cap count drops to 63");
    let new_tok: u64 = out[4].parse().unwrap();
    assert!(new_tok > 0, "new grant token should be > 0");
    assert_eq!(out[5], "64", "cap count back to 64");
}

// ══════════════════════════════════════════════════════════════════════════
// MK-07: Delegation Tree, Rights Attenuation & Transitive Revocation Tests
// ══════════════════════════════════════════════════════════════════════════

#[test]
fn test_mk07_rights_attenuation() {
    let src = ipc_program(
        r#"
        port_init // >_<
        jk d-_-b owner ~> 1 >_<
        jk d-_-b p2 ~> 2 >_<
        jk d-_-b p3 ~> 3 >_<
        jk d-_-b port_id ~> port_create owner // >_<

        ~//~ Owner grants cap to p2 with RIGHT_READ | RIGHT_GRANT (1 | 4 = 5)
        jk d-_-b tok1 ~> port_grant_rights port_id / owner / 0 / p2 / 5 // >_<
        ngl tok1 >_<

        ~//~ Read cap1 entry to get its cap_id and rights
        fr d-_-b cap1_base ~> cap_node_base_by_token port_id / tok1 // >_<
        fr d-_-b cap1_id ~> hr_memory_read_u32 (cap1_base +_+ CAP_OFF_ID) // >_<
        fr d-_-b cap1_rights ~> hr_memory_read_u32 (cap1_base +_+ CAP_OFF_RIGHTS) // >_<
        ngl cap1_rights >_<

        ~//~ Process 2 grants to Process 3 requesting RIGHT_READ | RIGHT_WRITE | RIGHT_GRANT (7)
        ~//~ Attenuation: child_rights = parent_rights & requested_rights = 5 & 7 = 5
        jk d-_-b tok2 ~> port_grant_rights port_id / p2 / cap1_id / p3 / 7 // >_<
        ngl tok2 >_<

        fr d-_-b cap2_base ~> cap_node_base_by_token port_id / tok2 // >_<
        fr d-_-b cap2_rights ~> hr_memory_read_u32 (cap2_base +_+ CAP_OFF_RIGHTS) // >_<
        fr d-_-b cap2_parent ~> hr_memory_read_u32 (cap2_base +_+ CAP_OFF_PARENT_ID) // >_<
        fr d-_-b cap2_depth ~> hr_memory_read_u32 (cap2_base +_+ CAP_OFF_DEPTH) // >_<
        ngl cap2_rights >_<
        ngl cap2_parent >_<
        ngl cap2_depth >_<

        ~//~ Process 2 grants with no RIGHT_GRANT (rights = 1: RIGHT_READ only)
        jk d-_-b tok3 ~> port_grant_rights port_id / p2 / cap1_id / p3 / 1 // >_<
        fr d-_-b cap3_base ~> cap_node_base_by_token port_id / tok3 // >_<
        fr d-_-b cap3_id ~> hr_memory_read_u32 (cap3_base +_+ CAP_OFF_ID) // >_<

        ~//~ Process 3 tries to grant using cap3 (which has no RIGHT_GRANT) -> should fail (-1)
        jk d-_-b fail_grant ~> port_grant_rights port_id / p3 / cap3_id / 4 / 1 // >_<
        ngl fail_grant >_<
    "#,
    );
    let out = run_hr(&src);
    assert_ne!(out[0], "0", "tok1 should be valid token");
    assert_eq!(out[1], "5", "cap1 rights = 5 (RIGHT_READ | RIGHT_GRANT)");
    assert_ne!(out[2], "0", "tok2 should be valid token");
    assert_eq!(out[3], "5", "cap2 attenuated rights = 5");
    assert_eq!(out[4], "1000", "cap2 parent_id = cap1_id (1000)");
    assert_eq!(out[5], "2", "cap2 depth = 2");
    assert_eq!(out[6], "-1", "grant without RIGHT_GRANT fails (-1)");
}

#[test]
fn test_mk07_transitive_tree_revocation() {
    let src = ipc_program(
        r#"
        port_init // >_<
        jk d-_-b owner ~> 1 >_<
        jk d-_-b p2 ~> 2 >_<
        jk d-_-b p3 ~> 3 >_<
        jk d-_-b p4 ~> 4 >_<
        jk d-_-b port_id ~> port_create owner // >_<

        ~//~ Build 3-level delegation tree: Owner -> P2 (Cap1) -> P3 (Cap2) -> P4 (Cap3)
        jk d-_-b tok1 ~> port_grant_rights port_id / owner / 0 / p2 / 31 // >_<
        fr d-_-b cap1_base ~> cap_node_base_by_token port_id / tok1 // >_<
        fr d-_-b cap1_id ~> hr_memory_read_u32 (cap1_base +_+ CAP_OFF_ID) // >_<

        jk d-_-b tok2 ~> port_grant_rights port_id / p2 / cap1_id / p3 / 31 // >_<
        fr d-_-b cap2_base ~> cap_node_base_by_token port_id / tok2 // >_<
        fr d-_-b cap2_id ~> hr_memory_read_u32 (cap2_base +_+ CAP_OFF_ID) // >_<

        jk d-_-b tok3 ~> port_grant_rights port_id / p3 / cap2_id / p4 / 31 // >_<

        ngl hr_memory_read_u32 MEM_CAP_COUNT // >_<

        ~//~ Revoke Cap 1 transitively -> should revoke Cap 1, Cap 2, and Cap 3 (3 nodes total)
        fr d-_-b revoked_count ~> cap_tree_revoke_transitive cap1_id / owner // >_<
        ngl revoked_count >_<
        ngl hr_memory_read_u32 MEM_CAP_COUNT // >_<

        ~//~ Messages sent with tok1, tok2, tok3 should all fail (-3)
        ngl port_send port_id / p2 / tok1 / 1 / 10 / 0 / 0 / 0 // >_<
        ngl port_send port_id / p3 / tok2 / 1 / 20 / 0 / 0 / 0 // >_<
        ngl port_send port_id / p4 / tok3 / 1 / 30 / 0 / 0 / 0 // >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "3", "3 caps in table initially");
    assert_eq!(out[1], "3", "transitive revocation revoked 3 nodes");
    assert_eq!(out[2], "0", "cap count is 0 after revocation");
    assert_eq!(out[3], "-3", "send with tok1 fails");
    assert_eq!(out[4], "-3", "send with tok2 fails");
    assert_eq!(out[5], "-3", "send with tok3 fails");
}

// ── 37. MK-08 RCU Lock-Free Capability Lookups & Generation Counter Sync ──

#[test]
fn test_mk08_rcu_lock_free_lookups() {
    let src = ipc_program(
        r#"
        port_init // >_<
        fr d-_-b owner ~> 100 >_<
        fr d-_-b port_id ~> port_create owner // >_<

        ~//~ Check initial generation counter and reader count
        ngl hr_memory_read_u32 MEM_RCU_GEN_COUNTER // >_<
        ngl hr_memory_read_u32 MEM_RCU_READER_COUNT // >_<

        ~//~ Test rcu_read_lock and unlock
        fr d-_-b gen ~> rcu_read_lock // >_<
        ngl hr_memory_read_u32 MEM_RCU_READER_COUNT // >_<
        rcu_read_unlock // >_<
        ngl hr_memory_read_u32 MEM_RCU_READER_COUNT // >_<

        ~//~ Grant a capability -> triggers RCU writer lock/unlock (advances gen counter by 2)
        fr d-_-b tok1 ~> port_grant_rights port_id / owner / 0 / 200 / RIGHT_ALL // >_<
        ngl hr_memory_read_u32 MEM_RCU_GEN_COUNTER // >_<

        ~//~ Test cap_tree_lookup returns valid address without acquiring spinlocks
        fr d-_-b cap1_id ~> 1000 >_<
        fr d-_-b cap_base ~> cap_tree_lookup cap1_id // >_<
        fr d-_-b found_id ~> hr_memory_read_u32 (cap_base +_+ CAP_OFF_ID) // >_<
        ngl found_id >_<
        ngl hr_memory_read_u32 MEM_RCU_READER_COUNT // >_<

        ~//~ Test port_get_cap_sec uses RCU lookups
        fr d-_-b sec_token ~> port_get_cap_sec port_id / owner // >_<
        ngl hr_memory_read_u32 MEM_RCU_READER_COUNT // >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "0", "initial RCU gen counter = 0");
    assert_eq!(out[1], "0", "initial RCU reader count = 0");
    assert_eq!(out[2], "1", "reader count incremented inside rcu_read_lock");
    assert_eq!(
        out[3], "0",
        "reader count decremented to 0 after rcu_read_unlock"
    );
    assert_eq!(
        out[4], "2",
        "gen counter incremented by 2 after writer modification"
    );
    assert_eq!(out[5], "1000", "cap_tree_lookup found correct cap_id");
    assert_eq!(out[6], "0", "reader count is 0 after cap_tree_lookup");
    assert_eq!(out[7], "0", "reader count is 0 after port_get_cap_sec");
}

#[test]
fn test_cap_self_mint_denied_port_slot_recycling_and_ramfs_bounds() {
    let ramfs_hr = include_str!("../../boot/src/kernel/ramfs.hr")
        .lines()
        .filter(|l| !l.trim_start().starts_with("tax "))
        .collect::<Vec<_>>()
        .join("\n");
    let src = ipc_program(&format!(
        "og d-_-b CAP_RIGHT_VFS_READ ~> 256 >_<\n\
         og d-_-b CAP_RIGHT_KILL     ~> 4096 >_<\n\
         og d-_-b CAP_RIGHT_IRQ      ~> 8192 >_<\n\
         og d-_-b MEM_INODE_TABLE    ~> 9100000 >_<\n\
         og d-_-b MEM_INODE_COUNT    ~> 9110000 >_<\n\
         og d-_-b MEM_FS_DATA        ~> 9120000 >_<\n\
         og d-_-b MAX_INODES         ~> 16 >_<\n\
         og d-_-b INODE_SIZE         ~> 64 >_<\n\
         og d-_-b FS_BLOCK_SIZE      ~> 4096 >_<\n\
         og d-_-b INODE_TYPE_UNUSED  ~> 0 >_<\n\
         og d-_-b INODE_TYPE_FILE    ~> 1 >_<\n\
         og d-_-b INODE_TYPE_DIR     ~> 2 >_<\n\
         og d-_-b ERR_EINVAL         ~> (0 -_- 22) >_<\n\
         og d-_-b ERR_EISDIR         ~> (0 -_- 21) >_<\n\
         og d-_-b ERR_EBADF          ~> (0 -_- 9) >_<\n\
         drip SerialPort {{uwu}} d-_-b data_port >_< d-_-b lsr_port >_< {{owo}}\n\
         lock_in SerialPort {{uwu}}\n\
             cook print |me, $_$ m| {{uwu}} {{owo}}\n\
             cook println |me, $_$ m| {{uwu}} {{owo}}\n\
             cook print_num |me, d-_-b n| {{uwu}} {{owo}}\n\
             cook newline |me| {{uwu}} {{owo}}\n\
         {{owo}}\n\
         {ramfs_hr}\n\
         port_init // >_<\n\
         ~//~ 1. Unprivileged PID 5 cannot self-mint VFS/KILL/IRQ system capabilities or wildcard cap_pid=0\n\
         fr d-_-b up ~> port_create 5 // >_<\n\
         ngl (port_grant up / 5 //) >_<\n\
         ngl (port_grant_rights up / 5 / 0 / 6 / CAP_RIGHT_VFS_READ //) >_<\n\
         ngl (port_grant_rights up / 5 / 0 / 6 / CAP_RIGHT_KILL //) >_<\n\
         ngl (port_grant_badged up / 5 / 6 / CAP_RIGHT_IRQ / 99 //) >_<\n\
         fr d-_-b mixed ~> port_grant_rights up / 5 / 0 / 6 / (RIGHT_WRITE |> CAP_RIGHT_KILL |> CAP_RIGHT_VFS_READ) // >_<\n\
         ngl (port_check_cap_rights up / 6 / mixed / RIGHT_WRITE //) >_<\n\
         ngl (port_check_cap_rights up / 6 / mixed / CAP_RIGHT_KILL //) >_<\n\
         ngl (port_check_cap_rights up / 6 / mixed / CAP_RIGHT_VFS_READ //) >_<\n\
         port_destroy up / 5 // >_<\n\
         ~//~ 2. Recycle closed port slots cleanly across 48 (> MAX_PORTS=32) create/destroy cycles\n\
         jk d-_-b ok_cycles ~> 0 >_<\n\
         grind cyc <-- 0..48 {{uwu}}\n\
             fr d-_-b cp ~> port_create 5 // >_<\n\
             vibe cp </3 0 {{uwu}}\n\
                 vibe (port_destroy cp / 5 //) =_= 0 {{uwu}}\n\
                     ok_cycles ~> ok_cycles +_+ 1 >_<\n\
                 {{owo}}\n\
             {{owo}}\n\
         {{owo}}\n\
         ngl ok_cycles >_<\n\
         ~//~ 3. ramfs_read & ramfs_write strictly reject negative offset, negative len, OOB, and directories\n\
         ramfs_init // >_<\n\
         fr d-_-b ino ~> ramfs_create {{{{t}}}} // >_<\n\
         fr d-_-b dino ~> ramfs_create {{{{d}}}} // >_<\n\
         hr_memory_write_u32 (inode_addr dino //) / INODE_TYPE_DIR // >_<\n\
         hr_memory_write_u32 9500100 / 3735928559 // >_<\n\
         ngl ((ramfs_write ino / (0 -_- 4) / 9500100 / 4 //) <3 0) >_<\n\
         ngl ((ramfs_write ino / 0 / 9500100 / (0 -_- 1) //) <3 0) >_<\n\
         ngl ((ramfs_write ino / 4094 / 9500100 / 4 //) <3 0) >_<\n\
         ngl ((ramfs_write dino / 0 / 9500100 / 4 //) <3 0) >_<\n\
         ngl (ramfs_write ino / 0 / 9500100 / 4 //) >_<\n\
         ngl ((ramfs_read ino / (0 -_- 4) / 9500200 / 4 //) <3 0) >_<\n\
         ngl ((ramfs_read ino / 0 / 9500200 / (0 -_- 1) //) <3 0) >_<\n\
         ngl ((ramfs_read dino / 0 / 9500200 / 4 //) <3 0) >_<\n\
         ngl (ramfs_read ino / 0 / 9500200 / 4 //) >_<\n"
    ));
    let out = run_hr(&src);
    assert_eq!(
        out,
        vec![
            "-1", "-1", "-1", "-1", "1", "0", "0", "48", "love", "love", "love", "love", "4",
            "love", "love", "love", "4",
        ]
    );
}
