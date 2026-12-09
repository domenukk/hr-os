use super::*;

#[test]
fn test_stress_hol_queue_saturation_reject_and_slot_reuse() {
    let src = format!(
        concat!(
            r#"
        {CONSTANTS_SRC}
        {IPC_SRC}

        drip DummySerial {{uwu}}
            d-_-b port >_<
        {{owo}}

        lock_in DummySerial {{uwu}}
            cook print |me, $_$ s| {{uwu}} {{owo}}
            cook print_num |me, d-_-b n| {{uwu}} {{owo}}
            cook putchar |me, d-_-b c| {{uwu}} {{owo}}
            cook newline |me| {{uwu}} {{owo}}
        {{owo}}

        ipc_init // >_<
        jk DummySerial serial ~> DummySerial {{| port: 0 |}} >_<

        ~//~ MAX_IPC_MSGS is 32. In circular queue with 1 guard slot, capacity is 31 messages.
        jk d-_-b sent_count ~> 0 >_<
        grind i <-- 0..31 {{uwu}}
            jk d-_-b res ~> ipc_send 1 / (100 +_+ i) / {{{{Payload}}}} // >_<
            vibe res "#,
            "=_=",
            r#" 0 {{uwu}}
                sent_count ~> sent_count +_+ 1 >_<
            {{owo}}
        {{owo}}
        ngl sent_count >_<

        ~//~ 32nd send must be rejected because queue is full
        jk d-_-b overflow_send ~> ipc_send 1 / 999 / {{{{Overflow}}}} // >_<
        ngl overflow_send >_<

        ~//~ Dequeue message for PID 115 (in middle of queue)
        jk d-_-b mid_recv ~> ipc_recv 115 / serial // >_<
        ngl mid_recv >_<

        ~//~ Dequeue head message (PID 100) to advance head and free ring space
        jk d-_-b head_recv ~> ipc_recv 100 / serial // >_<
        ngl head_recv >_<

        ~//~ Now new send MUST succeed!
        jk d-_-b retry_send ~> ipc_send 1 / 888 / {{{{NewSuccess}}}} // >_<
        ngl retry_send >_<
        "#
        ),
        CONSTANTS_SRC = CONSTANTS_SRC,
        IPC_SRC = IPC_SRC
    );

    let out = exec_hr_code(&src);
    assert_eq!(
        out[0], "31",
        "Enqueued exactly 31 messages filling queue capacity"
    );
    assert_eq!(out[1], "-1", "Overflow send rejected with -1");
    assert_eq!(
        out[2], "0",
        "Middle message (PID 115) dequeued out-of-order"
    );
    assert_eq!(out[3], "0", "Head message (PID 100) dequeued");
    assert_eq!(
        out[4], "0",
        "New message enqueued successfully after freeing slot"
    );
}

// ==============================================================================
// 4. Userspace Rust Abstractions & Type Layout Consistency Tests
// ==============================================================================

#[test]
fn test_stress_userspace_ioring_rust_abstractions_and_constants() {
    use libhr_common::ioring::*;

    assert_eq!(IORING_OP_NOP, 0);
    assert_eq!(IORING_OP_READ, 1);
    assert_eq!(IORING_OP_WRITE, 2);
    assert_eq!(IORING_OP_POLL, 3);
    assert_eq!(IORING_OP_VMO_MAP, 4);
    assert_eq!(IORING_OP_VMO_LOAN, 5);
    assert_eq!(IORING_OP_VMO_RECLAIM, 6);
    assert_eq!(IORING_OP_FSYNC, 7);
    assert_eq!(IORING_OP_NET_SEND, 8);
    assert_eq!(IORING_OP_NET_RECV, 9);
    assert_eq!(IORING_OP_BLK_READ, 10);
    assert_eq!(IORING_OP_BLK_WRITE, 11);
    assert_eq!(IORING_OP_IRQ_WAIT, 12);
    assert_eq!(IORING_OP_COMPOSITE_BLIT, 16);

    assert_eq!(IORING_CQE_F_BUFFER, 1);
    assert_eq!(IORING_CQE_F_MORE, 2);
    assert_eq!(IORING_SQ_NEED_WAKEUP, 1);
    assert_eq!(IORING_SQ_CQ_OVERFLOW, 2);

    assert_eq!(core::mem::size_of::<IoUringSqe>(), 64);
    assert_eq!(core::mem::align_of::<IoUringSqe>(), 8);
    assert_eq!(core::mem::size_of::<IoUringCqe>(), 32);
    assert_eq!(core::mem::align_of::<IoUringCqe>(), 8);

    // Verify slot computation matches 16 rings max
    for ring_id in 100u32..116u32 {
        let slot = (ring_id.wrapping_sub(100)) as usize % 16;
        assert_eq!(slot, (ring_id - 100) as usize);
    }
}

// ==============================================================================
// 5. Differential Fuzzing Against Reference Oracles (Domain Skill Playbook)
// ==============================================================================

#[test]
fn test_differential_fuzzing_ioring_spsc_vs_oracle() {
    struct OracleSpsc {
        sq: Vec<(u32, u64)>,
        cq: Vec<(u64, i64)>,
    }

    impl OracleSpsc {
        fn new() -> Self {
            Self {
                sq: Vec::new(),
                cq: Vec::new(),
            }
        }

        fn push_sqe(&mut self, op: u32, user_data: u64) {
            self.sq.push((op, user_data));
        }

        fn enter(&mut self, count: usize) -> usize {
            let to_process = count.min(self.sq.len());
            for (op, udata) in self.sq.drain(0..to_process) {
                let res = match op {
                    0 => 0,
                    1 => 128,
                    2 => 128,
                    7 => 0,
                    _ => -38,
                };
                self.cq.push((udata, res));
            }
            to_process
        }

        fn pop_cqe(&mut self) -> Option<(u64, i64)> {
            if self.cq.is_empty() {
                None
            } else {
                Some(self.cq.remove(0))
            }
        }
    }

    let mut oracle = OracleSpsc::new();

    let mut rng: u64 = 0xDEADBEEF;
    let mut rand = || {
        rng = rng
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        ((rng >> 32) & 0x7FFFFFFF) as usize
    };

    let mut hr_script = format!(
        concat!(
            r#"
        {CONSTANTS_SRC}
        {KERNEL_MOCK_ENV}
        {IORING_SRC}

        cook do_push_sqe |d-_-b op, d-_-b udata| ~> d-_-b {{uwu}}
            fr d-_-b sq_desc ~> MEM_IORING_SQ_TABLE >_<
            fr d-_-b sq_buf ~> hr_memory_read_u64 sq_desc +_+ 24 // >_<
            jk d-_-b tail ~> hr_memory_read_u32 (sq_desc +_+ 16) // >_<
            jk d-_-b idx ~> tail %_% 64 >_<
            jk d-_-b s_addr ~> sq_buf +_+ (idx *_* 64) >_<
            hr_memory_write_u32 s_addr / op // >_<
            hr_memory_write_u32 s_addr +_+ 4 / 0 // >_<
            hr_memory_write_u32 s_addr +_+ 8 / 1 // >_<
            hr_memory_write_u32 s_addr +_+ 12 / 0 // >_<
            hr_memory_write_u64 s_addr +_+ 16 / 0x1000 // >_<
            hr_memory_write_u64 s_addr +_+ 24 / 128 // >_<
            hr_memory_write_u64 s_addr +_+ 32 / 0 // >_<
            hr_memory_write_u64 s_addr +_+ 40 / udata // >_<
            hr_memory_write_u64 s_addr +_+ 48 / 0 // >_<
            hr_memory_write_u64 s_addr +_+ 56 / 0 // >_<
            hr_memory_write_u32 (sq_desc +_+ 16) / (tail +_+ 1) // >_<
            cooked 0 >_<
        {{owo}}

        cook do_check_cqe |d-_-b exp_ud, d-_-b exp_res| ~> d-_-b {{uwu}}
            fr d-_-b cq_desc ~> MEM_IORING_CQ_TABLE >_<
            fr d-_-b cq_buf ~> hr_memory_read_u64 cq_desc +_+ 24 // >_<
            jk d-_-b c_head ~> hr_memory_read_u32 (cq_desc +_+ 12) // >_<
            jk d-_-b c_idx ~> c_head %_% 64 >_<
            jk d-_-b cqe_addr ~> cq_buf +_+ (c_idx *_* 32) >_<
            jk d-_-b act_ud ~> hr_memory_read_u64 cqe_addr // >_<
            jk d-_-b act_res ~> hr_memory_read_u64 (cqe_addr +_+ 8) // >_<
            jk d-_-b err ~> 0 >_<
            vibe act_ud "#,
            "!_=",
            r#" exp_ud {{uwu}} err ~> 1 >_< {{owo}}
            vibe act_res "#,
            "!_=",
            r#" exp_res {{uwu}} err ~> 1 >_< {{owo}}
            hr_memory_write_u32 (cq_desc +_+ 12) / (c_head +_+ 1) // >_<
            cooked err >_<
        {{owo}}

        ioring_init // >_<
        jk d-_-b ring_id ~> sys_ioring_setup 64 / 0 // >_<
        jk d-_-b diff_errors ~> 0 >_<
        "#
        ),
        CONSTANTS_SRC = CONSTANTS_SRC,
        KERNEL_MOCK_ENV = KERNEL_MOCK_ENV,
        IORING_SRC = IORING_SRC
    );

    let mut total_submitted = 0;
    let mut total_consumed = 0;

    for _step in 0..100 {
        let unconsumed = total_submitted - total_consumed;
        let max_can_submit = (60usize).saturating_sub(unconsumed).min(5);
        if max_can_submit == 0 {
            // Drain queue before pushing more
            if let Some((exp_udata, exp_res)) = oracle.pop_cqe() {
                hr_script.push_str(&format!(
                    "jk d-_-b chk_drain_{total_consumed} ~> do_check_cqe {exp_udata} / {exp_res} // >_<\ndiff_errors ~> diff_errors +_+ chk_drain_{total_consumed} >_<\n"
                ));
                total_consumed += 1;
            }
            continue;
        }

        let batch_size = 1 + (rand() % max_can_submit);
        for _ in 0..batch_size {
            let op_choice = match rand() % 4 {
                0 => 0,
                1 => 1,
                2 => 2,
                _ => 7,
            };
            let udata = 1_000_000 + total_submitted;
            oracle.push_sqe(op_choice, udata as u64);

            hr_script.push_str(&format!("do_push_sqe {op_choice} / {udata} // >_<\n"));
            total_submitted += 1;
        }

        let processed = oracle.enter(batch_size);
        hr_script.push_str(&format!(
            "jk d-_-b sub_{total_submitted} ~> sys_ioring_enter ring_id / {batch_size} / 0 / 0 // >_<\nvibe sub_{total_submitted} !_= {processed} {{uwu}} diff_errors ~> diff_errors +_+ 1 >_< {{owo}}\n"
        ));

        let consume_count = 1 + (rand() % (batch_size + 1));
        for _ in 0..consume_count {
            if let Some((exp_udata, exp_res)) = oracle.pop_cqe() {
                hr_script.push_str(&format!(
                    "jk d-_-b chk_{total_consumed} ~> do_check_cqe {exp_udata} / {exp_res} // >_<\ndiff_errors ~> diff_errors +_+ chk_{total_consumed} >_<\n"
                ));
                total_consumed += 1;
            }
        }
    }

    while let Some((exp_udata, exp_res)) = oracle.pop_cqe() {
        hr_script.push_str(&format!(
            "jk d-_-b chk_rem_{total_consumed} ~> do_check_cqe {exp_udata} / {exp_res} // >_<\ndiff_errors ~> diff_errors +_+ chk_rem_{total_consumed} >_<\n"
        ));
        total_consumed += 1;
    }

    hr_script.push_str(
        r#"
        ngl diff_errors >_<
        fr d-_-b sq_desc ~> MEM_IORING_SQ_TABLE >_<
        fr d-_-b cq_desc ~> MEM_IORING_CQ_TABLE >_<
        ngl hr_memory_read_u32 (sq_desc +_+ 12) // >_<
        ngl hr_memory_read_u32 (cq_desc +_+ 12) // >_<
        "#,
    );

    let out = exec_hr_code(&hr_script);
    assert_eq!(
        out[0], "0",
        "0 differential mismatches against SPSC oracle across 100 randomized steps"
    );
    assert_eq!(
        out[1],
        total_submitted.to_string(),
        "Total SQ head matched oracle"
    );
    assert_eq!(
        out[2],
        total_consumed.to_string(),
        "Total CQ head matched oracle"
    );
}

#[test]
fn test_differential_fuzzing_hol_multi_receiver_vs_oracle() {
    let mut oracle_queues: HashMap<u32, Vec<u32>> = HashMap::new();
    for pid in [10, 20, 30, 40, 50] {
        oracle_queues.insert(pid, Vec::new());
    }

    let mut rng: u64 = 0x12345678;
    let mut rand = || {
        rng = rng
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        ((rng >> 32) & 0x7FFFFFFF) as usize
    };

    let mut hr_script = format!(
        r#"
        {CONSTANTS_SRC}
        {IPC_SRC}

        drip DummySerial {{uwu}}
            d-_-b port >_<
        {{owo}}

        lock_in DummySerial {{uwu}}
            cook print |me, $_$ s| {{uwu}} {{owo}}
            cook print_num |me, d-_-b n| {{uwu}} {{owo}}
            cook putchar |me, d-_-b c| {{uwu}} {{owo}}
            cook newline |me| {{uwu}} {{owo}}
        {{owo}}

        ipc_init // >_<
        jk DummySerial serial ~> DummySerial {{| port: 0 |}} >_<

        jk d-_-b hol_diff_errors ~> 0 >_<
        "#
    );

    let pids = [10, 20, 30, 40, 50];
    let mut in_flight_count = 0;

    for op_id in 0..60 {
        let is_send = in_flight_count < 25 && (rand() % 2 == 0 || in_flight_count == 0);
        if is_send {
            let pid = pids[rand() % pids.len()];
            let msg_val = 1000 + op_id as u32;
            oracle_queues.get_mut(&pid).unwrap().push(msg_val);
            in_flight_count += 1;

            hr_script.push_str(&format!(
                "jk d-_-b s_res_{op_id} ~> ipc_send 1 / {pid} / {{{{M{msg_val}}}}} // >_<\nvibe s_res_{op_id} !_= 0 {{uwu}} hol_diff_errors ~> hol_diff_errors +_+ 1 >_< {{owo}}\n"
            ));
        } else if in_flight_count > 0 {
            let pid = pids[rand() % pids.len()];
            let q = oracle_queues.get_mut(&pid).unwrap();
            if !q.is_empty() {
                q.remove(0);
                in_flight_count -= 1;

                hr_script.push_str(&format!(
                    "jk d-_-b r_res_{op_id} ~> ipc_recv {pid} / serial // >_<\nvibe r_res_{op_id} !_= 0 {{uwu}} hol_diff_errors ~> hol_diff_errors +_+ 1 >_< {{owo}}\n"
                ));
            }
        }
    }

    for (pi, &pid) in pids.iter().enumerate() {
        let q = oracle_queues.get_mut(&pid).unwrap();
        let mut d_idx = 0;
        while !q.is_empty() {
            q.remove(0);
            hr_script.push_str(&format!(
                "jk d-_-b r_drain_{pi}_{d_idx} ~> ipc_recv {pid} / serial // >_<\nvibe r_drain_{pi}_{d_idx} !_= 0 {{uwu}} hol_diff_errors ~> hol_diff_errors +_+ 1 >_< {{owo}}\n"
            ));
            d_idx += 1;
        }
    }

    for (pi, &pid) in pids.iter().enumerate() {
        hr_script.push_str(&format!(
            "jk d-_-b r_empty_{pi} ~> ipc_recv {pid} / serial // >_<\nvibe r_empty_{pi} !_= (0 -_- 1) {{uwu}} hol_diff_errors ~> hol_diff_errors +_+ 1 >_< {{owo}}\n"
        ));
    }

    hr_script.push_str(
        r#"
        ngl hol_diff_errors >_<
        "#,
    );

    let out = exec_hr_code(&hr_script);
    assert_eq!(out[0], "0", "0 differential mismatches against multi-receiver HoL queue oracle across 60 randomized interleaved steps");
}

#[test]
pub(crate) fn test_stress_hol_port_selective_receive_and_compaction() {
    let src = format!(
        concat!(
            r#"
        {CONSTANTS_SRC}
        {IPC_PORT_CONSTANTS}
        {KERNEL_MOCK_ENV}
        {IPC_PORT_SRC}

        port_init // >_<
        jk d-_-b owner ~> 100 >_<
        jk d-_-b port ~> port_create owner // >_<
        jk d-_-b cap ~> port_get_cap_sec port / owner // >_<
        jk d-_-b send_cap10 ~> port_grant_badged port / owner / 10 / RIGHT_WRITE / 10 // >_<
        jk d-_-b send_cap20 ~> port_grant_badged port / owner / 20 / RIGHT_WRITE / 20 // >_<
        jk d-_-b send_cap30 ~> port_grant_badged port / owner / 30 / RIGHT_WRITE / 30 // >_<

        ~//~ Send 12 messages with alternating message types (1=DATA, 2=CONTROL, 3=EVENT) and senders
        grind i <-- 0..4 {{uwu}}
            port_send port / 10 / send_cap10 / 1 / (100 +_+ i) / 0 / 0 / 0 // >_< ~//~ DATA
            port_send port / 20 / send_cap20 / 2 / (200 +_+ i) / 0 / 0 / 0 // >_< ~//~ CONTROL
            port_send port / 30 / send_cap30 / 3 / (300 +_+ i) / 0 / 0 / 0 // >_< ~//~ EVENT
        {{owo}}

        ~//~ Scratch memory for output parameters
        fr d-_-b out_type ~> 14000000 >_<
        fr d-_-b out_p0 ~> 14000004 >_<
        fr d-_-b out_p1 ~> 14000008 >_<
        fr d-_-b out_p2 ~> 14000012 >_<
        fr d-_-b out_p3 ~> 14000016 >_<

        jk d-_-b errors ~> 0 >_<

        ~//~ 1. Selectively consume all 4 EVENT (type 3) messages first
        grind i <-- 0..4 {{uwu}}
            jk d-_-b sender ~> port_recv_selective port / owner / cap / 3 / 0 / out_type / out_p0 / out_p1 / out_p2 / out_p3 // >_<
            vibe sender "#,
            "!_=",
            r#" 30 {{uwu}} errors ~> errors +_+ 1 >_< {{owo}}
            jk d-_-b p0_val ~> hr_memory_read_u32 out_p0 // >_<
            vibe p0_val "#,
            "!_=",
            r#" (300 +_+ i) {{uwu}} errors ~> errors +_+ 1 >_< {{owo}}
        {{owo}}

        ~//~ 2. Selectively consume all 4 DATA (type 1) messages next
        grind i <-- 0..4 {{uwu}}
            jk d-_-b sender ~> port_recv_selective port / owner / cap / 1 / 0 / out_type / out_p0 / out_p1 / out_p2 / out_p3 // >_<
            vibe sender "#,
            "!_=",
            r#" 10 {{uwu}} errors ~> errors +_+ 1 >_< {{owo}}
            jk d-_-b p0_val ~> hr_memory_read_u32 out_p0 // >_<
            vibe p0_val "#,
            "!_=",
            r#" (100 +_+ i) {{uwu}} errors ~> errors +_+ 1 >_< {{owo}}
        {{owo}}

        ~//~ 3. Consume remaining 4 CONTROL (type 2) messages via general port_recv
        grind i <-- 0..4 {{uwu}}
            jk d-_-b sender ~> port_recv port / owner / cap / out_type / out_p0 / out_p1 / out_p2 / out_p3 // >_<
            vibe sender "#,
            "!_=",
            r#" 20 {{uwu}} errors ~> errors +_+ 1 >_< {{owo}}
            jk d-_-b p0_val ~> hr_memory_read_u32 out_p0 // >_<
            vibe p0_val "#,
            "!_=",
            r#" (200 +_+ i) {{uwu}} errors ~> errors +_+ 1 >_< {{owo}}
        {{owo}}

        ~//~ 4. Queue must now be empty
        jk d-_-b empty_res ~> port_recv port / owner / cap / out_type / out_p0 / out_p1 / out_p2 / out_p3 // >_<
        vibe empty_res "#,
            "!_=",
            r#" (0 -_- 2) {{uwu}} errors ~> errors +_+ 1 >_< {{owo}}

        ngl errors >_<
        "#
        ),
        CONSTANTS_SRC = CONSTANTS_SRC,
        IPC_PORT_CONSTANTS = IPC_PORT_CONSTANTS,
        KERNEL_MOCK_ENV = KERNEL_MOCK_ENV,
        IPC_PORT_SRC = IPC_PORT_SRC
    );

    let out = exec_hr_code(&src);
    assert_eq!(
        out[0], "0",
        "12 selective and general port receives completed with 0 errors"
    );
}
