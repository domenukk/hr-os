use super::*;

#[test]
fn test_adv_ioring_high_throughput_submission_and_wrap_around_stress() {
    let src = format!(
        concat!(
            r#"
        {IORING_PREAMBLE}
        {IORING_SOURCE}

        ioring_init // >_<
        jk d-_-b ring_id ~> sys_ioring_setup 64 / 0 // >_<
        ngl ring_id >_<

        ~//~ Pre-register 1 pinned buffer (65536 bytes)
        jk d-_-b buf_id ~> ioring_register_buffer 1 / 4194304 / 65536 // >_<
        ngl buf_id >_<

        fr d-_-b sq_desc ~> MEM_IORING_SQ_TABLE >_<
        fr d-_-b sq_buf ~> hr_memory_read_u64 sq_desc +_+ 24 // >_<
        fr d-_-b cq_desc ~> MEM_IORING_CQ_TABLE >_<
        fr d-_-b cq_buf ~> hr_memory_read_u64 cq_desc +_+ 24 // >_<

        jk d-_-b errors ~> 0 >_<
        jk d-_-b i ~> 0 >_<

        ~//~ Submit 250 SQEs wrapping 4 times around the 64-entry queue
        doomscroll i <3 250 {{uwu}}
            jk d-_-b slot ~> i %_% 64 >_<
            jk d-_-b sqe_addr ~> sq_buf +_+ slot *_* 64 >_<
            jk d-_-b cqe_addr ~> cq_buf +_+ slot *_* 32 >_<

            ~//~ Prepare SQE using pre-registered pinned buffer
            hr_memory_write_u32 sqe_addr / IORING_OP_WRITE // >_<
            hr_memory_write_u32 sqe_addr +_+ 4 / 0 // >_<
            hr_memory_write_u32 sqe_addr +_+ 8 / 1 // >_< ~//~ fd = 1 (file)
            hr_memory_write_u32 sqe_addr +_+ 12 / buf_id // >_< ~//~ registered buf
            hr_memory_write_u64 sqe_addr +_+ 16 / 0 // >_< ~//~ offset within buf
            hr_memory_write_u64 sqe_addr +_+ 24 / 512 // >_< ~//~ len
            hr_memory_write_u64 sqe_addr +_+ 32 / (i *_* 512) // >_< ~//~ file offset
            hr_memory_write_u64 sqe_addr +_+ 40 / (50000 +_+ i) // >_< ~//~ user_data

            jk d-_-b entered ~> sys_ioring_enter ring_id / 1 / 0 / 0 // >_<
            vibe entered "#,
            "!_=",
            r#" 1 {{uwu}}
                errors ~> errors +_+ 1 >_<
            {{owo}}

            ~//~ Verify CQE
            jk d-_-b cqe_ud ~> hr_memory_read_u64 cqe_addr // >_<
            jk d-_-b cqe_res ~> hr_memory_read_u64 cqe_addr +_+ 8 // >_<
            vibe cqe_ud "#,
            "!_=",
            r#" (50000 +_+ i) {{uwu}}
                errors ~> errors +_+ 1 >_<
            {{owo}}
            vibe cqe_res "#,
            "!_=",
            r#" 512 {{uwu}}
                errors ~> errors +_+ 1 >_<
            {{owo}}

            hr_memory_write_u32 (cq_desc +_+ 12) / (i +_+ 1) // >_<
            i ~> i +_+ 1 >_<
        {{owo}}

        ngl errors >_<
        ngl ioring_buffer_in_flight buf_id // >_<
        "#
        ),
        IORING_PREAMBLE = IORING_PREAMBLE,
        IORING_SOURCE = IORING_SOURCE
    );

    let out = run_hr(&src);
    assert_eq!(out[0], "100", "ring_id is 100");
    assert_eq!(out[1], "1", "registered buf_id is 1");
    assert_eq!(out[2], "0", "250 wrapping SQEs executed with 0 errors");
    assert_eq!(
        out[3], "0",
        "in_flight count returned to 0 after completions"
    );
}

#[test]
fn test_adv_ioring_out_of_bounds_fault_and_safe_unpin_recovery() {
    let src = format!(
        r#"
        {IORING_PREAMBLE}
        {IORING_SOURCE}

        ioring_init // >_<
        jk d-_-b ring_id ~> sys_ioring_setup 64 / 0 // >_<

        ~//~ Register pinned buffer of size 1024 bytes
        jk d-_-b buf_id ~> ioring_register_buffer 1 / 5242880 / 1024 // >_<

        fr d-_-b sq_desc ~> MEM_IORING_SQ_TABLE >_<
        fr d-_-b sq_buf ~> hr_memory_read_u64 sq_desc +_+ 24 // >_<
        fr d-_-b cq_desc ~> MEM_IORING_CQ_TABLE >_<
        fr d-_-b cq_buf ~> hr_memory_read_u64 cq_desc +_+ 24 // >_<

        ~//~ Submit Adversarial SQE: addr = 800, len = 500 (800 + 500 = 1300 > 1024!)
        hr_memory_write_u32 sq_buf / IORING_OP_WRITE // >_<
        hr_memory_write_u32 sq_buf +_+ 8 / 1 // >_<
        hr_memory_write_u32 sq_buf +_+ 12 / buf_id // >_<
        hr_memory_write_u64 sq_buf +_+ 16 / 800 // >_<
        hr_memory_write_u64 sq_buf +_+ 24 / 500 // >_<
        hr_memory_write_u64 sq_buf +_+ 40 / 99999 // >_<

        jk d-_-b sub ~> sys_ioring_enter ring_id / 1 / 0 / 0 // >_<
        ngl sub >_<

        ~//~ Check CQE result: must be -14 (EFAULT)
        jk d-_-b cqe_ud ~> hr_memory_read_u64 cq_buf // >_<
        jk d-_-b cqe_res ~> hr_memory_read_u64 cq_buf +_+ 8 // >_<
        ngl cqe_ud >_<
        ngl cqe_res >_<

        ~//~ CRITICAL INVARIANT: Buffer must be unpinned despite failure! in_flight must be 0!
        ngl ioring_buffer_in_flight buf_id // >_<
        "#
    );

    let out = run_hr(&src);
    assert_eq!(out[0], "1", "1 SQE processed");
    assert_eq!(out[1], "99999", "CQE user_data matches 99999");
    assert_eq!(out[2], "-14", "CQE result is -14 (EFAULT)");
    assert_eq!(
        out[3], "0",
        "in_flight count safely recovered to 0 (no pin leak)"
    );
}
