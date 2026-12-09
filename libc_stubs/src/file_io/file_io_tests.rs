//! Unit tests for `libc_stubs::file_io`, VFiles, pipes, stat, and hardware-seeded CSPRNG.

use super::*;

#[test]
fn test_sys_open_helper_null_path() {
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        let ret = sys_open_helper(core::ptr::null());
        assert_eq!(ret, -1, "NULL pathname must return -1");
        assert_eq!(
            *crate::__errno_location(),
            ENOENT,
            "errno must be ENOENT for NULL path"
        );
    }
}

#[test]
fn test_sys_open_helper_real_exfat_file_read() {
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        let mock_content = b"<!DOCTYPE html><html><head><title>Acid2 Test</title></head><body><h1>Canonical Acid2</h1><div class=\"face\"></div></body></html>";
        crate::test_mocks::set_mock_exfat_file(b"acid2.html", mock_content);

        let path = b"/disk/acid2.html\0";
        let fd = sys_open_helper(path.as_ptr());
        assert!(
            (VFILE_FD_BASE..VFILE_FD_BASE + 32).contains(&fd),
            "FD must be a valid VFile FD"
        );

        let mut buf = [0u8; 64];
        let n1 = read(fd, buf.as_mut_ptr(), 64);
        assert_eq!(n1, 64, "First read must return 64 bytes");
        assert_eq!(&buf[..64], &mock_content[..64]);

        let rem_expected = mock_content.len() - 64;
        let n2 = read(fd, buf.as_mut_ptr(), 64);
        assert_eq!(
            n2 as usize, rem_expected,
            "Second read must return remaining {} bytes",
            rem_expected
        );
        assert_eq!(&buf[..n2 as usize], &mock_content[64..]);

        // Subsequent read must return 0 (EOF)
        let n3 = read(fd, buf.as_mut_ptr(), 64);
        assert_eq!(n3, 0, "Reading past EOF must return 0");

        // Close the file
        let close_ret = close(fd);
        assert_eq!(close_ret, 0, "close() must succeed");

        // Reading closed FD must return -1
        let n4 = read(fd, buf.as_mut_ptr(), 64);
        assert_eq!(n4, -1, "Reading closed FD must return -1");

        crate::test_mocks::clear_mock_exfat_file();
    }
}

#[test]
fn test_sys_open_helper_non_existent_file() {
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        crate::test_mocks::set_mock_exfat_file(b"present.html", b"some content");

        let path_missing = b"/disk/missing_file_123.html\0";
        let fd = sys_open_helper(path_missing.as_ptr());
        // sys_open_helper should handle missing files safely without crash
        if (VFILE_FD_BASE..VFILE_FD_BASE + 32).contains(&fd) {
            // If in-memory fallback was created, len must be 0
            let mut buf = [0u8; 64];
            let n = read(fd, buf.as_mut_ptr(), 64);
            assert_eq!(
                n, 0,
                "Reading non-existent in-memory file must return 0 (EOF)"
            );
            close(fd);
        } else {
            assert_eq!(
                fd, -1,
                "Missing file should return error if not in fallback"
            );
        }

        crate::test_mocks::clear_mock_exfat_file();
    }
}

#[test]
fn test_sys_open_helper_rand_substring_not_hijacked() {
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        // Paths containing "rand" substring (e.g. brand.png, standard.css, rand.html) must NOT be hijacked to fd 999
        let non_hijacked_paths = [
            c"/disk/brand.png".as_ptr().cast::<u8>(),
            c"standard.css".as_ptr().cast::<u8>(),
            c"rand.html".as_ptr().cast::<u8>(),
            c"/rand.html".as_ptr().cast::<u8>(),
            c"/disk/rand.html".as_ptr().cast::<u8>(),
            c"brand.html".as_ptr().cast::<u8>(),
            c"/standard.css".as_ptr().cast::<u8>(),
            c"rand".as_ptr().cast::<u8>(),
            c"random.txt".as_ptr().cast::<u8>(),
            c"/disk/brand_new.js".as_ptr().cast::<u8>(),
            c"/usr/share/grand.ttf".as_ptr().cast::<u8>(),
            c"/dev/urandom/extra".as_ptr().cast::<u8>(),
            c"/dev/random_extra".as_ptr().cast::<u8>(),
            c"/dev/urandom2".as_ptr().cast::<u8>(),
        ];

        for &p in &non_hijacked_paths {
            let fd = sys_open_helper(p);
            assert_ne!(
                fd,
                999,
                "Path must NOT be hijacked to fd 999: {:?}",
                core::ffi::CStr::from_ptr(p as *const i8)
            );
            if (VFILE_FD_BASE..VFILE_FD_BASE + 32).contains(&fd) {
                close(fd);
            }
        }

        // Exact device paths must route to fd 999
        let exact_random_paths = [
            c"/dev/urandom".as_ptr().cast::<u8>(),
            c"/dev/random".as_ptr().cast::<u8>(),
            c"dev/urandom".as_ptr().cast::<u8>(),
            c"dev/random".as_ptr().cast::<u8>(),
        ];
        for &p in &exact_random_paths {
            let fd = sys_open_helper(p);
            assert_eq!(
                fd,
                999,
                "Exact random device path must return fd 999: {:?}",
                core::ffi::CStr::from_ptr(p as *const i8)
            );
        }
    }
}

#[test]
fn test_sys_open_helper_unhandled_virtual_paths_return_enoent() {
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        crate::test_mocks::clear_mock_exfat_file();
        crate::test_mocks::set_mock_exfat_file(b"enabled", b"enabled_content");

        // Unmatched virtual paths must return -1 with ENOENT and NEVER touch ExFAT
        let unhandled_paths = [
            c"/sys/kernel/mm/transparent_hugepage/unknown_setting"
                .as_ptr()
                .cast::<u8>(),
            c"/sys/devices/system/cpu".as_ptr().cast::<u8>(),
            c"/proc/unknown_entry".as_ptr().cast::<u8>(),
            c"/proc/1/stat".as_ptr().cast::<u8>(),
            c"/proc/999/status".as_ptr().cast::<u8>(),
            c"/dev/unknown_device".as_ptr().cast::<u8>(),
            c"/dev/zero".as_ptr().cast::<u8>(),
            c"/dev/tty".as_ptr().cast::<u8>(),
        ];

        for &p in &unhandled_paths {
            let fd = sys_open_helper(p);
            assert_eq!(
                fd,
                -1,
                "Unhandled virtual path must return -1: {:?}",
                core::ffi::CStr::from_ptr(p as *const i8)
            );
            assert_eq!(
                *crate::__errno_location(),
                ENOENT,
                "Unhandled virtual path must set errno to ENOENT"
            );
        }

        assert_eq!(
            core::ptr::read(&raw const crate::test_mocks::MOCK_EXFAT_FIND_COUNT),
            0,
            "ExFAT must NEVER be queried for virtual /proc/, /sys/, or /dev/ paths"
        );

        // Matched virtual paths must return valid VFile FDs and ALSO never touch ExFAT
        let matched_virtual_paths = [
            c"/proc/cpuinfo".as_ptr().cast::<u8>(),
            c"/proc/meminfo".as_ptr().cast::<u8>(),
            c"/proc/self/cgroup".as_ptr().cast::<u8>(),
            c"/proc/self/mountinfo".as_ptr().cast::<u8>(),
            c"/proc/sys/vm/overcommit_memory".as_ptr().cast::<u8>(),
            c"/sys/kernel/mm/transparent_hugepage/enabled"
                .as_ptr()
                .cast::<u8>(),
            c"/sys/kernel/mm/transparent_hugepage/defrag"
                .as_ptr()
                .cast::<u8>(),
            c"/dev/null".as_ptr().cast::<u8>(),
        ];
        for &p in &matched_virtual_paths {
            let fd = sys_open_helper(p);
            assert!(
                (VFILE_FD_BASE..VFILE_FD_BASE + 32).contains(&fd),
                "Matched virtual path must return VFile FD"
            );
            close(fd);
        }

        assert_eq!(
            core::ptr::read(&raw const crate::test_mocks::MOCK_EXFAT_FIND_COUNT),
            0,
            "ExFAT must NEVER be queried for matched virtual paths"
        );

        // A real ExFAT file path MUST touch ExFAT
        crate::test_mocks::set_mock_exfat_file(b"test_exfat.txt", b"hello exfat");
        let fd_exfat = sys_open_helper(c"/disk/test_exfat.txt".as_ptr().cast::<u8>());
        assert!(is_vfile_fd(fd_exfat));
        assert!(
            crate::test_mocks::MOCK_EXFAT_FIND_COUNT > 0,
            "ExFAT MUST be queried for physical disk paths"
        );
        close(fd_exfat);

        crate::test_mocks::clear_mock_exfat_file();
    }
}

#[test]
fn test_vfile_exhaustion_and_recycling() {
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        let mut opened_fds = [0i32; MAX_VFILES];
        let mut count = 0;

        // Fill all available VFile slots
        for i in 0..MAX_VFILES {
            let name = alloc::format!("/tmp/test_alloc_{}.tmp\0", i);
            let fd = sys_open_helper(name.as_ptr());
            if is_vfile_fd(fd) {
                opened_fds[count] = fd;
                count += 1;
            }
        }

        // If all MAX_VFILES are filled, next must fail with ENOENT
        if count == MAX_VFILES {
            let fd_over = sys_open_helper(c"/tmp/over_limit.tmp".as_ptr().cast::<u8>());
            assert_eq!(fd_over, -1, "Opening beyond capacity must return -1");
            assert_eq!(*crate::__errno_location(), ENOENT, "errno must be ENOENT");

            // Close one slot
            let to_close = opened_fds[0];
            assert_eq!(close(to_close), 0);

            // Reopen should now succeed in the freed slot
            let fd_reopen = sys_open_helper(c"/tmp/reopen.tmp".as_ptr().cast::<u8>());
            assert_eq!(fd_reopen, to_close, "Freed slot must be recycled");
            assert_eq!(close(fd_reopen), 0);
            opened_fds[0] = 0;
        }

        // Clean up remaining opened files
        for &fd in &opened_fds {
            if is_vfile_fd(fd) {
                close(fd);
            }
        }
    }
}

#[test]
fn test_vfile_bitmask_o1_slot_allocation_and_release() {
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        for vf in crate::static_mut(&raw mut VFILES).iter_mut() {
            if vf.active && vf.owned && !vf.data.is_null() {
                crate::memory::free(vf.data);
            }
            *vf = EMPTY_VFILE;
        }
        VFILE_ACTIVE_MASK = [0; VFILE_MASK_WORDS];

        assert_eq!(find_free_vfile_slot(), Some(0));

        // Fill word 0 (slots 0..64)
        for i in 0..64 {
            set_vfile_slot_active(i, true);
        }
        assert_eq!(VFILE_ACTIVE_MASK[0], u64::MAX);
        assert_eq!(VFILE_ACTIVE_MASK[1], 0);
        assert_eq!(
            find_free_vfile_slot(),
            Some(64),
            "When word 0 is full, find_free_vfile_slot must select slot 64 in word 1"
        );

        set_vfile_slot_active(64, true);
        assert_eq!(VFILE_ACTIVE_MASK[1], 1);
        assert_eq!(find_free_vfile_slot(), Some(65));

        // Release a middle slot in word 0 and verify O(1) trailing_zeros jump
        set_vfile_slot_active(37, false);
        assert_eq!(find_free_vfile_slot(), Some(37));

        // Re-occupy slot 37 and verify self-healing if a caller mutates VFILES directly
        set_vfile_slot_active(37, true);
        VFILE_ACTIVE_MASK[0] &= !(1u64 << 19); // stale 0 bit while VFILES[19].active is true
        assert_eq!(find_free_vfile_slot(), Some(65));
        assert_ne!(
            VFILE_ACTIVE_MASK[0] & (1u64 << 19),
            0,
            "find_free_vfile_slot must heal stale 0 bit in VFILE_ACTIVE_MASK"
        );

        // Clean up all slots
        for vf in crate::static_mut(&raw mut VFILES).iter_mut() {
            *vf = EMPTY_VFILE;
        }
        VFILE_ACTIVE_MASK = [0; VFILE_MASK_WORDS];
    }
}

#[test]
fn test_fill_prng_bytes_word_chunks_and_tail() {
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        let mut seed_state = [0u8; CSPRNG_BLOCK_LEN];
        for (i, b) in seed_state.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(17).wrapping_add(0x3C);
        }
        CSPRNG_STATE = seed_state;

        let mut buf = [0xAAu8; 64];
        fill_prng_bytes(buf.as_mut_ptr(), 51);

        let (blk0, s1) = csprng_sha256_block(&seed_state, 0);
        let (blk1, s2) = csprng_sha256_block(&s1, 1);

        assert_ne!(
            s1, seed_state,
            "CSPRNG must ratchet full 32-byte CSPRNG_STATE after block 0"
        );
        assert_ne!(
            s2, s1,
            "CSPRNG must ratchet full 32-byte CSPRNG_STATE after block 1"
        );
        assert_ne!(
            &s1[8..32],
            &seed_state[8..32],
            "Upper 192 bits of 256-bit CSPRNG_STATE must ratchet"
        );
        assert_ne!(
            &s1[8..32],
            &[0u8; 24],
            "Upper 192 bits of 256-bit CSPRNG_STATE must not be zero-truncated"
        );
        assert_ne!(
            &s2[8..32],
            &s1[8..32],
            "Upper 192 bits of 256-bit CSPRNG_STATE must ratchet across consecutive blocks"
        );
        assert_eq!(
            core::ptr::read(&raw const CSPRNG_STATE), s2,
            "51-byte fill must ratchet CSPRNG_STATE twice (32-byte block 0 + 19-byte tail of block 1)"
        );
        assert_eq!(&buf[0..32], &blk0[..]);
        assert_eq!(&buf[32..51], &blk1[0..19]);
        assert_eq!(
            &buf[51..64],
            &[0xAAu8; 13],
            "Bytes past count must not be overwritten"
        );

        // Verify mix_csprng_entropy updates all 32 bytes of CSPRNG_STATE and increments CSPRNG_RESEED_COUNTER
        let before_reseed_state = CSPRNG_STATE;
        let before_reseed_cnt = CSPRNG_RESEED_COUNTER;
        mix_csprng_entropy(b"test-entropy");
        assert_eq!(
            core::ptr::read(&raw const CSPRNG_RESEED_COUNTER),
            before_reseed_cnt.wrapping_add(1)
        );
        assert_ne!(
            core::ptr::read(&raw const CSPRNG_STATE),
            before_reseed_state,
            "mix_csprng_entropy must mix entropy into CSPRNG_STATE"
        );
        assert_ne!(
            &CSPRNG_STATE[8..32],
            &before_reseed_state[8..32],
            "mix_csprng_entropy must mix entropy into all 32 bytes of CSPRNG_STATE"
        );

        // Consecutive 32-byte fills (both starting at blk=0) must produce distinct outputs
        let mut call1 = [0u8; 32];
        let mut call2 = [0u8; 32];
        fill_prng_bytes(call1.as_mut_ptr(), 32);
        fill_prng_bytes(call2.as_mut_ptr(), 32);
        assert_ne!(
            call1, call2,
            "Consecutive 32-byte CSPRNG fills must not repeat output blocks"
        );

        // Low-bit entropy check: 64 consecutive 8-byte words must NOT alternate LSB every step
        let mut words_buf = [0u8; 512];
        fill_prng_bytes(words_buf.as_mut_ptr(), words_buf.len());
        let mut same_adjacent_lsb = 0usize;
        for i in 0..63 {
            let lsb_cur = words_buf[i * 8] & 1;
            let lsb_next = words_buf[(i + 1) * 8] & 1;
            if lsb_cur == lsb_next {
                same_adjacent_lsb += 1;
            }
        }
        assert!(
            same_adjacent_lsb > 10 && same_adjacent_lsb < 53,
            "SHA-256 CSPRNG LSB must not exhibit period-2 LCG alternation (same_adjacent_lsb={})",
            same_adjacent_lsb
        );

        // Verify getrandom and read(999, ...) produce identical SHA-256 CSPRNG output
        CSPRNG_STATE = seed_state;
        let mut gr_buf = [0u8; 51];
        assert_eq!(getrandom(gr_buf.as_mut_ptr(), 51, 0), 51);
        assert_eq!(&gr_buf[..], &buf[0..51]);
        assert_eq!(core::ptr::read(&raw const CSPRNG_STATE), s2);

        CSPRNG_STATE = seed_state;
        let mut rd_buf = [0u8; 51];
        assert_eq!(read(999, rd_buf.as_mut_ptr(), 51), 51);
        assert_eq!(&rd_buf[..], &buf[0..51]);
        assert_eq!(core::ptr::read(&raw const CSPRNG_STATE), s2);
    }
}

#[test]
fn test_vfile_fopen_fwrite_rewind_fread_feof_and_stat_variants() {
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        EXFAT_MOUNTED = false;
        let exfat_payload = b"ExFAT stat and open payload";
        crate::test_mocks::set_mock_exfat_file(b"stat_check.txt", exfat_payload);

        let mut stat_buf = [0u8; 144];
        assert_eq!(
            fstatat64(
                -100,
                c"/disk/stat_check.txt".as_ptr().cast::<u8>(),
                stat_buf.as_mut_ptr(),
                0
            ),
            0
        );
        let fstatat_sz = core::ptr::read_unaligned(stat_buf.as_ptr().add(48) as *const i64);
        assert_eq!(fstatat_sz as usize, exfat_payload.len());

        let mut lstat_buf = [0u8; 144];
        assert_eq!(
            lstat64(
                c"/disk/stat_check.txt".as_ptr().cast::<u8>(),
                lstat_buf.as_mut_ptr()
            ),
            0
        );
        let lstat_sz = core::ptr::read_unaligned(lstat_buf.as_ptr().add(48) as *const i64);
        assert_eq!(lstat_sz as usize, exfat_payload.len());

        EXFAT_MOUNTED = false;
        let fd_exfat = sys_open_helper(c"/disk/stat_check.txt".as_ptr().cast::<u8>());
        assert!(is_vfile_fd(fd_exfat));
        assert!(EXFAT_MOUNTED);
        assert_eq!(close(fd_exfat), 0);
        crate::test_mocks::clear_mock_exfat_file();

        let stream = fopen(
            c"/tmp/vfile_stream_roundtrip.bin".as_ptr().cast::<u8>(),
            c"w+b".as_ptr().cast::<u8>(),
        );
        assert!(!stream.is_null());
        assert_eq!(feof(stream), 1);

        let payload = b"HROS-STREAM-TEST";
        let items_written = fwrite(payload.as_ptr(), 4, 4, stream);
        assert_eq!(items_written, 4);
        assert_eq!(ftell(stream), 16);
        assert_eq!(feof(stream), 1);

        rewind(stream);
        assert_eq!(ftell(stream), 0);
        assert_eq!(feof(stream), 0);

        let mut out = [0u8; 16];
        let r1 = fread(out.as_mut_ptr(), 2, 4, stream);
        assert_eq!(r1, 4);
        assert_eq!(feof(stream), 0);

        let r2 = fread(out.as_mut_ptr().add(8), 2, 4, stream);
        assert_eq!(r2, 4);
        assert_eq!(feof(stream), 1);
        assert_eq!(&out, payload);

        assert_eq!(fclose(stream), 0);
    }
}

#[test]
fn test_posix_pipe_ring_buffer_and_dup2_byte_stream() {
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        let mut fds = [0i32; 2];
        assert_eq!(pipe(fds.as_mut_ptr()), 0);
        assert!((116..=199).contains(&fds[0]));
        assert!((116..=199).contains(&fds[1]));
        assert!(!waker_is_readable(fds[0]));

        let payload = b"hello kernel pipe";
        assert_eq!(write(fds[1], payload.as_ptr(), payload.len()), 17);
        assert!(waker_is_readable(fds[0]));

        assert_eq!(dup2(fds[0], 42), 42);
        let mut buf = [0u8; 32];
        let n = read(42, buf.as_mut_ptr(), 17);
        assert_eq!(n, 17);
        assert_eq!(&buf[..17], payload);
        assert!(!waker_is_readable(fds[0]));

        assert_eq!(close(fds[1]), 0);
        assert_eq!(read(42, buf.as_mut_ptr(), 17), 0);
        assert_eq!(close(42), 0);
        assert_eq!(close(fds[0]), 0);

        let vfd = open(
            c"/tmp/dup_vfile_test.txt".as_ptr().cast::<u8>(),
            O_CREAT | 2,
        );
        assert!(is_vfile_fd(vfd));
        let vmsg = b"dup-vfile-content";
        assert_eq!(write(vfd, vmsg.as_ptr(), vmsg.len()), vmsg.len() as isize);
        let dup_vfd = dup(vfd);
        assert!(dup_vfd >= 200);
        assert_eq!(lseek(dup_vfd, 0, 0), 0);
        let mut vbuf = [0u8; 32];
        assert_eq!(
            read(dup_vfd, vbuf.as_mut_ptr(), vmsg.len()),
            vmsg.len() as isize
        );
        assert_eq!(&vbuf[..vmsg.len()], vmsg);
        assert_eq!(close(vfd), 0);
        assert_eq!(close(dup_vfd), 0);

        let mut status_buf = [0u8; 4096];
        assert!(crate::kernel_proc::handle_kernel_api_path(
            b"/api/kernel/pipe?op=open&slot=2",
            &mut status_buf
        )
        .is_some());
        assert!(crate::kernel_proc::handle_kernel_api_path(
            b"/api/kernel/pipe?op=write&slot=2&len=999&data=",
            &mut status_buf
        )
        .is_some());
        let mut peek_buf = [0u8; 16];
        assert_eq!(pipe_slot_peek_bytes(2, &mut peek_buf), 0);
        assert!(crate::kernel_proc::handle_kernel_api_path(
            b"/api/kernel/pipe?op=write&slot=2&len=11&data=68656c6c6f20776f726c64",
            &mut status_buf
        )
        .is_some());
        let slot2_slice = core::slice::from_raw_parts(pipe_buffer_base(2), 11);
        assert_eq!(slot2_slice, b"hello world");
        assert_eq!(pipe_slot_peek_bytes(2, &mut peek_buf), 11);
        assert_eq!(&peek_buf[..11], b"hello world");
        let read_json_len = crate::kernel_proc::handle_kernel_api_path(
            b"/api/kernel/pipe?op=read&slot=2&len=11",
            &mut status_buf,
        )
        .expect("pipe read json");
        let read_json_str = core::str::from_utf8(&status_buf[..read_json_len]).unwrap();
        assert!(read_json_str.contains("\"pipe_read_slot\":2"));
        assert!(read_json_str.contains("\"pipe_read_len\":11"));
        assert!(read_json_str.contains("\"pipe_read_hex\":\"68656c6c6f20776f726c64\""));
        assert_eq!(pipe_slot_peek_bytes(2, &mut peek_buf), 0);
        assert!(crate::kernel_proc::handle_kernel_api_path(
            b"/api/kernel/pipe?op=close&slot=2",
            &mut status_buf
        )
        .is_some());

        let mut m_fds = [0i32; 2];
        assert_eq!(pipe(m_fds.as_mut_ptr()), 0);
        let mut large_in = [0u8; 1024];
        for (i, b) in large_in.iter_mut().enumerate() {
            *b = (i & 0xff) as u8;
        }
        let mut large_out = [0u8; 1024];
        let rfd = m_fds[0];
        let wfd = m_fds[1];
        let reader_ready = core::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|s| {
            let ready_ref = &reader_ready;
            let reader = s.spawn(move || {
                ready_ref.store(true, core::sync::atomic::Ordering::Release);
                let mut total_read = 0usize;
                for _ in 0..200_000 {
                    if total_read >= large_out.len() {
                        break;
                    }
                    let n = read(
                        rfd,
                        large_out.as_mut_ptr().add(total_read),
                        large_out.len() - total_read,
                    );
                    if n > 0 {
                        total_read += n as usize;
                    } else {
                        std::thread::yield_now();
                    }
                }
                (total_read, large_out)
            });
            while !reader_ready.load(core::sync::atomic::Ordering::Acquire) {
                std::thread::yield_now();
            }
            let total_written = write(wfd, large_in.as_ptr(), large_in.len());
            assert_eq!(total_written, large_in.len() as isize);
            let (total_read, out_bytes) = reader.join().unwrap();
            assert_eq!(total_read, large_in.len());
            assert_eq!(&out_bytes[..], &large_in[..]);
        });
        assert_eq!(close(wfd), 0);
        assert_eq!(close(rfd), 0);

        assert!(crate::kernel_proc::handle_kernel_api_path(
            b"/api/kernel/pipe?op=open&slot=3",
            &mut status_buf
        )
        .is_some());
        assert!(count_active_pipes() >= 1);
        assert!(crate::kernel_proc::handle_kernel_api_path(
            b"/api/kernel/pipe?op=write&slot=3&len=12",
            &mut status_buf
        )
        .is_some());
        assert!(crate::kernel_proc::handle_kernel_api_path(
            b"/api/kernel/pipe?op=read&slot=3&len=12",
            &mut status_buf
        )
        .is_some());
        assert!(crate::kernel_proc::handle_kernel_api_path(
            b"/api/kernel/pipe?op=close&slot=3",
            &mut status_buf
        )
        .is_some());
    }
}

#[test]
fn test_boot_csprng_hardware_auto_seeding_and_ftruncate_dup2_resolution() {
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        // Compute what deterministic output WOULD have been if INITIAL_CSPRNG_STATE were unseeded
        let (unseeded_blk0, _) = csprng_sha256_block(&INITIAL_CSPRNG_STATE, 0);

        // Simulate fresh boot state: CSPRNG_INITIALIZED = false, CSPRNG_STATE = INITIAL_CSPRNG_STATE
        CSPRNG_STATE = INITIAL_CSPRNG_STATE;
        CSPRNG_INITIALIZED.store(false, core::sync::atomic::Ordering::SeqCst);
        let mut boot_sample_1 = [0u8; 32];
        assert_eq!(getrandom(boot_sample_1.as_mut_ptr(), 32, 0), 32);
        assert!(CSPRNG_INITIALIZED.load(core::sync::atomic::Ordering::SeqCst));
        assert_ne!(
            boot_sample_1, unseeded_blk0,
            "First getrandom() on boot must hardware-seed CSPRNG_STATE via _rdtsc + RDRAND"
        );

        // Simulate a second fresh boot: must differ from both unseeded_blk0 AND boot_sample_1
        CSPRNG_STATE = INITIAL_CSPRNG_STATE;
        CSPRNG_INITIALIZED.store(false, core::sync::atomic::Ordering::SeqCst);
        let mut boot_sample_2 = [0u8; 32];
        let urand_fd = sys_open_helper(c"/dev/urandom".as_ptr().cast::<u8>());
        assert_eq!(urand_fd, 999);
        assert_eq!(read(urand_fd, boot_sample_2.as_mut_ptr(), 32), 32);
        assert_ne!(boot_sample_2, unseeded_blk0);
        assert_ne!(
            boot_sample_2, boot_sample_1,
            "Two simulated fresh boots must never emit identical deterministic /dev/urandom streams"
        );

        // Verify ftruncate resolves dup2-mapped file descriptors via resolve_fd(fd)
        let vfd = open(
            c"/tmp/ftruncate_dup_test.bin".as_ptr().cast::<u8>(),
            O_CREAT | 2,
        );
        assert!(is_vfile_fd(vfd));
        let initial = b"0123456789ABCDEF";
        assert_eq!(write(vfd, initial.as_ptr(), initial.len()), 16);
        let dup_fd = dup(vfd);
        assert!(dup_fd >= 200);
        assert_eq!(ftruncate(dup_fd, 6), 0);
        assert_eq!(lseek(vfd, 0, 0), 0);
        let mut rbuf = [0u8; 16];
        assert_eq!(read(vfd, rbuf.as_mut_ptr(), rbuf.len()), 6);
        assert_eq!(&rbuf[..6], b"012345");
        assert_eq!(close(dup_fd), 0);
        assert_eq!(close(vfd), 0);
    }
}

#[test]
fn test_gate_r_zero_len_posix_semantics_and_dangling_ptr_preservation() {
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        let dangling_mut: *mut u8 = core::ptr::NonNull::<u8>::dangling().as_ptr();
        let dangling_const: *const u8 = dangling_mut;

        assert_eq!(write(1, core::ptr::null(), 0), 0);
        assert_eq!(write(1, dangling_const, 0), 0);
        assert_eq!(crate::process::syscall(1, 1, 0, 0, 0, 0, 0), 0);
        assert_eq!(crate::process::syscall(0, 0, 0, 0, 0, 0, 0), 0);

        // eventfd waker_write(0) must not signal, waker_read(0) must not drain pending counter
        let efd = eventfd(0, 0);
        assert_eq!(waker_write(efd, dangling_const, 0), 0);
        assert!(!waker_is_readable(efd));
        let one_u64 = 7u64.to_le_bytes();
        assert_eq!(waker_write(efd, one_u64.as_ptr(), 8), 8);
        assert!(waker_is_readable(efd));
        assert_eq!(waker_read(efd, dangling_mut, 0), 0);
        assert!(
            waker_is_readable(efd),
            "0-byte waker_read must preserve pending eventfd counter"
        );
        let mut efd_out = [0u8; 8];
        assert_eq!(waker_read(efd, efd_out.as_mut_ptr(), 8), 8);
        assert_eq!(close(efd), 0);

        // AF_UNIX 0-byte read must NOT dequeue/destroy queued stream message
        let mut sv = [0i32; 2];
        assert_eq!(crate::net::socketpair(1, 1, 0, sv.as_mut_ptr()), 0);
        assert_eq!(write(sv[0], b"stream-msg".as_ptr(), 10), 10);
        assert_eq!(read(sv[1], dangling_mut, 0), 0);
        let mut ubuf = [0u8; 16];
        assert_eq!(read(sv[1], ubuf.as_mut_ptr(), 10), 10);
        assert_eq!(&ubuf[..10], b"stream-msg");

        // recvfrom & accept4 with *addrlen == 0 and NonNull::dangling() must succeed
        assert_eq!(write(sv[0], b"ping".as_ptr(), 4), 4);
        let mut zero_len: u32 = 0;
        assert_eq!(
            crate::net::recvfrom(sv[1], ubuf.as_mut_ptr(), 4, 0, dangling_mut, &mut zero_len),
            4
        );
        assert_eq!(&ubuf[..4], b"ping");
        assert_eq!(close(sv[0]), 0);
        assert_eq!(close(sv[1]), 0);

        let listener = crate::net::socket(2, 1 | crate::net::SOCK_NONBLOCK, 0);
        let bind_sa: [u8; 16] = [2, 0, 0x49, 0x10, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(crate::net::bind(listener, bind_sa.as_ptr(), 16), 0);
        assert_eq!(crate::net::listen(listener, 4), 0);
        let client = crate::net::socket(2, 1, 0);
        assert_eq!(crate::net::connect(client, bind_sa.as_ptr(), 16), 0);
        let mut accept_len: u32 = 0;
        let accepted = crate::net::accept4(listener, dangling_mut, &mut accept_len, 0);
        assert!(accepted >= 100);
        assert_eq!(accept_len, 16);
        crate::test_mocks::MOCK_TCP_PAYLOAD_SENDS = 0;
        assert_eq!(crate::net::kernel_tcp_send(accepted, dangling_const, 0), 0);
        assert_eq!(
            core::ptr::read(&raw const crate::test_mocks::MOCK_TCP_PAYLOAD_SENDS),
            0
        );
        assert_eq!(crate::net::kernel_tcp_recv(accepted, dangling_mut, 0), 0);
        let mut sname_len: u32 = 0;
        assert_eq!(
            crate::net::getsockname(accepted, dangling_mut, &mut sname_len),
            0
        );
        assert_eq!(
            crate::net::getpeername(accepted, dangling_mut, &mut (0u32)),
            0
        );
        assert_eq!(
            crate::net::getsockopt(accepted, 1, 4, dangling_mut, &mut (0u32)),
            0
        );
        assert_eq!(
            crate::net::setsockopt(accepted, 1, 20, dangling_const, 0),
            0
        );
        assert_eq!(close(accepted), 0);
        assert_eq!(close(client), 0);
        assert_eq!(close(listener), 0);
    }
}

#[test]
fn test_gate_r_direct_c_abi_efault_pointer_validation() {
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        let vfd = open(c"/tmp/efault_probe.bin".as_ptr().cast::<u8>(), O_CREAT | 2);
        assert!(is_vfile_fd(vfd));
        assert_eq!(write(vfd, b"abcdef".as_ptr(), 6), 6);
        assert_eq!(lseek(vfd, 0, 0), 0);

        *crate::__errno_location() = 0;
        assert_eq!(read(vfd, 0x100 as *mut u8, 16), -1);
        assert_eq!(*crate::__errno_location(), EFAULT);

        *crate::__errno_location() = 0;
        assert_eq!(write(1, 0x100 as *const u8, 16), -1);
        assert_eq!(*crate::__errno_location(), EFAULT);

        *crate::__errno_location() = 0;
        assert_eq!(pread64(vfd, 0x100 as *mut u8, 4, 0), -1);
        assert_eq!(*crate::__errno_location(), EFAULT);

        *crate::__errno_location() = 0;
        assert_eq!(pwrite64(vfd, 0x100 as *const u8, 4, 0), -1);
        assert_eq!(*crate::__errno_location(), EFAULT);

        *crate::__errno_location() = 0;
        assert_eq!(pipe(0x100 as *mut i32), -1);
        assert_eq!(*crate::__errno_location(), EFAULT);

        *crate::__errno_location() = 0;
        assert_eq!(open(0x100 as *const u8, 0), -1);
        assert_eq!(*crate::__errno_location(), EFAULT);

        let bad_iov = Iovec {
            iov_base: 0x100 as *const u8,
            iov_len: 8,
        };
        *crate::__errno_location() = 0;
        assert_eq!(readv(vfd, &bad_iov, 1), -1);
        assert_eq!(*crate::__errno_location(), EFAULT);
        *crate::__errno_location() = 0;
        assert_eq!(writev(vfd, &bad_iov, 1), -1);
        assert_eq!(*crate::__errno_location(), EFAULT);
        assert_eq!(close(vfd), 0);
        assert_socket_msg_and_opt_efaults(&bad_iov);
    }
}

unsafe fn assert_socket_msg_and_opt_efaults(bad_iov: &Iovec) {
    #[repr(C)]
    struct RawMsgHdr {
        msg_name: *mut u8,
        msg_namelen: u32,
        _pad1: u32,
        msg_iov: *const Iovec,
        msg_iovlen: usize,
        msg_control: *mut u8,
        msg_controllen: usize,
        msg_flags: i32,
        _pad2: i32,
    }

    let mut sv = [0i32; 2];
    assert_eq!(crate::net::socketpair(1, 1, 0, sv.as_mut_ptr()), 0);
    assert_eq!(write(sv[0], b"keep-me".as_ptr(), 7), 7);
    let mut mhdr = RawMsgHdr {
        msg_name: core::ptr::null_mut(),
        msg_namelen: 0,
        _pad1: 0,
        msg_iov: bad_iov,
        msg_iovlen: 1,
        msg_control: core::ptr::null_mut(),
        msg_controllen: 0,
        msg_flags: 0,
        _pad2: 0,
    };
    *crate::__errno_location() = 0;
    assert_eq!(
        crate::net::recvmsg(sv[1], &mut mhdr as *mut _ as *mut u8, 0),
        -1
    );
    assert_eq!(*crate::__errno_location(), EFAULT);
    *crate::__errno_location() = 0;
    assert_eq!(
        crate::net::sendmsg(sv[0], &mhdr as *const _ as *const u8, 0),
        -1
    );
    assert_eq!(*crate::__errno_location(), EFAULT);
    let mut ok_rx = [0u8; 8];
    assert_eq!(read(sv[1], ok_rx.as_mut_ptr(), 7), 7);
    assert_eq!(&ok_rx[..7], b"keep-me");
    let mut slen: u32 = 16;
    assert_eq!(
        crate::net::getsockname(sv[0], 0x100 as *mut u8, &mut slen),
        -1
    );
    assert_eq!(*crate::__errno_location(), EFAULT);
    assert_eq!(
        crate::net::getpeername(sv[0], 0x100 as *mut u8, &mut slen),
        -1
    );
    assert_eq!(
        crate::net::getsockopt(sv[0], 1, 4, 0x100 as *mut u8, &mut slen),
        -1
    );
    assert_eq!(
        crate::net::setsockopt(sv[0], 1, 20, 0x100 as *const u8, 4),
        -1
    );
    assert_eq!(close(sv[0]), 0);
    assert_eq!(close(sv[1]), 0);
}

#[test]
fn test_r6_fread_fwrite_overflow_vsnprintf_and_realpath_chk_bounds() {
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        let fp = fopen(
            c"/tmp/r6_stdio_test.bin".as_ptr().cast::<u8>(),
            c"w+".as_ptr().cast::<u8>(),
        );
        assert!(!fp.is_null());
        let mut scratch = [0x41u8; 16];
        assert_eq!(fwrite(scratch.as_ptr(), usize::MAX, 2, fp), 0);
        assert_eq!(fread(scratch.as_mut_ptr(), usize::MAX, 2, fp), 0);
        assert_eq!(fclose(fp), 0);

        let mut fmt_buf = [0xCCu8; 96];
        let n = snprintf(
            fmt_buf.as_mut_ptr(),
            fmt_buf.len(),
            c"tag=%s ch=%c d=%d u=%u lx=%lx zu=%zu p=%p %%"
                .as_ptr()
                .cast::<u8>(),
            c"hr".as_ptr(),
            b'Z' as i32,
            -42i32,
            99u32,
            0xdead_beefusize,
            1024usize,
            0x1234usize as *const u8,
        );
        let expected = b"tag=hr ch=Z d=-42 u=99 lx=deadbeef zu=1024 p=0x1234 %";
        assert_eq!(n as usize, expected.len());
        assert_eq!(&fmt_buf[..expected.len()], expected);
        assert_eq!(fmt_buf[expected.len()], 0);

        // __snprintf_chk must reject size > slen when slen != usize::MAX
        let mut chk_buf = [0xAAu8; 16];
        assert_eq!(
            __snprintf_chk(
                chk_buf.as_mut_ptr(),
                64,
                1,
                8,
                c"num=%d".as_ptr().cast::<u8>(),
                7i32,
            ),
            -1
        );

        // __realpath_chk must enforce resolved_len >= len + 1
        assert_eq!(mkdir(c"/tmp/r6_rp_dir".as_ptr().cast::<u8>(), 0o755), 0);
        let mut tiny = [0xEEu8; 16];
        *crate::__errno_location() = 0;
        assert!(
            __realpath_chk(
                c"/tmp/r6_rp_dir".as_ptr().cast::<u8>(),
                tiny.as_mut_ptr(),
                14,
            )
            .is_null(),
            "/tmp/r6_rp_dir (len 14) requires resolved_len >= 15"
        );
        assert_eq!(*crate::__errno_location(), ERANGE);
        assert!(!__realpath_chk(
            c"/tmp/r6_rp_dir".as_ptr().cast::<u8>(),
            tiny.as_mut_ptr(),
            15,
        )
        .is_null());
        assert_eq!(&tiny[..15], b"/tmp/r6_rp_dir\0");
    }
}

#[test]
fn test_r6_concurrent_csprng_spinlock_zero_duplicate_blocks() {
    let _guard = crate::test_mocks::lock_test();
    let mut all_blocks = std::vec![[0u8; 32]; 8 * 64];
    std::thread::scope(|s| {
        for (tid, chunk) in all_blocks.chunks_mut(64).enumerate() {
            s.spawn(move || unsafe {
                for (step, slot) in chunk.iter_mut().enumerate() {
                    if step % 16 == 0 {
                        mix_csprng_entropy(&[tid as u8, step as u8]);
                    }
                    assert_eq!(getrandom(slot.as_mut_ptr(), slot.len(), 0), 32);
                }
            });
        }
    });
    all_blocks.sort_unstable();
    for pair in all_blocks.windows(2) {
        assert_ne!(
            pair[0], pair[1],
            "spinlocked CSPRNG must never emit duplicate 256-bit blocks across 8 racing threads"
        );
    }
}

#[test]
fn test_fopen_urandom_and_epoll_vfile_fd_disjointness() {
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        let epfd = epoll_create1(0);
        assert!(epfd >= 0);
        let vfd = open(
            c"/tmp/fd_disjoint_probe.txt".as_ptr().cast::<u8>(),
            O_CREAT | 2,
        );
        assert!(is_vfile_fd(vfd));
        assert_ne!(epfd, vfd, "epoll FD and VFile FD must never collide");
        assert_eq!(write(vfd, b"abc".as_ptr(), 3), 3);
        assert_eq!(close(vfd), 0);
        // Closing VFile must not destroy the live epoll FD.
        assert!(epoll_is_active(epfd));
        assert_eq!(close(epfd), 0);
        assert!(!epoll_is_active(epfd));

        // fopen("/dev/urandom") must read random bytes and free its FILE* handle on fclose.
        let fp = fopen(
            c"/dev/urandom".as_ptr().cast::<u8>(),
            c"r".as_ptr().cast::<u8>(),
        );
        assert!(!fp.is_null());
        assert_eq!(file_to_fd(fp), URANDOM_FD);
        let mut rnd = [0u8; 32];
        assert_eq!(fread(rnd.as_mut_ptr(), 1, rnd.len(), fp), rnd.len());
        assert!(rnd.iter().any(|&b| b != 0));
        assert_eq!(fclose(fp), 0);
        assert_eq!(file_to_fd(fp), -1);
    }
}
