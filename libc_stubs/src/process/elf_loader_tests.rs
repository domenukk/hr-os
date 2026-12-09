//! Unit tests for ELF64 validation, per-segment W^X mapping, >4 KiB `posix_spawn`, and `ARCH_SET_FS`.

use super::*;
use crate::process::{posix_spawn, waitpid};

const _: () = {
    assert!(PTE_USER_RO < 0);
    assert!(PTE_USER_RW < 0);
    assert!(PTE_USER_RX == 5);
};

fn build_valid_x86_64_elf64() -> [u8; 272] {
    let mut b = [0u8; 272];
    b[0..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1]);
    b[16..20].copy_from_slice(&[2, 0, 62, 0]);
    b[20..24].copy_from_slice(&1u32.to_le_bytes());
    b[24..32].copy_from_slice(&0x400078u64.to_le_bytes());
    b[32..40].copy_from_slice(&160u64.to_le_bytes());
    b[52..58].copy_from_slice(&[64, 0, 56, 0, 2, 0]);
    b[120..142].copy_from_slice(&[
        0x8b, 0x05, 0x12, 0x00, 0x00, 0x00, 0x6b, 0xc0, 0x03, 0x03, 0x05, 0x0d, 0x00, 0x00, 0x00,
        0x89, 0x05, 0x73, 0x0f, 0x00, 0x00, 0xc3,
    ]);
    b[144..148].copy_from_slice(&13u32.to_le_bytes());
    b[148..152].copy_from_slice(&3u32.to_le_bytes());
    let ph0 = 160usize;
    b[ph0..ph0 + 8].copy_from_slice(&[1, 0, 0, 0, 5, 0, 0, 0]);
    b[ph0 + 16..ph0 + 24].copy_from_slice(&0x400000u64.to_le_bytes());
    b[ph0 + 24..ph0 + 32].copy_from_slice(&0x400000u64.to_le_bytes());
    b[ph0 + 32..ph0 + 40].copy_from_slice(&160u64.to_le_bytes());
    b[ph0 + 40..ph0 + 48].copy_from_slice(&0x1000u64.to_le_bytes());
    b[ph0 + 48..ph0 + 56].copy_from_slice(&0x1000u64.to_le_bytes());
    let ph1 = 216usize;
    b[ph1..ph1 + 8].copy_from_slice(&[1, 0, 0, 0, 6, 0, 0, 0]);
    b[ph1 + 16..ph1 + 24].copy_from_slice(&0x401000u64.to_le_bytes());
    b[ph1 + 24..ph1 + 32].copy_from_slice(&0x401000u64.to_le_bytes());
    b[ph1 + 32..ph1 + 40].copy_from_slice(&0u64.to_le_bytes());
    b[ph1 + 40..ph1 + 48].copy_from_slice(&0x1000u64.to_le_bytes());
    b[ph1 + 48..ph1 + 56].copy_from_slice(&0x1000u64.to_le_bytes());
    b
}

#[test]
fn test_elf64_validator_and_posix_spawn_waitpid_lifecycle() {
    let _guard = crate::test_mocks::lock_test();
    let elf = build_valid_x86_64_elf64();
    let info = validate_and_parse_elf64(&elf).expect("valid ELF64 should parse");
    assert_eq!(info.entry_point, 0x400078);
    assert_eq!((info.phnum, info.load_segments), (2, 2));
    assert_eq!((info.min_vaddr, info.max_vaddr), (0x400000, 0x402000));
    let mut bad_magic = elf;
    bad_magic[0] = b'X';
    assert_eq!(validate_and_parse_elf64(&bad_magic), Err(ENOEXEC));
    let mut bad_memsz = elf;
    bad_memsz[200..208].copy_from_slice(&64u64.to_le_bytes());
    assert_eq!(validate_and_parse_elf64(&bad_memsz), Err(ENOEXEC));
    let mut bad_wx = elf;
    bad_wx[164..168].copy_from_slice(&7u32.to_le_bytes());
    assert_eq!(validate_and_parse_elf64(&bad_wx), Err(ENOEXEC));
    unsafe {
        let loaded = load_and_map_elf64_segments(&elf).expect("PT_LOAD mapping must succeed");
        assert!(!loaded.raw_alloc.is_null());
        assert!(!loaded.image_base.is_null());
        assert_eq!((loaded.image_base as usize) & (PAGE_SIZE - 1), 0);
        assert_eq!(loaded.image_size, 0x2000);
        assert_eq!(loaded.mapped_entry, (loaded.image_base as usize) + 0x78);
        assert_eq!(loaded.text_prot, PROT_READ | PROT_EXEC);
        assert_eq!(loaded.data_prot, PROT_READ | PROT_WRITE);
        let bss_slice = core::slice::from_raw_parts(loaded.image_base.add(160), 0x2000 - 160);
        assert!(bss_slice.iter().all(|&b| b == 0));
        assert_eq!(
            core::ptr::read_unaligned(loaded.image_base.add(0x1000) as *const u32),
            0
        );
        assert_eq!(execute_loaded_elf64_entry(&loaded), 42);
        assert_eq!(
            core::ptr::read_unaligned(loaded.image_base.add(0x1000) as *const u32),
            42,
            "Hardware CPU execution must mutate .bss at offset 0x1000 to 42"
        );
        free_elf64_loaded_allocation(loaded.raw_alloc, loaded.image_base, loaded.image_size);

        let mut priv_elf = elf;
        priv_elf[120..142].fill(0x90);
        priv_elf[120..127].copy_from_slice(&[0xfa, 0xb8, 42, 0, 0, 0, 0xc3]);
        let priv_loaded = load_and_map_elf64_segments(&priv_elf)
            .expect("privileged ELF64 PT_LOAD mapping must succeed");
        let trap_rc = execute_loaded_elf64_entry(&priv_loaded);
        assert_eq!(
            trap_rc, -11,
            "Ring 3 (CPL=3) hardware execution must trap privileged `cli` (0xfa) with #GP(0) / -SIGSEGV (-11)"
        );
        free_elf64_loaded_allocation(
            priv_loaded.raw_alloc,
            priv_loaded.image_base,
            priv_loaded.image_size,
        );

        crate::test_mocks::set_mock_exfat_file(b"test_app.elf", &elf);
        let (mut child_pid, np, na) = (0i32, core::ptr::null(), core::ptr::null());
        let app = c"/bin/test_app.elf".as_ptr().cast::<u8>();
        assert_eq!(posix_spawn(&mut child_pid, app, np, np, na, na), 0);
        assert!(child_pid > 0);
        let spawned_slot = (0..MAX_CHILD_PROCS)
            .find(|&i| CHILD_PROC_TABLE[i].active && CHILD_PROC_TABLE[i].pid == child_pid)
            .expect("child process slot must be active");
        assert_ne!(
            CHILD_PROC_TABLE[spawned_slot].thread_handle, 0,
            "posix_spawn must launch an asynchronous pthread_create worker thread"
        );
        let mut status: i32 = -1;
        assert_eq!(waitpid(child_pid, &mut status, 0), child_pid);
        assert_eq!(status, 42 << 8);
        assert_eq!(waitpid(child_pid, &mut status, 0), -1);
        assert_eq!(*crate::__errno_location(), ECHILD);
        crate::test_mocks::set_mock_exfat_file(b"corrupt.elf", b"\x7fELFcorrupt");
        let bad_p = c"/disk/corrupt.elf".as_ptr().cast::<u8>();
        assert_eq!(posix_spawn(&mut child_pid, bad_p, np, np, na, na), ENOEXEC);
        crate::test_mocks::clear_mock_exfat_file();
    }
}

#[test]
fn test_r6_multipage_elf_over_4kib_spawn_wx_plan_and_noncanonical_arch_set_fs() {
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        *crate::__errno_location() = 0;
        let rc = crate::process::syscall(158, 4098, 0x0001_0000_0000_0000usize, 0, 0, 0, 0);
        assert_eq!(rc, -1);
        assert_eq!(*crate::__errno_location(), EINVAL);

        assert_eq!(
            compute_ring3_segment_page_pte_flags(PF_R | PF_W | PF_X),
            Err(EINVAL)
        );
        assert_eq!(
            compute_ring3_segment_page_pte_flags(PF_R | PF_X),
            Ok(PTE_USER_RX)
        );
        assert_eq!(compute_ring3_segment_page_pte_flags(PF_R), Ok(PTE_USER_RO));
        assert_eq!(
            compute_ring3_segment_page_pte_flags(PF_R | PF_W),
            Ok(PTE_USER_RW)
        );

        let mut big_elf = alloc::vec![0u8; 0x4000];
        big_elf[0..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1]);
        big_elf[16..20].copy_from_slice(&[2, 0, 62, 0]);
        big_elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        big_elf[24..32].copy_from_slice(&0x400200u64.to_le_bytes());
        big_elf[32..40].copy_from_slice(&64u64.to_le_bytes());
        big_elf[52..58].copy_from_slice(&[64, 0, 56, 0, 3, 0]);

        let ph0 = 64usize;
        big_elf[ph0..ph0 + 8].copy_from_slice(&[1, 0, 0, 0, 5, 0, 0, 0]);
        big_elf[ph0 + 8..ph0 + 16].copy_from_slice(&0u64.to_le_bytes());
        big_elf[ph0 + 16..ph0 + 24].copy_from_slice(&0x400000u64.to_le_bytes());
        big_elf[ph0 + 24..ph0 + 32].copy_from_slice(&0x400000u64.to_le_bytes());
        big_elf[ph0 + 32..ph0 + 40].copy_from_slice(&0x2000u64.to_le_bytes());
        big_elf[ph0 + 40..ph0 + 48].copy_from_slice(&0x2000u64.to_le_bytes());
        big_elf[ph0 + 48..ph0 + 56].copy_from_slice(&0x1000u64.to_le_bytes());

        let ph1 = 120usize;
        big_elf[ph1..ph1 + 8].copy_from_slice(&[1, 0, 0, 0, 4, 0, 0, 0]);
        big_elf[ph1 + 8..ph1 + 16].copy_from_slice(&0x2000u64.to_le_bytes());
        big_elf[ph1 + 16..ph1 + 24].copy_from_slice(&0x402000u64.to_le_bytes());
        big_elf[ph1 + 24..ph1 + 32].copy_from_slice(&0x402000u64.to_le_bytes());
        big_elf[ph1 + 32..ph1 + 40].copy_from_slice(&0x1000u64.to_le_bytes());
        big_elf[ph1 + 40..ph1 + 48].copy_from_slice(&0x1000u64.to_le_bytes());
        big_elf[ph1 + 48..ph1 + 56].copy_from_slice(&0x1000u64.to_le_bytes());

        let ph2 = 176usize;
        big_elf[ph2..ph2 + 8].copy_from_slice(&[1, 0, 0, 0, 6, 0, 0, 0]);
        big_elf[ph2 + 8..ph2 + 16].copy_from_slice(&0x3000u64.to_le_bytes());
        big_elf[ph2 + 16..ph2 + 24].copy_from_slice(&0x403000u64.to_le_bytes());
        big_elf[ph2 + 24..ph2 + 32].copy_from_slice(&0x403000u64.to_le_bytes());
        big_elf[ph2 + 32..ph2 + 40].copy_from_slice(&0x1000u64.to_le_bytes());
        big_elf[ph2 + 40..ph2 + 48].copy_from_slice(&0x1000u64.to_le_bytes());
        big_elf[ph2 + 48..ph2 + 56].copy_from_slice(&0x1000u64.to_le_bytes());

        big_elf[0x200..0x205].copy_from_slice(&[0xe9, 0xfb, 0x0d, 0x00, 0x00]);
        big_elf[0x1000..0x100d].copy_from_slice(&[
            0x8b, 0x05, 0xfa, 0x0f, 0x00, 0x00, 0x03, 0x05, 0xf4, 0x1f, 0x00, 0x00, 0xc3,
        ]);
        big_elf[0x2000..0x2004].copy_from_slice(&50u32.to_le_bytes());
        big_elf[0x3000..0x3004].copy_from_slice(&27u32.to_le_bytes());

        let staged = load_and_stage_elf64_image(&big_elf).expect("16 KiB ELF must stage");
        let plan = build_ring3_segment_page_plan(&staged).expect("W^X plan must succeed");
        // Non-PIE ET_EXEC maps at its exact ELF `p_vaddr` (`0x400000..0x404000`), never heap `image_base`.
        assert_eq!(
            plan,
            alloc::vec![
                (0x400000, PTE_USER_RX),
                (0x401000, PTE_USER_RX),
                (0x402000, PTE_USER_RO),
                (0x403000, PTE_USER_RW),
            ]
        );
        free_elf64_loaded_allocation(staged.raw_alloc, staged.image_base, staged.image_size);

        let path = c"/tmp/r6_multipage_16k.elf".as_ptr().cast::<u8>();
        let fd = crate::file_io::open(path, 0x242);
        assert!(fd >= 0);
        assert_eq!(
            crate::file_io::write(fd, big_elf.as_ptr(), big_elf.len()),
            big_elf.len() as isize
        );
        assert_eq!(crate::file_io::close(fd), 0);

        let mut child_pid = 0i32;
        assert_eq!(
            posix_spawn(
                &mut child_pid,
                path,
                core::ptr::null(),
                core::ptr::null(),
                core::ptr::null(),
                core::ptr::null(),
            ),
            0
        );
        let mut status = -1i32;
        assert_eq!(waitpid(child_pid, &mut status, 0), child_pid);
        assert_eq!(status, 77 << 8);
        assert_eq!(crate::file_io::unlink(path), 0);
    }
}
