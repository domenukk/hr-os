use super::*;

fn build_r4b_exfat_stack() -> String {
    let er = strip_exfat_src(include_str!("../../boot/src/userspace/fs/exfat_read.hr"));
    let ew = strip_exfat_src(include_str!("../../boot/src/userspace/fs/exfat_write.hr"));
    let ej = strip_exfat_src(include_str!("../../boot/src/userspace/fs/exfat_wal.hr"));
    let el = strip_exfat_src(include_str!("../../boot/src/userspace/fs/exfat_ls.hr"));
    let vs = strip_exfat_src(include_str!("../../boot/src/userspace/fs/vfs.hr"));
    format!(
        "og d-_-b R4B_DISK ~> 30000000 >_<\n\
         og d-_-b R4B_RDC  ~> 29999900 >_<\n\
         og d-_-b R4B_FRD  ~> 29999904 >_<\n\
         og d-_-b R4B_WRC  ~> 29999908 >_<\n\
         cook blk_read_sector |d-_-b lba, d-_-b buf| ~> d-_-b {{uwu}}\n\
             vibe (lba <3 0) ||> ((hr_memory_read_u32 R4B_FRD //) !_= 0) {{uwu}} cooked (0 -_- 1) >_< {{owo}}\n\
             fr d-_-b c ~> (hr_memory_read_u32 R4B_RDC //) +_+ 1 >_<\n\
             hr_memory_write_u32 R4B_RDC / c // >_<\n\
             vibe c </3 300 {{uwu}} cooked (0 -_- 1) >_< {{owo}}\n\
             hr_memcpy buf / (R4B_DISK +_+ (lba *_* 512)) / 512 // >_<\n\
             cooked 0 >_<\n\
         {{owo}}\n\
         cook blk_write_sector |d-_-b lba, d-_-b buf| ~> d-_-b {{uwu}}\n\
             vibe lba <3 0 {{uwu}} cooked (0 -_- 1) >_< {{owo}}\n\
             fr d-_-b w ~> (hr_memory_read_u32 R4B_WRC //) +_+ 1 >_<\n\
             hr_memory_write_u32 R4B_WRC / w // >_<\n\
             hr_memcpy (R4B_DISK +_+ (lba *_* 512)) / buf / 512 // >_<\n\
             cooked 0 >_<\n\
         {{owo}}\n\
         cook blk_read_sectors |d-_-b lba, d-_-b buf, d-_-b cnt| ~> d-_-b {{uwu}}\n\
             vibe (lba <3 0) ||> (cnt <=3 0) ||> ((hr_memory_read_u32 R4B_FRD //) !_= 0) {{uwu}} cooked (0 -_- 1) >_< {{owo}}\n\
             fr d-_-b c ~> (hr_memory_read_u32 R4B_RDC //) +_+ 1 >_<\n\
             hr_memory_write_u32 R4B_RDC / c // >_<\n\
             vibe c </3 300 {{uwu}} cooked (0 -_- 1) >_< {{owo}}\n\
             hr_memcpy buf / (R4B_DISK +_+ (lba *_* 512)) / (cnt *_* 512) // >_<\n\
             cooked 0 >_<\n\
         {{owo}}\n\
         cook blk_write_sectors |d-_-b lba, d-_-b buf, d-_-b cnt| ~> d-_-b {{uwu}}\n\
             vibe (lba <3 0) ||> (cnt <=3 0) {{uwu}} cooked (0 -_- 1) >_< {{owo}}\n\
             fr d-_-b w ~> (hr_memory_read_u32 R4B_WRC //) +_+ 1 >_<\n\
             hr_memory_write_u32 R4B_WRC / w // >_<\n\
             hr_memcpy (R4B_DISK +_+ (lba *_* 512)) / buf / (cnt *_* 512) // >_<\n\
             cooked 0 >_<\n\
         {{owo}}\n\
         {er}\n{ew}\n{ej}\n{el}\n{vs}\n"
    )
}

const FORMAT_16_CLUST_VOL: &str = "\
    vfs_init // >_<\n\
    hr_memory_write_u8 (R4B_DISK +_+ 3) / 69 // >_<\n\
    hr_memory_write_u8 (R4B_DISK +_+ 4) / 88 // >_<\n\
    hr_memory_write_u8 (R4B_DISK +_+ 5) / 70 // >_<\n\
    hr_memory_write_u8 (R4B_DISK +_+ 6) / 65 // >_<\n\
    hr_memory_write_u8 (R4B_DISK +_+ 7) / 84 // >_<\n\
    hr_memory_write_u32 (R4B_DISK +_+ 80) / 1 // >_<\n\
    hr_memory_write_u32 (R4B_DISK +_+ 84) / 1 // >_<\n\
    hr_memory_write_u32 (R4B_DISK +_+ 88) / 2 // >_<\n\
    hr_memory_write_u32 (R4B_DISK +_+ 92) / 16 // >_<\n\
    hr_memory_write_u32 (R4B_DISK +_+ 96) / 2 // >_<\n\
    hr_memory_write_u8 (R4B_DISK +_+ 108) / 9 // >_<\n\
    hr_memory_write_u8 (R4B_DISK +_+ 109) / 1 // >_<\n\
    hr_memory_write_u32 (R4B_DISK +_+ 512) / 4177526528 // >_<\n\
    hr_memory_write_u32 (R4B_DISK +_+ 516) / 4294967295 // >_<\n\
    hr_memory_write_u32 (R4B_DISK +_+ 520) / 4294967295 // >_<\n";

#[test]
fn test_r4b_readdir_cyclic_fat_and_uninit_and_io_error_bounds() {
    let stack = build_r4b_exfat_stack();
    let script = format!(
        "{stack}\n\
         ~//~ 1. Uninitialized and invalid parameter guards on exfat_list_root_dir_bounded\n\
         ngl ((exfat_list_root_dir_bounded 44000000 / 16 //) =_= (0 -_- 5)) >_<\n\
         ngl ((exfat_list_root_dir_bounded 44000000 / (0 -_- 1) //) =_= (0 -_- 22)) >_<\n\
         ngl ((exfat_list_root_dir_bounded 0 / 16 //) =_= (0 -_- 22)) >_<\n\
         {FORMAT_16_CLUST_VOL}\
         ngl ((vfs_mount_exfat //) =_= 0) >_<\n\
         ~//~ 2. Valid root directory listing with bounded max_bytes\n\
         hr_memory_write_u8 41000000 / 97 // >_< hr_memory_write_u8 41000001 / 0 // >_<\n\
         hr_memory_write_u8 41000016 / 98 // >_< hr_memory_write_u8 41000017 / 0 // >_<\n\
         ngl ((exfat_write_file 41000000 / 42000000 / 120 //) =_= 0) >_<\n\
         ngl ((exfat_write_file 41000016 / 42000000 / 500 //) =_= 0) >_<\n\
         hr_memory_write_u8 41000032 / 47 // >_< hr_memory_write_u8 41000033 / 0 // >_<\n\
         hr_memory_write_u32 (44000000 +_+ 64) / 3735928559 // >_<\n\
         ngl (((vfs_readdir_bounded 41000000 / 44000000 / 64 //) =_= (0 -_- 20)) &&> ((vfs_readdir_bounded 41000032 / 44000000 / 64 //) =_= 1)) >_<\n\
         ngl ((hr_memory_read_u32 (44000000 +_+ 64) //) =_= 3735928559) >_<\n\
         ngl ((vfs_readdir_bounded 41000032 / 44000000 / 256 //) =_= 2) >_<\n\
         ngl (((hr_memory_read_u8 (44000000 +_+ 8) //) =_= 97) &&> ((hr_memory_read_u32 (44000000 +_+ 4) //) =_= 120)) >_<\n\
         ngl (((hr_memory_read_u8 (44000000 +_+ 72) //) =_= 98) &&> ((hr_memory_read_u32 (44000000 +_+ 68) //) =_= 500)) >_<\n\
         ~//~ 3. Cyclic root directory FAT[2]=3, FAT[3]=2 filled with 0x83 volume-label entries\n\
         jk d-_-b s ~> 0 >_<\n\
         doomscroll s <3 64 {{uwu}}\n\
             hr_memory_write_u8 (R4B_DISK +_+ 1024 +_+ (s *_* 32)) / 131 // >_<\n\
             s ~> s +_+ 1 >_<\n\
         {{owo}}\n\
         exfat_set_fat_entry 2 / 3 // >_<\n\
         exfat_set_fat_entry 3 / 2 // >_<\n\
         hr_memory_write_u32 R4B_RDC / 0 // >_<\n\
         fr d-_-b cyc_rc ~> vfs_readdir_bounded 41000032 / 44000000 / 4096 // >_<\n\
         fr d-_-b cyc_rds ~> hr_memory_read_u32 R4B_RDC // >_<\n\
         ngl (cyc_rc =_= (0 -_- 5)) >_<\n\
         ngl ((cyc_rds </3 0) &&> (cyc_rds <=3 18)) >_<\n\
         ~//~ 4. Self-loop FAT[2]=2, out-of-range cluster, reserved cluster, bad cluster, I/O error, and bpc=0\n\
         exfat_set_fat_entry 2 / 2 // >_<\n\
         hr_memory_write_u32 R4B_RDC / 0 // >_<\n\
         ngl (((vfs_readdir_bounded 41000032 / 44000000 / 4096 //) =_= (0 -_- 5)) &&> ((hr_memory_read_u32 R4B_RDC //) <=3 2)) >_<\n\
         exfat_set_fat_entry 2 / 3 // >_< exfat_set_fat_entry 3 / 18 // >_<\n\
         ngl ((vfs_readdir_bounded 41000032 / 44000000 / 4096 //) =_= (0 -_- 5)) >_<\n\
         exfat_set_fat_entry 3 / 1 // >_<\n\
         ngl ((vfs_readdir_bounded 41000032 / 44000000 / 4096 //) =_= (0 -_- 5)) >_<\n\
         exfat_set_fat_entry 3 / EXFAT_FAT_BAD // >_<\n\
         ngl ((vfs_readdir_bounded 41000032 / 44000000 / 4096 //) =_= (0 -_- 5)) >_<\n\
         exfat_set_fat_entry 2 / EXFAT_FAT_EOC // >_<\n\
         hr_memory_write_u32 R4B_FRD / 1 // >_<\n\
         ngl ((vfs_readdir_bounded 41000032 / 44000000 / 4096 //) =_= (0 -_- 5)) >_<\n\
         hr_memory_write_u32 R4B_FRD / 0 // >_<\n\
         hr_memory_write_u32 (MEM_EXFAT_META +_+ 32) / 0 // >_<\n\
         ngl ((exfat_list_root_dir_bounded 44000000 / 16 //) =_= (0 -_- 5)) >_<\n"
    );
    let out = run_ok(&script);
    assert_eq!(out, vec!["love"; 19]);
}

#[test]
fn test_r4b_wal_commit_oob_scnt_blocked_and_canary_intact() {
    let stack = build_r4b_exfat_stack();
    let script = format!(
        "{stack}\n\
         ~//~ Plant 0xDEADBEEF canary past MEM_EXFAT_WAL + EXFAT_WAL_SIZE and 0x11223344 on disk LBAs 20..160\n\
         jk d-_-b ci ~> 0 >_<\n\
         doomscroll ci <3 512 {{uwu}}\n\
             hr_memory_write_u32 (MEM_EXFAT_WAL +_+ EXFAT_WAL_SIZE +_+ (ci *_* 4)) / 3735928559 // >_<\n\
             ci ~> ci +_+ 1 >_<\n\
         {{owo}}\n\
         jk d-_-b li ~> 20 >_<\n\
         doomscroll li <3 160 {{uwu}}\n\
             hr_memory_write_u32 (R4B_DISK +_+ (li *_* 512)) / 287454020 // >_<\n\
             li ~> li +_+ 1 >_<\n\
         {{owo}}\n\
         ~//~ 1. Reject invalid arguments in exfat_journal_write\n\
         ngl ((exfat_journal_write (0 -_- 1) / 42000000 / 1 //) <3 0) >_<\n\
         ngl ((exfat_journal_write 20 / 42000000 / 0 //) <3 0) >_<\n\
         ngl ((exfat_journal_write 20 / 42000000 / 129 //) <3 0) >_<\n\
         ~//~ 2. Blocker 2 PoC 1: dlen = 512, scnt = 130 in exfat_journal_commit MUST abort before disk write\n\
         exfat_journal_begin // >_<\n\
         hr_memory_write_u32 42000000 / 2863311530 // >_<\n\
         ngl ((exfat_journal_write 20 / 42000000 / 1 //) =_= 0) >_<\n\
         hr_memory_write_u32 (MEM_EXFAT_WAL +_+ EXFAT_WAL_HEADER_SIZE +_+ 4) / 130 // >_<\n\
         hr_memory_write_u32 R4B_WRC / 0 // >_<\n\
         fr d-_-b c_rc1 ~> exfat_journal_commit // >_<\n\
         ngl (c_rc1 <3 0) >_<\n\
         ngl ((hr_memory_read_u32 R4B_WRC //) =_= 0) >_<\n\
         ngl ((hr_memory_read_u32 (R4B_DISK +_+ (20 *_* 512)) //) =_= 287454020) >_<\n\
         ngl ((hr_memory_read_u32 (R4B_DISK +_+ (148 *_* 512)) //) !_= 3735928559) >_<\n\
         ngl ((hr_memory_read_u32 MEM_EXFAT_WAL //) =_= 0) >_<\n\
         ~//~ 3. Mismatched dlen=512 vs scnt=4 (within 128) MUST also abort with 0 disk writes\n\
         exfat_journal_begin // >_<\n\
         ngl ((exfat_journal_write 20 / 42000000 / 1 //) =_= 0) >_<\n\
         hr_memory_write_u32 (MEM_EXFAT_WAL +_+ EXFAT_WAL_HEADER_SIZE +_+ 16 +_+ 512) / 3735928559 // >_<\n\
         hr_memory_write_u32 (MEM_EXFAT_WAL +_+ EXFAT_WAL_HEADER_SIZE +_+ 4) / 4 // >_<\n\
         ngl ((exfat_journal_commit //) <3 0) >_<\n\
         ngl ((hr_memory_read_u32 R4B_WRC //) =_= 0) >_<\n\
         ngl ((hr_memory_read_u32 (R4B_DISK +_+ (21 *_* 512)) //) =_= 287454020) >_<\n\
         ~//~ 4. Corrupted cur_off < EXFAT_WAL_HEADER_SIZE in exfat_journal_write rejected cleanly\n\
         exfat_journal_begin // >_<\n\
         hr_memory_write_u32 (MEM_EXFAT_WAL +_+ 16) / 0 // >_<\n\
         ngl ((exfat_journal_write 20 / 42000000 / 1 //) <3 0) >_<\n\
         ngl ((hr_memory_read_u32 MEM_EXFAT_WAL //) =_= EXFAT_WAL_MAGIC) >_<\n"
    );
    let out = run_ok(&script);
    assert_eq!(out, vec!["love"; 15]);
}

#[test]
fn test_r4b_wal_recover_oob_entry_blocked_and_valid_lifecycle_succeeds() {
    let stack = build_r4b_exfat_stack();
    let script = format!(
        "{stack}\n\
         ~//~ 1. Blocker 2 PoC 2: entry_count = 2, entry0.dlen = 65520 with forged entry at +65600 (0xCAFEBABE -> LBA 40)\n\
         hr_memory_write_u32 (R4B_DISK +_+ (30 *_* 512)) / 1432778632 // >_<\n\
         hr_memory_write_u32 (R4B_DISK +_+ (40 *_* 512)) / 1432778632 // >_<\n\
         hr_memory_write_u32 MEM_EXFAT_WAL / EXFAT_WAL_MAGIC // >_<\n\
         hr_memory_write_u32 (MEM_EXFAT_WAL +_+ 4) / EXFAT_WAL_STATE_LOGGING // >_<\n\
         hr_memory_write_u32 (MEM_EXFAT_WAL +_+ 8) / 7 // >_<\n\
         hr_memory_write_u32 (MEM_EXFAT_WAL +_+ 12) / 2 // >_<\n\
         fr d-_-b e0 ~> MEM_EXFAT_WAL +_+ EXFAT_WAL_HEADER_SIZE >_<\n\
         hr_memory_write_u32 e0 / 30 // >_<\n\
         hr_memory_write_u32 (e0 +_+ 4) / 1 // >_<\n\
         hr_memory_write_u32 (e0 +_+ 8) / 65520 // >_<\n\
         fr d-_-b forged ~> MEM_EXFAT_WAL +_+ 65600 >_<\n\
         hr_memory_write_u32 forged / 40 // >_<\n\
         hr_memory_write_u32 (forged +_+ 4) / 1 // >_<\n\
         hr_memory_write_u32 (forged +_+ 8) / 512 // >_<\n\
         hr_memory_write_u32 (forged +_+ 16) / 3405691582 // >_<\n\
         hr_memory_write_u32 R4B_WRC / 0 // >_<\n\
         fr d-_-b r_rc1 ~> exfat_journal_recover // >_<\n\
         ngl (r_rc1 <3 0) >_<\n\
         ngl ((hr_memory_read_u32 R4B_WRC //) =_= 0) >_<\n\
         ngl ((hr_memory_read_u32 (R4B_DISK +_+ (30 *_* 512)) //) =_= 1432778632) >_<\n\
         ngl ((hr_memory_read_u32 (R4B_DISK +_+ (40 *_* 512)) //) =_= 1432778632) >_<\n\
         ngl ((hr_memory_read_u32 MEM_EXFAT_WAL //) =_= 0) >_<\n\
         ~//~ 2. Multi-entry overflow (entry0 valid 127 sectors, entry1 overflows WAL) writes 0 sectors\n\
         hr_memory_write_u32 MEM_EXFAT_WAL / EXFAT_WAL_MAGIC // >_<\n\
         hr_memory_write_u32 (MEM_EXFAT_WAL +_+ 4) / EXFAT_WAL_STATE_LOGGING // >_<\n\
         hr_memory_write_u32 (MEM_EXFAT_WAL +_+ 12) / 2 // >_<\n\
         hr_memory_write_u32 e0 / 30 // >_<\n\
         hr_memory_write_u32 (e0 +_+ 4) / 127 // >_<\n\
         hr_memory_write_u32 (e0 +_+ 8) / 65024 // >_<\n\
         fr d-_-b e1_oob ~> MEM_EXFAT_WAL +_+ 65104 >_<\n\
         hr_memory_write_u32 e1_oob / 40 // >_<\n\
         hr_memory_write_u32 (e1_oob +_+ 4) / 2 // >_<\n\
         hr_memory_write_u32 (e1_oob +_+ 8) / 1024 // >_<\n\
         ngl ((exfat_journal_recover //) <3 0) >_<\n\
         ngl ((hr_memory_read_u32 R4B_WRC //) =_= 0) >_<\n\
         ~//~ 3. Valid WAL commit and valid crash recovery succeed 100%\n\
         hr_memory_write_u32 42100000 / 2712847316 // >_<\n\
         hr_memory_write_u32 42100512 / 1437226410 // >_<\n\
         hr_memory_write_u32 42101024 / 3425946675 // >_<\n\
         exfat_journal_begin // >_<\n\
         ngl ((exfat_journal_write 50 / 42100000 / 1 //) =_= 0) >_<\n\
         ngl ((exfat_journal_write 60 / 42100512 / 2 //) =_= 0) >_<\n\
         ngl ((exfat_journal_commit //) =_= 0) >_<\n\
         ngl (((hr_memory_read_u32 (R4B_DISK +_+ (50 *_* 512)) //) =_= 2712847316) &&> ((hr_memory_read_u32 (R4B_DISK +_+ (61 *_* 512)) //) =_= 3425946675)) >_<\n\
         exfat_journal_begin // >_<\n\
         ngl ((exfat_journal_write 70 / 42100000 / 1 //) =_= 0) >_<\n\
         ngl ((exfat_journal_write 72 / 42100512 / 2 //) =_= 0) >_<\n\
         ~//~ Uncommitted STATE_LOGGING must discard cleanly (0); sealed STATE_COMMITTED + non-zero CRC32 replays 2 entries\n\
         fr d-_-b unsealed_rc ~> exfat_journal_recover // >_<\n\
         exfat_journal_begin // >_<\n\
         exfat_journal_write 70 / 42100000 / 1 // >_<\n\
         exfat_journal_write 72 / 42100512 / 2 // >_<\n\
         fr d-_-b seal_rc ~> exfat_journal_seal // >_<\n\
         ngl ((unsealed_rc =_= 0) &&> (seal_rc =_= 0) &&> ((exfat_journal_recover //) =_= 2)) >_<\n\
         ngl (((hr_memory_read_u32 (R4B_DISK +_+ (70 *_* 512)) //) =_= 2712847316) &&> ((hr_memory_read_u32 (R4B_DISK +_+ (73 *_* 512)) //) =_= 3425946675) &&> ((hr_memory_read_u32 (MEM_EXFAT_WAL +_+ 4) //) =_= EXFAT_WAL_STATE_IDLE)) >_<\n"
    );
    let out = run_ok(&script);
    assert_eq!(out, vec!["love"; 15]);
}
