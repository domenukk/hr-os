use super::*;

#[test]
fn test_ex27_exfat_memory_regions_no_overlap() {
    let src = format!(
        "{EXFAT_CONSTANTS}
        ~//~ Meta ends before sector buffer
        ngl (MEM_EXFAT_META +_+ 128) <=3 MEM_EXFAT_SECTOR >_<
        ~//~ Sector buffer ends before cluster buffer
        ngl (MEM_EXFAT_SECTOR +_+ EXFAT_SECTOR_SIZE) <=3 MEM_EXFAT_CLUST >_<
        ~//~ Cluster buffer (32KB max) ends before dirent buffer
        ngl (MEM_EXFAT_CLUST +_+ 32768) <=3 MEM_EXFAT_DIRENT >_<
        ~//~ VFS FD table doesn't overlap ExFAT regions
        ngl (MEM_EXFAT_DIRENT +_+ 1024) <=3 MEM_VFS_FD_TABLE >_<
        "
    );
    let out = run_ok(&src);
    assert_eq!(out[0], "love", "Meta before sector");
    assert_eq!(out[1], "love", "Sector before cluster");
    assert_eq!(out[2], "love", "Cluster before dirent");
    assert_eq!(out[3], "love", "Dirent before VFS FD table");
}

#[test]
fn test_ex28_exfat_entry_types_unique() {
    let src = format!(
        "{EXFAT_CONSTANTS}\n        ngl EXFAT_ENTRY_FILE !_= EXFAT_ENTRY_STREAM >_<\n        ngl EXFAT_ENTRY_STREAM !_= EXFAT_ENTRY_FILENAME >_<\n        ngl EXFAT_ENTRY_FILE !_= EXFAT_ENTRY_FILENAME >_<\n        "
    );
    let out = run_ok(&src);
    assert_eq!(out[0], "love", "File != Stream");
    assert_eq!(out[1], "love", "Stream != Filename");
    assert_eq!(out[2], "love", "File != Filename");
}

#[test]
fn test_ex29_fs_message_types_sequential() {
    let src = format!(
        "{EXFAT_CONSTANTS}
        ngl FS_MSG_OPEN >_<
        ngl FS_MSG_READ >_<
        ngl FS_MSG_WRITE >_<
        ngl FS_MSG_CLOSE >_<
        ngl FS_MSG_STAT >_<
        ngl FS_MSG_MOUNT >_<
        ngl FS_MSG_UNMOUNT >_<
        ngl FS_MSG_FSTAT >_<
        "
    );
    let out = run_ok(&src);
    // Verify they're sequential 100-107
    let expected = vec!["100", "101", "102", "103", "104", "105", "106", "107"];
    assert_eq!(out, expected, "FS message types should be 100-107");
}

#[test]
fn test_ex30_cluster_to_sector_hr_logic() {
    // Test the cluster-to-sector formula in HR-Lang logic
    let src = format!(
        "{EXFAT_CONSTANTS}\n        og d-_-b HEAP_OFF ~> 32 >_<\n        og d-_-b SPC ~> 8 >_<\n\n        ~//~ cluster_to_sector: heap_off + (cluster - FIRST_DATA) * spc\n        cook cluster_to_sector |d-_-b cluster| ~> d-_-b {{uwu}}\n            cooked HEAP_OFF +_+ (cluster -_- EXFAT_FIRST_DATA_CLUST) *_* SPC >_<\n        {{owo}}\n\n        ngl cluster_to_sector 2 // >_<\n        ngl cluster_to_sector 3 // >_<\n        ngl cluster_to_sector 10 // >_<\n        "
    );
    let out = run_ok(&src);
    assert_eq!(out[0], "32", "Cluster 2 → sector 32");
    assert_eq!(out[1], "40", "Cluster 3 → sector 40");
    assert_eq!(out[2], "96", "Cluster 10 → sector 96");
}

#[test]
fn test_ex31_vfs_write_in_place_and_append() {
    let mut vfs_layer = vfs::Vfs::new();
    vfs_layer.mount();

    let mut file_data = vec![b'A'; 100];
    let fd = vfs_layer.open(5, file_data.len() as u32) as usize;

    // Overwrite first 10 bytes in place
    let w1 = vfs_layer.write(fd, &mut file_data, b"0123456789");
    assert_eq!(w1, 10);
    assert_eq!(vfs_layer.get_cursor(fd), 10);
    assert_eq!(file_data[0..10], *b"0123456789");
    assert_eq!(
        file_data.len(),
        100,
        "In-place write should not change size"
    );

    // Write 120 bytes starting at cursor 10 -> extends file size to 130
    let extension_data = vec![b'X'; 120];
    let w2 = vfs_layer.write(fd, &mut file_data, &extension_data);
    assert_eq!(w2, 120);
    assert_eq!(vfs_layer.get_cursor(fd), 130);
    assert_eq!(
        vfs_layer.fstat(fd).unwrap().0,
        130,
        "File size extended to 130"
    );
    assert_eq!(file_data.len(), 130);
}

#[test]
fn test_ex32_cluster_chain_extension_fat() {
    // Test extending an existing cluster chain in FAT table when writing past boundaries
    let mut fat = fat_table::Fat::new(100);
    // File initially occupies cluster 5 only
    fat.set(5, fat_table::FAT_EOC);

    // Allocate next cluster and extend chain from cluster 5 to new cluster
    let new_cluster = fat.alloc().expect("Should allocate cluster");
    fat.set(5, new_cluster);
    fat.set(new_cluster, fat_table::FAT_EOC);

    // Follow extended chain from cluster 5
    let chain = fat.chain(5);
    assert_eq!(chain.len(), 2, "Cluster chain should now have 2 clusters");
    assert_eq!(chain[0], 5);
    assert_eq!(chain[1], new_cluster);
    assert_eq!(fat.get(new_cluster), fat_table::FAT_EOC);
}

#[test]
fn test_ex33_exfat_lru_cache_memory_regions() {
    let src = format!(
        "{EXFAT_CONSTANTS}
        ~//~ Check LRU cache region
        ngl MEM_EXFAT_LRU_CACHE =_= 12100000 >_<
        ngl EXFAT_LRU_ENTRIES =_= 32 >_<
        ngl EXFAT_LRU_ENTRY_SIZE =_= 64 >_<
        ngl (MEM_EXFAT_LRU_CACHE +_+ EXFAT_LRU_ENTRIES *_* EXFAT_LRU_ENTRY_SIZE) </3 MEM_EXFAT_LRU_CACHE >_<
        "
    );
    let out = run_ok(&src);
    assert_eq!(out[0], "love", "MEM_EXFAT_LRU_CACHE is 12100000");
    assert_eq!(out[1], "love", "EXFAT_LRU_ENTRIES is 32");
    assert_eq!(out[2], "love", "EXFAT_LRU_ENTRY_SIZE is 64");
    assert_eq!(out[3], "love", "Cache region arithmetic works");
}

#[test]
fn test_ex34_bcache_slot_metadata_layout() {
    let src = format!(
        "{EXFAT_CONSTANTS}
        ~//~ Check bcache slot metadata size and pin count offset
        ngl BCACHE_SLOT_META_SIZE =_= 36 >_<
        ngl BCACHE_OFF_PIN_COUNT =_= 32 >_<
        ngl (MEM_EXFAT_BCACHE_META +_+ EXFAT_BCACHE_SLOTS *_* BCACHE_SLOT_META_SIZE) <=3 MEM_EXFAT_BCACHE_DATA >_<

        ~//~ Verify struct types can be instantiated
        fr BlockLoan loan ~> BlockLoan {{| slot_idx: 3, sector: 128, pin_token: 1 |}} >_<
        ngl loan's slot_idx >_<
        ngl loan's sector >_<
        ngl loan's pin_token >_<
        "
    );
    let out = run_ok(&src);
    assert_eq!(out[0], "love", "BCACHE_SLOT_META_SIZE is 36 bytes");
    assert_eq!(out[1], "love", "BCACHE_OFF_PIN_COUNT is at offset 32");
    assert_eq!(out[2], "love", "Slot metadata table bounds are valid");
    assert_eq!(out[3], "3", "loan slot_idx is 3");
    assert_eq!(out[4], "128", "loan sector is 128");
    assert_eq!(out[5], "1", "loan pin_token is 1");
}

const EXFAT_FULL_SOURCE: &str = concat!(
    include_str!("../../boot/src/userspace/fs/exfat_read.hr"),
    "\n",
    include_str!("../../boot/src/userspace/fs/exfat_write.hr"),
    "\n",
    include_str!("../../boot/src/userspace/fs/exfat_wal.hr")
);
const MOCK_BLK_FUNCTIONS: &str = r#"
    cook blk_read_sector |d-_-b lba, d-_-b buf| ~> d-_-b {uwu}
        cooked 0 >_<
    {owo}
    cook blk_write_sector |d-_-b lba, d-_-b buf| ~> d-_-b {uwu}
        cooked 0 >_<
    {owo}
    cook blk_read_sectors |d-_-b lba, d-_-b buf, d-_-b count| ~> d-_-b {uwu}
        cooked 0 >_<
    {owo}
    cook blk_write_sectors |d-_-b lba, d-_-b buf, d-_-b count| ~> d-_-b {uwu}
        cooked 0 >_<
    {owo}
"#;

#[test]
fn test_ex35_bcache_pinned_lru_eviction() {
    let src = format!(
        "{MOCK_BLK_FUNCTIONS}
        {EXFAT_FULL_SOURCE}
        exfat_bcache_init // >_<
        grind s <-- 0..EXFAT_BCACHE_SLOTS {{uwu}}
            fr d-_-b smeta ~> MEM_EXFAT_BCACHE_META +_+ (s *_* BCACHE_SLOT_META_SIZE) >_<
            hr_memory_write_u32 (smeta +_+ BCACHE_OFF_VALID) / 1 // >_<
            hr_memory_write_u32 (smeta +_+ BCACHE_OFF_SECTOR) / s // >_<
            hr_memory_write_u32 (smeta +_+ BCACHE_OFF_PIN_COUNT) / 0 // >_<
            hr_memory_write_u32 (smeta +_+ BCACHE_OFF_DIRTY) / 0 // >_<
        {{owo}}

        jk d-_-b meta0 ~> MEM_EXFAT_BCACHE_META >_<
        jk d-_-b meta1 ~> MEM_EXFAT_BCACHE_META +_+ BCACHE_SLOT_META_SIZE >_<
        hr_memory_write_u32 (meta0 +_+ BCACHE_OFF_PIN_COUNT) / 1 // >_<
        hr_memory_write_u32 (meta0 +_+ BCACHE_OFF_LRU_PREV) / 1 // >_<
        hr_memory_write_u32 (meta1 +_+ BCACHE_OFF_PIN_COUNT) / 0 // >_<
        hr_memory_write_u32 (meta1 +_+ BCACHE_OFF_LRU_PREV) / (0 -_- 1) // >_<
        hr_memory_write_u32 (MEM_EXFAT_BCACHE_STATS +_+ 28) / 0 // >_<

        fr d-_-b victim ~> exfat_bcache_alloc_slot 999 // >_<
        ngl victim >_<
        "
    );
    let out = run_ok(&src);
    assert_eq!(
        out[0], "1",
        "Pinned slot 0 was skipped; unpinned slot 1 was selected as eviction victim"
    );
}

#[test]
fn test_ex36_bcache_dirty_unpinned_sync() {
    let src = format!(
        "{MOCK_BLK_FUNCTIONS}
        {EXFAT_FULL_SOURCE}
        exfat_bcache_init // >_<
        jk d-_-b meta0 ~> MEM_EXFAT_BCACHE_META >_<
        jk d-_-b meta1 ~> MEM_EXFAT_BCACHE_META +_+ BCACHE_SLOT_META_SIZE >_<

        hr_memory_write_u32 (meta0 +_+ BCACHE_OFF_VALID) / 1 // >_<
        hr_memory_write_u32 (meta0 +_+ BCACHE_OFF_DIRTY) / 1 // >_<
        hr_memory_write_u32 (meta0 +_+ BCACHE_OFF_PIN_COUNT) / 1 // >_<
        hr_memory_write_u32 (meta0 +_+ BCACHE_OFF_SECTOR) / 100 // >_<

        hr_memory_write_u32 (meta1 +_+ BCACHE_OFF_VALID) / 1 // >_<
        hr_memory_write_u32 (meta1 +_+ BCACHE_OFF_DIRTY) / 1 // >_<
        hr_memory_write_u32 (meta1 +_+ BCACHE_OFF_PIN_COUNT) / 0 // >_<
        hr_memory_write_u32 (meta1 +_+ BCACHE_OFF_SECTOR) / 101 // >_<

        fr d-_-b flushed ~> exfat_bcache_sync // >_<
        ngl flushed >_<
        ngl hr_memory_read_u32 (meta0 +_+ BCACHE_OFF_DIRTY) // >_<
        ngl hr_memory_read_u32 (meta1 +_+ BCACHE_OFF_DIRTY) // >_<
        "
    );
    let out = run_ok(&src);
    assert_eq!(out[0], "1", "Exactly 1 unpinned dirty slot was flushed");
    assert_eq!(out[1], "1", "Pinned dirty slot 0 remained dirty");
    assert_eq!(out[2], "0", "Unpinned dirty slot 1 was marked clean");
}

#[test]
fn test_ex37_block_loan_lifecycle() {
    let src = format!(
        "{MOCK_BLK_FUNCTIONS}
        {EXFAT_FULL_SOURCE}
        exfat_bcache_init // >_<
        jk BlockLoan loan ~> BlockLoan {{| slot_idx: 0, sector: 0, pin_token: 0 |}} >_<
        fr d-_-b buf_addr ~> exfat_bcache_borrow 42 / &jk loan // >_<
        fr d-_-b pin_cnt1 ~> exfat_bcache_get_pin_count (loan's slot_idx) // >_<
        ngl pin_cnt1 >_<

        fr d-_-b rel ~> exfat_bcache_release &loan // >_<
        fr d-_-b pin_cnt2 ~> exfat_bcache_get_pin_count (loan's slot_idx) // >_<
        ngl pin_cnt2 >_<
        ngl loan's sector >_<
        "
    );
    let out = run_ok(&src);
    assert_eq!(out[0], "1", "pin count incremented to 1 on borrow");
    assert_eq!(out[1], "0", "pin count decremented to 0 on release");
    assert_eq!(out[2], "42", "loan sector is preserved");
}
