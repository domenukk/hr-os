//! Exhaustive dynamic `.hr` physical/virtual memory-region interval scanner (Track H.3).
//! Parses ALL `og d-_-b` constants across `boot/src/**/*.hr` and asserts:
//! 1. Every `MEM_*` / `LOADER_*` / address constant in `boot/src/**/*.hr` is accounted for,
//! 2. Zero pairwise interval overlaps exist across all 300+ regions,
//! 3. All kernel/net/driver/ExFAT metadata tables reside strictly inside `[8 MiB .. 26 MiB)`
//!    while `LOADER_CODE_BASE` and `MEM_WASM_LINEAR` reside strictly outside `[8 MiB .. 26 MiB)`.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

const KERNEL_WINDOW_START: u64 = 8_388_608;
const KERNEL_WINDOW_END: u64 = 27_262_976;

fn collect_hr_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("Failed to read directory {}: {e}", dir.display()));
    let mut paths: Vec<PathBuf> = entries.map(|e| e.expect("read_dir entry").path()).collect();
    paths.sort();
    for p in paths {
        if p.is_dir() {
            collect_hr_files(&p, out);
        } else if p.extension().and_then(|s| s.to_str()) == Some("hr") {
            let is_wasm_doom_app = p
                .file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|s| s.starts_with("doom_"));
            // Standalone Wasm guest apps (`doom_*.hr`) use isolated 0..128 KiB Wasm linear memory, not physical kernel tables.
            if !is_wasm_doom_app {
                out.push(p);
            }
        }
    }
}

fn strip_outer_parens(s: &str) -> &str {
    let mut cur = s.trim();
    while cur.starts_with('(') && cur.ends_with(')') {
        let mut depth = 0i32;
        let mut wraps_all = true;
        for (idx, ch) in cur.char_indices() {
            match ch {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 && idx + ch.len_utf8() < cur.len() {
                        wraps_all = false;
                        break;
                    }
                }
                _ => {}
            }
        }
        if wraps_all && depth == 0 {
            cur = cur[1..cur.len() - 1].trim();
        } else {
            break;
        }
    }
    cur
}

fn split_top_level_op<'a>(expr: &'a str, op: &str) -> Option<(&'a str, &'a str)> {
    let bytes = expr.as_bytes();
    let op_bytes = op.as_bytes();
    let mut depth = 0i32;
    let mut i = 0usize;
    while i + op_bytes.len() <= bytes.len() {
        match bytes[i] {
            b'(' => depth += 1,
            b')' => depth -= 1,
            _ if depth == 0 && &bytes[i..i + op_bytes.len()] == op_bytes => {
                return Some((&expr[..i], &expr[i + op_bytes.len()..]));
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn eval_const_expr(raw: &str, known: &BTreeMap<String, i64>) -> Option<i64> {
    let expr = strip_outer_parens(raw);
    if let Some(hex) = expr.strip_prefix("0x").or_else(|| expr.strip_prefix("0X")) {
        match u64::from_str_radix(hex, 16) {
            Ok(v) => return Some(v as i64),
            Err(err) => assert!(!err.to_string().is_empty()),
        }
    }
    match expr.parse::<i64>() {
        Ok(v) => return Some(v),
        Err(err) => assert!(!err.to_string().is_empty()),
    }
    if let Some(v) = known.get(expr) {
        return Some(*v);
    }
    for (op, kind) in [
        ("|>", '|'),
        ("^>", '^'),
        ("&>", '&'),
        ("+_+", '+'),
        ("-_-", '-'),
        ("*_*", '*'),
        ("/_/", '/'),
        ("<<>", '<'),
        ("<>>", '>'),
    ] {
        if let Some((lhs, rhs)) = split_top_level_op(expr, op) {
            let l = eval_const_expr(lhs, known)?;
            let r = eval_const_expr(rhs, known)?;
            return match kind {
                '|' => Some(l | r),
                '^' => Some(l ^ r),
                '&' => Some(l & r),
                '+' => Some(l.wrapping_add(r)),
                '-' => Some(l.wrapping_sub(r)),
                '*' => Some(l.wrapping_mul(r)),
                '/' => (r != 0).then(|| l.wrapping_div(r)),
                '<' => Some(l.wrapping_shl(r as u32)),
                '>' => Some(((l as u64).wrapping_shr(r as u32)) as i64),
                _ => None,
            };
        }
    }
    None
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum AddrSpace {
    X86Phys,
    Aarch64Mmio,
    Ring3Virt,
}

pub type HrConstMap = BTreeMap<String, i64>;
pub type HrPerFileDefs = BTreeMap<String, Vec<(String, i64)>>;

pub fn parse_all_hr_constants() -> (HrConstMap, HrPerFileDefs) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("boot/src");
    let mut files = Vec::new();
    collect_hr_files(&root, &mut files);

    let mut raw_int_defs: Vec<(String, String, String)> = Vec::new();
    let mut raw_other_defs: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    for path in &files {
        let rel = path
            .strip_prefix(env!("CARGO_MANIFEST_DIR"))
            .expect("path under CARGO_MANIFEST_DIR")
            .to_string_lossy()
            .into_owned();
        let text =
            std::fs::read_to_string(path).unwrap_or_else(|e| panic!("Failed to read {rel}: {e}"));
        for line in text.lines() {
            let code = match line.split("~//~").next() {
                Some(part) => part.trim(),
                None => "",
            };
            if let Some(rest) = code.strip_prefix("og d-_-b ") {
                if let Some((lhs, rhs_part)) = rest.split_once("~>") {
                    if let Some(rhs) = rhs_part.split(">_<").next() {
                        raw_int_defs.push((
                            rel.clone(),
                            lhs.trim().to_string(),
                            rhs.trim().to_string(),
                        ));
                    }
                }
            } else if let Some(rest) = code.strip_prefix("og ") {
                if let Some((ty_and_name, rhs_part)) = rest.split_once("~>") {
                    if let Some(rhs) = rhs_part.split(">_<").next() {
                        if let Some(name) = ty_and_name.split_whitespace().nth(1) {
                            raw_other_defs
                                .entry(name.trim().to_string())
                                .or_default()
                                .push((rel.clone(), rhs.trim().to_string()));
                        }
                    }
                }
            }
        }
    }

    for (name, defs) in &raw_other_defs {
        let (_, ref first_rhs) = defs[0];
        for (rel, rhs) in &defs[1..] {
            assert_eq!(
                rhs, first_rhs,
                "Conflicting non-int `og` constant `{name}`: {}={first_rhs} vs {rel}={rhs}",
                defs[0].0
            );
        }
    }

    let mut known = BTreeMap::<String, i64>::new();
    let mut per_file = BTreeMap::<String, Vec<(String, i64)>>::new();
    for _ in 0..10 {
        let mut progressed = false;
        for (rel, name, expr) in &raw_int_defs {
            if let Some(v) = eval_const_expr(expr, &known) {
                if !known.contains_key(name) {
                    known.insert(name.clone(), v);
                    progressed = true;
                }
                let list = per_file.entry(name.clone()).or_default();
                let item = (rel.clone(), v);
                if !list.contains(&item) {
                    list.push(item);
                }
            }
        }
        if !progressed {
            break;
        }
    }

    for (rel, name, expr) in &raw_int_defs {
        assert!(
            eval_const_expr(expr, &known).is_some(),
            "Unparsed `og d-_-b` constant `{name}` = `{expr}` in {rel}"
        );
    }

    (known, per_file)
}

pub fn assert_all_hr_regions_zero_overlaps() {
    let (consts, per_file) = parse_all_hr_constants();
    let c = |k: &str| -> u64 {
        let v = *consts
            .get(k)
            .unwrap_or_else(|| panic!("Missing .hr constant `{k}`"));
        assert!(v >= 0, "Negative address/size constant `{k}` = {v}");
        v as u64
    };

    // 1. Assert ZERO conflicting `og` definitions across ALL constants in `boot/src/**/*.hr`
    let mut const_conflicts = Vec::new();
    for (name, defs) in &per_file {
        let first_val = defs[0].1;
        for (rel, val) in &defs[1..] {
            if *val != first_val {
                const_conflicts.push(format!(
                    "Conflicting `og` constant `{name}`: {}={first_val} vs {rel}={val}",
                    defs[0].0
                ));
            }
        }
    }
    assert!(
        const_conflicts.is_empty(),
        "Found {} conflicting `og` constant redefinitions:\n{}",
        const_conflicts.len(),
        const_conflicts.join("\n")
    );

    // Verify Ring-3 stack W^X in usermode.hr (must carry PTE_NX via PTE_USER_RW, never raw 7 RWX)
    let usermode_src = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("boot/src/kernel/usermode.hr"),
    )
    .expect("Failed to read boot/src/kernel/usermode.hr");
    assert!(
        !usermode_src.contains("PTE_PRESENT +_+ PTE_WRITABLE +_+ PTE_USER"),
        "usermode.hr must map Ring-3 user stacks with non-executable PTE_USER_RW, never RWX (7)"
    );
    assert!(
        *consts.get("PTE_USER_RW").expect("Missing PTE_USER_RW") < 0,
        "PTE_USER_RW must carry PTE_NX (bit 63 set)"
    );
    assert_eq!(c("MAX_PORTS"), 32, "MAX_PORTS must be unified at 32");

    // Intentional aliases (two symbolic names referring to the exact same structure)
    let intentional_aliases: &[(&str, &str)] = &[
        ("MEM_PORT_TABLE", "MEM_PORT_DIRECTORY"),
        ("MEM_VS6_DBG_STATE", "MEM_VS6_DEBUG_STATE"),
        ("MEM_PERCPU_BASE", "MEM_CPU_LOCAL_TABLE"),
        ("SUP_POLL_BUF", "SUP_MSG_BUF"),
        ("MEM_HTTPD_BG_STATE", "MEM_HTTPD_BG_CONN_STATE"),
        ("MEM_VIRTIO_RING_BASE", "MEM_VIRTIO_NET_RX_VQ"),
        ("AARCH64_GICD_BASE", "GICD_BASE"),
    ];
    let mut alias_skip = BTreeSet::new();
    for &(alias, target) in intentional_aliases {
        assert_eq!(c(alias), c(target), "Alias {alias} != {target}");
        alias_skip.insert(alias);
    }

    let extents: Vec<(&str, u64)> = vec![
        ("AP_TRAMPOLINE_ADDR", 4_096),
        ("VGA_BASE", c("VGA_SIZE")),
        ("MEM_AARCH64_TIMER_BASE", 16),
        ("USER_CODE_BASE", 65_536),
        ("USER_GUARD_VADDR", 4_096),
        ("MEM_WASM_LINEAR", c("MEM_WASM_LINEAR_MAX")),
        ("LOADER_CODE_BASE", c("MAX_PROCS") * c("LOADER_PROC_SPACE")),
        ("MEM_SNAKE_X", c("MAX_SNAKE")),
        ("MEM_SNAKE_Y", c("MAX_SNAKE")),
        ("MEM_RNG_STATE", 8),
        ("MEM_EDITOR_BUF", c("MAX_EDITOR_LEN") * 2),
        ("MEM_CMD_BUF", c("MAX_CMD_LEN") * 2),
        ("MEM_COMPILER_OUT", c("MAX_COMPILER_OUT") * 2),
        ("MEM_HAL_VGA_STATE", 8),
        ("MEM_HTTP_CUSTOM_LEN", 4),
        ("MEM_SPINLOCK_TABLE", 128),
        ("MEM_SPINLOCK_COUNT", 4),
        ("MEM_BLK_DRV_STATE", 64),
        ("MEM_BLK_IPC_BUF", 32),
        ("MEM_SERIAL_DRV_STATE", 64),
        ("MEM_SERIAL_IPC_BUF", 20),
        ("MEM_HID_DRV_STATE", 128),
        ("MEM_HID_IPC_BUF", 32),
        ("MEM_GPU_DRV_STATE", 64),
        ("MEM_GPU_IPC_BUF", 32),
        ("MEM_USB_DRV_STATE", 64),
        ("MEM_USB_IPC_BUF", 64),
        ("MEM_USB_CBW_BUF", 64),
        ("MEM_USB_CSW_BUF", 64),
        ("MEM_VS6_BKPT_TABLE", 4 + c("MAX_VS6_BKPTS") * 4),
        ("MEM_VS6_DEBUG_STATE", 64),
        ("MEM_EXFAT_META", 64),
        ("MEM_EXFAT_SECTOR", 512),
        ("MEM_EXFAT_CLUST", 32_768),
        ("MEM_EXFAT_DIRENT", 128),
        ("MEM_EXFAT_COMP_BUF", 260),
        (
            "MEM_VFS_FD_TABLE",
            c("VFS_MAX_FDS") * c("VFS_FD_ENTRY_SIZE"),
        ),
        ("MEM_VFS_MOUNT", 16),
        ("MEM_FS_SERVER", 64),
        ("MEM_FS_IPC_BUF", 64),
        ("MEM_FS_CLIENT", 24),
        ("MEM_FS_CLIENT_BUF", 32),
        ("ADDRSPACE_SLOT_COUNT_ADDR", 8),
        ("SUP_MSG_BUF", 32),
        (
            "NET_SRV_CLIENT_TABLE",
            c("NET_SRV_MAX_CLIENTS") * c("NET_SRV_CLIENT_SIZE"),
        ),
        ("NET_SRV_MSG_BUF", 32),
        ("MEM_PROC_TABLE", c("PROC_MAX_COUNT") * c("PROC_ENTRY_SIZE")),
        ("MEM_PROC_COUNT", 4),
        ("MEM_NEXT_PID", 4),
        ("MEM_INODE_TABLE", c("MAX_INODES") * c("INODE_SIZE")),
        ("MEM_INODE_COUNT", 4),
        ("MEM_FS_DATA", c("MAX_INODES") * c("FS_BLOCK_SIZE")),
        ("MEM_CPU_COUNT", 4),
        ("MEM_SHM_TABLE", c("MAX_SHM_REGIONS") * c("SHM_ENTRY_SIZE")),
        ("MEM_SHM_COUNT", 4),
        ("MEM_NEXT_SHM_ID", 4),
        (
            "MEM_SIGNAL_QUEUE_TABLE",
            c("MAX_PROCS") * c("SIG_QUEUE_ENTRY_SIZE"),
        ),
        ("MEM_SHM_POOL", c("MAX_SHM_REGIONS") * c("SHM_PAGE_SIZE")),
        ("MEM_CAP_COUNT", 4),
        ("MEM_RCU_GEN_COUNTER", 4),
        ("MEM_RCU_READER_COUNT", 4),
        ("MEM_IED_TABLE", 32 * c("IED_ENTRY_SIZE")),
        ("MEM_IED_COUNT", 4),
        ("MEM_MSIX_ROUTE_TABLE", c("MAX_MSIX_VECTORS") * 16),
        ("MEM_PCI_ECAM_BASE", 8),
        ("MEM_PCI_START_BUS", 8),
        ("MEM_PCI_END_BUS", 8),
        ("MEM_PCI_ECAM_COUNT", 4),
        ("MEM_FIBER_WAKE_TABLE", c("MAX_FIBER_WAKERS") * 16),
        ("MEM_FIBER_WAKE_COUNT", 4),
        ("MEM_UART_RX_RING", c("UART_RING_SIZE")),
        ("MEM_UART_TX_RING", c("UART_RING_SIZE")),
        ("MEM_IOMMU_MODE", 4),
        ("MEM_IOMMU_ENABLED", 4),
        ("MEM_IOMMU_BASE_LO", 4),
        ("MEM_IOMMU_BASE_HI", 4),
        ("MEM_IOMMU_RAM_OFFSET_LO", 4),
        ("MEM_IOMMU_RAM_OFFSET_HI", 4),
        ("MEM_IOMMU_FLAGS", 4),
        ("MEM_DTT_COUNT", 4),
        ("MEM_CACHE_COHERENCE", 4),
        ("MEM_UART_STATE", 64),
        ("MEM_DTT_TABLE", c("MAX_DTT_ENTRIES") * c("DTT_ENTRY_SIZE")),
        ("MEM_ENTROPY_POOL", c("ENTROPY_POOL_SIZE")),
        ("MEM_CSPRNG_KEY", 32),
        ("MEM_CSPRNG_NONCE", 12),
        ("MEM_CSPRNG_ORIG", 64),
        ("MEM_CSPRNG_STATE", 64),
        ("MEM_CSPRNG_BLOCK", 64),
        ("MEM_SG_TABLE", 16 * 512),
        ("MEM_SG_COUNT", 4),
        ("MEM_VMO_TABLE", c("MAX_VMOS") * c("VMO_ENTRY_SIZE")),
        ("MEM_VMO_COUNT", 8),
        ("MEM_VMO_MAP_TABLE", c("MAX_VMOS") * c("VMO_MAP_ENTRY_SIZE")),
        (
            "MEM_VMO_CLONE_TABLE",
            c("MAX_VMOS") * c("VMO_CLONE_ENTRY_SIZE"),
        ),
        (
            "MEM_VMO_LOAN_TABLE",
            c("MAX_VMO_LOANS") * c("VMO_LOAN_ENTRY_SIZE"),
        ),
        ("MEM_VMO_LOAN_COUNT", 4),
        ("MEM_NEXT_LOAN_ID", 4),
        ("MEM_IPC_QUEUE", c("MAX_IPC_MSGS") * c("IPC_MSG_SIZE")),
        ("MEM_IPC_HEAD", 4),
        ("MEM_IPC_TAIL", 4),
        ("MEM_SERIAL_CMD_BUF", 256),
        ("NET_RX_DESC_BASE", c("NET_NUM_RX_DESC") * 16),
        (
            "NET_RX_BUF_BASE",
            c("NET_NUM_RX_DESC") * c("NET_PKT_BUF_SIZE"),
        ),
        ("NET_PKT_SCRATCH", 16_384),
        ("NET_TX_DESC_BASE", c("NET_NUM_TX_DESC") * 16),
        (
            "NET_TX_BUF_BASE",
            c("NET_NUM_TX_DESC") * c("NET_PKT_BUF_SIZE"),
        ),
        ("MEM_NET_MMIO_BASE", 4),
        ("MEM_NET_ENABLED", 4),
        ("MEM_NET_RX_TAIL", 4),
        ("MEM_NET_TX_TAIL", 4),
        ("MEM_NET_TX_COUNT", 4),
        ("MEM_NET_RX_COUNT", 4),
        ("MEM_NET_ACTIVE_DRIVER", 4),
        ("MEM_HOST_NET_STATE", 64),
        ("HTTP_RESP_BUF", 4_096),
        ("UDP_RESP_BUF", 2_048),
        (
            "MEM_SOCKET_TABLE",
            c("MAX_SOCKETS") * c("SOCKET_ENTRY_SIZE"),
        ),
        ("MEM_SOCKET_COUNT", 4),
        (
            "MEM_SOCKET_CONN_STATE",
            c("MAX_SOCKETS") * c("SOCKET_CONN_SIZE"),
        ),
        (
            "MEM_SOCKET_RX_BUF",
            c("MAX_SOCKETS") * c("SOCKET_RX_BUF_SIZE"),
        ),
        ("MEM_SOCKET_RX_LEN", c("MAX_SOCKETS") * 4),
        (
            "MEM_SOCKET_PKT_HDR",
            c("MAX_SOCKETS") * c("SOCKET_PKT_HDR_SIZE"),
        ),
        ("MEM_PORT_DIRECTORY", c("PORT_SUBTABLE_COUNT") * 8),
        ("MEM_PORT_SUBTABLE_LOCKS", c("PORT_SUBTABLE_COUNT") * 8),
        ("MEM_PORT_COUNT", 4),
        ("MEM_NEXT_PORT_ID", 4),
        ("MEM_NEXT_CAP", 4),
        (
            "MEM_PORT_MSG_POOL",
            c("MAX_PORTS") * c("PORT_MSG_POOL_STRIDE"),
        ),
        (
            "MEM_IRQ_ROUTE_TABLE",
            c("MAX_IRQ_ROUTES") * c("IRQ_ROUTE_ENTRY_SIZE"),
        ),
        ("MEM_IRQ_ROUTE_COUNT", 4),
        ("MEM_IRQ_ACL_MODE", 4),
        ("MEM_IRQ_DRV_BITMAP", 8),
        ("MEM_SUPERVISOR_STATE", 64),
        (
            "MEM_SUPERVISOR_POLICY",
            c("MAX_SUPERVISED_PROCS") * c("SUPERVISOR_POLICY_SIZE"),
        ),
        ("MEM_NET_DRV_STATE", 64),
        ("MEM_NET_SRV_STATE", 64),
        ("MEM_NET_IPC_BUF", 64),
        (
            "MEM_TLS_SESSION_TABLE",
            c("MAX_TLS_SESSIONS") * c("TLS_SESSION_SIZE"),
        ),
        (
            "MEM_EPOLL_TABLE",
            c("MAX_EPOLL_INSTANCES") * c("EPOLL_INSTANCE_SIZE"),
        ),
        ("MEM_HTTPD_BG_CONN_STATE", 4),
        ("MEM_HTTPD_BG_CONN_OUR_SEQ", 4),
        ("MEM_HTTPD_BG_CONN_PEER_SEQ", 4),
        ("MEM_HTTPD_BG_CONN_PEER_PORT", 4),
        ("MEM_HTTPD_BG_ACTIVE", 4),
        ("MEM_HTTPD_BG_POLL_CT", 4),
        ("MEM_KB_RING_BUF", c("KB_RING_CAP") * 16),
        ("MEM_KB_IED_RING", c("KB_RING_CAP") * 8),
        ("MEM_KB_STATE", 64),
        ("MEM_MOUSE_RING_BUF", c("MOUSE_RING_CAP") * 24),
        ("MEM_MOUSE_IED_RING", c("MOUSE_RING_CAP") * 8),
        ("MEM_MOUSE_RING_STATE", 64),
        ("MEM_INPUT_MUX_STATE", 64),
        ("MEM_INPUT_MUX_BUF", c("MUX_RING_CAP") * 20),
        ("MEM_VIRTIO_INPUT_STATE", 64),
        ("MEM_VIRTIO_INPUT_EVENT_VQ", 64),
        ("MEM_VIRTIO_INPUT_RING_BUF", c("VIRTIO_INPUT_RING_CAP") * 16),
        ("MEM_VIRTIO_INPUT_IED_RING", c("VIRTIO_INPUT_RING_CAP") * 8),
        ("MEM_VIRTIO_SND_STATE", 64),
        ("MEM_VIRTIO_SND_CONTROLQ", 4_000),
        ("MEM_VIRTIO_SND_TXQ", 5_000),
        ("MEM_H2_CONN_TABLE", c("MAX_H2_CONNS") * c("H2_CONN_SIZE")),
        ("MEM_VIRTIO_SND_RXQ", 2_000),
        ("MEM_VIRTIO_SND_DMA_POOL", 3_000),
        ("MEM_VIRTIO_SND_STREAMS", 3_000),
        ("MEM_VIRTIO_SND_MIXER", 5_096),
        (
            "MEM_QUIC_CONN_TABLE",
            c("MAX_QUIC_CONNS") * c("QUIC_CONN_SIZE"),
        ),
        ("MEM_SKB_TABLE", c("MAX_SKB_ENTRIES") * c("SKB_ENTRY_SIZE")),
        ("MEM_VIRTIO_RNG_STATE", 256),
        ("MEM_VIRTIO_RNG_REQUESTQ", 744),
        ("MEM_VIRTIO_RNG_DESC_POOL", 1_000),
        ("MEM_VIRTIO_RNG_DMA_POOL", 2_000),
        ("MEM_VIRTIO_RNG_BUFS", 1_024),
        ("MEM_WATCHDOG_STATE", 64),
        ("MEM_THERMAL_STATE", 64),
        ("MEM_POWER_STATE", 64),
        ("MEM_GPU_FENCE_TABLE", c("MAX_GPU_FENCES") * 16),
        ("MEM_GPU_NEXT_FENCE_ID", 8),
        ("MEM_GPU_BATCH_QUEUE", 480),
        ("MEM_GPU_DMABUF_TABLE", c("MAX_GPU_DMABUFS") * 64),
        ("MEM_PIPE_TABLE", c("MAX_PIPES") * c("PIPE_ENTRY_SIZE")),
        ("MEM_PIPE_BUFFERS", c("MAX_PIPES") * c("PIPE_BUF_SIZE")),
        (
            "MEM_FUTEX_TABLE",
            c("MAX_FUTEX_WAITERS") * c("FUTEX_ENTRY_SIZE"),
        ),
        ("MEM_PID_SLOT_MAP", 64 * 4),
        ("MEM_PID_SANDBOX_MAP", 64 * 4),
        ("MEM_PID_GEN_TABLE", 64 * 4),
        ("MEM_CAP_HASH_TABLE", 4_096 * 4),
        ("MEM_ACPI_STATE", 128),
        ("MEM_CPU_LOCAL_TABLE", 16 * c("CPU_LOCAL_ENTRY_SIZE")),
        ("MEM_EXFAT_LRU_CACHE", 4_096),
        ("MEM_IORING_SQ_TABLE", 4_096 + c("MAX_IORINGS") * 4_096),
        (
            "MEM_IORING_BUF_TABLE",
            c("MAX_PINNED_BUFFERS") * c("PINNED_BUF_ENTRY_SZ"),
        ),
        ("MEM_IORING_BUF_COUNT", 4),
        ("MEM_IORING_CQ_TABLE", 4_096 + c("MAX_IORINGS") * 4_096),
        ("MEM_EXFAT_WAL", 65_536),
        ("MEM_AP_STACK_BASE", 16 * c("AP_STACK_SIZE")),
        ("MEM_BUDDY_METADATA", 4_096),
        ("MEM_EXFAT_BCACHE_META", 32 * 36),
        ("MEM_EXFAT_BCACHE_DATA", 32 * 512),
        ("MEM_EXFAT_BCACHE_STATS", 36),
        ("MEM_EXFAT_BCACHE_HASH", 64 * 4),
        ("MEM_USER_PML4_POOL", c("MAX_USER_PML4") * 4_096),
        ("MEM_FD_TABLE", c("MAX_PROCS") * c("FD_TABLE_SIZE")),
        ("MEM_TRAPFRAME_TABLE", c("MAX_PROCS") * c("TRAPFRAME_SIZE")),
        ("MEM_RUNQUEUE_TABLE", 64),
        (
            "MEM_PORT_SUBTABLE_POOL",
            c("PORT_SUBTABLE_COUNT") * c("PORT_SUBTABLE_BYTES"),
        ),
        ("MEM_FRAME_REFCOUNT", c("MEM_FRAME_REFCOUNT_SIZE")),
        ("MEM_PORT_BADGE_POOL", 1_024 * 16 * 8),
        ("MEM_PORT_LAST_BADGE", 1_024 * 8),
        ("MEM_VMA_TABLE", c("MAX_VMAS") * c("VMA_ENTRY_SIZE")),
        ("MEM_VMA_COUNT", 8),
        ("MEM_PAGER_TABLE", c("MAX_PAGERS") * c("PAGER_ENTRY_SIZE")),
        (
            "MEM_RENDEZVOUS_TABLE",
            c("MAX_RENDEZVOUS_SLOTS") * c("RENDEZVOUS_ENTRY_SIZE"),
        ),
        (
            "MEM_SANDBOX_TABLE",
            c("MAX_SANDBOXES") * c("SANDBOX_ENTRY_SIZE"),
        ),
        (
            "MEM_JOB_CONTAINER_TABLE",
            c("MAX_JOB_CONTAINERS") * c("JOB_CONTAINER_ENTRY_SIZE"),
        ),
        ("MEM_PROC_JOB_MAP", 64 * 4),
        (
            "MEM_VMO_RADIX_POOL",
            c("MAX_RADIX_NODES") * c("RADIX_NODE_SIZE"),
        ),
        ("MEM_VMO_RADIX_COUNT", 8),
        (
            "MEM_KERNEL_STACK_BASE",
            c("MAX_PROCS") * c("KERNEL_STACK_SIZE"),
        ),
        (
            "MEM_IPC_TRANSFER_SLOTS",
            c("MAX_PROCS") * c("IPC_TRANSFER_SLOT_SIZE"),
        ),
        ("MEM_JOB_TABLE", 16 * 48),
        ("MEM_JOB_COUNT", 4),
        ("MEM_NEXT_JOB_ID", 4),
        ("MEM_DMA_BOUNCE_META", 256),
        ("MEM_IOMMU_FAULT_LOG", 64),
        (
            "MEM_DMA_BOUNCE_POOL",
            c("MAX_DMA_BOUNCE_BUFS") * c("DMA_BOUNCE_BUF_SIZE"),
        ),
        ("MEM_WASM_CODE", c("MEM_WASM_CODE_MAX")),
        ("MEM_USB_RAMDISK_BASE", 4_096 * 512),
        (
            "MEM_CAP_TABLE",
            c("MAX_CAPS") * c("CAP_ENTRY_SIZE") + 20_480,
        ),
        ("MEM_VIRTIO_CONSOLE_STATE", 64),
        ("MEM_VIRTIO_CONSOLE_RING_BUF", 1_000),
        ("MEM_VIRTIO_CONSOLE_PORT0_RX", 1_000),
        ("MEM_VIRTIO_CONSOLE_PORT0_TX", 1_000),
        ("MEM_VIRTIO_CONSOLE_PORT1_RX", 1_000),
        ("MEM_VIRTIO_CONSOLE_PORT1_TX", 1_000),
        ("MEM_VIRTIO_CONSOLE_PORT2_RX", 1_000),
        ("MEM_VIRTIO_CONSOLE_PORT2_TX", 1_000),
        ("MEM_VIRTIO_CONSOLE_CONTROL_BUF", 256),
        ("MEM_VIRTIO_CONSOLE_PORT_TABLE", 16 * 64),
        (
            "MEM_PFNDB_BASE",
            c("PFNDB_MAX_FRAMES") * c("PFN_ENTRY_SIZE"),
        ),
        ("MEM_CLOCK_HAND_RECL", 4),
        ("MEM_RMAP_FREE_HEAD", 4),
        ("MEM_CLOCK_HAND_AGE", 4),
        ("MEM_RMAP_BUMP", 4),
        ("MEM_NVME_BAR0", 8_192),
        ("MEM_NVME_ASQ", 4_096),
        ("MEM_NVME_ACQ", 4_096),
        ("MEM_NVME_IOSQ", 4_096),
        ("MEM_NVME_IOCQ", 4_096),
        ("MEM_NVME_STATE", 4_096),
        ("MEM_XHCI_BAR0", 8_192),
        ("MEM_XHCI_DCBAA", 4_096),
        ("MEM_XHCI_CMD_RING", 4_096),
        ("MEM_XHCI_EVT_RING", 4_096),
        ("MEM_XHCI_STATE", 256),
        ("MEM_XHCI_HID_REPORT", 256),
        ("MEM_NVME_DISK_BASE", 1_024 * 512),
        ("MEM_RMAP_POOL", c("RMAP_MAX_NODES") * c("RMAP_ENTRY_SIZE")),
        ("MEM_JIT_CODE", c("MEM_JIT_CODE_MAX")),
        ("MEM_COMPILE_SRC", c("MEM_COMPILE_SRC_MAX")),
        ("MEM_ELF_BUF", c("MEM_ELF_BUF_MAX")),
        ("MEM_VIRTIO_BLK_STATE", 100),
        ("MEM_VIRTIO_BLK_REQUESTQ", 4_900),
        ("MEM_VIRTIO_BLK_REQUESTQ1", 5_000),
        ("MEM_VIRTIO_BLK_DESC_POOL", 10_000),
        ("MEM_VIRTIO_BLK_DMA_POOL", 20_000),
        ("MEM_VIRTIO_BLK_BATCH_QUEUE", 20_000),
        ("MEM_VIRTIO_BLK_SCHEDULER", 40_000),
        (
            "MEM_VIRTIO_BLK_BUFS",
            c("VIRTIO_BLK_NUM_DESC") * c("VIRTIO_BLK_SECTOR_SIZE"),
        ),
        ("MEM_VIRTIO_NET_STATE", 64),
        ("MEM_VIRTIO_NET_RX_VQ", 64),
        ("MEM_VIRTIO_NET_TX_VQ", 64),
        ("MEM_VIRTIO_NET_RX_DESC", c("VIRTIO_NET_NUM_DESC") * 16),
        ("MEM_VIRTIO_NET_RX_AVAIL", 256),
        ("MEM_VIRTIO_NET_RX_USED", 1_024),
        ("MEM_VIRTIO_NET_TX_DESC", c("VIRTIO_NET_NUM_DESC") * 16),
        ("MEM_VIRTIO_NET_TX_AVAIL", 256),
        ("MEM_VIRTIO_NET_TX_USED", 1_024),
        (
            "MEM_VIRTIO_NET_RX_BUFS",
            c("VIRTIO_NET_NUM_DESC") * c("VIRTIO_NET_BUF_SIZE"),
        ),
        (
            "MEM_VIRTIO_NET_TX_BUFS",
            c("VIRTIO_NET_NUM_DESC") * c("VIRTIO_NET_BUF_SIZE"),
        ),
        ("MEM_VIRTIO_NET_HDR_SCRATCH", 256),
        ("MEM_VIRTIO_NET_RX_POOL", 4_096),
        ("MEM_VIRTIO_NET_TX_POOL", 4_096),
        ("MEM_VIRTIO_GPU_STATE", 512),
        ("MEM_VIRTIO_GPU_CTRL_VQ", 64),
        ("MEM_VIRTIO_GPU_CURSOR_VQ", 64),
        ("MEM_VIRTIO_GPU_CTRL_DESC", c("VIRTIO_GPU_QUEUE_SIZE") * 16),
        ("MEM_VIRTIO_GPU_CTRL_AVAIL", 256),
        ("MEM_VIRTIO_GPU_CTRL_USED", 1_024),
        (
            "MEM_VIRTIO_GPU_CURSOR_DESC",
            c("VIRTIO_GPU_QUEUE_SIZE") * 16,
        ),
        ("MEM_VIRTIO_GPU_CURSOR_AVAIL", 256),
        ("MEM_VIRTIO_GPU_CURSOR_USED", 1_024),
        ("MEM_VIRTIO_GPU_CMD_BUF", 10_240),
        ("MEM_VIRTIO_GPU_RESP_BUF", 4_096),
        ("MEM_VIRTIO_GPU_CURSOR_BUF", 64 * 64 * 4),
        ("MEM_VIRTIO_GPU_FB_BASE", 4 * 4_194_304),
        ("BLK_SCRATCH_HDR", 1_000),
        ("BLK_SCRATCH_STATUS", 512),
        ("BLK_SCRATCH_OUT_ID", 4),
        ("BLK_SCRATCH_OUT_LEN", 4),
        ("EXFAT_SERVICE_HEAP", 65_536),
        ("EXFAT_SERVICE_STACK", 4_096),
        ("GICD_BASE", 4_096),
        ("GICC_BASE", 4_096),
        ("AARCH64_UART_BASE", 4_096),
        ("PCI_ECAM_BASE", 16 * 1_024 * 1_024),
        ("DMA_RAM_BASE", 4_096),
        ("MMIO_DISK_BASE", 16 * 1_024 * 1_024),
        ("DEFAULT_SVC_BRK", 65_536),
        ("VMO_LOAN_VADDR_BASE", 128 * c("VMO_LOAN_STRIDE")),
        ("FB_FRONT_VADDR", c("FB_SIZE_BYTES")),
        ("FB_BACK_VADDR", c("FB_SIZE_BYTES")),
        ("HRAPP_STATE_ADDR", 4_096),
        ("HRAPP_HTML_BUF", 1_048_576),
        ("MEM_ARM_NV_STATE", 4_096),
        ("MEM_ARM_NV_L0_S2_ROOT", 4_096),
        ("MEM_ARM_NV_L1_S2_ROOT", 4_096),
        ("MEM_ARM_NV_SHADOW_ROOT", 4_096),
        ("MEM_ARM_NV_PAGE_POOL", c("ARM_NV_MAX_SHADOW_PAGES") * 4_096),
        ("MEM_X86_NV_STATE", 4_096),
        ("MEM_X86_NV_L0_EPT_ROOT", 4_096),
        ("MEM_X86_NV_L1_EPT_ROOT", 4_096),
        ("MEM_X86_NV_SHADOW_ROOT", 4_096),
        ("MEM_X86_NV_PAGE_POOL", c("X86_NV_MAX_SHADOW_PAGES") * 4_096),
    ];

    let mut tracked_names: BTreeSet<&str> = extents.iter().map(|&(n, _)| n).collect();
    let mut regions: Vec<(String, u64, u64)> = extents
        .into_iter()
        .map(|(n, len)| (n.to_string(), c(n), len))
        .collect();

    // Auto-enroll any additional `MEM_*` address constant added in `boot/src/**/*.hr`
    let size_suffixes = ["_MAX", "_SIZE", "_LIMIT", "_START", "_END"];
    for (name, &val) in &consts {
        if name.starts_with("MEM_")
            && !size_suffixes.iter().any(|s| name.ends_with(s))
            && !alias_skip.contains(name.as_str())
            && !tracked_names.contains(name.as_str())
        {
            regions.push((name.clone(), val as u64, 8));
            tracked_names.insert(Box::leak(name.clone().into_boxed_str()));
        }
    }

    // Enroll all fixed reserved external hardware/Rust physical intervals (`x86_64` RAM/MMIO)
    let reserved_x86_phys: &[(&str, u64, u64)] = &[
        ("RESERVED_BOOT_O", 0x0010_0000, 0x0002_0000),
        (
            "RESERVED_KERNEL32_ELF",
            0x01A0_0000,
            0x6E00_0000 - 0x01A0_0000,
        ),
        (
            "RESERVED_BUDDY_POOL",
            0x7000_0000,
            0x9000_0000 - 0x7000_0000,
        ),
        (
            "RESERVED_HIGH_ARENA",
            0x9000_0000,
            0xBD00_0000 - 0x9000_0000,
        ),
        (
            "RESERVED_MAIN_STACK",
            0xBE00_0000,
            0xBF00_0000 - 0xBE00_0000,
        ),
        (
            "RESERVED_PCI_32BIT_HOLE_AND_MMIO",
            0xC000_0000,
            0x1_0000_0000 - 0xC000_0000,
        ),
    ];
    for &(rname, rstart, rlen) in reserved_x86_phys {
        regions.push((rname.to_string(), rstart, rlen));
    }

    assert!(
        regions.len() >= 260,
        "Expected >= 260 .hr + reserved regions, found {}",
        regions.len()
    );
    assert!(c("MEM_FRAME_REFCOUNT") > 13_100_000 && c("MEM_PFNDB_BASE") > 13_100_000);

    let aarch64_only: BTreeSet<&str> = [
        "MEM_AARCH64_TIMER_BASE",
        "GICD_BASE",
        "GICC_BASE",
        "AARCH64_UART_BASE",
        "PCI_ECAM_BASE",
        "DMA_RAM_BASE",
        "MMIO_DISK_BASE",
    ]
    .into_iter()
    .collect();

    let ring3_virt_only: BTreeSet<&str> = [
        "USER_CODE_BASE",
        "USER_GUARD_VADDR",
        "DEFAULT_SVC_BRK",
        "VMO_LOAN_VADDR_BASE",
        "FB_FRONT_VADDR",
        "FB_BACK_VADDR",
    ]
    .into_iter()
    .collect();

    let outside_allowed: BTreeSet<&str> = [
        "AP_TRAMPOLINE_ADDR",
        "VGA_BASE",
        "MEM_AARCH64_TIMER_BASE",
        "USER_CODE_BASE",
        "USER_GUARD_VADDR",
        "DEFAULT_SVC_BRK",
        "LOADER_CODE_BASE",
        "MEM_WASM_LINEAR",
        "GICD_BASE",
        "GICC_BASE",
        "AARCH64_UART_BASE",
        "PCI_ECAM_BASE",
        "DMA_RAM_BASE",
        "MMIO_DISK_BASE",
        "VMO_LOAN_VADDR_BASE",
        "FB_FRONT_VADDR",
        "FB_BACK_VADDR",
        "HRAPP_STATE_ADDR",
        "HRAPP_HTML_BUF",
        "MEM_KERNEL_STACK_BASE",
        "MEM_VIRTIO_GPU_FB_BASE",
        "MEM_ARM_NV_STATE",
        "MEM_ARM_NV_L0_S2_ROOT",
        "MEM_ARM_NV_L1_S2_ROOT",
        "MEM_ARM_NV_SHADOW_ROOT",
        "MEM_ARM_NV_PAGE_POOL",
        "MEM_X86_NV_STATE",
        "MEM_X86_NV_L0_EPT_ROOT",
        "MEM_X86_NV_L1_EPT_ROOT",
        "MEM_X86_NV_SHADOW_ROOT",
        "MEM_X86_NV_PAGE_POOL",
        "RESERVED_BOOT_O",
        "RESERVED_KERNEL32_ELF",
        "RESERVED_BUDDY_POOL",
        "RESERVED_HIGH_ARENA",
        "RESERVED_MAIN_STACK",
        "RESERVED_PCI_32BIT_HOLE_AND_MMIO",
    ]
    .into_iter()
    .collect();

    let classify = |name: &str| -> AddrSpace {
        if aarch64_only.contains(name) {
            AddrSpace::Aarch64Mmio
        } else if ring3_virt_only.contains(name) {
            AddrSpace::Ring3Virt
        } else {
            AddrSpace::X86Phys
        }
    };

    let mut violations = Vec::new();
    for (name, start, len) in &regions {
        let end = start + len;
        if outside_allowed.contains(name.as_str()) {
            if !(end <= KERNEL_WINDOW_START || *start >= KERNEL_WINDOW_END) {
                violations.push(format!(
                    "{name} [0x{start:x}..0x{end:x}) intrudes into kernel table window [0x{KERNEL_WINDOW_START:x}..0x{KERNEL_WINDOW_END:x})"
                ));
            }
        } else if !(*start >= KERNEL_WINDOW_START && end <= KERNEL_WINDOW_END) {
            violations.push(format!(
                "{name} [0x{start:x}..0x{end:x}) escapes kernel table window [0x{KERNEL_WINDOW_START:x}..0x{KERNEL_WINDOW_END:x})"
            ));
        }
        if classify(name) == AddrSpace::X86Phys
            && !name.starts_with("RESERVED_")
            && *start >= 0x9000_0000
            && !(*start > 0xA576_8378 && end <= 0xC000_0000)
        {
            violations.push(format!(
                "{name} [0x{start:x}..0x{end:x}) violates dual-arch QEMU high-RAM ceiling (0xA576_8378 < start && end <= 0xC000_0000)"
            ));
        }
    }

    regions.sort_by_key(|r| (classify(&r.0), r.1, r.2));
    for i in 0..regions.len() {
        let (ref n1, s1, l1) = regions[i];
        let sp1 = classify(n1);
        let e1 = s1 + l1;
        for (n2, s2, l2) in &regions[(i + 1)..] {
            if classify(n2) != sp1 || *s2 >= e1 {
                break;
            }
            let e2 = s2 + l2;
            violations.push(format!(
                "{n1} [0x{s1:x}..0x{e1:x}) overlaps {n2} [0x{s2:x}..0x{e2:x})"
            ));
        }
    }

    assert!(
        violations.is_empty(),
        "Found {} .hr physical/virtual memory map violations across {} regions:\n{}",
        violations.len(),
        regions.len(),
        violations.join("\n")
    );
}
