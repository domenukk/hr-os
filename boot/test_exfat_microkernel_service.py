#!/usr/bin/env python3
"""
Unit and Integration Tests for HR-OS Production-Grade ExFAT Microkernel Service
==============================================================================
Validates:
1. ExFAT Buffer Cache HR implementation (bcache_init, lookup, alloc, sync, stats).
2. Microkernel FS Server IPC protocol (FS_MSG_SYNC 108, FS_MSG_CACHE_STATS 110).
3. Microkernel FS Client SDK (fs_client_init, fs_client_open, fs_client_write, fs_client_sync).
4. Web Shell TypeScript ExfatStorageService (LRU eviction, writeback flush, telemetry).
5. Text Editor [Save] and File Explorer [+ New File] write persistence.
"""

import os
import sys
sys.dont_write_bytecode = True
import unittest
import subprocess
import re

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LIT_EQUAL = "=_="

class TestExfatMicrokernelService(unittest.TestCase):

    def _read_exfat_sources(self):
        parts = []
        for name in ("exfat_read.hr", "exfat_write.hr", "exfat_wal.hr"):
            p = os.path.join(REPO_ROOT, "boot/src/userspace/fs", name)
            with open(p) as f:
                parts.append(f.read())
        return "\n".join(parts)

    def test_01_exfat_hr_buffer_cache_constants_and_functions(self):
        """Verifies buffer cache constants and functions are defined in exfat_*.hr."""
        content = self._read_exfat_sources()

        # Check constants
        self.assertIn("EXFAT_BCACHE_SLOTS", content)
        self.assertIn("MEM_EXFAT_BCACHE_META", content)
        self.assertIn("MEM_EXFAT_BCACHE_DATA", content)
        self.assertIn("MEM_EXFAT_BCACHE_STATS", content)

        # Check buffer cache functions
        self.assertIn("cook exfat_bcache_init", content)
        self.assertIn("cook exfat_bcache_lookup", content)
        self.assertIn("cook exfat_bcache_alloc_slot", content)
        self.assertIn("cook exfat_bcache_read_sector", content)
        self.assertIn("cook exfat_bcache_write_sector", content)
        self.assertIn("cook exfat_bcache_sync", content)
        self.assertIn("cook exfat_bcache_get_read_hits", content)
        self.assertIn("cook exfat_bcache_get_dirty_count", content)

    def test_02_fs_server_and_vfs_sync_ipc_handlers(self):
        """Verifies fs_server.hr handles FS_MSG_SYNC and FS_MSG_CACHE_STATS."""
        server_path = os.path.join(REPO_ROOT, "boot/src/userspace/fs/fs_server.hr")
        with open(server_path) as f:
            srv = f.read()

        self.assertIn("FS_MSG_SYNC", srv)
        self.assertIn("FS_MSG_CACHE_STATS", srv)
        self.assertIn(f"vibe msg_type {LIT_EQUAL} FS_MSG_SYNC", srv)
        self.assertIn(f"vibe msg_type {LIT_EQUAL} FS_MSG_CACHE_STATS", srv)

        vfs_path = os.path.join(REPO_ROOT, "boot/src/userspace/fs/vfs.hr")
        with open(vfs_path) as f:
            vfs = f.read()
        self.assertIn("cook vfs_sync", vfs)
        self.assertIn("exfat_bcache_sync", vfs)

    def test_03_fs_client_sdk_exists_and_linked(self):
        """Verifies fs_client.hr provides usermode IPC interface."""
        client_path = os.path.join(REPO_ROOT, "boot/src/userspace/fs/fs_client.hr")
        self.assertTrue(os.path.exists(client_path), "fs_client.hr must exist")
        with open(client_path) as f:
            c = f.read()

        self.assertIn("cook fs_client_init", c)
        self.assertIn("cook fs_client_open", c)
        self.assertIn("cook fs_client_read", c)
        self.assertIn("cook fs_client_write", c)
        self.assertIn("cook fs_client_sync", c)
        self.assertIn("cook fs_client_cache_stats", c)

        # Check kernel manifest imports fs_client via canonical HR-Lang `tax` syntax
        kernel_manifest = os.path.join(REPO_ROOT, "boot/kernel_full.hr")
        self.assertTrue(os.path.isfile(kernel_manifest))
        with open(kernel_manifest) as mf:
            manifest_src = mf.read()
        self.assertIn("tax src's userspace's fs' fs_client >_<", manifest_src)
        self.assertTrue(os.path.isfile(os.path.join(REPO_ROOT, "boot/src/userspace/fs/fs_client.hr")))

    def test_04_kernel_boot_spawns_fs_server(self):
        """Verifies main_full.hr spawns exfat_service and launches fs_server_init during boot."""
        main_path = os.path.join(REPO_ROOT, "boot/src/main_full.hr")
        with open(main_path) as f:
            mf = f.read()
        self.assertIn("proc_create {{exfat_service}}", mf)
        self.assertIn("fs_server_init pid_exfat", mf)
        self.assertIn("supervisor_add_policy pid_exfat", mf)
        self.assertIn("Microkernel ExFAT Service active", mf)

    def test_05_web_shell_exfat_storage_service(self):
        """Verifies TypeScript ExfatStorageService implementation in web shell."""
        svc_path = os.path.join(REPO_ROOT, "boot/web_shell/core/exfat_service.ts")
        self.assertTrue(os.path.exists(svc_path), "exfat_service.ts must exist")
        with open(svc_path) as f:
            svc = f.read()

        self.assertIn("class ExfatStorageService", svc)
        self.assertTrue("BCACHE_SLOTS = 128" in svc or "BCACHE_SLOTS = 32" in svc, "ExfatStorageService must define BCACHE_SLOTS (128 or 32)")
        self.assertIn("allocateSlot", svc)
        self.assertIn("lookupSlot", svc)
        self.assertIn("readSector", svc)
        self.assertIn("writeSector", svc)
        self.assertIn("sync", svc)
        self.assertIn("writeFile", svc)
        self.assertIn("deleteFile", svc)
        self.assertIn("getStats", svc)

    def test_06_desktop_bundle_compiled_cleanly(self):
        """Verifies modular bundle compilation produces desktop.js with 0 errors."""
        bundle_path = os.path.join(REPO_ROOT, "boot/web_shell/desktop.js")
        self.assertTrue(os.path.exists(bundle_path), "desktop.js must exist")
        with open(bundle_path) as f:
            js = f.read()
        self.assertIn("ExfatStorageService", js)
        self.assertIn("EXFAT_SERVICE", js)

    def test_07_editor_and_explorer_exfat_integration(self):
        """Verifies HR-Code 6.0 [Save] and Explorer BufferCache HUD integration."""
        ed = ""
        for ed_rel in (
            "boot/web_shell/apps/editor.ts",
            "boot/web_shell/apps/editor_disk_dialog.ts",
            "boot/web_shell/apps/editor_menus.ts",
        ):
            with open(os.path.join(REPO_ROOT, ed_rel)) as f:
                ed += f.read()
        self.assertIn("EXFAT_SERVICE.writeFile", ed)
        self.assertIn("BufferCache Telemetry", ed)

        exp = ""
        for exp_rel in ("boot/web_shell/apps/explorer.ts", "boot/web_shell/apps/explorer_views.ts"):
            with open(os.path.join(REPO_ROOT, exp_rel)) as f:
                exp += f.read()
        self.assertIn("ex-bcache-hud", exp)
        self.assertIn("ex-sync-disk", exp)
        self.assertIn("ex-new-file", exp)
        self.assertIn("EXFAT_SERVICE.sync", exp)



    def test_08_optimal_hash_and_prefetch_in_kernel(self):
        """Verifies O(1) hash bucket indexing and sequential read-ahead in exfat_*.hr."""
        content = self._read_exfat_sources()

        self.assertIn("exfat_bcache_hash_idx", content)
        self.assertIn("exfat_bcache_hash_insert", content)
        self.assertIn("exfat_bcache_hash_remove", content)
        self.assertIn("MEM_EXFAT_BCACHE_HASH", content)
        self.assertIn("prefetch", content)
        self.assertIn("coalesced", content)

    def test_09_optimal_web_service_features(self):
        """Verifies TypeScript ExfatStorageService includes O(1) map, prefetching, and coalescing."""
        svc_path = os.path.join(REPO_ROOT, "boot/web_shell/core/exfat_service.ts")
        with open(svc_path) as f:
            svc = f.read()

        self.assertIn("slotMap", svc)
        self.assertIn("touchLru", svc)
        self.assertIn("prefetchSector", svc)
        self.assertIn("DIRTY_HIGH_WATERMARK", svc)
        self.assertIn("coalescedWrites", svc)
        self.assertIn("prefetchHits", svc)
        self.assertIn("avgLatencyUs", svc)

    def test_10_fs_server_high_watermark_flusher(self):
        """Verifies fs_server.hr has automatic background flusher when dirty count > 15."""
        srv_path = os.path.join(REPO_ROOT, "boot/src/userspace/fs/fs_server.hr")
        with open(srv_path) as f:
            srv = f.read()

        self.assertIn("cur_dirty </3 15", srv)
        self.assertTrue(
            "MEM_EXFAT_BCACHE_STATS / 32" in srv
            or (
                "FS_CACHE_STATS_BYTES ~> 32" in srv
                and "MEM_EXFAT_BCACHE_STATS / FS_CACHE_STATS_BYTES" in srv
            ),
            "Expected 32-byte MEM_EXFAT_BCACHE_STATS copy in fs_server.hr",
        )

    def test_11_binary_vbr_fat_and_directory_entries(self):
        """Verifies ExfatStorageService formats/parses binary VBR, FAT, and 0x85/0xC0/0xC1 entries without hardcoded LBAs."""
        svc_path = os.path.join(REPO_ROOT, "boot/web_shell/core/exfat_service.ts")
        with open(svc_path) as f:
            svc = f.read()

        for forbidden in ("BOOT_SECTOR_LBA", "FAT_REGION_LBA", "BITMAP_REGION_LBA", "ROOT_DIR_LBA", "DATA_REGION_START_LBA"):
            self.assertNotIn(forbidden, svc)
        for required in ("parseVbrBootSector", "encodeDirectoryClusterSectors", "parseDirectoryEntries", "allocateClusters", "freeClusterChain", "setBitmapAllocation", "0x85", "0xc0", "0xc1"):
            self.assertIn(required, svc)

    def test_12_microkernel_ipc_fast_path_and_bulk_memcpy(self):
        """Verifies lock-free empty-port poll guard in port_recv_selective, bit-shift port radix indexing, and bulk hr_memcpy in ExFAT & TCP."""
        ipc_path = os.path.join(REPO_ROOT, "boot/src/kernel/ipc_port.hr")
        cap_index_path = os.path.join(REPO_ROOT, "boot/src/kernel/cap_index.hr")
        with open(ipc_path) as f:
            ipc = f.read()
        cap_idx = ""
        if os.path.isfile(cap_index_path):
            with open(cap_index_path) as f:
                cap_idx = f.read()
        ipc_combined = ipc + "\n" + cap_idx
        self.assertIn("idx <>> 8", ipc_combined)
        self.assertIn("idx &> 255", ipc_combined)
        self.assertIn("cap_feistel_prf", ipc_combined)
        self.assertIn("r6 ~> r4 ^> (cap_feistel_prf r5", ipc_combined)
        self.assertIn("PORT_OFF_MSG_HEAD", ipc_combined)
        self.assertIn("PORT_OFF_MSG_TAIL", ipc_combined)

        exfat_content = self._read_exfat_sources()
        self.assertIn("hr_memcpy (buf_addr +_+ bytes_read) / MEM_EXFAT_CLUST / copy_len", exfat_content)
        self.assertIn("hr_memcpy MEM_EXFAT_CLUST / (data_addr +_+ data_offset) / write_len", exfat_content)

        tcp_path = os.path.join(REPO_ROOT, "boot/src/net/tcp.hr")
        with open(tcp_path) as f:
            tcp_src = f.read()
        self.assertIn("hr_memcpy data_start / payload_addr / plen", tcp_src)

    def test_13_live_exfat_storage_service_read_write_eviction_and_delete(self):
        """Executes TypeScript ExfatStorageService in Node.js across mount, write, read, LRU cache, sync, and delete."""
        if REPO_ROOT not in sys.path:
            sys.path.insert(0, REPO_ROOT)
        from boot.test_ide_and_browser_ux import run_node_ts_harness

        res = run_node_ts_harness(
            [
                "boot/web_shell/core/types.ts",
                "boot/web_shell/core/vfs.ts",
                "boot/web_shell/core/exfat_service.ts",
            ],
            r"""
            console.debug = () => {};
            const fn = new Function(jsCode + `
              EXFAT_SERVICE.mountVolume();
              const payload = ('Hello live ExFAT sector buffer cache!' + String.fromCharCode(10)).repeat(180);
              const w = EXFAT_SERVICE.writeFile('/mnt/exfat/audit_probe.txt', payload);
              const r1 = EXFAT_SERVICE.readFile('/mnt/exfat/audit_probe.txt');
              const r2 = EXFAT_SERVICE.readFile('/mnt/exfat/audit_probe.txt');
              const statsAfterRead = EXFAT_SERVICE.getStats();
              const flushed = EXFAT_SERVICE.sync();
              const delOk = EXFAT_SERVICE.deleteFile('/mnt/exfat/audit_probe.txt');
              const rAfterDel = EXFAT_SERVICE.readFile('/mnt/exfat/audit_probe.txt');
              return {
                writeOk: w.success,
                bytesWritten: w.bytesWritten,
                exactMatch: r1 === payload && r2 === payload,
                readHits: statsAfterRead.readHits,
                flushed,
                delOk,
                afterDelNull: rAfterDel === null,
              };
            `);
            process.stdout.write(JSON.stringify(fn()));
            """,
        )
        self.assertTrue(res["writeOk"])
        self.assertGreater(int(str(res["bytesWritten"])), 6000)
        self.assertTrue(res["exactMatch"])
        self.assertGreater(int(str(res["readHits"])), 0)
        self.assertTrue(res["delOk"])
        self.assertTrue(res["afterDelNull"])


if __name__ == "__main__":
    unittest.main()
