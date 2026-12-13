/* Pure Ring-3 (CPL=3) userspace entry and HROS_SYS_* syscall shims for boot/flm_user.elf.
 *
 * Contains zero privileged instructions and zero Ring-0 runtime_nostd objects.
 */

#include <stddef.h>
#include <stdint.h>

enum {
    POSIX_SYS_WRITE = 1,
    POSIX_SYS_EXIT = 60,
    HROS_SYS_TICKS = 0x1003,
    HROS_SYS_NET_SEND = 0x1004,
    HROS_SYS_NET_RECV = 0x1005,
    HROS_SYS_EXFAT_OP = 0x1006,
    HROS_SYS_BLK_OP = 0x1011,
    HROS_SYS_DRV_INFO = 0x1012,
    HROS_SYS_DEV_MAP = 0x1013,
    HROS_SYS_DMA_ALLOC = 0x1014,
};

enum {
    EXFAT_OP_MOUNT = 1,
    EXFAT_OP_FIND = 2,
    EXFAT_OP_FOUND_SIZE = 3,
    EXFAT_OP_READ = 4,
    EXFAT_OP_WRITE = 5,
    EXFAT_OP_SYNC = 6,
};

enum {
    BLK_OP_INFO = 1,
    BLK_OP_READ_SECTORS = 2,
    BLK_OP_WRITE_SECTORS = 3,
    BLK_OP_FLUSH = 4,
};

enum {
    RING3_NET_FRAME_CAP = 2048,
    ERRNO_EFAULT = -14,
    ERRNO_ENOSYS = -38,
    FLM_DEFAULT_MAX_TOKENS = 4,
    FLM_OUT_BUF_CAP = 4096,
};

struct Ring3BlkIoReq {
    uint64_t lba;
    uint32_t sector_count;
    uint32_t flags;
    uint64_t buf_ptr;
};

static inline int64_t hros_syscall0(int64_t nr) {
    int64_t ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(nr) : "rcx", "r11", "memory");
    return ret;
}

static inline int64_t hros_syscall1(int64_t nr, uintptr_t a1) {
    int64_t ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(nr), "D"(a1) : "rcx", "r11", "memory");
    return ret;
}

static inline int64_t hros_syscall2(int64_t nr, uintptr_t a1, uintptr_t a2) {
    int64_t ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(nr), "D"(a1), "S"(a2) : "rcx", "r11", "memory");
    return ret;
}

static inline int64_t hros_syscall3(int64_t nr, uintptr_t a1, uintptr_t a2, uintptr_t a3) {
    int64_t ret;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(nr), "D"(a1), "S"(a2), "d"(a3)
                     : "rcx", "r11", "memory");
    return ret;
}

static inline int64_t hros_syscall4(
    int64_t nr, uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t a4
) {
    int64_t ret;
    register uintptr_t r10 __asm__("r10") = a4;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(nr), "D"(a1), "S"(a2), "d"(a3), "r"(r10)
                     : "rcx", "r11", "memory");
    return ret;
}

int64_t hr_get_ticks(void) {
    return hros_syscall0(HROS_SYS_TICKS);
}

int64_t e1000_send(int64_t buf, int64_t len) {
    if (buf <= 0 || len <= 0) {
        return -1;
    }
    return hros_syscall2(HROS_SYS_NET_SEND, (uintptr_t)buf, (uintptr_t)len);
}

int64_t e1000_recv(int64_t buf) {
    if (buf <= 0) {
        return 0;
    }
    return hros_syscall2(HROS_SYS_NET_RECV, (uintptr_t)buf, RING3_NET_FRAME_CAP);
}

int64_t vfs_mount_exfat(void) {
    return hros_syscall4(HROS_SYS_EXFAT_OP, EXFAT_OP_MOUNT, 0, 0, 0);
}

int64_t exfat_find_file(const uint8_t *name_ptr) {
    if (name_ptr == NULL) {
        return -1;
    }
    return hros_syscall4(HROS_SYS_EXFAT_OP, EXFAT_OP_FIND, (uintptr_t)name_ptr, 0, 0);
}

int64_t exfat_get_found_size(void) {
    return hros_syscall4(HROS_SYS_EXFAT_OP, EXFAT_OP_FOUND_SIZE, 0, 0, 0);
}

size_t exfat_read_file(const uint8_t *name_ptr, uintptr_t buf_addr, size_t max_len) {
    if (name_ptr == NULL || buf_addr == 0 || max_len == 0) {
        return 0;
    }
    int64_t rc = hros_syscall4(
        HROS_SYS_EXFAT_OP, EXFAT_OP_READ, (uintptr_t)name_ptr, buf_addr, max_len
    );
    return rc > 0 ? (size_t)rc : 0;
}

int64_t exfat_write_file(const uint8_t *name_ptr, uintptr_t buf_addr, size_t len) {
    if (name_ptr == NULL) {
        return -1;
    }
    return hros_syscall4(
        HROS_SYS_EXFAT_OP, EXFAT_OP_WRITE, (uintptr_t)name_ptr, buf_addr, len
    );
}

int64_t exfat_bcache_sync(void) {
    return hros_syscall4(HROS_SYS_EXFAT_OP, EXFAT_OP_SYNC, 0, 0, 0);
}

int64_t hr_blk_info(uint8_t *out_info) {
    if (out_info == NULL) {
        return ERRNO_EFAULT;
    }
    return hros_syscall2(HROS_SYS_BLK_OP, BLK_OP_INFO, (uintptr_t)out_info);
}

int64_t hr_blk_read_sectors(uint64_t lba, uint32_t sector_count, uint8_t *dst) {
    if (dst == NULL) {
        return ERRNO_EFAULT;
    }
    struct Ring3BlkIoReq req = {lba, sector_count, 0, (uint64_t)(uintptr_t)dst};
    return hros_syscall2(HROS_SYS_BLK_OP, BLK_OP_READ_SECTORS, (uintptr_t)&req);
}

int64_t hr_blk_write_sectors(uint64_t lba, uint32_t sector_count, const uint8_t *src) {
    if (src == NULL) {
        return ERRNO_EFAULT;
    }
    struct Ring3BlkIoReq req = {lba, sector_count, 0, (uint64_t)(uintptr_t)src};
    return hros_syscall2(HROS_SYS_BLK_OP, BLK_OP_WRITE_SECTORS, (uintptr_t)&req);
}

int64_t hr_blk_flush(void) {
    return hros_syscall2(HROS_SYS_BLK_OP, BLK_OP_FLUSH, 0);
}

int64_t hr_drv_list(uint8_t *out_entries, size_t max_entries) {
    if (out_entries == NULL) {
        return ERRNO_EFAULT;
    }
    return hros_syscall2(HROS_SYS_DRV_INFO, (uintptr_t)out_entries, max_entries);
}

int64_t hr_dev_map(int64_t dev_kind, uint8_t *out_info) {
    if (out_info == NULL) {
        return ERRNO_EFAULT;
    }
    return hros_syscall2(HROS_SYS_DEV_MAP, (uintptr_t)dev_kind, (uintptr_t)out_info);
}

int64_t hr_dma_alloc(size_t byte_len, uint8_t *out_info) {
    if (out_info == NULL) {
        return ERRNO_EFAULT;
    }
    return hros_syscall2(HROS_SYS_DMA_ALLOC, byte_len, (uintptr_t)out_info);
}

int64_t tcp_send_response(int64_t a0, int64_t a1, int64_t a2) {
    (void)a0;
    (void)a1;
    (void)a2;
    return ERRNO_ENOSYS;
}

typedef void (*init_fn_t)(void);
extern init_fn_t __init_array_start[] __attribute__((weak));
extern init_fn_t __init_array_end[] __attribute__((weak));
extern void save_pristine_tdata(void) __attribute__((weak));

struct LinuxStatvfs64 {
    uint64_t f_bsize;
    uint64_t f_frsize;
    uint64_t f_blocks;
    uint64_t f_bfree;
    uint64_t f_bavail;
    uint64_t f_files;
    uint64_t f_ffree;
    uint64_t f_favail;
    uint64_t f_fsid;
    uint64_t f_flag;
    uint64_t f_namemax;
    int32_t f_spare[6];
};

extern int statvfs64(const char *path, struct LinuxStatvfs64 *buf);
extern int64_t hr_chat_ping(int64_t a, int64_t b);
extern int64_t hr_chat_bump_turn(int64_t current, int64_t delta);
extern ptrdiff_t hr_flm_venus_probe_and_selftest(uint8_t *out_ptr, size_t out_cap);
extern ptrdiff_t hr_flm_run_http_daemon(const uint8_t *addr_ptr, size_t addr_len, size_t max_reqs);
extern ptrdiff_t hr_flm_dispatch_http(
    const uint8_t *method_ptr,
    size_t method_len,
    const uint8_t *url_ptr,
    size_t url_len,
    const uint8_t *body_ptr,
    size_t body_len,
    uint8_t *out_ptr,
    size_t out_cap
);

extern ptrdiff_t hr_flm_generate_once(
    const uint8_t *model_dir_ptr,
    size_t model_dir_len,
    const uint8_t *prompt_ptr,
    size_t prompt_len,
    size_t max_tokens,
    uint8_t *out_ptr,
    size_t out_cap
);

static uint8_t g_flm_out_buf[FLM_OUT_BUF_CAP];

static void flm_write_all(const char *msg, size_t len) {
    (void)hros_syscall3(POSIX_SYS_WRITE, 1, (uintptr_t)msg, len);
}

static int is_http_200(const uint8_t *buf, ptrdiff_t len) {
    return len >= 12 && buf[9] == '2' && buf[10] == '0' && buf[11] == '0';
}

__attribute__((noreturn)) void flm_user_main(void) {
    if (save_pristine_tdata != NULL) {
        save_pristine_tdata();
    }
    for (init_fn_t *fn = __init_array_start; fn < __init_array_end; ++fn) {
        if (*fn != NULL) {
            (*fn)();
        }
    }

    g_flm_out_buf[0] = 0;
    ptrdiff_t probe_len = hr_flm_venus_probe_and_selftest(g_flm_out_buf, sizeof(g_flm_out_buf));
    if (probe_len > 0) {
        flm_write_all((const char *)g_flm_out_buf, (size_t)probe_len);
        flm_write_all("\n", 1);
    } else if (probe_len < 0) {
        size_t diag_len = 0;
        while (diag_len < sizeof(g_flm_out_buf) && g_flm_out_buf[diag_len] != 0) {
            ++diag_len;
        }
        if (diag_len > 0) {
            flm_write_all((const char *)g_flm_out_buf, diag_len);
            flm_write_all("\n", 1);
        } else {
            static const char kProbeErr[] = "[HROS-FLM-VENUS] probe/selftest error\n";
            flm_write_all(kProbeErr, sizeof(kProbeErr) - 1);
        }
        (void)hros_syscall1(POSIX_SYS_EXIT, (uintptr_t)(-probe_len));
    }

    int64_t ping_val = hr_chat_ping(2, 3);
    int64_t bump_val = hr_chat_bump_turn(0, 1);
    if (ping_val != 6 || bump_val != 1) {
        static const char kHrErr[] = "[HROS-FLM-RPC] native_hr=FAIL\n";
        flm_write_all(kHrErr, sizeof(kHrErr) - 1);
        (void)hros_syscall1(POSIX_SYS_EXIT, 11);
    }

    struct LinuxStatvfs64 sv;
    int sv_rc = statvfs64("/mnt/exfat", &sv);
    if (sv_rc != 0 || sv.f_bsize == 0 || sv.f_bavail == 0) {
        static const char kSvErr[] = "[HROS-FLM-RPC] statvfs64=FAIL\n";
        flm_write_all(kSvErr, sizeof(kSvErr) - 1);
        (void)hros_syscall1(POSIX_SYS_EXIT, 13);
    }

    static const char kGet[] = "GET";
    static const char kPost[] = "POST";
    static const char kStatusUrl[] = "/api/kernel/app/flm-chat/status";
    static const char kModelsUrl[] = "/api/kernel/app/flm-chat/models";
    static const char kGenUrl[] = "/api/kernel/app/flm-chat/generate";
    static const char kGenBody[] =
        "{\"model_dir\":\"/mnt/exfat\",\"prompt\":\"hello\",\"max_tokens\":2,\"greedy\":true}";
    ptrdiff_t st_len = hr_flm_dispatch_http(
        (const uint8_t *)kGet, sizeof(kGet) - 1,
        (const uint8_t *)kStatusUrl, sizeof(kStatusUrl) - 1,
        NULL, 0, g_flm_out_buf, sizeof(g_flm_out_buf)
    );
    int st_ok = is_http_200(g_flm_out_buf, st_len);
    ptrdiff_t md_len = hr_flm_dispatch_http(
        (const uint8_t *)kGet, sizeof(kGet) - 1,
        (const uint8_t *)kModelsUrl, sizeof(kModelsUrl) - 1,
        NULL, 0, g_flm_out_buf, sizeof(g_flm_out_buf)
    );
    int md_ok = is_http_200(g_flm_out_buf, md_len);
    ptrdiff_t g1_len = hr_flm_dispatch_http(
        (const uint8_t *)kPost, sizeof(kPost) - 1,
        (const uint8_t *)kGenUrl, sizeof(kGenUrl) - 1,
        (const uint8_t *)kGenBody, sizeof(kGenBody) - 1,
        g_flm_out_buf, sizeof(g_flm_out_buf)
    );
    int g1_ok = is_http_200(g_flm_out_buf, g1_len);
    ptrdiff_t g2_len = hr_flm_dispatch_http(
        (const uint8_t *)kPost, sizeof(kPost) - 1,
        (const uint8_t *)kGenUrl, sizeof(kGenUrl) - 1,
        (const uint8_t *)kGenBody, sizeof(kGenBody) - 1,
        g_flm_out_buf, sizeof(g_flm_out_buf)
    );
    int g2_ok = is_http_200(g_flm_out_buf, g2_len);
    if (st_ok && md_ok && g1_ok && g2_ok) {
        static const char kRpcOk[] =
            "[HROS-FLM-RPC] native_hr=PASS statvfs64=PASS status=200 models=200 session_gen=200\n";
        flm_write_all(kRpcOk, sizeof(kRpcOk) - 1);
    } else {
        static const char kRpcFail[] = "[HROS-FLM-RPC] http_dispatch=FAIL\n";
        flm_write_all(kRpcFail, sizeof(kRpcFail) - 1);
        (void)hros_syscall1(POSIX_SYS_EXIT, 12);
    }

    if (exfat_find_file((const uint8_t *)"flm_daemon.cfg") == 0) {
        static const char kDaemonAddr[] = "127.0.0.1:18081";
        static const char kDaemonMsg[] = "[HROS-FLM-DAEMON] listening=127.0.0.1:18081\n";
        flm_write_all(kDaemonMsg, sizeof(kDaemonMsg) - 1);
        (void)hr_flm_run_http_daemon(
            (const uint8_t *)kDaemonAddr, sizeof(kDaemonAddr) - 1, 0
        );
        (void)hros_syscall1(POSIX_SYS_EXIT, 0);
    }

    static const char kModelDir[] = "/mnt/exfat";
    static const char kPrompt[] = "hello";
    ptrdiff_t n = hr_flm_generate_once(
        (const uint8_t *)kModelDir,
        sizeof(kModelDir) - 1,
        (const uint8_t *)kPrompt,
        sizeof(kPrompt) - 1,
        FLM_DEFAULT_MAX_TOKENS,
        g_flm_out_buf,
        sizeof(g_flm_out_buf)
    );
    if (n >= 0) {
        static const char kPrefix[] = "[HROS-FLM] generate_once=PASS out=";
        flm_write_all(kPrefix, sizeof(kPrefix) - 1);
        flm_write_all((const char *)g_flm_out_buf, (size_t)n);
        flm_write_all("\n", 1);
        (void)hros_syscall1(POSIX_SYS_EXIT, 0);
    } else {
        static const char kErr[] = "[HROS-FLM] generation failed\n";
        flm_write_all(kErr, sizeof(kErr) - 1);
        (void)hros_syscall1(POSIX_SYS_EXIT, (uintptr_t)(-n));
    }
    for (;;) {
        __asm__ volatile("pause");
    }
}

__attribute__((naked, noreturn)) void _flm_user_start(void) {
    __asm__ volatile(
        "xor %%rbp, %%rbp\n\t"
        "and $-16, %%rsp\n\t"
        "call flm_user_main\n\t"
        "ud2\n\t"
        ::: "memory"
    );
}
