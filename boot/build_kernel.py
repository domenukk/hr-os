#!/usr/bin/env python3
"""Unified kernel manifest generator and build pipeline for HR-OS."""

from __future__ import annotations

import os
import pathlib
import re
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True

import time
from typing import Callable

_BOOT_DIR = str(pathlib.Path(__file__).resolve().parent)
if _BOOT_DIR not in sys.path:
    sys.path.insert(0, _BOOT_DIR)

from hr_lang_paths import resolve_hr_lang_root
from link_servo_aarch64 import build_servo_user_aarch64
from link_servo_elf import (
    RING0_LIBC_ARCHIVE_REL,
    SLIM_LIBC_ARCHIVE_REL,
    SLIM_LIBC_TARGET_DIR,
    build_servo_user,
    cargo_offline_args,
    find_servo_archive,
    link_servo_kernel_elf,
    patch_elf_osabi_none,
    resolve_servo_checkout_root,
    resolve_static_archive,
)

PROJECT_ROOT = pathlib.Path(__file__).resolve().parent.parent

__all__ = [
    "FULL_KERNEL_MANIFEST",
    "PROJECT_ROOT",
    "SERIAL_KERNEL_BODY",
    "build_aarch64",
    "build_avf_aarch64",
    "build_servo_kernel",
    "build_servo_user",
    "build_standalone_kernel",
    "find_servo_archive",
    "link_servo_kernel_elf",
    "main",
    "patch_elf_osabi_none",
    "resolve_servo_checkout_root",
    "resolve_static_archive",
    "write_manifest_idempotent",
]

FULL_KERNEL_MANIFEST = """\
~//~ HR-OS Full Kernel Manifest (resolved via HR-Lang native `tax` module & package imports)
tax src's types >_<
tax src's kernel's constants >_<
tax src's net's constants >_<
tax src's kernel's ffi >_<
tax src's kernel's interrupts >_<
tax src's kernel's mem >_<
tax src's hal's canvas >_<
tax src's hal's traits >_<
tax src's hal's console >_<
tax src's hal's console_host >_<
tax src's hal's platform_host >_<
tax src's hal's timer >_<
tax src's hal's app >_<
tax src's drivers' serial >_<
tax src's drivers' vga >_<
tax src's drivers' keyboard >_<
tax src's drivers' pci >_<
tax src's drivers' virtio_ring >_<
tax src's drivers >_<
tax src's net's ethernet >_<
tax src's net's ipv4 >_<
tax src's net's arp >_<
tax src's net's icmp >_<
tax src's net's tcp >_<
tax src's net's udp >_<
tax src's net's http >_<
tax src's net's http2 >_<
tax src's net's tls >_<
tax src's net's quic >_<
tax src's net's dispatch >_<
tax src's kernel's sync >_<
tax src's kernel's ipc_port >_<
tax src's kernel's process >_<
tax src's kernel's fd_table >_<
tax src's kernel's ramfs >_<
tax src's kernel's vfs >_<
tax src's kernel's ipc >_<
tax src's kernel's loader >_<
tax src's kernel's interrupt_route >_<
tax src's kernel's ipc_shm >_<
tax src's kernel's jobs >_<
tax src's kernel's acpi >_<
tax src's kernel's smp >_<
tax src's kernel's usermode >_<
tax src's kernel's userslice >_<
tax src's kernel's exec >_<
tax src's kernel's panic >_<
tax src's kernel's epoll >_<
tax src's kernel's ioring >_<
tax src's kernel's pager >_<
tax src's kernel's rendezvous >_<
tax src's kernel's vmo >_<
tax src's kernel's arm_nv >_<
tax src's kernel's x86_nv >_<
tax src's kernel's syscall >_<
tax src's userspace's drivers >_<
tax src's userspace's fs' exfat_read >_<
tax src's userspace's fs' exfat_write >_<
tax src's userspace's fs' exfat_wal >_<
tax src's userspace's fs' exfat_ls >_<
tax src's userspace's fs' vfs >_<
tax src's userspace's fs' fs_server >_<
tax src's userspace's fs' fs_client >_<
tax src's userspace's net >_<
tax src's gui's hrapp >_<
tax src's apps' snake >_<
tax src's apps' calc >_<
tax src's apps' editor >_<
tax src's apps' compiler_app >_<
tax src's apps' sysinfo >_<
tax src's apps' procmgr >_<
tax src's apps' exfat_service >_<
tax src's apps' supervisor >_<
tax src's apps' vs6_backend >_<
tax src's kernel's scheduler >_<
tax src's shell's shell >_<
tax src's shell's httpd_bg >_<
tax src's shell's serial_shell >_<
tax src's main_full >_<
"""

SERIAL_KERNEL_BODY = """\
~//~ @include src/types/structs.hr
~//~ @include src/kernel/constants.hr
~//~ @include src/net/constants.hr
~//~ @include src/kernel/ffi.hr
~//~ @include src/kernel/interrupts.hr
~//~ @include src/kernel/mem.hr
~//~ @include src/hal/canvas.hr
~//~ @include src/hal/traits.hr
~//~ @include src/hal/console.hr
~//~ @include src/hal/console_host.hr
~//~ @include src/hal/platform_host.hr
~//~ @include src/hal/timer.hr
~//~ @include src/hal/app.hr
~//~ @include src/drivers/serial.hr
~//~ @include src/drivers/vga.hr
~//~ @include src/drivers/keyboard.hr
~//~ @include src/drivers/pci.hr
~//~ @include src/drivers/virtio_ring.hr
~//~ @include src/drivers/virtio_net.hr
~//~ @include src/drivers/virtio_gpu.hr
~//~ @include src/drivers/virtio_blk.hr
~//~ @include src/drivers/virtio_snd.hr
~//~ @include src/drivers/virtio_rng.hr
~//~ @include src/drivers/virtio_console.hr
~//~ @include src/drivers/virtio_input.hr
~//~ @include src/drivers/e1000.hr
~//~ @include src/drivers/host_net.hr
~//~ @include src/drivers/fb.hr
~//~ @include src/drivers/font.hr
~//~ @include src/drivers/mouse.hr
~//~ @include src/drivers/nvme.hr
~//~ @include src/drivers/xhci.hr
~//~ @include src/net/ethernet.hr
~//~ @include src/net/ipv4.hr
~//~ @include src/net/arp.hr
~//~ @include src/net/icmp.hr
~//~ @include src/net/tcp.hr
~//~ @include src/net/udp.hr
~//~ @include src/net/dns.hr
~//~ @include src/net/dhcp.hr
~//~ @include src/net/http.hr
~//~ @include src/net/http2.hr
~//~ @include src/net/tls.hr
~//~ @include src/net/quic.hr
~//~ @include src/net/dispatch.hr
~//~ @include src/kernel/sync.hr
~//~ @include src/kernel/ipc_port.hr
~//~ @include src/kernel/process.hr
~//~ @include src/kernel/fd_table.hr
~//~ @include src/kernel/ramfs.hr
~//~ @include src/kernel/vfs.hr
~//~ @include src/kernel/ipc.hr
~//~ @include src/kernel/loader.hr
~//~ @include src/kernel/interrupt_route.hr
~//~ @include src/kernel/ipc_shm.hr
~//~ @include src/kernel/jobs.hr
~//~ @include src/kernel/acpi.hr
~//~ @include src/kernel/smp.hr
~//~ @include src/kernel/usermode.hr
~//~ @include src/kernel/userslice.hr
~//~ @include src/kernel/exec.hr
~//~ @include src/kernel/panic.hr
~//~ @include src/kernel/epoll.hr
~//~ @include src/kernel/ioring.hr
~//~ @include src/kernel/pager.hr
~//~ @include src/kernel/rendezvous.hr
~//~ @include src/kernel/vmo.hr
~//~ @include src/kernel/arm_nv.hr
~//~ @include src/kernel/x86_nv.hr
~//~ @include src/kernel/syscall.hr
~//~ @include src/userspace/drivers/serial_drv.hr
~//~ @include src/userspace/drivers/blk_drv.hr
~//~ @include src/userspace/drivers/net_drv.hr
~//~ @include src/userspace/drivers/gpu_drv.hr
~//~ @include src/userspace/drivers/hid_drv.hr
~//~ @include src/userspace/drivers/usb_msd_drv.hr
~//~ @include src/userspace/fs/exfat_read.hr
~//~ @include src/userspace/fs/exfat_write.hr
~//~ @include src/userspace/fs/exfat_wal.hr
~//~ @include src/userspace/fs/exfat_ls.hr
~//~ @include src/userspace/fs/vfs.hr
~//~ @include src/userspace/fs/fs_server.hr
~//~ @include src/userspace/fs/fs_client.hr
~//~ @include src/userspace/net/net_server.hr
~//~ @include src/apps/snake.hr
~//~ @include src/apps/calc.hr
~//~ @include src/apps/editor.hr
~//~ @include src/apps/compiler_app.hr
~//~ @include src/apps/sysinfo.hr
~//~ @include src/apps/procmgr.hr
~//~ @include src/apps/exfat_service.hr
~//~ @include src/apps/supervisor.hr
~//~ @include src/apps/vs6_backend.hr
~//~ @include src/kernel/scheduler.hr
~//~ @include src/shell/shell.hr
~//~ @include src/shell/httpd_bg.hr
~//~ @include src/shell/serial_shell.hr
~//~ @include src/main_serial.hr
"""


def write_manifest_idempotent(rel_out: str, content: str) -> None:
    out_path = PROJECT_ROOT / rel_out
    line_count = len(content.splitlines())
    if out_path.exists() and out_path.read_text(encoding="utf-8") == content:
        print(f"{rel_out} is unchanged ({line_count} lines)")
        return
    out_path.write_text(content, encoding="utf-8")
    print(f"Created {rel_out} ({line_count} lines)")


def _is_crate_archive_fresh(
    archive_path: pathlib.Path,
    crate_dir: pathlib.Path,
    extra_dep_dirs: tuple[pathlib.Path, ...] = (),
) -> bool:
    if not archive_path.is_file():
        return False
    arch_mtime = archive_path.stat().st_mtime
    for check_dir in (crate_dir, *extra_dep_dirs):
        for fixed_file in ("Cargo.toml", "build.rs"):
            cand = check_dir / fixed_file
            if cand.is_file() and cand.stat().st_mtime > arch_mtime:
                return False
        for json_spec in check_dir.glob("*.json"):
            if json_spec.is_file() and json_spec.stat().st_mtime > arch_mtime:
                return False
        src_dir = check_dir / "src"
        if src_dir.is_dir():
            for rs_file in src_dir.rglob("*.rs"):
                if rs_file.stat().st_mtime > arch_mtime:
                    return False
    return True


def _discover_llvm_bin_dirs() -> list[str]:
    dirs: list[str] = []
    for env_key in ("LLVM_SYS_211_PREFIX", "LLVM_SYS_180_PREFIX"):
        llvm_prefix = os.environ.get(env_key, "").strip()
        if llvm_prefix:
            dirs.append(f"{llvm_prefix}/bin")
    # Prefer LLVM 21 first for inkwell 0.11 / hr-lang compatibility, then other installed LLVM versions.
    for ver in (21, 22, 20, 19, 18):
        bin_dir = pathlib.Path(f"/usr/lib/llvm-{ver}/bin")
        if bin_dir.is_dir():
            dirs.append(str(bin_dir))
    return dirs


def _resolve_bin(preferred: str, fallback: str) -> str:
    base = preferred[:-3] if preferred.endswith(("-18", "-21")) else preferred
    candidates: list[str] = [preferred]
    if base.startswith(("ld.lld", "llvm-", "clang", "llc")):
        for ver in (21, 22, 20, 19, 18):
            vname = f"{base}-{ver}"
            if vname not in candidates:
                candidates.append(vname)
        if base not in candidates:
            candidates.append(base)
    for name in candidates:
        found = shutil.which(name)
        if found:
            return found
    for bin_dir in _discover_llvm_bin_dirs():
        for name in (preferred, base):
            candidate = pathlib.Path(bin_dir) / name
            if candidate.is_file() and os.access(candidate, os.X_OK):
                return str(candidate)
    return shutil.which(fallback) or preferred


def _lift_llvm18_ptrtoint_icmp_constexprs(ll_path: pathlib.Path) -> None:
    """Lifts LLVM-18 `br i1 icmp <pred> (i64 ptrtoint (ptr @sym to i64), i64 <imm>)` constexprs
    into explicit SSA instructions so LLVM 19-22 `llc` compiles HR-Lang IR cleanly."""
    if not ll_path.is_file():
        return
    src = ll_path.read_text(encoding="utf-8")
    pat = re.compile(
        r"^(\s*)br i1 icmp (\w+) \(i64 ptrtoint \(ptr (@[^\s,)]+) to i64\), i64 (-?\d+)\), (.*)$",
        re.MULTILINE,
    )
    counter = [0]

    def _repl(match: re.Match[str]) -> str:
        counter[0] += 1
        indent, pred, sym, imm, rest = match.groups()
        idx = counter[0]
        return (
            f"{indent}%ptr_lift_{idx} = ptrtoint ptr {sym} to i64\n"
            f"{indent}%cmp_lift_{idx} = icmp {pred} i64 %ptr_lift_{idx}, {imm}\n"
            f"{indent}br i1 %cmp_lift_{idx}, {rest}"
        )

    patched, count = pat.subn(_repl, src)
    if count > 0:
        ll_path.write_text(patched, encoding="utf-8")


def _hr_lang_cargo_env() -> dict[str, str]:
    env = dict(os.environ)
    if not env.get("LLVM_SYS_211_PREFIX"):
        llvm_cfg = shutil.which("llvm-config-21")
        if llvm_cfg:
            res = subprocess.run(
                [llvm_cfg, "--prefix"], capture_output=True, text=True, check=False
            )
            prefix = res.stdout.strip()
            if res.returncode == 0 and prefix and pathlib.Path(prefix).is_dir():
                env["LLVM_SYS_211_PREFIX"] = prefix
        elif pathlib.Path("/usr/lib/llvm-21").is_dir():
            env["LLVM_SYS_211_PREFIX"] = "/usr/lib/llvm-21"
    return env


def _ensure_hr_lang_release_bin(
    run: Callable[[list[str]], None], explicit_offline: bool = False
) -> pathlib.Path:
    override_bin = os.environ.get("HR_LANG_BIN", "").strip()
    if override_bin:
        cand = pathlib.Path(override_bin).expanduser().resolve()
        if cand.is_file():
            return cand
    hr_lang_root = resolve_hr_lang_root(PROJECT_ROOT)
    hr_lang_bin = hr_lang_root / "target/release/hr-lang"
    if not _is_crate_archive_fresh(
        hr_lang_bin, hr_lang_root, (hr_lang_root / "crates/libhr_common",)
    ):
        env = _hr_lang_cargo_env()
        env["CARGO_TARGET_DIR"] = str(hr_lang_root / "target")
        cmd = [
            "cargo",
            "build",
            *cargo_offline_args(explicit_offline),
            "--release",
            "--features",
            "codegen",
            "--bin",
            "hr-lang",
            "-j",
            "2",
        ]
        subprocess.run(cmd, cwd=hr_lang_root, env=env, check=True)
        _ = run
    return hr_lang_bin


def _ensure_x86_64_nostd_archives(
    run: Callable[[list[str]], None],
    force_rebuild: bool,
    explicit_offline: bool = False,
    slim_arena: bool = False,
) -> tuple[pathlib.Path, pathlib.Path]:
    offline_flags = cargo_offline_args(explicit_offline)
    libc_rel = SLIM_LIBC_ARCHIVE_REL if slim_arena else RING0_LIBC_ARCHIVE_REL
    libc_a = PROJECT_ROOT / libc_rel
    nostd_a = (
        PROJECT_ROOT / "runtime_nostd/target/x86_64-hros-none/release/libhr_runtime_nostd.a"
    )
    hr_lang_root = resolve_hr_lang_root(PROJECT_ROOT)
    common_dep = hr_lang_root / "crates/libhr_common"
    cit_dep = PROJECT_ROOT.parent / "cit/crates/cit"
    libc_deps = (common_dep,)
    nostd_deps = (common_dep, hr_lang_root / "hr_wasm", hr_lang_root / "hr-codegen-cl", cit_dep)
    if force_rebuild or not _is_crate_archive_fresh(libc_a, PROJECT_ROOT / "libc_stubs", libc_deps):
        label = "libc_stubs (slim_arena)" if slim_arena else "libc_stubs"
        print(f"=== Build {label} ===")
        libc_cmd = [
            "cargo",
            "+nightly",
            "build",
            *offline_flags,
            "-j",
            "2",
            "--manifest-path",
            "libc_stubs/Cargo.toml",
        ]
        if slim_arena:
            libc_cmd.extend(["--target-dir", SLIM_LIBC_TARGET_DIR, "--features", "slim_arena"])
        libc_cmd.extend(
            [
                "--target",
                "libc_stubs/x86_64-hros-none.json",
                "-Z",
                "build-std=core,alloc",
                "-Z",
                "json-target-spec",
                "--release",
            ]
        )
        run(libc_cmd)
    if force_rebuild or not _is_crate_archive_fresh(nostd_a, PROJECT_ROOT / "runtime_nostd", nostd_deps):
        print("=== Build runtime_nostd ===")
        run(
            [
                "cargo",
                "+nightly",
                "build",
                *offline_flags,
                "-j",
                "2",
                "--manifest-path",
                "runtime_nostd/Cargo.toml",
                "--no-default-features",
                "--target",
                "libc_stubs/x86_64-hros-none.json",
                "-Z",
                "build-std=core,alloc",
                "-Z",
                "json-target-spec",
                "--release",
            ]
        )
    return libc_a, nostd_a


def _apply_llvm_noredzone_attr(ll_path: pathlib.Path) -> None:
    """Ensures every LLVM IR function definition carries `noredzone` (`-mno-red-zone` parity)
    so x86_64 Ring-0 interrupt frames can never corrupt stack slots below `%rsp`."""
    if not ll_path.is_file():
        return
    src = ll_path.read_text(encoding="utf-8")
    out_lines: list[str] = []
    changed = False
    for line in src.splitlines():
        if line.startswith("define ") and line.endswith("{") and " noredzone" not in line:
            meta_pos = line.find(" !")
            insert_at = meta_pos if meta_pos != -1 else len(line) - 1
            line = f"{line[:insert_at]} noredzone{line[insert_at:]}"
            changed = True
        out_lines.append(line)
    if changed:
        out_lines.append("")
        ll_path.write_text("\n".join(out_lines), encoding="utf-8")


def _llc_redzone_flags(llc_bin: str) -> list[str]:
    help_res = subprocess.run(
        [llc_bin, "--help-hidden"], capture_output=True, text=True, check=False
    )
    if help_res.returncode == 0 and "-mno-red-zone" in help_res.stdout:
        return ["-mno-red-zone"]
    return []


def _hr_lang_supports_target_flag(hr_lang_bin: pathlib.Path) -> bool:
    if not hr_lang_bin.is_file():
        return True
    help_res = subprocess.run(
        [str(hr_lang_bin), "build", "--help"], capture_output=True, text=True, check=False
    )
    return help_res.returncode == 0 and "--target" in help_res.stdout


def _compile_hr_manifest_to_obj(
    manifest_rel: str,
    ll_rel: str,
    obj_rel: str,
    skip_hr_compile: bool,
    run: Callable[[list[str]], None],
    explicit_offline: bool = False,
) -> int:
    obj_path = PROJECT_ROOT / obj_rel
    if skip_hr_compile:
        if not obj_path.is_file():
            sys.stderr.write(
                f"ERROR: {obj_rel} does not exist and --skip-hr-compile was set.\n"
            )
            return 1
        return 0

    manifest_path = PROJECT_ROOT / manifest_rel
    need_rebuild = not obj_path.is_file()
    if not need_rebuild:
        o_mtime = obj_path.stat().st_mtime
        if manifest_path.stat().st_mtime > o_mtime:
            need_rebuild = True
        else:
            for hr_file in (PROJECT_ROOT / "boot/src").rglob("*.hr"):
                if hr_file.stat().st_mtime > o_mtime:
                    need_rebuild = True
                    break
    if not need_rebuild:
        return 0

    hr_lang_bin = _ensure_hr_lang_release_bin(run, explicit_offline=explicit_offline)
    run([str(hr_lang_bin), "build", "--emit-llvm", "-o", ll_rel, manifest_rel])
    _apply_llvm_noredzone_attr(PROJECT_ROOT / ll_rel)
    _lift_llvm18_ptrtoint_icmp_constexprs(PROJECT_ROOT / ll_rel)
    llc_bin = _resolve_bin("llc-21", "llc")
    run(
        [
            llc_bin,
            "-O3",
            *_llc_redzone_flags(llc_bin),
            "-filetype=obj",
            "-relocation-model=static",
            "-o",
            obj_rel,
            ll_rel,
        ]
    )
    return 0


def build_standalone_kernel(
    profile: str, manifest_rel: str, manifest_content: str, args: list[str]
) -> int:
    manifest_only = False
    skip_hr_compile = False
    explicit_offline = False
    for arg in args:
        if arg == "--manifest-only":
            manifest_only = True
        elif arg == "--skip-hr-compile":
            skip_hr_compile = True
        elif arg == "--offline":
            explicit_offline = True
        else:
            sys.stderr.write(
                f"ERROR: Unknown argument: {arg}\n"
                f"Usage: build_kernel.py {profile} [--manifest-only] [--skip-hr-compile] [--offline]\n"
            )
            return 1

    write_manifest_idempotent(manifest_rel, manifest_content)
    if manifest_only:
        return 0

    start_time = time.time()

    def run(cmd: list[str]) -> None:
        subprocess.run(cmd, cwd=PROJECT_ROOT, check=True)

    libc_a, nostd_a = _ensure_x86_64_nostd_archives(
        run,
        force_rebuild=False,
        explicit_offline=explicit_offline,
        slim_arena=True,
    )
    boot_s = PROJECT_ROOT / "boot/boot.s"
    boot_o = PROJECT_ROOT / "boot/boot.o"
    if not boot_o.is_file() or boot_s.stat().st_mtime > boot_o.stat().st_mtime:
        run(["as", "--64", "boot/boot.s", "-o", "boot/boot.o"])

    ll_rel = f"boot/kernel_{profile}.ll"
    obj_rel = f"boot/kernel_{profile}.o"
    rc = _compile_hr_manifest_to_obj(
        manifest_rel, ll_rel, obj_rel, skip_hr_compile, run, explicit_offline=explicit_offline
    )
    if rc != 0:
        return rc

    elf_rel = f"boot/kernel_{profile}.elf"
    stripped_rel = f"boot/kernel_{profile}_stripped.elf"
    mb_rel = f"boot/kernel_{profile}_mb.elf"
    elf_path = PROJECT_ROOT / elf_rel
    mb_path = PROJECT_ROOT / mb_rel
    linker_ld = PROJECT_ROOT / "boot/linker_servo.ld"
    obj_path = PROJECT_ROOT / obj_rel
    newest_input = max(
        p.stat().st_mtime for p in (boot_o, obj_path, nostd_a, libc_a, linker_ld)
    )
    if (
        elf_path.is_file()
        and mb_path.is_file()
        and min(elf_path.stat().st_mtime, mb_path.stat().st_mtime) >= newest_input
    ):
        print(f"{mb_rel} is unchanged")
        return 0

    linker_bin = _resolve_bin("ld.lld", "ld")
    # Standalone non-Servo kernels alias `_servo_start` to `hr_arch_id` (returning 1 on x86_64
    # and 2 on AArch64), which signals `main_full.hr` to run the live Ring-3/EL0t self-check.
    run(
        [
            linker_bin,
            "-n",
            "--allow-multiple-definition",
            "-T",
            "boot/linker_servo.ld",
            "--defsym=hr_servo_render_page=hr_arch_id",
            "--defsym=_servo_start=hr_arch_id",
            "--defsym=hros_servo_font_glyph_index=hr_arch_id",
            "--defsym=hros_servo_font_glyph_h_advance=hr_arch_id",
            "-o",
            elf_rel,
            "boot/boot.o",
            obj_rel,
            "--whole-archive",
            "runtime_nostd/target/x86_64-hros-none/release/libhr_runtime_nostd.a",
            "--no-whole-archive",
            SLIM_LIBC_ARCHIVE_REL,
        ]
    )
    patch_elf_osabi_none(elf_path)
    run([_resolve_bin("llvm-strip", "strip"), "-s", elf_rel, "-o", stripped_rel])
    run([_resolve_bin("llvm-objcopy", "objcopy"), "-O", "elf32-i386", stripped_rel, mb_rel])
    stripped_path = PROJECT_ROOT / stripped_rel
    if stripped_path.exists():
        stripped_path.unlink()
    print(f"✓ Built {elf_rel} and {mb_rel} in {int(time.time() - start_time)}s")
    return 0


SLIM_LIBC_AARCH64_TARGET_DIR = "libc_stubs/target/slim_arena_aarch64"
SLIM_LIBC_AARCH64_ARCHIVE_REL = (
    f"{SLIM_LIBC_AARCH64_TARGET_DIR}/aarch64-unknown-none/release/liblibc_stubs.a"
)


def _assemble_aarch64(run: Callable[[list[str]], None], src_rel: str, obj_rel: str) -> None:
    aa64_as = shutil.which("aarch64-linux-gnu-as")
    if aa64_as:
        run([aa64_as, src_rel, "-o", obj_rel])
        return
    clang_bin = _resolve_bin("clang-21", "clang")
    run([clang_bin, "-target", "aarch64-none-elf", "-c", src_rel, "-o", obj_rel])


def _build_aarch64_impl(args: list[str] | bool, *, avf: bool) -> int:
    profile_name = "avf-aarch64" if avf else "aarch64"
    manifest_only = False
    skip_hr_compile = False
    explicit_offline = False
    if isinstance(args, bool):
        explicit_offline = args
    else:
        for arg in args:
            if arg == "--manifest-only":
                manifest_only = True
            elif arg == "--skip-hr-compile":
                skip_hr_compile = True
            elif arg == "--offline":
                explicit_offline = True
            else:
                sys.stderr.write(
                    f"ERROR: Unknown argument: {arg}\n"
                    f"Usage: build_kernel.py {profile_name} [--manifest-only] [--skip-hr-compile] [--offline]\n"
                )
                return 1

    write_manifest_idempotent("boot/kernel_full.hr", FULL_KERNEL_MANIFEST)
    if manifest_only:
        return 0

    offline_flags = cargo_offline_args(explicit_offline)

    def run(cmd: list[str]) -> None:
        subprocess.run(cmd, cwd=PROJECT_ROOT, check=True)

    run(
        [
            "cargo",
            "+nightly",
            "build",
            *offline_flags,
            "-j",
            "2",
            "--manifest-path",
            "libc_stubs/Cargo.toml",
            "--target-dir",
            SLIM_LIBC_AARCH64_TARGET_DIR,
            "--features",
            "slim_arena",
            "--target",
            "aarch64-unknown-none",
            "--release",
            "-Z",
            "build-std=core,alloc",
        ]
    )
    run(
        [
            "cargo",
            "+nightly",
            "build",
            *offline_flags,
            "-j",
            "2",
            "--manifest-path",
            "runtime_nostd/Cargo.toml",
            "--no-default-features",
            "--target",
            "aarch64-unknown-none",
            "--release",
            "-Z",
            "build-std=core,alloc",
        ]
    )
    boot_src = "boot/boot_avf_aarch64.s" if avf else "boot/boot_aarch64.s"
    boot_obj = "boot/boot_avf_aarch64.o" if avf else "boot/boot_aarch64.o"
    _assemble_aarch64(run, boot_src, boot_obj)
    _assemble_aarch64(run, "boot/src/arch/aarch64/vectors.s", "boot/vectors_aarch64.o")

    aarch64_obj = PROJECT_ROOT / "boot/kernel_full_aarch64.o"
    aarch64_ll_rel = "boot/kernel_full_aarch64.ll"
    aarch64_ll = PROJECT_ROOT / aarch64_ll_rel
    need_llc_aarch64 = False
    if not skip_hr_compile:
        hr_lang_bin = _ensure_hr_lang_release_bin(run, explicit_offline=explicit_offline)
        hr_lang_cmd = [str(hr_lang_bin), "build", "--emit-llvm"]
        if _hr_lang_supports_target_flag(hr_lang_bin):
            hr_lang_cmd.extend(["--target", "aarch64"])
        hr_lang_cmd.extend(["-o", aarch64_ll_rel, "boot/kernel_full.hr"])
        run(hr_lang_cmd)
        need_llc_aarch64 = True
    elif aarch64_ll.is_file() and (
        not aarch64_obj.is_file() or aarch64_ll.stat().st_mtime > aarch64_obj.stat().st_mtime
    ):
        need_llc_aarch64 = True
    elif not aarch64_obj.is_file():
        sys.stderr.write("ERROR: boot/kernel_full_aarch64.o does not exist and --skip-hr-compile was set.\n")
        return 1

    if need_llc_aarch64:
        _lift_llvm18_ptrtoint_icmp_constexprs(aarch64_ll)
        llc_bin = _resolve_bin("llc-21", "llc")
        run(
            [
                llc_bin,
                "-O3",
                "-march=aarch64",
                "-mattr=+neon",
                "-filetype=obj",
                "-relocation-model=static",
                "-o",
                "boot/kernel_full_aarch64.o",
                aarch64_ll_rel,
            ]
        )

    aa64_ld = shutil.which("aarch64-linux-gnu-ld")
    ld_cmd = [aa64_ld] if aa64_ld else [_resolve_bin("ld.lld", "ld"), "-m", "aarch64elf"]
    linker_script = "boot/linker_avf_aarch64.ld" if avf else "boot/linker_aarch64.ld"
    elf_rel = "boot/kernel_avf_aarch64.elf" if avf else "boot/kernel_aarch64.elf"
    run(
        [
            *ld_cmd,
            "-T",
            linker_script,
            "--allow-multiple-definition",
            "--defsym=_servo_start=hr_arch_id",
            "-o",
            elf_rel,
            boot_obj,
            "boot/vectors_aarch64.o",
            "boot/kernel_full_aarch64.o",
            "--whole-archive",
            SLIM_LIBC_AARCH64_ARCHIVE_REL,
            "runtime_nostd/target/aarch64-unknown-none/release/libhr_runtime_nostd.a",
            "--no-whole-archive",
        ]
    )
    if avf:
        bin_rel = "boot/kernel_avf_aarch64.bin"
        objcopy_bin = shutil.which("aarch64-linux-gnu-objcopy") or _resolve_bin(
            "llvm-objcopy", "objcopy"
        )
        run([objcopy_bin, "-O", "binary", elf_rel, bin_rel])
        print(f"✓ Built {elf_rel} and {bin_rel} (Linux ARM64 Image for Android AVF / pKVM)")
    else:
        print(f"✓ Built {elf_rel}")
    return 0


def build_aarch64(args: list[str] | bool = False) -> int:
    return _build_aarch64_impl(args, avf=False)


def build_avf_aarch64(args: list[str] | bool = False) -> int:
    return _build_aarch64_impl(args, avf=True)


def build_servo_kernel(args: list[str]) -> int:
    skip_hr_compile = False
    explicit_offline = False
    for arg in args:
        if arg == "--skip-hr-compile":
            skip_hr_compile = True
        elif arg == "--offline":
            explicit_offline = True
        else:
            sys.stderr.write(
                f"ERROR: Unknown argument: {arg}\n"
                "Usage: build_servo_kernel.sh [--skip-hr-compile] [--offline]\n"
            )
            return 1

    start_time = time.time()

    def run(cmd: list[str]) -> None:
        subprocess.run(cmd, cwd=PROJECT_ROOT, check=True)

    print("=== Step 1 & 2: Build libc_stubs and runtime_nostd ===")
    _ensure_x86_64_nostd_archives(run, force_rebuild=True, explicit_offline=explicit_offline)

    print("=== Step 3: Assemble boot.s ===")
    run(["as", "--64", "boot/boot.s", "-o", "boot/boot.o"])

    print("=== Step 4: Build HR kernel object file ===")
    if not skip_hr_compile:
        write_manifest_idempotent("boot/kernel_full.hr", FULL_KERNEL_MANIFEST)
    rc = _compile_hr_manifest_to_obj(
        "boot/kernel_full.hr",
        "boot/kernel_full.ll",
        "boot/kernel_full.o",
        skip_hr_compile,
        run,
        explicit_offline=explicit_offline,
    )
    if rc != 0:
        return rc

    print("=== Step 5: Compile servo_entry.rs ===")
    run(
        [
            "rustc",
            "+nightly",
            "--edition",
            "2021",
            "--crate-type",
            "staticlib",
            "--target",
            "x86_64-unknown-none",
            "-C",
            "panic=abort",
            "-C",
            "relocation-model=static",
            "-C",
            "opt-level=3",
            "-C",
            "target-cpu=haswell",
            "-C",
            "lto=no",
            "--emit=obj",
            "-o",
            "boot/servo_entry.o",
            "boot/servo_entry.rs",
        ]
    )

    print("=== Step 6: Link servo kernel ELF ===")
    link_servo_kernel_elf()
    print(f"✓ Built boot/kernel32.elf in {int(time.time() - start_time)}s")
    return 0


def main(argv: list[str]) -> int:
    args = argv[1:]
    if "-h" in args or "--help" in args:
        print(
            "Usage: build_kernel.py [--profile <name> | --profile=<name>] "
            "[full|codegen|serial|aarch64|avf-aarch64|servo|servo-user] "
            "[--manifest-only] [--skip-hr-compile] [--offline]"
        )
        return 0
    if args and args[0].startswith("--profile="):
        profile = args[0].split("=", 1)[1]
        rest = args[1:]
    elif args and args[0] == "--profile":
        args = args[1:]
        profile = args[0] if args else "full"
        rest = args[1:]
    else:
        profile = args[0] if args else "full"
        rest = args[1:]
    if profile == "full":
        return build_standalone_kernel("full", "boot/kernel_full.hr", FULL_KERNEL_MANIFEST, rest)
    if profile == "codegen":
        header = "~//~ HR-OS Codegen Kernel Manifest (expanded by hr-lang resolver)\n"
        return build_standalone_kernel(
            "codegen", "boot/kernel_codegen.hr", header + SERIAL_KERNEL_BODY, rest
        )
    if profile == "serial":
        header = "~//~ HR-OS Serial Kernel Manifest (expanded by hr-lang resolver)\n"
        return build_standalone_kernel(
            "serial", "boot/kernel_serial.hr", header + SERIAL_KERNEL_BODY, rest
        )
    if profile == "aarch64":
        return build_aarch64(rest)
    if profile == "avf-aarch64":
        return build_avf_aarch64(rest)
    if profile == "servo":
        return build_servo_kernel(rest)
    if profile == "servo-user":
        return build_servo_user(rest)
    if profile == "servo-user-aarch64":
        return build_servo_user_aarch64(rest)
    sys.stderr.write(
        f"Usage: {argv[0]} [full|codegen|serial|aarch64|avf-aarch64|servo|servo-user|servo-user-aarch64]\n"
    )
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
