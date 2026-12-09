# HR-OS (`boot/`)

Bare-metal `x86_64` and `AArch64` capability microkernel, Servo `0.9.0` desktop port, and Cobalt Web Shell compiled with the sibling [HR-Lang](https://github.com/domenukk/hr-lang) compiler (`HR_LANG_ROOT`, default `../hr-lang`).

## Directory Map

| Path | Role |
|---|---|
| `boot*.s`, `linker_*.ld`, `build_kernel.py` | `x86_64`, QEMU `AArch64`, and Android AVF/pKVM bootstrap, `W^X` linkers, and kernel builders (`--profile {servo,servo-user,full,codegen,aarch64,avf-aarch64}`). |
| `src/kernel/`, `src/drivers/`, `src/userspace/` | Ring-0/EL1 syscall sandbox, Feistel-PRF capability IPC, VMO loaning, `io_uring`, SMP scheduler, hardware/sandboxed drivers, and ExFAT + WAL service. |
| `servo_port/`, `servo_entry.rs` | Bare-metal Servo `0.9.0` + SpiderMonkey `153` (`JS_CODEGEN_X64` / `JS_CODEGEN_ARM64`) JS/Wasm JIT, `hros:` protocol, and VirtIO-GPU/SWGL blitter. |
| `web_shell/` | Strict TypeScript 21-app Cobalt desktop shell (runs in bare-metal Servo and standard browsers). |
| `avf_android/`, `run_pixel_fold_avf.py` | Android AVF/pKVM Kotlin `virtio-vsock` Wi-Fi/HID/display bridge and ADB launcher. |
| `create_servo_disk.py`, `package_os_release.py` | ExFAT and OVMF GPT/UEFI (`--gpt-uefi`) disk builder and release archive packager. |

Companion crates: [`../runtime_nostd/`](../runtime_nostd/README.md) · [`../libc_stubs/`](../libc_stubs/README.md) · [`../libhr_user/`](../libhr_user/README.md).

## Build & Run

```bash
# Standalone microkernels & OVMF UEFI (no Servo build required)
just full-kernel && just run-full
just aarch64-kernel && just run-aarch64
just uefi-disk && just run-uefi
just gpu-probe && just run-gpu

# Android AVF / pKVM (unrooted ADB)
just avf-kernel
just run-avf --verify --screenshot hros_fold.png
just stop-avf

# Bare-metal Servo desktop (boot/kernel32.elf + boot/disk.img)
python3 -B boot/servo_port/build_servo_port.py -j 2
python3 -B boot/web_shell/build.py && just servo-disk && just run-servo
```

## Verify

```bash
just test-os && just test-os-live && just test-gpu-live
python3 -B boot/test_servo_window_manager_live.py --live
python3 -B boot/test_file_explorer_live.py --live
python3 -B boot/test_spidermonkey_jit_live.py --live
```

Dual-licensed under [`LICENSE-MIT`](../LICENSE-MIT) or [`LICENSE-APACHE`](../LICENSE-APACHE); third-party notices in [`../THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md).
