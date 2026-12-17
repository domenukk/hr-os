# HR-OS

Capability-based `x86_64` and `AArch64` microkernel and bare-metal Servo desktop OS written in **[HR-Lang](https://github.com/domenukk/hr-lang)** and `#![no_std]` Rust.

**[Landing Page](https://domenukk.github.io/hr-os/)** · **[Boot Live in Browser](https://domenukk.github.io/hr-os/desktop_shell.html)** · **[HR-Lang](https://github.com/domenukk/hr-lang)** · **[HR-Lang Playground](https://domenukk.github.io/hr-lang/#playground)** · **[Releases](https://github.com/domenukk/hr-os/releases/latest)**

---

## Captures

| DOM (320×192 HR-Lang → Wasm, QEMU) | PS/2 Wheel & Native Servo Zoom (QEMU) |
|---|---|
| ![DOM on bare-metal QEMU](site/assets/09_qemu_hr_doom.gif) | ![PS/2 wheel scroll and native Servo zoom in QEMU](site/assets/11_qemu_wheel_and_zoom.gif) |

| HR-Code 6.0 & Live Wasm REPL (Android AVF) | Cobalt Desktop (Android AVF `AArch64` `EL0t`) |
|---|---|
| ![HR-Code 6.0 on Android AVF/pKVM](site/assets/12_android_avf_hrcode.gif) | ![Cobalt desktop on Android AVF/pKVM](site/assets/13_android_avf_desktop.png) |

| Desktop Boot (QEMU `x86_64`) | Live HTTPS CosmoBrowse (TLS 1.3) |
|---|---|
| ![Cobalt desktop boot in QEMU](site/assets/01_qemu_desktop_boot.png) | ![CosmoBrowse live HTTPS and tabs in QEMU](site/assets/03_qemu_cosmobrowse_web_and_tabs.png) |

| W3C Acid2 (Native Servo, 0 Red Pixels) | HR-Code 6.0 Compiling to WebAssembly |
|---|---|
| ![W3C Acid2 on bare-metal Servo](site/assets/04_qemu_cosmobrowse_acid2.png) | ![HR-Code 6.0 compiling hr_counter.hr](site/assets/05_qemu_hrcode_studio_live_app.png) |

<details>
<summary>More captures (Command Prompt, IETF TLS 1.3, Start Menu, Window Snap, WASM Studio)</summary>

| Command Prompt (WASI & TLS 1.3 `curl`) | IETF.org over Bare-Metal TLS 1.3 |
|---|---|
| ![Command Prompt and File Explorer](site/assets/06_qemu_explorer_and_terminal.png) | ![ietf.org over TLS 1.3](site/assets/10_qemu_cosmobrowse_ietf.png) |

| Start Menu | Window Snap & Task Manager |
|---|---|
| ![Cobalt Start Menu](site/assets/02_qemu_start_menu.png) | ![Window Manager snapping and telemetry](site/assets/07_qemu_wm_snap_and_multitask.png) |

| WASM Studio (SpiderMonkey Wasm JIT) |
|---|
| ![WASM Studio in QEMU](site/assets/08_qemu_wasm_studio.png) |

</details>

## Architecture

- **Microkernel (`boot/`, `runtime_nostd/`, `libhr_user/`)**: `98` HR-Lang modules (`1,417` compiled functions in `hros_kernel.wasm`), Ring-3 / `EL0t` isolation, KPTI, atomic `W^X` (`0` RWX pages), `SMEP`/`SMAP`/`UMIP`/`FEAT_PAN`, 4-core SMP, Feistel-PRF capabilities, `io_uring`, and VirtIO-GPU/Virgl3D.
- **Browser & Desktop (`boot/servo_port/`, `libc_stubs/`, `boot/web_shell/`)**: Servo `0.9.0`, SpiderMonkey `153` JS/Wasm JIT (`x86_64` and `ARM64`), Intel E1000 TCP + TLS 1.3 WebPKI, ExFAT + CRC32 WAL, Full-RELRO userspace Servo ELFs, and the 21-app Cobalt desktop (CosmoBrowse, HR-Code 6.0, WASM Studio, `DOM`).

## Quick Start

### Browser

Open **[domenukk.github.io/hr-os/desktop_shell.html](https://domenukk.github.io/hr-os/desktop_shell.html)** (or download `hr-os-v0.1.0-cobalt-webshell.tar.gz` from [Releases](https://github.com/domenukk/hr-os/releases/latest) and serve it with `python3 -B -m http.server`).

### QEMU (`x86_64`, UEFI, `AArch64`, Servo Desktop)

```bash
# Prebuilt microkernel archives (auto-select KVM, HVF, or TCG)
curl -fLO https://github.com/domenukk/hr-os/releases/download/v0.1.0/hr-os-v0.1.0-x86_64-microkernel.tar.gz
tar -xzf hr-os-v0.1.0-x86_64-microkernel.tar.gz
./hr-os-v0.1.0-x86_64-microkernel/run-hros-x86_64.sh   # or run-hros-uefi.sh

curl -fLO https://github.com/domenukk/hr-os/releases/download/v0.1.0/hr-os-v0.1.0-aarch64-microkernel.tar.gz
tar -xzf hr-os-v0.1.0-aarch64-microkernel.tar.gz
./hr-os-v0.1.0-aarch64-microkernel/run-hros-aarch64.sh
```

```bash
# Build from source alongside sibling ../cit and ../hr-lang (override via HR_LANG_ROOT)
git clone https://github.com/domenukk/cit.git && git clone https://github.com/domenukk/hr-lang.git && git clone https://github.com/domenukk/hr-os.git && cd hr-os
just full-kernel && just run-full          # x86_64 Ring-3 microkernel
just codegen-kernel && just run-disk-net   # ExFAT disk + E1000 (:8080 -> :80)
just uefi-disk && just run-uefi            # OVMF UEFI + FAT32 ESP + ExFAT GPT
just aarch64-kernel && just run-aarch64    # AArch64 EL1/EL0t on QEMU virt
just gpu-probe && just run-gpu             # VirtIO-GPU (Virgl3D / Venus / 2D / VGA)
just servo-port-build && just webshell-build && just servo-disk && just run-servo
```

*Requires LLVM 21 (`LLVM_SYS_211_PREFIX`), QEMU, OVMF, `grub-efi-amd64-bin`, `exfatprogs`, Node.js `22+`, nightly Rust (`rust-src`, `x86_64`/`aarch64-unknown-none`), and stable Rust (`wasm32-unknown-unknown`, `wasm32-wasip1`).*

### Android (AVF / pKVM — No Root)

Requires API 33+ with AVF/pKVM (`adb`, `ANDROID_HOME`, `kotlinc`, `aarch64-linux-gnu-gcc`, nightly `aarch64-unknown-none`).

```bash
just avf-kernel
just run-avf --verify --screenshot android_display.png --guest-screenshot guest_fb.png
just stop-avf
```

## Development & License

```bash
just verify-with-hr-lang && just hygiene && just fmt-check && just clippy && just test && just test-os && just test-os-live && just test-gpu-live
```

Dual-licensed under [`LICENSE-MIT`](LICENSE-MIT) or [`LICENSE-APACHE`](LICENSE-APACHE). Notices: [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
