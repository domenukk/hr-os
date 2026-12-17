# HR-OS

Capability-based `x86_64` and `AArch64` microkernel and bare-metal Servo desktop OS written in **[HR-Lang](https://github.com/domenukk/hr-lang)** and `#![no_std]` Rust.

HR-OS exercises HR-Lang end to end on real systems software — page-table isolation, capability IPC, device drivers, TCP + TLS 1.3 networking, and a 21-app desktop running on QEMU, OVMF UEFI, unrooted Android AVF/pKVM devices, and WebAssembly in the browser.

**[Live Browser OS](https://domenukk.github.io/hr-os/)** · **[Fullscreen Desktop](https://domenukk.github.io/hr-os/desktop_shell.html)** · **[Play DOM](https://domenukk.github.io/hr-os/desktop_shell.html?app=app-doom)** · **[HR-Lang](https://github.com/domenukk/hr-lang)** · **[HR-Lang Playground](https://domenukk.github.io/hr-lang/#playground)** · **[Releases](https://github.com/domenukk/hr-os/releases/latest)**

---

## Captures

| DOM (5-Sector HR-Lang Raycaster, QEMU) | HR-Code 6.0 & Live Wasm REPL (Android AVF) |
|---|---|
| ![DOM on bare-metal QEMU](site/assets/09_qemu_hr_doom.gif) | ![HR-Code 6.0 on Android AVF/pKVM](site/assets/12_android_avf_hrcode.gif) |

| Desktop Boot (QEMU `x86_64`) | Live HTTPS CosmoBrowse (TLS 1.3) |
|---|---|
| ![Cobalt desktop boot in QEMU](site/assets/01_qemu_desktop_boot.png) | ![CosmoBrowse live HTTPS and tabs in QEMU](site/assets/03_qemu_cosmobrowse_web_and_tabs.png) |

<details>
<summary>More captures (PS/2 Wheel &amp; Servo Zoom, Android AVF Desktop, W3C Acid2, HR-Code, Command Prompt, IETF TLS 1.3, Start Menu, Window Snap, WASM Studio)</summary>

| PS/2 Wheel & Native Servo Zoom (QEMU) | Cobalt Desktop (Android AVF `AArch64` `EL0t`) |
|---|---|
| ![PS/2 wheel scroll and native Servo zoom in QEMU](site/assets/11_qemu_wheel_and_zoom.gif) | ![Cobalt desktop on Android AVF/pKVM](site/assets/13_android_avf_desktop.png) |

| W3C Acid2 (Native Servo, 0 Red Pixels) | HR-Code 6.0 Compiling to WebAssembly |
|---|---|
| ![W3C Acid2 on bare-metal Servo](site/assets/04_qemu_cosmobrowse_acid2.png) | ![HR-Code 6.0 compiling hr_counter.hr](site/assets/05_qemu_hrcode_studio_live_app.png) |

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

## Components

| Component | Path | What It Does |
|---|---|---|
| **Microkernel** | `boot/src/`, `runtime_nostd/`, `libhr_user/` | `82` HR-Lang kernel modules + `#![no_std]` Rust runtime: Ring-3 / `EL0t` isolation, KPTI, hardware `W^X` (`0` RWX pages), `SMEP`/`SMAP`/`UMIP`/`FEAT_PAN`, 4-core SMP, capability IPC, `io_uring`, in-kernel `cit` JIT, and VirtIO-GPU (`2D`, `Virgl3D`, `Venus`). |
| **Servo & POSIX Layer** | `boot/servo_port/`, `libc_stubs/` | Full-RELRO userspace Servo `0.9.0` and SpiderMonkey `153` JS/Wasm JIT (`x86_64` and `AArch64`) over Intel E1000 TCP, TLS 1.3 WebPKI, and ExFAT + CRC32 WAL. |
| **Cobalt Desktop** | `boot/web_shell/`, `boot/src/apps/` | 21 built-in apps including CosmoBrowse, HR-Code 6.0 IDE, WASM Studio, Command Prompt, and `DOM` (a 320×192 5-sector puzzle raycaster compiled from HR-Lang to WebAssembly). |
| **Android AVF / pKVM** | `boot/avf_android/` | Boots bare-metal `AArch64` `EL0t` HR-OS + Servo inside an unrooted Android Virtualization Framework VM with `virtio-vsock` display, touch, and network bridging. |
| **Host Simulator** | `src/` (`hr-os-sim`) | Runs HR-OS kernel modules and host tests natively as a Linux process without QEMU or LLVM. |
| **Local LLM Port** *(optional)* | [`boot/flm_port/`](boot/flm_port/README.md) | Standalone `ferrisLM` inference runtime (`flm-engine` / `gpu-compute`) over VirtIO-GPU Venus or CPU SIMD. |

All Rust dependencies resolve directly from `crates.io` (`hr-lang`, `hr-frontend`, `hr-codegen-cl`, `hr_wasm`, `libhr_common`, `cit`, `flm-*`) with zero `[patch]` overrides or vendored crates.

## Getting Started

### 1. Run in the Browser (No Install)

Open **[domenukk.github.io/hr-os/](https://domenukk.github.io/hr-os/)** (or **[fullscreen desktop](https://domenukk.github.io/hr-os/desktop_shell.html)** / **[DOM directly](https://domenukk.github.io/hr-os/desktop_shell.html?app=app-doom)**). Everything runs client-side in WebAssembly:

- **Command Prompt** executes the compiled microkernel (`hros_kernel.wasm`) via `kernel sysinfo`, `kernel ps`, `kernel ipc_demo`, and WASI (`wasi run /mnt/exfat/hello.wasm`).
- **HR-Code 6.0** compiles and runs HR-Lang programs in the browser via `hr_frontend.wasm`.
- For offline use, download `hr-os-v0.1.0-cobalt-webshell.tar.gz` from [Releases](https://github.com/domenukk/hr-os/releases/latest) and serve it with `python3 -B -m http.server`.

### 2. Run Prebuilt QEMU Images

Requires only `qemu-system-x86_64` or `qemu-system-aarch64` (launch scripts auto-select KVM, HVF, or TCG):

```bash
# x86_64 Multiboot & OVMF UEFI microkernel
curl -fLO https://github.com/domenukk/hr-os/releases/download/v0.1.0/hr-os-v0.1.0-x86_64-microkernel.tar.gz
tar -xzf hr-os-v0.1.0-x86_64-microkernel.tar.gz
./hr-os-v0.1.0-x86_64-microkernel/run-hros-x86_64.sh   # or run-hros-uefi.sh

# AArch64 EL1/EL0t microkernel
curl -fLO https://github.com/domenukk/hr-os/releases/download/v0.1.0/hr-os-v0.1.0-aarch64-microkernel.tar.gz
tar -xzf hr-os-v0.1.0-aarch64-microkernel.tar.gz
./hr-os-v0.1.0-aarch64-microkernel/run-hros-aarch64.sh
```

### 3. Run the Linux Host Simulator (Rust Only)

```bash
git clone https://github.com/domenukk/hr-os.git && cd hr-os
cargo run -- host-run
cargo run -- test-host
```

### 4. Build Kernels & Bare-Metal Servo from Source

Requires LLVM 21 (`LLVM_SYS_211_PREFIX`), QEMU, OVMF, `grub-efi-amd64-bin`, `exfatprogs`, Node.js `22+`, nightly Rust (`rust-src`, `x86_64-unknown-none`, `aarch64-unknown-none`), and stable Rust `1.97+` (`wasm32-unknown-unknown`, `wasm32-wasip1`). Clone sibling `../hr-lang` (or set `HR_LANG_ROOT`) to compile `.hr` kernel sources:

```bash
git clone https://github.com/domenukk/hr-lang.git && git clone https://github.com/domenukk/hr-os.git && cd hr-os

just full-kernel && just run-full          # x86_64 Ring-3 microkernel
just codegen-kernel && just run-disk-net   # ExFAT disk + E1000 (:8080 -> :80)
just uefi-disk && just run-uefi            # OVMF UEFI + FAT32 ESP + ExFAT GPT
just aarch64-kernel && just run-aarch64    # AArch64 EL1/EL0t on QEMU virt
just gpu-probe && just run-gpu             # VirtIO-GPU (Virgl3D / Venus / 2D / VGA)

# Full bare-metal Servo 0.9.0 desktop (stages and builds Servo + ExFAT disk)
just servo-port-build && just webshell-build && just servo-disk && just run-servo
```

### 5. Run on Android (AVF / pKVM — No Root)

Runs bare-metal `AArch64` `EL0t` HR-OS + Servo on Android 13+ (API 33+) devices with AVF/pKVM. Requires `adb`, `ANDROID_HOME`, `kotlinc`, `aarch64-linux-gnu-gcc`, and nightly `aarch64-unknown-none`:

```bash
just avf-kernel
just run-avf --verify --screenshot android_display.png --guest-screenshot guest_fb.png
just stop-avf
```

## Verification & License

```bash
just verify-with-hr-lang && just hygiene && just fmt-check && just clippy && just test && just test-os && just test-os-live && just test-gpu-live
```

Dual-licensed under [`LICENSE-MIT`](LICENSE-MIT) or [`LICENSE-APACHE`](LICENSE-APACHE). Third-party notices: [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
