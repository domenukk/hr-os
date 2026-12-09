# HR-OS

Capability-based `x86_64` and `AArch64` microkernel and bare-metal Servo desktop OS written in **[HR-Lang](https://github.com/domenukk/hr-lang)** (*"Human Rust"*) and `#![no_std]` Rust.

**[Landing Page](https://domenukk.github.io/hr-os/)** · **[Boot Live in Browser](https://domenukk.github.io/hr-os/desktop_shell.html)** · **[HR-Lang Playground](https://domenukk.github.io/hr-lang/#playground)** · **[Examples](boot/examples/README.md)** · **[Releases](https://github.com/domenukk/hr-os/releases/latest)**

---

## Screenshots & Animated GIFs

| HR-DOOM (HR-Lang → Wasm, QEMU) | PS/2 Wheel & Native Servo Zoom (QEMU) |
|---|---|
| ![HR-DOOM on bare-metal QEMU](site/assets/09_qemu_hr_doom.gif) | ![PS/2 wheel scroll and native Servo zoom in QEMU](site/assets/11_qemu_wheel_and_zoom.gif) |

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

---

## Run It

### 1. Browser & GitHub Pages (No Install)

Runs client-side via `hros_kernel.wasm`, `hr_frontend.wasm`, and 19 offline `test_pages/` (in **Command Prompt**, try `kernel help` and `kernel cap 7 3 15`). Auto-deployed on push to `main` (enable **Settings → Pages → Source: GitHub Actions**):

| Site | URL |
|------|-----|
| HR-OS Landing Page | https://domenukk.github.io/hr-os/ |
| HR-OS Fullscreen Desktop | https://domenukk.github.io/hr-os/desktop_shell.html |
| HR-Lang Landing Page & Playground | https://domenukk.github.io/hr-lang/ · [`#playground`](https://domenukk.github.io/hr-lang/#playground) |

Run locally over HTTP (prebuilt tarball or source build with sibling `../hr-lang` + Node.js 22+):

```bash
curl -fLO https://github.com/domenukk/hr-os/releases/download/v0.1.0/hr-os-v0.1.0-cobalt-webshell.tar.gz
tar -xzf hr-os-v0.1.0-cobalt-webshell.tar.gz
python3 -B -m http.server 8080 --directory hr-os-v0.1.0-cobalt-webshell

# Or build locally:
(cd boot/web_shell && npm ci --ignore-scripts) && just webshell-build && just site-build
python3 -B -m http.server 8080 --directory dist/site
```

### 2. QEMU (`x86_64`, UEFI, VirtIO-GPU, `AArch64`, Servo Desktop)

**Prebuilt** (auto-selects KVM, HVF, or TCG):

```bash
# x86_64 Multiboot or OVMF UEFI GPT
curl -fLO https://github.com/domenukk/hr-os/releases/download/v0.1.0/hr-os-v0.1.0-x86_64-microkernel.tar.gz
tar -xzf hr-os-v0.1.0-x86_64-microkernel.tar.gz
./hr-os-v0.1.0-x86_64-microkernel/run-hros-x86_64.sh   # or run-hros-uefi.sh

# AArch64 EL1/EL0t on QEMU virt
curl -fLO https://github.com/domenukk/hr-os/releases/download/v0.1.0/hr-os-v0.1.0-aarch64-microkernel.tar.gz
tar -xzf hr-os-v0.1.0-aarch64-microkernel.tar.gz
./hr-os-v0.1.0-aarch64-microkernel/run-hros-aarch64.sh
```

**From source** (clones sibling `../hr-lang`, override via `HR_LANG_ROOT`):

```bash
git clone https://github.com/domenukk/hr-lang.git && git clone https://github.com/domenukk/hr-os.git && cd hr-os
just full-kernel && just run-full          # x86_64 Ring-3 microkernel
just codegen-kernel && just run-disk-net   # ExFAT disk + E1000 (:8080 -> :80)
just uefi-disk && just run-uefi            # OVMF UEFI + FAT32 ESP + ExFAT GPT
just aarch64-kernel && just run-aarch64    # AArch64 EL1/EL0t on QEMU virt
just gpu-probe && just run-gpu             # VirtIO-GPU (Virgl3D / Venus / 2D / VGA)
python3 -B boot/servo_port/build_servo_port.py -j 2 && just webshell-build && just servo-disk && just run-servo
```

*Requires LLVM 18 (`LLVM_SYS_180_PREFIX`), QEMU, OVMF, `grub-efi-amd64-bin`, `exfatprogs`, nightly Rust (`x86_64`/`aarch64-unknown-none`), and stable Rust (`wasm32-unknown-unknown`, `wasm32-wasip1`).*
**Controls:** PS/2 scroll wheel, `Ctrl` + `+`/`-`/`0` (zoom), `F6`/`Ctrl+L`/`Alt+D` (URL bar), `Ctrl+T`/`W` (tabs), `Ctrl+R`/`F5` (reload), `Alt+Left`/`Right` (history).

### 3. Android (AVF / pKVM — No Root Required)

Requires an AVF/pKVM Android device with `adb`, Android SDK (`ANDROID_HOME`), `kotlinc`, `aarch64-linux-gnu-gcc`, and nightly Rust `aarch64-unknown-none`.

```bash
just avf-kernel
just run-avf --verify --screenshot android_display.png --guest-screenshot guest_fb.png
just stop-avf
```

Flags ([`boot/run_pixel_fold_avf.py`](boot/run_pixel_fold_avf.py)): `--serial`, `--cpus` (`4`, or `--match-host-cpus`), `--memory-mib` (`2016`), `--disk` / `--no-disk` / `--force-push-disk`, `--skip-kernel`, `--build-only`, `--no-activity`, `--port` (`18765`), `--verify`, `--screenshot`, `--guest-screenshot`, `--stop`.

| Input | Action |
|---|---|
| 1-finger tap / drag | Left-click and drag |
| Long-press (`420 ms`) · 2-finger tap (`≤ 260 ms`) | Right-click |
| 2-finger drag · Mouse wheel (`AXIS_VSCROLL`) | Scroll |
| 2-finger pinch | Native Servo pinch-to-zoom |
| 3-finger swipe down | Toggle overlay console |
| Physical keyboard | `Ctrl` / `Alt` / `Meta` modifiers & clipboard |

---

## Architecture, Examples & Tests

- **Examples ([`boot/examples/README.md`](boot/examples/README.md))**: ExFAT-compiled HTTP servers (`boot/examples/`), Cobalt `.hrapp` apps (`boot/exfat_apps/` via `boot/hrapp_toolchain.py`), Linux simulator (`just host-run`), and [portable HR-Lang examples](https://github.com/domenukk/hr-lang/blob/main/examples/README.md).
- **Microkernel (`boot/`, `runtime_nostd/`, `libhr_user/`)**: 80 HR-Lang modules (`1,409` functions), Ring-3 / `EL0t` isolation, KPTI, `W^X` (`0` RWX pages), `SMEP`/`SMAP`/`FEAT_PAN`, 4-core SMP, Feistel-PRF capabilities, `io_uring`, and VirtIO-GPU/Virgl3D.
- **Desktop & Browser (`boot/servo_port/`, `libc_stubs/`, `boot/web_shell/`)**: Bare-metal Servo `0.9.0`, SpiderMonkey `153` JS/Wasm JIT, TCP + TLS 1.3 WebPKI, ExFAT + CRC32 WAL, Full-RELRO userspace Servo ELFs, and the 21-app Cobalt desktop.

```bash
just verify-with-hr-lang && just hygiene && just fmt-check
just test && just test-os && just test-fuzz
just test-os-live && just test-gpu-live
```

Prebuilt `v0.1.0` tarballs + `SHA256SUMS-hros.txt` on [GitHub Releases](https://github.com/domenukk/hr-os/releases/latest).
[`boot/README.md`](boot/README.md) · [`CONTRIBUTING.md`](CONTRIBUTING.md) · [`SECURITY.md`](SECURITY.md) — Dual-licensed under [`LICENSE-MIT`](LICENSE-MIT) or [`LICENSE-APACHE`](LICENSE-APACHE).
