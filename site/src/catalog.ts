// Static content catalog for the HR-OS landing page:
// bare-metal QEMU captures and boot/build quickstart snippets.

export interface OsSlide {
  readonly id: string;
  readonly label: string;
  readonly src: string;
  readonly alt: string;
  readonly caption: string;
}

export interface BootSnippet {
  readonly id: string;
  readonly label: string;
  readonly code: string;
}

export const OS_SLIDES: readonly OsSlide[] = [
  {
    id: "browser",
    label: "Hacker News",
    src: "assets/03_qemu_cosmobrowse_web_and_tabs.png",
    alt: "CosmoBrowse rendering live Hacker News over TLS 1.3 inside bare-metal HR-OS",
    caption:
      "CosmoBrowse rendering live HTTPS Hacker News in a dedicated native Servo WebView with per-tab/per-site partitioned cookie jars, bare-metal TLS 1.3 WebPKI, and retro HR comet throbber.",
  },
  {
    id: "studio",
    label: "HR-Code 6.0",
    src: "assets/05_qemu_hrcode_studio_live_app.png",
    alt: "HR-Code 6.0 visual form designer compiling hr_counter.hr to WebAssembly inside bare-metal HR-OS",
    caption:
      "HR-Code 6.0 Form Designer compiling hr_counter.hr to WebAssembly via in-OS hr_frontend.wasm (type, consent, and NLL borrow checks) and syncing hr_counter.hrapp to ExFAT on bare metal.",
  },
  {
    id: "terminal",
    label: "Command Prompt",
    src: "assets/06_qemu_explorer_and_terminal.png",
    alt: "HR-OS Command Prompt running WASI binaries, pipes, and live TLS 1.3 curl",
    caption:
      "Command Prompt running WASI Preview 1 binaries via SpiderMonkey Wasm JIT (hello.wasm, prime sieve), ExFAT pipes, and live TLS 1.3 curl on bare metal.",
  },
  {
    id: "doom",
    label: "DOM (GIF)",
    src: "assets/09_qemu_hr_doom.gif",
    alt: "Animated capture of DOM retro HR-Lang raycaster running in bare-metal HR-OS",
    caption:
      "Live animated capture of DOM — a 320x192 software-rendered 2.5D raycaster written in HR-Lang (textured floors/ceilings, dynamic lights, 3 weapons, 5 interconnected puzzle sectors with keycards, breaker switches, laser gates, and secrets), compiled to WebAssembly, and running on bare-metal QEMU.",
  },
  {
    id: "acid2",
    label: "W3C Acid2",
    src: "assets/04_qemu_cosmobrowse_acid2.png",
    alt: "W3C Acid2 reference test passing natively in bare-metal Servo on HR-OS",
    caption:
      "W3C Acid2 yellow smiley rendered natively on bare metal by Servo's Stylo CSS engine and WebRender SWGL with zero HTML/CSS rewriting and zero red error pixels.",
  },
  {
    id: "ietf",
    label: "IETF TLS 1.3",
    src: "assets/10_qemu_cosmobrowse_ietf.png",
    alt: "CosmoBrowse rendering ietf.org over bare-metal TLS 1.3",
    caption:
      "Responsive ietf.org hero photography, webfonts, and isolated tab cookie jar rendered natively over bare-metal Intel E1000 TCP + TLS 1.3.",
  },
  {
    id: "desktop",
    label: "Desktop Boot",
    src: "assets/01_qemu_desktop_boot.png",
    alt: "HR-OS bare-metal Cobalt desktop boot rendered by Servo in QEMU",
    caption:
      "Bare-metal x86_64 QEMU boot of kernel32.elf rendering the 21-app Cobalt desktop shell and CosmoBrowse Start Page with 0 RWX pages.",
  },
  {
    id: "start-menu",
    label: "Start Menu",
    src: "assets/02_qemu_start_menu.png",
    alt: "HR-OS two-column Cobalt Start Menu launching built-in desktop applications in QEMU",
    caption:
      "Two-column Cobalt Start Menu rendered by Servo on bare metal with direct launchers across all 21 bundled desktop, development, and system applications.",
  },
  {
    id: "wasm-studio",
    label: "WASM Studio",
    src: "assets/08_qemu_wasm_studio.png",
    alt: "WASM Studio executing hello.wasm via SpiderMonkey Wasm JIT inside HR-OS",
    caption:
      "WASM Studio executing WASI Preview 1 and HR-Lang WebAssembly modules directly on bare metal via SpiderMonkey's x86_64 Wasm JIT with hex inspection and stdout capture.",
  },
  {
    id: "multitask",
    label: "Multitasking",
    src: "assets/07_qemu_wm_snap_and_multitask.png",
    alt: "HR-OS Window Manager snapping and Task Manager live kernel telemetry",
    caption:
      "Window Manager edge-snap, 8-direction resize, and Task Manager reading live hardware W^X, buddy allocator, and capability IPC telemetry.",
  },
  {
    id: "wheel-zoom",
    label: "Scroll & Zoom (GIF)",
    src: "assets/11_qemu_wheel_and_zoom.gif",
    alt: "Animated capture of PS/2 IntelliMouse wheel scrolling and native Servo page zoom in QEMU",
    caption:
      "Bare-metal x86_64 QEMU capture showing PS/2 IntelliMouse 4-byte wheel scrolling (0px to 240px and back) and native Servo WebView page zoom (150% pill and 100% reset).",
  },
  {
    id: "android-avf-hrcode",
    label: "Android AVF IDE (GIF)",
    src: "assets/12_android_avf_hrcode.gif",
    alt: "Animated capture of HR-Code 6.0 and live WebAssembly REPL running on Android AVF/pKVM",
    caption:
      "AArch64 EL0t HR-OS running inside Android AVF/pKVM: live editing in HR-Code 6.0, step-debugger breakpoint highlight, and in-OS WebAssembly REPL evaluation.",
  },
  {
    id: "android-avf-desktop",
    label: "Android AVF Desktop",
    src: "assets/13_android_avf_desktop.png",
    alt: "Cobalt desktop shell, Start menu, HR-Code 6.0, and CosmoBrowse running on Android AVF/pKVM",
    caption:
      "Bare-metal AArch64 EL0t Cobalt desktop running under Android AVF/pKVM with the Start menu, HR-Code 6.0, and CosmoBrowse TLS 1.3 bridged over virtio-vsock.",
  },
];

export const BOOT_SNIPPETS: readonly BootSnippet[] = [
  {
    id: "prebuilt-x86",
    label: "Prebuilt QEMU / UEFI",
    code: [
      "# Download prebuilt x86_64 microkernel + OVMF GPT/UEFI disk image",
      "curl -fLO https://github.com/domenukk/hr-os/releases/download/v0.1.0/hr-os-v0.1.0-x86_64-microkernel.tar.gz",
      "tar -xzf hr-os-v0.1.0-x86_64-microkernel.tar.gz",
      "",
      "# Boot Multiboot x86_64 microkernel (auto KVM / HVF / TCG)",
      "./hr-os-v0.1.0-x86_64-microkernel/run-hros-x86_64.sh",
      "",
      "# Or boot from real OVMF UEFI + GRUB EFI + ExFAT GPT disk",
      "./hr-os-v0.1.0-x86_64-microkernel/run-hros-uefi.sh",
    ].join("\n"),
  },
  {
    id: "prebuilt-arm64",
    label: "Prebuilt AArch64",
    code: [
      "# Download prebuilt AArch64 EL1/EL0t microkernel for QEMU virt",
      "curl -fLO https://github.com/domenukk/hr-os/releases/download/v0.1.0/hr-os-v0.1.0-aarch64-microkernel.tar.gz",
      "tar -xzf hr-os-v0.1.0-aarch64-microkernel.tar.gz",
      "./hr-os-v0.1.0-aarch64-microkernel/run-hros-aarch64.sh",
    ].join("\n"),
  },
  {
    id: "source-kernel",
    label: "Build from Source",
    code: [
      "# Clone HR-OS alongside the sibling CIT runtime and HR-Lang compiler repositories",
      "git clone https://github.com/domenukk/cit.git",
      "git clone https://github.com/domenukk/hr-lang.git",
      "git clone https://github.com/domenukk/hr-os.git",
      "cd hr-os",
      "",
      "# Build and boot x86_64 Ring-3 microkernel, OVMF UEFI image, or AArch64",
      "just full-kernel && just run-full",
      "just uefi-disk && just run-uefi",
      "just aarch64-kernel && just run-aarch64",
    ].join("\n"),
  },
  {
    id: "servo-desktop",
    label: "Bare-Metal Servo",
    code: [
      "# Stage and build bare-metal Servo 0.9.0 + SpiderMonkey 153 JIT",
      "python3 -B boot/servo_port/build_servo_port.py -j 2",
      "just webshell-build",
      "just servo-disk",
      "just run-servo",
    ].join("\n"),
  },
  {
    id: "avf",
    label: "Android AVF / pKVM",
    code: [
      "# Build raw ARM64 Linux Image and deploy over ADB (no root required)",
      "just avf-kernel",
      "just run-avf --verify --screenshot hros_fold.png",
      "just stop-avf",
    ].join("\n"),
  },
  {
    id: "webshell",
    label: "Browser OS Bundle",
    code: [
      "# Assemble static browser OS bundle (desktop_shell.html + hros_kernel.wasm + hr_frontend.wasm)",
      "python3 -B site/build_site.py --out-dir dist/site",
      "python3 -B -m http.server 8080 --directory dist/site",
    ].join("\n"),
  },
];
