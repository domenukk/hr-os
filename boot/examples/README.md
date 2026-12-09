# HR-OS Examples & Applications

This directory and [`../exfat_apps/`](../exfat_apps/) contain HR-Lang programs and `.hrapp` desktop applications built specifically for HR-OS.

For portable standalone HR-Lang programs (algorithms, traits, borrow checking, async, modules, and WebAssembly), see the companion index in [`domenukk/hr-lang/examples/README.md`](https://github.com/domenukk/hr-lang/blob/main/examples/README.md).

---

## Kernel & Disk-Compiled HR-Lang Examples (`boot/examples/`)

These programs are designed to be placed on an ExFAT disk image and JIT-compiled inside the HR-OS codegen kernel (`boot/kernel_codegen_mb.elf`) via the serial shell `compile` command:

| File | Description | Key APIs |
|---|---|---|
| [`simple_webserver.hr`](simple_webserver.hr) | Minimal HTTP server demonstrating the ExFAT → `compile` → execute flow | Kernel FFI response writer |
| [`webserver.hr`](webserver.hr) | Full ExFAT-hosted HTTP server driving the Intel E1000 packet loop | `net`, `compile`, `httpd` shell flow |
| [`webserver_hros.hr`](webserver_hros.hr) | Socket-style HTTP server mirroring the Linux example against HR-OS `libhr_runtime_nostd.a` | `socket`, `bind`, `listen`, `accept`, `send`, `recv` |

### Building and Running in QEMU

```bash
# 1. Stage the ExFAT disk image containing boot/examples/
python3 -B scripts/create_disk_nosudo.py
# (or: ./scripts/create_disk_image.sh)

# 2. Build the codegen microkernel and boot with ExFAT disk + E1000 NIC (host :8080 -> guest :80)
just codegen-kernel
just run-disk-net
```

Inside the HR-OS serial shell:

```text
net
compile webserver.hr
httpd
```

Then request `http://127.0.0.1:8080/` from the host.

To syntax- and type-check these files statically from the host using the sibling `hr-lang` compiler:

```bash
../hr-lang/target/debug/hr-lang check boot/examples/simple_webserver.hr
../hr-lang/target/debug/hr-lang check boot/examples/webserver.hr
../hr-lang/target/debug/hr-lang check boot/examples/webserver_hros.hr
```

---

## Cobalt Desktop `.hrapp` Applications (`boot/exfat_apps/`)

Desktop apps combine an `app <id> { ... }` manifest, optional visual `.frm` layout, and HR-Lang / UI logic into a `.hrapp` package runnable inside the Cobalt desktop shell (bare-metal QEMU, Android AVF/pKVM, and the live browser bundle):

| Source | Companion / Output | Name | Category | Permissions |
|---|---|---|---|---|
| [`hr_counter.hr`](../exfat_apps/hr_counter.hr) | [`Form1.frm`](../exfat_apps/Form1.frm), [`hr_counter.hrapp`](../exfat_apps/hr_counter.hrapp) | HR Counter — reactive counter with visual form + HR code-behind | Utilities | `ui`, `wasm`, `vfs:write` |
| [`hr_pixel.hr`](../exfat_apps/hr_pixel.hr) | [`hr_pixel.hrapp`](../exfat_apps/hr_pixel.hrapp) | HR Pixel Studio — 8×8 icon and sprite editor with ExFAT export | Graphics | `ui`, `vfs:write` |
| [`hr_staff.hr`](../exfat_apps/hr_staff.hr) | [`hr_staff.hrapp`](../exfat_apps/hr_staff.hrapp) | HR Directory — staff onboarding and filterable directory | Business | `ui` |
| [`hr_synth.hr`](../exfat_apps/hr_synth.hr) | [`hr_synth.hrapp`](../exfat_apps/hr_synth.hrapp) | HR Synth Studio — interactive chime synth and harmonic visualizer | Multimedia | `ui`, `audio` |

### Compiling, Inspecting, and Scaffolding `.hrapp` Packages

Use [`boot/hrapp_toolchain.py`](../hrapp_toolchain.py):

```bash
# Compile a single .hr desktop app to a .hrapp package
python3 -B boot/hrapp_toolchain.py compile boot/exfat_apps/hr_counter.hr -o /tmp/hr_counter.hrapp

# Inspect manifest metadata inside a compiled package
python3 -B boot/hrapp_toolchain.py inspect /tmp/hr_counter.hrapp

# List all staged ExFAT .hr and .hrapp files
python3 -B boot/hrapp_toolchain.py list

# Rebuild all sample apps in boot/exfat_apps/
python3 -B boot/hrapp_toolchain.py build-samples

# Scaffold a new .hr app source file
python3 -B boot/hrapp_toolchain.py init my_app
```

You can also edit `hr_counter.hr` and `Form1.frm` live inside HR-OS using **HR-Code 6.0**, which compiles directly to WebAssembly via `hr_frontend.wasm` and writes the updated `.hrapp` back to ExFAT.

---

## Running Portable HR-Lang Programs on HR-OS

Portable examples from the sibling `hr-lang` repository (such as `fibonacci.hr`, `fizzbuzz.hr`, `traits_and_defaults.hr`, and `sorting.hr`) can run in three ways:

1. **In-OS HR-Code 6.0 (Web, QEMU, or Android AVF)**: open **HR-Code 6.0**, paste or open a `.hr` file, and compile/run it via the embedded `hr_frontend.wasm` compiler and WebAssembly runtime.
2. **Command Prompt / WASM Studio**: compile with `hr-lang build <file.hr> --emit-wasm -o out.wasm`, place the module on the ExFAT disk (or upload it in the browser shell), and execute it in **WASM Studio** or **Command Prompt**.
3. **Linux host OS simulator (`hr-os-sim`)**: run an HR-OS host entrypoint natively without QEMU:

   ```bash
   just host-run                      # defaults to boot/src/main_host.hr
   just host-run boot/src/main_host.hr
   just test-host
   ```
