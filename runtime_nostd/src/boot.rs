// Boot assembly is provided by boot/boot.s which is assembled separately
// by the build pipeline (justfile: `as --64 boot/boot.s -o boot/boot.o`).
// Do NOT include it here via global_asm! to avoid duplicate `_start` symbols.
