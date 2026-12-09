#!/usr/bin/env python3
"""Build, deploy, launch, and verify HR-OS on Android AVF / pKVM (Pixel Fold & Pixel devices)."""

from __future__ import annotations

import argparse
import os
import pathlib
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True

PROJECT_ROOT = pathlib.Path(__file__).resolve().parent.parent
AVF_ANDROID_DIR = PROJECT_ROOT / "boot/avf_android"
KERNEL_BIN = PROJECT_ROOT / "boot/kernel_avf_aarch64.bin"
DEFAULT_AARCH64_DISK = PROJECT_ROOT / "boot/disk_aarch64.img"

DEVICE_KERNEL = "/data/local/tmp/hros_avf_kernel.bin"
DEVICE_DISK = "/data/local/tmp/hros_avf_disk.img"
DEVICE_BRIDGE_DEX = "/data/local/tmp/hros_avf_bridge.dex"
DEVICE_BRIDGE_LOG = "/data/local/tmp/hros_avf_bridge.log"
DEVICE_BRIDGE_PID = "/data/local/tmp/hros_avf_bridge.pid"
APK_PACKAGE = "dev.hros.fold"
APK_ACTIVITY = "dev.hros.fold/.HrOsFoldActivity"
DEFAULT_BRIDGE_PORT = 18765
DEFAULT_MEMORY_MIB = 2016
AVF_CH_CONSOLE = 1
AVF_CH_FB_RECT = 2
AVF_CH_HID_INPUT = 3
AVF_CH_TELEMETRY = 6
AVF_HID_COMMAND_LINE = 6
AVF_HID_SCANCODE = 7


def _resolve_android_sdk() -> pathlib.Path:
    for env_key in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        val = os.environ.get(env_key, "").strip()
        if val and pathlib.Path(val).is_dir():
            return pathlib.Path(val)
    home_sdk = pathlib.Path.home() / "Android/Sdk"
    if home_sdk.is_dir():
        return home_sdk
    raise FileNotFoundError("Android SDK not found; set ANDROID_HOME or install ~/Android/Sdk")


def _latest_subdir(parent: pathlib.Path) -> pathlib.Path:
    dirs = sorted(p for p in parent.iterdir() if p.is_dir())
    if not dirs:
        raise FileNotFoundError(f"No subdirectories found under {parent}")
    return dirs[-1]


def _latest_gradle_jar(
    group: str, artifact: str, preferred_prefix: str | None = None
) -> pathlib.Path | None:
    base = pathlib.Path.home() / ".gradle/caches/modules-2/files-2.1" / group / artifact
    if not base.is_dir():
        return None
    matches = sorted(
        p
        for p in base.rglob(f"{artifact}-*.jar")
        if not p.name.endswith(("-sources.jar", "-javadoc.jar"))
    )
    if preferred_prefix:
        pref = [p for p in matches if p.name.startswith(f"{artifact}-{preferred_prefix}")]
        if pref:
            return pref[-1]
    return matches[-1] if matches else None


def _resolve_kotlinc() -> tuple[list[str], pathlib.Path]:
    env_bin = os.environ.get("KOTLINC", "").strip()
    candidates: list[pathlib.Path] = []
    if env_bin:
        candidates.append(pathlib.Path(env_bin))
    which_bin = shutil.which("kotlinc")
    if which_bin:
        candidates.append(pathlib.Path(which_bin))
    for cand in candidates:
        if cand.is_file():
            resolved = cand.resolve()
            lib_dir = resolved.parent.parent / "lib"
            stdlib = lib_dir / "kotlin-stdlib.jar"
            preloader = lib_dir / "kotlin-preloader.jar"
            if stdlib.is_file() and preloader.is_file():
                return [str(resolved)], stdlib

    embeddable = _latest_gradle_jar("org.jetbrains.kotlin", "kotlin-compiler-embeddable", "2.2.")
    stdlib = _latest_gradle_jar("org.jetbrains.kotlin", "kotlin-stdlib", "2.2.")
    reflect = _latest_gradle_jar("org.jetbrains.kotlin", "kotlin-reflect", "2.2.")
    script_rt = _latest_gradle_jar("org.jetbrains.kotlin", "kotlin-script-runtime", "2.2.")
    coroutines = _latest_gradle_jar("org.jetbrains.kotlinx", "kotlinx-coroutines-core-jvm")
    annotations = _latest_gradle_jar("org.jetbrains", "annotations")
    if embeddable and stdlib:
        cp_items = [
            str(p) for p in (embeddable, stdlib, reflect, script_rt, coroutines, annotations) if p
        ]
        java_bin = shutil.which("java")
        if not java_bin:
            java_home = os.environ.get("JAVA_HOME", "").strip()
            if java_home:
                java_bin = str(pathlib.Path(java_home) / "bin/java")
        return (
            [
                java_bin or "java",
                "-Xmx1024m",
                "-cp",
                os.pathsep.join(cp_items),
                "org.jetbrains.kotlin.cli.jvm.K2JVMCompiler",
            ],
            stdlib,
        )
    raise FileNotFoundError("kotlinc + kotlin-stdlib.jar not found; set KOTLINC=/path/to/kotlinc")


def _resolve_keytool() -> str:
    found = shutil.which("keytool")
    if found:
        return found
    java_home = os.environ.get("JAVA_HOME", "").strip()
    if java_home:
        cand = pathlib.Path(java_home) / "bin/keytool"
        if cand.is_file():
            return str(cand)
    javac = shutil.which("javac")
    if javac:
        cand = pathlib.Path(javac).resolve().parent / "keytool"
        if cand.is_file():
            return str(cand)
    raise FileNotFoundError("keytool not found on PATH or JAVA_HOME")


def _adb(serial: str | None, *args: str, check: bool = True, capture: bool = False) -> subprocess.CompletedProcess[bytes]:
    cmd = ["adb"]
    if serial:
        cmd.extend(["-s", serial])
    cmd.extend(args)
    return subprocess.run(cmd, check=check, capture_output=capture)


def _detect_serial(explicit: str | None) -> str:
    if explicit:
        return explicit
    out = subprocess.run(["adb", "devices"], check=True, capture_output=True, text=True).stdout
    devices = [
        line.split("\t")[0]
        for line in out.splitlines()[1:]
        if "\tdevice" in line
    ]
    if not devices:
        raise RuntimeError("No authorized Android device found via `adb devices`")
    return devices[0]


def _ensure_debug_keystore(keystore_path: pathlib.Path) -> None:
    if keystore_path.is_file():
        return
    subprocess.run(
        [
            _resolve_keytool(),
            "-genkeypair",
            "-v",
            "-keystore",
            str(keystore_path),
            "-storepass",
            "android",
            "-keypass",
            "android",
            "-alias",
            "hrosdebug",
            "-keyalg",
            "RSA",
            "-keysize",
            "2048",
            "-validity",
            "365",
            "-dname",
            "CN=HR-OS AVF Debug,O=HR-OS,C=US",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def build_android_artifacts(build_dir: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path]:
    sdk = _resolve_android_sdk()
    build_tools = _latest_subdir(sdk / "build-tools")
    platform_dir = _latest_subdir(sdk / "platforms")
    android_jar = platform_dir / "android.jar"
    kotlinc_prefix, kotlin_stdlib = _resolve_kotlinc()

    aapt2 = build_tools / "aapt2"
    d8 = build_tools / "d8"
    zipalign = build_tools / "zipalign"
    apksigner = build_tools / "apksigner"

    build_dir.mkdir(parents=True, exist_ok=True)
    protocol_kt = AVF_ANDROID_DIR / "AvfProtocol.kt"
    capture_kt = AVF_ANDROID_DIR / "AvfCaptureServer.kt"
    launcher_kt = AVF_ANDROID_DIR / "AvfVmLauncher.kt"
    bridge_kt = AVF_ANDROID_DIR / "AvfBridge.kt"
    activity_kt = AVF_ANDROID_DIR / "HrOsFoldActivity.kt"
    input_ctrl_kt = AVF_ANDROID_DIR / "DesktopInputController.kt"
    manifest_xml = AVF_ANDROID_DIR / "AndroidManifest.xml"

    # 1. Compile AvfBridge DEX (executed via Android shell app_process)
    bridge_jar = build_dir / "bridge_classes.jar"
    bridge_dex_dir = build_dir / "bridge_dex"
    bridge_dex_dir.mkdir(exist_ok=True)
    subprocess.run(
        [
            *kotlinc_prefix,
            "-no-stdlib",
            "-jvm-target",
            "17",
            "-classpath",
            f"{android_jar}{os.pathsep}{kotlin_stdlib}",
            "-d",
            str(bridge_jar),
            str(protocol_kt),
            str(capture_kt),
            str(launcher_kt),
            str(bridge_kt),
        ],
        check=True,
    )
    subprocess.run(
        [
            str(d8),
            "--min-api",
            "33",
            "--lib",
            str(android_jar),
            "--output",
            str(bridge_dex_dir),
            str(bridge_jar),
            str(kotlin_stdlib),
        ],
        check=True,
    )
    bridge_dex = build_dir / "hros_avf_bridge.dex"
    shutil.copy2(bridge_dex_dir / "classes.dex", bridge_dex)

    # 2. Compile and sign foldable HrOsFold.apk
    apk_jar = build_dir / "apk_classes.jar"
    apk_dex_dir = build_dir / "apk_dex"
    apk_dex_dir.mkdir(exist_ok=True)
    subprocess.run(
        [
            *kotlinc_prefix,
            "-no-stdlib",
            "-jvm-target",
            "17",
            "-classpath",
            f"{android_jar}{os.pathsep}{kotlin_stdlib}",
            "-d",
            str(apk_jar),
            str(protocol_kt),
            str(input_ctrl_kt),
            str(activity_kt),
        ],
        check=True,
    )
    subprocess.run(
        [
            str(d8),
            "--min-api",
            "33",
            "--lib",
            str(android_jar),
            "--output",
            str(apk_dex_dir),
            str(apk_jar),
            str(kotlin_stdlib),
        ],
        check=True,
    )
    unaligned_apk = build_dir / "HrOsFold.unaligned.apk"
    aligned_apk = build_dir / "HrOsFold.aligned.apk"
    signed_apk = build_dir / "HrOsFold.apk"
    subprocess.run(
        [
            str(aapt2),
            "link",
            "-o",
            str(unaligned_apk),
            "-I",
            str(android_jar),
            "--manifest",
            str(manifest_xml),
            "--min-sdk-version",
            "33",
            "--target-sdk-version",
            "35",
        ],
        check=True,
    )
    # Package classes.dex into the APK ZIP using Python's stdlib zipfile.
    import zipfile

    with zipfile.ZipFile(unaligned_apk, "a", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.write(apk_dex_dir / "classes.dex", arcname="classes.dex")
    if aligned_apk.exists():
        aligned_apk.unlink()
    subprocess.run(
        [str(zipalign), "-f", "-p", "4", str(unaligned_apk), str(aligned_apk)],
        check=True,
    )
    keystore = build_dir / "debug.keystore"
    _ensure_debug_keystore(keystore)
    subprocess.run(
        [
            str(apksigner),
            "sign",
            "--ks",
            str(keystore),
            "--ks-pass",
            "pass:android",
            "--key-pass",
            "pass:android",
            "--out",
            str(signed_apk),
            str(aligned_apk),
        ],
        check=True,
    )
    print(f"✓ Built {bridge_dex.name} and {signed_apk.name}")
    return bridge_dex, signed_apk


def stop_bridge(serial: str, *, power_down_display: bool = False) -> None:
    cleanup_cmd = (
        f"if [ -f {DEVICE_BRIDGE_PID} ]; then kill $(cat {DEVICE_BRIDGE_PID}) 2>/dev/null || true; "
        f"rm -f {DEVICE_BRIDGE_PID}; fi; "
        "pkill -f dev.hros.avf.AvfBridgeMain 2>/dev/null || true; "
        "pkill -f '/apex/com.android.virt/bin/vm run' 2>/dev/null || true; "
        f"am force-stop {APK_PACKAGE} 2>/dev/null || true"
    )
    if power_down_display:
        cleanup_cmd += (
            "; svc power stayon false 2>/dev/null || true"
            "; settings put global stay_on_while_plugged_in 0 2>/dev/null || true"
            "; settings put system screen_off_timeout 30000 2>/dev/null || true"
            "; input keyevent KEYCODE_SLEEP 2>/dev/null || true"
        )
    _adb(serial, "shell", cleanup_cmd, check=False)
    time.sleep(0.4)


def _read_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("Bridge socket closed")
        buf.extend(chunk)
    return bytes(buf)


def _send_frame(sock: socket.socket, channel: int, seq: int, payload: bytes) -> None:
    sock.sendall(struct.pack("<BBHI", channel, 0, seq & 0xFFFF, len(payload)) + payload)


def _send_command(sock: socket.socket, seq: int, cmd: str) -> None:
    extra = (cmd + "\n").encode("utf-8")
    hid = struct.pack("<BBHHH", AVF_HID_COMMAND_LINE, 0, 0, 0, 0) + extra
    _send_frame(sock, AVF_CH_HID_INPUT, seq, hid)


def verify_live_session(serial: str, port: int, token: str, servo_mode: bool = True) -> None:
    local_port = port
    _adb(serial, "forward", f"tcp:{local_port}", f"tcp:{port}")
    try:
        sock = socket.create_connection(("127.0.0.1", local_port), timeout=10.0)
        sock.settimeout(0.25)
        sock.sendall(f"AUTH {token}\n".encode("utf-8"))
        ack = bytearray()
        deadline = time.time() + 5.0
        while time.time() < deadline:
            try:
                ch = sock.recv(1)
            except TimeoutError as poll_timeout:
                _ = poll_timeout
                continue
            if not ch:
                raise RuntimeError("Bridge closed during AUTH handshake")
            if ch == b"\n":
                break
            ack.extend(ch)
        if ack.decode("utf-8", errors="replace").strip() != "OK":
            raise RuntimeError(f"Unexpected AUTH reply: {ack!r}")

        console_log = bytearray()
        fb_frames = 0
        telem_frames = 0

        def drain(seconds: float) -> None:
            nonlocal fb_frames, telem_frames
            end = time.time() + seconds
            while time.time() < end:
                try:
                    hdr = _read_exact(sock, 8)
                except TimeoutError as poll_timeout:
                    _ = poll_timeout
                    continue
                ch, _flags, _seq, plen = struct.unpack("<BBHI", hdr)
                sock.settimeout(5.0)
                body = _read_exact(sock, plen) if plen else b""
                sock.settimeout(0.25)
                if ch == AVF_CH_CONSOLE:
                    console_log.extend(body)
                elif ch == AVF_CH_FB_RECT:
                    fb_frames += 1
                elif ch == AVF_CH_TELEMETRY:
                    telem_frames += 1

        if servo_mode:
            wait_deadline = time.time() + 45.0
            saw_ready = False
            ready_time = 0.0
            while time.time() < wait_deadline:
                drain(1.0)
                cur_txt = console_log.decode("utf-8", errors="replace")
                if not saw_ready and "[SERVO-ELF] INPUT_READY" in cur_txt:
                    saw_ready = True
                    ready_time = time.time()
                if saw_ready and (
                    cur_txt.count("[SERVO-ELF] PRESENT_FRAME") >= 2
                    or (time.time() - ready_time) >= 8.0
                ):
                    drain(1.5)
                    break
            sock.close()
            text = console_log.decode("utf-8", errors="replace")
            print(
                f"=== Live AVF EL0t Servo Verification (fb_strips={fb_frames}, telemetry={telem_frames}) ==="
            )
            print(text[-2800:])
            for needle in (
                "[HROS-MK] aarch64_el0_isolation",
                "isolation=VERIFIED",
                "[HROS-MK] Loading EL0t/Ring-3 /servo desktop ELF",
                "[SERVO-ELF] PRESENT_FRAME",
                "[SERVO-ELF] INPUT_READY",
            ):
                if needle not in text:
                    raise RuntimeError(f"Missing expected EL0t Servo guest marker: {needle!r}")
            post_servo = text.split("[SERVO-ELF] _servo_start entered", 1)[-1]
            if "[AARCH64-TRAP]" in post_servo:
                raise RuntimeError(f"Unexpected EL0 fault inside /servo:\n{post_servo[-1200:]}")
            if "FT-MOCK" in post_servo:
                raise RuntimeError("Fallback FT-MOCK executed instead of real FreeType2!")
            if fb_frames < 6:
                raise RuntimeError("Insufficient Servo RLE32 desktop strips received over virtio-vsock")
            print("✓ Live pKVM EL0t Servo HR-OS Cobalt Desktop verification PASSED")
            return

        drain(1.0)
        seq = 10
        for cmd, wait_s in [
            ("sysinfo", 1.0),
            ("netinfo", 1.5),
            ("dns example.com", 2.0),
            ("ping example.com:443", 2.0),
            ("fetch https://example.com", 3.5),
        ]:
            _send_command(sock, seq, cmd)
            seq += 1
            drain(wait_s)
        sock.close()

        text = console_log.decode("utf-8", errors="replace")
        print(f"=== Live AVF Verification (fb_strips={fb_frames}, telemetry={telem_frames}) ===")
        print(text[-2400:])
        for needle in (
            "Platform: Android AVF / pKVM",
            "wlan0",
            "DNS example.com",
            "TCP example.com:443",
            "HTTP 200",
        ):
            if needle not in text:
                raise RuntimeError(f"Missing expected live guest marker: {needle!r}")
        if fb_frames == 0:
            raise RuntimeError("No RLE32 desktop framebuffer frames received over virtio-vsock")
        print("✓ Live pKVM + virtio-vsock UI + Wi-Fi network verification PASSED")
    finally:
        _adb(serial, "forward", "--remove", f"tcp:{local_port}", check=False)


def fetch_guest_framebuffer_png(
    serial: str,
    capture_port: int,
    token: str,
    out_path: pathlib.Path,
    upload_url: str | None = None,
) -> tuple[bytes, str]:
    """Pull lossless guest 800x600 PNG + JSON telemetry from the on-device AvfCaptureServer."""
    import urllib.request

    _adb(serial, "forward", f"tcp:{capture_port}", f"tcp:{capture_port}")
    try:
        status_url = f"http://127.0.0.1:{capture_port}/status.json?token={token}"
        with urllib.request.urlopen(status_url, timeout=10.0) as st_resp:
            status_json = st_resp.read().decode("utf-8", errors="replace")
        shot_url = f"http://127.0.0.1:{capture_port}/screenshot.png?token={token}"
        with urllib.request.urlopen(shot_url, timeout=10.0) as png_resp:
            png_bytes = png_resp.read()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(png_bytes)
        print(f"✓ Captured guest HR-OS framebuffer PNG to {out_path} ({len(png_bytes):,} bytes)")
        print(f"  Telemetry: {status_json}")
        if upload_url:
            up_req = urllib.request.Request(
                upload_url,
                data=png_bytes,
                method="POST",
                headers={"Content-Type": "image/png", "X-HROS-Telemetry": status_json},
            )
            with urllib.request.urlopen(up_req, timeout=15.0) as up_resp:
                print(f"✓ Uploaded guest screenshot to {upload_url} (HTTP {up_resp.status})")
        return png_bytes, status_json
    finally:
        _adb(serial, "forward", "--remove", f"tcp:{capture_port}", check=False)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Launch HR-OS on Android AVF / pKVM with UI and network")
    parser.add_argument("--serial", help="ADB device serial")
    parser.add_argument("--port", type=int, default=DEFAULT_BRIDGE_PORT, help="Loopback bridge TCP port")
    parser.add_argument("--capture-port", type=int, default=0, help="Local Android HTTP capture port (default: port+1)")
    parser.add_argument("--memory-mib", type=int, default=DEFAULT_MEMORY_MIB, help="Guest VM RAM in MiB")
    parser.add_argument("--cpus", type=int, default=4, help="Guest vCPU count")
    parser.add_argument("--match-host-cpus", action="store_true", help="Match full host big.LITTLE CPU topology (Android 14+)")
    parser.add_argument("--disk", help="ExFAT disk image path (defaults to boot/disk_aarch64.img when present)")
    parser.add_argument("--no-disk", action="store_true", help="Boot headless shell without attaching ExFAT disk")
    parser.add_argument("--no-activity", action="store_true", help="Do not foreground HrOsFoldActivity on the phone screen")
    parser.add_argument("--force-push-disk", action="store_true", help="Always re-push disk image over ADB")
    parser.add_argument("--skip-kernel", action="store_true", help="Reuse existing boot/kernel_avf_aarch64.bin")
    parser.add_argument("--build-only", action="store_true", help="Compile artifacts without deploying")
    parser.add_argument("--build-dir", help="Optional directory for compiled DEX/APK outputs")
    parser.add_argument("--stop", action="store_true", help="Stop running HR-OS AVF bridge/VM on device")
    parser.add_argument("--verify", action="store_true", help="Run automated live verification checks")
    parser.add_argument("--screenshot", help="Save Android display screencap PNG to this path after launch")
    parser.add_argument("--guest-screenshot", help="Save lossless guest framebuffer PNG via local Android AvfCaptureServer")
    parser.add_argument("--upload-url", help="Optional HTTP(S) URL to POST the captured guest framebuffer PNG to")
    parser.add_argument("--token-file", help="Optional host file to save active session token + ports for follow-up queries")
    args = parser.parse_args(argv[1:])

    if args.stop:
        serial = _detect_serial(args.serial)
        stop_bridge(serial, power_down_display=True)
        print(f"✓ Stopped HR-OS AVF bridge and slept display on {serial}")
        return 0

    if not args.skip_kernel:
        subprocess.run(
            [sys.executable, "-B", str(PROJECT_ROOT / "boot/build_kernel.py"), "--profile", "avf-aarch64"],
            cwd=PROJECT_ROOT,
            check=True,
        )
    if not KERNEL_BIN.is_file():
        raise FileNotFoundError(f"Missing AVF kernel image: {KERNEL_BIN}")

    build_dir = (
        pathlib.Path(args.build_dir)
        if args.build_dir
        else pathlib.Path(tempfile.gettempdir()) / "hros_avf_build"
    )
    bridge_dex, signed_apk = build_android_artifacts(build_dir)
    if args.build_only:
        return 0

    disk_path: pathlib.Path | None = None
    if not args.no_disk:
        cand_disk = pathlib.Path(args.disk) if args.disk else DEFAULT_AARCH64_DISK
        if cand_disk.is_file():
            disk_path = cand_disk

    serial = _detect_serial(args.serial)
    stop_bridge(serial)

    _adb(serial, "push", str(KERNEL_BIN), DEVICE_KERNEL)
    disk_flag = ""
    if disk_path is not None:
        local_sz = disk_path.stat().st_size
        remote_sz_out = _adb(
            serial,
            "shell",
            f"stat -c %s {DEVICE_DISK} 2>/dev/null || echo 0",
            capture=True,
        ).stdout.decode("utf-8", errors="replace").strip()
        if args.force_push_disk or remote_sz_out != str(local_sz):
            _adb(serial, "push", str(disk_path), DEVICE_DISK)
        else:
            print(f"✓ Reusing {DEVICE_DISK} ({local_sz:,} bytes; pass --force-push-disk to overwrite)")
        disk_flag = f"--disk {DEVICE_DISK} "
    _adb(serial, "push", str(bridge_dex), DEVICE_BRIDGE_DEX)
    inst = _adb(serial, "install", "-r", str(signed_apk), check=False, capture=True)
    if inst.returncode != 0:
        _adb(serial, "uninstall", APK_PACKAGE, check=False)
        _adb(serial, "install", str(signed_apk))

    token = secrets.token_hex(32)
    capture_port = args.capture_port if args.capture_port > 0 else (args.port + 1)
    topo_flag = "--match-host-cpus " if args.match_host_cpus else ""
    start_cmd = (
        f"rm -f {DEVICE_BRIDGE_LOG} {DEVICE_BRIDGE_PID}; "
        "AVF_JAR=/apex/com.android.virt/javalib/framework-virtualization.jar; "
        "[ -f \"$AVF_JAR\" ] || AVF_JAR=/apex/com.android.virt/javalib/android.system.virtualmachine.jar; "
        f"LD_LIBRARY_PATH=/apex/com.android.virt/lib64:/system/lib64 "
        f"CLASSPATH=\"$AVF_JAR:{DEVICE_BRIDGE_DEX}\" "
        f"nohup app_process -Djava.library.path=/apex/com.android.virt/lib64:/system/lib64 / dev.hros.avf.AvfBridgeMain "
        f"--kernel {DEVICE_KERNEL} {disk_flag}--memory-mib {args.memory_mib} --cpus {args.cpus} {topo_flag}"
        f"--port {args.port} --capture-port {capture_port} --token {token} --log-file {DEVICE_BRIDGE_LOG} "
        f"</dev/null >/dev/null 2>{DEVICE_BRIDGE_LOG}.err & echo $! > {DEVICE_BRIDGE_PID}"
    )
    _adb(serial, "shell", start_cmd)
    if args.token_file:
        token_path = pathlib.Path(args.token_file)
        token_path.parent.mkdir(parents=True, exist_ok=True)
        payload = f"token={token}\nport={args.port}\ncapture_port={capture_port}\n".encode("utf-8")
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(token_path), flags, 0o600)
        try:
            os.fchmod(fd, 0o600)
            os.write(fd, payload)
        finally:
            os.close(fd)

    deadline = time.time() + 25.0
    connected = False
    while time.time() < deadline:
        res = _adb(serial, "shell", f"cat {DEVICE_BRIDGE_LOG} 2>/dev/null || true", capture=True)
        log_text = res.stdout.decode("utf-8", errors="replace")
        if "Connected virtio-vsock" in log_text and "Listening on 127.0.0.1" in log_text:
            connected = True
            break
        time.sleep(0.3)
    if not connected:
        res = _adb(
            serial,
            "shell",
            f"cat {DEVICE_BRIDGE_LOG} {DEVICE_BRIDGE_LOG}.err 2>/dev/null || true",
            capture=True,
        )
        sys.stderr.write(res.stdout.decode("utf-8", errors="replace") + "\n")
        raise RuntimeError("Timed out waiting for AvfBridgeMain to connect virtio-vsock")
    print(f"✓ AvfBridgeMain connected to HR-OS pKVM guest on {serial} (capture HTTP 127.0.0.1:{capture_port})")

    if not args.no_activity:
        _adb(serial, "shell", "input keyevent KEYCODE_WAKEUP", check=False)
        _adb(
            serial,
            "shell",
            f"am start -W -n {APK_ACTIVITY} --es token {token} --ei port {args.port}",
        )

    if args.verify:
        verify_live_session(serial, args.port, token, servo_mode=(disk_path is not None))

    if args.guest_screenshot:
        fetch_guest_framebuffer_png(
            serial,
            capture_port,
            token,
            pathlib.Path(args.guest_screenshot),
            upload_url=args.upload_url,
        )

    if args.screenshot:
        time.sleep(1.2)
        shot_path = pathlib.Path(args.screenshot)
        shot_path.parent.mkdir(parents=True, exist_ok=True)
        cap = _adb(serial, "exec-out", "screencap", "-p", capture=True)
        png_sig = b"\x89PNG\r\n\x1a\n"
        sig_off = cap.stdout.find(png_sig)
        png_out = cap.stdout[sig_off:] if sig_off > 0 else cap.stdout
        shot_path.write_bytes(png_out)
        print(f"✓ Saved live Pixel Fold screenshot to {shot_path} ({len(png_out)} bytes)")

    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
