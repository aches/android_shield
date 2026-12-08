#!/usr/bin/env python3
"""AppShield automated Android device & cloud-farm compatibility matrix verifier.

Supports:
  1) prepare: build signed tamper fixtures (re-signed, Stage A length, Stage B 1-byte)
     from a protected APK and its disposable keystore.
  2) run: execute full install / ABI check / cold-start / fast-path / same-cert upgrade /
     Stage A & Stage B tamper-rejection checks across one or more ADB devices (local USB,
     wireless ADB, or cloud device-farm ADB tunnels), emitting JSON + Markdown reports.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def run_cmd(cmd: list[str], timeout: int = 120, check: bool = True) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=timeout)
    if check and proc.returncode != 0:
        raise RuntimeError(f"Command failed ({proc.returncode}): {' '.join(cmd)}\n{proc.stdout}")
    return proc


def find_sdk_root(override: str | None) -> Path:
    candidates = [
        override,
        os.environ.get("ANDROID_HOME"),
        os.environ.get("ANDROID_SDK_ROOT"),
        str(Path.home() / "Library/Android/sdk"),
        str(Path.home() / "Android/Sdk"),
    ]
    for c in candidates:
        if c and Path(c).is_dir():
            return Path(c)
    raise RuntimeError("Android SDK not found; pass --sdk or set ANDROID_HOME")


def find_build_tools(sdk: Path) -> Path:
    bt_root = sdk / "build-tools"
    if not bt_root.is_dir():
        raise RuntimeError(f"Missing build-tools under {sdk}")
    versions = sorted(
        [p for p in bt_root.iterdir() if p.is_dir() and (p / "apksigner").exists() or (p / "apksigner.bat").exists()],
        key=lambda p: [int(x) if x.isdigit() else 0 for x in re.split(r"[.\-]", p.name)],
    )
    if not versions:
        raise RuntimeError(f"No build-tools with apksigner found under {bt_root}")
    return versions[-1]


def exe(directory: Path, name: str) -> str:
    if os.name == "nt":
        for ext in (".exe", ".bat", ".cmd"):
            p = directory / f"{name}{ext}"
            if p.exists():
                return str(p)
    return str(directory / name)


def adb_cmd(adb: str, serial: str | None, *args: str, timeout: int = 60, check: bool = True) -> subprocess.CompletedProcess[str]:
    cmd = [adb]
    if serial:
        cmd += ["-s", serial]
    cmd += list(args)
    return run_cmd(cmd, timeout=timeout, check=check)


def list_online_devices(adb: str) -> list[str]:
    out = run_cmd([adb, "devices"], timeout=15).stdout
    devices = []
    for line in out.splitlines()[1:]:
        parts = line.strip().split()
        if len(parts) >= 2 and parts[1] == "device":
            devices.append(parts[0])
    return devices


def detect_apk_metadata(aapt2: str, apk: Path) -> dict[str, Any]:
    out = run_cmd([aapt2, "dump", "badging", str(apk)], timeout=30).stdout
    pkg_m = re.search(r"package:\s+name='([^']+)'", out)
    act_m = re.search(r"launchable-activity:\s+name='([^']+)'", out)
    min_m = re.search(r"(?:sdkVersion|minSdkVersion):'([^']+)'", out)
    if not pkg_m:
        raise RuntimeError(f"Unable to parse package name from {apk}")
    package_name = pkg_m.group(1)
    activity = act_m.group(1) if act_m else ""
    if activity.startswith("."):
        activity = package_name + activity
    with zipfile.ZipFile(apk, "r") as zf:
        abis = sorted({name.split("/")[1] for name in zf.namelist() if name.startswith("lib/") and name.endswith(".so")})
    return {
        "package": package_name,
        "activity": activity,
        "minSdk": int(min_m.group(1)) if min_m and min_m.group(1).isdigit() else None,
        "abis": abis,
    }


def repack_tamper_apk(
    source_apk: Path,
    dest_apk: Path,
    target_entry: str | None,
    mode: str,
    keystore: Path,
    store_pass: str,
    alias: str,
    zipalign: str,
    apksigner: str,
    min_sdk: int,
) -> None:
    """Create a zipaligned & v2/v3 signed tamper APK.

    mode:
      - 'resign': copy all APK entries unchanged (stripping META-INF signatures), sign with provided keystore.
      - 'stage_a_length': append 1 byte to target_entry, sign with same keystore.
      - 'stage_b_byte': flip 1 bit of target_entry keeping identical byte length, sign with same keystore.
    """
    with tempfile.TemporaryDirectory(prefix="appshield-tamper-") as tmp:
        raw_apk = Path(tmp) / "unsigned.apk"
        aligned_apk = Path(tmp) / "aligned.apk"
        found_target = False
        with zipfile.ZipFile(source_apk, "r") as zin, zipfile.ZipFile(raw_apk, "w") as zout:
            for info in zin.infolist():
                if info.filename.startswith("META-INF/") and (
                    info.filename.endswith((".SF", ".RSA", ".DSA", ".EC")) or info.filename == "META-INF/MANIFEST.MF"
                ):
                    continue
                data = zin.read(info.filename)
                if target_entry and info.filename == target_entry:
                    found_target = True
                    if mode == "stage_a_length":
                        data = data + b"!"
                    elif mode == "stage_b_byte":
                        if not data:
                            raise RuntimeError(f"Cannot flip byte in empty entry {target_entry}")
                        ba = bytearray(data)
                        ba[0] ^= 0x01
                        data = bytes(ba)
                new_info = zipfile.ZipInfo(info.filename, date_time=info.date_time)
                new_info.compress_type = info.compress_type
                new_info.external_attr = info.external_attr
                zout.writestr(new_info, data, compress_type=info.compress_type)
        if target_entry and not found_target:
            raise RuntimeError(f"Target entry {target_entry} not found in {source_apk}")
        run_cmd([zipalign, "-f", "-P", "16", "4", str(raw_apk), str(aligned_apk)], timeout=60)
        sign_cmd = [
            apksigner, "sign",
            "--ks", str(keystore),
            "--ks-pass", f"pass:{store_pass}",
            "--key-pass", f"pass:{store_pass}",
            "--ks-key-alias", alias,
            "--v2-signing-enabled", "true",
            "--v3-signing-enabled", "true",
            "--min-sdk-version", str(max(min_sdk, 19)),
            "--out", str(dest_apk),
            str(aligned_apk),
        ]
        run_cmd(sign_cmd, timeout=60)
        run_cmd([apksigner, "verify", "--verbose", str(dest_apk)], timeout=30)


def cmd_prepare(args: argparse.Namespace) -> int:
    sdk = find_sdk_root(args.sdk)
    bt = find_build_tools(sdk)
    aapt2 = exe(bt, "aapt2")
    zipalign = exe(bt, "zipalign")
    apksigner = exe(bt, "apksigner")
    original = Path(args.original).resolve()
    keystore = Path(args.keystore).resolve()
    out_dir = Path(args.out).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    meta = detect_apk_metadata(aapt2, original)
    min_sdk = meta["minSdk"] or 21

    # Pick a covered non-DEX/non-SO asset from integrity-v1.json for Stage A & Stage B tests.
    target_entry = args.tamper_entry
    if not target_entry:
        with zipfile.ZipFile(original, "r") as zf:
            manifest = json.loads(zf.read("assets/appshield/integrity-v1.json").decode("utf-8"))
            entries = [e["path"] for e in manifest.get("entries", [])]
            preferred = [p for p in entries if p.startswith("assets/") and p != "assets/appshield/integrity-v1.json"]
            if not preferred:
                raise RuntimeError("No non-manifest assets/* entry found in integrity-v1.json; specify --tamper-entry")
            target_entry = preferred[0]

    copied_original = out_dir / "original.apk"
    if copied_original != original:
        shutil.copy2(original, copied_original)

    # Generate an unrelated disposable keystore for re-signing tamper test.
    other_ks = out_dir / "other-signer.p12"
    if other_ks.exists():
        other_ks.unlink()
    keytool = shutil.which("keytool")
    if not keytool:
        java_home = os.environ.get("JAVA_HOME")
        if java_home:
            keytool = str(Path(java_home) / "bin/keytool")
    if not keytool:
        raise RuntimeError("keytool not found in PATH or JAVA_HOME")
    run_cmd([
        keytool, "-genkeypair", "-storetype", "PKCS12",
        "-keystore", str(other_ks), "-alias", "other",
        "-keyalg", "RSA", "-keysize", "2048", "-validity", "2",
        "-dname", "CN=AppShield Tamper Fixture",
        "-storepass", "tamper-pass", "-keypass", "tamper-pass",
    ], timeout=30)

    tamper_resign = out_dir / "tamper-resign.apk"
    tamper_stage_a = out_dir / "tamper-stage-a-length.apk"
    tamper_stage_b = out_dir / "tamper-stage-b-byte.apk"

    repack_tamper_apk(copied_original, tamper_resign, None, "resign", other_ks, "tamper-pass", "other", zipalign, apksigner, min_sdk)
    repack_tamper_apk(copied_original, tamper_stage_a, target_entry, "stage_a_length", keystore, args.store_pass, args.alias, zipalign, apksigner, min_sdk)
    repack_tamper_apk(copied_original, tamper_stage_b, target_entry, "stage_b_byte", keystore, args.store_pass, args.alias, zipalign, apksigner, min_sdk)
    other_ks.unlink(missing_ok=True)

    manifest_out = {
        "createdAt": datetime.now(timezone.utc).isoformat(),
        "package": meta["package"],
        "activity": meta["activity"],
        "minSdk": min_sdk,
        "abis": meta["abis"],
        "tamperEntry": target_entry,
        "apks": {
            "original": {"file": copied_original.name, "sha256": sha256_file(copied_original), "bytes": copied_original.stat().st_size},
            "tamperResign": {"file": tamper_resign.name, "sha256": sha256_file(tamper_resign), "bytes": tamper_resign.stat().st_size},
            "tamperStageALength": {"file": tamper_stage_a.name, "sha256": sha256_file(tamper_stage_a), "bytes": tamper_stage_a.stat().st_size},
            "tamperStageBByte": {"file": tamper_stage_b.name, "sha256": sha256_file(tamper_stage_b), "bytes": tamper_stage_b.stat().st_size},
        },
    }
    (out_dir / "fixtures.json").write_text(json.dumps(manifest_out, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Prepared device matrix fixtures in {out_dir}")
    print(json.dumps(manifest_out, indent=2, ensure_ascii=False))
    return 0


def collect_device_profile(adb: str, serial: str, redact: bool) -> dict[str, Any]:
    def prop(name: str) -> str:
        return adb_cmd(adb, serial, "shell", "getprop", name, timeout=15, check=False).stdout.strip()

    page_size_raw = adb_cmd(adb, serial, "shell", "getconf", "PAGESIZE", timeout=15, check=False).stdout.strip()
    abi_list = [x for x in prop("ro.product.cpu.abilist").split(",") if x]
    profile: dict[str, Any] = {
        "manufacturer": prop("ro.product.manufacturer"),
        "androidRelease": prop("ro.build.version.release"),
        "apiLevel": int(prop("ro.build.version.sdk") or 0),
        "abiList": abi_list,
        "pageSize": int(page_size_raw) if page_size_raw.isdigit() else 4096,
    }
    if not redact:
        profile["serial"] = serial
        profile["model"] = prop("ro.product.model")
    else:
        profile["deviceTag"] = f"{profile['manufacturer'] or 'Android'}-API{profile['apiLevel']}-{profile['pageSize']}B"
    return profile


def get_package_state(adb: str, serial: str, package: str) -> dict[str, str]:
    dump = adb_cmd(adb, serial, "shell", "dumpsys", "package", package, timeout=20, check=False).stdout
    state: dict[str, str] = {}
    for key, pattern in (
        ("uid", r"(?:userId|appId)=(\d+)"),
        ("firstInstallTime", r"firstInstallTime=([^\r\n]+)"),
        ("primaryCpuAbi", r"primaryCpuAbi=([^\r\n\s]+)"),
        ("secondaryCpuAbi", r"secondaryCpuAbi=([^\r\n\s]+)"),
    ):
        m = re.search(pattern, dump)
        if m:
            state[key] = m.group(1).strip()
    path_out = adb_cmd(adb, serial, "shell", "pm", "path", package, timeout=15, check=False).stdout.strip()
    m = re.search(r"package:([^\r\n]+)", path_out)
    if m:
        apk_path = m.group(1).strip()
        state["apkPath"] = apk_path
        sha_out = adb_cmd(adb, serial, "shell", "sha256sum", apk_path, timeout=20, check=False).stdout.strip()
        if sha_out:
            state["deviceApkSha256"] = sha_out.split()[0]
    return state


def install_apk(adb: str, serial: str, apk: Path, replace: bool, abi: str | None) -> str:
    args = ["install", "--no-incremental"]
    if replace:
        args.append("-r")
    if abi:
        args += ["--abi", abi]
    args.append(str(apk))
    for attempt in range(2):
        proc = adb_cmd(adb, serial, *args, timeout=120, check=False)
        if proc.returncode == 0 and "Success" in proc.stdout:
            return proc.stdout.strip()
        if "INSTALL_FAILED_USER_RESTRICTED" in proc.stdout and attempt == 0:
            print(f"    [!] Device requested install confirmation for {apk.name}; retrying in 3s (tap Allow/Continue on device)...", flush=True)
            time.sleep(3.0)
            continue
        raise RuntimeError(f"adb install failed for {apk.name}: {proc.stdout.strip()}")
    raise RuntimeError(f"adb install failed for {apk.name}")


def launch_activity(adb: str, serial: str, component: str) -> int | None:
    out = adb_cmd(adb, serial, "shell", "am", "start", "-S", "-W", "-n", component, timeout=30).stdout
    m = re.search(r"TotalTime:\s*(\d+)", out)
    return int(m.group(1)) if m else None


def get_pid(adb: str, serial: str, package: str) -> str | None:
    out = adb_cmd(adb, serial, "shell", "pidof", package, timeout=10, check=False).stdout.strip()
    return out.split()[0] if out else None


def dump_ui_text(adb: str, serial: str) -> list[str]:
    remote = "/sdcard/appshield_ui_dump.xml"
    adb_cmd(adb, serial, "shell", "uiautomator", "dump", remote, timeout=20, check=False)
    xml_text = adb_cmd(adb, serial, "shell", "cat", remote, timeout=15, check=False).stdout
    adb_cmd(adb, serial, "shell", "rm", "-f", remote, timeout=10, check=False)
    start = xml_text.find("<?xml")
    if start < 0:
        return []
    try:
        root = ET.fromstring(xml_text[start:])
        return [node.attrib["text"] for node in root.iter("node") if node.attrib.get("text")]
    except ET.ParseError:
        return []


def collect_package_crash_lines(adb: str, serial: str, package: str, pid: str | None = None) -> list[str]:
    """Return logcat lines from crash/exception traces belonging specifically to `package` (or `pid`)."""
    out = adb_cmd(adb, serial, "logcat", "-d", "-v", "brief", timeout=20, check=False).stdout
    lines = out.splitlines()
    app_pids: set[str] = set()
    if pid:
        app_pids.add(pid)
    # Discover PIDs associated with our package from AndroidRuntime / ActivityManager / libc lines
    for line in lines:
        if package in line:
            m = re.search(r"\(\s*(\d+)\):", line)
            if m and ("AndroidRuntime" in line or "FATAL EXCEPTION" in line or "RuntimeInitProvider" in line or "init-worker" in line or "DEBUG" in line or "libc" in line):
                app_pids.add(m.group(1))
            m2 = re.search(r"Start proc (\d+):" + re.escape(package), line)
            if m2:
                app_pids.add(m2.group(1))
            m3 = re.search(r"Process:\s*" + re.escape(package) + r",\s*PID:\s*(\d+)", line)
            if m3:
                app_pids.add(m3.group(1))

    crash_lines: list[str] = []
    for line in lines:
        m = re.search(r"\(\s*(\d+)\):", line)
        line_pid = m.group(1) if m else None
        is_our_proc = (line_pid in app_pids) if line_pid else False
        is_crash_token = any(tok in line for tok in ("FATAL EXCEPTION", "AndroidRuntime", "SecurityException", "UnsatisfiedLinkError", "SIGSEGV", "SEGV_ACCERR", "Fatal signal"))
        if is_crash_token and (is_our_proc or package in line):
            crash_lines.append(line)
    return crash_lines[-80:]


def verify_tamper_apk(
    adb: str,
    serial: str,
    apk: Path,
    package: str,
    component: str,
    abi: str | None,
) -> dict[str, Any]:
    adb_cmd(adb, serial, "uninstall", package, timeout=30, check=False)
    install_apk(adb, serial, apk, replace=False, abi=abi)
    adb_cmd(adb, serial, "logcat", "-c", timeout=15, check=False)
    adb_cmd(adb, serial, "shell", "am", "start", "-S", "-n", component, timeout=20, check=False)

    # Poll up to 6 seconds for Stage A (immediate) or Stage B (background worker) termination.
    terminated = False
    deadline = time.monotonic() + 6.0
    while time.monotonic() < deadline:
        time.sleep(0.5)
        if get_pid(adb, serial, package) is None:
            terminated = True
            break
    crash_lines = collect_package_crash_lines(adb, serial, package)
    joined = "\n".join(crash_lines)
    has_security_exc = "SecurityException" in joined and "Verification failed" in joined
    brand_leak = "AppShield" in joined
    passed = terminated and has_security_exc and not brand_leak
    return {
        "apk": apk.name,
        "installed": True,
        "processTerminated": terminated,
        "securityExceptionObserved": has_security_exc,
        "brandLeak": brand_leak,
        "status": "PASS" if passed else "FAIL",
        "logExcerpt": crash_lines[-15:],
    }


def verify_single_device(
    adb: str,
    serial: str,
    fixtures_dir: Path | None,
    original_apk: Path,
    package: str,
    activity: str,
    tamper_apks: list[tuple[str, Path]],
    requested_abi: str | None,
    fast_runs: int,
    expect_texts: list[str],
    keep_installed: bool,
    redact: bool,
) -> dict[str, Any]:
    profile = collect_device_profile(adb, serial, redact=redact)
    result: dict[str, Any] = {
        "device": profile,
        "requestedAbi": requested_abi or "default",
        "package": package,
        "originalApkSha256": sha256_file(original_apk),
        "checks": {},
        "status": "FAIL",
    }
    if requested_abi and requested_abi not in profile["abiList"]:
        result["status"] = "SKIPPED_UNSUPPORTED_ABI"
        result["reason"] = f"Device supports {profile['abiList']}, not {requested_abi}"
        return result

    component = f"{package}/{activity}"
    try:
        # 1. Clean install + ABI & APK hash verification
        adb_cmd(adb, serial, "uninstall", package, timeout=30, check=False)
        install_apk(adb, serial, original_apk, replace=False, abi=requested_abi)
        pkg_state = get_package_state(adb, serial, package)
        abi_ok = (requested_abi is None) or (pkg_state.get("primaryCpuAbi") == requested_abi)
        hash_ok = pkg_state.get("deviceApkSha256") in (None, result["originalApkSha256"])
        result["checks"]["install"] = {
            "primaryCpuAbi": pkg_state.get("primaryCpuAbi"),
            "uid": pkg_state.get("uid"),
            "firstInstallTime": pkg_state.get("firstInstallTime"),
            "apkSha256Matched": hash_ok,
            "status": "PASS" if (abi_ok and hash_ok) else "FAIL",
        }

        # 2. First cold start (Stage A + Stage B full verification + .rt_state_v1 creation)
        adb_cmd(adb, serial, "logcat", "-c", timeout=15, check=False)
        first_ms = launch_activity(adb, serial, component)
        time.sleep(3.5)  # Allow Stage B background worker to complete & persist .rt_state_v1
        pid = get_pid(adb, serial, package)
        ui_texts = dump_ui_text(adb, serial)
        joined_ui = "\n".join(ui_texts)
        missing_texts = [t for t in expect_texts if t not in joined_ui]
        crash_lines_first = collect_package_crash_lines(adb, serial, package, pid)
        crash_first = len(crash_lines_first) > 0
        result["checks"]["firstColdStart"] = {
            "totalTimeMs": first_ms,
            "processAlive": pid is not None,
            "uiTextMatched": len(missing_texts) == 0,
            "missingExpectedTexts": missing_texts,
            "crashObserved": crash_first,
            "crashLines": crash_lines_first[-10:],
            "status": "PASS" if (pid is not None and not missing_texts and not crash_first) else "FAIL",
        }

        # 3. Authenticated fast-path repeated cold starts
        fast_times: list[int] = []
        fast_crashes = 0
        for _ in range(fast_runs):
            adb_cmd(adb, serial, "logcat", "-c", timeout=15, check=False)
            t_ms = launch_activity(adb, serial, component)
            time.sleep(1.5)
            run_pid = get_pid(adb, serial, package)
            crashed = (run_pid is None) or (len(collect_package_crash_lines(adb, serial, package, run_pid)) > 0)
            if crashed:
                fast_crashes += 1
            if t_ms is not None:
                fast_times.append(t_ms)
        result["checks"]["fastPathColdStarts"] = {
            "runs": fast_runs,
            "totalTimesMs": fast_times,
            "medianMs": statistics.median(fast_times) if fast_times else None,
            "crashes": fast_crashes,
            "status": "PASS" if (len(fast_times) == fast_runs and fast_crashes == 0) else "FAIL",
        }

        # 4. Same-cert upgrade preservation (-r)
        install_apk(adb, serial, original_apk, replace=True, abi=requested_abi)
        after_state = get_package_state(adb, serial, package)
        adb_cmd(adb, serial, "logcat", "-c", timeout=15, check=False)
        upgrade_ms = launch_activity(adb, serial, component)
        time.sleep(2.0)
        upgrade_pid = get_pid(adb, serial, package)
        upgrade_alive = upgrade_pid is not None
        upgrade_crash = len(collect_package_crash_lines(adb, serial, package, upgrade_pid)) > 0
        uid_preserved = pkg_state.get("uid") == after_state.get("uid")
        install_time_preserved = pkg_state.get("firstInstallTime") == after_state.get("firstInstallTime")
        result["checks"]["sameCertUpgrade"] = {
            "uidPreserved": uid_preserved,
            "firstInstallTimePreserved": install_time_preserved,
            "totalTimeMs": upgrade_ms,
            "processAlive": upgrade_alive,
            "crashObserved": upgrade_crash,
            "status": "PASS" if (uid_preserved and install_time_preserved and upgrade_alive and not upgrade_crash) else "FAIL",
        }

        # 5. Tamper resistance checks (resign, Stage A length, Stage B 1-byte)
        for name, tamper_apk in tamper_apks:
            result["checks"][name] = verify_tamper_apk(adb, serial, tamper_apk, package, component, requested_abi)

        all_passed = all(c.get("status") == "PASS" for c in result["checks"].values())
        result["status"] = "PASS" if all_passed else "FAIL"
    except Exception as exc:
        result["error"] = str(exc)
        result["status"] = "FAIL"
    finally:
        if not keep_installed:
            adb_cmd(adb, serial, "uninstall", package, timeout=30, check=False)
    return result


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# AppShield Device Compatibility Matrix Report",
        "",
        f"- Generated: `{report['generatedAt']}`",
        f"- Package: `{report['package']}`",
        f"- Requested ABI: `{report['requestedAbi']}`",
        f"- Original APK SHA-256: `{report['originalApkSha256'][:16]}...`",
        "",
        "| Device | API | Page Size | Primary ABI | First Start | Fast-Path p50 | Upgrade | Tamper (Resign / Stage A / Stage B) | Overall |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for item in report["results"]:
        dev = item["device"]
        label = dev.get("deviceTag") or f"{dev.get('manufacturer', '')} {dev.get('model', '')}".strip()
        checks = item.get("checks", {})
        primary_abi = checks.get("install", {}).get("primaryCpuAbi", "-")
        first_ms = checks.get("firstColdStart", {}).get("totalTimeMs", "-")
        fast_p50 = checks.get("fastPathColdStarts", {}).get("medianMs", "-")
        upgrade_st = checks.get("sameCertUpgrade", {}).get("status", "-")
        tamper_parts = [
            checks.get("tamperResign", {}).get("status", "-"),
            checks.get("tamperStageALength", {}).get("status", "-"),
            checks.get("tamperStageBByte", {}).get("status", "-"),
        ]
        lines.append(
            f"| {label} | {dev.get('apiLevel')} ({dev.get('androidRelease')}) | {dev.get('pageSize')} B | "
            f"`{primary_abi}` | {first_ms} ms | {fast_p50} ms | {upgrade_st} | "
            f"{' / '.join(tamper_parts)} | **{item['status']}** |"
        )
    lines.append("")
    return "\n".join(lines)


def cmd_run(args: argparse.Namespace) -> int:
    sdk = find_sdk_root(args.sdk)
    adb = exe(sdk / "platform-tools", "adb")
    bt = find_build_tools(sdk)
    aapt2 = exe(bt, "aapt2")

    fixtures_dir: Path | None = Path(args.fixtures).resolve() if args.fixtures else None
    tamper_apks: list[tuple[str, Path]] = []
    if fixtures_dir:
        meta = json.loads((fixtures_dir / "fixtures.json").read_text(encoding="utf-8"))
        original_apk = fixtures_dir / meta["apks"]["original"]["file"]
        package = meta["package"]
        activity = meta["activity"]
        for key in ("tamperResign", "tamperStageALength", "tamperStageBByte"):
            if key in meta["apks"]:
                tamper_apks.append((key, fixtures_dir / meta["apks"][key]["file"]))
    else:
        if not args.apk:
            raise RuntimeError("Pass either --fixtures <dir> or --apk <path>")
        original_apk = Path(args.apk).resolve()
        detected = detect_apk_metadata(aapt2, original_apk)
        package = args.package or detected["package"]
        activity = args.activity or detected["activity"]

    expect_texts = list(args.expect_text or [])
    if not expect_texts and package == "com.appshield.sample":
        expect_texts = ["VM fingerprint: 335263212", "Intern: true", "Reflection:"]

    if args.serial:
        serials = list(args.serial)
    else:
        serials = list_online_devices(adb)
    if not serials:
        print("No online ADB devices found. Connect a USB/wireless/cloud-farm device and retry.", file=sys.stderr)
        return 2

    results = []
    for serial in serials:
        print(f"==> Verifying device {serial} (abi={args.abi or 'default'}) ...")
        res = verify_single_device(
            adb=adb,
            serial=serial,
            fixtures_dir=fixtures_dir,
            original_apk=original_apk,
            package=package,
            activity=activity,
            tamper_apks=tamper_apks,
            requested_abi=args.abi,
            fast_runs=args.runs,
            expect_texts=expect_texts,
            keep_installed=args.keep_installed,
            redact=args.redact,
        )
        results.append(res)
        print(f"    Result: {res['status']}")

    report = {
        "generatedAt": datetime.now(timezone.utc).isoformat(),
        "package": package,
        "requestedAbi": args.abi or "default",
        "originalApkSha256": sha256_file(original_apk),
        "results": results,
    }
    out_dir = Path(args.out).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "matrix-report.json"
    md_path = out_dir / "matrix-report.md"
    json_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    md_path.write_text(render_markdown(report), encoding="utf-8")
    print(f"\nSaved report:\n  {json_path}\n  {md_path}\n")
    print(md_path.read_text(encoding="utf-8"))
    return 0 if all(r["status"] in ("PASS", "SKIPPED_UNSUPPORTED_ABI") for r in results) else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="AppShield Android device & cloud-farm verification runner")
    sub = parser.add_subparsers(dest="command", required=True)

    p_prep = sub.add_parser("prepare", help="Build signed tamper APKs from a protected APK + keystore")
    p_prep.add_argument("--original", required=True, help="Path to protected APK")
    p_prep.add_argument("--keystore", required=True, help="Path to same disposable keystore")
    p_prep.add_argument("--store-pass", default="fixture-password")
    p_prep.add_argument("--alias", default="sample")
    p_prep.add_argument("--tamper-entry", help="Covered asset entry to tamper (auto-detected if omitted)")
    p_prep.add_argument("--out", required=True, help="Output directory for fixtures")
    p_prep.add_argument("--sdk", help="Android SDK root (defaults to ANDROID_HOME)")

    p_run = sub.add_parser("run", help="Run verification matrix against connected ADB device(s)")
    p_run.add_argument("--fixtures", help="Directory created by 'prepare'")
    p_run.add_argument("--apk", help="Standalone APK for smoke verification (without tamper suite)")
    p_run.add_argument("--package", help="Override package name")
    p_run.add_argument("--activity", help="Override launchable activity")
    p_run.add_argument("--serial", action="append", help="Target ADB serial (repeatable; defaults to all online devices)")
    p_run.add_argument("--abi", help="Force install ABI, e.g. armeabi-v7a for 32-bit full APK verification")
    p_run.add_argument("--runs", type=int, default=3, help="Number of fast-path cold-start runs (default: 3)")
    p_run.add_argument("--expect-text", action="append", help="UI text expected on screen (repeatable)")
    p_run.add_argument("--out", required=True, help="Output directory for matrix-report.{json,md}")
    p_run.add_argument("--sdk", help="Android SDK root (defaults to ANDROID_HOME)")
    p_run.add_argument("--keep-installed", action="store_true", help="Do not uninstall test package after run")
    p_run.add_argument("--redact", action="store_true", help="Redact device serial and exact model in report")

    args = parser.parse_args()
    return cmd_prepare(args) if args.command == "prepare" else cmd_run(args)


if __name__ == "__main__":
    raise SystemExit(main())
