#!/usr/bin/env python3
"""Compile and compare baseline/protected native artifacts; stdlib only."""

import argparse
import ctypes
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import random
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
SAMPLE = ROOT / "samples" / "native"
EXPORTS = ["appshield_sample_fingerprint", "appshield_sample_text",
           "Java_appshield_sample_NativeCore_fingerprint", "JNI_OnLoad"]
TEXT = "AppShield.Native.Secret.v1|https://internal.example.invalid/orders|用户|\0tail-Δ".encode("utf-8")
TOKENS = [b"AppShield.Native.Secret.v1", b"https://internal.example.invalid/orders", "用户".encode("utf-8"), "tail-Δ".encode("utf-8")]


def run(command, *, env=None):
    result = subprocess.run([str(part) for part in command], capture_output=True, text=True,
                            encoding="utf-8", errors="replace", env=env)
    if result.returncode:
        raise RuntimeError(f"Command failed ({result.returncode}): {command}\n{result.stdout}\n{result.stderr}")
    return result.stdout.strip()


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def expected_fingerprint(order_id, amount_cents, region_code):
    value = ((order_id ^ 0x9e3779b9) + amount_cents * 33) & 0xffffffff
    value = ((value << 7) | (value >> 25)) & 0xffffffff
    value ^= (region_code * 0x85ebca6b) & 0xffffffff
    value = (value * 0xc2b2ae35) & 0xffffffff
    return (value ^ (value >> 16)) & 0x7fffffff


def scan_pair(baseline, protected):
    before, after = baseline.read_bytes(), protected.read_bytes()
    # A positive baseline is necessary: a scan of an accidentally unused literal
    # cannot establish that protection transformed anything.
    for token in TOKENS:
        require(token in before, f"Baseline is missing required plaintext probe: {token!r}")
        require(token not in after, f"Protected binary retains plaintext probe: {token!r}")
    return dict(baselineBytes=len(before), protectedBytes=len(after),
                baselineSha256=hashlib.sha256(before).hexdigest(),
                protectedSha256=hashlib.sha256(after).hexdigest(),
                targetTokens=len(TOKENS), baselineHits=len(TOKENS), protectedHits=0)


def configure_and_build(args, directory, extra):
    android = any(str(argument).startswith("-DANDROID_ABI=") for argument in extra)
    command = [args.cmake, "-S", SAMPLE, "-B", directory, "-G", "Ninja",
               "-DCMAKE_MAKE_PROGRAM=" + args.ninja, "-DCMAKE_BUILD_TYPE=Release",
               "-DPython3_EXECUTABLE=" + sys.executable,
               "-DCMAKE_INTERPROCEDURAL_OPTIMIZATION=" + ("ON" if args.lto and not android else "OFF"),
               "-DAPP_SHIELD_SAMPLE_THIN_LTO=" + ("ON" if args.lto and android else "OFF")]
    run(command + extra)
    run([args.cmake, "--build", directory, "--parallel", "4"])


def ndk_analysis_tools(ndk, host):
    host_directories = {"Darwin": "darwin-x86_64", "Linux": "linux-x86_64", "Windows": "windows-x86_64"}
    if host not in host_directories:
        raise RuntimeError("Unsupported NDK analysis host: " + host)
    directory = Path(ndk) / "toolchains" / "llvm" / "prebuilt" / host_directories[host] / "bin"
    suffix = ".exe" if host == "Windows" else ""
    selected = {name: directory / ("llvm-" + name + suffix) for name in ("nm", "symbolizer")}
    for path in selected.values():
        require(path.is_file(), "Selected NDK host tool is missing: " + str(path))
    return selected


def host_checks(args, directory):
    configure_and_build(args, directory, ["-DJAVA_HOME=" + args.java_home])
    suffix = ".dylib" if platform.system() == "Darwin" else ".so"
    baseline = directory / ("libappshield-sample-baseline" + suffix)
    protected = directory / ("libappshield-sample-protected" + suffix)
    ctest = Path(args.cmake).with_name("ctest")
    test_output = run([ctest, "--test-dir", directory, "--output-on-failure"])
    vectors = json.loads((SAMPLE / "vectors" / "fingerprint.json").read_text(encoding="utf-8"))
    randomizer = random.Random(0x61b62c34)
    inputs = [entry["inputs"] for entry in vectors]
    inputs += [[randomizer.getrandbits(32) for _ in range(3)] for _ in range(20000)]
    for entry in vectors:
        require(expected_fingerprint(*entry["inputs"]) == entry["expected"], "Independent fixed vector mismatch")
    for path in (baseline, protected):
        library = ctypes.CDLL(str(path))
        fingerprint = library.appshield_sample_fingerprint
        fingerprint.argtypes, fingerprint.restype = [ctypes.c_uint32] * 3, ctypes.c_uint32
        for values in inputs:
            require(fingerprint(*values) == expected_fingerprint(*values), f"Core vector mismatch in {path.name}: {values}")
        read_text = library.appshield_sample_text
        read_text.argtypes, read_text.restype = [ctypes.c_void_p, ctypes.c_size_t], ctypes.c_size_t
        require(read_text(None, 0) == len(TEXT), "Wrong required byte length")
        destination = ctypes.create_string_buffer(len(TEXT))
        require(read_text(destination, len(destination)) == len(TEXT) and destination.raw == TEXT,
                "UTF-8/NUL C ABI mismatch")
        too_short = ctypes.create_string_buffer(b"Z" * (len(TEXT) - 2))
        snapshot = too_short.raw
        require(read_text(too_short, len(too_short)) == len(TEXT) and too_short.raw == snapshot,
                "Insufficient C ABI output buffer was modified")

    classes = directory / "jni-classes"
    classes.mkdir(exist_ok=True)
    java = Path(args.java_home) / "bin" / "java"
    javac = Path(args.java_home) / "bin" / "javac"
    run([javac, "-encoding", "UTF-8", "-d", classes, SAMPLE / "jni" / "appshield" / "sample" / "NativeCore.java"])
    jni = {}
    for path in (baseline, protected):
        jni[path.name] = run([java, "-cp", classes, "appshield.sample.NativeCore", path])

    # Compile-time guard: consuming a pointer/view from a temporary must fail.
    rejected = []
    compiler = shutil.which("clang++") or shutil.which("g++")
    require(compiler is not None, "Host C++ compiler is unavailable")
    for accessor in ("c_str", "data", "view"):
        source = directory / ("reject-temporary-" + accessor + ".cpp")
        source.write_text('#include "appshield/string.hpp"\nint main() { auto value = SHIELD_STRING("unsafe").' + accessor + '(); (void)value; }\n')
        result = subprocess.run([compiler, "-std=c++17", "-fsyntax-only", "-I", str(ROOT / "native" / "include"), str(source)],
                                capture_output=True, text=True)
        require(result.returncode != 0 and "deleted" in result.stderr, f"Temporary {accessor} unexpectedly compiled")
        rejected.append(accessor)
    manifest = json.loads((directory / "appshield-symbols" / "Release" / (protected.name + ".appshield.json")).read_text())
    require(manifest["exports"] == sorted(EXPORTS), "Export manifest mismatch")
    require(manifest["binarySha256"] == hashlib.sha256(protected.read_bytes()).hexdigest(), "Artifact digest mismatch")
    return dict(status="PASS", scan=scan_pair(baseline, protected), coreVectorsPerLibrary=len(inputs),
                jni=jni, temporaryAccessorsRejected=rejected, unitTests=test_output,
                manifest=str(directory / "appshield-symbols" / "Release" / (protected.name + ".appshield.json")))


def android_checks(args, directory, abi):
    configure_and_build(args, directory, ["-DCMAKE_TOOLCHAIN_FILE=" + str(Path(args.ndk) / "build" / "cmake" / "android.toolchain.cmake"),
                                        "-DANDROID_ABI=" + abi, "-DANDROID_PLATFORM=android-21", "-DANDROID_STL=c++_static"])
    baseline, protected = directory / "libappshield-sample-baseline.so", directory / "libappshield-sample-protected.so"
    spec = importlib.util.spec_from_file_location("appshield_artifact", ROOT / "native" / "tools" / "native_artifact.py")
    artifact = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(artifact)
    image = artifact.ElfImage(protected)
    evidence = image.verify(EXPORTS, abi, 16384)
    require(".symtab" not in image.section_names, "Stripped ELF retains local symbols")
    manifest_path = directory / "appshield-symbols" / "Release" / (protected.name + ".appshield.json")
    manifest = json.loads(manifest_path.read_text())
    require(artifact.ElfImage(manifest["debugFile"]).build_id() == evidence["buildId"], "Debug build ID mismatch")
    tools = ndk_analysis_tools(args.ndk, platform.system())
    names = run([tools["nm"], "--dynamic", "--defined-only", protected]).splitlines()
    addresses = [line.split()[0] for line in names if line.split()[-1] == "appshield_sample_fingerprint"]
    require(len(addresses) == 1, "Cannot locate exported core symbol for symbolization")
    symbolized = run([tools["symbolizer"], "--obj=" + manifest["debugFile"], "0x" + addresses[0]])
    require("native_core.cpp:" in symbolized and "appshield_sample_fingerprint" in symbolized,
            "Independent debug artifact did not resolve the core address to its source")
    # Check that independent rejection paths actually reject wrong ABI/export/alignment.
    rejects = [(EXPORTS[:-1], abi, 16384), (EXPORTS, "armeabi-v7a" if abi == "arm64-v8a" else "arm64-v8a", 16384),
               (EXPORTS, abi, 65536)]
    for exports, expected_abi, alignment in rejects:
        try:
            image.verify(exports, expected_abi, alignment)
        except ValueError:
            pass
        else:
            raise RuntimeError("ELF validator accepted an invalid contract")
    return dict(status="PASS", scan=scan_pair(baseline, protected), elf=evidence,
                invalidContractsRejected=len(rejects), manifest=str(manifest_path), symbolizedCore=symbolized,
                deviceExecution="PENDING: requires Android device/emulator; host execution is not Android validation")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sdk = os.environ.get("ANDROID_SDK_ROOT") or os.environ.get("ANDROID_HOME")
    if not sdk:
        if platform.system() == "Darwin":
            sdk = Path.home() / "Library" / "Android" / "sdk"
        elif platform.system() == "Windows":
            sdk = Path(os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData" / "Local"))) / "Android" / "Sdk"
        else:
            sdk = Path.home() / "Android" / "Sdk"
    bundled = Path(sdk) / "cmake" / "3.22.1" / "bin"
    executable_suffix = ".exe" if platform.system() == "Windows" else ""
    parser.add_argument("--cmake", default=shutil.which("cmake") or str(bundled / ("cmake" + executable_suffix)))
    parser.add_argument("--ninja", default=shutil.which("ninja") or str(bundled / ("ninja" + executable_suffix)))
    parser.add_argument("--java-home", default=os.environ.get("JAVA_HOME", ""))
    parser.add_argument("--ndk", help="Optional NDK path: additionally cross-compile arm64-v8a and armeabi-v7a")
    parser.add_argument("--android-only", action="store_true", help="Cross-compile/check Android ELF only, without host library or JVM execution; use on Windows")
    parser.add_argument("--build-dir", type=Path, default=ROOT / "native" / "build" / "verification")
    parser.add_argument("--lto", action="store_true", help="Also enable compiler/linker LTO to test the runtime opacity boundary")
    args = parser.parse_args()
    if args.android_only and not args.ndk:
        parser.error("--android-only requires --ndk")
    if not args.android_only and platform.system() == "Windows":
        parser.error("Windows PE/DLL host targets are not implemented; use --android-only --ndk to verify Android ELF cross-compilation")
    if not args.android_only and not args.java_home and platform.system() == "Darwin":
        args.java_home = run(["/usr/libexec/java_home"])
    if not args.android_only and not args.java_home:
        parser.error("--java-home or JAVA_HOME is required for real JNI validation")
    args.build_dir = args.build_dir.resolve()
    args.build_dir.mkdir(parents=True, exist_ok=True)
    evidence = dict(schemaVersion=1, lto=args.lto, hostPlatform=platform.platform(),
                    scope="Native sample only; no claim of APK/device/reverse-engineer time acceptance")
    try:
        if args.android_only:
            evidence["host"] = dict(status="SKIPPED", reason="--android-only: no host library or JVM execution was attempted")
        else:
            evidence["host"] = host_checks(args, args.build_dir / "host")
            print("PASS: host string/VM/C ABI/JNI, 20000 random vectors, plaintext scan, exact exports", flush=True)
        if args.ndk:
            evidence["ndk"] = str(Path(args.ndk).resolve())
            evidence["android"] = {}
            for abi in ("arm64-v8a", "armeabi-v7a"):
                evidence["android"][abi] = android_checks(args, args.build_dir / abi, abi)
                print(f"PASS: {abi} compile, plaintext scan, exact JNI/C exports, debug build ID, 16 KB ELF", flush=True)
        evidence["status"] = "PASS"
    except (OSError, ValueError, RuntimeError) as error:
        evidence["status"], evidence["error"] = "FAIL", str(error)
        print(str(error), file=sys.stderr)
    report = args.build_dir / "verification.json"
    report.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("Evidence: " + str(report))
    return 0 if evidence["status"] == "PASS" else 1


if __name__ == "__main__":
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="backslashreplace")
    sys.exit(main())
