#!/usr/bin/env python3
"""Run current decoder against the unmodified Android 4.4 BC provider on a host JDK."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tarfile
import urllib.request

SOURCE = "https://android.googlesource.com/platform/external/bouncycastle/+archive/android-4.4.4_r2/bcprov/src/main/java.tar.gz"
SHA256 = "c61055a4d66f26f54ef4d1532432e5aef9fce85dc7b1fba4cb6a6f7ea548e918"
PLATFORM = "https://repo.maven.apache.org/maven2/org/robolectric/android-all/4.4_r1-robolectric-r2/android-all-4.4_r1-robolectric-r2.jar"
PLATFORM_SHA256 = "5c68ab0a11d6f46e303505e75da62215f45b6a46ff7877441a31d527899359f9"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jdk", type=Path, required=True)
    parser.add_argument("--output", type=Path, default=Path("out/api19/aosp-provider.json"))
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    cache = root / ".tools/api19-crypto"
    cache.mkdir(parents=True, exist_ok=True)
    archive = cache / "aosp.tar.gz"
    if not archive.exists():
        with urllib.request.urlopen(SOURCE, timeout=30) as response:
            archive.write_bytes(response.read())
    if hashlib.sha256(archive.read_bytes()).hexdigest() != SHA256:
        raise RuntimeError("AOSP source archive SHA-256 mismatch")
    platform = cache / "android-api19.jar"
    if not platform.exists():
        with urllib.request.urlopen(PLATFORM, timeout=30) as response:
            platform.write_bytes(response.read())
    if hashlib.sha256(platform.read_bytes()).hexdigest() != PLATFORM_SHA256:
        raise RuntimeError("API19 platform jar SHA-256 mismatch")
    source = cache / "verified-source"
    source.mkdir(exist_ok=True)
    with tarfile.open(archive) as packed:
        for member in packed.getmembers():
            target = (source / member.name).resolve()
            if not target.is_relative_to(source.resolve()):
                raise RuntimeError("Unsafe archive path")
            if member.isfile():
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(packed.extractfile(member).read())
    classes = cache / "probe-classes"
    classes.mkdir(exist_ok=True)
    runtime = root / "shield-runtime/src/main/java/com/appshield/runtime"
    sources = sorted(source.rglob("*.java")) + [runtime / "Hex.java", runtime / "ShieldStrings.java",
        root / "shield-runtime/src/test/java/com/appshield/runtime/KitkatCryptoProbe.java"]
    suffix = ".exe" if os.name == "nt" else ""
    arguments = ["-source", "8", "-target", "8", "-Xlint:none", "-cp", str(platform), "-d", str(classes)] + [str(file) for file in sources]
    argfile = cache / "javac.args"
    argfile.write_text("\n".join('"' + value.replace("\\", "/").replace('"', '\\"') + '"' for value in arguments) + "\n")
    compile_result = subprocess.run([str(args.jdk / ("bin/javac" + suffix)), "@" + str(argfile)],
        text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.with_suffix(".compile.log").write_text(compile_result.stdout)
    if compile_result.returncode:
        raise RuntimeError(compile_result.stdout)
    result = subprocess.run([str(args.jdk / ("bin/java" + suffix)), "-ea", "-cp", str(classes) + os.pathsep + str(platform),
        "com.appshield.runtime.KitkatCryptoProbe"], text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30)
    if result.returncode:
        raise RuntimeError(result.stdout)
    report = json.loads(result.stdout)
    report.update(source=SOURCE, sourceSha256=SHA256, sourceFiles=len(sources) - 3,
        platformSha256=PLATFORM_SHA256,
        jdk=str(args.jdk), productionDecoderSha256=hashlib.sha256((runtime / "ShieldStrings.java").read_bytes()).hexdigest())
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
    print(json.dumps(report, ensure_ascii=False))


if __name__ == "__main__":
    main()
