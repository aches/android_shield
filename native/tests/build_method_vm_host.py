#!/usr/bin/env python3
"""Build the actual method VM JNI implementation for host compiler equivalence tests."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[2]

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--java-home', default=os.environ.get('JAVA_HOME'))
    parser.add_argument('--output-dir', type=Path, default=ROOT / 'native/build/method-vm-host')
    args = parser.parse_args()
    system = platform.system()
    if system not in ('Darwin', 'Linux'):
        raise SystemExit('Host JNI build currently supports macOS/Linux; Android four-ABI build is separate.')
    java_home = args.java_home
    if not java_home:
        java_home = subprocess.check_output(['/usr/libexec/java_home'], text=True).strip() if system == 'Darwin' else str(Path(shutil.which('javac')).resolve().parents[1])
    java_home = Path(java_home)
    args.output_dir.mkdir(parents=True, exist_ok=True)
    library = args.output_dir.resolve() / ('libappshield_vm.dylib' if system == 'Darwin' else 'libappshield_vm.so')
    compiler = os.environ.get('CXX') or shutil.which('clang++') or shutil.which('g++')
    if not compiler: raise SystemExit('A C++17 compiler is required')
    java_settings = subprocess.run([str(java_home / 'bin/java'), '-XshowSettings:properties', '-version'], capture_output=True, text=True, check=True)
    match = re.search(r'os.arch\s*=\s*(\S+)', java_settings.stderr)
    if not match: raise SystemExit('Cannot determine selected JVM architecture')
    java_arch = match.group(1)
    architecture_flags = []
    if system == 'Darwin':
        arch = {'aarch64': 'arm64', 'arm64': 'arm64', 'x86_64': 'x86_64', 'amd64': 'x86_64'}.get(java_arch)
        if not arch: raise SystemExit('Unsupported macOS JVM architecture: ' + java_arch)
        architecture_flags = ['-arch', arch]
    command = [compiler, *architecture_flags, '-std=c++17', '-O2', '-Wall', '-Wextra', '-Wpedantic', '-Werror', '-fPIC', '-fvisibility=hidden', '-dynamiclib' if system == 'Darwin' else '-shared',
               '-I' + str(java_home / 'include'), '-I' + str(java_home / 'include' / ('darwin' if system == 'Darwin' else 'linux')), '-I' + str(ROOT / 'native/include'),
               str(ROOT / 'native/src/method_vm.cpp'), str(ROOT / 'native/src/method_vm_jni.cpp'), '-o', str(library)]
    subprocess.run(command, check=True)
    metadata = {'library': str(library), 'sha256': hashlib.sha256(library.read_bytes()).hexdigest(),
                'compiler': subprocess.check_output([compiler, '--version'], text=True).splitlines()[0], 'javaHome': str(java_home), 'platform': system, 'javaArchitecture': java_arch}
    (args.output_dir / 'build.json').write_text(json.dumps(metadata, indent=2) + '\n')
    print(json.dumps(metadata))

if __name__ == '__main__': main()
