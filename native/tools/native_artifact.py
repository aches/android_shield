#!/usr/bin/env python3
"""Finalize owned shared libraries and independently verify their ELF contract.

Only Python's standard library is used. LLVM objcopy/strip (from the selected NDK)
perform ELF symbol extraction; the checks parse ELF bytes without trusting tool
text output. Debug artifacts intentionally retain source information.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import zlib


class ElfImage:
    def __init__(self, path):
        self.path = Path(path)
        self.data = self.path.read_bytes()
        if len(self.data) < 16 or self.data[:4] != b"\x7fELF":
            raise ValueError(f"Not an ELF file: {self.path}")
        if self.data[5] != 1 or self.data[4] not in (1, 2):
            raise ValueError("Only little-endian ELF32/ELF64 are supported")
        self.is64 = self.data[4] == 2
        header = self.unpack("16sHHIQQQIHHHHHH" if self.is64 else "16sHHIIIIIHHHHHH", 0)
        self.kind, self.machine = header[1:3]
        phoff, shoff = header[5:7]
        phsize, phcount, shsize, shcount, shnames = header[9:14]
        if not shcount or shnames >= shcount:
            raise ValueError("Missing/unsupported extended ELF section table")
        expected_shsize = 64 if self.is64 else 40
        expected_phsize = 56 if self.is64 else 32
        if shsize != expected_shsize or (phcount and phsize != expected_phsize):
            raise ValueError("Invalid ELF table entry sizes")
        self.sections = [self.unpack("IIQQQQIIQQ" if self.is64 else "IIIIIIIIII",
                                     shoff + i * shsize) for i in range(shcount)]
        name_table = self.sections[shnames]
        names = self.slice(name_table[4], name_table[5])
        self.section_names = [self.string(names, section[0]) for section in self.sections]
        self.segments = []
        for index in range(phcount):
            program = self.unpack("IIQQQQQQ" if self.is64 else "IIIIIIII", phoff + index * phsize)
            if self.is64:
                kind, flags, offset, vaddr, _, filesz, memsz, align = program
            else:
                kind, offset, vaddr, _, filesz, memsz, flags, align = program
            self.slice(offset, filesz)
            if filesz > memsz and kind == 1:
                raise ValueError("ELF LOAD file size exceeds memory size")
            self.segments.append(dict(kind=kind, offset=offset, address=vaddr, fileSize=filesz,
                                      memorySize=memsz, flags=flags, alignment=align))

    def slice(self, offset, size):
        if offset < 0 or size < 0 or offset + size > len(self.data):
            raise ValueError(f"ELF range outside file: offset={offset}, size={size}")
        return self.data[offset:offset + size]

    def unpack(self, fmt, offset):
        size = struct.calcsize("<" + fmt)
        return struct.unpack("<" + fmt, self.slice(offset, size))

    @staticmethod
    def string(table, offset):
        if offset < 0 or offset >= len(table):
            raise ValueError("ELF string offset outside string table")
        end = table.find(b"\0", offset)
        if end < 0:
            raise ValueError("Unterminated ELF string")
        return table[offset:end].decode("utf-8", errors="strict")

    def exports(self):
        names = set()
        for section in self.sections:
            if section[1] != 11:  # SHT_DYNSYM
                continue
            if section[6] >= len(self.sections):
                raise ValueError("ELF symbol string table index outside section table")
            strings = self.sections[section[6]]
            table = self.slice(strings[4], strings[5])
            stride = 24 if self.is64 else 16
            if section[9] != stride or section[5] % stride:
                raise ValueError("Invalid ELF dynamic symbol entry size")
            for offset in range(section[4], section[4] + section[5], stride):
                if self.is64:
                    name, info, other, index, _, _ = self.unpack("IBBHQQ", offset)
                else:
                    name, _, _, info, other, index = self.unpack("IIIBBH", offset)
                if index and info >> 4 in (1, 2) and other & 3 in (0, 3):
                    names.add(self.string(table, name))
        return sorted(names)

    def build_id(self):
        identifiers = set()
        for section in self.sections:
            if section[1] != 7:  # SHT_NOTE
                continue
            offset, end = section[4], section[4] + section[5]
            while offset < end:
                if offset + 12 > end:
                    raise ValueError("Truncated ELF note header")
                name_size, descriptor_size, kind = self.unpack("III", offset)
                offset += 12
                name = self.slice(offset, name_size)
                offset += (name_size + 3) & ~3
                descriptor = self.slice(offset, descriptor_size)
                offset += (descriptor_size + 3) & ~3
                if offset > end:
                    raise ValueError("ELF note exceeds its section")
                if name == b"GNU\0" and kind == 3:
                    identifiers.add(descriptor.hex())
        if len(identifiers) != 1 or not next(iter(identifiers), ""):
            raise ValueError("ELF must contain one nonempty GNU build ID")
        return identifiers.pop()

    def verify(self, exports, abi, minimum_alignment):
        machines = {"arm64-v8a": (183, True), "armeabi-v7a": (40, False),
                    "x86_64": (62, True), "x86": (3, False),
                    "host-x86_64": (62, True), "host-aarch64": (183, True),
                    "host-arm64": (183, True), "host-armv7l": (40, False),
                    "host-i686": (3, False)}
        if self.kind != 3:
            raise ValueError("Expected a shared ELF (ET_DYN)")
        if abi not in machines:
            raise ValueError(f"Unsupported ELF ABI contract: {abi}")
        if (self.machine, self.is64) != machines[abi]:
            raise ValueError(f"ELF machine/class does not match ABI {abi}")
        actual = self.exports()
        if actual != sorted(exports):
            raise ValueError(f"ELF exports differ: actual={actual}, expected={sorted(exports)}")
        loads = [segment for segment in self.segments if segment["kind"] == 1]
        if not loads:
            raise ValueError("No ELF LOAD segments")
        for segment in loads:
            alignment = segment["alignment"]
            if alignment < minimum_alignment or alignment & (alignment - 1):
                raise ValueError(f"ELF LOAD alignment {alignment} is below {minimum_alignment}")
            if segment["address"] % alignment != segment["offset"] % alignment:
                raise ValueError("ELF LOAD offset/address alignment mismatch")
        return dict(abi=abi, elfClass=64 if self.is64 else 32, machine=self.machine,
                    buildId=self.build_id(), exports=actual, loadSegments=loads,
                    relro=self.verify_relro((4096, minimum_alignment)))

    def verify_relro(self, page_sizes):
        """Check actual mapped pages, including old-linker RELRO tail padding."""
        loads = [segment for segment in self.segments if segment["kind"] == 1 and segment["memorySize"]]
        results = []
        for relro in (segment for segment in self.segments if segment["kind"] == 0x6474e552 and segment["memorySize"]):
            relro_start = relro["address"]
            relro_end = relro_start + relro["memorySize"]
            for page_size in sorted(set(page_sizes)):
                if page_size <= 0 or page_size & (page_size - 1):
                    raise ValueError("RELRO page size must be a positive power of two")
                start = relro_start & -page_size
                end = (relro_end + page_size - 1) & -page_size
                mapped = sorted((segment["address"] & -page_size,
                                 (segment["address"] + segment["memorySize"] + page_size - 1) & -page_size)
                                for segment in loads)
                cursor = start
                for lower, upper in mapped:
                    if lower > cursor:
                        break
                    if upper > cursor:
                        cursor = upper
                    if cursor >= end:
                        break
                if cursor < end:
                    raise ValueError(f"ELF RELRO covers unmapped pages at {page_size} bytes: {start:#x}..{end:#x}")
                for section in self.sections:
                    # Writable allocated sections outside RELRO must survive page rounding.
                    if section[2] & 3 != 3 or not section[5]:
                        continue
                    lower, upper = section[3], section[3] + section[5]
                    if lower < end and upper > start and (lower < relro_start or upper > relro_end):
                        raise ValueError(f"ELF RELRO protects adjacent writable data at {page_size} bytes")
                results.append(dict(pageSize=page_size, start=start, end=end, mapped=True))
        return results


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def run(arguments):
    completed = subprocess.run([str(argument) for argument in arguments], capture_output=True,
                               text=True, encoding="utf-8", errors="replace")
    if completed.returncode:
        raise ValueError(f"{Path(arguments[0]).name} failed ({completed.returncode}): {completed.stderr.strip()}")
    return completed.stdout


def read_export_contract(path):
    # CMake emits LF; accept CRLF and the UTF-8 BOM produced by some Windows
    # editors/PowerShell versions when a contract is inspected or rewritten.
    expected = Path(path).read_text(encoding="utf-8-sig").splitlines()
    if not expected or len(set(expected)) != len(expected) or any(not name.isidentifier() or not name.isascii() for name in expected):
        raise ValueError("Exports must be a nonempty, unique list of exact ASCII C identifiers")
    return expected


def finalize(args, expected):
    binary = Path(args.binary).resolve()
    directory = Path(args.symbols_dir).resolve()
    directory.mkdir(parents=True, exist_ok=True)
    unstripped = directory / (binary.name + ".unstripped")
    shutil.copy2(binary, unstripped)
    if args.format == "elf":
        original = ElfImage(unstripped)
        original.verify(expected, args.abi, args.minimum_alignment)
        if ".debug_info" not in original.section_names or ".debug_line" not in original.section_names:
            raise ValueError("Unstripped ELF is missing debug information; compile owned target with -g")
        debug = directory / (binary.name + ".debug")
        run([args.objcopy, "--only-keep-debug", unstripped, debug])
        run([args.strip, "--strip-unneeded", binary])
        run([args.objcopy, "--add-gnu-debuglink=" + str(debug), binary])
        image = ElfImage(binary)
        evidence = image.verify(expected, args.abi, args.minimum_alignment)
        if ".symtab" in image.section_names or any(name.startswith(".debug_") for name in image.section_names):
            raise ValueError("Distribution ELF still contains local/debug symbol sections")
        if ElfImage(debug).build_id() != evidence["buildId"]:
            raise ValueError("Debug ELF build ID differs from distribution ELF")
        if ".gnu_debuglink" not in image.section_names:
            raise ValueError("Distribution ELF has no GNU debug link")
        debug_link = image.sections[image.section_names.index(".gnu_debuglink")]
        debug_data = image.slice(debug_link[4], debug_link[5])
        filename = image.string(debug_data, 0)
        checksum_offset = (len(filename.encode("utf-8")) + 1 + 3) & ~3
        if checksum_offset + 4 != len(debug_data):
            raise ValueError("Invalid GNU debug link record")
        checksum = struct.unpack("<I", debug_data[checksum_offset:])[0]
        if filename != debug.name or checksum != zlib.crc32(debug.read_bytes()):
            raise ValueError("GNU debug link filename/CRC does not match the debug artifact")
        evidence.update(debugFile=str(debug), debugSha256=sha256(debug))
    else:
        debug = directory / (binary.name + ".dSYM")
        run([args.dsymutil, unstripped, "-o", debug])
        run([args.strip, "-S", "-x", binary])
        actual = sorted(name.removeprefix("_") for name in run([args.nm, "-gUj", binary]).splitlines())
        if actual != sorted(expected):
            raise ValueError(f"Mach-O exports differ: actual={actual}, expected={sorted(expected)}")
        dwarf = debug / "Contents" / "Resources" / "DWARF" / unstripped.name
        if not dwarf.is_file():
            raise ValueError("dsymutil did not produce the expected DWARF artifact")
        evidence = dict(abi=args.abi, exports=actual, debugFile=str(debug), debugSha256=sha256(dwarf))
    evidence.update(schemaVersion=1, format=args.format, binary=str(binary), binarySha256=sha256(binary),
                    unstrippedFile=str(unstripped), unstrippedSha256=sha256(unstripped),
                    exportsSha256=sha256(args.exports))
    manifest = directory / (binary.name + ".appshield.json")
    temporary = manifest.with_suffix(manifest.suffix + ".tmp")
    temporary.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(temporary, manifest)
    print(json.dumps(dict(status="PASS", manifest=str(manifest)), ensure_ascii=False))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("finalize", "check"))
    parser.add_argument("--binary", required=True)
    parser.add_argument("--exports", required=True, help="One exact C export per line; no wildcards")
    parser.add_argument("--abi", required=True)
    parser.add_argument("--minimum-alignment", type=int, default=16384)
    parser.add_argument("--format", choices=("elf", "macho"), default="elf")
    parser.add_argument("--symbols-dir")
    parser.add_argument("--objcopy")
    parser.add_argument("--strip")
    parser.add_argument("--dsymutil")
    parser.add_argument("--nm")
    args = parser.parse_args()
    try:
        expected = read_export_contract(args.exports)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    if args.minimum_alignment <= 0 or args.minimum_alignment & (args.minimum_alignment - 1):
        parser.error("minimum-alignment must be a positive power of two")
    try:
        if args.action == "check":
            if args.format != "elf":
                parser.error("Standalone check currently accepts ELF only")
            print(json.dumps(ElfImage(args.binary).verify(expected, args.abi, args.minimum_alignment), indent=2))
        else:
            required = ("symbols_dir", "strip", "objcopy") if args.format == "elf" else ("symbols_dir", "strip", "dsymutil", "nm")
            for name in required:
                if not getattr(args, name):
                    parser.error("finalize requires --" + name.replace("_", "-"))
            finalize(args, expected)
    except (OSError, ValueError, struct.error) as error:
        print(f"AppShield Native: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    # Windows GUI/CI callers use pipes, whose default legacy encoding may not
    # represent Chinese artifact paths. Keep the command protocol UTF-8.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="backslashreplace")
    sys.exit(main())
