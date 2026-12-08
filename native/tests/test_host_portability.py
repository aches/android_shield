#!/usr/bin/env python3
"""Host-independent boundary tests; these do not claim a Windows execution pass."""

import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import native_artifact
import verify_native


class HostPortabilityTests(unittest.TestCase):
    def test_windows_ndk_executables_are_selected_by_host(self):
        with tempfile.TemporaryDirectory(prefix="appshield host ") as temporary:
            ndk = Path(temporary) / "NDK 工具 空间"
            for host, suffix in (("windows-x86_64", ".exe"), ("darwin-x86_64", ""), ("linux-x86_64", "")):
                directory = ndk / "toolchains" / "llvm" / "prebuilt" / host / "bin"
                directory.mkdir(parents=True)
                for name in ("nm", "symbolizer"):
                    (directory / ("llvm-" + name + suffix)).write_bytes(b"host-selection-fixture")
            for host in ("Windows", "Darwin", "Linux"):
                selected = verify_native.ndk_analysis_tools(ndk, host)
                self.assertEqual(set(selected), {"nm", "symbolizer"})
                for tool in selected.values():
                    self.assertEqual(tool.suffix, ".exe" if host == "Windows" else "")
                    self.assertIn("windows-x86_64" if host == "Windows" else "darwin-x86_64" if host == "Darwin" else "linux-x86_64", tool.parts)
            (ndk / "toolchains/llvm/prebuilt/windows-x86_64/bin/llvm-symbolizer.exe").unlink()
            with self.assertRaisesRegex(RuntimeError, "Selected NDK host tool is missing"):
                verify_native.ndk_analysis_tools(ndk, "Windows")

    def test_export_contract_accepts_crlf_and_utf8_bom(self):
        with tempfile.TemporaryDirectory(prefix="appshield exports ") as temporary:
            contract = Path(temporary) / "导出 白名单.exports"
            for newline in (b"\n", b"\r\n"):
                for bom in (b"", b"\xef\xbb\xbf"):
                    contract.write_bytes(bom + newline.join((b"JNI_OnLoad", b"Java_com_example_Core_run", b"")))
                    self.assertEqual(native_artifact.read_export_contract(contract), ["JNI_OnLoad", "Java_com_example_Core_run"])
            for invalid in (b"JNI_OnLoad\r\nJNI_OnLoad\r\n", b"Java_*\r\n", b"\r\n", b"JNI_OnLoad\x00\r\n"):
                contract.write_bytes(invalid)
                with self.assertRaisesRegex(ValueError, "exact ASCII C identifiers"):
                    native_artifact.read_export_contract(contract)

    def test_process_arguments_preserve_spaces_unicode_and_windows_paths(self):
        with tempfile.TemporaryDirectory(prefix="appshield process ") as temporary:
            script = Path(temporary) / "工具 参数.py"
            script.write_text("import json, sys\nprint(json.dumps(sys.argv[1:]))\n", encoding="utf-8")
            arguments = [r"C:\项目 空间\Android NDK\llvm-objcopy.exe", r"C:\产物\libcore.so",
                         "--add-gnu-debuglink=C:/符号 空间/libcore.so.debug", "literal&&value", "$(literal)"]
            actual = native_artifact.run([sys.executable, script, *arguments])
            self.assertEqual(json.loads(actual), arguments)


if __name__ == "__main__":
    unittest.main(verbosity=2)
