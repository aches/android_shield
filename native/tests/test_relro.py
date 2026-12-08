#!/usr/bin/env python3
"""Regression for 4KB dlopen failures despite 16KB-aligned LOAD headers."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from native_artifact import ElfImage


class RelroTests(unittest.TestCase):
    def test_old_lld_tail_is_not_mapped_on_4kb_pages(self):
        image = ElfImage.__new__(ElfImage)
        image.sections = []
        image.segments = [dict(kind=1, address=0, memorySize=0x1320),
                          dict(kind=1, address=0x5320, memorySize=0x1f8),
                          dict(kind=0x6474e552, address=0x5320, memorySize=0x2ce0)]
        self.assertTrue(image.verify_relro((16384,)))
        with self.assertRaisesRegex(ValueError, "unmapped pages at 4096"):
            image.verify_relro((4096, 16384))
        image.segments[1]["memorySize"] = 0x2ce0
        self.assertEqual([4096, 16384], [entry["pageSize"] for entry in image.verify_relro((4096, 16384))])

    def test_rounding_cannot_make_live_data_read_only(self):
        image = ElfImage.__new__(ElfImage)
        image.segments = [dict(kind=1, address=0x4000, memorySize=0x4000),
                          dict(kind=0x6474e552, address=0x4000, memorySize=0x1000)]
        image.sections = [(0, 1, 3, 0x5000, 0, 8)]
        self.assertTrue(image.verify_relro((4096,)))
        with self.assertRaisesRegex(ValueError, "adjacent writable data at 16384"):
            image.verify_relro((4096, 16384))

    def test_last_partial_page_is_valid_when_no_live_data_follows(self):
        image = ElfImage.__new__(ElfImage)
        image.sections = []
        image.segments = [dict(kind=1, address=0x4000, memorySize=0x1000),
                          dict(kind=0x6474e552, address=0x4000, memorySize=0x1000)]
        self.assertEqual(2, len(image.verify_relro((4096, 16384))))


if __name__ == "__main__":
    unittest.main(verbosity=2)
