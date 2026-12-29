"""Exercise the rejection paths on in-memory copies of a real candidate."""
import json
from pathlib import Path
import struct
import sys
import unittest

from check import check_code, check_pe


class Checks(unittest.TestCase):
    def test_instructions(self):
        self.assertEqual(check_code("1000: f3 a5\trep\tmovsd", 4096, b"\xf3\xa5"), 1)
        for data, instruction in [
            ("0f 44 c1", "cmove eax, ecx"),
            ("0f 1f 00", "nop dword ptr [eax]"),
            ("0f 77", "emms"),
            ("66 0f 6f c1", "movdqa xmm0, xmm1"),
            ("f2 0f 10 c1", "movsd xmm0, xmm1"),
            ("c5 f8 77", "vzeroupper"),
            ("0f 0b", "<unknown>"),
        ]:
            with self.subTest(instruction=instruction), self.assertRaisesRegex(
                    ValueError, "unreviewed CPU instruction"):
                check_code(f"1000: {data}\t{instruction}", 4096, bytes.fromhex(data))
        with self.assertRaisesRegex(ValueError, "incomplete"):
            check_code("1000: 90\tnop", 4096, b"\x90\x90")
        with self.assertRaisesRegex(ValueError, "does not match"):
            check_code("1000: 90\tnop", 4096, b"\xc3")

    def test_headers(self):
        policy = json.loads(Path(__file__).with_name("target.json").read_text())
        data = self.candidate.read_bytes()
        check_pe(data, policy)
        pe = struct.unpack_from("<I", data, 60)[0]
        opt = pe + 24
        for pos, value, message in [
            (pe+4, 0x8664, "i386"),
            (pe+8, 1, "timestamp"),
            (opt+40, 6, "5.01"),
            (opt+48, 6, "5.01"),
            (opt+68, 1, "subsystem"),
            (opt+70, 0, "NX"),
            (opt+96+13*8, 1, "delay"),
            (opt+96+14*8, 1, "CLR"),
            (opt+224+38, 0xe000, "executable"),
        ]:
            wrong = bytearray(data)
            struct.pack_into("<H", wrong, pos, value)
            with self.subTest(pos=pos), self.assertRaisesRegex(ValueError, message):
                check_pe(wrong, policy)
        with self.assertRaisesRegex(ValueError, "XP import list changed"):
            check_pe(data.replace(b"ExitProcess\0", b"NewFunction\0"), policy)


if __name__ == "__main__":
    Checks.candidate = Path(sys.argv.pop(1))
    unittest.main()
