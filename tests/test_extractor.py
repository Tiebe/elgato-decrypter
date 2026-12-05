import struct
import unittest
from typing import Any, List, cast

from elgato_decrypter.constants import PCG_MULT
from elgato_decrypter.extractor import KeyExtractor


class SeedDiscoveryTests(unittest.TestCase):
    def test_discovers_build_specific_seed_values(self):
        seeds = (0x02E1209782B72C06, 0x8CF3B9AB44F220C1)
        blocks: List[bytes] = []
        for seed in seeds:
            blocks.append(
                b"\x49\xB8"
                + struct.pack("<Q", seed)
                + b"\x41\xBA\xFF\x00\x00\x00"
                + b"\x49\xBB"
                + struct.pack("<Q", PCG_MULT)
                + b"\x90\x90\x4D\x0F\xAF\xC3"
            )

        data = b"".join(blocks)
        extractor = KeyExtractor("unused.exe")
        cast(Any, extractor).mm = data
        extractor.sections = [{
            "raw_ptr": 0,
            "raw_size": len(data),
            "v_addr": 0,
            "executable": True,
        }]

        self.assertEqual(
            extractor._find_pcg_seed_offsets(),
            [2, len(blocks[0]) + 2],
        )


if __name__ == "__main__":
    unittest.main()
