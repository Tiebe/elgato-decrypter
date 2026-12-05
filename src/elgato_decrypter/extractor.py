import os
import mmap
import struct
from .constants import DEFAULT_BINARY_PATH, PCG_MULT


class KeyExtractor:
    def __init__(self, binary_path=None):
        self.binary_path = binary_path or DEFAULT_BINARY_PATH
        self.mm = None
        self.sections = []

    def _parse_pe_sections(self):
        """Minimal PE section parser to map RVA <-> file offset."""
        try:
            e_magic = self.mm[0:2]
            if e_magic != b'MZ':
                raise ValueError("Not a valid PE file")

            e_lfanew = struct.unpack_from("<I", self.mm, 0x3C)[0]
            if self.mm[e_lfanew:e_lfanew + 4] != b'PE\0\0':
                raise ValueError("Invalid PE signature")

            num_sections = struct.unpack_from("<H", self.mm, e_lfanew + 6)[0]
            size_opt_header = struct.unpack_from("<H", self.mm, e_lfanew + 20)[0]
            section_table_offset = e_lfanew + 0x18 + size_opt_header

            self.sections = []
            for i in range(num_sections):
                entry_offset = section_table_offset + (i * 40)
                v_addr = struct.unpack_from("<I", self.mm, entry_offset + 12)[0]
                raw_size = struct.unpack_from("<I", self.mm, entry_offset + 16)[0]
                raw_ptr = struct.unpack_from("<I", self.mm, entry_offset + 20)[0]
                characteristics = struct.unpack_from("<I", self.mm, entry_offset + 36)[0]

                self.sections.append({
                    'v_addr': v_addr,
                    'raw_size': raw_size,
                    'raw_ptr': raw_ptr,
                    'executable': bool(characteristics & 0x20000000),
                })

            return True
        except Exception as e:
            print(f"[-] PE parsing failed: {e}")
            return False

    def _offset_to_rva(self, offset):
        """Convert raw file offset to RVA."""
        for sec in self.sections:
            if sec['raw_ptr'] <= offset < sec['raw_ptr'] + sec['raw_size']:
                return sec['v_addr'] + (offset - sec['raw_ptr'])
        return None

    def _rva_to_offset(self, rva):
        """Convert RVA to raw file offset."""
        for sec in self.sections:
            if sec['v_addr'] <= rva < sec['v_addr'] + sec['raw_size']:
                return sec['raw_ptr'] + (rva - sec['v_addr'])
        return None

    def _is_executable_offset(self, offset):
        """Return whether a file offset belongs to an executable PE section."""
        return any(
            sec['executable'] and sec['raw_ptr'] <= offset < sec['raw_ptr'] + sec['raw_size']
            for sec in self.sections
        )

    def _is_movabs_opcode(self, offset):
        """Return whether offset starts with a 64-bit MOV-immediate opcode."""
        if offset < 0 or offset + 2 > len(self.mm):
            return False
        return (self.mm[offset] & 0xF8) == 0x48 and (self.mm[offset + 1] & 0xF8) == 0xB8

    def _find_pcg_seed_offsets(self):
        """Find build-specific seed immediates in compiled PCG initialization blocks."""
        multiplier = struct.pack("<Q", PCG_MULT)
        matches = []
        pos = 0

        while True:
            multiplier_offset = self.mm.find(multiplier, pos)
            if multiplier_offset == -1:
                break
            pos = multiplier_offset + 1

            if not self._is_executable_offset(multiplier_offset):
                continue
            if multiplier_offset < 2 or not self._is_movabs_opcode(multiplier_offset - 2):
                continue

            # The actual PCG loops multiply the state immediately after
            # loading the multiplier. This filters unrelated uses of the
            # same constant elsewhere in the executable.
            step_end = min(len(self.mm), multiplier_offset + 64)
            if self.mm.find(b"\x4D\x0F\xAF", multiplier_offset + 10, step_end) == -1:
                continue

            search_start = max(0, multiplier_offset - 48)
            for opcode_offset in range(search_start, multiplier_offset - 10):
                if not self._is_movabs_opcode(opcode_offset):
                    continue

                seed_offset = opcode_offset + 2
                # The Fisher-Yates loop bound is loaded shortly after the
                # seed and before the multiplier. Matching this instruction
                # keeps the scan independent of the build-specific seed.
                bound_end = min(multiplier_offset, seed_offset + 24)
                if self.mm.find(
                    b"\xFF\x00\x00\x00", seed_offset + 8, bound_end
                ) == -1:
                    continue

                matches.append(seed_offset)
                break

        return sorted(set(matches))

    def extract(self):
        """Extract keys from the binary.

        Returns ``(vault1, vault2, vault3, xor_mask)`` or ``None``. The
        vault functions are emitted in a stable order; only their seed
        changes between releases.
        """
        if not os.path.exists(self.binary_path):
            print(f"[-] Binary not found at {self.binary_path}. Cannot extract keys.")
            return None

        try:
            with open(self.binary_path, "rb") as f:
                self.mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)

                if not self._parse_pe_sections():
                    print("[-] Failed to parse PE sections.")
                    return None

                matches = self._find_pcg_seed_offsets()
                if len(matches) < 3:
                    print(f"[-] Found {len(matches)} PCG seed candidates, expected at least 3.")
                    return None

                print(f"[+] Found {len(matches)} PCG seed candidates. Extracting constants...")
                candidates = []
                for seed_offset in matches:
                    try:
                        indices = self._extract_indices(seed_offset)
                        xor_mask = self._extract_xor_mask(seed_offset)
                    except Exception as e:
                        print(f"[-] Ignoring invalid PCG candidate at 0x{seed_offset:X}: {e}")
                        continue
                    candidates.append((indices, xor_mask))

                if len(candidates) < 3:
                    print(f"[-] Only {len(candidates)} valid PCG candidates found, expected at least 3.")
                    return None

                v3_indices, xor_mask = candidates[0]
                v2_indices, v2_mask = candidates[1]
                v1_indices, v1_mask = candidates[2]
                if not (xor_mask == v2_mask == v1_mask):
                    raise ValueError("PCG candidates reference different XOR masks")

                print("[+] Successfully extracted all constants from binary.")
                return v1_indices, v2_indices, v3_indices, xor_mask

        except Exception as e:
            print(f"[-] Extraction failed: {e}")
            return None
        finally:
            if self.mm:
                self.mm.close()

    def _extract_indices(self, seed_offset):
        """Scan backwards from seed for the key-material MOVDQA loads."""
        start_search = max(0, seed_offset - 4096)
        chunk = self.mm[start_search:seed_offset]

        op_offset = 0
        movdqa_locs = []
        while True:
            op_offset = chunk.find(b'\x66\x0F\x6F', op_offset)
            if op_offset == -1:
                break

            if op_offset + 3 < len(chunk):
                modrm = chunk[op_offset + 3]
                if (modrm & 0xC7) == 0x05:
                    movdqa_locs.append(start_search + op_offset)

            op_offset += 1

        if len(movdqa_locs) < 7:
            raise ValueError(f"Found only {len(movdqa_locs)} movdqa instructions before seed")

        indices = bytearray()
        for loc in movdqa_locs[-7:]:
            disp_offset = loc + 4
            disp = struct.unpack("<i", self.mm[disp_offset:disp_offset + 4])[0]

            next_instr_offset = loc + 8
            next_instr_rva = self._offset_to_rva(next_instr_offset)
            if next_instr_rva is None:
                raise ValueError(f"Could not map instruction offset {next_instr_offset} to RVA")

            target_rva = next_instr_rva + disp
            target_offset = self._rva_to_offset(target_rva)
            if target_offset is None:
                raise ValueError(f"Could not map target RVA {target_rva} to offset")

            indices.extend(self.mm[target_offset:target_offset + 16])

        return bytes(indices[:32])

    def _extract_xor_mask(self, seed_offset):
        """Scan forward from seed for the RIP-relative mask load."""
        chunk = self.mm[seed_offset:seed_offset + 4096]
        pos = 0

        while True:
            pos = chunk.find(b'\x8D', pos)
            if pos == -1:
                raise ValueError("Could not find XOR mask LEA instruction")

            if pos > 0 and chunk[pos - 1] in [0x48, 0x4C]:
                if pos + 1 < len(chunk):
                    modrm = chunk[pos + 1]
                    if (modrm & 0xC7) == 0x05:
                        lea_start = seed_offset + pos - 1
                        disp_offset = lea_start + 3
                        disp = struct.unpack("<i", self.mm[disp_offset:disp_offset + 4])[0]

                        next_instr_offset = lea_start + 7
                        next_instr_rva = self._offset_to_rva(next_instr_offset)
                        if next_instr_rva is None:
                            pos += 1
                            continue

                        target_rva = next_instr_rva + disp
                        target_offset = self._rva_to_offset(target_rva)
                        if target_offset is None:
                            pos += 1
                            continue

                        return self.mm[target_offset:target_offset + 32]
            pos += 1
