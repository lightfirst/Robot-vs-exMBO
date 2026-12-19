"""Site discovery and classification for the Haswell instruction rewrite."""
from paths import ROOT
import contextlib
import hashlib
import io
import struct
import tempfile
import unittest
from pathlib import Path
import isa_rewrite
import boot_linked as boot

BLSR_ECX = bytes.fromhex('c4e270f3c9')          # blsr ecx, ecx            (5)
MOVBE_STORE = bytes.fromhex('0f38f108')          # movbe [rax], ecx         (4)
BEXTR_RIP = bytes.fromhex('c4e270f7050c000000')  # bextr eax, [rip+0xc], ecx (9)
LZCNT_AX = bytes.fromhex('66f30fbdc1')           # lzcnt ax, cx             (5)
TZCNT_RAX = bytes.fromhex('f3480fbcc1')          # tzcnt rax, rcx           (5)
NOP, RET, JMP_SELF = b'\x90', b'\xc3', bytes.fromhex('ebfe')
MOV_RIP = bytes.fromhex('8b0500000000')          # mov eax, [rip+0]         (6)
MOV_FS = bytes.fromhex('648b042500000000')       # mov eax, fs:[0]          (8): not a site
MOV_EAX_ECX = bytes.fromhex('89c8')              # mov eax, ecx             (2): plain, 2 bytes
VRSQRTPS_XMM = bytes.fromhex('c5f852c8')         # vrsqrtps xmm1, xmm0      (4)
VRSQRTPS_YMM = bytes.fromhex('c5fc52c8')         # vrsqrtps ymm1, ymm0      (5)
RSQRTPS_XMM = bytes.fromhex('0f52c8')            # rsqrtps xmm1, xmm0       (3)
RSQRTSS_MEM = bytes.fromhex('f30f525010')        # rsqrtss xmm2, [rax+0x10] (5)
RCPSS_XMM = bytes.fromhex('f30f53ca')            # rcpss xmm1, xmm2         (4)


def scan(code, at=0):
    """Sites only, for the tests that do not care about skipped FP encodings."""
    return isa_rewrite.scan_segment(code, at)[0]


@unittest.skipUnless(isa_rewrite.iced_x86, 'pip install iced-x86')
class ScanSegmentTests(unittest.TestCase):
    def test_blsr_is_a_jmp_site(self):
        s, = scan(BLSR_ECX, 0x1000)
        self.assertEqual((s.offset, s.length, s.kind, s.width, s.mode), (0x1000, 5, isa_rewrite.KIND_BLSR, 32, isa_rewrite.MODE_JMP))
        self.assertEqual((s.dst, s.src1, s.src2, s.mem_slot), (1, 1, isa_rewrite.NO_REG, 0))
        self.assertEqual((s.original, s.relocated), (BLSR_ECX, b''))

    def test_bextr_rip_relative_memory_source(self):
        s, = scan(BEXTR_RIP, 0x1000)
        self.assertEqual((s.kind, s.width, s.dst, s.src1, s.src2, s.mem_slot), (isa_rewrite.KIND_BEXTR, 32, 0, isa_rewrite.NO_REG, 1, 2))
        self.assertEqual((s.base, s.index, s.mem_flags, s.disp), (isa_rewrite.NO_REG, isa_rewrite.NO_REG, 1, 0x1000 + 9 + 0xc))

    def test_sixteen_bit_lzcnt_and_sixty_four_bit_tzcnt(self):
        a, b = scan(LZCNT_AX + TZCNT_RAX, 0)
        self.assertEqual((a.kind, a.width, a.length), (isa_rewrite.KIND_LZCNT, 16, 5))
        self.assertEqual((b.kind, b.width, b.dst, b.src1), (isa_rewrite.KIND_TZCNT, 64, 0, 1))

    def test_four_byte_store_relocates_a_plain_next_instruction(self):
        s, = scan(MOVBE_STORE + NOP + RET, 0)
        self.assertEqual((s.kind, s.mode, s.mem_slot, s.base, s.dst, s.src1), (isa_rewrite.KIND_MOVBE_STORE, isa_rewrite.MODE_JMP_RELOCATE, 1, 0, isa_rewrite.NO_REG, 1))
        self.assertEqual(s.relocated, NOP)

    def test_four_byte_site_falls_back_to_int3(self):
        for tail in (JMP_SELF, MOV_RIP, BLSR_ECX, b''):       # branch, RIP-relative, another site, end of segment
            s = scan(MOVBE_STORE + tail, 0)[0]
            self.assertEqual((s.mode, s.relocated), (isa_rewrite.MODE_INT3, b''), tail.hex())

    def test_next_instruction_that_is_a_branch_target_blocks_relocation(self):
        code = bytes.fromhex('eb04') + MOVBE_STORE + NOP + RET   # jmp +4 lands on the nop
        s, = scan(code, 0)
        self.assertEqual(s.mode, isa_rewrite.MODE_INT3)

    def test_unsupported_encodings(self):
        for code, why in ((b'\x64' + BEXTR_RIP, 'segment prefix'), (b'\x67' + MOVBE_STORE, '32-bit address'),
                          (bytes.fromhex('c4e2791310'), 'vcvtph2ps xmm2, [rax]')):
            s, = scan(code + RET, 0)
            self.assertEqual(s.mode, isa_rewrite.MODE_UNSUPPORTED, why)
        self.assertEqual(scan(bytes.fromhex('c4e2791310') + RET, 0)[0].kind, isa_rewrite.KIND_VCVTPH2PS)

    def test_negative_displacement_is_signed(self):
        s, = scan(bytes.fromhex('0f38f048f8'), 0)   # movbe ecx, [rax-8]
        self.assertEqual((s.kind, s.disp, s.base, s.mem_slot), (isa_rewrite.KIND_MOVBE_LOAD, -8, 0, 2))

    def test_sib_memory_operand(self):
        s, = scan(bytes.fromhex('c4e2e0f2449108'), 0)   # andn rax, rbx, [rcx+rdx*4+8]
        self.assertEqual((s.kind, s.width, s.dst, s.src1, s.src2, s.mem_slot), (isa_rewrite.KIND_ANDN, 64, 0, 3, isa_rewrite.NO_REG, 2))
        self.assertEqual((s.base, s.index, s.scale, s.mem_flags, s.disp), (1, 2, 4, 0, 8))

    def test_non_sites_are_ignored(self):
        self.assertEqual(scan(MOV_FS + RET, 0), [])

    def test_vrsqrtps_xmm_relocates_like_the_four_byte_integer_sites(self):
        sites, fp = isa_rewrite.scan_segment(VRSQRTPS_XMM + NOP + RET, 0x1000)
        self.assertEqual((fp, len(sites)), (0, 1))
        s = sites[0]
        self.assertEqual((s.offset, s.length, s.kind, s.width, s.mode), (0x1000, 4, isa_rewrite.KIND_VRSQRTPS, 128, isa_rewrite.MODE_JMP_RELOCATE))
        self.assertEqual((s.dst, s.src1, s.mem_slot, s.relocated), (1, 0, 0, NOP))

    def test_vrsqrtps_ymm_relocates_and_keeps_its_256_bit_width(self):
        # A register-register VEX.256 form is still four bytes: the length bit lives in the VEX prefix.
        sites, fp = isa_rewrite.scan_segment(VRSQRTPS_YMM + NOP + RET, 0)
        self.assertEqual((fp, len(sites)), (0, 1))
        s = sites[0]
        self.assertEqual((s.kind, s.width, s.length, s.mode, s.relocated), (isa_rewrite.KIND_VRSQRTPS_YMM, 128, 4, isa_rewrite.MODE_JMP_RELOCATE, NOP))

    def test_vrsqrtps_ymm_memory_source_is_a_jmp_site(self):
        sites, fp = isa_rewrite.scan_segment(bytes.fromhex('c5fc525010') + RET, 0)   # vrsqrtps ymm1, [rax+0x10]
        self.assertEqual((fp, len(sites)), (0, 1))
        s = sites[0]
        self.assertEqual((s.kind, s.width, s.length, s.mode, s.mem_slot, s.base), (isa_rewrite.KIND_VRSQRTPS_YMM, 128, 5, isa_rewrite.MODE_JMP, 2, 0))

    def test_legacy_three_byte_rsqrtps_relocates_two_bytes_of_the_next_instruction(self):
        sites, fp = isa_rewrite.scan_segment(RSQRTPS_XMM + MOV_EAX_ECX + RET, 0)
        self.assertEqual((fp, len(sites)), (0, 1))
        s = sites[0]
        self.assertEqual((s.length, s.mode, s.kind, len(s.relocated), s.relocated),
                         (3, isa_rewrite.MODE_JMP_RELOCATE, isa_rewrite.KIND_RSQRTPS, 2, MOV_EAX_ECX))

    def test_three_byte_rsqrtps_without_room_for_the_jmp_falls_back_to_int3(self):
        # The jmp needs five bytes: 3 (site) + at least 2 of the next instruction. Without room
        # the site becomes an int3: the trap handler carries the xmm state, so it is rewritten too.
        sites, fp = isa_rewrite.scan_segment(RSQRTPS_XMM + NOP + RET, 0)
        self.assertEqual((fp, len(sites)), (0, 1))
        self.assertEqual((sites[0].kind, sites[0].length, sites[0].mode), (isa_rewrite.KIND_RSQRTPS, 3, isa_rewrite.MODE_INT3))

    def test_legacy_rcpss_and_memory_forms_are_sites(self):
        sites, fp = isa_rewrite.scan_segment(RCPSS_XMM + NOP + RET, 0)
        self.assertEqual((fp, len(sites)), (0, 1))
        s = sites[0]
        self.assertEqual((s.kind, s.width, s.dst, s.src1, s.mode), (isa_rewrite.KIND_RCPSS, 128, 1, 2, isa_rewrite.MODE_JMP_RELOCATE))
        sites, fp = isa_rewrite.scan_segment(RSQRTSS_MEM + RET, 0)
        self.assertEqual((fp, len(sites)), (0, 1))
        s = sites[0]
        self.assertEqual((s.kind, s.width, s.dst, s.mem_slot, s.base, s.mode), (isa_rewrite.KIND_RSQRTSS, 128, 2, 2, 0, isa_rewrite.MODE_JMP))

    def test_vex_scalar_three_operand_forms(self):
        # vrcpss xmm4, xmm2, xmm3: the value is the third operand; the second supplies bits 127:32.
        sites, fp = isa_rewrite.scan_segment(bytes.fromhex('c5ea53e3') + NOP + RET, 0)
        self.assertEqual((fp, len(sites)), (0, 1))
        s = sites[0]
        self.assertEqual((s.kind, s.width, s.mode, s.dst, s.src1, s.src2, s.mem_slot),
                         (isa_rewrite.KIND_VRCPSS, 128, isa_rewrite.MODE_JMP_RELOCATE, 4, 2, 3, 0))
        # vrcpss xmm4, xmm2, [rdi+0x10]: memory is operand 3 (src2 stays NO_REG, slot 2, base rdi).
        sites, fp = isa_rewrite.scan_segment(bytes.fromhex('c5ea536710') + RET, 0)
        self.assertEqual((fp, len(sites)), (0, 1))
        s = sites[0]
        self.assertEqual((s.kind, s.mode, s.dst, s.src1, s.src2, s.mem_slot, s.base, s.disp),
                         (isa_rewrite.KIND_VRCPSS, isa_rewrite.MODE_JMP, 4, 2, isa_rewrite.NO_REG, 2, 7, 16))

    def test_fp_encodings_the_stub_cannot_run_are_skipped_not_unsupported(self):
        # A segment prefix cannot be relocated or emulated: leave the instruction alone.
        sites, fp = isa_rewrite.scan_segment(b'\x3e' + VRSQRTPS_XMM + RET, 0)
        self.assertEqual((fp, sites), (1, []))
        self.assertNotIn(isa_rewrite.MODE_UNSUPPORTED, [s.mode for s in scan(BEXTR_RIP + RET, 0)])

    def test_adjacent_fp_sites_both_get_rewritten(self):
        # The relocated copy would run the approximate instruction, so the first site falls back
        # to int3 (the trap handler carries the xmm state) while the second one relocates.
        sites, fp = isa_rewrite.scan_segment(VRSQRTPS_XMM + VRSQRTPS_XMM + NOP + RET, 0)
        self.assertEqual((fp, len(sites)), (0, 2))
        self.assertEqual((sites[0].offset, sites[0].mode), (0, isa_rewrite.MODE_INT3))
        self.assertEqual((sites[1].offset, sites[1].mode, sites[1].relocated), (4, isa_rewrite.MODE_JMP_RELOCATE, NOP))

    def test_summary_line_gains_an_fp_tail_only_when_fp_sites_exist(self):
        sites = scan(BLSR_ECX + MOVBE_STORE + NOP + bytes.fromhex('c4e2791310') + RET)
        self.assertEqual(isa_rewrite.summary(sites),
                         'ISA: 3 sites (MOVBE 1, BMI1 1, LZCNT 0, F16C 1); 1 relocated, 0 int3, 1 unsupported')
        sites, fp = isa_rewrite.scan_segment(VRSQRTPS_XMM + NOP + RET, 0)
        self.assertEqual(isa_rewrite.summary(sites, fp),
                         'ISA: 1 sites (MOVBE 0, BMI1 0, LZCNT 0, F16C 0); 1 relocated, 0 int3, 0 unsupported; '
                         '1 fp sites patched, 0 fp via int3, 0 fp encodings skipped')
        sites, fp = isa_rewrite.scan_segment(RSQRTPS_XMM + NOP + RET, 0)
        self.assertEqual(isa_rewrite.summary(sites, fp),
                         'ISA: 1 sites (MOVBE 0, BMI1 0, LZCNT 0, F16C 0); 0 relocated, 1 int3, 0 unsupported; '
                         '0 fp sites patched, 1 fp via int3, 0 fp encodings skipped')


def boot_linked(segments):
    """Fake G3PROBE6 as link_modules.py writes it: (code, size, flags) segments laid out from address 0,
    no modules, bindings, names or relocations."""
    image = b''.join(code.ljust(size, b'\0') for code, size, flags in segments)
    table, address = [], 0
    for code, size, flags in segments:
        table.append((address, size, flags))
        address += size
    out = io.BytesIO()
    boot.write_header(out, size=len(image), entry=0, nsegments=len(table), nrelocs=0,
                      nimports=0, flags=1, procparam=0, tls=(0, 0, 0, 0), modules=[],
                      unwind=(0, 0, 0))
    out.write(boot.BINDING_COUNT.pack(0))
    for segment in table:
        out.write(boot.SEGMENT.pack(*segment))
    out.write(image)
    return out.getvalue()


def run_main(argv):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = isa_rewrite.main(argv)
    return code, out.getvalue()


class ReadBootLinkedTests(unittest.TestCase):
    def test_read_boot_linked_returns_segments_and_image(self):
        data = boot_linked([(BLSR_ECX + RET, 0x1000, 5), (b'data', 0x2000, 6)])
        segments, image = isa_rewrite.read_boot_linked(data)
        self.assertEqual(segments, [(0, 0x1000, 5), (0x1000, 0x2000, 6)])
        self.assertEqual(len(image), 0x3000)
        self.assertEqual((image[:6], image[0x1000:0x1004]), (BLSR_ECX + RET, b'data'))

    def test_read_boot_linked_rejects_bad_magic_and_truncation(self):
        data = boot_linked([(RET, 0x1000, 5)])
        with self.assertRaisesRegex(ValueError, "unknown linked-image version 'G3PROBE4'"):
            isa_rewrite.read_boot_linked(b'G3PROBE4' + data[8:])
        with self.assertRaisesRegex(ValueError, 'truncated'):
            isa_rewrite.read_boot_linked(data[:-1])

    def test_records_are_sixty_four_bytes(self):
        self.assertEqual((isa_rewrite.HEADER.size, isa_rewrite.RECORD.size), (64, 64))

    def test_main_without_iced_x86(self):
        saved, isa_rewrite.iced_x86 = isa_rewrite.iced_x86, None
        try:
            code, out = run_main(['missing.bin', '--out', '.'])
        finally:
            isa_rewrite.iced_x86 = saved
        self.assertEqual((code, out), (1, 'ISA: rewrite table unavailable (iced_x86 is not installed)\n'))


@unittest.skipUnless(isa_rewrite.iced_x86, 'pip install iced-x86')
class TableTests(unittest.TestCase):
    def test_encode_table_header_and_record(self):
        sites = scan(BLSR_ECX + MOVBE_STORE + NOP + RET, 0x2000)
        image = bytes(0x2000) + BLSR_ECX + MOVBE_STORE + NOP + RET
        table = isa_rewrite.encode_table(image, sites)
        magic, size, sha, count, unsupported = isa_rewrite.HEADER.unpack_from(table, 0)
        self.assertEqual((magic, size, sha, count, unsupported), (b'G3ISA1\0\0', len(image), hashlib.sha256(image).digest(), 2, 0))
        self.assertEqual(len(table), 64 + 2 * 64)
        offset, length, kind, width, mode, dst, src1, src2, mem_slot, base, index, scale, flags, disp, original, rl, relocated = \
            isa_rewrite.RECORD.unpack_from(table, 64 + 64)
        self.assertEqual((offset, length, kind, mode, mem_slot, base, rl, relocated[:rl]),
                         (0x2005, 4, isa_rewrite.KIND_MOVBE_STORE, isa_rewrite.MODE_JMP_RELOCATE, 1, 0, 1, NOP))
        self.assertEqual(original[:length], MOVBE_STORE)

    def test_encode_table_keeps_negative_displacement(self):
        sites = scan(bytes.fromhex('0f38f048f8') + RET, 0)   # movbe ecx, [rax-8]
        record = isa_rewrite.RECORD.unpack_from(isa_rewrite.encode_table(b'', sites), 64)
        self.assertEqual(record[13], -8)

    def test_encode_table_sorts_records_by_offset(self):
        late, early = scan(BLSR_ECX, 0x2000) + scan(BLSR_ECX, 0x1000)
        table = isa_rewrite.encode_table(bytes(0x3000), [late, early])
        offsets = [isa_rewrite.RECORD.unpack_from(table, 64 + 64 * i)[0] for i in range(2)]
        self.assertEqual(offsets, [0x1000, 0x2000])

    def test_summary_line(self):
        sites = scan(BLSR_ECX + MOVBE_STORE + NOP + bytes.fromhex('c4e2791310') + RET, 0)
        self.assertEqual(isa_rewrite.summary(sites),
                         'ISA: 3 sites (MOVBE 1, BMI1 1, LZCNT 0, F16C 1); 1 relocated, 0 int3, 1 unsupported')

    def test_main_writes_table_for_executable_segments_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            boot = Path(tmp) / 'boot-linked.bin'
            boot.write_bytes(boot_linked([(BLSR_ECX + RET, 0x1000, 5), (b'', 0x1000, 5), (BLSR_ECX, 0x1000, 6)]))
            code, out = run_main([str(boot), '--out', tmp])
            self.assertEqual(code, 0)
            self.assertEqual(out, 'ISA: 1 sites (MOVBE 0, BMI1 1, LZCNT 0, F16C 0); 0 relocated, 0 int3, 0 unsupported\n')
            table = (Path(tmp) / 'isa-rewrite.bin').read_bytes()
            image = isa_rewrite.read_boot_linked(boot.read_bytes())[1]
            self.assertEqual(table, isa_rewrite.encode_table(image, scan(BLSR_ECX + RET, 0)))

    def test_main_reports_unavailable_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad, short = Path(tmp) / 'bad.bin', Path(tmp) / 'short.bin'
            bad.write_bytes(b'G3PROBE4' + bytes(64))
            short.write_bytes(boot_linked([(RET, 0x1000, 5)])[:-1])
            for path, reason in ((Path(tmp) / 'missing.bin', ''), (bad, "boot-linked.bin: unknown linked-image version 'G3PROBE4'"), (short, 'boot-linked.bin: truncated')):
                code, out = run_main([str(path), '--out', tmp])
                self.assertEqual(code, 1, path.name)
                self.assertTrue(out.startswith('ISA: rewrite table unavailable (' + reason), out)
            self.assertFalse((Path(tmp) / 'isa-rewrite.bin').exists())

    def test_fixture_file_is_current(self):
        code = isa_rewrite.fixture_code()
        expected = isa_rewrite.encode_table(code, scan(code, 0))
        self.assertEqual((ROOT / 'tests/data/isa_fixture.bin').read_bytes(), expected)
        sites = scan(code, 0)
        self.assertEqual(len(sites), 6)
        self.assertEqual((sites[0].kind, sites[1].mode, sites[5].mode),
                         (isa_rewrite.KIND_BLSR, isa_rewrite.MODE_JMP_RELOCATE, isa_rewrite.MODE_INT3))
        self.assertNotIn(isa_rewrite.MODE_UNSUPPORTED, [s.mode for s in sites])


if __name__ == '__main__':
    unittest.main()
