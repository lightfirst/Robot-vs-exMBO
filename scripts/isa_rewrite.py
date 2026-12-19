"""Find the Haswell-only instructions (MOVBE, LZCNT, BMI1, F16C) in the linked image.

scan_segment decodes one executable segment with iced-x86 and classifies each
site: JMP (5+ bytes, patched with a jump to a stub), JMP_RELOCATE (4 bytes,
the jump also covers the plain next instruction, copied into the stub), INT3
(4 bytes, trapped at run time) or UNSUPPORTED (an encoding the stubs do not
emulate: segment override, LOCK, 32-bit addressing or F16C).

Usage: isa_rewrite.py out/boot-linked.bin --out out
Reads the G3PROBE5/6 image, scans its executable segments and writes
<out>/isa-rewrite.bin (format G3ISA1: HEADER, then one RECORD per site).
"""
import argparse
from dataclasses import dataclass
import hashlib
from pathlib import Path
import struct
import sys
from prepare import span
import boot_linked  # noqa: E402

try:
    import iced_x86
    from iced_x86 import Code, Decoder, FlowControl, Mnemonic, OpKind, Register, RegisterExt
except ImportError:
    iced_x86 = None

(KIND_MOVBE_LOAD, KIND_MOVBE_STORE, KIND_LZCNT, KIND_TZCNT, KIND_ANDN, KIND_BEXTR,
 KIND_BLSI, KIND_BLSMSK, KIND_BLSR, KIND_VCVTPH2PS, KIND_VCVTPS2PH) = range(1, 12)
(KIND_RCPPS, KIND_RCPSS, KIND_RSQRTPS, KIND_RSQRTSS,
 KIND_VRCPPS, KIND_VRCPSS, KIND_VRSQRTPS, KIND_VRSQRTSS,
 KIND_VRCPPS_YMM, KIND_VRSQRTPS_YMM) = range(12, 22)
MODE_JMP, MODE_JMP_RELOCATE, MODE_INT3, MODE_UNSUPPORTED = range(4)
NO_REG = 0xFF
HEADER = struct.Struct('<8sQ32sII8x')                # magic, image size, sha256, sites, unsupported
RECORD = struct.Struct('<QBBBBBBBBBBBB4xq15sB15sx')  # mirrors IsaSite in the C loader
SET_OF_KIND = {KIND_MOVBE_LOAD: 'MOVBE', KIND_MOVBE_STORE: 'MOVBE', KIND_LZCNT: 'LZCNT',
               KIND_TZCNT: 'BMI1', KIND_ANDN: 'BMI1', KIND_BEXTR: 'BMI1', KIND_BLSI: 'BMI1',
               KIND_BLSMSK: 'BMI1', KIND_BLSR: 'BMI1', KIND_VCVTPH2PS: 'F16C', KIND_VCVTPS2PH: 'F16C',
               KIND_RCPPS: 'DET', KIND_RCPSS: 'DET', KIND_RSQRTPS: 'DET', KIND_RSQRTSS: 'DET',
               KIND_VRCPPS: 'DET', KIND_VRCPSS: 'DET', KIND_VRSQRTPS: 'DET', KIND_VRSQRTSS: 'DET',
               KIND_VRCPPS_YMM: 'DET', KIND_VRSQRTPS_YMM: 'DET'}
# The approximate reciprocal instructions are rewritten on every CPU (CPU_SET_DET in the loader):
# they are not correctly rounded, and Intel and AMD give different results for the same input,
# which desyncs lockstep online play. The stub computes the exact 1/x or 1/sqrt(x) instead.
# The *_YMM kinds are the 256-bit packed forms: the record's width byte cannot hold 256, so the
# width stays 128 for every FP site and the kind carries the lane count.
FP_KINDS = {KIND_RCPPS, KIND_RCPSS, KIND_RSQRTPS, KIND_RSQRTSS,
            KIND_VRCPPS, KIND_VRCPSS, KIND_VRSQRTPS, KIND_VRSQRTSS,
            KIND_VRCPPS_YMM, KIND_VRSQRTPS_YMM}


@dataclass
class Site:
    offset: int
    length: int
    kind: int
    width: int
    mode: int
    dst: int
    src1: int
    src2: int
    mem_slot: int   # 0 none, 1 dst, 2 src
    base: int
    index: int
    scale: int
    mem_flags: int  # bit 0: RIP-relative, disp is the absolute target
    disp: int
    original: bytes
    relocated: bytes


def kind_of(ins):
    m = ins.mnemonic
    if m == Mnemonic.MOVBE:
        return KIND_MOVBE_LOAD if ins.op0_kind == OpKind.REGISTER else KIND_MOVBE_STORE
    return {Mnemonic.LZCNT: KIND_LZCNT, Mnemonic.TZCNT: KIND_TZCNT, Mnemonic.ANDN: KIND_ANDN,
            Mnemonic.BEXTR: KIND_BEXTR, Mnemonic.BLSI: KIND_BLSI, Mnemonic.BLSMSK: KIND_BLSMSK,
            Mnemonic.BLSR: KIND_BLSR, Mnemonic.VCVTPH2PS: KIND_VCVTPH2PS,
            Mnemonic.VCVTPS2PH: KIND_VCVTPS2PH, Mnemonic.RCPPS: KIND_RCPPS, Mnemonic.RCPSS: KIND_RCPSS,
            Mnemonic.RSQRTPS: KIND_RSQRTPS, Mnemonic.RSQRTSS: KIND_RSQRTSS, Mnemonic.VRCPPS: KIND_VRCPPS,
            Mnemonic.VRCPSS: KIND_VRCPSS, Mnemonic.VRSQRTPS: KIND_VRSQRTPS,
            Mnemonic.VRSQRTSS: KIND_VRSQRTSS}.get(m)


def register_number(reg):
    return NO_REG if reg == Register.NONE else RegisterExt.number(reg)


def site_of(ins, kind, original):
    """Operands in order fill dst, src1, src2; the memory operand leaves its slot NO_REG.
    FP sites the stubs cannot run (segment override, LOCK, 32-bit addressing) return None: the
    instruction stays as it is rather than getting an UNSUPPORTED record that stops the game."""
    regs, mem_slot, width = [NO_REG] * 3, 0, 0
    for i in range(ins.op_count):
        if ins.op_kind(i) == OpKind.REGISTER:
            regs[i] = register_number(ins.op_register(i))
            width = width or RegisterExt.size(ins.op_register(i)) * 8
        elif ins.op_kind(i) == OpKind.MEMORY:
            mem_slot = 1 if i == 0 else 2
    if kind in FP_KINDS:
        if kind in (KIND_VRCPPS, KIND_VRSQRTPS) and width == 256:
            kind = KIND_VRCPPS_YMM if kind == KIND_VRCPPS else KIND_VRSQRTPS_YMM
        width = 128
    elif SET_OF_KIND[kind] == 'F16C':
        width = 0
    bad_addressing = ins.segment_prefix != Register.NONE or ins.has_lock_prefix
    if mem_slot:
        bad_addressing |= any(r != Register.NONE and RegisterExt.size(r) != 8 for r in (ins.memory_base, ins.memory_index))
    if kind in FP_KINDS and bad_addressing:
        return None
    base = index = NO_REG
    scale = mem_flags = disp = 0
    unsupported = SET_OF_KIND[kind] == 'F16C' or bad_addressing
    if mem_slot:
        scale = ins.memory_index_scale
        if ins.is_ip_rel_memory_operand:
            mem_flags, disp = 1, ins.ip_rel_memory_address
        else:
            base, index = register_number(ins.memory_base), register_number(ins.memory_index)
            disp = ins.memory_displacement  # iced reports it as u64; the table stores int64
            disp -= (1 << 64) if disp >= 1 << 63 else 0
    if kind in FP_KINDS:
        # No UNSUPPORTED mode (that would stop the game): 4-byte and 3-byte sites become
        # JMP_RELOCATE when the scanner sees a plain instruction after them, and sites it cannot
        # upgrade stay as MODE_INT3 — the trap path carries the interrupted thread's xmm state
        # (isa_rewrite_trap), so they are rewritten too.
        mode = MODE_JMP if ins.len >= 5 else MODE_INT3
    else:
        mode = MODE_UNSUPPORTED if unsupported else MODE_JMP if ins.len >= 5 else MODE_INT3
    return Site(ins.ip, ins.len, kind, width, mode, *regs, mem_slot, base, index, scale, mem_flags, disp, original, b'')


def is_plain(ins, end):
    """Candidate to be moved into a 4-byte site's stub (branch targets are checked later)."""
    return (ins.code != Code.INVALID and ins.flow_control == FlowControl.NEXT and not ins.is_ip_rel_memory_operand
            and not ins.has_rep_prefix and not ins.has_repne_prefix and kind_of(ins) is None and ins.next_ip <= end)


def scan_segment(code, address):
    """(Sites, fp encodings skipped) of one executable segment loaded at address, in address order."""
    if iced_x86 is None:
        raise RuntimeError('iced_x86 is not installed')
    end = address + len(code)
    sites, targets, candidates = [], set(), []
    pending = None  # 3- or 4-byte site waiting for the instruction after it
    fp_skipped = 0
    for ins in Decoder(64, code, ip=address):
        if ins.flow_control in (FlowControl.UNCONDITIONAL_BRANCH, FlowControl.CONDITIONAL_BRANCH, FlowControl.CALL) \
                and ins.op0_kind == OpKind.NEAR_BRANCH64:
            targets.add(ins.near_branch_target)
        if pending is not None and is_plain(ins, end) and ins.len + pending.length >= 5:
            candidates.append((pending, ins.ip, code[ins.ip - address:ins.next_ip - address]))
        pending = None
        kind = kind_of(ins)
        if kind is None:
            continue
        site = site_of(ins, kind, code[ins.ip - address:ins.next_ip - address])
        if site is None:
            fp_skipped += 1
            continue
        sites.append(site)
        if site.mode == MODE_INT3 and ins.len in (3, 4):
            pending = site
    for site, ip, relocated in candidates:
        if ip not in targets:
            site.mode, site.relocated = MODE_JMP_RELOCATE, relocated
    # FP sites that never got a relocated instruction stay as MODE_INT3: the trap handler runs
    # isa_emulate_fp with the interrupted thread's xmm state, so they are rewritten too.
    return sites, fp_skipped


def read_boot_linked(data, source='boot-linked.bin'):
    """Segments (address, size, flags) and image of a G3PROBE5/6 file, in link_modules.py's order."""
    return boot_linked.segments_and_image(data, source)


def encode_table(image, sites):
    unsupported = sum(s.mode == MODE_UNSUPPORTED for s in sites)
    table = [HEADER.pack(b'G3ISA1\0\0', len(image), hashlib.sha256(image).digest(), len(sites), unsupported)]
    for s in sorted(sites, key=lambda s: s.offset):   # the C loader rejects records out of order
        table.append(RECORD.pack(s.offset, s.length, s.kind, s.width, s.mode, s.dst, s.src1, s.src2, s.mem_slot,
                                 s.base, s.index, s.scale, s.mem_flags, s.disp, s.original, len(s.relocated),
                                 s.relocated))
    return b''.join(table)


def summary(sites, fp_skipped=0):
    sets = [SET_OF_KIND[s.kind] for s in sites]
    modes = [s.mode for s in sites]
    per_set = ', '.join(f'{name} {sets.count(name)}' for name in ('MOVBE', 'BMI1', 'LZCNT', 'F16C'))
    line = (f'ISA: {len(sites)} sites ({per_set}); {modes.count(MODE_JMP_RELOCATE)} relocated, '
            f'{modes.count(MODE_INT3)} int3, {modes.count(MODE_UNSUPPORTED)} unsupported')
    fp_jmp = sum(1 for s in sites if s.kind in FP_KINDS and s.mode != MODE_INT3)
    fp_int3 = sum(1 for s in sites if s.kind in FP_KINDS and s.mode == MODE_INT3)
    if fp_jmp or fp_int3 or fp_skipped:
        line += f'; {fp_jmp} fp sites patched, {fp_int3} fp via int3, {fp_skipped} fp encodings skipped'
    return line


def fixture_code():
    """Code behind tests/data/isa_fixture.bin, loaded by the C loader test."""
    return b''.join(bytes.fromhex(h) for h in (
        'c4e270f3c9',              # blsr ecx, ecx                 JMP
        '0f38f108', '90',          # movbe [rax], ecx; nop         JMP_RELOCATE
        'c4e270f7050c000000',      # bextr eax, [rip+0xc], ecx     JMP
        '66f30fbdc1',              # lzcnt ax, cx                  JMP
        'f3480fbcc1',              # tzcnt rax, rcx                JMP
        '0f38f108', 'ebfe',        # movbe [rax], ecx; jmp $       INT3
        'c3'))                     # ret


def main(argv):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('boot', type=Path)
    p.add_argument('--out', type=Path, default=Path(__file__).resolve().parent.parent / 'out')
    a = p.parse_args(argv)
    try:
        if iced_x86 is None:
            raise RuntimeError('iced_x86 is not installed')
        segments, image = read_boot_linked(a.boot.read_bytes())
        sites, fp_skipped = [], 0
        for address, size, flags in segments:
            if flags & 1:
                found, skipped = scan_segment(span(image, address, size), address)
                sites += found
                fp_skipped += skipped
        (a.out / 'isa-rewrite.bin').write_bytes(encode_table(image, sites))
    except (OSError, ValueError, RuntimeError) as e:
        print(f'ISA: rewrite table unavailable ({e})')
        return 1
    print(summary(sites, fp_skipped))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
