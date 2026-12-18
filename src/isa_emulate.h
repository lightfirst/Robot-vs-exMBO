/* Emulation of the guest's MOVBE, BMI1 and LZCNT instructions for hosts that lack them (Sandy and
 * Ivy Bridge, #33, #66). Each G3ISA1 record (scripts/isa_rewrite.py) describes one instruction
 * site; a stub calls isa_emulate with the guest's registers. Built with -mgeneral-regs-only and
 * no libc: it runs inside guest code and must leave the XMM/YMM registers untouched. */
#ifndef EXMBO_ISA_EMULATE_H
#define EXMBO_ISA_EMULATE_H
#include <stdint.h>
#ifndef ABI               /* same as runtime.h, which needs sigjmp_buf (_GNU_SOURCE) */
#define ABI __attribute__((sysv_abi))
#endif

enum { ISA_MOVBE_LOAD = 1, ISA_MOVBE_STORE, ISA_LZCNT, ISA_TZCNT, ISA_ANDN, ISA_BEXTR, ISA_BLSI, ISA_BLSMSK, ISA_BLSR, ISA_VCVTPH2PS, ISA_VCVTPS2PH,
       /* The approximate reciprocal instructions: never correctly rounded, and Intel and AMD give
        * different results for the same input. Always rewritten (CPU_SET_DET); isa_emulate_fp
        * computes the exact 1/x or 1/sqrt(x) instead, so every host agrees. The V* kinds are the
        * VEX encodings; *SS are scalar (one lane), *PS packed 128-bit, and the *_YMM kinds the
        * 256-bit packed forms (the record's width byte cannot hold 256). */
       ISA_RCPPS, ISA_RCPSS, ISA_RSQRTPS, ISA_RSQRTSS, ISA_VRCPPS, ISA_VRCPSS, ISA_VRSQRTPS, ISA_VRSQRTSS,
       ISA_VRCPPS_YMM, ISA_VRSQRTPS_YMM };
#define ISA_IS_FP(kind) ((kind) >= ISA_RCPPS)
enum { ISA_MODE_JMP = 0, ISA_MODE_JMP_RELOCATE, ISA_MODE_INT3, ISA_MODE_UNSUPPORTED };
enum { ISA_NO_REG = 0xff, ISA_MEM_NONE = 0, ISA_MEM_DST = 1, ISA_MEM_SRC = 2, ISA_MEM_RIP_RELATIVE = 1 };
typedef struct {                       /* one G3ISA1 record (spec 4.4), as stored in the file */
    uint64_t offset;
    uint8_t length, kind, width, mode, dst, src1, src2, mem_slot, base, index, scale, mem_flags;
    uint8_t reserved[4];
    int64_t disp;
    uint8_t original[15];
    uint8_t relocated_length;
    uint8_t relocated[15];
    uint8_t reserved2;
} IsaSite;
_Static_assert(sizeof(IsaSite) == 64, "G3ISA1 record");
typedef struct { uint64_t rflags; uint64_t gpr[16]; } IsaRegs;   /* gpr: x86 numbering; gpr[4] = guest rsp */
enum { ISA_CF = 1u << 0, ISA_ZF = 1u << 6, ISA_SF = 1u << 7, ISA_OF = 1u << 11 };
/* Memory operands with mem_flags & ISA_MEM_RIP_RELATIVE address image + disp. */
void isa_emulate_set_image(unsigned char *image);
/* The site's memory operand address (base/index/scale/disp from regs, RIP-relative from the image). */
unsigned char *isa_effective_address(const IsaSite *site, const IsaRegs *regs);
/* Executes the site's instruction on regs (spec 5.6). */
void ABI isa_emulate(const IsaSite *site, IsaRegs *regs);
/* Exact replacement for the FP estimate kinds, run from the FP stubs (isa_rewrite.c). The stub
 * saved the guest's GPRs, flags and ymm0-15 into regs/state (32 bytes per register, x86 numbering);
 * this reads the source from state or memory and writes the result lanes into state, so the
 * stub's restore installs it. Never changes MXCSR: the guest's rounding and FTZ/DAZ apply, as
 * they would for the real instruction. Compiled without -mgeneral-regs-only (it needs SSE) and
 * with -fno-math-errno (sqrtf is one sqrtss, no libm call). */
void ABI isa_emulate_fp(const IsaSite *site, IsaRegs *regs, void *ymm_state);
/* Flags the instruction defines (the test compares only these). */
uint64_t isa_defined_flags(uint8_t kind);

#endif
