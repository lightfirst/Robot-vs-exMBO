/* Exact replacements for the guest's approximate reciprocal instructions (see isa_emulate_fp in
 * isa_emulate.h). The estimate instructions rcpss/rcpps/rsqrtss/rsqrtps and their VEX forms are
 * not correctly rounded: Intel and AMD return different values for the same input, so lockstep
 * online play diverges between CPU brands ("out of sync", then the game's own state check
 * disconnects the players). EXVS2-POC (the determinize library) and RPCS3 (PR #13608) fix it the
 * same way: compute the exact 1/x or 1/sqrt(x) instead. Division and square root are correctly
 * rounded on every x86-64 CPU, so all hosts agree bit for bit.
 *
 * Known deviation from the real instructions, deterministic on every host: with DAZ off
 * (MXCSR bit 6) a denormal source is divided exactly instead of being treated as zero, so
 * 1/largest-denormal is a finite value where the estimate instructions return infinity. The
 * runtime starts every guest thread with the PS4's MXCSR 0x9fc0 (FTZ+DAZ), which matches the
 * estimate instructions' table for denormals. */
#include "isa_emulate.h"
#include <math.h>
#include <string.h>

enum { FP_LANES = 8 };   /* vrsqrtps ymm: 8 float lanes */

void ABI isa_emulate_fp(const IsaSite *site, IsaRegs *regs, void *ymm_state) {
    unsigned char *state = ymm_state;
    int family_rcp = site->kind == ISA_RCPPS || site->kind == ISA_RCPSS ||
                     site->kind == ISA_VRCPPS || site->kind == ISA_VRCPSS ||
                     site->kind == ISA_VRCPPS_YMM;
    int vex = site->kind == ISA_VRCPPS || site->kind == ISA_VRCPSS ||
              site->kind == ISA_VRSQRTPS || site->kind == ISA_VRSQRTSS;
    int scalar = site->kind == ISA_RCPSS || site->kind == ISA_RSQRTSS ||
                 site->kind == ISA_VRCPSS || site->kind == ISA_VRSQRTSS;
    /* VEX scalar forms are three-operand: the value is the third operand (src2 or memory), the
     * second (src1) only supplies the destination's upper bits. */
    uint8_t value_reg = scalar && vex ? site->src2 : site->src1;
    unsigned bytes = scalar ? 4u : site->kind == ISA_VRCPPS_YMM || site->kind == ISA_VRSQRTPS_YMM ? 32u : 16u;
    float src[FP_LANES], out[FP_LANES];
    if (site->mem_slot == ISA_MEM_SRC) {
        memcpy(src, isa_effective_address(site, regs), bytes);
    } else {
        memcpy(src, state + 32u * value_reg, bytes);
    }
    for (unsigned i = 0; i < bytes / sizeof(float); ++i)
        out[i] = family_rcp ? 1.0f / src[i] : 1.0f / sqrtf(src[i]);
    unsigned char *dst = state + 32u * site->dst;
    if (scalar) {
        memcpy(dst, out, sizeof(float));                          /* only the low 32 bits change */
        if (vex) memcpy(dst + sizeof(float), state + 32u * site->src1 + sizeof(float),
                        3u * sizeof(float));                      /* bits 127:32 come from operand 2 */
    } else {
        memcpy(dst, out, bytes);
    }
    /* Every VEX.128 encoding (packed or scalar) zeroes the destination's ymm upper half; the legacy
     * SSE forms keep it and the 256-bit packed forms write all of dst. */
    if (vex) memset(dst + 16, 0, 16);
}
