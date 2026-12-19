/* isa_rewrite (src/isa_rewrite.c): the generated stubs run real patched code in an RWX region. */
#define _GNU_SOURCE   /* MAP_ANONYMOUS and REG_RIP under -std=c11 */
#include <assert.h>
#include <immintrin.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <signal.h>
#include <sys/mman.h>
#include <ucontext.h>
#endif
#include "isa_rewrite.h"

typedef uint64_t (ABI *Snippet)(uint64_t in, uint64_t *out);
enum { PAGE = 4096, S1 = 0x000, S2 = 0x040, S3 = 0x080, S4 = 0x0c0, S5 = 0x100 };

/* S1: mov qword [rsp-8], 0xdeadbeef ; mov ecx, edi ; blsr ecx, ecx ; mov rdx, [rsp-8] ; mov [rsi+8], rdx ;
 *     pushfq ; pop qword [rsi] ; mov eax, ecx ; ret     -> site blsr at +0x0b (5 bytes, JMP)
 *     (the red-zone slot is read before pushfq overwrites it; mov never touches flags) */
static const uint8_t S1_CODE[] = {0x48, 0xc7, 0x44, 0x24, 0xf8, 0xef, 0xbe, 0xad, 0xde, 0x89, 0xf9,
                                  0xc4, 0xe2, 0x70, 0xf3, 0xc9, 0x48, 0x8b, 0x54, 0x24, 0xf8, 0x48,
                                  0x89, 0x56, 0x08, 0x9c, 0x8f, 0x06, 0x89, 0xc8, 0xc3};
/* S2: mov ecx, esi ; movbe [rdi], ecx ; mov eax, ecx ; ret  -> site movbe at +2 (4 bytes) + relocated mov eax, ecx */
static const uint8_t S2_CODE[] = {0x89, 0xf1, 0x0f, 0x38, 0xf1, 0x0f, 0x89, 0xc8, 0xc3};
/* S3: mov ecx, edi ; blsr ecx, ecx ; blsr ecx, ecx ; mov eax, ecx ; ret  -> two adjacent JMP sites at +2, +7 */
static const uint8_t S3_CODE[] = {0x89, 0xf9, 0xc4, 0xe2, 0x70, 0xf3, 0xc9, 0xc4, 0xe2, 0x70, 0xf3, 0xc9, 0x89, 0xc8, 0xc3};
/* S4: lzcnt eax, edi ; ret  -> 4-byte site, mode INT3 (only patched here) */
static const uint8_t S4_CODE[] = {0xf3, 0x0f, 0xbd, 0xc7, 0xc3};
/* S5: lzcnt eax, edi ; 15 x nop ; ret  -> JMP_RELOCATE site with the longest relocated instruction */
static const uint8_t S5_CODE[] = {0xf3, 0x0f, 0xbd, 0xc7, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
                                  0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0xc3};
/* andn eax, ecx, edx */
static const uint8_t ANDN_CODE[] = {0xc4, 0xe2, 0x70, 0xf2, 0xc2};
enum { ANDN_AT = 0x0e0 };
/* FP estimate sites: the stub computes the exact 1/x or 1/sqrt(x); each snippet loads its inputs
 * from [rdi], runs the site and stores the result through [rsi].
 * F1: vmovups xmm0,[rdi] ; vrsqrtps xmm1,xmm0 ; vmovups [rsi],xmm1 ; ret -> 4-byte RELOCATE site
 * F2: same with ymm and dst==src (vrsqrtps ymm1,ymm1)                       -> 4-byte RELOCATE site
 * F3: vmovups xmm3,[rdi] ; rcpss xmm3,[rdi+16] ; ...                       -> 5-byte JMP site (memory)
 * F4: vmovups xmm2,[rdi] ; vrcpss xmm4,xmm2,[rdi+16] ; ...                 -> 5-byte JMP site (3 operands)
 * F5: vmovups xmm0,[rdi] ; rsqrtps xmm1,xmm0 ; mov eax,ecx ; ...           -> 3-byte RELOCATE site
 * F6: vmovups ymm2,[rdi] ; vmovups ymm3,[rdi+32] ; vrcpps xmm3,xmm2 ; ...  -> 4-byte RELOCATE site
 *     whose VEX.128 result also zeroes ymm3's upper half.
 * F7: vmovups xmm2,[rdi+16] ; vmovups ymm4,[rdi] ; vrcpss xmm4,xmm2,[rdi+32] ; vmovups [rsi],ymm4 ; ...
 *     -> 5-byte JMP site whose VEX scalar result also zeroes ymm4's upper half.
 * F8: mov rax,marker ; mov [rsp-0x70],rax ; rcpss xmm3,[rdi+16] ; mov rdx,[rsp-0x70] ; mov [rsi],rdx ;
 *     vmovups [rsi+8],xmm3 ; ret -> 5-byte JMP site; [rsp-0x70] is in the guest's red zone. */
static const uint8_t F1_CODE[] = {0xc5, 0xf8, 0x10, 0x07, 0xc5, 0xf8, 0x52, 0xc8, 0xc5, 0xf8, 0x11, 0x0e, 0xc3};
static const uint8_t F2_CODE[] = {0xc5, 0xfc, 0x10, 0x0f, 0xc5, 0xfc, 0x52, 0xc9, 0xc5, 0xfc, 0x11, 0x0e,
                                  0xc5, 0xf8, 0x77, 0xc3};
static const uint8_t F3_CODE[] = {0xc5, 0xf8, 0x10, 0x1f, 0xf3, 0x0f, 0x53, 0x5f, 0x10, 0xc5, 0xf8, 0x11, 0x1e, 0xc3};
static const uint8_t F4_CODE[] = {0xc5, 0xf8, 0x10, 0x17, 0xc5, 0xea, 0x53, 0x67, 0x10, 0xc5, 0xf8, 0x11, 0x26, 0xc3};
static const uint8_t F5_CODE[] = {0xc5, 0xf8, 0x10, 0x07, 0x0f, 0x52, 0xc8, 0x89, 0xc8, 0xc5, 0xf8, 0x11, 0x0e, 0xc3};
static const uint8_t F6_CODE[] = {0xc5, 0xfc, 0x10, 0x17, 0xc5, 0xfc, 0x10, 0x5f, 0x20, 0xc5, 0xf8, 0x53, 0xda,
                                  0xc5, 0xfc, 0x11, 0x1e, 0xc5, 0xf8, 0x77, 0xc3};
static const uint8_t F7_CODE[] = {0xc5, 0xf8, 0x10, 0x57, 0x10, 0xc5, 0xfc, 0x10, 0x27, 0xc5, 0xea, 0x53, 0x67,
                                  0x20, 0xc5, 0xfc, 0x11, 0x26, 0xc5, 0xf8, 0x77, 0xc3};
static const uint8_t F8_CODE[] = {0x48, 0xb8, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x48, 0x89, 0x44,
                                  0x24, 0x90, 0xf3, 0x0f, 0x53, 0x5f, 0x10, 0x48, 0x8b, 0x54, 0x24, 0x90, 0x48,
                                  0x89, 0x16, 0xc5, 0xf8, 0x11, 0x5e, 0x08, 0xc3};
enum { F1_AT = 0x140, F2_AT = 0x180, F3_AT = 0x1c0, F4_AT = 0x200, F5_AT = 0x240, F6_AT = 0x280,
       F7_AT = 0x2c0, F8_AT = 0x300 };

static unsigned char *region, *image, *stubs;
static unsigned char pristine[PAGE];

static IsaSite site_at(uint64_t offset, uint8_t length, uint8_t kind, uint8_t mode, uint8_t dst, uint8_t src1) {
    IsaSite s;
    memset(&s, 0, sizeof s);
    s.offset = offset;
    s.length = length;
    s.kind = kind;
    s.width = 32;
    s.mode = mode;
    s.dst = dst;
    s.src1 = src1;
    s.src2 = ISA_NO_REG;
    s.mem_slot = ISA_MEM_NONE;
    s.base = ISA_NO_REG;
    s.index = ISA_NO_REG;
    memcpy(s.original, pristine + offset, length);
    return s;
}

/* One FP site with all the fields the stubs and isa_emulate_fp read. */
static IsaSite fp_site(uint64_t offset, uint8_t length, uint8_t kind, uint8_t mode, uint8_t width,
                       uint8_t dst, uint8_t src1, uint8_t src2, uint8_t mem_slot, uint8_t base,
                       int64_t disp, const uint8_t *relocated, uint8_t relocated_length) {
    IsaSite s;
    memset(&s, 0, sizeof s);
    s.offset = offset;
    s.length = length;
    s.kind = kind;
    s.width = width;
    s.mode = mode;
    s.dst = dst;
    s.src1 = src1;
    s.src2 = src2;
    s.mem_slot = mem_slot;
    s.base = base;
    s.index = ISA_NO_REG;
    s.disp = disp;
    memcpy(s.original, pristine + offset, length);
    s.relocated_length = relocated_length;
    if (relocated_length) memcpy(s.relocated, relocated, relocated_length);
    return s;
}

static IsaTable *table_of(const IsaSite *sites, uint32_t count) {
    IsaTable *t = calloc(1, sizeof *t);
    t->sites = calloc(count, sizeof *sites);
    t->hits = calloc(count, sizeof *t->hits);
    memcpy(t->sites, sites, count * sizeof *sites);
    t->count = count;
    t->image_size = PAGE;
    return t;
}

/* S1-S4 sites, ascending. */
static IsaTable *snippet_table(void) {
    IsaSite sites[5];
    sites[0] = site_at(S1 + 0x0b, 5, ISA_BLSR, ISA_MODE_JMP, 1, 1);
    sites[1] = site_at(S2 + 2, 4, ISA_MOVBE_STORE, ISA_MODE_JMP_RELOCATE, ISA_NO_REG, 1);
    sites[1].mem_slot = ISA_MEM_DST;
    sites[1].base = 7;
    sites[1].scale = 1;
    sites[1].relocated_length = 2;
    memcpy(sites[1].relocated, pristine + S2 + 6, 2);
    sites[2] = site_at(S3 + 2, 5, ISA_BLSR, ISA_MODE_JMP, 1, 1);
    sites[3] = site_at(S3 + 7, 5, ISA_BLSR, ISA_MODE_JMP, 1, 1);
    sites[4] = site_at(S4, 4, ISA_LZCNT, ISA_MODE_INT3, 0, 7);
    return table_of(sites, 5);
}

static void reset_region(void) {
    memcpy(image, pristine, PAGE);
    memset(stubs, 0, 2 * PAGE);
}

static int32_t rel32_at(const unsigned char *at) {
    int32_t v;
    memcpy(&v, at, 4);
    return v;
}

static uint64_t native_blsr_flags(uint32_t in) {
    uint64_t flags;
    __asm__("blsrl %[v], %[v]\n\tleaq -128(%%rsp), %%rsp\n\tpushfq\n\tpopq %[f]\n\tleaq 128(%%rsp), %%rsp"
            : [v] "+r"(in), [f] "=r"(flags) : : "cc");
    return flags;
}

static void test_jmp_site(void) {
    reset_region();
    IsaTable *t = snippet_table();
    IsaReport r = isa_rewrite_apply(t, image, stubs, 0xffffffffu);
    assert(r.rewritten == 5 && r.jmp == 3 && r.relocated == 1 && r.int3 == 1 && r.skipped == 0);
    assert(t->image == image && t->stubs == stubs);
    unsigned char *site = image + S1 + 0x0b;
    assert(site[0] == 0xe9 && site + 5 + rel32_at(site + 1) == stubs);
    static const uint8_t prologue[] = {0x48, 0x8d, 0xa4, 0x24, 0x00, 0xff, 0xff, 0xff};
    assert(memcmp(stubs, prologue, sizeof prologue) == 0);
    Snippet s1 = (Snippet)(void *)(image + S1);
    static const uint32_t inputs[] = {0, 1, 0xf0, 0x80000000};
    for (size_t i = 0; i < sizeof inputs / sizeof inputs[0]; i++) {
        uint64_t out[2] = {0, 0};
        uint64_t result = s1(inputs[i], out);
        assert(result == _blsr_u32(inputs[i]));
        assert(((out[0] ^ native_blsr_flags(inputs[i])) & isa_defined_flags(ISA_BLSR)) == 0);
        assert(out[1] == 0xffffffffdeadbeefull);
    }
    assert(s1(0xf0, (uint64_t[2]){0, 0}) == 0xe0);
    assert(t->hits[0] == 5);
}

static void test_relocated_site(void) {
    reset_region();
    IsaTable *t = snippet_table();
    isa_rewrite_apply(t, image, stubs, 0xffffffffu);
    unsigned char *site = image + S2 + 2;
    assert(site[0] == 0xe9 && site + 5 + rel32_at(site + 1) == stubs + 1 * ISA_STUB_BYTES && site[5] == 0x90);
    uint32_t buffer = 0;
    Snippet s2 = (Snippet)(void *)(image + S2);
    uint64_t result = s2((uint64_t)(uintptr_t)&buffer, (uint64_t *)(uintptr_t)0x11223344);
    assert(buffer == 0x44332211 && result == 0x11223344);
}

static void test_adjacent_sites(void) {
    reset_region();
    IsaTable *t = snippet_table();
    isa_rewrite_apply(t, image, stubs, 0xffffffffu);
    Snippet s3 = (Snippet)(void *)(image + S3);
    assert(s3(0xf0, NULL) == _blsr_u32(_blsr_u32(0xf0)));
    assert(s3(0xf0, NULL) == 0xc0);
}

#define XMM_LOAD(n) "movdqu " #n "*16(%%rbx), %%xmm" #n "\n\t"
#define XMM_STORE(n) "movdqu %%xmm" #n ", " #n "*16(%%rbx)\n\t"
#define XMM_ALL(op) op(0) op(1) op(2) op(3) op(4) op(5) op(6) op(7) op(8) op(9) op(10) op(11) op(12) op(13) op(14) op(15)

static void test_xmm_preserved(void) {
    reset_region();
    IsaTable *t = snippet_table();
    isa_rewrite_apply(t, image, stubs, 0xffffffffu);
    unsigned char pattern[256], xmm[256];
    for (int i = 0; i < 256; i++) pattern[i] = (unsigned char)(i * 37 + 11);
    memcpy(xmm, pattern, sizeof xmm);
    uint64_t out[2] = {0, 0};
    uint64_t in = 0xf0, *out_ptr = out;
    void *fn = image + S1;
    /* The call steps over this function's red zone; rbx is preserved by the snippet. */
    __asm__ volatile(XMM_ALL(XMM_LOAD) "leaq -128(%%rsp), %%rsp\n\tcall *%%rax\n\tleaq 128(%%rsp), %%rsp\n\t"
                     XMM_ALL(XMM_STORE)
                     : "+a"(fn), "+D"(in), "+S"(out_ptr)
                     : "b"(xmm)
                     : "rcx", "rdx", "r8", "r9", "r10", "r11", "memory", "cc", "xmm0", "xmm1", "xmm2", "xmm3",
                       "xmm4", "xmm5", "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13",
                       "xmm14", "xmm15");
    assert((uint64_t)(uintptr_t)fn == 0xe0);
    assert(memcmp(xmm, pattern, sizeof xmm) == 0);
}

/* ---- FP estimate sites (CPU_SET_DET): exact 1/x and 1/sqrt(x) from isa_emulate_fp ---- */

static uint32_t bits(float v) {
    uint32_t u;
    memcpy(&u, &v, sizeof u);
    return u;
}

static void test_fp_vrsqrtps_xmm_relocates(void) {
    reset_region();
    IsaSite s = fp_site(F1_AT + 4, 4, ISA_VRSQRTPS, ISA_MODE_JMP_RELOCATE, 128, 1, 0, ISA_NO_REG,
                        ISA_MEM_NONE, ISA_NO_REG, 0, pristine + F1_AT + 8, 4);
    IsaTable *t = table_of(&s, 1);
    IsaReport r = isa_rewrite_apply(t, image, stubs, 0xffffffffu);
    assert(r.rewritten == 1 && r.relocated == 1 && r.fp == 1 && r.skipped == 0);
    assert(image[F1_AT + 4] == 0xe9 && image + F1_AT + 9 + rel32_at(image + F1_AT + 5) == stubs);
    static const float in[4] = {1.0f, 4.0f, 9.0f, -1.0f};
    float out[4] = {0, 0, 0, 0};
    Snippet f1 = (Snippet)(void *)(image + F1_AT);
    f1((uint64_t)(uintptr_t)in, (uint64_t *)(uintptr_t)out);
    for (int i = 0; i < 4; i++) assert(bits(out[i]) == bits(1.0f / sqrtf(in[i])));
    assert(bits(out[3]) == 0xffc00000u);   /* rsqrt of a negative: the indefinite NaN */
    assert(t->hits[0] == 1);
}

static void test_fp_vrsqrtps_ymm_relocates(void) {
    reset_region();
    /* dst == src: the helper must read the whole source before writing any of the result. */
    IsaSite s = fp_site(F2_AT + 4, 4, ISA_VRSQRTPS_YMM, ISA_MODE_JMP_RELOCATE, 128, 1, 1, ISA_NO_REG,
                        ISA_MEM_NONE, ISA_NO_REG, 0, pristine + F2_AT + 8, 4);
    IsaTable *t = table_of(&s, 1);
    IsaReport r = isa_rewrite_apply(t, image, stubs, 0xffffffffu);
    assert(r.rewritten == 1 && r.relocated == 1 && r.fp == 1);
    static const float in[8] = {1, 4, 9, 16, 0.25f, 2, 8, 64};
    float out[8] = {0};
    Snippet f2 = (Snippet)(void *)(image + F2_AT);
    f2((uint64_t)(uintptr_t)in, (uint64_t *)(uintptr_t)out);
    for (int i = 0; i < 8; i++) assert(bits(out[i]) == bits(1.0f / sqrtf(in[i])));
}

static void test_fp_rcpss_memory_and_upper_bits(void) {
    reset_region();
    IsaSite s = fp_site(F3_AT + 4, 5, ISA_RCPSS, ISA_MODE_JMP, 128, 3, ISA_NO_REG, ISA_NO_REG,
                        ISA_MEM_SRC, 7, 16, NULL, 0);
    IsaTable *t = table_of(&s, 1);
    IsaReport r = isa_rewrite_apply(t, image, stubs, 0xffffffffu);
    assert(r.rewritten == 1 && r.jmp == 1 && r.fp == 1);
    struct { float pattern[4]; float value; } in;
    float out[4];
    Snippet f3 = (Snippet)(void *)(image + F3_AT);
    static const float values[] = {4.0f, 0.0f, -0.0f, INFINITY};
    /* 1/x is correctly rounded division: 1/4 (0.25), +inf, -inf, +0. */
    static const uint32_t expected[] = {0x3e800000u, 0x7f800000u, 0xff800000u, 0u};
    for (size_t i = 0; i < sizeof values / sizeof *values; i++) {
        in.pattern[0] = 1.25f; in.pattern[1] = -2.5f; in.pattern[2] = 3.75f; in.pattern[3] = -4.25f;
        in.value = values[i];
        f3((uint64_t)(uintptr_t)&in, (uint64_t *)(uintptr_t)out);
        assert(bits(out[0]) == expected[i]);
        /* A legacy scalar form keeps the destination's upper bits (the vmovups loaded the
         * pattern there; the site only rewrote the low word). */
        assert(bits(out[1]) == bits(in.pattern[1]));
        assert(bits(out[2]) == bits(in.pattern[2]));
        assert(bits(out[3]) == bits(in.pattern[3]));
    }
}

static void test_fp_vrcpss_three_operand(void) {
    reset_region();
    IsaSite s = fp_site(F4_AT + 4, 5, ISA_VRCPSS, ISA_MODE_JMP, 128, 4, 2, ISA_NO_REG,
                        ISA_MEM_SRC, 7, 16, NULL, 0);
    IsaTable *t = table_of(&s, 1);
    IsaReport r = isa_rewrite_apply(t, image, stubs, 0xffffffffu);
    assert(r.rewritten == 1 && r.jmp == 1 && r.fp == 1);
    struct { float pattern[4]; float value; } in = {{1.25f, -2.5f, 3.75f, -4.25f}, 4.0f};
    float out[4];
    Snippet f4 = (Snippet)(void *)(image + F4_AT);
    f4((uint64_t)(uintptr_t)&in, (uint64_t *)(uintptr_t)out);
    assert(bits(out[0]) == bits(1.0f / in.value));
    /* A VEX scalar form takes the destination's upper bits from operand 2. */
    assert(bits(out[1]) == bits(in.pattern[1]));
    assert(bits(out[2]) == bits(in.pattern[2]));
    assert(bits(out[3]) == bits(in.pattern[3]));
}

static void test_fp_three_byte_site_relocates(void) {
    reset_region();
    /* rsqrtps xmm1, xmm0 is three bytes: the jmp covers the site plus the two bytes of the
     * mov eax, ecx after it, which the stub re-executes whole. */
    IsaSite s = fp_site(F5_AT + 4, 3, ISA_RSQRTPS, ISA_MODE_JMP_RELOCATE, 128, 1, 0, ISA_NO_REG,
                        ISA_MEM_NONE, ISA_NO_REG, 0, pristine + F5_AT + 7, 2);
    IsaTable *t = table_of(&s, 1);
    IsaReport r = isa_rewrite_apply(t, image, stubs, 0xffffffffu);
    assert(r.rewritten == 1 && r.relocated == 1 && r.jmp == 0 && r.fp == 1);
    assert(image[F5_AT + 4] == 0xe9);
    /* The jmp covers the site plus the two bytes of the relocated instruction; the one after
     * them is untouched. */
    assert(image[F5_AT + 9] == 0xc5);
    static const float in[4] = {1, 4, 9, 16};
    float out[4] = {0};
    Snippet f5 = (Snippet)(void *)(image + F5_AT);
    f5((uint64_t)(uintptr_t)in, (uint64_t *)(uintptr_t)out);
    for (int i = 0; i < 4; i++) assert(bits(out[i]) == bits(1.0f / sqrtf(in[i])));
}

static void test_fp_vex128_zeroes_upper(void) {
    reset_region();
    IsaSite s = fp_site(F6_AT + 9, 4, ISA_VRCPPS, ISA_MODE_JMP_RELOCATE, 128, 3, 2, ISA_NO_REG,
                        ISA_MEM_NONE, ISA_NO_REG, 0, pristine + F6_AT + 13, 4);
    IsaTable *t = table_of(&s, 1);
    IsaReport r = isa_rewrite_apply(t, image, stubs, 0xffffffffu);
    assert(r.rewritten == 1 && r.relocated == 1 && r.fp == 1);
    static const float in[8] = {1, 4, 9, 16, 1e30f, -2, 3, 5};
    float out[8] = {0};
    Snippet f6 = (Snippet)(void *)(image + F6_AT);
    f6((uint64_t)(uintptr_t)in, (uint64_t *)(uintptr_t)out);
    for (int i = 0; i < 4; i++) assert(bits(out[i]) == bits(1.0f / in[i]));
    /* VEX.128 semantics: the destination's ymm upper half is zeroed. */
    for (int i = 4; i < 8; i++) assert(bits(out[i]) == 0);
}

static void test_fp_vex_scalar_zeroes_upper(void) {
    reset_region();
    IsaSite s = fp_site(F7_AT + 9, 5, ISA_VRCPSS, ISA_MODE_JMP, 128, 4, 2, ISA_NO_REG,
                        ISA_MEM_SRC, 7, 0x20, NULL, 0);
    IsaTable *t = table_of(&s, 1);
    IsaReport r = isa_rewrite_apply(t, image, stubs, 0xffffffffu);
    assert(r.rewritten == 1 && r.jmp == 1 && r.fp == 1);
    struct { float src[4]; float pattern[4]; float value; } in = {
        {1.0f, 4.0f, 9.0f, 16.0f}, {1.25f, -2.5f, 3.75f, -4.25f}, 4.0f};
    float out[8] = {0};
    Snippet f7 = (Snippet)(void *)(image + F7_AT);
    f7((uint64_t)(uintptr_t)&in, (uint64_t *)(uintptr_t)out);
    assert(bits(out[0]) == bits(1.0f / in.value));
    /* A VEX scalar form takes bits 127:32 from operand 2 and zeroes the ymm upper half, which
     * the vmovups ymm4,[rdi] before the site had filled with the input floats. */
    assert(bits(out[1]) == bits(in.pattern[1]));
    assert(bits(out[2]) == bits(in.pattern[2]));
    assert(bits(out[3]) == bits(in.pattern[3]));
    for (int i = 4; i < 8; i++) assert(bits(out[i]) == 0);
}


static void test_fp_red_zone_preserved(void) {
    reset_region();
    IsaSite s = fp_site(F8_AT + 15, 5, ISA_RCPSS, ISA_MODE_JMP, 128, 3, ISA_NO_REG, ISA_NO_REG,
                        ISA_MEM_SRC, 7, 16, NULL, 0);
    IsaTable *t = table_of(&s, 1);
    IsaReport r = isa_rewrite_apply(t, image, stubs, 0xffffffffu);
    assert(r.rewritten == 1 && r.jmp == 1 && r.fp == 1);
    struct { float pad[4]; float value; } in = {{1.0f, 2.0f, 3.0f, 4.0f}, 4.0f};
    struct { uint64_t marker; float value[4]; } out = {0, {0}};
    Snippet f8 = (Snippet)(void *)(image + F8_AT);
    f8((uint64_t)(uintptr_t)&in, (uint64_t *)(uintptr_t)&out);
    /* [rsp-0x70] is inside the guest's 128-byte red zone: the FP stub's frame must stay below
     * it, as the integer stub's does. */
    assert(out.marker == 0x1122334455667788ull);
    assert(bits(out.value[0]) == bits(1.0f / in.value));
    assert(t->hits[0] == 1);
}

#define YMM_LOAD(n) "vmovups " #n "*32(%%rbx), %%ymm" #n "\n\t"
#define YMM_STORE(n) "vmovups %%ymm" #n ", " #n "*32(%%rbx)\n\t"
#define YMM_ALL(op) op(0) op(1) op(2) op(3) op(4) op(5) op(6) op(7) op(8) op(9) op(10) op(11) op(12) op(13) op(14) op(15)

/* The FP stub calls C code between its saves: everything the helper might touch must come back
 * untouched, flags included. */
static void test_fp_state_preserved(void) {
    reset_region();
    IsaSite s = fp_site(F3_AT + 4, 5, ISA_RCPSS, ISA_MODE_JMP, 128, 3, ISA_NO_REG, ISA_NO_REG,
                        ISA_MEM_SRC, 7, 16, NULL, 0);
    IsaTable *t = table_of(&s, 1);
    isa_rewrite_apply(t, image, stubs, 0xffffffffu);
    unsigned char pattern[512], ymm[512];
    for (int i = 0; i < 512; i++) pattern[i] = (unsigned char)(i * 61 + 7);
    memcpy(ymm, pattern, sizeof ymm);
    struct { float pattern[4]; float value; } in = {{1.25f, -2.5f, 3.75f, -4.25f}, 4.0f};
    float out[4];
    uint64_t flags[2] = {0, 0};
    uint64_t fn = (uint64_t)(uintptr_t)(image + F3_AT);
    uint64_t in_p = (uint64_t)(uintptr_t)&in, out_p = (uint64_t)(uintptr_t)out;
    __asm__ volatile(YMM_ALL(YMM_LOAD)
                     "pushfq\n\tpopq (%3)\n\t"
                     "leaq -0x300(%%rsp), %%rsp\n\tcall *%%rax\n\tleaq 0x300(%%rsp), %%rsp\n\t"
                     "pushfq\n\tpopq 8(%3)\n\t"
                     YMM_ALL(YMM_STORE)
                     : "+a"(fn), "+D"(in_p), "+S"(out_p)
                     : "r"(flags), "b"(ymm)
                     : "rcx", "rdx", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
                       "memory", "cc",
                       "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "xmm8",
                       "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15");
    assert(flags[0] == flags[1]);
    /* rax was the snippet pointer, rsi/rdi the arguments: they come back clobbered, as the SysV
     * caller-saved contract allows. ymm3 ends as the instructions alone would leave it: the
     * snippet's VEX.128 vmovups loaded in.pattern and zeroed the ymm upper half, and the site
     * rewrote only the low word (a legacy scalar form keeps the rest). Every other register is
     * the saved pattern. */
    assert(bits(out[0]) == 0x3e800000u);
    assert(bits(out[1]) == bits(in.pattern[1]));
    assert(bits(out[2]) == bits(in.pattern[2]));
    assert(bits(out[3]) == bits(in.pattern[3]));
    for (int reg = 0; reg < 16; reg++) {
        if (reg == 3) continue;
        for (int i = 0; i < 32; i++) assert(ymm[reg * 32 + i] == pattern[reg * 32 + i]);
    }
    assert(memcmp(ymm + 96, out, 16) == 0);
    for (int i = 112; i < 128; i++) assert(ymm[i] == 0);
}

static void test_sets_filter(void) {
    reset_region();
    IsaTable *t = snippet_table();
    IsaReport r = isa_rewrite_apply(t, image, stubs, CPU_SET_LZCNT);
    assert(r.rewritten == 1 && r.int3 == 1);
    assert(image[S4] == 0xcc && memcmp(image + S4 + 1, pristine + S4 + 1, 3) == 0);
    assert(memcmp(image, pristine, S4) == 0 && memcmp(image + S4 + 1, pristine + S4 + 1, PAGE - S4 - 1) == 0);
}

static void test_skipped_when_bytes_differ(void) {
    reset_region();
    image[S1 + 0x0b + 4] = 0xc8;
    IsaTable *t = snippet_table();
    IsaReport r = isa_rewrite_apply(t, image, stubs, 0xffffffffu);
    assert(r.skipped == 1 && r.rewritten == 4);
    static const uint8_t expected[] = {0xc4, 0xe2, 0x70, 0xf3, 0xc8};
    assert(memcmp(image + S1 + 0x0b, expected, 5) == 0);
}

static void test_table_mismatch(void) {
    static const uint8_t abc_sha256[32] = {0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40,
                                           0xde, 0x5d, 0xae, 0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17,
                                           0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad};
    IsaTable t;
    memset(&t, 0, sizeof t);
    t.image_size = 3;
    memcpy(t.sha256, abc_sha256, 32);
    assert(isa_table_matches(&t, (const unsigned char *)"abc", 3) == 0);
    assert(isa_table_matches(&t, (const unsigned char *)"abc", 2) != 0);
    assert(isa_table_matches(&t, (const unsigned char *)"abd", 3) != 0);
}

static void test_unsupported_blocks_apply(void) {
    reset_region();
    IsaSite sites[2];
    sites[0] = site_at(S1 + 0x0b, 5, ISA_BLSR, ISA_MODE_JMP, 1, 1);
    sites[1] = site_at(ANDN_AT, 5, ISA_ANDN, ISA_MODE_UNSUPPORTED, 0, 1);
    IsaTable *t = table_of(sites, 2);
    IsaReport r = isa_rewrite_apply(t, image, stubs, 0xffffffffu);
    assert(r.unsupported_needed == 1 && r.rewritten == 0);
    assert(memcmp(image, pristine, PAGE) == 0);
    for (int i = 0; i < 2 * PAGE; i++) assert(stubs[i] == 0);
}

static void test_largest_stub_fits(void) {
    reset_region();
    IsaSite site = site_at(S5, 4, ISA_LZCNT, ISA_MODE_JMP_RELOCATE, 0, 7);
    site.relocated_length = 15;
    memcpy(site.relocated, pristine + S5 + 4, 15);
    IsaTable *t = table_of(&site, 1);
    IsaReport r = isa_rewrite_apply(t, image, stubs, 0xffffffffu);
    assert(r.rewritten == 1 && r.relocated == 1 && r.skipped == 0);
    assert(stubs[0] == 0x48 && stubs[ISA_STUB_BYTES - 1] == 0);
    for (int i = 5; i < 19; i++) assert(image[S5 + i] == 0x90);
    Snippet s5 = (Snippet)(void *)(image + S5);
    assert(s5(0x00f00000, NULL) == _lzcnt_u32(0x00f00000));
    assert(s5(0, NULL) == 32);
}

static void test_table_load_fixture(const char *path) {
    IsaTable *t = isa_table_load(path);
    assert(t != NULL);
    assert(t->count == 6 && t->unsupported == 0);
    assert(t->sites[0].kind == ISA_BLSR);
    assert(t->sites[1].mode == ISA_MODE_JMP_RELOCATE);
    assert(t->sites[5].mode == ISA_MODE_INT3);
    assert(isa_stub_area_size(t) == 6 * ISA_STUB_BYTES);
    assert(isa_site_set(&t->sites[0]) == CPU_SET_BMI1);
    assert(isa_site_set(&t->sites[1]) == CPU_SET_MOVBE);
}

/* The probe's int3 handler (Task 7) in miniature: registers in, isa_rewrite_trap, registers out. */
static IsaTable *trap_table;

#ifdef _WIN32
/* CONTEXT <-> the FP stub's 32-byte state slots (low 128 bits per register); an FP int3 site's
 * ymm-upper zeroing is not propagated, deterministically on every host. */
static void trap_fp_regs(CONTEXT *c, unsigned char *fp, int to_context) {
    M128A *x[16] = {&c->Xmm0, &c->Xmm1, &c->Xmm2, &c->Xmm3, &c->Xmm4, &c->Xmm5, &c->Xmm6, &c->Xmm7,
                    &c->Xmm8, &c->Xmm9, &c->Xmm10, &c->Xmm11, &c->Xmm12, &c->Xmm13, &c->Xmm14, &c->Xmm15};
    for (int i = 0; i < 16; i++)
        memcpy(to_context ? (unsigned char *)x[i] : fp + 32 * i, to_context ? fp + 32 * i : (unsigned char *)x[i], 16);
}

static LONG WINAPI trap_handler(EXCEPTION_POINTERS *info) {
    if (info->ExceptionRecord->ExceptionCode != EXCEPTION_BREAKPOINT) return EXCEPTION_CONTINUE_SEARCH;
    CONTEXT *c = info->ContextRecord;
    DWORD64 *gpr[16] = {&c->Rax, &c->Rcx, &c->Rdx, &c->Rbx, &c->Rsp, &c->Rbp, &c->Rsi, &c->Rdi,
                        &c->R8,  &c->R9,  &c->R10, &c->R11, &c->R12, &c->R13, &c->R14, &c->R15};
    IsaRegs regs;
    unsigned char fp[512];
    for (int i = 0; i < 16; i++) regs.gpr[i] = *gpr[i];
    regs.rflags = c->EFlags;
    trap_fp_regs(c, fp, 0);
    uintptr_t rip;
    if (!isa_rewrite_trap(trap_table, (uintptr_t)info->ExceptionRecord->ExceptionAddress, &regs, fp, &rip))
        return EXCEPTION_CONTINUE_SEARCH;
    for (int i = 0; i < 16; i++) *gpr[i] = regs.gpr[i];
    c->EFlags = (DWORD)regs.rflags;
    trap_fp_regs(c, fp, 1);
    c->Rip = rip;
    return EXCEPTION_CONTINUE_EXECUTION;
}

static void install_trap_handler(void) { assert(AddVectoredExceptionHandler(1, trap_handler) != NULL); }
#else
static void trap_handler(int sig, siginfo_t *info, void *context) {
    (void)sig;
    (void)info;
    ucontext_t *uc = context;
    greg_t *g = uc->uc_mcontext.gregs;
    static const int index[16] = {REG_RAX, REG_RCX, REG_RDX, REG_RBX, REG_RSP, REG_RBP, REG_RSI, REG_RDI,
                                  REG_R8,  REG_R9,  REG_R10, REG_R11, REG_R12, REG_R13, REG_R14, REG_R15};
    IsaRegs regs;
    unsigned char fp[512];
    unsigned char *fx = (unsigned char *)uc->uc_mcontext.fpregs;
    for (int i = 0; i < 16; i++) regs.gpr[i] = (uint64_t)g[index[i]];
    regs.rflags = (uint64_t)g[REG_EFL];
    if (fx) {   /* FXSAVE layout: XMM0-7 at 160, XMM8-15 at 288 */
        for (int i = 0; i < 8; i++) memcpy(fp + 32 * i, fx + 160 + 16 * i, 16);
        for (int i = 8; i < 16; i++) memcpy(fp + 32 * i, fx + 288 + 16 * (i - 8), 16);
    }
    uintptr_t rip;
    if (!isa_rewrite_trap(trap_table, (uintptr_t)g[REG_RIP] - 1, &regs, fx ? fp : NULL, &rip)) abort();
    if (fx) {
        for (int i = 0; i < 8; i++) memcpy(fx + 160 + 16 * i, fp + 32 * i, 16);
        for (int i = 8; i < 16; i++) memcpy(fx + 288 + 16 * (i - 8), fp + 32 * i, 16);
    }
    for (int i = 0; i < 16; i++) g[index[i]] = (greg_t)regs.gpr[i];
    g[REG_EFL] = (greg_t)regs.rflags;
    g[REG_RIP] = (greg_t)rip;
}

static void install_trap_handler(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = trap_handler;
    sa.sa_flags = SA_SIGINFO;
    sigemptyset(&sa.sa_mask);
    assert(sigaction(SIGTRAP, &sa, NULL) == 0);
}
#endif

static void test_int3_site_via_handler(void) {
    reset_region();
    IsaTable *t = snippet_table();
    isa_rewrite_apply(t, image, stubs, 0xffffffffu);
    assert(image[S4] == 0xcc);
    trap_table = t;
    install_trap_handler();
    Snippet s4 = (Snippet)(void *)(image + S4);
    assert(s4(0x1000, NULL) == 19 && _lzcnt_u32(0x1000) == 19);
    assert(t->hits[4] == 1);
}

/* ---- FP int3 sites: the trap handler carries the interrupted thread's xmm state ---- */

static void test_fp_int3_trap_emulates(void) {
    reset_region();
    IsaSite s = fp_site(F1_AT + 4, 4, ISA_VRSQRTPS, ISA_MODE_INT3, 128, 1, 0, ISA_NO_REG,
                        ISA_MEM_NONE, ISA_NO_REG, 0, NULL, 0);
    IsaTable *t = table_of(&s, 1);
    IsaReport r = isa_rewrite_apply(t, image, stubs, 0xffffffffu);
    assert(r.rewritten == 1 && r.int3 == 1 && r.fp == 1 && r.skipped == 0);
    assert(image[F1_AT + 4] == 0xcc);
    unsigned char state[512];
    memset(state, 0, sizeof state);
    static const float in[4] = {1, 4, 9, 16};
    memcpy(state + 32 * 0, in, 16);            /* xmm0 = the source */
    memset(state + 32 * 1, 0x77, 16);          /* xmm1's low bits before the site */
    IsaRegs regs;
    memset(&regs, 0, sizeof regs);
    uintptr_t rip = 0;
    assert(isa_rewrite_trap(t, (uintptr_t)image + F1_AT + 4, &regs, state, &rip));
    assert(rip == (uintptr_t)image + F1_AT + 8);
    assert(t->hits[0] == 1);
    for (int i = 0; i < 4; i++) { uint32_t got = bits(*(float *)(state + 32 * 1 + 4 * i));
        uint32_t want = bits(1.0f / sqrtf(in[i]));
        if (got != want) fprintf(stderr, "fp-int3 lane %d: got %08x want %08x\n", i, got, want);
        assert(got == want); }
    for (int i = 16; i < 32; i++) assert(*(volatile unsigned char *)(state + 32 * 1 + i) == 0);
    assert(memcmp(state + 32 * 0, in, 16) == 0);                   /* the source slot is untouched */
    assert(isa_rewrite_trap(t, (uintptr_t)image + F1_AT + 5, &regs, state, &rip) == 0);   /* not a site */
    assert(isa_rewrite_trap(t, (uintptr_t)image + F1_AT + 4, &regs, NULL, &rip) == 0);    /* FP needs the state */
}

static void test_fp_int3_site_via_handler(void) {
    reset_region();
    IsaSite s = fp_site(F1_AT + 4, 4, ISA_VRSQRTPS, ISA_MODE_INT3, 128, 1, 0, ISA_NO_REG,
                        ISA_MEM_NONE, ISA_NO_REG, 0, NULL, 0);
    IsaTable *t = table_of(&s, 1);
    isa_rewrite_apply(t, image, stubs, 0xffffffffu);
    assert(image[F1_AT + 4] == 0xcc);
    trap_table = t;
    install_trap_handler();
    static const float in[4] = {1, 4, 9, 16};
    float out[4] = {0};
    Snippet f1 = (Snippet)(void *)(image + F1_AT);
    f1((uint64_t)(uintptr_t)in, (uint64_t *)(uintptr_t)out);
    for (int i = 0; i < 4; i++) assert(bits(out[i]) == bits(1.0f / sqrtf(in[i])));
    assert(t->hits[0] == 1);
}

static void test_trap_unknown_address(void) {
    reset_region();
    IsaTable *t = snippet_table();
    isa_rewrite_apply(t, image, stubs, 0xffffffffu);
    IsaRegs regs, before;
    for (int i = 0; i < 16; i++) regs.gpr[i] = 0x1111111111111111ull * (uint64_t)(i + 1);
    regs.rflags = 0x202;
    before = regs;
    uintptr_t rip = 0x1234;
    assert(isa_rewrite_trap(t, (uintptr_t)image + 0x3ff, &regs, NULL, &rip) == 0);
    assert(memcmp(&regs, &before, sizeof regs) == 0 && rip == 0x1234);
    assert(isa_rewrite_trap(NULL, (uintptr_t)image + S4, &regs, NULL, &rip) == 0);
}

static void test_site_of_stub(void) {
    reset_region();
    IsaTable *t = snippet_table();
    isa_rewrite_apply(t, image, stubs, 0xffffffffu);
    assert(isa_rewrite_site_of_stub(t, (uintptr_t)stubs + ISA_STUB_BYTES + 10) == 1);
    assert(isa_rewrite_site_of_stub(t, (uintptr_t)stubs - 1) == -1);
    assert(isa_rewrite_site_of_stub(t, (uintptr_t)stubs + t->count * ISA_STUB_BYTES) == -1);
}

static void test_report_top_sites(void) {
    static const uint8_t kinds[4] = {ISA_BLSR, ISA_MOVBE_LOAD, ISA_LZCNT, ISA_BEXTR};
    IsaSite sites[4];
    memset(sites, 0, sizeof sites);
    for (int i = 0; i < 4; i++) {
        sites[i].offset = 0x10 * (uint64_t)(i + 1);
        sites[i].kind = kinds[i];
    }
    uint64_t hits[4] = {5, 0, 7, 1};
    IsaTable t;
    memset(&t, 0, sizeof t);
    t.sites = sites;
    t.hits = hits;
    t.count = 4;
    FILE *f = tmpfile();
    assert(f != NULL);
    isa_rewrite_report(&t, f);
    rewind(f);
    char text[256];
    size_t n = fread(text, 1, sizeof text - 1, f);
    text[n] = 0;
    fclose(f);
    assert(strcmp(text, "ISA: most executed sites:\n  0x30 lzcnt 7\n  0x10 blsr 5\n  0x40 bextr 1\n") == 0);
}

/* The instruction after a JMP_RELOCATE site changed (a patch or hook): the site falls back to int3,
 * so the changed instruction runs instead of the table's copy. */
static void test_relocated_next_changed(void) {
    reset_region();
    image[S2 + 6] = 0x31;   /* mov eax, ecx -> xor eax, eax */
    image[S2 + 7] = 0xc0;
    IsaTable *t = snippet_table();
    IsaReport r = isa_rewrite_apply(t, image, stubs, 0xffffffffu);
    assert(r.rewritten == 5 && r.jmp == 3 && r.relocated == 0 && r.int3 == 2 && r.skipped == 0);
    assert(t->sites[1].mode == ISA_MODE_INT3);
    assert(image[S2 + 2] == 0xcc && memcmp(image + S2 + 3, pristine + S2 + 3, 3) == 0);
    assert(image[S2 + 6] == 0x31 && image[S2 + 7] == 0xc0);
    trap_table = t;
    install_trap_handler();
    uint32_t buffer = 0;
    Snippet s2 = (Snippet)(void *)(image + S2);
    uint64_t result = s2((uint64_t)(uintptr_t)&buffer, (uint64_t *)(uintptr_t)0x11223344);
    assert(buffer == 0x44332211 && result == 0);
    assert(t->hits[1] == 1);
}

/* A copy of the fixture, `size` bytes long, with byte `at` set to `value`, must not load. */
static void expect_rejected(const unsigned char *fixture, long size, long at, unsigned char value) {
    const char *dir = getenv("TMPDIR");
    if (!dir) dir = getenv("TEMP");
    if (!dir) dir = "/tmp";
    char path[512];
    snprintf(path, sizeof path, "%s/sanctuary-isa-stub-test.bin", dir);
    FILE *f = fopen(path, "wb");
    assert(f != NULL);
    for (long i = 0; i < size; i++) fputc(i == at ? value : fixture[i], f);
    assert(fclose(f) == 0);
    assert(isa_table_load(path) == NULL);
    remove(path);
}

enum { RECORD0 = 64, RECORD1 = 128, R_LENGTH = 8, R_WIDTH = 10, R_MODE = 11, R_DST = 12, R_MEM_SLOT = 15,
       R_BASE = 16, R_SCALE = 18 };

/* Last: each rejection prints one "ISA: ..." line on stderr. */
static void test_table_load_rejects(const char *path) {
    unsigned char fixture[64 + 6 * 64 + 1];
    FILE *f = fopen(path, "rb");
    assert(f != NULL);
    long size = (long)fread(fixture, 1, sizeof fixture - 1, f);
    assert(size == (long)sizeof fixture - 1 && fgetc(f) == EOF);
    fclose(f);
    fixture[size] = 0;
    assert(fixture[RECORD0 + R_MODE] == ISA_MODE_JMP && fixture[RECORD0 + R_LENGTH] == 5);
    assert(fixture[RECORD1 + R_MEM_SLOT] == ISA_MEM_DST && fixture[RECORD1 + R_SCALE] == 1);
    expect_rejected(fixture, size, 0, 'X');                                /* magic */
    expect_rejected(fixture, size + 1, -1, 0);                             /* file size */
    expect_rejected(fixture, size - 1, -1, 0);
    expect_rejected(fixture, size, RECORD1, fixture[RECORD0]);             /* offsets not ascending */
    expect_rejected(fixture, size, RECORD0 + R_DST, 16);                   /* register 16 */
    expect_rejected(fixture, size, RECORD1 + R_BASE, 16);
    expect_rejected(fixture, size, RECORD0 + R_WIDTH, 8);                  /* width 8 */
    expect_rejected(fixture, size, RECORD1 + R_SCALE, 3);                  /* scale 3 */
    expect_rejected(fixture, size, RECORD0 + R_MODE, ISA_MODE_INT3);       /* 5-byte int3 */
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: isa-stub-test tests/data/isa_fixture.bin\n");
        return 2;
    }
#ifdef _WIN32
    region = VirtualAlloc(NULL, 3 * PAGE, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    assert(region != NULL);
#else
    region = mmap(NULL, 3 * PAGE, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    assert(region != MAP_FAILED);
#endif
    image = region;
    stubs = region + PAGE;
    memset(pristine, 0xcc, sizeof pristine);
    memcpy(pristine + S1, S1_CODE, sizeof S1_CODE);
    memcpy(pristine + S2, S2_CODE, sizeof S2_CODE);
    memcpy(pristine + S3, S3_CODE, sizeof S3_CODE);
    memcpy(pristine + S4, S4_CODE, sizeof S4_CODE);
    memcpy(pristine + S5, S5_CODE, sizeof S5_CODE);
    memcpy(pristine + ANDN_AT, ANDN_CODE, sizeof ANDN_CODE);
    memcpy(pristine + F1_AT, F1_CODE, sizeof F1_CODE);
    memcpy(pristine + F2_AT, F2_CODE, sizeof F2_CODE);
    memcpy(pristine + F3_AT, F3_CODE, sizeof F3_CODE);
    memcpy(pristine + F4_AT, F4_CODE, sizeof F4_CODE);
    memcpy(pristine + F5_AT, F5_CODE, sizeof F5_CODE);
    memcpy(pristine + F6_AT, F6_CODE, sizeof F6_CODE);
    memcpy(pristine + F7_AT, F7_CODE, sizeof F7_CODE);
    memcpy(pristine + F8_AT, F8_CODE, sizeof F8_CODE);
    test_jmp_site();
    test_relocated_site();
    test_adjacent_sites();
    test_xmm_preserved();
    test_fp_vrsqrtps_xmm_relocates();
    test_fp_vrsqrtps_ymm_relocates();
    test_fp_rcpss_memory_and_upper_bits();
    test_fp_vrcpss_three_operand();
    test_fp_three_byte_site_relocates();
    test_fp_vex128_zeroes_upper();
    test_fp_vex_scalar_zeroes_upper();
    test_fp_red_zone_preserved();
    test_fp_state_preserved();
    test_fp_int3_trap_emulates();
    test_fp_int3_site_via_handler();
    test_sets_filter();
    test_skipped_when_bytes_differ();
    test_table_mismatch();
    test_unsupported_blocks_apply();
    test_largest_stub_fits();
    test_table_load_fixture(argv[1]);
    test_int3_site_via_handler();
    test_trap_unknown_address();
    test_site_of_stub();
    test_report_top_sites();
    test_relocated_next_changed();
    test_table_load_rejects(argv[1]);
    puts("isa-stub-test ok");
    return 0;
}
