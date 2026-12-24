/* AES-CBC decryption and CRC-32C with the ARMv8 instructions of the Cortex-A53, inlined over
 * the whole buffer. mbedTLS uses the same AES instructions, but one 16-byte block per call:
 * CBC decryption then waits for every block, while here four blocks are in flight at once. */
#ifndef XREAL_HW_AES_H
#define XREAL_HW_AES_H
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#if defined(__aarch64__) && defined(__clang__) && !defined(IHS_NO_ARMV8)
#include <arm_neon.h>
#if defined(__linux__)
#include <sys/auxv.h>
static inline int hw_has(unsigned long bit) { return (getauxval(16 /* AT_HWCAP */) & bit) != 0; }
#else
static inline int hw_has(unsigned long bit) { (void) bit; return 1; }
#endif
#define HW_CAP_AES (1ul << 3)
#define HW_CAP_CRC32 (1ul << 7)

__attribute__((target("aes")))
static inline uint32_t hw_subword(uint32_t w) {
    uint8x16_t v = vaeseq_u8(vreinterpretq_u8_u32(vdupq_n_u32(w)), vdupq_n_u8(0));   /* equal columns: ShiftRows is void */
    return vgetq_lane_u32(vreinterpretq_u32_u8(v), 0);
}

/* Decryption round keys (equivalent inverse cipher); returns the number of rounds, 0 for a bad length. */
__attribute__((target("aes")))
static inline int hw_aes_dec_keys(const uint8_t *key, size_t len, uint8x16_t out[15]) {
    if (len != 16 && len != 24 && len != 32) return 0;
    int nk = (int) (len / 4), rounds = nk + 6, total = 4 * (rounds + 1);
    uint32_t w[60], rcon = 1;
    memcpy(w, key, len);
    for (int i = nk; i < total; i++) {
        uint32_t t = w[i - 1];
        if (i % nk == 0) {
            t = hw_subword((t >> 8) | (t << 24)) ^ rcon;
            rcon = (rcon << 1) ^ ((rcon >> 7) * 0x11b);
        } else if (nk > 6 && i % nk == 4) {
            t = hw_subword(t);
        }
        w[i] = w[i - nk] ^ t;
    }
    for (int r = 0; r <= rounds; r++) {
        uint8x16_t k = vreinterpretq_u8_u32(vld1q_u32(&w[4 * (rounds - r)]));
        out[r] = r == 0 || r == rounds ? k : vaesimcq_u8(k);
    }
    memset(w, 0, sizeof(w));
    return rounds;
}

/* len must be a multiple of 16; in and out may be the same buffer. Returns 0, or -1 without the hardware. */
__attribute__((target("aes")))
static inline int hw_aes_cbc_decrypt(const uint8_t *key, size_t keyLen, const uint8_t iv[16],
                                     const uint8_t *in, uint8_t *out, size_t len) {
    uint8x16_t k[15];
    int n;
    if (!hw_has(HW_CAP_AES) || (len & 15) || !(n = hw_aes_dec_keys(key, keyLen, k))) return -1;
    uint8x16_t prev = vld1q_u8(iv);
    for (; len >= 64; len -= 64, in += 64, out += 64) {
        uint8x16_t c0 = vld1q_u8(in), c1 = vld1q_u8(in + 16), c2 = vld1q_u8(in + 32), c3 = vld1q_u8(in + 48);
        uint8x16_t a = c0, b = c1, c = c2, d = c3;
        for (int r = 0; r < n - 1; r++) {
            a = vaesimcq_u8(vaesdq_u8(a, k[r]));
            b = vaesimcq_u8(vaesdq_u8(b, k[r]));
            c = vaesimcq_u8(vaesdq_u8(c, k[r]));
            d = vaesimcq_u8(vaesdq_u8(d, k[r]));
        }
        a = veorq_u8(vaesdq_u8(a, k[n - 1]), k[n]);
        b = veorq_u8(vaesdq_u8(b, k[n - 1]), k[n]);
        c = veorq_u8(vaesdq_u8(c, k[n - 1]), k[n]);
        d = veorq_u8(vaesdq_u8(d, k[n - 1]), k[n]);
        vst1q_u8(out, veorq_u8(a, prev));
        vst1q_u8(out + 16, veorq_u8(b, c0));
        vst1q_u8(out + 32, veorq_u8(c, c1));
        vst1q_u8(out + 48, veorq_u8(d, c2));
        prev = c3;
    }
    for (; len; len -= 16, in += 16, out += 16) {
        uint8x16_t c0 = vld1q_u8(in), a = c0;
        for (int r = 0; r < n - 1; r++) a = vaesimcq_u8(vaesdq_u8(a, k[r]));
        a = veorq_u8(vaesdq_u8(a, k[n - 1]), k[n]);
        vst1q_u8(out, veorq_u8(a, prev));
        prev = c0;
    }
    return 0;
}

__attribute__((target("crc")))
static inline uint32_t hw_crc32c(const uint8_t *p, size_t len) {
    uint32_t crc = 0xffffffff;
    for (; len >= 8; len -= 8, p += 8) {
        uint64_t v;
        memcpy(&v, p, 8);
        crc = __builtin_arm_crc32cd(crc, v);
    }
    while (len--) crc = __builtin_arm_crc32cb(crc, *p++);
    return ~crc;
}
#define XREAL_HW_AES 1
#endif
#endif
