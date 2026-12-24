/* HMAC-MD5 of a video frame. The CPU has no MD5 instructions; mbedTLS as packaged is built
 * for size and needs 14 cycles per byte, this plain unrolled version about a third of it. */
#ifndef XREAL_MD5_FAST_H
#define XREAL_MD5_FAST_H
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define MD5_R(f, a, b, c, d, i, s, t) do { a += (f) + w[i] + t##u; a = ((a << s) | (a >> (32 - s))) + b; } while (0)
#define MD5_F(a, b, c, d, i, s, t) MD5_R((((c) ^ (d)) & (b)) ^ (d), a, b, c, d, i, s, t)
/* the two halves of G share no bits, so they can be added one after the other */
#define MD5_G(a, b, c, d, i, s, t) do { a += (~(d) & (c)) + w[i] + t##u; a += (d) & (b); a = ((a << s) | (a >> (32 - s))) + b; } while (0)
#define MD5_H(a, b, c, d, i, s, t) MD5_R((b) ^ (c) ^ (d), a, b, c, d, i, s, t)
#define MD5_I(a, b, c, d, i, s, t) MD5_R((c) ^ ((b) | ~(d)), a, b, c, d, i, s, t)
#define MD5_4(S, i0, i1, i2, i3, s0, s1, s2, s3, t0, t1, t2, t3) \
    S(a, b, c, d, i0, s0, t0); S(d, a, b, c, i1, s1, t1); S(c, d, a, b, i2, s2, t2); S(b, c, d, a, i3, s3, t3)

static inline void md5_blocks(uint32_t st[4], const uint8_t *p, size_t blocks) {
    uint32_t a = st[0], b = st[1], c = st[2], d = st[3], w[16];
    while (blocks--) {
        uint32_t a0 = a, b0 = b, c0 = c, d0 = d;
        memcpy(w, p, 64);   /* little endian, like the target */
        p += 64;
        MD5_4(MD5_F, 0, 1, 2, 3, 7, 12, 17, 22, 0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee);
        MD5_4(MD5_F, 4, 5, 6, 7, 7, 12, 17, 22, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501);
        MD5_4(MD5_F, 8, 9, 10, 11, 7, 12, 17, 22, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be);
        MD5_4(MD5_F, 12, 13, 14, 15, 7, 12, 17, 22, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821);
        MD5_4(MD5_G, 1, 6, 11, 0, 5, 9, 14, 20, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa);
        MD5_4(MD5_G, 5, 10, 15, 4, 5, 9, 14, 20, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8);
        MD5_4(MD5_G, 9, 14, 3, 8, 5, 9, 14, 20, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed);
        MD5_4(MD5_G, 13, 2, 7, 12, 5, 9, 14, 20, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a);
        MD5_4(MD5_H, 5, 8, 11, 14, 4, 11, 16, 23, 0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c);
        MD5_4(MD5_H, 1, 4, 7, 10, 4, 11, 16, 23, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70);
        MD5_4(MD5_H, 13, 0, 3, 6, 4, 11, 16, 23, 0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05);
        MD5_4(MD5_H, 9, 12, 15, 2, 4, 11, 16, 23, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665);
        MD5_4(MD5_I, 0, 7, 14, 5, 6, 10, 15, 21, 0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039);
        MD5_4(MD5_I, 12, 3, 10, 1, 6, 10, 15, 21, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1);
        MD5_4(MD5_I, 8, 15, 6, 13, 6, 10, 15, 21, 0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1);
        MD5_4(MD5_I, 4, 11, 2, 9, 6, 10, 15, 21, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391);
        a += a0; b += b0; c += c0; d += d0;
    }
    st[0] = a; st[1] = b; st[2] = c; st[3] = d;
}

/* Finishes a digest whose first 64 bytes (the HMAC key block) are already in st. */
static inline void md5_after_key(uint32_t st[4], const uint8_t *p, size_t len, uint8_t out[16]) {
    uint8_t tail[128] = {0};
    size_t whole = len / 64, rest = len % 64, n = rest < 56 ? 64 : 128;
    uint64_t bits = ((uint64_t) len + 64) * 8;
    md5_blocks(st, p, whole);
    if (rest) memcpy(tail, p + whole * 64, rest);
    tail[rest] = 0x80;
    memcpy(tail + n - 8, &bits, 8);
    md5_blocks(st, tail, n / 64);
    memcpy(out, st, 16);
}

/* Returns -1 for a key longer than one block (the session key has 32 bytes). */
static inline int hmac_md5_fast(const uint8_t *key, size_t keyLen, const uint8_t *in, size_t len, uint8_t out[16]) {
    static const uint32_t init[4] = {0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476};
    uint8_t pad[64], inner[16];
    uint32_t st[4];
    if (keyLen > 64) return -1;
    memset(pad, 0x36, 64);
    for (size_t i = 0; i < keyLen; i++) pad[i] ^= key[i];
    memcpy(st, init, 16);
    md5_blocks(st, pad, 1);
    md5_after_key(st, in, len, inner);
    for (int i = 0; i < 64; i++) pad[i] ^= 0x36 ^ 0x5c;
    memcpy(st, init, 16);
    md5_blocks(st, pad, 1);
    md5_after_key(st, inner, 16, out);
    memset(pad, 0, sizeof(pad));
    return 0;
}
#endif
