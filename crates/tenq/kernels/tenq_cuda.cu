// TenQ on CUDA. NVRTC builds it once per epoch: the epoch's round templates replace the
// include of tenq_templates.h. TENQ_LIGHT=1 computes each round's item from the cache.
#ifndef TENQ_LIGHT
#define TENQ_LIGHT 0
#endif
#define HPB 4
#define SCR 1024
#define RECORD (16 + 512 + 256)
#define MESSAGE (RECORD + 1)
#define BLOCKS (MESSAGE / 34)
#define TAIL (MESSAGE % 34)
#define FINAL_GROUP 128

__device__ __forceinline__ uint32_t rotl32(uint32_t x, uint32_t n) { return __funnelshift_l(x, x, n); }
__device__ __forceinline__ uint64_t rotl64(uint64_t x, uint32_t n) { return (x << n) | (x >> ((64u - n) & 63u)); }
__device__ __forceinline__ uint32_t mix32(uint32_t x) {
    x ^= x >> 16;
    x *= 0x7feb352du;
    x ^= x >> 15;
    x *= 0x846ca68bu;
    return x ^ (x >> 16);
}
__device__ __forceinline__ uint64_t splitmix64(uint64_t x) {
    x += 0x9e3779b97f4a7c15ull;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ull;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebull;
    return x ^ (x >> 31);
}
__device__ __forceinline__ uint32_t fold64(uint64_t v) { return (uint32_t)v ^ (uint32_t)(v >> 32); }
__device__ __forceinline__ uint32_t min32(uint32_t a, uint32_t b) { return a < b ? a : b; }
__device__ __forceinline__ uint32_t max32(uint32_t a, uint32_t b) { return a > b ? a : b; }

#define OPDEF(n, expr)                                                                                    \
    __device__ __forceinline__ uint32_t tenq_op_##n(uint32_t x, uint32_t y, uint32_t z, uint32_t m,     \
                                                    uint32_t rot) {                                     \
        return expr;                                                                                    \
    }
OPDEF(0, x + (y ^ m))
OPDEF(1, x - (z + m))
OPDEF(2, x ^ rotl32(y, rot) ^ m)
OPDEF(3, x * (y | 1u))
OPDEF(4, rotl32(x + y, z + rot) ^ m)
OPDEF(5, mix32(x ^ y ^ m) + z)
OPDEF(6, x + __umulhi(y | 1u, z ^ m))
OPDEF(7, __byte_perm(x, 0, 0x0123) + (y ^ m))
OPDEF(8, x ^ ((y < z) ? m : ~m))
OPDEF(9, x + (y >> (z & 31u)) + m)
OPDEF(10, rotl32(x ^ z, rot) + mix32(y + m))
OPDEF(11, x + y + z + m)
OPDEF(12, x ^ (min32(y, z) + m))
OPDEF(13, (x * (z | 1u)) ^ rotl32(y, rot))
OPDEF(14, x + (max32(y, z ^ m) ^ rotl32(y, rot)))
OPDEF(15, rotl32(x, rot) ^ (y + z) ^ m)

#include "tenq_templates.h"

__device__ __forceinline__ void keccakf(uint64_t a[25]) {
    const uint64_t RC[24] = {0x1ull, 0x8082ull, 0x800000000000808aull, 0x8000000080008000ull, 0x808bull,
                             0x80000001ull, 0x8000000080008081ull, 0x8000000000008009ull, 0x8aull, 0x88ull,
                             0x80008009ull, 0x8000000aull, 0x8000808bull, 0x800000000000008bull,
                             0x8000000000008089ull, 0x8000000000008003ull, 0x8000000000008002ull,
                             0x8000000000000080ull, 0x800aull, 0x800000008000000aull, 0x8000000080008081ull,
                             0x8000000000008080ull, 0x80000001ull, 0x8000000080008008ull};
    const uint32_t RHO[24] = {1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44};
    const int PI[24] = {10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1};
#pragma unroll 1
    for (int rd = 0; rd < 24; rd++) {
        uint64_t c[5];
#pragma unroll
        for (int x = 0; x < 5; x++) c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
#pragma unroll
        for (int x = 0; x < 5; x++) {
            uint64_t d = c[(x + 4) % 5] ^ rotl64(c[(x + 1) % 5], 1);
#pragma unroll
            for (int y = 0; y < 5; y++) a[5 * y + x] ^= d;
        }
        uint64_t last = a[1];
#pragma unroll
        for (int k = 0; k < 24; k++) {
            uint64_t next = a[PI[k]];
            a[PI[k]] = rotl64(last, RHO[k]);
            last = next;
        }
#pragma unroll
        for (int y = 0; y < 5; y++) {
            uint64_t row[5] = {a[5 * y], a[5 * y + 1], a[5 * y + 2], a[5 * y + 3], a[5 * y + 4]};
#pragma unroll
            for (int x = 0; x < 5; x++) a[5 * y + x] = row[x] ^ ((~row[(x + 1) % 5]) & row[(x + 2) % 5]);
        }
        a[0] ^= RC[rd];
    }
}

__device__ __forceinline__ void compress32(const uint32_t in[32], uint64_t d0, uint64_t d1, uint32_t out[32]) {
    uint64_t a[25];
#pragma unroll
    for (int i = 0; i < 16; i++) a[i] = (uint64_t)in[2 * i] | ((uint64_t)in[2 * i + 1] << 32);
    a[16] = d0;
    a[17] = d1;
#pragma unroll
    for (int i = 18; i < 25; i++) a[i] = 0x9e3779b97f4a7c15ull * (uint64_t)(i + 1);
    keccakf(a);
#pragma unroll
    for (int i = 0; i < 16; i++) {
        out[2 * i] = (uint32_t)a[i];
        out[2 * i + 1] = (uint32_t)(a[i] >> 32);
    }
}

__device__ __forceinline__ void node_chain(const uint4 *__restrict__ cache, uint32_t cmask, uint64_t sa, uint64_t sb,
                                           uint32_t reads, uint32_t index, uint32_t chain, uint32_t acc[32]) {
    const uint64_t key = chain ? sb : sa;
    const uint32_t salt = chain ? ((uint32_t)sa ^ 0x6a09e667u) : (uint32_t)sb;
    uint64_t x = key ^ (uint64_t)index * 0x9e3779b97f4a7c15ull;
#pragma unroll
    for (int w = 0; w < 32; w++) {
        x = splitmix64(x + (uint64_t)w);
        acc[w] = fold64(x);
    }
    uint32_t link = mix32(index ^ salt);
    const uint32_t steps = reads / 2;
    for (uint32_t t0 = 0; t0 < steps; t0 += 32) {
#pragma unroll
        for (int s = 0; s < 32; s++) {
            const uint32_t t = t0 + s;
            if (t < steps) {
                const uint4 *src = cache + (size_t)(link & cmask) * 8;
                const uint32_t shift = link >> 29;
                const uint32_t rot = 1 + (t * 7u) % 31u;
#pragma unroll
                for (int q = 0; q < 8; q++) {
                    const uint4 v = src[(q + shift) & 7];
                    acc[4 * q] = rotl32(acc[4 * q] + v.x, rot);
                    acc[4 * q + 1] = rotl32(acc[4 * q + 1] + v.y, rot);
                    acc[4 * q + 2] = rotl32(acc[4 * q + 2] + v.z, rot);
                    acc[4 * q + 3] = rotl32(acc[4 * q + 3] + v.w, rot);
                }
                link = mix32(acc[s] ^ acc[(s * 5 + 3) & 31] ^ t * 0x85ebca6bu);
            }
        }
    }
}

extern "C" __global__ void tenq_build(const uint4 *__restrict__ cache, uint32_t cmask, uint64_t sa, uint64_t sb,
                                      uint32_t reads, uint32_t first, uint32_t count, uint4 *out) {
    const uint32_t tid = blockIdx.x * blockDim.x + threadIdx.x;
    const uint32_t n = tid >> 1, chain = tid & 1;
    const bool live = n < count;
    const uint32_t index = live ? first + n : 0;
    uint32_t acc[32];
    node_chain(cache, cmask, sa, sb, reads, index, chain, acc);
#pragma unroll
    for (int w = 0; w < 32; w++) {
        const uint32_t other = __shfl_xor_sync(0xffffffffu, acc[w], 1);
        if (!chain) acc[w] ^= rotl32(other, 16);
    }
    if (chain || !live) return;
    uint32_t node[32];
    compress32(acc, sa ^ (uint64_t)index, sb + (uint64_t)index, node);
    uint4 *dst = out + (size_t)n * 8;
#pragma unroll
    for (int q = 0; q < 8; q++) dst[q] = make_uint4(node[4 * q], node[4 * q + 1], node[4 * q + 2], node[4 * q + 3]);
}

extern "C" __global__ void tenq_seed(const uint64_t *__restrict__ job, uint64_t first, uint32_t count,
                                     uint32_t *seeds) {
    const uint32_t n = blockIdx.x * blockDim.x + threadIdx.x;
    if (n >= count) return;
    const uint64_t counter = first + n;
    uint64_t a[25];
#pragma unroll
    for (int i = 0; i < 25; i++) a[i] = job[i];
#pragma unroll
    for (int i = 0; i < 17; i++) a[i] ^= job[25 + i];
    a[0] ^= (counter & 0xffffull) << 48;
    a[1] ^= counter >> 16;
    keccakf(a);
#pragma unroll
    for (int i = 0; i < 8; i++) {
        seeds[(size_t)n * 16 + 2 * i] = (uint32_t)a[i];
        seeds[(size_t)n * 16 + 2 * i + 1] = (uint32_t)(a[i] >> 32);
    }
}


extern "C" __global__ void __launch_bounds__(32 * HPB) tenq_search(
#if TENQ_LIGHT
    const uint4 *__restrict__ cache, uint32_t cmask, uint64_t esa, uint64_t esb, uint32_t reads,
#else
    const uint4 *__restrict__ data,
#endif
    uint32_t mask, uint32_t rounds, const uint32_t *__restrict__ seeds, const uint64_t *__restrict__ prefix,
    uint32_t *records, uint32_t count) {
    __shared__ uint32_t scratch_all[HPB][SCR];
#if TENQ_LIGHT
    __shared__ uint32_t items[HPB][256];
#endif
    const uint32_t lane = threadIdx.x & 31, w = threadIdx.x >> 5;
    const uint32_t hash = blockIdx.x * HPB + w;
    if (hash >= count) return;
    uint32_t *scratch = scratch_all[w];
    const uint32_t sw = seeds[(size_t)hash * 16 + (lane & 15)];
    const uint32_t s0 = __shfl_sync(0xffffffffu, sw, 0), s1 = __shfl_sync(0xffffffffu, sw, 1);
    const uint32_t s2 = __shfl_sync(0xffffffffu, sw, 2), s3 = __shfl_sync(0xffffffffu, sw, 3);
    const uint64_t sa = (uint64_t)s0 | ((uint64_t)s1 << 32), sb = (uint64_t)s2 | ((uint64_t)s3 << 32);
    for (uint32_t q = 0; q < SCR / 32; q++) {
        const uint32_t i = lane + 32 * q;
        scratch[i] = fold64(splitmix64(sa + (uint64_t)i * 0x9e3779b97f4a7c15ull) ^
                            splitmix64(sb ^ ((uint64_t)i * 0xff51afd7ed558ccdull)));
    }
    uint32_t r[16];
    {
        uint64_t x = sa ^ splitmix64(sb + ((uint64_t)lane << 32));
#pragma unroll
        for (int j = 0; j < 16; j++) {
            x = splitmix64(x + 0x9e3779b97f4a7c15ull + (uint64_t)j + (uint64_t)lane * 0x100000001b3ull);
            const uint32_t sj = __shfl_sync(0xffffffffu, sw, (lane + j) & 15);
            r[j] = mix32(fold64(x) ^ sj ^ lane * 0x85ebca6bu ^ (uint32_t)j * 0xc2b2ae35u);
        }
    }
    uint32_t prev = mix32(r[12] ^ rotl32(r[13], lane) ^ r[14] ^ (lane + 1) * 0x9e3779b9u);
#pragma unroll
    for (int s = 16; s > 0; s >>= 1) prev ^= __shfl_xor_sync(0xffffffffu, prev, s);
    uint32_t idx = mix32(prev ^ s0) & mask;
    __syncwarp();
    for (uint32_t t = 0; t < rounds; t++) {
#if TENQ_LIGHT
        {
           
            const uint32_t node = idx * 8 + ((lane & 15) >> 1), chain = lane & 1;
            uint32_t acc[32];
            if (lane < 16) {
                node_chain(cache, cmask, esa, esb, reads, node, chain, acc);
            } else {
#pragma unroll
                for (int i = 0; i < 32; i++) acc[i] = 0;
            }
#pragma unroll
            for (int i = 0; i < 32; i++) {
                const uint32_t other = __shfl_xor_sync(0xffffffffu, acc[i], 1);
                if (!chain) acc[i] ^= rotl32(other, 16);
            }
            if (lane < 16 && !chain) {
                uint32_t nw[32];
                compress32(acc, esa ^ (uint64_t)node, esb + (uint64_t)node, nw);
#pragma unroll
                for (int i = 0; i < 32; i++) items[w][(lane >> 1) * 32 + i] = nw[i];
            }
            __syncwarp();
        }
        const uint32_t *it = items[w] + lane * 8;
        const uint4 q0 = make_uint4(it[0], it[1], it[2], it[3]), q1 = make_uint4(it[4], it[5], it[6], it[7]);
#else
        const uint4 *item = data + (size_t)idx * 64 + lane * 2;
        const uint4 q0 = item[0], q1 = item[1];
#endif
        const uint32_t salt = t * 0x9e3779b9u ^ lane * 0x85ebca6bu;
        r[0] ^= q0.x;
        r[1] ^= q0.y;
        r[2] ^= q0.z;
        r[3] ^= q0.w;
        r[4] ^= q1.x;
        r[5] ^= q1.y;
        r[6] ^= q1.z;
        r[7] ^= q1.w;
        const uint32_t s = scratch[(r[8] ^ q0.x) & (SCR - 1)];
        __syncwarp();
        r[9] += s;
        const uint32_t tpl = (prev >> 20) & 15;
        TENQ_TEMPLATES(r, salt, tpl)
        scratch[lane * 32 + (r[10] & 31)] ^= r[11];
        const uint32_t con = mix32(r[12] ^ rotl32(r[13], lane) ^ r[14] ^ (lane + 1) * 0x9e3779b9u);
        uint32_t next = con;
#pragma unroll
        for (int s2 = 16; s2 > 0; s2 >>= 1) next ^= __shfl_xor_sync(0xffffffffu, next, s2);
        const uint32_t o1 = 1 + (next & 15), o2 = 16 + ((next >> 4) & 15);
        const uint32_t n1 = __shfl_sync(0xffffffffu, con, (lane + o1) & 31);
        const uint32_t n2 = __shfl_sync(0xffffffffu, con, (lane + o2) & 31);
        r[15] = rotl32(r[15] ^ n1, 13) + n2;
        const uint32_t st = __shfl_sync(0xffffffffu, sw, t & 15);
        idx = mix32(next ^ st ^ t ^ 0x6a09e667u) & mask;
        prev = next;
        __syncwarp();
    }
    // lane digest: cSHAKE256(le32(lane) || 32 scratchpad words), one block after the prefix
    const uint32_t *c = scratch + lane * 32;
    uint64_t a[25];
#pragma unroll
    for (int i = 0; i < 25; i++) a[i] = prefix[i];
    a[0] ^= (uint64_t)lane | ((uint64_t)c[0] << 32);
#pragma unroll
    for (int k = 1; k < 16; k++) a[k] ^= (uint64_t)c[2 * k - 1] | ((uint64_t)c[2 * k] << 32);
    a[16] ^= (uint64_t)c[31] | (0x04ull << 32) | (0x80ull << 56);
    keccakf(a);
    uint32_t *o = records + (size_t)hash * RECORD;
    if (lane < 16) o[lane] = sw;
#pragma unroll
    for (int j = 0; j < 16; j++) o[16 + lane * 16 + j] = r[j];
#pragma unroll
    for (int k = 0; k < 4; k++) {
        o[528 + lane * 8 + 2 * k] = (uint32_t)a[k];
        o[528 + lane * 8 + 2 * k + 1] = (uint32_t)(a[k] >> 32);
    }
}

extern "C" __global__ void __launch_bounds__(FINAL_GROUP) tenq_final(const uint32_t *__restrict__ records,
                                                                    const uint64_t *__restrict__ prefix,
                                                                    uint32_t profile, uint32_t count,
                                                                    const uint8_t *__restrict__ target,
                                                                    uint32_t *values, uint32_t *found) {
    __shared__ uint32_t stage[FINAL_GROUP * 35];
    const uint32_t first = blockIdx.x * FINAL_GROUP, n = first + threadIdx.x;
    uint64_t a[25];
#pragma unroll
    for (int i = 0; i < 25; i++) a[i] = prefix[25 + i];
    for (int b = 0; b <= BLOCKS; b++) {
        const int words = b < BLOCKS ? 34 : TAIL;
        __syncthreads();
        for (int e = threadIdx.x; e < FINAL_GROUP * words; e += FINAL_GROUP) {
            const uint32_t at = e / words, i = e % words, m = b * 34 + i, k = first + at;
            uint32_t v = 0;
            if (k < count) v = m == 16 ? profile : records[(size_t)k * RECORD + m - (m > 16)];
            stage[at * 35 + i] = v;
        }
        __syncthreads();
        const uint32_t *s = stage + threadIdx.x * 35;
        if (b < BLOCKS) {
#pragma unroll
            for (int i = 0; i < 17; i++) a[i] ^= (uint64_t)s[2 * i] | ((uint64_t)s[2 * i + 1] << 32);
        } else {
            uint32_t tail[34] = {};
            for (int i = 0; i < TAIL; i++) tail[i] = s[i];
            tail[TAIL] = 0x04u;
            tail[33] |= 0x80000000u;
#pragma unroll
            for (int i = 0; i < 17; i++) a[i] ^= (uint64_t)tail[2 * i] | ((uint64_t)tail[2 * i + 1] << 32);
        }
        keccakf(a);
    }
    if (n >= count) return;
    bool below = true, decided = false;
    for (int i = 0; i < 32 && !decided; i++) {
        const uint32_t v = (uint32_t)(a[i >> 3] >> (8 * (i & 7))) & 0xffu;
        if (v != target[i]) {
            below = v < target[i];
            decided = true;
        }
    }
#pragma unroll
    for (int i = 0; i < 8; i++) values[(size_t)n * 8 + i] = (uint32_t)(a[i >> 1] >> (32 * (i & 1)));
    if (below) atomicAdd(found, 1u);
}
