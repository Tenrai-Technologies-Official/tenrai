// Build per epoch with its generated templates.
// TENQ_SUBGROUPS uses subgroup shuffles. The OpenCL 1.2 path uses local memory.
// TENQ_LIGHT derives dataset items from the cache.
#ifndef TENQ_SUBGROUPS
#define TENQ_SUBGROUPS 0
#endif
#ifndef TENQ_LIGHT
#define TENQ_LIGHT 0
#endif
#ifndef TENQ_EMULATE_SUBGROUPS
#define TENQ_EMULATE_SUBGROUPS 0
#endif
#define HPB 4
#define SCR 1024
#define RECORD (16 + 512 + 256)
#define MESSAGE (RECORD + 1)
#define BLOCKS (MESSAGE / 34)
#define TAIL (MESSAGE % 34)
#define FINAL_GROUP 128

#if TENQ_SUBGROUPS && !TENQ_EMULATE_SUBGROUPS && defined(cl_khr_subgroups)
#pragma OPENCL EXTENSION cl_khr_subgroups : enable
#endif

#if TENQ_EMULATE_SUBGROUPS
#define get_sub_group_size() 32u
#define get_sub_group_id() ((uint)get_local_id(0) >> 5)
#define get_sub_group_local_id() ((uint)get_local_id(0) & 31u)
#define sub_group_barrier(flags) barrier(flags)
inline uint emulated_shuffle(__local uint *x, uint v, uint from) {
    barrier(CLK_LOCAL_MEM_FENCE);
    x[get_local_id(0)] = v;
    barrier(CLK_LOCAL_MEM_FENCE);
    return x[(get_local_id(0) & ~31u) | from];
}
#define sub_group_shuffle(v, from) emulated_shuffle(sgx, (v), (from))
#define sub_group_shuffle_xor(v, m) emulated_shuffle(sgx, (v), get_sub_group_local_id() ^ (m))
#endif

#if TENQ_SUBGROUPS
#define LANE_SYNC() sub_group_barrier(CLK_LOCAL_MEM_FENCE)
#else
#define LANE_SYNC() barrier(CLK_LOCAL_MEM_FENCE)
#endif

inline uint rotl32(uint x, uint n) { return rotate(x, n & 31u); }
inline ulong rotl64(ulong x, uint n) { return rotate(x, (ulong)(n & 63u)); }
inline uint mix32(uint x) {
    x ^= x >> 16;
    x *= 0x7feb352du;
    x ^= x >> 15;
    x *= 0x846ca68bu;
    return x ^ (x >> 16);
}
inline ulong splitmix64(ulong x) {
    x += 0x9e3779b97f4a7c15ul;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ul;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebul;
    return x ^ (x >> 31);
}
inline uint fold64(ulong v) { return (uint)v ^ (uint)(v >> 32); }
inline uint bswap32(uint x) { return (x << 24) | ((x & 0xff00u) << 8) | ((x >> 8) & 0xff00u) | (x >> 24); }

#define OPDEF(n, expr)                                                                                    \
    inline uint tenq_op_##n(uint x, uint y, uint z, uint m, uint rot) { return expr; }
OPDEF(0, x + (y ^ m))
OPDEF(1, x - (z + m))
OPDEF(2, x ^ rotl32(y, rot) ^ m)
OPDEF(3, x * (y | 1u))
OPDEF(4, rotl32(x + y, z + rot) ^ m)
OPDEF(5, mix32(x ^ y ^ m) + z)
OPDEF(6, x + mul_hi(y | 1u, z ^ m))
OPDEF(7, bswap32(x) + (y ^ m))
OPDEF(8, x ^ ((y < z) ? m : ~m))
OPDEF(9, x + (y >> (z & 31u)) + m)
OPDEF(10, rotl32(x ^ z, rot) + mix32(y + m))
OPDEF(11, x + y + z + m)
OPDEF(12, x ^ (min(y, z) + m))
OPDEF(13, (x * (z | 1u)) ^ rotl32(y, rot))
OPDEF(14, x + (max(y, z ^ m) ^ rotl32(y, rot)))
OPDEF(15, rotl32(x, rot) ^ (y + z) ^ m)

#include "tenq_templates.h"

__constant ulong RC[24] = {0x1ul, 0x8082ul, 0x800000000000808aul, 0x8000000080008000ul, 0x808bul,
                           0x80000001ul, 0x8000000080008081ul, 0x8000000000008009ul, 0x8aul, 0x88ul,
                           0x80008009ul, 0x8000000aul, 0x8000808bul, 0x800000000000008bul,
                           0x8000000000008089ul, 0x8000000000008003ul, 0x8000000000008002ul,
                           0x8000000000000080ul, 0x800aul, 0x800000008000000aul, 0x8000000080008081ul,
                           0x8000000000008080ul, 0x80000001ul, 0x8000000080008008ul};

void keccakf(ulong *a) {
    for (int rd = 0; rd < 24; rd++) {
        ulong c0 = a[0] ^ a[5] ^ a[10] ^ a[15] ^ a[20];
        ulong c1 = a[1] ^ a[6] ^ a[11] ^ a[16] ^ a[21];
        ulong c2 = a[2] ^ a[7] ^ a[12] ^ a[17] ^ a[22];
        ulong c3 = a[3] ^ a[8] ^ a[13] ^ a[18] ^ a[23];
        ulong c4 = a[4] ^ a[9] ^ a[14] ^ a[19] ^ a[24];
        ulong d0 = c4 ^ rotl64(c1, 1), d1 = c0 ^ rotl64(c2, 1), d2 = c1 ^ rotl64(c3, 1);
        ulong d3 = c2 ^ rotl64(c4, 1), d4 = c3 ^ rotl64(c0, 1);
        for (int y = 0; y < 25; y += 5) {
            a[y] ^= d0;
            a[y + 1] ^= d1;
            a[y + 2] ^= d2;
            a[y + 3] ^= d3;
            a[y + 4] ^= d4;
        }
        ulong last = a[1], next;
#define PI_STEP(p, r) next = a[p]; a[p] = rotl64(last, r); last = next;
        PI_STEP(10, 1) PI_STEP(7, 3) PI_STEP(11, 6) PI_STEP(17, 10) PI_STEP(18, 15) PI_STEP(3, 21)
        PI_STEP(5, 28) PI_STEP(16, 36) PI_STEP(8, 45) PI_STEP(21, 55) PI_STEP(24, 2) PI_STEP(4, 14)
        PI_STEP(15, 27) PI_STEP(23, 41) PI_STEP(19, 56) PI_STEP(13, 8) PI_STEP(12, 25) PI_STEP(2, 43)
        PI_STEP(20, 62) PI_STEP(14, 18) PI_STEP(22, 39) PI_STEP(9, 61) PI_STEP(6, 20) PI_STEP(1, 44)
#undef PI_STEP
        for (int y = 0; y < 25; y += 5) {
            ulong b0 = a[y], b1 = a[y + 1], b2 = a[y + 2], b3 = a[y + 3], b4 = a[y + 4];
            a[y] = b0 ^ (~b1 & b2);
            a[y + 1] = b1 ^ (~b2 & b3);
            a[y + 2] = b2 ^ (~b3 & b4);
            a[y + 3] = b3 ^ (~b4 & b0);
            a[y + 4] = b4 ^ (~b0 & b1);
        }
        a[0] ^= RC[rd];
    }
}

void compress32(const uint *in, ulong d0, ulong d1, uint *out) {
    ulong a[25];
    for (int i = 0; i < 16; i++) a[i] = (ulong)in[2 * i] | ((ulong)in[2 * i + 1] << 32);
    a[16] = d0;
    a[17] = d1;
    for (int i = 18; i < 25; i++) a[i] = 0x9e3779b97f4a7c15ul * (ulong)(i + 1);
    keccakf(a);
    for (int i = 0; i < 16; i++) {
        out[2 * i] = (uint)a[i];
        out[2 * i + 1] = (uint)(a[i] >> 32);
    }
}

inline void node_chain(__global const uint4 *cache, uint cmask, ulong sa, ulong sb, uint reads, uint index,
                       uint chain, uint *acc) {
    const ulong key = chain ? sb : sa;
    const uint salt = chain ? ((uint)sa ^ 0x6a09e667u) : (uint)sb;
    ulong x = key ^ (ulong)index * 0x9e3779b97f4a7c15ul;
    for (int w = 0; w < 32; w++) {
        x = splitmix64(x + (ulong)w);
        acc[w] = fold64(x);
    }
    uint link = mix32(index ^ salt);
    const uint steps = reads / 2;
    for (uint t0 = 0; t0 < steps; t0 += 32) {
#pragma unroll
        for (int s = 0; s < 32; s++) {
            const uint t = t0 + s;
            if (t < steps) {
                __global const uint4 *src = cache + (size_t)(link & cmask) * 8;
                const uint shift = link >> 29;
                const uint rot = 1 + (t * 7u) % 31u;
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

__kernel void tenq_seed(__global const ulong *job, ulong first, uint count, __global uint *seeds) {
    const uint n = get_global_id(0);
    if (n >= count) return;
    const ulong counter = first + n;
    ulong a[25];
    for (int i = 0; i < 25; i++) a[i] = job[i];
    for (int i = 0; i < 17; i++) a[i] ^= job[25 + i];
    a[0] ^= (counter & 0xfffful) << 48;
    a[1] ^= counter >> 16;
    keccakf(a);
    for (int i = 0; i < 8; i++) {
        seeds[(size_t)n * 16 + 2 * i] = (uint)a[i];
        seeds[(size_t)n * 16 + 2 * i + 1] = (uint)(a[i] >> 32);
    }
}

__kernel __attribute__((reqd_work_group_size(256, 1, 1))) void tenq_build(
    __global const uint4 *cache, uint cmask, ulong sa, ulong sb, uint reads, uint first, uint count,
    __global uint4 *out) {
    __local uint ex[128][33];
    const uint gid = get_global_id(0), lid = get_local_id(0);
    const uint n = gid >> 1, chain = gid & 1;
    const bool live = n < count;
    const uint index = live ? first + n : 0;
    uint acc[32];
    node_chain(cache, cmask, sa, sb, reads, index, chain, acc);
    if (chain)
        for (int w = 0; w < 32; w++) ex[lid >> 1][w] = acc[w];
    barrier(CLK_LOCAL_MEM_FENCE);
    if (chain || !live) return;
    for (int w = 0; w < 32; w++) acc[w] ^= rotl32(ex[lid >> 1][w], 16);
    uint node[32];
    compress32(acc, sa ^ (ulong)index, sb + (ulong)index, node);
    __global uint4 *dst = out + (size_t)n * 8;
    for (int q = 0; q < 8; q++) dst[q] = (uint4)(node[4 * q], node[4 * q + 1], node[4 * q + 2], node[4 * q + 3]);
}

inline uint contrib(const uint *r, uint lane) {
    return mix32(r[12] ^ rotl32(r[13], lane) ^ r[14] ^ (lane + 1) * 0x9e3779b9u);
}

#if !TENQ_LIGHT
inline __global const uint4 *item_at(__global const uint4 *d0, __global const uint4 *d1, __global const uint4 *d2,
                                     __global const uint4 *d3, uint part_shift, uint idx) {
    const uint part = idx >> part_shift;
    __global const uint4 *d = part == 0 ? d0 : part == 1 ? d1 : part == 2 ? d2 : d3;
    return d + (size_t)(idx & ((1u << part_shift) - 1u)) * 64;
}
#endif

__kernel __attribute__((reqd_work_group_size(32 * HPB, 1, 1)))
#if TENQ_SUBGROUPS && !TENQ_EMULATE_SUBGROUPS && defined(cl_intel_required_subgroup_size)
__attribute__((intel_reqd_sub_group_size(32)))
#endif
void tenq_search(
#if TENQ_LIGHT
    __global const uint4 *cache, uint cmask, ulong esa, ulong esb, uint reads,
#else
    __global const uint4 *d0, __global const uint4 *d1, __global const uint4 *d2, __global const uint4 *d3,
    uint part_shift,
#endif
    uint mask, uint rounds, __global const uint *seeds, __global const ulong *prefix, __global uint *records,
    uint count, __global uint *status) {
    __local uint scratch[HPB][SCR];
    __local uint seedl[HPB][16];
#if TENQ_LIGHT
    __local uint itm[HPB][256];
    __local uint lx[HPB][8][33];
#endif
#if TENQ_EMULATE_SUBGROUPS
    __local uint sgx[32 * HPB];
#endif
#if TENQ_SUBGROUPS
    if ((get_sub_group_size() & 31u) != 0) {
        if (get_local_id(0) == 0) status[0] = 1;
        return;
    }
    const uint sl = get_sub_group_local_id();
    const uint lane = sl & 31u, w = get_sub_group_id() * (get_sub_group_size() >> 5) + (sl >> 5);
    const uint lanes = sl & ~31u;
#else
    __local uint con[HPB][2][32];
    const uint lane = get_local_id(0) & 31u, w = get_local_id(0) >> 5;
#endif
    const uint raw = get_group_id(0) * HPB + w;
    const bool live = raw < count;
    const uint hash = live ? raw : 0;
    const uint sw = seeds[(size_t)hash * 16 + (lane & 15)];
    if (lane < 16) seedl[w][lane] = sw;
    LANE_SYNC();
    const ulong sa = (ulong)seedl[w][0] | ((ulong)seedl[w][1] << 32);
    const ulong sb = (ulong)seedl[w][2] | ((ulong)seedl[w][3] << 32);
    for (uint q = 0; q < SCR / 32; q++) {
        const uint i = lane + 32 * q;
        scratch[w][i] = fold64(splitmix64(sa + (ulong)i * 0x9e3779b97f4a7c15ul) ^
                               splitmix64(sb ^ ((ulong)i * 0xff51afd7ed558ccdul)));
    }
    uint r[16];
    ulong x = sa ^ splitmix64(sb + ((ulong)lane << 32));
    for (int j = 0; j < 16; j++) {
        x = splitmix64(x + 0x9e3779b97f4a7c15ul + (ulong)j + (ulong)lane * 0x100000001b3ul);
        r[j] = mix32(fold64(x) ^ seedl[w][(lane + j) & 15] ^ lane * 0x85ebca6bu ^ (uint)j * 0xc2b2ae35u);
    }
    LANE_SYNC();
    uint prev = contrib(r, lane);
#if TENQ_SUBGROUPS
    for (uint m = 16; m > 0; m >>= 1) prev ^= sub_group_shuffle_xor(prev, m);
#else
    con[w][1][lane] = prev;
    barrier(CLK_LOCAL_MEM_FENCE);
    prev = 0;
    for (int k = 0; k < 32; k++) prev ^= con[w][1][k];
#endif
    uint idx = mix32(prev ^ seedl[w][0]) & mask;
    for (uint t = 0; t < rounds; t++) {
#if TENQ_LIGHT
        {
            const uint node = idx * 8 + ((lane & 15) >> 1), chain = lane & 1;
            uint acc[32];
            if (lane < 16) node_chain(cache, cmask, esa, esb, reads, node, chain, acc);
            if (lane < 16 && chain)
                for (int i = 0; i < 32; i++) lx[w][lane >> 1][i] = acc[i];
            LANE_SYNC();
            if (lane < 16 && !chain) {
                for (int i = 0; i < 32; i++) acc[i] ^= rotl32(lx[w][lane >> 1][i], 16);
                uint nw[32];
                compress32(acc, esa ^ (ulong)node, esb + (ulong)node, nw);
                for (int i = 0; i < 32; i++) itm[w][(lane >> 1) * 32 + i] = nw[i];
            }
            LANE_SYNC();
        }
        const uint4 q0 = (uint4)(itm[w][lane * 8], itm[w][lane * 8 + 1], itm[w][lane * 8 + 2], itm[w][lane * 8 + 3]);
        const uint4 q1 =
            (uint4)(itm[w][lane * 8 + 4], itm[w][lane * 8 + 5], itm[w][lane * 8 + 6], itm[w][lane * 8 + 7]);
#else
        __global const uint4 *item = item_at(d0, d1, d2, d3, part_shift, idx) + lane * 2;
        const uint4 q0 = item[0], q1 = item[1];
#endif
        const uint salt = t * 0x9e3779b9u ^ lane * 0x85ebca6bu;
        r[0] ^= q0.x;
        r[1] ^= q0.y;
        r[2] ^= q0.z;
        r[3] ^= q0.w;
        r[4] ^= q1.x;
        r[5] ^= q1.y;
        r[6] ^= q1.z;
        r[7] ^= q1.w;
        const uint s = scratch[w][(r[8] ^ q0.x) & (SCR - 1)];
        LANE_SYNC();
        r[9] += s;
        const uint tpl = (prev >> 20) & 15;
        TENQ_TEMPLATES(r, salt, tpl)
        scratch[w][lane * 32 + (r[10] & 31)] ^= r[11];
        const uint c = contrib(r, lane);
#if TENQ_SUBGROUPS
        uint next = c;
        for (uint m = 16; m > 0; m >>= 1) next ^= sub_group_shuffle_xor(next, m);
        const uint o1 = 1 + (next & 15), o2 = 16 + ((next >> 4) & 15);
        const uint n1 = sub_group_shuffle(c, lanes | ((lane + o1) & 31));
        const uint n2 = sub_group_shuffle(c, lanes | ((lane + o2) & 31));
#else
        con[w][t & 1][lane] = c;
        barrier(CLK_LOCAL_MEM_FENCE);
        uint next = 0;
        for (int k = 0; k < 32; k++) next ^= con[w][t & 1][k];
        const uint o1 = 1 + (next & 15), o2 = 16 + ((next >> 4) & 15);
        const uint n1 = con[w][t & 1][(lane + o1) & 31], n2 = con[w][t & 1][(lane + o2) & 31];
#endif
        r[15] = rotl32(r[15] ^ n1, 13) + n2;
        idx = mix32(next ^ seedl[w][t & 15] ^ t ^ 0x6a09e667u) & mask;
        prev = next;
#if TENQ_SUBGROUPS
        LANE_SYNC();
#endif
    }
    ulong a[25];
    for (int i = 0; i < 25; i++) a[i] = prefix[i];
    __local const uint *c = scratch[w] + lane * 32;
    a[0] ^= (ulong)lane | ((ulong)c[0] << 32);
    for (int k = 1; k < 16; k++) a[k] ^= (ulong)c[2 * k - 1] | ((ulong)c[2 * k] << 32);
    a[16] ^= (ulong)c[31] | (0x04ul << 32) | (0x80ul << 56);
    keccakf(a);
    if (!live) return;
    __global uint *o = records + (size_t)hash * RECORD;
    if (lane < 16) o[lane] = seedl[w][lane];
    for (int j = 0; j < 16; j++) o[16 + lane * 16 + j] = r[j];
    for (int k = 0; k < 4; k++) {
        o[528 + lane * 8 + 2 * k] = (uint)a[k];
        o[528 + lane * 8 + 2 * k + 1] = (uint)(a[k] >> 32);
    }
}

__kernel __attribute__((reqd_work_group_size(FINAL_GROUP, 1, 1))) void tenq_final(
    __global const uint *records, __global const ulong *prefix, uint profile, uint count, __global const uchar *target,
    __global uint *values, __global uint *found) {
    __local uint stage[FINAL_GROUP * 35];
    const uint lid = get_local_id(0), first = get_group_id(0) * FINAL_GROUP, n = first + lid;
    ulong a[25];
    for (int i = 0; i < 25; i++) a[i] = prefix[25 + i];
    for (int b = 0; b <= BLOCKS; b++) {
        const int words = b < BLOCKS ? 34 : TAIL;
        barrier(CLK_LOCAL_MEM_FENCE);
        for (int e = lid; e < FINAL_GROUP * words; e += FINAL_GROUP) {
            const uint at = e / words, i = e % words, m = b * 34 + i, k = first + at;
            uint v = 0;
            if (k < count) v = m == 16 ? profile : records[(size_t)k * RECORD + m - (m > 16 ? 1 : 0)];
            stage[at * 35 + i] = v;
        }
        barrier(CLK_LOCAL_MEM_FENCE);
        __local const uint *s = stage + lid * 35;
        uint blk[34];
        for (int i = 0; i < 34; i++) blk[i] = (b < BLOCKS || i < TAIL) ? s[i] : 0;
        if (b == BLOCKS) {
            blk[TAIL] = 0x04u;
            blk[33] |= 0x80000000u;
        }
        for (int i = 0; i < 17; i++) a[i] ^= (ulong)blk[2 * i] | ((ulong)blk[2 * i + 1] << 32);
        keccakf(a);
    }
    if (n >= count) return;
    int below = 1, decided = 0;
    for (int i = 0; i < 32 && !decided; i++) {
        const uint v = (uint)(a[i >> 3] >> (8 * (i & 7))) & 0xffu;
        if (v != target[i]) {
            below = v < target[i];
            decided = 1;
        }
    }
    for (int i = 0; i < 8; i++) values[(size_t)n * 8 + i] = (uint)(a[i >> 1] >> (32 * (i & 1)));
    if (below) atomic_inc(found);
}
