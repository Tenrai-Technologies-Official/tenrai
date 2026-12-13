// WGSL for TenQ, matching kernels/tenq_opencl.cl. 64-bit values are vec2<u32>(low, high). Array
// indices are constants: a dynamic index would push the array out of registers.

export const RECORD = 16 + 512 + 256;
export const FINAL_GROUP = 64;
export const SCRATCH = 1024;
const BLOCKS = Math.floor((RECORD + 1) / 34);
const TAIL = (RECORD + 1) % 34;
const range = (n) => Array.from({ length: n }, (_, i) => i);
const lines = (n, f) => range(n).map(f).join("\n");

const OPS = [
  "x + (y ^ m)",
  "x - (z + m)",
  "x ^ rotl32(y, rot) ^ m",
  "x * (y | 1u)",
  "rotl32(x + y, z + rot) ^ m",
  "mix32(x ^ y ^ m) + z",
  "x + mulhi32(y | 1u, z ^ m)",
  "bswap32(x) + (y ^ m)",
  "x ^ select(~m, m, y < z)",
  "x + (y >> (z & 31u)) + m",
  "rotl32(x ^ z, rot) + mix32(y + m)",
  "x + y + z + m",
  "x ^ (min(y, z) + m)",
  "(x * (z | 1u)) ^ rotl32(y, rot)",
  "x + (max(y, z ^ m) ^ rotl32(y, rot))",
  "rotl32(x, rot) ^ (y + z) ^ m",
];

// b[pi(x, y)] = rotl(a[x, y] ^ d[x], rho(x, y)), written out.
function keccakRhoPi() {
  const rho = [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14];
  const out = [];
  for (let y = 0; y < 5; y++) {
    for (let x = 0; x < 5; x++) {
      const i = x + 5 * y;
      const target = y + 5 * ((2 * x + 3 * y) % 5);
      const r = rho[i];
      out.push(r === 0 ? `        let b${target} = a${i} ^ d${x};` : `        let b${target} = rotl64(a${i} ^ d${x}, ${r}u);`);
    }
  }
  return out.join("\n");
}

const KECCAK = `
const KECCAK_RC = array<vec2<u32>, 24>(
    vec2<u32>(0x00000001u, 0x00000000u), vec2<u32>(0x00008082u, 0x00000000u), vec2<u32>(0x0000808au, 0x80000000u), vec2<u32>(0x80008000u, 0x80000000u),
    vec2<u32>(0x0000808bu, 0x00000000u), vec2<u32>(0x80000001u, 0x00000000u), vec2<u32>(0x80008081u, 0x80000000u), vec2<u32>(0x00008009u, 0x80000000u),
    vec2<u32>(0x0000008au, 0x00000000u), vec2<u32>(0x00000088u, 0x00000000u), vec2<u32>(0x80008009u, 0x00000000u), vec2<u32>(0x8000000au, 0x00000000u),
    vec2<u32>(0x8000808bu, 0x00000000u), vec2<u32>(0x0000008bu, 0x80000000u), vec2<u32>(0x00008089u, 0x80000000u), vec2<u32>(0x00008003u, 0x80000000u),
    vec2<u32>(0x00008002u, 0x80000000u), vec2<u32>(0x00000080u, 0x80000000u), vec2<u32>(0x0000800au, 0x00000000u), vec2<u32>(0x8000000au, 0x80000000u),
    vec2<u32>(0x80008081u, 0x80000000u), vec2<u32>(0x00008080u, 0x80000000u), vec2<u32>(0x80000001u, 0x00000000u), vec2<u32>(0x80008008u, 0x80000000u),
);

fn rotl64(a: vec2<u32>, n: u32) -> vec2<u32> {
    if (n == 32u) {
        return a.yx;
    }
    if (n < 32u) {
        return vec2<u32>((a.x << n) | (a.y >> (32u - n)), (a.y << n) | (a.x >> (32u - n)));
    }
    let k = n - 32u;
    return vec2<u32>((a.y << k) | (a.x >> (32u - k)), (a.x << k) | (a.y >> (32u - k)));
}

fn keccakf(s: ptr<function, array<u32, 50>>) {
${lines(25, (i) => `    var a${i} = vec2<u32>((*s)[${2 * i}], (*s)[${2 * i + 1}]);`)}
    for (var round = 0u; round < 24u; round++) {
        let c0 = a0 ^ a5 ^ a10 ^ a15 ^ a20;
        let c1 = a1 ^ a6 ^ a11 ^ a16 ^ a21;
        let c2 = a2 ^ a7 ^ a12 ^ a17 ^ a22;
        let c3 = a3 ^ a8 ^ a13 ^ a18 ^ a23;
        let c4 = a4 ^ a9 ^ a14 ^ a19 ^ a24;
        let d0 = c4 ^ rotl64(c1, 1u);
        let d1 = c0 ^ rotl64(c2, 1u);
        let d2 = c1 ^ rotl64(c3, 1u);
        let d3 = c2 ^ rotl64(c4, 1u);
        let d4 = c3 ^ rotl64(c0, 1u);
${keccakRhoPi()}
${lines(5, (y) => lines(5, (x) => `        a${5 * y + x} = b${5 * y + x} ^ (~b${5 * y + ((x + 1) % 5)} & b${5 * y + ((x + 2) % 5)});`))}
        a0 ^= KECCAK_RC[round];
    }
${lines(25, (i) => `    (*s)[${2 * i}] = a${i}.x;\n    (*s)[${2 * i + 1}] = a${i}.y;`)}
}
`;

const HELPERS = `
const GOLD: vec2<u32> = vec2<u32>(0x7f4a7c15u, 0x9e3779b9u);
const FF51: vec2<u32> = vec2<u32>(0xed558ccdu, 0xff51afd7u);
const LANE_STEP: vec2<u32> = vec2<u32>(0x000001b3u, 0x00000100u);

fn add64(a: vec2<u32>, b: vec2<u32>) -> vec2<u32> {
    let low = a.x + b.x;
    return vec2<u32>(low, a.y + b.y + select(0u, 1u, low < a.x));
}

// 0 < n < 32
fn shr64(a: vec2<u32>, n: u32) -> vec2<u32> {
    return vec2<u32>((a.x >> n) | (a.y << (32u - n)), a.y >> n);
}

fn wide(a: u32, b: u32) -> vec2<u32> {
    let a0 = a & 0xffffu;
    let a1 = a >> 16u;
    let b0 = b & 0xffffu;
    let b1 = b >> 16u;
    let p00 = a0 * b0;
    let p01 = a0 * b1;
    let p10 = a1 * b0;
    let p11 = a1 * b1;
    let middle = (p00 >> 16u) + (p01 & 0xffffu) + (p10 & 0xffffu);
    return vec2<u32>((p00 & 0xffffu) | (middle << 16u), p11 + (p01 >> 16u) + (p10 >> 16u) + (middle >> 16u));
}

fn mul64(a: vec2<u32>, b: vec2<u32>) -> vec2<u32> {
    let low = wide(a.x, b.x);
    return vec2<u32>(low.x, low.y + a.x * b.y + a.y * b.x);
}

fn mulhi32(a: u32, b: u32) -> u32 {
    return wide(a, b).y;
}

fn rotl32(x: u32, amount: u32) -> u32 {
    let n = amount & 31u;
    return (x << n) | (x >> ((32u - n) & 31u));
}

fn bswap32(x: u32) -> u32 {
    return (x << 24u) | ((x & 0xff00u) << 8u) | ((x >> 8u) & 0xff00u) | (x >> 24u);
}

fn mix32(value: u32) -> u32 {
    var x = value;
    x = x ^ (x >> 16u);
    x = x * 0x7feb352du;
    x = x ^ (x >> 15u);
    x = x * 0x846ca68bu;
    return x ^ (x >> 16u);
}

fn splitmix64(value: vec2<u32>) -> vec2<u32> {
    var x = add64(value, GOLD);
    x = mul64(x ^ shr64(x, 30u), vec2<u32>(0x1ce4e5b9u, 0xbf58476du));
    x = mul64(x ^ shr64(x, 27u), vec2<u32>(0x133111ebu, 0x94d049bbu));
    return x ^ shr64(x, 31u);
}

fn fold64(v: vec2<u32>) -> u32 {
    return v.x ^ v.y;
}

${OPS.map((expr, n) => `fn tenq_op_${n}(x: u32, y: u32, z: u32, m: u32, rot: u32) -> u32 {\n    return ${expr};\n}`).join("\n\n")}
`;

// compress32 of the private array `name` into `out`.
const compress = (name, out, d0, d1) => `{
        var k: array<u32, 50>;
${lines(32, (i) => `        k[${i}] = ${name}[${i}];`)}
        let c0 = ${d0};
        let c1 = ${d1};
        k[32] = c0.x;
        k[33] = c0.y;
        k[34] = c1.x;
        k[35] = c1.y;
${lines(7, (i) => {
  const v = (0x9e3779b97f4a7c15n * BigInt(i + 19)) & ((1n << 64n) - 1n);
  return `        k[${36 + 2 * i}] = 0x${(v & 0xffffffffn).toString(16)}u;\n        k[${37 + 2 * i}] = 0x${(v >> 32n).toString(16)}u;`;
})}
        keccakf(&k);
${lines(32, (i) => `        ${out}[${i}] = k[${i}];`)}
    }`;

// One chain of a dataset node: reads / 2 dependent cache rows.
const NODE_CHAIN = `
fn table_vec(part: u32, at: u32) -> vec4<u32> {
    if (part == 0u) {
        return d0[at];
    }
    if (part == 1u) {
        return d1[at];
    }
    if (part == 2u) {
        return d2[at];
    }
    return d3[at];
}

fn node_chain(index: u32, chain: u32) {
    let key = select(params.esa, params.esb, chain == 1u);
    let salt = select(params.esb.x, params.esa.x ^ 0x6a09e667u, chain == 1u);
    var x = key ^ mul64(vec2<u32>(index, 0u), GOLD);
${lines(32, (w) => `    x = splitmix64(add64(x, vec2<u32>(${w}u, 0u)));\n    acc[${w}] = fold64(x);`)}
    var link = mix32(index ^ salt);
    let steps = params.reads / 2u;
    let part_mask = (1u << params.cshift) - 1u;
    for (var t0 = 0u; t0 < steps; t0 += 32u) {
${range(32).map((s) => `        if (t0 + ${s}u < steps) {
            let t = t0 + ${s}u;
            let row = link & params.cmask;
            let part = row >> params.cshift;
            let base = (row & part_mask) << 3u;
            let shift = link >> 29u;
            let rot = 1u + (t * 7u) % 31u;
${lines(8, (q) => `            let v${q} = table_vec(part, base + ((${q}u + shift) & 7u));
            acc[${4 * q}] = rotl32(acc[${4 * q}] + v${q}.x, rot);
            acc[${4 * q + 1}] = rotl32(acc[${4 * q + 1}] + v${q}.y, rot);
            acc[${4 * q + 2}] = rotl32(acc[${4 * q + 2}] + v${q}.z, rot);
            acc[${4 * q + 3}] = rotl32(acc[${4 * q + 3}] + v${q}.w, rot);`)}
            link = mix32(acc[${s}] ^ acc[${(s * 5 + 3) & 31}] ^ (t * 0x85ebca6bu));
        }`).join("\n")}
    }
}
`;

const SEED_AND_FINAL = `
// Attempt seeds: the last SHAKE256 block on the midstate, with the counter in nonce bytes 0..8.
@compute @workgroup_size(64)
fn seed(@builtin(global_invocation_id) id: vec3<u32>, @builtin(num_workgroups) groups: vec3<u32>) {
    let n = id.y * groups.x * 64u + id.x;
    if (n >= params.count) {
        return;
    }
    let counter = add64(params.first, vec2<u32>(n, 0u));
    var a: array<u32, 50>;
    for (var i = 0u; i < 50u; i++) {
        a[i] = job[i];
    }
    for (var i = 0u; i < 34u; i++) {
        a[i] ^= job[50u + i];
    }
    a[1] ^= (counter.x & 0xffffu) << 16u;
    let high = shr64(counter, 16u);
    a[2] ^= high.x;
    a[3] ^= high.y;
    keccakf(&a);
    for (var i = 0u; i < 16u; i++) {
        seeds[n * 16u + i] = a[i];
    }
}

var<workgroup> stage: array<u32, ${FINAL_GROUP * 35}>;

// The final cSHAKE256 and target compare, one attempt per invocation. Blocks are staged in
// workgroup memory so loads coalesce.
@compute @workgroup_size(${FINAL_GROUP})
fn finish(@builtin(local_invocation_index) li: u32, @builtin(workgroup_id) wid: vec3<u32>,
          @builtin(num_workgroups) groups: vec3<u32>) {
    let first = (wid.y * groups.x + wid.x) * ${FINAL_GROUP}u;
    var a: array<u32, 50>;
    for (var i = 0u; i < 50u; i++) {
        a[i] = prefix[50u + i];
    }
    for (var b = 0u; b <= ${BLOCKS}u; b++) {
        let words = select(${TAIL}u, 34u, b < ${BLOCKS}u);
        workgroupBarrier();
        for (var e = li; e < ${FINAL_GROUP}u * words; e += ${FINAL_GROUP}u) {
            let at = e / words;
            let i = e % words;
            let m = b * 34u + i;
            let k = first + at;
            var v = 0u;
            if (k < params.count) {
                if (m == 16u) {
                    v = params.profile;
                } else {
                    v = records[k * ${RECORD}u + m - select(0u, 1u, m > 16u)];
                }
            }
            stage[at * 35u + i] = v;
        }
        workgroupBarrier();
        for (var i = 0u; i < 34u; i++) {
            var v = 0u;
            if (b < ${BLOCKS}u || i < ${TAIL}u) {
                v = stage[li * 35u + i];
            }
            if (b == ${BLOCKS}u && i == ${TAIL}u) {
                v = v ^ 0x04u;
            }
            if (b == ${BLOCKS}u && i == 33u) {
                v = v ^ 0x80000000u;
            }
            a[i] ^= v;
        }
        keccakf(&a);
    }
    let n = first + li;
    if (n >= params.count) {
        return;
    }
    var below = true;
    for (var i = 0u; i < 32u; i++) {
        let v = (a[i >> 2u] >> (8u * (i & 3u))) & 0xffu;
        let t = (job[84u + (i >> 2u)] >> (8u * (i & 3u))) & 0xffu;
        if (v != t) {
            below = v < t;
            break;
        }
    }
    if (n < params.write_values) {
        for (var i = 0u; i < 8u; i++) {
            values[n * 8u + i] = a[i];
        }
    }
    if (!below) { return; }
    for (var i = 0u; i < 32u; i++) {
        let shift = 8u * (i & 3u);
        let v = (a[i >> 2u] >> shift) & 0xffu;
        let t = (job[92u + (i >> 2u)] >> shift) & 0xffu;
        if (v != t) {
            below = v < t;
            break;
        }
    }
    if (below) {
        atomicOr(&flags[66u + (n >> 5u)], 1u << (n & 31u));
        atomicAdd(&flags[1], 1u);
    } else {
        let slot = atomicAdd(&flags[0], 1u);
        if (slot < 64u) {
            atomicStore(&flags[2u + slot], n);
        }
    }
}
`;

const BUILD = `
var<workgroup> ex: array<u32, 1056>;

// Two invocations per dataset node, one per chain; the even one writes the node.
@compute @workgroup_size(64)
fn build(@builtin(global_invocation_id) id: vec3<u32>, @builtin(local_invocation_index) li: u32,
         @builtin(num_workgroups) groups: vec3<u32>) {
    let g = id.y * groups.x * 64u + id.x;
    let n = g >> 1u;
    let chain = g & 1u;
    let live = n < params.count;
    let index = select(0u, params.first_node + n, live);
    node_chain(index, chain);
    let slot = (li >> 1u) * 33u;
    if (chain == 1u) {
${lines(32, (i) => `        ex[slot + ${i}u] = acc[${i}];`)}
    }
    workgroupBarrier();
    if (chain == 1u || !live) {
        return;
    }
${lines(32, (i) => `    acc[${i}] ^= rotl32(ex[slot + ${i}u], 16u);`)}
    var node: array<u32, 32>;
    ${compress("acc", "node", "params.esa ^ vec2<u32>(index, 0u)", "add64(params.esb, vec2<u32>(index, 0u))")}
${lines(8, (q) => `    nodes[(params.node_offset + n) * 8u + ${q}u] = vec4<u32>(node[${4 * q}], node[${4 * q + 1}], node[${4 * q + 2}], node[${4 * q + 3}]);`)}
}
`;

const ITEM_FULL = `
        let ipart = idx >> params.dshift;
        let ibase = ((idx & ((1u << params.dshift) - 1u)) << 6u) + lane * 2u;
        let q0 = table_vec(ipart, ibase);
        let q1 = table_vec(ipart, ibase + 1u);`;

// Lanes 0..15 run the item's 16 chains; even lanes compress.
const ITEM_LIGHT = `
        {
            let node = idx * 8u + ((lane & 15u) >> 1u);
            let chain = lane & 1u;
            if (lane < 16u) {
                node_chain(node, chain);
            }
            let slot = (w * 8u + (lane >> 1u)) * 33u;
            if (lane < 16u && chain == 1u) {
${lines(32, (i) => `                lx[slot + ${i}u] = acc[${i}];`)}
            }
            workgroupBarrier();
            if (lane < 16u && chain == 0u) {
${lines(32, (i) => `                acc[${i}] ^= rotl32(lx[slot + ${i}u], 16u);`)}
                var nw: array<u32, 32>;
                ${compress("acc", "nw", "params.esa ^ vec2<u32>(node, 0u)", "add64(params.esb, vec2<u32>(node, 0u))")}
                let nb = w * 256u + (lane >> 1u) * 32u;
${lines(32, (i) => `                itm[nb + ${i}u] = nw[${i}];`)}
            }
            workgroupBarrier();
        }
        let ib = w * 256u + lane * 8u;
        let q0 = vec4<u32>(itm[ib], itm[ib + 1u], itm[ib + 2u], itm[ib + 3u]);
        let q1 = vec4<u32>(itm[ib + 4u], itm[ib + 5u], itm[ib + 6u], itm[ib + 7u]);`;

function search(hpb, light) {
  const regInit = lines(16, (j) => `    x = splitmix64(add64(add64(add64(x, GOLD), vec2<u32>(${j}u, 0u)), lane_step));
    r[${j}] = mix32(fold64(x) ^ seedl[w * 16u + ((lane + ${j}u) & 15u)] ^ (lane * 0x85ebca6bu) ^ ${(j * 0xc2b2ae35) >>> 0}u);`);
  return `
var<workgroup> scratch: array<u32, ${hpb * SCRATCH}>;
var<workgroup> seedl: array<u32, ${hpb * 16}>;
var<workgroup> con: array<u32, ${hpb * 64}>;
${light ? `var<workgroup> itm: array<u32, ${hpb * 256}>;\nvar<workgroup> lx: array<u32, ${hpb * 8 * 33}>;` : ""}

fn contrib(lane: u32) -> u32 {
    return mix32(r[12] ^ rotl32(r[13], lane) ^ r[14] ^ ((lane + 1u) * 0x9e3779b9u));
}

// 32 lanes per attempt, ${hpb} attempts per workgroup; writes the record for \`finish\`.
@compute @workgroup_size(${32 * hpb})
fn search(@builtin(local_invocation_index) li: u32, @builtin(workgroup_id) wid: vec3<u32>) {
    let lane = li & 31u;
    let w = li >> 5u;
    let raw = (wid.y * params.groups_x + wid.x) * ${hpb}u + w;
    let live = raw < params.count;
    let hash = select(0u, raw, live);
    let sw = seeds[hash * 16u + (lane & 15u)];
    if (lane < 16u) {
        seedl[w * 16u + lane] = sw;
    }
    workgroupBarrier();
    let sa = vec2<u32>(seedl[w * 16u], seedl[w * 16u + 1u]);
    let sb = vec2<u32>(seedl[w * 16u + 2u], seedl[w * 16u + 3u]);
    let sbase = w * ${SCRATCH}u;
    for (var q = 0u; q < 32u; q++) {
        let i = lane + 32u * q;
        let iv = vec2<u32>(i, 0u);
        scratch[sbase + i] = fold64(splitmix64(add64(sa, mul64(iv, GOLD))) ^ splitmix64(sb ^ mul64(iv, FF51)));
    }
    var x = sa ^ splitmix64(add64(sb, vec2<u32>(0u, lane)));
    let lane_step = mul64(vec2<u32>(lane, 0u), LANE_STEP);
${regInit}
    workgroupBarrier();
    con[w * 64u + 32u + lane] = contrib(lane);
    workgroupBarrier();
    var prev = 0u;
    for (var k = 0u; k < 32u; k++) {
        prev ^= con[w * 64u + 32u + k];
    }
    var idx = mix32(prev ^ seedl[w * 16u]) & params.mask;
    for (var t = 0u; t < params.rounds; t++) {
${light ? ITEM_LIGHT : ITEM_FULL}
        let salt = (t * 0x9e3779b9u) ^ (lane * 0x85ebca6bu);
        r[0] ^= q0.x;
        r[1] ^= q0.y;
        r[2] ^= q0.z;
        r[3] ^= q0.w;
        r[4] ^= q1.x;
        r[5] ^= q1.y;
        r[6] ^= q1.z;
        r[7] ^= q1.w;
        let sv = scratch[sbase + ((r[8] ^ q0.x) & ${SCRATCH - 1}u)];
        workgroupBarrier();
        r[9] += sv;
        round_ops((prev >> 20u) & 15u, salt);
        scratch[sbase + lane * 32u + (r[10] & 31u)] ^= r[11];
        let c = contrib(lane);
        let cb = w * 64u + (t & 1u) * 32u;
        con[cb + lane] = c;
        workgroupBarrier();
        var next = 0u;
        for (var k = 0u; k < 32u; k++) {
            next ^= con[cb + k];
        }
        let o1 = 1u + (next & 15u);
        let o2 = 16u + ((next >> 4u) & 15u);
        let n1 = con[cb + ((lane + o1) & 31u)];
        let n2 = con[cb + ((lane + o2) & 31u)];
        r[15] = rotl32(r[15] ^ n1, 13u) + n2;
        idx = mix32(next ^ seedl[w * 16u + (t & 15u)] ^ t ^ 0x6a09e667u) & params.mask;
        prev = next;
    }
    // lane digest: cSHAKE256(le32(lane) || 32 scratchpad words), one block after the prefix
    var k: array<u32, 50>;
    for (var i = 0u; i < 50u; i++) {
        k[i] = prefix[i];
    }
    k[0] ^= lane;
    for (var i = 0u; i < 32u; i++) {
        k[1u + i] ^= scratch[sbase + lane * 32u + i];
    }
    k[33] ^= 0x80000004u;
    keccakf(&k);
    if (!live) {
        return;
    }
    let o = hash * ${RECORD}u;
    if (lane < 16u) {
        records[o + lane] = seedl[w * 16u + lane];
    }
${lines(16, (j) => `    records[o + 16u + lane * 16u + ${j}u] = r[${j}];`)}
    for (var i = 0u; i < 8u; i++) {
        records[o + 528u + lane * 8u + i] = k[i];
    }
}
`;
}

/** The WGSL module for `hpb` attempts per workgroup and the epoch's templates. */
export function shaderSource({ hpb, light, templates }) {
  return `struct Params {
    mask: u32,
    rounds: u32,
    count: u32,
    dshift: u32,
    cshift: u32,
    cmask: u32,
    reads: u32,
    profile: u32,
    first_node: u32,
    node_offset: u32,
    write_values: u32,
    groups_x: u32,
    esa: vec2<u32>,
    esb: vec2<u32>,
    first: vec2<u32>,
    unused: vec2<u32>,
}

@group(0) @binding(0) var<uniform> params: Params;
@group(0) @binding(1) var<storage, read_write> seeds: array<u32>;
@group(0) @binding(2) var<storage, read_write> records: array<u32>;
// The dataset, or the cache for node building and light mode, in up to four parts.
@group(0) @binding(3) var<storage, read> d0: array<vec4<u32>>;
@group(0) @binding(4) var<storage, read> d1: array<vec4<u32>>;
@group(0) @binding(5) var<storage, read> d2: array<vec4<u32>>;
@group(0) @binding(6) var<storage, read> d3: array<vec4<u32>>;
// Share and block counts, 64 share indices, then one bit per attempt for blocks.
@group(0) @binding(7) var<storage, read_write> flags: array<atomic<u32>>;
// Midstate (50 words), padded tail (34), search target (8), block target (8).
@group(0) @binding(8) var<storage, read> job: array<u32>;
@group(0) @binding(9) var<storage, read_write> values: array<u32>;
@group(0) @binding(10) var<storage, read_write> nodes: array<vec4<u32>>;
// cSHAKE256 states after the constant first block: lane digests (50 words), final hash (50 words).
@group(0) @binding(11) var<storage, read> prefix: array<u32>;

var<private> r: array<u32, 16>;
var<private> acc: array<u32, 32>;
${HELPERS}
${KECCAK}
${NODE_CHAIN}
${templates}
${SEED_AND_FINAL}
${BUILD}
${search(hpb, light)}`;
}
