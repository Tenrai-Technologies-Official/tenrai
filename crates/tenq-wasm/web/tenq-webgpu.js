// Compile one shader per epoch. Validate candidates with Miner.check before submission.
import { FINAL_GROUP, RECORD, SCRATCH, shaderSource } from "./tenq-shader.js";

const PARAMS_BYTES = 80;
const JOB_WORDS = 100;
const SHARE_SLOTS = 64;
const BLOCK_BITS = 2 + SHARE_SLOTS;
const flagWords = (count) => BLOCK_BITS + Math.ceil(count / 32);
const MAX_VALUES = 64;
const MAX_PARTS = 4;
const BUILD_BATCH = 131072;
// Workgroup memory per attempt: scratchpad, seed and contributions; light mode adds the item.
const FULL_SLOT_BYTES = 4 * (SCRATCH + 16 + 64);
const LIGHT_SLOT_BYTES = FULL_SLOT_BYTES + 4 * (256 + 8 * 33);
/** Maximum counters per dispatch. */
export const MAX_ATTEMPTS = 1 << 20;

const { STORAGE, UNIFORM, COPY_DST, COPY_SRC, MAP_READ } = globalThis.GPUBufferUsage ?? {};

const words64 = (bytes, at) => {
  const view = new DataView(bytes.buffer, bytes.byteOffset + at, 8);
  return BigInt(view.getUint32(0, true)) | (BigInt(view.getUint32(4, true)) << 32n);
};

export class TenqGpu {
  /** Opens the most capable adapter; throws without WebGPU. */
  static async open() {
    const gpu = globalThis.navigator?.gpu;
    if (!gpu) throw new Error("this browser offers no WebGPU");
    const adapter = await gpu.requestAdapter({ powerPreference: "high-performance" });
    if (!adapter) throw new Error("no WebGPU adapter is available");
    const limits = adapter.limits;
    const device = await adapter.requestDevice({
      requiredLimits: {
        maxStorageBufferBindingSize: limits.maxStorageBufferBindingSize,
        maxBufferSize: limits.maxBufferSize,
        maxStorageBuffersPerShaderStage: Math.min(limits.maxStorageBuffersPerShaderStage, 8),
        maxComputeWorkgroupStorageSize: limits.maxComputeWorkgroupStorageSize,
        maxComputeInvocationsPerWorkgroup: Math.min(limits.maxComputeInvocationsPerWorkgroup, 256),
        maxComputeWorkgroupSizeX: Math.min(limits.maxComputeWorkgroupSizeX, 256),
      },
    });
    return new TenqGpu(adapter, device);
  }

  constructor(adapter, device) {
    this.adapter = adapter;
    this.device = device;
    this.lost = device.lost;
    const limits = device.limits;
    this.bindLimit = Math.min(limits.maxStorageBufferBindingSize, limits.maxBufferSize);
    this.hpbFull = Math.min(4, Math.floor(limits.maxComputeWorkgroupStorageSize / FULL_SLOT_BYTES));
    this.hpbLight = Math.min(4, Math.floor(limits.maxComputeWorkgroupStorageSize / LIGHT_SLOT_BYTES));
    this.params = device.createBuffer({ size: PARAMS_BYTES, usage: UNIFORM | COPY_DST });
    this.job = device.createBuffer({ size: JOB_WORDS * 4, usage: STORAGE | COPY_DST });
    const capacity = flagWords(this.maxAttempts);
    this.flags = device.createBuffer({ size: capacity * 4, usage: STORAGE | COPY_SRC | COPY_DST });
    this.values = device.createBuffer({ size: MAX_VALUES * 32, usage: STORAGE | COPY_SRC });
    this.prefix = device.createBuffer({ size: 400, usage: STORAGE | COPY_DST });
    this.readback = device.createBuffer({ size: (capacity + MAX_VALUES * 8) * 4, usage: MAP_READ | COPY_DST });
    this.spare = device.createBuffer({ size: 128, usage: STORAGE });
    this.current = null;
    this.ahead = null;
    this.seeds = null;
    this.records = null;
    this.room = 0;
    this.ready = false;
  }

  get name() {
    const info = this.adapter.info ?? {};
    return [info.vendor, info.architecture, info.description].filter(Boolean).join(" ") || "WebGPU adapter";
  }

  /** Dispatch limit for this adapter. */
  get maxAttempts() {
    return Math.min(MAX_ATTEMPTS, Math.floor(this.bindLimit / (RECORD * 4)));
  }

  /** Builds the epoch's tables after Miner.notify returned true; `light` keeps only the cache. */
  async prepare(miner, progress = () => {}, { light = false } = {}) {
    this.ready = false;
    this.#release(this.current);
    this.current = null;
    const tables = await this.#tables(miner, current(miner), light);
    while (await this.#buildStep(tables)) progress(tables.next / tables.total);
    this.current = tables;
    this.ready = true;
  }

  /**
   * Builds one step of the next epoch's tables in spare buffers: shader and cache, then one dataset batch
   * per call. False when done; throws when the GPU has no room for them.
   */
  async prepareAhead(miner, { light = false } = {}) {
    if (miner.aheadEpoch === undefined) return false;
    const seed = new Uint8Array(miner.aheadEpochSeed());
    if (!holds(this.ahead, seed, light)) {
      this.dropAhead();
      this.ahead = await this.#tables(miner, upcoming(miner, seed), light);
      return true;
    }
    return this.#buildStep(this.ahead);
  }

  /** Switch to prefetched tables for this epoch and free the old ones. */
  async adoptAhead(miner, progress = () => {}, { light = false } = {}) {
    if (!holds(this.ahead, new Uint8Array(miner.epochSeed()), light)) {
      this.dropAhead();
      return false;
    }
    this.ready = false;
    const tables = this.ahead;
    while (await this.#buildStep(tables)) progress(tables.next / tables.total);
    this.ahead = null;
    this.#release(this.current);
    this.current = tables;
    this.ready = true;
    return true;
  }

  dropAhead() {
    this.#release(this.ahead);
    this.ahead = null;
  }

  /** Loads the job of `unit` from the miner. */
  setJob(miner, unit) {
    const words = miner.jobWords(unit);
    const job = new Uint8Array(JOB_WORDS * 4);
    job.set(new Uint8Array(words.buffer, words.byteOffset, words.byteLength));
    job.set(miner.blockTarget(), words.byteLength);
    this.device.queue.writeBuffer(this.job, 0, job);
  }

  /** Returns every block first, then up to 64 other shares. */
  async search(start, attempts, values = 0) {
    if (!this.ready) throw new Error("the GPU has no tables for this epoch yet");
    if (typeof start !== "bigint" || start < 0n || start > 0xffffffffffffffffn) {
      throw new RangeError("start must be an unsigned 64-bit counter");
    }
    if (!Number.isSafeInteger(attempts) || attempts < 1) {
      throw new RangeError("attempts must be a positive safe integer");
    }
    if (!Number.isSafeInteger(values) || values < 0) {
      throw new RangeError("values must be a nonnegative safe integer");
    }
    const tables = this.current;
    const count = Math.min(attempts, this.maxAttempts);
    if (start + BigInt(count - 1) > 0xffffffffffffffffn) {
      throw new RangeError("search counter range exceeds u64");
    }
    const shown = Math.min(values, MAX_VALUES, count);
    await this.#reserve(count);
    const hpb = tables.light ? this.hpbLight : this.hpbFull;
    const groups = Math.ceil(count / hpb);
    this.#writeParams({ ...tables.params, count, first: start, writeValues: shown, groupsX: Math.min(groups, 65535) });
    const size = flagWords(count);
    this.device.queue.writeBuffer(this.flags, 0, new Uint32Array(size));
    const { seed, search, finish } = tables.pipelines;
    const table = tables.light ? tables.cache : tables.dataset;
    const encoder = this.device.createCommandEncoder();
    const pass = encoder.beginComputePass();
    pass.setPipeline(seed);
    pass.setBindGroup(0, this.#group(seed, [[0, this.params], [1, this.seeds], [8, this.job]]));
    dispatch(pass, Math.ceil(count / 64));
    pass.setPipeline(search);
    pass.setBindGroup(0, this.#group(search, [[0, this.params], [1, this.seeds], [2, this.records], ...this.#parts(table), [11, this.prefix]]));
    dispatch(pass, groups);
    pass.setPipeline(finish);
    pass.setBindGroup(0, this.#group(finish, [[0, this.params], [2, this.records], [7, this.flags], [8, this.job], [9, this.values], [11, this.prefix]]));
    dispatch(pass, Math.ceil(count / FINAL_GROUP));
    pass.end();
    encoder.copyBufferToBuffer(this.flags, 0, this.readback, 0, size * 4);
    if (shown) encoder.copyBufferToBuffer(this.values, 0, this.readback, size * 4, shown * 32);
    this.device.queue.submit([encoder.finish()]);
    const bytes = (size + shown * 8) * 4;
    await this.readback.mapAsync(GPUMapMode.READ, 0, bytes);
    const result = this.readback.getMappedRange(0, bytes).slice(0);
    this.readback.unmap();
    const words = new DataView(result);
    const hex = (from) => [...new Uint8Array(result, from * 4, 32)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
    const shares = words.getUint32(0, true);
    const blocks = words.getUint32(4, true);
    const found = [];
    for (let i = BLOCK_BITS; i < size && found.length < blocks; i++) {
      let bits = words.getUint32(i * 4, true);
      while (bits) {
        const bit = 31 - Math.clz32(bits & -bits);
        found.push(start + BigInt((i - BLOCK_BITS) * 32 + bit));
        bits &= bits - 1;
      }
    }
    if (found.length !== blocks) throw new Error("inconsistent WebGPU block count");
    const indices = Array.from({ length: Math.min(shares, SHARE_SLOTS) }, (_, i) => words.getUint32((2 + i) * 4, true));
    for (const index of indices.sort((a, b) => a - b)) found.push(start + BigInt(index));
    return { found, total: shares + blocks, values: Array.from({ length: shown }, (_, index) => hex(size + index * 8)) };
  }

  destroy() {
    this.dropAhead();
    this.#release(this.current);
    this.current = null;
    this.seeds?.destroy();
    this.records?.destroy();
    this.device.destroy();
  }

  /** Pipelines and tables of an epoch; full mode also allocates the dataset. */
  async #tables(miner, epoch, light) {
    const hpb = light ? this.hpbLight : this.hpbFull;
    if (hpb < 1) throw new Error(`this GPU has too little workgroup memory for TenQ ${light ? "light" : "full"} mode`);
    const pipelines = await this.#compile(epoch.templates, light, hpb);
    this.device.queue.writeBuffer(this.prefix, 0, new Uint32Array(miner.cshakePrefix()));
    const cache = await this.#allocate(epoch.cache.byteLength, "cache");
    this.#upload(cache, epoch.cache);
    const datasetBytes = miner.datasetBytes;
    const tables = {
      seed: epoch.seed,
      light,
      pipelines,
      cache,
      dataset: null,
      next: 0,
      total: 0,
      params: {
        mask: datasetBytes / 1024 - 1,
        rounds: miner.rounds,
        reads: miner.nodeReads,
        profile: miner.profile,
        cmask: epoch.cache.length / 32 - 1,
        cshift: Math.log2(cache.part / 128),
        dshift: 0,
        esa: words64(epoch.seed, 0),
        esb: words64(epoch.seed, 8),
      },
    };
    if (!light) {
      try {
        tables.dataset = await this.#allocate(datasetBytes, "dataset");
      } catch (error) {
        this.#release(tables);
        throw error;
      }
      tables.params.dshift = Math.log2(tables.dataset.part / 1024);
      tables.total = datasetBytes / 128;
    }
    return tables;
  }

  async #compile(templates, light, hpb) {
    const module = this.device.createShaderModule({ code: shaderSource({ hpb, light, templates }) });
    const errors = (await module.getCompilationInfo()).messages.filter((message) => message.type === "error");
    if (errors.length) throw new Error(`the TenQ shader does not compile: ${errors[0].lineNum}:${errors[0].linePos} ${errors[0].message}`);
    const entries = light ? ["seed", "search", "finish"] : ["seed", "search", "finish", "build"];
    const pipelines = await Promise.all(entries.map((entryPoint) => this.device.createComputePipelineAsync({ layout: "auto", compute: { module, entryPoint } })));
    return Object.fromEntries(entries.map((entry, at) => [entry, pipelines[at]]));
  }

  /** Builds the next batch of dataset nodes; false when done, after freeing the cache. */
  async #buildStep(tables) {
    if (tables.next >= tables.total) return false;
    const perPart = tables.dataset.part / 128;
    const index = Math.floor(tables.next / perPart);
    const count = Math.min(BUILD_BATCH, (index + 1) * perPart - tables.next);
    this.#writeParams({ ...tables.params, count, firstNode: tables.next, nodeOffset: tables.next - index * perPart });
    const build = tables.pipelines.build;
    const encoder = this.device.createCommandEncoder();
    const pass = encoder.beginComputePass();
    pass.setPipeline(build);
    pass.setBindGroup(0, this.#group(build, [[0, this.params], ...this.#parts(tables.cache), [10, tables.dataset.parts[index]]]));
    dispatch(pass, Math.ceil((2 * count) / 64));
    pass.end();
    this.device.queue.submit([encoder.finish()]);
    // Bound submission time to avoid GPU watchdog resets.
    await this.device.queue.onSubmittedWorkDone();
    tables.next += count;
    if (tables.next < tables.total) return true;
    for (const part of tables.cache.parts) part.destroy();
    tables.cache = null;
    return false;
  }

  /** Buffers for `bytes` in at most four parts of the binding limit. */
  async #allocate(bytes, what) {
    let part = bytes;
    while (part > this.bindLimit) part /= 2;
    if (bytes / part > MAX_PARTS) throw new Error(`this GPU binds at most ${this.bindLimit} bytes; the ${bytes}-byte ${what} does not fit in ${MAX_PARTS} parts`);
    this.device.pushErrorScope("out-of-memory");
    const parts = Array.from({ length: bytes / part }, () => this.device.createBuffer({ size: part, usage: STORAGE | COPY_DST }));
    if (await this.device.popErrorScope()) {
      for (const buffer of parts) buffer.destroy();
      throw new Error(`the GPU has no room for the ${bytes}-byte ${what}`);
    }
    return { parts, part };
  }

  #upload(table, words) {
    const per = table.part / 4;
    table.parts.forEach((part, at) => this.device.queue.writeBuffer(part, 0, words, at * per, per));
  }

  #release(tables) {
    if (!tables) return;
    for (const part of [...(tables.cache?.parts ?? []), ...(tables.dataset?.parts ?? [])]) part.destroy();
    tables.cache = null;
    tables.dataset = null;
  }

  /** Grow the seed and result buffers when needed. */
  async #reserve(count) {
    if (count <= this.room) return;
    const room = Math.min(this.maxAttempts, Math.max(1024, 2 ** Math.ceil(Math.log2(count))));
    this.seeds?.destroy();
    this.records?.destroy();
    this.room = 0;
    this.device.pushErrorScope("out-of-memory");
    this.seeds = this.device.createBuffer({ size: room * 64, usage: STORAGE });
    this.records = this.device.createBuffer({ size: room * RECORD * 4, usage: STORAGE });
    if (await this.device.popErrorScope()) throw new Error(`the GPU has no room for ${room} attempts`);
    this.room = room;
  }

  #parts(table) {
    return [0, 1, 2, 3].map((at) => [3 + at, table.parts[at] ?? table.parts[0] ?? this.spare]);
  }

  #group(pipeline, entries) {
    return this.device.createBindGroup({
      layout: pipeline.getBindGroupLayout(0),
      entries: entries.map(([binding, buffer]) => ({ binding, resource: { buffer } })),
    });
  }

  #writeParams(p) {
    const bytes = new ArrayBuffer(PARAMS_BYTES);
    const view = new DataView(bytes);
    const set32 = (at, value) => view.setUint32(at * 4, value, true);
    const set64 = (at, value) => {
      set32(at, Number(BigInt.asUintN(64, value) & 0xffffffffn));
      set32(at + 1, Number(BigInt.asUintN(64, value) >> 32n));
    };
    [p.mask, p.rounds, p.count ?? 0, p.dshift, p.cshift, p.cmask, p.reads, p.profile, p.firstNode ?? 0, p.nodeOffset ?? 0, p.writeValues ?? 0, p.groupsX ?? 0].forEach((value, at) => set32(at, value));
    set64(12, p.esa);
    set64(14, p.esb);
    set64(16, p.first ?? 0n);
    this.device.queue.writeBuffer(this.params, 0, bytes);
  }
}

function current(miner) {
  return { seed: new Uint8Array(miner.epochSeed()), cache: miner.cache(), templates: miner.templates() };
}

function upcoming(miner, seed) {
  return { seed, cache: miner.aheadCache(), templates: miner.aheadTemplates() };
}

function holds(tables, seed, light) {
  return Boolean(tables) && tables.light === light && tables.seed.length === seed.length && tables.seed.every((byte, at) => byte === seed[at]);
}

function dispatch(pass, groups) {
  const x = Math.min(groups, 65535);
  pass.dispatchWorkgroups(x, Math.ceil(groups / x));
}

/** Hashes `count` counters on the GPU and with the WASM Miner on the CPU; throws when any differ. */
export async function selfTest(gpu, miner, unit, count = 4) {
  gpu.setJob(miner, unit);
  const start = BigInt(Math.floor(Math.random() * 2 ** 32));
  const { values } = await gpu.search(start, count, count);
  for (const [index, value] of values.entries()) {
    const counter = start + BigInt(index);
    if (value !== miner.value(unit, counter)) {
      throw new Error(`the GPU disagrees with the CPU at counter ${counter}; it is not used`);
    }
  }
}
