"use strict";

const REFRESH_MS = 10000;
const HISTORY_MS = 60000;
const ADDRESS = /^[a-z0-9]{8,128}$/;
const SAVED = "tenrai-bridge-address";
const PAGES = ["home", "miner", "connect"];

const lists = {
  blocks: { page: 0, rows: [], body: "block-rows", render: overviewBlock },
  workers: { page: 0, rows: [], body: "worker-rows", render: overviewWorker },
  "miner-blocks": { page: 0, rows: [], body: "miner-block-rows", render: minerBlock },
  "miner-workers": { page: 0, rows: [], body: "miner-worker-rows", render: minerWorker },
};
let timer = 0;
let generation = 0;
let paused = null;
let headAddress = "";
let minerHistory = null;
let minerHistoryAt = 0;
let minerHistoryFor = "";
let history = null;
let historyAt = 0;
let shown = "";
let explorer = null;

function route() {
  const path = location.hash.replace(/^#/, "");
  if (path === "/connect") return { page: "connect" };
  if (path === "/miner" || path.startsWith("/miner/")) {
    let address = "";
    try {
      address = decodeURIComponent(path.slice(7));
    } catch {}
    return { page: "miner", address: ADDRESS.test(address) ? address : "" };
  }
  if (ADDRESS.test(path)) return { page: "miner", address: path };
  return { page: "home" };
}

function show() {
  const target = route();
  if (target.page === "miner" && !target.address && remembered()) {
    location.replace(`#/miner/${encodeURIComponent(remembered())}`);
    return;
  }
  for (const name of PAGES) byId(`page-${name}`).hidden = name !== target.page;
  document.querySelectorAll(".tabs a").forEach((link) => link.classList.toggle("active", link.dataset.page === target.page));
  byId("search-note").textContent = "";
  if (target.address) byId("address").value = target.address;
  if (target.address !== headAddress) {
    lists["miner-blocks"].page = 0;
    lists["miner-workers"].page = 0;
  }
  const where = location.hash;
  if (where !== shown) window.scrollTo(0, 0);
  shown = where;
  generation += 1;
  paused = null;
  refresh(target, generation);
}

async function refresh(target, run) {
  clearTimeout(timer);
  if (document.hidden) {
    paused = () => refresh(target, run);
    return;
  }
  try {
    const summary = await load("/v1/stats");
    if (run !== generation) return;
    showSummary(summary);
    if (target.page === "home") await showHome(summary);
    if (target.page === "miner") await showMiner(target.address);
    if (target.page === "connect") showConnect(summary.stratum);
    live(true);
  } catch {
    live(false);
  }
  if (run === generation) timer = setTimeout(() => refresh(target, run), REFRESH_MS);
}

function showSummary(summary) {
  explorer = summary.explorer || null;
  const shares = summary.shares;
  const blocks = summary.blocks;
  byId("network").textContent = summary.network;
  byId("hashrate").textContent = rate(summary.hashrate);
  byId("hashrate-1h").textContent = `1 h average ${rate(summary.hashrate_1h)}`;
  byId("network-hashrate").textContent = rate(summary.network_hashrate);
  byId("difficulty").textContent =
    summary.network_difficulty === null ? "" : `difficulty ${difficulty(summary.network_difficulty)}`;
  byId("height").textContent = summary.height === null ? "no work yet" : count(summary.height);
  byId("uptime").textContent = `up ${span(summary.uptime_seconds)}`;
  byId("workers").textContent = count(summary.workers);
  byId("miners").textContent = `${count(summary.miners)} addresses · ${connections(summary)}`;
  byId("blocks").textContent = count(blocks.accepted);
  byId("blocks-lost").textContent = `${count(blocks.stale)} stale · ${count(blocks.rejected)} rejected`;
  byId("last-block").textContent = summary.last_block_seconds === null ? "none yet" : ago(summary.last_block_seconds);
  byId("last-block-time").textContent =
    summary.last_block_seconds === null ? "" : clock(serverNow() / 1000 - summary.last_block_seconds);
  byId("shares").textContent = count(shares.valid);
  byId("shares-bad").textContent = `${count(shares.invalid)} invalid · ${count(shares.stale)} stale · ${count(shares.limited)} limited`;
  byId("banned").textContent = `${count(summary.banned)} banned`;
  byId("refused").textContent = `${count(summary.refused)} connections refused`;
}

function connections(summary) {
  const total = `${count(summary.connections)} connections`;
  if (!summary.protocols.some((entry) => entry.protocol === "v2")) return total;
  const split = summary.protocols.map((entry) => `${entry.protocol.toUpperCase()} ${count(entry.connections)}`);
  return `${total} (${split.join(", ")})`;
}

async function showHome(summary) {
  const [workers, blocks] = await Promise.all([load("/v1/workers"), load("/v1/blocks")]);
  lists.workers.rows = workers.workers;
  lists.blocks.rows = blocks.blocks;
  showList("workers");
  showList("blocks");
  if (Date.now() - historyAt >= HISTORY_MS) {
    history = await load("/v1/history").catch(() => history);
    historyAt = Date.now();
  }
  chart(byId("bridge-chart"), series(history, "hashrate", summary.hashrate), rate);
  chart(byId("network-chart"), series(history, "network_hashrate", summary.network_hashrate), rate);
}

function showList(name) {
  const list = lists[name];
  const tbody = byId(list.body);
  paged(list, tbody, byId(`${name}-pager`), list.render);
  const empty = byId(`${name}-empty`);
  if (empty) empty.hidden = list.rows.length > 0;
  tbody.closest(".table-wrap").hidden = list.rows.length === 0;
}

function outside(kind, value, text) {
  if (!explorer) return el("span", "mono", text);
  const link = el("a", "mono", text);
  link.href = `${explorer}#/${kind}/${encodeURIComponent(String(value))}`;
  link.target = "_blank";
  link.rel = "noopener noreferrer";
  link.title = String(value);
  return link;
}

function minerLink(address) {
  const link = el("a", "mono", short(address));
  link.href = `#/miner/${encodeURIComponent(address)}`;
  link.title = address;
  return link;
}

function workerName(worker) {
  const name = worker.protocol === "v2" ? `${worker.worker} · V2` : worker.worker;
  return worker.online ? name : `${name} (offline)`;
}

function shareCounts(shares, full) {
  const detail = full ? `${count(shares.invalid)} invalid · ${count(shares.stale)} stale` : `${count(shares.stale)} stale`;
  return twoLines(count(shares.valid), detail);
}

function overviewBlock(block) {
  return row([
    ["Found", stamp(block.time)],
    ["Height", outside("cut", block.height, count(block.height))],
    ["Block", outside("block", block.block_id, short(block.block_id, 6))],
    ["Worker", twoLines(block.worker, minerLink(block.address))],
    ["Status", badge(block.status, block.reason)],
  ]);
}

function overviewWorker(worker) {
  return row([
    ["Worker", twoLines(workerName(worker), minerLink(worker.address)), worker.online ? "" : "offline"],
    ["Hashrate", twoLines(rate(worker.hashrate), `1 h ${rate(worker.hashrate_1h)}`)],
    ["Difficulty", `${difficulty(worker.difficulty)}${worker.fixed_difficulty ? " fixed" : ""}`],
    ["Shares", shareCounts(worker.shares)],
    ["Health", health(worker.shares.valid, worker.shares.invalid, worker.shares.stale)],
    ["Last share", ago(worker.last_share_seconds)],
  ]);
}

function minerWorker(worker) {
  return row([
    ["Worker", workerName(worker), worker.online ? "" : "offline"],
    ["Hashrate", rate(worker.hashrate)],
    ["1 h", rate(worker.hashrate_1h)],
    ["Difficulty", `${difficulty(worker.difficulty)}${worker.fixed_difficulty ? " fixed" : ""}`],
    ["Shares", shareCounts(worker.shares, true)],
    ["Blocks", count(worker.blocks.accepted)],
    ["Health", health(worker.shares.valid, worker.shares.invalid, worker.shares.stale)],
    ["Last share", ago(worker.last_share_seconds)],
  ]);
}

function minerBlock(block) {
  return row([
    ["Found", stamp(block.time)],
    ["Height", outside("cut", block.height, count(block.height))],
    ["Block", outside("block", block.block_id, short(block.block_id, 8))],
    ["Worker", block.worker],
    ["Status", badge(block.status, block.reason)],
  ]);
}

async function showHead(address) {
  if (address === headAddress) return true;
  const response = await fetch(`/v1/address/${encodeURIComponent(address)}/words`, { cache: "no-store" });
  if (response.status === 400) return false;
  if (!response.ok) throw new Error(String(response.status));
  const found = await response.json();
  addressHead(byId("miner-facts"), byId("miner-qr"), found.address, found.verification_words);
  headAddress = address;
  return true;
}

async function showMiner(address) {
  const note = byId("miner-note");
  const view = byId("miner");
  const head = byId("miner-head");
  if (!address || !(await showHead(address))) {
    head.hidden = true;
    view.hidden = true;
    note.hidden = false;
    note.textContent = address
      ? "That is not a Tenrai address. Check it for a missing or wrong character."
      : "Enter your mining address in the field at the top to see its workers and blocks.";
    return;
  }
  head.hidden = false;
  const response = await fetch(`/v1/miners/${encodeURIComponent(address)}`, { cache: "no-store" });
  if (response.status === 404) {
    view.hidden = true;
    note.hidden = false;
    note.textContent = "No worker of this address has mined here in the last hour.";
    return;
  }
  if (!response.ok) throw new Error(String(response.status));
  const found = await response.json();
  remember(address);
  const online = found.workers.filter((worker) => worker.online).length;
  byId("miner-hashrate").textContent = rate(found.hashrate);
  byId("miner-hashrate-1h").textContent = `1 h average ${rate(found.hashrate_1h)}`;
  byId("miner-workers").textContent = count(found.workers.length);
  byId("miner-online").textContent = `${count(online)} online`;
  byId("miner-blocks").textContent = count(found.blocks.accepted);
  byId("miner-blocks-lost").textContent = `${count(found.blocks.stale)} stale · ${count(found.blocks.rejected)} rejected`;
  lists["miner-workers"].rows = found.workers;
  lists["miner-blocks"].rows = found.recent_blocks;
  showList("miner-workers");
  showList("miner-blocks");
  if (address !== minerHistoryFor || Date.now() - minerHistoryAt >= HISTORY_MS) {
    minerHistory = await load(`/v1/miners/${encodeURIComponent(address)}/history`).catch(() => null);
    minerHistoryAt = Date.now();
    minerHistoryFor = address;
  }
  chart(byId("miner-chart"), series(minerHistory, "hashrate", found.hashrate), rate);
  note.hidden = true;
  view.hidden = false;
}

function scheme(listener) {
  if (listener.web) return "ws";
  if (listener.protocol === "v2") return "stratum2+tls";
  return listener.tls ? "stratum+tls" : "stratum+tcp";
}

function showConnect(info) {
  const signature = JSON.stringify([info, remembered()]);
  if (byId("connect").dataset.signature === signature) return;
  byId("connect").dataset.signature = signature;
  const host = location.hostname.includes(":") ? `[${location.hostname}]` : location.hostname;
  const urls = info.listeners.map((listener) => `${scheme(listener)}://${host}:${listener.port}`);
  const stratum = el("dd");
  urls.forEach((url, index) => {
    if (index > 0) stratum.append(el("br"));
    const listener = info.listeners[index];
    stratum.append(el("code", "", url), el("span", "tag", listener.web ? "web" : listener.protocol));
  });
  const maximum = info.max_difficulty === null ? "" : `, at most ${difficulty(info.max_difficulty)}`;
  const facts = [
    ["Login", "<address>.<worker>, or only the address"],
    ["Password", info.password ? "ask the operator" : "none needed"],
    ["Fixed difficulty", info.password ? "<password>,d=<difficulty> as the password" : "d=<difficulty> as the password"],
    ["Difficulty", `starts at ${difficulty(info.start_difficulty)}${maximum}, one share about every ${info.share_interval} s`],
  ];
  byId("connect").replaceChildren(
    el("dt", "", "Stratum"),
    stratum,
    ...facts.flatMap(([term, value]) => [el("dt", "", term), el("dd", "", value)]),
  );
  const address = remembered() || "<address>";
  const native = urls.find((_, index) => !info.listeners[index].web) ?? "";
  byId("command").textContent = `tenrai-miner -a ${address} --stratum ${native} -w rig1`;
  if (!byId("command-copy").firstChild) byId("command-copy").append(copyButton(() => byId("command").textContent));
}

function remember(address) {
  try {
    localStorage.setItem(SAVED, address);
  } catch {}
}

function remembered() {
  try {
    const address = localStorage.getItem(SAVED) || "";
    return ADDRESS.test(address) ? address : "";
  } catch {
    return "";
  }
}

byId("search").addEventListener("submit", (event) => {
  event.preventDefault();
  const value = byId("address").value.trim().toLowerCase();
  if (!ADDRESS.test(value)) {
    byId("search-note").textContent = "That is not a mining address.";
    return;
  }
  location.hash = `#/miner/${encodeURIComponent(value)}`;
});

document.addEventListener("click", (event) => {
  const button = event.target.closest(".pager button[data-step]");
  if (!button) return;
  const name = button.closest(".pager").dataset.list;
  lists[name].page += Number(button.dataset.step);
  showList(name);
});

document.addEventListener("keydown", (event) => {
  if (event.key !== "/" || event.target.closest("input, textarea, select")) return;
  event.preventDefault();
  byId("address").focus();
});

window.addEventListener("hashchange", show);
document.addEventListener("visibilitychange", () => {
  if (document.hidden || !paused) return;
  const next = paused;
  paused = null;
  next();
});
if (!byId("address").value) byId("address").value = remembered();
show();
