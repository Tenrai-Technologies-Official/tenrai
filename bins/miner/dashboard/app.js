"use strict";

const REFRESH_MS = 5000;
const HISTORY_MS = 60000;
const MODES = { node: "solo", stratum: "stratum", benchmark: "benchmark" };

const finds = { page: 0, rows: [] };
let history = null;
let historyAt = 0;
let payout = "";

function reading(value, unit) {
  return Number.isFinite(value) ? `${value}${unit}` : "-";
}

function showSummary(snapshot) {
  const link = snapshot.connection;
  const solo = link.mode === "node";
  byId("mode").textContent = MODES[link.mode] || "starting";
  byId("hashrate").textContent = rate(snapshot.hashrate_1m);
  byId("hashrate-15m").textContent = `15 min average ${rate(snapshot.hashrate_15m)}`;
  byId("accepted-label").textContent = solo ? "Blocks accepted" : "Shares accepted";
  byId("accepted").textContent = count(snapshot.accepted);
  byId("refused").textContent = `${count(snapshot.rejected)} rejected · ${count(snapshot.stale)} stale`;
  byId("blocks").textContent = count(snapshot.blocks);
  byId("last-find").textContent =
    snapshot.last_find_seconds === null ? "no find yet" : `last find ${ago(snapshot.last_find_seconds)}`;
  byId("difficulty").textContent = difficulty(link.share_difficulty ?? link.network_difficulty);
  byId("network-difficulty").textContent =
    link.network_difficulty === null ? "" : `network ${difficulty(link.network_difficulty)}`;
  byId("height").textContent = link.height === null ? "-" : count(link.height);
  byId("epoch").textContent = link.epoch === null ? "" : `epoch ${link.epoch}`;
  const bench = link.mode === "benchmark";
  byId("connection").textContent = bench ? "none" : link.connected ? "up" : "down";
  byId("connected").textContent = bench
    ? "benchmark without pool or node"
    : link.url
      ? `${link.url}${link.connected_seconds === null ? "" : `, ${span(link.connected_seconds)}`}`
      : "";
  byId("hardware").textContent = count(snapshot.hardware_errors);
  byId("tenq").textContent = `TenQ ${snapshot.tenq_mode}`;
  byId("uptime").textContent = span(snapshot.uptime_seconds);
  byId("version").textContent = `tenrai-miner ${snapshot.version}`;
}

function deviceRow(device) {
  return row([
    ["Device", device.name, device.state === "mining" ? "" : "offline"],
    ["API", device.backend || device.kind.toUpperCase()],
    ["Hashrate", rate(device.hashrate_1m)],
    ["15 min", rate(device.hashrate_15m)],
    ["Temp", reading(device.temperature, "°C")],
    ["Fan", reading(device.fan, "%")],
    ["Power", reading(device.power, " W")],
    ["H/W", Number.isFinite(device.efficiency) ? device.efficiency.toFixed(1) : "-"],
    ["Shares", `${count(device.accepted)} / ${count(device.rejected)} / ${count(device.stale)}`],
    ["Blocks", count(device.blocks)],
    ["State", badge(device.state)],
    ["Health", health(device.accepted, device.rejected, device.stale)],
  ]);
}

function findRow(find) {
  return row([
    ["Time", stamp(find.time)],
    ["Device", find.device],
    ["Kind", find.block ? "block" : "share"],
    ["Height", find.height === null ? "-" : count(find.height)],
    ["Result", badge(find.result, find.reason)],
  ]);
}

function showFinds() {
  paged(finds, byId("find-rows"), byId("finds-pager"), findRow);
  byId("finds-empty").hidden = finds.rows.length > 0;
  byId("find-rows").closest(".table-wrap").hidden = finds.rows.length === 0;
}

function showPayout(link) {
  const address = link.address ?? "";
  byId("payout").hidden = !address;
  const shown = `${address} ${link.worker ?? ""}`;
  if (!address || shown === payout) return;
  payout = shown;
  addressHead(byId("payout-facts"), byId("payout-qr"), address, link.verification_words, link.worker ? [["Worker", link.worker]] : []);
}

async function refresh() {
  try {
    const snapshot = await load("/v1/stats");
    showSummary(snapshot);
    showPayout(snapshot.connection);
    keyedChildren(byId("device-rows"), snapshot.devices, (device) => device.name, deviceRow);
    finds.rows = snapshot.recent;
    showFinds();
    live(true);
    if (Date.now() - historyAt >= HISTORY_MS) {
      history = await load("/v1/history").catch(() => history);
      historyAt = Date.now();
    }
    chart(byId("hashrate-chart"), series(history, "hashrate", snapshot.hashrate_1m), rate);
    chart(byId("difficulty-chart"), series(history, "network_difficulty", snapshot.connection.network_difficulty), difficulty);
  } catch {
    live(false);
  }
}

byId("finds-pager").addEventListener("click", (event) => {
  const button = event.target.closest("button[data-step]");
  if (!button) return;
  finds.page += Number(button.dataset.step);
  showFinds();
});

poll(refresh, REFRESH_MS);
