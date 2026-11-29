"use strict";

const UNITS = ["", "k", "M", "G", "T", "P", "E"];
const TONES = { accepted: "good", mining: "good", rejected: "bad", failed: "bad", stalled: "bad" };
const SVG_NS = "http://www.w3.org/2000/svg";
const CHART_WIDTH = 1000;
const CHART_HEIGHT = 200;

const byId = (id) => document.getElementById(id);
let serverClock = null;

function serverNow() {
  return serverClock === null ? Date.now() : serverClock.time + (performance.now() - serverClock.received);
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function svg(tag, attributes) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [name, value] of Object.entries(attributes)) node.setAttribute(name, value);
  return node;
}

function parts(value) {
  let index = 0;
  while (Math.abs(value) >= 1000 && index < UNITS.length - 1) {
    value /= 1000;
    index += 1;
  }
  return [value.toFixed(2), UNITS[index]];
}

function rate(value) {
  if (!Number.isFinite(value)) return "-";
  const [number, unit] = parts(value);
  return `${number} ${unit}H/s`;
}

function difficulty(value) {
  if (!Number.isFinite(value)) return "-";
  const [number, unit] = parts(value);
  return unit ? `${number} ${unit}` : number;
}

function count(value) {
  return Number(value || 0).toLocaleString("en-US");
}

function ago(seconds) {
  if (!Number.isFinite(seconds)) return "-";
  if (seconds < 60) return `${seconds}s ago`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`;
  return `${Math.floor(seconds / 86400)}d ago`;
}

function span(seconds) {
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor((seconds % 86400) / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  if (days > 0) return `${days}d ${hours}h`;
  if (hours > 0) return `${hours}h ${minutes}m`;
  return `${minutes}m`;
}

function clock(unixSeconds) {
  const date = new Date(unixSeconds * 1000);
  const today = new Date(serverNow()).toDateString() === date.toDateString();
  return today ? date.toLocaleTimeString() : date.toLocaleString();
}

function short(text, keep = 6) {
  return text.length > keep * 2 + 8 ? `${text.slice(0, keep + 6)}…${text.slice(-keep)}` : text;
}

function twoLines(main, detail) {
  const node = el("span", "two", main);
  if (detail instanceof Node) node.append(detail);
  else node.append(el("small", "", detail));
  return node;
}

function stamp(unixSeconds) {
  const date = new Date(unixSeconds * 1000);
  return twoLines(date.toLocaleTimeString(), date.toLocaleDateString());
}

const keptChildren = new WeakMap();

/** Reuses DOM nodes for items whose keys and signatures match. */
function keyedChildren(holder, items, keyOf, build, signatureOf = (item) => JSON.stringify(item)) {
  const previous = keptChildren.get(holder) ?? new Map();
  const current = new Map();
  const nodes = items.map((item) => {
    const key = keyOf(item);
    const signature = signatureOf(item);
    const kept = current.has(key) ? null : previous.get(key);
    const node = kept?.signature === signature ? kept.node : build(item);
    if (!current.has(key)) current.set(key, { signature, node });
    return node;
  });
  keptChildren.set(holder, current);
  nodes.forEach((node, index) => {
    if (holder.children[index] !== node) holder.insertBefore(node, holder.children[index] ?? null);
  });
  while (holder.children.length > nodes.length) holder.lastElementChild.remove();
}

/** Runs `step` every `millis` while the page is visible and pauses while it is hidden. */
function poll(step, millis) {
  let timer = 0;
  let paused = false;
  const tick = async () => {
    if (document.hidden) {
      paused = true;
      return;
    }
    await step();
    timer = setTimeout(tick, millis);
  };
  document.addEventListener("visibilitychange", () => {
    if (document.hidden || !paused) return;
    paused = false;
    clearTimeout(timer);
    tick();
  });
  tick();
}

function row(cells) {
  const tr = document.createElement("tr");
  for (const [label, content, className] of cells) {
    const td = el("td", className);
    td.dataset.label = label;
    if (content instanceof Node) td.append(content);
    else td.textContent = content;
    tr.append(td);
  }
  return tr;
}

function badge(text, title) {
  const node = el("span", `badge ${TONES[text] || ""}`.trim(), text);
  if (title) node.title = title;
  return node;
}

function health(accepted, rejected, stale) {
  const total = accepted + rejected + stale;
  if (!(total > 0)) return "-";
  const part = stale / total;
  const [text, tone] = part <= 0.01 ? ["healthy", "good"] : part <= 0.02 ? ["OK", "warn"] : ["unhealthy", "bad"];
  const node = el("span", `badge ${tone}`, text);
  node.title = `${(part * 100).toFixed(2)} % stale`;
  return node;
}

async function load(path) {
  const response = await fetch(path, { cache: "no-store" });
  if (!response.ok) throw new Error(String(response.status));
  const time = Date.parse(response.headers.get("Date"));
  if (Number.isFinite(time)) serverClock = { time, received: performance.now() };
  return response.json();
}

function live(ok) {
  const state = byId("state");
  state.textContent = ok ? "live" : "offline";
  state.className = ok ? "pill live" : "pill bad";
}

function series(history, name, now) {
  const values = history?.series?.[name] ?? [];
  const points = (history?.times ?? []).map((time, index) => [time * 1000, values[index]]);
  points.push([Math.max(serverNow(), points.at(-1)?.[0] ?? 0), now]);
  return points.filter(([, value]) => Number.isFinite(value));
}

/** An area chart of [milliseconds, value] points from zero up to a little above the peak. */
function chart(container, points, format) {
  if (points.length < 2) {
    if (!container.querySelector(".chart__empty")) container.replaceChildren(el("div", "chart__empty", "Not enough data yet"), el("div", "chart__labels", "\u00a0"));
    return;
  }
  const first = points[0][0];
  const last = points[points.length - 1][0];
  const peak = Math.max(...points.map(([, value]) => value));
  const top = peak > 0 ? peak * 1.12 : 1;
  const x = (time) => (((time - first) / Math.max(1, last - first)) * CHART_WIDTH).toFixed(1);
  const y = (value) => (CHART_HEIGHT - (value / top) * CHART_HEIGHT).toFixed(1);
  const line = points.map(([time, value], index) => `${index ? "L" : "M"}${x(time)},${y(value)}`).join(" ");
  let drawing = container.querySelector("svg");
  if (!drawing) {
    const fill = `${container.id}-fill`;
    drawing = svg("svg", { viewBox: `0 0 ${CHART_WIDTH} ${CHART_HEIGHT}`, preserveAspectRatio: "none", role: "img" });
    const gradient = svg("linearGradient", { id: fill, x1: "0", y1: "0", x2: "0", y2: "1" });
    gradient.append(svg("stop", { offset: "0", "stop-color": "currentColor", "stop-opacity": "0.16" }), svg("stop", { offset: "1", "stop-color": "currentColor", "stop-opacity": "0" }));
    const defs = svg("defs", {});
    defs.append(gradient);
    drawing.append(defs);
    for (const share of [0.25, 0.5, 0.75]) {
      const level = (CHART_HEIGHT * share).toFixed(1);
      drawing.append(svg("path", { class: "chart__grid", d: `M0,${level} L${CHART_WIDTH},${level}` }));
    }
    drawing.append(svg("path", { class: "chart__area", fill: `url(#${fill})` }), svg("path", { class: "chart__line" }));
    const middle = el("span", "", "Now ");
    middle.append(el("strong"), el("span"));
    const labels = el("div", "chart__labels");
    labels.append(el("span"), middle, el("span"));
    container.replaceChildren(drawing, labels);
  }
  const now = format(points[points.length - 1][1]);
  drawing.setAttribute("aria-label", `Now ${now}, peak ${format(peak)}`);
  drawing.querySelector(".chart__area").setAttribute("d", `${line} L${x(last)},${CHART_HEIGHT} L0,${CHART_HEIGHT} Z`);
  drawing.querySelector(".chart__line").setAttribute("d", line);
  const options = { hour: "2-digit", minute: "2-digit" };
  const [start, middle, end] = container.querySelector(".chart__labels").children;
  const [figure, rest] = middle.children;
  setText(start, new Date(first).toLocaleTimeString([], options));
  setText(figure, now);
  setText(rest, ` · peak ${format(peak)}`);
  setText(end, new Date(last).toLocaleTimeString([], options));
}

function setText(node, text) {
  if (node.textContent !== text) node.textContent = text;
}

/** Shows one page of `rows` in `tbody`, with the pager below it when there is more than one. */
function paged(list, tbody, pager, render) {
  const size = Number(pager.dataset.size);
  const pages = Math.max(1, Math.ceil(list.rows.length / size));
  list.page = Math.min(list.page, pages - 1);
  const start = list.page * size;
  keyedChildren(tbody, list.rows.slice(start, start + size), (item) => JSON.stringify(item), render);
  pager.hidden = list.rows.length <= size;
  pager.querySelector(".pager__text").textContent = `${count(start + 1)}–${count(Math.min(start + size, list.rows.length))} of ${count(list.rows.length)}`;
  pager.querySelector("[data-step='-1']").disabled = list.page === 0;
  pager.querySelector("[data-step='1']").disabled = list.page >= pages - 1;
}

function addressHead(facts, holder, address, words, extra = []) {
  const line = el("span", "with-copy");
  line.append(el("span", "mono", address), copyButton(() => address));
  const rows = [["Mining address", line]];
  if (words) rows.push(["Verification words", el("span", "verify-words", words.split(" ").join(" · "))]);
  facts.replaceChildren(
    ...rows.concat(extra).flatMap(([term, value]) => {
      const detail = el("dd");
      detail.append(value);
      return [el("dt", "", term), detail];
    }),
  );
  holder.replaceChildren(window.TenraiQr.svg(address, "QR code of the mining address"));
}

function copyButton(text) {
  const button = el("button", "copy");
  button.type = "button";
  button.title = "Copy";
  button.setAttribute("aria-label", "Copy");
  const icon = svg("svg", { class: "icon", viewBox: "0 0 24 24", "aria-hidden": "true" });
  icon.append(svg("path", { d: "M9 9h11v11H9V9Z" }), svg("path", { d: "M5 15H4V4h11v1" }));
  button.append(icon);
  button.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(text());
      button.classList.add("done");
      setTimeout(() => button.classList.remove("done"), 1500);
    } catch {
      button.title = "Copying is blocked here";
    }
  });
  return button;
}
