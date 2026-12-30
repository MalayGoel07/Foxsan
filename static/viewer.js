// Code viewer. Load after app.js: it wraps app.js functions instead of editing them.
const cache = new Map(), opened = [];
let current = null, scanGen = 0, scanMode = "full", cursor = 0;

const level = f => kind(f) === "Secrets" ? 3 : kind(f) === "Code" ? 2 : 1;
const tone = n => ["", "warn", "risk", "crit"][n];
const hits = file => findings.filter(f => f.file === file).sort((a, b) => (a.line || 0) - (b.line || 0));

function load(file) {
  if (!cache.has(file)) {
    const req = fetch("/api/source", {method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({path: root, file, mode: scanMode})})
      .then(async r => { const d = await r.json(); if (!r.ok) throw new Error(d.detail); return d; });
    req.catch(() => cache.delete(file));  // allow retry
    cache.set(file, req);
  }
  return cache.get(file);
}

// flagged files first (worst first), then files they import or are imported by
async function preload(edges) {
  const gen = scanGen;
  const worst = file => Math.max(...hits(file).map(level));
  const bad = [...new Set(findings.map(f => f.file))].sort((a, b) => worst(b) - worst(a));
  const linked = edges.flatMap(([a, b]) => bad.includes(a) ? [b] : bad.includes(b) ? [a] : []);
  const queue = [...new Set([...bad, ...linked])].slice(0, 40);
  for (let i = 0; i < queue.length && gen === scanGen; i += 4)
    await Promise.allSettled(queue.slice(i, i + 4).map(load));
}

function codeLine(text, number, found) {
  const top = Math.max(0, ...found.map(level));
  const row = el("div", {class: "ln " + tone(top), "data-line": number});
  const body = el("span", {class: "src"});
  const f = found.find(x => level(x) === top);
  const end = f && (f.end_col ?? f.end);
  if (f && f.col && end > f.col) {  // columns are 1-based
    body.append(text.slice(0, f.col - 1), el("mark", {}, text.slice(f.col - 1, end - 1)), text.slice(end - 1));
  } else body.textContent = text;
  row.append(el("span", {class: "num"}, number), body);
  if (found.length) row.title = found.map(x => x.rule).join("\n");
  return row;
}

async function openFile(file, line) {
  current = file;
  if (!opened.includes(file)) opened.push(file);
  cursor = 0;
  tab("code");
  drawTabs();
  document.querySelectorAll(".file").forEach(b => b.classList.toggle("on", b.dataset.id === file));
  $("status").textContent = file;
  const found = scanMode === "history" ? [] : hits(file);
  $("issues").replaceChildren(...hits(file).map(f => {
    const b = el("button", {class: "issue " + tone(level(f))}, (f.line ? "Line " + f.line + ": " : "") + f.rule);
    b.title = SETUP[f.rule]?.[1] || f.advice || "";
    b.onclick = () => jump(f.line);
    return b;
  }));
  $("code").replaceChildren(el("p", {class: "note"}, "Loading…"));
  const gen = scanGen;
  try {
    const data = await load(file);
    if (current !== file || gen !== scanGen) return;  // user moved on
    const rows = data.text.split(/\r\n|\r|\n/).map((t, i) => codeLine(t, i + 1, found.filter(f => f.line === i + 1)));
    if (scanMode === "history") rows.unshift(el("p", {class: "note"}, "These findings are from old commits. This is the current file, so lines aren't highlighted."));
    if (data.truncated) rows.push(el("p", {class: "note"}, "Preview stops at 1 MB."));
    $("code").replaceChildren(...rows);
    jump(line || found.find(f => f.line)?.line);
  } catch (e) {
    if (current === file) $("code").replaceChildren(el("p", {class: "note"}, e.message || "Could not load this file."));
  }
}

function jump(line) {
  const row = $("code").querySelector(`[data-line="${line}"]`);
  $("code").querySelector(".here")?.classList.remove("here");
  if (!row) return;
  row.classList.add("here");
  row.scrollIntoView({block: "center"});
}

function step(by) {
  const lines = [...new Set(hits(current).map(f => f.line).filter(Boolean))];
  if (!lines.length) return;
  cursor = (cursor + by + lines.length) % lines.length;
  jump(lines[cursor]);
}

function drawTabs() {
  $("open-files").replaceChildren(...opened.map(file => {
    const box = el("span", {class: file === current ? "ftab on" : "ftab", title: file});
    const go = el("button", {}, name(file)), close = el("button", {"aria-label": "Close " + file}, "×");
    go.onclick = () => openFile(file);
    close.onclick = () => {
      opened.splice(opened.indexOf(file), 1);
      if (file !== current) return drawTabs();
      if (opened.length) return openFile(opened.at(-1));
      current = null;
      tab("list");
    };
    box.append(go, close);
    return box;
  }));
}

const baseTab = tab, baseSelect = selectFile, baseShow = show, baseDraw = draw;
tab = which => {
  baseTab(which);
  $("view-code").hidden = which !== "code";
  $("tab-code").classList.toggle("on", which === "code");
};
selectFile = id => id ? openFile(id) : baseSelect(id);
show = items => {
  baseShow(items);
  if (!items.length) return;
  [...$("list").children].forEach((li, i) => {
    li.style.cursor = "pointer";
    li.onclick = e => { if (!e.target.closest("a")) openFile(items[i].file, items[i].line); };
  });
};
draw = graph => {
  baseDraw(graph);
  scanGen++; cache.clear(); opened.length = 0; current = null; drawTabs();
  $("code").replaceChildren(); $("issues").replaceChildren();
  if (graph.nodes.length) { scanMode = $("mode").value; preload(graph.edges); }
};

$("tab-code").onclick = () => current && tab("code");
$("prev").onclick = () => step(-1);
$("next").onclick = () => step(1);
$("wrap").onclick = () => $("code").classList.toggle("wrap");
$("theme").onclick = () => {
  const light = document.documentElement.dataset.theme !== "light";
  document.documentElement.dataset.theme = localStorage.theme = light ? "light" : "dark";
};
document.documentElement.dataset.theme = localStorage.theme || "dark";
$("filter").oninput = e => {
  const q = e.target.value.trim().toLowerCase();
  document.querySelectorAll("#tree .file").forEach(b => b.hidden = !b.dataset.id.toLowerCase().includes(q));
  document.querySelectorAll("#tree details").forEach(d => { if (q) d.open = true; d.hidden = !d.querySelector(".file:not([hidden])"); });
};
