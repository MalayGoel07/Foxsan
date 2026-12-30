const $ = id => document.getElementById(id);
let findings = [], root = "";

function el(tag, attrs = {}, text) {
  const svg = ["path", "g", "rect", "text", "title", "marker"].includes(tag);
  const e = svg ? document.createElementNS("http://www.w3.org/2000/svg", tag) : document.createElement(tag);
  for (const k in attrs) e.setAttribute(k, attrs[k]);
  if (text !== undefined) e.textContent = text;  // never innerHTML: file names are untrusted
  return e;
}

const SETUP = {
  "Missing or empty": [".gitignore is missing or empty", "Add one that lists .env, node_modules/ and venv/"],
  "Sensitive file not ignored": ["Sensitive file not ignored", "Add it to .gitignore, and untrack it if already committed"],
};
const isSyntax = f => /syntax error|syntax check skipped/i.test(f.rule);
const isSkippedSyntax = f => /syntax check skipped:/i.test(f.rule);
const kind = f => f.fingerprint || f.rule === "Private key" ? "Secrets" : SETUP[f.rule] ? "Setup" : isSyntax(f) ? "Syntax" : "Code";

function tab(name) {
  for (const t of ["list", "graph"]) {
    $("view-" + t).hidden = t !== name;
    $("tab-" + t).classList.toggle("on", t === name);
  }
  if (name === "graph" && needFit) fit();
}

function selectFile(id) {
  document.querySelectorAll(".file").forEach(b => b.classList.toggle("on", b.dataset.id === id));
  document.querySelectorAll(".chip").forEach(c => c.classList.remove("on"));
  show(findings.filter(f => f.file === id));
  $("status").textContent = id;
  tab("list");
}

function show(items) {
  const rows = items.map(f => {
    const [title, advice] = SETUP[f.rule] || (isSkippedSyntax(f)
      ? ["Syntax check skipped", `Install or enable ${f.rule.match(/syntax check skipped:\s*(.*)$/i)?.[1] || "the validator"}.`]
      : [f.rule, f.advice]);
    const li = el("li", {class: "row"});
    const location = f.file + (f.line ? ":" + f.line + (f.col ? ":" + f.col : "") : "")
      + (f.commit ? `, first seen in ${f.commit} (${f.count} ${f.count === 1 ? "commit" : "commits"})` : "");
    const body = el("div", {class: "min-w-0 wrap-anywhere"});
    body.append(el("span", {class: "finding-kind" + (isSkippedSyntax(f) ? " skipped" : "")}, kind(f)),
      el("b", {class: "mt-1 block text-sm font-semibold"}, title),
      el("span", {class: "block font-mono text-mute"}, location),
      el("span", {class: "mt-1 block text-ice"}, advice));
    li.append(el("span", {class: "mt-1.5 size-2 shrink-0 rounded-full " + (kind(f) === "Secrets" ? "bg-alarm" : "bg-fox")}), body);
    return li;
  });
  if (!rows.length) rows.push(el("li", {class: "p-8 text-center text-mute"}, "No findings here."));
  $("list").replaceChildren(...rows);
}

function stats() {
  $("stats").replaceChildren(...["All", "Secrets", "Syntax", "Code", "Setup"].map(name => {
    const mine = findings.filter(f => name === "All" || kind(f) === name);
    const b = el("button", {class: name === "All" ? "chip on" : "chip"}, name + " " + mine.length);
    b.onclick = () => {
      selectFile("");
      b.classList.add("on");
      show(mine);
      $("status").textContent = name;
    };
    return b;
  }));
}

function languageStatus(state, languages = []) {
  const box = $("language-status");
  box.hidden = false;
  const messages = {
    fetching: "Fetching language types used in this project…",
    checking: "Fetched file types · syntax checks running",
    checked: "Fetched file types · syntax check complete",
    off: "Fetched file types · syntax check is off",
    history: "Fetched current file types · syntax checks are unavailable for Git history",
    noTypes: "No supported file types to syntax-check",
    failed: "Could not fetch language types",
    complete: "Fetched file types · scan complete",
    error: "Scan failed · file types were fetched",
  };
  const children = [el("span", {class: "text-fur"}, messages[state] || messages.complete)];
  if (languages.length) {
    for (const item of languages) {
      const chip = el("span", {class: "language-chip", title: `${item.name} · ${item.count} ${item.count === 1 ? "file" : "files"}`},
        `${item.extension} · ${item.count}`);
      children.push(chip);
    }
  } else if (state !== "fetching" && state !== "failed" && state !== "noTypes") {
    children.push(el("span", {}, "No supported language or config files found"));
  }
  box.replaceChildren(...children);
}

function tree(files) {
  const top = {dirs: new Map(), files: []};
  for (const path of new Set([...files, ...findings.map(f => f.file)])) {
    const parts = path.split("/");
    let node = top;
    for (const part of parts.slice(0, -1)) {
      if (!node.dirs.has(part)) node.dirs.set(part, {dirs: new Map(), files: []});
      node = node.dirs.get(part);
    }
    node.files.push({name: parts.at(-1), path});
  }
  const render = (node, level) => {
    const pad = "padding-left:" + (12 + level * 12) + "px";
    const folders = [...node.dirs].sort((a, b) => a[0].localeCompare(b[0])).map(([name, child]) => {
      const d = el("details");
      const inside = render(child, level + 1);
      d.open = level === 0 || inside.some(x => x.querySelector(".bad") || x.classList.contains("bad"));
      d.append(el("summary", {class: "cursor-pointer py-0.5 hover:bg-raise", style: pad}, name), ...inside);
      return d;
    });
    const leaves = node.files.sort((a, b) => a.name.localeCompare(b.name)).map(f => {
      const count = findings.filter(x => x.file === f.path && !isSkippedSyntax(x)).length;
      const b = el("button", {class: "file" + (count ? " bad" : ""), style: pad, "data-id": f.path, title: f.path});
      b.append(el("span", {class: "truncate"}, f.name), el("span", {}, count || ""));
      b.onclick = () => selectFile(f.path);
      return b;
    });
    return [...folders, ...leaves];
  };
  $("tree").replaceChildren(...render(top, 0));
}

// Graph
let nodes = [], links = [], view = {x: 0, y: 0, k: 1}, picked = null, needFit = true, drag = null;
const name = id => id.split("/").pop();

for (const [id, color] of [["arrow", "#4a505d"], ["arrow-out", "#ff8a3d"], ["arrow-in", "#6fe3d2"]]) {
  const m = el("marker", {id, viewBox: "0 0 10 10", refX: 9, refY: 5, markerWidth: 9, markerHeight: 9, markerUnits: "userSpaceOnUse", orient: "auto"});
  m.append(el("path", {d: "M0 0L10 5L0 10z", fill: color}));
  $("map").querySelector("defs").append(m);
}

const apply = () => $("world").setAttribute("transform", `translate(${view.x},${view.y}) scale(${view.k})`);

function zoom(factor, x, y) {
  const k = Math.min(2.5, Math.max(0.1, view.k * factor));
  view = {k, x: x - (x - view.x) * k / view.k, y: y - (y - view.y) * k / view.k};
  apply();
}

function fit() {
  const box = $("map").getBoundingClientRect(), shown = nodes.filter(n => !n.g.hidden_);
  if (!box.width || !shown.length) return;
  const x = Math.min(...shown.map(n => n.x)), y = Math.min(...shown.map(n => n.y));
  const w = Math.max(...shown.map(n => n.x)) + 200 - x, h = Math.max(...shown.map(n => n.y)) + 32 - y;
  const k = Math.min(1.2, (box.width - 60) / w, (box.height - 130) / h);
  view = {k, x: (box.width - w * k) / 2 - x * k, y: (box.height - h * k) / 2 - y * k};
  needFit = false;
  apply();
}

function place() {
  for (const n of nodes) n.g.setAttribute("transform", `translate(${n.x},${n.y})`);
  for (const {a, b, line} of links) {
    const same = Math.abs(a.x - b.x) < 100, back = !same && b.x < a.x;
    const x1 = back ? a.x : a.x + 200, x2 = same || back ? b.x + 200 : b.x;
    const c1 = back ? x1 - 60 : x1 + 60, c2 = same || back ? x2 + 60 : x2 - 60;
    line.setAttribute("d", `M${x1},${a.y + 16} C${c1},${a.y + 16} ${c2},${b.y + 16} ${x2},${b.y + 16}`);
  }
}

function focus(node) {
  const q = $("find").value.trim().toLowerCase(), only = $("flagged").checked;
  const near = new Set([node]);
  for (const l of links) {
    l.line.classList.toggle("out", l.a === node);
    l.line.classList.toggle("in", l.b === node);
    if (l.a === node) near.add(l.b);
    if (l.b === node) near.add(l.a);
    l.line.classList.toggle("dim", node ? l.a !== node && l.b !== node : !!q);
    l.line.style.display = only && !(l.a.bad && l.b.bad) ? "none" : "";
  }
  for (const n of nodes) {
    n.g.classList.toggle("dim", node ? !near.has(n) : !!q && !n.id.toLowerCase().includes(q));
    n.g.classList.toggle("picked", n === picked);
    n.g.hidden_ = only && !n.bad;
    n.g.style.display = n.g.hidden_ ? "none" : "";
  }
}

function pick(node) {
  picked = node;
  focus(node);
  $("info").hidden = !node;
  if (!node) return;
  const list = (title, items, color) => {
    const box = el("div", {class: "mt-3"});
    box.append(el("b", {class: "block " + color}, `${title} (${items.length})`));
    for (const n of items) {
      const b = el("button", {class: "block cursor-pointer text-left hover:text-fox", title: n.id}, name(n.id));
      b.onclick = () => { pick(n); center(n); };
      box.append(b);
    }
    return box;
  };
  const count = findings.filter(f => f.file === node.id).length;
  const open = el("button", {class: "btn mt-3 w-full"}, `Show findings (${count})`);
  open.onclick = () => selectFile(node.id);
  $("info").replaceChildren(el("b", {class: "block text-sm"}, name(node.id)), el("span", {class: "text-mute"}, node.id),
    list("Imports", links.filter(l => l.a === node).map(l => l.b), "text-fox"),
    list("Imported by", links.filter(l => l.b === node).map(l => l.a), "text-ice"), open);
}

function center(n) {
  const box = $("map").getBoundingClientRect();
  view.x = box.width / 2 - (n.x + 100) * view.k;
  view.y = box.height / 2 - (n.y + 16) * view.k;
  apply();
}

function draw(graph) {
  // column = how many imports away from a file that nothing imports
  const depth = {}, imported = new Set(graph.edges.map(e => e[1]));
  const queue = graph.nodes.filter(n => !imported.has(n.id)).map(n => n.id);
  queue.forEach(id => depth[id] = 0);
  for (let i = 0; i < queue.length; i++)
    for (const [a, b] of graph.edges)
      if (a === queue[i] && depth[b] === undefined) { depth[b] = depth[a] + 1; queue.push(b); }
  const rows = [];
  nodes = [...graph.nodes].sort((a, b) => a.id.localeCompare(b.id)).map(n => {
    const col = depth[n.id] || 0, row = rows[col] = (rows[col] || 0) + 1;
    const g = el("g", {class: n.bad ? "node bad" : "node", tabindex: 0, "data-id": n.id});
    const node = {id: n.id, bad: n.bad, x: col * 280, y: (row - 1) * 48, g};
    const label = name(n.id);
    g.append(el("title", {}, n.id), el("rect", {width: 200, height: 32, rx: 8}),
      el("text", {x: 12, y: 21}, label.length > 26 ? label.slice(0, 25) + "…" : label));
    g.onmouseenter = g.onfocus = () => { if (!picked && !drag) focus(node); };
    g.onmouseleave = g.onblur = () => { if (!picked && !drag) focus(null); };
    g.onkeydown = e => { if (e.key === "Enter") pick(node); };
    return node;
  });
  const byId = new Map(nodes.map(n => [n.id, n]));
  links = graph.edges.filter(([a, b]) => byId.has(a) && byId.has(b))
    .map(([a, b]) => ({a: byId.get(a), b: byId.get(b), line: el("path", {class: "edge"})}));
  $("world").replaceChildren(...links.map(l => l.line), ...nodes.map(n => n.g));
  $("find").value = "";
  needFit = true;
  place();
  pick(null);
}

const map = $("map");
map.addEventListener("wheel", e => {
  e.preventDefault();
  const box = map.getBoundingClientRect();
  zoom(Math.exp(-e.deltaY * 0.0015), e.clientX - box.left, e.clientY - box.top);
}, {passive: false});
map.onpointerdown = e => {
  if (e.button) return;
  const g = e.target.closest(".node");
  drag = {node: nodes.find(n => n.g === g), x: e.clientX, y: e.clientY, moved: 0};
  map.setPointerCapture(e.pointerId);
};
map.onpointermove = e => {
  if (!drag) return;
  const dx = e.clientX - drag.x, dy = e.clientY - drag.y;
  drag.x = e.clientX; drag.y = e.clientY; drag.moved += Math.abs(dx) + Math.abs(dy);
  if (drag.node) { drag.node.x += dx / view.k; drag.node.y += dy / view.k; place(); }
  else { view.x += dx; view.y += dy; apply(); }
};
map.onpointerup = () => { if (drag && drag.moved < 5) pick(drag.node || null); drag = null; };
map.onpointercancel = () => drag = null;
$("find").oninput = () => pick(null);
$("find").onkeydown = e => {
  const q = e.target.value.trim().toLowerCase();
  const hit = q && nodes.find(n => !n.g.hidden_ && n.id.toLowerCase().includes(q));
  if (e.key === "Enter" && hit) { pick(hit); center(hit); }
};
$("flagged").onchange = () => { pick(null); fit(); };
$("fit").onclick = fit;

async function run() {
  $("go").disabled = true;
  $("bar").classList.add("scanning");
  $("status").textContent = "Fetching language types...";
  findings = [];
  for (const id of ["list", "stats", "tree"]) $(id).replaceChildren();
  draw({nodes: [], edges: []});
  tab("list");
  const mode = $("mode").value;
  const syntaxEnabled = $("syntax-toggle").checked;
  let syntaxCheck = false;
  let noSyntaxTypes = false;
  let languages = [];
  let languagesFetched = false;
  languageStatus("fetching");
  try {
    const languageRes = await fetch("/api/languages", {method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({path: $("path").value, mode})});
    const languageData = await languageRes.json();
    if (!languageRes.ok) throw new Error(languageData.error);
    languages = languageData.languages || [];
    languagesFetched = true;
    syntaxCheck = syntaxEnabled && mode !== "history" && languages.length > 0;
    noSyntaxTypes = syntaxEnabled && mode !== "history" && languages.length === 0;
    languageStatus(syntaxCheck ? "checking" : noSyntaxTypes ? "noTypes" : mode === "history" && syntaxEnabled ? "history" : "off", languages);
    $("status").textContent = syntaxCheck ? "Languages fetched · running syntax checks..." : "Languages fetched · starting scan...";

    const res = await fetch("/api/scan", {method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({path: $("path").value, mode, syntax_check: syntaxCheck})});
    const data = await res.json();
    if (!res.ok) throw new Error(data.error);
    findings = data.findings;
    root = $("path").value.trim().replace(/^"|"$/g, "");
    stats();
    show(findings);
    draw(data.graph);
    tree(data.files);
    languageStatus(syntaxCheck ? "checked" : noSyntaxTypes ? "noTypes" : mode === "history" && syntaxEnabled ? "history" : "complete", languages);
    $("status").textContent = findings.length
      ? findings.length + (findings.length === 1 ? " finding" : " findings")
        + (findings.filter(isSkippedSyntax).length ? ` · ${findings.filter(isSkippedSyntax).length} syntax ${findings.filter(isSkippedSyntax).length === 1 ? "check" : "checks"} skipped` : "")
      : "No rule matched. That doesn't prove it's safe.";
  } catch (e) {
    languageStatus(languagesFetched ? "error" : "failed", languages);
    $("status").textContent = e.message || "Scan failed. Check the terminal running app.py.";
  }
  $("go").disabled = false;
  $("bar").classList.remove("scanning");
}
$("syntax-toggle").onchange = () => {
  const enabled = $("syntax-toggle").checked;
  $("syntax-label").textContent = `Syntax check: ${enabled ? "On" : "Off"}`;
  $("syntax-toggle").title = enabled
    ? "Syntax checks will run automatically after language types are fetched"
    : "Syntax checks are disabled";
};
$("go").onclick = run;
$("path").onkeydown = e => { if (e.key === "Enter" && !$("go").disabled) run(); };
$("tab-list").onclick = () => tab("list");
$("tab-graph").onclick = () => tab("graph");
