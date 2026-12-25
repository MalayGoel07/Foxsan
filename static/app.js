const $ = id => document.getElementById(id);
let findings = [];
let root = "";

function openLink(f) {
  const full = root.replaceAll("\\", "/").replace(/\/$/, "") + "/" + f.file;
  const spot = f.line ? ":" + f.line + ":" + (f.col || 1) : "";
  const url = "vscode://file/" + encodeURI(full).replaceAll("#", "%23").replaceAll("?", "%3F") + spot;
  return el("a", {href: url, class: "shrink-0 text-fox", style: "margin-left:auto;align-self:center"}, "Open in VS Code");
}

function el(tag, attrs = {}, text) {
  const svg = ["path", "g", "rect", "text", "title"].includes(tag);
  const e = svg ? document.createElementNS("http://www.w3.org/2000/svg", tag) : document.createElement(tag);
  for (const k in attrs) e.setAttribute(k, attrs[k]);
  if (text !== undefined) e.textContent = text;  // never innerHTML: file names are untrusted
  return e;
}

const SETUP = {
  "Missing or empty": [".gitignore is missing or empty", "Add one that lists .env, node_modules/ and venv/"],
  "Sensitive file not ignored": ["Sensitive file not ignored", "Add it to .gitignore, and untrack it if already committed"],
};
const kind = f => f.fingerprint || f.rule === "Private key" ? "Secrets" : SETUP[f.rule] ? "Setup" : "Code";

function tab(name) {
  for (const t of ["list", "graph"]) {
    $("view-" + t).hidden = t !== name;
    $("tab-" + t).classList.toggle("on", t === name);
  }
}

function selectFile(id) {
  document.querySelectorAll(".file").forEach(b => b.classList.toggle("on", b.dataset.id === id));
  show(findings.filter(f => f.file === id));
  $("status").textContent = id;
  tab("list");
}

function show(items) {
  const rows = items.map(f => {
    const [title, advice] = SETUP[f.rule] || [f.rule, f.advice];
    const li = el("li", {class: "row"});
    li.append(
      el("span", {class: "mt-1.5 size-2 shrink-0 rounded-full " + (kind(f) === "Secrets" ? "bg-alarm" : "bg-fox")}));
    const body = el("div", {class: "min-w-0 wrap-anywhere"});
    body.append(el("b", {class: "block font-semibold"}, title),
      el("span", {class: "block text-mute"}, f.file + (f.line ? ":" + f.line : "") + (f.commit ? ", first seen in " + f.commit : "") + (f.count > 1 ? " (" + f.count + " commits)" : "")),
      el("span", {class: "block text-ice"}, advice));
    li.append(body);
    li.append(openLink(f));
    return li;
  });
  if (!rows.length) rows.push(el("li", {class: "p-4 text-mute"}, "No findings here."));
  $("list").replaceChildren(...rows);
}

function stats() {
  $("stats").replaceChildren(...["All", "Secrets", "Code", "Setup"].map(name => {
    const mine = findings.filter(f => name === "All" || kind(f) === name);
    const b = el("button", {class: "cursor-pointer hover:text-fox"}, name + " " + mine.length);
    b.onclick = () => { selectFile(""); show(mine); $("status").textContent = name; };
    return b;
  }));
}

function tree(files) {
  const root = {dirs: new Map(), files: []};
  for (const path of new Set([...files, ...findings.map(f => f.file)])) {
    const parts = path.split("/");
    let node = root;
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
      d.append(el("summary", {class: "cursor-pointer py-0.5 hover:bg-edge", style: pad}, name), ...inside);
      return d;
    });
    const leaves = node.files.sort((a, b) => a.name.localeCompare(b.name)).map(f => {
      const count = findings.filter(x => x.file === f.path).length;
      const b = el("button", {class: "file" + (count ? " bad" : ""), style: pad, "data-id": f.path, title: f.path});
      b.append(el("span", {class: "truncate"}, f.name), el("span", {}, count || ""));
      b.onclick = () => selectFile(f.path);
      return b;
    });
    return [...folders, ...leaves];
  };
  $("tree").replaceChildren(...render(root, 0));
}

function draw({nodes, edges}) {
  // column = how many imports away from a file that nothing imports
  const depth = {}, imported = new Set(edges.map(e => e[1]));
  const queue = nodes.filter(n => !imported.has(n.id)).map(n => n.id);
  queue.forEach(id => depth[id] = 0);
  for (let i = 0; i < queue.length; i++)
    for (const [a, b] of edges)
      if (a === queue[i] && depth[b] === undefined) { depth[b] = depth[a] + 1; queue.push(b); }

  const at = {}, rows = [];
  [...nodes].sort((a, b) => a.id.localeCompare(b.id)).forEach(n => {
    const col = depth[n.id] || 0, row = rows[col] = (rows[col] || 0) + 1;
    at[n.id] = {x: 8 + col * 260, y: 8 + (row - 1) * 42};
  });
  const width = Math.max(1, rows.length) * 260, height = Math.max(1, ...rows.filter(Boolean)) * 42 + 16;
  $("map").setAttribute("width", width);
  $("map").setAttribute("height", height);

  const lines = edges.map(([a, b]) => {
    const p = at[a], q = at[b], same = p.x === q.x;
    const x1 = p.x + 200, y1 = p.y + 15, x2 = same ? q.x + 200 : q.x, y2 = q.y + 15;
    const d = `M${x1},${y1} C${x1 + 40},${y1} ${same ? x2 + 40 : x2 - 40},${y2} ${x2},${y2}`;
    return el("path", {d, class: "edge", "data-a": a, "data-b": b});
  });

  const boxes = nodes.map(n => {
    const p = at[n.id], name = n.id.split("/").pop();
    const g = el("g", {class: n.bad ? "node bad" : "node", tabindex: 0, "data-id": n.id});
    g.append(el("title", {}, n.id), el("rect", {x: p.x, y: p.y, width: 200, height: 30, rx: 7}),
      el("text", {x: p.x + 12, y: p.y + 20}, name.length > 26 ? name.slice(0, 25) + "…" : name));
    const trace = on => {
      const near = new Set([n.id]);
      lines.forEach(l => {
        const hit = l.dataset.a === n.id || l.dataset.b === n.id;
        if (hit) near.add(l.dataset.a).add(l.dataset.b);
        l.classList.toggle("hot", on && hit);
      });
      boxes.forEach(o => o.classList.toggle("dim", on && !near.has(o.dataset.id)));
    };
    g.onmouseenter = g.onfocus = () => trace(true);
    g.onmouseleave = g.onblur = () => trace(false);
    g.onclick = () => selectFile(n.id);
    g.onkeydown = e => { if (e.key === "Enter") g.onclick(); };
    return g;
  });
  $("map").replaceChildren(...lines, ...boxes);
}

async function run() {
  $("go").disabled = true;
  $("bar").classList.add("scanning");
  $("status").textContent = "Scanning...";
  $("list").replaceChildren();
  $("map").replaceChildren();
  $("stats").replaceChildren();
  $("tree").replaceChildren();
  tab("list");
  try {
    const res = await fetch("/api/scan", {method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({path: $("path").value, mode: $("mode").value})});
    const data = await res.json();
    if (!res.ok) throw new Error(data.error);
    findings = data.findings;
    root = $("path").value.trim().replace(/^"|"$/g, "");
    stats();
    show(findings);
    draw(data.graph);
    tree(data.files);
    $("status").textContent = findings.length
      ? findings.length + (findings.length === 1 ? " finding" : " findings")
      : "No rule matched. That doesn't prove it's safe.";
  } catch (e) {
    $("status").textContent = e.message || "Scan failed. Check the terminal running app.py.";
  }
  $("go").disabled = false;
  $("bar").classList.remove("scanning");
}
$("go").onclick = run;
$("path").onkeydown = e => { if (e.key === "Enter" && !$("go").disabled) run(); };$("tab-list").onclick = () => tab("list");
$("tab-graph").onclick = () => tab("graph");
