/* Copyright (c) 2006-2027 sqlmap developers (https://sqlmap.org) */

"use strict";

// NOTE: everything coming from the server can be controlled by the (potentially hostile) target. Hence, content
// is always added as a text node (see h()). Never use innerHTML or similar in here

const $ = id => document.getElementById(id);

const S = {
  token: null, groups: [], history: [], version: "", flaws: [],
  view: null,          // id of the opened workspace (null for the new scan, TARGETS for the list of all targets)
  tab: "findings", state: { workspaces: [] }, active: null,
  text: "", parsed: null, done: "", error: "", params: new Set(), manual: {}, overview: true, depth: 0,
  db: null, table: null, open: {}, filter: "", columns: {}, where: {}, page: 0,
  job: null, follow: true, lines: [], sql: "", os: "", file: "", busy: {}, finished: "",
  cache: {}, tampers: [], sort: {}, find: {}, files: {}, hashes: {}, opened: {}, progress: {}, needle: "", problems: false, pane: "", technique: {}, host: "", kept: null, wide: {}, seen: {}, fails: 0, fresh: true, recall: "", onlyBad: false, order: "Last scan", recalled: "", steps: {}, lookup: "", looks: new Set(["sql"]),
};

function h(tag, props, ...children) {
  const el = document.createElement(tag);
  for (const [key, value] of Object.entries(props || {})) {
    if (value === null || value === undefined || value === false) continue;
    if (key.startsWith("on")) el.addEventListener(key.slice(2), value);
    else if (key === "value" || key === "checked" || key === "disabled") el[key] = value;
    else el.setAttribute(key, value === true ? "" : value);
  }
  for (const child of children.flat(Infinity))
    if (child !== null && child !== undefined && child !== false) el.append(child instanceof Node ? child : String(child));
  return el;
}

// Outlines on a 24x24 grid
const ICONS = {
  logo: "M6 6l6 6-6 6M13.5 18h6",
  history: "M4 5v4.5h4.5M4.4 9.5A8.3 8.3 0 1 1 3.7 13M12 8v4.5l3 2",
  data: "M4 6c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3zM4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3",
  table: "M3 5h18v14H3zM3 10h18M9 10v9",
  key: "M8 11a4 4 0 1 0 0 8 4 4 0 0 0 0-8zM11 12l9-9M16 7l3 3",
  sql: "M8 7l-5 5 5 5M16 7l5 5-5 5M13.5 5l-3 14",
  file: "M6 3h8l5 5v13H6zM14 3v5h5M9 13h7M9 17h7",
  terminal: "M3 4h18v16H3zM7 9l3 3-3 3M12 15h5",
  proof: "M12 3l8 3v6c0 4.5-3.2 7.8-8 9-4.8-1.2-8-4.5-8-9V6zM8.5 12l2.5 2.5 4.5-5",
  alert: "M12 3l8 3v6c0 4.5-3.2 7.8-8 9-4.8-1.2-8-4.5-8-9V6zM12 8v5M12 16v.5",
  search: "M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM16 16l5 5",
  download: "M12 4v11M7 11l5 5 5-5M4 20h16",
  check: "M5 12.5l4.5 4.5L19 7",
  clear: "M6 6l12 12M18 6L6 18",
  stop: "M7 7h10v10H7z",
  again: "M19.5 12a7.5 7.5 0 1 1-2.2-5.3L19.5 9M19.5 4v5h-5",
  play: "M8 5l11 7-11 7z",
  plus: "M12 5v14M5 12h14",
  bug: "M8 9a4 4 0 0 1 8 0v6a4 4 0 0 1-8 0zM8 12H3.5M20.5 12H16M8 9L4.5 6.5M16 9l3.5-2.5M8 15l-3.5 3M16 15l3.5 3M12 11v8",
  braces: "M9 4c-3 0-3 1.5-3 4s-.5 4-2.5 4c2 0 2.5 1.5 2.5 4s0 4 3 4M15 4c3 0 3 1.5 3 4s.5 4 2.5 4c-2 0-2.5 1.5-2.5 4s0 4-3 4",
  tree: "M9 3h6v5H9zM3 16h6v5H3zM15 16h6v5h-6zM12 8v4M6 16v-4h12v4",
  graph: "M12 3l8 4.5v9L12 21l-8-4.5v-9zM12 3L4 16.5h16z",
  layout: "M4 4h16v5H4zM4 13h7v7H4zM15 13h5v7h-5z",
  globe: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM3 12h18M12 3c3 3 3.5 6 3.5 9s-.5 6-3.5 9c-3-3-3.5-6-3.5-9s.5-6 3.5-9z",
  server: "M4 4h16v7H4zM4 13h16v7H4zM7.5 7.5h.5M7.5 16.5h.5M12 7.5h5M12 16.5h5",
  user: "M12 4a4 4 0 1 0 0 8 4 4 0 0 0 0-8zM4.5 20.5c.8-4 3.7-6 7.5-6s6.7 2 7.5 6",
  bolt: "M13 3L5 13.5h6L10 21l9-11h-6.5z",
  layers: "M12 3l9 5-9 5-9-5zM3 12.5l9 5 9-5M3 16.5l9 5 9-5",
  flame: "M12 3c1 3.5 5.5 5.5 5.5 11a5.5 5.5 0 0 1-11 0c0-2 1-3.5 2-4.5 0 2 .8 3 2 3 .5-3-.5-6 1.5-9.5z",
  speed: "M4 17a8.5 8.5 0 1 1 16 0M12 14.5l4-5M12 14v1",
  list: "M9 6h11M9 12h11M9 18h11M4.5 6h.5M4.5 12h.5M4.5 18h.5",
  gear: "M4 7h9M17 7h3M4 17h3M11 17h9M15 5v4M9 15v4",
  cookie: "M20.5 12.5A8.5 8.5 0 1 1 11.5 3.5c0 2.5 1.5 4 3.5 4 0 3 2 5 5.5 5zM9 9.5v.5M8 14.5v.5M13 15.5v.5",
  lock: "M6 11h12v9H6zM8.5 11V8a3.5 3.5 0 0 1 7 0v3M12 14.5v2",
  clock: "M12 3.5a8.5 8.5 0 1 0 0 17 8.5 8.5 0 0 0 0-17zM12 7.5V12l3 2.5",
  arrow: "M4 12h15M13.5 6.5L19 12l-5.5 5.5",
  edit: "M4 20l1-4.5L16 4.5l3.5 3.5L8.5 19z",
  copy: "M8 8h12v12H8zM16 8V4H4v12h4",
  eye: "M2.5 12C5 7.5 8.5 5.5 12 5.5s7 2 9.5 6.5c-2.5 4.5-6 6.5-9.5 6.5S5 16.5 2.5 12zM12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6z",
  chip: "M7 7h10v10H7zM10 3v4M14 3v4M10 17v4M14 17v4M3 10h4M3 14h4M17 10h4M17 14h4",
  sun: "M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8zM12 2v2.5M12 19.5V22M2 12h2.5M19.5 12H22M5 5l1.7 1.7M17.3 17.3L19 19M19 5l-1.7 1.7M6.7 17.3L5 19",
  moon: "M20 14.5A8.5 8.5 0 0 1 9.5 4a8.5 8.5 0 1 0 10.5 10.5z",
};

function icon(name, size = 16) {
  const el = document.createElementNS("http://www.w3.org/2000/svg", "svg"), path = document.createElementNS("http://www.w3.org/2000/svg", "path");
  for (const [key, value] of Object.entries({ viewBox: "0 0 24 24", width: size, height: size, class: "icon", "aria-hidden": "true" })) el.setAttribute(key, value);
  path.setAttribute("d", ICONS[name]);
  el.append(path);
  return el;
}

// Marks the parts of an SQL statement
const SQL_REGEX = /(--[^\n]*|\/\*[\s\S]*?\*\/)|('(?:[^'\\]|\\.)*'?|"(?:[^"\\]|\\.)*"?)|(\b0x[\da-f]+\b|\b\d+(?:\.\d+)?\b)|\b(select|from|where|and|or|not|union|all|null|order|group|by|having|limit|offset|case|when|then|else|end|as|in|is|like|between|exists|distinct|join|left|right|inner|on|insert|into|update|delete|set|values|create|drop|alter|table|waitfor|delay|exec|using|collate|rlike|elt|convert|concat|cast|count|sleep|benchmark|chr|char|ascii|substr|substring|mid|length|if|ifnull|coalesce|pg_sleep|md5|gtid_subset|extractvalue|updatexml)\b/gi;

function sql(text) {
  const out = [];
  let last = 0;
  for (const match of text.matchAll(SQL_REGEX)) {
    out.push(text.slice(last, match.index), h("span", { class: match[1] ? "sql-comment" : match[2] ? "sql-text" : match[3] ? "sql-number" : "sql-word" }, match[0]));
    last = match.index + match[0].length;
  }
  return [...out, text.slice(last)];
}

// Note: quote at the start of the payload closes the string of the original statement
function markSql(text) {
  const [prefix] = /^['")\s;]*/.exec(text);
  return h("mark", {}, prefix, sql(text.slice(prefix.length)));
}

const DBMS_BADGES = [[/mariadb/i, "Ma", "mariadb"], [/mysql/i, "My", "mysql"], [/postgres/i, "Pg", "pgsql"], [/microsoft sql/i, "MS", "mssql"], [/oracle/i, "Or", "oracle"], [/sqlite/i, "Li", "sqlite"], [/db2/i, "D2", "db2"], [/clickhouse/i, "Ch", "clickhouse"]];

function dbmsBadge(name) {
  const [, label, type] = DBMS_BADGES.find(_ => _[0].test(name || "")) || [null, (name || "DB").slice(0, 2), "other"];
  return h("span", { class: "dbms " + type, "aria-hidden": "true" }, label);
}

// Renders Markdown made by the switch '--proof' (NOTE: same subset as in renderMarkdown() of ui.py)
function markdown(text) {
  const out = [], lines = text.split("\n");
  const inline = value => {
    const parts = value.split(/(?<!`)(`+)(?!`)(.+?)(?<!`)\1(?!`)/), retVal = [];     // text, ticks, code, text...
    parts.forEach((part, i) => {
      if (i % 3 === 0) part.split(/\*\*(.+?)\*\*/).forEach((_, j) => _ && retVal.push(j % 2 ? h("b", { class: { PROVEN: "clean", "NOT PROVEN": "injectable" }[_] }, _) : _));
      else if (i % 3 === 2) retVal.push(h("code", {}, part.trim()));
    });
    return retVal;
  };
  const take = prefix => { const retVal = []; while (lines.length && lines[0].startsWith(prefix)) retVal.push(lines.shift()); return retVal; };

  while (lines.length) {
    const fence = /^(`{3,})\w*$/.exec(lines[0]), heading = /^(#{1,4}) (.+)/.exec(lines[0]);
    if (fence) {
      const block = [];
      lines.shift();
      while (lines.length && lines[0] !== fence[1]) block.push(lines.shift());
      lines.shift();
      out.push(h("pre", {}, block.join("\n")));
    } else if (heading) {
      lines.shift();
      if (heading[1].length > 1) out.push(h("h" + heading[1].length, {}, inline(heading[2])));     // title is already in the header
    } else if (lines[0].startsWith("- ")) out.push(h("ul", {}, take("- ").map(_ => h("li", {}, inline(_.slice(2))))));
    else if (lines[0].startsWith("| ")) {
      const rows = take("| ").map(_ => _.split(/(?<!\\)\|/).slice(1, -1).map(cell => cell.trim().replaceAll("\\|", "|")));
      const row = (tag, cells) => h("tr", {}, cells.map(_ => h(tag, { class: { PASS: "clean", FAIL: "injectable" }[_] }, inline(_))));
      out.push(h("div", { class: "scroll" }, h("table", {}, row("th", rows[0]), rows.slice(2).map(_ => row("td", _)))));
    } else {
      const line = lines.shift();
      if (line) out.push(h("p", {}, inline(line)));
    }
  }
  return out;
}

// Redraws the element only when something changed, while keeping the focus (along with the caret) and the scroll position
function paint(el, key, draw) {
  key = JSON.stringify(key);
  if (!el || el._key === key) return;
  el._key = key;
  const active = el.contains(document.activeElement) && document.activeElement !== el ? document.activeElement : null, caret = active && "selectionStart" in active ? [active.selectionStart, active.selectionEnd] : null;
  const same = _ => _.tagName + "\0" + (_.id || _.getAttribute("aria-label") || _.textContent), all = () => [...el.querySelectorAll("button, input, select, textarea, a, summary")], at = active ? all().indexOf(active) : -1;
  const scrolled = [...el.querySelectorAll(".targets, .previous")].map(_ => [_.className, _.scrollTop]);
  el.replaceChildren(...[draw()].flat(Infinity).filter(_ => _));
  for (const [name, top] of scrolled) { const list = el.getElementsByClassName(name)[0]; if (list) list.scrollTop = top; }
  if (active) {
    const list = all(), next = list[at] && same(list[at]) === same(active) ? list[at] : list.find(_ => same(_) === same(active)) || (active.tagName === "BUTTON" ? list[at] : null);
    if (next) { next.focus({ preventScroll: true }); if (caret && caret[0] !== null && "setSelectionRange" in next) try { next.setSelectionRange(...caret); } catch (ex) { /* not a text field */ } }
  }
}

async function api(path, body) {
  let response;
  try {
    response = await fetch("/api/" + path, { method: "POST", headers: { "Content-Type": "application/json", "X-Token": S.token || "" }, body: JSON.stringify(body || {}) });
  } catch (ex) {
    const error = new Error("sqlmap is not running anymore. Start it again with --gui");
    error.offline = true;
    throw error;
  }
  const result = await response.json();
  if (!response.ok) { const error = new Error(result.error); error.status = response.status; throw error; }
  return result;
}

let toastTimer;
function toast(message) {
  $("toast").textContent = message;
  $("toast").classList.add("on");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => $("toast").classList.remove("on"), 3500);
}

const guard = action => async (...args) => { try { return await action(...args); } catch (ex) { toast(ex.message); } };

// The same, but ignores impatient (double) clicks
const once = action => { let pending = false; return guard(async (...args) => { if (pending) return; pending = true; try { return await action(...args); } finally { pending = false; } }); };

async function copy(text, what) {
  try { await navigator.clipboard.writeText(text); toast((what || "Text") + " copied"); } catch (ex) { toast("Unable to access the clipboard"); }
}

function save(name, text, type) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  h("a", { href: url, download: name }).click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

// Asks before something that can't be taken back
function ask(title, text, action) {
  return new Promise(done => {
    const box = h("dialog", { class: "ask", "aria-label": title, onclose: () => { box.remove(); done(box.returnValue === "yes"); } }, h("h2", {}, title), h("p", {}, text),
      h("div", { class: "row" }, h("button", { onclick: () => box.close("") }, "Cancel"), h("button", { class: "primary", onclick: () => box.close("yes") }, action)));
    document.body.append(box);
    box.showModal();
  });
}

// Shows something over the page (Note: draw gets the function which draws it again, e.g. for the next row)
function popup(label, draw) {
  const box = h("dialog", { class: "ask popup", "aria-label": label, onclose: () => box.remove(), onclick: e => { if (e.target === box) box.close(); } });
  const redraw = () => box.replaceChildren(...[draw(redraw), h("button", { class: "plain close", title: "Close", "aria-label": "Close", onclick: () => box.close() }, icon("clear"))].flat(Infinity).filter(_ => _));
  redraw();
  document.body.append(box);
  box.showModal();
  return box;
}

function debounce(action, delay) {
  let timer;
  return (...args) => { clearTimeout(timer); timer = setTimeout(() => action(...args), delay); };
}

const plural = (n, word) => n.toLocaleString() + " " + word + (n === 1 ? "" : "s");
const seconds = n => n === null || n === undefined ? "" : n < 60 ? Math.round(n) + "s" : Math.floor(n / 60) + "m " + Math.round(n % 60) + "s";
const slug = name => name.replace(/[^\w.-]+/g, "_");
const dbLabel = name => name || "(current database)";

const same = (one, other) => one.url === other.url && (one.data || null) === (other.data || null);
const stamp = (time, options) => new Date(time * 1000).toLocaleString("en-GB", options);

// Exact time (Note: findings get reported, hence "3 days ago" is not enough)
const when = time => time ? stamp(time, { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" }) : "";

function day(time) {
  const text = _ => stamp(_, { day: "numeric", month: "short", year: "numeric" }), now = Date.now() / 1000;
  return text(time) === text(now) ? "Today" : text(time) === text(now - 86400) ? "Yesterday" : stamp(time, { weekday: "short", day: "numeric", month: "short", year: "numeric" });
}

function ago(time) {
  const delta = Date.now() / 1000 - time;
  for (const [size, unit] of [[86400, "day"], [3600, "hour"], [60, "minute"]])
    if (delta >= size) return plural(Math.floor(delta / size), unit) + " ago";
  return "just now";
}

// Scan always starts with its findings (NOTE: some other tab could be left opened)
async function launch(path, body, tab) {
  const { id } = await api(path, body);
  S.tab = tab || "findings";
  show(id);
}

/* ------------------------------------------------------------ known targets */

const TARGETS = "targets";
const opened = () => S.view !== null && S.view !== TARGETS;

// Takes over a target from before (NOTE: what is already known about it is reused by sqlmap itself)
function recall(item) {
  const manual = item.data ? { data: item.data } : {};
  if (item.method !== (item.data ? "POST" : "GET")) manual.method = item.method;
  return manual;
}

// Shows the stored result, exactly as it was. Nothing gets sent to the target
const savedOf = item => (item.scans || []).find(_ => _.engines.length) || (item.scans || [])[0];
const openedOf = item => S.state.workspaces.find(_ => (item.scans || []).some(x => x.id === _.id)) || S.state.workspaces.find(_ => same(_, item));
const reopen = once(id => launch("open", { id }));
const pickUp = item => { const shown = openedOf(item), saved = savedOf(item); if (shown) { S.tab = "findings"; show(shown.id); } else if (saved) reopen(saved.id); else reuse(item); };

// What has happened with the finding since
const fate = _ => !_.vulnerable ? "" : _.fixed || _.missed ? "not found on " + when(Math.max(_.fixed || 0, _.missed || 0)) : "";

function reuse(item) {
  fill(item.url, recall(item), item.looks);
  S.recalled = item.url;
  drawTop();
}

// Kinds of flaws other than SQL injection
const engines = () => S.flaws.map(_ => _.engine).filter(_ => _ !== "sql");
const flawOf = engine => S.flaws.find(_ => _.engine === engine) || { engine, label: engine, name: engine, about: "" };

// Tells if there is any sense in looking for the given kind of flaw
function fits(engine, options) {
  const request = [options.url, options.data, options.cookie, options.headers].join("\n");
  return options.direct ? engine === "sql" : options.requestFile || IMPORTS.some(_ => options[_]) ? true : engine === "xxe" ? /^\s*</.test(options.data || "") : engine === "jwt" ? /\beyJ[\w-]+\.eyJ/.test(request) : engine === "graphql" ? /graphql|\bgql\b/i.test(options.url || "") || /^\s*\{\s*"(query|operationName)"/.test(options.data || "") : true;
}

const UNFIT = { xxe: "Needs an XML body", jwt: "There is no JSON Web Token in the request", graphql: "Doesn't look like a GraphQL API" };

// What is known about the host from before
function showKnown(url) {
  const page = _ => (_ || "").replace(/[?#].*$/, ""), near = S.history.filter(_ => hostOf(_.url) && hostOf(_.url) === hostOf(url || ""));
  const item = near.find(_ => page(_.url) === page(url)), other = !item && near.find(_ => _.vulnerable);
  if (other) return h("div", { class: "row nowrap small known-host" }, h("span", { class: "state bad" }, icon("bug", 14)), h("span", { class: "grow" }, (other.flaw || "SQL injection") + " was already found at this host, in " + (page(other.url).replace(/^\w+:\/\/[^/]+/, "") || "/") + " (" + ago(other.time) + (other.dbms ? ", " + other.dbms : "") + ")."));
  return item && h("div", { class: "row nowrap small known-host" }, h("span", { class: "state " + (item.vulnerable ? "bad" : "") }, icon(item.vulnerable ? "bug" : "history", 14)),
    h("span", { class: "grow" }, item.vulnerable ? (item.flaw || "SQL injection") + " was already found in this page (" + ago(item.time) + (item.dbms ? ", " + item.dbms : "") + (!(item.looks || ["sql"]).includes("sql") ? ")." : ") and gets reused.") : "This page was already scanned (" + ago(item.time) + "). " + outcomeOf(item) + ".", hostOf(S.recalled) === hostOf(url) && " Cookies and headers are not kept."), item.vulnerable && (item.looks || ["sql"]).includes("sql") && toggle("flushSession", "Start from scratch"), savedOf(item) && h("button", { title: "Shows the stored result. Nothing gets sent to the target", onclick: () => pickUp(item) }, "Open the result"));
}

function targetsView() {
  return h("div", { class: "pane" }, h("div", { class: "page" }, h("div", { class: "row head" }, h("div", { class: "grow" }, h("h1", {}, "Previous targets"), h("p", { class: "muted" }, "Results are kept, so they can be opened and reported at any time, without sending anything to the target.")),
    h("input", { type: "text", class: "find", placeholder: "Filter", "aria-label": "Filter targets", value: S.recall, oninput: e => { S.recall = e.target.value; updateTargets(); } }),
    h("label", { class: "check" }, h("input", { type: "checkbox", checked: S.onlyBad, onchange: e => { S.onlyBad = e.target.checked; updateTargets(); } }), "Only vulnerable"), h("span", { id: "bulk" })), h("div", { class: "card", id: "known" })));
}

// Tells the kinds of flaws apart at a glance: the icon and the tag say what was found, while the color of the icon says how bad it is
const FLAW_ICONS = { sql: "data", nosql: "braces", graphql: "graph", ldap: "tree", xpath: "sql", ssti: "layout", xxe: "file", xslt: "layers", hql: "table", sparql: "globe", odata: "list", orm: "list", jwt: "key" };
const enginesOf = _ => !_.vulnerable ? [] : _.engines && _.engines.length ? _.engines : S.flaws.filter(x => x.name === (_.flaw || "SQL injection") || (_.flaw || "").startsWith(x.label + " ")).map(x => x.engine);
const flawNames = _ => enginesOf(_).map(x => flawOf(x).name).join(", ") || _.flaw || "Vulnerable";
const flawIcon = _ => enginesOf(_).length === 1 ? FLAW_ICONS[enginesOf(_)[0]] : "bug";
const flawTags = _ => { const all = enginesOf(_); return [...all.slice(0, 2).map(x => h("span", { class: "tag " + x, title: flawOf(x).name }, flawOf(x).label)), all.length > 2 && h("span", { class: "tag", title: flawNames(_) }, "+" + (all.length - 2))]; };
const ratingOf = _ => (_.severity || {}).rating || _.severity || "High";

const reportOn = once(async ids => {
  S.reporting = true; updateTargets();                                        // Note: takes a while in case of hundreds of them
  let result;
  try { result = await api("assessment", { ids }); } finally { S.reporting = false; updateTargets(); }
  const { content, failed } = result;
  save("sqlmap-assessment-" + today() + ".html", content, "text/html");
  if (failed) toast(plural(failed, "saved scan") + " can't be read anymore, so the report is without " + (failed === 1 ? "it" : "them"));
});

// Note: result from before stays stored, hence there is nothing to lose with a start from scratch
const again = once(async _ => {
  if (savedOf(_)) await launch("open", { id: savedOf(_).id });
  for (let i = 0; savedOf(_) && !S.active && i < 100; i++) await new Promise(done => setTimeout(done, 50));
  const stored = savedOf(_) && S.active && !S.active.multiple && S.active.options;      // Note: with cookies, headers and everything else that was used back then
  await launch("scan", { options: Object.assign({ url: _.url }, OVERVIEW, recall(_), stored || {}, stored && _.vulnerable ? { flushSession: true } : {}), looks: _.looks });
});

const forgetTarget = guard(async _ => {
  if (!await ask("Forget " + _.url + "?", "Its stored results" + (_.vulnerable ? ", including the finding," : "") + " get deleted. What sqlmap has written into its output folder (e.g. dumped tables) stays there.", "Forget")) return;
  for (const shown of S.state.workspaces.filter(x => (_.scans || []).some(y => y.id === x.id))) await api(shown.id + "/close");
  await api("forget", { url: _.url, data: _.data, method: _.method });
  S.fresh = true;
  await poll();
  updateTargets();
});

const OUTCOMES = { clean: "Nothing found", stopped: "Stopped before the end", failed: "Couldn't be tested", inconclusive: "Inconclusive, so don't rely on it" };
const outcomeOf = _ => _.vulnerable ? "" : OUTCOMES[((_.scans || [])[0] || {}).state] || "Nothing found";
const wantedBy = text => { const words = text.toLowerCase().split(/\s+/).filter(_ => _); return (..._) => words.every(word => _.join(" ").toLowerCase().includes(word)); };
const shorten = (text, size) => text.length > size ? text.slice(0, size) + "\u2026" : text;
const ORDERS = { "Last scan": (a, b) => b.time - a.time, Severity: (a, b) => (b.vulnerable - a.vulnerable) || ((b.severity || {}).score || 0) - ((a.severity || {}).score || 0) || b.time - a.time, Target: (a, b) => a.url.localeCompare(b.url) };

function targetRow(_) {
  const outcome = x => x.engines.map(y => flawOf(y).label).join(", ") || OUTCOMES[x.state].toLowerCase(), state = ((_.scans || [])[0] || {}).state, doubt = !_.vulnerable && ["stopped", "failed", "inconclusive"].includes(state);
  return h("tr", {}, h("td", {}, h("span", { class: "state " + (_.vulnerable ? "bad " + ratingOf(_) : ""), title: _.vulnerable ? flawNames(_) : outcomeOf(_) }, icon(_.vulnerable ? flawIcon(_) : { clean: "check", stopped: "stop", failed: "clear", inconclusive: "alert" }[state] || "globe", 14))),
    h("td", {}, h("div", { class: "mono ellipsis", title: _.url }, h("b", { class: "verb method " + _.method.toLowerCase() }, _.method), _.url),
      _.vulnerable && h("div", { class: "facts small muted" }, flawTags(_), h("span", {}, "Found" + (_.found ? " on " + when(_.found) : "")), fate(_) && h("b", { class: _.fixed ? "clean" : "failed" }, fate(_)), _.dbms && h("span", {}, _.dbms), _.dumps > 0 && h("span", {}, plural(_.dumps, "dumped table"))),
      !_.vulnerable && h("div", { class: "facts small" }, h("span", { class: doubt ? "failed" : "muted" }, outcomeOf(_))),
      _.data && h("div", { class: "mono small muted ellipsis", title: shorten(_.data, 2000) }, shorten(_.data, 300))),
    h("td", {}, _.severity && h("span", { class: "severity " + _.severity.rating, title: _.severity.rating }, _.severity.score)),
    h("td", { class: "muted", title: when(_.time) }, (_.scans || []).length > 1 ? h("select", { "aria-label": "Scans of " + _.url, title: "Opens the result of any of the previous scans", onchange: e => reopen(e.target.value) }, h("option", { value: "", disabled: true, selected: true }, ago(_.time) + " (" + _.scans.length + ")"), _.scans.map(x => h("option", { value: x.id }, when(x.time) + ": " + outcome(x)))) : ago(_.time)),
    h("td", {}, h("div", { class: "row nowrap" }, h("button", { class: "quiet", title: "Change the options and scan it again", "aria-label": "Edit " + _.url, onclick: () => reuse(_) }, icon("edit")), h("button", { class: "quiet", title: "Scan it again. The previous results stay", "aria-label": "Scan again " + _.url, onclick: () => again(_) }, icon("again")),
      h("button", { class: "quiet", title: "Forget this target, along with its stored results", "aria-label": "Forget " + _.url, onclick: () => forgetTarget(_) }, icon("clear")), savedOf(_) ? h("button", { title: "Shows the stored result. Nothing gets sent to the target", onclick: () => pickUp(_) }, "Open") : h("button", { title: "Its result was not stored (e.g. scanned from the command line), but what is known gets reused", onclick: () => again(_) }, "Continue"))));
}

const MAX_ROWS = 200;

function updateTargets() {
  const items = S.history.filter(_ => (!S.onlyBad || _.vulnerable) && wantedBy(S.recall)(_.url, _.data, _.dbms, _.flaw, outcomeOf(_))).sort(ORDERS[S.order]), ids = [...new Set(items.filter(savedOf).map(_ => savedOf(_).id))];
  paint($("bulk"), [ids, S.reporting], () => ids.length > 0 && h("button", { disabled: S.reporting, title: "One HTML file about everything in the list below, the worst findings first. Use the filter to leave something out", onclick: () => reportOn(ids) }, icon("download"), S.reporting ? "Preparing\u2026" : "Report on " + (items.length === 1 ? "it" : "all " + items.length)));
  paint($("known"), [items, S.history.length, S.allRows, S.order], () => !items.length ? h("p", { class: "empty muted" }, S.history.length ? "Nothing matches that." : "No targets yet. They will show up in here after the first scan.")
    : [h("table", { class: "known" }, h("thead", {}, h("tr", {}, ["", "Target", "Severity", "Last scan", ""].map(_ => h("th", { "aria-sort": S.order === _ ? _ === "Target" ? "ascending" : "descending" : null }, _ && h("button", { class: "plain sort" + (S.order === _ ? " on" : ""), title: "Sort by this", onclick: () => { S.order = _; updateTargets(); } }, _))))), h("tbody", {}, items.slice(0, S.allRows ? items.length : MAX_ROWS).map(targetRow))),
      items.length > MAX_ROWS && !S.allRows && h("div", { class: "more" }, h("button", { onclick: () => { S.allRows = true; updateTargets(); } }, "Show the other " + (items.length - MAX_ROWS)))]);
}

/* ---------------------------------------------------------------- new scan */

const DEPTHS = [
  ["Quick", {}, "The usual payloads against the URL and body parameters. Finds most of what is there."],
  ["Deep", { level: 3, risk: 2 }, "Also tests cookies, User-Agent and Referer, using many more payloads. Expect several times more requests."],
  ["Everything", { level: 5, risk: 3 }, "Every payload there is. Careful: OR-based payloads can change many rows if the vulnerable query is an UPDATE or DELETE."],
];
const OVERVIEW = { getBanner: true, getCurrentUser: true, getCurrentDb: true, isDba: true, getDbs: true };

// Options describing the request itself (NOTE: must never end up at some other target)
const REQUEST = ["data", "method", "cookie", "headers", "agent", "referer", "host", "authType", "authCred", "authFile", "testParameter", "forceSSL", "requestFile", "bulkFile", "logFile", "openApiFile", "googleDork", "scope"];
const CREDENTIALS = ["cookie", "headers", "authType", "authCred", "authFile"];
const hostOf = url => { try { return new URL(url).host; } catch (ex) { return ""; } };

function forget() {
  for (const dest of REQUEST) delete S.manual[dest];
  S.params.clear(); S.host = ""; S.kept = S.file = null; delete S.manual.scope;
}

function currentOptions() {
  const options = Object.assign({}, S.parsed ? S.parsed.options : {}, DEPTHS[S.depth][1], S.overview ? OVERVIEW : {}, S.manual);
  if (S.params.size && !S.manual.testParameter) options.testParameter = [...S.params].join(",");
  if (options.direct) for (const dest of REQUEST) delete options[dest];                        // there is no HTTP request in such case
  for (const dest of Object.keys(options)) if (options[dest] === null) delete options[dest];     // turned off (see setOption())
  return options;
}

function setOption(dest, value) {
  if (value === "" || value === false || value === null) {
    delete S.manual[dest];
    if (S.parsed) delete S.parsed.options[dest];
    if (currentOptions()[dest] !== undefined) S.manual[dest] = null;       // part of a preset (e.g. "Deep"), hence has to be explicitly turned off
  } else S.manual[dest] = value;
  if (CREDENTIALS.includes(dest)) S.host = S.parsed ? hostOf(S.parsed.url) : "";
  refreshComposer();
  if (dest === "data" || dest === "method") parse();
}

const refreshCommand = debounce(guard(async () => {
  const looks = [...S.looks], { command } = await api("command", { options: Object.assign(currentOptions(), looks[0] === "sql" ? {} : { [looks[0]]: true }) });
  const others = [...S.looks].slice(1).map(_ => "--" + _);
  if ($("command")) $("command").replaceChildren(...(command.match(/(?:'[^']*'|"[^"]*"|[^\s'"]|['"])+/g) || []).reduce((all, _) => { if (_.startsWith("-") || !all.length) all.push(_); else all[all.length - 1] += " " + _; return all; }, []).flatMap((_, i) => [i ? " " : "", h("span", { class: _.includes("\n") ? "long" : null }, _)]), others.length ? h("span", { class: "muted" }, "  # and again with " + others.join(", ")) : "");
}), 120);

const parseNow = async pasted => {
  const text = S.text;
  let parsed = null, error = "";
  if (text.trim()) {
    try { parsed = await api("parse", { text, options: S.manual }); } catch (ex) { error = ex.message; }
  }
  if (text !== S.text) return;
  // Note: otherwise options of the previously pasted command (e.g. --dump) would silently be used for some other target
  if (pasted === true && parsed && S.kept && S.kept.options && (parsed.kind !== "url" || hostOf(parsed.url) !== S.host)) {
    reset(text);
    if ($("fields")) $("fields")._key = null;
    return parseNow(true);
  }
  // Pasted request is spread over the fields, so that any part of it can be changed (NOTE: nothing of the previous one is kept)
  if (pasted === true && parsed && ["curl", "request", "command", "config"].includes(parsed.kind) && parsed.options.url) {
    const { url, ...rest } = parsed.options, kind = kindOf(parsed);
    forget();
    S.text = url; Object.assign(S.manual, rest); S.pane = rest.data ? "body" : "parameters"; S.host = hostOf(parsed.url); S.kept = { local: parsed.local, ignored: parsed.ignored, options: ["command", "config"].includes(parsed.kind) };
    if ($("paste")) { $("paste").value = url; grow($("paste")); }
    if ($("fields")) $("fields")._key = null;
    toast("Filled in from the pasted " + kind);
    return parseNow();
  }
  if (parsed && parsed.hosts) return imported(parsed);
  if (parsed && IMPORTS.some(_ => S.manual[_])) forget();
  if (pasted === true && parsed && foreign(parsed)) {
    const old = S.host;
    forget();
    $("fields")._key = null;
    toast("Cookies, headers and body of " + old + " were left out");
    return parseNow();
  }
  S.parsed = parsed; S.error = error; S.done = text;
  const chosen = String(S.manual.testParameter || (parsed && parsed.options.testParameter) || "").split(",").map(_ => _.trim()).filter(_ => _);
  if (parsed && chosen.length && chosen.every(name => parsed.parameters.some(_ => _.name === name))) { S.params = new Set(chosen); delete S.manual.testParameter; delete parsed.options.testParameter; }
  for (const name of [...S.params]) if (!parsed || !parsed.parameters.some(_ => _.name === name)) S.params.delete(name);
  refreshComposer();
};
const parse = debounce(parseNow, 220);

/* Files having many requests (e.g. recorded by the browser). There are always some for the third parties, hence hosts have to be picked */

const IMPORTS = ["bulkFile", "logFile", "openApiFile"], FILES = {};

function imported(file) {
  forget();
  S.text = S.done = S.error = S.recalled = ""; S.parsed = null; S.pane = "parameters";
  Object.assign(S.manual, file.options);
  FILES[Object.values(file.options)[0]] = file;
  S.file = Object.assign(file, { skipped: new Set(), chosen: new Set([(file.requests.find(_ => _.testable) || file.requests[0]).host]) });
  if ($("paste")) { $("paste").value = ""; grow($("paste")); }
  if ($("fields")) $("fields")._key = null;
  pickHost();
}

function pickHost(name) {
  const { chosen, hosts } = S.file;
  if (name) chosen.has(name) && chosen.size > 1 ? chosen.delete(name) : chosen.add(name);
  S.manual.scope = hosts.filter(_ => chosen.has(_.name)).map(_ => _.scope).join("|");
  if (S.file.skipped.size) S.manual.scope = "(?!" + [...S.file.skipped].join("|") + ")(?:" + S.manual.scope + ")";
  refreshComposer();
}

const wantedRequests = ({ requests, chosen, skipped }) => requests.filter(_ => chosen.has(_.host) && !skipped.has(_.regex));
const risky = _ => !["GET", "HEAD", "OPTIONS"].includes(_.method) || /log-?_?out|sign-?_?out|delete|remove|unsubscribe|cancel/i.test(_.url);

// NOTE: requests are told apart only by the URL
function skip(requests, skipped) {
  const before = [...S.file.skipped];
  for (const _ of requests) S.file.skipped[skipped ? "add" : "delete"](_.regex);
  if (!wantedRequests(S.file).length) { S.file.skipped = new Set(before); $("fields")._key = null; toast("Nothing would be left to test"); }
  pickHost();
}

const openFile = guard(async file => {
  if (!file) return;
  if (S.view !== null) show(null);
  let text = await file.text();
  try {                                                                                        // answers can be huge, while only the requests are needed
    const har = JSON.parse(text);
    if (har.log && har.log.entries) text = JSON.stringify({ log: { entries: har.log.entries.map(_ => ({ request: _.request })) } });
  } catch (ex) { /* not a HAR */ }
  if (!text.trim()) throw new Error("The file is empty");
  S.text = text;
  await parseNow(true);
  if (S.text === text && S.error) { const error = S.error; reset(""); show(null); refreshComposer(); throw new Error(file.name + ": " + error); }
  if (S.text === text && $("paste")) { $("paste").value = text; grow($("paste")); }
});

window.addEventListener("dragover", e => { if ([...e.dataTransfer.types].includes("Files")) { e.preventDefault(); document.body.classList.add("dropping"); } });
window.addEventListener("dragleave", e => { if (!e.relatedTarget) document.body.classList.remove("dropping"); });
window.addEventListener("drop", e => { document.body.classList.remove("dropping"); if (e.dataTransfer.files.length) { e.preventDefault(); openFile(e.dataTransfer.files[0]); } });

function pickFile() {
  const input = h("input", { type: "file", onchange: () => openFile(input.files[0]) });
  input.click();
}

// Tells if the filled in credentials were meant for some other host
const foreign = parsed => S.host && parsed.url && hostOf(parsed.url) && hostOf(parsed.url) !== S.host && CREDENTIALS.some(_ => S.manual[_]);

function hasTarget() {
  const options = currentOptions();
  return ["url", "direct", "requestFile", "bulkFile", "logFile", "googleDork", "openApiFile"].some(_ => options[_]);
}

const kindOf = p => ({ url: "URL", curl: "cURL command", request: "HTTP request", command: "sqlmap command", config: "configuration file", direct: "Direct connection", list: plural(p.count, "target") })[p.kind];

function showUnder() {
  const p = S.parsed, out = [], kept = S.kept || { local: [], ignored: [] }, local = [...kept.local, ...(p ? p.local : [])], ignored = [...kept.ignored, ...(p ? p.ignored : [])];
  if (S.error) return h("span", { class: "muted" }, "Not there yet: " + S.error);
  if (!p && S.file) {
    const { file } = S, chosen = file.hosts.filter(_ => file.chosen.has(_.name)), left = wantedRequests(file), skipped = file.requests.filter(_ => file.chosen.has(_.host)).length - left.length;
    return h("div", { class: "stack" }, h("div", { class: "row" }, h("span", { class: "badge" }, file.kind === "openapi" ? "OpenAPI specification" : "Recorded traffic"), h("span", { class: "grow" }, plural(chosen.reduce((all, _) => all + _.count, 0) - skipped, "request") + " to test, one after another"), h("button", { class: "small", onclick: () => { forget(); $("fields")._key = null; refreshComposer(); } }, "Remove")),
      file.hosts.length > 1 && h("div", { class: "row hosts" }, h("span", { class: "small muted" }, "Only send to:"), file.hosts.map(_ => h("button", { class: "chip", "aria-pressed": String(file.chosen.has(_.name)), title: plural(_.count, "request"), onclick: () => pickHost(_.name) }, _.name, " ", h("span", { class: "muted" }, _.count)))),
      file.count > file.requests.length && h("p", { class: "small CRITICAL" }, "Only the first " + file.requests.length + " requests are listed below. The others are tested too."),
      left.some(risky) && h("div", { class: "row small CRITICAL" }, plural(left.filter(risky).length, "request") + " can change data on the server or log you out, and each one gets sent many times.", left.some(_ => !risky(_)) && h("button", { class: "small", onclick: () => skip(left.filter(risky), true) }, "Leave them out")));
  }
  if (!p && IMPORTS.some(_ => S.manual[_])) return h("span", { class: "muted" }, "The same list of targets as before. Type or paste something to replace it.");
  if (!p) return h("div", { class: "accepts" }, [["globe", "URLs"], ["file", "Raw HTTP request"], ["terminal", "\u201cCopy as cURL\u201d"], ["logo", "sqlmap command or .conf"], ["data", "mysql://user:pass@host/db"]].map(([name, label]) => h("span", {}, icon(name, 15), label)), h("button", { class: "link small", title: "Or drop it anywhere on the page", onclick: pickFile }, icon("download", 14), "Open a file (HAR, Burp, OpenAPI\u2026)"));
  if (p.kind !== "url") out.push(h("div", { class: "row" }, h("span", { class: "badge" }, kindOf(p)), h("span", { class: "mono grow ellipsis", title: p.url || "" }, p.url || p.options.direct || p.options.googleDork || (p.kind === "list" ? "Tested one after another" : ""))));
  if (foreign(p)) out.push(h("div", { class: "row small CRITICAL" }, "Cookies and headers in here belong to " + S.host + ".", h("button", { class: "small", onclick: () => { forget(); $("fields")._key = null; refreshComposer(); } }, "Remove them")));
  if (local.length) out.push(h("div", { class: "small CRITICAL" }, "Careful: " + local.join(", ") + " runs code on your own computer. Continue only if you trust the source of this."));
  if (ignored.length) out.push(h("div", { class: "small muted" }, "Left out, as it needs a terminal: " + ignored.join(", ")));
  if (!out.length) {
    const names = S.params.size ? [...S.params] : p.parameters.map(_ => _.name), text = currentOptions().data || "";
    out.push(h("div", { class: "small muted ellipsis" }, /\*/.test(p.url + text) ? "Will test what is marked with *" : names.length ? ["Will test: ", h("span", { class: "mono" }, names.join(", ")), !S.params.size && /^\s*[\[{<]/.test(text) && " and the values inside of the body"] : text ? "Will test the values inside of the body" : "Nothing to test yet. Add parameters or a body, or let sqlmap look for them."));
  }
  out.push(showKnown(p.url));
  return h("div", { class: "stack" }, out);
}

// Note: sqlmap accepts (literal) \\n as a separator too
const headerLines = options => String(options.headers || "").split(/\\n|\r?\n/).map(_ => _.trim()).filter(_ => _);

// Headers having an option of their own
const OWN_HEADERS = [["host", "Host"], ["agent", "User-Agent"], ["referer", "Referer"]];
const allHeaders = options => [...OWN_HEADERS.filter(([dest]) => options[dest]).map(([dest, name]) => name + ": " + options[dest]), ...headerLines(options)];

function setHeaders(text) {
  const rest = [], own = {};
  for (const line of text.split(/\r?\n/)) {
    const [, name, value] = /^\s*([\w-]+)\s*:\s*(.*?)\s*$/.exec(line) || [], match = OWN_HEADERS.find(_ => _[1].toLowerCase() === (name || "").toLowerCase());
    if (match && value) own[match[0]] = value; else if (line.trim()) rest.push(line);
  }
  for (const [dest] of OWN_HEADERS) if ((own[dest] || "") !== (currentOptions()[dest] || "")) setOption(dest, own[dest] || "");
  setOption("headers", rest.join("\n"));
}

const METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE"];

// Request consists of those pasted as a file too (e.g. having a multi-line body)
function currentMethod(options) {
  return String(options.method || (options.data ? "POST" : S.parsed && S.parsed.options.requestFile ? S.parsed.method : "GET")).toUpperCase();
}

function pickMethod(value) {
  const hasBody = !!currentOptions().data;
  setOption("method", value === (hasBody ? "POST" : "GET") ? "" : value);
  if (value !== "GET" && value !== "DELETE" && !hasBody) { S.pane = "body"; refreshComposer(); $("body").focus(); }
}

function bodyKind(text) {
  text = text.trim();
  if (!text) return "";
  if (/^[\[{]/.test(text)) { try { JSON.parse(text.replace(/\*/g, "")); return "JSON"; } catch (ex) { return "Looks like JSON, but isn't valid"; } }
  return /^</.test(text) ? "XML" : /^--\S+[\r\n]/.test(text) ? "Multipart" : /^[^=\s]+=/.test(text) ? "Form" : "Raw";
}

// Note: values are taken over while typing, without redrawing (i.e. interrupting)
function area(dest, id, placeholder, rows, after) {
  return h("textarea", { id, class: "mono", rows, spellcheck: "false", autocomplete: "off", "aria-label": id, placeholder, value: dest === "headers" ? allHeaders(currentOptions()).join("\n") : currentOptions()[dest] || "", oninput: e => { if (dest === "headers") setHeaders(e.target.value); else setOption(dest, e.target.value.trim() ? e.target.value : ""); if (after) after(e.target.value); },
    onkeydown: e => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); start(); } } });
}

const PANES = {
  parameters: ["Parameters", "list", () => {
    const p = S.parsed, values = {}, options = currentOptions();
    if (S.file) return h("table", { class: "params requests" }, h("tbody", {}, S.file.requests.filter(_ => S.file.chosen.has(_.host)).map((_, i, all) => h("tr", { class: _.testable && !S.file.skipped.has(_.regex) ? null : "muted" }, h("td", {}, h("input", { type: "checkbox", checked: !S.file.skipped.has(_.regex), "aria-label": "Test " + _.method + " " + _.url, onchange: e => skip([_], !e.target.checked) })), h("td", {}, h("b", { class: "verb method " + _.method.toLowerCase() }, _.method)), h("td", { class: "mono ellipsis", title: _.url }, _.url), all.some(_ => !_.testable) && h("td", { class: "small" }, _.testable ? "" : "no parameters")))));
    if (!p || p.kind === "direct" || p.kind === "list") return h("p", { class: "muted" }, p ? "Nothing to pick in here." : "Parameters of the target will show up in here. Everything can be typed in by hand too.");
    try { for (const [place, text] of [["GET", new URL(p.url).search.slice(1)], ["POST", options.data || ""]]) for (const [name, value] of new URLSearchParams(text)) values[place + name] = value; } catch (ex) { /* shown without values */ }
    const structured = /^\s*[\[{<]/.test(options.data || ""), pick = name => {
      const all = p.parameters.map(_ => _.name), chosen = new Set(S.params.size ? S.params : all);
      chosen.has(name) ? chosen.delete(name) : chosen.add(name);
      S.params = chosen.size && all.some(_ => !chosen.has(_)) ? chosen : new Set();
      refreshComposer();
    };
    return [p.parameters.length > 0 && h("table", { class: "params" }, h("thead", {}, h("tr", {}, ["Test", "Name", "Value", "Sent in"].map(_ => h("th", {}, _)))), h("tbody", {}, p.parameters.map(({ place, name }) => h("tr", {},
      h("td", {}, h("input", { type: "checkbox", "aria-label": "Test " + name, checked: !S.params.size || S.params.has(name), onchange: () => pick(name) })), h("td", { class: "mono" }, h("b", {}, name)), h("td", { class: "mono ellipsis" }, values[place + name] || ""), h("td", {}, h("span", { class: "badge" }, place === "GET" ? "URL" : "Body")))))),
    structured && h("p", { class: "small muted" }, "Values inside of the body are found and tested automatically. To test only one of them, put a * after it."),
    !p.parameters.length && !structured && !/\*/.test(p.url + (options.data || "")) && !p.options.requestFile && h("div", { class: "row" }, h("span", { class: "muted" }, "No parameters in here. Look for some:"),
      [["forms", true, "in forms on the page"], ["crawlDepth", 2, "by crawling the site"], ["mineParams", true, "hidden ones"]].map(([dest, value, label]) => toggle(dest, label, value)))];
  }],
  body: ["Body", "edit", () => {
    const kind = h("span", { class: "badge" }), note = h("span"), update = text => { const method = currentMethod(currentOptions()); kind.textContent = bodyKind(text); kind.hidden = !text.trim(); note.textContent = !text.trim() ? "A body turns GET into POST." : method === "GET" ? "Sent as GET with a body, as that is what you picked." : "Sent as " + method + "."; };
    update(currentOptions().data || "");
    if (S.parsed && S.parsed.options.requestFile) return h("p", { class: "muted" }, "Taken as is from the pasted HTTP request.");
    return [area("data", "body", "user=admin&pass=test     or     {\"user\": \"admin\"}     or     <xml>\u2026", 4, update), h("div", { class: "row small muted" }, kind, note)];
  }],
  headers: ["Headers", "gear", () => {
    const note = h("p", { class: "small muted" }), update = () => { const bad = headerLines(currentOptions()).filter(_ => !/^[^\s:]+\s*:/.test(_)); note.className = "small " + (bad.length ? "CRITICAL" : "muted"); note.textContent = bad.length ? "Not a header (missing a colon): " + bad[0] : "One per line. User-Agent, Referer and Host can be put here too."; };
    update();
    return [area("headers", "headers", "X-Api-Key: 1234\nX-Forwarded-For: 127.0.0.1", 4, update), note];
  }],
  cookies: ["Cookies", "cookie", () => [area("cookie", "cookie", "PHPSESSID=\u2026; role=user", 2), currentOptions().cookie && (currentOptions().level || 1) < 2 ? h("div", { class: "row small muted" }, "They are sent, but Quick doesn't test them.", h("button", { class: "small", onclick: () => setOption("level", 2) }, "Test them too"))
    : h("p", { class: "small muted" }, currentOptions().cookie && !/=/.test(currentOptions().cookie) ? "That is not a cookie. It should look like PHPSESSID=abc123." : "To scan as a logged in user: log in with your browser, press F12, open Network, reload the page, right-click its first line, pick Copy as cURL, and paste that into the field on top. The cookies are inside.")]],
  login: ["Login", "lock", () => {
    const options = currentOptions(), type = h("select", { "aria-label": "Type", onchange: () => update() }, ["", "Basic", "Digest", "Bearer", "NTLM"].map(_ => h("option", { value: _, selected: String(options.authType || "").toLowerCase() === _.toLowerCase() }, _ || "None")));
    const credentials = h("input", { id: "login", type: "text", class: "mono grow", spellcheck: "false", autocomplete: "off", "aria-label": "Credentials", value: options.authCred || "", oninput: () => update() });
    const update = () => { credentials.disabled = !type.value; credentials.placeholder = type.value === "Bearer" ? "token" : type.value === "NTLM" ? "DOMAIN\\username:password" : "username:password"; setOption("authType", type.value); setOption("authCred", type.value ? credentials.value.trim() : ""); check(); };
    let left = false;                                                         // Note: nobody likes to be told off before typing anything
    credentials.addEventListener("blur", () => { left = true; check(); });
    const note = h("p", { class: "small" }), check = () => { const missing = type.value && (!credentials.value.trim() || (type.value !== "Bearer" && !credentials.value.includes(":"))); note.className = "small " + (missing && left ? "CRITICAL" : "muted"); note.textContent = missing ? (type.value === "Bearer" ? "Fill in the token." : "Fill in both the username and password, separated by a colon.") : "For HTTP authentication. If there is a login form, use the cookies of a logged in user instead."; };
    credentials.disabled = !options.authType; credentials.placeholder = "username:password";
    check();
    return [h("div", { class: "row nowrap" }, type, credentials), note];
  }],
};

// Note: value is taken over while typing, and cleaned up once the field is left
function field(dest, label, placeholder, clean) {
  return h("input", { type: "text", class: "mono grow", spellcheck: "false", autocomplete: "off", "aria-label": label, placeholder, value: currentOptions()[dest] || "", oninput: e => setOption(dest, e.target.value.trim()),
    onchange: e => { e.target.value = clean(e.target.value.trim()); setOption(dest, e.target.value); }, onkeydown: e => { if (e.key === "Enter") e.target.blur(); } });
}

function toggle(dest, label, value = true) {
  return h("label", { class: "check" }, h("input", { type: "checkbox", checked: !!currentOptions()[dest], onchange: e => setOption(dest, e.target.checked && value) }), label);
}

function drawRequest(options) {
  const p = S.parsed, method = currentMethod(options), usable = !p || !!p.url, pane = PANES[S.pane] ? S.pane : "parameters";
  const filled = { parameters: p ? p.parameters.length : 0, body: options.data || (p && p.options.requestFile && !["GET", "HEAD"].includes(p.method)), headers: allHeaders(options).length, cookies: options.cookie, login: options.authType };
  paint($("method"), [method, usable], () => [...new Set([...METHODS, method])].map(_ => h("option", { value: _, selected: _ === method }, _)));
  $("method").className = "method " + method.toLowerCase();
  $("method").disabled = !usable || !!(p && p.options.requestFile);
  paint($("panes"), [pane, filled], () => Object.entries(PANES).map(([name, [label, image]]) => h("button", { role: "tab", "aria-selected": String(name === pane), onclick: () => { S.pane = name; refreshComposer(); } }, icon(image, 15), label, typeof filled[name] === "number" && filled[name] > 0 ? h("span", { class: "count" }, filled[name]) : filled[name] && typeof filled[name] !== "number" ? h("span", { class: "dot on" }) : null)));
  paint($("fields"), [pane, S.text, pane === "body" && options.method, pane === "cookies" && [!!options.cookie, options.level], pane === "parameters" && [p, S.file && [S.file.count, [...S.file.chosen], [...S.file.skipped]], [...S.params], options.data, options.forms, options.crawlDepth, options.mineParams]], PANES[pane][2]);
}

const DEPTH_ICONS = ["bolt", "layers", "flame"];

// Kinds to look for are picked on their own, hence are not among the other options
function takeLooks() {
  const taken = engines().filter(_ => S.manual[_] || (S.parsed && S.parsed.options[_]));
  if (taken.length) S.looks = new Set(taken);
  for (const engine of engines()) { delete S.manual[engine]; if (S.parsed) delete S.parsed.options[engine]; }
}

function pickLook(engine) {
  S.looks.has(engine) && S.looks.size > 1 ? S.looks.delete(engine) : S.looks.add(engine);
  S.looks = new Set(S.flaws.map(_ => _.engine).filter(_ => S.looks.has(_)));
  refreshComposer();
}

function refreshComposer() {
  if (!$("settings")) return;
  takeLooks();
  const options = currentOptions();
  $("start").disabled = !hasTarget();
  paint($("under"), [S.parsed, S.error, S.text === "", [...S.params], S.kept, S.host, !!options.data, /\*/.test(options.data || ""), IMPORTS.some(_ => S.manual[_]), S.file && [S.file.count, [...S.file.chosen], [...S.file.skipped]], S.parsed && !!foreign(S.parsed), S.history.length, S.recalled, options.flushSession, /^\s*[\[{<]/.test(options.data || "")], showUnder);
  const direct = !!options.direct;
  $("panes").hidden = $("fields").hidden = $("method").hidden = direct;
  drawRequest(options);
  paint($("settings"), [S.depth, S.overview, Object.assign({}, S.manual, { data: 0, headers: 0, cookie: 0, authType: 0, authCred: 0, proxy: 0, agent: 0, referer: 0, host: 0 }), S.parsed && S.parsed.options, [...S.looks], S.flaws.map(_ => fits(_.engine, options))], () => {
    const seg = (items, current, pick) => h("div", { class: "seg" }, items.map(([label, value]) => h("button", { "aria-pressed": String(value === current), onclick: () => pick(value) }, label)));
    const level = Number(options.level || 1), risk = Number(options.risk || 1);
    const activeDepth = DEPTHS.findIndex(_ => (_[1].level || 1) === level && (_[1].risk || 1) === risk);
    const custom = Object.keys(S.manual).filter(_ => S.manual[_] !== null && !["threads", "randomAgent", "tor", "forceSSL", "forms", "crawlDepth", "mineParams", "cookie", "proxy", "tamper", "data", ...REQUEST].includes(_));
    const tampers = String(options.tamper || "").split(",").filter(_ => _.trim());
    const setting = (image, label, ...content) => h("div", { class: "setting" }, h("div", { class: "label" }, icon(image), label), h("div", { class: "row" }, content));
    return [
      !options.direct && h("div", { class: "depths" }, DEPTHS.map((_, i) => h("button", { class: "depth", "aria-pressed": String(activeDepth === i), onclick: () => { S.depth = i; delete S.manual.level; delete S.manual.risk; if (S.parsed) { delete S.parsed.options.level; delete S.parsed.options.risk; } refreshComposer(); } }, icon(DEPTH_ICONS[i], 20), h("b", {}, _[0]), h("span", { class: "small muted" }, _[2])))),
      h("div", { class: "card settings" },
        !options.direct && h("div", { class: "setting looks" }, h("div", { class: "label" }, icon("bug"), "Look for"), h("div", { class: "row" }, S.flaws.map(_ => { const fit = fits(_.engine, options); return h("button", { class: "chip", "aria-pressed": String(S.looks.has(_.engine)), disabled: !fit && !S.looks.has(_.engine), title: fit ? _.name + ". " + _.about : UNFIT[_.engine], onclick: () => pickLook(_.engine) }, _.label); }),
          h("button", { class: "link small", onclick: () => { const all = S.flaws.map(_ => _.engine).filter(_ => fits(_, options)); S.looks = new Set(S.looks.size < all.length ? all : ["sql"]); refreshComposer(); } }, S.looks.size < S.flaws.filter(_ => fits(_.engine, options)).length ? "All that fit" : "Only SQL")),
          h("p", { class: "small muted" }, S.looks.size === 1 ? flawOf([...S.looks][0]).name + ". " + flawOf([...S.looks][0]).about + "." : "Tested one after another. What is found shows up right away.")),
        activeDepth < 0 && setting("search", "How thorough", h("span", {}, "Custom (level " + level + ", risk " + risk + ")")),
        setting("speed", "Speed", seg([["Gentle", 1], ["Normal", 4], ["Fast", 10]], Number(options.threads || 1), value => setOption("threads", value === 1 ? "" : value))),
        !options.direct && setting("globe", "Connection", toggle("randomAgent", "Look like a browser"), toggle("tor", "Through Tor"), S.parsed && S.parsed.kind !== "direct" && (S.parsed.url || "").startsWith("http:") && toggle("forceSSL", "Use HTTPS")),
        !options.direct && setting("server", "Proxy", field("proxy", "Proxy", "For Burp or ZAP: http://127.0.0.1:8080", _ => _ && !_.includes("://") ? "http://" + _ : _)),
        !options.direct && setting("proof", "Get past a WAF", h("button", { onclick: () => openOptions("--tamper") }, tampers.length ? "Change\u2026" : "Disguise payloads\u2026"), h("span", { class: "small muted" }, tampers.join(", "))),
        S.looks.has("sql") && setting("eye", options.direct ? "At the start" : "If vulnerable", h("label", { class: "check" }, h("input", { type: "checkbox", checked: S.overview, onchange: e => { S.overview = e.target.checked; for (const dest of Object.keys(OVERVIEW)) delete S.manual[dest]; refreshComposer(); } }), "Get version, user and databases")),
        setting("gear", "Everything else", h("button", { onclick: () => openOptions() }, "All options\u2026"), h("span", { class: "small muted" }, custom.length ? custom.map(flagOf).join(" ") : "Ctrl+K"))),
    ];
  });
  refreshCommand();
  remember();
}

function flagOf(dest) {
  for (const group of S.groups) for (const option of group.options) if (option.dest === dest) return option.flag;
  return dest;
}

// Everything found on the site is really used, no matter what it does
const careful = options => !options.forms && !options.crawlDepth ? true : ask("Is it fine to use the site for real?", [options.forms && "Forms get submitted, up to hundreds of times each, so there could be a lot of junk messages, orders or registrations.", options.crawlDepth && "All of the links get opened. Those that look like 'Delete' or 'Log out' are left out, but not every one of them can be recognized."].filter(Boolean).join(" ") + " Use a test copy of the site if you can.", "Start");

const start = once(async () => {
  if (S.done !== S.text) await parseNow();                             // Note: otherwise the target from before the last change could be scanned
  if (!hasTarget()) return;
  if (S.manual.authType && !S.manual.authCred) { S.pane = "login"; refreshComposer(); $("login").focus(); return; }
  if (!await careful(currentOptions())) return;
  const { id } = await api("scan", { options: currentOptions(), looks: [...S.looks] });
  S.tab = "findings";
  reset("");                                                          // Note: otherwise body, cookies, etc. of this target would be silently sent to the next one
  show(id);
});

function reset(text, manual) {
  S.text = S.done = text; S.pane = ""; S.parsed = null; S.error = ""; S.params.clear(); S.manual = manual || {}; S.depth = 0; S.overview = true; S.host = ""; S.kept = S.file = null; S.recalled = ""; S.looks = new Set(["sql"]);
}

function fill(text, manual, looks) {
  reset(text, manual);
  if (looks && looks.length) S.looks = new Set(looks);
  show(null);
  parseNow();
}

function edit(options, looks) {
  S.looks = new Set(looks && looks.length ? looks : ["sql"]);
  const manual = Object.assign({}, options);
  S.overview = !!manual.getDbs;
  for (const dest of Object.keys(OVERVIEW)) delete manual[dest];
  S.depth = Math.max(0, DEPTHS.findIndex(_ => (_[1].level || 1) === (manual.level || 1) && (_[1].risk || 1) === (manual.risk || 1)));
  if (S.depth || (!manual.level && !manual.risk)) { delete manual.level; delete manual.risk; }
  S.text = S.done = ""; S.pane = manual.data ? "body" : ""; S.error = ""; S.params.clear(); S.manual = manual; S.parsed = null; S.host = hostOf(manual.url); S.kept = null; S.recalled = "";
  const file = FILES[manual.logFile || manual.openApiFile];
  S.file = file ? Object.assign(file, { chosen: new Set(file.hosts.filter(_ => (manual.scope || _.scope).includes(_.scope)).map(_ => _.name)) }) : null;
  if (manual.url || manual.direct) { S.text = manual.url || manual.direct; delete manual.url; delete manual.direct; parseNow(); }
  show(null);
}

function composer() {
  const target = h("textarea", { id: "paste", rows: 1, spellcheck: "false", "aria-label": "Target", placeholder: "https://www.target.com/page.php?id=1", value: S.text,
    oninput: e => { S.text = e.target.value; grow(e.target); parse(/^insertFromPaste/.test(e.inputType || "")); },
    onkeydown: e => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey || (!e.shiftKey && (/^\S*$/.test(S.text) || (S.parsed && S.done === S.text && !["request", "list"].includes(S.parsed.kind)))))) { e.preventDefault(); start(); } } });
  const el = h("div", { class: "composer" },
    h("div", {}, h("h1", {}, "New scan"), h("p", { class: "muted" }, "Paste what you have, or fill it in. Only test what you have permission to test.")),
    h("div", { class: "card request" },
      h("div", { class: "urlbar" }, h("select", { id: "method", "aria-label": "HTTP method", onchange: e => pickMethod(e.target.value) }), target, h("button", { class: "primary big", id: "start", title: "Ctrl+Enter", onclick: start }, icon("play"), "Start scan")),
      h("div", { class: "under", id: "under" }),
      h("div", { class: "panes", id: "panes", role: "tablist" }), h("div", { class: "fields", id: "fields" })),
    h("div", { class: "stack", id: "settings" }),
    h("div", { class: "command" }, h("code", { id: "command" }), h("button", { onclick: () => copy($("command").textContent, "Command") }, icon("copy", 14), "Copy")));
  setTimeout(() => { grow(target); if (!el.contains(document.activeElement)) target.focus(); });
  return el;
}

window.addEventListener("resize", () => { if ($("paste")) grow($("paste")); });
function grow(area) { area.style.height = "auto"; area.style.height = Math.min(400, Math.max(44, area.scrollHeight)) + "px"; }

/* -------------------------------------------------------------- all options */

let group = 0, needle = "", opener = null;

function openOptions(text) {
  if (S.view !== null || !$("settings")) return;
  needle = text || "";
  const search = h("input", { type: "text", class: "grow", placeholder: "Search by name or purpose (e.g. proxy, cookie, WAF)", "aria-label": "Search options", value: needle, oninput: e => { needle = e.target.value.toLowerCase(); drawOptions(); } });
  $("drawer").replaceChildren(h("div", { class: "sheetbox", role: "dialog", "aria-modal": "true", "aria-label": "All options" },
    h("header", {}, search, h("button", { title: "Everything but the request itself", onclick: () => { S.manual = Object.fromEntries(REQUEST.filter(_ => S.manual[_] !== undefined).map(_ => [_, S.manual[_]])); S.depth = 0; refreshComposer(); drawOptions(); } }, "Reset"), h("button", { class: "primary", onclick: closeOptions }, "Done")),
    h("div", { class: "body" }, h("nav", { class: "groups", id: "groups" }), h("div", { class: "opts", id: "opts" }))));
  if ($("drawer").hidden) opener = document.activeElement;
  $("drawer").hidden = false;
  $("content").inert = $("top").inert = true;
  drawOptions();
  search.focus();
}

function closeOptions() {
  $("drawer").hidden = true;
  $("content").inert = $("top").inert = false;
  if (!$("settings")) return;                                                  // Note: page was changed in the meantime
  $("fields")._key = $("settings")._key = null;
  parseNow();
  const target = opener && (opener.isConnected ? opener : [...$("settings").querySelectorAll("button")].find(_ => _.textContent === opener.textContent));
  if (target) target.focus();
}

function drawGroups() {
  const options = currentOptions();
  $("groups").replaceChildren(...S.groups.map((_, i) => {
    const count = _.options.filter(o => options[o.dest] !== undefined).length;
    return h("button", { class: !needle && i === group ? "on" : "", onclick: () => { group = i; needle = ""; $("drawer").querySelector("input").value = ""; drawOptions(); $("opts").scrollTop = 0; } }, h("span", { class: "grow" }, _.title), count > 0 && h("span", { class: "badge accent" }, count));
  }));
}

function drawOptions() {
  const options = currentOptions();
  drawGroups();
  const match = o => !needle || (o.label + " " + o.help).toLowerCase().includes(needle);
  const groups = needle ? S.groups.map(_ => Object.assign({}, _, { options: _.options.filter(match) })).filter(_ => _.options.length) : [S.groups[group]];
  $("opts").replaceChildren(...groups.flatMap(_ => [h("h2", {}, _.title), !needle && h("p", { class: "small muted" }, _.description), ..._.options.map(o => {
    const row = h("div", { class: "opt" + (options[o.dest] !== undefined ? " set" : "") });
    const change = value => { setOption(o.dest, value); row.classList.toggle("set", currentOptions()[o.dest] !== undefined); drawGroups(); };
    row.append(h("div", {}, h("code", {}, o.label), h("div", { class: "small muted" }, o.help)));
    if (o.dest === "tamper" || o.dest === "technique") {
      row.classList.add("wide");
      row.append(o.dest === "tamper" ? tamperPicker(options.tamper, change) : techniquePicker(options.technique, change));
    } else row.append(o.choices ? h("select", { "aria-label": o.flag, onchange: e => change(e.target.value) }, h("option", { value: "" }, o.default ? "Default (" + o.default + ")" : "Automatic"), [...new Set([...o.choices, String(options[o.dest] || "")])].filter(_ => _).map(_ => h("option", { value: _, selected: String(options[o.dest]) === _ }, _))) : o.type === "bool" ? h("label", { class: "check" }, h("input", { type: "checkbox", "aria-label": o.flag, checked: !!options[o.dest], onchange: e => change(e.target.checked) }), "Enabled")
        : h("input", { type: "text", "aria-label": o.flag, inputmode: o.type === "string" ? null : "decimal", value: options[o.dest] === undefined ? "" : options[o.dest], placeholder: o.default === null || o.default === undefined ? "" : String(o.default), oninput: e => change(e.target.value) }));
    return row;
  })]).filter(_ => _), ...(groups.length ? [] : [h("p", { class: "empty muted" }, "Nothing matches that.")]));
}

const TECHNIQUES = { B: "Boolean-based blind", E: "Error-based", U: "UNION query", S: "Stacked queries", T: "Time-based blind", Q: "Inline queries" };

function techniquePicker(value, change) {
  const all = Object.keys(TECHNIQUES), chosen = new Set(value ? String(value).toUpperCase() : all);
  return h("div", { class: "row" }, all.map(_ => h("label", { class: "check" }, h("input", { type: "checkbox", checked: chosen.has(_), onchange: e => {
    e.target.checked ? chosen.add(_) : chosen.delete(_);
    if (!chosen.size) { chosen.add(_); e.target.checked = true; }          // at least one is needed
    change(chosen.size === all.length ? "" : all.filter(x => chosen.has(x)).join(""));
  } }), TECHNIQUES[_])));
}

function tamperPicker(value, change) {
  let chosen = String(value || "").split(",").map(_ => _.trim()).filter(_ => _);
  const input = h("input", { type: "text", class: "mono", "aria-label": "--tamper", placeholder: "Pick from the list, or type names or paths", value: chosen.join(","), onchange: e => { chosen = e.target.value.split(",").map(_ => _.trim()).filter(_ => _); update(); } });
  const list = h("div", { class: "picker" });
  const update = () => { input.value = chosen.join(","); change(input.value); draw(); };
  const draw = () => list.replaceChildren(...S.tampers.filter(_ => (_.name + " " + _.help).toLowerCase().includes(filter.value.toLowerCase())).map(_ => h("label", { class: "check" },
    h("input", { type: "checkbox", checked: chosen.includes(_.name), onchange: e => { chosen = e.target.checked ? [...chosen, _.name] : chosen.filter(x => x !== _.name); update(); } }), h("span", {}, h("code", {}, _.name), h("span", { class: "small muted" }, " " + _.help)))));
  const filter = h("input", { type: "text", placeholder: "Filter (e.g. space, MySQL, comment)", "aria-label": "Filter tamper scripts", oninput: draw });
  draw();
  return h("div", { class: "stack" }, input, filter, list);
}

/* --------------------------------------------------------------- workspace */

const TABS = [["findings", "Findings", "alert"], ["data", "Data", "data"], ["sql", "SQL", "sql"], ["system", "System", "terminal"], ["log", "Log", "list"]];

// Only what makes sense for the found flaw (Note: as long as there is nothing found, that can't be known)
// Data of the flaws other than SQL injection comes on its own, and there can be more of it until the end of the run
const incoming = active => !!active && active.jobs.some(job => ["scan", "check"].includes(job.kind) && ["running", "stopping"].includes(job.status) && active.model.looks.some(look => look.id === job.id && look.engine !== "sql" && active.model.targets.some(target => target.injections.some(_ => _.engine === look.engine))));

function tabsOf(active) {
  if (!active || !active.model.targets.some(_ => _.injections.length)) return active && !active.options.direct && !active.model.looks.some(_ => _.engine === "sql") ? TABS.filter(_ => ["findings", "log"].includes(_[0])) : TABS;
  const { model } = active;
  return TABS.filter(([id]) => ({ data: model.sql || Object.keys(model.tables).length > 0 || incoming(active), sql: model.sql, system: model.sql || Object.keys(model.abilities).length > 0 || model.history.length > 0 })[id] !== false);
}

const looksOf = active => active.model.looks.map(_ => _.engine);

const act = guard(async (kind, args) => { await api(S.view + "/action", Object.assign({ kind }, args)); await poll(); });

// Tells if everything has to be retrieved bit by bit, each of them costing seconds
const slow = () => !S.active.options.direct && S.active.model.sql && S.active.model.targets.every(target => target.injections.filter(_ => !_.engine).every(_ => (_.data || []).every(way => /time|stacked/i.test(way.technique))));

// Note: only an SQL injection lets the databases be browsed
function injectable() { return S.active && (S.active.model.sql || !!S.active.options.direct); }

function workspace() {
  return h("div", { class: "pane", id: "pane" }, { findings: () => h("div", { class: "page", id: "findings" }), data: dataView, sql: sqlView, system: systemView, log: logView }[S.tab]());
}

function updateWorkspace() {
  if (!S.active) return;
  if (!tabsOf(S.active).some(_ => _[0] === S.tab)) return openTab("findings");
  if (S.active.multiple && ["data", "sql", "system"].includes(S.tab)) return updateChoice();
  ({ findings: updateFindings, data: updateData, sql: updateSql, system: updateSystem, log: updateLog })[S.tab]();
}

// Everything apart from the findings belongs to a single target
function updateChoice() {
  const { model, jobs } = S.active, busy = ["queued", "running", "stopping"].includes(jobs[0].status), items = model.targets.filter(target => target.injections.some(_ => S.tab === "data" || !_.engine));
  paint($("pane"), [S.tab, items, busy], () => h("div", { class: "page" }, h("section", { class: "card choice" }, h("h2", {}, !items.length ? "Nothing to pick from yet" : { data: "Whose data?", sql: "Where to run SQL?", system: "Which server?" }[S.tab]),
    items.length ? items.map(target => h("button", { disabled: busy, title: "Opens it as a separate target. Everything that is already known gets reused", onclick: once(() => launch(S.view + "/explore", { index: model.targets.indexOf(target) }, S.tab)) },
      h("span", { class: "severity " + target.severity.rating, title: target.severity.rating }, target.severity.score), h("span", { class: "grow" }, h("span", { class: "mono" }, target.shown.url), h("span", { class: "small muted" }, [...new Set(target.injections.map(_ => _.name || "SQL injection"))].join(", ") + " in " + [...new Set(target.injections.map(_ => _.parameter || _.place))].join(", "))), icon("arrow", 16)))
      : h("p", { class: "muted" }, "Vulnerable targets show up in here once they are found."),
    busy && items.length > 0 && h("p", { class: "small muted" }, "Available when the scan is over."))));
}

const AUDIT = { injectable: "injectable", clean: "not injectable", skipped: "skipped", incomplete: "not finished", untested: "not tested", failed: "could not be tested", inconclusive: "inconclusive" };

// The very same scan from scratch. Previous one stays, so that they can be compared
const rerun = once(async () => S.active && launch("scan", { options: Object.assign({}, S.active.options, { flushSession: true }), looks: looksOf(S.active) }));

const resume = once(async () => {
  const old = S.active, options = Object.assign({}, old.options);
  delete options.flushSession; delete options.freshQueries;
  await launch("scan", { options, looks: looksOf(old) });
  if (old.jobs.every(_ => ["scan", "check"].includes(_.kind))) { await api(old.id + "/close"); await poll(); }
});

const STAGES = [
  ["Connect", /^testing connection to/],
  ["Look at parameters", /^(testing if|heuristic|checking if the target|target URL content|testing for )/],
  ["Try techniques", /^(testing '|.*parameter '.+' (appears to be|is) '.+' injectable)/],
  ["Identify the DBMS", /^(testing |confirming |actively fingerprinting |the back-end DBMS is )(?!connection|if |for |')/],
];

const OTHER_STAGES = [
  ["Connect", /^(testing connection to|probing for a GraphQL)/],
  ["Test", /^(testing (?!connection)|found a JSON Web Token|introspecting)/],
  ["Confirm", /( is vulnerable to |^JWT confirmed)/],
  ["Read the data", /(in-band data|^fetch|^retriev|^dump|^extract|^enumerat|^identified|^banner|^walking|^read)/],
];

// Follows how far the scan is (NOTE: log is limited to the last lines, hence remembered)
function follow(scan, lines) {
  const state = S.progress[scan.id] || (S.progress[scan.id] = { stage: 0, last: 0, found: [] });
  for (const { id, message, level } of lines) {
    if (id <= state.last || level === "OUTPUT") continue;
    state.last = id;
    if (/^\[\d+\/(\d+|\?)\] (URL|Form):/.test(message)) Object.assign(state, { stage: 0, found: [], login: false });  // next one of the targets
    (scan.stages || STAGES).forEach(([, regex], i) => { if (regex.test(message)) state.stage = Math.max(state.stage, i); });
    if (/^the page asks for a login/.test(message)) state.login = true;
    const match = /parameter '([^']+)' (appears to be|is) '(.+)' injectable/.exec(message);
    const other = /parameter '([^']+)' is vulnerable to (.+?) \(/.exec(message);
    if (other && !state.found.some(_ => _[0] === other[1])) state.found.push([other[1], other[2]]);
    if (match && !state.found.some(_ => _[0] === match[1] && _[1] === match[3])) state.found.push([match[1], match[3]]);
  }
  return state;
}

function openTab(tab, focus) {
  if (S.tab !== tab || !$("pane")) { S.tab = tab; show(S.view); }              // Note: otherwise log would be cut to the last lines
  if (focus && $(focus)) $(focus).focus();
}

function methodOf(options, target) { return String(options.method || (target.data ? "POST" : "GET")).toUpperCase(); }

// Shows how the attacker gets to the data
function attackPath(model, options, target) {
  const info = model.info, injections = target.injections, names = [...new Set(injections.map(_ => _.parameter || _.place))], ways = new Set(injections.flatMap(_ => (_.data || []).map(x => x.technique))).size;
  const tables = Object.values(model.tables).reduce((all, _) => all + Object.keys(_).length, 0);
  const [technology, ...others] = (info.TECHNOLOGY || info.HOSTNAME || "Application").split(", ").sort((a, b) => /^(apache|nginx|microsoft iis|litespeed|caddy)/i.test(b) - /^(apache|nginx|microsoft iis|litespeed|caddy)/i.test(a));
  const reach = [[userDbs(model).length, "database"], [tables, "table"]].filter(_ => _[0]).map(_ => plural(..._)).join(", "), rows = Object.values(model.tables).flatMap(_ => Object.values(_)).reduce((all, _) => all + (_.loaded || 0), 0);
  let path = target.url;
  try { path = new URL(target.url).pathname; } catch (ex) { /* shown as is */ }
  const step = (kind, image, label, name, note) => h("li", { class: "step " + kind }, h("span", { class: "node" }, image), h("span", { class: "small muted" }, label), h("b", { class: "ellipsis", title: name }, name), h("span", { class: "small muted ellipsis", title: note || "" }, note || "\u00a0"));
  return h("section", { class: "card" }, h("h2", {}, "Attack path found by sqlmap"), h("ol", { class: "path" },
    step("", icon("user", 24), "Attacker", methodOf(options, target) + " request", path),
    step("bad", icon("bug", 24), injections.every(_ => _.engine === "graphql") ? "Argument" : injections.every(_ => _.engine === "jwt" || _.engine === "xxe") ? "Weak spot" : "Parameter", names.length > 1 && names.join(", ").length > 24 ? names.length + " of them" : names.join(", "), plural(ways, "technique")),
    step("", icon("server", 24), "Web server", technology, [...others, info.OS].filter(_ => _).join(", ")),
    ...(model.behind ? [step("", icon(model.abilities.os ? "terminal" : "server", 24), model.behind.label, model.behind.name, info.DBMS), step("bad", icon(model.abilities.os ? "terminal" : "data", 24), "Within reach", ...model.behind.reach)] : [step("", dbmsBadge(info.DBMS), "Database server", (info.DBMS || "DBMS").replace(/ [<>=].*/, "").replace(/^Microsoft /, "") + (info.BANNER && info.BANNER.length < 16 ? " " + info.BANNER : ""), info.CURRENT_USER),
    step(info.IS_DBA || rows ? "bad" : "", icon("data", 24), "Within reach", reach || info.CURRENT_DB || "Data", [info.IS_DBA && !info.NO_USERS ? "administrator" : info.IS_DBA === false ? "limited account" : null, rows && rows.toLocaleString() + " rows read"].filter(_ => _).join(", "))])));
}

const placeName = _ => (_ || "").replace(/^\(custom\) /, "");

// Techniques in the order of their usefulness
const TECHNIQUE_TRAITS = [[/union/i, "layers", "fastest"], [/error/i, "alert", "fast"], [/inline/i, "sql", "fast"], [/boolean/i, "eye", "bit by bit"], [/stacked/i, "list", "slow"], [/time/i, "clock", "slow"]];
const traitOf = way => { const i = TECHNIQUE_TRAITS.findIndex(_ => _[0].test(way.technique)); return i < 0 ? TECHNIQUE_TRAITS.length : i; };
const signature = () => "sqlmap " + S.active.version + " (https://sqlmap.org) on " + when(S.active.jobs[0].started);
const today = () => new Date().toISOString().slice(0, 10);

// Everything that a report or a ticket needs
function findingText(target, injection, way, model) {
  const text = way.request ? way.request.lines.map(line => line.map(_ => _[1]).join("")).join("\n") : way.payload, fence = text.includes("```") ? "````" : "```";
  return ["## " + (injection.name || "SQL injection") + " in parameter `" + injection.parameter + "`", "", "- Severity: " + target.severity.rating, "- CVSS 3.1: " + target.severity.score + " (`" + target.severity.vector + "`)", "- CVSS 4.0: " + target.severity.score4 + " (`" + target.severity.vector4 + "`)", "- Classification: " + S.active.model.advisory.classification.join(", "), "- URL: " + target.shown.url, "- Parameter: `" + injection.parameter + "` (" + placeName(injection.place) + ")",
    ...(model.info.DBMS ? ["- Database: " + model.info.DBMS] : []), "- Techniques: " + injection.data.map(_ => _.technique).join(", "), "", "### Request (" + way.technique + ")", "", fence + "http", text, fence, "", way.request ? "Values are shown decoded, so encode them before sending it again." : "", "", "### Impact", "", model.impact, "", "### Fix", "", ...S.active.model.advisory.fix.map(_ => "- " + _), "", "### References", "", ...S.active.model.advisory.references.map(_ => "- " + _), "", (model.proof && model.proof.proven ? "Found and proven with " : "Found with ") + signature(), ""].join("\n");
}

// Everything that is being looked for
function lookCard(model) {
  return h("section", { class: "card lookcard" }, h("h2", {}, "Looking for"), h("div", { class: "row" }, model.looks.map(({ engine, status }) => { const hit = model.targets.some(target => target.injections.some(_ => (_.engine || "sql") === engine)), state = hit ? "injectable" : status === "running" ? "now" : status === "done" ? "clean" : status === "queued" ? "" : "stopped";
    return h("span", { class: "check-kind " + state, title: flawOf(engine).name }, state === "now" ? h("span", { class: "dot busy" }) : icon(hit ? "bug" : { clean: "check", "": "clock" }[state] || "stop", 12), flawOf(engine).label); })));
}

// Score along with the reasons for it (NOTE: only the user can tell if a login is needed to get to the vulnerable page)
function severityCard(severity) {
  return h("section", { class: "card score-card" }, h("h2", {}, "Severity"),
    h("div", { class: "row nowrap" }, h("b", { class: "severity big " + severity.rating }, severity.score), h("div", {}, h("b", {}, severity.rating), h("div", { class: "small muted" }, "CVSS 3.1 base score"))),
    h("label", { class: "small muted" }, "Login needed to reach it", h("select", { "aria-label": "Login needed", onchange: guard(async e => { await api(S.view + "/login", { value: e.target.value }); await poll(); }) },
      [["", "Not sure (assumed: " + { N: "no", L: "yes", H: "yes" }[severity.login ? "N" : severity.privileges] + ")"], ["none", "No, anybody can"], ["user", "Yes, an ordinary account"], ["admin", "Yes, an administrator"]].map(([value, label]) => h("option", { value, selected: (severity.login || "") === value }, severity.login && !value ? "Not sure" : label)))),
    h("details", { open: !!S.scored, ontoggle: e => { S.scored = e.target.open; } }, h("summary", {}, "How it was scored"), h("dl", { class: "metrics" }, severity.metrics.map(_ => h("div", {}, h("dt", {}, _.name), h("dd", {}, h("b", {}, _.value), h("div", { class: "small muted" }, _.why)))))),
    h("p", { class: "small muted" }, severity.metrics.filter(_ => _.name === "Integrity").map(_ => _.why + ". "), severity.note),
    h("div", { class: "vectors" }, [["CVSS 3.1", severity.score, severity.vector], ["CVSS 4.0", severity.score4, severity.vector4]].map(([name, score, vector]) => h("div", {}, h("div", { class: "row nowrap small" }, h("b", { class: "grow" }, name + ": " + score), h("button", { class: "plain small", onclick: () => copy(vector, name + " vector") }, "Copy")), h("code", {}, vector.split("/").flatMap((_, i) => i ? ["/", h("wbr"), _] : _))))));
}

function finding(target, injection, model) {
  const marked = text => injection.engine ? h("mark", {}, text) : markSql(text);
  const ways = (injection.data || []).filter(_ => _).sort((a, b) => traitOf(a) - traitOf(b)), key = [S.view, target.url, injection.place, injection.parameter].join("\0"), current = ways[S.technique[key]] || ways[0], request = current && current.request;
  return h("div", { class: "card finding" },
    h("header", {}, h("span", { class: "mark" }, icon(FLAW_ICONS[injection.engine || "sql"] || "bug", 18)), h("h2", {}, { graphql: "Argument ", jwt: "", xxe: "" }[injection.engine] === undefined ? "Parameter " : { graphql: "Argument " }[injection.engine], h("code", {}, injection.parameter || "-")), h("span", { class: "badge" }, placeName(injection.place)), injection.engine && h("span", { class: "badge bad" }, injection.name), h("span", { class: "grow" }), h("span", { class: "small muted" }, (injection.engine ? "confirmed in " : "exploitable in ") + plural(ways.length, "way"))),
    h("div", { class: "ways", role: "tablist" }, ways.map((_, i) => { const [, image, speed] = TECHNIQUE_TRAITS[traitOf(_)] || [null, "sql"]; return h("button", { role: "tab", "aria-selected": String(_ === current), title: _.title, onclick: () => { S.technique[key] = i; $("findings")._key = null; updateFindings(); } }, icon(image, 15), _.technique[0].toUpperCase() + _.technique.slice(1), speed && h("small", { class: "muted" }, speed)); })),
    current && h("div", { class: "evidence" }, h("p", { class: "small muted" }, current.title), h("div", { class: "http" }, h("div", { class: "code" }, request ? request.lines.map(line => h("div", {}, line.map(([kind, text]) => kind === "mark" ? marked(text) : kind ? h("span", { class: kind }, text) : text || "\u00a0"))) : injection.engine ? current.payload || "" : markSql(current.payload || ""))),
      h("div", { class: "row" }, current.forged && h("button", { title: "Has a mark of sqlmap in its content. If the target accepts it, anybody can make one with any content", onclick: () => copy(current.forged, "Token") }, icon("key", 14), "Copy forged token"), h("button", { onclick: () => copy(current.payload, "Payload") }, icon("copy", 14), injection.engine === "jwt" ? "Copy content" : "Copy payload"), request && request.curl && h("button", { title: "Properly encoded and with the real cookies, hence can be run in a terminal", onclick: () => copy(request.curl, "Command") }, icon("terminal", 14), "Copy as cURL"),
        h("button", { title: "Severity, request, impact and fix. Ready to be pasted into a report or a ticket", onclick: () => copy(findingText(target, injection, current, model), "Finding") }, icon("file", 14), "Copy as Markdown")),
      request && h("p", { class: "small muted" }, "Marked part is what sqlmap has added. Values are shown decoded. ", request && request.note && request.note + ".")));
}

// Everything needed for the flaw to be gone (NOTE: made by the server, out of what is known about the target)
// Only the first one is opened in case of multiple targets, as there can be a lot of them
function folded(flaw, i, ...content) {
  const key = flaw.url + " " + flaw.parameter + " " + flaw.engine;
  return !flaw.url ? h("div", { class: "flaw" }, content) : h("details", { class: "flaw", open: key in S.steps ? S.steps[key] : !i, ontoggle: e => { S.steps[key] = e.target.open; } }, h("summary", {}, h("h3", {}, h("code", {}, flaw.parameter), " ", flaw.title), h("div", { class: "small mono muted" }, flaw.url)), content);
}

function fixCard(model, options, checking) {
  const { remedy, retest } = model, code = (text, name) => h("div", { class: "snippet" }, h("pre", {}, text), h("button", { class: "small", title: "Copy", "aria-label": "Copy " + name, onclick: () => copy(text, name) }, icon("copy", 13)));
  const line = (engine, label, kind, parts) => h("div", { class: kind }, h("span", { class: "small" }, label), h("code", {}, parts.map(([mark, text]) => mark ? h("mark", {}, text) : engine ? text : sql(text))));
  const verdict = retest && { fixed: ["good", "proof", "Not found anymore", ["Scanned again from scratch on " + when(retest.time) + ". A filter can hide it too, so check that the code was really changed.", (retest.untested || []).length > 0 && h("div", {}, h("b", {}, "Not tested at all: " + retest.untested.join(", ") + ". "), "See \"What was tested\".")]], vulnerable: ["bad", "bug", "Not fixed yet. sqlmap still finds it" + ((retest.still || []).length ? " in " + retest.still.length + " of " + plural(model.targets.filter(_ => _.injections.length).length, "target") : ""), [(retest.still || []).map(_ => h("div", { class: "mono" }, _)), "Scanned again from scratch on " + when(retest.time) + "."]], inconclusive: ["warn", "alert", "Couldn't tell if it is fixed", retest.reason] }[retest.state];
  return h("section", { class: "card fix", id: "fix" },
    h("header", {}, h("span", { class: "mark" }, icon("proof", 18)), h("h2", { class: "grow" }, "How to fix it"), h("label", { class: "row nowrap small muted" }, remedy.detected && remedy.detected === remedy.language ? "Recognized as" : "Show it in", h("select", { "aria-label": "Programming language", onchange: guard(async e => { await api(S.view + "/language", { value: e.target.value }); await poll(); }) }, remedy.languages.map(_ => h("option", { value: _, selected: _ === remedy.language }, _))))),
    remedy.flaws.map((flaw, i, all) => folded(flaw, i,
      !flaw.url && h("h3", {}, remedy.flaws.length > 1 && [h("code", {}, flaw.parameter), " "], flaw.title), !(i && all[i - 1].why === flaw.why) && h("p", { class: "muted" }, flaw.why),
      h("div", { class: "statements" }, line(flaw.engine, { jwt: "Token", xxe: "Document" }[flaw.engine] || "Statement", "normal", flaw.normal), line(flaw.engine, "Under attack", "attack", flaw.attack), line(flaw.engine, "Fixed", "fixed", flaw.fixed)),
      !(i && all[i - 1].exact === flaw.exact && all[i - 1].engine === flaw.engine) && h("p", { class: "small muted" }, flaw.exact ? "This is the real statement of the application, as reported by the database itself." : flaw.engine ? "Inferred from the payload that works and from the names, so the names in your code can be different." : "The statement is inferred from the payload that works and from the names, so the names can be different."),
      h("div", { class: "change" }, h("div", { class: "old" }, h("b", { class: "small" }, icon("clear", 13), "Vulnerable" + (flaw.language && flaw.language !== remedy.language ? " (" + flaw.language + ")" : "")), code(flaw.before, "Vulnerable code")), h("div", { class: "new" }, h("b", { class: "small" }, icon("check", 13), "Fixed"), code(flaw.after, "Fixed code"))))),
    h("ol", { class: "remedies" }, remedy.steps.map(step => h("li", {}, h("details", { open: !!S.steps[step.title], ontoggle: e => { S.steps[step.title] = e.target.open; } }, h("summary", {}, step.title), h("p", {}, step.text), step.code && code(step.code, step.title))))),
    model.retests.length > 1 && h("div", { class: "small muted" }, "Checked before: " + model.retests.slice(0, -1).map(_ => when(_.time) + " (" + ({ fixed: "not found", vulnerable: "still there", inconclusive: "couldn't tell" }[_.state] || _.state) + ")").join(", ")),
    verdict && h("div", { class: "verdict " + verdict[0], role: "status" }, icon(verdict[1], 26), h("div", {}, h("b", {}, verdict[2]), h("div", { class: "small muted" }, verdict[3]))),
    h("footer", { class: "row" }, h("button", { class: "primary", disabled: checking, title: "Scans it again from scratch, without touching what was found so far", onclick: () => act("retest") }, icon("proof", 15), checking ? "Checking\u2026" : "Check if it is fixed"),
      h("button", { title: "All of this as Markdown, ready to be pasted into a ticket", onclick: guard(async () => copy((await api(S.view + "/remedy")).content + "\n\nFound with " + signature() + "\n", "Fix")) }, icon("copy", 14), "Copy for the developer"),
      h("span", { class: "grow" }), S.active.model.advisory.references.map(_ => h("a", { class: "small", href: _, target: "_blank", rel: "noreferrer" }, /definitions\/(\d+)/.test(_) ? "CWE-" + /definitions\/(\d+)/.exec(_)[1] : "OWASP"))));
}

function changeCookies(options) {
  edit(options, looksOf(S.active));
  S.pane = "cookies";
  refreshComposer();
  if ($("cookie")) $("cookie").focus();
}

// Requests and responses of the proof, one by one
async function showTraffic(title) {
  const MAX_SHOWN = 200, MAX_LENGTH = 50000, content = (await api(S.view + "/traffic")).content, text = _ => _.length > MAX_LENGTH ? _.slice(0, MAX_LENGTH) + "\n\u2026 the rest is in the saved file" : _;
  const items = content.split(/^#{76}\r?$/m).map(_ => /HTTP request \[#\d+\]:\r?\n([\s\S]*?)\r?\n(?:HTTP response \[#\d+\] \((.*?)\):\r?\n([\s\S]*))?$/.exec(_.trim())).filter(_ => _);
  popup("HTTP traffic", () => [h("h2", {}, "HTTP traffic"), h("p", {}, plural(items.length, "request") + " of the proof, as sent. Contains the real cookies and tokens." + (items.length > MAX_SHOWN ? " Only the first " + MAX_SHOWN + " are shown." : "")),
    h("div", { class: "exchanges" }, items.slice(0, MAX_SHOWN).map(([, request, status, response]) => {
      const [, method, path] = /^(\S+) (\S+)/.exec(request) || [null, "", request], item = h("details", { ontoggle: () => { if (item.open && item.childElementCount === 1) item.append(h("pre", {}, text(request.trim())), h("pre", {}, response ? text(response.trim()) : "No response")); } }, h("summary", { title: path }, h("b", { class: "verb method " + method.toLowerCase() }, method), h("span", { class: "mono grow ellipsis" }, path), h("span", { class: "small muted" }, status || "no response")));
      return item;
    })),
    h("div", { class: "row" }, h("button", { onclick: () => save("sqlmap-http-" + slug(title) + "-" + today() + ".txt", "HTTP traffic of the proof of exploitation, made with " + signature() + "\n\n" + content, "text/plain") }, icon("download"), "Save"))]);
}

function updateFindings() {
  const { model, multiple, jobs, options, log } = S.active;
  const active = _ => ["queued", "running", "stopping"].includes(_.status), scans = jobs.filter(_ => ["scan", "check"].includes(_.kind)), scan = scans.find(_ => ["running", "stopping"].includes(_.status)) || (active(jobs[0]) ? jobs[0] : scans.find(active)) || jobs[0];
  const busy = active(jobs[0]) || (scans.some(active) && !model.targets.some(_ => _.injections.length)), more = !busy && scans.some(active), others = model.looks.some(_ => _.engine !== "sql"), proving = working("proof"), checking = working("retest"), title = (S.state.workspaces.find(_ => _.id === S.view) || { title: hostOf(options.url) || "" }).title, outcome = model.outcome;
  scan.stages = (model.looks.find(_ => _.id === scan.id) || {}).engine === "sql" || !others ? STAGES : OTHER_STAGES;
  const feed = busy && log.job === scan.id ? log.lines.filter(_ => _.level !== "OUTPUT" && _.level !== "DEBUG").slice(-12) : [], progress = busy && log.job === scan.id ? follow(scan, log.lines) : null;
  paint($("findings"), [model, busy, more, scan.id, proving, checking, working("overview"), scan.status, progress && [progress.stage, progress.found.length, progress.login]], () => {
    const found = model.targets.filter(_ => _.injections.length), out = [], aside = [], info = model.info, direct = !!options.direct && Object.keys(info).length > 0, usable = (found.length || options.direct) && !multiple && !busy;
    const hits = progress ? [...new Set(progress.found.map(_ => _[0]))] : [], total = model.scope.length, all = Math.max(total, found.length, busy ? model.total || 0 : 0), [state, badge, heading] = found.length ? ["bad", "Vulnerable", multiple && all > 1 ? model.advisory.name + " in " + found.length + " of " + plural(all, "target") : model.heading]
      : direct ? ["good", "Connected", "Connected to " + (info.DBMS || "the database")] : { running: ["busy", scan.status === "queued" ? "Queued" : "Scanning", scan.status === "queued" ? "Waiting for its turn\u2026" : hits.length ? (hits.length === 1 ? "Parameter " : "Parameters ") + hits.join(", ") + (hits.length === 1 ? " looks" : " look") + " injectable" : "Looking for a way in\u2026"], stopped: ["", "Stopped", "Stopped before the end"], failed: ["warn", "Not tested", options.direct ? "Couldn't connect" : "The target couldn't be tested"], inconclusive: ["warn", "Inconclusive", "Nothing found, but don't rely on it"] }[outcome.state] || ["good", "Nothing found", others ? "None of the flaws found" : "No SQL injection found"];
    const danger = found.length > 0, target = found[0] || model.targets[0] || { data: options.data };
    const hero = h("section", { class: "hero " + state + (scan.status === "queued" ? " queued" : "") }, h("div", { class: "mark" }, icon({ bad: flawIcon({ vulnerable: true, engines: [...new Set(found.flatMap(_ => _.injections.map(x => x.engine || "sql")))] }), good: "proof", busy: scan.status === "queued" ? "clock" : hits.length ? "bug" : "search", warn: "alert" }[state] || "stop", 30)), h("div", { class: "grow" }, h("h1", {}, heading), !(danger && multiple) && h("p", { class: "mono url" }, options.direct || multiple ? null : h("b", { class: "verb method " + methodOf(options, target).toLowerCase() }, methodOf(options, target)), (target.shown && model.targets.length === 1 && target.shown.url) || model.url || title), danger && !busy && model.impact && h("p", { class: "small muted" }, model.impact),
      h("div", { class: "row tags" }, danger ? [h("span", { class: "severity " + model.severity.rating, title: model.severity.vector }, model.severity.rating + " " + model.severity.score), S.active.model.advisory.classification.map(_ => h("span", { class: "badge" }, _)), model.retest && ["fixed", "vulnerable"].includes(model.retest.state) && h("button", { class: "badge " + (model.retest.state === "fixed" ? "good" : "bad"), title: "Scanned again from scratch " + ago(model.retest.time), onclick: () => document.querySelector("#fix .verdict").scrollIntoView({ block: "center" }) }, model.retest.state === "fixed" ? "Not found anymore" : "Not fixed yet"), model.proof && model.proof.proven && [h("button", { class: "badge good", title: "Show the proof", onclick: () => $("proof").scrollIntoView({ block: "start" }) }, "Proven by sqlmap"), h("span", { class: "small muted" }, proofFacts(model.proof.text) + " \u00b7 scanned on " + when(jobs[0].started))], !(model.proof && model.proof.proven) && h("span", { class: "small muted" }, "Found by sqlmap " + S.active.version + " on " + when(jobs[0].started))] : h("span", { class: "badge " + (state === "bad" ? "" : state) }, badge), danger && busy && !multiple && incoming(S.active) ? h("button", { class: "small reading", title: "Shows what is already here", onclick: () => openTab("data") }, h("span", { class: "dot busy" }), "Reading the data\u2026") : (hits.length > 0 || danger && busy && multiple) && h("span", { class: "small muted" }, (danger && multiple ? "Testing the other targets" : "Trying the other techniques") + " too. Everything shows up here on its own"))),
      h("div", { class: "actions" }, !busy && h("button", { class: danger ? "primary" : null, disabled: proving, title: proving ? "Wait for the proof to finish" : "One HTML file with the findings, proof and advice. Retrieved values are left out", onclick: guard(async () => save("sqlmap-report-" + slug([title, ...(danger && multiple ? [] : [(model.url || "").replace(/^\w+:\/\/[^/]*|[?#].*$/g, "").replace(/^\/|\/$/g, ""), danger && found[0].injections[0].parameter])].filter(Boolean).join("_")).slice(0, 120) + "-" + today() + ".html", (await api(S.view + "/report")).content, "text/html")) }, icon("download"), "Save report"),
        danger && !busy && model.remedy && h("button", { title: "Vulnerable and fixed code, and everything else to be done", onclick: () => $("fix").scrollIntoView({ behavior: "smooth", block: "start" }) }, icon("proof"), "How to fix it"),
        !busy && h("button", { title: "The same scan from scratch. This result stays opened, so you can compare them", onclick: rerun }, icon("again"), "Scan again"),
        h("button", { class: "plain", onclick: () => edit(options, looksOf(S.active)) }, icon("edit"), "Edit and rescan")));

    const facts = [["data", "DBMS", info.DBMS], ["chip", "Version", info.BANNER], ["user", "User", info.CURRENT_USER], ["key", "Administrator", info.IS_DBA === undefined ? null : info.IS_DBA === null ? "unknown (blocked)" : info.IS_DBA ? "yes" : "no"], ["table", "Database", info.CURRENT_DB], ["server", "Host name", info.HOSTNAME], ["terminal", "Operating system", info.OS], ["globe", "Web technology", info.TECHNOLOGY], ["proof", "Protection", info.WAF || info.WAF_NAME || model.bypass.randomAgent ? (info.WAF_NAME || "WAF/IPS") + " " + (model.bypass.tamper ? "bypassed with " + model.bypass.tamper + " and a browser-like User-Agent" : model.bypass.randomAgent && found.length ? "bypassed with a browser-like User-Agent" : "detected") : null]].filter(_ => _[2]);
    const reading = working("overview"), partial = !reading && usable && !options.direct && jobs.some(_ => _.kind === "overview" && _.status === "stopped");
    if (facts.length) aside.push(h("section", { class: "card" }, h("h2", {}, "Target"), h("dl", { class: "facts" }, facts.map(([image, name, value]) => h("div", {}, icon(image), h("dt", {}, name), h("dd", { class: name === "Administrator" && info.IS_DBA ? "danger" : null }, value)))),
      reading && h("p", { class: "row small muted more" }, h("span", { class: "dot busy" }), "Reading the rest" + (slow() ? ", letter by letter" : "") + "\u2026"), partial && h("p", { class: "more" }, h("button", { class: "small", onclick: () => act("overview") }, "Read the rest"))));

    if (danger && !busy) aside.push(severityCard(model.severity));

    if (danger && !multiple && !busy) out.push(attackPath(model, options, target));

    if (model.looks.length > 1 && (busy || more)) out.push(lookCard(model));
    if (progress && scan.status !== "queued" && (progress.found.length || !multiple && !options.direct)) out.push(h("section", { class: "stack" }, !multiple && !options.direct && h("ol", { class: "steps" }, scan.stages.map(([name], i) => h("li", { class: i < progress.stage ? "done" : i === progress.stage ? "now" : "" }, h("span", { class: "bullet" }, i < progress.stage ? icon("check", 12) : i + 1), name))),
      progress.found.length > 0 && h("div", { class: "card" }, h("h2", {}, "Found so far"), progress.found.map(([parameter, name]) => h("div", { class: "hit" }, h("span", { class: "badge bad" }, parameter), h("span", { class: "small" }, name))))));

    if (progress && progress.login && !progress.found.length && !multiple && scan.status === "running") out.push(h("div", { class: "note" }, h("p", {}, "The page asks for a login. If this isn't the page you want to test, " + (options.cookie ? "the cookies are probably not valid anymore." : "add the cookies of a logged in user.")), h("div", { class: "row" },
      h("button", { onclick: once(async () => { await api(S.view + "/stop", { job: scan.id }); changeCookies(options); }) }, options.cookie ? "Stop and change cookies\u2026" : "Stop and add cookies\u2026"))));

    if (usable) {
      const admin = info.IS_DBA === false ? "Needs an administrator" : null, server = !info.NO_USERS, can = model.can, tile = (name, label, note, action, extra) => h("button", Object.assign({ class: "tile do-" + name, onclick: action }, extra), h("span", { class: "mark" }, icon(name, 20)), h("b", {}, label), h("span", { class: "small muted" }, note));
      const tiles = h("section", { class: "tiles" },
        !model.sql && !options.direct ? Object.keys(model.tables).length > 0 && tile("data", "Retrieved data", model.behind ? model.behind.reach[0] : "", () => openTab("data")) : tile("data", "Browse data", userDbs(model).length ? plural(userDbs(model).length, "database") + " within reach" : slow() ? "Slowly, letter by letter" : "Databases, tables, rows", () => openTab("data")),
        (model.sql || options.direct) && server && can.passwords && tile("key", "Password hashes", admin || "Of the database users", () => { act("passwords"); openTab("system"); }),
        (model.sql || options.direct) && tile("sql", "Run SQL", "Any query you like", () => openTab("sql", "sql")),
        (server || model.abilities.file) && can.file && tile("file", "Read files", !model.abilities.file && admin || "From the server's disk", () => openTab("system", "file")),
        (server || model.abilities.os) && can.os && tile("terminal", "Run commands", !model.abilities.os && admin || "On the server itself", () => openTab("system", "os")),
        found.length > 0 && model.sql && tile("proof", proving ? "Proving\u2026" : model.proof ? "Prove it again" : "Prove it", "Evidence that nobody can dispute", async () => { await act("proof"); S.proving = S.view; }, { disabled: proving }));
      if (tiles.childElementCount) out.push(tiles);
    }

    if (model.hints.length && !busy) out.push(h("section", { class: "card hints" }, h("h2", {}, "Could be something else too"), model.hints.map(_ => h("div", { class: "hint" }, icon("alert", 18), h("div", { class: "grow" }, h("b", {}, _.name), h("div", { class: "small muted" }, _.parameter ? ["Answers of the target to parameter ", h("code", {}, _.parameter), " look like it."] : _.engine === "jwt" ? "The request has a JSON Web Token, so check if it can be forged." : "Answers of the target look like it.")), h("button", { class: found.length ? "" : "primary", onclick: () => act("check", { value: _.engine }) }, "Check it")))));

    if (scan.status === "stopped") out.push(h("div", { class: "note" }, h("p", {}, "The scan was stopped before it finished. What was found so far is kept." + (!found.length && outcome.reason ? " " + outcome.reason : "")), h("div", { class: "row" }, h("button", { class: found.length ? "" : "primary", onclick: resume }, "Continue the scan"))));

    const failure = !model.proof && !proving && jobs.some(_ => _.kind === "proof" && _.status !== "stopped") && (model.warnings.find(_ => jobs.some(job => job.id === _.id && job.kind === "proof")) || { message: "No proof was produced. See the log for details." });
    if (failure) out.push(h("div", { class: "note" }, h("p", {}, failure.message)));
    if (model.proof && model.proof.later) out.push(h("div", { class: "note" }, h("p", {}, "The proof was made again on " + when(model.proof.later) + ", but it didn't succeed (e.g. the session expired, the target blocks the requests, or the flaw is fixed). The earlier one is kept.")));

    if (total) out.push(h("section", { class: "card" }, busy && model.total > 1 && scan === jobs[0] ? h("div", { class: "row counted" }, h("h2", { class: "grow" }, "Targets"), h("span", { class: "small muted" }, total + " of " + model.total), h("progress", { max: model.total, value: total - 1, "aria-label": "Tested targets" })) : h("h2", {}, "Targets"), model.scope.map(_ => h("div", { class: "scope" }, h("div", { class: "grow" }, h("div", { class: "mono ellipsis", title: _.url }, _.url), _.message && h("div", { class: "small muted" }, _.message)), h("span", { class: "small " + _.status }, busy && _.status === "incomplete" ? "testing\u2026" : _.index !== null && model.targets[_.index] ? [...new Set(model.targets[_.index].injections.map(_ => _.name || "SQL injection"))].join(", ") : AUDIT[_.status]),
      _.index !== null && !busy && h("button", { onclick: once(() => launch(S.view + "/explore", { index: _.index })) }, "Explore")))));

    for (const target of found) out.push(h("section", { class: "stack" },
      multiple && h("div", { class: "row" }, h("h2", { class: "mono grow ellipsis" }, target.shown.url), !total && h("button", { class: "primary", onclick: once(() => launch(S.view + "/explore", { index: model.targets.indexOf(target) })) }, "Explore this one")),
      target.injections.map(injection => finding(target, injection, model))));

    if (model.proof) out.push(h("div", { class: "entry", id: "proof" }, h("header", {}, h("span", { class: "badge " + (model.proof.proven ? "good" : "bad") }, model.proof.proven ? "proven" : "not proven"), h("b", { class: "grow" }, "Proof of exploitation by sqlmap"),
      jobs.some(_ => _.kind === "proof") && h("button", { class: "plain small", title: "Raw requests and responses, ready to be replayed elsewhere. Contains the real cookies and tokens", onclick: once(() => showTraffic(title)) }, "HTTP traffic"),
      h("button", { class: "plain small", title: "Ready to be pasted into a report or a ticket", onclick: () => copy(model.proof.text + "\n", "Proof") }, "Copy as Markdown")), h("div", { class: "doc" }, markdown(model.proof.text))));

    if (model.remedy && !busy) out.push(fixCard(model, options, checking));
    else if (found.length && !busy) out.push(h("details", { class: "note" }, h("summary", {}, "What this means and how to fix it"), h("p", {}, model.impact), h("ul", {}, S.active.model.advisory.fix.map(_ => h("li", {}, _))),
      h("p", { class: "small" }, S.active.model.advisory.references.map(_ => h("div", {}, h("a", { href: _, target: "_blank", rel: "noreferrer" }, _))))));

    if (busy && scan.status !== "queued") out.push(h("div", { class: "entry" }, h("div", { class: "lines", id: "feed", "aria-live": "off" })));

    if (!busy && !found.length && scan.status !== "stopped" && !direct) {
      const sql = looksOf(S.active).includes("sql"), again = extra => once(() => launch("scan", { options: Object.assign({}, options, extra), looks: looksOf(S.active) })), change = (primary, label, pane) => h("button", { class: primary ? "primary" : null, onclick: () => { edit(options, looksOf(S.active)); if (pane) { S.pane = pane; refreshComposer(); if ($(pane.slice(0, -1))) $(pane.slice(0, -1)).focus(); } } }, label);
      const failed = outcome.state === "failed", log = h("button", { class: "plain", onclick: () => { S.job = scan.id; openTab("log"); } }, "See the log"), deeper = !multiple && (sql || options.cookie) && (options.level || 1) < 3 && !["failed"].includes(outcome.state) && [null, "unconfirmed"].includes(outcome.kind);
      out.push(h("div", { class: "note" }, h("p", {}, /^No parameter\(s\) found/.test(outcome.reason || "") ? "There is nothing to test in this address (like ?id=1). sqlmap can look for forms and links on the site instead." : outcome.reason || (others ? "None of the tested parameters has any of the flaws that were looked for. That doesn't mean the target is safe." : "None of the tested parameters looks injectable with these settings. That doesn't mean the target is safe, so a deeper scan is worth a try.")), h("div", { class: "row" },
        /^No parameter\(s\) found/.test(outcome.reason || "") && !options.forms ? [h("button", { class: "primary", onclick: once(async () => { if (await careful({ forms: true, crawlDepth: 2 })) await again({ forms: true, crawlDepth: 2 })(); }) }, "Look for forms and links"), change(false, "Change options")]
          : failed && /SSL connection/.test(outcome.reason || "") && /^https:/i.test(options.url || "") ? [h("button", { class: "primary", onclick: again({ url: options.url.replace(/^https/i, "http"), forceSSL: false }) }, "Try with http://"), change(false, "Change options")]
          : failed && outcome.kind !== "waf" ? [h("button", { class: "primary", onclick: again({}) }, "Try again"), change(false, "Change options")]
          : ["redirect", "login", "changed"].includes(outcome.kind) ? [change(true, options.cookie ? "Change cookies\u2026" : "Add cookies\u2026", "cookies"), outcome.kind === "changed" && h("button", { onclick: again({}) }, "Scan again"), change(false, "Change options")]
            : outcome.kind === "token" ? [h("button", { class: "primary", title: "Page with a fresh token is the scanned one, unless set otherwise", onclick: () => { edit(Object.assign({}, options, { csrfToken: outcome.token }), looksOf(S.active)); openOptions("--csrf"); } }, "Take fresh tokens\u2026"), change(false, "Change options")]
            : outcome.kind === "waf" ? [h("button", { class: "primary", onclick: () => { edit(options, looksOf(S.active)); openOptions("--tamper"); } }, "Disguise payloads\u2026"), !options.randomAgent && h("button", { onclick: again({ randomAgent: true }) }, "Retry as a browser")]
              : [deeper && h("button", { class: model.hints.length ? "" : "primary", onclick: again({ level: 3, risk: 2 }) }, "Scan deeper"), outcome.kind === "unconfirmed" && h("button", { onclick: () => { edit(options, looksOf(S.active)); openOptions("--tamper"); } }, "Disguise payloads\u2026"), !options.randomAgent && h("button", { onclick: again({ randomAgent: true }) }, "Retry as a browser"), change(false, "Change options")], log)));
    }

    if (model.notes.length && !busy) out.push(h("section", { class: "card remarks" }, h("h2", {}, "Remarks"), model.notes.map(_ => h("p", {}, h("b", {}, _.title + ". "), h("span", { class: "muted" }, _.text)))));

    const rest = S.flaws.filter(_ => fits(_.engine, options) && !model.looks.some(look => look.engine === _.engine));
    if ((model.audit.length || rest.length && outcome.state !== "failed") && !busy && !multiple && !options.direct) out.push(h("section", { class: "card" }, h("h2", {}, "What was tested"), model.audit.map(_ => h("div", { class: "audit" }, h("b", { class: "mono ellipsis", title: _.name }, _.name), h("span", { class: "small muted" }, placeName(_.place)), others ? h("span", { class: "checks" }, _.checks.map(check => h("span", { class: "check-kind " + check.status, title: flawOf(check.engine).name + ": " + AUDIT[check.status] }, icon({ injectable: "bug", clean: "check" }[check.status] || "clock", 12), check.label))) : h("span", { class: "small " + _.status }, AUDIT[_.status]),
      _.status === "untested" && h("button", { title: "sqlmap stops at the first injectable parameter", onclick: once(() => launch("scan", { options: Object.assign({}, options, _.place === "Cookie" ? { testParameter: _.name, level: Math.max(options.level || 1, 2) } : /header/i.test(_.place) ? { headers: options.headers.split(/\\n|\r?\n/).map(x => x.split(":")[0].trim() === _.name ? x.trim() + "*" : x).join("\n") } : { testParameter: _.name }) })) }, "Test it too"))),
      rest.length > 0 && !more && h("div", { class: "row rest" }, h("span", { class: "small muted" }, "Look for more:"), rest.map(_ => h("button", { class: "chip", title: _.name + ". " + _.about, onclick: () => act("check", { value: _.engine }) }, _.label)),
        rest.length > 1 && h("button", { class: "link small", title: "One after another", onclick: once(async () => { for (const { engine } of rest) await api(S.view + "/action", { kind: "check", value: engine }); await poll(); }) }, "All of them"))));
    return [hero, h("div", { class: "columns" + (aside.length ? "" : " single") }, h("div", { class: "main" }, out), aside.length > 0 && h("aside", {}, aside))];
  });

  // Asked for by a click, hence it should not end up out of the sight
  if (S.proving === S.view && !proving) {
    S.proving = null;
    if ($("proof")) $("proof").scrollIntoView({ behavior: "smooth", block: "start" });
  }

  // Note: only new lines are added, hence the text inside of the others can be selected
  if ($("feed")) {
    const fresh = feed.filter(_ => _.id > ($("feed")._last || 0));
    $("feed").append(...fresh.map(logLine));
    while ($("feed").children.length > 12) $("feed").firstChild.remove();
    if (fresh.length) $("feed")._last = fresh[fresh.length - 1].id;
  }
}

function proofFacts(text) {
  const pick = regex => (regex.exec(text) || [])[1], ways = pick(/^- Confirmed by: (.+)$/m), requests = pick(/^- (\d+) requests spent/m), time = pick(/^- Verified: (.+?) UTC/m);
  return [ways && plural(ways.split(", ").length, "technique") + " confirmed", requests && plural(Number(requests), "request"), time && "proven on " + when(Date.parse(time.replace(" ", "T") + "Z") / 1000)].filter(_ => _).join(" \u00b7 ");
}

/* data */

function dataView() {
  return h("div", { class: "data" },
    h("div", { class: "tree" }, h("div", { class: "tools" }, h("input", { type: "text", placeholder: "Filter tables", "aria-label": "Filter tables", value: S.filter, oninput: e => { S.filter = e.target.value; updateData(); } }),
      h("input", { type: "text", placeholder: "Find columns (e.g. password)", "aria-label": "Find columns in all databases", title: "Looks through all databases. Press Enter to start", hidden: S.active && !injectable() && (incoming(S.active) || Object.keys(S.active.model.sources).length > 0) || S.active && !S.active.model.can.search, onkeydown: e => { if (e.key === "Enter" && e.target.value.trim() && injectable()) act("search", { value: e.target.value.trim() }); } })), h("div", { class: "items", id: "tree" })),
    h("div", { class: "sheet", id: "sheet" }, h("div", { class: "bar", id: "bar" }), h("div", { class: "gridwrap", id: "grid" })));
}

const working = (kind, text) => S.active.jobs.some(_ => _.kind === kind && ["queued", "running"].includes(_.status) && (!text || _.label.endsWith(" " + text)));
// Shipped with the DBMS, hence rarely of any interest
const SYSTEM_DBS = /^(information_schema|performance_schema|mysql|sys|pg_catalog|pg_toast|master|model|msdb|tempdb|system|xdb|ctxsys|mdsys|wmsys|outln|dbsnmp|appqossys|gsmadmin_internal|ordsys|orddata|olapsys|lbacsys|dvsys|audsys|sysibm|syscat|sysstat|systools|syspublic|rdb\$.*)$/i;
const SYSTEM_TABLES = /^(information_schema|sys)\./i;                         // NOTE: names of some DBMSes (e.g. Microsoft SQL Server) are prefixed with a schema
const userDbs = model => model.dbs.filter(_ => _ === model.info.CURRENT_DB || !SYSTEM_DBS.test(_));
const SENSITIVE = /pass|pwd|secret|token|session|cred|card|cvv|iban|ssn|salary|user|account|admin|member|customer|email|phone/i;
const SENSITIVE_COLUMN = /pass|pwd|hash|salt|secret|token|card|cvv|iban|ssn|salary|email|phone|birth/i;
const fullName = (db, table) => [db, table].filter(_ => _).join(".") || "current database";

function updateData() {
  const { model, jobs, multiple } = S.active;
  const active = jobs.filter(_ => ["queued", "running"].includes(_.status) && !_.background).map(_ => _.label), current_ = S.active.current, values = current_ && current_.kind === "tables" ? current_.values : [];
  const sources = Object.keys(model.sources), dbs = [...new Set([...model.dbs, ...Object.keys(model.tables)])].filter(_ => !sources.includes(_));
  const current = model.info.CURRENT_DB;
  if (!dbs.length && injectable()) dbs.push(current && (slow() || working("overview")) ? current : "");
  if (S.open[""] && !dbs.includes("")) { S.open[""] = false; S.open[dbs.includes(current) ? current : dbs[0]] = true; }
  const rank = _ => _ === current ? 0 : SYSTEM_DBS.test(_) ? 2 : 1, system = dbs.filter(_ => rank(_) === 2);
  dbs.sort((a, b) => rank(a) - rank(b));
  dbs.push(...sources);
  for (const source of sources) if (S.open[source] === undefined) S.open[source] = true;
  if (!injectable() && !multiple && (S.table === null || S.auto) && sources.length) { const names = Object.keys(model.tables[sources[0]]).filter(_ => !["Schema", "Tables"].includes(_)).sort((a, b) => (model.tables[sources[0]][b].count || 0) - (model.tables[sources[0]][a].count || 0)); if (names.length) { S.db = sources[0]; S.table = names[0]; S.auto = true; } }

  // There is a high chance that this one is of interest
  if (!S.opened[S.view] && injectable() && !multiple && !active.length && (current || !working("overview"))) {
    S.opened[S.view] = true;
    const db = dbs.includes(current) ? current : dbs.length === 1 ? dbs[0] : null;
    if (db !== null) { S.open[db] = true; if (!model.listed.includes(db)) act("tables", { db }); }
  }

  paint($("tree"), [dbs, model.tables, model.listed, model.found, S.open, S.filter, S.db, S.table, active, injectable(), values, incoming(S.active)], () => {
    if (!injectable() && !sources.length) return h("p", { class: "sub" }, incoming(S.active) ? "Reading the data\u2026" : "Available once the target turns out to be injectable.");
    const needle = S.filter.toLowerCase(), found = model.found;
    return [found && [h("div", { class: "sub heading" }, "Columns like \u201c" + found.value + "\u201d" + (found.items.length ? "" : ["queued", "running"].includes(found.status) ? ": searching\u2026" : found.status === "stopped" ? ": stopped" : ": " + (found.message || "none found"))),
      found.items.map(_ => h("button", { class: "item", title: fullName(_.db, _.table) + "." + _.column, onclick: () => { S.open[_.db] = true; pick(_.db, _.table); } }, h("span", { class: "ellipsis" }, fullName(_.db, _.table)), h("span", { class: "count" }, _.column))), h("div", { class: "sub heading" }, "Databases")], dbs.map(db => {
      const tables = model.tables[db], names = tables ? Object.keys(tables).sort((a, b) => SYSTEM_TABLES.test(a) - SYSTEM_TABLES.test(b) || (a < b ? -1 : 1)).filter(_ => !needle || _.toLowerCase().includes(needle)) : [];
      const open = S.open[db] || (needle && names.length > 0), listed = model.listed.includes(db), loading = !listed && working("tables", fullName(db));
      if (needle && !names.length) return null;
      return [system.length < dbs.length - sources.length && db === system[0] && h("div", { class: "sub heading" }, "System databases"), h("button", { class: "item" + (rank(db) === 2 ? " muted" : ""), "aria-expanded": String(!!open), onclick: () => { S.open[db] = !open; if (!open && !listed && !loading) act("tables", { db }); updateData(); } },
        h("span", { class: "arrow" }, open ? "\u25be" : "\u25b8"), icon("data", 14), h("span", { class: "ellipsis" }, dbLabel(db)), db && db === model.info.CURRENT_DB && h("span", { class: "badge accent" }, "current"), listed && !sources.includes(db) && h("span", { class: "count" }, plural(Object.keys(tables).length, "table"))),
      open && loading && [values.filter(_ => !/^\d+$/.test(_)).map(_ => h("div", { class: "item table muted" }, icon("table", 14), h("span", { class: "ellipsis" }, _))), h("div", { class: "sub" }, slow() ? "Reading names letter by letter\u2026" : "Loading\u2026")],
      open && listed && names.length > 0 && !needle && !sources.includes(db) && h("div", { class: "sub links" }, Object.values(tables).some(_ => rowsOf(_) === null) && (working("count", fullName(db)) ? "Counting\u2026" : h("button", { class: "link", title: "Shows number of rows next to each table", onclick: () => act("count", { db }) }, "Count rows")),
        working("dump", fullName(db)) ? "Getting everything\u2026" : h("button", { class: "link", title: "Retrieves all rows of all tables", onclick: async () => { if (await ask("Get everything from " + dbLabel(db) + "?", "Retrieves all rows of " + plural(names.length, "table") + ". This can take long and leaves a lot of traces.", "Get all rows")) act("dump", { db }); } }, "Get everything")),
      open && !loading && names.map(name => h("button", { class: "item table" + (S.db === db && S.table === name ? " on" : ""), title: name, onclick: () => pick(db, name) },
        icon("table", 14), h("span", { class: "ellipsis" }, name), SENSITIVE.test(name) && rank(db) !== 2 && !SYSTEM_TABLES.test(name) && h("span", { class: "hot", title: "Could hold sensitive data" }, icon("key", 13)), h("span", { class: "count" }, rowsOf(tables[name]) === null ? tables[name].loaded && !tables[name].where ? tables[name].loaded + "+" : tables[name].next === null && !tables[name].where ? "0" : "" : rowsOf(tables[name]).toLocaleString()))),
      open && !loading && !(tables && names.length) && (h("div", { class: "sub" }, (S.active.model.warnings.filter(_ => _.label.endsWith(" " + fullName(db)) && jobs.some(job => job.id === _.id && job.kind === "tables")).map(_ => _.message.replace(/^./, x => x.toUpperCase()).replace(/\.?$/, ". ")).pop() || (tables ? "No tables. " : "Nothing retrieved. ")), h("button", { class: "link", onclick: () => act("tables", { db }) }, "Retry"), " or ", h("button", { class: "link", onclick: () => act("guess", { db }) }, "guess common names"))),
      open && !loading && !listed && names.length > 0 && h("div", { class: "sub" }, h("button", { class: "link", onclick: () => act("tables", { db }) }, "List all tables"))];
    }), incoming(S.active) && h("div", { class: "sub reading" }, h("span", { class: "dot busy" }), "Looking for more\u2026")];
  });
  updateSheet();
}

// Number of rows in the table (NOTE: known without counting too if everything was retrieved)
const rowsOf = _ => _.count || (!_.where && _.loaded && _.next === null ? _.loaded : _.count);
const tableKey = (db, table) => S.view + "\0" + db + "\0" + table;              // Note: the same table can exist at some other target too

function pick(db, table) {
  S.db = db; S.table = table; S.page = 0; S.auto = false;
  const info = S.active.model.tables[db][table];
  delete S.find[tableKey(db, table)];
  if (!Object.keys(info.columns).length && !info.loaded) act("columns", { db, table });
  updateData();
}

const isNumber = _ => /^-?\d+(\.\d+)?$/.test(_);
const PAGE = 200;
let gridSerial = 0;

function updateSheet() {
  const info = S.table !== null && (S.active.model.tables[S.db] || {})[S.table];
  if (!info) {
    gridSerial++;
    paint($("bar"), "none", () => []); $("bar").hidden = true;
    const finding = injectable() && working("tables") && !S.active.model.listed.length || !S.active.model.info.CURRENT_DB && working("overview");
    const worth = Object.entries(S.active.model.tables).filter(([db]) => db === S.active.model.info.CURRENT_DB || !SYSTEM_DBS.test(db)).flatMap(([db, tables]) => Object.keys(tables).filter(_ => SENSITIVE.test(_) && !SYSTEM_TABLES.test(_)).map(_ => [db, _])).slice(0, 12);
    paint($("grid"), ["none", injectable(), finding, slow(), worth, incoming(S.active)], () => !injectable() && incoming(S.active) ? h("div", { class: "empty" }, icon("table", 40), h("h2", { class: "reading" }, h("span", { class: "dot busy" }), "Reading the data\u2026"), h("p", { class: "muted" }, "It can take a minute or more, as some of it is read letter by letter. It shows up in here on its own."))
      : !injectable() ? h("div", { class: "empty" }, icon("table", 40), h("h2", {}, "Nothing to browse yet"), h("p", { class: "muted" }, "Databases and tables show up in here once SQL injection is found."), h("button", { onclick: () => openTab("findings") }, "Go to Findings"))
      : finding ? h("div", { class: "empty" }, icon("table", 40), h("h2", {}, "Looking for tables\u2026"), h("p", { class: "muted" }, slow() ? "Only a time-based technique works here, so names are read letter by letter and that takes minutes. They show up on the left as they come. Everything else can be used in the meantime, and nothing is lost if you stop it." : "They show up on the left."))
      : h("div", { class: "empty" }, icon("table", 40), h("h2", {}, "Pick a table"), h("p", { class: "muted" }, "Open a database on the left and choose a table. Only what you open is retrieved from the target, so nothing is dumped behind your back."), worth.length > 0 && h("div", { class: "row" }, h("span", { class: "small muted" }, "Worth a look:"), worth.map(([db, name]) => h("button", { class: "chip", title: fullName(db, name), onclick: () => { S.open[db] = true; pick(db, name); } }, name)))));
    return;
  }
  $("bar").hidden = false;
  if (S.active.model.sources[S.db]) return drawRecords(info);
  const key = tableKey(S.db, S.table), name = fullName(S.db, S.table), chosen = S.columns[key] || (S.columns[key] = []), columns = Object.keys(info.columns).sort((a, b) => (b.toLowerCase() === "id") - (a.toLowerCase() === "id"));
  const loading = working("rows", name) || working("dump", fullName(S.db)), waiting = working("columns", name), counting = working("count", name) || working("count", fullName(S.db));
  const step = slow() ? 5 : 50, hashes = info.loaded > 0 && !info.cracked && S.hashes[key], cracking = working("crack", name), whole = info.loaded > 0 && info.next === null && info.first === 1 && !info.where && !info.selected, same = (S.where[key] || "") === (info.where || "") && (whole || [...chosen].sort().join() === [...(info.selected || [])].sort().join());
  const get = (start, limit, fresh) => { S.page = 0; S.where[key] = (S.where[key] || "").replace(/^\s*where\s+/i, ""); act("rows", { db: S.db, table: S.table, start, limit, fresh: !!fresh, columns: chosen.length && !(whole && same) ? columns.filter(_ => chosen.includes(_)) : null, where: (S.where[key] || "").trim() || null }); };
  const next = () => act("rows", { db: S.db, table: S.table, start: info.next, limit: step, columns: info.selected, where: info.where });
  const shown = S.wide[key] || columns.length <= 14 ? columns : columns.filter((_, i) => i < 12 || chosen.includes(_)), total = info.where ? null : rowsOf(info), nothing = !loading && !info.loaded && info.next === null && !info.where;

  paint($("bar"), [key, info, chosen, loading, waiting, counting, shown.length, hashes, cracking, step], () => [
    h("div", { class: "row" }, h("h2", { class: "mono" }, name), h("span", { class: "row grow small muted" }, info.loaded > 0 ? [(!total && info.next ? "first " : "") + info.loaded.toLocaleString() + (total ? " of " + total.toLocaleString() : "") + (total === 1 || (!total && info.loaded === 1) ? " row" : " rows") + (info.where ? " where " + info.where : ""), (info.cracked || info.passwords > 0) && h("span", { class: info.passwords ? "cracked" : null }, info.passwords ? plural(info.passwords, "password") + " cracked" : "None of the hashes is in the wordlist"), total > 0 && h("progress", { max: total, value: String(info.loaded), "aria-label": "Retrieved rows" })] : nothing ? "0 rows" : info.count === null ? "" : plural(info.count, "row"),
      info.count === null && !total && !nothing && (counting ? "counting\u2026" : h("button", { class: "small", onclick: () => act("count", { db: S.db, table: S.table }) }, "Count rows"))),
      info.loaded > 0 && [h("input", { type: "text", class: "find", placeholder: "Search in rows", "aria-label": "Search in retrieved rows", value: S.find[key] || "", oninput: e => { S.find[key] = e.target.value; S.page = 0; searchRows(); } }),
        h("button", { title: "Retrieved rows", onclick: () => exportRows("csv") }, icon("download"), "CSV"), h("button", { title: "Retrieved rows", onclick: () => exportRows("json") }, icon("download"), "JSON")]),
    columns.length > 0 && h("div", { class: "row" }, h("span", { class: "small muted" }, "Columns:"), h("button", { class: "chip", "aria-pressed": String(!chosen.length), onclick: () => { S.columns[key] = []; updateSheet(); } }, "all"),
      shown.map(_ => h("button", { class: "chip", title: info.columns[_] || "", "aria-pressed": String(chosen.includes(_)), onclick: () => { S.columns[key] = chosen.includes(_) ? chosen.filter(x => x !== _) : [...chosen, _]; updateSheet(); } }, _)),
      columns.length > 14 && h("button", { class: "link small", onclick: () => { S.wide[key] = !S.wide[key]; updateSheet(); } }, S.wide[key] ? "fewer" : "+" + (columns.length - shown.length) + " more")),
    h("div", { class: "row" }, h("input", { type: "text", class: "mono grow", placeholder: "WHERE\u2026 (optional, e.g. role='admin')", "aria-label": "Condition", value: S.where[key] || "", oninput: e => { S.where[key] = e.target.value; }, onkeydown: e => { if (e.key === "Enter") get(1, step); } }),
      h("button", { class: info.loaded || nothing ? "" : "primary", disabled: loading || waiting, title: info.loaded && same ? "Retrieves the same rows again, as they could have changed in the meantime" : null, onclick: () => get(1, !same ? step : info.loaded && info.next === null && info.first === 1 ? 0 : Math.max(step, info.loaded), same && (info.loaded || nothing)) }, (info.loaded || nothing) && same ? "Reload" : info.loaded ? "Apply" : "Get first " + step + " rows"),
      info.loaded > 0 && info.next && (info.where || info.count === null || info.next <= info.count) && h("button", { class: "primary", disabled: loading, onclick: next }, "Next " + step),
      info.whole > 0 && h("button", { disabled: loading, title: "They are still here, so nothing gets sent to the target", onclick: guard(async () => { S.where[key] = ""; S.columns[key] = []; S.page = 0; await api(S.view + "/dismiss", { db: S.db, table: S.table }); $("bar")._key = null; await poll(); }) }, "Back to all " + plural(info.whole, "row")),
      !(same && info.loaded && info.next === null) && h("button", { disabled: loading || waiting, title: "Retrieves the whole table", onclick: () => get(1, 0) }, "Get all"),
      (hashes || cracking) && h("button", { disabled: cracking, title: "Tries the retrieved hashes against a wordlist. Nothing is sent to the target. Can take long for the strong ones", onclick: () => act("crack", { db: S.db, table: S.table, start: info.first, limit: info.loaded, columns: info.selected, where: info.where }) }, icon("key"), cracking ? "Cracking\u2026" : "Crack hashes")),
    slow() && h("p", { class: "small muted slow" }, icon("clock", 14), "Only a time-based technique works here, so every letter takes seconds. Pick just the columns you need, or use a condition."),
  ]);
  if (info.message && !loading && S.seen[key] !== info.message) {               // Note: otherwise previous rows would look like the answer
    gridSerial++;
    paint($("grid"), ["message", key, info.message], () => h("div", { class: "empty" }, icon("alert", 40), h("h2", {}, "No rows came back"), h("p", {}, info.message), /^unable to retrieve the rows/.test(info.message) && h("p", { class: "small muted" }, "Either nothing matches the condition, or it is not valid (e.g. a misspelled column)."),
      info.loaded > 0 && h("div", {}, h("button", { onclick: () => { S.seen[key] = info.message; updateSheet(); } }, "Show the " + plural(info.loaded, "row") + " from before"))));
    return;
  }
  if (loading) delete S.seen[key];
  drawGrid(key, info, columns, loading || waiting, name);
}

// Data retrieved through the flaws other than SQL injection (Note: there is nothing more to ask for)
function drawRecords(info) {
  const key = tableKey(S.db, S.table), engine = S.active.model.sources[S.db], file = slug(S.table);
  paint($("bar"), [key, info, incoming(S.active)], () => [h("div", { class: "row" }, h("h2", {}, S.table), h("span", { class: "row grow small muted" }, info.text ? "" : plural(info.loaded, "row"), info.note && " \u00b7 " + info.note, h("span", { class: "badge" }, flawOf(engine).label), incoming(S.active) && h("span", { class: "reading" }, h("span", { class: "dot busy" }), "Still reading, there can be more")),
    info.text ? h("button", { onclick: guard(async () => save(file + ".txt", (await api(S.view + "/rows", { db: S.db, table: S.table, limit: 1 })).result.rows[0][0], "text/plain")) }, icon("download"), "Save")
      : [h("input", { type: "text", class: "find", placeholder: "Search in rows", "aria-label": "Search in retrieved rows", value: S.find[key] || "", oninput: e => { S.find[key] = e.target.value; S.page = 0; searchRows(); } }), h("button", { title: "Retrieved rows", onclick: () => exportRows("csv") }, icon("download"), "CSV"), h("button", { title: "Retrieved rows", onclick: () => exportRows("json") }, icon("download"), "JSON")])]);
  if (!info.text) return drawGrid(key, info, Object.keys(info.columns), false, S.table);
  const serial = ++gridSerial, view = S.view;
  if ($("grid")._key === JSON.stringify([key, info])) return;
  api(view + "/rows", { db: S.db, table: S.table, limit: 1 }).then(({ result }) => { if (serial === gridSerial && view === S.view) paint($("grid"), [key, info], () => h("pre", { class: "text" }, result.rows[0][0])); }, ex => toast(ex.message));
}

const searchRows = debounce(() => { if ($("grid") && S.active) updateSheet(); }, 200);

// Values that already came back from the target (NOTE: only for those retrieved bit by bit)
function soFar(kinds, name) {
  const current = S.active.current;
  if (!current || !kinds.includes(current.kind) || !current.label.endsWith(" " + name)) return [];
  const start = current.values.findIndex(_ => !/^\d+$/.test(_)), values = start < 0 ? [] : current.values.slice(start);        // NOTE: starts with (internal) counts
  return [...values, ...(current.partial && !/^\d+$/.test(current.partial) ? [current.partial + "\u2026"] : [])];
}

// Columns that are already here don't have to be retrieved again
function onlyChosen(result) {
  const chosen = S.columns[tableKey(S.db, S.table)] || [], keep = result.columns.map((_, i) => i).filter(i => chosen.includes(result.columns[i]));
  if (!keep.length) return;
  result.columns = keep.map(i => result.columns[i]);
  result.rows = result.rows.map(row => keep.map(i => row[i]));
}

async function drawGrid(key, info, columns, loading, name) {
  const last = S.active.jobs.filter(_ => _.kind === "rows" && _.label.endsWith(" of " + name)).pop(), stopped = last && last.status === "stopped", so = soFar(["columns", "rows"], name), sort = S.sort[key] || {}, text = S.find[key] || "", stamp = [so, stopped, key, info.loaded, info.columns, S.page, loading, sort, text, S.columns[key], (S.active.jobs.filter(_ => ["rows", "crack"].includes(_.kind) && ["done", "stopped"].includes(_.status)).length)];
  if ($("grid")._key === JSON.stringify(stamp)) return;
  const serial = ++gridSerial, view = S.view;
  let result = null;
  if (info.loaded) try { result = (await api(view + "/rows", { db: S.db, table: S.table, offset: S.page * PAGE, limit: PAGE, sort: sort.column, reverse: sort.reverse, text })).result; } catch (ex) { return toast(ex.message); }
  if (serial !== gridSerial || view !== S.view) return;
  if (result) onlyChosen(result);
  const numeric = result ? result.columns.map((_, i) => result.rows.some(row => row[i]) && result.rows.every(row => row[i] === null || isNumber(row[i]))) : [];
  if (result) S.hashes[key] = result.rows.some(row => row.some(_ => _ && HASH.test(_)));
  paint($("grid"), stamp, () => {
    const incoming = so.length > 0 && h("div", { class: "so-far" }, h("div", { class: "small muted" }, "Retrieved so far"), h("div", { class: "row" }, so.map(_ => h("code", {}, _))));
    if (!result) {
      if (!columns.length) return [h("div", { class: "empty muted" }, loading ? "Retrieving columns\u2026" : "Columns are not known."), incoming];
      return [h("table", { class: "grid" }, h("thead", {}, h("tr", {}, columns.map(_ => h("th", {}, _, h("small", {}, info.columns[_] || ""))))), h("tbody", {}, h("tr", {}, h("td", { class: "null", colspan: columns.length }, loading ? "Retrieving rows\u2026" : !info.loaded && stopped ? "Stopped before the first row was complete. Get the rows again to continue from there" : info.next === undefined ? "No rows retrieved yet" : "No rows" + (info.where ? " where " + info.where : " in the table"))))), incoming];
    }
    // First click sorts, second one reverses, while the third one restores the original order
    const order = _ => { S.sort[key] = sort.column !== _ ? { column: _ } : sort.reverse ? {} : { column: _, reverse: true }; S.page = 0; updateSheet(); };
    return [h("table", { class: "grid" }, h("thead", {}, h("tr", {}, h("th", { class: "n" }, "#"), result.columns.map((_, i) => h("th", { class: numeric[i] ? "num" : null, "aria-sort": sort.column !== _ ? null : sort.reverse ? "descending" : "ascending" }, h("button", { title: "Sort", onclick: () => order(_) }, SENSITIVE_COLUMN.test(_) && h("span", { class: "hot", title: "Could hold sensitive data" }, icon("key", 12)), _, sort.column === _ && h("span", { class: "arrow" }, sort.reverse ? " \u25be" : " \u25b4")), h("small", {}, info.columns[_] || ""))))),
      h("tbody", {}, result.rows.map((row, i) => h("tr", {}, h("td", { class: "n" }, h("button", { title: "Show the whole row", onclick: () => showRow(name, result, i, info.columns) }, result.numbers[i])), row.map((_, i) => cell(_, numeric[i])))))),
    !result.total && h("p", { class: "empty muted" }, "None of the retrieved rows contains that."),
    result.total > PAGE && h("div", { class: "row empty" }, h("div", { class: "row" }, h("button", { disabled: !S.page, onclick: () => { S.page--; updateSheet(); } }, "Previous"), h("span", { class: "small muted" }, "Showing " + (S.page * PAGE + 1) + "\u2013" + Math.min(result.total, (S.page + 1) * PAGE) + " of " + result.total.toLocaleString() + " retrieved"), h("button", { disabled: (S.page + 1) * PAGE >= result.total, onclick: () => { S.page++; updateSheet(); } }, "Next"))), loading && incoming];
  });
}

// Note: successfully cracked hashes are presented by sqlmap as 'hash (password)', while an ordinary text can look like that too (e.g. 'Mozilla/5.0 (X11)')
const HASHES = "(?:(?:\\*|0x|md5|[st]:)?(?!\\d+(?: |$))[0-9a-fA-F]{16,160}(?::[^\\s]{2,32})?|(?:\\$|md5\\$|sha1\\$|pbkdf2|scrypt:|SCRAM-SHA|\\{S?SHA\\d*\\})[^\\s]{16,}|[A-Za-z0-9+/]{22,86}={1,2}|(?=\\S*\\d)(?=\\S*[a-z])(?=\\S*[A-Z])[./0-9A-Za-z]{12}[.26AEIMQUYcgkosw])";
const HASH = new RegExp("^" + HASHES + "$"), CRACKED = new RegExp("^(" + HASHES + ") \\((.*)\\)$", "s");

function cell(value, numeric) {
  if (value === null) return h("td", { class: "null", onclick: () => copy("", "Empty value") }, "NULL");
  const match = CRACKED.exec(value), shown = value.replace(/\r\n|[\r\n]/g, "\u21b5").replace(/\t/g, "\u21e5").replace(/[\x00-\x1f]/g, "\ufffd");
  return h("td", { class: numeric === true ? "num" : null, title: value.length > 40 || shown !== value ? value : null, onclick: () => copy(value, "Value") }, match ? [match[1], h("span", { class: "cracked", title: "Cracked password" }, match[2])] : shown);
}

// One row with a column per line, as the wide ones don't fit into the table
function showRow(name, result, i, types) {
  popup("Row", redraw => [h("h2", {}, "Row " + result.numbers[i]), h("p", { class: "mono" }, name),
    h("dl", { class: "record" }, result.columns.map((column, x) => {
      const value = result.rows[i][x], match = value !== null && CRACKED.exec(value);
      return [h("dt", {}, column, h("small", {}, types[column] || "")), h("dd", { class: value === null || value === "" ? "null" : null, title: "Click to copy", onclick: () => copy(value || "", "Value") }, value === null ? "NULL" : value === "" ? "(empty)" : match ? [match[1], " ", h("span", { class: "cracked", title: "Cracked password" }, match[2])] : value)];
    })),
    h("div", { class: "row" }, h("button", { disabled: !i, onclick: () => { i--; redraw(); } }, "Previous"), h("button", { disabled: i + 1 >= result.rows.length, onclick: () => { i++; redraw(); } }, "Next"))]);
}

const exportRows = guard(async type => {
  const key = tableKey(S.db, S.table), sort = S.sort[key] || {}, text = S.find[key] || "", { result } = await api(S.view + "/rows", { db: S.db, table: S.table, limit: 0, sort: sort.column, reverse: sort.reverse, text });
  if (!result.rows.length) return toast("There is nothing to save, as none of the rows contains \u201c" + text + "\u201d");
  if (text) toast("Only the " + plural(result.rows.length, "row") + " containing \u201c" + text + "\u201d got saved");
  onlyChosen(result);
  // Cracked passwords get a column of their own, so that the hashes can be used elsewhere (e.g. in hashcat)
  for (let i = result.columns.length - 1; i >= 0; i--) {
    if (!result.rows.some(row => CRACKED.test(row[i] || ""))) continue;
    result.columns.splice(i + 1, 0, result.columns[i] + "_cracked");
    for (const row of result.rows) { const match = CRACKED.exec(row[i] || ""); row.splice(i, 1, match ? match[1] : row[i], match ? match[2] : null); }
  }
  // Note: a value looking like a formula would be run by a spreadsheet, hence the apostrophe in front of it (JSON has the exact values)
  const name = slug(fullName(S.db, S.table)), safe = _ => /^[=@\t\r]|^[+-](?![\d .()-]*$)/.test(_) ? "'" + _ : String(_), quote = _ => _ === null ? "" : _ === "" ? '""' : /[",\r\n]/.test(safe(_)) ? '"' + safe(_).replace(/"/g, '""') + '"' : safe(_);
  // Note: without the mark in front of it, Excel garbles everything but English
  const mark = /[^\x00-\x7f]/.test(JSON.stringify([result.columns, result.rows])) ? "\ufeff" : "";
  if (type === "csv") save(name + ".csv", mark + [result.columns, ...result.rows].map(_ => _.map(quote).join(",")).join("\r\n") + "\r\n", "text/csv");
  else save(name + ".json", JSON.stringify(result.rows.map(row => Object.fromEntries(result.columns.map((_, i) => [_, row[i]]))), null, 2), "application/json");
});

/* SQL and system */

const CHANGES = /^\s*(insert|update|delete|drop|alter|create|truncate|replace|merge|grant|revoke|exec|execute|call)\b/i;
const stacked = () => S.active.options.direct || S.active.model.targets.some(target => target.injections.some(_ => (_.data || []).some(way => /stacked/i.test(way.technique))));

function prompt(kind, field, label, button, placeholder, multiline) {
  const run = async () => { const value = S[field].trim(); if (value && !blocked() && (kind !== "sql" || !CHANGES.test(value) || await ask("Run a statement that changes something?", "It can change or delete data on the target, and that can't be taken back.", "Run"))) act(kind, { value }); };
  return h("fieldset", { class: "row nowrap" }, h(multiline ? "textarea" : "input", { id: field, type: multiline ? null : "text", class: "mono grow", rows: multiline ? 3 : null, spellcheck: "false", "aria-label": label, placeholder, value: S[field],
    oninput: e => { S[field] = e.target.value; }, onkeydown: e => { if (e.key === "Enter" && (!multiline || e.ctrlKey || e.metaKey)) { e.preventDefault(); run(); } } }), h("button", { class: "primary", onclick: run }, button));
}

const QUERIES = [
  [/mysql|mariadb|tidb/i, ["SELECT @@version, @@hostname, @@datadir", "SELECT user, host FROM mysql.user", "SELECT table_schema, COUNT(*) FROM information_schema.tables GROUP BY table_schema"]],
  [/postgres|cockroach|redshift/i, ["SELECT version()", "SELECT usename, usesuper FROM pg_user", "SELECT schemaname, tablename FROM pg_tables"]],
  [/microsoft sql|sybase/i, ["SELECT @@version", "SELECT name FROM master..sysdatabases", "SELECT name FROM master..syslogins"]],
  [/oracle/i, ["SELECT banner FROM v$version", "SELECT username FROM all_users", "SELECT owner, table_name FROM all_tables"]],
  [/sqlite/i, ["SELECT sqlite_version()", "SELECT name, sql FROM sqlite_master"]],
  [/clickhouse/i, ["SELECT version()", "SELECT name FROM system.users", "SELECT database, name, total_rows FROM system.tables"]],
  [/\bh2\b/i, ["SELECT H2VERSION()", "SELECT user_name, is_admin FROM information_schema.users", "SELECT table_schema, table_name FROM information_schema.tables"]],
  [/firebird/i, ["SELECT rdb$get_context('SYSTEM', 'ENGINE_VERSION') FROM rdb$database", "SELECT sec$user_name, sec$admin FROM sec$users", "SELECT rdb$relation_name FROM rdb$relations"]],
];

// Names of the columns (null if not obvious)
function columnNames(query, count) {
  const match = /^\s*select\s+(?:distinct\s+|all\s+)?([\s\S]+?)(?:\s+from\s[\s\S]*)?;?\s*$/i.exec(query), names = [""];
  let depth = 0, quote = "";
  for (const char of match ? match[1] : "") {
    if (quote) quote = char === quote ? "" : quote;
    else if ("'\"`".includes(char)) quote = char;
    else if (char === "(") depth++;
    else if (char === ")") depth--;
    if (char === "," && !depth && !quote) names.push(""); else names[names.length - 1] += char;
  }
  return names.length === count && !depth && !names.some(_ => /\*\s*$/.test(_)) ? names.map(_ => { const alias = /\sas\s+([\w"`]+)\s*$/i.exec(_) || /[\w)"'`]\s+(?!(?:end|null)\s*$)([a-z_]\w*|`[^`]+`|"[^"]+")\s*$/i.exec(_); return (alias ? alias[1] : _).trim().replace(/^["`]|["`]$/g, ""); }) : null;
}

function blocked() { return S.active && (S.active.multiple || (!injectable() && !Object.keys(S.active.model.abilities).length)); }

// Nothing can be asked as long as there is nobody to answer
function updateFields(disabled) { for (const el of $("pane").querySelectorAll("fieldset")) el.disabled = !!disabled; }

function sqlView() {
  return h("div", { class: "page" }, h("div", { class: "stack" }, h("h2", {}, "Run SQL on the target"), prompt("sql", "sql", "SQL statement", "Run", "SELECT user, host FROM mysql.user", true), h("div", { class: "row", id: "examples" }), h("p", { class: "small muted" }, "Ctrl+Enter to run. Statements other than SELECT work only if the target allows stacked queries.")), h("div", { class: "stack", id: "history" }));
}

// Content of the file retrieved from the target
function fileOutput(item) {
  const key = S.view + "/" + item.id, file = S.files[key];
  if (!file) {
    S.files[key] = {};
    api(S.view + "/file", { job: item.id }).then(({ content }) => { S.files[key] = { bytes: Uint8Array.from(atob(content), _ => _.charCodeAt(0)) }; }, ex => { S.files[key] = { error: ex.message }; }).then(updateWorkspace);
  }
  if (!file || (!file.bytes && !file.error)) return h("pre", { class: "muted" }, "Loading\u2026");
  if (file.error) return h("pre", { class: "muted" }, file.error);
  if (file.bytes.includes(0)) return h("pre", { class: "muted" }, "Binary file (" + plural(file.bytes.length, "byte") + "). Save it to have a look.");
  return h("pre", {}, new TextDecoder().decode(file.bytes.subarray(0, 200000)), file.bytes.length > 200000 && h("span", { class: "muted" }, "\n\u2026 the rest is left out here. Save it to have a look."));
}

function output(item) {
  if (item.output === null || item.output === "" || item.output.length === 0) return h("pre", { class: "muted" }, { queued: "Waiting\u2026", running: "Running\u2026", stopped: "Stopped" }[item.status] || (item.kind === "sql" && Array.isArray(item.output) ? "The statement is fine, but it returned no rows." : item.kind === "sql" && CHANGES.test(item.input) && !stacked() ? "Not executed. Only reading (SELECT) works through this injection, so nothing was changed." : item.kind === "sql" && /^it was not possible to retrieve/.test(item.message || "") ? item.message[0].toUpperCase() + item.message.slice(1) : item.kind === "sql" ? "No output. Either there are no matching rows, or the statement is not valid for this DBMS." : item.kind === "file" ? "Nothing came back. Either there is no such file, or the database server is not allowed to read it." : "No output. Either the command prints nothing, or the database user is not allowed to run it."));
  if (item.kind === "file") return fileOutput(item);
  const rows = Array.isArray(item.output) ? item.output : [item.output];
  if (item.rows && item.rows.rows && item.rows.rows.length) {
    const width = item.rows.rows[0].length, numeric = item.rows.rows[0].map((_, i) => item.rows.rows.every(row => row[i] === null || isNumber(row[i]))), header = item.rows.columns && item.rows.columns.length === width ? item.rows.columns : columnNames(item.input, width);
    return [item.message && h("p", { class: "small failed" }, item.message[0].toUpperCase() + item.message.slice(1)), h("div", { class: "gridwrap" }, h("table", { class: "grid" }, header && h("thead", {}, h("tr", {}, h("th", { class: "n" }, "#"), header.map((_, i) => h("th", { title: _, class: numeric[i] ? "num" : null }, _)))), h("tbody", {}, item.rows.rows.map((row, i) => h("tr", {}, h("td", { class: "n" }, i + 1), row.map((_, i) => cell(_, numeric[i])))))))];
  }
  // Note: a single column stays as it is, as otherwise it would be split at the commas inside of the values
  if (item.kind === "sql" && item.output.every && (columnNames(item.input, 1) || []).length === 1) return [item.message && h("p", { class: "small failed" }, item.message[0].toUpperCase() + item.message.slice(1)), h("pre", {}, rows.map(_ => _ === " " ? "NULL" : String(_)).join("\n"))];
  const names = item.kind === "sql" && rows.length ? columnNames(item.input, String(Array.isArray(rows[0]) ? rows[0].join(",") : rows[0]).split(",").length) : null;
  const split = rows.map(_ => String(Array.isArray(_) ? _.join(",") : _).split(","));
  // Note: columns are joined with a comma. If that is ambiguous, output is shown as is
  if (item.kind === "sql" && rows.length > 1 && split[0].length > 1 && split.every(_ => _.length === split[0].length)) {
    const numeric = split[0].map((_, i) => split.every(row => isNumber(row[i].trim())));
    return h("div", { class: "gridwrap" }, h("table", { class: "grid" }, names && h("thead", {}, h("tr", {}, h("th", { class: "n" }, "#"), names.map((_, i) => h("th", { title: _, class: numeric[i] ? "num" : null }, _)))), h("tbody", {}, split.map((row, i) => h("tr", {}, h("td", { class: "n" }, i + 1), row.map((_, i) => cell(_.trim() === "" && _ !== "" ? null : _, numeric[i])))))));
  }
  return h("pre", {}, rows.map(_ => _ === " " ? "NULL" : typeof _ === "string" ? _ : JSON.stringify(_)).join("\n"));     // Note: same representation of NULL as in dumps
}

function updateSql() {
  const examples = (QUERIES.find(_ => _[0].test(S.active.model.info.DBMS || "")) || [null, []])[1];
  paint($("examples"), examples, () => examples.length > 0 && [h("span", { class: "small muted" }, "Try:"), examples.map(_ => h("button", { class: "chip", onclick: () => { S.sql = $("sql").value = _; $("sql").focus(); } }, sql(_)))]);
  updateFields(blocked());
  updateHistory(["sql"]);
}

function updateHistory(kinds) {
  const items = S.active.model.history.filter(_ => kinds.includes(_.kind)).reverse();
  paint($("history"), [items, S.active.model.warnings, blocked(), items.map(_ => Object.keys(S.files[S.view + "/" + _.id] || {}))], () => blocked() ? h("p", { class: "muted" }, "Available once the target turns out to be injectable.")
    : S.active.model.info.NO_USERS && !kinds.includes("sql") && !Object.keys(S.active.model.abilities).length ? h("div", { class: "empty" }, icon("terminal", 40), h("h2", {}, "No server to look at"), h("p", { class: "muted" }, "SQLite is just a file used by the application, so there are no accounts, files or commands to get to."), h("div", { class: "row" }, h("button", { onclick: () => openTab("data") }, icon("data"), "Browse data"), h("button", { onclick: () => openTab("sql", "sql") }, icon("sql"), "Run SQL")))
    : items.map(item => { const warning = item.output === null && S.active.model.warnings.find(_ => _.id === item.id); return h("div", { class: "entry " + item.kind }, h("header", {}, icon({ sql: "sql", os: "terminal", file: "file" }[item.kind]), h("code", { class: "grow ellipsis", title: item.input }, item.kind === "sql" ? sql(item.input) : item.input), item.output !== null && item.kind === "file" ? (S.files[S.view + "/" + item.id] || {}).bytes && h("button", { class: "plain small", onclick: () => save(item.input.split(/[\\/]/).pop() || "file", S.files[S.view + "/" + item.id].bytes, "application/octet-stream") }, "Save") : item.output !== null && item.output.length > 0 && h("button", { class: "plain small", onclick: () => copy([].concat(item.output).join("\n"), "Output") }, "Copy"), item.warnings > 0 && h("button", { class: "plain small", onclick: () => { S.job = item.id; openTab("log"); } }, plural(item.warnings, "warning"))), warning ? h("pre", { class: "CRITICAL" }, warning.message) : output(item)); }));
}

const LISTS = { USERS: "Users", PASSWORDS: "Password hashes", PRIVILEGES: "Privileges", ROLES: "Roles", STATEMENTS: "Running statements", PROCEDURES: "Stored procedures", LINKS: "Database links", AUDIT: "Security audit", SEARCH: "Search results" };

// Usual values, so that nothing has to be typed in
function tries(field, values) {
  return h("fieldset", { class: "row" }, h("span", { class: "small muted" }, "Try:"), values.map(_ => h("button", { class: "chip", onclick: () => { S[field] = $(field).value = _; $(field).focus(); } }, _)));
}

function systemView() {
  return h("div", { class: "page" },
    h("div", { class: "stack" }, h("h2", {}, "Accounts"), h("fieldset", { class: "row" }, h("button", { onclick: () => act("users") }, icon("user"), "Get users and privileges"), h("button", { id: "hashes", onclick: () => act("passwords") }, icon("key"), "Get password hashes"), h("button", { id: "crack", onclick: () => act("crack") }, icon("bolt"), "Crack the hashes"), h("span", { class: "small muted", id: "cracknote" }, "Cracking is done here with a wordlist, so nothing is sent to the target. Strong hashes take long.")), h("div", { class: "stack", id: "lists" })),
    h("div", { class: "stack" }, h("h2", {}, "Read a file from the server"), prompt("file", "file", "File path", "Read", "/etc/passwd"), tries("file", ["/etc/passwd", "/etc/hostname", "/proc/self/environ", "/proc/self/cmdline", "C:\\Windows\\win.ini"])),
    h("div", { class: "stack" }, h("h2", {}, "Run a command on the server"), prompt("os", "os", "Command", "Run", "id"), tries("os", ["id", "whoami", "uname -a", "ls -la", "ipconfig /all"]), h("p", { class: "small muted", id: "privileged" }, "Both need a privileged database user. For running a command sqlmap may leave a helper (e.g. a UDF or web shell) behind. For an interactive shell use --os-shell in a terminal.")),
    h("div", { class: "stack", id: "history" }));
}

// Presents what is known about the users as a table (NOTE: value is either a list of names, or a list per name)
function userTable(name, value, cracked) {
  const text = _ => typeof _ === "string" ? _ : JSON.stringify(_);
  if (Array.isArray(value)) return h("table", { class: "grid" }, h("tbody", {}, value.map((_, i) => h("tr", {}, h("td", { class: "n" }, i + 1), cell(text(_))))));
  if (value === null || typeof value !== "object") return h("pre", {}, String(value));
  const rows = Object.entries(value).flatMap(([user, items]) => name === "PASSWORDS" ? [].concat(items).map((_, i) => [i ? "" : user, ...text(_).split(/\s*\n\s*clear-text password: /)]) : [[user, [].concat(items).filter(_ => _ !== null).map(text).join(", ")]]);
  return h("table", { class: "grid" }, h("thead", {}, h("tr", {}, ["User", ...(name === "PASSWORDS" ? ["Hash", "Password"] : [LISTS[name] || name])].map(_ => h("th", {}, _)))),
    h("tbody", {}, rows.map(row => h("tr", {}, cell(row[0]), h("td", { class: name === "PASSWORDS" ? null : "wrap", onclick: () => copy(row[1], "Value") }, row[1]), name === "PASSWORDS" && (row[2] === undefined ? h("td", { class: "null" }, cracked ? "not cracked" : working("crack") ? "cracking\u2026" : "not tried yet") : h("td", { onclick: () => copy(row[2], "Password") }, h("span", { class: "cracked alone" }, row[2])))))));
}

function updateSystem() {
  const { lists } = S.active.model, can = S.active.model.can, cracked = S.active.jobs.some(_ => _.kind === "crack" && _.status === "done" && _.label === "Cracking password hashes"), kinds = [["passwords", "password hashes", ["PASSWORDS"]], ["users", "users and privileges", ["USERS", "PRIVILEGES"]]];
  // Note: otherwise a click that brought nothing would look like it did nothing
  const failed = kinds.filter(([kind, , names]) => !working(kind) && !names.some(_ => lists[_]) && S.active.jobs.some(_ => _.kind === kind && ["done", "failed"].includes(_.status)));
  paint($("lists"), [lists, failed.map(_ => _[0]), working("passwords"), working("users"), working("crack"), cracked, S.active.model.info.IS_DBA], () => kinds.filter(_ => working(_[0])).map(_ => h("p", { class: "row muted" }, h("span", { class: "dot busy" }), "Getting " + _[1] + "\u2026"))
    .concat(failed.map(([kind, name]) => h("div", { class: "note" }, h("p", {}, "Could not get the " + name + ". " + (S.active.model.info.IS_DBA === false ? "The database user in use is not an administrator, so it is most probably not allowed to read them." : "The database user in use is probably not allowed to read them.")),
      h("div", { class: "row" }, h("button", { class: "small", onclick: () => { S.job = S.active.jobs.filter(_ => _.kind === kind).pop().id; openTab("log"); } }, "Show the log")))))
    .concat(Object.entries(lists).filter(([name, value]) => !["PRIVILEGES", "ROLES"].includes(name) || Object.values(value).some(_ => [].concat(_).some(_ => _ !== null))).filter(([name, value]) => name !== "ROLES" || JSON.stringify(value) !== JSON.stringify(lists.PRIVILEGES)).map(([name, value]) => h("div", { class: "entry" }, h("header", {}, h("b", { class: "grow" }, LISTS[name] || name),
      h("button", { class: "plain small", onclick: () => save(slug(name.toLowerCase()) + ".json", JSON.stringify(value, null, 2), "application/json") }, "Save")), h("div", { class: "gridwrap" }, userTable(name, value, cracked))))));
  $("hashes").hidden = !can.passwords;
  $("crack").hidden = !lists.PASSWORDS || cracked;
  $("cracknote").hidden = $("crack").hidden;
  $("crack").disabled = working("crack");
  for (const [id, allowed] of [["file", can.file], ["os", can.os]]) $(id).closest(".stack").dataset.off = allowed ? "" : "1";
  updateFields(blocked());
  const confirmed = S.active.model.abilities, sqlOnly = !Object.keys(confirmed).length;
  for (const el of $("pane").querySelectorAll("fieldset")) { const stack = el.closest(".stack"), able = ["file", "os"].some(_ => confirmed[_] && stack.contains($(_))); stack.hidden = !able && (!!S.active.model.info.NO_USERS || !injectable() && !sqlOnly || stack.dataset.off === "1"); }
  $("privileged").hidden = !sqlOnly;
  updateHistory(["os", "file"]);
}

/* log */

function logView() {
  const lines = h("div", { class: "lines", id: "lines", onscroll: e => { S.follow = e.target.scrollTop + e.target.clientHeight > e.target.scrollHeight - 30; } });
  const filter = () => { for (const el of lines.children) el.hidden = !logMatches(el._line); };
  if (S.active) S.active.log = { job: null, lines: [] };                       // Note: only the last lines could be in there
  S.lines = []; S.follow = true;
  return h("div", { class: "log" }, h("nav", { class: "runs", id: "runs" }), h("div", { class: "sheet" }, h("div", { class: "bar" }, h("div", { class: "row nowrap" },
    h("input", { type: "text", class: "grow", placeholder: "Search in the log", "aria-label": "Search in the log", value: S.needle, oninput: e => { S.needle = e.target.value; filter(); } }),
    h("label", { class: "check" }, h("input", { type: "checkbox", checked: S.problems, onchange: e => { S.problems = e.target.checked; filter(); } }), "Only problems"),
    h("button", { title: "The log can contain cookies, tokens and retrieved data", onclick: () => save("sqlmap-log-" + today() + ".txt", signature() + "\n\n" + S.lines.map(_ => "[" + _.time + "] " + (_.level === "OUTPUT" ? "" : "[" + _.level + "] ") + _.message).join("\n") + "\n", "text/plain") }, icon("download"), "Save"))), lines));
}

const logMatches = _ => (!S.problems || ["WARNING", "ERROR", "CRITICAL"].includes(_.level)) && (!S.needle || _.message.toLowerCase().includes(S.needle.toLowerCase()));

function logLine(_) {
  const answered = _.level === "OUTPUT" && /\[[^\]]+\] \S*$/.test(_.message) && _.message.includes("?");
  return h("div", { class: "line", title: answered ? "Answered automatically. Use --answers to choose differently" : null }, h("span", { class: "t" }, _.time), h("span", { class: _.level }, answered ? "ANSWERED" : _.level === "OUTPUT" ? "" : _.level), h("span", {}, _.message));
}

function updateLog() {
  const { jobs, log } = S.active;
  if (!S.job || !jobs.some(_ => _.id === S.job)) S.job = log.job || (jobs.length ? jobs[jobs.length - 1].id : null);
  paint($("runs"), [jobs, S.job], () => [...jobs].reverse().map(_ => h("button", { class: _.id === S.job ? "on" : "", onclick: () => { S.job = _.id; show(S.view); } }, _.status === "done" ? icon("check", 14) : _.status === "stopped" ? icon("stop", 14) : _.status === "failed" ? icon("clear", 14) : h("span", { class: "dot" + (_.status === "running" ? " busy" : "") }), h("span", { class: "grow ellipsis", title: _.label }, _.label), h("span", { class: "small muted" }, _.status === "done" || _.status === "running" ? seconds(_.elapsed) : _.status))));
  $("lines").classList.toggle("waiting", jobs.some(_ => _.id === S.job && _.status === "queued"));
  if (log.job !== S.job) return;
  const last = S.lines.length ? S.lines[S.lines.length - 1].id : 0, fresh = log.lines.filter(_ => _.id > last);
  S.lines.push(...fresh);
  $("lines").append(...fresh.map(_ => { const el = logLine(_); el._line = _; el.hidden = !logMatches(_); return el; }));
  if (S.follow && fresh.length) $("lines").scrollTop = $("lines").scrollHeight;
}

/* ------------------------------------------------------------------- shell */

const LOOKUP = h("input", { type: "search", id: "lookup", placeholder: "Search targets", "aria-label": "Search targets", title: "Address, body, database or kind of flaw (press / to get here)", spellcheck: "false", autocomplete: "off", oninput: e => { S.lookup = e.target.value; drawTop(); },
  onkeydown: e => { if (e.key === "Escape") { LOOKUP.value = S.lookup = ""; drawTop(); } else if (e.key === "Enter" && S.lookup && document.querySelector("#top .target .name button, #top .previous button")) document.querySelector("#top .target .name button, #top .previous button").click(); } });

function drawTop() {
  const dark = document.documentElement.dataset.theme === "dark", model = S.active && S.active.model;
  const words = S.lookup.toLowerCase().split(/\s+/).filter(_ => _), wanted = wantedBy(S.lookup);
  const others = S.history.filter(_ => !openedOf(_) && wanted(_.url, _.data, _.dbms, _.flaw)), opened = S.state.workspaces.filter(_ => wanted(_.title, _.path, _.url, _.dbms, enginesOf(_).length && flawNames(_))), counts = model ? { findings: model.targets.reduce((all, _) => all + _.injections.length, 0), data: Object.values(model.tables).reduce((all, _) => all + Object.values(_).filter(x => x.loaded).length, 0), sql: model.history.filter(_ => _.kind === "sql").length } : {};
  const state = _ => _.queued ? h("span", { class: "dot hollow", title: "Queued" }) : _.busy ? h("span", { class: "dot busy", title: "Running" }) : h("span", { class: "state " + (_.vulnerable ? "bad " + ratingOf(_) : _.state === "clean" || _.state === "connected" ? "good" : ""), title: { vulnerable: flawNames(_), clean: "Nothing found", connected: "Connected", stopped: "Stopped", failed: "Couldn't be tested", inconclusive: "Inconclusive" }[_.state] }, icon(_.vulnerable ? flawIcon(_) : { clean: "check", connected: "check", stopped: "stop", failed: "clear" }[_.state] || "alert", 14));
  const whereabouts = (_, items) => (_.vulnerable || items.some(Boolean)) && h("span", { class: "where muted" }, flawTags(_), h("span", { class: "ellipsis" }, items.filter(Boolean).join(" \u00b7 ")));
  const close = async (_, e) => {
    if (e.detail > 1) return;                                                 // Note: second click would close the one that took its place
    const kept = S.history.some(x => (x.scans || []).some(y => y.id === _.id));
    if ((_.busy || (_.retrieved && !kept)) && !await ask("Close " + _.title + (_.path || "") + "?", _.busy ? "This scan is still running and will be stopped. What was found so far is kept." : "The finding and the retrieved rows stay in the session. The proof and the SQL results shown here do not, so save the report first if you need the proof.", _.busy ? "Stop and close" : "Close")) return;
    await api(_.id + "/close");
    if (S.view === _.id) show(null); else poll();
  };
  paint($("top"), [S.history, S.state.workspaces, S.view, S.tab, S.version, dark, counts, tabsOf(S.active).length, model && incoming(S.active), S.view === null && S.recalled, S.lookup], () => [
    h("div", { class: "brand" }, h("span", { class: "mark" }, icon("logo", 20)), h("div", {}, h("b", {}, "sqlmap"), h("span", {}, S.version))),
    h("button", { class: "new" + (S.view === null ? " on" : ""), onclick: () => { if (S.view === null) reset(""); show(null); } }, icon("plus"), "New scan"),
    S.history.length + S.state.workspaces.length > 0 && h("label", { class: "lookup" }, icon("search", 14), LOOKUP),
    words.length > 0 && !opened.length && !others.length && h("div", { class: "caption" }, "Nothing matches that"),
    h("nav", { class: "targets", "aria-label": "Scans" }, opened.length > 0 && h("div", { class: "caption" }, "Targets"),
      [...opened].reverse().map(_ => h("div", { class: "target" + (S.view === _.id ? " on" : "") },
        h("div", { class: "name" }, h("button", { onclick: () => { if (S.view !== _.id) S.tab = "findings"; show(_.id); }, title: _.title + (_.path || "") }, state(_), h("span", { class: "ellipsis" }, _.title, whereabouts(_, [S.state.workspaces.some(x => x !== _ && x.title === _.title && x.path === _.path) && _.started && new Date(_.started * 1000).toTimeString().slice(0, 8), _.path !== "/" && _.path, _.dbms]))),
          h("button", { class: "x", "aria-label": "Close " + _.title, onclick: guard(e => close(_, e)) }, icon("clear", 13))),
        S.view === _.id && h("div", { class: "sections", role: "tablist" }, tabsOf(S.active).map(([id, label, image]) => h("button", { role: "tab", id: "tab-" + id, "aria-selected": String(S.tab === id), onclick: () => openTab(id) }, icon(image), label, counts[id] > 0 && h("span", { class: "count" + (id === "findings" ? " bad" : "") }, counts[id]), id === "data" && incoming(S.active) && h("span", { class: "dot busy", title: "Still reading" }))))))),
    S.state.workspaces.filter(_ => !_.busy && !_.queued).length > 1 && h("button", { class: "all assess", title: "One HTML file with the findings and the fixes for each of the opened targets, the worst ones first", onclick: guard(async () => save("sqlmap-assessment-" + today() + ".html", (await api("assessment")).content, "text/html")) }, icon("download"), "Report on " + (S.state.workspaces.filter(_ => !_.busy && !_.queued).length === 2 ? "both" : "all " + S.state.workspaces.filter(_ => !_.busy && !_.queued).length) + " opened"),
    others.length > 0 && h("nav", { class: "previous", "aria-label": "Previous targets" }, h("div", { class: "caption", title: "Results are kept. Opening them sends nothing to the target" }, "Previous targets"),
      others.slice(0, words.length ? 200 : 100).map((_, i, all) => { const [, host, path] = /^(?:\w+:\/\/)?([^\/?]*)(.*)$/.exec(_.url), date = day(_.time); return [(!i || day(all[i - 1].time) !== date) && h("div", { class: "caption day" }, date), h("button", { title: _.url + (_.data ? "\n\nHas a body (" + plural(_.data.length, "character") + ")" : "") + (_.vulnerable ? "\n\n" + flawNames(_) + (_.dbms ? " (" + _.dbms + ")" : "") + (_.found ? "\nFound on " + when(_.found) : "") + (fate(_) ? ", " + fate(_) : "") : "") + "\n\nLast scan: " + when(_.time), class: S.view === null && S.recalled === _.url ? "on" : null, onclick: () => pickUp(_) },
        h("span", { class: "state " + (_.vulnerable ? "was " + ratingOf(_) : "") }, icon(_.vulnerable ? flawIcon(_) : { failed: "clear", stopped: "stop", inconclusive: "alert" }[((_.scans || [])[0] || {}).state] || "globe", 14)), h("span", { class: "ellipsis" }, host, whereabouts(_, [_.fixed && "not found anymore", path.length > 1 && path, _.dbms])))]; })),
    S.history.length > 0 && h("button", { class: "all" + (S.view === TARGETS ? " on" : ""), onclick: () => show(TARGETS) }, icon("history"), "All previous targets", h("span", { class: "count" }, S.history.length)),
    h("button", { class: "theme", title: "Switch theme", "aria-label": "Switch theme", onclick: () => { document.documentElement.dataset.theme = dark ? "light" : "dark"; localStorage.setItem("theme", document.documentElement.dataset.theme); drawTop(); } }, icon(dark ? "sun" : "moon"), h("span", {}, dark ? "Light theme" : "Dark theme")),
  ]);
}

// Note: buttons have to stay the same as long as possible, as a click on something that was just replaced is lost
function drawStatus() {
  const current = S.active && S.active.current, waiting = S.active ? S.active.jobs.filter(_ => _.status === "queued").length : 0, stopping = current && current.status === "stopping", ask = !!window.Notification && Notification.permission === "default";
  $("status").hidden = !current;
  if (!current) return;
  paint($("status"), [current.id, waiting, stopping, ask], () => [h("span", { class: "dot " + (current.status === "queued" ? "hollow" : "busy") }), h("b", { class: "ellipsis" }, current.label), h("span", { class: "small muted", id: "elapsed" }), h("span", { class: "msg ellipsis", id: "message" }), waiting > 0 && current.status !== "queued" && h("span", { class: "small muted" }, waiting + " waiting"),
    ask && h("button", { class: "plain small", title: "Shows a notification if this page is in the background once the work is done", onclick: async () => { await Notification.requestPermission(); drawStatus(); } }, "Notify me"),
    h("button", { class: "small", title: "What was retrieved so far is kept", disabled: stopping, onclick: guard(async () => { await api(S.view + "/stop", { job: current.id }); await poll(); }) }, stopping ? "Stopping\u2026" : "Stop"),
    waiting > 0 && current.status !== "queued" && h("button", { class: "small", title: "Stops this and everything waiting", onclick: guard(async () => { await api(S.view + "/stop"); await poll(); }) }, "Stop all")]);
  $("elapsed").textContent = seconds(current.elapsed);
  paint($("message"), [current.partial, current.message], () => current.partial ? ["retrieving: ", h("b", {}, current.partial)] : /^starting \d+ process/.test(current.message || "") ? "trying passwords from the wordlist, nothing is sent to the target" : current.message);
}

// Lets the page be reloaded without losing anything
function remember() {
  try { sessionStorage.setItem("place", JSON.stringify({ view: S.view, tab: S.tab, text: S.text, manual: S.manual, depth: S.depth, overview: S.overview, params: [...S.params], host: S.host, looks: [...S.looks] })); } catch (ex) { /* not that important */ }
}

// Link from the terminal being pasted into the already opened page (e.g. after the restart)
window.addEventListener("hashchange", () => { if (/^#\w+$/.test(location.hash)) location.reload(); });

window.addEventListener("popstate", e => {
  if (location.hash) return;
  const { view = null, tab } = e.state || {};
  if (!$("drawer").hidden) closeOptions();
  if (view !== null && view !== TARGETS && !S.state.workspaces.some(_ => _.id === view)) return;
  if (tab) S.tab = tab;
  show(view, true);
});

function show(id, back) {
  if (id !== S.view) { S.db = S.table = null; S.open = {}; S.job = null; S.active = S.cache[id] || null; S.filter = ""; }
  if (id !== S.view) $("toast").classList.remove("on");
  if (!id || id === TARGETS) S.fresh = true;
  S.view = id;
  if (!back && JSON.stringify(history.state) !== JSON.stringify({ view: id, tab: S.tab })) history[history.state ? "pushState" : "replaceState"]({ view: id, tab: S.tab }, "");
  remember();
  $("view").replaceChildren(id === null ? composer() : id === TARGETS ? targetsView() : workspace());
  if (id === null) { S.active = null; refreshComposer(); } else if (id === TARGETS) updateTargets(); else updateWorkspace();
  drawTop(); drawStatus();
  poll();
}

// Lets the user know (e.g. while being in some other tab) that there is something new to look at
function announce(workspaces) {
  for (const { id, title, busy, vulnerable } of workspaces) {
    if (S.busy[id] && !busy && document.hidden) {
      S.finished = title;
      if (window.Notification && Notification.permission === "granted") new Notification(title, { body: vulnerable ? "Finished. The target is vulnerable." : "Finished.", tag: id }).onclick = () => { window.focus(); show(id); };
    }
    if (S.busy[id] !== busy) S.fresh = true;                                    // Note: list of the previous targets could be changed
    S.busy[id] = busy;
  }
  if (!document.hidden) S.finished = "";
  document.title = S.finished ? "\u2713 " + S.finished + " finished" : workspaces.some(_ => _.busy) ? "\u2026 sqlmap" : "sqlmap";
}

let pollTimer, pollSerial = 0;
async function poll() {
  clearTimeout(pollTimer);
  const serial = ++pollSerial;
  try {
    const state = await api("state", { id: opened() ? S.view : null, history: S.fresh, job: S.tab === "log" ? S.job : null, last: S.tab === "log" && S.lines.length ? S.lines[S.lines.length - 1].id : 0 });
    if (serial !== pollSerial) return;
    if (state.history) S.fresh = false;
    announce(state.workspaces);
    if (S.fails) { S.fails = 0; toast("Connected again"); }
    if (state.history) { S.history = state.history; }
    S.state = state; S.active = state.active || null;
    if (S.active) S.cache[S.active.id] = Object.assign({}, S.active, { log: Object.assign({}, S.active.log, { lines: [] }) });      // Note: shown right away once opened again (log has only the last lines)
    drawTop(); drawStatus();
    if (opened() && !S.active) return show(null);
    if (opened()) updateWorkspace(); else if (S.view === TARGETS) updateTargets();
    pollTimer = setTimeout(poll, S.fresh ? 100 : S.active && S.active.current ? 500 : 1500);
  } catch (ex) {
    if (serial !== pollSerial) return;
    if (ex.offline && ++S.fails < 8) {                                         // Note: could be just a hiccup, while the page can hold something that was typed in
      toast("No answer from sqlmap, trying again\u2026");
      pollTimer = setTimeout(poll, 1000);
      return;
    }
    if (ex.offline || ex.status === 401) return lost(ex.offline ? ex.message : null);
    toast(ex.message);
    pollTimer = setTimeout(poll, 3000);
  }
}

function lost(message) {
  $("status").hidden = true;
  $("view").replaceChildren(h("div", { class: "composer" }, h("h1", {}, message ? "Connection lost" : "Open the link from the terminal"), h("p", { class: "muted" }, message || "For your protection this page works only when opened through the link printed by sqlmap."), message && h("div", {}, h("button", { onclick: () => location.reload() }, "Try again"))));
}

document.addEventListener("visibilitychange", () => { if (!document.hidden && S.finished) { S.finished = ""; document.title = "sqlmap"; } });
document.addEventListener("keydown", e => {
  if (e.key === "Escape" && !$("drawer").hidden) closeOptions();
  else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k" && S.view === null) { e.preventDefault(); openOptions(); }
  else if (e.key === "/" && !e.ctrlKey && !e.metaKey && !e.altKey && LOOKUP.isConnected && $("drawer").hidden && !e.target.closest("input, textarea, select")) { e.preventDefault(); LOOKUP.select(); LOOKUP.focus(); }
});
$("drawer").addEventListener("mousedown", e => { if (e.target === $("drawer")) closeOptions(); });

(async () => {
  const theme = localStorage.getItem("theme"), token = location.hash.slice(1) || sessionStorage.getItem("token");
  if (theme) document.documentElement.dataset.theme = theme;
  history.replaceState(null, "", location.pathname);
  try {
    if (!token) return lost();
    const login = await api("login", { token });
    S.token = login.token;
    sessionStorage.setItem("token", S.token);
    Object.assign(S, await api("init"));
    S.groups = S.groups.map(_ => Object.assign({}, _, { options: _.options.filter(o => !engines().includes(o.dest)) })).filter(_ => _.options.length);
    let place = null;
    try { place = JSON.parse(sessionStorage.getItem("place")); } catch (ex) { /* nothing to go back to */ }
    if (place && !login.pasted) {
      Object.assign(S, { text: place.text, manual: place.manual, depth: place.depth, overview: place.overview, params: new Set(place.params), host: place.host, looks: new Set(place.looks || ["sql"]) });
      S.state = await api("state", {});
      if (place.view === TARGETS || S.state.workspaces.some(_ => _.id === place.view)) { S.tab = place.tab; return show(place.view); }
    }
    if (login.pasted) reset(login.pasted);
    show(null);
    if (S.text) parseNow(!!login.pasted);
  } catch (ex) { lost(ex.message); }
})();
