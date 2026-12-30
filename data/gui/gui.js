/* Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org) */

"use strict";

// NOTE: everything coming from the server can be controlled by the (potentially hostile) target. Hence, content
// is always added as a text node (see h()). Never use innerHTML or similar in here

const $ = id => document.getElementById(id);

const S = {
  token: null, groups: [], history: [], version: "", advisory: null,
  view: null,          // id of the opened workspace (null for the new scan)
  tab: "findings", state: { workspaces: [] }, active: null,
  text: "", parsed: null, done: "", error: "", params: new Set(), manual: {}, overview: true, depth: 0,
  db: null, table: null, open: {}, filter: "", columns: {}, where: {}, page: 0,
  job: null, follow: true, lines: [], sql: "", os: "", file: "", busy: {}, finished: "",
  tampers: [], sort: {}, find: {}, files: {}, opened: {}, progress: {}, needle: "", problems: false, pane: "", technique: {},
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
  logo: "M4 6c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3zM4 6v12c0 1.7 3.6 3 8 3 1 0 2-.1 2.9-.2M20 6v5M4 12c0 1.7 3.6 3 8 3M15 17l3 2.5-3 2.5M20 22h2",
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
  play: "M8 5l11 7-11 7z",
  plus: "M12 5v14M5 12h14",
  bug: "M8 9a4 4 0 0 1 8 0v6a4 4 0 0 1-8 0zM8 12H3.5M20.5 12H16M8 9L4.5 6.5M16 9l3.5-2.5M8 15l-3.5 3M16 15l3.5 3M12 11v8",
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

// Redraws the element only when something changed (i.e. keeps the scroll position, selection and focus)
function paint(el, key, draw) {
  key = JSON.stringify(key);
  if (!el || el._key === key) return;
  el._key = key;
  el.replaceChildren(...[draw()].flat(Infinity).filter(_ => _));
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

async function copy(text, what) {
  try { await navigator.clipboard.writeText(text); toast((what || "Text") + " copied"); } catch (ex) { toast("Unable to access the clipboard"); }
}

function save(name, text, type) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  h("a", { href: url, download: name }).click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function debounce(action, delay) {
  let timer;
  return (...args) => { clearTimeout(timer); timer = setTimeout(() => action(...args), delay); };
}

const plural = (n, word) => n.toLocaleString() + " " + word + (n === 1 ? "" : "s");
const seconds = n => n === null || n === undefined ? "" : n < 60 ? Math.round(n) + "s" : Math.floor(n / 60) + "m " + Math.round(n % 60) + "s";
const slug = name => name.replace(/[^\w.-]+/g, "_");
const dbLabel = name => name || "(current database)";

function ago(time) {
  const delta = Date.now() / 1000 - time;
  for (const [size, unit] of [[86400, "day"], [3600, "hour"], [60, "minute"]])
    if (delta >= size) return plural(Math.floor(delta / size), unit) + " ago";
  return "just now";
}

/* ---------------------------------------------------------------- new scan */

const DEPTHS = [
  ["Quick", {}, "The usual payloads against the URL and body parameters. Finds most of what is there."],
  ["Deep", { level: 3, risk: 2 }, "Also tests cookies, User-Agent and Referer, using many more payloads. Expect several times more requests."],
  ["Everything", { level: 5, risk: 3 }, "Every payload there is. Careful: OR-based payloads can change many rows if the vulnerable query is an UPDATE or DELETE."],
];
const OVERVIEW = { getBanner: true, getCurrentUser: true, getCurrentDb: true, isDba: true, getDbs: true };

function currentOptions() {
  const options = Object.assign({}, S.parsed ? S.parsed.options : {}, DEPTHS[S.depth][1], S.overview ? OVERVIEW : {}, S.manual);
  if (S.params.size && !S.manual.testParameter) options.testParameter = [...S.params].join(",");
  for (const dest of Object.keys(options)) if (options[dest] === null) delete options[dest];     // turned off (see setOption())
  return options;
}

function setOption(dest, value) {
  if (value === "" || value === false || value === null) {
    delete S.manual[dest];
    if (S.parsed) delete S.parsed.options[dest];
    if (currentOptions()[dest] !== undefined) S.manual[dest] = null;       // part of a preset (e.g. "Deep"), hence has to be explicitly turned off
  } else S.manual[dest] = value;
  refreshComposer();
  if (dest === "data" || dest === "method") parse();
}

const refreshCommand = debounce(guard(async () => {
  const { command } = await api("command", { options: currentOptions() });
  if ($("command")) $("command").replaceChildren(...command.split(/ (?=--?[a-z])/).flatMap((_, i) => [i ? " " : "", h("span", {}, _)]));
}), 120);

const parseNow = async pasted => {
  const text = S.text;
  let parsed = null, error = "";
  if (text.trim()) {
    try { parsed = await api("parse", { text, options: S.manual }); } catch (ex) { error = ex.message; }
  }
  if (text !== S.text) return;
  // Pasted request is spread over the fields, so that any part of it can be changed
  if (pasted === true && parsed && ["curl", "request"].includes(parsed.kind) && parsed.options.url) {
    const { url, ...rest } = parsed.options, kind = kindOf(parsed);
    S.text = url; Object.assign(S.manual, rest); S.pane = rest.data ? "body" : "parameters";
    if ($("paste")) { $("paste").value = url; grow($("paste")); }
    toast("Filled in from the pasted " + kind);
    return parseNow();
  }
  S.parsed = parsed; S.error = error; S.done = text;
  for (const name of [...S.params]) if (!parsed || !parsed.parameters.some(_ => _.name === name)) S.params.delete(name);
  refreshComposer();
};
const parse = debounce(parseNow, 220);

function hasTarget() {
  const options = currentOptions();
  return ["url", "direct", "requestFile", "bulkFile", "logFile", "googleDork", "openApiFile"].some(_ => options[_]);
}

const kindOf = p => ({ url: "URL", curl: "cURL command", request: "HTTP request", command: "sqlmap command", config: "configuration file", direct: "direct connection", list: plural(p.count, "target") })[p.kind];

function showUnder() {
  const p = S.parsed, out = [];
  if (S.error) return h("span", { class: "muted" }, "Not there yet: " + S.error);
  if (!p) return h("div", { class: "accepts" }, [["globe", "URLs"], ["file", "Raw HTTP request"], ["terminal", "\u201cCopy as cURL\u201d"], ["logo", "sqlmap command or .conf"], ["data", "mysql://user:pass@host/db"]].map(([name, label]) => h("span", {}, icon(name, 15), label)));
  if (p.kind !== "url") out.push(h("div", { class: "row" }, h("span", { class: "badge" }, kindOf(p)), h("span", { class: "mono grow ellipsis", title: p.url || "" }, p.url || p.options.direct || p.options.googleDork || "")));
  if (p.local.length) out.push(h("div", { class: "small CRITICAL" }, "Careful: " + p.local.join(", ") + " runs code on your own computer. Continue only if you trust the source of this."));
  if (p.ignored.length) out.push(h("div", { class: "small muted" }, "Left out, as it needs a terminal: " + p.ignored.join(", ")));
  return out.length ? h("div", { class: "stack" }, out) : null;
}

// Note: sqlmap accepts (literal) \\n as a separator too
const headerLines = options => String(options.headers || "").split(/\\n|\r?\n/).map(_ => _.trim()).filter(_ => _.includes(":"));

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
  return h("textarea", { id, class: "mono", rows, spellcheck: "false", autocomplete: "off", "aria-label": id, placeholder, value: dest === "headers" ? headerLines(currentOptions()).join("\n") : currentOptions()[dest] || "", oninput: e => { setOption(dest, e.target.value.trim() ? e.target.value : ""); if (after) after(e.target.value); },
    onkeydown: e => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); start(); } } });
}

const PANES = {
  parameters: ["Parameters", "list", () => {
    const p = S.parsed, values = {}, options = currentOptions();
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
    const kind = h("span", { class: "badge" }), update = text => { kind.textContent = bodyKind(text); kind.hidden = !text.trim(); };
    update(currentOptions().data || "");
    if (S.parsed && S.parsed.options.requestFile) return h("p", { class: "muted" }, "Taken as is from the pasted HTTP request.");
    return [area("data", "body", "user=admin&pass=test     or     {\"user\": \"admin\"}     or     <xml>\u2026", 4, update), h("div", { class: "row small muted" }, kind, "Sent with the request. A body turns GET into POST.")];
  }],
  headers: ["Headers", "gear", () => [area("headers", "headers", "X-Api-Key: 1234\nX-Forwarded-For: 127.0.0.1", 4), h("p", { class: "small muted" }, "One per line.")]],
  cookies: ["Cookies", "cookie", () => [area("cookie", "cookie", "PHPSESSID=\u2026; role=user", 2), h("p", { class: "small muted" }, "Copy them from your browser to scan as a logged in user.")]],
  login: ["Login", "lock", () => {
    const options = currentOptions(), type = h("select", { "aria-label": "Type", onchange: () => update() }, ["", "Basic", "Digest", "Bearer", "NTLM"].map(_ => h("option", { value: _, selected: String(options.authType || "").toLowerCase() === _.toLowerCase() }, _ || "None")));
    const credentials = h("input", { id: "login", type: "text", class: "mono grow", spellcheck: "false", autocomplete: "off", "aria-label": "Credentials", value: options.authCred || "", oninput: () => update() });
    const update = () => { credentials.disabled = !type.value; credentials.placeholder = type.value === "Bearer" ? "token" : type.value === "NTLM" ? "DOMAIN\\username:password" : "username:password"; setOption("authType", type.value); setOption("authCred", type.value ? credentials.value.trim() : ""); };
    credentials.disabled = !options.authType; credentials.placeholder = "username:password";
    return [h("div", { class: "row nowrap" }, type, credentials), h("p", { class: "small muted" }, "For HTTP authentication. If there is a login form, use the cookies of a logged in user instead.")];
  }],
};

// Note: value is taken over once the field is left, as redrawing would otherwise interrupt the typing
function field(dest, label, placeholder, clean) {
  return h("input", { type: "text", class: "mono grow", spellcheck: "false", autocomplete: "off", "aria-label": label, placeholder, value: currentOptions()[dest] || "", onchange: e => setOption(dest, clean ? clean(e.target.value.trim()) : e.target.value.trim()),
    onkeydown: e => { if (e.key === "Enter") e.target.blur(); } });
}

function toggle(dest, label, value = true) {
  return h("label", { class: "check" }, h("input", { type: "checkbox", checked: !!currentOptions()[dest], onchange: e => setOption(dest, e.target.checked && value) }), label);
}

function drawRequest(options) {
  const p = S.parsed, method = currentMethod(options), usable = !p || !!p.url, pane = PANES[S.pane] ? S.pane : "parameters";
  const filled = { parameters: p ? p.parameters.length : 0, body: options.data || (p && p.options.requestFile && !["GET", "HEAD"].includes(p.method)), headers: headerLines(options).length, cookies: options.cookie, login: options.authType };
  paint($("method"), [method, usable], () => [...new Set([...METHODS, method])].map(_ => h("option", { value: _, selected: _ === method }, _)));
  $("method").className = "method " + method.toLowerCase();
  $("method").disabled = !usable || !!(p && p.options.requestFile);
  paint($("panes"), [pane, filled], () => Object.entries(PANES).map(([name, [label, image]]) => h("button", { role: "tab", "aria-selected": String(name === pane), onclick: () => { S.pane = name; refreshComposer(); } }, icon(image, 15), label, typeof filled[name] === "number" && filled[name] > 0 ? h("span", { class: "count" }, filled[name]) : filled[name] && typeof filled[name] !== "number" ? h("span", { class: "dot on" }) : null)));
  paint($("fields"), [pane, S.text, pane === "parameters" && [p, [...S.params], options.data, options.forms, options.crawlDepth, options.mineParams]], PANES[pane][2]);
}

const DEPTH_ICONS = ["bolt", "layers", "flame"];

function refreshComposer() {
  if (!$("settings")) return;
  const options = currentOptions();
  $("start").disabled = !hasTarget();
  paint($("under"), [S.parsed, S.error, S.text === ""], showUnder);
  drawRequest(options);
  paint($("settings"), [S.depth, S.overview, Object.assign({}, S.manual, { data: 0, headers: 0, cookie: 0, authType: 0, authCred: 0 }), S.parsed && S.parsed.options], () => {
    const seg = (items, current, pick) => h("div", { class: "seg" }, items.map(([label, value]) => h("button", { "aria-pressed": String(value === current), onclick: () => pick(value) }, label)));
    const level = Number(options.level || 1), risk = Number(options.risk || 1);
    const activeDepth = DEPTHS.findIndex(_ => (_[1].level || 1) === level && (_[1].risk || 1) === risk);
    const custom = Object.keys(S.manual).filter(_ => S.manual[_] !== null && !["threads", "randomAgent", "tor", "forceSSL", "forms", "crawlDepth", "mineParams", "cookie", "proxy", "tamper", "data", "method", "headers", "authType", "authCred"].includes(_));
    const tampers = String(options.tamper || "").split(",").filter(_ => _.trim());
    const setting = (image, label, ...content) => h("div", { class: "setting" }, h("div", { class: "label" }, icon(image), label), h("div", { class: "row" }, content));
    return [
      h("div", { class: "depths" }, DEPTHS.map((_, i) => h("button", { class: "depth", "aria-pressed": String(activeDepth === i), onclick: () => { S.depth = i; delete S.manual.level; delete S.manual.risk; if (S.parsed) { delete S.parsed.options.level; delete S.parsed.options.risk; } refreshComposer(); } }, icon(DEPTH_ICONS[i], 20), h("b", {}, _[0]), h("span", { class: "small muted" }, _[2])))),
      h("div", { class: "card settings" },
        activeDepth < 0 && setting("search", "How thorough", h("span", {}, "Custom (level " + level + ", risk " + risk + ")")),
        setting("speed", "Speed", seg([["Gentle", 1], ["Normal", 4], ["Fast", 10]], Number(options.threads || 1), value => setOption("threads", value === 1 ? "" : value))),
        setting("globe", "Connection", toggle("randomAgent", "Look like a browser"), toggle("tor", "Through Tor"), S.parsed && S.parsed.kind !== "direct" && (S.parsed.url || "").startsWith("http:") && toggle("forceSSL", "Use HTTPS")),
        setting("server", "Proxy", field("proxy", "Proxy", "For Burp or ZAP: http://127.0.0.1:8080")),
        setting("proof", "Get past a WAF", h("button", { onclick: () => openOptions("--tamper") }, tampers.length ? "Change\u2026" : "Disguise payloads\u2026"), h("span", { class: "small muted" }, tampers.join(", "))),
        setting("eye", "If vulnerable", h("label", { class: "check" }, h("input", { type: "checkbox", checked: S.overview, onchange: e => { S.overview = e.target.checked; for (const dest of Object.keys(OVERVIEW)) delete S.manual[dest]; refreshComposer(); } }), "Get version, user and databases")),
        setting("gear", "Everything else", h("button", { onclick: () => openOptions() }, "All options\u2026"), h("span", { class: "small muted" }, custom.length ? custom.map(flagOf).join(" ") : "Ctrl+K"))),
    ];
  });
  refreshCommand();
}

function flagOf(dest) {
  for (const group of S.groups) for (const option of group.options) if (option.dest === dest) return option.flag;
  return dest;
}

const start = guard(async () => {
  if (S.done !== S.text) await parseNow();                             // Note: otherwise the target from before the last change could be scanned
  if (!hasTarget()) return;
  const { id } = await api("scan", { options: currentOptions() });
  S.tab = "findings";
  reset("");                                                          // Note: otherwise body, cookies, etc. of this target would be silently sent to the next one
  show(id);
});

function reset(text, manual) {
  S.text = S.done = text; S.pane = ""; S.parsed = null; S.error = ""; S.params.clear(); S.manual = manual || {}; S.depth = 0; S.overview = true;
}

function fill(text, manual) {
  reset(text, manual);
  show(null);
  parseNow();
}

function edit(options) {
  const manual = Object.assign({}, options);
  S.overview = !!manual.getDbs;
  for (const dest of Object.keys(OVERVIEW)) delete manual[dest];
  S.depth = Math.max(0, DEPTHS.findIndex(_ => (_[1].level || 1) === (manual.level || 1) && (_[1].risk || 1) === (manual.risk || 1)));
  if (S.depth || (!manual.level && !manual.risk)) { delete manual.level; delete manual.risk; }
  S.text = S.done = ""; S.pane = ""; S.error = ""; S.params.clear(); S.manual = manual; S.parsed = null;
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
  setTimeout(() => { grow(target); target.focus(); });
  return el;
}

function grow(area) { area.style.height = "auto"; area.style.height = Math.min(400, Math.max(44, area.scrollHeight)) + "px"; }

/* -------------------------------------------------------------- all options */

let group = 0, needle = "";

function openOptions(text) {
  if (S.view !== null) return;
  needle = text || "";
  const search = h("input", { type: "text", class: "grow", placeholder: "Search by name or purpose (e.g. proxy, cookie, WAF)", "aria-label": "Search options", value: needle, oninput: e => { needle = e.target.value.toLowerCase(); drawOptions(); } });
  $("drawer").replaceChildren(h("div", { class: "sheetbox", role: "dialog", "aria-modal": "true", "aria-label": "All options" },
    h("header", {}, search, h("button", { onclick: () => { S.manual = {}; refreshComposer(); drawOptions(); } }, "Reset"), h("button", { class: "primary", onclick: closeOptions }, "Done")),
    h("div", { class: "body" }, h("nav", { class: "groups", id: "groups" }), h("div", { class: "opts", id: "opts" }))));
  $("drawer").hidden = false;
  drawOptions();
  search.focus();
}

function closeOptions() { $("drawer").hidden = true; $("fields")._key = null; refreshComposer(); }

function drawOptions() {
  const options = currentOptions();
  $("groups").replaceChildren(...S.groups.map((_, i) => {
    const count = _.options.filter(o => options[o.dest] !== undefined).length;
    return h("button", { class: !needle && i === group ? "on" : "", onclick: () => { group = i; needle = ""; $("drawer").querySelector("input").value = ""; drawOptions(); $("opts").scrollTop = 0; } }, h("span", { class: "grow" }, _.title), count > 0 && h("span", { class: "badge accent" }, count));
  }));
  const match = o => !needle || (o.label + " " + o.help).toLowerCase().includes(needle);
  const groups = needle ? S.groups.map(_ => Object.assign({}, _, { options: _.options.filter(match) })).filter(_ => _.options.length) : [S.groups[group]];
  $("opts").replaceChildren(...groups.flatMap(_ => [h("h2", {}, _.title), !needle && h("p", { class: "small muted" }, _.description), ..._.options.map(o => {
    const row = h("div", { class: "opt" + (options[o.dest] !== undefined ? " set" : "") });
    const change = value => { setOption(o.dest, value); row.classList.toggle("set", currentOptions()[o.dest] !== undefined); };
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

const act = guard(async (kind, args) => { await api(S.view + "/action", Object.assign({ kind }, args)); await poll(); });

function injectable() { return S.active && S.active.model.targets.some(_ => _.injections.length) || S.active && !!S.active.options.direct; }

function workspace() {
  return h("div", { class: "pane", id: "pane" }, { findings: () => h("div", { class: "page", id: "findings" }), data: dataView, sql: sqlView, system: systemView, log: logView }[S.tab]());
}

function updateWorkspace() {
  if (!S.active) return;
  ({ findings: updateFindings, data: updateData, sql: updateSql, system: updateSystem, log: updateLog })[S.tab]();
}

const AUDIT = { injectable: "injectable", clean: "not injectable", skipped: "skipped", incomplete: "not finished", untested: "not tested" };

const resume = guard(async () => {
  const old = S.active, options = Object.assign({}, old.options);
  delete options.flushSession; delete options.freshQueries;
  const { id } = await api("scan", { options });
  if (old.jobs.length === 1) await api(old.id + "/close");
  show(id);
});

const STAGES = [
  ["Connect", /^testing connection to/],
  ["Look at parameters", /^(testing if|heuristic|checking if the target|target URL content|testing for )/],
  ["Try techniques", /^(testing '|.*parameter '.+' (appears to be|is) '.+' injectable)/],
  ["Identify the DBMS", /^(testing |confirming |actively fingerprinting |the back-end DBMS is )(?!connection|if |for |')/],
  ["Read the basics", /^(fetching|retrieved:|resumed:)/],
];

// Follows how far the scan is (NOTE: log is limited to the last lines, hence remembered)
function follow(scan, lines) {
  const state = S.progress[scan.id] || (S.progress[scan.id] = { stage: 0, last: 0, found: [] });
  for (const { id, message, level } of lines) {
    if (id <= state.last || level === "OUTPUT") continue;
    state.last = id;
    STAGES.forEach(([, regex], i) => { if (regex.test(message)) state.stage = Math.max(state.stage, i); });
    const match = /parameter '([^']+)' (appears to be|is) '(.+)' injectable/.exec(message);
    if (match && !state.found.some(_ => _[0] === match[1] && _[1] === match[3])) state.found.push([match[1], match[3]]);
  }
  return state;
}

function openTab(tab, focus) {
  S.tab = tab;
  show(S.view);
  if (focus && $(focus)) $(focus).focus();
}

function methodOf(options, target) { return String(options.method || (target.data ? "POST" : "GET")).toUpperCase(); }

// Shows how the attacker gets to the data
function attackPath(model, options, target) {
  const info = model.info, injections = target.injections, names = [...new Set(injections.map(_ => _.parameter || _.place))], ways = new Set(injections.flatMap(_ => (_.data || []).map(x => x.technique))).size;
  const tables = Object.values(model.tables).reduce((all, _) => all + Object.keys(_).length, 0);
  const [technology, ...others] = (info.TECHNOLOGY || info.HOSTNAME || "Application").split(", ").sort((a, b) => /^(apache|nginx|microsoft iis|litespeed|caddy)/i.test(b) - /^(apache|nginx|microsoft iis|litespeed|caddy)/i.test(a));
  let path = target.url;
  try { path = new URL(target.url).pathname; } catch (ex) { /* shown as is */ }
  const step = (kind, image, label, name, note) => h("li", { class: "step " + kind }, h("span", { class: "node" }, image), h("span", { class: "small muted" }, label), h("b", { class: "ellipsis", title: name }, name), h("span", { class: "small muted ellipsis", title: note || "" }, note || "\u00a0"));
  return h("section", { class: "card" }, h("h2", {}, "Attack path"), h("ol", { class: "path" },
    step("", icon("user", 24), "Attacker", methodOf(options, target) + " request", path),
    step("bad", icon("bug", 24), "Vulnerable parameter", names.join(", "), plural(ways, "technique")),
    step("", icon("server", 24), "Web server", technology, [...others, info.OS].filter(_ => _).join(", ")),
    step("", dbmsBadge(info.DBMS), "Database server", (info.DBMS || "DBMS").replace(/ [<>=].*/, "") + (info.BANNER && info.BANNER.length < 16 ? " " + info.BANNER : ""), info.CURRENT_USER),
    step(info.IS_DBA ? "bad" : "", icon("data", 24), "Within reach", model.dbs.length ? plural(model.dbs.length, "database") + (tables ? ", " + plural(tables, "table") : "") : info.CURRENT_DB || "Data", info.IS_DBA ? "administrator" : info.IS_DBA === false ? "limited account" : "")));
}

// Request with the payload in place (null if that place can't be shown). NOTE: not encoded, for the sake of readability
function injectedRequest(target, injection, payload, options) {
  let url;
  try { url = new URL(target.url); } catch (ex) { return null; }
  const decode = _ => { try { return decodeURIComponent(_.replace(/\+/g, " ")); } catch (ex) { return _; } };
  const place = injection.place, parts = { query: decode(url.search.slice(1)), cookie: options.cookie || "", body: target.data || "" };
  const part = place === "GET" ? "query" : /POST$/.test(place) ? "body" : place === "Cookie" ? "cookie" : /^(User-Agent|Referer|Host)$/.test(place) ? "header" : null;
  if (!part) return null;

  // Only what differs from the original request is marked
  const original = part === "body" ? (/^\s*[\[{<]/.test(parts.body) ? parts.body : decode(parts.body)) : parts[part] || "";
  let head = 0, tail = 0;
  while (head < original.length && original[head] === payload[head]) head++;
  while (tail < original.length - head && original[original.length - 1 - tail] === payload[payload.length - 1 - tail]) tail++;
  const marked = [payload.slice(0, head), markSql(payload.slice(head, payload.length - tail)), payload.slice(payload.length - tail)];
  const name = _ => h("span", { class: "header" }, _ + ": "), line = (...content) => h("div", {}, content), headers = headerLines(options);
  const type = /^\s*[\[{]/.test(parts.body) ? "application/json" : /^\s*</.test(parts.body) ? "application/xml" : "application/x-www-form-urlencoded";

  // Note: it ends up in screenshots, while the session of the tester has no place in a report
  const masked = text => h("span", { title: "Masked, so that it can be safely put into a report" }, text.replace(/=[^;]*/g, "=\u2022\u2022\u2022\u2022"));
  const secret = _ => /^(authorization|x-api-key|.*token)$/i.test(_.split(":")[0].trim());

  // The same thing, but ready to be run
  const quote = _ => "'" + _.replace(/'/g, "'\\''") + "'", encode = _ => encodeURI(_).replace(/#/g, "%23").replace(/\+/g, "%2B").replace(/'/g, "%27");
  const method = methodOf(options, target), body = part === "body" ? payload : target.data;
  const curl = ["curl " + quote(url.origin + url.pathname + (part === "query" ? "?" + encode(payload) : url.search)), method !== (body ? "POST" : "GET") && "-X " + quote(method), ...headers.map(_ => "-H " + quote(_)), part === "header" && "-H " + quote(place + ": " + payload),
    (part === "cookie" || options.cookie) && "-b " + quote(part === "cookie" ? payload : options.cookie), body && type !== "application/x-www-form-urlencoded" && !headers.some(_ => /^content-type:/i.test(_)) && "-H " + quote("Content-Type: " + type), body && "--data-raw " + quote(part === "body" && type === "application/x-www-form-urlencoded" ? encode(body) : body)].filter(_ => _).join(" ");

  return { curl, lines: [line(h("span", { class: "verb" }, method), " " + url.pathname, part === "query" ? ["?", marked] : parts.query && "?" + parts.query, h("span", { class: "header" }, " HTTP/1.1")), place !== "Host" && line(name("Host"), url.host),
    headers.map(_ => line(name(_.split(":")[0]), secret(_) ? "\u2022\u2022\u2022\u2022" : _.slice(_.indexOf(":") + 1).trim())), part === "header" && line(name(place), marked), (part === "cookie" || options.cookie) && line(name("Cookie"), part === "cookie" ? marked : masked(options.cookie)),
    body && !headers.some(_ => /^content-type:/i.test(_)) && line(name("Content-Type"), type), body && [line("\u00a0"), line(part === "body" ? marked : body)]] };
}

const placeName = _ => (_ || "").replace(/^\(custom\) /, "");
const TECHNIQUE_ICONS = [[/boolean/i, "eye"], [/error/i, "alert"], [/union/i, "layers"], [/time/i, "clock"], [/stacked/i, "list"]];

function finding(target, injection, options) {
  const ways = injection.data || [], key = [S.view, target.url, injection.place, injection.parameter].join("\0"), current = ways[S.technique[key]] || ways[0], request = current && current.payload && injectedRequest(target, injection, current.payload, options);
  return h("div", { class: "card finding" },
    h("header", {}, h("span", { class: "mark" }, icon("bug", 18)), h("h2", {}, "Parameter ", h("code", {}, injection.parameter || "-")), h("span", { class: "badge" }, placeName(injection.place)), h("span", { class: "grow" }), h("span", { class: "small muted" }, "exploitable in " + plural(ways.length, "way"))),
    h("div", { class: "ways", role: "tablist" }, ways.map((_, i) => h("button", { role: "tab", "aria-selected": String(_ === current), title: _.title, onclick: () => { S.technique[key] = i; $("findings")._key = null; updateFindings(); } }, icon((TECHNIQUE_ICONS.find(x => x[0].test(_.technique)) || [null, "sql"])[1], 15), _.technique[0].toUpperCase() + _.technique.slice(1)))),
    current && h("div", { class: "evidence" }, h("p", { class: "small muted" }, current.title), h("div", { class: "http" }, h("div", { class: "code" }, request ? request.lines : markSql(current.payload || ""))),
      h("div", { class: "row" }, h("button", { onclick: () => copy(current.payload, "Payload") }, icon("copy", 14), "Copy payload"), request && h("button", { title: "Properly encoded, hence can be run in a terminal", onclick: () => copy(request.curl, "Command") }, icon("terminal", 14), "Copy as cURL"), h("span", { class: "small muted" }, "Marked part is what sqlmap has added."))));
}

function updateFindings() {
  const { model, multiple, jobs, options, log } = S.active;
  const scan = jobs[0], busy = ["queued", "running", "stopping"].includes(scan.status), proving = working("proof"), title = S.state.workspaces.find(_ => _.id === S.view).title;
  const feed = busy && log.job === scan.id ? log.lines.filter(_ => _.level !== "OUTPUT" && _.level !== "DEBUG").slice(-12) : [], progress = busy && log.job === scan.id ? follow(scan, log.lines) : null;
  paint($("findings"), [model, busy, proving, scan.status, feed.length && feed[feed.length - 1].id], () => {
    const found = model.targets.filter(_ => _.injections.length), out = [], aside = [], info = model.info, direct = !!options.direct && Object.keys(info).length > 0, usable = (found.length || options.direct) && !multiple && !busy;
    const names = found.length === 1 ? found[0].injections.map(_ => _.parameter || _.place).filter((_, i, all) => all.indexOf(_) === i) : [];
    const [state, badge, heading] = found.length ? ["bad", "Vulnerable", found.length > 1 ? "SQL injection in " + found.length + " targets" : "SQL injection in " + names.join(", ")]
      : direct ? ["good", "Connected", "Connected to " + (info.DBMS || "the database")] : busy ? ["busy", "Scanning", "Looking for a way in\u2026"] : scan.status === "stopped" ? ["", "Stopped", "Stopped before the end"]
        : scan.status === "failed" ? ["", "Not finished", "The scan didn't work out"] : ["good", "Nothing found", "No SQL injection found"];
    const danger = found.length > 0, target = found[0] || model.targets[0] || { url: options.url || options.direct || title, data: options.data };
    const hero = h("section", { class: "hero " + state }, h("div", { class: "mark" }, icon({ bad: "bug", good: "proof", busy: "search" }[state] || "stop", 30)), h("div", { class: "grow" }, h("h1", {}, heading), h("p", { class: "mono url" }, options.direct ? null : h("b", { class: "verb method " + methodOf(options, target).toLowerCase() }, methodOf(options, target)), (model.targets.length === 1 && target.url) || options.url || title),
      h("div", { class: "row tags" }, danger ? [h("span", { class: "severity" }, info.IS_DBA ? "Critical" : "High"), S.advisory.classification.map(_ => h("span", { class: "badge" }, _)), model.proof && model.proof.proven && h("span", { class: "badge good" }, "Proven")] : h("span", { class: "badge " + (state === "bad" ? "" : state) }, badge))),
      h("div", { class: "actions" }, !busy && h("button", { title: "One HTML file with the findings, proof and advice. Retrieved values are left out", onclick: guard(async () => save("sqlmap-" + slug(title) + ".html", (await api(S.view + "/report")).content, "text/html")) }, icon("download"), "Save report"),
        h("button", { class: "plain", onclick: () => edit(options) }, icon("edit"), "Edit and rescan")));

    const facts = [["data", "DBMS", info.DBMS], ["chip", "Version", info.BANNER], ["user", "User", info.CURRENT_USER], ["key", "Administrator", info.IS_DBA === undefined ? null : info.IS_DBA ? "yes" : "no"], ["table", "Database", info.CURRENT_DB], ["server", "Host name", info.HOSTNAME], ["terminal", "Operating system", info.OS], ["globe", "Web technology", info.TECHNOLOGY], ["proof", "Protection", info.WAF ? "WAF/IPS detected" : null]].filter(_ => _[2]);
    if (facts.length) aside.push(h("section", { class: "card" }, h("h2", {}, "Target"), h("dl", { class: "facts" }, facts.map(([image, name, value]) => h("div", {}, icon(image), h("dt", {}, name), h("dd", { class: name === "Administrator" && info.IS_DBA ? "danger" : null }, value))))));

    if (danger && !multiple && !busy) out.push(attackPath(model, options, target));

    if (progress) out.push(h("section", { class: "stack" }, !multiple && !options.direct && h("ol", { class: "steps" }, STAGES.map(([name], i) => h("li", { class: i < progress.stage ? "done" : i === progress.stage ? "now" : "" }, h("span", { class: "bullet" }, i < progress.stage ? icon("check", 12) : i + 1), name))),
      progress.found.length > 0 && h("div", { class: "card" }, h("h2", {}, "Found so far"), progress.found.map(([parameter, name]) => h("div", { class: "hit" }, h("span", { class: "badge bad" }, parameter), h("span", { class: "small" }, name))))));

    if (usable) {
      const admin = info.IS_DBA === false ? "Needs an administrator" : null, tile = (name, label, note, action, extra) => h("button", Object.assign({ class: "tile do-" + name, onclick: action }, extra), h("span", { class: "mark" }, icon(name, 20)), h("b", {}, label), h("span", { class: "small muted" }, note));
      out.push(h("section", { class: "tiles" },
        tile("data", "Browse data", model.dbs.length ? plural(model.dbs.length, "database") + " within reach" : "Databases, tables, rows", () => openTab("data")),
        tile("key", "Password hashes", admin || "Of the DBMS users, with cracking", () => { act("passwords"); openTab("system"); }),
        tile("sql", "Run SQL", "Any query you like", () => openTab("sql", "sql")),
        tile("file", "Read files", admin || "From the server's disk", () => openTab("system", "file")),
        tile("terminal", "Run commands", admin || "On the server itself", () => openTab("system", "os")),
        found.length > 0 && tile("proof", proving ? "Proving\u2026" : model.proof ? "Prove it again" : "Prove it", "Evidence that nobody can dispute", () => act("proof"), { disabled: proving })));
    }

    if (scan.status === "stopped") out.push(h("div", { class: "note" }, h("p", {}, "The scan was stopped before it finished. What was found so far is kept."), h("div", { class: "row" }, h("button", { class: found.length ? "" : "primary", onclick: resume }, "Continue the scan"))));

    const failure = !model.proof && !proving && jobs.some(_ => _.kind === "proof" && _.status !== "stopped") && (model.warnings.find(_ => jobs.some(job => job.id === _.id && job.kind === "proof")) || { message: "No proof was produced. See the log for details." });
    if (failure) out.push(h("div", { class: "note" }, h("p", {}, failure.message)));

    for (const target of found) out.push(h("section", { class: "stack" },
      multiple && h("div", { class: "row" }, h("h2", { class: "mono grow ellipsis" }, target.url), h("button", { class: "primary", onclick: guard(async () => show((await api(S.view + "/explore", { index: model.targets.indexOf(target) })).id)) }, "Explore this one")),
      target.injections.map(injection => finding(target, injection, options))));

    if (model.proof) out.push(h("div", { class: "entry" }, h("header", {}, h("span", { class: "badge " + (model.proof.proven ? "good" : "bad") }, model.proof.proven ? "proven" : "not proven"), h("b", { class: "grow" }, "Proof of exploitation"),
      jobs.some(_ => _.kind === "proof") && h("button", { class: "plain small", title: "Raw requests and responses, ready to be replayed elsewhere", onclick: guard(async () => save("sqlmap-" + slug(title) + "-http.txt", (await api(S.view + "/traffic")).content, "text/plain")) }, "Save HTTP traffic"),
      h("button", { class: "plain small", title: "Ready to be pasted into a report or a ticket", onclick: () => copy(model.proof.text + "\n", "Proof") }, "Copy as Markdown")), h("div", { class: "doc" }, markdown(model.proof.text))));

    if (found.length && !busy) out.push(h("details", { class: "note" }, h("summary", {}, "What this means and how to fix it"), h("p", {}, S.advisory.impact, info.IS_DBA ? " " + S.advisory.admin : ""), h("ul", {}, S.advisory.fix.map(_ => h("li", {}, _))),
      h("p", { class: "small" }, S.advisory.references.map(_ => h("div", {}, h("a", { href: _, target: "_blank", rel: "noreferrer" }, _))))));

    if (feed.length) out.push(h("div", { class: "entry" }, h("div", { class: "lines", "aria-live": "off" }, feed.map(logLine))));

    if (!busy && !found.length && !options.direct && scan.status !== "stopped") {
      const why = model.warnings.find(_ => _.id === scan.id);
      const again = extra => guard(async () => show((await api("scan", { options: Object.assign({}, options, extra) })).id));
      out.push(h("div", { class: "note" }, h("p", {}, why && !/do not appear to be injectable/.test(why.message) ? why.message : "None of the tested parameters looks injectable with these settings. That doesn't mean the target is safe, so a deeper scan is worth a try."), h("div", { class: "row" },
        (options.level || 1) < 3 && h("button", { class: "primary", onclick: again({ level: 3, risk: 2 }) }, "Scan deeper"),
        !options.randomAgent && h("button", { onclick: again({ randomAgent: true }) }, "Retry as a browser"),
        h("button", { onclick: () => edit(options) }, "Change options"), h("button", { class: "plain", onclick: () => { S.job = scan.id; openTab("log"); } }, "See the log"))));
    }

    if (model.audit.length && !busy) out.push(h("section", { class: "card" }, h("h2", {}, "What was tested"), model.audit.map(_ => h("div", { class: "audit" }, h("b", { class: "mono ellipsis", title: _.name }, _.name), h("span", { class: "small muted" }, placeName(_.place)), h("span", { class: "small " + _.status }, AUDIT[_.status]),
      _.status === "untested" && h("button", { title: "sqlmap stops at the first injectable parameter", onclick: guard(async () => show((await api("scan", { options: Object.assign({}, options, { testParameter: _.name }) })).id)) }, "Test it too")))));
    return [hero, h("div", { class: "columns" + (aside.length ? "" : " single") }, h("div", { class: "main" }, out), aside.length > 0 && h("aside", {}, aside))];
  });
}

/* data */

function dataView() {
  return h("div", { class: "data" },
    h("div", { class: "tree" }, h("div", { class: "tools" }, h("input", { type: "text", placeholder: "Filter tables", "aria-label": "Filter tables", value: S.filter, oninput: e => { S.filter = e.target.value; updateData(); } }),
      h("input", { type: "text", placeholder: "Find columns (e.g. password)", "aria-label": "Find columns in all databases", title: "Looks through all databases. Press Enter to start", onkeydown: e => { if (e.key === "Enter" && e.target.value.trim() && injectable()) act("search", { value: e.target.value.trim() }); } })), h("div", { class: "items", id: "tree" })),
    h("div", { class: "sheet", id: "sheet" }, h("div", { class: "bar", id: "bar" }), h("div", { class: "gridwrap", id: "grid" })));
}

const working = (kind, text) => S.active.jobs.some(_ => _.kind === kind && ["queued", "running"].includes(_.status) && (!text || _.label.includes(text)));
// Shipped with the DBMS, hence rarely of any interest
const SYSTEM_DBS = /^(information_schema|performance_schema|mysql|sys|pg_catalog|pg_toast|master|model|msdb|tempdb|system|xdb|ctxsys|mdsys|wmsys|outln|dbsnmp|appqossys|gsmadmin_internal|ordsys|orddata|olapsys|lbacsys|dvsys|audsys|sysibm|syscat|sysstat|systools|syspublic|rdb\$.*)$/i;
const SENSITIVE = /pass|pwd|secret|token|session|credit|card|cvv|iban|ssn|salary|user|account|admin|member|customer|email|phone/i;
const fullName = (db, table) => [db, table].filter(_ => _).join(".") || "current database";

function updateData() {
  const { model, jobs, multiple } = S.active;
  const active = jobs.filter(_ => ["queued", "running"].includes(_.status)).map(_ => _.label);
  const dbs = [...new Set([...model.dbs, ...Object.keys(model.tables)])];
  if (!dbs.length) dbs.push("");
  const current = model.info.CURRENT_DB, rank = _ => _ === current ? 0 : SYSTEM_DBS.test(_) ? 2 : 1, system = dbs.filter(_ => rank(_) === 2);
  dbs.sort((a, b) => rank(a) - rank(b));

  // There is a high chance that this one is of interest
  if (!S.opened[S.view] && injectable() && !multiple && !active.length) {
    S.opened[S.view] = true;
    const db = dbs.includes(current) ? current : dbs.length === 1 ? dbs[0] : null;
    if (db !== null) { S.open[db] = true; if (!model.listed.includes(db)) act("tables", { db }); }
  }

  paint($("tree"), [dbs, model.tables, model.listed, model.found, S.open, S.filter, S.db, S.table, active, injectable()], () => {
    if (!injectable() || multiple) return h("p", { class: "sub" }, multiple ? "Pick one of the targets in Findings." : "Available once the target turns out to be injectable.");
    const needle = S.filter.toLowerCase(), found = model.found;
    return [found && [h("div", { class: "sub heading" }, "Columns like \u201c" + found.value + "\u201d" + (found.items.length ? "" : ["queued", "running"].includes(found.status) ? ": searching\u2026" : found.status === "stopped" ? ": stopped" : ": " + (found.message || "none found"))),
      found.items.map(_ => h("button", { class: "item", title: fullName(_.db, _.table) + "." + _.column, onclick: () => { S.open[_.db] = true; pick(_.db, _.table); } }, h("span", { class: "ellipsis" }, fullName(_.db, _.table)), h("span", { class: "count" }, _.column))), h("div", { class: "sub heading" }, "Databases")], dbs.map(db => {
      const tables = model.tables[db], names = tables ? Object.keys(tables).sort().filter(_ => !needle || _.toLowerCase().includes(needle)) : [];
      const open = S.open[db] || (needle && names.length > 0), listed = model.listed.includes(db), loading = working("tables", fullName(db));
      if (needle && !names.length) return null;
      return [system.length < dbs.length && db === system[0] && h("div", { class: "sub heading" }, "System databases"), h("button", { class: "item" + (rank(db) === 2 ? " muted" : ""), "aria-expanded": String(!!open), onclick: () => { S.open[db] = !open; if (!open && !listed && !loading) act("tables", { db }); updateData(); } },
        h("span", { class: "arrow" }, open ? "\u25be" : "\u25b8"), icon("data", 14), h("span", { class: "ellipsis" }, dbLabel(db)), db && db === model.info.CURRENT_DB && h("span", { class: "badge accent" }, "current"), listed && h("span", { class: "count" }, Object.keys(tables).length)),
      open && loading && h("div", { class: "sub" }, "Loading\u2026"),
      open && !loading && names.map(name => h("button", { class: "item table" + (S.db === db && S.table === name ? " on" : ""), title: name, onclick: () => pick(db, name) },
        icon("table", 14), h("span", { class: "ellipsis" }, name), SENSITIVE.test(name) && rank(db) !== 2 && h("span", { class: "hot", title: "Could hold sensitive data" }, icon("key", 13)), h("span", { class: "count" }, tables[name].count === null ? "" : tables[name].count.toLocaleString()))),
      open && !loading && (tables && names.length ? listed && Object.values(tables).some(_ => _.count === null) && h("div", { class: "sub" }, working("count", fullName(db)) ? "Counting rows\u2026" : h("button", { class: "link", onclick: () => act("count", { db }) }, "Count rows"))
        : h("div", { class: "sub" }, tables ? "No tables. " : "Nothing retrieved. ", h("button", { class: "link", onclick: () => act("tables", { db }) }, "Retry"), " or ", h("button", { class: "link", onclick: () => act("guess", { db }) }, "guess common names"))),
      open && listed && names.length > 0 && !needle && h("div", { class: "sub" }, working("dump", fullName(db)) ? "Getting everything\u2026" : h("button", { class: "link", title: "Retrieves all rows of all tables", onclick: () => { if (confirm("Get all rows of " + plural(names.length, "table") + " in " + dbLabel(db) + "? This can take long and leaves a lot of traces.")) act("dump", { db }); } }, "Get everything")),
      open && !loading && !listed && names.length > 0 && h("div", { class: "sub" }, h("button", { class: "link", onclick: () => act("tables", { db }) }, "List all tables"))];
    })];
  });
  updateSheet();
}

function pick(db, table) {
  S.db = db; S.table = table; S.page = 0;
  const info = S.active.model.tables[db][table];
  S.find = {};
  if (!Object.keys(info.columns).length && !info.loaded) act("columns", { db, table });
  updateData();
}

const PAGE = 200;

function updateSheet() {
  const info = S.table !== null && (S.active.model.tables[S.db] || {})[S.table];
  if (!info) {
    paint($("bar"), "none", () => []); $("bar").hidden = true;
    paint($("grid"), ["none", injectable()], () => h("div", { class: "empty" }, icon("table", 40), h("h2", {}, "Pick a table"), h("p", { class: "muted" }, "Open a database on the left and choose a table. Only what you open is retrieved from the target, so nothing is dumped behind your back.")));
    return;
  }
  $("bar").hidden = false;
  const key = S.db + "\0" + S.table, name = fullName(S.db, S.table), chosen = S.columns[key] || (S.columns[key] = []), columns = Object.keys(info.columns).sort((a, b) => (b.toLowerCase() === "id") - (a.toLowerCase() === "id"));
  const loading = working("rows", name) || working("dump", fullName(S.db)), waiting = working("columns", name);
  const get = (start, limit) => { S.page = 0; act("rows", { db: S.db, table: S.table, start, limit, columns: chosen.length ? columns.filter(_ => chosen.includes(_)) : null, where: S.where[key] || null }); };
  const next = () => act("rows", { db: S.db, table: S.table, start: info.next, limit: 50, columns: info.selected, where: info.where });

  paint($("bar"), [key, info, chosen, loading, waiting], () => [
    h("div", { class: "row" }, h("h2", { class: "mono" }, name), h("span", { class: "muted small grow" }, info.count === null ? "" : plural(info.count, "row"), info.loaded ? (info.count === null ? "" : ", ") + info.loaded.toLocaleString() + " retrieved" + (info.where ? " where " + info.where : "") : ""),
      info.loaded > 0 && [h("input", { type: "text", class: "find", placeholder: "Search in rows", "aria-label": "Search in retrieved rows", value: S.find[key] || "", oninput: debounce(e => { S.find[key] = e.target.value; S.page = 0; updateSheet(); }, 200) }),
        h("button", { onclick: () => exportRows("csv") }, icon("download"), "CSV"), h("button", { onclick: () => exportRows("json") }, icon("download"), "JSON")]),
    info.message && h("div", { class: "small CRITICAL" }, info.message),
    columns.length > 0 && h("div", { class: "row" }, h("span", { class: "small muted" }, "Columns:"), h("button", { class: "chip", "aria-pressed": String(!chosen.length), onclick: () => { S.columns[key] = []; updateSheet(); } }, "all"),
      columns.map(_ => h("button", { class: "chip", title: info.columns[_] || "", "aria-pressed": String(chosen.includes(_)), onclick: () => { S.columns[key] = chosen.includes(_) ? chosen.filter(x => x !== _) : [...chosen, _]; updateSheet(); } }, _))),
    h("div", { class: "row" }, h("input", { type: "text", class: "mono grow", placeholder: "WHERE\u2026 (optional, e.g. role='admin')", "aria-label": "Condition", value: S.where[key] || "", oninput: e => { S.where[key] = e.target.value; }, onkeydown: e => { if (e.key === "Enter") get(1, 50); } }),
      h("button", { class: info.loaded ? "" : "primary", disabled: loading || waiting, onclick: () => get(1, 50) }, info.loaded ? "Reload" : "Get first 50 rows"),
      info.loaded > 0 && info.next && (info.where || info.count === null || info.next <= info.count) && h("button", { class: "primary", disabled: loading, onclick: next }, "Next 50"),
      h("button", { disabled: loading || waiting, title: "Retrieves the whole table", onclick: () => get(1, 0) }, "Get all")),
  ]);
  drawGrid(key, info, columns, loading || waiting);
}

let gridSerial = 0;
async function drawGrid(key, info, columns, loading) {
  const sort = S.sort[key] || {}, text = S.find[key] || "", stamp = [key, info.loaded, info.columns, S.page, loading, sort, text, (S.active.jobs.filter(_ => _.kind === "rows" && _.status === "done").length)];
  if ($("grid")._key === JSON.stringify(stamp)) return;
  const serial = ++gridSerial;
  let result = null;
  if (info.loaded) try { result = (await api(S.view + "/rows", { db: S.db, table: S.table, offset: S.page * PAGE, limit: PAGE, sort: sort.column, reverse: sort.reverse, text })).result; } catch (ex) { return toast(ex.message); }
  if (serial !== gridSerial) return;
  paint($("grid"), stamp, () => {
    if (!result) {
      if (!columns.length) return h("div", { class: "empty muted" }, loading ? "Retrieving\u2026" : "Columns are not known.");
      return h("table", { class: "grid" }, h("thead", {}, h("tr", {}, columns.map(_ => h("th", {}, _, h("small", {}, info.columns[_] || ""))))), h("tbody", {}, h("tr", {}, h("td", { class: "null", colspan: columns.length }, loading ? "Retrieving rows\u2026" : info.next === undefined ? "No rows retrieved yet" : "No rows" + (info.where ? " where " + info.where : " in the table")))));
    }
    // First click sorts, second one reverses, while the third one restores the original order
    const order = _ => { S.sort[key] = sort.column !== _ ? { column: _ } : sort.reverse ? {} : { column: _, reverse: true }; S.page = 0; updateSheet(); };
    return [h("table", { class: "grid" }, h("thead", {}, h("tr", {}, h("th", { class: "n" }, "#"), result.columns.map(_ => h("th", { "aria-sort": sort.column !== _ ? null : sort.reverse ? "descending" : "ascending" }, h("button", { title: "Sort", onclick: () => order(_) }, _, sort.column === _ && h("span", { class: "arrow" }, sort.reverse ? " \u25be" : " \u25b4")), h("small", {}, info.columns[_] || ""))))),
      h("tbody", {}, result.rows.map((row, i) => h("tr", {}, h("td", { class: "n" }, result.numbers[i]), row.map(cell))))),
    !result.total && h("p", { class: "empty muted" }, "None of the retrieved rows contains that."),
    result.total > PAGE && h("div", { class: "row empty" }, h("div", { class: "row" }, h("button", { disabled: !S.page, onclick: () => { S.page--; updateSheet(); } }, "Previous"), h("span", { class: "small muted" }, "Showing " + (S.page * PAGE + 1) + "\u2013" + Math.min(result.total, (S.page + 1) * PAGE) + " of " + result.total.toLocaleString() + " retrieved"), h("button", { disabled: (S.page + 1) * PAGE >= result.total, onclick: () => { S.page++; updateSheet(); } }, "Next")))];
  });
}

// Note: successfully cracked hashes are presented by sqlmap as 'hash (password)'
const CRACKED = /^([0-9a-zA-Z*$.\/=:_-]{13,}) \((.*)\)$/;

function cell(value) {
  if (value === null) return h("td", { class: "null", onclick: () => copy("", "Empty value") }, "NULL");
  const match = CRACKED.exec(value);
  return h("td", { title: value.length > 40 ? value : null, onclick: () => copy(value, "Value") }, match ? [match[1], h("span", { class: "cracked", title: "Cracked password" }, match[2])] : value);
}

const exportRows = guard(async type => {
  const { result } = await api(S.view + "/rows", { db: S.db, table: S.table, limit: 0 });
  const name = slug(fullName(S.db, S.table)), quote = _ => _ === null ? "" : /[",\r\n]/.test(_) ? '"' + String(_).replace(/"/g, '""') + '"' : String(_);
  if (type === "csv") save(name + ".csv", [result.columns, ...result.rows].map(_ => _.map(quote).join(",")).join("\r\n") + "\r\n", "text/csv");
  else save(name + ".json", JSON.stringify(result.rows.map(row => Object.fromEntries(result.columns.map((_, i) => [_, row[i]]))), null, 2), "application/json");
});

/* SQL and system */

function prompt(kind, field, label, button, placeholder, multiline) {
  const run = () => { const value = S[field].trim(); if (value) act(kind, { value }); };
  return h("div", { class: "row nowrap" }, h(multiline ? "textarea" : "input", { id: field, type: multiline ? null : "text", class: "mono grow", rows: multiline ? 3 : null, spellcheck: "false", "aria-label": label, placeholder, value: S[field],
    oninput: e => { S[field] = e.target.value; }, onkeydown: e => { if (e.key === "Enter" && (!multiline || e.ctrlKey || e.metaKey)) { e.preventDefault(); run(); } } }), h("button", { class: "primary", onclick: run }, button));
}

const QUERIES = [
  [/mysql|mariadb|tidb/i, ["SELECT @@version, @@hostname, @@datadir", "SELECT user, host FROM mysql.user", "SELECT table_schema, COUNT(*) FROM information_schema.tables GROUP BY table_schema"]],
  [/postgres|cockroach|redshift/i, ["SELECT version()", "SELECT usename, usesuper FROM pg_user", "SELECT schemaname, tablename FROM pg_tables"]],
  [/microsoft sql|sybase/i, ["SELECT @@version", "SELECT name FROM master..sysdatabases", "SELECT name FROM master..syslogins"]],
  [/oracle/i, ["SELECT banner FROM v$version", "SELECT username FROM all_users", "SELECT owner, table_name FROM all_tables"]],
  [/sqlite/i, ["SELECT sqlite_version()", "SELECT name, sql FROM sqlite_master"]],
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
  return names.length === count && !depth && !names.some(_ => /\*\s*$/.test(_)) ? names.map(_ => { const alias = /\sas\s+([\w"`]+)\s*$/i.exec(_); return (alias ? alias[1] : _).trim().replace(/^["`]|["`]$/g, ""); }) : null;
}

function blocked() { return S.active && (S.active.multiple || !injectable()); }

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
  if (item.output === null || item.output === "" || item.output.length === 0) return h("pre", { class: "muted" }, { queued: "Waiting\u2026", running: "Running\u2026" }[item.status] || (item.kind === "sql" ? "No output. Either there is nothing to return, or the statement is not valid for this DBMS." : "No output. Either there is nothing to return, or the database user is not allowed to do that. See the log for details."));
  if (item.kind === "file") return fileOutput(item);
  const rows = Array.isArray(item.output) ? item.output : [item.output];
  const names = item.kind === "sql" && rows.length ? columnNames(item.input, String(Array.isArray(rows[0]) ? rows[0].join(",") : rows[0]).split(",").length) : null;
  const split = rows.map(_ => String(Array.isArray(_) ? _.join(",") : _).split(","));
  // Note: columns are joined with a comma. If that is ambiguous, output is shown as is
  if (item.kind === "sql" && rows.length > 1 && split[0].length > 1 && split.every(_ => _.length === split[0].length))
    return h("div", { class: "gridwrap" }, h("table", { class: "grid" }, names && h("thead", {}, h("tr", {}, h("th", { class: "n" }, "#"), names.map(_ => h("th", { title: _ }, _)))), h("tbody", {}, split.map((row, i) => h("tr", {}, h("td", { class: "n" }, i + 1), row.map(_ => cell(_.trim() === "" && _ !== "" ? null : _)))))));
  return h("pre", {}, rows.map(_ => _ === " " ? "NULL" : typeof _ === "string" ? _ : JSON.stringify(_)).join("\n"));     // Note: same representation of NULL as in dumps
}

function updateSql() {
  const examples = (QUERIES.find(_ => _[0].test(S.active.model.info.DBMS || "")) || [null, []])[1];
  paint($("examples"), examples, () => examples.length > 0 && [h("span", { class: "small muted" }, "Try:"), examples.map(_ => h("button", { class: "chip", onclick: () => { S.sql = $("sql").value = _; $("sql").focus(); } }, sql(_)))]);
  updateHistory(["sql"]);
}

function updateHistory(kinds) {
  const items = S.active.model.history.filter(_ => kinds.includes(_.kind)).reverse();
  paint($("history"), [items, S.active.model.warnings, blocked(), items.map(_ => Object.keys(S.files[S.view + "/" + _.id] || {}))], () => blocked() ? h("p", { class: "muted" }, S.active.multiple ? "Pick one of the targets in Findings first." : "Available once the target turns out to be injectable.")
    : items.map(item => { const warning = item.output === null && S.active.model.warnings.find(_ => _.id === item.id); return h("div", { class: "entry " + item.kind }, h("header", {}, icon({ sql: "sql", os: "terminal", file: "file" }[item.kind]), h("code", { class: "grow ellipsis", title: item.input }, item.kind === "sql" ? sql(item.input) : item.input), item.output !== null && item.kind === "file" ? (S.files[S.view + "/" + item.id] || {}).bytes && h("button", { class: "plain small", onclick: () => save(item.input.split(/[\\/]/).pop() || "file", S.files[S.view + "/" + item.id].bytes, "application/octet-stream") }, "Save") : item.output !== null && h("button", { class: "plain small", onclick: () => copy([].concat(item.output).join("\n"), "Output") }, "Copy")), warning ? h("pre", { class: "CRITICAL" }, warning.message) : output(item)); }));
}

const LISTS = { USERS: "Users", PASSWORDS: "Password hashes", PRIVILEGES: "Privileges", ROLES: "Roles", STATEMENTS: "Running statements", PROCEDURES: "Stored procedures", LINKS: "Database links", AUDIT: "Security audit", SEARCH: "Search results" };

function systemView() {
  return h("div", { class: "page" },
    h("div", { class: "stack" }, h("h2", {}, "Accounts"), h("div", { class: "row" }, h("button", { onclick: () => act("users") }, icon("user"), "Get users and privileges"), h("button", { onclick: () => act("passwords") }, icon("key"), "Get password hashes"), h("span", { class: "small muted" }, "Hashes are also tried against a wordlist, which can take a while.")), h("div", { class: "stack", id: "lists" })),
    h("div", { class: "stack" }, h("h2", {}, "Read a file from the server"), prompt("file", "file", "File path", "Read", "/etc/passwd")),
    h("div", { class: "stack" }, h("h2", {}, "Run a command on the server"), prompt("os", "os", "Command", "Run", "id"), h("p", { class: "small muted" }, "Both need a privileged database user. For running a command sqlmap may leave a helper (e.g. a UDF or web shell) behind. For an interactive shell use --os-shell in a terminal.")),
    h("div", { class: "stack", id: "history" }));
}

// Presents what is known about the users as a table (NOTE: value is either a list of names, or a list per name)
function userTable(name, value) {
  const text = _ => typeof _ === "string" ? _ : JSON.stringify(_);
  if (Array.isArray(value)) return h("table", { class: "grid" }, h("tbody", {}, value.map((_, i) => h("tr", {}, h("td", { class: "n" }, i + 1), cell(text(_))))));
  if (value === null || typeof value !== "object") return h("pre", {}, String(value));
  const rows = Object.entries(value).flatMap(([user, items]) => name === "PASSWORDS" ? [].concat(items).map((_, i) => [i ? "" : user, ...text(_).split(/\s*\n\s*clear-text password: /)]) : [[user, [].concat(items).map(text).join(", ")]]);
  return h("table", { class: "grid" }, h("thead", {}, h("tr", {}, ["User", ...(name === "PASSWORDS" ? ["Hash", "Password"] : [LISTS[name] || name])].map(_ => h("th", {}, _)))),
    h("tbody", {}, rows.map(row => h("tr", {}, cell(row[0]), h("td", { class: name === "PASSWORDS" ? null : "wrap", onclick: () => copy(row[1], "Value") }, row[1]), name === "PASSWORDS" && (row[2] === undefined ? h("td", { class: "null" }, "not cracked") : h("td", { onclick: () => copy(row[2], "Password") }, h("span", { class: "cracked" }, row[2])))))));
}

function updateSystem() {
  const { lists } = S.active.model;
  paint($("lists"), [lists, working("passwords"), working("users")], () => [["passwords", "password hashes"], ["users", "users and privileges"]].filter(_ => working(_[0])).map(_ => h("p", { class: "row muted" }, h("span", { class: "dot busy" }), "Getting " + _[1] + "\u2026"))
    .concat(Object.entries(lists).filter(([name, value]) => name !== "ROLES" || JSON.stringify(value) !== JSON.stringify(lists.PRIVILEGES)).map(([name, value]) => h("div", { class: "entry" }, h("header", {}, h("b", { class: "grow" }, LISTS[name] || name),
      h("button", { class: "plain small", onclick: () => save(slug(name.toLowerCase()) + ".json", JSON.stringify(value, null, 2), "application/json") }, "Save")), h("div", { class: "gridwrap" }, userTable(name, value))))));
  updateHistory(["os", "file"]);
}

/* log */

function logView() {
  const lines = h("div", { class: "lines", id: "lines", onscroll: e => { S.follow = e.target.scrollTop + e.target.clientHeight > e.target.scrollHeight - 30; } });
  const filter = () => { for (const el of lines.children) el.hidden = !logMatches(el._line); };
  S.lines = []; S.follow = true;
  return h("div", { class: "log" }, h("nav", { class: "runs", id: "runs" }), h("div", { class: "sheet" }, h("div", { class: "bar" }, h("div", { class: "row nowrap" },
    h("input", { type: "text", class: "grow", placeholder: "Search in the log", "aria-label": "Search in the log", value: S.needle, oninput: e => { S.needle = e.target.value; filter(); } }),
    h("label", { class: "check" }, h("input", { type: "checkbox", checked: S.problems, onchange: e => { S.problems = e.target.checked; filter(); } }), "Only problems"),
    h("button", { onclick: () => save("sqlmap-log.txt", S.lines.map(_ => "[" + _.time + "] " + (_.level === "OUTPUT" ? "" : "[" + _.level + "] ") + _.message).join("\n") + "\n", "text/plain") }, icon("download"), "Save"))), lines));
}

const logMatches = _ => (!S.problems || ["WARNING", "ERROR", "CRITICAL"].includes(_.level)) && (!S.needle || _.message.toLowerCase().includes(S.needle.toLowerCase()));

function logLine(_) {
  const answered = _.level === "OUTPUT" && /\[[^\]]+\] \S*$/.test(_.message) && _.message.includes("?");
  return h("div", { class: "line", title: answered ? "Answered automatically. Use --answers to choose differently" : null }, h("span", { class: "t" }, _.time), h("span", { class: _.level }, answered ? "ANSWERED" : _.level === "OUTPUT" ? "" : _.level), h("span", {}, _.message));
}

function updateLog() {
  const { jobs, log } = S.active;
  if (!S.job || !jobs.some(_ => _.id === S.job)) S.job = log.job;
  paint($("runs"), [jobs, S.job], () => [...jobs].reverse().map(_ => h("button", { class: _.id === S.job ? "on" : "", onclick: () => { S.job = _.id; show(S.view); } }, _.status === "done" ? icon("check", 14) : _.status === "stopped" ? icon("stop", 14) : _.status === "failed" ? icon("clear", 14) : h("span", { class: "dot" + (_.status === "running" ? " busy" : "") }), h("span", { class: "grow ellipsis", title: _.label }, _.label), h("span", { class: "small muted" }, _.status === "done" || _.status === "running" ? seconds(_.elapsed) : _.status))));
  if (log.job !== S.job) return;
  const last = S.lines.length ? S.lines[S.lines.length - 1].id : 0, fresh = log.lines.filter(_ => _.id > last);
  S.lines.push(...fresh);
  $("lines").append(...fresh.map(_ => { const el = logLine(_); el._line = _; el.hidden = !logMatches(_); return el; }));
  if (S.follow && fresh.length) $("lines").scrollTop = $("lines").scrollHeight;
}

/* ------------------------------------------------------------------- shell */

function drawTop() {
  const dark = document.documentElement.dataset.theme === "dark", model = S.active && S.active.model;
  const counts = model ? { findings: model.targets.reduce((all, _) => all + _.injections.length, 0), data: Object.values(model.tables).reduce((all, _) => all + Object.values(_).filter(x => x.loaded).length, 0), sql: model.history.filter(_ => _.kind === "sql").length } : {};
  const same = title => S.state.workspaces.filter(_ => _.title === title).length > 1;
  paint($("top"), [S.history, S.state.workspaces, S.view, S.tab, S.version, dark, counts], () => [
    h("div", { class: "brand" }, h("span", { class: "mark" }, icon("logo", 20)), h("div", {}, h("b", {}, "sqlmap"), h("span", {}, S.version))),
    h("button", { class: "new" + (S.view === null ? " on" : ""), onclick: () => show(null) }, icon("plus"), "New scan"),
    h("nav", { class: "targets", "aria-label": "Scans" }, S.state.workspaces.length > 0 && h("div", { class: "caption" }, "Targets"),
      S.state.workspaces.map(_ => h("div", { class: "target" + (S.view === _.id ? " on" : "") },
        h("div", { class: "name" }, h("button", { onclick: () => { if (S.view !== _.id) S.tab = "findings"; show(_.id); }, title: _.title + (_.path || "") }, _.busy ? h("span", { class: "dot busy" }) : h("span", { class: "state " + (_.vulnerable ? "bad" : "") }, icon(_.vulnerable ? "bug" : "check", 14)), h("span", { class: "ellipsis" }, _.title, same(_.title) && h("span", { class: "muted" }, _.path))),
          h("button", { class: "x", "aria-label": "Close " + _.title, onclick: guard(async () => { if (_.busy && !confirm("This scan is still running. Stop and close it?")) return; await api(_.id + "/close"); if (S.view === _.id) show(null); else poll(); }) }, icon("clear", 13))),
        S.view === _.id && h("div", { class: "sections", role: "tablist" }, TABS.map(([id, label, image]) => h("button", { role: "tab", id: "tab-" + id, "aria-selected": String(S.tab === id), onclick: () => openTab(id) }, icon(image), label, counts[id] > 0 && h("span", { class: "count" + (id === "findings" ? " bad" : "") }, counts[id]))))))),
    S.view === null && S.history.length > 0 && h("nav", { class: "previous", "aria-label": "Previous targets" }, h("div", { class: "caption", title: "What is already known about them is reused, so picking up where you left off is quick" }, "Previous targets"),
      S.history.slice(0, 12).map(_ => { const [, host, path] = /^(?:\w+:\/\/)?([^\/?]*)(.*)$/.exec(_.url); return h("button", { title: _.url + (_.data ? "\n\n" + _.data : ""), onclick: () => fill(_.url, _.data ? { data: _.data } : {}) }, h("span", { class: "ellipsis" }, host, h("span", { class: "muted" }, path)), h("span", { class: "small muted" }, ago(_.time) + (_.dumps ? ", " + plural(_.dumps, "dumped table") : ""))); })),
    h("button", { class: "theme", title: "Switch theme", "aria-label": "Switch theme", onclick: () => { document.documentElement.dataset.theme = dark ? "light" : "dark"; localStorage.setItem("theme", document.documentElement.dataset.theme); drawTop(); } }, icon(dark ? "sun" : "moon"), h("span", {}, dark ? "Light theme" : "Dark theme")),
  ]);
}

function drawStatus() {
  const current = S.active && S.active.current, waiting = S.active ? S.active.jobs.filter(_ => _.status === "queued").length : 0;
  $("status").hidden = !current;
  if (current) paint($("status"), [current, waiting], () => [h("span", { class: "dot busy" }), h("b", { class: "ellipsis" }, current.label), h("span", { class: "small muted" }, seconds(current.elapsed)),
    h("span", { class: "msg ellipsis" }, current.partial ? ["retrieving: ", h("b", {}, current.partial)] : current.message), waiting > 0 && h("span", { class: "small muted" }, waiting + " waiting"),
    window.Notification && Notification.permission === "default" && h("button", { class: "plain small", title: "Shows a notification if this page is in the background once the work is done", onclick: async () => { await Notification.requestPermission(); $("status")._key = null; drawStatus(); } }, "Notify me"),
    h("button", { class: "small", disabled: current.status === "stopping", onclick: guard(async () => { await api(S.view + "/stop"); await poll(); }) }, current.status === "stopping" ? "Stopping\u2026" : "Stop")]);
}

function show(id) {
  if (id !== S.view) { S.db = S.table = null; S.open = {}; S.job = null; S.active = null; S.filter = ""; }
  S.view = id;
  $("view").replaceChildren(id === null ? composer() : workspace());
  if (id === null) { S.active = null; refreshComposer(); } else updateWorkspace();
  drawTop();
  poll();
}

// Lets the user know (e.g. while being in some other tab) that there is something new to look at
function announce(workspaces) {
  for (const { id, title, busy, vulnerable } of workspaces) {
    if (S.busy[id] && !busy && document.hidden) {
      S.finished = title;
      if (window.Notification && Notification.permission === "granted") new Notification(title, { body: vulnerable ? "Finished. The target is injectable." : "Finished.", tag: id }).onclick = () => { window.focus(); show(id); };
    }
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
    const state = await api("state", { id: S.view, job: S.tab === "log" ? S.job : null, last: S.tab === "log" && S.lines.length ? S.lines[S.lines.length - 1].id : 0 });
    if (serial !== pollSerial) return;
    announce(state.workspaces);
    S.state = state; S.active = state.active || null;
    drawTop(); drawStatus();
    if (S.view !== null && !S.active) return show(null);
    if (S.view !== null) updateWorkspace();
    pollTimer = setTimeout(poll, S.active && S.active.current ? 500 : 1500);
  } catch (ex) {
    if (serial !== pollSerial) return;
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
});
$("drawer").addEventListener("mousedown", e => { if (e.target === $("drawer")) closeOptions(); });

(async () => {
  const theme = localStorage.getItem("theme"), token = location.hash.slice(1) || sessionStorage.getItem("token");
  if (theme) document.documentElement.dataset.theme = theme;
  history.replaceState(null, "", location.pathname);
  try {
    if (!token) return lost();
    S.token = (await api("login", { token })).token;
    sessionStorage.setItem("token", S.token);
    Object.assign(S, await api("init"));
    show(null);
  } catch (ex) { lost(ex.message); }
})();
