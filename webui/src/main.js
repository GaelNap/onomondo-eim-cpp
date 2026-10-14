/* Copyright (c) 2025 Onomondo ApS & sysmocom - s.f.m.c. GmbH. All rights reserved.
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Web UI of onomondo-eim (see the page overview in ../index.html).
 */
import "./style.css";
import { TLV } from "./tlv.js";
import { OP } from "./op-client.js";

/* ================================================================== *
 * helpers
 * ================================================================== */
function escapeHtml(text) {
  return String(text).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}
function isHex(value) { return /^([0-9A-Fa-f]{2})+$/.test(value); }
function fmtDate(seconds) {
  if (!seconds) return "-";
  const d = new Date(seconds * 1000);
  return d.toLocaleDateString() + " - " + d.toLocaleTimeString();
}
function fmtAgo(seconds) {
  if (seconds === null || seconds === undefined) return "-";
  if (seconds < 0) seconds = 0;
  const w = Math.floor(seconds / 604800), d = Math.floor(seconds % 604800 / 86400),
        h = Math.floor(seconds % 86400 / 3600), m = Math.floor(seconds % 3600 / 60),
        s = Math.floor(seconds % 60);
  const parts = [];
  if (w) parts.push(w + "w"); if (d) parts.push(d + "d"); if (h) parts.push(h + "h");
  if (m && !w) parts.push(m + "m"); if (s && !w && !d && !h) parts.push(s + "s");
  return (parts.slice(0, 3).join(" ") || "0s") + " ago";
}
function connBadge(seconds) {
  if (seconds === null || seconds === undefined) return '<span class="badge offline">Never</span>';
  if (seconds < 120) return '<span class="badge live">Live</span>';
  if (seconds < 3600) return '<span class="badge recent">Recent</span>';
  return '<span class="badge offline">Offline</span>';
}
function kvRow(key, value) {
  return '<tr><td class="k">' + escapeHtml(key) + '</td><td class="v">' + value + "</td></tr>";
}
const dash = '<span class="hint">-</span>';

/* ================================================================== *
 * demo mode: a client side mock of the eIM REST API
 *
 * Activated automatically when no eIM backend is reachable (e.g. when the
 * page is served as a plain static file, locally or on Bolt.new). The
 * dataset in demo-data.js was captured from a live onomondo-eim instance,
 * so raw result data and ASN.1 interpretations are authentic. Orders
 * created in demo mode are simulated locally: a fake eSIM "polls" a few
 * seconds later and completes them.
 * ================================================================== */
let DEMO = false;
let demoStore = null;

function demoNow() { return Math.floor(Date.now() / 1000); }
function demoUuid() {
  return "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx".replace(/[xy]/g, c => {
    const r = Math.random() * 16 | 0;
    return (c === "x" ? r : (r & 0x3 | 0x8)).toString(16);
  });
}

async function initDemoStore() {
  let data = null;
  try {
    data = (await import("./demo-data.js")).default;
  } catch (e) { /* dataset chunk unavailable: start with an empty fleet */ }
  data = data ||
      { capturedAt: demoNow(), info: { eimId: "eIM", vsn: "0.0.2", esipaIp: "127.0.0.1",
        esipaPort: 8000, eimConfigurationData: "" }, devices: [], orders: [] };
  demoStore = JSON.parse(JSON.stringify(data));
  // shift the captured timestamps so the ages stay plausible
  const shift = demoNow() - (demoStore.capturedAt || demoNow());
  for (const device of demoStore.devices) {
    device.firstSeen += shift;
    device.lastSeen += shift;
  }
  for (const order of demoStore.orders)
    order.timestamp = String(parseInt(order.timestamp, 10) + shift);
  // make the dataset look like a fleet with some history
  const main = demoStore.devices.find(d => d.label) || demoStore.devices[0];
  if (main) main.firstSeen -= 15 * 86400;
  const other = demoStore.devices.find(d => d !== main);
  if (other) other.lastSeen = demoNow() - 2520; // "Recent"
}

function demoDevice(eid) {
  return demoStore.devices.find(d => d.eidValue === eid);
}

function demoResponse(body, status, url) {
  return { ok: (status || 200) < 400, status: status || 200, url: url || "",
           json: async () => JSON.parse(JSON.stringify(body)) };
}

// outcome the fake eSIM reports for a demo-created order
function demoOutcome(facility, order) {
  const main = demoStore.devices.find(d => (d.profiles || []).length) || {};
  const captured = kind => {
    for (const entry of demoStore.orders) {
      if (!Array.isArray(entry.outcome)) continue;
      for (const item of entry.outcome)
        if (item && typeof item === "object" && item[kind] !== undefined) return item;
    }
    return null;
  };
  if (facility === "download") {
    return [{ profileInstallationResult: { finalResult: "successResult",
              iccid: (main.profiles && main.profiles[0] ? main.profiles[0].iccid : "89000000000000000000") } }];
  }
  if (facility === "edr")
    return [captured("euiccDataResult") || { euiccDataResult: { edrResult: "ok", euiccData: {} } }];
  if (facility === "euicc") {
    return (order.euicc || []).map(param => {
      if (param.read) return captured("appletParameters") ||
          { appletParameters: { counterValue: 1, associationToken: 1, consumerEuicc: true,
                                signAlgo: "prime256v1", signPubKey: "" } };
      return { euiccUpdateResult: "ok" };
    });
  }
  const ops = order[facility] || [];
  return ops.map(op => {
    const kind = Object.keys(op)[0];
    switch (kind) {
    case "enable": return { enableResult: "ok" };
    case "disable": return { disableResult: "ok" };
    case "delete": return { deleteResult: "ok" };
    case "listProfileInfo": return captured("listProfileInfoResult") ||
        { listProfileInfoResult: { finalResult: "successResult", profileInfoList: main.profiles || [] } };
    case "getRAT": return { getRATResult: [] };
    case "configureAutoEnable": return { configureAutoEnableResult: "ok" };
    case "setFallbackAttribute": return { setFallbackAttributeResult: "ok" };
    case "unsetFallbackAttribute": return { unsetFallbackAttributeResult: "ok" };
    case "addEim": return { addEimResult: { addEimResultCode: "ok", associationToken: 1 } };
    case "updateEim": return { updateEimResult: "ok" };
    case "deleteEim": return { deleteEimResult: "ok" };
    case "listEim": return captured("listEimResult") ||
        { listEimResult: { finalResult: "successResult", eimIdList: [{ eimId: demoStore.info.eimId }] } };
    default: return { procedureError: "badOrder" };
    }
  });
}

function demoTouchDevice(eid, event) {
  const device = demoDevice(eid);
  if (device) {
    device.lastSeen = demoNow();
    device.lastEvent = event;
  }
}

function demoApi(url, options) {
  const path = url.split("?")[0];
  let match;
  if (path === "/")
    return demoResponse(demoStore.info);
  if (path === "/device/list") {
    const devices = demoStore.devices.map(device => Object.assign({}, device,
        { secondsSinceLastSeen: demoNow() - device.lastSeen }));
    devices.sort((a, b) => b.lastSeen - a.lastSeen); // like the backend
    return demoResponse({ devices: devices });
  }
  if ((match = path.match(/^\/device\/info\/([0-9A-Fa-f]+)$/))) {
    const device = demoDevice(match[1]);
    if (!device) return demoResponse({ status: "absent" }, 404);
    return demoResponse(Object.assign({}, device,
        { secondsSinceLastSeen: demoNow() - device.lastSeen }));
  }
  if ((match = path.match(/^\/device\/label\/([0-9A-Fa-f]+)$/))) {
    const device = demoDevice(match[1]);
    if (!device) return demoResponse({ status: "absent" }, 404);
    try { device.label = JSON.parse(options.body).label; } catch (e) {}
    return demoResponse({ status: "ok" });
  }
  if ((match = path.match(/^\/([a-z]+)\/list\/?$/))) {
    const ids = demoStore.orders.filter(o => o.facility === match[1]).map(o => o.resourceId);
    return demoResponse({ resourceIdList: ids });
  }
  if ((match = path.match(/^\/([a-z]+)\/(interpret|lookup)\/(.+)$/))) {
    const order = demoStore.orders.find(o => o.facility === match[1] && o.resourceId === match[3]);
    return order ? demoResponse(order) : demoResponse({ status: "absent" });
  }
  if ((match = path.match(/^\/([a-z]+)\/delete\/(.+)$/))) {
    const index = demoStore.orders.findIndex(o => o.facility === match[1] && o.resourceId === match[2]);
    if (index < 0) return demoResponse({ status: "absent" });
    demoStore.orders.splice(index, 1);
    return demoResponse({ status: "deleted" });
  }
  if ((match = path.match(/^\/([a-z]+)\/create\/?$/))) {
    const facility = match[1];
    let body;
    try { body = JSON.parse(options.body); } catch (e) { return demoResponse({ status: "error" }, 400); }
    // the same payload checks as on the operator channel, so demo mode rejects what the eIM would
    try {
      OP.buildPayload(facility, body.order);
    } catch (e) {
      return demoResponse({ status: "error", message: String(e.message || e) }, 400);
    }
    const eid = body.eidValue;
    if (!demoDevice(eid)) {
      demoStore.devices.push({ eidValue: eid, label: "", firstSeen: demoNow(),
          lastSeen: demoNow(), lastEvent: "GET EIM PACKAGE REQUEST", rplmn: "",
          info: {}, profiles: [], euicc: { counterValue: 1, associationToken: 1,
          consumerEuicc: true, signAlgo: "prime256v1", signPubKeySet: false },
          euiccType: "GSMA_SGP_32", eimId: demoStore.info.eimId });
    }
    const order = { facility: facility, resourceId: demoUuid(), status: "new",
        timestamp: String(demoNow()), resource: { eidValue: eid, order: body.order },
        outcome: [], rawData: null, interpretation: null };
    demoStore.orders.push(order);
    // the fake eSIM polls a few seconds later and executes the order
    setTimeout(() => {
      if (!demoStore.orders.includes(order)) return;
      order.status = "work";
      order.timestamp = String(demoNow());
      demoTouchDevice(eid, "GET EIM PACKAGE REQUEST");
    }, 4000);
    setTimeout(() => {
      if (!demoStore.orders.includes(order)) return;
      order.status = "done";
      order.timestamp = String(demoNow());
      order.outcome = demoOutcome(facility, body.order);
      demoTouchDevice(eid, facility === "edr" ? "EUICC DATA RESPONSE" : "EUICC PACKAGE RESULT");
    }, 9000);
    return demoResponse({ status: "created" }, 303, "/" + facility + "/lookup/" + order.resourceId);
  }
  return demoResponse({ status: "error" }, 404);
}

// Route API calls either to the operator ASN.1 channel (every byte on the
// wire is DER, see op-client.js) or to the demo mock.
async function apiFetch(url, options) {
  if (DEMO)
    return demoApi(url, options);
  return OP.adapter(url, options);
}

// Detect whether an eIM backend is answering; fall back to demo mode.
async function detectBackend() {
  try {
    const info = await OP.info();
    if (info && info.eimId)
      return; // real backend present
  } catch (e) { /* no backend */ }
  await initDemoStore();
  DEMO = true;
  document.getElementById("demoBanner").style.display = "";
}

let eimId = "eIM";
async function loadInfo() {
  try {
    const info = await (await apiFetch("/")).json();
    eimId = info.eimId;
    document.getElementById("eimInfo").textContent =
        "eimId " + info.eimId + (info.eimIdType ? " (" + info.eimIdType + ")" : "") +
        " · v" + info.vsn + (info.eimFqdn ? " · " + info.eimFqdn : "") +
        (DEMO ? " · DEMO" : "");
    window.eimConfigurationData = info.eimConfigurationData;
    window.addInitialEimRequest = info.addInitialEimRequest;
  } catch (e) {
    document.getElementById("eimInfo").textContent = "info endpoint unreachable";
  }
}

/* ================================================================== *
 * router
 * ================================================================== */
let refreshTimer = null;
// Bumped on every navigation: a page render that awaited the eIM drops its
// result when the user has moved on meanwhile.
let routeGeneration = 0;
function route() {
  routeGeneration++;
  if (refreshTimer) { clearInterval(refreshTimer); refreshTimer = null; }
  const hash = location.hash || "#/";
  const deviceMatch = hash.match(/^#\/device\/([0-9A-Fa-f]+)/);
  const createMatch = hash.match(/^#\/create(?:\/([0-9A-Fa-f]+))?/);
  const ordersMatch = hash.match(/^#\/orders(?:\/([0-9A-Fa-f]+))?/);
  const traceMatch = hash.match(/^#\/trace(?:\/([0-9a-f-]+))?/);
  document.getElementById("navDevices").classList.toggle("active",
      !ordersMatch && !createMatch && !traceMatch);
  document.getElementById("navOrders").classList.toggle("active", !!ordersMatch || !!createMatch);
  document.getElementById("navTrace").classList.toggle("active", !!traceMatch);
  if (deviceMatch) {
    renderDevicePage(deviceMatch[1]);
    refreshTimer = setInterval(() => renderDevicePage(deviceMatch[1], true), 10000);
  } else if (createMatch) {
    renderCreatePage(createMatch[1] || null);
  } else if (traceMatch) {
    renderTracePage(traceMatch[1] || null);
  } else if (ordersMatch) {
    renderOrdersPage(ordersMatch[1] || null);
    refreshTimer = setInterval(() => { if (autoRefreshEnabled()) refreshOrders(); }, 10000);
  } else {
    renderDevicesPage();
    refreshTimer = setInterval(() => renderDevicesPage(true), 10000);
  }
}
window.addEventListener("hashchange", route);

/* ================================================================== *
 * live updates: long-poll the operator event stream and refresh the
 * current page when something relevant happens. The interval timers
 * above only remain as a slow fallback (e.g. for the demo mode).
 * ================================================================== */
let liveSinceId = 0;
async function liveLoop() {
  for (;;) {
    if (DEMO) return;
    try {
      const batch = await OP.pollEvents(liveSinceId, 25000);
      liveSinceId = batch.lastId;
      if (batch.events.length === 0 && !batch.gap) continue;
      const hash = location.hash || "#/";
      const deviceMatch = hash.match(/^#\/device\/([0-9A-Fa-f]+)/);
      if (deviceMatch) {
        const mine = batch.gap || batch.events.some(e =>
            (e.eidValue || "").toUpperCase() === deviceMatch[1].toUpperCase());
        if (mine) renderDevicePage(deviceMatch[1], true);
      } else if (hash.match(/^#\/trace/)) {
        renderTracePage(traceOrderFilter, true);
      } else if (hash.match(/^#\/orders/)) {
        if (autoRefreshEnabled()) refreshOrders();
      } else if (!hash.match(/^#\/create/)) {
        renderDevicesPage(true);
      }
    } catch (e) {
      await new Promise(resolve => setTimeout(resolve, 3000));
    }
  }
}

/* ================================================================== *
 * protocol trace page (live ESipa/ES9+ message timeline)
 * ================================================================== */
let traceOrderFilter = null;
const traceExpanded = new Set();

function toggleTraceRow(id) {
  if (traceExpanded.has(id)) traceExpanded.delete(id); else traceExpanded.add(id);
  renderTracePage(traceOrderFilter, true);
}

function refreshTracePage() {
  renderTracePage(traceOrderFilter);
}

async function renderTracePage(resourceId, silent) {
  const generation = routeGeneration;
  traceOrderFilter = resourceId;
  let entries = [];
  try {
    entries = await OP.getTrace(resourceId || null, null, 0);
  } catch (e) { if (silent) return; }
  if (generation !== routeGeneration) return;
  entries.reverse(); // newest first
  const dirBadge = d =>
      d === "esipaRx" ? '<span class="badge work">IPA &#8594; eIM</span>' :
      d === "esipaTx" ? '<span class="badge done-ok">eIM &#8594; IPA</span>' :
      d === "es9pTx" ? '<span class="badge new">eIM &#8594; SM-DP+</span>' :
      '<span class="chip">' + escapeHtml(d) + "</span>";
  let rows = "";
  for (const entry of entries) {
    const open = traceExpanded.has(entry.id);
    let detail = "";
    if (open) {
      let tree = "";
      try {
        tree = '<ul class="tree">' +
               renderTree(TLV.tree(TLV.parseAll(TLV.unhex(entry.der)))) + "</ul>";
      } catch (e) { tree = ""; }
      detail = '<tr><td colspan="6"><pre class="hex">' + escapeHtml(entry.der) +
               "</pre>" + tree + "</td></tr>";
    }
    rows += '<tr style="cursor:pointer" onclick="toggleTraceRow(' + entry.id + ')">' +
        "<td>" + fmtDate(entry.ts) + "</td>" +
        "<td>" + dirBadge(entry.direction) + "</td>" +
        "<td>" + escapeHtml(entry.name) + "</td>" +
        '<td class="mono">' + (entry.eidValue ? '<a href="#/device/' + entry.eidValue + '">' +
            entry.eidValue.slice(0, 10) + "&hellip;</a>" : dash) + "</td>" +
        '<td class="mono">' + (entry.resourceId ? '<a href="#/trace/' + entry.resourceId + '">' +
            entry.resourceId.slice(0, 8) + "&hellip;</a>" : dash) + "</td>" +
        "<td>" + (entry.der.length / 2) + " B</td></tr>" + detail;
  }
  document.getElementById("main").innerHTML =
      '<div class="crumbs">&#127968; <a href="#/">Devices</a> &nbsp;&#8250;&nbsp; Protocol trace' +
      (resourceId ? ' &nbsp;&#8250;&nbsp; order ' + resourceId : "") + "</div>" +
      '<div class="pagehead"><h2>Protocol trace</h2><span class="spacer"></span>' +
      (resourceId ? '<button onclick="location.hash=\'#/trace\'">show all</button>' : "") +
      '<span class="hint">live &mdash; every ESipa / ES9+ message; click a row for DER + ASN.1</span>' +
      '<button onclick="refreshTracePage()">&#8635; Refresh</button></div>' +
      '<div class="panel"><div class="body" style="padding-top:8px">' +
      (entries.length
          ? '<table class="list"><tr><th>Time</th><th>Direction</th><th>Message</th>' +
            "<th>EID</th><th>Order</th><th>Size</th></tr>" + rows + "</table>"
          : '<div class="empty">no protocol messages recorded yet</div>') +
      "</div></div>";
}

/* ================================================================== *
 * devices list (home)
 * ================================================================== */
async function renderDevicesPage(silent) {
  const generation = routeGeneration;
  let devices = [];
  try {
    devices = (await (await apiFetch("/device/list")).json()).devices || [];
  } catch (e) { if (silent) return; }
  if (generation !== routeGeneration) return;
  let rows = "";
  for (const device of devices) {
    const profiles = (device.profiles || []).length;
    rows += "<tr>" +
        '<td><a href="#/device/' + device.eidValue + '">' + device.eidValue + "</a></td>" +
        "<td>" + (device.label ? escapeHtml(device.label) : dash) + "</td>" +
        "<td>" + connBadge(device.secondsSinceLastSeen) + "</td>" +
        '<td class="hint">' + escapeHtml(device.lastEvent || "-") + "</td>" +
        "<td>" + fmtAgo(device.secondsSinceLastSeen) + "</td>" +
        "<td>" + fmtDate(device.firstSeen) + "</td>" +
        "<td>" + (profiles || dash) + "</td>" +
        "</tr>";
  }
  document.getElementById("main").innerHTML =
      '<div class="crumbs">&#127968; Devices</div>' +
      '<div class="pagehead"><h2>Devices</h2><span class="spacer"></span>' +
      '<span class="hint">devices appear automatically on their first GetEimPackageRequest</span>' +
      '<button onclick="renderDevicesPage()">&#8635; Refresh</button></div>' +
      '<div class="panel"><div class="body" style="padding-top:8px">' +
      (devices.length
          ? '<table class="list"><tr><th>EID</th><th>Label</th><th>Connection</th><th>Last Event</th>' +
            "<th>Last seen</th><th>First Connection</th><th>Profiles</th></tr>" + rows + "</table>"
          : '<div class="empty">no devices yet &mdash; waiting for the first eSIM to poll this eIM</div>') +
      "</div></div>";
}

/* ================================================================== *
 * device page
 * ================================================================== */
function tickItem(label, on) {
  return '<div class="item"><span>' + escapeHtml(label) + "</span>" +
         (on ? '<span class="tick">&#10004;</span>' : '<span class="cross">&#10008;</span>') +
         "</div>";
}
function valueItem(label, value) {
  return '<div class="item"><span>' + escapeHtml(label) + '</span><span style="color:var(--color-ink);font-weight:600">' +
         value + "</span></div>";
}

// Labels of the rendered device pages; the edit prompt starts from them
// (free text never goes into the inline handler code).
const deviceLabels = new Map();

async function editLabel(eid) {
  const label = prompt("Custom label for " + eid, deviceLabels.get(eid) || "");
  if (label === null) return;
  await apiFetch("/device/label/" + eid, { method: "POST",
      headers: { "Content-Type": "application/json" }, body: JSON.stringify({ label: label }) });
  renderDevicePage(eid);
}

async function renderDevicePage(eid, silent) {
  const generation = routeGeneration;
  let device = null;
  try {
    const response = await apiFetch("/device/info/" + eid);
    if (response.ok) device = await response.json();
  } catch (e) { if (silent) return; }
  if (generation !== routeGeneration) return;

  const crumbs = '<div class="crumbs">&#127968; <a href="#/">Devices</a> &nbsp;&#8250;&nbsp; EID: ' +
                 eid + "</div>";
  const head = '<div class="pagehead"><h2>EID: ' + eid + "</h2>" +
      '<span class="spacer"></span>' +
      '<button onclick="renderDevicePage(\'' + eid + '\')">&#8635; Refresh</button>' +
      '<button onclick="location.hash=\'#/orders/' + eid + '\'">Orders</button>' +
      '<button class="primary" onclick="location.hash=\'#/create/' + eid + '\'">&#10753; Create order</button>' +
      "</div>";

  if (!device) {
    document.getElementById("main").innerHTML = crumbs + head +
        '<div class="panel"><div class="body"><div class="empty">device unknown &mdash; it will appear ' +
        "here after its first GetEimPackageRequest</div></div></div>";
    return;
  }

  deviceLabels.set(eid, device.label || "");
  const info = device.info || {};
  const euicc = device.euicc || {};

  /* ---- Overall information ---- */
  let overall = '<table class="kv">';
  overall += kvRow("EID", '<span class="mono">' + device.eidValue + "</span>");
  overall += kvRow("Card version", info.cardVersion ? escapeHtml(info.cardVersion) : dash);
  overall += kvRow("IMEI", info.imei ? '<span class="mono">' + escapeHtml(info.imei) + "</span>" : dash);
  overall += kvRow("MSISDN", dash);
  overall += kvRow("IMSI", dash);
  overall += kvRow("Supported protocol(s)",
      (info.supportedProtocols || []).length ? escapeHtml(info.supportedProtocols.join(", ")) : dash);
  overall += kvRow("IPA version", info.ipaVersion ? escapeHtml(info.ipaVersion) : dash);
  overall += kvRow("IPA mode", info.ipaMode ? escapeHtml(info.ipaMode) : dash);
  overall += kvRow("Non Volatile Free Memory",
      info.freeNonVolatileMemory !== undefined ? info.freeNonVolatileMemory : dash);
  overall += kvRow("Volatile Free Memory",
      info.freeVolatileMemory !== undefined ? info.freeVolatileMemory : dash);
  overall += kvRow("Order Routed To", escapeHtml(device.eimId || eimId));
  overall += kvRow("Custom label", (device.label ? escapeHtml(device.label) : dash) +
      ' <button class="small" onclick="editLabel(\'' + eid + '\')">&#9998;</button>');
  overall += "</table>";

  /* ---- Card status ---- */
  let status = '<table class="kv">';
  status += kvRow("Connection Indicator", connBadge(device.secondsSinceLastSeen));
  status += kvRow("Last Event", device.lastEvent ? escapeHtml(device.lastEvent) : dash);
  status += kvRow("Last registered PLMN", device.plmn
      ? "MCC " + escapeHtml(device.plmn.mcc) + " / MNC " + escapeHtml(device.plmn.mnc)
      : dash);
  status += kvRow("Date of First Connection", fmtDate(device.firstSeen));
  status += kvRow("Date of Last Connection", fmtDate(device.lastSeen));
  status += kvRow("Time since last Connection", fmtAgo(device.secondsSinceLastSeen));
  status += kvRow("eUICC Type", escapeHtml(device.euiccType || "GSMA_SGP_32"));
  status += kvRow("SAS Accreditation",
      info.sasAccreditationNumber ? escapeHtml(info.sasAccreditationNumber) : dash);
  status += "</table>";

  /* ---- Installed Profiles ---- */
  const profiles = device.profiles || [];
  let profileRows = "";
  for (const profile of profiles) {
    const state = (profile.profileState || "").toString();
    profileRows += "<tr>" +
        '<td class="mono">' + escapeHtml(profile.iccid || "-") + "</td>" +
        "<td>" + escapeHtml(profile.serviceProviderName || "-") + "</td>" +
        "<td>" + escapeHtml(profile.profileName || "-") + "</td>" +
        "<td>" + escapeHtml((profile.profileClass || "-").toString().toUpperCase()) + "</td>" +
        "<td>" + (state === "enabled" ? '<span class="badge enabled">Enabled</span>'
                                      : '<span class="badge disabled">' +
                                        escapeHtml(state ? state.charAt(0).toUpperCase() + state.slice(1) : "-") +
                                        "</span>") + "</td></tr>";
  }
  const profilesHtml = profiles.length
      ? '<table class="list"><tr><th>ICCID</th><th>Service Provider</th><th>Profile Name</th>' +
        "<th>Profile Class</th><th>Status</th></tr>" + profileRows + "</table>"
      : '<div class="empty">no profile information yet &mdash; collected by the card initialization ' +
        "(listProfileInfo)</div>";

  /* ---- Applet Configuration ---- */
  const featureNames = ["directRspServerCommunication", "indirectRspServerCommunication",
                        "eimDownloadDataHandling", "eimCtxParams1Generation",
                        "eimProfileMetadataVerification", "minimizeEsipaBytes"];
  const protocolNames = ["ipaRetrieveHttps", "ipaRetrieveCoaps", "ipaInjectHttps",
                         "ipaInjectCoaps", "ipaProprietary"];
  const features = info.ipaFeatures || [];
  const protocols = info.supportedProtocols || [];
  let ipaGrid = '<div class="checkgrid">';
  for (const name of featureNames) ipaGrid += tickItem(name, features.includes(name));
  for (const name of protocolNames) ipaGrid += tickItem(name, protocols.includes(name));
  ipaGrid += "</div>";

  let eimGrid = '<div class="checkgrid">';
  eimGrid += valueItem("Counter Value (replay protection)",
      euicc.counterValue !== undefined ? euicc.counterValue : "-");
  eimGrid += valueItem("Association Token",
      euicc.associationToken !== undefined ? euicc.associationToken : "-");
  eimGrid += tickItem("Consumer eUICC (IoT emulation)", !!euicc.consumerEuicc);
  eimGrid += tickItem("eUICC signing key learned", !!euicc.signPubKeySet);
  eimGrid += valueItem("Signature algorithm", escapeHtml(euicc.signAlgo || "-"));
  eimGrid += valueItem("Installed applications",
      info.installedApplications !== undefined ? info.installedApplications : "-");
  eimGrid += "</div>";

  document.getElementById("main").innerHTML = crumbs + head +
      '<div class="grid2">' +
      '<div class="panel"><h3>Overall information</h3><div class="body">' + overall + "</div></div>" +
      '<div class="panel"><h3>Card status</h3><div class="body">' + status + "</div></div>" +
      "</div>" +
      '<div class="panel"><h3>Installed Profiles</h3><div class="body" style="padding-top:4px">' +
      profilesHtml + "</div></div>" +
      '<div class="panel"><h3>Applet Configuration</h3><div class="body">' +
      '<div class="subcard"><h4>IPA Capabilities</h4>' + ipaGrid + "</div>" +
      '<div class="subcard"><h4>eIM Association &amp; Resilience</h4>' + eimGrid + "</div>" +
      "</div></div>";
}

/* ================================================================== *
 * order creation page
 * ================================================================== */

// Catalogue of order types. "facility" selects the REST facility, "batch"
// tells whether several operations of the same facility can be combined
// into one order (one eUICC package).
const ORDER_TYPES = {
  downloadProfile: { label: "Download Profile", group: "PSMO", facility: "download", batch: false },
  enableProfile: { label: "Enable Profile", group: "PSMO", facility: "psmo", batch: true },
  disableProfile: { label: "Disable Profile", group: "PSMO", facility: "psmo", batch: true },
  deleteProfile: { label: "Delete Profile", group: "PSMO", facility: "psmo", batch: true },
  getEuiccData: { label: "Get eUICC Data", group: "PSMO", facility: "edr", batch: false },
  listProfileInfo: { label: "List Profile Info", group: "PSMO", facility: "psmo", batch: true },
  updateFallback: { label: "Update Profile Fallback Attribute", group: "PSMO", facility: "psmo", batch: true },
  registerEim: { label: "Register eIM", group: "eCO", facility: "eco", batch: true },
  updateEim: { label: "Update eIM", group: "eCO", facility: "eco", batch: true },
  listEim: { label: "List eIM", group: "eCO", facility: "eco", batch: true },
  deleteEim: { label: "Delete eIM", group: "eCO", facility: "eco", batch: true },
  readApplet: { label: "Read Applet Parameters", group: "Applet management", facility: "euicc", batch: true },
  updateApplet: { label: "Update Applet Parameters", group: "Applet management", facility: "euicc", batch: true },
  updateAppletV3: { label: "Update Applet V3 Configuration", group: "Applet management", facility: "ipaconfig", batch: true },
};

let createEid = null;      // EID the order is created for (from the route)
let orderQueue = [];       // batched operations: {typeKey, summary, op}
let formDirty = false;
let queuedFormType = null; // order type the form showed when the last operation was queued

function renderCreatePage(eid) {
  createEid = eid;
  orderQueue = [];
  formDirty = false;
  queuedFormType = null;

  // grouped order type drop down
  const groups = {};
  for (const [key, type] of Object.entries(ORDER_TYPES))
    (groups[type.group] = groups[type.group] || []).push([key, type.label]);
  let options = "";
  for (const [group, entries] of Object.entries(groups)) {
    options += '<optgroup label="' + group + '">' +
        entries.map(([key, label]) => '<option value="' + key + '">' + label + "</option>").join("") +
        "</optgroup>";
  }

  const crumbs = '<div class="crumbs">&#127968; <a href="#/">Devices</a> &nbsp;&#8250;&nbsp; ' +
      (eid ? '<a href="#/device/' + eid + '">EID: ' + eid + "</a> &nbsp;&#8250;&nbsp; " : "") +
      "Create order</div>";
  document.getElementById("main").innerHTML = crumbs +
      '<div class="pagehead"><h2>Create order' + (eid ? " &mdash; " + eid : "") + "</h2></div>" +
      '<div class="panel"><div class="body" style="max-width:960px">' +
      (eid ? "" :
          '<div class="formrow"><div class="flabel">EID <span class="req">*</span></div>' +
          '<div><input type="text" id="createEidInput" class="mono" maxlength="32" ' +
          'placeholder="32 hex digits"></div></div>') +
      '<div class="formrow"><div class="flabel">Order Type <span class="req">*</span></div>' +
      '<div><select id="orderTypeSelect" onchange="onOrderTypeChange()">' + options + "</select></div></div>" +
      '<div id="typeFields"></div>' +
      '<div id="queueBox"></div>' +
      '<div id="createMsg"></div>' +
      '<div class="formfoot">' +
      '<button id="addOrderBtn" onclick="addOrderToQueue()">&#10753; Add Order</button>' +
      '<span class="spacer"></span>' +
      '<button onclick="cancelCreate()">Cancel</button>' +
      '<button class="primary" id="createOrderBtn" onclick="createOrder()">Create Order</button>' +
      "</div></div></div>";
  // #typeFields outlives its re-rendered content, so it carries the listeners
  const container = document.getElementById("typeFields");
  container.addEventListener("input", () => { formDirty = true; });
  container.addEventListener("change", event => {
    formDirty = true;
    if (event.target.id === "apV3Poll" || event.target.id === "apV3Fb") apV3Toggle();
    if (event.target.id === "fEimIdType") syncEimIdType();
  });
  onOrderTypeChange();
}

function currentType() {
  return document.getElementById("orderTypeSelect").value;
}

function onOrderTypeChange() {
  document.getElementById("typeFields").innerHTML = renderTypeFields(currentType());
  formDirty = false;
  updateFootButtons();
}

function formrow(label, control, required) {
  return '<div class="formrow"><div class="flabel">' + label +
         (required ? ' <span class="req">*</span>' : "") + "</div><div>" + control + "</div></div>";
}
function radio(name, value, label, sublabel, checked, disabled, extra) {
  return '<label class="radio-item' + (disabled ? " disabled" : "") + '">' +
      '<input type="radio" name="' + name + '" value="' + value + '"' +
      (checked ? " checked" : "") + (disabled ? " disabled" : "") +
      (extra ? ' onchange="' + extra + '"' : "") + ">" +
      "<span>" + label + (sublabel ? '<span class="sublabel">' + sublabel + "</span>" : "") +
      "</span></label>";
}
function checkitem(name, value, label, checked, id) {
  return '<label class="checkitem"><input type="checkbox"' +
      (name ? ' name="' + name + '" value="' + value + '"' : "") +
      (id ? ' id="' + id + '"' : "") + (checked ? " checked" : "") + ">" +
      "<span>" + label + "</span></label>";
}
function checkedValues(name) {
  return Array.from(document.querySelectorAll('input[name="' + name + '"]:checked'))
      .map(box => box.value);
}
function isChecked(id) {
  const box = document.getElementById(id);
  return !!(box && box.checked);
}

// The data objects selectable for a "Get eUICC Data" order, [tagList tag,
// label] in the layout of the mock-up (members of the SGP.32 IpaEuiccData).
const EDR_DATA_LIST = [
  ["A9", "Device Information"], ["BF22", "Euicc Info 2"], ["83", "Root SM-DS address"],
  ["A5", "EUM certificate"], ["A6", "EUICC certificate"], ["80", "Default SM-DP+ address"],
  ["BF20", "Euicc Info 1"], ["84", "Association Token"], ["88", "IPA Capability"],
];

// The ProfileInfo members queried by "List Profile Info" (SGP.22 ProfileInfo
// tags incl. the SGP.32 v1.2 emergency/fallback additions).
const PROFILE_DATA_LIST = [
  ["5A", "ICCID"], ["92", "Profile Name"], ["9F7B", "Emergency Profile"],
  ["4F", "ISD-P Application Identifier"], ["95", "Profile Class"], ["9F67", "Fallback Allowed"],
  ["9F70", "Profile State"], ["91", "Service Provider Name"], ["9F26", "Fallback Profile"],
];

// -- file drop zones (eIM Public Key / TLS Certificate uploads) --
let uploadedFiles = {}; // id -> {name, content} (content: PEM text or hex DER)

function dropzone(id) {
  uploadedFiles[id] = null;
  return '<div class="dropzone" ondragover="dzOver(event)" ondragleave="dzLeave(event)" ' +
      'ondrop="dzDrop(event, \'' + id + '\')" ' +
      'onclick="document.getElementById(\'' + id + 'Input\').click()">' +
      '<div class="dz-icon">&#128462;&#8613;</div>' +
      '<div id="' + id + 'Label">Drag your files here or <a>choose file</a></div>' +
      '<span class="hint">(max 1MB)</span>' +
      '<input type="file" id="' + id + 'Input" style="display:none" ' +
      'onchange="dzPick(event, \'' + id + '\')"></div>';
}
function dzOver(event) { event.preventDefault(); event.currentTarget.classList.add("drag"); }
function dzLeave(event) { event.currentTarget.classList.remove("drag"); }
function dzDrop(event, id) {
  event.preventDefault();
  event.currentTarget.classList.remove("drag");
  if (event.dataTransfer.files.length) dzRead(id, event.dataTransfer.files[0]);
}
function dzPick(event, id) {
  if (event.target.files.length) dzRead(id, event.target.files[0]);
}
function dzRead(id, file) {
  if (file.size > 1024 * 1024) {
    showCreateMsg("err", "✗ " + file.name + " is larger than 1MB");
    return;
  }
  const reader = new FileReader();
  reader.onload = () => {
    const bytes = new Uint8Array(reader.result);
    // PEM files travel as text, raw DER files as hex
    const text = new TextDecoder("utf-8", { fatal: false }).decode(bytes);
    const content = text.includes("-----BEGIN")
        ? text
        : Array.from(bytes).map(b => b.toString(16).padStart(2, "0")).join("").toUpperCase();
    uploadedFiles[id] = { name: file.name, content: content };
    document.getElementById(id + "Label").innerHTML =
        '<span class="dz-file">&#10004; ' + escapeHtml(file.name) +
        "</span> &mdash; <a>choose another file</a>";
    formDirty = true;
    showCreateMsg("", "");
  };
  reader.readAsArrayBuffer(file);
}

function renderTypeFields(typeKey) {
  switch (typeKey) {
  case "downloadProfile":
    return formrow("Download Using", '<select id="dlUsing" onchange="onDlUsingChange()">' +
               "<option value=\"matchingId\">Matching ID</option>" +
               "<option value=\"activationCode\">Activation Code</option></select>", true) +
           '<div id="dlFields">' + renderDownloadFields("matchingId") + "</div>" +
           '<div class="switchrow"><label class="switch"><input type="checkbox" id="dlAdvanced" ' +
           'onchange="document.getElementById(\'dlAdvancedBox\').style.display=this.checked?\'\':\'none\'">' +
           '<span class="slider"></span></label>Advanced Configuration</div>' +
           '<div id="dlAdvancedBox" style="display:none">' +
           formrow("Download Mode Hint",
               '<div class="radio-group">' +
               radio("dlMode", "direct", "Direct", "Contact SMDP+ directly", true) +
               radio("dlMode", "indirect", "Indirect", "Contact SMDP+ via eIM") +
               "</div>") +
           "</div>";
  case "enableProfile":
    return formrow("ICCID", '<input type="text" id="fIccid" class="mono" placeholder="ICCID (hex, as coded in EF.ICCID)">', true) +
           formrow("Rollback", '<div class="check" style="margin:6px 0 0"><input type="checkbox" id="fRollback">' +
               '<label for="fRollback">request rollback flag</label></div>');
  case "disableProfile":
  case "deleteProfile":
    return formrow("ICCID", '<input type="text" id="fIccid" class="mono" placeholder="ICCID (hex)">', true);
  case "getEuiccData":
    return formrow("Data List", '<div class="formchecks">' +
               EDR_DATA_LIST.map(([tagHex, label]) => checkitem("edrTag", tagHex, label)).join("") +
               "</div>", true) +
           formrow("EUICC CiPKId", '<input type="text" id="fCiPKId" class="mono" ' +
               'placeholder="CI Public Key Identifier">');
  case "listProfileInfo":
    return formrow("Default Queried Data", '<div class="formchecks">' +
               PROFILE_DATA_LIST.map(([tagHex, label]) => checkitem("profileTag", tagHex, label, true)).join("") +
               "</div>") +
           formrow("Search Criteria", '<select id="fCriteria"><option value="">(none)</option>' +
               '<option value="iccid">ICCID</option><option value="isdpAid">ISD-P AID</option>' +
               "</select>") +
           formrow("Criteria Value", '<input type="text" id="fCriteriaValue" class="mono" placeholder="hex value">');
  case "updateFallback":
    return formrow("Operation", '<div class="radio-group">' +
               radio("fbOp", "set", "Set fallback attribute", "mark a profile as fallback profile", true, false,
                     "document.getElementById('fbIccidRow').style.display=''") +
               radio("fbOp", "unset", "Unset fallback attribute", "remove the fallback attribute", false, false,
                     "document.getElementById('fbIccidRow').style.display='none'") +
               "</div>") +
           '<div id="fbIccidRow">' +
           formrow("ICCID", '<input type="text" id="fIccid" class="mono" placeholder="ICCID (hex)">', true) +
           "</div>";
  case "registerEim":
  case "updateEim": {
    const isAdd = typeKey === "registerEim";
    return formrow("", '<select id="fEimIdType"><option value="oid">OID</option>' +
               '<option value="fqdn">FQDN</option><option value="proprietary">Proprietary</option>' +
               "</select>") +
           formrow("", '<div class="fieldgrid2">' +
               '<div id="fEimFqdnBox"><label for="fEimFqdn">eIM FQDN' +
               (isAdd ? ' <span style="color:var(--color-err)">*</span>' : "") + "</label>" +
               '<input type="text" id="fEimFqdn" placeholder="eIM FQDN"></div>' +
               '<div><label for="fEimIdVal">eIM ID <span style="color:var(--color-err)">*</span></label>' +
               '<input type="text" id="fEimIdVal" placeholder="eIM ID"></div></div>') +
           formrow("Security Options", '<div class="fieldgrid2">' +
               '<div><label for="fCounter">Counter Value</label>' +
               '<input type="number" id="fCounter" value="0" min="0"></div>' +
               '<div style="padding-bottom:7px">' +
               (isAdd ? checkitem("", "", "Association Token", false, "fAssocToken") : "") + "</div>" +
               '<div><label for="fEuiccCiPKId">EUICC CI PKId</label>' +
               '<input type="text" id="fEuiccCiPKId" class="mono" placeholder="EUICC CI PKId"></div>' +
               '<div style="padding-bottom:7px">' + checkitem("", "", "Indirect Profile Download", false, "fIndirect") + "</div>" +
               "</div>") +
           formrow("eIM Public Key", dropzone("fPubKey"), isAdd) +
           formrow("TLS Certificate", dropzone("fTlsCert")) +
           formrow("eIM Supported Protocols", '<div class="formchecks">' +
               checkitem("eimProto", "eimInjectCoaps", "EIM_INJECT_COAPS") +
               checkitem("eimProto", "eimRetrieveCoaps", "EIM_RETRIEVE_COAPS") +
               checkitem("eimProto", "eimRetrieveHttps", "EIM_RETRIEVE_HTTPS") +
               checkitem("eimProto", "eimInjectHttps", "EIM_INJECT_HTTPS") +
               checkitem("eimProto", "eimProprietary", "EIM_PROPRIETARY") +
               "</div>", true) +
           formrow("", '<span class="hint">alternatively paste a complete hex DER ' +
               'EimConfigurationData below (overrides the fields above)</span>' +
               '<input type="text" id="fEimCfg" class="mono" ' +
               'placeholder="hex DER encoded EimConfigurationData (optional)">' +
               // this eIM's configuration carries an associationToken, which
               // only an addEim may (SGP.32 3.4.2)
               (isAdd ? '<button class="small" style="margin-top:6px" ' +
                        'onclick="useOwnEimConfig(\'fEimCfg\')">' +
                        "use this eIM&#39;s configuration</button>" : ""));
  }
  case "deleteEim":
    return formrow("eimId", '<input type="text" id="fEimId" placeholder="eimId to delete">', true);
  case "listEim":
  case "readApplet":
    return formrow("", '<span class="hint">no parameters required</span>');
  case "updateApplet":
    return formrow("Counter Value", '<input type="number" id="apCounter" placeholder="(unchanged)">') +
           formrow("Association Token", '<input type="number" id="apToken" placeholder="(unchanged)">') +
           formrow("Consumer eUICC", '<select id="apConsumer"><option value="">(unchanged)</option>' +
               '<option value="true">true (IoT emulation)</option><option value="false">false (IoT eUICC)</option></select>') +
           formrow("Signature Algorithm", '<select id="apAlgo"><option value="">(unchanged)</option>' +
               "<option>prime256v1</option><option>brainpoolP256r1</option></select>") +
           formrow("Signature Public Key", '<input type="text" id="apPubKey" class="mono" ' +
               'placeholder="(unchanged) uncompressed EC point, hex">');
  case "updateAppletV3":
    return formrow("", '<div class="formchecks cols2" style="max-width:420px">' +
               checkitem("", "", "Polling Parameters", true, "apV3Poll") +
               checkitem("", "", "Fallback Settings", true, "apV3Fb") + "</div>") +
           '<div id="apV3PollBox">' +
           formrow("Polling Parameters", '<div class="formchecks cols2">' +
               checkitem("", "", "Polling at MCC Change", false, "apPollMcc") +
               checkitem("", "", "Polling at MNC Change", false, "apPollMnc") +
               checkitem("", "", "Polling at Power On", false, "apPollPwr") +
               checkitem("", "", "Polling at IMEI Change", false, "apPollImei") +
               checkitem("", "", "Regular Polling Enabled", false, "apPollReg") + "</div>") +
           formrow("", '<div class="fieldgrid2">' +
               '<div><label for="apPwrOnCount">Polling Every Number of Power On</label>' +
               '<input type="number" id="apPwrOnCount" min="0" placeholder="Enter Value"></div>' +
               '<div><label for="apRetryMax">Maximum Polling Retry Number</label>' +
               '<input type="number" id="apRetryMax" min="0" placeholder="Enter Value"></div>' +
               '<div><label for="apPollPeriod">Polling Period (in hours)</label>' +
               '<input type="number" id="apPollPeriod" min="0" placeholder="Enter Value"></div>' +
               '<div><label for="apStatusCount">Polling Status Count</label>' +
               '<input type="number" id="apStatusCount" min="0" placeholder="Enter Value"></div>' +
               "</div>") +
           formrow("Polling Local Interface", '<div class="radio-group">' +
               radio("apPli", "disabled", "Disabled", "", true) +
               radio("apPli", "stk", "STK Menu") +
               radio("apPli", "apdu", "APDU") +
               radio("apPli", "both", "APDU and STK Menu") + "</div>") +
           "</div>" +
           '<div id="apV3FbBox">' +
           formrow("Fallback Settings", '<div class="formchecks cols2">' +
               checkitem("", "", "Trigger Fallback When eIM Unreachable", false, "apFbTrig") +
               checkitem("", "", "Trigger Rollback When eIM Unreachable", false, "apRbTrig") + "</div>") +
           formrow("", '<div><label for="apNormalCount">Normal Service Status Count</label>' +
               '<input type="number" id="apNormalCount" min="0" placeholder="Enter Value"></div>' +
               '<div class="fieldgrid2" style="margin-top:8px">' +
               '<div><label for="apFbCount">Limited Service Status Fallback Count</label>' +
               '<input type="number" id="apFbCount" min="0" placeholder="Enter Value"></div>' +
               '<div><label for="apRbCount">Limited Service Status Rollback Count</label>' +
               '<input type="number" id="apRbCount" min="0" placeholder="Enter Value"></div></div>') +
           formrow("Fallback Mechanism Type", '<div class="radio-group">' +
               radio("apFbMech", "fallbackAttribute", "Fallback Attribute", "", true) +
               radio("apFbMech", "roundRobin", "Round Robin") + "</div>") +
           "</div>";
  }
  return "";
}

// An eIM identified by its FQDN carries no separate eimFqdn (SGP.32 2.11.1.1.1).
function syncEimIdType() {
  const box = document.getElementById("fEimFqdnBox");
  if (box) box.style.display = fieldValue("fEimIdType") === "fqdn" ? "none" : "";
}

// Show/hide the Polling Parameters and Fallback Settings sections of the
// "Update Applet V3 Configuration" form.

function apV3Toggle() {
  const pollBox = document.getElementById("apV3PollBox");
  const fbBox = document.getElementById("apV3FbBox");
  if (pollBox) pollBox.style.display = isChecked("apV3Poll") ? "" : "none";
  if (fbBox) fbBox.style.display = isChecked("apV3Fb") ? "" : "none";
}

function renderDownloadFields(mode) {
  if (mode === "matchingId") {
    return formrow("Matching ID", '<input type="text" id="dlMatchingId" ' +
               'placeholder="Enter or paste matching ID">') +
           formrow("SM-DP+ Address", '<input type="text" id="dlSmdp" ' +
               'placeholder="Enter or paste SMDP+ address">', true);
  }
  return formrow("Activation Code", '<input type="text" id="dlAc" class="mono" ' +
             'placeholder="1$smdp.example.com$MATCHING-ID">', true);
}
function onDlUsingChange() {
  document.getElementById("dlFields").innerHTML =
      renderDownloadFields(document.getElementById("dlUsing").value);
  formDirty = true;
}

async function useOwnEimConfig(fieldId) {
  if (!window.eimConfigurationData) await loadInfo();
  if (window.eimConfigurationData)
    document.getElementById(fieldId).value = window.eimConfigurationData;
  formDirty = true;
}

function fieldValue(id) {
  const element = document.getElementById(id);
  return element ? element.value.trim() : "";
}
function radioValue(name) {
  const checked = document.querySelector('input[name="' + name + '"]:checked');
  return checked ? checked.value : "";
}

// Collect the current form into {summary, op} where "op" is the JSON
// fragment placed into the order. Throws a message string on bad input.
function collectCurrent() {
  const typeKey = currentType();
  switch (typeKey) {
  case "downloadProfile": {
    let activationCode;
    if (document.getElementById("dlUsing").value === "matchingId") {
      const smdp = fieldValue("dlSmdp");
      if (!smdp) throw "SM-DP+ Address is required";
      activationCode = "1$" + smdp + "$" + fieldValue("dlMatchingId");
    } else {
      activationCode = fieldValue("dlAc");
      if (!activationCode) throw "Activation Code is required";
    }
    const download = { activationCode: activationCode };
    if (document.getElementById("dlAdvanced").checked)
      download.downloadModeHint = radioValue("dlMode") || "direct";
    return { summary: "Download Profile", op: { download: download } };
  }
  case "enableProfile": {
    const iccid = fieldValue("fIccid");
    if (!isHex(iccid)) throw "ICCID must be a hex string";
    return { summary: "Enable " + iccid,
             op: { enable: { iccid: iccid, rollback: document.getElementById("fRollback").checked } } };
  }
  case "disableProfile": {
    const iccid = fieldValue("fIccid");
    if (!isHex(iccid)) throw "ICCID must be a hex string";
    return { summary: "Disable " + iccid, op: { disable: { iccid: iccid } } };
  }
  case "deleteProfile": {
    const iccid = fieldValue("fIccid");
    if (!isHex(iccid)) throw "ICCID must be a hex string";
    return { summary: "Delete " + iccid, op: { "delete": { iccid: iccid } } };
  }
  case "getEuiccData": {
    const tags = checkedValues("edrTag");
    if (tags.length === 0) throw "select at least one Data List entry";
    const edr = { tagList: tags.join("") };
    const pkid = fieldValue("fCiPKId");
    if (pkid) {
      if (!isHex(pkid)) throw "EUICC CiPKId must be a hex string";
      edr.euiccCiPKId = pkid.toUpperCase();
    }
    return { summary: "Get eUICC Data", op: { edr: edr } };
  }
  case "listProfileInfo": {
    const params = {};
    const criteria = fieldValue("fCriteria");
    if (criteria) {
      const value = fieldValue("fCriteriaValue");
      if (!isHex(value)) throw "Criteria Value must be a hex string";
      params.searchCriteria = { [criteria]: value };
    }
    const tags = checkedValues("profileTag");
    if (tags.length > 0) params.tagList = tags.join("");
    return { summary: "List Profile Info", op: { listProfileInfo: params } };
  }
  case "updateFallback": {
    if (radioValue("fbOp") === "unset")
      return { summary: "Unset fallback attribute", op: { unsetFallbackAttribute: {} } };
    const iccid = fieldValue("fIccid");
    if (!isHex(iccid)) throw "ICCID must be a hex string";
    return { summary: "Set fallback " + iccid, op: { setFallbackAttribute: { iccid: iccid } } };
  }
  case "registerEim":
  case "updateEim": {
    const kind = typeKey === "registerEim" ? "addEim" : "updateEim";
    // a pasted hex DER EimConfigurationData overrides the structured fields
    const rawCfg = fieldValue("fEimCfg");
    if (rawCfg) {
      if (!isHex(rawCfg)) throw "EimConfigurationData must be a hex string";
      return { summary: ORDER_TYPES[typeKey].label,
               op: { [kind]: { eimConfigurationData: rawCfg } } };
    }
    const isAdd = kind === "addEim";
    const eimIdValue = fieldValue("fEimIdVal");
    if (!eimIdValue) throw "eIM ID is required";
    const idType = fieldValue("fEimIdType");
    const fqdn = idType === "fqdn" ? "" : fieldValue("fEimFqdn");
    if (isAdd && idType !== "fqdn" && !fqdn) throw "eIM FQDN is required";
    const protocols = checkedValues("eimProto");
    if (protocols.length === 0) throw "select at least one eIM Supported Protocol";
    if (isAdd && !uploadedFiles.fPubKey && !uploadedFiles.fTlsCert)
      throw "eIM Public Key (or TLS Certificate) is required";
    const cfg = { eimId: eimIdValue, eimIdType: idType,
                  counterValue: parseInt(fieldValue("fCounter") || "0", 10),
                  eimSupportedProtocols: protocols };
    if (fqdn) cfg.eimFqdn = fqdn;
    // -1 instructs the eUICC to calculate an association token
    if (isAdd && isChecked("fAssocToken")) cfg.associationToken = -1;
    const pkid = fieldValue("fEuiccCiPKId");
    if (pkid) {
      if (!isHex(pkid)) throw "EUICC CI PKId must be a hex string";
      cfg.euiccCiPKId = pkid.toUpperCase();
    }
    if (isChecked("fIndirect")) cfg.indirectProfileDownload = true;
    if (uploadedFiles.fPubKey) cfg.eimPublicKey = uploadedFiles.fPubKey.content;
    if (uploadedFiles.fTlsCert) cfg.tlsCertificate = uploadedFiles.fTlsCert.content;
    return { summary: ORDER_TYPES[typeKey].label + " " + eimIdValue, op: { [kind]: cfg } };
  }
  case "deleteEim": {
    const eimIdValue = fieldValue("fEimId");
    if (!eimIdValue) throw "eimId is required";
    return { summary: "Delete eIM " + eimIdValue, op: { deleteEim: { eimId: eimIdValue } } };
  }
  case "listEim":
    return { summary: "List eIM", op: { listEim: {} } };
  case "readApplet":
    return { summary: "Read Applet Parameters", op: { read: true } };
  case "updateApplet": {
    const ops = [];
    if (fieldValue("apCounter")) ops.push({ counterValue: parseInt(fieldValue("apCounter"), 10) });
    if (fieldValue("apToken")) ops.push({ associationToken: parseInt(fieldValue("apToken"), 10) });
    if (fieldValue("apConsumer")) ops.push({ consumerEuicc: fieldValue("apConsumer") === "true" });
    if (fieldValue("apAlgo")) ops.push({ signAlgo: fieldValue("apAlgo") });
    if (fieldValue("apPubKey")) {
      if (!isHex(fieldValue("apPubKey"))) throw "Signature Public Key must be a hex string";
      ops.push({ signPubKey: fieldValue("apPubKey").toUpperCase() });
    }
    if (ops.length === 0) throw "set at least one applet parameter";
    return { summary: "Update Applet Parameters", op: ops };
  }
  case "updateAppletV3": {
    const numField = (id, key, target) => {
      const raw = fieldValue(id);
      if (raw === "") return;
      const value = parseInt(raw, 10);
      if (isNaN(value) || value < 0) throw "invalid value in " + id.replace(/^ap/, "");
      target[key] = value;
    };
    const usePolling = isChecked("apV3Poll");
    const useFallback = isChecked("apV3Fb");
    if (!usePolling && !useFallback)
      throw "enable Polling Parameters and/or Fallback Settings";
    // one writeDefaultProfileConfig operation of the custom IpaConfigRequest
    // (applet V3), see asn1/sgp.32-1.2-Final_IPAe_configuration.asn
    const data = {};
    if (usePolling) {
      const polling = {
        pollingAtMCCChange: isChecked("apPollMcc"),
        pollingAtMNCChange: isChecked("apPollMnc"),
        pollingAtPowerOn: isChecked("apPollPwr"),
        pollingAtImeiChange: isChecked("apPollImei"),
        pollingAtRegularPeriod: isChecked("apPollReg"),
      };
      // "Polling Local Interface" maps to the device trigger flags
      const pli = radioValue("apPli");
      polling.pollingAtDeviceTrigViaApdu = pli === "apdu" || pli === "both";
      polling.pollingAtDeviceTrigViaStk = pli === "stk" || pli === "both";
      numField("apPwrOnCount", "pollingAfterPowerOnCount", polling);
      numField("apRetryMax", "pollingInterval", polling);
      numField("apPollPeriod", "regularPollingPeriod", polling);
      numField("apStatusCount", "pollingAfterStatusCountAtPowerToPLI", polling);
      data.pollingConfig = polling;
    }
    if (useFallback) {
      const resilience = {
        triggerFallbackUnreachableEim: isChecked("apFbTrig"),
        triggerRollbackUnreachableEim: isChecked("apRbTrig"),
        fallbackMechanismType: radioValue("apFbMech") || "fallbackAttribute",
      };
      numField("apNormalCount", "ignoreNSEDuringMonitoring", resilience);
      numField("apFbCount", "fallbackAfterStatusCount", resilience);
      numField("apRbCount", "rollbackAfterStatusCount", resilience);
      data.resilienceConfig = resilience;
    }
    return { summary: "Update Applet V3 Configuration",
             op: { writeDefaultProfileConfig: data } };
  }
  }
  throw "unknown order type";
}

function updateFootButtons() {
  const type = ORDER_TYPES[currentType()];
  const addButton = document.getElementById("addOrderBtn");
  // batching is only possible for operations that go into one eUICC
  // package, and only within the same facility
  addButton.disabled = !type.batch ||
      (orderQueue.length > 0 && ORDER_TYPES[orderQueue[0].typeKey].facility !== type.facility);
  renderQueue();
}

function renderQueue() {
  const box = document.getElementById("queueBox");
  if (orderQueue.length === 0) { box.innerHTML = ""; return; }
  let chips = "";
  orderQueue.forEach((entry, index) => {
    chips += '<span class="qitem"><b>' + (index + 1) + "</b> " + escapeHtml(entry.summary) +
             ' <span class="x" onclick="removeQueuedOrder(' + index + ')">&#10006;</span></span>';
  });
  box.innerHTML = '<div class="formrow"><div class="flabel">Queued operations</div>' +
                  '<div class="queue">' + chips + "</div></div>";
}

function showCreateMsg(cls, text) {
  const message = document.getElementById("createMsg");
  message.className = cls;
  message.textContent = text;
}

function removeQueuedOrder(index) {
  orderQueue.splice(index, 1);
  updateFootButtons();
}

function addOrderToQueue() {
  try {
    const entry = collectCurrent();
    entry.typeKey = currentType();
    orderQueue.push(entry);
    onOrderTypeChange();
    queuedFormType = currentType();
    showCreateMsg("ok", "✓ operation added — configure the next one or press Create Order");
  } catch (error) {
    showCreateMsg("err", "✗ " + error);
  }
}

function cancelCreate() {
  location.hash = createEid ? "#/device/" + createEid : "#/";
}

async function createOrder() {
  try {
    const eid = createEid || fieldValue("createEidInput");
    if (!/^[0-9A-Fa-f]{32}$/.test(eid)) throw "EID must be exactly 32 hex digits";

    // include the currently configured operation, unless the form still shows
    // the untouched type of the last queued operation
    let entries = orderQueue.slice();
    if (entries.length === 0 || formDirty || currentType() !== queuedFormType) {
      let entry;
      try {
        entry = collectCurrent();
      } catch (error) {
        if (entries.length === 0 || formDirty) throw error;
        throw error + " (or select " + ORDER_TYPES[queuedFormType].label +
              " again to send only the queued operations)";
      }
      entry.typeKey = currentType();
      if (entries.length > 0 &&
          ORDER_TYPES[entries[0].typeKey].facility !== ORDER_TYPES[entry.typeKey].facility)
        throw "cannot mix " + ORDER_TYPES[entries[0].typeKey].facility + " and " +
              ORDER_TYPES[entry.typeKey].facility + " operations in one order";
      entries.push(entry);
    }

    const facility = ORDER_TYPES[entries[0].typeKey].facility;
    let order;
    if (facility === "download") {
      order = entries[0].op; // { download: {...} }
    } else if (facility === "edr") {
      order = entries[0].op; // { edr: {...} }
    } else if (facility === "euicc") {
      // each entry contributes one or more parameter objects
      const params = [];
      for (const entry of entries)
        Array.isArray(entry.op) ? params.push(...entry.op) : params.push(entry.op);
      order = { euicc: params };
    } else {
      order = { [facility]: entries.map(entry => entry.op) };
    }

    const response = await apiFetch("/" + facility + "/create/", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ eidValue: eid.toUpperCase(), order: order }),
    });
    if (!response.ok && response.status !== 303) {
      let detail = "";
      try { detail = (await response.json()).message || ""; } catch (e) {}
      throw detail || ("server answered HTTP " + response.status);
    }
    const match = response.url.match(/\/lookup\/([0-9a-f-]+)/);
    showCreateMsg("ok", "✓ order created (resourceId " + (match ? match[1] : "?") +
                        ") — pending until the eSIM fetches it");
    orderQueue = [];
    const createdFrom = location.hash;
    setTimeout(() => {
      if (location.hash === createdFrom) location.hash = "#/orders/" + eid.toUpperCase();
    }, 600);
  } catch (error) {
    showCreateMsg("err", "✗ " + error);
  }
}

/* ================================================================== *
 * orders page (monitoring)
 * ================================================================== */
let orderEidFilter = null;

function autoRefreshEnabled() {
  const box = document.getElementById("autoRefresh");
  return box && box.checked;
}

function renderOrdersPage(eid) {
  orderEidFilter = eid;
  const crumbs = '<div class="crumbs">&#127968; <a href="#/">Devices</a> &nbsp;&#8250;&nbsp; ' +
      (eid ? '<a href="#/device/' + eid + '">EID: ' + eid + "</a> &nbsp;&#8250;&nbsp; Orders" : "Orders") +
      "</div>";
  document.getElementById("main").innerHTML = crumbs +
    '<div class="pagehead"><h2>Orders' + (eid ? " &mdash; " + eid : "") + "</h2>" +
    '<span class="spacer"></span>' +
    '<label class="check" style="margin:0"><input type="checkbox" id="autoRefresh" checked> auto refresh</label>' +
    '<button onclick="refreshOrders()">&#8635; Refresh</button>' +
    '<button class="primary" onclick="location.hash=\'#/create' + (eid ? "/" + eid : "") +
    '\'">&#10753; Create order</button></div>' +
    '<div class="panel"><div class="body" style="padding-top:12px">' +
    '<div class="toolbar"><span class="hint">' +
      '<span class="badge new">PENDING</span> waiting for eSIM &nbsp;' +
      '<span class="badge work">IN&nbsp;PROGRESS</span> eSIM is executing &nbsp;' +
      '<span class="badge done-ok">DONE</span> result received</span></div>' +
    '<div id="orders"><div class="empty">loading&hellip;</div></div>' +
    "</div></div>";
  refreshOrders();
}

const FACILITIES = ["psmo", "eco", "download", "edr", "euicc", "ipaconfig"];
const expanded = new Set();

function statusBadge(order) {
  if (order.status === "new") return '<span class="badge new">PENDING</span>';
  if (order.status === "work") return '<span class="badge work">IN&nbsp;PROGRESS</span>';
  if (order.status === "done") {
    let failed;
    if (order.resultClass !== undefined) {
      failed = !(order.resultClass === "success" || order.resultClass === "partialSuccess");
    } else { // demo mode: judge from the mock outcome
      const outcome = JSON.stringify(order.outcome || []);
      failed = /error|Error|stuckOrder|noshowOrder|abortedOrder|badOrder|Mismatch/.test(outcome) &&
               !/"ok"/.test(outcome) && !/appletParameters/.test(outcome);
    }
    return '<span class="badge ' + (failed ? "done-err" : "done-ok") + '">DONE' +
           (order.resultClass && order.resultClass !== "success"
               ? " &middot; " + escapeHtml(order.resultClass) : "") + "</span>";
  }
  return '<span class="chip">' + order.status + "</span>";
}

function renderTree(node) {
  if (node === null || node === undefined) return "";
  let html = "<li>";
  if (node.name !== undefined) {
    html += '<span class="fname">' + escapeHtml(node.name) + "</span>";
    if (node.type && node.type !== node.name)
      html += ' <span class="ftype">' + escapeHtml(node.type) + "</span>";
    if (node.tag) html += ' <span class="ftag">[' + escapeHtml(node.tag) + "]</span>";
  }
  if (node.value !== undefined && node.value !== null) {
    const value = typeof node.value === "string" && node.value.length > 120
        ? node.value.slice(0, 120) + "…(" + node.value.length / 2 + " bytes)"
        : node.value;
    html += ' = <span class="fval">' + escapeHtml(JSON.stringify(value)) + "</span>";
  } else if (node.value === null) {
    html += ' = <span class="fval">NULL</span>';
  }
  if (node.meaning !== undefined)
    html += ' <span class="fmean">&mdash; ' + escapeHtml(node.meaning) + "</span>";
  if (node.error !== undefined)
    html += ' <span class="ferr">! ' + escapeHtml(node.error) + "</span>";
  if (Array.isArray(node.children) && node.children.length > 0) {
    html += "<ul>";
    for (const child of node.children) html += renderTree(child);
    html += "</ul>";
  }
  return html + "</li>";
}

function renderOrder(order) {
  const key = order.facility + "/" + order.resourceId;
  const open = expanded.has(key);
  const outcome = order.outcome && order.outcome.length ? order.outcome : null;
  const date = new Date(parseInt(order.timestamp, 10) * 1000);
  let body = "";
  if (open) {
    body += "<h3>Order (as submitted, SGP.32 v1.2 DER)</h3>";
    if (order.orderDer) {
      body += '<pre class="hex">' + escapeHtml(order.orderDer) + "</pre>";
      if (order.orderTree)
        body += '<ul class="tree">' + renderTree(order.orderTree) + "</ul>";
    } else if (order.resource && order.resource.order !== undefined) {
      body += "<pre class=\"json\">" + // demo mode only
              escapeHtml(JSON.stringify(order.resource.order, null, 2)) + "</pre>";
    } else {
      body += '<pre class="hex">(order payload not recorded)</pre>';
    }
    if (order.resultClass !== undefined)
      body += "<h3>Result</h3><div><span class=\"chip\">" +
              escapeHtml(order.resultClass) + "</span></div>";
    else if (outcome)
      body += "<h3>Outcome (result of order)</h3><pre class=\"json\">" +
              escapeHtml(JSON.stringify(outcome, null, 2)) + "</pre>";
    body += "<h3>Result raw data (last ESipa message from eSIM)</h3>";
    body += order.rawData
        ? '<pre class="hex">' + escapeHtml(order.rawData) + "</pre>"
        : '<pre class="hex">(no raw data recorded yet)</pre>';
    body += "<h3>Interpretation (SGP.32 v1.2 ASN.1)</h3>";
    body += order.interpretation
        ? '<ul class="tree">' + renderTree(order.interpretation) + "</ul>"
        : '<div class="hint">nothing to interpret yet &mdash; the eSIM has not answered</div>';
    body += '<div style="margin-top:12px">' +
            '<button class="small" onclick="event.stopPropagation();location.hash=\'#/trace/' +
            order.resourceId + '\'">protocol trace</button> ' +
            '<button class="small danger" ' +
            'onclick="deleteOrder(event, \'' + order.facility + "', '" + order.resourceId +
            '\')">delete order</button></div>';
  }
  return '<div class="order' + (open ? " open" : "") + '">' +
         '<div class="order-head" onclick="toggleOrder(\'' + key + '\')">' +
         statusBadge(order) +
         '<span class="chip">' + order.facility + "</span>" +
         '<span class="eid">' + (order.resource ? order.resource.eidValue : "") + "</span>" +
         '<span class="rid">' + order.resourceId + "</span>" +
         '<span class="chip">' + date.toLocaleString() + "</span>" +
         "</div><div class=\"order-body\">" + body + "</div></div>";
}

function toggleOrder(key) {
  if (expanded.has(key)) expanded.delete(key); else expanded.add(key);
  refreshOrders();
}

async function deleteOrder(event, facility, resourceId) {
  event.stopPropagation();
  await apiFetch("/" + facility + "/delete/" + resourceId);
  expanded.delete(facility + "/" + resourceId);
  refreshOrders();
}

async function refreshOrders() {
  const container = document.getElementById("orders");
  if (!container) return;
  const orders = [];
  for (const facility of FACILITIES) {
    let list;
    try {
      list = await (await apiFetch("/" + facility + "/list/")).json();
    } catch (e) { continue; }
    for (const resourceId of list.resourceIdList || []) {
      try {
        const detail = await (await apiFetch("/" + facility + "/interpret/" + resourceId)).json();
        detail.facility = facility;
        detail.resourceId = resourceId;
        if (orderEidFilter && (!detail.resource || detail.resource.eidValue !== orderEidFilter))
          continue;
        orders.push(detail);
      } catch (e) { /* ignore */ }
    }
  }
  orders.sort((a, b) => parseInt(b.timestamp || 0, 10) - parseInt(a.timestamp || 0, 10));
  container.innerHTML = orders.length
      ? orders.map(renderOrder).join("")
      : '<div class="empty">no orders' + (orderEidFilter ? " for this EID" : "") + " yet</div>";
}

(async () => {
  await detectBackend();
  loadInfo();
  route();
  liveLoop();
})();

// The page markup is built from strings with inline on* handlers; module
// scope keeps these functions private, so the handlers reach them here.
Object.assign(window, {
  addOrderToQueue, cancelCreate, createOrder, deleteOrder, dzDrop, dzLeave, dzOver, dzPick,
  editLabel, onDlUsingChange, onOrderTypeChange, refreshOrders, refreshTracePage,
  removeQueuedOrder, renderDevicePage, renderDevicesPage, toggleOrder, toggleTraceRow,
  useOwnEimConfig,
});
