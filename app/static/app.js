"use strict";
/* ========== Dừa Tắc frontend ========== */
const ICON = {router:"🌐",switch:"🔀",firewall:"🛡️",server:"🖥️",ap:"📶",wlc:"📡",pc:"💻",
              cloud:"☁️",nas:"🗄️",camera:"📷",vpn:"🔐",phone:"📱",printer:"🖨️",other:"⬛"};
const TYPE_VI = {router:"Router",switch:"Switch",firewall:"Tường lửa",server:"Máy chủ",ap:"Access point",wlc:"Bộ điều khiển Wi-Fi",
                 pc:"Máy trạm",cloud:"Internet / Cloud",nas:"NAS",camera:"Camera",vpn:"VPN",phone:"Điện thoại",printer:"Máy in",other:"Thiết bị"};
const ST_VI = {up:"Hoạt động",down:"Mất kết nối",unknown:"Chưa rõ",none:"Không giám sát",offline:"Ngoại tuyến"};
const VIEWS = {
  overview:{t:"Tổng quan",s:"Tình hình toàn mạng lúc này"},
  devices:{t:"Thiết bị",s:"Toàn bộ thiết bị đang được giám sát"},
  map:{t:"Sơ đồ mạng",s:"Vị trí và kết nối của thiết bị theo từng cơ sở"},
  traffic:{t:"Lưu lượng",s:"Băng thông trên từng link (SNMP)"},
  activity:{t:"Hoạt động",s:"Dòng thời gian mất kết nối và khôi phục"},
  settings:{t:"Cài đặt",s:"Giao diện, cảnh báo và thông tin hệ thống"},
};
const ACCENTS = [
  {n:"Xanh ngọc",c:"#2dd4bf"},{n:"Xanh lá",c:"#34d399"},{n:"Xanh dương",c:"#38bdf8"},
  {n:"Tím",c:"#a78bfa"},{n:"Hổ phách",c:"#fbbf24"},{n:"Hồng",c:"#fb7185"}];

let topo = null, state = null, info = null, network = null, view = "overview", drawerId = null;
let devFilter = {q:"", st:"all", g:"all"}, evQuery = "";
const nodes = new vis.DataSet(), edges = new vis.DataSet();
const $ = s => document.querySelector(s);

/* ---------- tiện ích ---------- */
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const fmtBps = b => { if (b == null) return "–"; const u = ["b/s","Kb/s","Mb/s","Gb/s","Tb/s"]; let i = 0;
  while (b >= 1000 && i < 4) { b /= 1000; i++; } return (b >= 100 || i === 0 ? b.toFixed(0) : b.toFixed(1)) + " " + u[i]; };
const fmtDur = s => { if (s == null) return "–"; s = Math.floor(s); const d = Math.floor(s/86400), h = Math.floor(s%86400/3600), m = Math.floor(s%3600/60);
  return d ? `${d} ngày ${h} giờ` : h ? `${h} giờ ${m} phút` : `${m} phút`; };
const fmtTime = t => new Date(t*1000).toLocaleTimeString("vi-VN", {hour:"2-digit", minute:"2-digit", second:"2-digit", hour12:false});
const ago = t => { if (!t) return "–"; const s = Date.now()/1000 - t;
  return s < 60 ? "vừa xong" : s < 3600 ? `${Math.floor(s/60)} phút trước` : s < 86400 ? `${Math.floor(s/3600)} giờ trước` : `${Math.floor(s/86400)} ngày trước`; };
const devOf = id => topo.devices.find(d => d.id === id);
const stRaw = id => state?.devices?.[id] || {status: devOf(id)?.host ? "unknown" : "none"};
const stOf = id => { const s = stRaw(id), d = devOf(id); return s.status === "down" && d?.quiet ? {...s, status: "offline"} : s; };
const isNew = d => d.first_seen && Date.now()/1000 - d.first_seen < 86400;
const badges = d => (d.auto ? '<span class="tag">TỰ PHÁT HIỆN</span>' : "") + (isNew(d) ? '<span class="tag new">MỚI</span>' : "");
const subOf = d => d.auto ? [d.vendor, d.mac].filter(Boolean).join(" · ") || TYPE_VI[d.type] || d.type : TYPE_VI[d.type] || d.type;
const grpOf = id => (topo.groups || []).find(g => g.id === id);
const pill = s => `<span class="pill ${s}">${ST_VI[s] || s}</span>`;
const linkName = l => `${devOf(l.from).name} ↔ ${devOf(l.to).name}`;
const linkPorts = l => (l.from_if || l.to_if) ? `${l.from_if || "?"} ↔ ${l.to_if || "?"}` : "";
function toast(msg){ const t = $("#toast"); t.textContent = msg; t.classList.add("show"); setTimeout(() => t.classList.remove("show"), 2200); }

function spark(arr, w = 110, h = 28, color = "var(--acc)") {
  if (!arr || arr.filter(v => v != null && v >= 0).length < 2) return `<span class="muted small">–</span>`;
  const vals = arr.map(v => v == null || v < 0 ? null : v);
  const max = Math.max(...vals.filter(v => v != null), 1e-9);
  const step = w / Math.max(arr.length - 1, 1);
  let d = "", pen = false, downs = "";
  arr.forEach((v, i) => {
    const x = (i * step).toFixed(1);
    if (v === -1) { downs += `<rect x="${x}" y="0" width="${Math.max(step,1.5).toFixed(1)}" height="${h}" fill="rgba(248,113,113,.35)"/>`; pen = false; return; }
    if (v == null) { pen = false; return; }
    const y = (h - 2 - (v / max) * (h - 4)).toFixed(1);
    d += (pen ? "L" : "M") + x + " " + y + " "; pen = true;
  });
  return `<svg class="spark" width="${w}" height="${h}" viewBox="0 0 ${w} ${h}">${downs}<path d="${d}" fill="none" stroke="${color}" stroke-width="1.6" stroke-linejoin="round" stroke-linecap="round"/></svg>`;
}

async function api(path, opts) {
  const r = await fetch(path, {credentials: "same-origin", ...opts});
  if (r.status === 401) { showLogin(); throw new Error("401"); }
  if (!r.ok) throw new Error(r.status);
  return r.json();
}

/* ---------- giao diện / màu nhấn ---------- */
function applyAccent(c) {
  const h = c.replace("#", ""); const rgb = [0,2,4].map(i => parseInt(h.substr(i,2),16)).join(",");
  document.documentElement.style.setProperty("--acc", c);
  document.documentElement.style.setProperty("--acc-rgb", rgb);
  try { localStorage.setItem("duatac_accent", c); } catch (e) {}
  if (network) { nodes.update(topo.devices.map(nodeView)); edges.update(topo.links.map(edgeView)); }
}
const accent = () => getComputedStyle(document.documentElement).getPropertyValue("--acc").trim() || "#2dd4bf";

/* ---------- đăng nhập ---------- */
function showLogin(){ $("#app").classList.add("hidden"); $("#login").classList.remove("hidden"); $("#lu").focus(); }
function showApp(){ $("#login").classList.add("hidden"); $("#app").classList.remove("hidden"); }
$("#loginForm").onsubmit = async e => {
  e.preventDefault(); $("#loginErr").textContent = "";
  const r = await fetch("/api/login", {method:"POST", headers:{"Content-Type":"application/json"},
    body: JSON.stringify({username: $("#lu").value, password: $("#lp").value})});
  if (r.ok) { $("#lp").value = ""; showApp(); start(); }
  else $("#loginErr").textContent = "Sai tên đăng nhập hoặc mật khẩu";
};

/* ---------- điều hướng ---------- */
function go() {
  view = (location.hash || "#overview").slice(1);
  if (!VIEWS[view]) view = "overview";
  document.querySelectorAll("#nav a").forEach(a => a.classList.toggle("on", a.dataset.v === view));
  document.querySelectorAll(".view").forEach(s => s.classList.toggle("on", s.id === "v-" + view));
  $("#vTitle").textContent = VIEWS[view].t; $("#vSub").textContent = VIEWS[view].s;
  if (view === "map" && network) setTimeout(() => { network.redraw(); fitMap(); }, 30);
  render();
}
window.addEventListener("hashchange", go);

/* ---------- TỔNG QUAN ---------- */
function greeting() {
  const h = new Date().getHours();
  const g = h < 11 ? "Chào buổi sáng" : h < 13 ? "Chào buổi trưa" : h < 18 ? "Chào buổi chiều" : "Chào buổi tối";
  return topo.greeting_name ? `${g}, ${topo.greeting_name}` : g;
}
function pathHtml(p) {
  let html = `<div class="path"><div class="path-name">${esc(p.name)}</div><div class="chain">`;
  const broken = [];
  p.nodes.forEach((id, i) => {
    const d = devOf(id), st = stOf(id);
    if (st.status === "down") broken.push(d.name);
    if (i > 0) {
      const prev = p.nodes[i-1];
      const l = topo.links.find(x => (x.from === prev && x.to === id) || (x.from === id && x.to === prev));
      const ls = l ? (state?.links?.[l.id]?.status || "unknown") : "unknown";
      let lab = "LAN";
      if (l) { const s = state?.links?.[l.id]; lab = s && (s.ab_bps != null) ? fmtBps((s.ab_bps||0)+(s.ba_bps||0)) : (l.label || "LAN"); }
      else lab = "không có link";
      html += `<div class="wire ${ls}"><span>${esc(lab)}</span></div>`;
    }
    html += `<div class="hop ${st.status}" data-dev="${esc(id)}"><div class="hic">${ICON[d.type] || "⬛"}</div>
      <div><b>${esc(d.name)}</b><span>${esc(TYPE_VI[d.type] || d.type)}</span><span class="mono">${esc(d.host || "—")}</span></div></div>`;
  });
  html += `</div>`;
  html += broken.length
    ? `<div class="okbar bad">✕ Mất kết nối tại: <b>${esc(broken.join(", "))}</b><span class="r">Kiểm tra lúc ${state?.last_poll ? fmtTime(state.last_poll) : "–"}</span></div>`
    : `<div class="okbar">✓ Mọi thiết bị trên đường đi đều thông<span class="r">Kiểm tra lúc ${state?.last_poll ? fmtTime(state.last_poll) : "–"}</span></div>`;
  return html + `</div>`;
}
function renderOverview() {
  const mon = topo.devices.filter(d => d.host);
  const n = s => mon.filter(d => stOf(d.id).status === s).length;
  const up = n("up"), down = n("down");
  const snmpOk = mon.filter(d => stOf(d.id).snmp_ok).length;
  const lks = Object.values(state.links || {});
  const lup = lks.filter(l => l.status === "up").length;
  const lats = mon.map(d => stOf(d.id)).filter(s => s.status === "up" && s.latency != null).map(s => s.latency);
  const avg = lats.length ? (lats.reduce((a,b) => a+b, 0) / lats.length).toFixed(1) : "–";
  const recent = [...mon].filter(d => !d.quiet).sort((a,b) => (stOf(b.id).since||0) - (stOf(a.id).since||0)).slice(0, 6);
  const disc = state.discovery || {};
  const fresh = topo.devices.filter(d => d.auto).sort((a,b) => (b.first_seen||0) - (a.first_seen||0)).slice(0, 6);
  const offline = n("offline");
  const evs = (state.events || []).slice(0, 6);
  const paths = topo.paths?.length ? topo.paths : [];

  $("#v-overview").innerHTML = `
  <div class="muted" style="margin:-6px 0 16px"><b style="color:var(--text);font-size:18px">${esc(greeting())}</b> — đây là những gì đang diễn ra trên mạng của bạn.</div>
  <div class="grid g4">
    <div class="glass card stat"><div class="ic">📡</div><div class="lbl">Đang hoạt động</div><div class="num">${up}</div><div class="sub">trên ${mon.length} thiết bị · ${snmpOk} phản hồi SNMP${offline ? ` · ${offline} ngoại tuyến` : ""}</div></div>
    <div class="glass card stat ${down ? "bad" : ""}"><div class="ic">⚠️</div><div class="lbl">Mất kết nối</div><div class="num">${down}</div><div class="sub">${down ? "cần kiểm tra ngay" : "không có thiết bị nào bị lỗi"}</div></div>
    <div class="glass card stat"><div class="ic">🔗</div><div class="lbl">Link đang thông</div><div class="num">${lup}/${lks.length}</div><div class="sub">tính cả link theo ping 2 đầu</div></div>
    <div class="glass card stat"><div class="ic">⚡</div><div class="lbl">Độ trễ trung bình</div><div class="num">${avg}<span style="font-size:16px"> ms</span></div><div class="sub">trên các thiết bị đang chạy</div></div>
  </div>
  <div class="glass card mt">
    <div class="card-head"><div><div class="eyebrow">MẠNG CỦA BẠN</div><h3>Đường đi chính</h3></div><a class="link" href="#map">Mở sơ đồ ›</a></div>
    ${paths.length ? paths.map(pathHtml).join("") : `<div class="empty">Thêm mục <span class="mono">paths:</span> trong config.yaml để hiện đường đi chính.</div>`}
  </div>
  <div class="grid g3 mt">
    <div class="glass card">
      <div class="card-head"><div><div class="eyebrow">TỰ PHÁT HIỆN</div><h3>Mới phát hiện trong mạng</h3></div><a class="link" href="#devices" onclick="devFilter.st='auto'">Xem tất cả ›</a></div>
      <div class="muted small" style="margin:-6px 0 6px">${disc.enabled ? `${disc.scanning ? "⟳ Đang quét" : "Quét"} ${esc((disc.subnets||[]).join(", "))} · ${disc.hosts} thiết bị · ${disc.last_scan ? "lần cuối " + fmtTime(disc.last_scan) : "chưa quét"}` : 'Chưa bật — thêm mục <span class="mono">discovery:</span> trong config.yaml'}</div>
      ${fresh.map(d => { const s = stOf(d.id); return `<div class="li" data-dev="${esc(d.id)}"><div class="ico">${ICON[d.type]||"⬛"}</div>
        <div class="t"><b>${esc(d.name)} ${isNew(d) ? '<span class="tag new">MỚI</span>' : ""}</b><span class="mono">${esc(d.host)}</span> <span>· ${esc(d.vendor || TYPE_VI[d.type] || "")} · ${ago(d.first_seen)}</span></div>${pill(s.status)}</div>`; }).join("") || `<div class="empty">Chưa phát hiện thiết bị nào</div>`}
    </div>
    <div class="glass card">
      <div class="card-head"><div><div class="eyebrow">MỚI THAY ĐỔI</div><h3>Thay đổi trạng thái gần đây</h3></div><a class="link" href="#devices">Xem tất cả ›</a></div>
      ${recent.map(d => { const s = stOf(d.id); return `<div class="li" data-dev="${esc(d.id)}"><div class="ico">${ICON[d.type]||"⬛"}</div>
        <div class="t"><b>${esc(d.name)}</b><span class="mono">${esc(d.host)}</span> <span>· ${ago(s.since)}</span></div>${pill(s.status)}</div>`; }).join("") || `<div class="empty">Chưa có dữ liệu</div>`}
    </div>
    <div class="glass card">
      <div class="card-head"><div><div class="eyebrow">NHẬT KÝ</div><h3>Hoạt động gần đây</h3></div><a class="link" href="#activity">Xem tất cả ›</a></div>
      ${evs.map(evHtml).join("") || `<div class="empty">Chưa có sự kiện nào — mạng đang ổn định 🎉</div>`}
    </div>
  </div>`;
}

/* ---------- THIẾT BỊ ---------- */
function renderDevices() {
  const el = $("#v-devices");
  if (!el.dataset.ready) {
    el.innerHTML = `<div class="glass card"><div class="toolbar">
      <input id="dq" placeholder="🔍 Tìm theo tên, IP, loại thiết bị…">
      <div class="row gap" id="dst"></div></div><div class="row gap" id="dgrp" style="margin-bottom:12px"></div>
      <div class="tbl-wrap"><table class="tbl"><thead><tr><th>THIẾT BỊ</th><th>NHÓM</th><th>ĐỊA CHỈ IP</th><th>TRẠNG THÁI</th><th>ĐỘ TRỄ</th><th>15 PHÚT QUA</th><th>UPTIME</th><th>SNMP</th></tr></thead>
      <tbody id="dbody"></tbody></table></div></div>`;
    $("#dq").oninput = e => { devFilter.q = e.target.value.toLowerCase(); renderDevices(); };
    el.dataset.ready = 1;
  }
  const all = topo.devices;
  const cnt = s => all.filter(d => s === "all" || (s === "auto" ? d.auto : stOf(d.id).status === s)).length;
  $("#dst").innerHTML = [["all","Tất cả"],["up","Hoạt động"],["down","Mất kết nối"],["offline","Ngoại tuyến"],["unknown","Chưa rõ"],["auto","Tự phát hiện"]]
    .map(([k,v]) => `<span class="chip ${devFilter.st === k ? "on" : ""}" data-st="${k}">${v} · ${cnt(k)}</span>`).join("");
  $("#dgrp").innerHTML = [{id:"all",name:"Mọi nhóm"}, ...(topo.groups||[]).filter(g => all.some(d => d.group === g.id))]
    .map(g => `<span class="chip ${devFilter.g === g.id ? "on" : ""}" data-g="${esc(g.id)}">${esc(g.name)}</span>`).join("");
  $("#dst").querySelectorAll(".chip").forEach(c => c.onclick = () => { devFilter.st = c.dataset.st; renderDevices(); });
  $("#dgrp").querySelectorAll(".chip").forEach(c => c.onclick = () => { devFilter.g = c.dataset.g; renderDevices(); });
  const list = all.filter(d => {
    const s = stOf(d.id).status;
    if (devFilter.st === "auto" ? !d.auto : devFilter.st !== "all" && s !== devFilter.st) return false;
    if (devFilter.g !== "all" && d.group !== devFilter.g) return false;
    const q = devFilter.q; return !q || [d.name, d.host, d.type, TYPE_VI[d.type], d.vendor, d.mac, d.hostname].some(x => String(x||"").toLowerCase().includes(q));
  });
  const hist = state.hist?.devices || {};
  $("#dbody").innerHTML = list.map(d => { const s = stOf(d.id); return `<tr class="click" data-dev="${esc(d.id)}">
    <td><div class="dn"><div class="ico">${ICON[d.type]||"⬛"}</div><div><b>${esc(d.name)} ${badges(d)}</b><span>${esc(subOf(d))}</span></div></div></td>
    <td>${esc(grpOf(d.group)?.name || "—")}</td><td class="mono">${esc(d.host || "—")}</td><td>${pill(s.status)}</td>
    <td class="mono">${s.status === "up" && s.latency != null ? s.latency + " ms" : "–"}</td>
    <td>${spark(hist[d.id], 110, 26, s.status === "down" ? "var(--down)" : accent())}</td>
    <td>${fmtDur(s.uptime)}</td><td>${!d.snmp ? '<span class="muted">Tắt</span>' : s.snmp_ok ? "✅" : s.snmp_ok === false ? "❌" : "–"}</td></tr>`; }).join("")
    || `<tr><td colspan="8"><div class="empty">Không có thiết bị khớp bộ lọc</div></td></tr>`;
}

/* ---------- LƯU LƯỢNG ---------- */
function renderTraffic() {
  const L = topo.links.map(l => ({l, s: state.links?.[l.id] || {status:"unknown"}}));
  const withData = L.filter(x => x.s.ab_bps != null || x.s.ba_bps != null);
  const total = withData.reduce((a, x) => a + (x.s.ab_bps||0) + (x.s.ba_bps||0), 0);
  const busiest = [...withData].sort((a,b) => (b.s.util||0) - (a.s.util||0))[0];
  const hist = state.hist?.links || {};
  const rows = [...L].sort((a,b) => ((b.s.ab_bps||0)+(b.s.ba_bps||0)) - ((a.s.ab_bps||0)+(a.s.ba_bps||0)));
  $("#v-traffic").innerHTML = `
  <div class="grid g3">
    <div class="glass card stat"><div class="ic">⇅</div><div class="lbl">Tổng lưu lượng hiện tại</div><div class="num">${fmtBps(total)}</div><div class="sub">cộng 2 chiều trên các link có SNMP</div></div>
    <div class="glass card stat"><div class="ic">🔥</div><div class="lbl">Link bận nhất</div><div class="num" style="font-size:22px;margin-top:12px">${busiest ? esc(linkName(busiest.l)) : "–"}</div>
      <div class="sub">${busiest && busiest.s.util != null ? `tải ${(busiest.s.util*100).toFixed(1)}% · ${fmtBps(Math.max(busiest.s.ab_bps||0, busiest.s.ba_bps||0))}` : "chưa có số liệu"}</div></div>
    <div class="glass card stat"><div class="ic">📈</div><div class="lbl">Link có số liệu SNMP</div><div class="num">${withData.length}/${L.length}</div><div class="sub">khai báo from_if/to_if để đo thêm</div></div>
  </div>
  <div class="glass card mt"><div class="card-head"><div><div class="eyebrow">THEO THỜI GIAN THỰC</div><h3>Lưu lượng từng link</h3></div></div>
  <div class="tbl-wrap"><table class="tbl"><thead><tr><th>LINK</th><th>CỔNG</th><th>TRẠNG THÁI</th><th>▶ A→B</th><th>◀ B→A</th><th>TẢI</th><th>15 PHÚT QUA</th></tr></thead><tbody>
  ${rows.map(({l, s}) => { const u = s.util; return `<tr>
    <td><b>${esc(linkName(l))}</b>${l.label ? `<div class="muted small">${esc(l.label)}</div>` : ""}</td>
    <td class="mono">${esc(linkPorts(l) || "—")}</td><td>${pill(s.status)}</td>
    <td class="mono">${fmtBps(s.ab_bps)}</td><td class="mono">${fmtBps(s.ba_bps)}</td>
    <td>${u != null ? `<span class="bar ${u > .7 ? "hot" : ""}"><i style="width:${Math.max(2, u*100).toFixed(1)}%"></i></span> <span class="small">${(u*100).toFixed(1)}%</span>` : '<span class="muted">–</span>'}
      ${s.speed_mbps ? `<div class="muted small">cổng ${s.speed_mbps >= 1000 ? s.speed_mbps/1000 + " Gb/s" : s.speed_mbps + " Mb/s"}</div>` : ""}</td>
    <td>${spark(hist[l.id], 120, 26)}</td></tr>`; }).join("")}
  </tbody></table></div></div>`;
}

/* ---------- HOẠT ĐỘNG ---------- */
function evHtml(e) {
  if (e.kind === "new") return `<div class="ev new" ${devOf(e.id) ? `data-dev="${esc(e.id)}"` : ""}><div class="dot">+</div>
    <div class="t"><b>${esc(e.name)} vừa vào mạng</b><span>Thiết bị mới · ${esc(e.host || "")}${e.extra ? " · " + esc(e.extra) : ""}</span></div><time>${fmtTime(e.ts)}</time></div>`;
  const down = e.to === "down", dev = e.kind === "device";
  const host = dev ? devOf(e.id)?.host : "";
  return `<div class="ev ${e.to}" ${dev ? `data-dev="${esc(e.id)}"` : ""}><div class="dot">${down ? "✕" : "✓"}</div>
    <div class="t"><b>${esc(e.name)} ${down ? "mất kết nối" : "đã khôi phục"}</b><span>${dev ? "Thiết bị" : "Link"}${host ? " · " + esc(host) : ""} · ${esc(e.from)} → ${esc(e.to)}</span></div>
    <time>${fmtTime(e.ts)}</time></div>`;
}
function renderActivity() {
  const el = $("#v-activity");
  if (!el.dataset.ready) {
    el.innerHTML = `<div id="actTop"></div><div class="glass card"><div class="toolbar"><input id="aq" placeholder="🔍 Tìm sự kiện theo tên thiết bị, link…"></div><div id="actList"></div></div>`;
    $("#aq").oninput = e => { evQuery = e.target.value.toLowerCase(); renderActivity(); };
    el.dataset.ready = 1;
  }
  const evs = state.events || [];
  const day = Date.now()/1000 - 86400;
  const downs24 = evs.filter(e => e.to === "down" && e.ts > day).length;
  const new24 = evs.filter(e => e.kind === "new" && e.ts > day).length;
  const nowDown = topo.devices.filter(d => stOf(d.id).status === "down").length;
  $("#actTop").innerHTML = `<div class="glass hero"><div class="hic">🧾</div><div><div class="eyebrow">NHẬT KÝ MẠNG</div>
    <b style="font-size:16px">Mọi thay đổi ở cùng một chỗ</b><div class="muted small">Ghi lại khi thiết bị hoặc link mất kết nối, khôi phục, và khi có thiết bị mới vào mạng. Lưu vào data/events.jsonl, không mất khi khởi động lại.</div></div></div>
    <div class="grid g3" style="margin-bottom:16px">
    <div class="glass card stat"><div class="ic">🆕</div><div class="lbl">Thiết bị mới (24 giờ)</div><div class="num">${new24}</div><div class="sub">trong ${evs.length} sự kiện đã lưu</div></div>
    <div class="glass card stat ${downs24 ? "bad" : ""}"><div class="ic">⚠️</div><div class="lbl">Lần mất kết nối (24 giờ)</div><div class="num">${downs24}</div><div class="sub">thiết bị + link</div></div>
    <div class="glass card stat ${nowDown ? "bad" : ""}"><div class="ic">🔴</div><div class="lbl">Đang mất kết nối</div><div class="num">${nowDown}</div><div class="sub">thiết bị</div></div></div>`;
  const list = evs.filter(e => !evQuery || e.name.toLowerCase().includes(evQuery));
  let html = "", last = "";
  for (const e of list) {
    const d = new Date(e.ts*1000).toLocaleDateString("vi-VN", {weekday:"long", day:"2-digit", month:"2-digit", year:"numeric"});
    if (d !== last) { html += `<div class="day">${esc(d.toUpperCase())}</div>`; last = d; }
    html += evHtml(e);
  }
  $("#actList").innerHTML = html || `<div class="empty">Chưa có sự kiện nào.</div>`;
}

/* ---------- CÀI ĐẶT ---------- */
function renderSettings() {
  const cur = accent().toLowerCase();
  const i = info || {};
  $("#v-settings").innerHTML = `
  <div class="glass card"><div class="eyebrow">GIAO DIỆN</div><h3>Màu nhấn</h3><p class="muted small">Lưu riêng trên trình duyệt này.</p>
    <div class="swatches">${ACCENTS.map(a => `<span class="sw ${a.c === cur ? "on" : ""}" data-c="${a.c}"><i style="background:${a.c}"></i>${a.n}</span>`).join("")}</div></div>
  <div class="glass card mt"><div class="eyebrow">TỰ PHÁT HIỆN</div><h3>Quét mạng LAN</h3>
    ${(() => { const d = state.discovery || {}; return d.enabled ? `<div class="kv" style="margin-top:12px">
      <div>Dải mạng</div><div class="mono">${esc((d.subnets||[]).join(", "))}</div>
      <div>Chu kỳ</div><div>${d.interval} giây/lần</div>
      <div>Lần quét gần nhất</div><div>${d.scanning ? "⟳ Đang quét…" : d.last_scan ? fmtTime(d.last_scan) + ` (mất ${(d.scan_ms/1000).toFixed(1)} giây)` : "chưa quét"}</div>
      <div>Kết quả</div><div>${d.hosts} thiết bị · ${d.links} link tự suy ra</div>
      <div>Bảng hãng sản xuất (OUI)</div><div>${d.oui ? d.oui.toLocaleString("vi-VN") + " mã" : '<span class="muted">chưa có — chỉ nhận diện vài hãng phổ biến</span>'}</div>
      ${d.error ? `<div>Lỗi</div><div style="color:var(--down)">${esc(d.error)}</div>` : ""}
    </div><div class="row gap mt"><button class="btn" id="sDisc">📡 Quét mạng ngay</button></div>`
    : '<p class="muted">Chưa bật. Thêm mục <span class="mono">discovery:</span> với danh sách <span class="mono">subnets</span> trong config.yaml.</p>'; })()}</div>
  <div class="glass card mt"><div class="eyebrow">CẢNH BÁO</div><h3>Kênh thông báo</h3>
    <div class="kv" style="margin-top:12px">
      <div>Telegram</div><div>${i.telegram ? pill("up").replace("Hoạt động","Đã bật") : '<span class="pill unknown">Chưa cấu hình</span> <span class="muted small">đặt TELEGRAM_BOT_TOKEN + TELEGRAM_CHAT_ID</span>'}</div>
      <div>Webhook Home Assistant</div><div>${i.webhook ? pill("up").replace("Hoạt động","Đã bật") : '<span class="pill unknown">Chưa cấu hình</span> <span class="muted small">đặt DUATAC_WEBHOOK_URL</span>'}</div>
    </div></div>
  <div class="glass card mt"><div class="eyebrow">HỆ THỐNG</div><h3>Thông tin bộ thu</h3>
    <div class="kv" style="margin-top:12px">
      <div>Chu kỳ quét</div><div>${i.interval ?? "–"} giây · báo DOWN sau ${i.down_after ?? "–"} lần lỗi liên tiếp</div>
      <div>Lần quét gần nhất</div><div>${state?.last_poll ? fmtTime(state.last_poll) + ` (mất ${state.poll_ms} ms)` : "–"}</div>
      <div>Đang giám sát</div><div>${i.devices ?? "–"} thiết bị · ${i.links ?? "–"} link · SNMP v${esc(i.snmp_version ?? "2c")}</div>
      <div>File cấu hình</div><div class="mono">${esc(i.config_path || "")}</div>
      <div>Đăng nhập</div><div>${i.auth ? "Đã bật" : '<span class="muted">Tắt — đặt DUATAC_USER / DUATAC_PASS để bật</span>'}</div>
      <div>Prometheus</div><div class="mono">${esc(location.origin)}/metrics</div>
    </div>
    <div class="row gap mt"><button class="btn" id="sScan">⟳ Quét ngay</button>${i.auth ? '<button class="btn" id="sOut">↪ Đăng xuất</button>' : ""}</div></div>`;
  document.querySelectorAll(".sw").forEach(s => s.onclick = () => { applyAccent(s.dataset.c); renderSettings(); });
  $("#sScan").onclick = scanNow;
  if ($("#sDisc")) $("#sDisc").onclick = discoverNow;
  if ($("#sOut")) $("#sOut").onclick = async () => { await fetch("/api/logout", {method:"POST"}); location.reload(); };
}

/* ---------- SƠ ĐỒ ---------- */
function nodeView(d) {
  const st = stOf(d.id), acc = accent();
  const c = st.status === "down" ? "#f87171" : st.status === "up" ? acc : "#5b736d";
  const sub = st.status === "up" && st.latency != null ? `${st.latency} ms` : st.status === "down" ? "MẤT KẾT NỐI" : st.status === "offline" ? "ngoại tuyến" : "";
  return {id: d.id, label: `${ICON[d.type] || "⬛"}  ${d.name}` + (d.host ? `\n${d.host}` : "") + (sub ? `\n${sub}` : ""),
    shape: "box", margin: {top: 9, bottom: 9, left: 12, right: 12}, borderWidth: 1.5, shapeProperties: {borderRadius: 12},
    color: {background: st.status === "down" ? "#3a1616" : st.status === "up" ? "#0f3a31" : "#16231f", border: c,
            highlight: {background: "#145045", border: "#fff"}, hover: {background: "#145045", border: c}},
    font: {color: st.status === "offline" ? "#7f9a92" : "#e6f4ef", size: d.quiet ? 12 : 13, face: "Inter, system-ui", multi: false},
    shadow: st.status === "none" || st.status === "offline" ? false : {enabled: true, color: st.status === "down" ? "rgba(248,113,113,.65)" : st.status === "up" ? acc + "88" : "rgba(0,0,0,.4)", size: 16, x: 0, y: 0}};
}
function edgeView(l) {
  const st = state?.links?.[l.id] || {status: "unknown"};
  const c = st.status === "up" ? accent() : st.status === "down" ? "#f87171" : "#4b5f5a";
  let label = "";
  if (st.ab_bps != null || st.ba_bps != null) label = `▶ ${fmtBps(st.ab_bps)}  ◀ ${fmtBps(st.ba_bps)}`;
  else if (l.label) label = l.label;
  const title = `${devOf(l.from).name} ${l.from_if || ""} ↔ ${devOf(l.to).name} ${l.to_if || ""}\nTrạng thái: ${ST_VI[st.status] || st.status}` +
    (l.via ? `\nNguồn: ${l.via === "gateway" ? "suy ra — nối tạm về gateway (chưa có LLDP/bảng MAC)" : l.via}` : "") +
    (st.speed_mbps ? `\nTốc độ cổng: ${st.speed_mbps} Mb/s` : "") + (st.util != null ? `\nTải: ${(st.util*100).toFixed(1)}%` : "") + (l.label ? `\n${l.label}` : "");
  const weak = l.inferred || devOf(l.to)?.quiet && st.status !== "up";
  return {id: l.id, from: l.from, to: l.to, label, title, color: {color: c, highlight: "#fff", hover: c, opacity: st.status === "unknown" || weak ? .5 : 1},
    width: l.inferred ? 1 : 1.6 + 6 * (st.util || 0), dashes: st.status === "down" ? [7, 6] : (st.status === "unknown" || l.inferred) ? [2, 5] : false,
    font: {color: "#bfe3d8", size: 10, strokeWidth: 4, strokeColor: "#06120e", align: "middle"}, smooth: {enabled: true, type: "curvedCW", roundness: .08}};
}
function drawGroups(ctx) {
  for (const g of topo.groups || []) {
    const ids = topo.devices.filter(d => d.group === g.id).map(d => d.id);
    let x1 = Infinity, y1 = Infinity, x2 = -Infinity, y2 = -Infinity;
    for (const id of ids) { const b = network.getBoundingBox(id); if (!b) continue;
      x1 = Math.min(x1, b.left); y1 = Math.min(y1, b.top); x2 = Math.max(x2, b.right); y2 = Math.max(y2, b.bottom); }
    if (!isFinite(x1)) continue;
    const col = g.color || accent(), pad = 34;
    x1 -= pad; y1 -= pad + 22; x2 += pad; y2 += pad;
    ctx.save(); ctx.beginPath();
    if (ctx.roundRect) ctx.roundRect(x1, y1, x2 - x1, y2 - y1, 20); else ctx.rect(x1, y1, x2 - x1, y2 - y1);
    const grd = ctx.createLinearGradient(x1, y1, x2, y2); grd.addColorStop(0, col + "1f"); grd.addColorStop(1, col + "08");
    ctx.fillStyle = grd; ctx.fill(); ctx.lineWidth = 1.2; ctx.strokeStyle = col + "66"; ctx.stroke();
    ctx.fillStyle = col; ctx.font = "700 14px Inter, system-ui"; ctx.fillText("🏢  " + (g.name || g.id), x1 + 16, y1 + 24);
    ctx.restore();
  }
}
/* Bố cục tự động: mỗi nhóm (cơ sở) 1 khối, trong khối xếp tầng theo vai trò thiết bị */
function autoLayout() {
  const TIER = {cloud:0, router:1, vpn:1, firewall:2, switch:3, wlc:5, server:5, nas:5, ap:6, camera:6, pc:6, printer:6, phone:7, other:7};
  const nb = id => topo.links.filter(l => l.from === id || l.to === id).map(l => devOf(l.from === id ? l.to : l.from));
  const tierOf = d => {
    if (d.type !== "switch") return TIER[d.type] ?? 5;
    return nb(d.id).some(o => ["router", "firewall", "cloud", "vpn"].includes(o.type)) ? 3 : 4;  // core : access
  };
  const order = [...(topo.groups || []).map(g => g.id), undefined];
  const blocks = order.map(gid => topo.devices.filter(d => gid === undefined ? !grpOf(d.group) : d.group === gid)).filter(b => b.length);
  const pos = {}, DX = 185, DY = 125, GAP = 150;
  const top = blocks.filter(b => b.every(d => d.type === "cloud" && d.host));   // khối chỉ có Internet -> đặt phía trên
  let x0 = 0;
  for (const devs of blocks.filter(b => !top.includes(b))) {
    const rows = {};
    devs.forEach(d => (rows[tierOf(d)] ||= []).push(d));
    const tiers = Object.keys(rows).map(Number).sort((a, b) => a - b);
    // hàng quá dài (nhiều máy trạm) -> gấp thành nhiều dòng, tối đa 8 thiết bị/dòng
    for (const t of [...tiers]) { const r = rows[t]; if (r.length > 8) { delete rows[t]; for (let i = 0; i < r.length; i += 8) rows[t + i / 800] = r.slice(i, i + 8); } }
    tiers.splice(0, tiers.length, ...Object.keys(rows).map(Number).sort((a, b) => a - b));
    const width = Math.max(...tiers.map(t => rows[t].length)) * DX;
    tiers.forEach((t, row) => {
      const r = rows[t].sort((a, b) => a.name.localeCompare(b.name, "vi", {numeric: true}));
      const off = x0 + (width - r.length * DX) / 2 + DX / 2;
      r.forEach((d, i) => pos[d.id] = {x: off + i * DX, y: row * DY});
    });
    x0 += width + GAP;
  }
  const inet = top.flat();
  inet.forEach((d, i) => pos[d.id] = {x: (x0 - GAP) / 2 + (i - (inet.length - 1) / 2) * DX, y: -DY * 1.7});
  return pos;
}
/* Cập nhật sơ đồ tại chỗ khi có thiết bị/link mới hoặc mất đi (không vẽ lại từ đầu) */
function syncNetwork() {
  if (!network) return buildNetwork();
  const auto = autoLayout(), saved = topo.devices.some(d => d.pos), have = new Set(nodes.getIds());
  const want = new Set(topo.devices.map(d => d.id));
  nodes.remove([...have].filter(id => !want.has(id)));
  const placed = network.getPositions();
  const add = [];
  for (const d of topo.devices) {
    if (have.has(d.id)) continue;
    let p = d.pos || auto[d.id];
    if (saved && !d.pos) {           // đã có bố cục lưu -> đặt máy mới cạnh thiết bị nó nối tới
      const l = topo.links.find(x => (x.from === d.id && placed[x.to]) || (x.to === d.id && placed[x.from]));
      if (l) { const o = placed[l.from === d.id ? l.to : l.from], k = add.length; p = {x: o.x + 140 * Math.cos(k * 1.1), y: o.y + 110 + 40 * Math.sin(k * 1.1)}; }
    }
    add.push({...nodeView(d), ...p});
  }
  nodes.add(add);
  if (!saved) nodes.update(topo.devices.map(d => ({id: d.id, ...auto[d.id]})));   // chưa lưu bố cục -> tự dàn lại toàn bộ
  const lw = new Set(topo.links.map(l => l.id));
  edges.remove(edges.getIds().filter(id => !lw.has(id)));
  edges.update(topo.links.map(edgeView));
  if (add.length) toast(`🆕 ${add.length} thiết bị mới trên sơ đồ`);
}
function buildNetwork() {
  nodes.clear(); edges.clear();
  const auto = autoLayout();
  nodes.add(topo.devices.map(d => ({...nodeView(d), ...(d.pos || auto[d.id])})));
  edges.add(topo.links.map(edgeView));
  if (network) network.destroy();
  network = new vis.Network($("#net"), {nodes, edges}, {
    physics: {enabled: false}, interaction: {hover: true, tooltipDelay: 120, zoomSpeed: .6}, edges: {selectionWidth: 1.5}});
  network.on("click", p => { if (p.nodes[0]) openDrawer(p.nodes[0]); });
  network.on("beforeDrawing", drawGroups);
  setTimeout(fitMap, 60);
}
function fitMap(anim) { if (!network) return; network.fit(); network.moveTo({scale: network.getScale() * .86, animation: anim ? {duration: 300} : false}); }
$("#btnSave").onclick = async () => {
  const pos = network.getPositions();
  await api("/api/layout", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({positions: pos})});
  topo.devices.forEach(d => d.pos = pos[d.id]); toast("✓ Đã lưu bố cục sơ đồ");
};
$("#btnAuto").onclick = async () => { await api("/api/layout", {method: "DELETE"}); topo.devices.forEach(d => d.pos = null); buildNetwork(); };
$("#btnFit").onclick = () => fitMap(true);

/* ---------- NGĂN KÉO CHI TIẾT ---------- */
function openDrawer(id){ drawerId = id; renderDrawer(); $("#drawer").classList.add("open"); $("#drawerBg").classList.remove("hidden"); }
function closeDrawer(){ drawerId = null; $("#drawer").classList.remove("open"); $("#drawerBg").classList.add("hidden"); }
$("#drawerBg").onclick = closeDrawer;
document.addEventListener("keydown", e => { if (e.key === "Escape") closeDrawer(); });
function renderDrawer() {
  const d = drawerId && devOf(drawerId); if (!d) return;
  const s = stOf(d.id), h = state.hist?.devices?.[d.id];
  const myLinks = topo.links.filter(l => l.from === d.id || l.to === d.id);
  const ifs = Object.entries(s.ifaces || {});
  $("#drawer").innerHTML = `
    <div class="row" style="justify-content:space-between"><div class="row gap"><div class="hop ${s.status}" style="min-width:0;padding:0;border:none;background:none"><div class="hic">${ICON[d.type]||"⬛"}</div></div>
      <div><h2>${esc(d.name)}</h2><div class="muted small">${esc(TYPE_VI[d.type]||d.type)} · ${esc(grpOf(d.group)?.name || "Không nhóm")} ${badges(d)}</div></div></div>
      <button class="btn" onclick="closeDrawer()">✕</button></div>
    <div class="sec">${pill(s.status)} <span class="muted small">từ ${s.since ? fmtTime(s.since) + " (" + ago(s.since) + ")" : "–"}</span></div>
    <div class="sec mini">
      <div><span>Địa chỉ IP</span><b class="mono">${esc(d.host || "—")}</b></div>
      <div><span>Độ trễ</span><b>${s.latency != null ? s.latency + " ms" : "–"}</b></div>
      <div><span>Uptime (SNMP)</span><b>${fmtDur(s.uptime)}</b></div>
      <div><span>SNMP</span><b>${!d.snmp ? "Tắt" : s.snmp_ok ? "✅ OK" : s.snmp_ok === false ? "❌ Lỗi" : "–"}</b></div>
    </div>
    <div class="sec"><h4>ĐỘ TRỄ 15 PHÚT QUA</h4>${spark(h, 370, 60, s.status === "down" ? "var(--down)" : accent())}</div>
    ${d.note ? `<div class="sec"><h4>GHI CHÚ</h4><div>${esc(d.note)}</div></div>` : ""}
    ${d.auto ? `<div class="sec"><h4>THÔNG TIN TỰ PHÁT HIỆN</h4><div class="kv small">
      <div>Địa chỉ MAC</div><div class="mono">${esc(d.mac || "—")}</div>
      <div>Hãng sản xuất</div><div>${esc(d.vendor || "—")}</div>
      ${d.hostname ? `<div>Tên DNS</div><div class="mono">${esc(d.hostname)}</div>` : ""}
      ${d.sysname ? `<div>sysName (SNMP)</div><div class="mono">${esc(d.sysname)}</div>` : ""}
      ${d.sysdescr ? `<div>sysDescr</div><div style="white-space:normal">${esc(d.sysdescr)}</div>` : ""}
      <div>Cổng TCP mở</div><div class="mono">${esc((d.ports || []).join(", ") || "—")}</div>
      <div>Thấy lần đầu</div><div>${d.first_seen ? new Date(d.first_seen*1000).toLocaleString("vi-VN") : "—"}</div>
      <div>Thấy lần cuối</div><div>${d.last_seen ? ago(d.last_seen) : "—"}</div>
    </div></div>
    <div class="sec"><h4>TÙY CHỈNH</h4><div class="form">
      <label>Tên hiển thị<input id="fName" value="${esc(d.name)}"></label>
      <label>Loại thiết bị<select id="fType">${Object.keys(TYPE_VI).map(t => `<option value="${t}" ${t === d.type ? "selected" : ""}>${ICON[t] || ""} ${TYPE_VI[t]}</option>`).join("")}</select></label>
      <label>Nhóm<select id="fGroup">${(topo.groups || []).map(g => `<option value="${esc(g.id)}" ${g.id === d.group ? "selected" : ""}>${esc(g.name)}</option>`).join("")}</select></label>
      <label>Ghi chú<input id="fNote" value="${esc(d.note || "")}"></label>
      <label class="chk"><input type="checkbox" id="fWatch" ${d.quiet ? "" : "checked"}> Theo dõi và cảnh báo khi mất kết nối</label>
      <div class="row gap"><button class="btn primary" id="fSave">Lưu</button><button class="btn" id="fYaml">📋 Sao chép YAML</button></div>
    </div></div>` : ""}
    ${ifs.length ? `<div class="sec"><h4>CỔNG ĐANG THEO DÕI</h4><table class="tbl"><tr><th>CỔNG</th><th>TRẠNG THÁI</th><th>VÀO</th><th>RA</th></tr>
      ${ifs.map(([n, i]) => `<tr><td class="mono">${esc(n)}</td><td>${pill(i.oper === "up" ? "up" : (i.oper === "down" || i.oper === "lowerLayerDown") ? "down" : "unknown").replace(/>[^<]*<\/span>$/, `>${esc(i.oper)}</span>`)}</td>
        <td class="mono">${fmtBps(i.in_bps)}</td><td class="mono">${fmtBps(i.out_bps)}</td></tr>`).join("")}</table></div>` : ""}
    <div class="sec"><h4>KẾT NỐI (${myLinks.length})</h4>
      ${myLinks.map(l => { const other = devOf(l.from === d.id ? l.to : l.from); const ls = state.links?.[l.id]?.status || "unknown";
        const mine = l.from === d.id ? l.from_if : l.to_if, theirs = l.from === d.id ? l.to_if : l.from_if;
        return `<div class="li" data-dev="${esc(other.id)}"><div class="ico">${ICON[other.type]||"⬛"}</div><div class="t"><b>${esc(other.name)}</b>
          <span class="mono">${esc(mine || "?")} → ${esc(theirs || "?")}${l.via ? " · " + esc(l.via === "gateway" ? "suy ra" : l.via) : ""}</span></div>${pill(ls)}</div>`; }).join("") || `<div class="empty">Không có link</div>`}
    </div>`;
  if (d.auto) {
    $("#fSave").onclick = async () => {
      await api("/api/device/" + encodeURIComponent(d.id), {method: "POST", headers: {"Content-Type": "application/json"},
        body: JSON.stringify({name: $("#fName").value, type: $("#fType").value, group: $("#fGroup").value, note: $("#fNote").value, quiet: !$("#fWatch").checked})});
      toast("✓ Đã lưu thông tin thiết bị"); tick();
    };
    $("#fYaml").onclick = () => {
      const y = `  - {id: ${d.id.replace(/^a-/, "dev-")}, name: "${$("#fName").value}", host: ${d.host}, type: ${$("#fType").value}, group: ${$("#fGroup").value}${d.snmp ? ", snmp: true" : ""}}`;
      navigator.clipboard?.writeText(y).then(() => toast("📋 Đã chép — dán vào mục devices: trong config.yaml"), () => prompt("Chép dòng này vào config.yaml:", y));
    };
  }
}

/* ---------- vòng cập nhật ---------- */
document.addEventListener("click", e => {
  const el = e.target.closest("[data-dev]");
  if (el && !e.target.closest(".chip")) openDrawer(el.dataset.dev);
});
async function discoverNow(){ await api("/api/discover", {method: "POST"}); toast("📡 Đang quét mạng LAN… sơ đồ sẽ tự cập nhật"); setTimeout(tick, 4000); }
async function scanNow(){ await api("/api/scan", {method: "POST"}); toast("⟳ Đang quét lại toàn mạng…"); setTimeout(tick, 2500); }
$("#btnScan").onclick = scanNow;
$("#btnDisc").onclick = () => discoverNow();

function render() {
  if (!topo || !state) return;
  ({overview: renderOverview, devices: renderDevices, traffic: renderTraffic, activity: renderActivity, settings: renderSettings}[view] || (() => {}))();
  if (drawerId && !$("#drawer").contains(document.activeElement)) renderDrawer();
}
async function loadTopology() {
  const first = !topo;
  topo = await api("/api/topology");
  document.title = topo.title;
  first ? buildNetwork() : syncNetwork();
  ["v-devices", "v-activity"].forEach(id => delete document.getElementById(id).dataset.ready);
}
let timer = null;
async function tick() {
  try {
    state = await api("/api/state?hist=1");
    if (!topo || state.topo_version !== topo.topo_version) await loadTopology();
    nodes.update(topo.devices.map(nodeView)); edges.update(topo.links.map(edgeView));
    const down = topo.devices.filter(d => stOf(d.id).status === "down").length;
    document.title = (down ? `🔴 ${down} · ` : "") + topo.title;
    $("#lastPoll").textContent = state.last_poll ? `Quét lúc ${fmtTime(state.last_poll)}` : "Đang quét lần đầu…";
    $("#collector").textContent = `Bộ thu đang chạy · ${state.interval}s/lần`;
    document.querySelectorAll(".pulse").forEach(p => p.classList.remove("off"));
    $("#cfgErr").innerHTML = state.config_error ? `<div class="err">⚠️ ${esc(state.config_error)}</div>` : "";
    // không vẽ lại trang khi người dùng đang gõ ô tìm kiếm
    const ae = document.activeElement;
    if (!(ae && ["INPUT", "SELECT"].includes(ae.tagName) && ae.id !== "dq" && ae.id !== "aq")) render();
  } catch (e) {
    if (e.message !== "401") { $("#lastPoll").textContent = "⚠️ Mất kết nối tới máy chủ"; document.querySelectorAll(".pulse").forEach(p => p.classList.add("off")); }
  }
}
async function start() {
  try { info = await api("/api/info"); } catch (e) { return; }
  go(); await tick();
  const q = new URLSearchParams(location.search).get("dev");   // link thẳng tới 1 thiết bị: /?dev=<id>#map
  if (q && devOf(q)) openDrawer(q);
  clearInterval(timer); timer = setInterval(tick, 5000);
}

(async function boot() {
  try { const a = localStorage.getItem("duatac_accent"); if (a) applyAccent(a); } catch (e) {}
  const a = await fetch("/api/auth").then(r => r.json()).catch(() => ({enabled: false, logged_in: true}));
  if (a.enabled && !a.logged_in) showLogin(); else { showApp(); start(); }
})();
