"""Dừa Tắc poller: ping / TCP / SNMP v2c, tính trạng thái thiết bị + link."""
import asyncio
import json
import logging
import os
import re
import time
from collections import deque
from pathlib import Path

import httpx
import yaml

log = logging.getLogger("duatac")

# OID dạng số để không phụ thuộc file MIB
OID_UPTIME = "1.3.6.1.2.1.1.3.0"
OID_IFNAME = "1.3.6.1.2.1.31.1.1.1.1"
OID_IFDESCR = "1.3.6.1.2.1.2.2.1.2"
OID_OPER = "1.3.6.1.2.1.2.2.1.8"
OID_IN32 = "1.3.6.1.2.1.2.2.1.10"
OID_OUT32 = "1.3.6.1.2.1.2.2.1.16"
OID_HCIN = "1.3.6.1.2.1.31.1.1.1.6"
OID_HCOUT = "1.3.6.1.2.1.31.1.1.1.10"
OID_HISPEED = "1.3.6.1.2.1.31.1.1.1.15"

OPER = {1: "up", 2: "down", 3: "testing", 4: "unknown", 5: "dormant",
        6: "notPresent", 7: "lowerLayerDown"}
PING_RE = re.compile(r"time[=<]([\d.]+)\s*ms")

DEFAULTS = {
    "interval": 10,          # giây giữa 2 vòng quét
    "ping_timeout": 1,       # giây
    "down_after": 2,         # số lần lỗi liên tiếp mới báo DOWN
    "concurrency": 32,
    "snmp_community": "public",
    "snmp_version": "2c",
    "snmp_timeout": 1,
    "ifindex_refresh": 600,  # giây, đọc lại bảng ifName
}


def _int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


async def run_cmd(args, timeout):
    try:
        proc = await asyncio.create_subprocess_exec(
            *args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
    except FileNotFoundError:
        log.error("Không tìm thấy lệnh %s", args[0])
        return 127, ""
    try:
        out, _ = await asyncio.wait_for(proc.communicate(), timeout)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        return 124, ""
    return proc.returncode, out.decode(errors="replace")


async def ping(host, timeout):
    rc, out = await run_cmd(["ping", "-n", "-c", "1", "-W", str(timeout), host], timeout + 2)
    if rc != 0:
        return None
    m = PING_RE.search(out)
    return float(m.group(1)) if m else 0.0


async def tcp_check(host, port, timeout):
    t0 = time.perf_counter()
    try:
        _, w = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
        w.close()
        return (time.perf_counter() - t0) * 1000
    except Exception:
        return None


def _parse_snmp(out):
    res = {}
    for line in out.splitlines():
        parts = line.strip().split(None, 1)
        if not parts or not parts[0].startswith((".", "1")):
            continue
        oid = parts[0].lstrip(".")
        val = parts[1].strip().strip('"') if len(parts) > 1 else ""
        if val.startswith(("No Such", "No more")):
            continue
        res[oid] = val
    return res


def _snmp_args(cmd, conf, host, hexout=False):
    return [cmd, "-v", conf["version"], "-c", conf["community"],
            "-t", str(conf["timeout"]), "-r", "1", "-Oneqtx" if hexout else "-Oneqt", host]


async def snmp_walk(conf, host, oid, hexout=False):
    rc, out = await run_cmd(_snmp_args("snmpbulkwalk", conf, host, hexout) + [oid], conf["timeout"] * 4 + 20)
    rows = _parse_snmp(out) if rc == 0 else {}
    pre = oid + "."
    return {k[len(pre):]: v for k, v in rows.items() if k.startswith(pre)}


async def snmp_get(conf, host, oids):
    res = {}
    for i in range(0, len(oids), 30):
        chunk = oids[i:i + 30]
        rc, out = await run_cmd(_snmp_args("snmpget", conf, host) + chunk, conf["timeout"] * 2 + 5)
        if rc != 0 and not out:
            return None
        res.update(_parse_snmp(out))
    return res


class Monitor:
    def __init__(self, config_path: Path, data_dir: Path):
        self.config_path = config_path
        self.data_dir = data_dir
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.layout_path = data_dir / "layout.json"
        self.cfg, self.cfg_mtime, self.config_error = {}, 0, None
        self.settings = dict(DEFAULTS)
        self.devices, self.links, self.wanted = {}, [], {}
        self.dev_state, self.link_state = {}, {}
        self.ifindex, self.ifindex_ts, self.counters = {}, {}, {}
        self.events = deque(maxlen=500)
        self.events_path = data_dir / "events.jsonl"
        self.hist_dev, self.hist_link = {}, {}   # sparkline: 90 mẫu gần nhất
        self.paths = []
        self.cfg_devices, self.cfg_links, self.cfg_errors = {}, [], []
        self.topo_version, self.topo_sig = 0, None
        self.aliases_path = data_dir / "aliases.json"
        try:
            self.aliases = json.loads(self.aliases_path.read_text())
        except Exception:
            self.aliases = {}
        from .discovery import Discovery
        self.discovery = Discovery(self)
        self.last_poll, self.poll_ms = 0, 0
        self.http = None
        self.wake = asyncio.Event()
        try:
            self.layout = json.loads(self.layout_path.read_text())
        except Exception:
            self.layout = {}
        try:
            for line in self.events_path.read_text(encoding="utf-8").splitlines()[-500:]:
                self.events.append(json.loads(line))
        except Exception:
            pass

    # ---------- cấu hình ----------
    def load_config(self):
        try:
            mtime = self.config_path.stat().st_mtime
        except FileNotFoundError:
            self.config_error = f"Không thấy file cấu hình {self.config_path}"
            return
        if mtime == self.cfg_mtime:
            return
        try:
            cfg = yaml.safe_load(self.config_path.read_text(encoding="utf-8")) or {}
            devices, errors = {}, []
            for d in cfg.get("devices") or []:
                if not d.get("id"):
                    errors.append(f"Thiết bị thiếu id: {d}")
                    continue
                d = dict(d, id=str(d["id"]))
                d.setdefault("name", d["id"])
                d.setdefault("type", "other")
                devices[d["id"]] = d
            links = []
            for i, l in enumerate(cfg.get("links") or []):
                a, b = str(l.get("from")), str(l.get("to"))
                if a not in devices or b not in devices:
                    errors.append(f"Link #{i + 1} trỏ tới thiết bị không tồn tại: {a} ↔ {b}")
                    continue
                l = dict(l, **{"from": a, "to": b})
                l.setdefault("id", f"{a}~{b}~{i}")
                links.append(l)
        except Exception as e:
            self.config_error = f"Lỗi đọc config.yaml: {e}"
            log.error(self.config_error)
            return
        self.cfg, self.cfg_mtime = cfg, mtime
        self.settings = {**DEFAULTS, **(cfg.get("settings") or {})}
        self.cfg_devices, self.cfg_links, self.cfg_errors = devices, links, errors
        self.ifindex.clear()
        self.ifindex_ts.clear()
        log.info("Đã nạp cấu hình: %d thiết bị, %d link", len(devices), len(links))
        self.rebuild()

    @staticmethod
    def auto_id(ip):
        return "a-" + ip.replace(".", "-")

    def auto_devices(self):
        """Thiết bị tự phát hiện -> dạng giống thiết bị cấu hình (áp đổi tên/loại/nhóm từ aliases.json)."""
        out = {}
        if not self.discovery:
            return out
        cfg_hosts = {d.get("host") for d in self.cfg_devices.values()}
        for ip, h in self.discovery.inv.items():
            if ip in cfg_hosts:
                continue
            did = self.auto_id(ip)
            al = self.aliases.get(did, {})
            last = ip.split(".")[-1]
            name = (h.get("sysname") or (h.get("hostname") or "").split(".")[0]
                    or (f"{h['vendor'].split()[0]} .{last}" if h.get("vendor") and "ngẫu nhiên" not in h["vendor"] else "")
                    or ip)
            typ = al.get("type") or h.get("type") or "other"
            infra = typ in ("router", "switch", "firewall", "ap", "wlc", "nas", "server", "camera") or bool(h.get("snmp_comm"))
            d = {"id": did, "name": al.get("name") or name, "host": ip, "type": typ, "auto": True,
                 "group": al.get("group") or self.discovery.group_for(ip) or h.get("group_hint"),
                 "quiet": al.get("quiet", not infra),
                 "mac": h.get("mac"), "vendor": h.get("vendor"), "hostname": h.get("hostname"),
                 "sysname": h.get("sysname"), "sysdescr": h.get("sysdescr"), "ports": h.get("ports"),
                 "first_seen": h.get("first_seen"), "last_seen": h.get("last_seen"), "source": h.get("source", "quét"),
                 "note": al.get("note")}
            if h.get("snmp_comm"):
                d["snmp"] = {"community": h["snmp_comm"], "version": "2c"}
            out[did] = d
        return out

    def rebuild(self):
        """Gộp thiết bị/link trong config.yaml với thiết bị/link tự phát hiện."""
        devices = dict(self.cfg_devices)
        devices.update(self.auto_devices())
        links = list(self.cfg_links)
        have = {frozenset((l["from"], l["to"])) for l in links}
        if self.discovery:
            for i, l in enumerate(self.discovery.links):
                if l["from"] not in devices or l["to"] not in devices:
                    continue
                pair = frozenset((l["from"], l["to"]))
                if pair in have and (l.get("inferred") or not l.get("from_if")):
                    continue
                if any(frozenset((x["from"], x["to"])) == pair and (x.get("from_if") or "").lower() == (l.get("from_if") or "").lower()
                       for x in links):
                    continue
                links.append(dict(l, id=f"auto~{l['from']}~{l.get('from_if') or ''}~{l['to']}~{l.get('to_if') or ''}", auto=True))
                have.add(pair)
        wanted = {k: set(d.get("interfaces") or []) for k, d in devices.items()}
        for l in links:
            if l.get("from_if"):
                wanted[l["from"]].add(l["from_if"])
            if l.get("to_if"):
                wanted[l["to"]].add(l["to_if"])
        errors = list(self.cfg_errors)
        paths = []
        for p in self.cfg.get("paths") or []:
            ids = [str(x) for x in (p.get("nodes") or [])]
            bad = [x for x in ids if x not in devices]
            if bad:
                errors.append(f"Đường đi '{p.get('name')}' có thiết bị không tồn tại: {', '.join(bad)}")
                ids = [x for x in ids if x in devices]
            if ids:
                paths.append({"name": p.get("name", "Đường đi"), "nodes": ids})
        sig = json.dumps([sorted((k, v.get("name"), v.get("type"), v.get("group"), v.get("quiet")) for k, v in devices.items()),
                          sorted(l["id"] for l in links), paths], ensure_ascii=False, default=str)
        self.devices, self.links, self.wanted, self.paths = devices, links, wanted, paths
        self.config_error = "; ".join(errors) or None
        for k in list(self.dev_state):
            if k not in devices:
                self.dev_state.pop(k)
        if sig != self.topo_sig:
            self.topo_sig = sig
            self.topo_version += 1

    def set_alias(self, did, data):
        if did not in self.devices or not self.devices[did].get("auto"):
            return False
        cur = self.aliases.get(did, {})
        for k in ("name", "type", "group", "note"):
            if k in data:
                v = str(data[k]).strip()
                if v:
                    cur[k] = v
                else:
                    cur.pop(k, None)
        if "quiet" in data:
            cur["quiet"] = bool(data["quiet"])
        self.aliases[did] = cur
        self.aliases_path.write_text(json.dumps(self.aliases, ensure_ascii=False, indent=1))
        self.rebuild()
        return True

    def snmp_conf(self, dev):
        snmp = dev.get("snmp")
        if not snmp:
            return None
        s = self.settings
        conf = {"community": s["snmp_community"], "version": str(s["snmp_version"]),
                "timeout": s["snmp_timeout"]}
        if isinstance(snmp, dict):
            conf.update({k: snmp[k] for k in ("community", "version", "timeout") if k in snmp})
            conf["version"] = str(conf["version"])
        return conf

    # ---------- quét ----------
    async def poll_device(self, dev):
        s, did = self.settings, dev["id"]
        st = self.dev_state.setdefault(did, {"status": "unknown", "fails": 0, "latency": None,
                                             "since": time.time(), "uptime": None,
                                             "snmp_ok": None, "ifaces": {}})
        host = dev.get("host")
        if not host:
            st["status"] = "none"
            return
        check = str(dev.get("check", "ping"))
        conf = self.snmp_conf(dev)
        lat = None
        if check.startswith("tcp:"):
            port = int(check.split(":", 1)[1])
            lat = await tcp_check(host, port, s["ping_timeout"] + 1)
        elif check == "snmp" and conf:
            t0 = time.perf_counter()
            ok = await self.poll_snmp(dev, st, conf)
            lat = (time.perf_counter() - t0) * 1000 if ok else None
        else:
            lat = await ping(host, s["ping_timeout"])
            if lat is None and not dev.get("quiet"):
                lat = await ping(host, s["ping_timeout"])

        if lat is not None:
            st["fails"], st["latency"], new = 0, round(lat, 2), "up"
        else:
            st["fails"] += 1
            st["latency"] = None
            new = "down" if st["fails"] >= s["down_after"] else st["status"]

        if new == "up" and conf and check != "snmp":
            await self.poll_snmp(dev, st, conf)
        if new != "up":
            st["ifaces"], st["snmp_ok"] = {}, None

        if new != st["status"]:
            old = st["status"]
            st["status"], st["since"] = new, time.time()
            if {old, new} == {"up", "down"}:
                # thiết bị đầu cuối tự phát hiện (điện thoại, laptop...) đi/về là bình thường -> chỉ ghi, không báo
                await self.emit("device", did, dev["name"], old, new, host, alert=not dev.get("quiet"),
                                record=not dev.get("quiet"))

    async def poll_snmp(self, dev, st, conf):
        did, host, now = dev["id"], dev["host"], time.time()
        wanted = self.wanted.get(did, set())
        imap = self.ifindex.get(did)
        stale = now - self.ifindex_ts.get(did, 0)
        missing = imap is not None and any(n.lower() not in imap for n in wanted)
        if wanted and (imap is None or stale > self.settings["ifindex_refresh"] or (missing and stale > 60)):
            rows = await snmp_walk(conf, host, OID_IFNAME) or await snmp_walk(conf, host, OID_IFDESCR)
            if rows:
                imap = {v.lower(): k for k, v in rows.items()}
                self.ifindex[did] = imap
            self.ifindex_ts[did] = now
        imap = imap or {}

        oids = [OID_UPTIME]
        for name in wanted:
            idx = imap.get(name.lower())
            if idx:
                oids += [f"{o}.{idx}" for o in (OID_OPER, OID_HCIN, OID_HCOUT, OID_IN32, OID_OUT32, OID_HISPEED)]
        vals = await snmp_get(conf, host, oids)
        if not vals:
            st["snmp_ok"] = False
            return False
        st["snmp_ok"] = True
        ticks = _int(vals.get(OID_UPTIME))
        st["uptime"] = ticks // 100 if ticks is not None else None

        ifaces = {}
        for name in wanted:
            idx = imap.get(name.lower())
            if not idx:
                ifaces[name] = {"oper": "missing"}
                continue
            g = lambda o: _int(vals.get(f"{o}.{idx}"))
            oper = g(OID_OPER)
            hin, hout = g(OID_HCIN), g(OID_HCOUT)
            wrap = None
            if hin is None or hout is None:
                hin, hout, wrap = g(OID_IN32), g(OID_OUT32), 2 ** 32
            in_bps = out_bps = None
            prev = self.counters.get((did, idx))
            if prev and hin is not None and hout is not None and prev[1] is not None and prev[2] is not None:
                dt = now - prev[0]
                if dt > 0:
                    din, dout = hin - prev[1], hout - prev[2]
                    if wrap:
                        din, dout = din % wrap, dout % wrap
                    in_bps = din * 8 / dt if din >= 0 else None
                    out_bps = dout * 8 / dt if dout >= 0 else None
            self.counters[(did, idx)] = (now, hin, hout)
            ifaces[name] = {"oper": OPER.get(oper, "unknown") if oper else "unknown",
                            "in_bps": in_bps, "out_bps": out_bps, "speed_mbps": g(OID_HISPEED)}
        st["ifaces"] = ifaces
        return True

    async def eval_link(self, l):
        a = self.dev_state.get(l["from"], {})
        b = self.dev_state.get(l["to"], {})
        sa, sb = a.get("status", "unknown"), b.get("status", "unknown")
        ia = a.get("ifaces", {}).get(l.get("from_if")) if l.get("from_if") else None
        ib = b.get("ifaces", {}).get(l.get("to_if")) if l.get("to_if") else None
        opers = [x["oper"] for x in (ia, ib) if x and x.get("oper") not in (None, "missing", "unknown")]

        if "down" in (sa, sb):
            status = "down"
        elif opers:
            status = "up" if all(o == "up" for o in opers) else "down"
        elif "up" in (sa, sb) and {sa, sb} <= {"up", "none"}:
            status = "up"
        else:
            status = "unknown"

        ab = ba = speed = None
        if ia and ia.get("in_bps") is not None:
            ab, ba, speed = ia.get("out_bps"), ia.get("in_bps"), ia.get("speed_mbps")
        elif ib and ib.get("in_bps") is not None:
            ab, ba, speed = ib.get("in_bps"), ib.get("out_bps"), ib.get("speed_mbps")
        util = None
        if speed and (ab is not None or ba is not None):
            util = min(1.0, max(ab or 0, ba or 0) / (speed * 1e6))

        old = self.link_state.get(l["id"], {}).get("status")
        self.link_state[l["id"]] = {"status": status, "ab_bps": ab, "ba_bps": ba,
                                    "speed_mbps": speed, "util": util,
                                    "from_oper": ia.get("oper") if ia else None,
                                    "to_oper": ib.get("oper") if ib else None}
        quiet = self.devices[l["from"]].get("quiet") or self.devices[l["to"]].get("quiet") or l.get("inferred")
        if old and {old, status} == {"up", "down"} and not quiet:
            na = self.devices[l["from"]]["name"]
            nb = self.devices[l["to"]]["name"]
            ea = f"{na} {l.get('from_if', '')}".strip()
            eb = f"{nb} {l.get('to_if', '')}".strip()
            await self.emit("link", l["id"], f"{ea} ↔ {eb}", old, status)

    async def emit(self, kind, oid, name, old, new, host=None, extra="", alert=True, record=True):
        ev = {"ts": time.time(), "kind": kind, "id": oid, "name": name, "from": old, "to": new}
        if host:
            ev["host"] = host
        if extra:
            ev["extra"] = extra
        if not record:
            return
        self.events.append(ev)
        try:
            with self.events_path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(ev, ensure_ascii=False) + "\n")
            if self.events_path.stat().st_size > 2_000_000:   # giữ file gọn
                self.events_path.write_text(
                    "".join(json.dumps(e, ensure_ascii=False) + "\n" for e in self.events), encoding="utf-8")
        except Exception as e:
            log.warning("Không ghi được events.jsonl: %s", e)
        title = self.cfg.get('title', 'Dừa Tắc')
        if kind == "new":
            text = f"🆕 [{title}] Thiết bị mới vào mạng: {name} ({host}{', ' + extra if extra else ''})"
        else:
            icon = "🔴" if new == "down" else "🟢"
            what = "Thiết bị" if kind == "device" else "Link"
            text = f"{icon} [{title}] {what} {name}{f' ({host})' if host else ''}: {old.upper()} → {new.upper()}"
        log.warning(text)
        if not self.http or not alert:
            return
        tok, chat = os.getenv("TELEGRAM_BOT_TOKEN"), os.getenv("TELEGRAM_CHAT_ID")
        hook = os.getenv("DUATAC_WEBHOOK_URL")
        try:
            if tok and chat:
                await self.http.post(f"https://api.telegram.org/bot{tok}/sendMessage",
                                     json={"chat_id": chat, "text": text})
            if hook:
                await self.http.post(hook, json={**ev, "message": text})
        except Exception as e:
            log.warning("Gửi cảnh báo lỗi: %s", e)

    async def run(self):
        self.http = httpx.AsyncClient(timeout=10)
        self.load_config()
        asyncio.create_task(self.discovery.run())
        while True:
            t0 = time.time()
            try:
                self.load_config()
                sem = asyncio.Semaphore(int(self.settings["concurrency"]))

                async def guarded(d):
                    async with sem:
                        await self.poll_device(d)

                results = await asyncio.gather(*(guarded(d) for d in list(self.devices.values())),
                                               return_exceptions=True)
                for r in results:
                    if isinstance(r, Exception):
                        log.error("Lỗi khi quét: %r", r)
                for l in self.links:
                    await self.eval_link(l)
                self.link_state = {l["id"]: self.link_state[l["id"]] for l in self.links}
                self.record_history()
                self.last_poll, self.poll_ms = time.time(), int((time.time() - t0) * 1000)
            except Exception:
                log.exception("Vòng quét lỗi")
            wait = max(1.0, float(self.settings["interval"]) - (time.time() - t0))
            try:
                await asyncio.wait_for(self.wake.wait(), wait)
            except asyncio.TimeoutError:
                pass
            self.wake.clear()

    def scan_now(self):
        self.wake.set()

    def record_history(self):
        for did, st in self.dev_state.items():
            if st["status"] == "none":
                continue
            self.hist_dev.setdefault(did, deque(maxlen=90)).append(
                st["latency"] if st["status"] == "up" else -1)
        for lid, st in self.link_state.items():
            tot = None
            if st["ab_bps"] is not None or st["ba_bps"] is not None:
                tot = round((st["ab_bps"] or 0) + (st["ba_bps"] or 0))
            self.hist_link.setdefault(lid, deque(maxlen=90)).append(tot)
        for h, keep in ((self.hist_dev, self.dev_state), (self.hist_link, self.link_state)):
            for k in list(h):
                if k not in keep:
                    h.pop(k)

    # ---------- API ----------
    def topology(self):
        devs = []
        for d in self.devices.values():
            pos = self.layout.get(d["id"]) or ({"x": d["x"], "y": d["y"]} if "x" in d and "y" in d else None)
            item = {"id": d["id"], "name": d["name"], "host": d.get("host"), "type": d["type"],
                    "group": d.get("group"), "snmp": bool(d.get("snmp")), "pos": pos, "note": d.get("note")}
            if d.get("auto"):
                item.update({k: d.get(k) for k in ("auto", "quiet", "mac", "vendor", "hostname", "sysname", "sysdescr",
                                                     "ports", "first_seen", "last_seen", "source")})
            devs.append(item)
        groups = list(self.cfg.get("groups") or []) + (self.discovery.auto_groups() if self.discovery else [])
        return {"title": self.cfg.get("title", "Dừa Tắc"), "groups": groups,
                "greeting_name": self.cfg.get("greeting_name", ""), "paths": self.paths,
                "devices": devs,
                "links": [{k: l.get(k) for k in ("id", "from", "to", "from_if", "to_if", "label", "auto", "inferred", "via")}
                          for l in self.links],
                "interval": self.settings["interval"], "config_mtime": self.cfg_mtime, "topo_version": self.topo_version}

    def snapshot(self, hist=False):
        snap = {"ts": time.time(), "last_poll": self.last_poll, "poll_ms": self.poll_ms,
                "interval": self.settings["interval"],
                "config_mtime": self.cfg_mtime, "config_error": self.config_error, "topo_version": self.topo_version,
                "discovery": self.discovery.status() if self.discovery else None,
                "devices": {k: {x: v[x] for x in ("status", "latency", "since", "uptime", "snmp_ok", "ifaces")}
                            for k, v in self.dev_state.items()},
                "links": self.link_state, "events": list(reversed(self.events))[:200]}
        if hist:
            snap["hist"] = {"devices": {k: list(v) for k, v in self.hist_dev.items()},
                            "links": {k: list(v) for k, v in self.hist_link.items()}}
        return snap

    def info(self):
        s = self.settings
        return {"interval": s["interval"], "down_after": s["down_after"], "snmp_version": s["snmp_version"],
                "config_path": str(self.config_path), "devices": len(self.devices), "links": len(self.links),
                "telegram": bool(os.getenv("TELEGRAM_BOT_TOKEN") and os.getenv("TELEGRAM_CHAT_ID")),
                "webhook": bool(os.getenv("DUATAC_WEBHOOK_URL")),
                "discovery": self.discovery.status() if self.discovery else None}

    def save_layout(self, positions):
        clean = {str(k): {"x": float(v["x"]), "y": float(v["y"])}
                 for k, v in positions.items() if k in self.devices}
        self.layout = clean
        self.layout_path.write_text(json.dumps(clean, indent=1))

    def reset_layout(self):
        self.layout = {}
        self.layout_path.unlink(missing_ok=True)

    def prometheus(self):
        esc = lambda s: str(s).replace("\\", "\\\\").replace('"', '\\"')
        out = ["# TYPE duatac_device_up gauge", "# TYPE duatac_device_latency_ms gauge",
               "# TYPE duatac_link_up gauge", "# TYPE duatac_link_bps gauge"]
        for did, st in self.dev_state.items():
            d = self.devices.get(did)
            if not d or st["status"] == "none":
                continue
            lbl = f'device="{esc(d["name"])}",group="{esc(d.get("group", ""))}",host="{esc(d.get("host", ""))}"'
            out.append(f"duatac_device_up{{{lbl}}} {1 if st['status'] == 'up' else 0}")
            if st["latency"] is not None:
                out.append(f"duatac_device_latency_ms{{{lbl}}} {st['latency']}")
        for l in self.links:
            st = self.link_state.get(l["id"])
            if not st:
                continue
            lbl = f'link="{esc(l["id"])}",a="{esc(self.devices[l["from"]]["name"])}",b="{esc(self.devices[l["to"]]["name"])}"'
            out.append(f"duatac_link_up{{{lbl}}} {1 if st['status'] == 'up' else 0}")
            for dirn, key in (("a_to_b", "ab_bps"), ("b_to_a", "ba_bps")):
                if st[key] is not None:
                    out.append(f'duatac_link_bps{{{lbl},dir="{dirn}"}} {st[key]:.0f}')
        return "\n".join(out) + "\n"
