"""Dừa Tắc - tự phát hiện thiết bị trong LAN và tự suy ra link.

Nguồn dữ liệu (dùng được cái nào thì dùng):
  1. Ping quét toàn subnet
  2. Bảng ARP của máy chạy (khi container chạy network_mode: host)
  3. Bảng ARP của router/L3 switch qua SNMP (ipNetToMediaPhysAddress)
  4. Reverse DNS, quét vài cổng TCP, SNMP sysName/sysDescr/sysObjectID/sysServices
  5. Link: LLDP-MIB, CISCO-CDP-MIB, bảng MAC của switch (BRIDGE-MIB / Q-BRIDGE-MIB)
  6. Không có gì ở trên -> nối hình sao về gateway của subnet
"""
import asyncio
import ipaddress
import json
import logging
import re
import socket
import time
from pathlib import Path

from .poller import ping, snmp_get, snmp_walk, tcp_check

log = logging.getLogger("duatac.discovery")

SYS_DESCR, SYS_OID, SYS_NAME, SYS_SERVICES = ("1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.2.0",
                                              "1.3.6.1.2.1.1.5.0", "1.3.6.1.2.1.1.7.0")
IF_NAME = "1.3.6.1.2.1.31.1.1.1.1"
IF_DESCR = "1.3.6.1.2.1.2.2.1.2"
IP_NET_TO_MEDIA = "1.3.6.1.2.1.4.22.1.2"
LLDP_REM_CHASSIS = "1.0.8802.1.1.2.1.4.1.1.5"
LLDP_REM_PORT_ID = "1.0.8802.1.1.2.1.4.1.1.7"
LLDP_REM_PORT_DESC = "1.0.8802.1.1.2.1.4.1.1.8"
LLDP_REM_SYSNAME = "1.0.8802.1.1.2.1.4.1.1.9"
LLDP_REM_MANADDR = "1.0.8802.1.1.2.1.4.2.1.3"
LLDP_LOC_PORT_ID = "1.0.8802.1.1.2.1.3.7.1.3"
LLDP_LOC_PORT_DESC = "1.0.8802.1.1.2.1.3.7.1.4"
CDP_ADDR = "1.3.6.1.4.1.9.9.23.1.2.1.1.4"
CDP_DEVID = "1.3.6.1.4.1.9.9.23.1.2.1.1.6"
CDP_PORT = "1.3.6.1.4.1.9.9.23.1.2.1.1.7"
BRIDGE_PORT_IF = "1.3.6.1.2.1.17.1.4.1.2"
FDB_Q = "1.3.6.1.2.1.17.7.1.2.2.1.2"
FDB_D = "1.3.6.1.2.1.17.4.3.1.2"

DEFAULT_PORTS = [22, 23, 53, 80, 443, 445, 554, 631, 3389, 5000, 5001, 8006, 8080, 8123, 9100, 32400, 62078]

# Mã doanh nghiệp (sysObjectID 1.3.6.1.4.1.<n>) -> (hãng, loại)
ENTERPRISE = {
    9: ("Cisco", None), 30065: ("Arista", "switch"), 14988: ("MikroTik", "router"),
    12356: ("Fortinet", "firewall"), 6574: ("Synology", "nas"), 11: ("HP", "switch"),
    25506: ("HPE/H3C", "switch"), 47196: ("HPE Aruba", "switch"), 14823: ("Aruba", "wlc"),
    11863: ("TP-Link", "router"), 41112: ("Ubiquiti", "ap"), 39165: ("Hikvision", "camera"),
    8072: ("Net-SNMP (Linux)", "server"), 311: ("Microsoft", "server"), 2636: ("Juniper", "router"),
    4526: ("Netgear", "switch"), 171: ("D-Link", "switch"), 2011: ("Huawei", "switch"),
    24681: ("QNAP", "nas"), 10002: ("Ubiquiti", "ap"), 50536: ("Hikvision", "camera"),
}
# OUI phổ biến dùng khi chưa có file manuf của Wireshark
OUI_FALLBACK = {
    "001132": "Synology", "000C29": "VMware", "005056": "VMware", "B827EB": "Raspberry Pi",
    "DCA632": "Raspberry Pi", "4C5E0C": "MikroTik", "00090F": "Fortinet", "001C73": "Arista",
    "525400": "QEMU/KVM", "00155D": "Microsoft Hyper-V", "080027": "VirtualBox",
}


def norm_mac(v):
    pairs = re.findall(r"[0-9A-Fa-f]{1,2}", v or "")
    if len(pairs) != 6:
        return None
    mac = ":".join(p.zfill(2).upper() for p in pairs)
    return None if mac in ("00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF") else mac


def hex_to_ip(v):
    b = re.findall(r"[0-9A-Fa-f]{2}", v or "")
    return ".".join(str(int(x, 16)) for x in b) if len(b) == 4 else None


def load_manuf():
    for p in (Path("/app/manuf"), Path(__file__).parent / "manuf"):
        if not p.exists():
            continue
        table = {}
        for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
            if not line or line.startswith("#"):
                continue
            parts = line.split("\t")
            if len(parts) < 2 or "/" in parts[0]:
                continue
            key = parts[0].replace(":", "").replace("-", "").upper()
            if len(key) == 6:
                table[key] = (parts[2] if len(parts) > 2 and parts[2] else parts[1]).strip()
        log.info("Đã nạp %d mã OUI", len(table))
        return table
    return {}


class Discovery:
    def __init__(self, monitor):
        self.m = monitor
        self.path = monitor.data_dir / "discovered.json"
        self.inv, self.links = {}, []
        self.ifnames = {}             # ip -> {ifIndex: name}
        self.manuf = load_manuf()
        self.last_scan, self.scan_ms, self.scanning, self.error = 0, 0, False, None
        self.seeded = False           # lần quét đầu chỉ ghi nhận, không báo "thiết bị mới"
        self.wake = asyncio.Event()
        try:
            data = json.loads(self.path.read_text())
            self.inv, self.links = data.get("hosts", {}), data.get("links", [])
            self.seeded = bool(self.inv)
        except Exception:
            pass

    # ---------- cấu hình ----------
    @property
    def cfg(self):
        c = self.m.cfg.get("discovery") or {}
        return c if c.get("enabled", True) else {}

    def subnets(self):
        out = []
        for s in self.cfg.get("subnets") or []:
            s = {"cidr": s} if isinstance(s, str) else dict(s)
            try:
                s["net"] = ipaddress.ip_network(s["cidr"], strict=False)
            except Exception:
                continue
            s.setdefault("group", "net-" + str(s["net"]).replace(".", "-").replace("/", "-"))
            s.setdefault("name", f"Mạng {s['net']}")
            out.append(s)
        return out

    def group_for(self, ip):
        try:
            a = ipaddress.ip_address(ip)
        except Exception:
            return None
        for s in self.subnets():
            if a in s["net"]:
                return s["group"]
        return None

    def auto_groups(self):
        known = {g.get("id") for g in self.m.cfg.get("groups") or []}
        return [{"id": s["group"], "name": s["name"], "color": s.get("color", "#94a3b8")}
                for s in self.subnets() if s["group"] not in known]

    def communities(self):
        c = list(self.cfg.get("communities") or [])
        base = self.m.settings.get("snmp_community")
        return [x for x in dict.fromkeys(c + ([base] if base else []))]

    def vendor(self, mac):
        if not mac:
            return ""
        key = mac.replace(":", "")[:6]
        v = self.manuf.get(key) or OUI_FALLBACK.get(key)
        if v:
            return v
        return "MAC ngẫu nhiên (thường là điện thoại)" if int(key[1], 16) & 2 else ""

    # ---------- vòng chạy ----------
    async def run(self):
        await asyncio.sleep(3)
        while True:
            if self.cfg.get("subnets"):
                try:
                    await self.scan()
                except Exception as e:
                    self.error = str(e)
                    log.exception("Quét mạng lỗi")
                finally:
                    self.scanning = False
            wait = max(60, int(self.cfg.get("interval", 300)))
            try:
                await asyncio.wait_for(self.wake.wait(), wait)
            except asyncio.TimeoutError:
                pass
            self.wake.clear()

    def scan_now(self):
        self.wake.set()

    async def scan(self):
        t0, self.scanning, self.error = time.time(), True, None
        cfg = self.cfg
        subnets = self.subnets()
        max_hosts = int(cfg.get("max_hosts", 1024))
        targets = []
        for s in subnets:
            targets += [str(h) for h in s["net"].hosts()]
        if len(targets) > max_hosts:
            self.error = f"Quá nhiều địa chỉ ({len(targets)}), chỉ quét {max_hosts} địa chỉ đầu"
            targets = targets[:max_hosts]
        cfg_hosts = {d.get("host"): d["id"] for d in self.m.cfg_devices.values() if d.get("host")}

        # 1. ping sweep
        sem = asyncio.Semaphore(int(cfg.get("concurrency", 64)))
        alive = {}

        async def probe(ip):
            async with sem:
                lat = await ping(ip, 1)
                if lat is not None:
                    alive[ip] = lat
        await asyncio.gather(*(probe(ip) for ip in targets))

        # 2. ARP của máy chạy + gateway
        arp = self.local_arp()
        gws = self.local_gateways()

        # 3. SNMP: nhận diện thiết bị infra (cấu hình sẵn + đã/vừa phát hiện)
        now = time.time()
        seen = set(alive) | {ip for ip in arp if any(ipaddress.ip_address(ip) in s["net"] for s in subnets)}
        snmp_hosts = {}
        for ip in seen | set(cfg_hosts):
            if ip in cfg_hosts:
                d = self.m.cfg_devices[cfg_hosts[ip]]
                conf = self.m.snmp_conf(d)
                if conf:
                    snmp_hosts[ip] = conf
            elif ip in alive:
                h = self.inv.get(ip, {})
                if h.get("snmp_comm") or not h.get("snmp_tried") or now - h.get("snmp_tried", 0) > 6 * 3600:
                    snmp_hosts[ip] = None   # cần thử community
        info = {}

        async def ident(ip, conf):
            async with sem:
                info[ip] = await self.fingerprint(ip, conf)
        await asyncio.gather(*(ident(ip, c) for ip, c in snmp_hosts.items()))

        # 4. ARP của router qua SNMP
        for ip, fi in info.items():
            if fi and fi.get("conf"):
                for rip, mac in (await self.snmp_arp(ip, fi["conf"])).items():
                    arp.setdefault(rip, mac)

        # 5. cập nhật kho thiết bị
        new_hosts = []
        for ip in sorted(seen | {i for i in arp if self.group_for(i)}, key=lambda x: tuple(int(p) for p in x.split("."))):
            if ip in cfg_hosts or not self.group_for(ip):
                continue
            h = self.inv.get(ip)
            if h is None:
                if ip not in alive:
                    continue          # chỉ có trong ARP, chưa từng trả lời -> bỏ qua
                h = self.inv[ip] = {"ip": ip, "first_seen": now}
                new_hosts.append(ip)
            if ip in alive:
                h["last_seen"] = now
            if arp.get(ip):
                h["mac"] = arp[ip]
                h["vendor"] = self.vendor(arp[ip])
            fi = info.get(ip)
            if ip in snmp_hosts:
                h["snmp_tried"] = now
            if fi:
                h.update({k: v for k, v in fi.items() if k != "conf"})
                h["snmp_comm"] = fi["conf"]["community"]
            if ip in alive and (not h.get("probed") or now - h["probed"] > 6 * 3600):
                await self.enrich(h)
            h["gateway"] = ip in gws
            h["type"] = self.classify(h)
        # LLDP/CDP có thể chỉ ra thiết bị ở subnet khác
        links, extra = await self.neighbor_links(info, cfg_hosts)
        for ip, meta in extra.items():
            if ip in cfg_hosts or ip in self.inv:
                continue
            self.inv[ip] = {"ip": ip, "first_seen": now, "last_seen": now, "sysname": meta.get("sysname"),
                            "source": "lldp", "group_hint": meta.get("group")}
            self.inv[ip]["type"] = self.classify(self.inv[ip])
            new_hosts.append(ip)

        # 6. quên thiết bị lâu không thấy
        forget = float(cfg.get("forget_after_days", 7)) * 86400
        for ip in list(self.inv):
            if now - self.inv[ip].get("last_seen", now) > forget:
                self.inv.pop(ip)

        # 7. gắn máy trạm vào cổng switch (FDB) hoặc về gateway
        links += await self.fdb_links(info, arp, links, cfg_hosts)
        links += self.star_links(links, cfg_hosts, gws)
        self.links = links

        self.last_scan, self.scan_ms = time.time(), int((time.time() - t0) * 1000)
        self.save()
        self.m.rebuild()
        if self.seeded:
            for ip in new_hosts:
                h = self.inv.get(ip, {})
                did = self.m.auto_id(ip)
                await self.m.emit("new", did, self.m.devices.get(did, {}).get("name", ip), "absent", "new", ip,
                                  extra=h.get("vendor") or h.get("sysname") or "", alert=cfg.get("alert_new", True))
        self.seeded = True
        log.info("Quét mạng xong: %d thiết bị đang trả lời, %d trong kho, %d link, %d mới (%d ms)",
                 len(alive), len(self.inv), len(links), len(new_hosts), self.scan_ms)

    # ---------- nguồn dữ liệu ----------
    def local_arp(self):
        out = {}
        try:
            for line in Path("/proc/net/arp").read_text().splitlines()[1:]:
                p = line.split()
                if len(p) >= 4 and p[2] != "0x0":
                    mac = norm_mac(p[3])
                    if mac:
                        out[p[0]] = mac
        except Exception:
            pass
        return out

    def local_gateways(self):
        gws = set()
        try:
            for line in Path("/proc/net/route").read_text().splitlines()[1:]:
                p = line.split()
                if len(p) > 2 and p[1] == "00000000":
                    gws.add(socket.inet_ntoa(bytes.fromhex(p[2])[::-1]))
        except Exception:
            pass
        for s in self.subnets():
            if s.get("gateway"):
                gws.add(s["gateway"])
        return gws

    async def fingerprint(self, ip, conf):
        tries = [conf] if conf else [{"community": c, "version": "2c", "timeout": 1} for c in self.communities()]
        for c in tries:
            vals = await snmp_get(c, ip, [SYS_DESCR, SYS_OID, SYS_NAME, SYS_SERVICES])
            if vals and (vals.get(SYS_OID) or vals.get(SYS_NAME)):
                oid = vals.get(SYS_OID, "").lstrip(".")
                ent = None
                if oid.startswith("1.3.6.1.4.1."):
                    try:
                        ent = int(oid.split(".")[6])
                    except (IndexError, ValueError):
                        pass
                try:
                    svc = int(vals.get(SYS_SERVICES) or 0)
                except ValueError:
                    svc = 0
                return {"conf": c, "sysname": vals.get(SYS_NAME, "").strip(),
                        "sysdescr": vals.get(SYS_DESCR, "")[:300], "enterprise": ent, "services": svc}
        return None

    async def snmp_arp(self, ip, conf):
        rows = await snmp_walk(conf, ip, IP_NET_TO_MEDIA, hexout=True)
        out = {}
        for idx, v in rows.items():
            p = idx.split(".")
            mac = norm_mac(v)
            if len(p) >= 5 and mac:
                out[".".join(p[-4:])] = mac
        return out

    async def ifname_map(self, ip, conf):
        if ip not in self.ifnames:
            rows = await snmp_walk(conf, ip, IF_NAME) or await snmp_walk(conf, ip, IF_DESCR)
            self.ifnames[ip] = rows
        return self.ifnames[ip]

    async def enrich(self, h):
        ip = h["ip"]
        h["probed"] = time.time()
        loop = asyncio.get_running_loop()
        try:
            name = await asyncio.wait_for(loop.run_in_executor(None, socket.gethostbyaddr, ip), 2)
            h["hostname"] = name[0]
        except Exception:
            pass
        ports = self.cfg.get("ports") or DEFAULT_PORTS
        res = await asyncio.gather(*(tcp_check(ip, p, 0.6) for p in ports))
        h["ports"] = [p for p, r in zip(ports, res) if r is not None]

    def classify(self, h):
        ent = h.get("enterprise")
        descr = (h.get("sysdescr") or "").lower()
        svc = h.get("services") or 0
        ports = set(h.get("ports") or [])
        vendor = (h.get("vendor") or "").lower()
        if ent in ENTERPRISE:
            name, kind = ENTERPRISE[ent]
            h["vendor"] = h.get("vendor") or name
            if ent == 9:
                if "adaptive security" in descr or "asa" in descr.split():
                    return "firewall"
                return "router" if (svc & 4 and not svc & 2) else "switch"
            if kind == "wlc" and "controller" not in descr and "mobility" not in descr:
                return "ap"
            if kind:
                return kind
        if "fortigate" in descr or "fortinet" in vendor:
            return "firewall"
        if "routeros" in descr or "mikrotik" in vendor:
            return "router"
        if svc & 4 and not svc & 2:
            return "router"
        if svc & 2:
            return "switch"
        if h.get("gateway"):
            return "router"
        if 554 in ports or "hikvision" in vendor or "dahua" in vendor:
            return "camera"
        if 9100 in ports or 631 in ports:
            return "printer"
        if 5000 in ports or 5001 in ports or "synology" in vendor or "qnap" in vendor:
            return "nas"
        if 8006 in ports or 8123 in ports or 32400 in ports or "raspberry" in vendor:
            return "server"
        if 62078 in ports or "ngẫu nhiên" in vendor or "apple" in vendor or "samsung" in vendor:
            return "phone"
        if 3389 in ports or 445 in ports:
            return "pc"
        if 22 in ports or "vmware" in vendor or "linux" in descr:
            return "server"
        return "other"

    # ---------- link ----------
    def _who(self, ip=None, name=None, mac=None):
        """Tìm id thiết bị (cấu hình hoặc tự phát hiện) theo IP / sysName / MAC."""
        cfg_hosts = {d.get("host"): d["id"] for d in self.m.cfg_devices.values() if d.get("host")}
        if ip:
            if ip in cfg_hosts:
                return cfg_hosts[ip]
            if ip in self.inv:
                return self.m.auto_id(ip)
        if name:
            short = name.lower().split(".")[0]
            for d in self.m.cfg_devices.values():
                if d["name"].lower().split(".")[0] == short or d["id"].lower() == short:
                    return d["id"]
            for i, h in self.inv.items():
                if (h.get("sysname") or "").lower().split(".")[0] == short:
                    return self.m.auto_id(i)
        if mac:
            for i, h in self.inv.items():
                if h.get("mac") == mac:
                    return self.m.auto_id(i)
        return None

    def _id_of_ip(self, ip, cfg_hosts):
        return cfg_hosts.get(ip) or self.m.auto_id(ip)

    async def neighbor_links(self, info, cfg_hosts):
        links, extra = [], {}
        for ip, fi in info.items():
            if not fi or not fi.get("conf"):
                continue
            conf, me = fi["conf"], self._id_of_ip(ip, cfg_hosts)
            names = await self.ifname_map(ip, conf)
            # LLDP
            sysn = await snmp_walk(conf, ip, LLDP_REM_SYSNAME)
            if sysn:
                pid = await snmp_walk(conf, ip, LLDP_REM_PORT_ID)
                pdesc = await snmp_walk(conf, ip, LLDP_REM_PORT_DESC)
                chassis = await snmp_walk(conf, ip, LLDP_REM_CHASSIS, hexout=True)
                manaddr = await snmp_walk(conf, ip, LLDP_REM_MANADDR)
                locid = await snmp_walk(conf, ip, LLDP_LOC_PORT_ID)
                locdesc = await snmp_walk(conf, ip, LLDP_LOC_PORT_DESC)
                addr = {}
                for idx in manaddr:
                    p = idx.split(".")
                    # timeMark.localPort.remIndex.addrSubtype(1=ipv4).len(4).a.b.c.d
                    if len(p) >= 9 and p[3] == "1" and p[4] == "4":
                        addr[".".join(p[:3])] = ".".join(p[5:9])
                for idx, rname in sysn.items():
                    p = idx.split(".")
                    if len(p) < 3:
                        continue
                    lport = p[1]
                    rip = addr.get(".".join(p[:3]))
                    other = self._who(ip=rip, name=rname, mac=norm_mac(chassis.get(idx)))
                    if not other and rip:
                        other = self._id_of_ip(rip, cfg_hosts)
                        extra[rip] = {"sysname": rname, "group": self.group_for(rip) or self._group_of(me)}
                    if not other or other == me:
                        continue
                    my_if = names.get(lport) or locid.get(lport) or locdesc.get(lport)
                    their_if = pid.get(idx) if pid.get(idx) and not norm_mac(pid.get(idx)) else pdesc.get(idx)
                    links.append({"from": me, "from_if": my_if, "to": other, "to_if": their_if, "via": "LLDP"})
            # CDP
            devs = await snmp_walk(conf, ip, CDP_DEVID)
            if devs:
                ports = await snmp_walk(conf, ip, CDP_PORT)
                addrs = await snmp_walk(conf, ip, CDP_ADDR, hexout=True)
                for idx, rname in devs.items():
                    ifidx = idx.split(".")[0]
                    rip = hex_to_ip(addrs.get(idx))
                    other = self._who(ip=rip, name=rname)
                    if not other and rip:
                        other = self._id_of_ip(rip, cfg_hosts)
                        extra[rip] = {"sysname": rname, "group": self.group_for(rip) or self._group_of(me)}
                    if not other or other == me:
                        continue
                    links.append({"from": me, "from_if": names.get(ifidx), "to": other,
                                  "to_if": ports.get(idx), "via": "CDP"})
        return self._dedupe(links), extra

    def _group_of(self, did):
        d = self.m.cfg_devices.get(did)
        return d.get("group") if d else None

    async def fdb_links(self, info, arp, nlinks, cfg_hosts):
        """Gắn máy trạm vào cổng switch nơi MAC của nó được học (cổng ít MAC nhất, không phải cổng uplink)."""
        uplinks = {(l["from"], (l.get("from_if") or "").lower()) for l in nlinks} | \
                  {(l["to"], (l.get("to_if") or "").lower()) for l in nlinks}
        seen = {}                      # mac -> [(dev, ifname)]
        count = {}                     # (dev, ifname) -> số MAC
        for ip, fi in info.items():
            if not fi or not fi.get("conf") or not (fi.get("services", 0) & 2):
                continue
            conf, me = fi["conf"], self._id_of_ip(ip, cfg_hosts)
            names = await self.ifname_map(ip, conf)
            bp = await snmp_walk(conf, ip, BRIDGE_PORT_IF)
            rows = await snmp_walk(conf, ip, FDB_Q)
            macs = {}
            for idx, port in rows.items():
                p = idx.split(".")
                if len(p) >= 7:
                    macs[":".join(f"{int(x):02X}" for x in p[-6:])] = port
            if not macs:
                for idx, port in (await snmp_walk(conf, ip, FDB_D)).items():
                    p = idx.split(".")
                    if len(p) == 6:
                        macs[":".join(f"{int(x):02X}" for x in p)] = port
            for mac, port in macs.items():
                ifn = names.get(bp.get(port, port))
                if not ifn or (me, ifn.lower()) in uplinks:
                    continue
                seen.setdefault(mac, []).append((me, ifn))
                count[(me, ifn)] = count.get((me, ifn), 0) + 1
        links = []
        infra = {self._id_of_ip(i, cfg_hosts) for i, fi in info.items() if fi and fi.get("conf")}
        for ip, h in self.inv.items():
            did = self.m.auto_id(ip)
            mac = h.get("mac") or arp.get(ip)
            if did in infra or not mac or mac not in seen:
                continue
            dev, ifn = min(seen[mac], key=lambda x: count[x])
            if count[(dev, ifn)] <= int(self.cfg.get("edge_max_macs", 12)):
                links.append({"from": dev, "from_if": ifn, "to": did, "via": "FDB"})
        return links

    def star_links(self, links, cfg_hosts, gws):
        """Thiết bị chưa có link nào -> nối tạm về gateway của subnet (nét chấm)."""
        linked = {l["from"] for l in links} | {l["to"] for l in links}
        cfg_linked = {l["from"] for l in self.m.cfg_links} | {l["to"] for l in self.m.cfg_links}
        out = []
        for s in self.subnets():
            gw = s.get("gateway") or next((g for g in gws if ipaddress.ip_address(g) in s["net"]), None)
            if not gw:
                first = str(next(s["net"].hosts()))
                gw = first if first in self.inv or first in cfg_hosts else None
            if not gw:
                continue
            gid = self._id_of_ip(gw, cfg_hosts)
            for ip in self.inv:
                did = self.m.auto_id(ip)
                if ip == gw or did in linked or did in cfg_linked or ipaddress.ip_address(ip) not in s["net"]:
                    continue
                out.append({"from": gid, "to": did, "via": "gateway", "inferred": True})
        return out

    @staticmethod
    def _dedupe(links):
        out, keys = [], set()
        for l in links:
            k1 = (l["from"], (l.get("from_if") or "").lower(), l["to"], (l.get("to_if") or "").lower())
            k2 = (k1[2], k1[3], k1[0], k1[1])
            loose = frozenset((l["from"], l["to"]))
            if k1 in keys or k2 in keys:
                continue
            # cùng cặp, một bên thiếu tên cổng -> coi là trùng
            if any(frozenset((o["from"], o["to"])) == loose and (not l.get("from_if") or not o.get("from_if")) for o in out):
                continue
            keys.add(k1)
            out.append(l)
        return out

    def save(self):
        try:
            self.path.write_text(json.dumps({"hosts": self.inv, "links": self.links}, ensure_ascii=False, indent=1))
        except Exception as e:
            log.warning("Không lưu được discovered.json: %s", e)

    def status(self):
        return {"enabled": bool(self.cfg.get("subnets")),
                "subnets": [str(s["net"]) for s in self.subnets()],
                "last_scan": self.last_scan, "scan_ms": self.scan_ms, "scanning": self.scanning,
                "interval": int(self.cfg.get("interval", 300)), "hosts": len(self.inv),
                "links": len(self.links), "error": self.error, "oui": len(self.manuf)}
