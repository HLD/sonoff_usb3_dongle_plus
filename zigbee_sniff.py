#!/usr/bin/env python3
"""Passive IEEE 802.15.4 / Zigbee sniffer service for the ZBDongle-P (CC2652P running our
Contiki-NG sensniff build, see firmware/zbdp-sniffer).

    python3 zigbee_sniff.py [--port /dev/ttyUSB0] [--dir ~/scanner/zigbee]
                            [--channels 11-26] [--dwell 10] [--active-dwell 60] [--fixed CH]

Hops the 2.4 GHz 802.15.4 channels, dwelling longer on channels that have had traffic in the
last hour. Payloads stay encrypted; only the clear-text MAC and Zigbee NWK headers are decoded.

Writes:  <dir>/pcap/YYYY-MM-DD_HH.pcap    every frame, Wireshark-ready (LINKTYPE_IEEE802_15_4_TAP:
                                           carries channel, RSSI and LQI per packet)
         <dir>/frames/YYYY-MM-DD.jsonl    one line of header metadata per frame (training data)
         <dir>/dwell/YYYY-MM-DD.jsonl     one line per channel visit: when, how long, frames heard
         <dir>/findings/YYYY-MM-DD.jsonl  what zigbee_model.py's Scorer flagged (if it is installed)
         /dev/shm/scanner/zigbee.json     live status for web.py and the OLED
"""
import argparse, collections, json, os, struct, time

import serial

try:                                    # optional: anomaly scoring (zigbee_model.py, same folder)
    import zigbee_model
except ImportError:
    zigbee_model = None

STATUS_DIR = "/dev/shm/scanner"
PORT_GLOB = "/dev/serial/by-id/usb-ITead_Sonoff_Zigbee_3.0_USB_Dongle_Plus_*-if00-port0"


def find_port():
    """The ZBDongle-P's stable by-id path (its USB serial number varies per dongle)."""
    import glob
    hits = sorted(glob.glob(PORT_GLOB))
    return hits[0] if hits else "/dev/ttyUSB0"
BAUD = 460800
MAGIC = bytes((0xC1, 0x1F, 0xFE, 0x72))
PROTO = 2
CMD_FRAME, CMD_CHANNEL, CMD_ERR = 0x00, 0x01, 0x7F
CMD_GET_CHANNEL, CMD_SET_CHANNEL = 0x81, 0x84
LINKTYPE_IEEE802_15_4_TAP = 283
FTYPES = {0: "beacon", 1: "data", 2: "ack", 3: "cmd"}
MAC_CMDS = {1: "assoc_req", 2: "assoc_resp", 3: "disassoc", 4: "data_req", 5: "pan_conflict",
            6: "orphan", 7: "beacon_req", 8: "coord_realign", 9: "gts_req"}
NWK_CMDS = {1: "route_req", 2: "route_reply", 3: "nwk_status", 4: "leave", 5: "route_record",
            6: "rejoin_req", 7: "rejoin_resp", 8: "link_status", 9: "nwk_report", 10: "nwk_update",
            11: "ed_timeout_req", 12: "ed_timeout_resp"}
PCAP_KEEP_DAYS = 14
FRAMES_KEEP_DAYS = 180


def eui64(b):
    """Little-endian 8 bytes on air -> 'aa:bb:...' as Wireshark prints it."""
    return ":".join("%02x" % x for x in reversed(b))


def parse_frame(psdu):
    """Decode the clear-text 802.15.4 MAC header and, for Zigbee data frames, the NWK header
    (including the NWK auxiliary security header's frame counter and source EUI-64).
    Returns a dict; never raises on truncated or odd frames (sets 'trunc')."""
    r = {"len": len(psdu)}
    try:
        fc = psdu[0] | psdu[1] << 8
        ft = fc & 7
        r.update(ftype=FTYPES.get(ft, str(ft)), sec=bool(fc & 8), fp=bool(fc & 0x10), ar=bool(fc & 0x20),
                 panc=bool(fc & 0x40), ver=(fc >> 12) & 3)
        dam, sam = (fc >> 10) & 3, (fc >> 14) & 3
        o = 2
        if not (r["ver"] == 2 and fc & 0x100):        # sequence number not suppressed
            r["seq"] = psdu[o]
            o += 1
        dpan = None
        if dam:
            dpan = psdu[o] | psdu[o + 1] << 8
            r["dpan"] = "%04x" % dpan
            o += 2
            if dam == 2:
                r["dst"] = "%04x" % (psdu[o] | psdu[o + 1] << 8)
                o += 2
            else:
                r["dst"] = eui64(psdu[o:o + 8])
                o += 8
        if sam:
            if r["panc"] and dpan is not None:
                r["span"] = r["dpan"]
            else:
                r["span"] = "%04x" % (psdu[o] | psdu[o + 1] << 8)
                o += 2
            if sam == 2:
                r["src"] = "%04x" % (psdu[o] | psdu[o + 1] << 8)
                o += 2
            else:
                r["src"] = eui64(psdu[o:o + 8])
                o += 8
        if o > len(psdu):
            raise IndexError
        if r["ver"] >= 1:
            # Zigbee uses 2003 framing (version 0) and never MAC security. 2006+ framing with MAC
            # security or a 6LoWPAN dispatch is how Thread (and so Matter) looks on the air.
            pay = psdu[o:]
            if ft == 1 and (r["sec"] or (pay and (pay[0] & 0xE0 == 0x60 or pay[0] in (0x41, 0x42)))):
                r["proto"] = "6lowpan"
            return r
        if r["sec"]:                                   # MAC-layer security: not Zigbee
            return r
        body = psdu[o:]
        if ft == 0 and len(body) >= 4:                 # beacon
            sf = body[0] | body[1] << 8
            r["assoc_permit"] = bool(sf & 0x8000)
            r["pan_coord"] = bool(sf & 0x4000)
            gts = body[2]
            p = 3 + (1 + 3 * (gts & 7) if gts & 7 else 0)
            pend = body[p]
            p += 1 + 2 * (pend & 7) + 8 * ((pend >> 4) & 7)
            bp = body[p:]
            if len(bp) >= 11 and bp[0] == 0:          # Zigbee beacon payload
                r["zb_stack_profile"] = bp[1] & 0xF
                r["zb_proto_ver"] = bp[1] >> 4
                r["zb_router_cap"] = bool(bp[2] & 0x04)
                r["zb_depth"] = (bp[2] >> 3) & 0xF
                r["zb_ed_cap"] = bool(bp[2] & 0x80)
                r["epid"] = eui64(bp[3:11])
                r["proto"] = "zigbee"
        elif ft == 3 and body:                         # MAC command
            r["mac_cmd"] = MAC_CMDS.get(body[0], body[0])
        elif ft == 1 and len(body) >= 8:               # data: Zigbee NWK header
            nfc = body[0] | body[1] << 8
            nt = nfc & 3
            r["proto"] = "zigbee"
            r.update(nwk_type={0: "data", 1: "cmd", 3: "interpan"}.get(nt, nt), nwk_ver=(nfc >> 2) & 0xF)
            if nt == 3:
                return r
            r.update(nwk_disc=(nfc >> 6) & 3, nwk_mcast=bool(nfc & 0x100), nwk_sec=bool(nfc & 0x200),
                     nwk_srcroute=bool(nfc & 0x400))
            r["nwk_dst"] = "%04x" % (body[2] | body[3] << 8)
            r["nwk_src"] = "%04x" % (body[4] | body[5] << 8)
            r["radius"], r["nwk_seq"] = body[6], body[7]
            p = 8
            if nfc & 0x800:
                r["nwk_dst64"] = eui64(body[p:p + 8])
                p += 8
            if nfc & 0x1000:
                r["nwk_src64"] = eui64(body[p:p + 8])
                p += 8
            if nfc & 0x100:
                p += 1
            if nfc & 0x400:
                n = body[p]
                p += 2 + 2 * n
            if r["nwk_sec"] and len(body) >= p + 5:
                sc = body[p]
                r["key_id"] = (sc >> 3) & 3            # 1 = network key
                r["frame_ctr"] = struct.unpack_from("<I", body, p + 1)[0]
                q = p + 5
                if sc & 0x20:                          # extended nonce: source EUI-64
                    r["sec_src64"] = eui64(body[q:q + 8])
                    q += 8
                if r["key_id"] == 1:
                    r["key_seq"] = body[q]
                    q += 1
                r["enc_len"] = max(0, len(body) - q - 4)  # minus the 4-byte MIC
            elif nt == 1 and not r["nwk_sec"] and len(body) > p:
                r["nwk_cmd"] = NWK_CMDS.get(body[p], body[p])
    except (IndexError, struct.error):
        r["trunc"] = True
    return r


class DailyLog:
    """Append JSON lines to <folder>/YYYY-MM-DD.jsonl."""

    def __init__(self, folder):
        self.folder, self.f, self.name = folder, None, None
        os.makedirs(folder, exist_ok=True)

    def write(self, t, obj):
        name = time.strftime("%Y-%m-%d", time.localtime(t)) + ".jsonl"
        if name != self.name:
            if self.f:
                self.f.close()
            self.f, self.name = open(os.path.join(self.folder, name), "a"), name
        self.f.write(json.dumps(obj, separators=(",", ":")) + "\n")
        self.f.flush()


class Pcap:
    """Hourly-rotating pcap with the 802.15.4 TAP header (channel, RSSI, LQI, no FCS)."""

    def __init__(self, folder):
        self.folder, self.name, self.f = folder, None, None
        os.makedirs(folder, exist_ok=True)

    def write(self, t, psdu, ch, rssi, lqi):
        name = time.strftime("%Y-%m-%d_%H", time.localtime(t)) + ".pcap"
        if name != self.name:
            if self.f:
                self.f.close()
            path = os.path.join(self.folder, name)
            new = not os.path.exists(path)
            self.f, self.name = open(path, "ab"), name
            if new:
                self.f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, LINKTYPE_IEEE802_15_4_TAP))
        tlv = (struct.pack("<HHB3x", 0, 1, 0)                 # FCS type: none
               + struct.pack("<HHf", 1, 4, float(rssi))       # RSS, dBm
               + struct.pack("<HHHBx", 3, 3, ch, 0)           # channel assignment: channel, page 0
               + struct.pack("<HHB3x", 10, 1, lqi))           # LQI
        hdr = struct.pack("<BBH", 0, 0, 4 + len(tlv)) + tlv
        pkt = hdr + psdu
        sec = int(t)
        self.f.write(struct.pack("<IIII", sec, int((t - sec) * 1e6), len(pkt), len(pkt)) + pkt)
        self.f.flush()


class Sniffer:
    def __init__(self, port):
        self.port, self.s, self.buf = port, None, bytearray()

    def open(self):
        if self.s:
            try:
                self.s.close()
            except Exception:
                pass
        s = serial.Serial()
        s.port, s.baudrate, s.timeout = self.port, BAUD, 0.2
        s.dtr = s.rts = False                  # both released = run (Sonoff DTR/RTS gate)
        s.open()                               # opening the port resets the CC2652P
        time.sleep(1.8)                        # boot + Contiki text banner
        s.reset_input_buffer()
        self.s, self.buf = s, bytearray()

    def send(self, cmd, data=b""):
        msg = MAGIC + bytes((PROTO, cmd))
        if data:
            msg += struct.pack(">H", len(data)) + data
        self.s.write(msg)
        self.s.flush()

    def records(self):
        """Parse whatever is buffered/readable now; yields (cmd, payload)."""
        self.buf += self.s.read(4096)
        while True:
            i = self.buf.find(MAGIC)
            if i < 0:
                del self.buf[:-3]
                return
            if len(self.buf) < i + 8:
                del self.buf[:i]
                return
            cmd = self.buf[i + 5]
            n = struct.unpack(">H", self.buf[i + 6:i + 8])[0]
            if n > 300:                        # not a real header: skip this magic
                del self.buf[:i + 1]
                continue
            if len(self.buf) < i + 8 + n:
                del self.buf[:i]
                return
            rec = bytes(self.buf[i + 8:i + 8 + n])
            del self.buf[:i + 8 + n]
            yield cmd, rec


class Stats:
    """Rolling picture of the air for the status file."""

    def __init__(self):
        self.started = time.time()
        self.total = 0
        self.chan = {}                         # ch -> {frames, last, rssi(deque)}
        self.pans = {}                         # pan -> {...}
        self.devs = {}                         # (pan, short) -> {...}
        self.recent = collections.deque()      # frame times for the rate
        self.hist = collections.deque(maxlen=100000)  # (t, ch) for the last-hour counts
        self.dwell = collections.Counter()     # ch -> seconds listened
        self.findings = collections.deque(maxlen=30)
        self.model = None                      # Scorer.status()

    def add(self, t, ch, rssi, lqi, r):
        self.total += 1
        self.recent.append(t)
        self.hist.append((t, ch))
        c = self.chan.setdefault(ch, {"frames": 0, "last": 0, "rssi": collections.deque(maxlen=50)})
        c["frames"] += 1
        c["last"] = t
        c["rssi"].append(rssi)
        pan = r.get("span") or r.get("dpan")
        if not pan or pan == "ffff":
            return
        p = self.pans.setdefault(pan, {"ch": ch, "frames": 0, "first": t, "last": t, "epid": None,
                                       "rssi": collections.deque(maxlen=50), "types": collections.Counter()})
        p.update(ch=ch, last=t)
        p["frames"] += 1
        p["rssi"].append(rssi)
        p["types"][r.get("nwk_cmd") or r.get("mac_cmd") or r.get("nwk_type")
                   or ("secured" if r.get("sec") else r["ftype"])] += 1
        if r.get("proto"):
            p["proto"] = r["proto"]
        if r.get("epid"):
            p["epid"] = r["epid"]
        src = r.get("src")
        if src and r["ftype"] != "ack":
            d = self.devs.setdefault((pan, src), {"frames": 0, "first": t, "last": t, "eui64": None,
                                                  "rssi": collections.deque(maxlen=50)})
            d["frames"] += 1
            d["last"] = t
            d["rssi"].append(rssi)
            ext = r.get("sec_src64") or r.get("nwk_src64")
            if ext and r.get("nwk_src") == src:
                d["eui64"] = ext
            if "frame_ctr" in r and r.get("nwk_src") == src:
                d["frame_ctr"] = r["frame_ctr"]

    def snapshot(self, now, ch, alive, err):
        while self.recent and now - self.recent[0] > 60:
            self.recent.popleft()
        while self.hist and now - self.hist[0][0] > 3600:
            self.hist.popleft()
        hour = collections.Counter(c for _t, c in self.hist)
        med = lambda q: sorted(q)[len(q) // 2] if q else None
        return {
            "time": now, "channel": ch, "alive": alive, "error": err, "started": self.started,
            "frames_total": self.total, "frames_per_min": len(self.recent),
            "frames_hour": len(self.hist),
            "hour": {str(c): hour.get(c, 0) for c in range(11, 27)},
            "channels": {str(k): {"frames": v["frames"], "last": v["last"], "rssi_med": med(v["rssi"]),
                                  "listened_s": round(self.dwell[k])}
                         for k, v in sorted(self.chan.items())},
            "listened": {str(k): round(v) for k, v in sorted(self.dwell.items())},
            "pans": [{"pan": k, "ch": v["ch"], "epid": v["epid"], "proto": v.get("proto"), "frames": v["frames"], "first": v["first"],
                      "last": v["last"], "rssi_med": med(v["rssi"]),
                      "devices": sum(1 for (pp, _s) in self.devs if pp == k),
                      "types": dict(v["types"].most_common(8))}
                     for k, v in sorted(self.pans.items(), key=lambda kv: -kv[1]["last"])],
            "devices": [{"pan": pp, "addr": s, "eui64": v["eui64"], "frames": v["frames"], "last": v["last"],
                         "rssi_med": med(v["rssi"]), "frame_ctr": v.get("frame_ctr")}
                        for (pp, s), v in sorted(self.devs.items(), key=lambda kv: -kv[1]["last"])[:40]],
            "model": self.model,
            "findings": list(self.findings)[::-1],
        }


def write_status(snap):
    os.makedirs(STATUS_DIR, exist_ok=True)
    tmp = os.path.join(STATUS_DIR, "zigbee.json.tmp")
    with open(tmp, "w") as f:
        json.dump(snap, f, separators=(",", ":"))
    os.replace(tmp, os.path.join(STATUS_DIR, "zigbee.json"))


def prune(folder, keep_days):
    cutoff = time.time() - keep_days * 86400
    try:
        for n in os.listdir(folder):
            p = os.path.join(folder, n)
            if os.path.isfile(p) and os.path.getmtime(p) < cutoff:
                os.remove(p)
    except OSError:
        pass


def parse_channels(spec):
    out = []
    for part in spec.split(","):
        a, _, b = part.partition("-")
        out += list(range(int(a), int(b or a) + 1))
    return [c for c in out if 11 <= c <= 26]


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--port", help="serial port (default: the ZBDongle-P's /dev/serial/by-id path)")
    ap.add_argument("--dir", default=os.path.expanduser("~/scanner/zigbee"))
    ap.add_argument("--channels", default="11-26")
    ap.add_argument("--dwell", type=float, default=10, help="seconds on a quiet channel")
    ap.add_argument("--active-dwell", type=float, default=60, help="seconds on a channel with recent traffic")
    ap.add_argument("--fixed", type=int, help="stay on this channel")
    a = ap.parse_args()

    chans = [a.fixed] if a.fixed else parse_channels(a.channels)
    pcap = Pcap(os.path.join(a.dir, "pcap"))
    frames, dwell_log, find_log = (DailyLog(os.path.join(a.dir, n)) for n in ("frames", "dwell", "findings"))
    stats, sn = Stats(), Sniffer(a.port or find_port())
    scorer = None
    if zigbee_model:
        scorer = zigbee_model.Scorer(os.path.join(a.dir, "model"))
        stats.model = scorer.status()
    err, alive = None, False
    ci, cur, until = -1, None, 0.0
    visit = None                                               # [ch, start, frames] of this channel visit
    prev = None                                                # the channel before cur
    last_ping, ping_sent, last_status, last_prune, last_reload = 0.0, None, 0.0, 0.0, time.time()

    while True:
        try:
            if sn.s is None or err:
                visit = None                                   # a reopen resets the dongle
                sn.open()
                err, cur, until, ping_sent = None, None, 0.0, None
            now = time.time()
            if now >= until:                                   # next channel
                if visit:
                    dwell_log.write(now, {"t": round(visit[1], 3), "s": round(now - visit[1], 2),
                                          "ch": visit[0], "frames": visit[2]})
                visit = None
                ci = (ci + 1) % len(chans)
                ch = chans[ci]
                busy = ch in stats.chan and now - stats.chan[ch]["last"] < 3600
                sn.send(CMD_SET_CHANNEL, bytes((ch,)))
                prev, cur, until = cur, ch, now + (a.active_dwell if busy or a.fixed else a.dwell)
                ping_sent = now                                # the SET reply doubles as a ping
            for cmd, rec in sn.records():
                t = time.time()
                if cmd == CMD_CHANNEL:
                    alive, ping_sent = True, None
                    if rec and cur is not None and rec[0] != cur:
                        # usually a late reply to a ping sent before the last channel change:
                        # just say the channel again; the next reply confirms it
                        sn.send(CMD_SET_CHANNEL, bytes((cur,)))
                        ping_sent = time.time()
                    elif rec and visit is None and rec[0] == cur:
                        visit = [cur, t, 0]                    # the dongle confirmed: listening now
                elif cmd == CMD_ERR:
                    err = "dongle refused command"
                elif cmd == CMD_FRAME and len(rec) >= 5:
                    psdu, rssi, lqi = rec[:-2], struct.unpack("b", rec[-2:-1])[0], rec[-1] & 0x7F
                    r = parse_frame(psdu)
                    # the serial link is in order: until the dongle confirms the new channel, frames
                    # are still ones it heard on the previous channel
                    fch = cur if visit or prev is None else prev
                    stats.add(t, fch, rssi, lqi, r)
                    pcap.write(t, psdu, fch, rssi, lqi)
                    if visit:
                        visit[2] += 1
                    row = {"t": round(t, 3), "ch": fch, "rssi": rssi, "lqi": lqi}
                    if fch != cur:
                        row["late"] = True
                    row.update(r)
                    row["raw"] = psdu.hex()
                    frames.write(t, row)
                    if scorer:
                        try:
                            for f in scorer.score(row):
                                find_log.write(t, f)
                                stats.findings.append(f)
                        except Exception as e:                 # a scoring bug must never stop the capture
                            scorer.error = "scorer: %r" % e
                            stats.model = scorer.status()
            now = time.time()
            if cur is not None:
                stats.dwell[cur] += now - getattr(stats, "_tick", now)
            stats._tick = now
            if ping_sent is None and now - last_ping > 30:     # liveness check
                sn.send(CMD_GET_CHANNEL)
                ping_sent = last_ping = now
            elif ping_sent and now - ping_sent > 3:
                alive, err = False, "no reply from dongle"
            if now - last_status > 2:
                write_status(stats.snapshot(now, cur, alive, err))
                last_status = now
            if scorer and now - last_reload > 60:              # pick up a retrained model
                scorer.reload()
                stats.model = scorer.status()
                last_reload = now
            if now - last_prune > 3600:
                prune(pcap.folder, PCAP_KEEP_DAYS)
                for log in (frames, dwell_log, find_log):
                    prune(log.folder, FRAMES_KEEP_DAYS)
                last_prune = now
        except (serial.SerialException, OSError) as e:
            alive, err = False, "serial: %s" % e
            try:
                write_status(stats.snapshot(time.time(), cur, alive, err))
            except OSError:
                pass
            sn.s = None
            time.sleep(5)


if __name__ == "__main__":
    main()
