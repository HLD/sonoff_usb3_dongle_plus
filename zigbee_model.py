#!/usr/bin/env python3
"""Learn what normal 802.15.4 / Zigbee traffic looks like, and flag what isn't.

Reads the frames/YYYY-MM-DD.jsonl files that zigbee_sniff.py writes. Pure Python, no
dependencies: the data is a few hundred header records an hour, which calls for per-device
statistics rather than a neural network or an accelerator.

  python3 zigbee_model.py train  --dir ~/scanner/zigbee                 # rebuild <dir>/model/
  python3 zigbee_model.py replay --dir ~/scanner/zigbee [--day YYYY-MM-DD]  # print a day's findings

zigbee_sniff.py imports Scorer and scores every frame as it arrives.

The model keeps a profile per transmitter (PAN + MAC short address): the EUI-64 that owns the
address, its signal strength (median and robust spread), the frame shapes it sends, and its NWK
security frame counter with the rate that counter climbs. The counter is global to the device, so
its rate is the device's true transmit rate, however little the sniffer listened to its channel.

Findings (severity, kind):
  alert   ctr_back     frame counter went backwards: a replayed frame, or the device was reset
  notice  ctr_reuse    same frame counter on a different frame
  notice  addr_owner   a known short address is now used by a different EUI-64
  notice  dev_moved    a known EUI-64 turns up on a different PAN
  notice  pan_channel  a known PAN is heard on a new channel
  notice  key_change   a PAN uses a network key sequence number not seen before
  notice  rssi         signal far outside the device's usual range (moved, or another radio)
  notice  rate         frame counter climbing far faster or slower than usual
  info    new_pan, new_device, new_shape
  info    join_open, join_req, beacon_req, pan_conflict   (events, reported from the start)
The new/unusual checks wait until a model is trained on MIN_HOURS of data.
"""
import argparse, collections, glob, json, os, statistics, time

MODEL_VERSION = 1
MIN_HOURS = 48          # data needed before the model is used
MIN_FRAMES = 2000
TRAIN_DAYS = 30         # training window
HOLDOUT_H = 24          # the newest day is replayed through a model trained without it
QUIET_S = 3600          # the same finding about the same thing is not repeated within this
RSSI_MIN_N, RSSI_Z, RSSI_SIG_FLOOR = 30, 4.0, 3.0
SHAPE_MIN_N = 50
RATE_WINDOW_S, RATE_MIN_EXPECTED, RATE_HI, RATE_LO = 3600, 10, 5.0, 0.2
BCAST = {"ffff", "fffd", "fffc", "fffb"}
SEV = {"ctr_back": "alert",
       "ctr_reuse": "notice", "addr_owner": "notice", "dev_moved": "notice", "pan_channel": "notice",
       "key_change": "notice", "rssi": "notice", "rate": "notice",
       "new_pan": "info", "new_device": "info", "new_shape": "info",
       "join_open": "info", "join_req": "info", "beacon_req": "info", "pan_conflict": "info"}


def frame_pan(r):
    p = r.get("span") or r.get("dpan")
    return p if p and p != "ffff" else None


def dev_key(r):
    """'pan/src' of the radio that transmitted this frame, or None (acks carry no source)."""
    pan, src = frame_pan(r), r.get("src")
    if not pan or not src or r.get("ftype") == "ack":
        return None
    return "%s/%s" % (pan, src)


def ext_id(r):
    """EUI-64 of the transmitter, when the frame reveals it. NWK security is applied hop by hop,
    so the security header's source is the transmitter; the NWK source EUI-64 is only the
    transmitter's own when the NWK source is the MAC source."""
    if len(r.get("src", "")) == 23:
        return r["src"]
    if r.get("sec_src64"):
        return r["sec_src64"]
    if r.get("nwk_src64") and r.get("nwk_src") == r.get("src"):
        return r["nwk_src64"]
    return None


def shape(r):
    kind = r.get("nwk_cmd") or r.get("mac_cmd") or r.get("nwk_type") or ""
    dst = r.get("nwk_dst") or r.get("dst") or ""
    return "%s|%s|%s|%s|%s" % (r.get("ftype"), kind, "b" if dst in BCAST else "u",
                               r.get("len", 0), r.get("radius", ""))


def read_frames(fdir, since=0.0, until=float("inf")):
    for p in sorted(glob.glob(os.path.join(fdir, "*.jsonl"))):
        if os.path.getmtime(p) < since:
            continue
        with open(p) as f:
            for line in f:
                try:
                    r = json.loads(line)
                except ValueError:                     # a half-written last line
                    continue
                if since <= r.get("t", 0) < until and "ch" in r:
                    yield r


def build(frames):
    """One pass over frames -> model dict."""
    pans, devs, eui_pan = {}, {}, collections.defaultdict(set)
    n, t0, t1 = 0, None, None
    for r in frames:
        t = r["t"]
        n += 1
        t0 = t if t0 is None else min(t0, t)
        t1 = t if t1 is None else max(t1, t)
        pan = frame_pan(r)
        if pan:
            P = pans.setdefault(pan, {"ch": set(), "frames": 0, "first": t, "last": t,
                                      "epid": None, "key_seq": set()})
            P["ch"].add(r["ch"])
            P["frames"] += 1
            P["last"] = t
            if r.get("epid"):
                P["epid"] = r["epid"]
            if r.get("key_seq") is not None:
                P["key_seq"].add(r["key_seq"])
        key = dev_key(r)
        if not key:
            continue
        D = devs.setdefault(key, {"n": 0, "first": t, "last": t, "eui": set(), "rssi": [],
                                  "shapes": collections.Counter(), "ctr": {}})
        D["n"] += 1
        D["last"] = t
        D["rssi"].append(r["rssi"])
        D["shapes"][shape(r)] += 1
        e = ext_id(r)
        if e:
            D["eui"].add(e)
            eui_pan[e].add(pan)
        if r.get("frame_ctr") is not None:
            ks, c = str(r.get("key_seq")), r["frame_ctr"]
            C = D["ctr"].setdefault(ks, [t, c, t, c])  # first t, ctr; newest t, highest ctr
            if c >= C[3]:
                C[2], C[3] = t, c

    out_devs = {}
    for k, D in devs.items():
        med = statistics.median(D["rssi"])
        mad = statistics.median(abs(x - med) for x in D["rssi"])
        ctr = {}
        for ks, (ta, ca, tb, cb) in D["ctr"].items():
            span = tb - ta
            ctr[ks] = {"t": tb, "ctr": cb,
                       "rate": (cb - ca) / span if span >= RATE_WINDOW_S and cb > ca else None}
        out_devs[k] = {"n": D["n"], "first": D["first"], "last": D["last"], "eui": sorted(D["eui"]),
                       "rssi_med": med, "rssi_sig": round(1.4826 * mad, 2),
                       "shapes": dict(D["shapes"].most_common(200)), "ctr": ctr}
    return {
        "version": MODEL_VERSION, "trained": time.time(), "first": t0, "last": t1, "frames": n,
        "hours": round((t1 - t0) / 3600, 1) if n else 0,
        "pans": {k: dict(v, ch=sorted(v["ch"]), key_seq=sorted(v["key_seq"])) for k, v in pans.items()},
        "devices": out_devs,
        "eui_pan": {e: sorted(p) for e, p in eui_pan.items()},
    }


def empty_model():
    return {"version": MODEL_VERSION, "pans": {}, "devices": {}, "eui_pan": {}}


class Scorer:
    """Scores frames one at a time against a model. Keeps live state (newest frame counters,
    recent counter history, what it has already reported) so it can run for weeks."""

    def __init__(self, model_dir=None, model=None):
        self.dir, self.mtime, self.state, self.error = model_dir, None, {}, None
        self.m = model or empty_model()
        self.live = {}                    # dev key -> {"ctr": {ks: (t, ctr, seq)}, "win": deque}
        self.quiet, self.once = {}, set()
        if model_dir:
            self.reload()

    def ready(self):
        return bool(self.m.get("devices"))

    def reload(self):
        """Pick up a newly trained model (cheap to call often)."""
        if not self.dir:
            return
        try:
            with open(os.path.join(self.dir, "status.json")) as f:
                self.state = json.load(f)
        except (OSError, ValueError):
            pass
        p = os.path.join(self.dir, "model.json")
        try:
            mt = os.path.getmtime(p)
        except OSError:
            return
        if mt != self.mtime:
            try:
                with open(p) as f:
                    m = json.load(f)
            except (OSError, ValueError):
                return
            if m.get("version") == MODEL_VERSION:
                self.m, self.mtime = m, mt

    def status(self):
        s = {k: self.state.get(k) for k in ("state", "hours", "frames", "need_hours", "trained", "holdout")}
        s["active"] = self.ready()
        s["devices"] = len(self.m.get("devices", {}))
        if self.error:
            s["error"] = self.error
        return s

    def score(self, r):
        out, t, ch = [], r["t"], r.get("ch")

        def add(kind, subject, msg, once=False):
            k = (kind, subject)
            if once:
                if k in self.once:
                    return
                self.once.add(k)
            elif t - self.quiet.get(k, -1e18) < QUIET_S:
                return
            self.quiet[k] = t
            out.append({"t": round(t, 3), "kind": kind, "sev": SEV[kind], "subject": subject,
                        "ch": ch, "rssi": r.get("rssi"), "msg": msg})

        pan, m, ready = frame_pan(r), self.m, self.ready()

        # events: meaningful whether or not there is a model
        if r.get("ftype") == "beacon" and r.get("assoc_permit"):
            add("join_open", pan, "network %s on channel %s is open for new devices to join" % (pan, ch))
        mc = r.get("mac_cmd")
        if mc == "assoc_req":
            add("join_req", "%s>%s" % (r.get("src"), r.get("dpan")),
                "a device asked to join network %s" % r.get("dpan"))
        elif mc == "beacon_req":
            add("beacon_req", "ch%s" % ch, "something is scanning for networks on channel %s" % ch)
        elif mc == "pan_conflict":
            add("pan_conflict", pan, "a device reported a PAN ID conflict on network %s" % pan)

        if pan:
            P = m["pans"].get(pan)
            if P is None:
                if ready:
                    add("new_pan", pan, "new network %s on channel %s" % (pan, ch), once=True)
            else:
                if ch not in P["ch"]:
                    add("pan_channel", "%s@%s" % (pan, ch),
                        "network %s heard on channel %s (it was on %s)" % (pan, ch, "/".join(map(str, P["ch"]))),
                        once=True)
                ks = r.get("key_seq")
                if ks is not None and P["key_seq"] and ks not in P["key_seq"]:
                    add("key_change", "%s#%s" % (pan, ks),
                        "network %s is using network key #%s (before: #%s)"
                        % (pan, ks, "/".join(map(str, P["key_seq"]))), once=True)

        key = dev_key(r)
        if not key:
            return out
        D, e = m["devices"].get(key), ext_id(r)
        if D is None:
            if ready:
                add("new_device", key, "new device %s%s" % (key, " (%s)" % e if e else ""), once=True)
        else:
            if e and D["eui"] and e not in D["eui"]:
                add("addr_owner", key, "address %s is now used by %s (it belonged to %s)"
                    % (key, e, ", ".join(D["eui"])))
            if D["n"] >= RSSI_MIN_N:
                sig = max(D["rssi_sig"], RSSI_SIG_FLOOR)
                if abs(r["rssi"] - D["rssi_med"]) / sig > RSSI_Z:
                    add("rssi", key, "%s heard at %s dBm; usually %.0f ± %.0f dBm"
                        % (key, r["rssi"], D["rssi_med"], sig))
            if D["n"] >= SHAPE_MIN_N and shape(r) not in D["shapes"]:
                add("new_shape", key, "%s sent a kind of frame it hasn't before (%s)" % (key, shape(r)))
        if e and ready:
            known = m["eui_pan"].get(e)
            if known and pan not in known:
                add("dev_moved", "%s@%s" % (e, pan), "device %s moved from network %s to %s"
                    % (e, "/".join(known), pan), once=True)

        if r.get("frame_ctr") is not None:
            L = self.live.setdefault(key, {"ctr": {}, "win": collections.deque(maxlen=2000)})
            ks, c = str(r.get("key_seq")), r["frame_ctr"]
            last = L["ctr"].get(ks)
            if last is None and D and ks in D["ctr"]:
                last = (D["ctr"][ks]["t"], D["ctr"][ks]["ctr"], None)
            if last:
                lt, lc, lseq = last
                if c < lc and lc - c < 2 ** 31:
                    add("ctr_back", key, "%s's frame counter went back from %d to %d: a replayed frame, "
                        "or the device restarted" % (key, lc, c))
                elif c == lc and lseq is not None and r.get("seq") != lseq:
                    add("ctr_reuse", key, "%s sent frame counter %d twice on different frames" % (key, c))
            if last is None or c >= last[1]:
                L["ctr"][ks] = (t, c, r.get("seq"))
            W = L["win"]
            W.append((t, c))
            while t - W[0][0] > 2 * RATE_WINDOW_S:
                W.popleft()
            rate = D and D["ctr"].get(ks, {}).get("rate")
            if rate and t - W[0][0] >= RATE_WINDOW_S and c >= W[0][1]:
                dt, dc = t - W[0][0], c - W[0][1]
                if rate * dt >= RATE_MIN_EXPECTED:
                    ratio = dc / (rate * dt)
                    if ratio > RATE_HI or ratio < RATE_LO:
                        add("rate", key, "%s is sending %.1f× its usual rate (%.0f/h, usually %.0f/h)"
                            % (key, ratio, dc / dt * 3600, rate * 3600))
        return out


def replay(model, frames):
    sc, found = Scorer(model=model), []
    for r in frames:
        found += sc.score(r)
    return found


def write_json(path, obj):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(obj, f, separators=(",", ":"))
    os.replace(tmp, path)


def train(d):
    fdir, mdir = os.path.join(d, "frames"), os.path.join(d, "model")
    os.makedirs(mdir, exist_ok=True)
    since = time.time() - TRAIN_DAYS * 86400
    full = build(read_frames(fdir, since))
    st = {"time": time.time(), "hours": full["hours"], "frames": full["frames"],
          "need_hours": MIN_HOURS, "need_frames": MIN_FRAMES,
          "devices": len(full["devices"]), "pans": len(full["pans"])}
    if full["hours"] < MIN_HOURS or full["frames"] < MIN_FRAMES:
        st["state"] = "collecting"
        write_json(os.path.join(mdir, "status.json"), st)
        print("collecting: %.1f of %d hours, %d of %d frames" % (full["hours"], MIN_HOURS, full["frames"], MIN_FRAMES))
        return
    # how noisy is it on a normal day? train without the newest day, then replay that day
    cut = full["last"] - HOLDOUT_H * 3600
    found = replay(build(read_frames(fdir, since, cut)), read_frames(fdir, cut))
    per = collections.Counter(f["kind"] for f in found)
    full["holdout"] = st["holdout"] = {"hours": HOLDOUT_H, "findings": dict(per),
                                       "by_sev": dict(collections.Counter(f["sev"] for f in found))}
    write_json(os.path.join(mdir, "model.json"), full)
    st.update(state="ready", trained=full["trained"])
    write_json(os.path.join(mdir, "status.json"), st)
    print("trained on %.1f h, %d frames, %d devices, %d networks; held-out day: %s"
          % (full["hours"], full["frames"], len(full["devices"]), len(full["pans"]), dict(per) or "no findings"))


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("cmd", choices=("train", "replay"))
    ap.add_argument("--dir", default=os.path.expanduser("~/scanner/zigbee"))
    ap.add_argument("--day", help="replay: YYYY-MM-DD (default: today)")
    a = ap.parse_args()
    if a.cmd == "train":
        return train(a.dir)
    sc = Scorer(os.path.join(a.dir, "model"))
    if not sc.ready():
        print("no trained model yet; showing events only")
    day = a.day or time.strftime("%Y-%m-%d")
    t0 = time.mktime(time.strptime(day, "%Y-%m-%d"))
    for r in read_frames(os.path.join(a.dir, "frames"), t0, t0 + 86400):
        for f in sc.score(r):
            print("%s %-6s %-11s %s" % (time.strftime("%H:%M:%S", time.localtime(f["t"])), f["sev"], f["kind"], f["msg"]))


if __name__ == "__main__":
    main()
