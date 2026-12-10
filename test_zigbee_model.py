#!/usr/bin/env python3
"""Tests for zigbee_model.py on synthetic traffic (made-up addresses). Run: python3 test_zigbee_model.py"""
import json, os, random, tempfile, time

import zigbee_model as zm

PAN, CH = "1a2b", 15
COORD = ("0000", "00:11:22:33:44:55:66:01")
ROUTER = ("4c3d", "00:11:22:33:44:55:66:02")
T0 = 1_800_000_000.0


def frame(t, src, eui, ctr, rssi, ch=CH, pan=PAN, key_seq=0, seq=None, **kw):
    r = {"t": t, "ch": ch, "rssi": rssi, "lqi": 60, "len": 45, "ftype": "data", "panc": True,
         "seq": seq if seq is not None else int(ctr) & 0xFF, "dpan": pan, "dst": "ffff", "span": pan,
         "src": src, "nwk_type": "cmd", "nwk_dst": "fffc", "nwk_src": src, "radius": 1, "nwk_sec": True,
         "key_id": 1, "frame_ctr": int(ctr), "sec_src64": eui, "key_seq": key_seq}
    r.update(kw)
    return r


def normal_traffic(hours, seed=1):
    """Coordinator and router each send about one secured frame every 30 s; the sniffer hears
    a frame now and then (it hops channels), so the counter jumps between frames heard."""
    rnd, out = random.Random(seed), []
    for src, base, rssi in ((COORD, 5000, -60), (ROUTER, 900, -75)):
        t = T0
        while t < T0 + hours * 3600:
            t += rnd.uniform(60, 600)
            out.append(frame(t, src[0], src[1], base + (t - T0) / 30, rssi + rnd.choice((-1, 0, 0, 1))))
    out.sort(key=lambda r: r["t"])
    return out


def kinds(found):
    return sorted(f["kind"] for f in found)


def test_scoring():
    hist = normal_traffic(60)
    model = zm.build(hist)
    assert model["hours"] > 59 and set(model["devices"]) == {PAN + "/0000", PAN + "/4c3d"}
    rate = model["devices"][PAN + "/0000"]["ctr"]["0"]["rate"]
    assert abs(rate - 1 / 30) < 0.002, rate

    sc = zm.Scorer(model=model)
    t = hist[-1]["t"] + 120
    ctr = lambda tt: 5000 + (tt - T0) / 30
    assert sc.score(frame(t, *COORD, ctr(t), -60)) == []                         # business as usual
    assert kinds(sc.score(frame(t + 1, *COORD, ctr(t) - 500, -60))) == ["ctr_back"]  # replay
    assert sc.score(frame(t + 2, *COORD, ctr(t) - 400, -60)) == []               # not repeated within the hour
    assert kinds(sc.score(frame(t + 3, *COORD, ctr(t) + 1, -20))) == ["rssi"]
    assert kinds(sc.score(frame(t + 4, COORD[0], "00:11:22:33:44:55:66:99", ctr(t) + 2, -60))) == ["addr_owner"]
    assert kinds(sc.score(frame(t + 5, *COORD, ctr(t) + 3, -60, ch=20))) == ["pan_channel"]
    assert kinds(sc.score(frame(t + 6, *COORD, 10, -60, key_seq=1))) == ["key_change"]
    assert "new_pan" in kinds(sc.score(frame(t + 7, "0000", "00:11:22:33:44:55:66:03", 1, -80, pan="beef")))
    assert "new_device" in kinds(sc.score(frame(t + 8, "7777", "00:11:22:33:44:55:66:04", 1, -70)))
    beacon = {"t": t + 9, "ch": CH, "rssi": -60, "len": 20, "ftype": "beacon", "span": PAN, "src": "0000",
              "assoc_permit": True}
    assert "join_open" in kinds(sc.score(beacon))
    assert sc.score(frame(t + 10, *COORD, ctr(t) + 10, -60, seq=7)) == []
    assert kinds(sc.score(frame(t + 11, *COORD, ctr(t) + 10, -60, seq=8))) == ["ctr_reuse"]

    # the router suddenly sends ~10x its usual rate for an hour
    found, rbase = [], 900 + (t - T0) / 30
    for i in range(0, 4000, 300):
        found += sc.score(frame(t + i, *ROUTER, rbase + i / 3, -75))
    assert "rate" in kinds(found), found


def test_quiet_on_normal_day():
    hist = normal_traffic(72, seed=2)
    cut = hist[-1]["t"] - 24 * 3600
    found = zm.replay(zm.build(r for r in hist if r["t"] < cut), (r for r in hist if r["t"] >= cut))
    assert [f for f in found if f["sev"] != "info"] == [], found


def test_events_without_model():
    sc = zm.Scorer()
    assert not sc.ready()
    assert sc.score(frame(T0, "9999", None, 1, -50)) == []                       # nothing is "new" yet
    assert kinds(sc.score({"t": T0, "ch": 11, "rssi": -70, "len": 10, "ftype": "cmd", "dpan": "ffff",
                           "dst": "ffff", "mac_cmd": "beacon_req"})) == ["beacon_req"]


def test_train_end_to_end():
    with tempfile.TemporaryDirectory() as d:
        os.makedirs(os.path.join(d, "frames"))
        hist = normal_traffic(60, seed=3)
        # date the data to end now, so it falls inside the training window
        shift = time.time() - hist[-1]["t"]
        with open(os.path.join(d, "frames", "x.jsonl"), "w") as f:
            for r in hist[: len(hist) // 4]:                                     # ~15 h: not enough yet
                f.write(json.dumps(dict(r, t=r["t"] + shift)) + "\n")
        zm.MIN_FRAMES = 100
        zm.train(d)
        st = json.load(open(os.path.join(d, "model", "status.json")))
        assert st["state"] == "collecting" and not os.path.exists(os.path.join(d, "model", "model.json"))
        with open(os.path.join(d, "frames", "x.jsonl"), "w") as f:
            for r in hist:
                f.write(json.dumps(dict(r, t=r["t"] + shift)) + "\n")
            f.write('{"t": 1, "ch"')                                             # half-written line
        zm.train(d)
        st = json.load(open(os.path.join(d, "model", "status.json")))
        assert st["state"] == "ready" and "holdout" in st, st
        sc = zm.Scorer(os.path.join(d, "model"))
        assert sc.ready() and sc.status()["active"] and sc.status()["devices"] == 2


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("ok", name)
