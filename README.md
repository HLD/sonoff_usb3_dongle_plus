# zigbee-sniffer

This turns a Sonoff ZBDongle-P (TI CC2652P) into a passive IEEE 802.15.4 / Zigbee sniffer, with a small host service for a Raspberry Pi or any Linux box.

- **`firmware/zbdp-sniffer/`** is Contiki-NG `sensniff`, built for the CC2652P with the three fixes it needs (PIN driver, 2.4 GHz RF mode, power policy). It keeps the factory CCFG, so the dongle can always be reflashed or restored over USB. See its README.
- **`zigbee_sniff.py`** is the host service. It:
  - hops channels 11-26, spending longer on channels that have had recent traffic;
  - decodes the clear-text 802.15.4 MAC and Zigbee NWK headers. Payloads stay encrypted and are not touched;
  - writes everything to disk and keeps a live status file.
- **`zigbee_model.py`** learns what normal traffic looks like and flags what isn't (see [Anomaly model](#anomaly-model)).

## Run

```sh
sudo apt install python3-serial
python3 zigbee_sniff.py --dir ./capture             # hop channels 11-26
python3 zigbee_sniff.py --dir ./capture --fixed 25  # stay on one channel
```

The default `--port` is the dongle's `/dev/serial/by-id/...Sonoff_Zigbee_3.0_USB_Dongle_Plus...` path. The user needs to be in the `dialout` group. `systemd/zigbee-sniff.service` runs it as a service; edit the paths in it first.

## Output

| Path | Contents |
|---|---|
| `<dir>/pcap/YYYY-MM-DD_HH.pcap` | Every frame, using `LINKTYPE_IEEE802_15_4_TAP` (channel, RSSI and LQI per packet). Opens in Wireshark. |
| `<dir>/frames/YYYY-MM-DD.jsonl` | One line of decoded header fields per frame, meant as ML-ready training data. |
| `<dir>/dwell/YYYY-MM-DD.jsonl` | One line per channel visit: start, seconds listened, frames heard. Lets a model tell "the device went quiet" from "we weren't listening". |
| `<dir>/findings/YYYY-MM-DD.jsonl` | What the anomaly model flagged. |
| `<dir>/model/` | `model.json` (the trained profiles) and `status.json`. |
| `/dev/shm/scanner/zigbee.json` | Live summary: current channel, frames/min, frames per channel over the last hour, and networks (PAN, EPID, Zigbee or Thread) and devices seen, the model's status and recent findings. |

The decoded fields include:
- **MAC header:** frame type, security and addressing flags, PAN IDs, addresses.
- **NWK header:** NWK addresses, radius, sequence numbers, and the source EUI-64.
- **NWK security header:** the frame counter and key sequence number.
- **Beacons:** the EPID, router/end-device capacity and depth.
- **Protocol:** `proto` is `zigbee` (2003 framing with a Zigbee NWK header or beacon) or `6lowpan` (2006+ framing with MAC security or a 6LoWPAN dispatch, which is how Thread, and so Matter, looks on the air).

Frames that arrive between a channel change and the dongle confirming it were heard on the previous channel (the serial link is in order). They are logged on that channel and marked `"late": true`.

## Anomaly model

`zigbee_model.py` is plain Python with no dependencies. The data is a few hundred header records an hour, which suits per-device statistics, not a neural network or an accelerator.

```sh
python3 zigbee_model.py train  --dir ./capture                  # rebuild capture/model/
python3 zigbee_model.py replay --dir ./capture --day 2026-01-31 # print a day's findings
python3 test_zigbee_model.py                                    # tests on synthetic traffic
```

It keeps a profile per transmitter (PAN + MAC short address): the EUI-64 that owns the address, signal strength (median and robust spread), the frame shapes it sends, and its NWK security frame counter and how fast that climbs. The counter is global to the device, so its rate is the true transmit rate however little the sniffer listened to that channel.

- **Alert:** frame counter went backwards (a replayed frame, or the device was reset).
- **Notice:** frame counter reused; a known address now owned by a different EUI-64; a device moving to another PAN; a PAN on a new channel; a new network key sequence number; signal far outside the usual range; transmit rate far above or below usual.
- **Info:** new network, new device, new kind of frame; and events reported from the start: a network open for joining, join requests, scans for networks (beacon requests), PAN ID conflicts.

The "new or unusual" checks switch on once there are 48 hours of data. Each training run also holds back the newest day, trains on the rest, and replays that day, so `status.json` shows how many findings a normal day produces. The same finding about the same thing is not repeated within an hour. `zigbee_sniff.py` imports the model, scores every frame live, and picks up a retrained model within a minute. `systemd/zigbee-model.timer` retrains every 6 hours.

## Privacy

Captures hold other people's device addresses and network IDs. Keep them local: `.gitignore` excludes the capture folders, pcaps and JSONL files, so they can't be committed by accident.
