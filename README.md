# zigbee-sniffer

This turns a Sonoff ZBDongle-P (TI CC2652P) into a passive IEEE 802.15.4 / Zigbee sniffer, with a small host service for a Raspberry Pi or any Linux box.

- **`firmware/zbdp-sniffer/`** is Contiki-NG `sensniff`, built for the CC2652P with the three fixes it needs (PIN driver, 2.4 GHz RF mode, power policy). It keeps the factory CCFG, so the dongle can always be reflashed or restored over USB. See its README.
- **`zigbee_sniff.py`** is the host service. It:
  - hops channels 11-26, spending longer on channels that have had recent traffic;
  - decodes the clear-text 802.15.4 MAC and Zigbee NWK headers. Payloads stay encrypted and are not touched;
  - writes everything to disk and keeps a live status file.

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
| `/dev/shm/scanner/zigbee.json` | Live summary: current channel, frames/min, frames per channel over the last hour, and networks (PAN, EPID) and devices seen. |

The decoded fields include:
- **MAC header:** frame type, security and addressing flags, PAN IDs, addresses.
- **NWK header:** NWK addresses, radius, sequence numbers, and the source EUI-64.
- **NWK security header:** the frame counter and key sequence number.
- **Beacons:** the EPID, router/end-device capacity and depth.

## Privacy

Captures hold other people's device addresses and network IDs. Keep them local: `.gitignore` excludes the capture folders, pcaps and JSONL files, so they can't be committed by accident.
