# ZBDongle-P 802.15.4 sniffer firmware

This is a passive IEEE 802.15.4 / Zigbee sniffer for the Sonoff ZBDongle-P (TI CC2652P, CP2102 USB-UART). It is Contiki-NG's `examples/sensniff`, built for the `simplelink` / `launchpad/cc1352p-2` board files with three CC2652P fixes. `zigbee_sniff.py` in the repo root is the host side.

It was built and tested against Contiki-NG `b6492b29` on 2026-12-09. `sensniff_zbdp.hex` is that build.

## The fixes

1. **PIN driver** (`PINCC26XX-cc2652p.patch`).
   - The bundled TI SDK reports the CC2652P as `CHIP_TYPE_CC2652`; only FCFG1 `USER_ID.PA` tells them apart.
   - So `PIN_init` used the 7x7 CC2652 pin range, refused DIO28-30 from the board table, and boot hung.
   - The patched `PINCC26XX.c` is compiled into the project, which overrides the copy in the prebuilt `drivers_cc13x2.am4fg`. Editing the SDK source alone does nothing.
2. **RF mode** (`simplelink/target-conf.h`). `RF_CONF_MODE = RF_MODE_2_4_GHZ`, because the cc1352p-2 default is Sub-1 GHz, which this chip doesn't have.
3. **Power policy** (`sensniff-power.patch`).
   - The low-power idle never woke up again, so the watchdog fired an NMI and then reset the chip every ~2 s.
   - A USB-powered sniffer keeps its radio on anyway, so `Power_disablePolicy()` keeps it active.

`target-conf.h` also pins the CCFG to the factory Z-Stack values:
- `MODE_CONF 0xFDB9C13A`;
- `BL_CONFIG 0xC5FE0FC5`, which is the ROM bootloader on DIO15 (the BOOT button / DTR-RTS auto-boot), active-low.

With these values the dongle can always be reflashed over USB. **Check the CCFG in any new hex before flashing it.**

## Build (on the Pi)

```sh
sudo apt install gcc-arm-none-eabi
git clone https://github.com/contiki-ng/contiki-ng.git && cd contiki-ng
git submodule update --init --depth 1 arch/cpu/arm/CMSIS tools/sensniff
cd .. && cp -r contiki-ng/examples/sensniff zbdp-sniffer && cd zbdp-sniffer
cp <repo>/firmware/zbdp-sniffer/{Makefile,project-conf.h} . && cp <repo>/firmware/zbdp-sniffer/simplelink/target-conf.h simplelink/
patch -p0 sensniff.c < <repo>/firmware/zbdp-sniffer/sensniff-power.patch
cp ../contiki-ng/arch/cpu/simplelink-cc13xx-cc26xx/lib/coresdk_cc13xx_cc26xx/source/ti/drivers/pin/PINCC26XX.c .
patch -p0 PINCC26XX.c < <repo>/firmware/zbdp-sniffer/PINCC26XX-cc2652p.patch
make TARGET=simplelink BOARD=launchpad/cc1352p-2
arm-none-eabi-objcopy -O ihex build/simplelink/launchpad/cc1352p-2/sensniff.simplelink sensniff_zbdp.hex
```

If `patch` rejects the hunks' paths, apply them with `patch sensniff.c file.patch` instead.

## Flash / restore

Stop `zigbee-sniff.service` first, then flash with [cc2538-bsl](https://github.com/JelmerT/cc2538-bsl):

```sh
python3 cc2538_bsl.py -p /dev/ttyUSB0 --bootloader-sonoff-usb -e -w -v sensniff_zbdp.hex
```

To go back to a Zigbee coordinator, flash Koenkk's `CC1352P2_CC2652P_launchpad_coordinator` image the same way. The full factory flash image is in `~/zigbee/backup/` on the Pi.

## Serial protocol (sensniff v2, 460800 8N1)

- Opening the port resets the dongle. It prints a Contiki text banner for about 1.5 s first.
- Host messages are magic `C1 1F FE 72`, version `02`, then the command:
  - `81` / `82` / `83`: get channel / min / max;
  - `84 00 01 <ch>`: set channel.
- Dongle records are magic, `02`, command, a 16-bit big-endian length, then the payload. A frame record (`00`) carries the PSDU without its FCS, followed by an RSSI byte (signed dBm) and `0x80|LQI`.
