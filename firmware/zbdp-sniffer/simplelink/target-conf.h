/*
 * Copyright (c) 2018, Texas Instruments Incorporated - http://www.ti.com/
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the copyright holder nor the names of its
 *    contributors may be used to endorse or promote products derived
 *    from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS
 * FOR A PARTICULAR PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL THE
 * COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
 * (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
 * STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED
 * OF THE POSSIBILITY OF SUCH DAMAGE.
 */
/*---------------------------------------------------------------------------*/
#ifndef TARGET_CONF_H_
#define TARGET_CONF_H_
/*---------------------------------------------------------------------------*/
/* Sonoff ZBDongle-P (CC2652P): keep the ROM serial bootloader reachable.
 * BOOT button / CP210x DTR-RTS auto-boot drive DIO15 low. Without this the
 * Contiki-NG default disables the bootloader and the dongle could only be
 * recovered with a JTAG probe. */
#define CCFG_CONF_ROM_BOOTLOADER_ENABLE    1
#define CCFG_CONF_BL_PIN_NUMBER            0x0F
/*---------------------------------------------------------------------------*/
/* Match the Sonoff factory (Z-Stack) CCFG power/clock settings, read from
 * the stock flash backup: MODE_CONF 0xFDB9C13A, MODE_CONF_1 0xFFC00010.
 * DC/DC off (board has no DC/DC inductor), forced VDDR HH for the 20 dBm PA,
 * and the board-specific 48 MHz XOSC cap-array trim. */
#define CCFG_FORCE_VDDR_HH                       1
#define SET_CCFG_MODE_CONF_DCDC_RECHARGE         0x1
#define SET_CCFG_MODE_CONF_DCDC_ACTIVE           0x1
#define SET_CCFG_MODE_CONF_XOSC_CAP_MOD          0x0
#define SET_CCFG_MODE_CONF_XOSC_CAPARRAY_DELTA   0xC1
/*---------------------------------------------------------------------------*/
/* CC2652P has no Sub-1 GHz radio: run the IEEE 802.15.4 2.4 GHz mode. */
#define RF_CONF_MODE                       RF_MODE_2_4_GHZ
#define TI_UART_CONF_BAUD_RATE             460800
#define RF_CONF_BLE_BEACON_ENABLE          0
/*---------------------------------------------------------------------------*/
#define SENSNIFF_IO_DRIVER_H          "pool/simplelink-cc13xx-cc26xx-io.h"
/*---------------------------------------------------------------------------*/
#endif /* TARGET_CONF_H_ */
/*---------------------------------------------------------------------------*/
