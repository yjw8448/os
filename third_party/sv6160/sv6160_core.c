// SPDX-License-Identifier: GPL-2.0
/*
 * Seekwave SV6160 / Rockchip RK915 WiFi Driver — Core
 * Copyright (c) 2025 Joel Wirāmu Pauling <aenertia@aenertia.net>
 *
 * SDIO mailbox/FIFO protocol + RPU firmware command protocol.
 * Based on stolen/rk915 vendor BSP architecture.
 */
#include <linux/module.h>
#include <linux/firmware.h>
#include <linux/etherdevice.h>
#include <linux/moduleparam.h>
#include <linux/ieee80211.h>
#include <linux/mmc/sdio.h>
#include <linux/mmc/host.h>
#include <linux/mmc/sdio_func.h>
#include <linux/unaligned.h>
#include <linux/interrupt.h>
#include <linux/nvmem-consumer.h>
#include <linux/of_net.h>
#include <linux/jhash.h>
#include <net/ieee80211_radiotap.h>
#include "sv6160.h"

/* Module Parameters */
static bool mod_coalescing = true;
module_param_named(coalescing, mod_coalescing, bool, 0644);
MODULE_PARM_DESC(coalescing, "Enable IRQ coalescing (batch processing)");

static int mod_rx_bundle = 16;
module_param_named(rx_bundle, mod_rx_bundle, int, 0644);
MODULE_PARM_DESC(rx_bundle, "Max RX packets to process per interrupt (default 16)");

static char *mod_patch_name = SV6160_PATCH_NAME;
module_param_named(patch, mod_patch_name, charp, 0444);
MODULE_PARM_DESC(patch, "Firmware patch file name (default: ssv6160-patch.bin)");

static int mod_sdio_blksize = SV6160_SDIO_BLOCK_SIZE;
module_param_named(sdio_blksize, mod_sdio_blksize, int, 0444);
MODULE_PARM_DESC(sdio_blksize, "SDIO block size (default 512, try 64/128 for read issues)");

static int mod_scan_single_ch;
module_param_named(scan_single_ch, mod_scan_single_ch, int, 0644);
MODULE_PARM_DESC(scan_single_ch, "Override scan to single channel (0=use all, 1-14=channel)");

static bool mod_scan_passive;
module_param_named(scan_passive, mod_scan_passive, bool, 0644);
MODULE_PARM_DESC(scan_passive, "Force all scan channels to passive mode");

/* RF-arm pretune for the operating (connect) channel (firmware RE + hw finding).
 *
 * The only PHY-tuning code in the firmware is the RF_PLL write-loop at
 * 0x079b8 (`beqz s1,...` where s1 = pll_data_len @0x100064D4).  The RISC-V
 * core NEVER writes pll_data_len non-zero — the LMAC co-processor populates it
 * in response to a scan/mode2 handshake.  A bare RPU_CMD_CHANNEL does NOT
 * trigger that repopulate at runtime (verified: a channel-sweep of bare
 * CHANNEL commands delivers ZERO beacons), so mac80211's operating-channel set
 * for a connect leaves the RF untuned and the receiver deaf — the auth response
 * on the operating channel is never heard and association never completes.
 *
 * A SCAN-type command DOES program the RF PLL, but its scan-mode blocks the
 * connected-mode handshake TX AND its teardown de-commits the RF — so a
 * pretune scan is NOT a viable connect-time RF arm.  The connect path instead
 * re-runs a full fw bring-up on the operating channel (need_reinit /
 * sv6160_fw_bringup), whose cold boot repopulates pll_data so a bare
 * CMD_CHANNEL commits the RF (matching the vendor's single-CMD_CHANNEL arm).
 * Firmware RE (channel_active latch): the CMD_CHANNEL worker that commits the
 * RF (and enables the TX chain) reads pll_data and then zeroes it, and the LMAC
 * only repopulates pll_data on a scan.  So a 1-channel native scan on the
 * operating channel must immediately precede the connect CHANNEL command.  ON
 * by default (paired with bringup_chan=0 so the connect CHANNEL is the first). */
static int mod_rf_arm;   /* default 0: BSP-aligned — no pre-tune scan before CHANNEL */
module_param_named(rf_arm, mod_rf_arm, int, 0644);
MODULE_PARM_DESC(rf_arm,
		 "Pretune the channel with a 1-ch native scan before CHANNEL (0=off default, BSP-aligned; 1=on)");

/* SDIO wire-trace: mirror the vendor rk915 WT52/WT53 pr_info format so our
 * runtime command/register stream can be diffed byte-for-byte against a vendor
 * capture (vtr.txt).  Default OFF (voluminous).  WT52 = CMD52 register R/W,
 * WT53 = CMD53 data TX/RX; command id = *(u32 *)(buf+16) = rpu_msg_hdr.id. */
static int mod_wt_trace;
module_param_named(wt_trace, mod_wt_trace, int, 0644);
MODULE_PARM_DESC(wt_trace, "Log SDIO CMD52/CMD53 in vendor WT52/WT53 format: 0=off (default), 1=on");

/* Settle (ms) after CH_PROG_DONE before returning from the channel program.
 * CH_PROG_DONE fires EARLY; the async firmware worker then arms the RF — RX
 * finishes fast but the TX chain (LO/divider + cal + rf_enable) takes longer.
 * mac80211's pre-auth VIF_CFG lands right after this settle, so too short a
 * value lets it collide with the TX arm (RX works, auth TX = RETRY_LIMIT). */
static int mod_chan_settle = 60;
module_param_named(chan_settle, mod_chan_settle, int, 0644);
MODULE_PARM_DESC(chan_settle, "ms to settle after CH_PROG_DONE before further LMAC cmds (default 60)");

/* Base address for the fwpeek SRAM sweep (see sv6160_fwpeek_work_fn).  Kept a
 * parameter so different regions can be diffed without a rebuild. */
static int mod_sweep_base = 0x10006400;
module_param_named(sweep_base, mod_sweep_base, int, 0644);
MODULE_PARM_DESC(sweep_base, "Base address of the fwpeek SRAM sweep (default 0x10006400)");

/* Sweeping past the end of the firmware's SRAM just makes sv6160_rpu_fw_peek
 * reject every chunk, so a region shorter than 1KB needs its own length.  The
 * TX/RX statistics block is one of those: 0x1000BA98..0x1000BBB8. */
static int mod_sweep_len = 1024;
module_param_named(sweep_len, mod_sweep_len, int, 0644);
MODULE_PARM_DESC(sweep_len, "Bytes to cover in the fwpeek SRAM sweep (default 1024)");

/* Periodically read firmware state identified by RE (see sv6160_rpu_fw_peek).
 * Diagnostic only; costs one HOST_CMD per address every 8s. */
static int mod_fwpeek;
module_param_named(fwpeek, mod_fwpeek, int, 0644);
MODULE_PARM_DESC(fwpeek, "Periodically read RE'd firmware RX state via DUMP_REG_INFO: 0=off (default), 1=on");

/* Ask the firmware to describe its own state, using the vendor's fw-priv dump
 * sub-commands.  This answers questions the SRAM sweep cannot: DUMP_TXRX_COUNT
 * carries event_rx_pkt_crc_ok/crc_err (did the PHY hear anything at all?), the
 * wifi ISR count, and wifi_int_disabled; DUMP_IF_INFO carries the firmware's
 * own view of if_mode/if_conn_sta/bssid.
 *
 * A bitmask rather than a mode because several of these are hazardous: 5 and 7
 * have returned a bogus dump length, and 1 was measured on 2026-09-10 to wedge
 * the bus outright -- one DUMP_TXRX_COUNT_INFO during auth produced "RX read 28
 * failed: -110" ~96ms later and took the SDIO bus down with it.  These dumps
 * are multi-part (dump_info.end == 0 means "more follows", and the vendor loops
 * on it in rpu_fw_priv_cmd_sync); our RX drain does not implement that, which
 * is the likely reason.  Every bit is therefore opt-in and none is on by
 * default.
 *
 * PREFER THE SWEEP.  Firmware sub-command 1 is FW_STATUS_QUERY, and the RE
 * (firmware/README.md:245) says it just returns the TX/RX statistics block that
 * lives at 0x1000BA98 -- which fwpeek can read directly with the safe, proven
 * DUMP_REG_INFO path.  The layout is the vendor's struct tx_rx_count_info, so
 *   0x1000BAA4 event_rx_recv     0x1000BAA8 event_rx_pkt_recv
 *   0x1000BAAC event_rx_pkt_crc_ok  0x1000BAB0 event_rx_pkt_crc_err
 * i.e. "fwpeek=1 sweep_base=0x1000BA98 sweep_len=288" answers whether the PHY
 * hears anything during auth, with no new command and no wedge risk. */
#define SV6160_FWINFO_TXRX_COUNT	BIT(0)
#define SV6160_FWINFO_TXRX_BUF		BIT(1)
#define SV6160_FWINFO_TXRX_QUEUE	BIT(2)	/* sub-cmd 5: suspect length */
#define SV6160_FWINFO_FW_VERSION	BIT(3)	/* sub-cmd 7: suspect length */
#define SV6160_FWINFO_MEM_INFO		BIT(4)
#define SV6160_FWINFO_IF_INFO		BIT(5)
static int mod_fwinfo;
module_param_named(fwinfo, mod_fwinfo, int, 0644);
MODULE_PARM_DESC(fwinfo, "Periodic firmware self-report bitmask: 1=txrx_count, 2=txrx_buf, 4=txrx_queue(risky), 8=fw_version(risky), 16=mem_info, 32=if_info; 0=off (default), 33=recommended");

/* Keep the receiver switched on outside of scans.
 *
 * Firmware RE (verified in the disassembly, 2026-09-10): 0x42000030 is the
 * ADDRESS/COMMAND port of an indirect register bus and 0x42000034 its
 * write-data port -- they are not "RF_MODE" and "RF_PLL" as an earlier reading
 * of this firmware had it.  The scan handler fcn.02007aa0 enables the receiver
 * with exactly two stores, *0x42000030 = 0x40021280 then *0x42000034 = 1, i.e.
 * internal RF register 0x00084A00 = 1; the scan-stop path fcn.02007ade writes
 * the same register back to 0.  That single bit is the whole difference
 * between "receiving" and "deaf", and it is why reception only ever happened
 * while a scan was in progress.
 *
 * RPU_CMD_CHANNEL is not innocent either: its worker fcn.02008d0e enables the
 * RF at 0x02008dc2 and disables it again at 0x02008ec2 (the only two callers
 * of rf_enable_disable, fcn.0200076c), so programming a channel always leaves
 * the radio off.
 *
 * HOST_CMD 0x2A sub-command 3 with rw=3 is the firmware's own path to that
 * bus: it computes 0x40000000 + (reg >> 2) into the address port and stores
 * the value into the data port, under the same PHY-clock hold the scan handler
 * takes.  reg 0x00084A00 therefore reproduces 0x40021280 bit for bit. */
/* Kept as documentation of that path.  Driving it from the host was REFUTED on
 * hardware (see the rf_keep removal): writing this register on the VENDOR while
 * its RX counter was provably frozen moved the counter not at all over ten
 * seconds, and reading it on the vendor gives 0 both while receiving ~80
 * frames/s and while idle.  Whatever the bit is, it does not gate delivery. */
#define SV6160_RF_ENABLE_REG    0x00084A00
#define FW_REG_RW_WRITE_LPW     3
static int mod_wiredump;
module_param_named(wiredump, mod_wiredump, int, 0644);
MODULE_PARM_DESC(wiredump, "hex-dump every control command payload in the vendor's WIRECMD/WIRE format (0=off)");

/* Poke firmware memory directly.  DUMP_REG_INFO carries an rw field and the
 * vendor drives its debugfs "write_fw_reg=addr,val" through exactly this path,
 * so the firmware will take a write from us as readily as a read.
 *
 * This exists because the open problem -- the receiver is armed only while a
 * scan is in progress -- is firmware state we can now read but could not
 * change.  Being able to set a candidate address at connect time turns "which
 * bit arms reception?" into an experiment instead of an argument.
 *
 * Format is "0xADDR=0xVAL" repeated, comma-separated. */
static char *mod_fwpoke;
module_param_named(fwpoke, mod_fwpoke, charp, 0400);   /* insmod-only: a firmware-memory write primitive */
MODULE_PARM_DESC(fwpoke, "Firmware memory writes: \"0xADDR=0xVAL[,0xADDR=0xVAL...]\" (needs fwpoke_when)");

static int mod_fwpoke_when;
module_param_named(fwpoke_when, mod_fwpoke_when, int, 0400);
MODULE_PARM_DESC(fwpoke_when, "When to apply fwpoke: 0=off (default), 1=after bring-up, 2=at connect (pre-auth, just before the BSSID VIF_CFG)");

/* Recover the TX path when completions stop arriving entirely.
 *
 * ON by default, and unlike the descriptor watchdog it replaces, that default
 * is backed by a measured A/B rather than by argument.  Same build, same AP,
 * alternating arms, 600 pings per trial:
 *   tx_stall_ms=0     3 of 5 trials carried traffic; the other 2 died at ~15
 *                     frames with descriptors stuck for ever and sendto()
 *                     returning ENOBUFS
 *   tx_stall_ms=1000  13 of 13 trials carried all 600 pings at 0% loss
 * In 3 of those 13 the resync visibly did the rescuing: it fired once, freed
 * one or two descriptors, and the link then ran to completion (frames == done,
 * 600/600).  Earlier baselines on the same hardware ran 1-of-5 and 2-of-5, so
 * the failure is intermittent and any single trial proves nothing -- which is
 * exactly how the previous attempt fooled itself.  Set 0 to switch it off and
 * re-measure.
 *
 * The window was 1000 ms, and that turned out to be the real "TX stall".  Two
 * 10-hour runs, same build, same AP, same deliberately IDLE traffic (the
 * condition the fault needs -- one descriptor outstanding; saturated load
 * produces none of this):
 *
 *   tx_stall_ms=1000   99 resyncs, 44 of 103 reclaimed descriptors (43%)
 *                      completed by the firmware afterwards
 *   tx_stall_ms=3000    2 resyncs, and tx_frames == tx_done_events
 *                      (95920 == 95920), i.e. NOT ONE descriptor lost in 10 h
 *
 * A 50x reduction, and the two survivors were false positives as well: their
 * completions landed 2 ms and 4 ms after the resync gave up (tx_latecomp).  So
 * the firmware does not lose descriptors -- it is occasionally slow, with a
 * tail reaching ~3 s where the normal maximum is tx_done_max_ms 257 ms -- and a
 * 1000 ms window was simply cutting into that tail.  Worse, every premature
 * reclaim then handed the id straight back to the firmware, which rejected it
 * as "desc_id(1) reused" and produced a genuine stall; the bug we spent days
 * hunting was mostly manufactured by this timeout.  See mod_tx_quarantine_ms.
 *
 * The cost of the longer window is that a descriptor that really is dead now
 * pins its AC for 3 s instead of 1 s.  That is the right trade at a measured
 * zero losses in 10 hours, and the AC's other descriptor keeps working
 * meanwhile, but it is the thing to revisit if a truly lost descriptor ever
 * shows up. */
static int mod_tx_stall_ms = 3000;
module_param_named(tx_stall_ms, mod_tx_stall_ms, int, 0644);
MODULE_PARM_DESC(tx_stall_ms, "Resynchronise the whole TX descriptor pool after N ms with no completion at all (default 3000, 0=off)");

/* How long a descriptor id is held back after a stall resync took it from the
 * firmware without a completion.
 *
 * This is the fix for the stall CASCADE.  The resync frees the token, and
 * sv6160_get_token() then hands the very same id straight back -- for a given
 * AC it always tries queue + 0 first, so BE always gets id 1 again.  The
 * firmware, which never completed that descriptor, still owns it, and says so:
 *
 *     RPU: firmware error!  "[19308661 F] desc_id(1) reused"
 *
 * and drops the new descriptor.  That one then never completes either, which
 * trips the next resync, which reuses the id again.  Measured over one night:
 * 20 resyncs in 13 minutes, 19 of them on id 1 and not one on id 6 (AC1's other
 * id), each retiring exactly ONE descriptor -- the signature of a loop feeding
 * itself, not of a firmware that lost a burst of traffic.
 *
 * A few seconds is enough for the firmware to finish with the descriptor on its
 * own, and a completion arriving for a quarantined id clears it early, which is
 * the firmware telling us directly that it is done.  0 restores the old
 * reuse-immediately behaviour, for A/B. */
static int mod_tx_quarantine_ms = 3000;
module_param_named(tx_quarantine_ms, mod_tx_quarantine_ms, int, 0644);
MODULE_PARM_DESC(tx_quarantine_ms, "Hold a descriptor id back for N ms after a stall resync reclaimed it (default 3000, 0=off)");

static int mod_tx_resync_giveup = 3;
module_param_named(tx_resync_giveup, mod_tx_resync_giveup, int, 0644);
MODULE_PARM_DESC(tx_resync_giveup, "Restart the hw after N consecutive fruitless TX resyncs (default 3, 0=never)");

/* Connection-quality monitoring, which is what makes autonomous roaming work.
 *
 * mac80211's software CQM counts beacons from the associated AP
 * (ieee80211_handle_beacon_sig).  This firmware stops delivering beacons the
 * moment it enters its connected-STA regime, so that counter stays at 0 and
 * mac80211 never raises a threshold event -- while still happily ACCEPTING a
 * CQM request, because its refusal is gated on IEEE80211_VIF_BEACON_FILTER
 * which we were not declaring.  The supplicant then waits forever for an event
 * that cannot come.  Measured with iwd: 0 autonomous roams in 135 s with
 * RoamThreshold=-35 against a -47 dBm link, no "falling back to polling" in
 * iwd's log, while forced roams (StationDebug.Roam) worked 6/6.
 *
 *   0 = legacy behaviour: declare nothing (mac80211 accepts CQM, then starves
 *       it).  Kept only as an A/B control -- autonomous roaming cannot work.
 *   1 = declare BEACON_FILTER only, so mac80211 returns -EOPNOTSUPP and the
 *       supplicant falls back to polling RSSI.  This is what the vendor
 *       driver does (its station dump omits the beacon fields entirely).
 *   2 = declare BEACON_FILTER | SUPPORTS_CQM_RSSI and raise the events here
 *       from received-frame RSSI: event-driven, no polling (default).
 */
static int mod_cqm = 2;
module_param_named(cqm, mod_cqm, int, 0644);
MODULE_PARM_DESC(cqm, "Connection-quality monitoring: 0=off (no autonomous roaming), 1=declare beacon filtering so the supplicant polls, 2=driver-generated CQM events from RX RSSI (default)");

/* Override the rate mac80211 picked with a fixed HT MCS index (-1 = off).
 *
 * Diagnostic: the firmware honours whatever rate chain we hand it (measured,
 * ask_mcs 1:1082 against use_mcs 1:4477, rate_match 4497 / nomatch 3), and
 * minstrel_ht was picking MCS 1 at -57 dBm where the AP was sending to us at
 * MCS 5.  Forcing a rate says whether the link can actually carry it, which
 * separates "rate control is choosing badly" from "the link cannot do better". */
static int mod_fixed_mcs = -1;
module_param_named(fixed_mcs, mod_fixed_mcs, int, 0644);
MODULE_PARM_DESC(fixed_mcs, "Force this HT MCS index for data frames (-1 = let mac80211 choose, default)");

/* Let mac80211 pack several MSDUs into one MPDU (A-MSDU).
 *
 * The chip insists on one CMD53 per frame -- padding the length breaks it and
 * the vendor records that concatenating does too -- so the only way left to
 * move more bytes per command is to make the frames themselves bigger.  How
 * large is decided by the PEER's advertised max_amsdu_len (3839 or 7935), not
 * by us, so this needs no change to our own HT capabilities.
 *
 * TWO THINGS TO KNOW BEFORE SPENDING TIME HERE.
 *
 * The original motivation is refuted.  This used to argue from "~500 us of
 * fixed cost per CMD53 almost regardless of size", which would have made
 * fewer, larger frames a large win.  Measured, there is no such fixed cost:
 * 326 B costs 318 us and 1530 B costs 1592 us, intercept about zero.  Cost
 * scales with bytes, so A-MSDU saves per-frame header and contention overhead
 * only -- real, but far smaller than that model implied.
 *
 * And the chip cannot carry it.  Root-caused 2026-09-18: aggregation never
 * happened because we do not set IEEE80211_HW_SUPPORT_FAST_XMIT.
 * ieee80211_amsdu_aggregate() has exactly one call site, inside
 * ieee80211_xmit_fast(), and mac80211 only builds sta->fast_tx when that flag
 * is advertised -- ieee80211_check_fast_xmit() returns at its first line
 * without it.  So the code was unreachable; TX_AMSDU alone only says we can
 * ACCEPT an A-MSDU, not that mac80211 should build one.
 *
 * Adding the flag does work -- tx_max_frame 1542 -> 3080, two MSDUs in one
 * frame -- and is unusable: throughput collapses from 0.77 to 0.02-0.08 MB/s
 * with sdio_write_data() failing -16 and the host-rebind recovery firing.  The
 * larger body is more than this SDIO path will carry, which matches the
 * existing rule that padding a CMD53 to the block size kills the link.
 *
 * Refuted on hardware, so do not re-run them: the peer DOES advertise a usable
 * length (Max AMSDU length: 7935 bytes), and IEEE80211_TXQ_NO_AMSDU from the
 * ADDBA Response is not the gate either (refusing TX BlockAck left
 * tx_max_frame at 1542 while cutting throughput 5x).  The pull model (mod_txq)
 * was written to unblock this and never could have: with fast-xmit off, no TX
 * model can produce an A-MSDU.
 *
 * If anyone retries this: the flag is latched at PROBE from mod_amsdu, so it
 * must be passed to insmod.  Setting amsdu=1 by sysfs afterwards measures the
 * unflagged driver and looks exactly like a clean negative result. */
static int mod_amsdu;
module_param_named(amsdu, mod_amsdu, int, 0644);
MODULE_PARM_DESC(amsdu, "Allow mac80211 to build A-MSDUs: 0=off (default), 1=on");

/* Pull frames out of mac80211's internal TX queues instead of having them
 * pushed at us.
 *
 * ieee80211_handle_wake_tx_queue() -- the shim we use otherwise -- empties the
 * txq into .tx() on every wake.  ieee80211_amsdu_aggregate() builds an A-MSDU by
 * appending a new skb to one already sitting in the fq flow, so a queue that is
 * drained on every enqueue never has a head to append to and no aggregation can
 * ever happen.  Pulling only when a descriptor is free lets frames back up in
 * mac80211 under load, which is exactly the condition it aggregates in.
 *
 * It also removes the reason to call ieee80211_stop_queues(): a pull-model
 * driver simply stops pulling.  Measured on the push path, one AC running out of
 * descriptors stopped EVERY queue 731 times in 2645 frames of bulk. */
static int mod_txq;
module_param_named(txq, mod_txq, int, 0644);
MODULE_PARM_DESC(txq, "Pull from mac80211 TX queues instead of the push shim: 0=off (default), 1=on");
/* Program RX BlockAck sessions to the firmware (what the vendor does).  Kept
 * switchable because the halt that follows the first aggregated RX batch
 * appears right after this command goes out, and A/B is the only way to say
 * whether it is cause or coincidence. */
static int mod_ba_rx = 1;
module_param_named(ba_rx, mod_ba_rx, int, 0644);
MODULE_PARM_DESC(ba_rx, "Program RX BlockAck sessions to the firmware: 1=on (default, vendor behaviour), 0=off");

/* How many descriptors one AC may have in flight at once.  The vendor's limit
 * is NUM_TX_DESCS_PER_AC (2) and our pool is laid out for 2, but every stall
 * observed so far ends with BOTH of AC_BE's descriptors in flight and neither
 * ever completed -- so whether the firmware really tolerates two concurrent
 * descriptors on one AC needs testing rather than assuming. */
static int mod_descs_per_ac = SV6160_TX_DESCS_PER_AC;
module_param_named(descs_per_ac, mod_descs_per_ac, int, 0644);
MODULE_PARM_DESC(descs_per_ac, "Max descriptors in flight per AC (default 2 = vendor; 1 = strictly serialised)");

/* Ordered dev_info trace of the first N commands, events and TX frames, so the
 * seconds around a TX-completion stall can be replayed and diffed against a
 * healthy run.  Bounded so it cannot flood the 1.5 Mbaud serial console, which
 * has wedged this board before. */
static int mod_trace;
module_param_named(trace, mod_trace, int, 0644);
MODULE_PARM_DESC(trace, "Log an ordered CMDLOG/EVLOG/TXLOG trace of the first few hundred bus transactions: 0=off (default)");

/* Bounce every TX body through a 4-byte-aligned buffer so dw_mmc can DMA it.
 *
 * dw_mci_pre_dma_transfer() refuses DMA unless every scatterlist entry has a
 * 4-byte-aligned offset AND length, and the SDIO core builds that list straight
 * off the pointer we hand it (sg_init_one -> offset_in_page(buf)).  A mac80211
 * TX skb never satisfies that: the 14-byte ethernet header is replaced by a
 * 26-byte QoS 802.11 header plus 8 bytes of LLC/SNAP, which leaves skb->data at
 * 2 mod 4.  Measured with the pio_body counter: 100% of body writes fall back
 * to PIO (pio_body == tx_done_entries, every run), while the kmalloc'd
 * descriptor is always DMA-able (pio_desc 0).  Copying the body into the spare
 * half of tx_buf costs one ~1.5 KB memcpy (about a microsecond) against a write
 * that takes hundreds.
 *
 * Measured, interleaved within ONE association (a reload changes both the AP
 * and the throughput regime, so any A/B across one is meaningless here):
 *
 *   degraded regime  off 0.66 / 0.64 / 0.66   on 1.04 / 1.02 / 1.03  MB/s
 *   healthy regime   off 1.89 / 1.75 / 1.49   on 1.79 / 1.84 / 1.84  MB/s
 *
 * So PIO is a real limiter only while the chip is stretching the data phase:
 * a stretched PIO transfer holds the CPU babysitting the FIFO for its whole
 * duration, where DMA does not.  In the healthy regime PIO keeps up and the
 * ~1.8 MB/s ceiling is something else entirely, still unexplained.  On by
 * default because it raises the floor ~58% and costs nothing at the top. */
static int mod_tx_dma = 1;
module_param_named(tx_dma, mod_tx_dma, int, 0644);
MODULE_PARM_DESC(tx_dma, "Bounce TX bodies through an aligned buffer so dw_mmc can DMA them: 1=on (default), 0=off");

/* How many bus recoveries inside SV6160_RECOVER_WINDOW_MS before we stop
 * retrying the thing that is not working and re-create the SDIO host instead
 * (see sv6160_rebind_sdio_host).  0 disables the escalation entirely.
 *
 * ieee80211_restart_hw clears a soft wedge on the first go -- measured, it
 * recovers in about 11 s and reports "bring-up complete (attempt 1 OK)".  A
 * bus that needs recovering over and over inside a minute is one restart_hw
 * cannot fix, and the only cure measured on a real wedge is re-creating the
 * host: module reload leaves probe failing -16, unbind/bind brings it back.
 *
 * Three is deliberately low.  A recovery only fires on a genuine -16/-110
 * bus fault, which never happened once in a 10 h soak of 4.1 M descriptors,
 * so three inside a minute is already pathological, and the cure costs ~8 s. */
static int mod_host_rebind = 3;
module_param_named(host_rebind, mod_host_rebind, int, 0644);
MODULE_PARM_DESC(host_rebind, "Bus recoveries within 60s before re-creating the SDIO host (unbind/bind dw_mmc): 3=default, 0=off");

/* Frames to pack into one TX descriptor.  The firmware completes a descriptor,
 * not a frame, and our per-AC budget is two descriptors, so one frame per
 * descriptor caps TX at 2 frames per completion round-trip (~4 ms measured) no
 * matter how fast the radio is.  The vendor packs whatever is queued for that
 * AC into a single descriptor (rpu_if.c:1881 num_frames_per_desc =
 * skb_queue_len(txq)).  1 = the old one-frame-per-descriptor behaviour. */
static int mod_tx_batch = SV6160_TX_BATCH_MAX;
module_param_named(tx_batch, mod_tx_batch, int, 0644);
MODULE_PARM_DESC(tx_batch, "Max frames packed into one TX descriptor (1 = off, default 8)");

/* Serialize control commands the way the vendor does (rk915 rpu_if.c
 * rpu_send): at most SV6160_MAX_OUTSTANDING_CTRL_REQ on the bus at a time,
 * the rest queued and released by RPU_EVENT_COMMAND_PROC_DONE.  We used to
 * write every command the instant mac80211 asked, so a command could land
 * while the LMAC was still busy with the previous one — the leading
 * explanation for our CHANNEL being answered in ~1.6ms (short-circuited)
 * where the vendor's takes ~52ms (actually processed by the LMAC).
 *
 * MEASURED: this firmware returns COMMAND_PROC_DONE for only a MINORITY of
 * control commands (3 acks while 6 commands sat queued), so a strict credit
 * gate starves and the CHANNEL never goes out at all.  The gate therefore
 * carries a timer-driven drain (sv6160_cmd_gate_work_fn) and is DEFAULT OFF
 * pending evidence that it helps.
 */
static int mod_cmd_gate;
module_param_named(cmd_gate, mod_cmd_gate, int, 0644);
MODULE_PARM_DESC(cmd_gate, "Serialize control commands like the vendor (max 2 outstanding, timer-drained): 0=off (default), 1=on");

/* Replicate the vendor's FULL pre-CHANNEL bring-up sequence, in order, before
 * the very first (bring-up) CHANNEL.  The vendor SDIO trace (vtr.txt) shows,
 * BEFORE its first SCAN and committing CHANNEL#1 (~52ms CH_PROG):
 *   VIF_CTRL(0x0f) -> VIF_CFG(0x18) short_retry -> VIF_CFG(0x18) long_retry
 *   -> TXQ_PARAMS(0x1a) x4 (default EDCA) -> TX_POWER(0x0a) again -> CHANNEL(0x17)
 * Our bring-up sends VIF_CTRL then nothing (the short/long-retry VIF_CFG only
 * runs on the is_rpu_ready connect path, and TXQ/CHANNEL are gated off), so the
 * firmware processes its first CHANNEL with the MAC only partially configured.
 * When set, this master toggle runs the whole vendor sequence as one block so
 * we can measure whether our bring-up CHANNEL then commits (~52ms) instead of
 * bailing at the PHY-ready gate (~2ms).  Supersedes txq_init/bringup_chan when
 * on.  Default OFF (experimental — revert if it wedges). */
static int mod_vendor_bringup;
module_param_named(vendor_bringup, mod_vendor_bringup, int, 0644);
MODULE_PARM_DESC(vendor_bringup, "Replicate full vendor pre-CHANNEL sequence (VIF_CFG x2 + TXQ x4 + TX_POWER + CHANNEL) at bring-up: 0=off (default), 1=on");

/* Tracing is budgeted so it cannot flood the 1.5 Mbaud console, which means a
 * long-running test exhausts the budget before the interesting moment.  Writing
 * a DIFFERENT value to the trace parameter restarts every budget, so a harness
 * can arm the trace immediately before the window it cares about:
 *
 *     echo 2 > /sys/module/sv6160/parameters/trace
 *
 * (Learned the hard way: a reconnect trace came back byte-identical to the
 * initial-connect trace, which looked like "nothing differs" but was really
 * "the budget ran out during the first connect and the reconnect was never
 * logged".) */
static bool sv6160_trace_on(struct sv6160_softc *sc)
{
	if (!mod_trace)
		return false;
	if (sc->trace_gen != mod_trace) {
		sc->trace_gen = mod_trace;
		sc->cmds_seq = 0;
		sc->evs_seq = 0;
		sc->txs_trace_seq = 0;
		sc->rxs_trace_seq = 0;
	}
	return true;
}

int sv6160_get_sdio_blksize(void) { return mod_sdio_blksize; }

/* Forward declarations */
static int sv6160_get_token(struct sv6160_softc *sc, u32 queue);
static void sv6160_free_token(struct sv6160_softc *sc, u32 id);
void sv6160_tx_flush_link(struct sv6160_softc *sc, const char *why);
static inline void sv6160_mark_active(struct sv6160_softc *sc);

/* Trigger RX worker from polling context.
 * Does NOT reset stale guard — init polling must not read stale
 * RECV_LEN (causes -110 that permanently kills DW MMC bus).
 * Callers that KNOW new data is available (scan poll after firmware
 * TX path is enabled) should reset last_recv_len=0 before calling. */
static void sv6160_trigger_rx(struct sv6160_softc *sc)
{
	sc->gpio_irq_pending = true;
	schedule_work(&sc->rx_work);
}

/* sc->lock with a recorded owner.
 *
 * The RX drain holds the mutex across event dispatch, and a few handlers write
 * to the bus from inside it (the cmd_gate kick on COMMAND_PROC_DONE).  Those
 * reach the CMD53 writers from INSIDE the drain, in whichever context the
 * drain runs.  The old guard tested current_work() == &sc->rx_work, which is
 * NULL in the threaded host-wake IRQ -- the drain's main entry since it moved
 * there -- so the nested writer took the mutex it already held and the IRQ
 * thread slept on itself for good (cmd_gate=1 only, which is why it never
 * fired by default).  Returns true when the lock was taken here and must be
 * dropped here. */
static bool sv6160_lock(struct sv6160_softc *sc)
{
	if (READ_ONCE(sc->lock_owner) == current)
		return false;
	mutex_lock(&sc->lock);
	WRITE_ONCE(sc->lock_owner, current);
	return true;
}

static void sv6160_unlock(struct sv6160_softc *sc, bool locked)
{
	if (!locked)
		return;
	WRITE_ONCE(sc->lock_owner, NULL);
	mutex_unlock(&sc->lock);
}

/* Why a descriptor is being taken back from the firmware -- see
 * sv6160_tx_reclaim_all(). */
enum sv6160_reclaim {
	SV6160_RECLAIM_STALL,	/* stall resync: lost, quarantine the id   */
	SV6160_RECLAIM_FLUSH,	/* link going away: lost, id free again    */
	SV6160_RECLAIM_DONE,	/* event 32 bulk completion: not lost      */
	SV6160_RECLAIM_DROP,	/* stop/flush(drop)/restart: free, no status */
};
static int sv6160_tx_reclaim_all(struct sv6160_softc *sc,
				 enum sv6160_reclaim mode);
static void sv6160_tx_drop_all(struct sv6160_softc *sc);
static void sv6160_quiesce_for_bringup(struct sv6160_softc *sc);

/* Finish a hardware scan from our side (aborted) without asking the
 * firmware, for the paths where it cannot answer: a bus wedge that is about to
 * restart_hw (mac80211 WARNs if a hw scan is still in progress there, and
 * restart_work's own cancel would have to go through the wedged bus), and the
 * quiesce before a re-upload. */
static void sv6160_scan_abort_local(struct sv6160_softc *sc)
{
	cancel_delayed_work_sync(&sc->scan_timeout);
	cancel_delayed_work_sync(&sc->scan_poll);
	cancel_delayed_work_sync(&sc->scan_work);
	if (sc->scan_request) {
		struct cfg80211_scan_info info = { .aborted = true };

		ieee80211_scan_completed(sc->hw, &info);
		sc->scan_request = NULL;
	}
	sc->scan_in_progress = false;
}

/* 2.4 GHz Channel Table (channels 1-14) */
static const struct ieee80211_channel sv6160_2ghz_channels[] = {
	{ .band = NL80211_BAND_2GHZ, .center_freq = 2412, .hw_value = 1 },
	{ .band = NL80211_BAND_2GHZ, .center_freq = 2417, .hw_value = 2 },
	{ .band = NL80211_BAND_2GHZ, .center_freq = 2422, .hw_value = 3 },
	{ .band = NL80211_BAND_2GHZ, .center_freq = 2427, .hw_value = 4 },
	{ .band = NL80211_BAND_2GHZ, .center_freq = 2432, .hw_value = 5 },
	{ .band = NL80211_BAND_2GHZ, .center_freq = 2437, .hw_value = 6 },
	{ .band = NL80211_BAND_2GHZ, .center_freq = 2442, .hw_value = 7 },
	{ .band = NL80211_BAND_2GHZ, .center_freq = 2447, .hw_value = 8 },
	{ .band = NL80211_BAND_2GHZ, .center_freq = 2452, .hw_value = 9 },
	{ .band = NL80211_BAND_2GHZ, .center_freq = 2457, .hw_value = 10 },
	{ .band = NL80211_BAND_2GHZ, .center_freq = 2462, .hw_value = 11 },
	{ .band = NL80211_BAND_2GHZ, .center_freq = 2467, .hw_value = 12 },
	{ .band = NL80211_BAND_2GHZ, .center_freq = 2472, .hw_value = 13 },
	{ .band = NL80211_BAND_2GHZ, .center_freq = 2484, .hw_value = 14 },
};

/* 802.11b/g rates */
/* hw_value is what goes into cmd_tx_ctrl.rate for a legacy rate, and what the
 * firmware reports back in wlan_rx_pkt.rate_or_mcs -- it is the rate in units
 * of 500 kbps, NOT a table index (vendor umac_if.c dsss_rates[], and its proc
 * path computes `(rate * 10) / 5` to reach the same encoding).  We had a plain
 * 0..11 index here, which sent the firmware a nonsense rate on any path that
 * used the table, and made the RX side's reverse lookup of rate_or_mcs miss on
 * every legacy frame so rx_status->rate_idx was always left at 0.  1 Mbps has
 * no short preamble -- the vendor flags only 2, 5.5 and 11. */
static const struct ieee80211_rate sv6160_2ghz_rates[] = {
	{ .bitrate = 10,  .hw_value = 2   },
	{ .bitrate = 20,  .hw_value = 4,   .flags = IEEE80211_RATE_SHORT_PREAMBLE },
	{ .bitrate = 55,  .hw_value = 11,  .flags = IEEE80211_RATE_SHORT_PREAMBLE },
	{ .bitrate = 110, .hw_value = 22,  .flags = IEEE80211_RATE_SHORT_PREAMBLE },
	{ .bitrate = 60,  .hw_value = 12  },
	{ .bitrate = 90,  .hw_value = 18  },
	{ .bitrate = 120, .hw_value = 24  },
	{ .bitrate = 180, .hw_value = 36  },
	{ .bitrate = 240, .hw_value = 48  },
	{ .bitrate = 360, .hw_value = 72  },
	{ .bitrate = 480, .hw_value = 96  },
	{ .bitrate = 540, .hw_value = 108 },
};

/* ===================================================================
 * SDIO I/O — Mailbox Register Protocol
 *
 * The vendor driver polls register 35 (REQ_INT_STA) until it reads 0
 * after each register write.  This handshake ensures the chip has
 * processed the write before the host issues the next command.
 * =================================================================== */

/* Wait for write completion — must be called with host claimed */
#define SDIO_REG_WRITE_COMP  35
#define SDIO_WRITE_COMP_TIMEOUT_MS 500

/* Traced raw register access for the RX/doorbell path.
 *
 * That path deliberately uses the bare sdio_readb/writeb (it runs with the
 * host already claimed), which means wt_trace -- which only wraps
 * sv6160_sdio_readb/writeb -- has never shown ANY of the drain's register
 * operations.  Comparing our drain protocol against the vendor's without
 * these was comparing against nothing.  Same WT52 format as the vendor's
 * tracer so the two logs diff directly. */
static u8 sv6160_rawb_r(struct sv6160_softc *sc, u32 addr, int *err)
{
	u8 v = sdio_readb(sc->func, addr, err);

	if (mod_wt_trace >= 3)   /* level 3: drain regs; heavy, IRQ-path */
		pr_info("WT52 R %u = 0x%02x\n", addr, v);
	return v;
}

static void sv6160_rawb_w(struct sv6160_softc *sc, u32 addr, u8 val, int *err)
{
	if (mod_wt_trace >= 3)   /* level 3: drain regs; heavy, IRQ-path */
		pr_info("WT52 W %u = 0x%02x\n", addr, val);
	sdio_writeb(sc->func, val, addr, err);
}

static void sv6160_sdio_write_comp(struct sdio_func *func)
{
	int ret, tries = 5000;  /* 500ms at 100us per poll — matches stolen BSP */
	u8 val;

	do {
		val = sdio_readb(func, SDIO_REG_WRITE_COMP, &ret);
		if (ret || val == 0) {
			if (mod_wt_trace >= 3)
				pr_info("WT52 R %u = 0x%02x\n",
					SDIO_REG_WRITE_COMP, val);
			return;
		}
		udelay(100);
	} while (--tries > 0);
}

int sv6160_sdio_writeb(struct sv6160_softc *sc, u8 addr, u8 val)
{
	int ret;

	sdio_claim_host(sc->func);
	sdio_writeb(sc->func, val, addr, &ret);
	if (!ret)
		sv6160_sdio_write_comp(sc->func);
	sdio_release_host(sc->func);

	if (mod_wt_trace)
		pr_info("WT52 W %u = 0x%02x\n", addr, val);
	if (ret)
		dev_err(sc->dev, "sdio_writeb(0x%02x, 0x%02x) failed: %d\n",
			addr, val, ret);
	return ret;
}

int sv6160_sdio_readb(struct sv6160_softc *sc, u8 addr, u8 *val)
{
	int ret;

	sdio_claim_host(sc->func);
	*val = sdio_readb(sc->func, addr, &ret);
	sdio_release_host(sc->func);

	if (mod_wt_trace)
		pr_info("WT52 R %u = 0x%02x\n", addr, *val & 0xff);
	if (ret)
		dev_err(sc->dev, "sdio_readb(0x%02x) failed: %d\n", addr, ret);
	return ret;
}

/* Runtime SDIO-wedge recovery.  A -110 CMD53 read (stale RECV_LEN) or a
 * persistent -16/-EBUSY hard-wedges the rockchip DW MMC controller (DAT0
 * stuck); on this host NOTHING short of a card power-cycle clears it.  The
 * vendor rk915 recovers exactly this way — on a persistent SDIO fault it
 * power-cycles the card (mmc_hw_reset, rk915_sdio_power_cycle) and lets
 * mac80211 restart_hw replay the connection.  We mirror that:
 * ieee80211_restart_hw() re-enters mac_start (there is NO mac_stop on that
 * path -- mac_start quiesces our own state first, see
 * sv6160_quiesce_for_bringup), and mac_start's sv6160_sdio_fw_reboot() does
 * the mmc_hw_reset that un-wedges DAT0. */
/* Deep recovery: tear down and re-create the dw_mmc host that owns our card.
 *
 * This is the ONLY thing measured to clear a hard SDIO wedge.  Everything
 * cheaper has been tried on a real one (reproduced on demand with tx_batch=16,
 * which the firmware rejects -- see SV6160_TX_BATCH_MAX):
 *
 *   ieee80211_restart_hw        no effect; on a softer wedge it made things
 *                               worse, 4 -> 8 resyncs and 6 -> 13 lost descs
 *   mmc_hw_reset (fw_reboot)    returns SUCCESS and does not help.  With one
 *                               function probed it is just mmc_power_cycle +
 *                               mmc_sdio_reinit_card, and dmesg shows the bus
 *                               dutifully renegotiating 400kHz -> 50MHz while
 *                               staying wedged
 *   module reload               probe still fails -16, no netdev
 *   unbind/bind ff380000.mmc    CLEARS it -- probes, associates, 1:1 counters
 *
 * The problem is the HOST, not the card: only re-running dw_mci_probe() puts
 * the controller back in a working state.  A function driver cannot call that,
 * but it can ask the driver core to re-bind its own grandparent, which is
 * exactly what the sysfs unbind/bind does.
 *
 * Runs from a STANDALONE work item on purpose.  device_release_driver() on the
 * dw_mmc platform device tears down the host, the card and this very driver --
 * our .remove() runs inside this call -- so the work must not live in the
 * softc that is about to be freed, and must not touch it afterwards.  It holds
 * a reference on the platform device and on this module so neither can vanish
 * mid-flight. */
struct sv6160_host_rebind {
	struct work_struct work;
	struct device *host_dev;
};

/* The guard lives at file scope rather than in the softc: the wedge that most
 * needs this mechanism is the one where there is no softc at all.
 0 = a rebind may be started, 1 = one is in flight or has already been tried.
 *
 * Claimed with cmpxchg, not a plain test-and-set: two callers on different CPUs
 * (the RX worker and the TX path, say) can otherwise both see it clear and
 * queue a rebind each.  That is not a memory bug -- each gets its own work item
 * with balanced references -- but the second teardown would destroy the host the
 * first had just successfully re-created.
 *
 * Released by sv6160_host_rebind_fn() only when the re-bind actually SUCCEEDED,
 * so a future wedge gets a fresh attempt while a failing one does not loop.  It
 * is deliberately NOT released from probe(): mmc_rescan runs asynchronously, so
 * the new probe can land while device_attach() is still in flight and would
 * clear the guard from under the attempt that is still running. */
static atomic_t sv6160_host_rebound = ATOMIC_INIT(0);

static void sv6160_host_rebind_fn(struct work_struct *work)
{
	struct sv6160_host_rebind *rb =
		container_of(work, struct sv6160_host_rebind, work);
	struct device *dev = rb->host_dev;
	int ret;

	dev_warn(dev, "sv6160: re-creating the SDIO host to clear a wedged bus\n");
	/* This pair is what device_reprobe() does; spelled out because the two
	 * halves are separately interesting when reading a wedge log. */
	device_release_driver(dev);          /* takes this driver down with it */
	ret = device_attach(dev);

	if (ret > 0) {
		dev_warn(dev, "sv6160: SDIO host re-bind OK\n");
		/* Released only here, after the attempt has finished, so a later
		 * wedge gets a fresh one.  A failed re-bind stays latched: there
		 * is nothing to gain from retrying a bind that just refused. */
		atomic_set(&sv6160_host_rebound, 0);
	} else {
		/* ret == 0 also covers -EPROBE_DEFER absorbed into the deferred
		 * list, in which case it may still bind by itself shortly. */
		dev_err(dev,
			"sv6160: SDIO host re-bind did not bind (%d) - the card is now absent. Recover with: echo %s > /sys/bus/platform/drivers/dwmmc_rockchip/bind\n",
			ret, dev_name(dev));
	}

	put_device(dev);
	kfree(rb);
	/* Note: this wakes an rmmod already blocked on the refcount, which can
	 * then free this module's text while this function's epilogue is still
	 * executing.  The window is a few instructions and the return lands in
	 * core-kernel workqueue code; there is no module_put_and_*_exit() helper
	 * for a work item. */
	module_put(THIS_MODULE);
}


/* Ask for the host to be re-created.  Process context only (every caller either
 * holds sc->lock or is a work item / syscall), and safe to call with no softc.
 * Does nothing if the topology is not what we expect rather than guessing at a
 * device. */
bool sv6160_rebind_sdio_host(struct sdio_func *func)
{
	struct sv6160_host_rebind *rb;
	struct device *host_dev;

	if (mod_host_rebind <= 0)
		return false;
	if (!func || !func->card || !func->card->host)
		return false;
	host_dev = func->card->host->parent;
	if (!host_dev)
		return false;
	if (atomic_cmpxchg(&sv6160_host_rebound, 0, 1)) {
		dev_warn_ratelimited(&func->dev,
			 "SDIO host re-create already tried - not looping on it\n");
		return false;
	}

	/* Release the claim again on any path that does not actually queue the
	 * work.  Latching it here and then failing would silently disable the
	 * escalation for the rest of this module's life, because the only other
	 * release is from a successful re-bind -- which is exactly what cannot
	 * happen while the bus is wedged. */
	rb = kzalloc(sizeof(*rb), GFP_KERNEL);
	if (!rb)
		goto unclaim;
	if (!try_module_get(THIS_MODULE)) {
		kfree(rb);
		goto unclaim;
	}
	INIT_WORK(&rb->work, sv6160_host_rebind_fn);
	rb->host_dev = get_device(host_dev);
	queue_work(system_unbound_wq, &rb->work);
	return true;

unclaim:
	atomic_set(&sv6160_host_rebound, 0);
	return false;
}

static void sv6160_recover_work_fn(struct work_struct *work)
{
	struct sv6160_softc *sc = container_of(work, struct sv6160_softc,
					       recover_work);

	dev_warn(sc->dev,
		 "SDIO bus wedged at runtime — restarting hw (mmc_hw_reset recovery)\n");
	/* A wedge under scan traffic is the common case, and mac80211 WARNs when
	 * restart_hw is called with a hardware scan in progress. */
	sv6160_scan_abort_local(sc);
	ieee80211_restart_hw(sc->hw);
}

/* Schedule the wedge recovery once, safe from any context (IRQ thread, TX
 * worker, command path).  Skips while mac_start's own retry loop owns
 * recovery (bringup_active) — that path recovers inline via fw_reboot. */
static void sv6160_trigger_recovery(struct sv6160_softc *sc)
{
	if (!sc->is_started || sc->bringup_active || sc->recovering)
		return;

	/* Rolling count of how often this BUS has needed rescuing: only the
	 * -16/-110 faults (sdio_wedged), never the TX-completion link death that
	 * tx_resync_giveup escalates, nor a debugfs level-1 write.  Those are a
	 * different failure with a different cure, and counting them here turned
	 * three link deaths inside a minute (the wedge mode's median gap is
	 * 28 s) into a host re-create.  One bus recovery is routine; a handful
	 * in a minute means restart_hw is being asked to fix something it
	 * cannot, and every extra round trip is another 11 s of dead radio.
	 * Escalate instead. */
	if (sc->sdio_wedged) {
		if (!sc->recover_window ||
		    time_after(jiffies, sc->recover_window +
				        msecs_to_jiffies(SV6160_RECOVER_WINDOW_MS))) {
			sc->recover_window = jiffies;
			sc->recover_count = 0;
		}
		sc->recover_count++;

		/* Inside the guard as well, not just the counting: a caller that
		 * does not set sdio_wedged must not be able to spend the one-shot
		 * host re-create on a count left over from an older bus fault.
		 * With host_rebind at its default 3 the escalation zeroes the
		 * count itself so it could only sit at 0..2, but host_rebind is a
		 * documented tunable and at 1 or 2 a stale count would have made
		 * the next TX-link death re-create the host. */
		if (mod_host_rebind > 0 &&
		    sc->recover_count >= mod_host_rebind) {
			dev_err(sc->dev,
				"%u bus recoveries in %u s - restart_hw is not clearing it, re-creating the SDIO host\n",
				sc->recover_count,
				SV6160_RECOVER_WINDOW_MS / 1000);
			sc->recover_count = 0;
			sv6160_rebind_sdio_host(sc->func);
			return;
		}
	}

	sc->recovering = true;
	schedule_work(&sc->recover_work);
}

int sv6160_sdio_write_data(struct sv6160_softc *sc, u32 addr,
			   void *buf, size_t len)
{
	int ret, tries;
	bool locked = false;

	/* Serialize CMD53 writes against the RX drain (sc->lock) so a command
	 * or TX write never collides with a drain read on the bus — that
	 * collision is the -EBUSY (-16) we see under scan/filter traffic.
	 * sv6160_lock() skips the mutex when the caller IS the drain (it holds
	 * sc->lock and reaches here through the cmd_gate kick on
	 * COMMAND_PROC_DONE), whichever context the drain runs in. */
	locked = sv6160_lock(sc);

	/* Retry on transient -110/-EBUSY, holding the host across retries,
	 * matching how the vendor tolerates an isolated busy: wait briefly and
	 * try again rather than resetting.  The whole transaction stays under
	 * one sdio_claim_host so an RX read can't slip between attempts. */
	if (mod_wt_trace) {
		pr_info("WT53 TX addr=0x%x len=%zu id=0x%08x\n", addr, len,
			len >= 20 ? *(u32 *)((u8 *)buf + 16) : 0);
		/* wt_trace=2: also dump the full command payload.  The terse
		 * trace (addr/len/id) hides CONTENT differences, and our CHANNEL
		 * is byte-length-identical to the vendor's yet takes a different
		 * firmware path (1.6ms vs 52ms) — so the bytes are what matter. */
		if (mod_wt_trace >= 2 && len <= 600 &&
		    !(len >= 20 && (*(u32 *)((u8 *)buf + 16) & 0xffff) == RPU_CMD_SETKEY))
			print_hex_dump(KERN_INFO, "WTP53TX ", DUMP_PREFIX_OFFSET,
				       32, 1, buf, len, false);   /* never the key bytes */
	}

	tries = sc->sdio_wedged ? 1 : 16;
	/* Same patience as the TX path: a busy card is not a wedged bus.  The
	 * whole transaction stays under one claim per attempt so an RX read
	 * cannot slip between retries of the same write. */
	for (;;) {
		sdio_claim_host(sc->func);
		ret = sdio_memcpy_toio(sc->func, addr, buf, ALIGN(len, 4));
		sdio_release_host(sc->func);
		if (!ret || ret != -EBUSY || --tries <= 0)
			break;
		/* Let the RX drain in while the card is busy -- it may be busy
		 * precisely because it wants its RX buffer collected, and the
		 * drain takes sc->lock BEFORE the host claim, so releasing the
		 * claim alone never let it run.  Only when the lock is ours to
		 * drop; nested under the drain it stays held. */
		sv6160_unlock(sc, locked);
		usleep_range(20000, 25000);
		locked = sv6160_lock(sc);
	}

	sv6160_unlock(sc, locked);

	if (ret) {
		dev_err(sc->dev, "sdio_write_data(0x%05x, %zu) failed: %d\n",
			addr, len, ret);
		if (ret == -ETIMEDOUT || ret == -EBUSY) {
			sc->sdio_wedged = true;
			sv6160_trigger_recovery(sc);
		}
	}
	return ret;
}

/* Would dw_mmc be able to DMA this buffer, or will it silently fall back to
 * PIO?  Mirrors dw_mci_pre_dma_transfer(): a transfer is DMA-able only when
 * every scatterlist entry has a 4-byte-aligned offset and length, and the SDIO
 * core builds that scatterlist straight off the pointer we pass
 * (mmc_io_rw_extended -> sg_init_one -> offset_in_page(buf)).  Diagnostic
 * only: it does not change what we submit. */
static bool sv6160_dma_ok(const void *buf, size_t len)
{
	return !(offset_in_page(buf) & 3) && !(len & 3);
}

/* The SDIO write "excursions", and everything that has been ruled out.
 *
 * The per-byte cost of a TX write is not stable.  It sits around 7-9 B/us for
 * stretches and then drops to ~2 B/us for stretches, a 4-5x swing, with no
 * change in bus settings.  Over 848 alternating cycles the median was 6.79 B/us
 * and 36% of cycles were in the slow state.  This is the whole remaining gap
 * between ~1.2 and ~1.9 MB/s of uplink, and the gap to the vendor's 2.5.
 *
 * It is NOT worth re-deriving from scratch.  What is known:
 *
 *   - WRITE-SPECIFIC.  RX is unaffected in the very same cycle (2.55 vs 2.60
 *     MB/s), on the same bus, controller and DMA engine.  That asymmetry has a
 *     protocol explanation: an SD write may be followed by the card holding
 *     DAT0 busy while it digests the data, and a read has no equivalent.  So
 *     the card is stretching its own ingestion, and nothing on the host side
 *     is going to change that.
 *   - It moves on a timescale of TENS OF MINUTES, in runs of a few cycles to a
 *     few dozen.  Hourly medians over one night: 7.55, 1.87, 6.62, 8.60 B/us.
 *     This dominates any short experiment -- whatever window you measure in,
 *     you measure that regime and not your variable.  Two A/Bs gave confident
 *     opposite answers before that was understood.  Anything tested here MUST
 *     alternate arms EVERY CYCLE and run for hours, so both arms cross the
 *     same regime boundaries and the paired difference is what is read.
 *
 * Ruled out, each with a measurement rather than an argument:
 *
 *   AP and signal      same BSS and RSSI either side of a transition
 *   SDIO bus config    identical ios: 50 MHz, 4-bit, SD high-speed
 *   SoC/GPU temperature identical across regimes
 *   CPU governor       `performance` was WORSE (0.54-0.57 vs 0.64-0.66 MB/s)
 *   PIO vs DMA         excursions persisted after tx_dma removed 100% of the
 *                      PIO fallbacks; present in both
 *   air contention     the cleanest air of the week had the WORST excursions;
 *                      retries stay 0.13-0.41/frame and MCS stays 6-7 through
 *                      a transition
 *   RX activity        paired, per-cycle alternation, n=22: 50% vs 50%, paired
 *                      median exactly 0.00, TX-only higher in 11 of 22
 *   write burst size   flat 6.6-8.2 B/us across tx_batch 8, 4, 2 and 1, so the
 *                      stretch is per-transfer, not per-burst
 *   offered duty cycle paired, per-cycle alternation, n=424 pairs: 20 s of idle
 *                      between every transfer changed NOTHING -- 36% vs 36%
 *                      excursions, paired median 0.00, faster in 49% of pairs
 *
 * That last one also kills the intuition behind the rest: idling the link for
 * ~3 minutes does appear to restore the fast state, but a controlled 20 s pause
 * before every single transfer has no effect at all, so "sustained load makes
 * the chip accumulate something" does not survive contact with a paired test.
 *
 * What is left is something varying on a tens-of-minutes timescale that the
 * host neither controls nor can observe.  We have no instrument pointed at it:
 * .get_survey cannot report channel busy time on this part, RPU_CMD_MIB_STATS
 * answers with a firmware error, and FW_PRIV_DUMP_TXRX_COUNT_INFO returns 92
 * all-zero bytes (see sv6160_get_survey and sv6160_fw_show_txrx_count).
 * Treat it as a property of the chip until someone has firmware visibility.
 */
/* How many bytes to actually push in one CMD53 for a payload of `len`. */
static size_t sv6160_tx_xfer_len(struct sv6160_softc *sc, size_t len)
{
	/* Do NOT round up to the SDIO block size to save a command: REFUTED ON
	 * HARDWARE -- padding kills the link instantly, the transfer stops dead
	 * and the wiphy disappears.  The chip takes the CMD53 byte count as the
	 * message length, so pad bytes corrupt the frame; the vendor hit the
	 * same wall and says so in rk915 hal_io.c rk915_data_write(): "do NOT
	 * pad to the sdio block size: this chip takes transfer length as message
	 * length ... the byte-mode remainder CMD53 is unavoidable here", and
	 * again in rpu_if.c rpu_send_cmd_datas as "concatenating cmd+frames
	 * breaks it (tried)".  The vendor also uses plain ALIGN(len, 4).
	 *
	 * The old rationale here -- "a CMD53 costs ~500 us almost regardless of
	 * length", so saving one would be nearly free -- was WRONG, and saving
	 * commands is not a lever at all.  Sweeping frame size within a single
	 * association: 326-byte bodies cost 318 us and 1530-byte bodies 1592 us,
	 * a straight line of 1.06 us/byte whose intercept is about -26 us, i.e.
	 * no measurable fixed per-command cost.  What the cost really tracks is
	 * how busy the chip is: the SAME 581-byte descriptor write takes 211 us
	 * at 150 frames/s and 704 us at full blast, and at a matched 0.40 MB/s
	 * it takes 317 us at 278 frames/s versus 670 us at 1092 frames/s.  So
	 * the chip stretches the data phase in proportion to the frame rate it
	 * is servicing.
	 *
	 * Do NOT try to infer DMA-vs-PIO from CPU load, as an earlier pass at
	 * this did: sys+irq rises only ~18% of one core while the write path
	 * is 93% busy, which reads like "the CPU is asleep waiting on the
	 * card" but is equally consistent with PIO at 1 MB/s.  The pio_body
	 * counter settled it -- every body write was PIO.  See mod_tx_dma. */
	return ALIGN(len, 4);
}

/* Write a TX frame as the vendor does (hal_send, hal.c): the cmd_tx_ctrl
 * descriptor CMD53 followed IMMEDIATELY by the raw 802.11 body CMD53, both
 * under a SINGLE sdio_claim_host + sc->lock.  The chip treats each CMD53 as one
 * message and pairs the descriptor with the very next CMD53 write; if an RX
 * drain (threaded IRQ) or any other CMD53 slips between the two writes — as it
 * could when each self-claimed the host — the firmware pairs the descriptor
 * with the wrong/no payload and the frame is never transmitted (the AP then has
 * nothing to answer, which is exactly why auth got no response while beacon RX
 * worked).  Vendor comment rpu_if.c:1725: "one transfer per frame; chip treats
 * a CMD53 as one message". */
int sv6160_sdio_write_tx(struct sv6160_softc *sc, void *desc, size_t desc_len,
			 u8 *bounce, struct sk_buff **bodies, int n_bodies)
{
	void *body = bodies[0]->data;
	size_t body_len = bodies[0]->len;
	void *src;
	int ret = 0, tries, i;
	ktime_t t_mx;
	bool locked = false;
	ktime_t t_tx;

	/* Same owner-aware lock as write_data (sv6160_lock). */
	t_mx = ktime_get();
	locked = sv6160_lock(sc);
	sc->txs_mutex_us_sum += ktime_to_us(ktime_sub(ktime_get(), t_mx));

	if (mod_wt_trace) {
		pr_info("WT53 TX addr=0x%x len=%zu id=0x%08x\n", SDIO_DATA_ADDR,
			desc_len, desc_len >= 20 ? *(u32 *)((u8 *)desc + 16) : 0);
		pr_info("WT53 TX addr=0x%x len=%zu id=0x%08x\n", SDIO_DATA_ADDR,
			body_len, body_len >= 4 ? *(u32 *)body : 0);
		/* wt_trace=2: dump the TX descriptor so its rate/flags fields can
		 * be diffed against the vendor's for the same frame type. */
		if (mod_wt_trace >= 2 && desc_len <= 600)
			print_hex_dump(KERN_INFO, "WTP53TX ", DUMP_PREFIX_OFFSET,
				       32, 1, desc, desc_len, false);
		/* The frame body, in the vendor's WIREBODY/WBODY format, so an
		 * encrypted TX frame can be diffed against the vendor's. */
		if (mod_wt_trace >= 2) {
			/* Header plus IV only: the body is still plaintext here
			 * (the firmware encrypts), and 64 bytes of it is the start
			 * of the user's payload. */
			size_t hdr = body_len >= 2 ?
				ieee80211_hdrlen(((struct ieee80211_hdr *)body)->frame_control) + 8 : 0;

			pr_info("WIREBODY len=%zu\n", body_len);
			print_hex_dump(KERN_INFO, "WBODY ", DUMP_PREFIX_NONE,
				       32, 1, body, min(hdr, body_len), false);
		}
	}

	/* -EBUSY here is the chip holding SDIO DAT0 busy, which it does for
	 * hundreds of milliseconds at a time under load -- the same behaviour
	 * that limits the vendor driver.  Three 5ms retries gave up roughly 30x
	 * too early and we then declared the bus wedged and tore the link down,
	 * which is what ended every association a few seconds after it
	 * succeeded.  Wait it out: -EBUSY is the card asking for time, unlike
	 * -ETIMEDOUT, which means the transfer itself died and retrying only
	 * flogs a dead controller.
	 *
	 * The descriptor and body must reach the chip back-to-back under ONE
	 * host claim -- it pairs them by arrival order -- so a retry restarts
	 * the whole pair, and only ever from the descriptor.  A failure partway
	 * through (body) is NOT retryable: the chip has already taken a
	 * descriptor and is waiting for its body.  Releasing the host AND
	 * sc->lock between attempts lets the RX drain interleave, which matters
	 * because the chip may be busy precisely because it wants us to collect
	 * received frames -- and the drain takes the mutex before the claim, so
	 * releasing the claim alone (as this did) never let it in. */
	/* Once the bus has already been declared wedged there is nothing left to
	 * wait for, and paying 400ms per write turns teardown into minutes. */
	tries = sc->sdio_wedged ? 1 : 16;   /* ~400ms of patience, 25ms apart */
	t_tx = ktime_get();
	for (;;) {
		ktime_t t0 = ktime_get();

		sdio_claim_host(sc->func);
		sc->txs_claim_us_sum += ktime_to_us(ktime_sub(ktime_get(), t0));

		t0 = ktime_get();
		if (!sv6160_dma_ok(desc, sv6160_tx_xfer_len(sc, desc_len)))
			sc->txs_desc_pio++;
		ret = sdio_memcpy_toio(sc->func, SDIO_DATA_ADDR, desc,
				       sv6160_tx_xfer_len(sc, desc_len));
		sc->txs_desc_us_sum += ktime_to_us(ktime_sub(ktime_get(), t0));
		if (ret) {
			sdio_release_host(sc->func);
			if (ret == -EBUSY && --tries > 0) {
				sc->txs_ebusy++;
				/* The descriptor stays ours meanwhile: the worker
				 * has tx_writing[] set, which holds every reclaim
				 * path off it until this returns. */
				sv6160_unlock(sc, locked);
				usleep_range(20000, 25000);
				locked = sv6160_lock(sc);
				continue;
			}
			break;
		}
		/* One CMD53 per frame, never a concatenation -- the chip treats
		 * each CMD53 as one message and consumes them in order against
		 * num_frames_per_desc (vendor rpu_if.c rpu_send_cmd_datas:
		 * "one transfer per frame ... concatenating cmd+frames breaks
		 * it (tried)").  A failure partway through is NOT retryable:
		 * the chip has already taken the descriptor and some bodies. */
		t0 = ktime_get();
		for (i = 0; i < n_bodies; i++) {
			/* Only pad into space the skb actually owns -- reading
			 * past skb->end to round up a transfer would be an
			 * out-of-bounds read. */
			size_t blen = sv6160_tx_xfer_len(sc, bodies[i]->len);

			if (blen > bodies[i]->len &&
			    blen - bodies[i]->len > skb_tailroom(bodies[i]))
				blen = ALIGN(bodies[i]->len, 4);

			src = bodies[i]->data;
			if (!sv6160_dma_ok(src, blen)) {
				if (mod_tx_dma && bounce &&
				    blen <= SV6160_TX_CMD_BUF) {
					/* Same bytes, same length -- only the
					 * source address changes, so the chip
					 * cannot tell.  Pad bytes are zeroed
					 * rather than read from past the frame. */
					memcpy(bounce, src, bodies[i]->len);
					if (blen > bodies[i]->len)
						memset(bounce + bodies[i]->len,
						       0,
						       blen - bodies[i]->len);
					src = bounce;
				} else {
					sc->txs_body_pio++;
				}
			}
			ret = sdio_memcpy_toio(sc->func, SDIO_DATA_ADDR,
					       src, blen);
			if (ret)
				break;
			sc->txs_body_bytes += bodies[i]->len;
		}
		sc->txs_body_us_sum += ktime_to_us(ktime_sub(ktime_get(), t0));
		sdio_release_host(sc->func);
		break;
	}

	{
		u32 us = ktime_to_us(ktime_sub(ktime_get(), t_tx));

		sc->txs_frames++;
		sc->txs_us_sum += us;
		if (us > sc->txs_us_max)
			sc->txs_us_max = us;
	}

	sv6160_unlock(sc, locked);

	if (ret) {
		dev_err(sc->dev, "sdio_write_tx(desc=%zu body=%zu) failed: %d\n",
			desc_len, body_len, ret);
		if (ret == -ETIMEDOUT || ret == -EBUSY) {
			sc->sdio_wedged = true;
			sv6160_trigger_recovery(sc);
		}
	}
	return ret;
}

int sv6160_sdio_read_data(struct sv6160_softc *sc, u32 addr,
			  void *buf, size_t len)
{
	int ret;

	sdio_claim_host(sc->func);
	ret = sdio_memcpy_fromio(sc->func, buf, addr, ALIGN(len, 4));
	sdio_release_host(sc->func);

	if (mod_wt_trace)
		pr_info("WT53 RX addr=0x%x len=%zu\n", addr, len);

	if (ret) {
		dev_err(sc->dev, "sdio_read_data(0x%05x, %zu) failed: %d\n",
			addr, len, ret);
		if (ret == -ETIMEDOUT || ret == -EBUSY) {
			sc->sdio_wedged = true;
			sv6160_trigger_recovery(sc);
		}
	}
	return ret;
}

/* ===================================================================
 * RPU Command Protocol
 *
 * Commands are sent as packed structs to SDIO address 0.
 * The firmware processes them and returns events via the same FIFO.
 * =================================================================== */

/* PKT_INFO values written to reg 17 before CMD53 writes */
#define PKT_INFO_CMD    0x01
#define PKT_INFO_DATA   0x10
#define PKT_INFO_PATCH  0x11

/* mac80211 AC index -> firmware queue number.
 *
 * These two number the access categories in OPPOSITE directions:
 *   mac80211: IEEE80211_AC_VO=0, AC_VI=1, AC_BE=2, AC_BK=3
 *   firmware: WLAN_AC_BK=0, WLAN_AC_BE=1, WLAN_AC_VI=2, WLAN_AC_VO=3
 * so the firmware queue is simply 3 - ac.  This is exactly the vendor's
 * tx_queue_map() (rk915 src/tx.c:130), which it applies to every frame it
 * transmits (tx.c:990) and which we were missing entirely: we hardcoded
 * queue 0 for all TX -- which the firmware reads as BACKGROUND, the lowest
 * priority, for management frames the vendor sends on VOICE -- and passed
 * mac80211's index straight into TXQ_PARAMS, programming the whole EDCA
 * table onto inverted queues.
 */
static inline u32 sv6160_tx_queue_map(u32 ac)
{
	static const u32 fw_ac[4] = {
		SV6160_WLAN_AC_VO, SV6160_WLAN_AC_VI,
		SV6160_WLAN_AC_BE, SV6160_WLAN_AC_BK,
	};

	return ac < 4 ? fw_ac[ac] : SV6160_WLAN_AC_VO;
}

/* Raw control-command write.  The rpu_msg_hdr must already be filled in.
 *
 * Do NOT reset last_recv_len here.  With CCCR 0x16=0x80 GPIO mode enabled,
 * the firmware asserts GPIO when it has a response ready.  The GPIO handler
 * signals gpio_irq_pending which lets rx_worker proceed.  Resetting the stale
 * guard here allows polling-triggered reads to pass on stale RECV_LEN before
 * the firmware has prepared the response, causing -110.
 */
static int __sv6160_rpu_write_cmd(struct sv6160_softc *sc, void *cmd,
				  size_t len, bool drain_rx)
{
	int ret;

	/* Drain any in-flight rx_work before sending a new command.
	 * Without this, a concurrent rx_worker may attempt CMD53 reads
	 * while we're doing a CMD53 write, causing bus collisions that
	 * result in -110 timeout and permanent DW MMC bus wedge.
	 *
	 * drain_rx is false on the flow-control gate's paths.  Those run
	 * either inside rx_work itself (the COMMAND_PROC_DONE retire) or in
	 * the cmd_gate_work timer, and cancel_work_sync() from one work item
	 * onto another that can re-enter this same gate deadlocks.  The
	 * sc->lock mutex inside sv6160_sdio_write_data() already serializes
	 * us against rx_work's CMD53 reads, so the cancel is belt-and-braces
	 * we can safely drop there. */
	if (drain_rx && READ_ONCE(sc->lock_owner) != current) {
		/* A true return means the work was merely QUEUED and has now
		 * been thrown away without running.  That does NOT lose the
		 * host-wake, though an earlier version of this comment claimed
		 * it did:
		 *
		 *   - gpio_irq_pending is a LATCH.  The IRQ handlers set it;
		 *     only a drain that runs to completion clears it (see the
		 *     end of sv6160_rx_drain), and rx_drain returns early
		 *     unless it is set.  A dropped work item therefore leaves
		 *     the wake standing for the next trigger to service.
		 *   - The GPIO host-wake is LEVEL_HIGH + IRQF_ONESHOT with a
		 *     NULL primary handler, and its thread calls rx_drain
		 *     INLINE rather than through this work item.  While the
		 *     firmware still holds data the line stays asserted, so
		 *     the kernel re-fires the thread on unmask.
		 *
		 * So the wake is deferred, not dropped, and no re-queue is
		 * needed here.  cmd_rx_cancelled is kept as the tripwire: it
		 * is 0 over normal operation (216k RX packets) and stayed 0
		 * under deliberate provocation (30 scans during ~150 MB of
		 * RX, ~9800 drains), because the window between schedule_work
		 * and the worker starting is microseconds wide. */
		if (cancel_work_sync(&sc->rx_work))
			sc->cmds_rx_cancelled++;
	}

	sc->recv_len_failed = false;

	/* Byte-level dump of every control command, in the same format the
	 * vendor driver was instrumented to produce (WIRECMD/WIRE), so the two
	 * connect sequences can be diffed command for command. */
	if (mod_wiredump) {
		struct rpu_msg_hdr *h = cmd;

		pr_info("WIRECMD id=%u len=%zu\n", le32_to_cpu(h->id), len);
		/* Never the key bytes: a dmesg taken with wiredump on gets pasted
		 * into notes, and SETKEY carries the PTK/GTK. */
		if ((le32_to_cpu(h->id) & 0xffff) == RPU_CMD_SETKEY)
			pr_info("WIRE [SETKEY payload redacted]\n");
		else
			print_hex_dump(KERN_INFO, "WIRE ", DUMP_PREFIX_NONE, 32, 1,
				       cmd, len, false);
	}

	ret = sv6160_sdio_write_data(sc, SDIO_DATA_ADDR, cmd, len);

	return ret;
}

/* Release queued control commands while the firmware has a free slot.
 * Never called with cmd_gate_lock held — the write path can sleep. */
static void sv6160_cmd_gate_kick(struct sv6160_softc *sc)
{
	for (;;) {
		struct sk_buff *skb;
		unsigned long flags;
		bool have_slot;

		spin_lock_irqsave(&sc->cmd_gate_lock, flags);
		have_slot = sc->cmd_inflight < SV6160_MAX_OUTSTANDING_CTRL_REQ;
		spin_unlock_irqrestore(&sc->cmd_gate_lock, flags);
		if (!have_slot)
			return;

		skb = skb_dequeue(&sc->cmd_pending);
		if (!skb)
			return;

		spin_lock_irqsave(&sc->cmd_gate_lock, flags);
		sc->cmd_inflight++;
		sc->cmd_sent_jiffies = jiffies;
		spin_unlock_irqrestore(&sc->cmd_gate_lock, flags);

		__sv6160_rpu_write_cmd(sc, skb->data, skb->len, false);
		dev_kfree_skb(skb);
	}
}

/* Timer-driven drain.  Measured on this firmware: COMMAND_PROC_DONE comes
 * back for only a minority of control commands, so a gate that waits purely
 * on it starves (observed: 6 commands queued, CHANNEL never sent).  The
 * vendor has the same problem and force-retires after 300ms; but its check
 * only runs when a new command is submitted, which cannot drain a queue that
 * has gone quiet.  Run it from a timer instead so the queue always flows. */
static void sv6160_cmd_gate_work_fn(struct work_struct *work)
{
	struct sv6160_softc *sc = container_of(to_delayed_work(work),
					       struct sv6160_softc,
					       cmd_gate_work);
	unsigned long flags;
	bool stalled;

	spin_lock_irqsave(&sc->cmd_gate_lock, flags);
	stalled = sc->cmd_inflight &&
		  time_after(jiffies,
			     sc->cmd_sent_jiffies + msecs_to_jiffies(300));
	if (stalled) {
		sc->cmd_inflight = 0;
		sc->cmd_gate_stalls++;
	}
	spin_unlock_irqrestore(&sc->cmd_gate_lock, flags);

	sv6160_cmd_gate_kick(sc);

	if (!skb_queue_empty(&sc->cmd_pending))
		schedule_delayed_work(&sc->cmd_gate_work,
				      msecs_to_jiffies(50));
}

/* Retire one in-flight control command.  Called from the RX worker when the
 * firmware reports RPU_EVENT_COMMAND_PROC_DONE — the vendor retires on that
 * event only (its CH_PROG_DONE retire call is deliberately commented out,
 * rpu_if.c:2797). */
static void sv6160_cmd_gate_retire(struct sv6160_softc *sc)
{
	unsigned long flags;

	if (!mod_cmd_gate)
		return;

	spin_lock_irqsave(&sc->cmd_gate_lock, flags);
	if (sc->cmd_inflight)
		sc->cmd_inflight--;
	spin_unlock_irqrestore(&sc->cmd_gate_lock, flags);

	sv6160_cmd_gate_kick(sc);
}

int sv6160_rpu_send_cmd(struct sv6160_softc *sc, void *cmd, size_t len,
			u32 id)
{
	struct rpu_msg_hdr *hdr = cmd;
	struct sk_buff *skb;
	unsigned long flags;
	bool send_now, stalled;

	memset(hdr->hal_data, 0, HAL_PRIV_DATA_SIZE);
	hdr->descriptor_id = cpu_to_le32(0x0000ffff);
	hdr->payload_length = cpu_to_le32(0);
	hdr->id = cpu_to_le32(id);
	hdr->length = cpu_to_le32(len);
	hdr->more_cmd_data = cpu_to_le32(0);

	/* Census of what we actually ask the firmware to do, so an unexpected
	 * command storm shows up next to the event census rather than having
	 * to be inferred from a COMMAND_PROC_DONE total. */
	sc->cmds_seq++;
	if (sv6160_trace_on(sc) && sc->cmds_seq <= SV6160_TRACE_CMDS)
		dev_info(sc->dev, "CMDLOG %u id=%u len=%zu\n",
			 sc->cmds_seq, id, len);

	if (id < SV6160_CMD_CENSUS_MAX)
		sc->cmds_by_id[id]++;
	else
		sc->cmds_out_of_range++;

	if (!mod_cmd_gate)
		return __sv6160_rpu_write_cmd(sc, cmd, len, true);

	/* The firmware does not reliably emit COMMAND_PROC_DONE for every
	 * command.  The vendor hit the same thing and force-retires a slot
	 * after 300ms (rpu_if.c OUTS_CMD_CHECK) so the gate cannot deadlock
	 * the control path; do the same. */
	spin_lock_irqsave(&sc->cmd_gate_lock, flags);
	stalled = sc->cmd_inflight &&
		  time_after(jiffies,
			     sc->cmd_sent_jiffies + msecs_to_jiffies(300));
	if (stalled) {
		sc->cmd_inflight = 0;
		sc->cmd_gate_stalls++;
	}
	spin_unlock_irqrestore(&sc->cmd_gate_lock, flags);

	if (stalled)
		sv6160_cmd_gate_kick(sc);

	spin_lock_irqsave(&sc->cmd_gate_lock, flags);
	/* Keep FIFO order: don't jump ahead of anything already queued. */
	send_now = sc->cmd_inflight < SV6160_MAX_OUTSTANDING_CTRL_REQ &&
		   skb_queue_empty(&sc->cmd_pending);
	if (send_now) {
		sc->cmd_inflight++;
		sc->cmd_sent_jiffies = jiffies;
	}
	spin_unlock_irqrestore(&sc->cmd_gate_lock, flags);

	if (send_now)
		return __sv6160_rpu_write_cmd(sc, cmd, len, true);

	skb = dev_alloc_skb(len);
	if (!skb)   /* fail open rather than drop the command */
		return __sv6160_rpu_write_cmd(sc, cmd, len, true);

	skb_put_data(skb, cmd, len);
	skb_queue_tail(&sc->cmd_pending, skb);
	sc->cmd_gate_queued++;
	schedule_delayed_work(&sc->cmd_gate_work, msecs_to_jiffies(50));
	return 0;
}

/* Send RPU_CMD_RESET to initialize the LMAC */
int sv6160_rpu_reset(struct sv6160_softc *sc)
{
	struct rpu_cmd_reset cmd;
	int ret;

	/*
	 * RF calibration parameters from gamely BSP (proc_init.c).
	 * 94 bytes: TX power tables (66 bytes) + TX power offsets (14 bytes)
	 * + PHY sensitivity thresholds per channel (14 bytes).
	 * Without these, LMAC calibration leaves the radio unable to receive.
	 */
	static const u8 rf_params_base[94] = {
		/* TX power calibration tables (bytes 0-65) */
		0x00, 0x20, 0x40, 0x00, 0x24, 0x02, 0x10, 0x02,
		0x04, 0x03, 0x04, 0x04, 0x04, 0x05, 0x04, 0x06,
		0x04, 0x07, 0x04, 0x08, 0x04, 0x09, 0x04, 0x0A,
		0x04, 0x0B, 0x04, 0x0C, 0x04, 0x0C, 0xF8, 0x0B,
		0x0C, 0x04,
		0xFF, 0xFA, 0xF2, 0xEC, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		/* TX power offsets (bytes 66-79), 14 x 0x08 */
		0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08,
		0x08, 0x08, 0x08, 0x08, 0x08, 0x08,
		/* PHY sensitivity thresholds per channel (bytes 80-93)
		 * Original: 14 x 0x8C (-70 dBm)
		 * Overwritten below with default_phy_threshold=180 (0xB4) */
		0x8C, 0x8C, 0x8C, 0x8C, 0x8C, 0x8C, 0x8C, 0x8C,
		0x8C, 0x8C, 0x8C, 0x8C, 0x8C, 0x8C,
	};
	int i;

	memset(&cmd, 0, sizeof(cmd));
	/* LMAC_DO_CALIB (0x10) + LOAD_FACTORY_CAL (0x40) are required for the
	 * firmware to configure GPIO interrupt assertion.
	 * LMAC_NO_SLEEP (0x20) prevents firmware sleep during RX processing
	 * (gamely lpw_no_sleep=1). */
	cmd.type = cpu_to_le32(LMAC_ENABLE | LOAD_FACTORY_CAL |
			       LMAC_DO_CALIB | LMAC_NO_SLEEP);
	/* Gamely BSP sets LMAC_DO_CALIB in BOTH type AND lmac_mode.
	 * The lmac_mode calibration flag may enable the RF amplifier
	 * during reset — without it, RF stays disabled after boot. */
	cmd.lmac_mode = cpu_to_le32(LMAC_MODE_NORMAL | LMAC_DO_CALIB);
	cmd.reserv[0] = cpu_to_le32(0x01b50052);  /* magic from vendor */
	cmd.reserv[1] = cpu_to_le32(0x017901b5);  /* magic from vendor */
	cmd.num_spatial_streams = 1;
	/* The vendor sends a fixed ASCII build tag here (umac_if.c:38,
	 * `unsigned int system_rev = 0x494D47` = "GMI"), copied into RESET at
	 * rpu_if.c:1085.  Its own header calls the field Unused, and it was the
	 * ONLY differing byte in an otherwise byte-identical 554-byte
	 * RESET payload, and the firmware -- not any comment -- is the authority
	 * on what it reads, so match it exactly.  (An old note blamed a hard hang
	 * on this byte; that run predated the descriptor and token fixes and
	 * never isolated it.) */
	cmd.system_rev = cpu_to_le32(SV6160_VENDOR_SYSTEM_REV);
	/* Vendor sets antenna_sel = params->antenna_sel (=1).  Leaving it 0
	 * selects the wrong antenna and the receiver is deaf. */
	cmd.antenna_sel = cpu_to_le32(1);

	/* Populate RF params — gamely fills all 369 bytes with 0xFF first,
	 * then overlays calibration data from rk915_rf_para.txt.
	 * Without the 0xFF fill, the firmware reads 0x00 for uncalibrated
	 * parameters which may prevent the radio from operating. */
	memset(cmd.rf_params, 0xFF, SV6160_RF_PARAMS_SIZE);
	memcpy(cmd.rf_params, rf_params_base, sizeof(rf_params_base));

	/* PHY sensitivity thresholds, bytes 80-93 (one per channel).  Use 0x8C
	 * (140) — the value the WORKING BSP vendor driver runs at: its dapt
	 * threshold table is filled with 0x8C (dapt_param_init) and its
	 * default_phy_threshold module param is 0x8C in the binary.  The earlier
	 * 180 (0xB4) here came from a comment the BSP binary disproves, and an
	 * over-desensitised PHY can miss the AP's ACK (auth TX -> RETRY_LIMIT).
	 * 0x8C already matches rf_params_base[80..93]; keep them explicit. */
	for (i = 80; i < 94; i++)
		cmd.rf_params[i] = 0x8C;

	reinit_completion(&sc->reset_done);

	ret = sv6160_rpu_send_cmd(sc, &cmd, sizeof(cmd), FW_PKT_TYPE_INIT);
	if (ret)
		return ret;

	/* Wait for RPU_EVENT_RESET_COMPLETE — PURE-IRQ (vendor model): do NOT
	 * force-poll the RX worker.  HYPOTHESIS UNDER TEST: our speculative
	 * sv6160_trigger_rx() reads (RECV_LEN + clear/notify) desync the
	 * firmware's host-wake/notify handshake, so the firmware stops
	 * asserting the OOB GPIO for all later (tier-2) events — the deaf
	 * radio.  The vendor NEVER polls; every response arrives via the GPIO
	 * IRQ waking rx_work.  If the firmware asserts for RESET_COMPLETE with
	 * NO polling (gpio_irq_count climbs, completion fires), the hypothesis
	 * holds and pure-IRQ is the fix. */
	if (!wait_for_completion_timeout(&sc->reset_done,
					 msecs_to_jiffies(2000))) {
		dev_err(sc->dev, "RPU reset timeout (pure-IRQ wait) gpio_irq_count=%u\n",
			sc->gpio_irq_count);
		return -ETIMEDOUT;
	}

	sc->is_rpu_ready = true;
	dev_info(sc->dev, "RPU LMAC initialized (RESET_COMPLETE via IRQ) gpio_irq_count=%u\n",
		 sc->gpio_irq_count);
	return 0;
}

/* Add a virtual interface (STA/AP) */
int sv6160_rpu_add_vif(struct sv6160_softc *sc, const u8 *mac_addr, int mode)
{
	struct rpu_cmd_vif_ctrl cmd;

	memset(&cmd, 0, sizeof(cmd));
	cmd.if_ctrl = cpu_to_le32(VIF_ADD);
	cmd.if_index = cpu_to_le32(0);
	cmd.mode = cpu_to_le32(mode);
	memcpy(cmd.mac_addr, mac_addr, 6);

	sc->vif_index = 0;
	/* RPU_CMD_VIF_CTRL (15) → firmware tier-2 LMAC processor (verified) */
	return sv6160_rpu_send_cmd(sc, &cmd, sizeof(cmd), RPU_CMD_VIF_CTRL);
}

/* Remove virtual interface */
int sv6160_rpu_remove_vif(struct sv6160_softc *sc)
{
	struct rpu_cmd_vif_ctrl cmd;

	memset(&cmd, 0, sizeof(cmd));
	cmd.if_ctrl = cpu_to_le32(VIF_REMOVE);
	cmd.if_index = cpu_to_le32(sc->vif_index);

	/* RPU_CMD_VIF_CTRL (15) → firmware tier-2 LMAC processor (verified) */
	return sv6160_rpu_send_cmd(sc, &cmd, sizeof(cmd), RPU_CMD_VIF_CTRL);
}

/* Send scan command */
int sv6160_rpu_scan(struct sv6160_softc *sc,
		    struct ieee80211_scan_request *req)
{
	struct rpu_cmd_scan *cmd;
	struct cfg80211_scan_request *sreq = &req->req;
	size_t cmd_size;
	int i, ret;

	cmd_size = sizeof(*cmd) + sreq->ie_len;
	cmd = kzalloc(cmd_size, GFP_KERNEL);
	if (!cmd)
		return -ENOMEM;

	cmd->if_index = cpu_to_le32(sc->vif_index);
	/* PASSIVE scan by default: listen-only, no probe-request TX.  (Active
	 * scan was tested after the -16 wedge fix and did NOT restore post-scan
	 * fixed-channel RF-RX, so the deaf-after-scan issue is not scan-type
	 * related; keep passive.)  Beacons are broadcast, so a passive dwell
	 * still finds every AP. */
	cmd->type = cpu_to_le32(SCAN_PASSIVE);
	cmd->n_channel = cpu_to_le32(min_t(int, sreq->n_channels,
					   SV6160_MAX_SCAN_CHANNELS));

	for (i = 0; i < le32_to_cpu(cmd->n_channel); i++) {
		cmd->channel_list[i] = sreq->channels[i]->hw_value;
		cmd->chan_max_power[i] = 20; /* dBm */
		cmd->chan_flags[i] = SCAN_PASSIVE;
	}

	/* Debug: override scan parameters for testing */
	if (mod_scan_single_ch > 0 && mod_scan_single_ch <= 14) {
		cmd->n_channel = cpu_to_le32(1);
		cmd->channel_list[0] = mod_scan_single_ch;
		cmd->chan_max_power[0] = 20;
		cmd->chan_flags[0] = mod_scan_passive ? SCAN_PASSIVE : SCAN_ACTIVE;
		dev_info(sc->dev, "scan override: single ch %d %s\n",
			 mod_scan_single_ch, mod_scan_passive ? "passive" : "active");
	}
	if (mod_scan_passive) {
		int j;
		cmd->type = cpu_to_le32(SCAN_PASSIVE);
		for (j = 0; j < le32_to_cpu(cmd->n_channel); j++)
			cmd->chan_flags[j] = SCAN_PASSIVE;
	}

	/* Populate SSID list — firmware expects ssids[4] array.
	 * For wildcard scan, n_ssids=1 with ssid_len=0. */
	cmd->n_ssids = cpu_to_le32(1);   /* SPLIT mode: one SSID per scan cmd */
	for (i = 0; i < min_t(int, sreq->n_ssids, SV6160_MAX_NUM_SSIDS); i++) {
		cmd->ssids[i].len = cpu_to_le32(sreq->ssids[i].ssid_len);
		if (sreq->ssids[i].ssid_len > 0)
			memcpy(cmd->ssids[i].ssid, sreq->ssids[i].ssid,
			       min_t(size_t, sreq->ssids[i].ssid_len,
				     SV6160_MAX_SSID_LEN));
	}

	cmd->extra_ies_len = cpu_to_le32(sreq->ie_len);
	if (sreq->ie_len)
		memcpy(cmd->extra_ies, sreq->ie, sreq->ie_len);

	/* Skip pre-scan channel programming — RPU_CMD_SCAN includes the
	 * channel list and the LMAC tier-2 processor handles channel
	 * switching internally. Pre-programming caused CH_PROG_DONE
	 * timeout (28-byte response blocked by stale guard). */

	sc->scan_request = req;
	sc->scan_in_progress = true;
	/* Use RPU_CMD_SCAN (1) — goes through tier-2 LMAC processor.
	 * Gamely uses this path (NOT pkt_type 0x16 which breaks GPIO).
	 * The LMAC processor handles scan AND WiFi RX frame delivery. */
	ret = sv6160_rpu_send_cmd(sc, cmd, cmd_size, RPU_CMD_SCAN);
	dev_info(sc->dev, "scan sent: %d ch, id=RPU_CMD_SCAN(%d), size=%zu, ret=%d\n",
		 le32_to_cpu(cmd->n_channel), RPU_CMD_SCAN, cmd_size, ret);
	if (ret) {
		sc->scan_request = NULL;
		sc->scan_in_progress = false;
	}

	kfree(cmd);
	return ret;
}

/* Abort scan -- reset firmware scan state machine.
 * The gamely BSP sends RPU_CMD_SCAN_ABORT (2) which goes through the tier-2
 * LMAC processor.  We instead send via FW_PKT_TYPE_SCAN (0x16) with
 * n_channel=0 to re-enter the scan handler directly -- this re-arms
 * scan_pending and the firmware scan loop exits immediately with no channels
 * to process, generating a SCAN_COMPLETE event.  Both approaches are valid. */
int sv6160_rpu_scan_abort(struct sv6160_softc *sc)
{
	struct rpu_cmd_scan cmd;
	int ret;

	memset(&cmd, 0, sizeof(cmd));
	cmd.if_index = cpu_to_le32(sc->vif_index);
	cmd.n_channel = cpu_to_le32(0);

	dev_dbg(sc->dev, "scan abort: sending empty scan via pkt_type=0x%02x\n",
		FW_PKT_TYPE_SCAN);
	ret = sv6160_rpu_send_cmd(sc, &cmd, sizeof(cmd), FW_PKT_TYPE_SCAN);
	if (ret)
		dev_warn(sc->dev, "scan abort: send failed (%d)\n", ret);

	return ret;
}

/* Program channel — with RF PLL pre-tuning via single-channel scan.
 *
 * RPU_CMD_CHANNEL (firmware fcn.0200154a) sends channel config to the
 * LMAC and sets internal state, but does NOT program the RF PLL register
 * at 0x42000034.  Only the scan handler (fcn.02007954) writes the PLL.
 *
 * Fix: send a 1-channel passive scan on the target channel FIRST to
 * program the PLL, then send RPU_CMD_CHANNEL to set firmware state.
 * The SCAN_COMPLETE event from the pretune scan is harmless — the
 * event handler checks sc->scan_request which is NULL for internal scans.
 */
/* (Re)arm the RF PLL on `channel` via a 1-channel passive scan, WITHOUT
 * touching mac80211's scan state (internal — scan_request untouched).  A bare
 * RPU_CMD_CHANNEL does not re-tune the RF at runtime; a SCAN does (this is the
 * native path that hears every channel on hardware). */
static void sv6160_arm_scan_ch(struct sv6160_softc *sc, u32 channel, bool active)
{
	struct rpu_cmd_scan cmd;
	u32 type = active ? SCAN_ACTIVE : SCAN_PASSIVE;

	memset(&cmd, 0, sizeof(cmd));
	cmd.if_index = cpu_to_le32(sc->vif_index);
	/* 1-channel scan: tunes the RF to `channel` (and, with the
	 * MAC-stays-enabled firmware patch, leaves the MAC/PHY powered).
	 * PASSIVE for a one-shot tune; ACTIVE (TXes probe-requests) to keep the
	 * TX chain hot during the connect handshake.  Firmware-generated
	 * probe-request TX is now safe against the TX-status path (per-slot
	 * desc_id verification in sv6160_process_tx_done). */
	cmd.type = cpu_to_le32(type);
	cmd.n_channel = cpu_to_le32(1);
	cmd.channel_list[0] = channel;
	cmd.chan_max_power[0] = 20;
	cmd.chan_flags[0] = type;
	cmd.n_ssids = cpu_to_le32(1);
	sv6160_rpu_send_cmd(sc, &cmd, sizeof(cmd), RPU_CMD_SCAN);
}


/* Raw RPU_CMD_CHANNEL program: build cmd, send, block on CH_PROG_DONE, settle.
 * Split out from sv6160_rpu_channel() so the post-scan-fix wrapper can prime a
 * throwaway channel-program before the real connect channel (see below). */
static int __sv6160_chan_prog(struct sv6160_softc *sc, u32 channel, u32 freq_band)
{
	struct rpu_cmd_channel cmd;
	int ret;

	/* Send RPU_CMD_CHANNEL and then STAY QUIET while the firmware retunes.
	 *
	 * Per firmware RE: RPU_CMD_CHANNEL (handler fcn.0200154a) sets the
	 * channel_active gate (*0x100054E4) and fires CH_PROG_DONE EARLY, then
	 * an ASYNC main-loop worker (fcn.02008d0e -> fcn.02007d16) does the real
	 * work: it waits for the LMAC handshake (0x100054D4==10), programs
	 * RF_PLL (0x42000034) from pll_data (0x100064D0/D4), sets GPIO_ENABLE
	 * bit19 (host RX-wake) and turns the RF on — i.e. this is what actually
	 * enables the receiver.  If the host sends ANY further LMAC command (a
	 * pretune scan, VIF_CFG, SCAN) during this window, it collides with the
	 * retune, pll_data never populates (len stays 0), the RF_PLL write-loop
	 * is skipped, and the PHY is left untuned (deaf receiver).
	 *
	 * The vendor blocks on CH_PROG_DONE (~500ms deadline) + a 50ms settle.
	 * We can't yet reliably observe CH_PROG_DONE on our RX path, so we use a
	 * fixed quiet settle instead — no commands, no SDIO reads.  We also drop
	 * the old "pretune passive scan": the vendor never does it, and its
	 * throw-away RF poke is part of the collision.
	 */
	/* Step the SDIO bus clock per channel BEFORE CMD_CHANNEL, exactly like
	 * the vendor (rpu_prog_channel -> rk915_sdio_set_clock): this is the only
	 * host action the vendor does around CMD_CHANNEL that this fork omitted.
	 * RK3326: 50 MHz default, 30 MHz for ch7/8, 40 MHz for ch9/10 (keeps the
	 * SDIO clock harmonics off the RF).  The set_ios call is issued every
	 * channel program even when the value is unchanged. */
	if (sc->func && sc->func->card && sc->func->card->host) {
		struct mmc_host *host = sc->func->card->host;
		unsigned int hz = 50000000;

		if (channel == 7 || channel == 8)
			hz = 30000000;
		else if (channel == 9 || channel == 10)
			hz = 40000000;
		if (hz > host->f_max)
			hz = host->f_max;

		sdio_claim_host(sc->func);
		host->ios.clock = hz;
		host->ops->set_ios(host, &host->ios);
		sdio_release_host(sc->func);
	}

	memset(&cmd, 0, sizeof(cmd));
	cmd.primary_ch_number = cpu_to_le32(channel);
	cmd.channel_number1 = cpu_to_le32(channel);
	cmd.channel_bw = cpu_to_le32(RPU_CHAN_WIDTH_20_NOHT);
	cmd.freq_band = cpu_to_le32(freq_band);

	/* Vendor model (rpu_prog_channel, rpu_if.c:1679-1690): BLOCK on
	 * RPU_EVENT_CH_PROG_DONE with a 500ms deadline.  We do NOT force-poll
	 * the RX path here — that is what read a stale 28-byte RECV_LEN and
	 * wedged the DW MMC host.  Instead we wait purely on the completion,
	 * which is signalled by the GPIO handler -> rx_work -> process_event
	 * chain when (and only when) the firmware actually asserts host-wake.
	 * If the tier-2 async host-wake gate is shut, this simply times out
	 * (radio deaf, but NO speculative read, so NO wedge) — exactly the
	 * vendor's -1 return.  A COMPLETED wait proves the tier-2 host-wake
	 * path is alive; a timeout proves it is still gated.  We also time the
	 * CH_PROG latency: a vendor COMMIT takes ~52ms (PLL + RF + LMAC handshake)
	 * while a PHY-ready-gate BAIL returns in ~2ms — the discriminating signal
	 * for whether this CHANNEL actually armed the TX chain. */
	reinit_completion(&sc->chan_prog_done);
	{
		ktime_t _t0 = ktime_get();

		ret = sv6160_rpu_send_cmd(sc, &cmd, sizeof(cmd), RPU_CMD_CHANNEL);
		if (ret)
			return ret;

		if (wait_for_completion_timeout(&sc->chan_prog_done,
						msecs_to_jiffies(500)))
			dev_info(sc->dev,
				 "CH_PROG_DONE received (ch=%u) after %lld ms — tier-2 host-wake ALIVE\n",
				 channel, ktime_ms_delta(ktime_get(), _t0));
		else
			dev_warn(sc->dev,
				 "CH_PROG_DONE TIMEOUT (ch=%u) after %lld ms — tier-2 host-wake still gated\n",
				 channel, ktime_ms_delta(ktime_get(), _t0));
	}

	/* CH_PROG_DONE fires EARLY; the RF_PLL program + GPIO RX-wake arming
	 * (bit19) run in an ASYNC firmware worker AFTER it (see the RE note
	 * above).  Settle here — the vendor adds ~50ms (rpu_if.c + serias_read
	 * msleep(50)) — so the retune fully completes before this returns.
	 * Without it, mac80211's very next op after .config (bss_info_changed →
	 * STA_CONN, a VIF_CFG LMAC command ~2ms later) lands MID-RETUNE, collides,
	 * and the receiver is left deaf: TX still works (the AP ACKs our auth) but
	 * no host-wake fires for beacons or the auth response on the fixed
	 * operating channel — so association never completes.  (A longer 300ms
	 * settle was tested and did NOT help: post-scan RF-RX is stuck, not
	 * merely slow — the scan leaves the LMAC unable to re-arm RX no matter
	 * how long we wait.)  NOTE: with rf_arm=0 (no pretune scan) RX now arms
	 * fine; the remaining failure is the TX chain, so this settle is tunable
	 * (chan_settle) to test whether the TX arm needs longer than the pre-auth
	 * VIF_CFG allows. */
	msleep(clamp(mod_chan_settle, 0, 1000));   /* sysfs-writable: bound it */

	/* Turn the receiver back on.
	 *
	 * The channel worker (fcn.02008d0e) enables the RF at 0x02008dc2 to do
	 * its work and DISABLES it again at 0x02008ec2 -- both calls into
	 * rf_enable_disable (fcn.0200076c), confirmed by its only two xrefs.
	 * So a completed RPU_CMD_CHANNEL always leaves the radio off, which is
	 * exactly what the firmware's own RX counter shows: frames stop dead
	 * after CH_PROG_DONE.  The scan handler (fcn.02007aa0) is the only
	 * thing that switched it back on, and the scan-stop path turns it off
	 * again -- hence "reception only while a scan is running".
	 *
	 * An explicit RF re-enable used to follow here; it went with the rf_keep
	 * removal (see that note), so nothing below touches the RF any more. */

	return 0;   /* proceed regardless — same as vendor tolerating -1 */
}

/* Program the operating channel.  Wraps __sv6160_chan_prog() with an RF-arm
 * pretune (see mod_rf_arm): a bare RPU_CMD_CHANNEL does not re-tune the RF PLL
 * at runtime, so pre-tune the RF with a 1-channel passive scan (which the LMAC
 * DOES use to program the PLL) before setting the operating state. */
int sv6160_rpu_channel(struct sv6160_softc *sc, u32 channel, u32 freq_band)
{
	bool arm = mod_rf_arm && !sc->scan_in_progress;

	dev_info(sc->dev, "Channel set: ch=%u band=%u%s\n", channel, freq_band,
		 arm ? " [RF-arm pretune]" : "");
	sc->cur_channel = channel;      /* remembered for VIF_CFG op_channel */

	if (arm) {
		/* Phase 1 — populate the PLL table for this channel via a
		 * 1-channel native RPU_CMD_SCAN.  Firmware RE: the CMD_CHANNEL
		 * worker (fcn.02007d16) reads pll_data (*0x100064D0) to program
		 * the RF and enable the TX chain (LO/divider + calibration +
		 * rf_enable), then ZEROES pll_data.  The LMAC only (re)populates
		 * pll_data in response to a scan/mode2.  So a native 1-ch scan on
		 * the target channel must IMMEDIATELY precede the CHANNEL command
		 * so the worker commits with fresh, channel-correct PLL data.
		 * (This is the operating-channel-arm half of the vendor's connect
		 * sequence; the other half is NOT latching channel_active before
		 * now — see the bring-up note.) */
		sv6160_arm_scan_ch(sc, channel, false);   /* passive: one-shot tune */
		msleep(200);
	}

	/* Phase 2 — RPU_CMD_CHANNEL.  If channel_active (*0x100054E4) is not
	 * already latched (i.e. no earlier CHANNEL this boot), this latches it
	 * and the main-loop worker commits the RF for `channel` from the fresh
	 * pll_data above — programming the TX chain, not just RX. */
	return __sv6160_chan_prog(sc, channel, freq_band);
}

/* Update VIF configuration (BSSID, connect state, etc) */
int sv6160_rpu_vif_cfg(struct sv6160_softc *sc, const u8 *bssid,
		       u32 changed, u8 connect_state, u32 aid, u8 op_channel)
{
	struct rpu_cmd_vif_cfg cmd;

	memset(&cmd, 0, sizeof(cmd));
	cmd.if_index = cpu_to_le32(sc->vif_index);
	cmd.changed_bitmap = cpu_to_le32(changed);

	/* Our own MAC, in EVERY VIF_CFG -- found by byte-diffing this command
	 * against the vendor's on the wire.  The vendor fills vif_addr in on
	 * all three of its pre/post-auth VIF_CFGs (rk915 vif.c passes
	 * uvif->vif->addr to every rpu_prog_vif_* helper); we left the field
	 * zeroed since the struct was written, so the firmware was told our
	 * address was 00:00:00:00:00:00.  RPU_CMD_VIF_CTRL carries vif_addr
	 * too, but FW_PRIV_INIT only ever carries the FIRST OCTET of the MAC,
	 * so VIF_CFG/VIF_CTRL are the only places the firmware can learn the
	 * whole thing -- and without it the LMAC cannot address-match a
	 * unicast frame to us.  Broadcast beacons still arrive, which is
	 * exactly the asymmetry we have been chasing.
	 *
	 * Taken from a copy of vif->addr saved in .add_interface, not from
	 * sc->vif (this command is also sent while the VIF is being torn down,
	 * and dereferencing sc->vif there rebooted the board twice) and not
	 * from wiphy->perm_addr.  perm_addr was wrong: NetworkManager
	 * randomises the MAC per connection, so the address mac80211 actually
	 * puts on the air differs from perm_addr on every single run
	 * (observed: 1a:c7:2a:.., ea:63:0c:.., 82:81:fe:.., 92:ef:e3:..,
	 * 22:4a:25:.., 5e:6e:9c:..).  The firmware was being told an address
	 * that was never ours. */
	memcpy(cmd.vif_addr, sc->vif_addr, 6);

	if (changed & VIF_CFG_BSSID_CHANGED)
		memcpy(cmd.bssid, bssid, 6);

	if (changed & VIF_CFG_CONNECT_STATE) {
		cmd.connect_state = connect_state;
		cmd.aid = cpu_to_le32(aid);
		cmd.op_channel = op_channel;
	}

	if (changed & VIF_CFG_BCN_INT_CHANGED)
		cmd.beacon_interval = cpu_to_le32(sc->beacon_int);

	if (changed & VIF_CFG_SHORTSLOT_CHANGED)
		cmd.use_short_slot = cpu_to_le32(sc->use_short_slot);

	if (changed & VIF_CFG_BASICRATES_CHANGED)
		cmd.basic_rate_set = cpu_to_le32(0x153); /* default b/g rates */

	/* RPU_CMD_VIF_CFG (24) → firmware tier-2 LMAC processor (verified) */
	return sv6160_rpu_send_cmd(sc, &cmd, sizeof(cmd), RPU_CMD_VIF_CFG);
}

/*
 * Send FW_PRIV_INIT — matches gamely BSP exactly.
 *
 * Gamely only sends ONE fw_priv_cmd during normal init: type=6
 * (FW_PRIV_INIT) with MAC byte + fw_skip_rx_pkt_submit=0.
 *
 * The fw_priv_cmd type field is an enum:
 *   1=DUMP_TXRX_COUNT, 2=DUMP_TXRX_BUF, 3=DUMP_REG_INFO,
 *   4=DUMP_FW_LOG, 5=DUMP_TXRX_QUEUE, 6=FW_PRIV_INIT,
 *   7=DUMP_FW_VERSION, 8=FW_SET_PARAMS
 *
 * Previous driver versions also sent type=3 (DUMP_REG_INFO — was
 * incorrectly called "SET_PHY_PARAMS"), type=6 again (duplicate),
 * and type=8 (FW_SET_PARAMS — production mode only). These extra
 * commands caused "rpu hang without ready" firmware errors.
 */
int sv6160_rpu_fw_priv_init(struct sv6160_softc *sc)
{
	/*
	 * Gamely fw_priv_cmd struct layout (from 0001-rk915.patch):
	 *   host_rpu_msg_hdr  hdr;        // 28 bytes
	 *   u32               type;       // 6 = FW_PRIV_INIT
	 *   fw_reg_info        reg_info;  // 16 bytes (unused for type=6)
	 *   int               production_test;
	 *   int               fw_skip_rx_pkt_submit;  // 0 = forward RX
	 *   fw_params          params;    // 8 bytes (unused for type=6)
	 *   int               sniffer;
	 *   u8                wlan_mac_addr;  // first byte of MAC only
	 *   u8                p2p_mac_addr;   // first byte of MAC only
	 */
	struct {
		struct rpu_msg_hdr hdr;
		__le32 type;
		__le32 reg_info[4]; /* fw_reg_info: reg, val, len, rw */
		__le32 production_test;
		__le32 fw_skip_rx_pkt_submit;
		__le32 params_mask;
		u8 params[6]; /* echo_mode..en_wifi_isr_thd */
		__le32 sniffer;
		u8 wlan_mac_addr;
		u8 p2p_mac_addr;
	} __packed cmd;
	int ret;

	memset(&cmd, 0, sizeof(cmd));
	cmd.type = cpu_to_le32(6);  /* FW_PRIV_INIT */
	cmd.fw_skip_rx_pkt_submit = cpu_to_le32(0);
	/* Only the first octet of each MAC fits here.  The vendor derives its
	 * second (P2P) address from the first -- vif_macs[1] = vif_macs[0]
	 * with the locally-administered bit forced on and the MSB stepped by
	 * one unit above the two reserved bits (umac_if.c init_mac_addr) -- so
	 * the two octets it sends differ.  On the wire the vendor's FW_PRIV
	 * carries 0x1e and 0x22 for MAC 1e:28:78:e8:94:15; we were sending
	 * 0x1e twice. */
	cmd.wlan_mac_addr = sc->hw->wiphy->perm_addr[0];
	cmd.p2p_mac_addr = (sc->hw->wiphy->perm_addr[0] | 0x02) + (1 << 2);

	reinit_completion(&sc->cmd_done);
	ret = sv6160_rpu_send_cmd(sc, &cmd, sizeof(cmd),
				  FW_PKT_TYPE_HOST_CMD);
	if (ret)
		return ret;

	/* PURE-IRQ wait (vendor model) — no force-poll (see rpu_reset). */
	if (!wait_for_completion_timeout(&sc->cmd_done, msecs_to_jiffies(1000)))
		dev_warn(sc->dev, "FW_PRIV_INIT no response (pure-IRQ) gpio_irq_count=%u\n",
			 sc->gpio_irq_count);
	else
		dev_info(sc->dev, "FW_PRIV_INIT done (via IRQ) gpio_irq_count=%u\n",
			 sc->gpio_irq_count);

	return 0;
}

/*
 * RPU_CMD_PATCH_FEATURES (id=100) — the vendor sends this unconditionally at
 * bring-up (rk915_patch_features defaults to LMAC_WATCHDOG_PHY_HANG_RESET_ENABLE),
 * right after FW_PRIV_INIT and before TX_POWER (main.c:96-98, rpu_if.c:1163).
 * struct cmd_patch_feature = { hdr; u32 feature_val }.  We omitted it entirely.
 * Fire-and-forget like the vendor (no blocking wait on its response).
 */
int sv6160_rpu_patch_feature(struct sv6160_softc *sc, u32 feature_val)
{
	struct {
		struct rpu_msg_hdr hdr;
		__le32 feature_val;
	} __packed cmd;

	memset(&cmd, 0, sizeof(cmd));
	cmd.feature_val = cpu_to_le32(feature_val);

	/* id=100 → tier-2 LMAC processor (not a tier-1 fast-path value). */
	return sv6160_rpu_send_cmd(sc, &cmd, sizeof(cmd), RPU_CMD_PATCH_FEATURES);
}

/* Send NOP/ping to verify bidirectional firmware data path */
int sv6160_rpu_fw_priv_nop(struct sv6160_softc *sc)
{
	struct {
		struct rpu_msg_hdr hdr;
		__le32 sub_cmd;
	} __packed cmd;
	int ret;

	memset(&cmd, 0, sizeof(cmd));
	cmd.sub_cmd = cpu_to_le32(FW_PRIV_NOP);

	reinit_completion(&sc->cmd_done);

	ret = sv6160_rpu_send_cmd(sc, &cmd, sizeof(cmd), FW_PKT_TYPE_HOST_CMD);
	if (ret)
		return ret;

	if (!sc->is_started) {
		/* Init: poll manually */
		int polls = 10;

		while (polls-- > 0) {
			sv6160_trigger_rx(sc);
			if (wait_for_completion_timeout(&sc->cmd_done,
						       msecs_to_jiffies(100)))
				return 0;
			
		}
		dev_warn(sc->dev, "FW NOP timeout\n");
		return -ETIMEDOUT;
	}

	/* Post-init: poll with delayed stale guard reset */
	{
		int polls = 10;

		while (polls-- > 0) {
			sv6160_trigger_rx(sc);
			if (wait_for_completion_timeout(&sc->cmd_done,
						       msecs_to_jiffies(100)))
				return 0;
			msleep(100);
			/* send_cmd already resets last_recv_len */
		}
		dev_warn(sc->dev, "FW NOP timeout\n");
		return -ETIMEDOUT;
	}
	return 0;
}

/* Program PHY thresholds — one per 2.4GHz channel (14 total).
 * Gamely uses default_phy_threshold=180 for all channels.
 * RPU_CMD_UPD_PHY_THRESH (40) → tier-2 LMAC processor. */
int sv6160_rpu_phy_thresh(struct sv6160_softc *sc)
{
	struct {
		struct rpu_msg_hdr hdr;
		u8 tx_boost;
		u8 ssd_enable;
		u8 spare[2];
		u8 thresholds[14];
	} __packed cmd;
	int i;

	memset(&cmd, 0, sizeof(cmd));
	for (i = 0; i < 14; i++)
		cmd.thresholds[i] = 180;  /* gamely default */

	dev_info(sc->dev, "Setting PHY thresholds (180 all channels)\n");
	return sv6160_rpu_send_cmd(sc, &cmd, sizeof(cmd), 40);
}

/* Program TX power level */
int sv6160_rpu_tx_power(struct sv6160_softc *sc, u32 power_dbm)
{
	struct rpu_cmd_tx_power cmd;

	memset(&cmd, 0, sizeof(cmd));
	cmd.if_index = cpu_to_le32(sc->vif_index);
	cmd.tx_pwr = cpu_to_le32(power_dbm);

	/* RPU_CMD_TX_POWER (10) → firmware tier-2 LMAC processor (verified) */
	return sv6160_rpu_send_cmd(sc, &cmd, sizeof(cmd), RPU_CMD_TX_POWER);
}

/* Configure firmware power save mode */
/* Add or remove one multicast address in the LMAC's filter list.
 * Vendor: rpu_prog_mcast_addr_cfg (rk915 src/rpu_if.c:1194). */
static int sv6160_rpu_mcast_addr_cfg(struct sv6160_softc *sc,
				     const u8 *addr, u32 op)
{
	struct rpu_cmd_mcst_addr_cfg cmd;

	memset(&cmd, 0, sizeof(cmd));
	cmd.op = cpu_to_le32(op);
	ether_addr_copy(cmd.mac_addr, addr);

	return sv6160_rpu_send_cmd(sc, &cmd, sizeof(cmd),
				   RPU_CMD_MCST_ADDR_CFG);
}

/* Enable/disable multicast filtering in the LMAC.  With filtering ENABLED
 * only addresses programmed via MCST_ADDR_CFG are accepted; DISABLED lets all
 * multicast through.  The vendor sends DISABLE whenever the list is empty
 * (umac_if.c configure_filter) -- we sent this command never at all, leaving
 * the filter at whatever the firmware defaults to.
 * Vendor: rpu_prog_mcast_filter_control (rk915 src/rpu_if.c:1213). */
static int sv6160_rpu_mcast_filter_ctrl(struct sv6160_softc *sc, u32 ctrl)
{
	struct rpu_cmd_mcst_filter_ctrl cmd;

	memset(&cmd, 0, sizeof(cmd));
	cmd.ctrl = cpu_to_le32(ctrl);

	return sv6160_rpu_send_cmd(sc, &cmd, sizeof(cmd),
				   RPU_CMD_MCST_FLTR_CTRL);
}

/* Read 4 bytes of firmware memory via HOST_CMD sub-command 3 (DUMP_REG_INFO).
 * struct fw_reg_info { u32 reg; u32 val; u32 len; u32 rw; } lives at offset 32
 * of the fw_priv command (rw 0 = READ_REG).  The firmware answers with
 * RPU_EVENT_FW_PRIV_CMD_DONE carrying a TEXT dump_info{size,end,data[]}.
 *
 * This exists because firmware RE identified specific state we could otherwise
 * only guess at:
 *   0x100064E4  RX kill switch  - if 1, EVERY received frame is freed instead
 *               of delivered (read at 0x02000a0c, tested 0x02000a64)
 *   0x100054E4  channel_active  - set by rpu_cmd_channel (0x0200159a) and never
 *               cleared except by LMAC recovery; while set, RX buffers are NOT
 *               recycled (0x0200242a) so RX starves after ~34 frames
 *   0x1000BAA8  frames seen by the RX loop   (0x020009ec)
 *   0x1000BBA8  frames dropped by the gate   (0x02000aa6)
 */
static int sv6160_rpu_fw_peek(struct sv6160_softc *sc, u32 addr, u32 len)
{
	struct sv6160_fw_priv_cmd cmd;

	/* HOST_CMD sub-command 3 is DUMP_REG_INFO, confirmed by disassembly:
	 * fcn.0200931c dispatches on rw (0x02009356/0x0200935a/0x02009360/
	 * 0x02009366) and rw=0 performs a plain `lw a5, 0(s11)` (0x0200949e)
	 * -- a pure load that writes nothing.  (An earlier comment here
	 * claimed this might be SET_PHY_PARAMS and could damage the radio;
	 * that was wrong.)
	 *
	 * There is NO address validation whatsoever (the only compares in the
	 * function are the length clamp and the loop bounds), so a malformed
	 * request is the real hazard: an unaligned or out-of-window address
	 * takes a load fault into the trap printer and kills the firmware.
	 * Constraints, all enforced by the caller:
	 *   - addr word-aligned, inside 0x10000000..0x1000BBB8 (the firmware's
	 *     own SRAM; the image is dual-mapped, data vaddr - 0x10000000 ==
	 *     file offset)
	 *   - len a multiple of 4, in [4, 1024]  (0x0200946a truncates to whole
	 *     words; 0x020093ce clamps above 1024)
	 * The reply comes back as event id 28 with dump_info at offset 28.
	 */
	if ((addr & 3) || (len & 3) || len < 4 || len > 1024 ||
	    addr < 0x10000000 || addr > 0x1000BBB8 - len) {
		dev_warn(sc->dev,
			 "fw_peek: refusing unaligned/out-of-window addr 0x%08x\n",
			 addr);
		return -EINVAL;
	}

	memset(&cmd, 0, sizeof(cmd));
	cmd.type = cpu_to_le32(FW_PRIV_DUMP_REG_INFO);
	cmd.reg_info[0] = cpu_to_le32(addr);   /* reg  */
	cmd.reg_info[2] = cpu_to_le32(len);    /* len  */
	cmd.reg_info[3] = cpu_to_le32(0);      /* rw = READ_REG */
	sc->fw_info_type = FW_PRIV_DUMP_REG_INFO;

	return sv6160_rpu_send_cmd(sc, &cmd, sizeof(cmd), RPU_CMD_FW_PRIV_CMD);
}

/* Ask the firmware for its own log (HOST_CMD sub-command 4, DUMP_FW_LOG).
 * It answers with the same text dump_info replies as DUMP_REG_INFO, so the
 * existing event-28 handler prints it.  The firmware logs its internal
 * activity ("priv cmd: 3 -> lmac" etc.), which is the most direct statement
 * available of what it thinks is happening while RX is dead. */
static int sv6160_rpu_fw_log(struct sv6160_softc *sc)
{
	struct sv6160_fw_priv_cmd cmd;

	memset(&cmd, 0, sizeof(cmd));
	cmd.type = cpu_to_le32(FW_PRIV_DUMP_FW_LOG);
	sc->fw_info_type = FW_PRIV_DUMP_FW_LOG;
	return sv6160_rpu_send_cmd(sc, &cmd, sizeof(cmd), RPU_CMD_FW_PRIV_CMD);
}


/* The firmware does no address validation on either side of DUMP_REG_INFO, so
 * do it here: an out-of-window access faults into the trap printer and kills
 * the firmware (measured -- reading 0x02000000 took the chip down and cost a
 * dwmmc unbind/bind to recover).  These are the windows firmware/README.md
 * documents; a write outside them is never what we meant. */
static bool sv6160_fw_addr_ok(u32 addr, u32 len)
{
	static const struct { u32 lo, hi; } window[] = {
		{ 0x10000000, 0x1000BBB8 },   /* SRAM: queues, VIF/BSS state    */
		{ 0x40000000, 0x40000200 },   /* SDIO DMA controller            */
		{ 0x40080000, 0x40080200 },   /* interrupt controller           */
		{ 0x40090000, 0x40090100 },   /* WiFi MAC/PHY                   */
		{ 0x42000000, 0x42060000 },   /* RF PLL, watchdog, calibration  */
		{ 0xB4002000, 0xB400C000 },   /* RF calibration tables          */
	};
	int i;

	for (i = 0; i < ARRAY_SIZE(window); i++)
		if (addr >= window[i].lo && addr <= window[i].hi &&
		    len <= window[i].hi - addr)   /* no addr + len wrap */
			return true;
	return false;
}

/* Write one word of firmware memory: DUMP_REG_INFO with rw = WRITE_REG.
 * The vendor exposes exactly this as its debugfs "write_fw_reg=addr,val"
 * (rk915 src/procfs.c), and notes there that writes produce no completion
 * event -- so this is fire-and-forget, unlike the read. */
static int sv6160_rpu_fw_poke(struct sv6160_softc *sc, u32 addr, u32 val)
{
	struct sv6160_fw_priv_cmd cmd;

	if ((addr & 3) || !sv6160_fw_addr_ok(addr, 4)) {
		dev_warn(sc->dev, "FWPOKE refusing 0x%08x (unaligned or outside a known window)\n",
			 addr);
		return -EINVAL;
	}

	memset(&cmd, 0, sizeof(cmd));
	cmd.type = cpu_to_le32(FW_PRIV_DUMP_REG_INFO);
	cmd.reg_info[0] = cpu_to_le32(addr);
	cmd.reg_info[1] = cpu_to_le32(val);
	cmd.reg_info[2] = cpu_to_le32(4);
	cmd.reg_info[3] = cpu_to_le32(1);      /* rw = WRITE_REG */
	sc->fw_info_type = FW_PRIV_DUMP_REG_INFO;

	dev_info(sc->dev, "FWPOKE 0x%08x = 0x%08x\n", addr, val);
	return sv6160_rpu_send_cmd(sc, &cmd, sizeof(cmd), RPU_CMD_FW_PRIV_CMD);
}

/* Apply the fwpoke= list, if this is the moment it asked for.  Callers must be
 * in process context and able to sleep. */
static void sv6160_fw_poke_apply(struct sv6160_softc *sc, int when)
{
	char *buf, *rest, *tok;

	if (!mod_fwpoke || !*mod_fwpoke || mod_fwpoke_when != when)
		return;

	kernel_param_lock(THIS_MODULE);
	buf = kstrdup(mod_fwpoke, GFP_KERNEL);
	kernel_param_unlock(THIS_MODULE);
	if (!buf)
		return;

	rest = buf;
	while ((tok = strsep(&rest, ","))) {
		char *eq = strchr(tok, '=');
		u32 addr, val;

		if (!eq)
			continue;
		*eq = '\0';
		if (kstrtou32(strim(tok), 0, &addr) ||
		    kstrtou32(strim(eq + 1), 0, &val)) {
			dev_warn(sc->dev, "FWPOKE unparsable entry\n");
			continue;
		}
		sv6160_rpu_fw_poke(sc, addr, val);
		msleep(20);
	}
	kfree(buf);
}

/* Ask the firmware for one of its self-report dumps.  Every one of these takes
 * the sub-command alone -- the vendor zeroes the rest of fw_priv_cmd and fills
 * in nothing else (rk915 src/rpu_if.c:954, which only populates extra fields
 * for DUMP_REG_INFO / FW_PRIV_INIT / FW_SET_PARAMS / ENABLE_SNIFFER). */
static int sv6160_rpu_fw_info(struct sv6160_softc *sc, u32 type)
{
	struct sv6160_fw_priv_cmd cmd;

	memset(&cmd, 0, sizeof(cmd));
	cmd.type = cpu_to_le32(type);
	sc->fw_info_type = type;
	return sv6160_rpu_send_cmd(sc, &cmd, sizeof(cmd), RPU_CMD_FW_PRIV_CMD);
}

/* firmware tick is 25ns, so >>2 converts a total to microseconds
 * (rk915 src/procfs.c:472). */
static void sv6160_fw_show_time(struct sv6160_softc *sc, const char *what,
				const struct sv6160_fw_time_info *t)
{
	u32 count = le32_to_cpu(t->count);
	u64 total_us = le64_to_cpu(t->total_time) >> 2;

	dev_info(sc->dev, "FWCNT   %-14s count=%u max=%u total_us=%llu\n",
		 what, count, le32_to_cpu(t->max_time), total_us);
}

/* DUMP_TXRX_COUNT_INFO reply.  crc_ok/crc_err against event_rx_pkt_recv is the
 * point of this: it separates "the PHY hears nothing" from "the PHY hears
 * frames and something downstream discards them". */
static void sv6160_fw_show_txrx_count(struct sv6160_softc *sc,
				      const void *data, u32 len)
{
	const struct sv6160_fw_txrx_count *c = data;

	/* Layout varies by firmware build: this one answers 92 bytes where the
	 * vendor header describes 228, its struct stopping partway through the
	 * per-path timing blocks.  So decode whatever head is present rather than
	 * rejecting the reply for being short, and treat the timing tail as
	 * optional.
	 *
	 * Do not expect anything from it on THIS build: all 92 bytes come back
	 * ZERO, verified after thousands of descriptors.  That kills the one
	 * measurement the TX stall really wants -- cmd_tx_send vs
	 * event_tx_done_recv, the firmware's own account of descriptors taken
	 * versus completed, plus lpw_hang / err_desc_id_* to say whether it knows
	 * it dropped them.  It is the same story as RPU_CMD_MIB_STATS, which
	 * answers with an FW_ERROR (see sv6160_get_survey), and as fw_log, which
	 * is empty even on the vendor driver: this firmware is stripped of its
	 * self-reporting.  Kept decoding in case a future build fills it in. */
	if (len < offsetof(struct sv6160_fw_txrx_count, wifi_isr_info)) {
		dev_info(sc->dev, "FWCNT short reply (%u < %zu)\n", len,
			 offsetof(struct sv6160_fw_txrx_count, wifi_isr_info));
		return;
	}

	dev_info(sc->dev,
		 "FWCNT rx_pkt=%u crc_ok=%u crc_err=%u rx_recv=%u serias=%u\n",
		 le32_to_cpu(c->event_rx_pkt_recv),
		 le32_to_cpu(c->event_rx_pkt_crc_ok),
		 le32_to_cpu(c->event_rx_pkt_crc_err),
		 le32_to_cpu(c->event_rx_recv),
		 le32_to_cpu(c->event_rx_serias));
	dev_info(sc->dev,
		 "FWCNT cmd_send=%u cmd_tx_send=%u event_recv=%u tx_done=%u\n",
		 le32_to_cpu(c->cmd_send), le32_to_cpu(c->cmd_tx_send),
		 le32_to_cpu(c->event_recv),
		 le32_to_cpu(c->event_tx_done_recv));
	dev_info(sc->dev,
		 "FWCNT lpw_hang=%u cnt=%u err_desc lmac=%u host=%u wifi_int_disabled=%u lpw_rx_q_min=%d\n",
		 le16_to_cpu(c->lpw_hang), le16_to_cpu(c->lpw_hang_cnt),
		 le16_to_cpu(c->err_desc_id_lmac),
		 le16_to_cpu(c->err_desc_id_host),
		 le16_to_cpu(c->wifi_int_disabled),
		 (int)le32_to_cpu(c->lpw_rx_q_min));
	if (len < sizeof(*c))
		return;   /* timing tail absent on this firmware */
	sv6160_fw_show_time(sc, "wifi_isr", &c->wifi_isr_info);
	sv6160_fw_show_time(sc, "rx_notify", &c->rx_notify);
	sv6160_fw_show_time(sc, "rx_begin", &c->rx_begin);
	sv6160_fw_show_time(sc, "rx_end", &c->rx_end);
	sv6160_fw_show_time(sc, "rx_interval", &c->rx_interval);
}

/* DUMP_IF_INFO reply -- the firmware's own view of each VIF. */
static void sv6160_fw_show_if_info(struct sv6160_softc *sc,
				   const void *data, u32 len)
{
	static const char * const modes[] = { "STA_BSS", "STA_IBSS", "AP" };
	const struct sv6160_fw_if_info *info = data;
	int i;

	if (len < sizeof(*info)) {
		dev_info(sc->dev, "FWIF short reply (%u < %zu)\n",
			 len, sizeof(*info));
		return;
	}

	dev_info(sc->dev, "FWIF num=%u\n", le32_to_cpu(info->num));
	for (i = 0; i < SV6160_FW_MAX_IF; i++) {
		const struct sv6160_fw_vif_info *v = &info->vif_info[i];
		u32 mode = le32_to_cpu(v->if_mode);

		dev_info(sc->dev,
			 "FWIF  idx=%u ctrl=%s mode=%s conn=%s addr=%pM bssid=%pM key_ctrl=%s key_type=%u\n",
			 le32_to_cpu(v->if_idx),
			 le32_to_cpu(v->if_ctrl) == 1 ? "ADD" : "DEL",
			 mode < ARRAY_SIZE(modes) ? modes[mode] : "UNKNOWN",
			 le32_to_cpu(v->if_conn_sta) == 0 ? "STA_CONN"
							  : "STA_DISCONN",
			 v->if_addr, v->bssid,
			 le32_to_cpu(v->key_ctrl) == 0 ? "ADD" : "DEL",
			 le32_to_cpu(v->key_type));
	}
}

static void sv6160_fwpeek_work_fn(struct work_struct *work)
{
	struct sv6160_softc *sc = container_of(to_delayed_work(work),
					       struct sv6160_softc, fwpeek_work);
	/* Sweep a block of firmware SRAM so the state that gates RX can be
	 * found by DIFFING a sweep taken while RX is alive (during a scan)
	 * against one taken while it is dead (during auth) -- rather than
	 * guessing which address matters. */
	u32 base = (u32)mod_sweep_base, len = 92, off;
	u32 sweep = clamp(mod_sweep_len, 0, 0xBBB8);   /* sysfs-writable: bound it */

	if (!sc->is_rpu_ready)
		goto again;

	if (mod_fwinfo) {
		static const struct {
			int bit;
			u32 type;
			const char *name;
		} dumps[] = {
			{ SV6160_FWINFO_TXRX_COUNT, FW_PRIV_DUMP_TXRX_COUNT_INFO, "txrx_count" },
			{ SV6160_FWINFO_TXRX_BUF,   FW_PRIV_DUMP_TXRX_BUF_INFO,   "txrx_buf" },
			{ SV6160_FWINFO_TXRX_QUEUE, FW_PRIV_DUMP_TXRX_QUEUE_INFO, "txrx_queue" },
			{ SV6160_FWINFO_FW_VERSION, FW_PRIV_DUMP_FW_VERSION,      "fw_version" },
			{ SV6160_FWINFO_MEM_INFO,   FW_PRIV_DUMP_MEM_INFO,        "mem_info" },
			{ SV6160_FWINFO_IF_INFO,    FW_PRIV_DUMP_IF_INFO,         "if_info" },
		};
		int k;

		dev_info(sc->dev, "FWINFO begin mask=0x%x\n", mod_fwinfo);
		for (k = 0; k < ARRAY_SIZE(dumps); k++) {
			if (!(mod_fwinfo & dumps[k].bit))
				continue;
			dev_info(sc->dev, "FWINFO %s\n", dumps[k].name);
			sv6160_rpu_fw_info(sc, dumps[k].type);
			msleep(120);
		}
		goto again;
	}

	if (mod_fwpeek >= 2) {
		int k;

		dev_info(sc->dev, "FWLOG begin\n");
		for (k = 0; k < 8; k++) {     /* log comes back in chunks */
			sv6160_rpu_fw_log(sc);
			msleep(80);
		}
		goto again;
	}

	dev_info(sc->dev, "FWSWEEP begin base=0x%08x len=%u\n", base, sweep);
	for (off = 0; off + 4 <= sweep; off += len) {
		/* Clamp the last chunk to the requested region, rounded down
		 * to a whole word -- the peek rejects anything else, and a
		 * region like the 0x1000BA98 statistics block is not a
		 * multiple of the chunk size. */
		u32 this_len = min_t(u32, len, sweep - off) & ~3u;

		sv6160_rpu_fw_peek(sc, base + off, this_len);
		msleep(60);
	}
again:
	if (mod_fwpeek || mod_fwinfo)
		schedule_delayed_work(&sc->fwpeek_work, msecs_to_jiffies(500));
}


/* Send RPU_CMD_ROC_CTRL for remain-on-channel */
int sv6160_rpu_roc(struct sv6160_softc *sc, u32 ctrl, u32 channel,
		   u32 duration, u32 type)
{
	struct rpu_cmd_roc cmd;

	memset(&cmd, 0, sizeof(cmd));
	cmd.roc_ctrl = cpu_to_le32(ctrl);
	cmd.roc_channel = cpu_to_le32(channel);
	cmd.roc_duration = cpu_to_le32(duration);
	cmd.roc_type = cpu_to_le32(type);

	/* RPU_CMD_ROC_CTRL (22) hits FW_PKT_TYPE_SCAN fast-path — the scan
	 * handler's RF channel setup is appropriate for remain-on-channel.
	 * This matches gamely BSP behavior (verified). */
	return sv6160_rpu_send_cmd(sc, &cmd, sizeof(cmd), RPU_CMD_ROC_CTRL);
}

/* ===================================================================
 * RPU Event Processing
 *
 * Events arrive via the SDIO FIFO. The RX worker reads them
 * and dispatches based on the event ID in the header.
 * =================================================================== */

/* Feed one received frame's RSSI into our own connection-quality monitor.
 *
 * This stands in for mac80211's ieee80211_handle_beacon_sig(), which cannot
 * work here because the firmware delivers no beacons while associated.  Same
 * shape as mac80211's: an exponential average of the AP's RSSI, with an event
 * raised on each threshold crossing.  Runs from the RX path, so it must not
 * sleep -- ieee80211_cqm_rssi_notify() is safe from atomic context.
 */
static void sv6160_cqm_sample(struct sv6160_softc *sc,
			      const struct ieee80211_hdr *wh, s8 signal)
{
	int avg;

	if (mod_cqm < 2 || !sc->assoc || !sc->cqm_thold || !sc->vif)
		return;
	/* Only the AP we are associated to says anything about link quality. */
	if (is_zero_ether_addr(sc->cqm_bssid) ||
	    !ether_addr_equal(wh->addr2, sc->cqm_bssid))
		return;

	/* EWMA in 1/8 dBm units. */
	if (!sc->cqm_avg_valid) {
		sc->cqm_avg_q3 = signal * 8;
		sc->cqm_avg_valid = true;
	} else {
		sc->cqm_avg_q3 += (signal * 8 - sc->cqm_avg_q3) / 8;
	}
	sc->cqm_samples++;
	avg = sc->cqm_avg_q3 / 8;

	if (sc->cqm_last_event >= 0 &&
	    avg < sc->cqm_thold - (int)sc->cqm_hyst) {
		sc->cqm_last_event = -1;
		sc->cqm_events++;
		/* Print the level actually crossed, not the bare threshold:
		 * the trigger is thold - hyst, and logging "-46 below -40"
		 * when the real gate was -45 reads like an off-by-something. */
		dev_info(sc->dev,
			 "CQM: RSSI %d dBm below %d dBm (thold %d - hyst %u) -> LOW\n",
			 avg, sc->cqm_thold - (int)sc->cqm_hyst,
			 sc->cqm_thold, sc->cqm_hyst);
		ieee80211_cqm_rssi_notify(sc->vif,
					  NL80211_CQM_RSSI_THRESHOLD_EVENT_LOW,
					  avg, GFP_ATOMIC);
	} else if (sc->cqm_last_event <= 0 &&
		   avg > sc->cqm_thold + (int)sc->cqm_hyst) {
		sc->cqm_last_event = 1;
		sc->cqm_events++;
		dev_info(sc->dev,
			 "CQM: RSSI %d dBm above %d dBm (thold %d + hyst %u) -> HIGH\n",
			 avg, sc->cqm_thold + (int)sc->cqm_hyst,
			 sc->cqm_thold, sc->cqm_hyst);
		ieee80211_cqm_rssi_notify(sc->vif,
					  NL80211_CQM_RSSI_THRESHOLD_EVENT_HIGH,
					  avg, GFP_ATOMIC);
	}
}

/*
 * Trim trailing padding from beacon/probe response IE region.
 *
 * The SV6160 firmware truncates large frames at 452 bytes (68 hdr + 384
 * payload), padding with zeros.  Trailing 00 00 bytes form a ghost SSID IE
 * (tag=0, len=0) that causes iwd to overwrite the real SSID with an empty
 * one.  Walk the IE chain and trim: (1) any incomplete trailing IE, and
 * (2) any trailing all-zero IEs that are clearly firmware padding.
 */
static void sv6160_trim_beacon_ies(struct sk_buff *skb)
{
	struct ieee80211_hdr *hdr = (struct ieee80211_hdr *)skb->data;
	unsigned int hdr_len;
	const u8 *ies;
	unsigned int ies_len, pos = 0, last_nonzero = 0;

	if (!ieee80211_is_beacon(hdr->frame_control) &&
	    !ieee80211_is_probe_resp(hdr->frame_control))
		return;

	/* 802.11 header + fixed fields: timestamp(8) + interval(2) + cap(2) */
	hdr_len = ieee80211_hdrlen(hdr->frame_control) + 12;
	if (skb->len <= hdr_len)
		return;

	ies = skb->data + hdr_len;
	ies_len = skb->len - hdr_len;

	/* Walk the IE chain.  Track the end of the last IE whose tag byte
	 * is nonzero — any trailing tag-0 IEs with zero-length data are
	 * firmware zero-padding, not real SSID IEs (the real SSID IE is
	 * always the first IE in a beacon). */
	while (pos + 1 < ies_len) {
		unsigned int ie_len = 2 + ies[pos + 1];

		if (pos + ie_len > ies_len)
			break;  /* truncated IE — stop here */

		if (ies[pos] != 0)
			last_nonzero = pos + ie_len;

		pos += ie_len;
	}

	/* If the only IEs are SSID (tag 0), keep them — don't trim a
	 * legitimate hidden-SSID-only beacon.  Otherwise trim trailing
	 * zero-tag IEs and any orphan bytes. */
	if (last_nonzero && last_nonzero < skb->len - hdr_len)
		skb_trim(skb, hdr_len + last_nonzero);
	else if (pos < ies_len)
		skb_trim(skb, hdr_len + pos);
}

void sv6160_rpu_rx_frame(struct sv6160_softc *sc, struct sk_buff *skb)
{
	struct rpu_rx_pkt rxinfo;
	struct rpu_msg_hdr *hdr;
	struct ieee80211_rx_status *rx_status;
	struct ieee80211_hdr *wh;
	struct ieee80211_supported_band *band;
	int i;

	if (skb->len < sizeof(struct rpu_rx_pkt)) {
		dev_warn(sc->dev, "rx_frame: too short %u < %zu\n",
			 skb->len, sizeof(struct rpu_rx_pkt));
		dev_kfree_skb(skb);
		return;
	}

	/* Copy RX info before stripping — we need it after skb_pull */
	memcpy(&rxinfo, skb->data, sizeof(struct rpu_rx_pkt));
	hdr = (struct rpu_msg_hdr *)skb->data;


	/*
	 * QoS vs non-QoS frame stripping (from stolen rx.c):
	 * more_cmd_data != 0 means QoS frame — firmware overwrites the
	 * 2 reserved bytes with data to maintain 4-byte alignment of total
	 * length and 2-byte alignment of starting address for mac80211.
	 */
	if (le32_to_cpu(hdr->more_cmd_data) == 0) {
		/* Non-QoS: strip entire RX header */
		skb_pull(skb, sizeof(struct rpu_rx_pkt));
	} else {
		/* QoS: strip header minus 2 bytes, trim 2 from end */
		skb_pull(skb, sizeof(struct rpu_rx_pkt) - 2);
		skb_trim(skb, skb->len - 2);
	}


	if (skb->len < 10) {
		dev_warn(sc->dev, "rx_frame: too short after strip: %u\n", skb->len);
		dev_kfree_skb(skb);
		return;
	}

	sv6160_trim_beacon_ies(skb);

	wh = (struct ieee80211_hdr *)skb->data;

	rx_status = IEEE80211_SKB_RXCB(skb);
	memset(rx_status, 0, sizeof(*rx_status));

	/* Channel and frequency */
	rx_status->band = NL80211_BAND_2GHZ;
	rx_status->freq = ieee80211_channel_to_frequency(
		rxinfo.channel ? rxinfo.channel : 1, NL80211_BAND_2GHZ);

	/*
	 * RSSI: firmware reports as unsigned char dBm value.
	 * Stolen assigns directly: rx_status.signal = rx_control_info.rssi
	 * For mac80211 SIGNAL_DBM, this should be a signed dBm value.
	 * Firmware likely stores as signed byte (e.g., -70 = 0xBA).
	 */
	rx_status->signal = (s8)rxinfo.rssi;

	/* What is actually arriving, and what the firmware says about it.
	 * After the WPA keys go in, 39 RX events arrived and not one frame
	 * reached anything useful -- but RXCH only logs beacons/auth/assoc, so
	 * that told us nothing.  Log every frame's type, protected bit and the
	 * firmware's per-packet status before any of them can be dropped. */
	/* NOT ratelimited: net_ratelimit() caps at ~10 messages per interval,
	 * which silently truncated the first attempt at this measurement and
	 * made "zero frames after the keys" look like a finding. */
	/* Dump a protected data frame so the IV question can be settled by
	 * looking: if the LLC/SNAP header (aa aa 03 00 00 00) sits immediately
	 * after the 802.11 header then the firmware stripped the CCMP IV and we
	 * must say RX_FLAG_IV_STRIPPED, otherwise mac80211 strips 8 bytes of
	 * real payload and the frame silently becomes garbage. */
	if (mod_wt_trace && ieee80211_has_protected(wh->frame_control) &&
	    ieee80211_is_data(wh->frame_control)) {
		/* Header plus 8 bytes: enough to see whether an IV sits after the
		 * 802.11 header, none of the decrypted payload. */
		print_hex_dump(KERN_INFO, "RXDATA ", DUMP_PREFIX_NONE, 40, 1,
			       skb->data,
			       min_t(u32, skb->len,
				     ieee80211_hdrlen(wh->frame_control) + 8),
			       false);
		/* Tail too: with RX_FLAG_DECRYPTED and no RX_FLAG_MIC_STRIPPED,
		 * mac80211 removes 8 bytes from the end as the CCMP MIC.  If
		 * the firmware already stripped it, that eats real payload and
		 * the frame is quietly malformed -- which is what "frames
		 * arrive but the netdev counters never move" looks like.  For
		 * an ARP request the plaintext is known, so the tail says
		 * whether a MIC is really there. */
		if (skb->len > 8)   /* the 8 bytes where a CCMP MIC would sit */
			print_hex_dump(KERN_INFO, "RXTAIL ", DUMP_PREFIX_NONE,
				       8, 1, skb->data + skb->len - 8, 8,
				       false);
	}

	dev_dbg(sc->dev,
			 "RXF: fc=0x%04x %s%s pkt_status=%u len=%u\n",
			 le16_to_cpu(wh->frame_control),
			 ieee80211_is_data(wh->frame_control) ? "data" :
			 ieee80211_is_mgmt(wh->frame_control) ? "mgmt" : "ctrl",
			 ieee80211_has_protected(wh->frame_control) ?
				" PROTECTED" : "",
			 rxinfo.rx_pkt_status, skb->len);

	/* Decryption flags — only set when frame was actually encrypted.
	 * rx_pkt_status=0 means either "success" or "not encrypted".
	 * For beacons/probes (which are always unencrypted), don't
	 * set RX_FLAG_DECRYPTED — it confuses mac80211 and may cause
	 * scan results to be dropped. Only set for data frames. */
	if (rxinfo.rx_pkt_status == RX_MIC_FAILURE_TKIP) {
		rx_status->flag |= RX_FLAG_MMIC_ERROR;
	} else if (rxinfo.rx_pkt_status == RX_MIC_FAILURE_CCMP) {
		dev_kfree_skb(skb);
		return;
	} else if (ieee80211_has_protected(wh->frame_control)) {
		/* The firmware decrypted this frame -- rx_pkt_status is
		 * RX_MIC_SUCCESS -- but the Protected bit is still set in the
		 * header.  Without RX_FLAG_DECRYPTED mac80211 takes that at
		 * face value and tries to decrypt already-plaintext payload,
		 * which fails the integrity check and drops the frame.
		 *
		 * Measured: after the WPA handshake completes, 550 frames
		 * arrived as "data PROTECTED pkt_status=0" and not one reached
		 * the stack, so DHCP never completed and the supplicant gave
		 * up.  The comment that used to sit here said to set this for
		 * data frames; the code never did. */
		rx_status->flag |= RX_FLAG_DECRYPTED;
	}

	/* Rate index mapping */
	if (rxinfo.rate_flags & ENABLE_11N_FORMAT) {
		/* HT rate */
		rx_status->rate_idx = rxinfo.rate_or_mcs & 0x7f;
		rx_status->encoding = RX_ENC_HT;
	} else {
		/* Legacy rate — find matching bitrate */
		band = sc->hw->wiphy->bands[NL80211_BAND_2GHZ];
		if (band) {
			for (i = 0; i < band->n_bitrates; i++) {
				if (rxinfo.rate_or_mcs == band->bitrates[i].hw_value) {
					rx_status->rate_idx = i;
					break;
				}
			}
		}
	}

	/* Beacon timestamp for TSF synchronization */
	if (ieee80211_is_beacon(wh->frame_control)) {
		rx_status->mactime = get_unaligned_le64(rxinfo.timestamp);
		rx_status->flag |= RX_FLAG_MACTIME_START;
	}

	rx_status->antenna = 0;

	sv6160_mark_active(sc);

	wh = (struct ieee80211_hdr *)skb->data;
	{
		__le16 fc = wh->frame_control;
		bool is_bcn = ieee80211_is_beacon(fc);
		bool is_auth = ieee80211_is_auth(fc);
		bool is_assocresp = ieee80211_is_assoc_resp(fc);

		/* Beacons only at debug level: one printk per received beacon is
		 * hundreds of lines a second on a busy band during a scan. */
		if (is_bcn)
			dev_dbg(sc->dev,
				"RXCH: BCN bssid=%pM sa=%pM rxinfo.ch=%u freq=%u\n",
				wh->addr3, wh->addr2, rxinfo.channel,
				rx_status->freq);
		else if (is_auth || is_assocresp)
			dev_info(sc->dev,
				 "RXCH: %s bssid=%pM sa=%pM rxinfo.ch=%u freq=%u\n",
				 is_auth ? "AUTH" : "ASSOCRESP",
				 wh->addr3, wh->addr2, rxinfo.channel,
				 rx_status->freq);
	}
	/* mac80211 WARNs per frame delivered after .stop (rx.c: !local->started).
	 * The firmware keeps running through an ifdown and the IRQ thread stays
	 * live, so a frame can land here after mac_stop; drop it. */
	if (!sc->is_started) {
		dev_kfree_skb(skb);
		return;
	}
	/* Must run before ieee80211_rx_irqsafe(), which consumes the skb. */
	sv6160_cqm_sample(sc, wh, rx_status->signal);
	ieee80211_rx_irqsafe(sc->hw, skb);
}

/*
 * Process RX_SERIAS (event 30) — aggregated batch of RX frames.
 * Format: cmd_rx_ctrl header (magic 0x3412ccff, pkt_count, pkt_len[])
 *         followed by concatenated individual RPU events.
 * Each event's length field upper 16 bits = next packet length.
 */
void sv6160_rpu_process_rx_batch(struct sv6160_softc *sc, struct sk_buff *skb)
{
	struct sv6160_rx_batch_hdr *batch;
	struct rpu_msg_hdr *hdr;
	u32 pkt_count;
	u8 *ptr;
	u32 offset;
	int i;

	if (skb->len < sizeof(struct sv6160_rx_batch_hdr)) {
		dev_warn(sc->dev, "RX_SERIAS: too short (%u bytes)\n", skb->len);
		dev_kfree_skb(skb);
		return;
	}

	batch = (struct sv6160_rx_batch_hdr *)skb->data;
	sc->serias_next_len = 0;

	/* Verify magic in hal_data */
	if (get_unaligned_le32(batch->hdr.hal_data) != RX_SERIAS_MAGIC) {
		dev_warn(sc->dev, "RX_SERIAS: bad magic 0x%08x\n",
			 get_unaligned_le32(batch->hdr.hal_data));
		dev_kfree_skb(skb);
		return;
	}

	pkt_count = le32_to_cpu(batch->pkt_count);
	if (pkt_count == 0 || pkt_count > SV6160_MAX_AGG_PACKETS) {
		dev_warn(sc->dev, "RX_SERIAS: bad count %u\n", pkt_count);
		dev_kfree_skb(skb);
		return;
	}

	dev_dbg(sc->dev, "RX_SERIAS: %u packets, skb_len=%u\n",
		 pkt_count, skb->len);

	/* Skip past the batch header to the first event */
	offset = ALIGN(sizeof(struct sv6160_rx_batch_hdr), 4);
	ptr = skb->data + offset;

	for (i = 0; i < pkt_count; i++) {
		struct sk_buff *sub_skb;
		u32 pkt_len;

		if (offset >= skb->len)
			break;

		pkt_len = le16_to_cpu(batch->pkt_len[i]);
		/* Shorter than the header it is about to read AND rewrite is not a
		 * sub-packet, it is a write past the aggregate's tail. */
		if (pkt_len < sizeof(struct rpu_msg_hdr) ||
		    offset + pkt_len > skb->len) {
			dev_info(sc->dev, "RX_SERIAS[%d]: stop — len=%u offset=%u total=%u\n",
				 i, pkt_len, offset, skb->len);
			break;
		}

		/* Each sub-packet's length field carries the NEXT packet's
		 * length in its upper 16 bits.  Mask it off for the sub-event,
		 * but keep the one the LAST sub-packet carries: that is the
		 * batch's chain pointer, and the firmware will not re-assert
		 * host-wake until whatever it points at has been read
		 * (hal_io.c rk915_serias_read). */
		hdr = (struct rpu_msg_hdr *)ptr;
		sc->serias_next_len = le32_to_cpu(hdr->length) >> 16;
		hdr->length = cpu_to_le32(le32_to_cpu(hdr->length) & 0x0000FFFF);

		dev_dbg(sc->dev, "RX_SERIAS[%d]: id=%u len=%u\n",
			 i, le32_to_cpu(hdr->id), pkt_len);
		/* Clone this sub-event into its own skb */
		sub_skb = dev_alloc_skb(pkt_len);
		if (!sub_skb)
			break;

		skb_put_data(sub_skb, ptr, pkt_len);
		sv6160_rpu_process_event(sc, sub_skb);

		offset += pkt_len;
		ptr += pkt_len;
	}

	/* Only the LAST sub-packet's upper length half is the chain pointer.
	 * Any earlier exit (inconsistent length, allocation failure) left
	 * serias_next_len holding a sub-packet's in-aggregate "next", which the
	 * drain then read as a chain link the firmware never queued -- the -110
	 * that wedges the controller.  Stop the chain instead. */
	if (i < pkt_count) {
		dev_warn_ratelimited(sc->dev,
				     "RX_SERIAS: truncated at %d of %u, chain stopped\n",
				     i, pkt_count);
		sc->serias_next_len = 0;
	}

	dev_kfree_skb(skb);
}

static void sv6160_process_tx_done(struct sv6160_softc *sc,
				   struct sk_buff *skb)
{
	struct rpu_event_tx_done *tx_done;
	struct sk_buff *tx_skb;
	struct ieee80211_tx_info *info;
	struct sk_buff *batch[SV6160_TX_BATCH_MAX - 1] = { NULL };
	u32 desc_id;
	int slot, i, nframes, r;
	bool matched;
	u8 status, retries, rate;

	if (skb->len < sizeof(*tx_done)) {
		/* Dropped before any accounting, so such a completion used to
		 * be invisible: the descriptor ledger showed sent > seen and
		 * looked exactly like a completion the firmware never sent. */
		sc->txs_done_short++;
		if (!sc->txs_done_short_len)
			sc->txs_done_short_len = skb->len;
		dev_dbg(sc->dev, "TX_DONE: short event (%u bytes)\n", skb->len);
		goto out;
	}

	tx_done = (struct rpu_event_tx_done *)skb->data;
	desc_id = le32_to_cpu(tx_done->descriptor_id);
	sc->txs_done_events++;
	if (desc_id < SV6160_NUM_TX_DESCS) {
		sc->txs_seen_desc[desc_id]++;
		/* A completion for a quarantined id means the firmware has
		 * finished with it after all, which is better evidence than any
		 * timeout -- release it now rather than idling the descriptor
		 * for the rest of the hold-off. */
		if (sc->tx_quarantine[desc_id]) {
			/* The deadline is retire_time + the hold-off, so the
			 * retire time is recoverable without keeping a second
			 * array: how late this completion is tells us directly
			 * whether tx_stall_ms gave up too early. */
			unsigned long retired = sc->tx_quarantine[desc_id] -
				msecs_to_jiffies(mod_tx_quarantine_ms);
			u32 late = jiffies_to_msecs(jiffies - retired);

			if (late > sc->txs_latecomp_max_ms)
				sc->txs_latecomp_max_ms = late;
			sc->txs_latecomp_sum_ms += late;
			sc->txs_latecomp_n++;
			sc->tx_quarantine[desc_id] = 0;
			sc->txs_quarantine_freed++;
		}
	}

	dev_dbg(sc->dev,
		"TX_DONE: desc_id=%u queue=%u pdout=%u status=[%u,%u,%u,%u] retries=[%u,%u,%u,%u] rate=[%u,%u,%u,%u]\n",
		 desc_id, tx_done->queue, tx_done->pdout_voltage,
		 tx_done->frm_status[0], tx_done->frm_status[1],
		 tx_done->frm_status[2], tx_done->frm_status[3],
		 tx_done->retries_num[0], tx_done->retries_num[1],
		 tx_done->retries_num[2], tx_done->retries_num[3],
		 tx_done->rate[0], tx_done->rate[1],
		 tx_done->rate[2], tx_done->rate[3]);

	/* Only entry 0 belongs to this descriptor.
	 *
	 * A TX_DONE carries SV6160_MAX_TX_CMDS(16) per-frame status entries
	 * because one descriptor CAN carry that many frames -- the vendor packs
	 * skb_queue_len(txq) frames into one and sets num_frames_per_desc to
	 * match (rpu_if.c:1881).  We always send exactly one
	 * (num_frames_per_desc = 1), so entries 1..15 belong to nobody.
	 *
	 * Walking them and mapping entry i onto descriptor desc_id + i was
	 * unfounded, and the guard written to make it safe --
	 * `tx_pending_desc[slot] != desc_id + i` -- cannot reject anything at
	 * all: slot is (desc_id + i) % 64 and every id we hand out is below 12,
	 * so tx_pending_desc[slot] is always exactly slot once used and the
	 * comparison is a tautology.  What actually kept it from completing a
	 * neighbouring AC's frame was luck: the break on the first empty slot
	 * carrying a zero status.  Every capture taken shows entry 0 matching
	 * and no entry above 0 ever completing a real frame
	 * (tx_done_entries == 2 x tx_done_events, tx_skip_noskb ==
	 * tx_done_events, and seen == done on every descriptor), so bounding
	 * the walk changes nothing observable and removes the hazard. */
	/* frm_status[i] describes frame i WITHIN this descriptor.
	 *
	 * That is the firmware's actual contract -- the vendor walks
	 * frm_status[pkt] for pkt < num_frames_per_desc (tx.c:807) -- and it is
	 * what makes a batched descriptor completable.  This used to map entry
	 * i onto DESCRIPTOR desc_id + i, "guarded" by
	 * tx_pending_desc[slot] != desc_id + i, which could never reject
	 * anything: slot is (desc_id + i) % 64 and every id we hand out is
	 * below 12, so the comparison was a tautology and only the break on the
	 * first empty slot kept it from completing a neighbouring AC's frame. */
	slot = desc_id % SV6160_TX_PENDING_MAX;
	tx_skb = READ_ONCE(sc->tx_pending[slot]);

	if (!tx_skb || desc_id >= SV6160_NUM_TX_DESCS ||
	    sc->tx_pending_desc[slot] != desc_id) {
		if (!tx_skb)
			sc->txs_skip_noskb++;
		else
			sc->txs_skip_descmiss++;
		goto out;
	}

	/* Frame 0 is the ownership token for the whole batch: claim it
	 * atomically, because the stall resync may be retiring this very
	 * descriptor and exactly one of us may own these skbs. */
	if (cmpxchg(&sc->tx_pending[slot], tx_skb, NULL) != tx_skb)
		goto out;

	nframes = sc->tx_batch_n[desc_id] + 1;
	sc->txs_done_entries += nframes;

	/* Take the rest of the batch BEFORE handing the descriptor back --
	 * the worker can reuse this id the moment the token is free and would
	 * overwrite tx_batch[desc_id] underneath us. */
	for (i = 0; i + 1 < nframes; i++) {
		batch[i] = sc->tx_batch[desc_id][i];
		sc->tx_batch[desc_id][i] = NULL;
	}
	sc->tx_batch_n[desc_id] = 0;

	if (sc->tx_desc_jiffies[desc_id]) {
		u32 ms = jiffies_to_msecs(jiffies - sc->tx_desc_jiffies[desc_id]);

		sc->txs_done_n++;
		sc->txs_done_ms_sum += ms;
		if (ms > sc->txs_done_ms_max)
			sc->txs_done_ms_max = ms;
	} else {
		/* The stamp was cleared, so a resync had already retired this
		 * descriptor: a genuinely late completion, i.e. the stall
		 * window was too short. */
		sc->txs_late++;
	}

	sc->txs_done_desc[desc_id]++;
	sc->last_tx_done = jiffies;
	sc->txs_resync_runs = 0;

	/* Hand the descriptor back and let the worker run again -- it may have
	 * parked frames waiting for exactly this. */
	sv6160_free_token(sc, desc_id);
	ieee80211_wake_queues(sc->hw);
	schedule_work(&sc->tx_work);

	for (i = 0; i < nframes; i++) {
		struct sk_buff *f = i ? batch[i - 1] : tx_skb;

		if (!f)
			continue;

		status  = tx_done->frm_status[i];
		retries = tx_done->retries_num[i];
		rate    = tx_done->rate[i];

		info = IEEE80211_SKB_CB(f);
		ieee80211_tx_info_clear_status(info);

		if (status == TX_DONE_STAT_SUCCESS)
			info->flags |= IEEE80211_TX_STAT_ACK;
		else
			sc->txs_tx_failed++;

		sc->txs_retry_hist[min_t(u8, retries, 7)]++;
		sc->txs_retry_sum += retries;
		sc->txs_retry_n++;

		/* Report each frame as an ordinary MPDU, not as part of an
		 * A-MPDU, because that is what we can actually describe: the
		 * firmware gives us a per-frame frm_status, not a BlockAck
		 * bitmap, and we hand every frame to mac80211 individually.
		 *
		 * This matters enormously.  ieee80211_tx_info_clear_status()
		 * does NOT clear info->flags, so IEEE80211_TX_CTL_AMPDU survives
		 * from the control path, and minstrel_ht opens with
		 *
		 *   if ((info->flags & IEEE80211_TX_CTL_AMPDU) &&
		 *       !(info->flags & IEEE80211_TX_STAT_AMPDU))
		 *           return;
		 *
		 * -- "aggregated but doesn't carry status info".  Since TX
		 * batching marks nearly every data frame TX_CTL_AMPDU, rate
		 * control was throwing away the status for almost all of them
		 * and never learned that high rates work.  Measured: minstrel
		 * sat at MCS 1 (13-19 Mbit/s) at -52 dBm giving ~680 kB/s, while
		 * forcing fixed_mcs=7 on the same link gave 1.6 MB/s with
		 * tx_failed 0 -- so the rate was available all along and only
		 * the feedback was missing.  The vendor clears exactly these two
		 * flags for the same reason (tx.c tx_status). */
		info->flags &= ~IEEE80211_TX_STAT_AMPDU;
		info->flags &= ~IEEE80211_TX_CTL_AMPDU;

		/* Report the attempt count against the rate CHAIN mac80211 gave
		 * us -- do not overwrite the chain.
		 *
		 * ieee80211_tx_info_clear_status() deliberately preserves
		 * status.rates[].idx/flags (they alias control.rates) and zeroes
		 * only the counts, "since you need to fill that in anyway".  We
		 * were overwriting rates[0] with whatever rate the firmware
		 * reported and setting rates[1].idx = -1, which threw that chain
		 * away: minstrel_ht could no longer attribute attempts to the
		 * rates it had asked for, so its per-rate statistics never
		 * improved and it parked the link low.  Measured before this:
		 * MCS 2 / 19.5 Mbit/s at -53 dBm, where MCS 7 is reachable.
		 *
		 * The vendor does exactly this -- walk the chain, set the count
		 * on the entry the firmware actually used (tx.c tx_status).  It
		 * only ever inspects index 0 because its get_rate fills all four
		 * slots with the same rate; ours come from mac80211 and differ,
		 * so walk the whole chain. */
		if (rate & MARK_RATE_AS_MCS)
			sc->txs_use_mcs[rate & 0xf]++;
		else if (rate > 0)
			sc->txs_use_legacy++;
		else
			sc->txs_use_none++;

		matched = false;
		for (r = 0; r < IEEE80211_TX_MAX_RATES; r++) {
			struct ieee80211_tx_rate *tr = &info->status.rates[r];

			if (tr->idx < 0)
				break;

			if (rate & MARK_RATE_AS_MCS) {
				if ((tr->flags & IEEE80211_TX_RC_MCS) &&
				    (tr->idx & 0x7f) == (rate & 0x7f))
					matched = true;
			} else if (rate > 0) {
				struct ieee80211_supported_band *band =
					sc->hw->wiphy->bands[info->band];

				if (!(tr->flags & IEEE80211_TX_RC_MCS) && band &&
				    tr->idx < band->n_bitrates &&
				    band->bitrates[tr->idx].hw_value == rate)
					matched = true;
			}

			if (matched) {
				tr->count = retries + 1;
				break;
			}
		}
		/* Firmware used something outside the chain (or reported no
		 * rate): still tell mac80211 the frame was attempted, or rate
		 * control sees no samples at all. */
		if (matched)
			sc->txs_rate_match++;
		else
			sc->txs_rate_nomatch++;
		if (!matched && info->status.rates[0].idx >= 0)
			info->status.rates[0].count = retries + 1;

		dev_dbg(sc->dev,
			"TX_DONE desc=%u frame %d/%d status=%u retries=%u rate=0x%02x\n",
			desc_id, i, nframes, status, retries, rate);

		ieee80211_tx_status_irqsafe(sc->hw, f);

		if (atomic_dec_return(&sc->tx_outstanding) <
		    SV6160_TX_PENDING_MAX - 8)
			ieee80211_wake_queues(sc->hw);
	}

out:
	dev_kfree_skb(skb);
}

void sv6160_rpu_process_event(struct sv6160_softc *sc, struct sk_buff *skb)
{
	struct rpu_msg_hdr *hdr = (struct rpu_msg_hdr *)skb->data;
	u32 event;

	/* Every handler below reads the header.  The batch parser and the drain
	 * bound their lengths now; this is the last line of defence against a
	 * runt reading the allocation's slack as an event id. */
	if (skb->len < sizeof(*hdr)) {
		dev_warn_ratelimited(sc->dev, "RPU: runt event (%u bytes)\n",
				     skb->len);
		dev_kfree_skb(skb);
		return;
	}
	event = le32_to_cpu(hdr->id) & 0xffff;

	dev_dbg(sc->dev, "EVENT: id=%u len=%u skb_len=%u\n",
		 event, le32_to_cpu(hdr->length) & 0xffff, skb->len);

	/* Census every event the firmware delivers, and the smallest one seen
	 * per id.  A completion that never reaches the TX_DONE handler because
	 * it arrived shorter than sizeof(struct rpu_event_tx_done) is
	 * indistinguishable, from the descriptor ledger alone, from one the
	 * firmware never sent; this tells the two apart. */
	/* Ordered trace of the first events, so a stalled run can be diffed
	 * against a healthy one.  The censuses give counts; only an ordering
	 * shows what the firmware was doing when completions stopped. */
	sc->evs_seq++;
	if (sv6160_trace_on(sc) && sc->evs_seq <= SV6160_TRACE_EVENTS)
		dev_info(sc->dev, "EVLOG %u id=%u len=%u\n",
			 sc->evs_seq, event, skb->len);

	if (event < SV6160_EV_CENSUS_MAX) {
		sc->evs_count[event]++;
		if (!sc->evs_minlen[event] || skb->len < sc->evs_minlen[event])
			sc->evs_minlen[event] = skb->len;
		if (skb->len > sc->evs_maxlen[event])
			sc->evs_maxlen[event] = skb->len;
	} else {
		sc->evs_out_of_range++;
	}

	switch (event) {
	case RPU_EVENT_RESET_COMPLETE:
		dev_info(sc->dev, "RPU: reset complete\n");
		complete(&sc->reset_done);
		dev_kfree_skb(skb);
		break;

	case RPU_EVENT_SCAN_COMPLETE:
		dev_info(sc->dev, "RPU: scan complete\n");
		cancel_delayed_work(&sc->scan_timeout);
		cancel_delayed_work(&sc->scan_poll);
		cancel_delayed_work(&sc->scan_work);
		sc->scan_in_progress = false;
		if (sc->scan_request) {
			struct cfg80211_scan_info info = {
				.aborted = false,
			};

			ieee80211_scan_completed(sc->hw, &info);
			sc->scan_request = NULL;
		}
		dev_kfree_skb(skb);
		break;

	case RPU_EVENT_SCAN_ABORT_COMPLETE:
		dev_info(sc->dev, "RPU: scan abort complete\n");
		cancel_delayed_work(&sc->scan_timeout);
		cancel_delayed_work(&sc->scan_poll);
		cancel_delayed_work(&sc->scan_work);
		sc->scan_in_progress = false;
		if (sc->scan_request) {
			struct cfg80211_scan_info info = {
				.aborted = true,
			};
			ieee80211_scan_completed(sc->hw, &info);
			sc->scan_request = NULL;
		}
		dev_kfree_skb(skb);
		break;

	case RPU_EVENT_RX:
		dev_dbg(sc->dev, "RPU_EVENT_RX: len=%u\n", skb->len);
		sv6160_rpu_rx_frame(sc, skb);
		/* skb consumed by mac80211 */
		break;

	case RPU_EVENT_RX_SERIAS:
		if (skb->len > 28) {
			/* Non-bare RX_SERIAS — could be WiFi frame or batch.
			 * Check for batch magic; if absent, try as single RX.
			 *
			 * Behind wt_trace: this fires on every aggregate, and
			 * an unconditional info line plus a 64-byte hex dump
			 * per RX batch is enough printk to show up in a
			 * throughput measurement, never mind the log. */
			if (mod_wt_trace) {
				dev_info(sc->dev,
					 "RX_SERIAS: len=%u, first 16 bytes:\n",
					 skb->len);
				print_hex_dump(KERN_INFO, "  rx_ser: ",
					       DUMP_PREFIX_OFFSET, 16, 1,
					       skb->data,
					       min_t(unsigned int, skb->len, 64),
					       true);
			}

			if (skb->len >= sizeof(struct sv6160_rx_batch_hdr) &&
			    get_unaligned_le32(skb->data) == RX_SERIAS_MAGIC) {
				sv6160_rpu_process_rx_batch(sc, skb);
			} else {
				/* Try as individual RX frame — the chain
				 * reading delivers frames with event id=30
				 * but no batch magic. Treat as RPU_EVENT_RX. */
				dev_dbg(sc->dev, "RX_SERIAS as single frame\n");
				sv6160_rpu_rx_frame(sc, skb);
			}
		} else {
			/* Bare header (28 bytes) — status notification */
			dev_kfree_skb(skb);
		}
		break;

	case RPU_EVENT_TX_DONE:
		sv6160_process_tx_done(sc, skb);
		break;

	case RPU_EVENT_HOST_DATA_TX_DONE: {
		/* Event 32: TX completion for pkt_type=0x2C (HOST_DATA).
		 * Struct layout differs from rpu_event_tx_done (id=1):
		 * descriptor_id at 0x08 is always 0, no per-frame status.
		 * Bulk-ack all pending TX frames as successful.
		 *
		 * Through the same claim path as TX_DONE and the resync.  The old
		 * loop stored NULL over tx_pending[] with no cmpxchg (a double free
		 * against either of them), never freed the tokens (every AC in
		 * flight stayed gated for good) and ignored the batched companions.
		 * Counted, because whether this firmware ever emits it is exactly
		 * what needs knowing.
		 */
		int n = sv6160_tx_reclaim_all(sc, SV6160_RECLAIM_DONE);

		sc->txs_bulk_done++;
		dev_info_ratelimited(sc->dev,
				     "HOST_DATA_TX_DONE: bulk-completed %d descriptor(s)\n",
				     n);
		dev_kfree_skb(skb);
		break;
	}

	case RPU_EVENT_CH_PROG_DONE:
		dev_info(sc->dev, "RPU: channel programming done\n");
		complete(&sc->chan_prog_done);
		dev_kfree_skb(skb);
		break;

	case RPU_EVENT_COMMAND_PROC_DONE:
		sc->cmd_proc_done_count++;
		dev_dbg(sc->dev,
			 "RPU: COMMAND_PROC_DONE #%u (len=%u) inflight=%u queued=%u stalls=%u\n",
			 sc->cmd_proc_done_count, skb->len, sc->cmd_inflight,
			 skb_queue_len(&sc->cmd_pending), sc->cmd_gate_stalls);
		complete(&sc->cmd_done);
		dev_kfree_skb(skb);
		/* Frees a control-command slot (vendor retires on this event
		 * only).  Safe here: we run in rx_work, and the retire path
		 * skips cancel_work_sync in that context. */
		sv6160_cmd_gate_retire(sc);
		break;

	case RPU_EVENT_CALIBRATION_DONE:   /* 28 -- see below */
		/* This firmware emits EVERY fw-priv reply with id 28, not 29:
		 * the reply builder hardcodes it (0x02009400: li a5,28 /
		 * sb a5,16(s8)), as do 0x02009812 and 0x02009aca.  The only
		 * other ids it ever emits are 25 and 32.  We had 28 mapped to
		 * CALIBRATION_DONE and silently discarded the payload, which is
		 * why DUMP_REG_INFO looked like it never answered.
		 *
		 * dump_info{u32 size; u32 end; u8 data[]} follows the 28B hdr. */
		if (skb->len > sizeof(struct rpu_msg_hdr) + 8) {
			u8 *p = skb->data + sizeof(struct rpu_msg_hdr);
			u32 sz = le32_to_cpu(*(__le32 *)p);
			u32 avail = skb->len - sizeof(struct rpu_msg_hdr) - 8;

			if (sz > avail)
				sz = avail;

			/* The reply does not say which sub-command it answers,
			 * so decode against the one the fwpeek worker last
			 * asked for.  Most dumps are firmware-authored text;
			 * two are structs; DUMP_REG_INFO is raw memory. */
			switch (sc->fw_info_type) {
			case FW_PRIV_DUMP_TXRX_COUNT_INFO:
				sv6160_fw_show_txrx_count(sc, p + 8, sz);
				break;
			case FW_PRIV_DUMP_IF_INFO:
				sv6160_fw_show_if_info(sc, p + 8, sz);
				break;
			case FW_PRIV_DUMP_TXRX_BUF_INFO:
			case FW_PRIV_DUMP_FW_LOG:
			case FW_PRIV_DUMP_TXRX_QUEUE_INFO:
			case FW_PRIV_DUMP_FW_VERSION:
			case FW_PRIV_DUMP_MEM_INFO:
				/* NUL-terminate in place: sz is clamped to the
				 * skb, and the last byte is the dump's own
				 * terminator or padding either way. */
				if (sz) {
					p[8 + sz - 1] = '\0';
					dev_info(sc->dev, "FWTXT %s\n",
						 (char *)p + 8);
				} else {
					dev_info(sc->dev, "FWTXT (empty)\n");
				}
				break;
			default:
				print_hex_dump(KERN_INFO, "FWSW ",
					       DUMP_PREFIX_NONE, 32, 1,
					       p + 8, sz, false);
				break;
			}
		} else {
			dev_info(sc->dev, "FWPEEK reply: (empty, len=%u)\n",
				 skb->len);
		}
		complete(&sc->cmd_done);
		dev_kfree_skb(skb);
		break;

	case RPU_EVENT_FW_PRIV_CMD_DONE:   /* 29 -- not used by this firmware */
		dev_dbg(sc->dev, "RPU: command done (event %u, len=%u)\n",
			event, skb->len);
		complete(&sc->cmd_done);
		dev_kfree_skb(skb);
		break;

	case RPU_EVENT_DISCONNECTED:
		dev_info(sc->dev, "RPU: disconnected\n");
		if (sc->vif) {
			wiphy_info(sc->hw->wiphy,
				   "disconnect event, vif type=%d addr=%pM\n",
				   sc->vif->type, sc->vif->addr);
			/* STA-only API: it writes sdata->u.mgd, which is a union
			 * with the AP/IBSS state. */
			if (sc->vif->type == NL80211_IFTYPE_STATION ||
			    sc->vif->type == NL80211_IFTYPE_P2P_CLIENT)
				ieee80211_connection_loss(sc->vif);
		}
		dev_kfree_skb(skb);
		break;

	case RPU_EVENT_ROC_STATUS:
		dev_info(sc->dev, "RPU: ROC status event\n");
		if (sc->roc_in_progress) {
			cancel_delayed_work(&sc->roc_timeout);
			sc->roc_in_progress = false;
			ieee80211_remain_on_channel_expired(sc->hw);
		}
		dev_kfree_skb(skb);
		break;

	case RPU_EVENT_FW_ERROR:
		dev_err(sc->dev, "RPU: firmware error! (len=%u)\n", skb->len);
		print_hex_dump(KERN_ERR, "  fw_err: ", DUMP_PREFIX_OFFSET,
			       16, 1, skb->data,
			       min_t(unsigned int, skb->len, 128), true);
		dev_kfree_skb(skb);
		break;

	default:
		dev_info(sc->dev, "RPU: unknown event %u (len=%u)\n",
			 event, le32_to_cpu(hdr->length));
		dev_kfree_skb(skb);
		break;
	}
}

/* ===================================================================
 * Firmware State Machine & Boot
 * =================================================================== */

static int sv6160_poll_fw_state(struct sv6160_softc *sc,
				enum sv6160_fw_state target, int retries)
{
	u8 state;
	int ret;

	while (retries-- > 0) {
		ret = sv6160_sdio_readb(sc, SDIO_REG_FW_STATE, &state);
		if (ret)
			return ret;
		if (state == target)
			return 0;
		if (state == FW_STATE_RESET_COMPLETE)
			return -EIO;
		msleep(SV6160_FW_POLL_DELAY_MS);
	}
	dev_err(sc->dev, "FW state timeout: wanted %d, got %d\n",
		target, state);
	return -ETIMEDOUT;
}

int sv6160_boot_firmware(struct sv6160_softc *sc)
{
	const struct firmware *fw, *patch;
	struct sv6160_start_cmd start_cmd;
	size_t offset, chunk;
	int ret;

	ret = request_firmware(&fw, SV6160_FW_NAME, sc->dev);
	if (ret) {
		dev_err(sc->dev, "Failed to load %s: %d\n", SV6160_FW_NAME, ret);
		return ret;
	}
	dev_info(sc->dev, "Firmware %s: %zu bytes\n", SV6160_FW_NAME, fw->size);

	offset = 0;
	while (offset < fw->size) {
		chunk = min_t(size_t, fw->size - offset, SV6160_MAX_BLOCK_SIZE);
		ret = sv6160_sdio_write_data(sc, offset,
					     (void *)(fw->data + offset), chunk);
		if (ret) {
			dev_err(sc->dev, "FW upload failed at %zu: %d\n", offset, ret);
			goto out_fw;
		}
		offset += chunk;
	}
	dev_info(sc->dev, "Firmware uploaded: %zu bytes\n", offset);

	start_cmd.id     = cpu_to_le32(SDIO_START_CMD_MAGIC);
	start_cmd.length = cpu_to_le32(4);
	start_cmd.addr   = cpu_to_le32(0);

	ret = sv6160_sdio_write_data(sc, SDIO_CMD_ADDR,
				     &start_cmd, sizeof(start_cmd));
	if (ret)
		goto out_fw;

	ret = sv6160_poll_fw_state(sc, FW_STATE_WAIT_PATCH,
				   SV6160_FW_POLL_RETRIES);
	if (ret)
		goto out_fw;

	dev_info(sc->dev, "Firmware started, uploading patch\n");

	ret = request_firmware(&patch, mod_patch_name, sc->dev);
	if (ret == 0) {
		sv6160_sdio_writeb(sc, SDIO_REG_PATCH_LEN_L,
				   patch->size & 0xFF);
		sv6160_sdio_writeb(sc, SDIO_REG_PATCH_LEN_H,
				   (patch->size >> 8) & 0xFF);

		offset = 0;
		while (offset < patch->size) {
			chunk = min_t(size_t, patch->size - offset,
				      SV6160_MAX_BLOCK_SIZE);
			ret = sv6160_sdio_write_data(sc, offset,
						     (void *)(patch->data + offset),
						     chunk);
			if (ret) {
				release_firmware(patch);
				goto out_fw;
			}
			offset += chunk;
		}
		sv6160_sdio_writeb(sc, SDIO_REG_PATCH_LEN_L, 0);
		sv6160_sdio_writeb(sc, SDIO_REG_PATCH_LEN_H, 0);
		release_firmware(patch);
	}

	ret = sv6160_poll_fw_state(sc, FW_STATE_M0_READY,
				   SV6160_FW_POLL_RETRIES);
	if (ret) {
		u8 state;

		sv6160_sdio_readb(sc, SDIO_REG_FW_STATE, &state);
		if (state == FW_STATE_LPW_READY)
			ret = 0;
		else
			goto out_fw;
	}

	/* is_firmware_loaded is NOT raised here.  It gates both IRQ handlers, and
	 * on the probe path core_init has not yet allocated rx_buf or INIT_WORK'd
	 * rx_work, so a host-wake let through here drains into a NULL buffer and
	 * schedules a work_struct with a NULL func -- including the boot burst
	 * the block just below exists to clear.  probe raises it in core_init and
	 * fw_reboot raises it on return, which are the two points where the drain
	 * actually has somewhere to land. */

	/* Clear boot GPIO state BEFORE enabling the GPIO IRQ.
	 * The firmware asserts GPIO during power-on.  If we enable the
	 * level-triggered IRQ while GPIO is HIGH, it fires immediately,
	 * entering a rapid disable/work/re-enable cycle that starves
	 * USB interrupts and destabilizes the USB gadget network. */
	{
		int error;

		sdio_claim_host(sc->func);
		sdio_writeb(sc->func, SDIO_REG_INT_CLR_VAL,
			    SDIO_REG_INT_ADDR, &error);
		sdio_writeb(sc->func, 1, SDIO_REG_NOTIFY_ADDR, &error);
		sv6160_sdio_write_comp(sc->func);
		sdio_writeb(sc->func, 0x02, 34, &error);
		sdio_writeb(sc->func, 0x02, 33, &error);
		sdio_release_host(sc->func);
		dev_info(sc->dev, "Boot GPIO state cleared\n");
	}

	/* Wait for GPIO to deassert after clear+notify */
	usleep_range(2000, 3000);

	/* No manual enable_irq: the OOB host-wake IRQ is a threaded IRQF_ONESHOT
	 * handler, enabled from registration and kernel-managed.  Boot-burst
	 * assertions before this point are ignored by the handler because
	 * is_firmware_loaded is still false. */

	dev_info(sc->dev, "Firmware ready\n");

out_fw:
	release_firmware(fw);
	return ret;
}

/* ===================================================================
 * RX Worker — Read events/packets from SDIO data FIFO
 *
 * Architecture matches gamely BSP: pure GPIO IRQ-driven reads.
 * RECV_LEN is ONLY valid when GPIO fires — it retains stale values
 * otherwise. A -110 CMD53 timeout on stale RECV_LEN permanently
 * kills the DW MMC SDIO bus. Therefore:
 *   - Post-init: ONLY read when gpio_irq_pending is true
 *   - Init phase: gpio_irq_pending is force-set by init polling
 *   - Drain ALL data per GPIO assertion (loop until RECV_LEN=0)
 *   - Clear+notify only after draining (gamely pattern)
 * =================================================================== */

/* Drain one host-wake assertion.  Called from BOTH the threaded OOB host-wake
 * IRQ (vendor model — low-latency, kernel-managed IRQF_ONESHOT masking) and the
 * workqueue (SDIO in-band path / init trigger).  Serialized by sc->lock. */
void sv6160_rx_drain(struct sv6160_softc *sc)
{
	struct sk_buff *skb = NULL;
	struct rpu_msg_hdr *hdr;
	u16 pkt_len;
	u8 lo, hi;
	int ret, err;
	/* True only once a read has walked the chain to its end.  Gates the
	 * notify doorbell -- see clear_and_done. */
	bool chain_done = false;
	bool acked = true;
	ktime_t t_enter, t_locked;

	/* Only read when the host-wake IRQ (or an explicit init trigger) has
	 * signalled data availability — never speculatively. */
	if (!sc->gpio_irq_pending) {
		dev_dbg(sc->dev, "rx_drain: no GPIO pending — skip\n");
		return;
	}

	/* Hold sc->lock across the whole drain so a command/TX CMD53 write
	 * cannot collide with these reads on the bus (the -EBUSY under load).
	 * write_data()/send_cmd() reached from within this drain skip the
	 * lock (sv6160_lock sees lock_owner == current) so there is no
	 * recursion, from either entry. */
	t_enter = ktime_get();
	mutex_lock(&sc->lock);
	WRITE_ONCE(sc->lock_owner, current);
	sdio_claim_host(sc->func);
	t_locked = ktime_get();

	/* Vendor drain model (rk915 serias_read): read ONE complete aggregate
	 * per host-wake assertion in a single CMD53, dispatch it, then
	 * clear+notify and re-arm.  No stale guard, no speculative re-reads,
	 * no chain re-reads — the firmware puts the whole aggregate (all
	 * RX_SERIAS sub-packets) in the RECV_LEN-sized buffer, and
	 * sv6160_rpu_process_event()->process_rx_batch() unpacks it. */

	if (sc->rxs_last_jiffies) {
		u32 gap = jiffies_to_msecs(jiffies - sc->rxs_last_jiffies);

		sc->rxs_gap_sum_ms += gap;
		if (gap > sc->rxs_gap_max_ms)
			sc->rxs_gap_max_ms = gap;
	}
	sc->rxs_last_jiffies = jiffies;
	sc->rxs_drains++;

	/* Read the aggregate length.  Retry briefly if the firmware has not
	 * finished writing RECV_LEN (vendor RK915_RECV_LEN_RETRIES). */
	pkt_len = 0;
	{
		int t;

		for (t = 0; t < 5; t++) {
			lo = sv6160_rawb_r(sc, SDIO_REG_RECV_LEN_L, &ret);
			if (ret)
				goto clear_and_done;
			hi = sv6160_rawb_r(sc, SDIO_REG_RECV_LEN_H, &ret);
			if (ret)
				goto clear_and_done;
			pkt_len = lo | (hi << 8);
			if (pkt_len && pkt_len != 0xFFFF &&
			    pkt_len <= SV6160_MAX_RX_SIZE)
				break;
			udelay(200);
		}
	}

	if (pkt_len < sizeof(struct rpu_msg_hdr) || pkt_len == 0xFFFF ||
	    pkt_len > SV6160_MAX_RX_SIZE) {
		sc->rxs_nodata++;
		goto clear_and_done;   /* nothing valid — just ack + re-arm */
	}

	/* NO STALE-GUARD HERE, deliberately.
	 *
	 * The firmware never zeroes RECV_LEN and periodically fires a lone
	 * host-wake in a quiet window with a stale length, and reading that
	 * absent data times out -110.  Skipping such wakes looks obviously right
	 * and was the single worst bug this driver has had: the firmware's
	 * delivery doorbell is ONE-SHOT, re-armed only by the DMA completion of
	 * an actual read, so one wrongly skipped wake kills the FW->host pipe for
	 * good -- no further host-wake, no TX_DONE, no command replies, nothing
	 * short of a module reload.  The guard's conditions turned true exactly at
	 * scan-complete, and again on any idle associated link, because equal
	 * drain lengths are the NORM on a live link (92, 92, 124, 124, 280, 124
	 * in one quiet minute).  So it skipped real wakes, and reconnect failed
	 * 8/8 until it was removed.
	 *
	 * The vendor has no such guard anywhere and simply always reads; a
	 * spurious -110 is handled by the runtime recovery instead.  Do the same.
	 */


	sc->last_recv_len = pkt_len;

	/* Drain the CHAIN.  RECV_LEN gives the FIRST packet's size; each packet
	 * header's upper 16 bits (rx_next_len) give the NEXT packet's size.  The
	 * firmware queues several responses/events as a chain and expects the
	 * host to read them ALL before clear+notify — reading only the first
	 * (my earlier single-aggregate rewrite) left later packets queued and
	 * the firmware then stopped asserting host-wake (found via SDIO trace
	 * diff vs the vendor: FW_PRIV returned two chained 28-byte packets, we
	 * read one).  We follow the chain with rx_next_len as the size (NOT
	 * re-reading RECV_LEN), exactly like the vendor serias_read. */
	{
		int chain;

		for (chain = 0; chain < 32; chain++) {
			u8 *rxbuf;
			int tries = 3;
			u32 raw_len;
			u16 rx_next_len;
			bool is_serias;
			u32 id_dbg = 0xffff, skb_len_dbg = 0;

			/* Let the firmware finish DMAing the first packet into the
			 * FIFO before the CMD53 read.  Our threaded IRQ services the
			 * host-wake SYNCHRONOUSLY (rx_drain runs in the hardirq
			 * thread), reading sooner than the vendor's rx_thread, which
			 * only reads after a wait_event wakeup (tens of us of
			 * scheduling latency).  Reading before the DMA completes times
			 * out (-110) and hard-wedges the DW MMC bus.  A brief settle
			 * on the first packet (chained packets are already resident)
			 * gives the DMA the head-start the vendor gets for free. */
			if (chain == 0)
				usleep_range(600, 900);

			/* Read into the persistent buffer, never into a freshly
			 * allocated skb.
			 *
			 * SV6160_MAX_RX_SIZE is 33280, so the old
			 * dev_alloc_skb(pkt_len) was asking for up to 33 KB of
			 * GFP_ATOMIC memory on every large aggregate -- and its
			 * failure path rang the notify doorbell, telling the
			 * firmware we had consumed data we never read.  That is
			 * precisely the condition that makes the firmware stop
			 * asserting host-wake for good, i.e. an allocation
			 * failure would have reproduced the stall the larger cap
			 * was raised to fix.  The vendor never allocates here at
			 * all: it kzalloc's one MAX_RX_SERIAS_BYTES buffer at
			 * init and reads every aggregate into it (rk915
			 * init.c:145, hal_io.c rk915_serias_read).  Do the same,
			 * and size the delivery skb to the event instead. */
			rxbuf = sc->rx_buf;
			do {
				ret = sdio_memcpy_fromio(sc->func, rxbuf,
							 SDIO_DATA_ADDR, pkt_len);
				if (!ret)
					break;
				usleep_range(2000, 3000);
			} while (--tries > 0);
			if (ret) {
				/* `chain` matters: link 0 is the length the
				 * firmware advertised in RECV_LEN, anything
				 * beyond it is a length we derived from the
				 * previous packet's header.  Measured 2026-09-11:
				 * the failures are at chain>=1, i.e. the chain
				 * walk reads one link too many. */
				if (net_ratelimit())
					dev_warn(sc->dev,
						 "RX read %u failed: %d (chain=%d, RECV_LEN was %u)\n",
						 pkt_len, ret, chain,
						 sc->last_recv_len);
				if (ret == -ETIMEDOUT || ret == -EBUSY) {
					sc->sdio_wedged = true;
					sv6160_trigger_recovery(sc);
				}
				goto clear_and_done;
			}

			if (mod_wt_trace)
				pr_info("WT53 RX addr=0x%x len=%u evid=%u\n",
					SDIO_DATA_ADDR, pkt_len,
					pkt_len >= 20 ?
					/* from the buffer just read: skb is not
					 * allocated for this link yet, and on a later
					 * link it is the previous one, already consumed */
					le32_to_cpu(((struct rpu_msg_hdr *)
						     sc->rx_buf)->id) : 0xffff);

			/* Copy into a right-sized skb for delivery.  We are in a
			 * threaded IRQ or a work item -- both sleepable, and this
			 * path already usleep_range()s and takes a mutex -- so
			 * this can reclaim instead of failing under pressure. */
			skb = __dev_alloc_skb(pkt_len, GFP_KERNEL);
			if (!skb) {
				sc->rxs_nomem++;
				/* Consumed nothing, so say nothing: ringing the
				 * doorbell here would strand the rest of the
				 * chain in the firmware for ever.  The vendor
				 * takes the same exit (recv_exit rings neither
				 * clear nor notify). */
				goto done_no_ack;
			}
			skb_put_data(skb, sc->rx_buf, pkt_len);

			hdr = (struct rpu_msg_hdr *)skb->data;
			raw_len = le32_to_cpu(hdr->length);
			rx_next_len = raw_len >> 16;

			/* An RX_SERIAS batch is SELF-CONTAINED: the upper 16
			 * bits of its header are the length of its own FIRST
			 * SUB-PACKET, not another packet waiting on the bus.
			 * Caught by dumping every link of a chain:
			 *
			 *   chain=0  id=17  length=0x00b0001c  this 28, next 176
			 *   chain=1  id=30  length=0x001c0000  the 176B batch
			 *            RX_SERIAS: 4 packets, [0] len=28 ...
			 *   chain=2  read 28 -> -110, bus wedged
			 *
			 * 0x1c is exactly RX_SERIAS[0]'s length, and those
			 * bytes had already been delivered inside the batch.
			 * Following it asks the firmware for a packet that was
			 * never there, and the read timeout takes the DW MMC
			 * controller down with it -- which is what ended every
			 * association a second or two after it succeeded. */
			/* An RX_SERIAS batch header's upper 16 bits are its own
			 * first sub-packet's length, not a chain pointer --
			 * following it reads data that was never there and the
			 * -110 takes the DW MMC controller with it.  The real
			 * chain pointer is the one carried by the batch's LAST
			 * sub-packet, which sv6160_rpu_process_rx_batch()
			 * records in sc->serias_next_len; the vendor clears the
			 * IRQ and rings notify only when that is zero
			 * (hal_io.c rk915_serias_read).  We used to force it to
			 * zero and clear+notify regardless, so a batch that
			 * advertised a follower left it queued for ever -- the
			 * firmware then stops asserting host-wake, which is
			 * exactly what was seen: the DHCP OFFER arrived inside
			 * a batch and not one interrupt, TX_DONE or frame ever
			 * followed it. */
			is_serias = le32_to_cpu(hdr->id) == RPU_EVENT_RX_SERIAS;
			hdr->length = cpu_to_le32(raw_len & 0x0000FFFF);

			id_dbg = le32_to_cpu(hdr->id);
			skb_len_dbg = skb->len;
			sv6160_rpu_process_event(sc, skb);   /* consumes skb */
			sc->rxs_pkts++;
			if (chain)
				sc->rxs_chained++;
			if (is_serias)
				rx_next_len = sc->serias_next_len;
			sc->last_activity = jiffies;

			if (sv6160_trace_on(sc) &&
			    sc->rxs_trace_seq <= SV6160_TRACE_DRAINS)
				dev_info(sc->dev,
					 "RXLINK d=%u c=%d pktlen=%u id=%u raw=0x%08x next=%u%s\n",
					 sc->rxs_drains, chain, skb_len_dbg,
					 id_dbg, raw_len, rx_next_len,
					 is_serias ? " serias" : "");

			/* End of chain, or a bad next-length — stop and ACK.
			 *
			 * Firmware RE once suggested the chain walk itself was
			 * the bug -- fcn.02002ebc compares our CMD53 byte count
			 * against the advertised length and only then asserts
			 * INT bit 1, the sole gate on the buffer-retire routine
			 * fcn.02002462, so chaining on rx_next_len (a count the
			 * firmware never advertised) looked like it would strand
			 * all 34 RX buffers.  REFUTED by measurement: an
			 * ex-parameter (rx_chain) A/B'd one-packet-per-wake
			 * against the chain walk, and the chain is both correct
			 * and much faster -- 4.7M chained drains across an 8h
			 * soak with no stranded buffers.  The real stall was the
			 * 4096-byte SV6160_MAX_RX_SIZE cap (vendor: 33280). */
			if (rx_next_len == 0) {
				chain_done = true;
				break;
			}
			/* Must not happen now the cap matches the vendor's, and
			 * it is fatal when it does: the data stays queued in the
			 * firmware, which then stops asserting host-wake for
			 * good.  Shout rather than fail quietly. */
			if (rx_next_len > SV6160_MAX_RX_SIZE) {
				sc->rxs_oversize++;
				dev_warn(sc->dev,
					 "RX chain advertised %u bytes, over the %u cap - dropping it will stall the firmware\n",
					 rx_next_len, SV6160_MAX_RX_SIZE);
				break;
			}
			/* Same lower bound as the first link and the batch parser:
			 * the next thing this loop does with pkt_len is allocate
			 * that many bytes and then read AND REWRITE hdr->length at
			 * offset 20 of it.  A chain pointer of 1..27 -- which
			 * serias_next_len takes verbatim from a firmware-supplied
			 * sub-packet -- puts that store in the skb's shared info. */
			if (rx_next_len < sizeof(struct rpu_msg_hdr)) {
				dev_warn_ratelimited(sc->dev,
						     "RX chain advertised a %u-byte link, shorter than the header - stopping\n",
						     rx_next_len);
				break;
			}
			pkt_len = rx_next_len;
		}
	}
	goto clear_and_done;

done_no_ack:
	/* We read nothing, so we must not claim to have consumed anything.
	 * Clear the interrupt so the level line does not storm, withhold the
	 * doorbell (as the vendor's recv_exit does), and re-run the drain: the
	 * data is still queued in the firmware and RECV_LEN still describes it. */
	acked = false;
	sv6160_trigger_rx(sc);

clear_and_done:
	/* Vendor drain end (rk915_clear_irq + rk915_notify): clear the IRQ
	 * (reg32=2), ring the notify doorbell (reg17=1), WRITE_COMP barrier.
	 * This makes the firmware de-assert host-wake and re-arm for the next
	 * aggregate — the handshake that keeps async (tier-2) delivery alive.
	 *
	 * The doorbell means "I have consumed everything you queued", and the
	 * vendor only ever rings it after a read that ended the chain: on a
	 * zero/invalid RECV_LEN, a failed read or a short allocation it takes
	 * `goto recv_exit` and rings nothing at all (hal_io.c rk915_serias_read
	 * -- the clear+notify sits behind `if (host->rx_next_len == 0)` on both
	 * of its paths).  We rang it unconditionally, including on the paths
	 * that read nothing, telling the firmware we were done with data we had
	 * never taken.  That is the residual halt: a wake whose RECV_LEN came
	 * back invalid produced "GPIOIRQ #N with no EVENT", we rang the
	 * doorbell anyway, and the firmware never asserted host-wake again --
	 * every TX after it went out with no TX_DONE.  Clear the interrupt
	 * regardless, or the level line just re-fires, but keep the doorbell
	 * for a chain we actually finished. */
	sc->rxs_trace_seq++;
	if (sv6160_trace_on(sc) && sc->rxs_trace_seq <= SV6160_TRACE_DRAINS)
		dev_info(sc->dev, "RXEND d=%u chain_done=%d recvlen=%u irqs=%u\n",
			 sc->rxs_drains, chain_done, sc->last_recv_len,
			 sc->gpio_irq_count);

	sv6160_rawb_w(sc, SDIO_REG_INT_ADDR, SDIO_REG_INT_CLR_VAL, &err);
	/* Ring the doorbell on every acked drain, not only on the last link of a
	 * chain.  Gating it on chain_done was MEASURED to break TX: the firmware
	 * stopped returning TX_DONE, an AC's 2-deep descriptor budget filled
	 * permanently and TX died (A/B on identical runs: gated ping 0/4, ungated
	 * 4/4 at 8.7 ms). */
	if (acked)
		sv6160_rawb_w(sc, SDIO_REG_NOTIFY_ADDR, 1, &err);

	sv6160_sdio_write_comp(sc->func);
	/* A drain that consumed nothing (done_no_ack) re-armed itself through
	 * sv6160_trigger_rx() above; keep its flag standing, or the rescheduled
	 * drain returns at its gate and the aggregate is stranded. */
	sc->gpio_irq_pending = !acked;

	{
		u32 lock_us = ktime_to_us(ktime_sub(t_locked, t_enter));
		u32 busy_us = ktime_to_us(ktime_sub(ktime_get(), t_locked));

		sc->rxs_lock_us_sum += lock_us;
		if (lock_us > sc->rxs_lock_us_max)
			sc->rxs_lock_us_max = lock_us;
		sc->rxs_busy_us_sum += busy_us;
		if (busy_us > sc->rxs_busy_us_max)
			sc->rxs_busy_us_max = busy_us;
	}

	sdio_release_host(sc->func);
	WRITE_ONCE(sc->lock_owner, NULL);
	mutex_unlock(&sc->lock);

	/* No manual enable_irq: the threaded OOB IRQ is IRQF_ONESHOT (the kernel
	 * unmasks the level line when this thread returns), and the SDIO in-band
	 * IRQ is re-armed by the SDIO core after its handler. */
}

/* Workqueue entry — SDIO in-band IRQ path and the init trigger schedule this. */
void sv6160_rx_worker(struct work_struct *work)
{
	struct sv6160_softc *sc = container_of(work, struct sv6160_softc, rx_work);

	sv6160_rx_drain(sc);
}

/* RX poll timer — adaptive polling to balance latency vs CPU */
static void sv6160_rx_poll_fn(struct work_struct *work)
{
	struct sv6160_softc *sc = container_of(work, struct sv6160_softc,
					       rx_poll.work);

	if (!sc->is_firmware_loaded)
		return;

	/* Post-init: GPIO IRQ is the sole RX trigger (gamely model).
	 * Polling is ONLY used during init phase (before is_started)
	 * because GPIO may not fire for early firmware events.
	 * A stale RECV_LEN read via polling causes -110 that kills
	 * the DW MMC bus permanently. */
	if (sc->is_started) {
		/* Post-init: GPIO level IRQ + SDIO in-band IRQ drive RX.
		 * No background polling — command wait loops have their
		 * own polling with stale guard reset. */
		return;
	}

	/* Init phase: poll for firmware events */
	sv6160_trigger_rx(sc);

	schedule_delayed_work(&sc->rx_poll, msecs_to_jiffies(100));
}

/* ===================================================================
 * TX Path
 * =================================================================== */

int sv6160_hci_tx(struct sv6160_softc *sc, struct sk_buff *skb, bool is_cmd)
{
	int ret;

	ret = sv6160_sdio_write_data(sc, SDIO_DATA_ADDR,
				     skb->data, skb->len);
	if (ret)
		dev_kfree_skb(skb);
	else
		consume_skb(skb);

	return ret;
}

void sv6160_stop_queues(struct sv6160_softc *sc)
{
	if (sc->hw)
		ieee80211_stop_queues(sc->hw);
}

void sv6160_start_queues(struct sv6160_softc *sc)
{
	if (sc->hw)
		ieee80211_wake_queues(sc->hw);
}

void sv6160_notify_pm(struct sv6160_softc *sc, int wakeup)
{
	sv6160_sdio_writeb(sc, SDIO_REG_NOTIFY_ADDR,
			   wakeup ? NOTIFY_WAKEUP : NOTIFY_SLEEP);
}

/* ===================================================================
 * Power Management — power save
 *
 * There is no firmware command for power save.  The vendor's
 * rpu_prog_ps_state() (rk915 src/rpu_if.c) is a bare `return 0;`, and its
 * whole session SDIO trace contains no RPU_CMD_PS.  The entire mechanism is
 * the PM bit in outgoing frames (vendor umac_if.c: while dozing it ORs
 * IEEE80211_FCTL_PM into data and bufferable management frames) -- the AP
 * then buffers for us and the chip can doze between DTIMs.
 *
 * What used to be here was a driver-local 5-second idle timer calling
 * sv6160_rpu_ps_config(), itself a documented no-op.  It saved nothing and
 * woke the CPU every 5 s to do it, so both are gone; mac80211 now drives the
 * state through IEEE80211_CONF_PS.
 *
 * Do NOT reintroduce an RPU_CMD_PS: an earlier attempt mislaid the payload
 * against the firmware's struct.  The firmware's cmd_ps is
 * { hdr; u32 if_index; u32 mode; } (36 B) but we sent
 * { hdr; ps_mode; idle_timeout_ms; listen_interval; } (40 B), so the firmware
 * read if_index = <our mode> and mode = <our idle_timeout> = 200 -- a garbage
 * power-save state pushed into the LMAC at bring-up, which can stop the MAC
 * staying awake to hear an auth response.
 * =================================================================== */

/* A "bufferable MMPDU" per 802.11: Action, Disassociation, Deauthentication.
 * Matches the vendor's is_bufferable_mgmt_frame() (rk915 inc/core.h). */
static inline bool sv6160_is_bufferable_mgmt(__le16 fc)
{
	return ieee80211_is_action(fc) || ieee80211_is_disassoc(fc) ||
	       ieee80211_is_deauth(fc);
}

/* Mark the frame as coming from a station that is about to doze.
 *
 * Safe to do after mac80211 has already encrypted the frame: CCMP masks the
 * Power Management bit out of the AAD (802.11-2016 12.5.3.3.3), so flipping
 * it here cannot invalidate the MIC.  That is precisely why the vendor can
 * set it at this point in the TX path too.
 */
static void sv6160_ps_mark_tx(struct sv6160_softc *sc, struct sk_buff *skb)
{
	struct ieee80211_hdr *hdr;

	if (!sc->ps_doze || !sc->vif || sc->vif->type == NL80211_IFTYPE_AP)
		return;
	if (skb->len < sizeof(hdr->frame_control))
		return;

	hdr = (struct ieee80211_hdr *)skb->data;
	if (!ieee80211_is_data(hdr->frame_control) &&
	    !sv6160_is_bufferable_mgmt(hdr->frame_control))
		return;

	hdr->frame_control |= cpu_to_le16(IEEE80211_FCTL_PM);
	sc->ps_pm_frames++;
}

static inline void sv6160_mark_active(struct sv6160_softc *sc)
{
	sc->last_activity = jiffies;
}

/* ===================================================================
 * Beacon TX (AP/IBSS) — software timer, like stolen/rk915 beacon.c
 *
 * The SV6160 firmware does not generate beacons autonomously.
 * We use a kernel timer to periodically fetch beacon skbs from
 * mac80211, prepend the TX control header, and transmit them.
 * After each beacon, drain buffered broadcast/multicast frames.
 * =================================================================== */

static void sv6160_bcn_timer_fn(struct timer_list *t)
{
	struct sv6160_softc *sc = timer_container_of(sc, t, bcn_timer);
	struct sk_buff *skb, *bc_skb;

	if (!sc->beacon_enabled || !sc->vif)
		return;

	skb = ieee80211_beacon_get(sc->hw, sc->vif, 0);
	if (!skb)
		goto resched;

	/* Queue beacon for TX via the standard TX worker path */
	/* beacon path: the worker takes a pooled descriptor id */
	skb_queue_tail(&sc->tx_queue, skb);
	schedule_work(&sc->tx_work);

	/* Drain buffered broadcast/multicast after beacon (DTIM) */
	while ((bc_skb = ieee80211_get_buffered_bc(sc->hw, sc->vif)) != NULL) {
		/* buffered-bc path: worker takes a pooled descriptor id */
		skb_queue_tail(&sc->tx_queue, bc_skb);
	}
	schedule_work(&sc->tx_work);

resched:
	if (sc->beacon_enabled && sc->vif)
		mod_timer(&sc->bcn_timer,
			  jiffies + msecs_to_jiffies(sc->beacon_int - 10));
}

static void sv6160_beacon_start(struct sv6160_softc *sc, u16 interval)
{
	sc->beacon_int = interval ?: 100;
	sc->beacon_enabled = true;
	mod_timer(&sc->bcn_timer,
		  jiffies + msecs_to_jiffies(sc->beacon_int - 10));
	dev_info(sc->dev, "Beacon TX started, interval=%u TU\n",
		 sc->beacon_int);
}

static void sv6160_beacon_stop(struct sv6160_softc *sc)
{
	sc->beacon_enabled = false;
	timer_delete_sync(&sc->bcn_timer);
	dev_info(sc->dev, "Beacon TX stopped\n");
}

/* ===================================================================
 * mac80211 Operations
 * =================================================================== */

/* Full firmware bring-up on `init_channel`, with SDIO-wedge recovery + retry.
 *
 * Boots the fw cold (fw_reboot = mmc_hw_reset + re-download), which re-runs the
 * firmware's one-time LMAC init and REPOPULATES the RF PLL table (pll_data),
 * then RESET / FW_PRIV_INIT / PATCH / TX_POWER / VIF add / CMD_CHANNEL — the
 * CMD_CHANNEL commits the RF because pll_data is fresh.  Used at mac_start
 * (channel 1) AND to re-arm the RF on the operating channel for a connect: a
 * scan clears pll_data + de-commits the RF, and a bare post-scan CMD_CHANNEL
 * cannot re-commit it (verified: post-scan auth/assoc TX hit RETRY_LIMIT); a
 * fresh bring-up's populate handshake is the only thing that restores it. */
static int sv6160_fw_bringup(struct sv6160_softc *sc, u32 init_channel)
{
	int attempt, ret;
	const int max_attempts = 4;

	/* Each bring-up re-boots the firmware (fw_reboot), so the cached beacon
	 * receive mode is stale — force the next configure_filter to re-program. */
	sc->bcn_rcv_mode = 0xFF;

	/* Bring-up (incl. restart_hw recovery + connect re-arm) owns bus recovery
	 * inline via the retry loop below — suppress async runtime recovery. */
	sc->bringup_active = true;
	sc->recovering = false;

	/* Vendor-aligned bring-up with SDIO-wedge recovery + retry.
	 *
	 * A -110 CMD53 read timeout (stale RECV_LEN on an early host-wake) or a
	 * -16/-EBUSY write leaves the DW MMC controller with DAT0 stuck; every
	 * later op returns -16 and the bring-up cannot complete.  The vendor
	 * rk915 driver does not try to PREVENT this — it RECOVERS: on a persistent
	 * SDIO fault it power-cycles the card (mmc_hw_reset, rk915_sdio_power_cycle)
	 * and lets mac80211 restart.  We mirror that here: each attempt boots the
	 * firmware cold (sv6160_sdio_fw_reboot does mmc_hw_reset + sdio_enable_func
	 * + device_init + firmware download), runs the bring-up, and retries if
	 * sc->sdio_wedged got set mid-sequence.
	 *
	 * This recovers a merely busy card.  It is NOT equivalent to a dwmmc
	 * unbind/rebind, though this comment used to claim so: measured on a
	 * hard wedge, fw_reboot and a module reload both leave probe failing
	 * -16, while unbind/bind brings it straight back.  When the retries are
	 * exhausted we therefore escalate to sv6160_rebind_sdio_host(). */
	{
		for (attempt = 1; attempt <= max_attempts; attempt++) {
			sc->sdio_wedged = false;

			/* Vendor down_fw_in_probe=0 model: re-boot the firmware
			 * from cold right before RESET, so RESET always runs on a
			 * freshly-booted MCU.  mmc_hw_reset inside also clears any
			 * DAT0 wedge left by the previous attempt. */
			ret = sv6160_sdio_fw_reboot(sc);
			if (ret) {
				dev_warn(sc->dev,
					 "bring-up attempt %d: fw reboot failed: %d\n",
					 attempt, ret);
				continue;
			}

			/* Step 0: Notify firmware wakeup — gamely calls
			 * rk915_notify_pm(1) BEFORE rpu_prog_reset (writes
			 * IO_NOTIFY_WAKEUP to reg 17, exiting low-power state). */
			sv6160_notify_pm(sc, 1);
			msleep(10);

			/* Step 1: RPU_CMD_RESET + wait for RESET_COMPLETE */
			ret = sv6160_rpu_reset(sc);
			if (ret || sc->sdio_wedged) {
				dev_warn(sc->dev,
					 "bring-up attempt %d: RESET failed (ret=%d wedged=%d)\n",
					 attempt, ret, sc->sdio_wedged);
				continue;
			}
			dev_info(sc->dev, "bring-up: after RESET gpio_irq_count=%u\n",
				 sc->gpio_irq_count);

			/* Step 2: FW_PRIV_INIT (type=6) — enable RX frame
			 * forwarding.  Vendor fires this async and never waits
			 * for its response (rpu_core_init: RESET -> FW_PRIV_INIT
			 * -> PATCH_FEATURES -> TX_POWER). */
			ret = sv6160_rpu_fw_priv_init(sc);
			if (ret)
				dev_warn(sc->dev,
					 "FW_PRIV_INIT failed: %d (continuing)\n", ret);

			/* Step 2c: PATCH_FEATURES (vendor default =
			 * LMAC_WATCHDOG_PHY_HANG_RESET_ENABLE). */
			ret = sv6160_rpu_patch_feature(sc,
					LMAC_WATCHDOG_PHY_HANG_RESET_ENABLE);
			dev_info(sc->dev,
				 "PATCH_FEATURES sent (ret=%d) gpio_irq_count=%u\n",
				 ret, sc->gpio_irq_count);

			/* Step 3: TX power (vendor: right after PATCH_FEATURES) */
			ret = sv6160_rpu_tx_power(sc, SV6160_DEFAULT_TX_POWER_DBM);
			if (ret)
				dev_warn(sc->dev,
					 "TX power programming failed: %d\n", ret);

			/* INT_GEN/INT_ENABLE (reg 34/33).  The VENDOR bring-up
			 * never writes these (SDIO wire-trace: it only touches
			 * reg 17/18/19/32) because it uses a different RX
			 * interrupt mechanism, but our RX is GPIO-int-gen driven
			 * and REQUIRES them: measured, without these writes a scan
			 * finds 0 APs and RX is dead.  Not optional. */
			sv6160_sdio_writeb(sc, 34, 0x02);
			sv6160_sdio_writeb(sc, 33, 0x02);

			if (sc->sdio_wedged) {
				dev_warn(sc->dev,
					 "bring-up attempt %d: SDIO wedged after init — recovering\n",
					 attempt);
				continue;
			}

			dev_info(sc->dev,
				 "bring-up: after FW_PRIV_INIT+TXPWR gpio_irq_count=%u (attempt %d)\n",
				 sc->gpio_irq_count, attempt);

			/* VIF add + initial CHANNEL stay INSIDE the retry scope:
			 * a spurious post-RESET host-wake commonly fires during
			 * this window and its rx_drain reads a stale RECV_LEN,
			 * wedging the bus (-110 -> -16).  Program them, let any
			 * late host-wake settle, then re-check sdio_wedged so such
			 * a wedge triggers a full mmc_hw_reset recovery + retry
			 * rather than silently failing the scan. */
			sc->is_started = true;
			sc->last_activity = jiffies;

			if (sc->vif) {
				int vif_mode = VIF_MODE_STA;

				if (sc->vif->type == NL80211_IFTYPE_AP)
					vif_mode = VIF_MODE_AP;
				else if (sc->vif->type == NL80211_IFTYPE_ADHOC)
					vif_mode = VIF_MODE_IBSS;

				ret = sv6160_rpu_add_vif(sc, sc->vif->addr, vif_mode);
				dev_info(sc->dev,
					 "VIF add (deferred): mode=%d addr=%pM ret=%d gpio_irq_count=%u\n",
					 vif_mode, sc->vif->addr, ret, sc->gpio_irq_count);

				/* Program default EDCA/TXQ params for the 4 ACs BEFORE
				 * CHANNEL — the vendor SDIO trace shows TXQ_PARAMS(0x1a)
				 * x4 here (between VIF add and CHANNEL); our conf_tx only
				 * runs later/if is_rpu_ready, so the TX queues were
				 * unconfigured at CHANNEL time.  Some designs gate RF-on
				 * until the MAC (incl. TX queues) is fully configured. */

				/* Do NOT send RPU_CMD_CHANNEL at bring-up (default).
				 * Firmware RE: the channel_active latch (*0x100054E4)
				 * is set by rpu_cmd_channel and NEVER cleared, and
				 * rpu_cmd_channel early-returns if it is already 1 — so
				 * the operating-channel commit (CMD_CHANNEL_worker: the
				 * TX-chain LO/divider + calibration + rf_enable) fires
				 * only ONCE per boot.  A bring-up CHANNEL latches it and
				 * turns the real connect-time CHANNEL into a no-op, so
				 * TX is never armed for the operating channel.  The fw
				 * already commits its default channel at boot; let the
				 * FIRST CHANNEL command be the connect one (.config). */
			}

			/* Give a late/spurious host-wake time to fire and be
			 * serviced (rx_drain sets sdio_wedged on its -110). */
			msleep(200);
			if (sc->sdio_wedged) {
				dev_warn(sc->dev,
					 "bring-up attempt %d: SDIO wedged after VIF/CHANNEL — recovering\n",
					 attempt);
				sc->is_started = false;
				continue;
			}

			dev_info(sc->dev,
				 "bring-up complete (attempt %d OK) gpio_irq_count=%u\n",
				 attempt, sc->gpio_irq_count);
			sv6160_fw_poke_apply(sc, 1);
			if (mod_fwpeek || mod_fwinfo)
				schedule_delayed_work(&sc->fwpeek_work,
						      msecs_to_jiffies(500));
			break;   /* fully clean bring-up */
		}

		if (attempt > max_attempts) {
			dev_err(sc->dev,
				"fw_bringup: wedged after %d attempts (ch=%u)\n",
				max_attempts, init_channel);
			sc->bringup_active = false;
			/* Every attempt above already did a full fw_reboot, i.e.
			 * mmc_hw_reset + re-download.  Measured: that does not
			 * clear a hard wedge, and neither does reloading the
			 * module.  Escalate to the one thing that does. */
			sv6160_rebind_sdio_host(sc->func);
			return -EIO;
		}
	}

	sc->bringup_active = false;
	return 0;
}

static int sv6160_mac_start(struct ieee80211_hw *hw)
{
	struct sv6160_softc *sc = hw->priv;
	int ret;

	/* No is_firmware_loaded gate: fw_bringup re-boots and re-uploads the
	 * firmware itself, and an exhausted bring-up leaves the flag false, so
	 * gating on it made every later .start fail with -EIO until rmmod.
	 *
	 * ieee80211_restart_hw() re-enters here WITHOUT a .stop in between:
	 * mac80211's reconfig calls drv_start assuming the driver has reset both
	 * its hardware and its own state.  Two comments used to claim the
	 * opposite, and the runtime state ran on through the re-upload:
	 * is_rpu_ready stayed true so the TX worker kept writing descriptors to
	 * SDIO address 0 -- the address a WAIT_FW MCU takes image bytes at --
	 * the stall resync kept firing, the command gate and fwpeek kept issuing
	 * commands.  That is the "restart_hw made things worse" in
	 * KNOWN-ISSUES.  is_started is still true on that path, and only there. */
	if (sc->is_started)
		sv6160_quiesce_for_bringup(sc);

	ret = sv6160_fw_bringup(sc, 1);   /* ch1, 2.4G */
	if (ret)
		return ret;

	dev_info(sc->dev, "mac80211 started, RPU ready\n");
	return 0;
}

static void sv6160_mac_stop(struct ieee80211_hw *hw, bool suspend)
{
	struct sv6160_softc *sc = hw->priv;

	sc->is_started = false;
	sc->is_rpu_ready = false;
	timer_delete_sync(&sc->bcn_timer);
	cancel_delayed_work_sync(&sc->scan_timeout);
	cancel_delayed_work_sync(&sc->scan_poll);
	cancel_delayed_work_sync(&sc->scan_work);
	sc->scan_in_progress = false;
	sc->operating = false;
	sc->assoc = false;
	cancel_delayed_work_sync(&sc->roc_timeout);
	cancel_delayed_work_sync(&sc->tx_resync);
	cancel_delayed_work_sync(&sc->tx_rx_poll);
	cancel_delayed_work_sync(&sc->rx_poll);
	cancel_work_sync(&sc->rx_work);
	cancel_work_sync(&sc->tx_work);
	skb_queue_purge(&sc->tx_queue);
	/* Drop control commands still waiting on the flow-control gate and
	 * reset the credit, so a restart does not start out with phantom
	 * in-flight commands. */
	cancel_delayed_work_sync(&sc->cmd_gate_work);
	cancel_delayed_work_sync(&sc->fwpeek_work);
	skb_queue_purge(&sc->cmd_pending);
	sc->cmd_inflight = 0;

	/* Drop every frame still in flight, batch companions included, and zero
	 * the token pool WITH its per-AC counts.  Zeroing the bitmap alone left
	 * tx_outstanding_ac[] holding the in-flight count for the module's life,
	 * and the companions were never freed at all. */
	sv6160_tx_drop_all(sc);

	dev_info(sc->dev, "mac80211 stopped\n");
}

static int sv6160_mac_add_interface(struct ieee80211_hw *hw,
				    struct ieee80211_vif *vif)
{
	struct sv6160_softc *sc = hw->priv;
	int mode;

	/* Only a DIFFERENT vif is a conflict.  mac80211 re-adds the SAME vif
	 * after ieee80211_restart_hw() and never calls .remove_interface on that
	 * path -- ieee80211_reconfig() does .start (never .stop), then
	 * .add_interface on the interfaces it already has.  A bare `if (sc->vif)`
	 * therefore
	 * rejected the re-add with -EBUSY, and that made every bus-wedge
	 * recovery fatal: reconfig WARNs at net/mac80211/util.c:1870 on the
	 * failed drv_add_interface(), rolls the whole thing back and leaves the
	 * interface down.  So a wedge the driver had ALREADY recovered from in
	 * hardware -- firmware re-uploaded, bring-up complete, "mac80211
	 * started, RPU ready" in the log -- still cost the connection and needed
	 * a module reload to come back.  Five times in an 8-hour soak.
	 *
	 * Re-adding is safe: this is a single-VIF driver (vif_index is always
	 * 0), .stop has already cleared operating/assoc, and the firmware was
	 * reset and re-uploaded, so the VIF_CTRL below is exactly the
	 * reprogramming the fresh firmware needs. */
	if (sc->vif && sc->vif != vif)
		return -EBUSY;

	switch (vif->type) {
	case NL80211_IFTYPE_STATION:
	case NL80211_IFTYPE_P2P_CLIENT:
		mode = VIF_MODE_STA;
		break;
	case NL80211_IFTYPE_AP:
	case NL80211_IFTYPE_P2P_GO:
		mode = VIF_MODE_AP;
		break;
	case NL80211_IFTYPE_ADHOC:
		mode = VIF_MODE_IBSS;
		break;
	case NL80211_IFTYPE_MONITOR:
		mode = VIF_MODE_STA;
		break;
	default:
		return -EOPNOTSUPP;
	}

	sc->vif = vif;
	/* Snapshot the address while the VIF is guaranteed alive. */
	memcpy(sc->vif_addr, vif->addr, ETH_ALEN);

	/* Tell mac80211 the truth about beacons: this firmware filters them
	 * out once associated, so mac80211's beacon-driven software CQM can
	 * never fire.  Declaring BEACON_FILTER makes it stop pretending --
	 * ieee80211_set_cqm_rssi_config() then refuses the request unless we
	 * also claim to do CQM ourselves, which is exactly what cqm=2 does
	 * (see the cqm module parameter). */
	if (mod_cqm >= 1)
		vif->driver_flags |= IEEE80211_VIF_BEACON_FILTER;
	if (mod_cqm >= 2)
		vif->driver_flags |= IEEE80211_VIF_SUPPORTS_CQM_RSSI;

	if (sc->is_rpu_ready) {
		struct rpu_cmd_vif_cfg cfg;
		int ret = sv6160_rpu_add_vif(sc, vif->addr, mode);

		dev_info(sc->dev, "VIF add: type=%d mode=%d addr=%pM ret=%d\n",
			 vif->type, mode, vif->addr, ret);

		/* Vendor sends VIF_CFG short/long retry right after VIF_CTRL
		 * (vif.c:135/139).  Mirror it. */
		memset(&cfg, 0, sizeof(cfg));
		cfg.changed_bitmap = cpu_to_le32(VIF_CFG_SHORTRETRY_CHANGED);
		cfg.short_retry = cpu_to_le32(7);
		cfg.if_index = cpu_to_le32(sc->vif_index);
		memcpy(cfg.vif_addr, vif->addr, 6);
		sv6160_rpu_send_cmd(sc, &cfg, sizeof(cfg), RPU_CMD_VIF_CFG);

		memset(&cfg, 0, sizeof(cfg));
		cfg.changed_bitmap = cpu_to_le32(VIF_CFG_LONGRETRY_CHANGED);
		cfg.long_retry = cpu_to_le32(4);
		cfg.if_index = cpu_to_le32(sc->vif_index);
		memcpy(cfg.vif_addr, vif->addr, 6);
		sv6160_rpu_send_cmd(sc, &cfg, sizeof(cfg), RPU_CMD_VIF_CFG);
		dev_info(sc->dev, "VIF_CFG short/long retry sent gpio_irq_count=%u\n",
			 sc->gpio_irq_count);

		/* Full vendor pre-CHANNEL replication (mod_vendor_bringup).
		 * The vendor SDIO trace (vtr.txt), BEFORE its first SCAN and a
		 * committing CHANNEL#1 (~52ms CH_PROG), completes the MAC config:
		 *   VIF_CTRL -> VIF_CFG short/long (above) -> TXQ_PARAMS x4
		 *   -> TX_POWER again -> CHANNEL.
		 * fw_bringup already did RESET/FW_PRIV/PATCH/TXPWR at .start();
		 * this is the correct place to finish the sequence because the
		 * VIF only exists here (at .start() sc->vif is still NULL).  When
		 * on, send TXQ x4 + 2nd TX_POWER + a bring-up CHANNEL so we can
		 * measure whether that CHANNEL commits (~52ms) instead of bailing
		 * at the PHY-ready gate (~2ms).  Default OFF (experimental). */
		if (mod_vendor_bringup) {
			static const struct { u32 aifs, cwmin, cwmax, txop; } edca[4] = {
				{ 2, 3, 7, 47 },       /* q0 VO */
				{ 2, 7, 15, 94 },      /* q1 VI */
				{ 3, 15, 1023, 0 },    /* q2 BE */
				{ 7, 15, 1023, 0 },    /* q3 BK */
			};
			int q, cret;

			for (q = 0; q < 4; q++) {
				struct rpu_cmd_txq_params tq;

				memset(&tq, 0, sizeof(tq));
				tq.if_index = cpu_to_le32(sc->vif_index);
				memcpy(tq.vif_addr, vif->addr, 6);
				tq.queue_num = cpu_to_le32(sv6160_tx_queue_map(q));
				tq.aifsn = cpu_to_le32(edca[q].aifs);
				tq.cwmin = cpu_to_le32(edca[q].cwmin);
				tq.cwmax = cpu_to_le32(edca[q].cwmax);
				tq.txop = cpu_to_le32(edca[q].txop);
				sv6160_rpu_send_cmd(sc, &tq, sizeof(tq),
						    RPU_CMD_TXQ_PARAMS);
			}

			/* 2nd TX_POWER (vendor re-sends right before CHANNEL) */
			sv6160_rpu_tx_power(sc, SV6160_DEFAULT_TX_POWER_DBM);

			/* Committing bring-up CHANNEL (init channel 1, as vendor) */
			cret = sv6160_rpu_channel(sc, 1, 0);
			dev_info(sc->dev,
				 "vendor-bringup: TXQx4+TXPWR+CHANNEL ch=1 ret=%d gpio_irq_count=%u\n",
				 cret, sc->gpio_irq_count);
		}
	} else {
		dev_warn(sc->dev, "VIF add deferred — RPU not ready\n");
	}

	return 0;
}

static void sv6160_mac_remove_interface(struct ieee80211_hw *hw,
					struct ieee80211_vif *vif)
{
	struct sv6160_softc *sc = hw->priv;

	if (sc->is_rpu_ready)
		sv6160_rpu_remove_vif(sc);

	sc->operating = false;
	sc->vif = NULL;
}

static int sv6160_mac_config(struct ieee80211_hw *hw, int radio_idx, u32 changed)
{
	struct sv6160_softc *sc = hw->priv;
	struct ieee80211_conf *conf = &hw->conf;

	if (!sc->is_rpu_ready)
		return 0;

	/* disc_skip bit3: do not follow mac80211 back to a default channel when
	 * we are not operating.  At a disconnect mac80211 releases the channel
	 * context and reverts, and a bare RPU_CMD_CHANNEL is not innocent on
	 * this firmware -- its worker enables the RF and disables it again on
	 * exit (fcn.02008d0e, disable at 0x02008ec2), so programming a channel
	 * always leaves the radio off. */
	if (changed & IEEE80211_CONF_CHANGE_CHANNEL) {
		sv6160_rpu_channel(sc, conf->chandef.chan->hw_value, 0);
	}

	/* Match the BSP: reprogram TX power whenever mac80211 changes it, not
	 * just once at bring-up. */
	if (changed & IEEE80211_CONF_CHANGE_POWER)
		sv6160_rpu_tx_power(sc, conf->power_level);

	/* Power save.  Nothing is sent to the firmware -- the state only decides
	 * whether outgoing frames carry the PM bit (sv6160_ps_mark_tx). */
	if (changed & IEEE80211_CONF_CHANGE_PS) {
		bool doze = !!(conf->flags & IEEE80211_CONF_PS);

		if (doze != sc->ps_doze) {
			sc->ps_doze = doze;
			sc->ps_transitions++;
			/* dev_dbg, not dev_info: mac80211's dynamic PS toggles
			 * this every ~130 ms (measured 310 transitions in two
			 * minutes), which would flood the kernel log. */
			dev_dbg(sc->dev, "power save: %s\n",
				doze ? "DOZE" : "AWAKE");
		}
	}

	return 0;
}

/* Program the multicast address list into the LMAC, mirroring the vendor's
 * prepare_multicast() (rk915 src/umac_if.c:925): drop the previously
 * programmed set, add the new one, and return the count so configure_filter
 * can enable or disable filtering accordingly.  Over the limit we return 0,
 * which makes configure_filter disable filtering entirely -- same as the
 * vendor rather than programming a truncated list. */
static u64 sv6160_mac_prepare_multicast(struct ieee80211_hw *hw,
					struct netdev_hw_addr_list *mc_list)
{
	struct sv6160_softc *sc = hw->priv;
	struct netdev_hw_addr *ha;
	int mc_count, i = 0;

	/* MUST BE ATOMIC.  mac80211 documents .prepare_multicast as an atomic
	 * callback, so nothing here may sleep -- and sv6160_rpu_send_cmd()
	 * very much does (mutex + synchronous CMD53).  Sending from here hung
	 * the box solid.  So only SNAPSHOT the list, and let configure_filter
	 * (which runs from a workqueue and may sleep, as the bcn_mode
	 * programming below already relies on) do the actual SDIO work.
	 *
	 * The vendor can send straight from its prepare_multicast because its
	 * rpu_send() only takes a spin_lock_bh and hands the buffer to a queue;
	 * ours writes the bus inline, so the same shape is not safe here. */
	if (!sc->is_rpu_ready)
		return 0;

	mc_count = netdev_hw_addr_list_count(mc_list);
	if (mc_count > SV6160_MCST_ADDR_LIMIT)
		return 0;   /* over the limit: configure_filter disables filtering */

	netdev_hw_addr_list_for_each(ha, mc_list) {
		if (i >= SV6160_MCST_ADDR_LIMIT)
			break;
		ether_addr_copy(sc->mc_pending[i], ha->addr);
		i++;
	}
	sc->mc_pending_count = i;
	sc->mc_pending_valid = true;

	return mc_count;
}

static void sv6160_mac_configure_filter(struct ieee80211_hw *hw,
					unsigned int changed_flags,
					unsigned int *total_flags,
					u64 multicast)
{
	struct sv6160_softc *sc = hw->priv;

	*total_flags &= FIF_ALLMULTI | FIF_BCN_PRBRESP_PROMISC |
			FIF_OTHER_BSS | FIF_FCSFAIL;

	/* Multicast filter, matching the vendor (umac_if.c configure_filter):
	 * ALLMULTI or an empty list => DISABLE (accept all multicast); a
	 * non-empty list => ENABLE (accept only the programmed addresses).
	 * Only re-program on an actual change to keep bus traffic down. */
	/* Configuring an IP makes the kernel join several multicast groups at
	 * once, so this burst of REM+ADD MCST_ADDR_CFG commands lands exactly
	 * when the first data frames go out -- which is when TX completions
	 * used to stop.  An ex-parameter (mcast) let the whole block be
	 * skipped to test that; the stall happened either way.  The real cause
	 * was our own premature descriptor retire, not this command burst. */
	if (sc->is_rpu_ready) {
		u32 mc_ctrl = ((*total_flags & FIF_ALLMULTI) || multicast == 0) ?
			      MCAST_FILTER_DISABLE : MCAST_FILTER_ENABLE;

		/* Apply the address list snapshotted by prepare_multicast:
		 * drop what we programmed last time, then add the new set. */
		if (sc->mc_pending_valid) {
			int i;

			for (i = 0; i < sc->mc_filter_count; i++)
				sv6160_rpu_mcast_addr_cfg(sc, sc->mc_filters[i],
							  WLAN_MCAST_ADDR_REM);
			for (i = 0; i < sc->mc_pending_count; i++) {
				sv6160_rpu_mcast_addr_cfg(sc, sc->mc_pending[i],
							  WLAN_MCAST_ADDR_ADD);
				ether_addr_copy(sc->mc_filters[i],
						sc->mc_pending[i]);
			}
			sc->mc_filter_count = sc->mc_pending_count;
			sc->mc_pending_valid = false;
		}

		if (mc_ctrl != sc->mc_filter_mode) {
			sv6160_rpu_mcast_filter_ctrl(sc, mc_ctrl);
			sc->mc_filter_mode = mc_ctrl;
			dev_info(sc->dev, "configure_filter: mcast filter=%s\n",
				 mc_ctrl == MCAST_FILTER_ENABLE ? "ENABLE" :
				 "DISABLE");
		}
	}

	/* Beacon receive mode — MATCH THE VENDOR (umac_if.c configure_filter):
	 * RCV_ALL_BCNS (promiscuous, every AP) ONLY when mac80211 asks for
	 * FIF_BCN_PRBRESP_PROMISC (i.e. during a scan); otherwise
	 * RCV_ALL_NETWORK_ONLY (just the connected network's beacons).
	 *
	 * We previously set RCV_ALL_BCNS unconditionally, so the firmware kept
	 * flooding every beacon in range during association — that sustained RX
	 * wedged the DW MMC bus on the concurrent assoc-request TX (-16).  Only
	 * re-program on an actual change to avoid needless bus traffic. */
	if (sc->is_rpu_ready) {
		u8 mode = (*total_flags & FIF_BCN_PRBRESP_PROMISC) ?
			  RCV_ALL_BCNS : RCV_ALL_NETWORK_ONLY;

		if (mode != sc->bcn_rcv_mode) {
			struct rpu_cmd_vif_cfg cmd;

			memset(&cmd, 0, sizeof(cmd));
			cmd.changed_bitmap = cpu_to_le32(VIF_CFG_RCV_BCN_MODE_CHANGED);
			cmd.bcn_mode = cpu_to_le32(mode);
			cmd.if_index = cpu_to_le32(sc->vif_index);
			if (sc->vif)
				memcpy(cmd.vif_addr, sc->vif->addr, 6);

			sv6160_rpu_send_cmd(sc, &cmd, sizeof(cmd), RPU_CMD_VIF_CFG);
			sc->bcn_rcv_mode = mode;
			dev_info(sc->dev, "configure_filter: bcn_mode=%s\n",
				 mode == RCV_ALL_BCNS ? "ALL_BCNS(scan)" :
				 "NETWORK_ONLY");
		}
	}
}

static void sv6160_mac_bss_info_changed(struct ieee80211_hw *hw,
					struct ieee80211_vif *vif,
					struct ieee80211_bss_conf *info,
					u64 changed)
{
	struct sv6160_softc *sc = hw->priv;

	dev_info(sc->dev, "bss_info_changed: changed=0x%llx bssid=%pM assoc=%d rpu_ready=%d\n",
		 changed, info->bssid, vif->cfg.assoc, sc->is_rpu_ready);

	if (!sc->is_rpu_ready)
		return;

	if (changed & BSS_CHANGED_BSSID) {
		/* A non-zero BSSID means mac80211 has picked an AP and is about
		 * to authenticate; zero means it gave up or disconnected.  Used
		 * by the rx_drain stale guard, which must never skip a wake
		 * while a reply is expected. */
		sc->connecting = info->bssid && !is_zero_ether_addr(info->bssid);
		/* Hold the operating channel while a BSSID is programmed: from
		 * here (pre-auth) through association, mac80211/NetworkManager
		 * may request scans — an off-channel sweep drags the radio away
		 * from the AP's channel and the auth/assoc handshake fails
		 * (assoc-req TX hits RETRY_LIMIT, response missed).  See
		 * sv6160_mac_hw_scan. */
		sc->operating = !is_zero_ether_addr(info->bssid);
		dev_info(sc->dev, "Setting BSSID %pM (BSSID only, pre-auth) operating=%d\n",
			info->bssid, sc->operating);
		sc->assoc = false;
		/* The BSSID going away means the old link is gone: anything
		 * still in flight for it will never be completed, and holding
		 * those descriptors would gate the AC through the next
		 * connection attempt. */
		if (!sc->operating)
			sv6160_tx_flush_link(sc, "BSSID cleared");
		/* Pre-auth: program the BSSID ONLY — exactly what the vendor
		 * does (vif.c rpu_prog_vif_bssid: changed_bitmap = BSSID_CHANGED
		 * only).  We previously ALSO set VIF_CFG_CONNECT_STATE=STA_CONN
		 * here; that flipped the firmware into its connected-STA RX/power
		 * regime BEFORE association (before it knows AID/op_channel/caps),
		 * and in that regime the firmware STOPPED asserting host-wake for
		 * received frames on the operating channel — the auth response
		 * (and even the target's beacons) were never delivered, while TX
		 * still worked (the AP ACKed our auth).  The vendor sets
		 * connect_state=STA_CONN ONLY after mac80211 signals assoc=true
		 * (see the BSS_CHANGED_ASSOC branch below). */

		sv6160_fw_poke_apply(sc, 2);

		sv6160_rpu_vif_cfg(sc, info->bssid,
				   VIF_CFG_BSSID_CHANGED,
				   0, 0, 0);
	}

	if (changed & BSS_CHANGED_ASSOC) {
		if (vif->cfg.assoc)
			sc->connecting = false;   /* associated: assoc gate applies */
		if (vif->cfg.assoc) {
			sc->operating = true;
			sc->assoc = true;   /* stop the connect-time RX keepalive */
			/* Arm our own CQM against this AP.  mac80211 only
			 * emits BSS_CHANGED_CQM while already associated, so a
			 * threshold the supplicant set during the connect would
			 * otherwise be missed -- take it from bss_conf here. */
			ether_addr_copy(sc->cqm_bssid, info->bssid);
			sc->cqm_thold = info->cqm_rssi_thold;
			sc->cqm_hyst = info->cqm_rssi_hyst;
			sc->cqm_avg_valid = false;
			sc->cqm_last_event = 0;
			dev_info(sc->dev, "Associated to %pM\n", info->bssid);
			sv6160_rpu_vif_cfg(sc, info->bssid,
					   VIF_CFG_CONNECT_STATE | VIF_CFG_AID_CHANGED |
					   VIF_CFG_OP_CHAN_CHANGED,
					   STA_CONN, vif->cfg.aid,
					   info->chanreq.oper.chan->hw_value);
		} else {
			sc->operating = false;
			sc->assoc = false;
			eth_zero_addr(sc->cqm_bssid);
			sc->cqm_avg_valid = false;
			sc->cqm_last_event = 0;
			dev_info(sc->dev, "Disassociated\n");
			sv6160_tx_flush_link(sc, "disassociated");
			sv6160_rpu_vif_cfg(sc, info->bssid,
					   VIF_CFG_CONNECT_STATE,
					   STA_DISCONN, 0, 0);
		}
	}

	if (changed & BSS_CHANGED_CQM) {
		/* Only reaches us when we claimed SUPPORTS_CQM_RSSI (cqm=2). */
		sc->cqm_thold = info->cqm_rssi_thold;
		sc->cqm_hyst = info->cqm_rssi_hyst;
		sc->cqm_avg_valid = false;
		sc->cqm_last_event = 0;
		dev_info(sc->dev, "CQM: threshold %d dBm, hysteresis %u dB\n",
			 sc->cqm_thold, sc->cqm_hyst);
	}

	if (changed & BSS_CHANGED_BEACON_ENABLED) {
		if (info->enable_beacon)
			sv6160_beacon_start(sc, info->beacon_int ?: 100);
		else
			sv6160_beacon_stop(sc);
	}

	if (changed & BSS_CHANGED_BEACON_INT) {
		sc->beacon_int = info->beacon_int;
		sv6160_rpu_vif_cfg(sc, info->bssid,
				   VIF_CFG_BCN_INT_CHANGED, 0, 0, 0);
	}

	if (changed & BSS_CHANGED_BASIC_RATES) {
		/* Send basic rate set to firmware */
		sv6160_rpu_vif_cfg(sc, info->bssid,
				   VIF_CFG_BASICRATES_CHANGED, 0, 0, 0);
	}

	if (changed & BSS_CHANGED_ERP_SLOT) {
		/* Pass the ACTUAL value: the vendor sends bss_conf->use_short_slot
		 * (vif.c rpu_prog_vif_short_slot), and its bring-up trace carries
		 * a third VIF_CFG with SHORTSLOT_CHANGED and the value 0.  We used
		 * to hardcode 1, telling the firmware short-slot was in use even
		 * when the BSS said otherwise. */
		sc->use_short_slot = info->use_short_slot ? 1 : 0;
		sv6160_rpu_vif_cfg(sc, info->bssid,
				   VIF_CFG_SHORTSLOT_CHANGED, 0, 0, 0);
	}
}

/*
 * TX worker — drains the deferred TX queue in process context where
 * sdio_claim_host() (which takes a mutex) is safe.  mac80211 calls
 * sv6160_mac_tx() from softirq (tasklet), so we cannot do SDIO I/O
 * there directly.
 *
 * TX protocol (from gamely BSP):
 * 1. Write 512-byte cmd_tx_ctrl header to SDIO addr 0 (RPU_CMD_TX=7)
 * 2. Write raw 802.11 frame data to SDIO addr 0 separately
 * Firmware reads metadata from the header, then reads frame data
 * from the second write, and queues for radio TX.
 */
/* Allocate a TX descriptor id.
 *
 * The firmware's descriptor table has SV6160_NUM_TX_DESCS entries and it
 * rejects any id outside it -- it says so itself, in an FW_ERROR event:
 * "[3243 F] Invalid desc id".  After that it stops delivering ANY event
 * (no TX_DONE, no RX, no command replies), our TX queue backs up, and the
 * card eventually holds DAT0 busy so writes return -EBUSY.  The whole
 * "TX-side busy wedge" was this: a free-running counter walking off the end
 * of the table ~11 frames after association.
 *
 * Layout follows rk915 get_token(): each AC gets SV6160_TX_DESCS_PER_AC
 * reserved ids, then a shared spare pool.  Returns -1 when the pool is
 * empty, which is back-pressure, not an error. */
/* Is this descriptor id still held back after a stall resync?  Expired
 * quarantines clear themselves here, so nothing else has to sweep them. */
static bool sv6160_token_quarantined(struct sv6160_softc *sc, int id)
{
	unsigned long until = sc->tx_quarantine[id];

	if (!until)
		return false;
	if (time_after(jiffies, until)) {
		sc->tx_quarantine[id] = 0;
		return false;
	}
	sc->txs_quarantine_hits++;
	return true;
}

static int sv6160_get_token(struct sv6160_softc *sc, u32 queue)
{
	int cnt, id;
	unsigned long flags;
	int limit = clamp(mod_descs_per_ac, 1, SV6160_TX_DESCS_PER_AC);

	if (queue >= SV6160_NUM_ACS)
		queue = SV6160_NUM_ACS - 1;

	/* Per-AC in-flight limit.  Having the right ids is not enough: the
	 * vendor also refuses to hand out a token at all once an AC already
	 * has SV6160_TX_DESCS_PER_AC of them outstanding, and leaves the frame
	 * sitting in its pending queue until a TX_DONE frees one
	 * (tx.c rpu_tx_alloc_token: `if (tx->outstanding_tokens[ac] >=
	 * NUM_TX_DESCS_PER_AC) ... goto out;`).  Its spare ids are an
	 * aggregation-overflow path, not general supply -- across a whole
	 * vendor connect the wire shows (queue 1, desc 1) x51, (1,6) x6,
	 * (1,10) x1 and (queue 3, desc 3) x10, never more than two of an AC
	 * live at once.
	 *
	 * We had no such gate, so a burst on BE took 1, 6 and then both spares
	 * 10 and 11 -- four descriptors in flight on one AC.  Measured
	 * consequence: the first two frames after the keys go in complete
	 * normally, then four fired back-to-back get no TX_DONE at all and the
	 * firmware stops delivering every event (no TX_DONE, no RX, no command
	 * replies) until the supplicant gives up and deauthenticates. */
	spin_lock_irqsave(&sc->tx_token_lock, flags);
	if (sc->tx_outstanding_ac[queue] >= limit)
		goto none;

	for (cnt = 0; cnt < limit; cnt++) {
		id = queue + (SV6160_NUM_ACS * cnt);
		if (sv6160_token_quarantined(sc, id))
			continue;
		if (!test_and_set_bit(id, &sc->tx_token_bmp))
			goto got;
	}

	/* Unreachable while the gate above holds -- an AC's two reserved ids
	 * are exclusively its own -- but kept so the id layout still matches
	 * the vendor's if the limit is ever relaxed for aggregation. */
	for (id = SV6160_NUM_ACS * SV6160_TX_DESCS_PER_AC;
	     id < SV6160_NUM_TX_DESCS; id++)
		if (!sv6160_token_quarantined(sc, id) &&
		    !test_and_set_bit(id, &sc->tx_token_bmp))
			goto got;

none:
	spin_unlock_irqrestore(&sc->tx_token_lock, flags);
	return -1;

got:
	sc->tx_token_ac[id] = queue;
	sc->tx_outstanding_ac[queue]++;
	spin_unlock_irqrestore(&sc->tx_token_lock, flags);
	return id;
}

static void sv6160_free_token(struct sv6160_softc *sc, u32 id)
{
	unsigned long flags;
	u8 ac;

	if (id >= SV6160_NUM_TX_DESCS)
		return;

	sc->tx_desc_jiffies[id] = 0;

	spin_lock_irqsave(&sc->tx_token_lock, flags);
	if (test_bit(id, &sc->tx_token_bmp)) {
		ac = sc->tx_token_ac[id];
		if (ac < SV6160_NUM_ACS && sc->tx_outstanding_ac[ac])
			sc->tx_outstanding_ac[ac]--;
	}
	clear_bit(id, &sc->tx_token_bmp);
	spin_unlock_irqrestore(&sc->tx_token_lock, flags);
}

/* Fill cmd_tx_ctrl's rate block from mac80211's rate-control decision.
 *
 * This used to be hardcoded to a single 1 Mbps DSSS rate with five retries,
 * which is a legal way to transmit and is why everything still worked -- it
 * just worked at 1 Mbps.  The vendor takes all four of mac80211's rate slots
 * and passes them through (rpu_if.c get_rate); a byte diff of the two drivers'
 * TX descriptors for the same frame showed the rate block as the only
 * remaining difference: vendor num_rates=4, rate=80 80 80 80 (MCS 0),
 * retries=02 02 02 02, rate_flags=08 08 08 08 (ENABLE_11N_FORMAT), against our
 * num_rates=1, rate=02 00 00 00, retries=05 00 00 00, flags all zero.
 *
 * The vendor's proc-tunable overrides (fixed MCS / fixed legacy rate /
 * multicast rate) are all disabled by default, so only its normal path is
 * reproduced here.
 */
static void sv6160_tx_fill_rates(struct sv6160_softc *sc,
				 struct sv6160_cmd_tx_ctrl *tx_cmd,
				 struct sk_buff *skb,
				 struct ieee80211_hdr *wh)
{
	struct ieee80211_tx_info *info = IEEE80211_SKB_CB(skb);
	struct ieee80211_supported_band *band;
	int i;

	band = sc->hw->wiphy->bands[NL80211_BAND_2GHZ];

	/* No usable rate from rate control: fall back to the band's slowest,
	 * exactly as the vendor does when ieee80211_get_tx_rate() returns
	 * NULL.  Checked by hand rather than via ieee80211_get_tx_rate(),
	 * which WARNs on a negative index. */
	if (!band || info->control.rates[0].idx < 0) {
		tx_cmd->num_rates = 1;
		tx_cmd->rate[0] = band ? band->bitrates[0].hw_value : 2;
		tx_cmd->rate_retries[0] = 5;
		tx_cmd->rate_protection_type[0] = USE_PROTECTION_NONE;
		tx_cmd->rate_preamble_type[0] = DONT_USE_SHORT_PREAMBLE;
		tx_cmd->num_spatial_streams[0] = 1;
		tx_cmd->rate_flags[0] = 0;
		tx_cmd->bcc_or_ldpc = 0;
		tx_cmd->stbc_enabled = 0;
		return;
	}

	tx_cmd->num_rates = 0;
	tx_cmd->stbc_enabled = 0;
	tx_cmd->bcc_or_ldpc = (info->flags & IEEE80211_TX_CTL_LDPC) ? 1 : 0;

	/* Diagnostic override: all four slots at one MCS, which is the shape
	 * the vendor's own descriptors have on the wire (rate=80 80 80 80). */
	if (mod_fixed_mcs >= 0 && mod_fixed_mcs <= 7 &&
	    ieee80211_is_data(wh->frame_control)) {
		int k;

		for (k = 0; k < SV6160_MAX_TX_RATES; k++) {
			tx_cmd->rate[k] = MARK_RATE_AS_MCS | mod_fixed_mcs;
			tx_cmd->rate_flags[k] = ENABLE_11N_FORMAT;
			tx_cmd->rate_retries[k] = 4;
			tx_cmd->rate_protection_type[k] = USE_PROTECTION_NONE;
			tx_cmd->rate_preamble_type[k] = DONT_USE_SHORT_PREAMBLE;
			tx_cmd->num_spatial_streams[k] = 1;
		}
		tx_cmd->num_rates = SV6160_MAX_TX_RATES;
		if (info->flags & IEEE80211_TX_CTL_AMPDU)
			tx_cmd->aggregate_mpdu = AMPDU_AGGR_ENABLED;
		return;
	}

	if (ieee80211_is_data(wh->frame_control) &&
	    (info->flags & IEEE80211_TX_CTL_AMPDU))
		tx_cmd->aggregate_mpdu = AMPDU_AGGR_ENABLED;

	for (i = 0; i < SV6160_MAX_TX_RATES; i++) {
		struct ieee80211_tx_rate *txrate = &info->control.rates[i];
		u8 nss = 1;

		tx_cmd->rate_flags[i] = 0;

		if (txrate->idx < 0)
			continue;

		tx_cmd->num_rates++;

		if (txrate->flags & IEEE80211_TX_RC_MCS) {
			/* HT: the rate byte carries the MCS index itself. */
			nss = txrate->idx / 8 + 1;
			tx_cmd->rate_flags[i] |= ENABLE_11N_FORMAT;
			tx_cmd->rate[i] = MARK_RATE_AS_MCS | txrate->idx;
		} else {
			if (txrate->idx >= band->n_bitrates)
				continue;
			tx_cmd->rate[i] = MARK_RATE_AS_RATE |
					  band->bitrates[txrate->idx].hw_value;
		}

		tx_cmd->num_spatial_streams[i] = nss;
		tx_cmd->rate_retries[i] = txrate->count;
		tx_cmd->rate_preamble_type[i] =
			(txrate->flags & IEEE80211_TX_RC_USE_SHORT_PREAMBLE) ?
			USE_SHORT_PREAMBLE : DONT_USE_SHORT_PREAMBLE;

		if (txrate->flags & IEEE80211_TX_RC_USE_CTS_PROTECT)
			tx_cmd->rate_protection_type[i] = USE_PROTECTION_CTS2SELF;
		else if (txrate->flags & IEEE80211_TX_RC_USE_RTS_CTS)
			tx_cmd->rate_protection_type[i] = USE_PROTECTION_RTS;
		else
			tx_cmd->rate_protection_type[i] = USE_PROTECTION_NONE;
	}

	/* Rate control gave us nothing usable after all. */
	if (!tx_cmd->num_rates) {
		tx_cmd->num_rates = 1;
		tx_cmd->rate[0] = band->bitrates[0].hw_value;
		tx_cmd->rate_retries[0] = 5;
		tx_cmd->rate_preamble_type[0] = DONT_USE_SHORT_PREAMBLE;
		tx_cmd->num_spatial_streams[0] = 1;
	}
}

/* Retire every descriptor currently in flight, completing each frame to
 * mac80211 as transmitted.
 *
 * Used for the two situations where the host's and the firmware's ideas of
 * what is outstanding have to be forced back together: a TX stall, and losing
 * the connection.  The second matters as much as the first -- frames in flight
 * when a link goes down are never completed, because the firmware has been told
 * to disconnect, and if they are left marked in flight their AC stays at its
 * two-descriptor limit for ever.  sv6160_get_token() then refuses that AC, the
 * worker stops ALL mac80211 queues, and the next connection attempt cannot even
 * put its authentication frame on the air.  Measured before this existed:
 * eight `nmcli con down` / `con up` cycles, every one failing, with mac80211
 * walking all three BSSIDs and each authentication timing out unanswered.
 *
 * The frames are reported as transmitted rather than failed: they did go out,
 * only their completion was lost, and telling the supplicant that a good frame
 * failed tears down connections that are working. */
/* Take back every descriptor the firmware still holds.
 *
 * `mode` says WHY.  On the stall path the firmware never completed these and
 * still owns them, so their ids must be quarantined before they can be handed
 * out again (see mod_tx_quarantine_ms).  On a link flush the firmware has been
 * told to disconnect and its descriptor table is about to be rebuilt, so the
 * ids are genuinely free and quarantining them would only stop the next
 * association from putting its auth frame on the air. */
static int sv6160_tx_reclaim_all(struct sv6160_softc *sc,
				 enum sv6160_reclaim mode)
{
	bool lost = mode == SV6160_RECLAIM_STALL || mode == SV6160_RECLAIM_FLUSH;
	int id, n = 0;

	for (id = 0; id < SV6160_NUM_TX_DESCS; id++) {
		struct sk_buff *skb;
		int slot = id % SV6160_TX_PENDING_MAX;

		if (!test_bit(id, &sc->tx_token_bmp))
			continue;

		skb = READ_ONCE(sc->tx_pending[slot]);
		/* The worker sets tx_writing[] BEFORE it publishes frame 0 and
		 * clears it once the CMD53 has returned (paired with its
		 * smp_wmb()), so a frame seen here with the flag clear is not
		 * being read by the bus.  Claiming one that IS would hand skbs
		 * to mac80211 while sdio_memcpy_toio() still copies from them. */
		smp_rmb();
		if (READ_ONCE(sc->tx_writing[id]))
			continue;
		/* Claim frame 0 with cmpxchg so this and a real TX_DONE
		 * arriving at the same moment cannot both own the batch. */
		if (skb && cmpxchg(&sc->tx_pending[slot], skb, NULL) == skb) {
			int k, nb = sc->tx_batch_n[id];
			u8 ac = sc->tx_token_ac[id];

			/* Record what we are taking back before the state is
			 * cleared -- this is the only evidence we get about a
			 * stall, and they are hours apart. */
			if (lost) {
				sc->txs_lost_desc[id]++;
				if (ac < SV6160_NUM_ACS)
					sc->txs_lost_ac[ac]++;
			}
			if (mode == SV6160_RECLAIM_STALL &&
			    mod_tx_quarantine_ms > 0) {
				unsigned long qflags;

				/* Under the token lock, which is where
				 * sv6160_token_quarantined() clears the same
				 * slot from get_token.  A stamp lost to that
				 * race hands a still-firmware-owned id straight
				 * back out, which is the one thing the
				 * quarantine exists to stop. */
				spin_lock_irqsave(&sc->tx_token_lock, qflags);
				sc->tx_quarantine[id] = jiffies +
					msecs_to_jiffies(mod_tx_quarantine_ms);
				spin_unlock_irqrestore(&sc->tx_token_lock,
						       qflags);
				sc->txs_quarantined++;
			}
			if (lost && sc->tx_desc_jiffies[id]) {
				u32 ms = jiffies_to_msecs(jiffies -
							  sc->tx_desc_jiffies[id]);

				if (ms > sc->txs_resync_age_max)
					sc->txs_resync_age_max = ms;
			}

			for (k = 0; k < nb; k++) {
				struct sk_buff *f = sc->tx_batch[id][k];

				sc->tx_batch[id][k] = NULL;
				if (!f)
					continue;
				atomic_dec(&sc->tx_outstanding);
				if (mode == SV6160_RECLAIM_DROP) {
					ieee80211_free_txskb(sc->hw, f);
					continue;
				}
				ieee80211_tx_info_clear_status(IEEE80211_SKB_CB(f));
				IEEE80211_SKB_CB(f)->flags |= IEEE80211_TX_STAT_ACK;
				/* irqsafe like every other completion: mac80211 forbids
				 * mixing tx_status_skb() and tx_status_irqsafe() on one hw. */
				ieee80211_tx_status_irqsafe(sc->hw, f);
			}
			sc->tx_batch_n[id] = 0;

			atomic_dec(&sc->tx_outstanding);
			if (mode == SV6160_RECLAIM_DROP) {
				ieee80211_free_txskb(sc->hw, skb);
			} else {
				ieee80211_tx_info_clear_status(IEEE80211_SKB_CB(skb));
				IEEE80211_SKB_CB(skb)->flags |= IEEE80211_TX_STAT_ACK;
				ieee80211_tx_status_irqsafe(sc->hw, skb);
			}

			/* Free the token ONLY here, where we actually won the
			 * descriptor.  This used to be unconditional, which
			 * handed the id back while somebody else still owned
			 * it: a TX_DONE that had just won the cmpxchg is still
			 * copying tx_batch[id][] out, and free_token schedules
			 * tx_work, which can take the same id and overwrite
			 * those entries underneath it.  Whoever wins the
			 * cmpxchg on frame 0 owns the batch, the skbs AND the
			 * token -- every other owner frees its own. */
			sv6160_free_token(sc, id);
			n++;
		}
	}

	if (n && mode != SV6160_RECLAIM_DROP) {
		ieee80211_wake_queues(sc->hw);
		schedule_work(&sc->tx_work);
	}
	return n;
}

static int sv6160_tx_retire_all(struct sv6160_softc *sc, bool stalled)
{
	return sv6160_tx_reclaim_all(sc, stalled ? SV6160_RECLAIM_STALL :
						  SV6160_RECLAIM_FLUSH);
}

/* Everything in flight is gone and so is the pool's memory of it: used by
 * mac_stop, mac_flush(drop) and the pre-restart quiesce.  Every caller cancels
 * tx_work first, so no descriptor here can have a CMD53 still in flight. */
static void sv6160_tx_drop_all(struct sv6160_softc *sc)
{
	unsigned long flags;

	sv6160_tx_reclaim_all(sc, SV6160_RECLAIM_DROP);

	spin_lock_irqsave(&sc->tx_token_lock, flags);
	memset(sc->tx_outstanding_ac, 0, sizeof(sc->tx_outstanding_ac));
	sc->tx_token_bmp = 0;
	spin_unlock_irqrestore(&sc->tx_token_lock, flags);
	atomic_set(&sc->tx_outstanding, 0);
}

/* What mac_stop would have done, for the restart_hw path where mac80211 does
 * not call it (see sv6160_mac_start).  Must run before fw_reboot re-uploads
 * the firmware: every one of these can otherwise put a CMD53 on the bus
 * during the upload. */
static void sv6160_quiesce_for_bringup(struct sv6160_softc *sc)
{
	sc->is_rpu_ready = false;
	sv6160_scan_abort_local(sc);
	/* The RX side too.  rx_drain gates only on gpio_irq_pending, so an
	 * rx_work already queued when the wedge hit -- scan_poll's trigger_rx
	 * queues one every 500 ms, and a wedge under scan traffic is the common
	 * case -- would read SDIO address 0 in between two image chunks of the
	 * re-upload.  scan_abort_local cancels scan_poll but not what it has
	 * already queued. */
	cancel_delayed_work_sync(&sc->rx_poll);
	cancel_work_sync(&sc->rx_work);
	timer_delete_sync(&sc->bcn_timer);
	cancel_delayed_work_sync(&sc->roc_timeout);
	cancel_delayed_work_sync(&sc->tx_resync);
	cancel_delayed_work_sync(&sc->tx_rx_poll);
	cancel_delayed_work_sync(&sc->cmd_gate_work);
	cancel_delayed_work_sync(&sc->fwpeek_work);
	cancel_work_sync(&sc->tx_work);
	skb_queue_purge(&sc->tx_queue);
	skb_queue_purge(&sc->cmd_pending);
	sc->cmd_inflight = 0;
	sc->txs_resync_runs = 0;
	sv6160_tx_drop_all(sc);
}

/* Drop everything in flight because the connection is going away.  Frames still
 * held when a link drops are never completed -- the firmware has been told to
 * disconnect -- so leaving them marked in flight pins that AC at its
 * two-descriptor limit permanently.  sv6160_get_token() then refuses the AC,
 * the worker stops ALL mac80211 queues, and the next connection attempt cannot
 * even put its authentication frame on the air. */
void sv6160_tx_flush_link(struct sv6160_softc *sc, const char *why)
{
	int n;

	sc->txs_resync_runs = 0;
	n = sv6160_tx_retire_all(sc, false);
	if (n)
		dev_info(sc->dev, "%s: retired %d in-flight descriptor(s)\n",
			 why, n);
}

/* Recover a TX path whose completions have stopped arriving.
 *
 * Runs only when NOTHING at all has completed for the whole window while
 * descriptors are outstanding -- a merely slow pipe is never touched -- and
 * then retires the ENTIRE pool in one step, the way the vendor resynchronises
 * after a firmware error (tx.c rpu_tx_proc_unfi_tx_done, which synthesises a
 * completion for every descriptor still in flight).  Because host and firmware
 * both end at "nothing outstanding", no id is re-issued while the firmware
 * still believes a subset of them is live.
 *
 * That last point is the whole difference from the per-descriptor watchdog this
 * replaced (37e5335, reverted in 0f71a30): that one reclaimed descriptors
 * INDIVIDUALLY, so the worker re-issued an id the firmware still owned and each
 * reclaim manufactured the next -- measured as tx_frames 24 / tx_done_events 15
 * / tx_reclaimed 9 with the link dropping, against tx_frames 9 ==
 * tx_done_events 9 and a stable link with it off.  It produced the very losses
 * it was reporting. */
static void sv6160_tx_resync_fn(struct work_struct *work)
{
	struct sv6160_softc *sc = container_of(to_delayed_work(work),
					       struct sv6160_softc, tx_resync);
	unsigned long window;
	int n;

	if (mod_tx_stall_ms <= 0 || !sc->tx_token_bmp)
		return;

	/* Only meaningful while associated.  Tearing a connection down leaves
	 * frames in flight that the firmware will never complete, and that is
	 * not a fault -- sv6160_tx_flush_link() handles that case. */
	if (!sc->assoc) {
		sc->txs_resync_runs = 0;
		return;
	}

	window = msecs_to_jiffies(mod_tx_stall_ms);

	/* Something completed inside the window -- the pipe is working. */
	if (time_before(jiffies, sc->last_tx_done + window)) {
		schedule_delayed_work(&sc->tx_resync, window);
		return;
	}

	n = sv6160_tx_retire_all(sc, true);

	sc->txs_resyncs++;
	sc->txs_resync_descs += n;
	sc->last_tx_done = jiffies;

	dev_warn(sc->dev,
		 "TX completions stopped for %ums - resynchronised %d descriptor(s) (resync #%u)\n",
		 mod_tx_stall_ms, n, sc->txs_resyncs);

	/* Escalation to a full hw restart, ON by default since 2026-09-17 --
	 * and this note used to say the opposite, so here is what changed.
	 *
	 * It was off because it had been "measured doing harm and never
	 * measured doing good": with the RX aggregate cap fixed the completion
	 * path no longer died, so the only time it ever fired was during
	 * connection teardown, where ieee80211_restart_hw() produced WARNINGs
	 * in ieee80211_reconfig()/ieee80211_del_chanctx() and left the
	 * interface unusable.  The note ended "it must be re-measured before
	 * being trusted".
	 *
	 * Re-measured, on a live link death rather than a synthetic one.  The
	 * device sat associated with an IP and unreachable: 71 descriptors sent
	 * and never completed, tx_resyncs climbing past 40, token_bmp 0x042,
	 * and NOTHING escalating because this was 0.  Setting it to 3 logged
	 * "TX engine dead across 3 resyncs - restarting hw", ssh came straight
	 * back, and across the next 971 frames the sent-vs-completed gap stayed
	 * at exactly 77 -- i.e. every new descriptor completed, and no new
	 * resync fired.  That is the failure mode this lever was written for,
	 * doing exactly what it was meant to do.
	 *
	 * Note what this does NOT cover, because the two get conflated: this is
	 * the TX-completion link death, which produces resyncs.  A hard SDIO
	 * bus wedge produces -16/-110 faults instead and is handled one rung
	 * further up, by sv6160_rebind_sdio_host().  The rungs compose: three
	 * fruitless resyncs restart the hw, and three bus recoveries inside a
	 * minute re-create the host. */
	if (mod_tx_resync_giveup > 0 &&
	    ++sc->txs_resync_runs >= mod_tx_resync_giveup) {
		sc->txs_resync_runs = 0;
		dev_err(sc->dev,
			"TX engine dead across %d resyncs - restarting hw\n",
			mod_tx_resync_giveup);
		sv6160_trigger_recovery(sc);
		return;
	}

	schedule_delayed_work(&sc->tx_resync, window);
}

/* May `next` ride in the same descriptor as `first`?
 *
 * The firmware carries ONE config_mac_header and one rate block per descriptor
 * and derives each frame's differences from per_pkt_crypto_params, so every
 * frame in a batch has to share the header that is sent.  These are the
 * vendor's rules verbatim (tx.c check_80211_aggregation): QoS data, marked for
 * A-MPDU by mac80211, and identical A1/A2/A3 -- "RPU has a limitation, it
 * expects A1-A2-A3 to be same for all MPDU's within an AMPDU".  We add the two
 * that are implicit there because the vendor keeps a queue per AC and per peer:
 * the same firmware queue, and the same protected-ness, since `encrypt` is a
 * descriptor-wide flag. */
static bool sv6160_tx_can_batch(struct sk_buff *first, struct sk_buff *next,
				u32 fw_queue)
{
	struct ieee80211_hdr *a = (struct ieee80211_hdr *)first->data;
	struct ieee80211_hdr *b = (struct ieee80211_hdr *)next->data;
	struct ieee80211_tx_info *ib = IEEE80211_SKB_CB(next);

	if (sv6160_tx_queue_map(skb_get_queue_mapping(next)) != fw_queue)
		return false;
	if (!ieee80211_is_data_qos(b->frame_control))
		return false;
	if (!(ib->flags & IEEE80211_TX_CTL_AMPDU))
		return false;
	if (ieee80211_has_protected(a->frame_control) !=
	    ieee80211_has_protected(b->frame_control))
		return false;
	return ether_addr_equal(a->addr1, b->addr1) &&
	       ether_addr_equal(a->addr2, b->addr2) &&
	       ether_addr_equal(a->addr3, b->addr3);
}

/* How many more descriptors this AC may have in flight. */
static int sv6160_tx_free_descs(struct sv6160_softc *sc, u32 fw_queue)
{
	int limit = clamp(mod_descs_per_ac, 1, SV6160_TX_DESCS_PER_AC);

	if (fw_queue >= SV6160_NUM_ACS)
		return 0;
	return limit - (int)sc->tx_outstanding_ac[fw_queue];
}

/* Move frames from mac80211's TX queues into ours, but only as many as there
 * are free descriptors -- leaving the rest queued in mac80211 is the whole
 * point, because that is where A-MSDU aggregation happens.
 *
 * ieee80211_tx_dequeue() may only be called between
 * ieee80211_txq_schedule_start() and _end(), which hold local->active_txq_lock,
 * so nothing in this loop may sleep.  The SDIO write does sleep, which is why
 * frames are staged on sc->tx_queue here and written by the caller afterwards
 * rather than being sent inline. */
static int sv6160_txq_refill(struct sv6160_softc *sc)
{
	struct ieee80211_hw *hw = sc->hw;
	int ac, moved = 0;

	for (ac = 0; ac < IEEE80211_NUM_ACS; ac++) {
		u32 fw_queue = sv6160_tx_queue_map(ac);
		/* One frame per free descriptor, deliberately.
		 *
		 * The obvious thing is to stage BATCH_MAX frames per descriptor
		 * so the TX batching has something to work with.  Measured, that
		 * is worse: the chip flow-controls on how much is pushed at once,
		 * so a big descriptor is far less efficient per byte and takes
		 * proportionally longer to complete.
		 *
		 *   2009 bytes per descriptor -> 277 us of write, 4 ms to
		 *     complete, 757-809 kB/s
		 *   7433 bytes per descriptor -> 6233 us of write, 13 ms to
		 *     complete, 609-636 kB/s
		 *
		 * i.e. 7.25 MB/s per byte written in small pieces against
		 * 1.19 MB/s in large ones.  Feeding this chip little and often
		 * beats feeding it in bulk. */
		int budget = sv6160_tx_free_descs(sc, fw_queue);

		while (budget-- > 0) {
			struct ieee80211_txq *txq;
			struct sk_buff *skb = NULL;

			rcu_read_lock();
			ieee80211_txq_schedule_start(hw, ac);
			txq = ieee80211_next_txq(hw, ac);
			if (txq) {
				skb = ieee80211_tx_dequeue(hw, txq);
				ieee80211_return_txq(hw, txq, false);
			}
			ieee80211_txq_schedule_end(hw, ac);
			rcu_read_unlock();

			if (!skb)
				break;

			/* Same flattening as the .tx() path: an A-MSDU arrives
			 * as a frag_list and the SDIO write only pushes the
			 * linear part. */
			if (skb_is_nonlinear(skb) && skb_linearize(skb)) {
				sc->txs_linearise_fail++;
				ieee80211_free_txskb(hw, skb);
				continue;
			}
			if (skb->len > sc->tx_max_frame_seen)
				sc->tx_max_frame_seen = skb->len;

			/* txq=1 bypasses .tx() entirely, so the PM bit has to
			 * be stamped here as well. */
			sv6160_ps_mark_tx(sc, skb);

			skb_queue_tail(&sc->tx_queue, skb);
			moved++;
		}
	}

	sc->txs_txq_pulled += moved;
	return moved;
}

/* Next frame to send: whatever .tx() staged for us, and when that runs dry, a
 * fresh pull from mac80211 bounded by free descriptors.  When the descriptors
 * are all in flight the refill moves nothing, the loop ends, and the remaining
 * frames stay queued in mac80211 -- which is both the back-pressure and the
 * condition A-MSDU aggregation needs. */
static struct sk_buff *sv6160_tx_next_skb(struct sv6160_softc *sc)
{
	struct sk_buff *skb = skb_dequeue(&sc->tx_queue);

	if (!skb && mod_txq && sv6160_txq_refill(sc))
		skb = skb_dequeue(&sc->tx_queue);
	return skb;
}

static void sv6160_wake_tx_queue(struct ieee80211_hw *hw,
				 struct ieee80211_txq *txq)
{
	struct sv6160_softc *sc = hw->priv;

	if (!mod_txq) {
		ieee80211_handle_wake_tx_queue(hw, txq);
		return;
	}
	schedule_work(&sc->tx_work);
}

static void sv6160_tx_worker(struct work_struct *work)
{
	struct sv6160_softc *sc = container_of(work, struct sv6160_softc,
					       tx_work);
	struct sk_buff *skb;
	u8 *tx_buf;  /* combined cmd_tx_ctrl + frame data buffer */

	u32 fw_queue;

	/* The body is placed at ALIGN(SV6160_TX_CMD_SIZE, 4), so size from there
	 * or a full SV6160_TX_CMD_BUF body overruns the allocation by 3 bytes. */
	tx_buf = kmalloc(ALIGN(SV6160_TX_CMD_SIZE, 4) + SV6160_TX_CMD_BUF,
			 GFP_KERNEL);
	if (!tx_buf)
		return;

	while ((skb = sv6160_tx_next_skb(sc))) {
		struct sv6160_cmd_tx_ctrl *tx_cmd;
		struct ieee80211_hdr *wh;
		struct sk_buff *bodies[SV6160_TX_BATCH_MAX];
		u32 desc_id, frame_len;
		int slot, ret, hdrlen, copy_len, nbatch, j;
		unsigned int iv_len;

		if (!sc->is_rpu_ready) {
			ieee80211_free_txskb(sc->hw, skb);
			continue;
		}

		/* Take a descriptor id from the firmware's pool.  Allocated
		 * here rather than in .tx() because this is where the AC is
		 * known, and because an empty pool must push back on mac80211
		 * rather than invent an id the firmware will reject. */
		fw_queue = sv6160_tx_queue_map(skb_get_queue_mapping(skb));
		ret = sv6160_get_token(sc, fw_queue);
		if (ret < 0) {
			/* This AC's descriptors are all in flight.  Put the
			 * frame back and stop the queues; the next TX_DONE
			 * frees a token and restarts us. */
			skb_queue_head(&sc->tx_queue, skb);
			sc->txs_qstop++;
			sc->txs_qstop_ac[fw_queue < SV6160_NUM_ACS ?
					  fw_queue : SV6160_NUM_ACS - 1]++;
			/* Stop EVERY queue, not just the AC that ran dry.
			 *
			 * Stopping only the starved AC is the obvious fix and it
			 * was tried: ieee80211_stop_queue(hw, ac) instead of
			 * this.  It kills the link within minutes.  Captured at
			 * the moment of death: tx_outstanding 0, queue_len 0,
			 * tx_qstop 1285 all on BE -- the driver completely idle
			 * with BE left STOPPED.  Every wake path here runs from
			 * TX_DONE processing, so once the last completion has
			 * been consumed there is nothing left to re-wake that
			 * one queue, and it stays stopped for ever.  Stopping
			 * everything is what makes the existing wake-everything
			 * paths sufficient.
			 *
			 * So the cost is real -- 731 whole-device stops in 2645
			 * frames of bulk, essentially all caused by one AC --
			 * but per-AC stopping needs a per-AC wake that is driven
			 * by something other than a completion that may never
			 * come.  Do not "fix" this without that.
			 *
			 * In pull mode there is nothing to stop: frames stay in
			 * mac80211's queues and we come back when a completion
			 * frees a descriptor. */
			if (!mod_txq)
				ieee80211_stop_queues(sc->hw);
			break;
		}
		desc_id = ret;
		slot = desc_id % SV6160_TX_PENDING_MAX;

		if (sc->tx_pending[slot]) {
			dev_warn(sc->dev,
				 "TX pending slot %d overrun, dropping stale\n",
				 slot);
			ieee80211_free_txskb(sc->hw, sc->tx_pending[slot]);
			sc->tx_pending[slot] = NULL;
			atomic_dec(&sc->tx_outstanding);
			while (sc->tx_batch_n[desc_id]) {
				struct sk_buff *f =
					sc->tx_batch[desc_id][--sc->tx_batch_n[desc_id]];

				sc->tx_batch[desc_id][sc->tx_batch_n[desc_id]] = NULL;
				if (f) {
					ieee80211_free_txskb(sc->hw, f);
					atomic_dec(&sc->tx_outstanding);
				}
			}
		}

		wh = (struct ieee80211_hdr *)skb->data;
		frame_len = skb->len;
		hdrlen = ieee80211_hdrlen(wh->frame_control);

		/* Build combined TX buffer: 512-byte header + frame data.
		 * Gamely BSP sends both in a single scatter-gather SDIO
		 * write. The firmware expects frame data immediately
		 * after the cmd_tx_ctrl in the same SDIO transaction. */
		memset(tx_buf, 0, SV6160_TX_CMD_SIZE);
		tx_cmd = (struct sv6160_cmd_tx_ctrl *)tx_buf;

		/* Map the frame's mac80211 AC to the firmware's queue numbering.
		 * mac80211 puts management frames (auth/assoc) on AC_VO, which
		 * maps to firmware WLAN_AC_VO(3) -- the queue the vendor's trace
		 * shows it using.  Goes in BOTH queue_num and the descriptor_id
		 * high half, as the vendor does. */

		tx_cmd->hdr.id = cpu_to_le32(RPU_CMD_TX);
		/* The firmware carries the queue in the TOP half of the header's
		 * descriptor_id as well as in queue_num (vendor rpu_if.c:1869:
		 * `descriptor_id |= (queue & 0xFFFF) << 16`, and its dumped
		 * descriptor reads 0x00030003 = queue 3 (VO), desc 3).  We used
		 * to hardcode 0 here, so even with queue_num mapped correctly
		 * this half still said BACKGROUND. */
		tx_cmd->hdr.descriptor_id = cpu_to_le32(
			((fw_queue & 0xFFFF) << 16) | (desc_id & 0xFFFF));
		tx_cmd->hdr.length = cpu_to_le32(SV6160_TX_CMD_SIZE);

		tx_cmd->if_index = sc->vif_index;
		tx_cmd->queue_num = fw_queue;
		tx_cmd->descriptor_id = cpu_to_le32(desc_id);
		tx_cmd->num_frames_per_desc = cpu_to_le32(1);
		tx_cmd->pkt_length[0] = cpu_to_le32(frame_len);

		/* Tell the firmware to encrypt.  mac80211 hands us a frame
		 * with the Protected bit set, the CCMP IV already written
		 * (IEEE80211_KEY_FLAG_GENERATE_IV) and the body still in
		 * PLAINTEXT -- the hardware is expected to do the cipher and
		 * append the MIC.  Leaving encrypt at 0 makes the firmware put
		 * that plaintext on the air under a Protected header: the AP
		 * ACKs it at the MAC layer (an ACK precedes decryption) and
		 * then silently discards it when the MIC check fails.  That is
		 * exactly what we saw -- association and the 4-way handshake
		 * work, because EAPOL is sent unprotected, and then every
		 * DHCP DISCOVER vanishes and NetworkManager deauths on
		 * timeout.  (vendor rpu_if.c:1824) */
		iv_len = 0;
		if (ieee80211_is_data(wh->frame_control) &&
		    ieee80211_has_protected(wh->frame_control)) {
			struct ieee80211_key_conf *hw_key =
				IEEE80211_SKB_CB(skb)->control.hw_key;

			/* No key, or a cipher mac80211 encrypted in software
			 * already: send the bytes through untouched. */
			if (hw_key && hw_key->iv_len)
				iv_len = hw_key->iv_len;
		}
		/* Robust management frames (PMF) take the same path as data: with
		 * a hardware pairwise key mac80211 sets hw_key for them too, and
		 * without one it has already encrypted them in software, so the
		 * hardcoded iv_len = 8 that used to sit here would have had the
		 * firmware encrypt an already-encrypted frame. */
		if (iv_len > SV6160_CRYPTO_PARAMS_SIZE - SV6160_CRYPTO_IV_OFFSET)
			iv_len = 0;
		if (iv_len)
			tx_cmd->encrypt = SV6160_ENCRYPT_ENABLE;

		/* Copy MAC header into control struct (gamely BSP always
		 * does this — firmware uses it for GRAM frame setup).  For an
		 * encrypted frame the IV counts as part of the header the
		 * firmware has to reproduce, so it is copied too
		 * (vendor rpu_if.c:1887 `hdrlen += extra_copy_gram`). */
		copy_len = hdrlen + iv_len;
		if (copy_len > SV6160_MAC_HDR_SIZE)
			copy_len = SV6160_MAC_HDR_SIZE;
		memcpy(tx_cmd->config_mac_header, skb->data, copy_len);
		tx_cmd->config_mac_hdr_len = cpu_to_le32(copy_len);

		/* Per-packet crypto params: seq_ctrl always, QoS control for
		 * QoS data, and the IV the firmware must encrypt under
		 * (vendor rpu_if.c:1959). */
		memcpy(tx_cmd->per_pkt_crypto_params[0] +
		       SV6160_CRYPTO_SEQ_CTRL_OFFSET, &wh->seq_ctrl, 2);
		if (ieee80211_is_data_qos(wh->frame_control))
			memcpy(tx_cmd->per_pkt_crypto_params[0] +
			       SV6160_CRYPTO_QOS_CTRL_OFFSET,
			       &((struct ieee80211_qos_hdr *)skb->data)->qos_ctrl,
			       2);
		if (iv_len)
			memcpy(tx_cmd->per_pkt_crypto_params[0] +
			       SV6160_CRYPTO_IV_OFFSET,
			       skb->data + hdrlen, iv_len);

		sv6160_tx_fill_rates(sc, tx_cmd, skb, wh);

		/* What we ASK the firmware to use, so it can be compared with
		 * what it reports back in TX_DONE.  If the two disagree the
		 * firmware is doing its own rate selection and mac80211's rate
		 * control is decorative. */
		if (tx_cmd->rate[0] & MARK_RATE_AS_MCS)
			sc->txs_ask_mcs[tx_cmd->rate[0] & 0xf]++;
		else
			sc->txs_ask_legacy++;

		/* Pack further queued frames into this same descriptor.  The
		 * firmware completes a DESCRIPTOR, so with one frame each an AC
		 * can only ever have two frames in the air per completion
		 * round-trip; the vendor packs the AC's whole pending queue
		 * into one (rpu_if.c:1881).  Header and rates above came from
		 * frame 0 and are shared; each extra frame contributes only its
		 * length and its own seq_ctrl/qos_ctrl/IV. */
		bodies[0] = skb;
		nbatch = 1;
		if (mod_tx_batch > 1 && ieee80211_is_data_qos(wh->frame_control) &&
		    (IEEE80211_SKB_CB(skb)->flags & IEEE80211_TX_CTL_AMPDU)) {
			int cap = min3(mod_tx_batch, (int)SV6160_TX_BATCH_MAX,
				       (int)SV6160_MAX_TX_CMDS);

			while (nbatch < cap) {
				struct sk_buff *nx = skb_dequeue(&sc->tx_queue);
				struct ieee80211_hdr *nwh;
				unsigned int nhdrlen;

				if (!nx)
					break;
				/* Dequeue-and-push-back rather than peek plus
				 * __skb_unlink: .tx() appends from another CPU
				 * under the queue lock, and the unlocked unlink
				 * would race it. */
				if (!sv6160_tx_can_batch(skb, nx, fw_queue)) {
					skb_queue_head(&sc->tx_queue, nx);
					break;
				}

				nwh = (struct ieee80211_hdr *)nx->data;
				nhdrlen = ieee80211_hdrlen(nwh->frame_control);

				tx_cmd->pkt_length[nbatch] = cpu_to_le32(nx->len);
				memcpy(tx_cmd->per_pkt_crypto_params[nbatch] +
				       SV6160_CRYPTO_SEQ_CTRL_OFFSET,
				       &nwh->seq_ctrl, 2);
				memcpy(tx_cmd->per_pkt_crypto_params[nbatch] +
				       SV6160_CRYPTO_QOS_CTRL_OFFSET,
				       &((struct ieee80211_qos_hdr *)nx->data)->qos_ctrl,
				       2);
				if (iv_len)
					memcpy(tx_cmd->per_pkt_crypto_params[nbatch] +
					       SV6160_CRYPTO_IV_OFFSET,
					       nx->data + nhdrlen, iv_len);

				bodies[nbatch++] = nx;
			}
		}
		tx_cmd->num_frames_per_desc = cpu_to_le32(nbatch);

		dev_dbg(sc->dev,
			 "TX: id=%u len=%u hdrlen=%d %s desc_id=%u enc=%u iv=%u nrates=%u rate=0x%02x fl=0x%02x retry=%u\n",
			 RPU_CMD_TX, frame_len, hdrlen,
			 ieee80211_is_mgmt(wh->frame_control) ?
			 "mgmt" : "data", desc_id, tx_cmd->encrypt, iv_len,
			 tx_cmd->num_rates, tx_cmd->rate[0],
			 tx_cmd->rate_flags[0], tx_cmd->rate_retries[0]);

		/* The first frames after association are where TX completions
		 * stop coming back, so log each of them once at info level:
		 * which descriptor, which AC, protected or not, aggregated or
		 * not.  Bounded so it cannot flood the console. */
		sc->txs_attempts++;
		sc->txs_trace_seq++;
		if (sv6160_trace_on(sc) && sc->txs_trace_seq <= SV6160_TRACE_TX)
			dev_info(sc->dev,
				 "TXLOG #%u desc=%u q=%u fc=0x%04x %s enc=%u iv=%u ampdu=%u len=%u\n",
				 sc->txs_attempts, desc_id, fw_queue,
				 le16_to_cpu(wh->frame_control),
				 ieee80211_is_mgmt(wh->frame_control) ?
				 "mgmt" : ieee80211_is_data(wh->frame_control) ?
				 "data" : "ctl",
				 tx_cmd->encrypt, iv_len,
				 tx_cmd->aggregate_mpdu, frame_len);
		print_hex_dump_debug("  tx_frame: ",
				     DUMP_PREFIX_OFFSET, 16, 1,
				     skb->data, min_t(u32, frame_len, 64),
				     true);

		/* The TX descriptor does not go through sv6160_rpu_send_cmd, so
		 * wiredump never saw it -- and the crypto fields live at
		 * offsets 139 (encrypt) and 261 (per_pkt_crypto_params), past
		 * the old 256-byte cap.  Dump the whole 581 bytes so it can be
		 * diffed against the vendor's descriptor for the same frame. */
		if (mod_wiredump) {
			pr_info("WIRECMD id=%u len=%u\n", RPU_CMD_TX,
				SV6160_TX_CMD_SIZE);
			print_hex_dump(KERN_INFO, "WIRE ", DUMP_PREFIX_NONE, 32,
				       1, tx_buf, SV6160_TX_CMD_SIZE, false);
		}

		/* Publish the pending slot BEFORE the frame goes out.  The
		 * firmware can return TX_DONE within a few milliseconds and the
		 * drain runs in another thread, so filling these in afterwards
		 * leaves a window where the completion finds an empty slot,
		 * takes the "not ours" path and returns without freeing the
		 * descriptor -- leaking it, and with it a slot of the per-AC
		 * in-flight budget, until that AC is permanently gated and TX
		 * starves. */
		sc->tx_pending_desc[slot] = desc_id;
		sc->tx_desc_jiffies[desc_id] = jiffies ? jiffies : 1;
		/* Extras first: frame 0 is the ownership token, and a completion
		 * that can see it must already be able to see the rest. */
		for (j = 1; j < nbatch; j++)
			sc->tx_batch[desc_id][j - 1] = bodies[j];
		sc->tx_batch_n[desc_id] = nbatch - 1;
		/* Counted BEFORE the frames become visible, so a completion or a
		 * resync that claims them cannot decrement what was never added
		 * and drift the counter negative.  Undone on the failure path. */
		atomic_add(nbatch, &sc->tx_outstanding);
		/* From here until the write returns no reclaim path may touch
		 * this descriptor (sv6160_tx_reclaim_all checks the flag after
		 * reading frame 0; the smp_wmb() pairs with its smp_rmb()). */
		WRITE_ONCE(sc->tx_writing[desc_id], true);
		smp_wmb();
		WRITE_ONCE(sc->tx_pending[slot], skb);
		if (mod_tx_stall_ms > 0)
			schedule_delayed_work(&sc->tx_resync,
					      msecs_to_jiffies(mod_tx_stall_ms));

		/* Two back-to-back SDIO writes as ONE transaction (vendor
		 * hal_send): (1) cmd_tx_ctrl descriptor (512 B), (2) raw 802.11
		 * frame body — both under a single sdio_claim_host + sc->lock so
		 * no RX drain / other CMD53 can slip between them.  Splitting them
		 * (the old two-self-claiming-writes) let the firmware pair the
		 * descriptor with the wrong payload → the frame never transmitted
		 * → the AP never answered our auth. */
		ret = sv6160_sdio_write_tx(sc, tx_buf, SV6160_TX_CMD_SIZE,
					   tx_buf + ALIGN(SV6160_TX_CMD_SIZE, 4),
					   bodies, nbatch);
		WRITE_ONCE(sc->tx_writing[desc_id], false);
		if (ret) {
			dev_err(sc->dev, "TX write failed: %d\n", ret);
			/* Claim frame 0 the same way TX_DONE and the stall
			 * resync do before touching anything.
			 *
			 * tx_pending[slot] is published BEFORE this write is
			 * issued (frame 0 is the ownership token, so a
			 * completion can never see a half-built descriptor),
			 * which means the resync can claim this descriptor
			 * while the write is still in flight and hand every
			 * frame in it to mac80211.  Freeing them again here
			 * was a double free -- caught as an oops in
			 * kfree_skb_list_reason() under ieee80211_free_txskb()
			 * from this very function, reproduced on demand by
			 * setting tx_stall_ms=1 so the resync runs
			 * continuously.  If we lost the race the frames are
			 * already reported and the token is already back. */
			if (cmpxchg(&sc->tx_pending[slot], skb, NULL) == skb) {
				sc->tx_batch_n[desc_id] = 0;
				for (j = 0; j < nbatch; j++) {
					if (j)
						sc->tx_batch[desc_id][j - 1] = NULL;
					ieee80211_free_txskb(sc->hw, bodies[j]);
				}
				sv6160_free_token(sc, desc_id);
				atomic_sub(nbatch, &sc->tx_outstanding);
			}
			continue;
		}

		/* The firmware asserts the host-wake GPIO for TX_DONE and for
		 * received auth/assoc frames — now that the deaf-radio gate is
		 * open (tier-2 host-wake works: beacons, CH_PROG_DONE, and the
		 * auth response all arrive via GPIO), we rely on it exclusively.
		 *
		 * We do NOT arm the tx_rx_poll speculative reader here.  It fired
		 * sv6160_trigger_rx() every 50ms for 3s after each TX, forcing a
		 * SPECULATIVE rx_drain (gpio_irq_pending set by the driver, not the
		 * firmware).  In the quiet window between the auth response and the
		 * assoc request, that speculative read hits the firmware's stale
		 * RECV_LEN (never zeroed) and the CMD53 read of data-that-isn't-there
		 * times out -110, HARD-WEDGING the DW MMC bus — the exact failure
		 * that stopped association.  Pure-GPIO (the vendor model) avoids it. */

		sc->last_tx_time = jiffies;
		sc->txs_sent_desc[desc_id]++;

		if (atomic_read(&sc->tx_outstanding) >= SV6160_TX_PENDING_MAX - 4)
			ieee80211_stop_queues(sc->hw);

	}

	kfree(tx_buf);
}

static void sv6160_mac_tx(struct ieee80211_hw *hw,
			  struct ieee80211_tx_control *control,
			  struct sk_buff *skb)
{
	struct sv6160_softc *sc = hw->priv;

	if (!sc->is_rpu_ready) {
		ieee80211_free_txskb(hw, skb);
		return;
	}

	sc->last_activity = jiffies;

	/* An A-MSDU arrives as a frag_list chain hanging off the head skb
	 * (mac80211 tx.c ieee80211_amsdu_aggregate), and the SDIO write path
	 * pushes skb->data for skb->len -- the LINEAR part only.  Flatten it
	 * here, once, so everything downstream can keep treating a frame as one
	 * contiguous buffer; sending a nonlinear skb as-is would put garbage on
	 * the air.  This is also why the driver could not simply switch
	 * IEEE80211_HW_TX_AMSDU on. */
	if (skb_is_nonlinear(skb) && skb_linearize(skb)) {
		sc->txs_linearise_fail++;
		ieee80211_free_txskb(hw, skb);
		return;
	}
	if (skb->len > sc->tx_max_frame_seen)
		sc->tx_max_frame_seen = skb->len;

	sv6160_ps_mark_tx(sc, skb);

	/* The descriptor id is NOT allocated here: it is a token from the
	 * firmware's fixed pool, taken in the TX worker where the AC is known
	 * and where an empty pool can push back on mac80211.
	 */

	/* Enqueue and schedule — SDIO write happens in process context */
	skb_queue_tail(&sc->tx_queue, skb);
	schedule_work(&sc->tx_work);
}

/* Channel-sweep scan: host-driven scanning without pkt_type=0x16.
 *
 * Firmware RE shows that pkt_type=0x16 (scan handler) BREAKS the radio:
 * the scan processor writes *0x42000034=0 (RF disable) and clears WiFi
 * MAC control bit 19, killing GPIO notifications for ALL subsequent events.
 *
 * Instead, we implement scan as a channel sweep:
 * 1. Program channel via RPU_CMD_CHANNEL
 * 2. Send NOP to trigger LMAC processor (which processes pending RX frames)
 * 3. Dwell 120ms (beacon interval is typically 100ms)
 * 4. Move to next channel
 *
 * Beacons received on each channel are delivered via the normal RX path
 * (event_enqueue → sdio_tx_trigger → GPIO → rx_worker → mac80211).
 */
static void sv6160_scan_work_fn(struct work_struct *work)
{
	struct sv6160_softc *sc = container_of(work, struct sv6160_softc,
					       scan_work.work);
	struct cfg80211_scan_request *sreq;
	int ch_idx;

	if (!sc->scan_request || !sc->is_rpu_ready) {
		sc->scan_in_progress = false;
		return;
	}


	sreq = &sc->scan_request->req;

	/* Two-phase per channel: even idx = program channel + dwell,
	 * odd idx = send NOP to flush RX after dwell, then advance.
	 * The NOP triggers the LMAC processor which delivers any
	 * beacons received during the dwell period. */
	ch_idx = sc->scan_ch_idx / 2;

	if (ch_idx >= sreq->n_channels) {
		/* All channels scanned — complete */
		struct cfg80211_scan_info info = { .aborted = false };

		dev_info(sc->dev, "scan complete: swept %d channels\n",
			 sreq->n_channels);
		cancel_delayed_work(&sc->scan_timeout);
		ieee80211_scan_completed(sc->hw, &info);
		sc->scan_request = NULL;
		sc->scan_in_progress = false;		return;
	}

	if (sc->scan_ch_idx % 2 == 0) {
		/* Phase 1: program channel, then dwell */
		dev_dbg(sc->dev, "scan: ch %d/%d (hw_value=%d)\n",
			ch_idx + 1, sreq->n_channels,
			sreq->channels[ch_idx]->hw_value);
		sv6160_rpu_channel(sc, sreq->channels[ch_idx]->hw_value, 0);
		sc->scan_ch_idx++;

		/* Dwell 150ms for beacon reception */
		schedule_delayed_work(&sc->scan_work, msecs_to_jiffies(150));
	} else {
		/* Phase 2: after dwell, re-send channel command to trigger
		 * LMAC processor. NOP responses don't trigger GPIO (firmware
		 * blocks them via *0x10005514 check). But channel commands
		 * DO trigger GPIO and also run the LMAC processor which
		 * delivers any pending WiFi RX frames. */
		sv6160_rpu_channel(sc, sreq->channels[ch_idx]->hw_value, 0);
		sc->scan_ch_idx++;

		/* Brief pause then next channel */
		schedule_delayed_work(&sc->scan_work, msecs_to_jiffies(10));
	}
}

/*
 * TX-triggered RX polling — after each TX frame, poll for RX data for
 * up to 3 seconds.  This picks up auth/assoc responses that the firmware
 * buffers in SDIO but can't signal via GPIO (GPIO doesn't fire post-init).
 */
static void sv6160_tx_rx_poll_fn(struct work_struct *work)
{
	struct sv6160_softc *sc = container_of(work, struct sv6160_softc,
					       tx_rx_poll.work);

	if (!sc->is_started || !sc->is_rpu_ready)
		return;

	/* Do NOT reset the stale guard here.  This poll fires every 50ms after
	 * a TX; the firmware never zeroes RECV_LEN (§6), so zeroing the guard
	 * lets a stale RECV_LEN pass and the CMD53 read of stale data is the
	 * -110 that hard-wedges the DW MMC host.  Just kick the RX worker — a
	 * genuinely new TX response has a different RECV_LEN and passes the
	 * guard; a stale repeat is correctly blocked. */
	sv6160_trigger_rx(sc);

	/* Keep polling every 50ms for up to 3s after last TX */
	if (time_before(jiffies, sc->last_tx_time + msecs_to_jiffies(3000)))
		schedule_delayed_work(&sc->tx_rx_poll, msecs_to_jiffies(50));
}

static void sv6160_scan_poll_fn(struct work_struct *work)
{
	struct sv6160_softc *sc = container_of(work, struct sv6160_softc,
					       scan_poll.work);

	if (!sc->scan_in_progress)
		return;

	/* Do NOT reset the stale guard (see sv6160_tx_rx_poll_fn) — zeroing it
	 * lets a stale RECV_LEN through and the resulting CMD53 read wedges the
	 * host.  Only the default channel-sweep path is used now; this poll is
	 * a fallback for scan_mode=1. */
	sv6160_trigger_rx(sc);
	schedule_delayed_work(&sc->scan_poll, msecs_to_jiffies(500));
}

static void sv6160_scan_timeout_fn(struct work_struct *work)
{
	struct sv6160_softc *sc = container_of(work, struct sv6160_softc,
					       scan_timeout.work);

	if (sc->scan_request) {
		struct cfg80211_scan_info info = { .aborted = true };

		dev_warn(sc->dev, "scan timeout at ch %d\n", sc->scan_ch_idx);
		cancel_delayed_work(&sc->scan_poll);
		cancel_delayed_work(&sc->scan_work);
		sc->scan_in_progress = false;

		ieee80211_scan_completed(sc->hw, &info);
		sc->scan_request = NULL;
	}
}

static int sv6160_mac_hw_scan(struct ieee80211_hw *hw,
			      struct ieee80211_vif *vif,
			      struct ieee80211_scan_request *req)
{
	struct sv6160_softc *sc = hw->priv;

	if (!sc->is_rpu_ready)
		return -EIO;

	if (sc->scan_in_progress) {
		/* Previous scan still in-flight — abort it cleanly so
		 * mac80211's scan FSM doesn't get stuck. */
		struct cfg80211_scan_info info = { .aborted = true };

		cancel_delayed_work_sync(&sc->scan_poll);
		cancel_delayed_work_sync(&sc->scan_work);
		cancel_delayed_work_sync(&sc->scan_timeout);
		if (sc->scan_request)
			ieee80211_scan_completed(sc->hw, &info);
		sc->scan_request = NULL;
		sc->scan_in_progress = false;
	}

	sc->scan_request = req;
	sc->scan_in_progress = true;
	sc->scan_ch_idx = 0;

	/* A real off-channel scan de-commits the RF and clears the LMAC PLL
	 * table; every connect re-arms through a full bring-up on the operating
	 * channel anyway (a bare post-scan CMD_CHANNEL cannot re-commit RF). */

	/* Keep the GPIO IRQ ENABLED during scan.
	 *
	 * Historically this was disabled here and RX was driven by scan_poll
	 * force-reads, because the unpatched firmware cleared GPIO-notify
	 * enable (bit 19 of 0x4009000C) whenever the MAC toggled between
	 * commands, so GPIO stopped firing mid-scan.  Firmware §7 Patch 3
	 * (GPIO bit-19 persistence) keeps that bit armed, so GPIO now fires
	 * reliably during the scan too.
	 *
	 * This matters because poll-driven reads race the firmware's DMA
	 * setup: it writes DATA_AVAIL/RECV_LEN (0x40000104) BEFORE it sets up
	 * DMA_SRC/DMA_CTRL (§6), so a force-read of RECV_LEN followed by CMD53
	 * hits a window with nothing to transfer → -110.  A GPIO-edge read is
	 * safe because the firmware asserts GPIO via DMA_NOTIFY only AFTER the
	 * DMA source is configured.  So we let the GPIO handler drive all RX
	 * during scan (as it already does for command events) instead of
	 * scan_poll. */

	/*
	 * Native RPU_CMD_SCAN (tier-2 LMAC) is the scan path, the same one the
	 * vendor uses: the LMAC programs the RF PLL per channel and delivers
	 * beacons via GPIO on every channel.  Verified on hardware -- a full
	 * 13-channel scan finds every AP on ch1/6/11, 80+ beacons, no wedge.
	 *
	 * The channel-sweep below (sv6160_rpu_channel per channel + dwell) was
	 * the earlier path, on the theory that RPU_CMD_SCAN buffers beacons a
	 * passive dwell never asserts GPIO for.  That was a symptom of the
	 * 4096-byte RX cap, not of the scan command; once the cap matched the
	 * vendor's, RPU_CMD_SCAN delivered beacons on every channel.  A bare
	 * CHANNEL does not re-tune the RF at runtime, so the sweep is deaf on
	 * every channel but the fresh-boot one -- it survives only as a
	 * last-ditch fallback for an RPU_CMD_SCAN that fails to go out at all.
	 */
	{
		int ret;

		dev_info(sc->dev, "hw_scan: %d channels (RPU_CMD_SCAN mode)\n",
			 req->req.n_channels);
		ret = sv6160_rpu_scan(sc, req);
		if (ret) {
			/* Fail it cleanly.  Scheduling the channel-sweep here
			 * looked like a fallback but could not be one:
			 * sv6160_rpu_scan() has already dropped scan_request, so
			 * scan_work bailed at once without completing anything,
			 * and mac80211 stayed in SCAN_HW_SCANNING until a module
			 * reload -- no scan, no roam, and the next restart_hw
			 * WARNed "called with hardware scan in progress".  A
			 * command that cannot go out means the bus is wedged; the
			 * recovery ladder is the fallback. */
			dev_warn(sc->dev, "RPU_CMD_SCAN failed (%d)\n", ret);
			return ret;
		}
	}

	/* Timeout for scan completion */
	schedule_delayed_work(&sc->scan_timeout,
			      msecs_to_jiffies(15000));

	return 0;
}

static void sv6160_mac_cancel_hw_scan(struct ieee80211_hw *hw,
				      struct ieee80211_vif *vif)
{
	struct sv6160_softc *sc = hw->priv;

	cancel_delayed_work_sync(&sc->scan_timeout);
	cancel_delayed_work_sync(&sc->scan_poll);
	cancel_delayed_work_sync(&sc->scan_work);
	if (sc->scan_request) {
		struct cfg80211_scan_info info = { .aborted = true };
		ieee80211_scan_completed(sc->hw, &info);
		sc->scan_request = NULL;
	}
	sc->scan_in_progress = false;}

static int sv6160_mac_conf_tx(struct ieee80211_hw *hw,
			      struct ieee80211_vif *vif,
			      unsigned int link_id,
			      u16 queue,
			      const struct ieee80211_tx_queue_params *params)
{
	struct sv6160_softc *sc = hw->priv;
	struct rpu_cmd_txq_params cmd;

	if (!sc->is_rpu_ready)
		return 0;

	memset(&cmd, 0, sizeof(cmd));
	cmd.queue_num = cpu_to_le32(sv6160_tx_queue_map(queue));
	cmd.aifsn = cpu_to_le32(params->aifs);
	cmd.txop = cpu_to_le32(params->txop);
	cmd.cwmin = cpu_to_le32(params->cw_min);
	cmd.cwmax = cpu_to_le32(params->cw_max);
	cmd.uapsd = cpu_to_le32(params->uapsd);
	cmd.if_index = cpu_to_le32(sc->vif_index);
	if (sc->vif)
		memcpy(cmd.vif_addr, sc->vif->addr, 6);

	/* RPU_CMD_TXQ_PARAMS (26) → firmware tier-2 LMAC processor (verified) */
	return sv6160_rpu_send_cmd(sc, &cmd, sizeof(cmd), RPU_CMD_TXQ_PARAMS);
}

int sv6160_rpu_ba_session(struct sv6160_softc *sc, u32 op, u32 tid,
			  u32 ssn, const u8 *vif_addr, const u8 *peer_addr)
{
	struct rpu_cmd_ba_session cmd;

	memset(&cmd, 0, sizeof(cmd));
	cmd.if_index = cpu_to_le32(sc->vif_index);
	cmd.op = cpu_to_le32(op);
	cmd.tid = cpu_to_le32(tid);
	cmd.ssn = cpu_to_le32(ssn);
	cmd.policy = cpu_to_le32(1); /* immediate BA */
	memcpy(cmd.vif_addr, vif_addr, ETH_ALEN);
	memcpy(cmd.peer_addr, peer_addr, ETH_ALEN);

	/* RPU_CMD_BA_SESSION_INFO (18) → firmware tier-2 LMAC processor (verified) */
	return sv6160_rpu_send_cmd(sc, &cmd, sizeof(cmd),
				   RPU_CMD_BA_SESSION_INFO);
}

static int sv6160_mac_ampdu_action(struct ieee80211_hw *hw,
				   struct ieee80211_vif *vif,
				   struct ieee80211_ampdu_params *params)
{
	struct sv6160_softc *sc = hw->priv;
	struct ieee80211_sta *sta = params->sta;
	enum ieee80211_ampdu_mlme_action action = params->action;
	u16 tid = params->tid;

	if (!sc->is_rpu_ready)
		return -EIO;

	dev_info(sc->dev, "ampdu_action: action=%d tid=%u ssn=%u buf=%u\n",
		 action, tid, params->ssn, params->buf_size);

	switch (action) {
	/* RX sessions are the ones the firmware has to be told about.  The AP
	 * is the originator and the firmware, not mac80211, is what has to
	 * answer its aggregated frames with a BlockAck.  We used to return 0
	 * here, assuming "the firmware manages RX aggregation internally".  It
	 * does not -- the vendor programs exactly these two cases and nothing
	 * else (umac_if.c ampdu_action).  Without it the AP sends its ADDBA
	 * Request, gets an ACK from mac80211, starts aggregating on that TID,
	 * receives no BlockAck, falls back to BlockAckReq, and finally stops
	 * delivering the TID at all.  Both halves of that were visible on the
	 * air in our capture: Action frames (fc=0x00d0) from the AP followed
	 * by BlockAckReq (fc=0x0084).  What died with the TID was every
	 * unicast data frame -- DHCP OFFER, ARP replies -- while the 4-way
	 * handshake, which completes before any BA session exists, kept
	 * working.  That asymmetry is exactly what we were chasing. */
	case IEEE80211_AMPDU_RX_START: {
		int ret;

		if (!mod_ba_rx)
			return 0;
		/* The peer is the STA, not our BSS: in AP/IBSS mode
		 * bss_conf.bssid is our own address. */
		ret = sv6160_rpu_ba_session(sc, BLOCK_ACK_SESSION_START,
					    tid, params->ssn, vif->addr,
					    params->sta->addr);

		dev_info(sc->dev, "BA RX_START tid=%u ssn=%u peer=%pM ret=%d\n",
			 tid, params->ssn, params->sta->addr, ret);
		return ret;
	}

	case IEEE80211_AMPDU_RX_STOP:
		if (!mod_ba_rx)
			return 0;
		return sv6160_rpu_ba_session(sc, BLOCK_ACK_SESSION_STOP, tid,
					     params->ssn, vif->addr,
					     params->sta->addr);

	/* TX sessions stay mac80211's business; the vendor programs nothing
	 * for them and lets the firmware aggregate on its own. */
	case IEEE80211_AMPDU_TX_START:
		/* An ex-parameter (ba_tx) could refuse these, to tell "TX BA
		 * went operational" apart from "we programmed an RX BA
		 * session" -- both land within the same few hundred ms of the
		 * first data traffic, and both were suspects for the TID-0 TX
		 * stall.  Neither was it, so this just follows the vendor. */
		return IEEE80211_AMPDU_TX_START_IMMEDIATE;

	case IEEE80211_AMPDU_TX_STOP_CONT:
	case IEEE80211_AMPDU_TX_STOP_FLUSH:
	case IEEE80211_AMPDU_TX_STOP_FLUSH_CONT:
		if (sta)
			ieee80211_stop_tx_ba_cb_irqsafe(vif, sta->addr, tid);
		return 0;

	case IEEE80211_AMPDU_TX_OPERATIONAL:
		return 0;

	default:
		return -EOPNOTSUPP;
	}
}

static int sv6160_mac_set_key(struct ieee80211_hw *hw,
			      enum set_key_cmd cmd,
			      struct ieee80211_vif *vif,
			      struct ieee80211_sta *sta,
			      struct ieee80211_key_conf *key)
{
	struct sv6160_softc *sc = hw->priv;
	struct rpu_cmd_setkey setkey;
	u32 cipher;
	int ret;

	if (!sc->is_rpu_ready)
		return -EIO;

	memset(&setkey, 0, sizeof(setkey));
	setkey.if_index = cpu_to_le32(sc->vif_index);
	setkey.ctrl = cpu_to_le32(cmd == SET_KEY ? KEY_CTRL_ADD : KEY_CTRL_DEL);
	setkey.key_id = cpu_to_le32(key->keyidx);

	/* Map mac80211 cipher to firmware cipher type */
	switch (key->cipher) {
	case WLAN_CIPHER_SUITE_WEP40:
		cipher = CIPHER_TYPE_WEP40;
		break;
	case WLAN_CIPHER_SUITE_WEP104:
		cipher = CIPHER_TYPE_WEP104;
		break;
	case WLAN_CIPHER_SUITE_TKIP:
		cipher = CIPHER_TYPE_TKIP;
		break;
	case WLAN_CIPHER_SUITE_CCMP:
		cipher = CIPHER_TYPE_CCMP;
		break;
	default:
		return -EOPNOTSUPP;
	}
	setkey.cipher_type = cpu_to_le32(cipher);

	/* Pairwise (unicast) vs group (broadcast) key.
	 *
	 * mac_addr is the PEER the key belongs to, not the frames it covers.
	 * In STA mode the vendor programs BOTH keys against the same peer --
	 * the AP -- using the BSSID for the group key
	 * (umac_if.c:1199 `sec_key.peer_mac = vif->bss_conf.bssid`).  We used
	 * the broadcast address, which is what a byte diff of the two drivers'
	 * RPU_CMD_SETKEY commands showed as the single differing field.  That
	 * made the firmware file the group key under a peer that does not
	 * exist, so the AP-peer entry held only half its key material and
	 * encrypted TX never came out right: the AP ACKed our data frames at
	 * the MAC layer and then dropped every one of them, DHCP never
	 * completed, and NetworkManager deauthed on timeout. */
	if (sta) {
		setkey.key_type = cpu_to_le32(KEY_TYPE_UCAST);
		memcpy(setkey.mac_addr, sta->addr, ETH_ALEN);
	} else {
		setkey.key_type = cpu_to_le32(KEY_TYPE_BCAST);
		if (vif->type == NL80211_IFTYPE_STATION) {
			/* Use the BSSID this key was FILED under, not whatever
			 * bss_conf holds right now.  On a disconnect mac80211
			 * clears bss_conf.bssid before it deletes the keys --
			 * measured: "Setting BSSID 00:00:00:00:00:00" at
			 * 16315.790, "set_key: DEL ... group" at 16315.868 --
			 * so a live read sends the firmware a delete for peer
			 * 00:00:00:00:00:00 and the real group key is never
			 * removed.  Remember it on the way in and reuse it. */
			if (!is_zero_ether_addr(vif->bss_conf.bssid))
				memcpy(sc->key_bssid, vif->bss_conf.bssid,
				       ETH_ALEN);
			memcpy(setkey.mac_addr, sc->key_bssid, ETH_ALEN);
		} else {
			eth_broadcast_addr(setkey.mac_addr);
		}
	}

	setkey.key_len = cpu_to_le32(key->keylen);
	if (key->keylen > TOTAL_KEY_LEN)
		return -EINVAL;
	memcpy(setkey.key, key->key, key->keylen);

	/* The vendor always declares a 6-byte, zeroed RSC (rpu_if.c:1281
	 * `peer_key.rsc_len = 6; memset(peer_key.rsc, 0, 6);`) for both the
	 * pairwise and the group key.  We left rsc_len at 0, which is the one
	 * field of cmd_setkey we were not filling the way the vendor does. */
	setkey.rsc_len = cpu_to_le32(RX_SEQ_SIZE);
	memset(setkey.rsc, 0, RX_SEQ_SIZE);

	dev_info(sc->dev, "set_key: %s cipher=0x%x keyidx=%d keylen=%d %s\n",
		 cmd == SET_KEY ? "ADD" : "DEL", key->cipher,
		 key->keyidx, key->keylen,
		 sta ? "pairwise" : "group");

	/* RPU_CMD_SETKEY (4) → firmware tier-2 LMAC processor (verified) */
	ret = sv6160_rpu_send_cmd(sc, &setkey, sizeof(setkey),
				  RPU_CMD_SETKEY);
	if (ret)
		return ret;

	if (cmd == SET_KEY) {
		key->flags |= IEEE80211_KEY_FLAG_GENERATE_IV;
		if (key->cipher == WLAN_CIPHER_SUITE_TKIP)
			key->flags |= IEEE80211_KEY_FLAG_GENERATE_MMIC;
	}

	return 0;
}

/* ===================================================================
 * Remain-on-Channel (P2P)
 * =================================================================== */

static void sv6160_roc_timeout_fn(struct work_struct *work)
{
	struct sv6160_softc *sc = container_of(work, struct sv6160_softc,
					       roc_timeout.work);

	if (sc->roc_in_progress) {
		sc->roc_in_progress = false;
		ieee80211_remain_on_channel_expired(sc->hw);
	}
}

static int sv6160_mac_remain_on_channel(struct ieee80211_hw *hw,
					struct ieee80211_vif *vif,
					struct ieee80211_channel *chan,
					int duration,
					enum ieee80211_roc_type type)
{
	struct sv6160_softc *sc = hw->priv;
	u32 roc_type;
	int ret;

	if (sc->roc_in_progress)
		return -EBUSY;

	roc_type = (type == IEEE80211_ROC_TYPE_MGMT_TX) ?
		    ROC_TYPE_OFFCHAN_TX : ROC_TYPE_NORMAL;

	ret = sv6160_rpu_roc(sc, ROC_START, chan->hw_value, duration, roc_type);
	if (ret)
		return ret;

	sc->roc_in_progress = true;
	sc->roc_chan = chan;
	schedule_delayed_work(&sc->roc_timeout, msecs_to_jiffies(duration));
	/* mac80211 only starts the off-channel work (the cfg80211 ready event,
	 * the queued action frame) from this; without it every ROC just
	 * expired unused. */
	ieee80211_ready_on_channel(sc->hw);

	return 0;
}

static int sv6160_mac_cancel_remain_on_channel(struct ieee80211_hw *hw,
					       struct ieee80211_vif *vif)
{
	struct sv6160_softc *sc = hw->priv;

	cancel_delayed_work_sync(&sc->roc_timeout);
	sv6160_rpu_roc(sc, ROC_STOP, 0, 0, 0);
	sc->roc_in_progress = false;

	return 0;
}

static int sv6160_mac_set_rts_threshold(struct ieee80211_hw *hw,
					int radio_idx, u32 value)
{
	struct sv6160_softc *sc = hw->priv;

	/* Firmware handles RTS internally */
	dev_dbg(sc->dev, "RTS threshold set to %u\n", value);
	return 0;
}

/* ===================================================================
 * Interface Combination Limits (P2P)
 * =================================================================== */

static void sv6160_mac_flush(struct ieee80211_hw *hw,
			     struct ieee80211_vif *vif, u32 queues, bool drop)
{
	struct sv6160_softc *sc = hw->priv;
	int timeout = 50; /* 50ms max wait */

	if (drop) {
		/* Stop the worker first, like mac_stop and the quiesce do.  Without
		 * it a descriptor whose CMD53 is still in flight is skipped by the
		 * reclaim (tx_writing is set) and then has its token zeroed here, so
		 * nothing ever completes its skbs -- and the worker's own failure
		 * path would subtract from a tx_outstanding this just set to 0.
		 * .flush may sleep and the worker takes no wiphy-locked API. */
		cancel_work_sync(&sc->tx_work);
		sv6160_tx_drop_all(sc);
		return;
	}
	/* Wait for pending TX to complete naturally */
	while (atomic_read(&sc->tx_outstanding) > 0 && timeout-- > 0)
		msleep(1);
}

static const struct ieee80211_iface_limit sv6160_if_limits[] = {
	{ .max = 1, .types = BIT(NL80211_IFTYPE_STATION) },
	{ .max = 1, .types = BIT(NL80211_IFTYPE_AP) |
			      BIT(NL80211_IFTYPE_P2P_CLIENT) |
			      BIT(NL80211_IFTYPE_P2P_GO) |
			      BIT(NL80211_IFTYPE_ADHOC) },
};

static const struct ieee80211_iface_combination sv6160_if_comb[] = {
	{
		.limits = sv6160_if_limits,
		.n_limits = ARRAY_SIZE(sv6160_if_limits),
		.max_interfaces = 2,
		.num_different_channels = 1,
	},
};

/* Report what we can actually measure about the channel, which on this part is
 * less than the name suggests.
 *
 * The firmware exposes NO channel-busy time, no CCA counter and no noise
 * figure.  Its whole statistics interface is RPU_CMD_MIB_STATS(27) ->
 * RPU_EVENT_MAC_STATS(21), a flat block of MAC and baseband event COUNTS -- the
 * vendor's own "phy_stats" file just prints the csync/fsync/acdrop/crc fields
 * out of that same block.  There is nothing there to derive SURVEY_INFO_TIME,
 * SURVEY_INFO_TIME_BUSY or SURVEY_INFO_NOISE_DBM from, and inventing them from
 * frame counts would produce a number that looks like a measurement and is not.
 * So this fills only what is true: which channel we are on, and that it is in
 * use.
 *
 * And MIB_STATS is not even reachable on this firmware.  It was implemented
 * (command, event, struct, a debugfs file) and REFUTED ON HARDWARE: every
 * request comes back as RPU_EVENT_FW_ERROR carrying
 *
 *     [27962 F] event length(184) overflow
 *
 * i.e. the firmware builds its 184-byte stats event and then overflows its own
 * event buffer, so the reply is never sent -- 6 commands, 0 replies, 1 firmware
 * error.  (184-28 = 156 = 39 words, so its struct is also shorter than the 50
 * words the vendor header describes.)  Do not re-add it: the only effect is a
 * firmware error per read.  The counters it would have carried --
 * tx_edca_trigger_cnt vs tx_edca_isr_cnt as a medium-contention proxy, and
 * tx_underrun_cnt as "the host did not feed the MAC fast enough" -- would have
 * been the right instrument for the two throughput regimes, and are simply not
 * available on this part.
 *
 * If a future firmware does expose busy time, this is the place to add it; the
 * survey_info fields are already zeroed and only `filled` needs extending. */
static int sv6160_get_survey(struct ieee80211_hw *hw, int idx,
			     struct survey_info *survey)
{
	struct sv6160_softc *sc = hw->priv;
	struct ieee80211_conf *conf = &hw->conf;

	/* One entry: the operating channel.  mac80211 walks idx upwards until
	 * we return -ENOENT, which is how `iw survey dump` terminates. */
	if (idx != 0)
		return -ENOENT;
	if (!conf->chandef.chan)
		return -ENOENT;

	memset(survey, 0, sizeof(*survey));
	survey->channel = conf->chandef.chan;
	survey->filled = 0;
	if (sc->is_started)
		survey->filled |= SURVEY_INFO_IN_USE;

	return 0;
}

const struct ieee80211_ops sv6160_ops = {
	.tx                = sv6160_mac_tx,
	.wake_tx_queue     = sv6160_wake_tx_queue,
	.start             = sv6160_mac_start,
	.stop              = sv6160_mac_stop,
	.add_interface     = sv6160_mac_add_interface,
	.remove_interface  = sv6160_mac_remove_interface,
	.config            = sv6160_mac_config,
	.prepare_multicast = sv6160_mac_prepare_multicast,
	.configure_filter  = sv6160_mac_configure_filter,
	.bss_info_changed  = sv6160_mac_bss_info_changed,
	.set_key           = sv6160_mac_set_key,
	.ampdu_action      = sv6160_mac_ampdu_action,
	.conf_tx           = sv6160_mac_conf_tx,
	.hw_scan           = sv6160_mac_hw_scan,
	.cancel_hw_scan    = sv6160_mac_cancel_hw_scan,
	.remain_on_channel = sv6160_mac_remain_on_channel,
	.cancel_remain_on_channel = sv6160_mac_cancel_remain_on_channel,
	.set_rts_threshold = sv6160_mac_set_rts_threshold,
	.get_survey        = sv6160_get_survey,
	.flush             = sv6160_mac_flush,
	.add_chanctx       = ieee80211_emulate_add_chanctx,
	.remove_chanctx    = ieee80211_emulate_remove_chanctx,
	.change_chanctx    = ieee80211_emulate_change_chanctx,
};

/* ===================================================================
 * Band/Channel Setup & Core Init
 * =================================================================== */

static void sv6160_setup_ht_cap(struct sv6160_softc *sc)
{
	struct ieee80211_sta_ht_cap *ht_cap = &sc->band_2ghz.ht_cap;

	ht_cap->ht_supported = true;

	/*
	 * SV6160 is 2.4 GHz b/g/n, single spatial stream, 20 MHz only.
	 * No 40 MHz, no STBC, no LDPC (single antenna).
	 */
	ht_cap->cap = IEEE80211_HT_CAP_SGI_20; /* 20 MHz only, no 40 MHz */

	ht_cap->ampdu_factor = IEEE80211_HT_MAX_AMPDU_64K;
	ht_cap->ampdu_density = IEEE80211_HT_MPDU_DENSITY_8;

	/* Single spatial stream: MCS 0-7 */
	memset(&ht_cap->mcs, 0, sizeof(ht_cap->mcs));
	ht_cap->mcs.rx_mask[0] = 0xff; /* MCS 0-7 */
	ht_cap->mcs.tx_params = IEEE80211_HT_MCS_TX_DEFINED;
}

static void sv6160_setup_band(struct sv6160_softc *sc)
{
	memcpy(sc->channels, sv6160_2ghz_channels, sizeof(sv6160_2ghz_channels));
	memcpy(sc->rates, sv6160_2ghz_rates, sizeof(sv6160_2ghz_rates));

	sc->band_2ghz.channels  = sc->channels;
	sc->band_2ghz.n_channels = ARRAY_SIZE(sv6160_2ghz_channels);
	sc->band_2ghz.bitrates  = sc->rates;
	sc->band_2ghz.n_bitrates = ARRAY_SIZE(sv6160_2ghz_rates);
	sc->band_2ghz.band      = NL80211_BAND_2GHZ;

	sc->hw->wiphy->bands[NL80211_BAND_2GHZ] = &sc->band_2ghz;
}

/* ===================================================================
 * debugfs — runtime inspection of driver state
 * =================================================================== */

static int sv6160_debugfs_scan_state_show(struct seq_file *s, void *data)
{
	struct sv6160_softc *sc = s->private;

	if (sc->scan_request)
		seq_puts(s, "scanning\n");
	else if (delayed_work_pending(&sc->scan_timeout))
		seq_puts(s, "timeout\n");
	else
		seq_puts(s, "idle\n");
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(sv6160_debugfs_scan_state);

static int sv6160_debugfs_fw_state_show(struct seq_file *s, void *data)
{
	struct sv6160_softc *sc = s->private;
	static const char * const names[] = {
		[FW_STATE_WAIT_FW]        = "wait_fw",
		[FW_STATE_M0_STARTED]     = "m0_started",
		[FW_STATE_WAIT_PATCH]     = "wait_patch",
		[FW_STATE_WAIT_PATCH2]    = "wait_patch2",
		[FW_STATE_LPW_READY]      = "lpw_ready",
		[FW_STATE_M0_READY]       = "m0_ready",
		[FW_STATE_M0_SLEEP]       = "m0_sleep",
		[FW_STATE_RESET_COMPLETE] = "reset_complete",
	};
	u8 val = 0;
	int ret;

	sdio_claim_host(sc->func);
	ret = sv6160_sdio_readb(sc, SDIO_REG_FW_STATE, &val);
	sdio_release_host(sc->func);

	if (ret)
		seq_printf(s, "error: %d\n", ret);
	else if (val < ARRAY_SIZE(names) && names[val])
		seq_printf(s, "%s (%u)\n", names[val], val);
	else
		seq_printf(s, "unknown (%u)\n", val);
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(sv6160_debugfs_fw_state);


/* Where our MAC address comes from.
 *
 * This used to be eth_random_addr(), which handed the chip a brand new
 * identity on every module load -- seven different addresses were observed
 * across one debugging session.  A permanent address is supposed to be
 * permanent: the DHCP lease, the AP's station entry, firewall rules and
 * anything else keyed on our MAC all changed underneath them on every reload.
 * ethtool -P reported the random value as the "Permanent address", and
 * nothing in userspace corrects it, so the random address is what actually
 * goes on the air.
 *
 * Take it from non-volatile storage instead, in the order the kernel expects:
 *
 *   1. of_get_mac_address() -- a DT "mac-address"/"local-mac-address"
 *      property or an "mac-address" nvmem cell.  This is what the vendor
 *      driver does (umac_if.c init_mac_addr).  THIS IS THE PATH TAKEN on the
 *      H7: the DT carries local-mac-address on the wifi@1 node under
 *      mmc@ff380000, so the address is fixed per board and survives reloads
 *      and reboots.  (An earlier version of this note said the board did not
 *      describe one; it does.  Confirm with
 *      `od -tx1 /sys/firmware/devicetree/base/mmc@ff380000/wifi@1/local-mac-address`
 *      -- note /proc/device-tree is a symlink, so plain `find` will not see
 *      it.)
 *   2. The RK3326 on-chip OTP ("rockchip-otp0"), which holds the per-chip
 *      serial ("RK3&..!U RKC41000..." on this device).  It is unique per
 *      device and never changes, so hashing it yields a stable
 *      locally-administered address -- the only non-volatile per-device
 *      identity this board exposes.
 *   3. eth_random_addr(), the vendor's fallback, only if both fail.
 */
static void sv6160_init_mac_addr(struct sv6160_softc *sc, u8 *mac)
{
	struct nvmem_device *otp;
	u8 id[16];
	int ret;

	if (!of_get_mac_address(sc->dev->of_node, mac)) {
		dev_info(sc->dev, "MAC %pM from device tree\n", mac);
		return;
	}

	otp = nvmem_device_get(sc->dev, "rockchip-otp0");
	if (!IS_ERR(otp)) {
		ret = nvmem_device_read(otp, 0, sizeof(id), id);
		nvmem_device_put(otp);

		if (ret == sizeof(id)) {
			u32 h1 = jhash(id, sizeof(id), 0);
			u32 h2 = jhash(id, sizeof(id), 1);

			mac[0] = 0x02;	/* locally administered, unicast */
			mac[1] = h1 >> 24;
			mac[2] = h1 >> 16;
			mac[3] = h1 >> 8;
			mac[4] = h1;
			mac[5] = h2;

			/* Always valid: 0x02 is unicast and locally administered. */
			dev_info(sc->dev, "MAC %pM derived from OTP chip id\n", mac);
			return;
		}
		dev_warn(sc->dev, "OTP read failed (%d)\n", ret);
	}

	eth_random_addr(mac);
	dev_warn(sc->dev, "no MAC in NVM, falling back to random %pM\n", mac);
}

/* Descriptor accounting, so a stuck per-AC gate can be seen rather than
 * inferred: an AC whose in-flight count never falls back below
 * SV6160_TX_DESCS_PER_AC stops TX for good, and the symptom (almost no TX
 * while RX keeps arriving) looks like a dozen other things. */
static int sv6160_debugfs_rx_stats_show(struct seq_file *s, void *data)
{
	struct sv6160_softc *sc = s->private;
	int i;

	seq_printf(s, "drains       %u\n", sc->rxs_drains);
	seq_printf(s, "pkts         %u\n", sc->rxs_pkts);
	seq_printf(s, "nodata       %u\n", sc->rxs_nodata);
	seq_printf(s, "oversize     %u\n", sc->rxs_oversize);
	seq_printf(s, "rx_nomem     %u\n", sc->rxs_nomem);
	seq_printf(s, "chained      %u\n", sc->rxs_chained);
	seq_printf(s, "pkts_per_wake %u.%02u\n",
		   sc->rxs_drains ? sc->rxs_pkts / sc->rxs_drains : 0,
		   sc->rxs_drains ?
		   (sc->rxs_pkts * 100 / sc->rxs_drains) % 100 : 0);
	seq_printf(s, "gap_avg_ms   %llu\n",
		   sc->rxs_drains > 1 ?
		   sc->rxs_gap_sum_ms / (sc->rxs_drains - 1) : 0);
	seq_printf(s, "gap_max_ms   %u\n", sc->rxs_gap_max_ms);
	seq_printf(s, "lock_avg_us  %llu\n",
		   sc->rxs_drains ? sc->rxs_lock_us_sum / sc->rxs_drains : 0);
	seq_printf(s, "lock_max_us  %u\n", sc->rxs_lock_us_max);
	seq_printf(s, "busy_avg_us  %llu\n",
		   sc->rxs_drains ? sc->rxs_busy_us_sum / sc->rxs_drains : 0);
	seq_printf(s, "busy_max_us  %u\n", sc->rxs_busy_us_max);
	seq_printf(s, "cmd_rx_cancelled %u\n", sc->cmds_rx_cancelled);
	seq_printf(s, "tx_done_short    %u (first len %u)\n",
		   sc->txs_done_short, sc->txs_done_short_len);
	seq_printf(s, "ev_out_of_range  %u\n", sc->evs_out_of_range);
	seq_puts(s, "event  count  minlen maxlen\n");
	for (i = 0; i < SV6160_EV_CENSUS_MAX; i++)
		if (sc->evs_count[i])
			seq_printf(s, "%5d %6u %7u %6u\n", i,
				   sc->evs_count[i], sc->evs_minlen[i],
				   sc->evs_maxlen[i]);
	seq_printf(s, "cmd_out_of_range %u\n", sc->cmds_out_of_range);
	seq_puts(s, "cmd    count\n");
	for (i = 0; i < SV6160_CMD_CENSUS_MAX; i++)
		if (sc->cmds_by_id[i])
			seq_printf(s, "%5d %6u\n", i, sc->cmds_by_id[i]);
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(sv6160_debugfs_rx_stats);

/* Write anything here to fire the wedge-recovery path (ieee80211_restart_hw)
 * on demand.
 *
 * It exists because that path could not be tested deliberately: it only ran
 * when the bus actually wedged, which in an 8-hour soak happened 5 times at
 * unpredictable moments.  That is how a -EBUSY in .add_interface survived --
 * it broke every recovery, and nothing could reproduce a recovery on purpose.
 * Recovering from a wedge is a correctness path like any other and needs to be
 * exercisable. */
static ssize_t sv6160_debugfs_recover_write(struct file *file,
					    const char __user *buf,
					    size_t count, loff_t *ppos)
{
	struct sv6160_softc *sc = file_inode(file)->i_private;
	char kbuf[8] = {};
	int level = 1;

	if (!count || count >= sizeof(kbuf))
		return -EINVAL;
	if (copy_from_user(kbuf, buf, count))
		return -EFAULT;
	/* Refuse rather than silently run level 1: a harness writing 2 to reach
	 * the deep rung must not get the shallow one on a bad byte. */
	if (kstrtoint(strim(kbuf), 0, &level) || level < 1 || level > 2)
		return -EINVAL;

	/* 2 = the deep one: re-create the SDIO host, the only thing measured to
	 * clear a hard wedge.  Deliberately reachable by hand, because that is
	 * how it gets exercised -- the automatic path fires from probe failure,
	 * which is hard to provoke on demand. */
	if (level >= 2) {
		dev_info(sc->dev, "recover: re-creating the SDIO host via debugfs\n");
		/* -EBUSY: host_rebind=0, or the one-shot was already used. */
		return sv6160_rebind_sdio_host(sc->func) ? count : -EBUSY;
	}

	if (!sc->is_started)
		return -ENODEV;
	dev_info(sc->dev, "recover: forcing hw restart via debugfs\n");
	sv6160_trigger_recovery(sc);
	return count;
}

static const struct file_operations sv6160_debugfs_recover_fops = {
	.owner = THIS_MODULE,
	.open  = simple_open,
	.write = sv6160_debugfs_recover_write,
	.llseek = noop_llseek,
};

static int sv6160_debugfs_tx_tokens_show(struct seq_file *s, void *data)
{
	struct sv6160_softc *sc = s->private;
	int i;

	seq_printf(s, "token_bmp    0x%03lx\n", sc->tx_token_bmp);
	seq_printf(s, "tx_outstanding %d\n", atomic_read(&sc->tx_outstanding));
	seq_printf(s, "queue_len    %u\n", skb_queue_len(&sc->tx_queue));
	seq_printf(s, "tx_frames    %u\n", sc->txs_frames);
	seq_printf(s, "tx_attempts  %u\n", sc->txs_attempts);
	seq_printf(s, "tx_max_frame %u  linearise_fail %u  txq_pulled %u\n",
		   sc->tx_max_frame_seen, sc->txs_linearise_fail,
		   sc->txs_txq_pulled);
	seq_printf(s, "tx_avg_us    %llu\n",
		   sc->txs_frames ? sc->txs_us_sum / sc->txs_frames : 0);
	seq_printf(s, "tx_max_us    %u\n", sc->txs_us_max);
	if (sc->txs_frames) {
		seq_printf(s, "  mutex_avg_us %llu\n",
			   sc->txs_mutex_us_sum / sc->txs_frames);
		seq_printf(s, "  claim_avg_us %llu\n",
			   sc->txs_claim_us_sum / sc->txs_frames);
		seq_printf(s, "  desc_avg_us  %llu\n",
			   sc->txs_desc_us_sum / sc->txs_frames);
		seq_printf(s, "  pio_desc %u pio_body %u\n",
			   sc->txs_desc_pio, sc->txs_body_pio);
		seq_printf(s, "  body_avg_us  %llu  (avg %llu bytes)\n",
			   sc->txs_body_us_sum / sc->txs_frames,
			   sc->txs_body_bytes / sc->txs_frames);
	}
	seq_printf(s, "tx_ebusy     %u\n", sc->txs_ebusy);
	{
		int m;

		seq_printf(s, "rate_match   %u  nomatch %u\n",
			   sc->txs_rate_match, sc->txs_rate_nomatch);
		seq_puts(s, "ask_mcs      ");
		for (m = 0; m < 16; m++)
			if (sc->txs_ask_mcs[m])
				seq_printf(s, "%d:%u ", m, sc->txs_ask_mcs[m]);
		seq_printf(s, "legacy:%u\n", sc->txs_ask_legacy);
		seq_puts(s, "use_mcs      ");
		for (m = 0; m < 16; m++)
			if (sc->txs_use_mcs[m])
				seq_printf(s, "%d:%u ", m, sc->txs_use_mcs[m]);
		seq_printf(s, "legacy:%u none:%u\n",
			   sc->txs_use_legacy, sc->txs_use_none);
	}
	seq_printf(s, "tx_qstop     %u (by ac: %u %u %u %u %u)\n", sc->txs_qstop,
		   sc->txs_qstop_ac[0], sc->txs_qstop_ac[1],
		   sc->txs_qstop_ac[2], sc->txs_qstop_ac[3],
		   sc->txs_qstop_ac[4]);
	seq_printf(s, "ps_state     %s\n", sc->ps_doze ? "DOZE" : "AWAKE");
	seq_printf(s, "ps_pm_frames %u\n", sc->ps_pm_frames);
	seq_printf(s, "ps_transitions %u\n", sc->ps_transitions);
	seq_printf(s, "tx_retry_avg %llu/100  failed %u\n",
		   sc->txs_retry_n ? sc->txs_retry_sum * 100 / sc->txs_retry_n : 0,
		   sc->txs_tx_failed);
	seq_printf(s, "tx_retry_hist %u %u %u %u %u %u %u %u+\n",
		   sc->txs_retry_hist[0], sc->txs_retry_hist[1],
		   sc->txs_retry_hist[2], sc->txs_retry_hist[3],
		   sc->txs_retry_hist[4], sc->txs_retry_hist[5],
		   sc->txs_retry_hist[6], sc->txs_retry_hist[7]);
	seq_printf(s, "tx_resyncs   %u\n", sc->txs_resyncs);
	seq_printf(s, "tx_bulk_done %u  (event-32 HOST_DATA_TX_DONE seen)\n",
		   sc->txs_bulk_done);
	seq_printf(s, "tx_quarantine %u set, %u deflected, %u freed early\n",
		   sc->txs_quarantined, sc->txs_quarantine_hits,
		   sc->txs_quarantine_freed);
	seq_printf(s, "tx_latecomp  n=%u avg=%llu ms max=%u ms (after the resync gave up)\n",
		   sc->txs_latecomp_n,
		   sc->txs_latecomp_n ?
		     sc->txs_latecomp_sum_ms / sc->txs_latecomp_n : 0,
		   sc->txs_latecomp_max_ms);
	{
		int i;

		seq_puts(s, "tx_lost_desc ");
		for (i = 0; i < SV6160_NUM_TX_DESCS; i++)
			seq_printf(s, "%u:%u ", i, sc->txs_lost_desc[i]);
		seq_printf(s, "\ntx_lost_ac   %u %u %u %u %u  (oldest lost %u ms)\n",
			   sc->txs_lost_ac[0], sc->txs_lost_ac[1],
			   sc->txs_lost_ac[2], sc->txs_lost_ac[3],
			   sc->txs_lost_ac[4], sc->txs_resync_age_max);
	}
	seq_printf(s, "tx_resync_descs %u\n", sc->txs_resync_descs);
	seq_printf(s, "tx_resync_runs %u\n", sc->txs_resync_runs);
	seq_printf(s, "tx_done_avg_ms %llu\n",
		   sc->txs_done_n ? sc->txs_done_ms_sum / sc->txs_done_n : 0);
	seq_printf(s, "tx_done_max_ms %u\n", sc->txs_done_ms_max);
	seq_printf(s, "tx_done_n    %u\n", sc->txs_done_n);
	seq_printf(s, "tx_late      %u\n", sc->txs_late);
	seq_printf(s, "tx_done_events %u\n", sc->txs_done_events);
	seq_printf(s, "tx_done_entries %u\n", sc->txs_done_entries);
	seq_printf(s, "tx_skip_noskb %u\n", sc->txs_skip_noskb);
	seq_printf(s, "tx_skip_descmiss %u\n", sc->txs_skip_descmiss);
	for (i = 0; i < SV6160_NUM_ACS; i++)
		seq_printf(s, "ac%d_inflight %u%s\n", i,
			   sc->tx_outstanding_ac[i],
			   sc->tx_outstanding_ac[i] >= SV6160_TX_DESCS_PER_AC ?
			   "  <-- GATED" : "");

	/* Per-descriptor ledger.  For a leaked descriptor, `busy=1 skb=1` with
	 * a large age says the frame is still parked waiting for a completion
	 * that never came; `sent > seen` says the firmware never named the id,
	 * `seen > done` says it did and we threw the completion away. */
	seq_puts(s, "id busy ac skb pdesc age_ms   sent   seen   done\n");
	for (i = 0; i < SV6160_NUM_TX_DESCS; i++) {
		int slot = i % SV6160_TX_PENDING_MAX;
		unsigned long st = sc->tx_desc_jiffies[i];

		seq_printf(s, "%2d %4d %2u %3d %5u %6u %6u %6u %6u\n",
			   i, test_bit(i, &sc->tx_token_bmp) ? 1 : 0,
			   sc->tx_token_ac[i],
			   READ_ONCE(sc->tx_pending[slot]) ? 1 : 0,
			   sc->tx_pending_desc[slot],
			   st ? jiffies_to_msecs(jiffies - st) : 0,
			   sc->txs_sent_desc[i], sc->txs_seen_desc[i],
			   sc->txs_done_desc[i]);
	}
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(sv6160_debugfs_tx_tokens);


static void sv6160_debugfs_init(struct sv6160_softc *sc)
{
	struct dentry *dir;

	dir = debugfs_create_dir("sv6160", sc->hw->wiphy->debugfsdir);
	if (IS_ERR_OR_NULL(dir))
		return;

	sc->debugfs_dir = dir;

	debugfs_create_u32("gpio_irq_count", 0444, dir, &sc->gpio_irq_count);
	debugfs_create_u16("last_recv_len", 0444, dir, &sc->last_recv_len);
	debugfs_create_atomic_t("tx_outstanding", 0444, dir,
				&sc->tx_outstanding);
	debugfs_create_file("scan_state", 0444, dir, sc,
			    &sv6160_debugfs_scan_state_fops);
	debugfs_create_file("fw_state", 0444, dir, sc,
			    &sv6160_debugfs_fw_state_fops);
	debugfs_create_file("tx_tokens", 0444, dir, sc,
			    &sv6160_debugfs_tx_tokens_fops);
	debugfs_create_file("rx_stats", 0444, dir, sc,
			    &sv6160_debugfs_rx_stats_fops);
	debugfs_create_file("recover", 0200, dir, sc,
			    &sv6160_debugfs_recover_fops);
}

int sv6160_core_init(struct sv6160_softc *sc)
{
	int ret;
	u8 mac[ETH_ALEN];

	/* One buffer for every RX aggregate, allocated once while we can
	 * sleep, so the drain never depends on an allocation succeeding.
	 * kmalloc'd (devm_kmalloc is kmalloc underneath) so it stays valid for
	 * sdio_memcpy_fromio's DMA. */
	sc->rx_buf = devm_kmalloc(sc->dev, SV6160_MAX_RX_SIZE, GFP_KERNEL);
	if (!sc->rx_buf)
		return -ENOMEM;

	sc->coalescing.enabled          = mod_coalescing;
	sc->coalescing.rx_bundle_limit  = mod_rx_bundle;

	init_completion(&sc->reset_done);
	init_completion(&sc->chan_prog_done);
	init_completion(&sc->cmd_done);
	spin_lock_init(&sc->cmd_gate_lock);
	spin_lock_init(&sc->tx_token_lock);
	skb_queue_head_init(&sc->cmd_pending);
	INIT_DELAYED_WORK(&sc->cmd_gate_work, sv6160_cmd_gate_work_fn);
	INIT_DELAYED_WORK(&sc->fwpeek_work, sv6160_fwpeek_work_fn);
	sc->cmd_inflight = 0;
	sc->cmd_sent_jiffies = jiffies;

	sc->last_recv_len = 0;
	sc->recv_len_failed = false;
	sc->bcn_rcv_mode = 0xFF;   /* unset — first configure_filter re-programs */
	sc->mc_filter_mode = 0xFF; /* unset — first configure_filter re-programs */
	sc->mc_filter_count = 0;
	sc->use_short_slot = 0;

	INIT_WORK(&sc->rx_work, sv6160_rx_worker);
	INIT_WORK(&sc->tx_work, sv6160_tx_worker);
	INIT_DELAYED_WORK(&sc->tx_resync, sv6160_tx_resync_fn);
	INIT_WORK(&sc->recover_work, sv6160_recover_work_fn);
	INIT_DELAYED_WORK(&sc->rx_poll, sv6160_rx_poll_fn);
	INIT_DELAYED_WORK(&sc->roc_timeout, sv6160_roc_timeout_fn);
	INIT_DELAYED_WORK(&sc->scan_timeout, sv6160_scan_timeout_fn);
	INIT_DELAYED_WORK(&sc->scan_poll, sv6160_scan_poll_fn);
	INIT_DELAYED_WORK(&sc->tx_rx_poll, sv6160_tx_rx_poll_fn);
	INIT_DELAYED_WORK(&sc->scan_work, sv6160_scan_work_fn);
	timer_setup(&sc->bcn_timer, sv6160_bcn_timer_fn, 0);
	skb_queue_head_init(&sc->tx_queue);

	sc->hw->wiphy->max_scan_ssids    = 4;
	sc->hw->wiphy->max_scan_ie_len   = 256;
	sc->hw->wiphy->interface_modes   = BIT(NL80211_IFTYPE_STATION) |
					   BIT(NL80211_IFTYPE_AP) |
					   BIT(NL80211_IFTYPE_ADHOC) |
					   BIT(NL80211_IFTYPE_MONITOR) |
					   BIT(NL80211_IFTYPE_P2P_CLIENT) |
					   BIT(NL80211_IFTYPE_P2P_GO);
	sc->hw->wiphy->max_scan_ssids    = 4;
	sc->hw->wiphy->flags            |= WIPHY_FLAG_HAS_REMAIN_ON_CHANNEL;
	sc->hw->wiphy->iface_combinations  = sv6160_if_comb;
	sc->hw->wiphy->n_iface_combinations = ARRAY_SIZE(sv6160_if_comb);
	sc->hw->wiphy->max_remain_on_channel_duration = 10000;

	ieee80211_hw_set(sc->hw, SIGNAL_DBM);
	/* We deliberately do NOT advertise IEEE80211_HW_SUPPORTS_PS, though the
	 * vendor does (umac_if.c:1419).  Measured, with the board on battery,
	 * screen brightness pinned, two alternating rounds (median of 8 samples
	 * per arm):
	 *
	 *   driver unloaded            360.9 / 360.5 mA
	 *   associated idle, PS off    368.6 / 369.5 mA
	 *   associated idle, PS on     375.3 / 372.4 mA
	 *
	 * So the whole wifi idle budget this driver controls is ~8 mA out of ~365 mA
	 * of system draw -- 2.3%, with the screen and SoC dominating -- and enabling
	 * PS made it slightly WORSE in both rounds, never better.
	 *
	 * That is expected once you look at what PS can actually do here: there is no
	 * firmware sleep command (see the power-save block below), and mac80211's
	 * dynamic PS clears IEEE80211_CONF_PS before every transmit, so the PM bit is
	 * never stamped on an outgoing frame -- measured ps_pm_frames == 0 over 310
	 * doze/awake transitions.  Nothing tells the AP to buffer and nothing sleeps;
	 * all that remains is the cost of mac80211 toggling PS every ~130 ms.
	 *
	 * It also is not free to advertise: CONFIG_CFG80211_DEFAULT_PS=y on this
	 * kernel, so declaring support turns power save ON by default.
	 *
	 * The ex-parameter (ps) that carried this is gone; re-add the hw_set only
	 * alongside a real implementation -- one that puts the chip itself to
	 * sleep (NOTIFY_SLEEP / FW_STATE_M0_SLEEP, as the suspend path does) --
	 * and only if that measures better than the ~8 mA above.
	 *
	 * The PS plumbing below it is kept as the scaffolding for that, but is
	 * DORMANT while this hw_set is absent: mac80211 never sets
	 * IEEE80211_CONF_PS without SUPPORTS_PS, so the CONF_CHANGE_PS handler
	 * never runs and debugfs ps_pm_frames is structurally 0 -- that zero
	 * means "PS is not enabled", not "PS is on and not stamping".
	 */
	ieee80211_hw_set(sc->hw, HOST_BROADCAST_PS_BUFFERING);
	ieee80211_hw_set(sc->hw, SINGLE_SCAN_ON_ALL_BANDS);
	ieee80211_hw_set(sc->hw, REPORTS_TX_ACK_STATUS);
	ieee80211_hw_set(sc->hw, MFP_CAPABLE);
	ieee80211_hw_set(sc->hw, AMPDU_AGGREGATION);
	if (mod_amsdu) {
		/* mac80211 only aggregates when the driver claims it can take
		 * the result; max_tx_fragments bounds how many pieces it may
		 * hand us, and we flatten them in sv6160_mac_tx(). */
		ieee80211_hw_set(sc->hw, TX_AMSDU);
		sc->hw->max_tx_fragments = SV6160_TX_MAX_FRAGS;
	}
	ieee80211_hw_set(sc->hw, CONNECTION_MONITOR);

	sc->hw->extra_tx_headroom = sizeof(struct sv6160_cmd_tx_ctrl);
	sc->hw->queues            = 4;

	SET_IEEE80211_DEV(sc->hw, sc->dev);

	sv6160_init_mac_addr(sc, mac);
	SET_IEEE80211_PERM_ADDR(sc->hw, mac);

	sv6160_setup_band(sc);
	sv6160_setup_ht_cap(sc);

	/* Everything the two IRQ paths drain into exists now (rx_buf, the works,
	 * the completion), and nothing after this point can start .start before
	 * the flag is up: raise it here rather than in boot_firmware (before any of
	 * it existed) or in probe after this returns (after mac80211 may already
	 * have called .start, whose fw_reboot toggles the flag itself). */
	sc->is_firmware_loaded = true;

	ret = ieee80211_register_hw(sc->hw);
	if (ret) {
		dev_err(sc->dev, "ieee80211_register_hw failed: %d\n", ret);
	} else {
		dev_info(sc->dev, "Registered as mac80211 device\n");
		sv6160_debugfs_init(sc);
		regulatory_hint(sc->hw->wiphy, "NZ");
	}

	return ret;
}

void sv6160_core_exit(struct sv6160_softc *sc)
{
	debugfs_remove_recursive(sc->debugfs_dir);
	timer_delete_sync(&sc->bcn_timer);
	cancel_delayed_work_sync(&sc->roc_timeout);
	cancel_delayed_work_sync(&sc->rx_poll);
	cancel_work_sync(&sc->rx_work);
	sc->bringup_active = true;   /* block any late recovery scheduling */
	cancel_work_sync(&sc->recover_work);
	ieee80211_unregister_hw(sc->hw);
}

MODULE_SOFTDEP("pre: crypto-aes-arm64-ce crypto-aes-arm64-ce-ccm");
MODULE_DESCRIPTION("Seekwave SV6160 / Rockchip RK915 WiFi Driver");
