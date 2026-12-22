/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Seekwave SV6160 / Rockchip RK915 WiFi Driver
 * Copyright (c) 2025 Joel Wirāmu Pauling <aenertia@aenertia.net>
 *
 * SDIO mailbox/FIFO protocol — the chip exposes a small register space
 * (0-64 bytes) and a data FIFO at SDIO address 0, NOT direct memory-mapped
 * access to internal chip addresses. See SDIO_ARCHITECTURE.md.
 *
 * RPU command protocol based on stolen/rk915 shared/host_rpu_if.h
 */
#ifndef _SV6160_H_
#define _SV6160_H_

#include <linux/mmc/sdio_func.h>
#include <linux/completion.h>
#include <linux/timer.h>
#include <linux/debugfs.h>
#include <net/mac80211.h>

/* SDIO Device IDs */
#define SDIO_VENDOR_ID_SSV          0x3030
#define SDIO_DEVICE_ID_SV6160       0x3030
/* XF40H variant (MANUFACTURER_ID_EAGLE_BASEX) */
#define SDIO_VENDOR_ID_SSV_ALT      0x0296
#define SDIO_DEVICE_ID_SV6160_ALT   0x5348

/* RESET.system_rev, matching the vendor's hardcoded "GMI" byte for byte. */
#define SV6160_VENDOR_SYSTEM_REV    0x494D47

/* Firmware file names */
#define SV6160_FW_NAME              "ssv6160-fw.bin"
#define SV6160_PATCH_NAME           "ssv6160-patch.bin"

/*
 * SDIO Mailbox Register Map (byte-wide, accessed via sdio_readb/sdio_writeb)
 */
#define SDIO_REG_WRITE_EN           0
#define SDIO_REG_RECV_LEN_L         2
#define SDIO_REG_RECV_LEN_H         3
#define SDIO_REG_FW_STATE           64
#define SDIO_REG_PKT_INFO           17
#define SDIO_REG_PATCH_LEN_L        18
#define SDIO_REG_PATCH_LEN_H        19
#define SDIO_REG_INT_ADDR           32
#define SDIO_REG_INT_CLR_VAL        2
#define SDIO_REG_INT_STA            35
#define SDIO_REG_NOTIFY_ADDR        17

/* SDIO Bulk Data Addresses (within 17-bit CMD53 range) */
#define SDIO_DATA_ADDR              0x00000
#define SDIO_CMD_ADDR               0x10000

/* Firmware Start Command */
#define SDIO_START_CMD_MAGIC        0x5A5A5A5A

/* Firmware State Machine */
enum sv6160_fw_state {
	FW_STATE_WAIT_FW       = 0,
	FW_STATE_M0_STARTED    = 1,
	FW_STATE_WAIT_PATCH    = 2,
	FW_STATE_WAIT_PATCH2   = 3,
	FW_STATE_LPW_READY     = 4,
	FW_STATE_M0_READY      = 5,
	FW_STATE_M0_SLEEP      = 6,
	FW_STATE_RESET_COMPLETE = 7,
};

/* PM notification values */
#define NOTIFY_SLEEP                2
#define NOTIFY_WAKEUP               3

/* Transfer limits */
#define SV6160_MAX_BLOCK_SIZE       4096
#define SV6160_SDIO_BLOCK_SIZE      512
#define SV6160_FW_POLL_RETRIES      300
#define SV6160_FW_POLL_DELAY_MS     10
#define SV6160_MAX_AGG_SIZE         (8 * 1024)
#define SV6160_NUM_CHANNELS         14
#define SV6160_MAX_SCAN_CHANNELS    50
#define SV6160_RF_PARAMS_SIZE       369
/* Largest single RX read the firmware can ask us to perform.
 *
 * This is the vendor's MAX_RX_SERIAS_BYTES verbatim:
 *   MAX_RX_SERIAS_COUNT(16) * MAX_DATA_SIZE_2K(2048) + 512 = 33280
 * (rk915 inc/if_io.h:22-23, allocated once in init.c:145 and passed to
 * rk915_serias_read() as max_len).  One "packet" in the chain is really an
 * aggregate of up to 16 sub-frames, so it is NOT bounded by the 2304-byte
 * 802.11 MTU.
 *
 * We had 4096 here, and that single number was the driver's worst bug.  Under
 * real traffic the firmware aggregates more than that and advertises the size
 * in the previous packet header's upper 16 bits; the chain walk then hit
 * `rx_next_len > SV6160_MAX_RX_SIZE`, gave up, and left the data queued in the
 * firmware.  The firmware waits for the host to collect it and NEVER ASSERTS
 * HOST-WAKE AGAIN -- so RX, TX_DONE and command replies all stop together,
 * permanently, which is what made TX descriptors look like they were leaking.
 * Captured at the moment of death:
 *   RXLINK d=125 c=0 pktlen=2048 id=0 raw=0x1a000044 next=6656
 *   RXEND  d=125 chain_done=0 recvlen=2048 irqs=125
 * 6656 > 4096, so we dropped it; irqs and drains both stop at 125. */
#define SV6160_MAX_RX_SIZE          33280

/* ===================================================================
 * Firmware Packet Dispatch Architecture
 *
 * The firmware dispatcher at fcn.02002630 reads hdr->id (offset 0x10)
 * and routes packets through two tiers:
 *
 * TIER 1 — Fast-path handlers (6 dedicated packet types):
 *   0x00 (0)  → INIT/RESET handler, sub-dispatch on offset 0x1C
 *   0x07 (7)  → KEEPALIVE/NULL handler
 *   0x16 (22) → SCAN handler → fcn.02007a80 (sets scan_pending flag)
 *   0x17 (23) → MGMT frame TX (conditional on internal flag)
 *   0x2A (42) → HOST_CMD → fcn.02009750 (sub-dispatch on offset 0x1C)
 *   0x2C (44) → HOST_DATA → fcn.02002b78 (data frame TX)
 *
 * TIER 2 — General LMAC command processor at fcn.020010b8:
 *   ALL other hdr->id values (including RPU_CMD_* enum values like
 *   VIF_CTRL=15, CHANNEL=23, VIF_CFG=24, TX_POWER=10, PS=13, etc.)
 *   fall through to the general LMAC processor, which handles them
 *   correctly based on hdr->id. This is the path the gamely BSP
 *   (the working vendor driver) uses for configuration commands.
 *
 * Notable overlaps:
 *   - RPU_CMD_ROC_CTRL (22) matches FW_PKT_TYPE_SCAN — the scan
 *     handler's RF setup is appropriate for remain-on-channel.
 *   - RPU_CMD_CHANNEL (23) matches FW_PKT_TYPE_MGMT — but the MGMT
 *     path is only taken when an internal flag is set; otherwise it
 *     falls through to the general LMAC processor.
 *
 * Verified via radare2 disassembly of rk915_patched_linear.bin and
 * cross-referenced against the gamely-code/rk915 BSP (kernel 5.1).
 * =================================================================== */
#define FW_PKT_TYPE_INIT       0x00  /* INIT/CONFIG, sub-dispatch on offset 0x1C */
#define FW_PKT_TYPE_KEEPALIVE  0x07  /* NULL/KEEPALIVE */
#define FW_PKT_TYPE_SCAN       0x16  /* Scan → fcn.02007a80 */
#define FW_PKT_TYPE_MGMT       0x17  /* Management frame TX */
#define FW_PKT_TYPE_HOST_CMD   0x2A  /* HOST_CMD → fcn.02009750 (sub_cmd at 0x1C) */
#define FW_PKT_TYPE_HOST_DATA  0x2C  /* Data frame TX */

/* ===================================================================
 * RPU Command/Event Protocol (from stolen/rk915 shared/host_rpu_if.h)
 * =================================================================== */

#define HAL_PRIV_DATA_SIZE          8

/* RPU Command IDs */
enum rpu_cmd_tag {
	RPU_CMD_RESET           = 0,
	RPU_CMD_SCAN            = 1,
	RPU_CMD_SCAN_ABORT      = 2,
	RPU_CMD_SETKEY          = 4,
	RPU_CMD_TX              = 7,
	RPU_CMD_TX_POWER        = 10,
	RPU_CMD_PS              = 13,
	RPU_CMD_PS_ECON_CFG     = 14,
	RPU_CMD_VIF_CTRL        = 15,
	RPU_CMD_BA_SESSION_INFO = 18,
	RPU_CMD_MCST_ADDR_CFG   = 19,
	RPU_CMD_MCST_FLTR_CTRL  = 20,
	RPU_CMD_ROC_CTRL        = 22,
	RPU_CMD_CHANNEL         = 23,
	RPU_CMD_VIF_CFG         = 24,
	RPU_CMD_TXQ_PARAMS      = 26,
	/* Asks for the firmware's MAC/BB counters; the reply would come back as
	 * RPU_EVENT_MAC_STATS, not as a MIB_STAT event, and the payload is a
	 * bare header (rk915 rpu_prog_mib_stats).  DO NOT SEND IT: this
	 * firmware answers with RPU_EVENT_FW_ERROR "[27962 F] event
	 * length(184) overflow" and no data, every time.  Kept named so the id
	 * is not mistaken for something else on the wire.  See
	 * sv6160_get_survey() for the measurement this would have provided. */
	RPU_CMD_MIB_STATS       = 27,
	RPU_CMD_FW_PRIV_CMD     = 42,
	RPU_CMD_PATCH_FEATURES  = 100,
};

/* Firmware transmit-queue numbering (vendor enum UMAC_QUEUE_NUM).  NOTE this
 * runs opposite to mac80211's AC numbering -- see sv6160_tx_queue_map(). */
#define SV6160_WLAN_AC_BK   0
#define SV6160_WLAN_AC_BE   1
#define SV6160_WLAN_AC_VI   2
#define SV6160_WLAN_AC_VO   3
#define SV6160_WLAN_AC_BCN  4

/* PATCH_FEATURES feature_val flags (vendor host_rpu_if.h) */
#define LMAC_WATCHDOG_PHY_HANG_RESET_ENABLE   0x1

/* FW_PRIV_CMD sub-command IDs (firmware internal HOST_CMD routing) */
enum fw_priv_subcmd {
	FW_PRIV_STATUS_QUERY    = 1,
	FW_PRIV_SET_PHY         = 3,
	FW_PRIV_SET_KEY         = 5,
	FW_PRIV_SET_BSS         = 6,
	FW_PRIV_SET_KEY_ALT     = 7,
	FW_PRIV_SET_CONFIG      = 8,
	FW_PRIV_GET_CONFIG      = 9,
	FW_PRIV_NOP             = 10,
	FW_PRIV_GET_BSS_INFO    = 11,
	FW_PRIV_CALIBRATE       = 12,
	FW_PRIV_READ_REGS       = 13,
	FW_PRIV_CMD_RESET       = 100,
};

/* RPU Event IDs */
enum rpu_event_tag {
	RPU_EVENT_RX                 = 0,
	RPU_EVENT_TX_DONE            = 1,
	RPU_EVENT_DISCONNECTED       = 2,
	RPU_EVENT_SCAN_COMPLETE      = 5,
	RPU_EVENT_SCAN_ABORT_COMPLETE = 6,
	RPU_EVENT_RESET_COMPLETE     = 8,
	RPU_EVENT_COMMAND_PROC_DONE  = 17,
	RPU_EVENT_CH_PROG_DONE       = 18,
	RPU_EVENT_MAC_STATS          = 21,  /* never arrives; see RPU_CMD_MIB_STATS */
	RPU_EVENT_ROC_STATUS         = 24,
	RPU_EVENT_FW_ERROR           = 25,
	RPU_EVENT_CALIBRATION_DONE   = 28,
	RPU_EVENT_FW_PRIV_CMD_DONE   = 29,
	RPU_EVENT_RX_SERIAS          = 30,
	RPU_EVENT_HOST_DATA_TX_DONE  = 32,
};

/* Aggregated RX magic */
#define RX_SERIAS_MAGIC              0x3412ccff
#define SV6160_MAX_AGG_PACKETS       16

/* RX MIC status values */
#define RX_MIC_SUCCESS        0
#define RX_MIC_FAILURE_TKIP   1
#define RX_MIC_FAILURE_CCMP   2

/* Rate flags */
#define ENABLE_11N_FORMAT     0x08
#define ENABLE_SGI            0x04

/* cmd_tx_ctrl rate-block encodings (vendor host_rpu_if.h) */
#define MARK_RATE_AS_RATE          0x00
#define USE_PROTECTION_NONE        0
#define USE_PROTECTION_RTS         1
#define USE_PROTECTION_CTS2SELF    2
#define USE_SHORT_PREAMBLE         0
#define DONT_USE_SHORT_PREAMBLE    1
#define AMPDU_AGGR_DISABLED        0
#define AMPDU_AGGR_ENABLED         1
#define SV6160_MAX_TX_RATES        4
#define MARK_RATE_AS_MCS      0x80

/* VIF control operations */
#define VIF_ADD     1
#define VIF_REMOVE  2

/* VIF modes */
#define VIF_MODE_STA    0
#define VIF_MODE_IBSS   1
#define VIF_MODE_AP     2

/* Reset types */
#define LMAC_ENABLE         0
#define LMAC_DISABLE        1
#define LMAC_DO_CALIB       0x10
#define LMAC_NO_SLEEP       0x20
#define LOAD_FACTORY_CAL    0x40
#define LMAC_MODE_NORMAL    0

/* Channel bandwidth */
#define RPU_CHAN_WIDTH_20_NOHT  0

/* VIF config changed bitmap */
#define VIF_CFG_BSSID_CHANGED       (1 << 9)
#define VIF_CFG_CONNECT_STATE       (1 << 14)
#define VIF_CFG_AID_CHANGED         (1 << 5)
#define VIF_CFG_BASICRATES_CHANGED  (1 << 0)
#define VIF_CFG_SHORTSLOT_CHANGED   (1 << 1)
#define VIF_CFG_BCN_INT_CHANGED     (1 << 11)
#define VIF_CFG_SHORTRETRY_CHANGED  (1 << 7)
#define VIF_CFG_LONGRETRY_CHANGED   (1 << 8)
#define VIF_CFG_DTIM_CHANGED        (1 << 12)
#define VIF_CFG_OP_CHAN_CHANGED      (1 << 15)
#define VIF_CFG_RCV_BCN_MODE_CHANGED (1 << 10)

/* Beacon receive mode (vendor host_rpu_if.h) — RCV_ALL_BCNS is promiscuous
 * (every AP's beacons, needed only during a scan); RCV_ALL_NETWORK_ONLY keeps
 * only the connected network's beacons.  Flooding RCV_ALL_BCNS during
 * association drowns the SDIO bus in beacon RX and wedges a concurrent TX. */
#define RCV_ALL_BCNS            0
#define RCV_ALL_NETWORK_ONLY    1

/* Connect state */
#define STA_CONN        0
#define STA_DISCONN     1

/* Scan type */
#define SCAN_PASSIVE    0
#define SCAN_ACTIVE     1

/* ===================================================================
 * RPU Protocol Structures (packed, match firmware ABI)
 * =================================================================== */

struct rpu_msg_hdr {
	u8   hal_data[HAL_PRIV_DATA_SIZE];
	__le32 descriptor_id;
	__le32 payload_length;
	__le32 id;
	__le32 length;
	__le32 more_cmd_data;
} __packed;

/* RX_SERIAS batch header — precedes aggregated RX frames */
struct sv6160_rx_batch_hdr {
	struct rpu_msg_hdr hdr;       /* id = RPU_EVENT_RX_SERIAS */
	u32                pkt_count;
	__le16             pkt_len[SV6160_MAX_AGG_PACKETS];
} __packed;

struct rpu_cmd_reset {
	struct rpu_msg_hdr hdr;
	__le32 type;
	__le32 unused1;
	__le32 unused2;
	u8     rf_params[SV6160_RF_PARAMS_SIZE];
	__le32 unused3;
	/* struct bgscan_params: enabled(4) + channel_list[50] +
	 * channel_flags[50] + scan_intval(4) + channel_dur(4) +
	 * serv_channel_dur(4) + num_channels(4) = 120 bytes (packed).
	 * This MUST be 120, not 48 — an undersized placeholder shifts every
	 * field below (num_spatial_streams, antenna_sel, ...) to the wrong
	 * offset, so the firmware reads garbage for antenna_sel/streams and
	 * the radio comes up misconfigured (deaf receiver). */
	u8     bg_scan[120];
	u8     num_spatial_streams;
	__le32 system_rev;
	__le32 lmac_mode;
	__le32 antenna_sel;
	__le32 reserv[2];
} __packed;

/* Vendor uses ENABLE_SPLIT_MULT_SSID_SCAN → cmd_scan.ssids[1] (one SSID per
 * scan command).  Our old ssids[4] shifted p2p_probe/extra_ies_len by 108B and
 * the firmware read them from the wrong offset (scan struct 390 vs vendor 296,
 * found by the SDIO trace diff). */
#define SV6160_MAX_NUM_SSIDS  1
#define SV6160_MAX_SSID_LEN   32

struct rpu_scan_ssid {
	__le32 len;
	u8     ssid[SV6160_MAX_SSID_LEN];
} __packed;

struct rpu_cmd_scan {
	struct rpu_msg_hdr hdr;
	__le32 if_index;
	__le32 type;            /* SCAN_PASSIVE / SCAN_ACTIVE */
	__le32 n_channel;
	__le32 n_ssids;
	u8     channel_list[SV6160_MAX_SCAN_CHANNELS];
	u8     chan_max_power[SV6160_MAX_SCAN_CHANNELS];
	u8     chan_flags[SV6160_MAX_SCAN_CHANNELS];
	struct rpu_scan_ssid ssids[SV6160_MAX_NUM_SSIDS];
	__le32 p2p_probe;
	__le32 extra_ies_len;
	u8     extra_ies[];     /* variable-length IEs */
} __packed;

struct rpu_cmd_channel {
	struct rpu_msg_hdr hdr;
	__le32 channel_bw;
	__le32 primary_ch_number;
	__le32 channel_number1;
	__le32 channel_number2;
	__le32 freq_band;
} __packed;

struct rpu_cmd_vif_ctrl {
	struct rpu_msg_hdr hdr;
	__le32 if_ctrl;         /* VIF_ADD / VIF_REMOVE */
	__le32 if_index;
	__le32 mode;            /* VIF_MODE_STA / VIF_MODE_AP */
	u8     mac_addr[6];
} __packed;

struct rpu_cmd_vif_cfg {
	struct rpu_msg_hdr hdr;
	__le32 changed_bitmap;
	__le32 basic_rate_set;
	__le32 use_short_slot;
	__le32 atim_window;
	__le32 aid;
	__le32 capability;
	__le32 short_retry;
	__le32 long_retry;
	__le32 bcn_mode;
	u8     dtim_period;
	__le32 beacon_interval;
	__le32 if_index;
	u8     vif_addr[6];
	u8     bssid[6];
	u8     smps_info;
	u8     connect_state;
	u8     op_channel;
} __packed;

/*
 * FW_PRIV_CMD payload — sent after RPU_CMD_RESET to enable the firmware's
 * TX-to-host data path.  Without this, the internal TX enable flag at
 * 0x10005474 stays 0 and all CMD53 reads will timeout (-110).
 */
/*
 * FW_PRIV_CMD layout — firmware reads fields at fixed offsets from buffer start:
 *   +0x1C: sub_cmd
 *   +0x20: reserved (24 bytes)
 *   +0x38: config_bitmap
 *   +0x3C: mac_addr (6 bytes)
 *   +0x42: pad (2 bytes)
 *   +0x44: prod_test
 */
/* Verified against the firmware's HOST_CMD handler and the vendor's
 * fw_priv_cmd: hdr(28), type@28, fw_reg_info@32 (reg,val,len,rw),
 * production_test@48, fw_skip_rx_pkt_submit@52, params_mask@56,
 * params[6]@60, sniffer@66, wlan_mac_addr@70, p2p_mac_addr@71 = 72B.
 *
 * NOTE offset 52 (fw_skip_rx_pkt_submit) is the word the firmware stores into
 * 0x100064E4 at 0x020099c4 -- its RX kill switch.  Set to 1 and EVERY received
 * frame is freed instead of delivered.  Keep it 0. */
struct sv6160_fw_priv_cmd {
	struct rpu_msg_hdr hdr;
	__le32 type;
	__le32 reg_info[4];          /* fw_reg_info: reg, val, len, rw */
	__le32 production_test;
	__le32 fw_skip_rx_pkt_submit;
	__le32 params_mask;
	u8     params[6];
	__le32 sniffer;
	u8     wlan_mac_addr;
	u8     p2p_mac_addr;
} __packed;

/* HOST_CMD (0x2A) sub-commands, vendor enum fw_priv_cmd_type
 * (rk915 shared/host_rpu_if.h:530).  The whole list is here because most of
 * these ask the firmware to describe its own state, which is the only source
 * of truth we have for what the LMAC thinks it is doing. */
#define FW_PRIV_DUMP_TXRX_COUNT_INFO	1
#define FW_PRIV_DUMP_TXRX_BUF_INFO	2
#define FW_PRIV_DUMP_REG_INFO		3
#define FW_PRIV_DUMP_FW_LOG		4
#define FW_PRIV_DUMP_TXRX_QUEUE_INFO	5
#define FW_PRIV_INIT_CMD		6
#define FW_PRIV_DUMP_FW_VERSION		7
#define FW_PRIV_SET_PARAMS		8
#define FW_PRIV_GET_PARAMS		9
#define FW_PRIV_DUMP_MEM_INFO		10
#define FW_PRIV_DUMP_IF_INFO		11

/* All fw-priv replies arrive as event 28 carrying dump_info{size,end,data[]}
 * (rk915 shared/host_rpu_if.h:1377).  Most sub-commands put a plain text
 * report in data[]; DUMP_TXRX_COUNT_INFO and DUMP_IF_INFO put the two structs
 * below there instead. */

/* rk915 src/procfs.c:400 -- firmware tick unit is 25ns. */
struct sv6160_fw_time_info {
	__le32 count;
	__le32 max_time;
	__le64 total_time;
} __packed;

/* rk915 src/procfs.c:431.  Only the head of the struct is decoded; the tail
 * (per-path timing, filter counts) is left to the hex dump. */
struct sv6160_fw_txrx_count {
	__le32 cmd_tx_send;
	__le32 cmd_send;
	__le32 event_recv;
	__le32 event_rx_recv;
	__le32 event_rx_pkt_recv;
	__le32 event_rx_pkt_crc_ok;
	__le32 event_rx_pkt_crc_err;
	__le32 event_tx_done_recv;
	__le32 event_rx_serias;
	__le16 err_desc_id_lmac;
	__le16 err_desc_id_host;
	__le16 lpw_hang;
	__le16 lpw_hang_cnt;
	__le16 cmd_cnt_dur_lpw_hang;
	__le16 cmd_txcnt_dur_lpw_hang;
	__le16 cmd_rxcnt_dur_lpw_hang;
	struct sv6160_fw_time_info wifi_isr_info;
	struct sv6160_fw_time_info sdio_isr_info[4];
	struct sv6160_fw_time_info cmd_send_info;
	__le32 cmd_id;
	__le64 total_tick;
	struct sv6160_fw_time_info rx_notify;
	struct sv6160_fw_time_info rx_begin;
	struct sv6160_fw_time_info rx_end;
	struct sv6160_fw_time_info rx_interval;
	__le32 lpw_rx_q_min;
	__le16 wifi_int_disabled;
} __packed;

/* rk915 src/procfs.c:406/419.  MAX_IF is 2. */
#define SV6160_FW_MAX_IF	2
struct sv6160_fw_vif_info {
	__le32 if_ctrl;			/* IF_ADD == 1 */
	__le32 if_idx;
	__le32 if_mode;			/* IF_MODE_STA_BSS == 0 */
	__le32 if_conn_sta;		/* STA_CONN == 0 */
	u8     if_addr[6];
	u8     bssid[6];
	__le32 key_ctrl;		/* KEY_CTRL_ADD == 0 */
	__le32 key_type;
} __packed;

struct sv6160_fw_if_info {
	__le32 num;
	struct sv6160_fw_vif_info vif_info[SV6160_FW_MAX_IF];
} __packed;


/* Matches vendor struct cmd_tx_pwr EXACTLY: { hdr, if_index, tx_pwr } = 36B.
 * The old layout had an extra `band` field and the wrong field order, so the
 * firmware read the power value as if_index — a wire-size mismatch (40 vs 36)
 * found by the SDIO trace diff. */
struct rpu_cmd_tx_power {
	struct rpu_msg_hdr hdr;
	__le32 if_index;
	__le32 tx_pwr;
} __packed;

/* Multicast address programming / filter control.  The vendor sends these
 * from prepare_multicast()/configure_filter() (rk915 src/umac_if.c:925,980);
 * we sent neither, so the LMAC's multicast filter was left at whatever the
 * firmware defaults to with an empty address list.  Note the vendor sends an
 * explicit MCAST_FILTER_DISABLE whenever the list is empty. */
#define WLAN_MCAST_ADDR_ADD   0
#define WLAN_MCAST_ADDR_REM   1
#define MCAST_FILTER_DISABLE  0
#define MCAST_FILTER_ENABLE   1
/* Vendor MCST_ADDR_LIMIT; above this it disables filtering instead. */
#define SV6160_MCST_ADDR_LIMIT 8

/* Matches the firmware's struct cmd_mcst_addr_cfg = 38B (wire 40). */
struct rpu_cmd_mcst_addr_cfg {
	struct rpu_msg_hdr hdr;
	__le32 op;
	u8     mac_addr[6];
} __packed;

/* Matches the firmware's struct cmd_mcst_filter_ctrl = 32B. */
struct rpu_cmd_mcst_filter_ctrl {
	struct rpu_msg_hdr hdr;
	__le32 ctrl;
} __packed;

/* Matches the firmware's struct cmd_ps EXACTLY = 36B.  The old layout
 * (ps_mode/idle_timeout_ms/listen_interval, 40B) was shifted by one field:
 * the firmware read our mode as if_index and our idle_timeout as the PS mode.
 * Note the vendor never sends this command at all (its rpu_prog_ps_state is a
 * stub), so this command is never sent and the struct is unused — kept
 * correct so re-enabling it is not a landmine.  Power save is done entirely
 * with the PM bit in outgoing frames instead; see ps_doze in the softc. */
struct rpu_cmd_ps {
	struct rpu_msg_hdr hdr;
	__le32 if_index;
	__le32 mode;
} __packed;

/* Matches vendor struct cmd_txq_params EXACTLY = 64B (all u32 + vif_addr[6]).
 * The old layout was 44B with u16/u8 fields and no uapsd/vif_addr, so the
 * firmware read 20 bytes short and misinterpreted every field — a wire-size
 * mismatch (44 vs 64) found by the SDIO trace diff. */
struct rpu_cmd_txq_params {
	struct rpu_msg_hdr hdr;
	__le32 queue_num;
	__le32 aifsn;
	__le32 txop;
	__le32 cwmin;
	__le32 cwmax;
	__le32 uapsd;
	__le32 if_index;
	u8     vif_addr[6];
} __packed;

/* TX completion event (from firmware) */
#define SV6160_MAX_TX_CMDS      16
/* Most frames we will put in one TX descriptor.  This is the firmware's own
 * limit (SV6160_MAX_TX_CMDS); the vendor likewise fills a descriptor with
 * whatever is queued for that AC up to its max_tx_cmds.
 *
 * It was 8, for no better reason than keeping tx_batch[] small, and that was
 * costing real throughput: uplink scales almost linearly with the batch,
 * measured over two interleaved rounds at 6 MB per run --
 *   tx_batch=1  0.42 / 0.39 MB/s
 *   tx_batch=2  0.66 / 0.69 MB/s
 *   tx_batch=4  1.07 / 1.08 MB/s
 *   tx_batch=8  1.37 / 1.50 MB/s
 * -- with no sign of flattening at 8.
 *
 * MEASURED CEILING: the firmware honours at most 9 frames per descriptor,
 * NOT the 16 its own SV6160_MAX_TX_CMDS advertises.  Six trials at each value,
 * on a build where the cap is actually raised:
 *   tx_batch= 8   0/6 stalled, 1.87 MB/s
 *   tx_batch= 9   0/6 stalled, 1.77 MB/s   (fills to 7.9 frames/descriptor)
 *   tx_batch=10   6/6 stalled
 *   tx_batch=12   6/6 stalled
 *   tx_batch=16   stalled, and wedged the bus hard enough that recovery failed
 * A sharp cliff between 9 and 10, not a probability dial: 0/12 below, 12/12
 * above.
 *
 * ★ THE TRAP THAT COST A DAY, AND NEARLY PUT A FALSE RETRACTION IN THIS FILE:
 * tx_batch is clamped by min3(mod_tx_batch, SV6160_TX_BATCH_MAX, ...), so on a
 * build with this constant at 8 the parameter ACCEPTS 16, READS BACK 16, and
 * runs at 8.  An attempt to replicate the ceiling on such a build found "no
 * stalls at 10/12/16" over ~1173 transfers and concluded the ceiling was an
 * artefact -- when in fact not one of those transfers had left batch 8.  The
 * tell is frames/descriptor in debugfs tx_tokens: param=8 and param=16 both
 * gave 7.0, while param=2 gave 1.99.  ALWAYS verify the cap actually moved
 * before trusting a tx_batch result.
 *
 * ★★ tx_batch>9 IS A RELIABLE REPRODUCER FOR THE LINK-DEATH / SDIO WEDGE, the
 * open bug that otherwise arrives hours apart with no warning.  It produces
 * the exact signature -- descriptors sent and never completed (tx_frames >
 * tx_done_events) with tx_resyncs climbing -- and at 16 it escalates to the
 * full bus wedge: "TX write failed: -16", dwmmc "Busy; trying anyway", mmc2
 * "Timeout sending command", then every probe failing -16 with no netdev.
 *
 * Escalation measured on one of those real wedges:
 *   ieee80211_restart_hw   untestable once probe fails (no debugfs); separately
 *                          observed NOT clearing a softer wedge, taking it from
 *                          4 to 8 resyncs and 6 to 13 lost descriptors
 *   module reload          FAILED -- probe still -16, no interface
 *   SDIO unbind/bind of    CLEARED it -- driver probes, associates, healthy
 *   ff380000.mmc
 * So recovery has to reach the SDIO host, not just the 802.11 stack.  Note
 * sv6160_trigger_recovery already calls mmc_hw_reset (dmesg shows the bus
 * renegotiating 400kHz->50MHz) and that is NOT enough; only tearing down and
 * re-creating the dw_mmc host brought it back.  tx_resync_giveup escalates to
 * exactly the path that does not work, which is why it has never helped.
 *
 * 9 is worth about 3% over 8 -- 45 paired trials alternating the two every
 * cycle with no reload between the arms, median 1.873 -> 1.937 MB/s, 9 ahead
 * in 34 of 45, zero stalls -- but it is the LAST working value, and 10 fails
 * 6 times out of 6 into a wedge that needs an SDIO unbind/bind.  Left at 8:
 * 3% does not pay for standing on the edge of that cliff.  Every array here
 * scales off this constant (bodies[], batch[], tx_batch[][]; frm_status[] in
 * the event is already 16), so changing it stays a one-line edit. */
/* Window over which repeated bus recoveries are counted. */
#define SV6160_RECOVER_WINDOW_MS 60000

#define SV6160_TX_BATCH_MAX 8
/* Most pieces mac80211 may hand us in one (A-)MSDU; we flatten them anyway,
 * this just bounds the copy. */
#define SV6160_TX_MAX_FRAGS 8
/* Scratch buffer the TX worker builds a descriptor in.  Only the 581-byte
 * cmd_tx_ctrl goes here -- the frame body is written straight from skb->data in
 * the second half of the same SDIO transaction -- so this does not need to
 * track the RX aggregate size, which it used to be sized against. */
#define SV6160_TX_CMD_BUF          4096

/*
 * TX control header — RPU_CMD_TX (id=7) from gamely BSP cmd_tx_ctrl.
 * Sent as a 512-byte block to SDIO addr 0, followed by raw 802.11
 * frame data in a separate write.  The firmware's tier-1 handler
 * reads frame metadata from this struct and queues for radio TX.
 *
 * The old sv6160_cmd_tx_ctrl (44 bytes, pkt_type=0x2C) was incorrect —
 * HOST_DATA only generates event 32 (SDIO ack), no air TX.
 */
/* sizeof(struct sv6160_cmd_tx_ctrl) — must equal the vendor's
 * sizeof(struct cmd_tx_ctrl) = 581.  Goes on the wire as ALIGN(581,4) = 584,
 * matching the vendor SDIO trace.  Was 512 (the p_frame_ddr_pointer tail was
 * missing), which put the frame body 72 bytes before where the firmware
 * looks for it. */
#define SV6160_TX_CMD_SIZE	581
#define SV6160_MAC_HDR_SIZE	52

/* cmd_tx_ctrl.encrypt (vendor host_rpu_if.h).  ENCRYPT_ENABLE is what tells
 * the firmware to run CCMP/TKIP over the frame body before it goes on the
 * air; with ENCRYPT_DISABLE it transmits whatever bytes we handed it. */
#define SV6160_ENCRYPT_DISABLE	0
#define SV6160_ENCRYPT_ENABLE	1

/* Layout of cmd_tx_ctrl.per_pkt_crypto_params[pkt][12] */
#define SV6160_CRYPTO_SEQ_CTRL_OFFSET	0
#define SV6160_CRYPTO_QOS_CTRL_OFFSET	2
#define SV6160_CRYPTO_IV_OFFSET		4
#define SV6160_CRYPTO_PARAMS_SIZE	12

struct sv6160_cmd_tx_ctrl {
	struct rpu_msg_hdr hdr;         /* 28 bytes, hdr.id = RPU_CMD_TX */
	u8     if_index;
	u8     queue_num;
	__le32 descriptor_id;
	__le32 num_frames_per_desc;
	__le32 pkt_length[SV6160_MAX_TX_CMDS];
	u8     more_frms;
	__le32 force_tx;
	__le32 tx_flags;
	u8     num_rates;
	u8     rate_protection_type[4];
	u8     rate_preamble_type[4];
	u8     rate_retries[4];
	u8     rate[4];
	u8     rate_flags[4];
	u8     num_spatial_streams[4];
	u8     stbc_enabled;
	u8     bcc_or_ldpc;
	u8     aggregate_mpdu;
	u8     encrypt;
	__le32 config_mac_hdr_len;
	u8     frame_source;
	u8     config_mac_header[SV6160_MAC_HDR_SIZE];
	__le32 frame_ddr_pointer[SV6160_MAX_TX_CMDS];
	u8     per_pkt_crypto_params[SV6160_MAX_TX_CMDS][12];
	/* Vendor tail: `unsigned int *p_frame_ddr_pointer[MAX_TX_CMDS]`
	 * (host_rpu_if.h) — an array of HOST pointers, so 8 bytes each on a
	 * 64-bit kernel = 128 bytes.  They are host-side bookkeeping the
	 * firmware never dereferences, but they are part of the descriptor
	 * that goes on the wire, and their size is what matters: they push
	 * sizeof() to 581, whose ALIGN(,4) = 584 is exactly the descriptor
	 * length seen in the vendor SDIO trace.
	 *
	 * The firmware locates the 802.11 frame body immediately after a
	 * descriptor of THIS size.  Omitting these 128 bytes made our
	 * descriptor 512, so the body landed 72 bytes early and the firmware
	 * consumed the whole MAC header plus the start of the auth body as
	 * descriptor tail — frames went out malformed and the AP never ACKed
	 * them (auth TX -> RETRY_LIMIT) even though RX was fine. */
	__le64 p_frame_ddr_pointer[SV6160_MAX_TX_CMDS];
} __packed;

/* Must match the vendor's sizeof(struct cmd_tx_ctrl) exactly — the firmware
 * uses this size to find the frame body that follows the descriptor. */
static_assert(sizeof(struct sv6160_cmd_tx_ctrl) == 581,
	      "TX descriptor must be 581 bytes to match vendor cmd_tx_ctrl");

/* Key management constants */
#define TOTAL_KEY_LEN         32
#define RX_SEQ_SIZE           6
#define KEY_CTRL_ADD          0
#define KEY_CTRL_DEL          1
#define KEY_TYPE_UCAST        0
#define KEY_TYPE_BCAST        1
#define CIPHER_TYPE_WEP40     0
#define CIPHER_TYPE_WEP104    1
#define CIPHER_TYPE_TKIP      2
#define CIPHER_TYPE_CCMP      3

struct rpu_cmd_setkey {
	struct rpu_msg_hdr hdr;
	__le32 if_index;
	__le32 ctrl;          /* KEY_CTRL_ADD / KEY_CTRL_DEL */
	__le32 key_type;      /* KEY_TYPE_UCAST / KEY_TYPE_BCAST */
	__le32 cipher_type;   /* CIPHER_TYPE_* */
	__le32 key_id;
	__le32 key_len;
	__le32 rsc_len;
	u8     mac_addr[6];
	u8     key[TOTAL_KEY_LEN];
	u8     rsc[RX_SEQ_SIZE];
} __packed;

#define TX_DONE_STAT_SUCCESS    0
#define TX_DONE_STAT_RETRY_LIM  1
#define TX_DONE_STAT_LIFETIME   2
#define TX_DONE_STAT_KEY_ERR    3

struct rpu_event_tx_done {
	struct rpu_msg_hdr hdr;
	u8     pdout_voltage;
	u8     frm_status[SV6160_MAX_TX_CMDS];
	u8     retries_num[SV6160_MAX_TX_CMDS];
	u8     rate[SV6160_MAX_TX_CMDS];
	u8     queue;
	__le32 descriptor_id;
	u8     reserved[12];
} __packed;

/* Block ACK session command */
/* TX_POWER.tx_pwr.  The vendor asks for 15 dBm on this board; we asked for 20,
 * which was the single differing byte in that command on the wire. */
#define SV6160_DEFAULT_TX_POWER_DBM  15

#define BLOCK_ACK_SESSION_STOP   0
#define BLOCK_ACK_SESSION_START  1

struct rpu_cmd_ba_session {
	struct rpu_msg_hdr hdr;
	__le32 if_index;
	__le32 op;
	__le32 tid;
	__le32 ssn;
	__le32 policy;
	u8     vif_addr[6];
	u8     peer_addr[6];
} __packed;

/* ROC control */
#define ROC_STOP              0
#define ROC_START             1
#define ROC_TYPE_NORMAL       0
#define ROC_TYPE_OFFCHAN_TX   1

struct rpu_cmd_roc {
	struct rpu_msg_hdr hdr;
	__le32 roc_ctrl;
	__le32 roc_channel;
	__le32 roc_duration;
	__le32 roc_type;
} __packed;

/* RX event payload (from firmware) */
struct rpu_rx_pkt {
	struct rpu_msg_hdr hdr;
	__le32 pkt_length;
	u8     rate_or_mcs;
	u8     rssi;
	u8     rx_pkt_status;
	u8     rate_flags;
	u8     nss;
	u8     num_sts;
	u8     timestamp[8];
	u8     stbc_enabled;
	u8     ldpc_enabled;
	u8     unused;
	u8     channel;
	u8     reserved1[16];
	u8     reserved2[2];
	u8     payload[];       /* 802.11 frame */
} __packed;

/* ===================================================================
 * Packet Descriptor Structs (legacy, kept for compatibility)
 * =================================================================== */

struct sv6160_tx_desc {
	__le16 len;
	u8     c_type;
	u8     f80211;
	u8     q_idx;
	u8     rsvd[59];
} __packed;

#define SV6160_TX_HEADROOM          sizeof(struct sv6160_tx_desc)

/* Start command structure sent to SDIO_CMD_ADDR */
struct sv6160_start_cmd {
	__le32 id;
	__le32 length;
	__le32 addr;
} __packed;

struct sv6160_coalescing {
	bool enabled;
	int  rx_bundle_limit;
};

/* ===================================================================
 * Driver State
 * =================================================================== */

/* rk915 shared/descriptors.h: NUM_ACS 5, NUM_TX_DESCS_PER_AC 2,
 * NUM_SPARE_TX_DESCS 2 -> NUM_TX_DESCS = 12.  Valid descriptor ids are 0..11. */
#define SV6160_NUM_ACS           5
#define SV6160_TX_DESCS_PER_AC   2
#define SV6160_NUM_SPARE_TX_DESCS 2
/* How long a descriptor may sit in flight before the watchdog takes it back.
 * Long enough that a slow but genuine completion is never stolen (the measured
 * worst TX_DONE latency is a few ms), short enough that a lost one costs a
 * hiccup rather than the access category. */
#define SV6160_TX_DONE_TIMEOUT_MS  1000

#define SV6160_NUM_TX_DESCS \
	((SV6160_NUM_ACS * SV6160_TX_DESCS_PER_AC) + SV6160_NUM_SPARE_TX_DESCS)

struct sv6160_softc {
	struct sdio_func        *func;
	struct ieee80211_hw     *hw;
	struct device           *dev;
	struct mutex             lock;
	/* Task holding sc->lock through sv6160_lock()/the RX drain.  A path
	 * reached from inside the drain (either entry: IRQ thread or rx_work)
	 * compares against current and skips the mutex instead of deadlocking
	 * on it -- the old current_work() test was NULL in the IRQ thread. */
	struct task_struct      *lock_owner;
	bool                     is_firmware_loaded;
	bool                     is_started;
	bool                     is_rpu_ready;
	bool                     recovering;        /* restart_hw recovery in flight */
	bool                     bringup_active;    /* mac_start retry loop running (owns recovery) */
	struct work_struct       recover_work;      /* runtime SDIO-wedge recovery */
	struct work_struct       rx_work;
	struct delayed_work      rx_poll;
	struct sv6160_coalescing coalescing;
	struct workqueue_struct *wq;

	/* RPU command state */
	struct completion        reset_done;
	struct completion        chan_prog_done;
	struct completion        cmd_done;
	int                      vif_index;
	/* TX descriptor ids are TOKENS from a small fixed pool, not a counter.
	 * The firmware's table is NUM_TX_DESCS entries and it rejects anything
	 * outside it -- literally, in an FW_ERROR event: "[3243 F] Invalid desc
	 * id".  A free-running counter therefore faults the firmware the moment
	 * it passes the end of the table, which is why TX completions stopped
	 * after ~11 frames.  Mirrors rk915 get_token()/free_token(). */
	/* Chain pointer carried by the LAST sub-packet of an RX_SERIAS batch.
	 * The vendor clears the IRQ and rings the notify doorbell only when this
	 * is zero; a non-zero value means more data is queued and must be read
	 * first (hal_io.c rk915_serias_read, "End of the continuous rx 1"). */
	u32                      serias_next_len;
	/* RX pipeline accounting (debugfs "rx_stats").  Bulk throughput sits at
	 * a few KB/s while ping is fine, so what matters is how often the
	 * firmware wakes us and how much each wake actually yields. */
	u32                      rxs_drains;      /* host-wakes serviced */
	u32                      rxs_pkts;        /* packets handed to mac80211 */
	u32                      rxs_nodata;      /* wake with no valid RECV_LEN */
	u32                      rxs_chained;     /* reads beyond the first */
	u32                      rxs_gap_max_ms;
	/* Where a drain's time actually goes: waiting for sc->lock (i.e. behind
	 * a TX/command CMD53) versus doing the SDIO reads.  Separates "the
	 * firmware is not signalling" from "we are too slow to come back". */
	u64                      rxs_lock_us_sum;
	u32                      rxs_lock_us_max;
	u64                      rxs_busy_us_sum;
	u32                      rxs_busy_us_max;
	/* Same question on the TX side: how long a frame spends in the write
	 * path, and how often the card pushes back with -EBUSY (each retry
	 * sleeps 20-25ms, so a handful of them stalls TCP outright). */
	u32                      txs_frames;
	/* Frames the worker dequeued and tried to send, whether or not the
	 * SDIO write happened -- txs_frames only counts writes that ran. */
	u32                      txs_attempts;
	u32                      tx_max_frame_seen;
	u32                      txs_linearise_fail;
	u32                      txs_txq_pulled;
	u64                      txs_us_sum;
	u32                      txs_us_max;
	u32                      txs_ebusy;
	/* Where the 7.4 ms of an average sv6160_sdio_write_tx() actually goes:
	 * waiting for sc->lock, waiting for the SDIO host, the descriptor
	 * CMD53, and the frame-body CMD53s. */
	u64                      txs_mutex_us_sum;
	u64                      txs_claim_us_sum;
	u64                      txs_desc_us_sum;
	u64                      txs_body_us_sum;
	u64                      txs_body_bytes;
	/* DMA eligibility of what we hand the SDIO core.  dw_mmc refuses DMA
	 * for a transfer whose scatterlist offset or length is not 4-byte
	 * aligned (dw_mci_pre_dma_transfer: "if (sg->offset & 3 ||
	 * sg->length & 3) return -EINVAL") and silently falls back to PIO,
	 * and sg->offset is just offset_in_page() of the buffer we pass.
	 * Counted because the uplink flips between a ~6 B/us and a ~1 B/us
	 * write regime with identical bus settings, and PIO fallback is the
	 * one host-side thing that produces exactly that ratio. */
	u32                      txs_body_pio;   /* body writes dw_mmc must PIO */
	u32                      txs_desc_pio;   /* descriptor writes ditto */
	/* Which descriptors the stall resync had to take back, so "the firmware
	 * stopped completing" can be asked the obvious next questions: is it
	 * always the same descriptor id, always the same AC, and how long had it
	 * been outstanding?  Per-id because a pattern only shows across many
	 * stalls, and they are hours apart. */
	/* Deadline (jiffies) before which a descriptor id must NOT be handed out
	 * again, or 0 when it is free.  Set when a stall resync takes an id back
	 * WITHOUT the firmware having completed it: the firmware still owns it
	 * then, and reusing it immediately is what turned one stall into a
	 * storm (see sv6160_get_token). */
	unsigned long            tx_quarantine[SV6160_NUM_TX_DESCS];
	u32                      txs_quarantined;      /* ids held back */
	u32                      txs_quarantine_hits;  /* allocations deflected */
	u32                      txs_quarantine_freed; /* released by a late completion */
	/* How late a completion for a reclaimed descriptor actually was, measured
	 * from the moment the resync gave up on it.  This is what says whether
	 * tx_stall_ms is set too short: if these are all a few hundred ms, the
	 * window is simply too tight and the "stall" is mostly our own timeout. */
	u32                      txs_latecomp_max_ms;
	u64                      txs_latecomp_sum_ms;
	u32                      txs_latecomp_n;
	u32                      txs_lost_desc[SV6160_NUM_TX_DESCS];
	u32                      txs_lost_ac[SV6160_NUM_ACS];
	u32                      txs_resync_age_max;  /* ms, oldest ever lost */
	/* Rate asked for vs rate the firmware reports using. */
	u32                      txs_ask_mcs[16];
	u32                      txs_ask_legacy;
	u32                      txs_use_mcs[16];
	u32                      txs_use_legacy;
	u32                      txs_use_none;
	u32                      txs_rate_match;
	u32                      txs_rate_nomatch;
	/* Times the worker stopped ALL mac80211 queues because one AC had no
	 * descriptor left, and which AC caused it. */
	u32                      txs_qstop;
	u32                      txs_qstop_ac[SV6160_NUM_ACS];
	/* How long a genuine TX_DONE takes, and how many arrive for a descriptor
	 * the watchdog already took back.  If completions normally land in a few
	 * ms and "late" stays 0, the watchdog is only catching real losses; if
	 * late climbs, its timeout is stealing frames still in flight. */
	u32                      txs_done_ms_max;
	u64                      txs_done_ms_sum;
	u32                      txs_done_n;
	u32                      txs_late;
	/* Does a TX_DONE actually arrive for every frame?  Count the events and
	 * the entries our slot/desc_id matching throws away, so "the firmware
	 * never completed it" can be told apart from "we discarded it". */
	u32                      txs_done_events;
	u32                      txs_done_entries;
	u32                      txs_skip_noskb;
	u32                      txs_skip_descmiss;
	/* Per-descriptor-id ledger, to settle the burst leak.  A descriptor
	 * that is stuck in flight shows up as sent[id] > done[id]; seen[id]
	 * says whether the firmware ever sent a TX_DONE naming that id, which
	 * is what separates "no completion ever came back" from "one came back
	 * and the handler failed to match it". */
	u32                      txs_sent_desc[SV6160_NUM_TX_DESCS];
	u32                      txs_seen_desc[SV6160_NUM_TX_DESCS];
	u32                      txs_done_desc[SV6160_NUM_TX_DESCS];
	/* When each descriptor went out, so a completion that never arrives can
	 * be reclaimed instead of costing that AC a slot for ever. */
	unsigned long            tx_desc_jiffies[SV6160_NUM_TX_DESCS];
	struct delayed_work      tx_resync;
	/* When a TX completion last arrived, so a pipe that has gone entirely
	 * silent can be told from one that is merely slow. */
	unsigned long            last_tx_done;
	u32                      txs_resyncs;
	u32                      txs_resync_descs;
	/* Consecutive resyncs with no completion in between; reset by any real
	 * TX_DONE and by losing the association. */
	u32                      txs_resync_runs;
	u64                      rxs_gap_sum_ms;
	unsigned long            rxs_last_jiffies;
	unsigned long            tx_token_bmp;
	/* Per-AC in-flight descriptor count, and the AC each token was taken
	 * for (spare tokens are not AC-derivable from the id alone). */
	u8                       tx_outstanding_ac[SV6160_NUM_ACS];
	u8                       tx_token_ac[SV6160_NUM_TX_DESCS];
	/* Guards tx_token_bmp / tx_token_ac / tx_outstanding_ac / tx_quarantine.
	 * get_token runs in the TX worker, free_token from the IRQ-thread drain
	 * and the resync work, and a lost ++/-- on a per-AC count is permanent:
	 * the AC either sits at its limit with nothing in flight (get_token
	 * refuses it for good) or admits more than the firmware tolerates. */
	spinlock_t               tx_token_lock;
	/* Set by the worker just before it publishes a descriptor, cleared when
	 * sv6160_sdio_write_tx() returns.  A reclaim path that sees it leaves
	 * that descriptor alone: the CMD53 is still reading those skbs. */
	bool                     tx_writing[SV6160_NUM_TX_DESCS];
	u32                      txs_bulk_done;   /* event-32 bulk completions seen */

	/* Control-command flow control, mirroring the vendor's rpu_send()
	 * (rk915 src/rpu_if.c:755): never put more than
	 * SV6160_MAX_OUTSTANDING_CTRL_REQ control commands on the bus at once.
	 * Further commands queue on cmd_pending and are released as
	 * RPU_EVENT_COMMAND_PROC_DONE retires the earlier ones.  Without this
	 * we wrote every command immediately, so a command could land while
	 * the LMAC was still busy with the previous one. */
#define SV6160_MAX_OUTSTANDING_CTRL_REQ 2
	spinlock_t               cmd_gate_lock;
	unsigned int             cmd_inflight;
	struct sk_buff_head      cmd_pending;
	unsigned long            cmd_sent_jiffies;
	u32                      cmd_proc_done_count;
	u32                      cmd_gate_queued;
	u32                      cmd_gate_stalls;
	/* Times a command send cancelled a merely-QUEUED RX drain.  The wake
	 * itself survives (gpio_irq_pending is a latch and the host-wake IRQ
	 * is level-triggered) -- see __sv6160_rpu_write_cmd.  Kept as the
	 * tripwire for that window, which has never been observed to open. */
	u32                      cmds_rx_cancelled;
	/* Per-event-id census: how many arrived and in what size range. */
#define SV6160_EV_CENSUS_MAX 48
	u32                      evs_count[SV6160_EV_CENSUS_MAX];
	u16                      evs_minlen[SV6160_EV_CENSUS_MAX];
	u16                      evs_maxlen[SV6160_EV_CENSUS_MAX];
	u32                      evs_out_of_range;
	u32                      txs_done_short;
	u16                      txs_done_short_len;
#define SV6160_CMD_CENSUS_MAX 112
	/* Sequence numbers for the ordered trace (mod_trace). */
#define SV6160_TRACE_EVENTS 260
#define SV6160_TRACE_CMDS   120
#define SV6160_TRACE_TX      80
#define SV6160_TRACE_DRAINS 200
	u32                      rxs_oversize;
	u32                      rxs_nomem;
	/* One persistent RX aggregate buffer, like the vendor's
	 * rx_serias_buf: every chain read lands here, so no SDIO read ever
	 * depends on an allocation succeeding. */
	u8                      *rx_buf;
	u32                      evs_seq;
	u32                      cmds_seq;
	u32                      txs_trace_seq;
	u32                      rxs_trace_seq;
	int                      trace_gen;
	u32                      cmds_by_id[SV6160_CMD_CENSUS_MAX];
	u32                      cmds_out_of_range;

	/* Multicast addresses currently programmed into the LMAC, so they can
	 * be removed again on the next prepare_multicast (vendor mc_filters). */
	u8                       mc_filters[SV6160_MCST_ADDR_LIMIT][6];
	int                      mc_filter_count;
	u32                      mc_filter_mode;   /* 0xFF = unset */
	u32                      use_short_slot;   /* real ERP slot value */
	/* Snapshot taken by the atomic .prepare_multicast, applied later by
	 * .configure_filter where sleeping is allowed. */
	u8                       mc_pending[SV6160_MCST_ADDR_LIMIT][6];
	int                      mc_pending_count;
	bool                     mc_pending_valid;
	struct delayed_work      cmd_gate_work;
	struct delayed_work      fwpeek_work;
	/* Sub-command of the fw-priv request currently in flight.  The reply
	 * (event 28) carries no type field, so the decoder has to be told what
	 * was asked for.  Only the fwpeek worker issues these, one at a time
	 * with a sleep in between, so a plain field is enough. */
	u32                      fw_info_type;

	/* TX deferred work (mac_tx runs in softirq, SDIO needs process ctx) */
	struct sk_buff_head      tx_queue;
	struct work_struct       tx_work;

	/* TX completion tracking */
#define SV6160_TX_PENDING_MAX  64
	struct sk_buff          *tx_pending[SV6160_TX_PENDING_MAX];
	/* Frames 1..n-1 of a batched descriptor.  Frame 0 stays in
	 * tx_pending[] and remains the single ownership token that TX_DONE and
	 * the stall resync race for with cmpxchg; whoever claims it owns these
	 * too, so the batching needs no new locking. */
	struct sk_buff          *tx_batch[SV6160_NUM_TX_DESCS][SV6160_TX_BATCH_MAX - 1];
	u8                       tx_batch_n[SV6160_NUM_TX_DESCS];
	u32                      tx_pending_desc[SV6160_TX_PENDING_MAX]; /* desc_id owning each slot (verify on completion) */
	atomic_t                 tx_outstanding;

	/* Power management */
	bool                     is_suspended;
	unsigned long            last_activity;
	/* Power save.  There is no firmware command for it: the vendor's
	 * rpu_prog_ps_state() is a bare `return 0;` and its whole session SDIO
	 * trace contains no RPU_CMD_PS.  The entire mechanism is the PM bit in
	 * outgoing frames -- the AP then buffers for us and the chip can doze
	 * between DTIMs.  mac80211 drives the state through IEEE80211_CONF_PS
	 * once we advertise IEEE80211_HW_SUPPORTS_PS, and only ever enables it
	 * if userspace asks for it (`iw dev X set power_save on`). */
	bool                     ps_doze;
	u32                      ps_pm_frames;    /* frames sent with PM set */
	u32                      ps_transitions;  /* awake <-> doze changes */
	/* TX retry accounting.  The firmware reports a per-frame retry count in
	 * TX_DONE; aggregating it says whether slow uplink is airtime (retries)
	 * or the SDIO write path. */
	u32                      txs_retry_hist[8];
	u64                      txs_retry_sum;
	u64                      txs_retry_n;
	u32                      txs_tx_failed;   /* frm_status != SUCCESS */

	/* GPIO interrupt */
	int                      host_wake_irq;
	bool                     gpio_irq_pending;  /* GPIO fired, data ready */
	u32                      gpio_irq_count;    /* total GPIO IRQs received */

	/* debugfs */
	struct dentry           *debugfs_dir;

	/* Smart RECV_LEN polling — detect stale vs new data without GPIO */
	u16                      last_recv_len;     /* RECV_LEN of the last drained aggregate */
	/* After an RX_SERIAS batch the firmware re-presents the batch's FIRST
	 * sub-packet length on a later lone host-wake, with no data behind it.
	 * Measured twice: a 352B batch of (204,28,28,28) was followed ~690ms
	 * later by a wake advertising 204, and a 1024B batch of (408,28,28,28)
	 * by one advertising 408.  Reading the absent bytes times out and wedges
	 * the bus.  last_recv_len cannot catch this -- it holds the aggregate,
	 * not the sub-packet -- so remember the one length that actually gets
	 * re-presented. */

	bool                     recv_len_failed;   /* last CMD53 at this RECV_LEN timed out */

	/* SDIO bus wedge tracking — a -110 CMD53 read timeout (stale RECV_LEN)
	 * or a persistent -16/-EBUSY leaves the DW MMC controller with DAT0
	 * stuck; every later op returns -16.  The low-level I/O helpers set this
	 * so bring-up (and future runtime paths) can trigger the vendor-style
	 * mmc_hw_reset recovery (sv6160_sdio_fw_reboot) and retry. */
	bool                     sdio_wedged;
	/* Rolling window used to tell "one bad moment" from "restart_hw is not
	 * fixing this" -- see sv6160_trigger_recovery. */
	unsigned long            recover_window;
	u32                      recover_count;

	/* mac80211 state */
	struct ieee80211_vif    *vif;
	/* Copy of vif->addr, taken in .add_interface while the VIF is alive.
	 * VIF_CFG is also sent from paths that run during VIF teardown, where
	 * dereferencing sc->vif rebooted the board; and wiphy->perm_addr is NOT
	 * this address -- NetworkManager randomises the MAC per connection, so
	 * perm_addr differs from the address actually on the air on every run. */
	u8                      vif_addr[ETH_ALEN];
	/* BSSID the group key was filed under, kept because mac80211 clears
	 * bss_conf.bssid before deleting the keys on a disconnect. */
	u8                      key_bssid[ETH_ALEN];
	/* Connection-quality monitoring.
	 * mac80211's software CQM is driven purely by beacons from the
	 * associated AP (ieee80211_handle_beacon_sig).  This firmware delivers
	 * NO beacons once it enters its connected-STA regime -- measured: the
	 * last RXCH: BCN arrives during the pre-association scan and not one
	 * after it -- so count_beacon_signal stays 0, no threshold event is
	 * ever raised, and a supplicant never learns the link has weakened.
	 * That is why autonomous roaming never triggered while forced roams
	 * worked.  We run CQM ourselves off the RSSI of frames actually
	 * received from the AP.  The BSSID is snapshotted rather than read
	 * back through sc->vif, because the RX path must never dereference a
	 * VIF that may be tearing down (see vif_addr above). */
	u8                       cqm_bssid[ETH_ALEN];
	s32                      cqm_thold;      /* dBm; 0 = CQM not configured */
	u32                      cqm_hyst;       /* dB */
	int                      cqm_avg_q3;     /* EWMA of RSSI, 1/8 dBm units */
	bool                     cqm_avg_valid;
	int                      cqm_last_event; /* 0 none, -1 low, +1 high */
	u32                      cqm_events;     /* debug: events raised */
	u32                      cqm_samples;    /* debug: frames sampled */
	struct ieee80211_channel channels[SV6160_NUM_CHANNELS];
	struct ieee80211_rate    rates[12];
	struct ieee80211_supported_band band_2ghz;
	u32                      rx_filter;
	bool                     connecting;        /* AP picked, not yet associated */
	u8                       bcn_rcv_mode;      /* last RCV_* beacon mode sent (0xFF=unset) */
	u8                       cur_channel;       /* last channel programmed (for VIF op_channel) */
	struct ieee80211_scan_request *scan_request;
	bool                     scan_in_progress;
	bool                     operating;    /* a BSSID is programmed (connecting/associated) — hold the operating channel, don't sweep off it */
	bool                     assoc;        /* association completed (STA_CONN sent) */
	int                      scan_ch_idx;  /* current channel in sweep */
	struct delayed_work      scan_work;    /* channel-sweep scan worker */
	struct delayed_work      scan_timeout;
	struct delayed_work      scan_poll;    /* trigger_rx poll during RPU scan */

	/* TX-triggered RX polling (auth/assoc response pickup) */
	struct delayed_work      tx_rx_poll;
	unsigned long            last_tx_time;

	/* ROC state */
	bool                     roc_in_progress;
	struct ieee80211_channel *roc_chan;
	struct delayed_work       roc_timeout;

	/* Beacon state (AP/IBSS) */
	struct timer_list        bcn_timer;
	bool                     beacon_enabled;
	u16                      beacon_int;
};

/* SDIO I/O */
int  sv6160_sdio_writeb(struct sv6160_softc *sc, u8 addr, u8 val);
int  sv6160_sdio_readb(struct sv6160_softc *sc, u8 addr, u8 *val);
int  sv6160_sdio_write_data(struct sv6160_softc *sc, u32 addr,
			    void *buf, size_t len);
int  sv6160_sdio_write_tx(struct sv6160_softc *sc, void *desc, size_t desc_len,
			  u8 *bounce,
			  struct sk_buff **bodies, int n_bodies);
int  sv6160_sdio_read_data(struct sv6160_softc *sc, u32 addr,
			   void *buf, size_t len);

/* RPU Commands */
int  sv6160_rpu_send_cmd(struct sv6160_softc *sc, void *cmd, size_t len,
			 u32 id);
int  sv6160_rpu_reset(struct sv6160_softc *sc);
int  sv6160_rpu_fw_priv_init(struct sv6160_softc *sc);
int  sv6160_rpu_patch_feature(struct sv6160_softc *sc, u32 feature_val);
int  sv6160_rpu_fw_priv_nop(struct sv6160_softc *sc);
int  sv6160_rpu_phy_thresh(struct sv6160_softc *sc);
int  sv6160_rpu_tx_power(struct sv6160_softc *sc, u32 power_dbm);
int  sv6160_rpu_add_vif(struct sv6160_softc *sc, const u8 *mac_addr, int mode);
int  sv6160_rpu_remove_vif(struct sv6160_softc *sc);
int  sv6160_rpu_scan(struct sv6160_softc *sc,
		     struct ieee80211_scan_request *req);
int  sv6160_rpu_scan_abort(struct sv6160_softc *sc);
int  sv6160_rpu_channel(struct sv6160_softc *sc, u32 channel, u32 freq_band);
int  sv6160_rpu_vif_cfg(struct sv6160_softc *sc, const u8 *bssid,
			u32 changed, u8 connect_state, u32 aid, u8 op_channel);
int  sv6160_rpu_ba_session(struct sv6160_softc *sc, u32 op, u32 tid,
			   u32 ssn, const u8 *vif_addr, const u8 *peer_addr);
int  sv6160_rpu_roc(struct sv6160_softc *sc, u32 ctrl, u32 channel,
		    u32 duration, u32 type);

/* RPU Event Processing */
void sv6160_rpu_process_event(struct sv6160_softc *sc, struct sk_buff *skb);
void sv6160_rpu_rx_frame(struct sv6160_softc *sc, struct sk_buff *skb);
void sv6160_rpu_process_rx_batch(struct sv6160_softc *sc, struct sk_buff *skb);

/* Firmware & Core */
int  sv6160_boot_firmware(struct sv6160_softc *sc);
int  sv6160_sdio_fw_reboot(struct sv6160_softc *sc);
int  sv6160_core_init(struct sv6160_softc *sc);
void sv6160_core_exit(struct sv6160_softc *sc);
int  sv6160_get_sdio_blksize(void);

/* Data Path */
int  sv6160_hci_tx(struct sv6160_softc *sc, struct sk_buff *skb, bool is_cmd);
void sv6160_rx_worker(struct work_struct *work);
void sv6160_rx_drain(struct sv6160_softc *sc);

/* Queue Control */
void sv6160_stop_queues(struct sv6160_softc *sc);
void sv6160_start_queues(struct sv6160_softc *sc);

/* Last-resort wedge recovery: ask the driver core to re-create the dw_mmc host
 * that owns our card.  Takes the sdio_func, not the softc, because the wedge
 * that most needs it is the one where PROBE fails -16 and no softc exists. */
bool sv6160_rebind_sdio_host(struct sdio_func *func);

/* PM Support */
void sv6160_notify_pm(struct sv6160_softc *sc, int wakeup);

/* mac80211 ops */
extern const struct ieee80211_ops sv6160_ops;

#endif /* _SV6160_H_ */
