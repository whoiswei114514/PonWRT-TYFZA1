#!/usr/bin/env python3
"""Verify rtl_ax_ap SER L1 soft-reset handshake, PE reclaim, and halted H2C guard."""
from pathlib import Path
import re
import subprocess
import sys
import tempfile

root = Path(__file__).resolve().parents[1]
driver = root / 'port/overlay/target/linux/rtl9617c/files-6.18/drivers/net/wireless/realtek/rtl_ax_ap'


def extract_function(source, name):
    match = re.search(
        r'^(?:static\s+)?(?:inline\s+)?(?:int|void|bool|u32|irqreturn_t)\s+' + re.escape(name) + r'\s*\(',
        source,
        re.M,
    )
    if not match:
        raise ValueError(f'function not found: {name}')
    start = match.start()
    pos = source.index('{', start) + 1
    depth = 1
    while depth:
        depth += (source[pos] == '{') - (source[pos] == '}')
        pos += 1
    return source[start:pos] + '\n'


rx_src = (driver / 'rx.c').read_text(encoding='utf-8')
tx_src = (driver / 'tx.c').read_text(encoding='utf-8')
pci_src = (driver / 'pci.c').read_text(encoding='utf-8')
mon_src = (driver / 'monitor.h').read_text(encoding='utf-8')
ser_hdr = (driver / 'ser.h').read_text(encoding='utf-8')

common = r'''
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int32_t s32;
typedef uint32_t __le32;
typedef uint32_t dma_addr_t;
typedef int irqreturn_t;
typedef struct { int v; } atomic_t;

#ifndef ESHUTDOWN
#define ESHUTDOWN 108
#endif
#ifndef EHOSTDOWN
#define EHOSTDOWN 112
#endif
#ifndef EREMOTEIO
#define EREMOTEIO 121
#endif
#define BIT(n) (1U << (n))
#define GENMASK(h, l) ((~0U << (l)) & (~0U >> (31 - (h))))
#define RTL_AX_BIT(n) BIT(n)
#define RTL_AX_TX_STOP_MASK (GENMASK(11, 8) | BIT(16) | BIT(17))
#define RTL_AX_HAXI_CONFIG 0x1000
#define RTL_AX_HAXI_STOP2 0x11c0
#define RTL_AX_H2C_ENTRIES 256
#define RTL_AX_H2C_CLASS_BUFFERS 9
#define RTL_AX_H2C_BUFFER_BYTES 2048
#define RTL_AX_H2C_CLASSES 3
#define RTL_AX_RX_ENTRIES 256
#define RTL_AX_RX_BUFFERS (RTL_AX_RX_ENTRIES * 2 + 2)
#define RTL_AX_RX_WORK_STATUS 0xf000
#define RTL_AX_RX_WORK_IDS 0x1a000
#define RTL_AX_RX_IDLE_IDS 0x1a400
#define RTL_AX_RX_NI_TAIL 0x17810
#define RTL_AX_RX_REORDER_SEARCH 0x17820
#define RTL_AX_RX_WORK_WRITE 174
#define RTL_AX_RX_WORK_PROCESS 175
#define RTL_AX_RX_WORK_READ 176
#define RTL_AX_RX_IDLE_COUNT 177
#define RTL_AX_RX_ARM_BARRIER 180
#define RTL_AX_RX_WORK_OLD BIT(31)
#define RTL_AX_RXQ_BUFFER_BYTES 12288
#define RTL_AX_TX_ENTRIES 512
#define RTL_AX_TX_RINGS 6
#define RTL_AX_NI_REQUESTS 2048
#define RTL_AX_NI_OWNER_SLOTS (RTL_AX_NI_REQUESTS + 1)
#define RTL_AX_NI_OWNERS 0x20000
#define RTL_AX_TX_NI_AC_PENDING 0x3e000
#define PE_PROBE_MAILBOX 0x2000
#define RTL_AX_IRQ_INDICATION (BIT(29) | BIT(24))
#define IRQ_NONE 0
#define IRQ_HANDLED 1
#define DMA_BIDIRECTIONAL 0
#define DMA_FROM_DEVICE 2
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x, v) ((x) = (v))
#define lower_32_bits(v) ((u32)(v))
#define dma_wmb() ((void)0)
#define dma_sync_single_for_cpu(d, a, s, dir) ((void)(d),(void)(a),(void)(s),(void)(dir))
#define dma_sync_single_for_device(d, a, s, dir) ((void)(d),(void)(a),(void)(s),(void)(dir))
#define spin_lock_irqsave(l, f) do { (void)(l); (f) = 0; } while (0)
#define spin_unlock_irqrestore(l, f) do { (void)(l); (void)(f); } while (0)
#define mutex_lock(m) do { (*(m))++; } while (0)
#define mutex_unlock(m) do { (*(m))--; } while (0)
#define atomic_set(a, val) ((a)->v = (val))
#define container_of(p, t, m) ((t *)((char *)(p) - offsetof(t, m)))
#define dev_warn(...) ((void)0)
#define dev_err(...) ((void)0)
#define dev_info(...) ((void)0)

struct device { int unused; };
struct pci_dev { struct device dev; };
struct wiphy { int unused; };
struct wiphy_work { int unused; };
struct work_struct { int unused; };
struct delayed_work { struct work_struct work; };
struct ieee80211_bss_conf { int unused; };
struct ieee80211_vif { struct ieee80211_bss_conf bss_conf; };
struct ieee80211_hw { struct wiphy *wiphy; };

struct rtl_ax_io {
	void *ctx;
	u32 (*read32)(void *ctx, unsigned int reg);
	void (*write32)(void *ctx, unsigned int reg, u32 val);
	int (*poll32)(void *ctx, unsigned int reg, u32 mask, u32 expected,
		      unsigned int delay_us, unsigned int timeout_us, u32 *last);
};

typedef void (*rtl_ax_halt_handler)(void *ctx, u32 halt_error);

struct rtl_ax_rx_buffer { u8 *data; dma_addr_t dma; };
struct rtl_ax_rx_queue {
	struct rtl_ax_rx_buffer *payloads;
	unsigned int buffer_bytes;
};
struct rtl_ax_rx {
	struct pci_dev *pdev;
	struct { u8 *memory; } pe;
	struct device *pe_device;
	struct rtl_ax_rx_queue queues[2];
	const struct rtl_ax_io *io;
	struct delayed_work work;
	unsigned int irq_lock;
	bool running, rpq_owned;
	u32 irq_mask, halt_error;
	unsigned int interrupts;
	struct { unsigned int unavailable; } queues_stat[2];
	rtl_ax_halt_handler halt_handler;
	void *halt_ctx;
};

struct rtl_ax_tx_ser_state {
	bool pe_was_active;
	unsigned int reclaimed_arm;
	unsigned int reclaimed_ni;
};

struct rtl_ax_tx {
	struct device *dma_device;
	struct { u8 *memory; } pe;
	struct { bool active; u8 *regs; unsigned int cpu, eq; } ni;
	unsigned int ni_rpq_producer;
};

struct rtl_ax_ap {
	struct pci_dev *pdev;
	struct rtl_ax_io io;
	struct rtl_ax_rx *rx;
	struct rtl_ax_tx *tx;
	struct ieee80211_hw *hw;
	struct ieee80211_vif *ap_vif;
	struct wiphy_work ser_work;
	atomic_t ser_active;
	u64 ser_l1_attempts, ser_l1_recovered, ser_l1_failed;
	int ser_last_result;
	int command_mutex, command_lock;
	int command_done;
	unsigned char *h2c_ring, *h2c_packet;
	dma_addr_t h2c_ring_dma;
	unsigned int h2c_producer, h2c_available[RTL_AX_H2C_CLASSES];
	unsigned char command_sequence, pending_sequence, pending_category, pending_class, pending_function;
	unsigned char command_result;
	bool command_pending, command_received, pending_done;
	bool monitor_started, beacon_enabled, ap_started;
	int tx_batch_timer, tx_batch_dispatch, tx_tasklet;
	atomic_t txq_schedule;
	u64 tx_tail_deadline;
	struct { bool in_cac, detected; int error; } dfs;
};

static u32 get_unaligned_le32(const void *p) { u32 v; memcpy(&v, p, 4); return v; }
static void put_unaligned_le32(u32 v, void *p) { memcpy(p, &v, 4); }
static void *system_wq;

static u32 hw_regs[0x10000 / 4];
static char trace[64][32];
static unsigned int trace_n;
static void trace_step(const char *s) {
	assert(trace_n < 64);
	strncpy(trace[trace_n++], s, 31);
}

/* Mock WCPU SER responder state */
static int mock_m3_mode; /* 0=ok(0x1001), 1=timeout, 2=promote_l2(0x1010) */
static int mock_m5_mode; /* 0=ok(0x1002), 1=timeout */
static u32 last_halt_h2c;
static unsigned int h2c_publish_calls, beacon_restore_calls, imr_rearm_calls;
static int beacon_restore_ret;
static unsigned int eq_pushed_bids[64], eq_pushed_count;
static u8 fake_ni_nodes[16][64];
static u32 fake_ni_phys_base = 0x10000000U;

static void *phys_to_virt(u32 addr) {
	unsigned int idx = (addr - fake_ni_phys_base) / 64;
	assert(idx < 16);
	return fake_ni_nodes[idx];
}
static void __attribute__((unused)) reinit_completion(int *c) { (void)c; }
static unsigned long __attribute__((unused)) msecs_to_jiffies(unsigned int ms) { return ms; }
static unsigned long __attribute__((unused)) wait_for_completion_timeout(int *c, unsigned long t) { (void)c; return t; }
static void __attribute__((unused)) rtl_ax_rx_pe_wake(struct rtl_ax_rx *rx) { (void)rx; }
static void __attribute__((unused)) rtl_ax_rx_log_stall(struct rtl_ax_rx *rx) { (void)rx; }
static u32 __attribute__((unused)) readl(const void *p) { return get_unaligned_le32(p); }
static void writel(u32 v, void *p) {
	static u8 *expected_push_base;
	(void)expected_push_base;
	eq_pushed_bids[eq_pushed_count++] = v;
	(void)p;
}
#define readl_poll_timeout(addr, val, cond, delay, timeout) ({ \
	(void)(addr); (void)(delay); (void)(timeout); val = BIT(31); (cond) ? 0 : -ETIMEDOUT; })

static u32 mock_read32(void *ctx, unsigned int reg) {
	(void)ctx;
	return hw_regs[reg / 4];
}
static void mock_write32(void *ctx, unsigned int reg, u32 val) {
	(void)ctx;
	if (reg == 0x01a4) {
		hw_regs[reg / 4] &= ~val;
		return;
	}
	hw_regs[reg / 4] = val;
	if (reg == 0x0168)
		last_halt_h2c = val;
	if (reg == 0x0160 && (val & BIT(0))) {
		hw_regs[0x0160 / 4] = 0; /* WCPU consumes trigger */
		if (last_halt_h2c == 0x00000001U) {
			trace_step("M2");
			if (mock_m3_mode == 0) {
				hw_regs[0x016c / 4] = 0x00001001U;
				hw_regs[0x0164 / 4] = 1;
			} else if (mock_m3_mode == 2) {
				hw_regs[0x016c / 4] = 0x00001010U;
				hw_regs[0x0164 / 4] = 1;
			}
		} else if (last_halt_h2c == 0x00000002U) {
			trace_step("M4");
			if (mock_m5_mode == 0) {
				hw_regs[0x016c / 4] = 0x00001002U;
				hw_regs[0x0164 / 4] = 1;
			}
		}
	}
}
static int mock_poll32(void *ctx, unsigned int reg, u32 mask, u32 expected,
		       unsigned int delay_us, unsigned int timeout_us, u32 *last) {
	(void)ctx; (void)delay_us; (void)timeout_us;
	*last = hw_regs[reg / 4];
	if ((*last & mask) == expected) {
		if (reg == 0x0164 && expected == BIT(0)) {
			if (hw_regs[0x016c / 4] == 0x00001001U) trace_step("M3");
			else if (hw_regs[0x016c / 4] == 0x00001002U) trace_step("M5");
			else if (hw_regs[0x016c / 4] == 0x00001010U) trace_step("M3_L2");
		}
		return 0;
	}
	return -ETIMEDOUT;
}

static void rtl_ax_update32(const struct rtl_ax_io *io, unsigned int reg, u32 clear, u32 set) {
	io->write32(io->ctx, reg, (io->read32(io->ctx, reg) & ~clear) | set);
}
static void rtl_ax_mac_trx_registers(const struct rtl_ax_io *io) {
	imr_rearm_calls++;
	io->write32(io->ctx, 0x8520, 0xffffffffU);
	io->write32(io->ctx, 0xc160, 0xffffffffU);
	io->write32(io->ctx, 0x9414, 0x0020001eU);
	trace_step("IMR_REARM");
}
static void mod_delayed_work(void *wq, struct delayed_work *w, unsigned int d) {
	(void)wq; (void)w; (void)d;
}
static void hrtimer_cancel(int *t) { (void)t; }
static void cancel_work_sync(int *w) { (void)w; }
static void tasklet_kill(int *t) { (void)t; }
static void rtl_ax_tx_ser_stop(struct rtl_ax_tx *tx) { (void)tx; trace_step("TX_STOP"); }
static void rtl_ax_rx_close(struct rtl_ax_rx *rx) { rx->running = false; trace_step("RX_CLOSE"); }
static int rtl_ax_tx_ser_quiesce(struct rtl_ax_tx *tx, struct ieee80211_hw *hw,
				 struct rtl_ax_tx_ser_state *st) {
	(void)tx; (void)hw;
	st->pe_was_active = true; st->reclaimed_arm = 4; st->reclaimed_ni = 7;
	trace_step("TX_QUIESCE");
	return 0;
}
static void rtl_ax_rx_ser_quiesce(struct rtl_ax_rx *rx);
static void rtl_ax_hci_pause(const struct rtl_ax_io *io) { (void)io; trace_step("HCI_PAUSE"); }
static int rtl_ax_tx_ser_reset_rings(struct rtl_ax_tx *tx) { (void)tx; trace_step("TX_RESET"); return 0; }
static int rtl_ax_h2c_ring_configure(const struct rtl_ax_io *io, u32 dma) {
	(void)io; (void)dma; trace_step("H2C_RESET"); return 0;
}
static int rtl_ax_rx_ser_reset(struct rtl_ax_rx *rx) { (void)rx; trace_step("RX_RESET"); return 0; }
static void pci_set_master(struct pci_dev *p) { (void)p; }
static void rtl_ax_h2c_start(const struct rtl_ax_io *io) { (void)io; trace_step("H2C_START"); }
static int rtl_ax_tx_ser_resume(struct rtl_ax_tx *tx, const struct rtl_ax_tx_ser_state *st) {
	(void)tx; assert(st->pe_was_active); trace_step("TX_RESUME"); return 0;
}
static void rtl_ax_rx_open(struct rtl_ax_rx *rx) { rx->running = true; trace_step("RX_OPEN"); }
static void rtl_ax_tx_open(struct rtl_ax_tx *tx) { (void)tx; trace_step("TX_OPEN"); }
static int rtl_ax_ap_template(struct ieee80211_hw *hw, struct ieee80211_vif *vif,
			      struct ieee80211_bss_conf *conf) {
	(void)hw; (void)vif; (void)conf;
	beacon_restore_calls++;
	trace_step("BEACON_RESTORE");
	return beacon_restore_ret;
}
static void ni_ps_retire(struct rtl_ax_tx *tx) { (void)tx; }
static int rtl_ax_command_packet(u8 *out, size_t cap, const void *data, unsigned int bytes,
				 unsigned int cat, unsigned int cls, unsigned int fn,
				 unsigned char seq, int rx_ack, int done_ack) {
	(void)out; (void)cap; (void)data; (void)bytes; (void)cat; (void)cls;
	(void)fn; (void)seq; (void)rx_ack; (void)done_ack;
	return 24;
}
static int rtl_ax_h2c_publish(struct rtl_ax_ap *radio, unsigned int cls, unsigned int len) {
	(void)radio; (void)cls; (void)len;
	h2c_publish_calls++;
	return 0;
}

static u32 scheduled_halt;
static unsigned int scheduled_count;
static void test_halt_cb(void *ctx, u32 halt_error) {
	(void)ctx;
	scheduled_halt = halt_error;
	scheduled_count++;
}
'''

# Strip #include "mac-runtime.h" from ser.h since mock provides rtl_ax_mac_trx_registers.
ser_body = ser_hdr.replace('#include "mac-runtime.h"', '')

# Adapt rx_status queues field name mismatch only in extracted rtl_ax_rx_interrupt?
# Instead, name struct member `queues` directly in common!
common = common.replace('queues_stat[2];', 'dummy[2];')
rx_interrupt = extract_function(rx_src, 'rtl_ax_rx_interrupt').replace('rx->queues[0].unavailable', 'rx->dummy[0].unavailable').replace('rx->queues[1].unavailable', 'rx->dummy[1].unavailable')

code = (
    common
    + ser_body
    + extract_function(rx_src, 'rtl_ax_rx_halt_error')
    + extract_function(rx_src, 'rtl_ax_rx_set_halt')
    + extract_function(rx_src, 'rtl_ax_rx_clear_halt')
    + extract_function(rx_src, 'rtl_ax_rx_idle_put')
    + extract_function(rx_src, 'rtl_ax_rx_tail_recycle')
    + extract_function(rx_src, 'rtl_ax_rx_ser_quiesce')
    + rx_interrupt
    + extract_function(tx_src, 'rtl_ax_tx_ser_reclaim_ni_owners')
    + extract_function(pci_src, 'rtl_ax_command_flags')
    + extract_function(mon_src, 'rtl_ax_ser_work')
    + r'''
static void test_irq_m1_and_non_l1(void) {
	struct pci_dev pdev = {};
	struct rtl_ax_rx rx = {
		.pdev = &pdev, .running = true,
		.halt_handler = test_halt_cb, .halt_ctx = &rx,
	};
	struct rtl_ax_io io = { .ctx = &rx, .read32 = mock_read32, .write32 = mock_write32, .poll32 = mock_poll32 };
	rx.io = &io;
	memset(hw_regs, 0, sizeof(hw_regs));
	scheduled_count = 0; scheduled_halt = 0;
	hw_regs[0x30b4 / 4] = BIT(24);
	hw_regs[0x01a4 / 4] = BIT(21);
	hw_regs[0x016c / 4] = 0x00001000U;
	hw_regs[0x0164 / 4] = 1;
	hw_regs[0x01a0 / 4] = BIT(21);
	assert(rtl_ax_rx_interrupt(28, &rx) == IRQ_HANDLED);
	assert(rx.halt_error == 0x00001000U);
	assert(hw_regs[0x0164 / 4] == 0);
	assert(hw_regs[0x01a0 / 4] == 0);
	assert(hw_regs[0x01a4 / 4] == 0);
	assert(scheduled_count == 1 && scheduled_halt == 0x00001000U);

	/* Non-L1 halt records error without clearing 0x0164 */
	hw_regs[0x30b4 / 4] = BIT(24);
	hw_regs[0x01a4 / 4] = BIT(21);
	hw_regs[0x016c / 4] = 0x00002000U;
	hw_regs[0x0164 / 4] = 1;
	hw_regs[0x01a0 / 4] = BIT(21);
	assert(rtl_ax_rx_interrupt(28, &rx) == IRQ_HANDLED);
	assert(rx.halt_error == 0x00002000U);
	assert(hw_regs[0x0164 / 4] == 1);
	assert(hw_regs[0x01a0 / 4] == BIT(21));
	puts("PASS: M1 IRQ ack/mask and non-L1 preservation");
}

static void test_ser_l1_happy_and_failures(void) {
	static u8 rx_pe_mem[0x20000];
	static u8 h2c_ring[RTL_AX_H2C_ENTRIES * 8];
	static u8 h2c_pkt[RTL_AX_H2C_CLASSES * RTL_AX_H2C_CLASS_BUFFERS * RTL_AX_H2C_BUFFER_BYTES];
	struct pci_dev pdev = {};
	struct device dev = {};
	struct wiphy wiphy = {};
	struct ieee80211_hw hw = { .wiphy = &wiphy };
	struct ieee80211_vif vif = {};
	struct rtl_ax_rx rx = { .pdev = &pdev, .pe = { rx_pe_mem }, .pe_device = &dev, .running = true, .halt_error = 0x00001000U };
	struct rtl_ax_tx tx = {};
	struct rtl_ax_ap radio = {
		.pdev = &pdev, .rx = &rx, .tx = &tx, .hw = &hw, .ap_vif = &vif,
		.h2c_ring = h2c_ring, .h2c_packet = h2c_pkt,
		.monitor_started = true, .beacon_enabled = true, .ap_started = true,
		.ser_active = { 1 },
	};
	struct rtl_ax_io io = { .ctx = &radio, .read32 = mock_read32, .write32 = mock_write32, .poll32 = mock_poll32 };
	rx.io = &io; radio.io = io;

	/* Happy path: M2->M3->reset->M4->M5->IMR->open->beacon */
	memset(hw_regs, 0, sizeof(hw_regs));
	memset(trace, 0, sizeof(trace));
	trace_n = 0; imr_rearm_calls = 0; beacon_restore_calls = 0; beacon_restore_ret = 0;
	mock_m3_mode = 0; mock_m5_mode = 0;
	hw_regs[0x016c / 4] = 0x00001000U;
	rtl_ax_ser_work(&wiphy, &radio.ser_work);
	assert(radio.ser_l1_attempts == 1 && radio.ser_l1_recovered == 1 && radio.ser_l1_failed == 0);
	assert(radio.ser_last_result == 0 && radio.ser_active.v == 0 && rx.halt_error == 0);
	assert(imr_rearm_calls == 1 && hw_regs[0x8520 / 4] == 0xffffffffU && hw_regs[0xc160 / 4] == 0xffffffffU);
	assert(hw_regs[0x9414 / 4] == 0x0020001eU);
	assert(beacon_restore_calls == 1 && radio.beacon_enabled && (hw_regs[0xc400 / 4] & BIT(12)));
	assert(rx.running && radio.command_mutex == 0);
	const char *expected[] = {
		"TX_STOP", "RX_CLOSE", "TX_QUIESCE", "HCI_PAUSE",
		"M2", "M3", "TX_RESET", "H2C_RESET", "RX_RESET", "H2C_START",
		"M4", "M5", "IMR_REARM", "TX_RESUME", "RX_OPEN", "TX_OPEN", "BEACON_RESTORE"
	};
	assert(trace_n == sizeof(expected) / sizeof(expected[0]));
	for (unsigned int i = 0; i < trace_n; i++)
		assert(strcmp(trace[i], expected[i]) == 0);

	/* M3 PROMOTE_TO_L2 */
	memset(hw_regs, 0, sizeof(hw_regs));
	rx.halt_error = 0x00001000U; rx.running = true; radio.ser_active.v = 1;
	mock_m3_mode = 2; mock_m5_mode = 0; trace_n = 0; beacon_restore_calls = 0;
	rtl_ax_ser_work(&wiphy, &radio.ser_work);
	assert(radio.ser_l1_failed == 1 && radio.ser_last_result == -ESHUTDOWN);
	assert(rx.halt_error == 0x00001010U && !rx.running && !radio.beacon_enabled);
	assert(beacon_restore_calls == 0 && radio.ser_active.v == 0 && radio.command_mutex == 0);

	/* M3 timeout */
	memset(hw_regs, 0, sizeof(hw_regs));
	rx.halt_error = 0x00001000U; rx.running = true; radio.ser_active.v = 1;
	mock_m3_mode = 1; mock_m5_mode = 0; beacon_restore_calls = 0;
	rtl_ax_ser_work(&wiphy, &radio.ser_work);
	assert(radio.ser_l1_failed == 2 && radio.ser_last_result == -ETIMEDOUT);
	assert(rx.halt_error == 0x00001000U && !rx.running && radio.ser_active.v == 0 && radio.command_mutex == 0);

	/* M5 timeout */
	memset(hw_regs, 0, sizeof(hw_regs));
	rx.halt_error = 0x00001000U; rx.running = true; radio.ser_active.v = 1;
	mock_m3_mode = 0; mock_m5_mode = 1; beacon_restore_calls = 0;
	rtl_ax_ser_work(&wiphy, &radio.ser_work);
	assert(radio.ser_l1_failed == 3 && radio.ser_last_result == -ETIMEDOUT);
	assert(rx.halt_error == 0x00001000U && !rx.running && radio.ser_active.v == 0 && radio.command_mutex == 0);
	puts("PASS: SER L1 happy path order, PROMOTE_TO_L2, M3 timeout, M5 timeout");
}

static void test_rx_ser_quiesce_conservation(void) {
	static u8 pe_mem[0x20000];
	static u8 bufs[RTL_AX_RX_BUFFERS][16];
	static struct rtl_ax_rx_buffer payloads[RTL_AX_RX_BUFFERS];
	struct device dev = {};
	struct rtl_ax_rx rx = { .pe = { pe_mem }, .pe_device = &dev, .rpq_owned = true };
	rx.queues[0].payloads = payloads;
	for (unsigned int i = 0; i < RTL_AX_RX_BUFFERS; i++)
		payloads[i].data = bufs[i];
	u8 *mb = pe_mem + 0x2000;
	/* ni_read = 10; slot 0: ARM_DONE (idle), slot 1: NI_PENDING seq=5 (stale->idle),
	 * slot 2: NI_PENDING seq=9 (within 2 -> tail), slot 3: unprocessed (idle) */
	put_unaligned_le32(10, mb + 364);
	put_unaligned_le32(0, mb + RTL_AX_RX_WORK_READ * 4);
	put_unaligned_le32(4, mb + RTL_AX_RX_WORK_WRITE * 4);
	put_unaligned_le32(2, mb + RTL_AX_RX_WORK_PROCESS * 4);
	put_unaligned_le32(0, mb + RTL_AX_RX_IDLE_COUNT * 4);
	put_unaligned_le32(1, mb + RTL_AX_RX_ARM_BARRIER * 4);
	put_unaligned_le32(3, mb + 376);
	put_unaligned_le32(1, mb + 380);
	for (unsigned int s = 0; s < 4; s++)
		put_unaligned_le32(100 + s, pe_mem + RTL_AX_RX_WORK_IDS + s * 4);
	put_unaligned_le32(BIT(30), pe_mem + RTL_AX_RX_WORK_STATUS + 0);
	put_unaligned_le32(BIT(31) | 5, pe_mem + RTL_AX_RX_WORK_STATUS + 4);
	put_unaligned_le32(BIT(31) | 9, pe_mem + RTL_AX_RX_WORK_STATUS + 8);
	put_unaligned_le32(0, pe_mem + RTL_AX_RX_WORK_STATUS + 12);

	/* Directly invoke the real RX quiesce function from rx.c!
	 * Re-declare alias to avoid colliding with stub prototype used by ser_work. */
	assert(get_unaligned_le32(mb + RTL_AX_RX_IDLE_COUNT * 4) == 0);
	rtl_ax_rx_ser_quiesce(&rx);
	assert(get_unaligned_le32(mb + RTL_AX_RX_IDLE_COUNT * 4) == 3);
	assert(get_unaligned_le32(pe_mem + RTL_AX_RX_NI_TAIL) == 102 + 1);
	assert(get_unaligned_le32(pe_mem + RTL_AX_RX_NI_TAIL + 4) == 9);
	assert(get_unaligned_le32(mb + RTL_AX_RX_WORK_WRITE * 4) == 0);
	assert(get_unaligned_le32(mb + RTL_AX_RX_WORK_PROCESS * 4) == 0);
	assert(get_unaligned_le32(mb + RTL_AX_RX_WORK_READ * 4) == 0);
	assert(get_unaligned_le32(mb + 376) == 0 && get_unaligned_le32(mb + 380) == 0);
	assert(get_unaligned_le32(mb + RTL_AX_RX_ARM_BARRIER * 4) == 0);
	for (unsigned int s = 0; s < 4; s++)
		assert(get_unaligned_le32(pe_mem + RTL_AX_RX_WORK_STATUS + s * 4) == 0);
	puts("PASS: PE0 RX work ring quiesce conservation");
}

static void test_ni_owner_reclaim(void) {
	static u8 tx_pe_mem[0x60000];
	static u8 ni_regs[0x8000];
	struct device dev = {};
	struct rtl_ax_tx tx = {
		.dma_device = &dev, .pe = { tx_pe_mem },
		.ni = { .active = true, .regs = ni_regs, .cpu = 3, .eq = 6 },
		.ni_rpq_producer = 42,
	};
	/* Seed a 2-BID chain in owner 0, a 1-BID chain in discard slot (2048),
	 * and queued unsent counts in 0x13000. */
	put_unaligned_le32(fake_ni_phys_base + 64, fake_ni_nodes[0]);
	put_unaligned_le32(0, fake_ni_nodes[1]);
	put_unaligned_le32(0, fake_ni_nodes[2]);
	put_unaligned_le32(fake_ni_phys_base + 0, tx_pe_mem + RTL_AX_NI_OWNERS + 0);
	put_unaligned_le32(0x1234, tx_pe_mem + RTL_AX_NI_OWNERS + 4);
	put_unaligned_le32(fake_ni_phys_base + 128, tx_pe_mem + RTL_AX_NI_OWNERS + RTL_AX_NI_REQUESTS * 8);
	put_unaligned_le32(BIT(31), tx_pe_mem + RTL_AX_NI_OWNERS + RTL_AX_NI_REQUESTS * 8 + 4);
	put_unaligned_le32(10, tx_pe_mem + PE_PROBE_MAILBOX + 116);
	put_unaligned_le32(3, tx_pe_mem + PE_PROBE_MAILBOX + 120);
	put_unaligned_le32(7, tx_pe_mem + PE_PROBE_MAILBOX + 180);
	put_unaligned_le32(5, tx_pe_mem + PE_PROBE_MAILBOX + 184);
	put_unaligned_le32(2049, tx_pe_mem + PE_PROBE_MAILBOX + 188);
	put_unaligned_le32(4, tx_pe_mem + RTL_AX_TX_NI_AC_PENDING + 16);
	put_unaligned_le32(9, tx_pe_mem + 0x13000 + 32);
	put_unaligned_le32(99, tx_pe_mem + 0x18000 + 32);
	eq_pushed_count = 0;

	unsigned int recycled = 0;
	assert(rtl_ax_tx_ser_reclaim_ni_owners(&tx, &recycled) == 0);
	assert(recycled == 3 && eq_pushed_count == 3);
	assert(eq_pushed_bids[0] == ((fake_ni_phys_base + 0) | 6));
	assert(eq_pushed_bids[1] == ((fake_ni_phys_base + 64) | 6));
	assert(eq_pushed_bids[2] == ((fake_ni_phys_base + 128) | 6));
	assert(get_unaligned_le32(tx_pe_mem + PE_PROBE_MAILBOX + 116) == 13);
	assert(get_unaligned_le32(tx_pe_mem + PE_PROBE_MAILBOX + 120) == 0);
	assert(get_unaligned_le32(tx_pe_mem + PE_PROBE_MAILBOX + 180) == 0);
	assert(get_unaligned_le32(tx_pe_mem + PE_PROBE_MAILBOX + 184) == 0);
	assert(get_unaligned_le32(tx_pe_mem + PE_PROBE_MAILBOX + 188) == 0);
	assert(tx.ni_rpq_producer == 0);
	assert(get_unaligned_le32(tx_pe_mem + RTL_AX_TX_NI_AC_PENDING + 16) == 0);
	assert(get_unaligned_le32(tx_pe_mem + 0x18000 + 32) == 9);
	puts("PASS: PE1 NI owner BID-chain reclaim");
}

static void test_halted_h2c_short_circuit(void) {
	static u8 h2c_pkt[RTL_AX_H2C_CLASSES * RTL_AX_H2C_CLASS_BUFFERS * RTL_AX_H2C_BUFFER_BYTES];
	struct rtl_ax_rx rx = { .halt_error = 0x00001000U };
	struct rtl_ax_ap radio = { .rx = &rx, .h2c_packet = h2c_pkt };
	h2c_publish_calls = 0;
	assert(rtl_ax_command_flags(&radio, 0, 1, 5, 16, NULL, 0, false, false) == -EHOSTDOWN);
	assert(h2c_publish_calls == 0 && radio.command_mutex == 0);
	rx.halt_error = 0;
	assert(rtl_ax_command_flags(&radio, 0, 1, 5, 16, NULL, 0, false, false) == 0);
	assert(h2c_publish_calls == 1 && radio.command_mutex == 0);
	puts("PASS: halted-WCPU H2C short-circuit");
}

int main(void) {
	test_irq_m1_and_non_l1();
	test_ser_l1_happy_and_failures();
	test_rx_ser_quiesce_conservation();
	test_ni_owner_reclaim();
	test_halted_h2c_short_circuit();
	puts("ALL SER L1 TESTS PASSED");
	return 0;
}
'''
)

# Check if we need -Wno-unused-parameter and sanitize only on non-Windows.
cflags = ['cc', '-std=gnu11', '-O1', '-Wall', '-Wextra', '-Werror', '-Wno-unused-parameter', '-Wno-unused-variable', '-Wno-unused-but-set-variable']
if sys.platform != 'win32':
    cflags += ['-fsanitize=address,undefined']

with tempfile.TemporaryDirectory(prefix='rtl-ax-ser-l1-') as tmp:
    src_path = Path(tmp) / 'test.c'
    bin_path = Path(tmp) / ('test.exe' if sys.platform == 'win32' else 'test')
    src_path.write_text(code, encoding='utf-8')
    subprocess.run(cflags + [str(src_path), '-o', str(bin_path)], check=True)
    subprocess.run([str(bin_path)], check=True, timeout=10)
