/* SPDX-License-Identifier: GPL-2.0-only */
/* RTL8852C/RTL8192XB SER Level-1 (L1) DMAC soft-reset handshake.
 * Register layout and H2C/C2H state codes match mainline Linux rtw89/ser.c. */
#ifndef RTL_AX_AP_SER_H
#define RTL_AX_AP_SER_H
#include "mac-runtime.h"

#define RTL_AX_HALT_H2C_CTRL			0x0160
#define RTL_AX_HALT_H2C_TRIGGER			RTL_AX_BIT(0)
#define RTL_AX_HALT_C2H_CTRL			0x0164
#define RTL_AX_HALT_C2H_VALID			RTL_AX_BIT(0)
#define RTL_AX_HALT_H2C				0x0168
#define RTL_AX_HALT_C2H				0x016c
#define RTL_AX_HIMR0				0x01a0
#define RTL_AX_HISR0				0x01a4
#define RTL_AX_HALT_C2H_INT			RTL_AX_BIT(21)

/* WCPU -> Host (R_AX_HALT_C2H / 0x016c) */
#define RTL_AX_ERR_L1_ERR_DMAC			0x00001000U	/* M1 */
#define RTL_AX_ERR_L1_RESET_DISABLE_DMAC_DONE	0x00001001U	/* M3 */
#define RTL_AX_ERR_L1_RESET_RECOVERY_DONE	0x00001002U	/* M5 */
#define RTL_AX_ERR_L1_PROMOTE_TO_L2		0x00001010U

/* Host -> WCPU (R_AX_HALT_H2C / 0x0168) */
#define RTL_AX_ERR_L1_DISABLE_EN		0x00000001U	/* M2 */
#define RTL_AX_ERR_L1_RCVY_EN			0x00000002U	/* M4 */

#define RTL_AX_SER_WAIT_TIMEOUT_US		1000000U

static inline bool rtl_ax_ser_is_l1_dmac(unsigned int halt_error)
{
	return halt_error == RTL_AX_ERR_L1_ERR_DMAC;
}

static inline int rtl_ax_ser_send_h2c(const struct rtl_ax_io *io,
				      unsigned int code)
{
	unsigned int last;
	int ret;

	ret = io->poll32(io->ctx, RTL_AX_HALT_H2C_CTRL, RTL_AX_HALT_H2C_TRIGGER,
			 0, 50, RTL_AX_SER_WAIT_TIMEOUT_US, &last);
	if (ret)
		return ret;
	io->write32(io->ctx, RTL_AX_HALT_H2C, code);
	io->write32(io->ctx, RTL_AX_HALT_H2C_CTRL, RTL_AX_HALT_H2C_TRIGGER);
	return 0;
}

static inline int rtl_ax_ser_wait_c2h(const struct rtl_ax_io *io,
				      unsigned int expected,
				      unsigned int *observed,
				      unsigned int timeout_us)
{
	unsigned int last, code;
	int ret;

	ret = io->poll32(io->ctx, RTL_AX_HALT_C2H_CTRL, RTL_AX_HALT_C2H_VALID,
			 RTL_AX_HALT_C2H_VALID, 200, timeout_us, &last);
	if (ret)
		return ret;
	code = io->read32(io->ctx, RTL_AX_HALT_C2H);
	if (observed)
		*observed = code;
	io->write32(io->ctx, RTL_AX_HALT_C2H_CTRL, 0);
	io->write32(io->ctx, RTL_AX_HISR0, RTL_AX_HALT_C2H_INT);
	if (code == expected)
		return 0;
	if (code == RTL_AX_ERR_L1_PROMOTE_TO_L2)
		return -ESHUTDOWN;
	return -EIO;
}

static inline void rtl_ax_ser_rearm_imr(const struct rtl_ax_io *io)
{
	rtl_ax_mac_trx_registers(io);
}
#endif
