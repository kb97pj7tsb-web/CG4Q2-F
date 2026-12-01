#include "se_spi.h"
#include "se_store.h"
#include "spi.h"
#include "cpr.h"
#include "core_cm3.h"

#define CG4Q_FRAME_LEN      64
#define CG4Q_TYPE_HOST      0x07
#define CG4Q_TYPE_SE        0x08
#define CG4Q_CMD_ROOT       0x30
#define CG4Q_CMD_ENROLL     0x31
#define CG4Q_CMD_VERIFY     0x32
#define CG4Q_CMD_FAIL_ADD   0x33
#define CG4Q_CMD_FAIL_GET   0x34
#define CG4Q_CMD_FAIL_CLR   0x35
#define CG4Q_CMD_AUDIT_ADD  0x36
#define CG4Q_CMD_AUDIT_GET  0x37
#define CG4Q_RESULT_OK      0x01
#define CG4Q_RESULT_FAIL    0x00

static u8 crc_sum(const u8 *data, u16 len)
{
    u16 i;
    u8 crc = 0;

    for (i = 0; i < len; i++) {
        crc = (u8)(crc + data[i]);
    }
    return crc;
}

static void build_frame(u8 *frame, u8 cmd, const u8 *param, u8 param_len)
{
    u8 i;

    for (i = 0; i < CG4Q_FRAME_LEN; i++) {
        frame[i] = 0;
    }
    frame[0] = 0x05;
    frame[1] = 0xEF;
    frame[2] = CG4Q_TYPE_SE;
    frame[3] = param_len;
    frame[4] = cmd;
    for (i = 0; i < param_len; i++) {
        frame[5 + i] = param[i];
    }
    frame[5 + param_len] = crc_sum(&frame[2], (u16)(3 + param_len));
    frame[6 + param_len] = 0x12;
    frame[7 + param_len] = 0x23;
}

static u8 frame_ok(const u8 *frame)
{
    u8 len;

    if (frame[0] != 0x05 || frame[1] != 0xEF || frame[2] != CG4Q_TYPE_HOST) {
        return 0;
    }
    len = frame[3];
    if ((u16)len + 8 > CG4Q_FRAME_LEN) {
        return 0;
    }
    if (frame[5 + len] != crc_sum(&frame[2], (u16)(3 + len))) {
        return 0;
    }
    if (frame[6 + len] != 0x12 || frame[7 + len] != 0x23) {
        return 0;
    }
    return 1;
}

static void spi_arm(void)
{
    SPI_DISABLE(SPI0);
    SPI0->SPI_CTRL0.CTRL0_bit.tmod = RECEIVE_AND_SEND;
    SPI_ENABLE(SPI0);
}

static void spi_preload(const u8 *buf)
{
    u16 i;
    u16 spin;

    /*
     * SPI_DISABLE resets the whole SPI block and drops bytes just written
     * into the transmit FIFO. The previous 64 clocks already emptied it.
     */
    for (i = 0; i < CG4Q_FRAME_LEN; i++) {
        spin = 0;
        while ((SPI0->SPI_TXFL >= SPI_FIFO_MAX) && (spin < 10000u)) {
            spin++;
        }
        SPI0->SPI_DATA = buf[i];
    }
}

static void handle_frame(const u8 *req, u8 *resp)
{
    u8 cmd = req[4];
    u8 len = req[3];
    const u8 *param = &req[5];
    u8 out[48];
    u8 out_len = 1;
    u32 count = 0;
    u8 i;

    out[0] = CG4Q_RESULT_FAIL;
    if (cmd == CG4Q_CMD_ROOT) {
        out[0] = (se_root_ready() == SE_TRUE) ? CG4Q_RESULT_OK : CG4Q_RESULT_FAIL;
    } else if (cmd == CG4Q_CMD_ENROLL && len == 1) {
        out[0] = (se_pwd_clear(param[0]) == SE_TRUE) ? CG4Q_RESULT_OK : CG4Q_RESULT_FAIL;
    } else if (cmd == CG4Q_CMD_ENROLL && len == (1u + SE_PWD_LEN)) {
        out[0] = (se_pwd_enroll(param[0], &param[1]) == SE_TRUE) ? CG4Q_RESULT_OK : CG4Q_RESULT_FAIL;
    } else if (cmd == CG4Q_CMD_VERIFY && len == SE_PWD_LEN) {
        u8 slot = 0;
        if (se_pwd_verify(param, &slot) == SE_TRUE) {
            out[0] = CG4Q_RESULT_OK;
            out[1] = slot;
            out_len = 2;
        } else {
            out[0] = CG4Q_RESULT_FAIL;
            out[1] = slot;
            out_len = 2;
        }
    } else if ((cmd == CG4Q_CMD_FAIL_ADD || cmd == CG4Q_CMD_FAIL_CLR || cmd == CG4Q_CMD_FAIL_GET) && len >= 1) {
        if (cmd == CG4Q_CMD_FAIL_ADD) {
            out[0] = (se_fail_add(param[0]) == SE_TRUE) ? CG4Q_RESULT_OK : CG4Q_RESULT_FAIL;
        } else if (cmd == CG4Q_CMD_FAIL_CLR) {
            out[0] = (se_fail_clear(param[0]) == SE_TRUE) ? CG4Q_RESULT_OK : CG4Q_RESULT_FAIL;
        } else if (se_fail_get(param[0], &count) == SE_TRUE) {
            out[0] = CG4Q_RESULT_OK;
            out[1] = (u8)(count & 0xFF);
            out[2] = (u8)((count >> 8) & 0xFF);
            out[3] = (u8)((count >> 16) & 0xFF);
            out[4] = (u8)((count >> 24) & 0xFF);
            out_len = 5;
        }
    } else if (cmd == CG4Q_CMD_AUDIT_ADD && len > 0 && len <= 32) {
        out[0] = (se_audit_append(param, len) == SE_TRUE) ? CG4Q_RESULT_OK : CG4Q_RESULT_FAIL;
    } else if (cmd == CG4Q_CMD_AUDIT_GET) {
        if (se_audit_root_get(&out[1], &count) == SE_TRUE) {
            out[0] = CG4Q_RESULT_OK;
            for (i = 0; i < 4; i++) {
                out[33 + i] = (u8)((count >> (8 * i)) & 0xFF);
            }
            out_len = 37;
        }
    }
    build_frame(resp, cmd, out, out_len);
}

void se_spi_init(void)
{
    SPI_Config cfg;
    u8 zeros[CG4Q_FRAME_LEN];
    u16 i;

    for (i = 0; i < CG4Q_FRAME_LEN; i++) {
        zeros[i] = 0;
    }
    cfg.masterslave = SPI_Mode_Slave;
    cfg.clk_src_sel = SPI_CLK_SRC_OSC;
    cfg.clk_src_div = 0;
    cfg.use_dma = 0;
    cfg.dma_endian = 0;
    cfg.clk_delay = 0;
    cfg.clk_div = 0;
    cfg.spi_mode = SPI_MODE_0 | SPI_8BIT;
    SPI_Init(SPI_0, &cfg);
    /*
     * Pin 6 is GPIO2, SPI0 MISO, slave output. The pad manual says DS=1 is
     * strong drive and the reset value is strong. SPI_Init clears DS on
     * GPIO0-3, so the reply cannot pull the line up against the host
     * pull-down and the pin stays low. Leave direction as an input so the
     * SPI function, not GPIO data, drives the pad.
     */
    GPIO->DS0 |= 0x0Fu;
    spi_arm();
    spi_preload(zeros);
}

int se_spi_poll(void)
{
    static u8 req[CG4Q_FRAME_LEN];
    static u8 resp[CG4Q_FRAME_LEN];
    static u16 n = 0;
    u32 spin;

    if (SPI0->SPI_RXFL == 0) {
        return 0;
    }
    while (n < CG4Q_FRAME_LEN) {
        spin = 0;
        while (SPI0->SPI_RXFL == 0) {
            if (++spin > 200000u) {
                n = 0;
                return 1;
            }
        }
        req[n++] = (u8)SPI0->SPI_DATA;
    }
    n = 0;
    if (!frame_ok(req)) {
        return 1;
    }
    handle_frame(req, resp);
    spi_preload(resp);
    return 1;
}

/*
 * 全芯片休眠。正常时 WAKE_LP_PAD 保持高。置 POWER_CTRL.chip_sleep 后执行
 * WFI。唤醒只认该脚上的低脉冲，宽度至少 160ns；变回高电平约 300us 后从复位执行。
 */
void se_idle_sleep(void)
{
    if (SPI0->SPI_RXFL != 0) {
        return;
    }
    dev1_clk_enable(WDT0_CLK_GATE_BIT);
    dev1_clk_enable(WDT1_CLK_GATE_BIT);
    WDT0->TIMER_ENABLE = 0;
    WDT1->TIMER_ENABLE = 0;
    dev1_clk_disable(WDT0_CLK_GATE_BIT);
    dev1_clk_disable(WDT1_CLK_GATE_BIT);

    NVIC->ICPR[0] = 0xFFFFFFFFu;
    NVIC->ICPR[1] = 0xFFFFFFFFu;
    /* SysTick 挂起时 WFI 会立刻返回，全芯片休眠进不去，CPU 就停在 160MHz。 */
    SysTick->CTRL = 0;
    SCB->ICSR = SCB_ICSR_PENDSTCLR_Msk;
    __disable_irq();
    Enter_Power_Control(CHIP_STOP_REG_TYPE);
    SCB->SCR |= SCB_SCR_SLEEPDEEP_Msk;
    __ASM volatile ("wfi");
}
