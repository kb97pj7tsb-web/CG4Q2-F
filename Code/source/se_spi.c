#include "se_spi.h"
#include "se_store.h"
#include "spi.h"
#include "cpr.h"
#include "core_cm3.h"
#include "chip_reg.h"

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
#define CG4Q_CMD_SM2_PUB    0x38
#define CG4Q_CMD_SM2_SIGN   0x39
#define CG4Q_CMD_SM2_DEC    0x3A
#define CG4Q_CMD_FW_PUB     0x3B
#define CG4Q_CMD_FW_CHK     0x3C
#define CG4Q_CMD_MCU_PUB    0x3D
#define CG4Q_CMD_MCU_CHK    0x3E
#define CG4Q_CMD_SM2_ENC    0x3F
#define CG4Q_CMD_SM2_VFY    0x40
#define CG4Q_CMD_SLEEP      0x41
#define CG4Q_CMD_FACTORY    0x42
#define CG4Q_VFY_MSG_MAX    96
#define CG4Q_RESULT_OK      0x01
#define CG4Q_RESULT_FAIL    0x00
#define CG4Q_DEC_MAX        384
#define CG4Q_DEC_PLAIN_MAX  (CG4Q_DEC_MAX - 96)
#define CG4Q_ENC_MSG_MAX    256
#define CG4Q_ENC_CIPHER_MAX (CG4Q_ENC_MSG_MAX + 96)

/*
 * 应答的 64 个时钟收完之后，MISO 还要让给门锁。
 * 7258 和门锁共用这一根线。这根脚接着 SPI 就会被拉低，门锁的下一包被读成 00 00。
 * 留 40ms 给签名这种不复位、紧接着的下一帧。之后只把 MISO 改成输入，SPI 继续收。
 * 门锁的包不是芯片命令，线保持松开。真正的芯片命令到了，再把线接回去发应答。
 * 板子醒着时芯片保持醒着。收到休眠命令，或主机一直不来满 3 分钟，才进全芯片休眠。
 */
extern volatile u32 g_ms;

/* Pin 6，GPIO2，SPI0 MISO。 */
#define MISO_BIT  (1u << 2)

static u8 s_resp_armed;
static u8 s_sleep_req;
static u8 s_release_wait;
static u32 s_release_ms;
static u32 s_release_tick;
static u32 s_release_spin;
static u8 s_spi_quiet;

static void miso_release(void)
{
    GPIO->DIR0 &= ~MISO_BIT;
    GPIO->PULL_UP0 &= ~MISO_BIT;
    GPIO->PULL_DOWN0 &= ~MISO_BIT;
    GPIO->MODE_SELECT0 |= MISO_BIT;
}

static void miso_drive(void)
{
    GPIO->DS0 |= MISO_BIT;
    GPIO->MODE_SELECT0 &= ~MISO_BIT;
}

/* 计算期间拉低，算完拉高。7258 看到高电平再时钟读应答，避免提前读把空时钟吃掉。 */
static void miso_gpio_level(u8 high)
{
    GPIO->PULL_UP0 &= ~MISO_BIT;
    GPIO->PULL_DOWN0 &= ~MISO_BIT;
    GPIO->MODE_SELECT0 |= MISO_BIT;
    GPIO->DIR0 |= MISO_BIT;
    GPIO->DS0 |= MISO_BIT;
    if (high) {
        GPIO->DATA0 |= MISO_BIT;
    } else {
        GPIO->DATA0 &= ~MISO_BIT;
    }
}

static void se_delay_ms(u32 ms)
{
    u32 start = g_ms;
    u32 last = g_ms;
    u32 spin = 0;

    while ((u32)(g_ms - start) < ms) {
        if (g_ms != last) {
            last = g_ms;
            spin = 0;
        } else if (++spin > 800000u) {
            break;
        }
    }
}

static void spi_quiet_bus(void)
{
    miso_release();
    s_spi_quiet = 1;
    s_release_wait = 0;
    s_resp_armed = 0;
}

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

/* 休眠没进成时重新打开 SPI，数据线仍然松开。 */
static void spi_rearm(void)
{
    u8 zeros[CG4Q_FRAME_LEN];
    u16 i;

    for (i = 0; i < CG4Q_FRAME_LEN; i++) {
        zeros[i] = 0;
    }
    s_resp_armed = 0;
    s_release_wait = 0;
    spi_arm();
    spi_preload(zeros);
    miso_release();
    s_spi_quiet = 1;
}

static void spi_drop_early_clocks(void)
{
    u32 idle_ms = g_ms;
    u32 spin = 0;

    /* 计算期间主机不应再给时钟。没有残留字节就马上装应答。 */
    if (SPI0->SPI_RXFL == 0) {
        return;
    }
    while (1) {
        if (SPI0->SPI_RXFL != 0) {
            (void)SPI0->SPI_DATA;
            idle_ms = g_ms;
            spin = 0;
            continue;
        }
        if (g_ms != idle_ms) {
            if ((u32)(g_ms - idle_ms) >= 2u) {
                break;
            }
            spin = 0;
        } else if (++spin > 400000u) {
            break;
        }
    }
}

static void handle_frame(const u8 *req, u8 *resp)
{
    static u8 sig[64];
    static u8 sig_ok;
    static u8 cipher[CG4Q_DEC_MAX];
    static u16 cipher_len;
    static u8 dec_plain[CG4Q_DEC_PLAIN_MAX];
    static u16 dec_plain_len;
    static u8 enc_pub[64];
    static u16 enc_pub_len;
    static u8 enc_msg[CG4Q_ENC_MSG_MAX];
    static u16 enc_msg_len;
    static u8 enc_out[CG4Q_ENC_CIPHER_MAX];
    static u16 enc_out_len;
    static u16 enc_stream_off;
    static u8 enc_blk[128];
    static u8 enc_c3[32];
    static u8 vfy_pub[64];
    static u16 vfy_pub_len;
    static u8 vfy_msg[CG4Q_VFY_MSG_MAX];
    static u16 vfy_msg_len;
    static u8 vfy_sig[64];
    static u16 vfy_sig_len;
    static u8 fw_pub[64];
    static u8 fw_pub_x;
    static u8 fw_digest[32];
    static u8 fw_sig[64];
    static u32 fw_ver;
    static u8 fw_digest_ok;
    static u8 mcu_pub[64];
    static u8 mcu_pub_x;
    static u8 mcu_digest[32];
    static u8 mcu_sig[64];
    static u32 mcu_ver;
    static u8 mcu_digest_ok;
    u8 cmd = req[4];
    u8 len = req[3];
    const u8 *param = &req[5];
    u8 out[40];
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
    } else if (cmd == CG4Q_CMD_FACTORY && len == 0) {
        out[0] = (se_factory_restore() == SE_TRUE) ? CG4Q_RESULT_OK : CG4Q_RESULT_FAIL;
    } else if (cmd == CG4Q_CMD_VERIFY && len == 0) {
        /* 只问有没有常驻密码，不加试错次数。 */
        out[0] = CG4Q_RESULT_OK;
        out[1] = se_pwd_any();
        out_len = 2;
    } else if (cmd == CG4Q_CMD_VERIFY && len >= SE_PWD_LEN && len <= SE_PWD_INPUT_MAX) {
        u8 slot = 0;
        if (se_pwd_verify(param, len, &slot) == SE_TRUE) {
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
    } else if (cmd == CG4Q_CMD_SM2_PUB && len == 1 && (param[0] == 0 || param[0] == 1)) {
        u8 pub[64];
        if (se_sm2_pubkey(pub) == SE_TRUE) {
            out[0] = CG4Q_RESULT_OK;
            for (i = 0; i < 32; i++) {
                out[1 + i] = pub[(param[0] * 32) + i];
            }
            out_len = 33;
        }
    } else if (cmd == CG4Q_CMD_SM2_SIGN && len >= 2 && param[0] == 0) {
        sig_ok = 0;
        if (se_sm2_sign(&param[1], (u16)(len - 1), sig) == SE_TRUE) {
            sig_ok = 1;
            out[0] = CG4Q_RESULT_OK;
            for (i = 0; i < 32; i++) {
                out[1 + i] = sig[i];
            }
            out_len = 33;
        }
    } else if (cmd == CG4Q_CMD_SM2_SIGN && len == 1 && param[0] == 1 && sig_ok != 0) {
        out[0] = CG4Q_RESULT_OK;
        for (i = 0; i < 32; i++) {
            out[1 + i] = sig[32 + i];
        }
        out_len = 33;
    } else if (cmd == CG4Q_CMD_SM2_DEC && len == 1 && param[0] == 0) {
        cipher_len = 0;
        dec_plain_len = 0;
        out[0] = CG4Q_RESULT_OK;
    } else if (cmd == CG4Q_CMD_SM2_DEC && len >= 2 && param[0] == 1) {
        if ((u16)cipher_len + (u16)(len - 1) <= CG4Q_DEC_MAX) {
            for (i = 0; i < (u8)(len - 1); i++) {
                cipher[cipher_len + i] = param[1 + i];
            }
            cipher_len = (u16)(cipher_len + (u16)(len - 1));
            out[0] = CG4Q_RESULT_OK;
        } else {
            cipher_len = 0;
        }
    } else if (cmd == CG4Q_CMD_SM2_DEC && len == 1 && param[0] == 2) {
        dec_plain_len = 0;
        if (se_sm2_decrypt(cipher, cipher_len, dec_plain, sizeof(dec_plain), &dec_plain_len) == SE_TRUE) {
            out[0] = CG4Q_RESULT_OK;
            if (dec_plain_len <= 32) {
                out[1] = (u8)dec_plain_len;
                for (i = 0; i < dec_plain_len; i++) {
                    out[2 + i] = dec_plain[i];
                }
                out_len = (u8)(2 + dec_plain_len);
            } else {
                /* 0xFF 表示明文更长，后面用子命令 3 按偏移来取 */
                out[1] = 0xFF;
                out[2] = (u8)(dec_plain_len & 0xFF);
                out[3] = (u8)((dec_plain_len >> 8) & 0xFF);
                out_len = 4;
            }
        }
        cipher_len = 0;
    } else if (cmd == CG4Q_CMD_SM2_DEC && len == 3 && param[0] == 3) {
        u16 off = (u16)param[1] | ((u16)param[2] << 8);
        u8 n = 0;
        if (off < dec_plain_len) {
            u16 left = (u16)(dec_plain_len - off);
            /* 先按 16 位比较。截成 u8 后 260 会变成 4，后面一包变成 0。 */
            if (left > 32) {
                left = 32;
            }
            n = (u8)left;
            out[0] = CG4Q_RESULT_OK;
            out[1] = n;
            for (i = 0; i < n; i++) {
                out[2 + i] = dec_plain[off + i];
            }
            out_len = (u8)(2 + n);
        }
    } else if (cmd == CG4Q_CMD_SM2_ENC && len == 1 && param[0] == 0) {
        enc_pub_len = 0;
        enc_msg_len = 0;
        enc_out_len = 0;
        enc_stream_off = 0;
        out[0] = CG4Q_RESULT_OK;
    } else if (cmd == CG4Q_CMD_SM2_ENC && len >= 2 && param[0] == 1) {
        if ((u16)enc_pub_len + (u16)(len - 1) <= 64) {
            for (i = 0; i < (u8)(len - 1); i++) {
                enc_pub[enc_pub_len + i] = param[1 + i];
            }
            enc_pub_len = (u16)(enc_pub_len + (u16)(len - 1));
            out[0] = CG4Q_RESULT_OK;
        } else {
            enc_pub_len = 0;
        }
    } else if (cmd == CG4Q_CMD_SM2_ENC && len >= 2 && param[0] == 2) {
        if ((u16)enc_msg_len + (u16)(len - 1) <= CG4Q_ENC_MSG_MAX) {
            for (i = 0; i < (u8)(len - 1); i++) {
                enc_msg[enc_msg_len + i] = param[1 + i];
            }
            enc_msg_len = (u16)(enc_msg_len + (u16)(len - 1));
            out[0] = CG4Q_RESULT_OK;
        } else {
            enc_msg_len = 0;
        }
    } else if (cmd == CG4Q_CMD_SM2_ENC && len == 1 && param[0] == 3) {
        /* 长短明文都走一次性加密。分步拼出来的密文云端解开会报系统错误。 */
        enc_out_len = 0;
        if ((enc_pub_len == 64) && (enc_msg_len > 0) && (enc_msg_len <= CG4Q_ENC_MSG_MAX)
            && (se_sm2_encrypt(enc_pub, enc_msg, enc_msg_len, enc_out, sizeof(enc_out), &enc_out_len) == SE_TRUE)) {
            out[0] = CG4Q_RESULT_OK;
            out[1] = (u8)(enc_out_len & 0xFF);
            out[2] = (u8)((enc_out_len >> 8) & 0xFF);
            out_len = 3;
        }
        enc_pub_len = 0;
        enc_msg_len = 0;
    } else if (cmd == CG4Q_CMD_SM2_ENC && len == 1 && param[0] == 5) {
        enc_stream_off = 0;
        if ((enc_pub_len == 64) && (enc_msg_len > 128)
            && (se_sm2_enc_begin(enc_pub, enc_blk) == SE_TRUE)) {
            for (i = 0; i < 64; i++) {
                enc_out[i] = enc_blk[i];
            }
            out[0] = CG4Q_RESULT_OK;
        }
    } else if (cmd == CG4Q_CMD_SM2_ENC && len == 1 && param[0] == 6) {
        if (((u16)(enc_stream_off + 128) <= enc_msg_len)
            && (se_sm2_enc_update(&enc_msg[enc_stream_off], enc_blk) == SE_TRUE)) {
            for (i = 0; i < 128; i++) {
                enc_out[96 + enc_stream_off + i] = enc_blk[i];
            }
            enc_stream_off = (u16)(enc_stream_off + 128);
            out[0] = CG4Q_RESULT_OK;
        }
    } else if (cmd == CG4Q_CMD_SM2_ENC && len == 1 && param[0] == 7) {
        u16 rem = (u16)(enc_msg_len - enc_stream_off);
        if ((enc_stream_off <= enc_msg_len) && (rem < 128)
            && (se_sm2_enc_final(rem ? &enc_msg[enc_stream_off] : enc_msg, rem, enc_c3, enc_blk) == SE_TRUE)) {
            for (i = 0; i < 32; i++) {
                enc_out[64 + i] = enc_c3[i];
            }
            for (i = 0; i < rem; i++) {
                enc_out[96 + enc_stream_off + i] = enc_blk[i];
            }
            enc_out_len = (u16)(enc_msg_len + 96);
            out[0] = CG4Q_RESULT_OK;
            out[1] = (u8)(enc_out_len & 0xFF);
            out[2] = (u8)((enc_out_len >> 8) & 0xFF);
            out_len = 3;
            enc_pub_len = 0;
            enc_msg_len = 0;
        }
    } else if (cmd == CG4Q_CMD_SM2_ENC && len >= 2 && param[0] == 4) {
        u16 off = param[1];
        u8 n = 0;
        if (len >= 3) {
            off = (u16)(param[1] | ((u16)param[2] << 8));
        }
        if (off < enc_out_len) {
            u16 left = (u16)(enc_out_len - off);
            /* 剩余超过 255 时不能先转成 u8。292-32=260，低 8 位是 4。 */
            if (left > 32) {
                left = 32;
            }
            n = (u8)left;
            out[0] = CG4Q_RESULT_OK;
            out[1] = n;
            for (i = 0; i < n; i++) {
                out[2 + i] = enc_out[off + i];
            }
            out_len = (u8)(2 + n);
        }
    } else if (cmd == CG4Q_CMD_SM2_VFY && len == 1 && param[0] == 0) {
        vfy_pub_len = 0;
        vfy_msg_len = 0;
        vfy_sig_len = 0;
        out[0] = CG4Q_RESULT_OK;
    } else if (cmd == CG4Q_CMD_SM2_VFY && len >= 2 && param[0] == 1) {
        if ((u16)vfy_pub_len + (u16)(len - 1) <= 64) {
            for (i = 0; i < (u8)(len - 1); i++) {
                vfy_pub[vfy_pub_len + i] = param[1 + i];
            }
            vfy_pub_len = (u16)(vfy_pub_len + (u16)(len - 1));
            out[0] = CG4Q_RESULT_OK;
        } else {
            vfy_pub_len = 0;
        }
    } else if (cmd == CG4Q_CMD_SM2_VFY && len >= 2 && param[0] == 2) {
        if ((u16)vfy_msg_len + (u16)(len - 1) <= CG4Q_VFY_MSG_MAX) {
            for (i = 0; i < (u8)(len - 1); i++) {
                vfy_msg[vfy_msg_len + i] = param[1 + i];
            }
            vfy_msg_len = (u16)(vfy_msg_len + (u16)(len - 1));
            out[0] = CG4Q_RESULT_OK;
        } else {
            vfy_msg_len = 0;
        }
    } else if (cmd == CG4Q_CMD_SM2_VFY && len >= 2 && param[0] == 3) {
        if ((u16)vfy_sig_len + (u16)(len - 1) <= 64) {
            for (i = 0; i < (u8)(len - 1); i++) {
                vfy_sig[vfy_sig_len + i] = param[1 + i];
            }
            vfy_sig_len = (u16)(vfy_sig_len + (u16)(len - 1));
            out[0] = CG4Q_RESULT_OK;
        } else {
            vfy_sig_len = 0;
        }
    } else if (cmd == CG4Q_CMD_SM2_VFY && len == 1 && param[0] == 4) {
        if ((vfy_pub_len == 64) && (vfy_msg_len > 0) && (vfy_sig_len == 64)
            && (se_sm2_verify(vfy_pub, vfy_msg, vfy_msg_len, vfy_sig) == SE_TRUE)) {
            out[0] = CG4Q_RESULT_OK;
        }
        vfy_pub_len = 0;
        vfy_msg_len = 0;
        vfy_sig_len = 0;
    } else if (cmd == CG4Q_CMD_FW_PUB && len == 1 && param[0] == 2) {
        out[0] = (se_fw_pub_ready() == SE_TRUE) ? CG4Q_RESULT_OK : CG4Q_RESULT_FAIL;
    } else if (cmd == CG4Q_CMD_FW_PUB && len == 33 && param[0] == 0) {
        for (i = 0; i < 32; i++) {
            fw_pub[i] = param[1 + i];
        }
        fw_pub_x = 1;
        out[0] = CG4Q_RESULT_OK;
    } else if (cmd == CG4Q_CMD_FW_PUB && len == 33 && param[0] == 1 && fw_pub_x != 0) {
        for (i = 0; i < 32; i++) {
            fw_pub[32 + i] = param[1 + i];
        }
        fw_pub_x = 0;
        out[0] = (se_fw_pub_set(fw_pub) == SE_TRUE) ? CG4Q_RESULT_OK : CG4Q_RESULT_FAIL;
    } else if (cmd == CG4Q_CMD_FW_CHK && len == 5 && param[0] == 3) {
        /* 只比单调版本，不改正在进行的验签。 */
        fw_ver = ((u32)param[1] << 24) | ((u32)param[2] << 16) | ((u32)param[3] << 8) | (u32)param[4];
        out[0] = (se_fw_ver_too_old(fw_ver) != 0) ? SE_FW_OLD : CG4Q_RESULT_OK;
    } else if (cmd == CG4Q_CMD_FW_CHK && len == 37 && param[0] == 0) {
        fw_ver = ((u32)param[1] << 24) | ((u32)param[2] << 16) | ((u32)param[3] << 8) | (u32)param[4];
        if (se_fw_ver_too_old(fw_ver) != 0) {
            fw_digest_ok = 0;
            out[0] = SE_FW_OLD;
        } else {
            for (i = 0; i < 32; i++) {
                fw_digest[i] = param[5 + i];
            }
            fw_digest_ok = 1;
            out[0] = CG4Q_RESULT_OK;
        }
    } else if (cmd == CG4Q_CMD_FW_CHK && len == 33 && param[0] == 1 && fw_digest_ok != 0) {
        for (i = 0; i < 32; i++) {
            fw_sig[i] = param[1 + i];
        }
        out[0] = CG4Q_RESULT_OK;
    } else if (cmd == CG4Q_CMD_FW_CHK && len == 33 && param[0] == 2 && fw_digest_ok != 0) {
        u8 st;

        for (i = 0; i < 32; i++) {
            fw_sig[32 + i] = param[1 + i];
        }
        fw_digest_ok = 0;
        st = se_fw_check(fw_ver, fw_digest, fw_sig);
        out[0] = (st == SE_FW_OK) ? CG4Q_RESULT_OK : st;
    } else if (cmd == CG4Q_CMD_MCU_PUB && len == 1 && param[0] == 2) {
        out[0] = (se_mcu_pub_ready() == SE_TRUE) ? CG4Q_RESULT_OK : CG4Q_RESULT_FAIL;
    } else if (cmd == CG4Q_CMD_MCU_PUB && len == 33 && param[0] == 0) {
        for (i = 0; i < 32; i++) {
            mcu_pub[i] = param[1 + i];
        }
        mcu_pub_x = 1;
        out[0] = CG4Q_RESULT_OK;
    } else if (cmd == CG4Q_CMD_MCU_PUB && len == 33 && param[0] == 1 && mcu_pub_x != 0) {
        for (i = 0; i < 32; i++) {
            mcu_pub[32 + i] = param[1 + i];
        }
        mcu_pub_x = 0;
        out[0] = (se_mcu_pub_set(mcu_pub) == SE_TRUE) ? CG4Q_RESULT_OK : CG4Q_RESULT_FAIL;
    } else if (cmd == CG4Q_CMD_MCU_CHK && len == 5 && param[0] == 3) {
        mcu_ver = ((u32)param[1] << 24) | ((u32)param[2] << 16) | ((u32)param[3] << 8) | (u32)param[4];
        out[0] = (se_mcu_ver_too_old(mcu_ver) != 0) ? SE_FW_OLD : CG4Q_RESULT_OK;
    } else if (cmd == CG4Q_CMD_MCU_CHK && len == 37 && param[0] == 0) {
        mcu_ver = ((u32)param[1] << 24) | ((u32)param[2] << 16) | ((u32)param[3] << 8) | (u32)param[4];
        if (se_mcu_ver_too_old(mcu_ver) != 0) {
            mcu_digest_ok = 0;
            out[0] = SE_FW_OLD;
        } else {
            for (i = 0; i < 32; i++) {
                mcu_digest[i] = param[5 + i];
            }
            mcu_digest_ok = 1;
            out[0] = CG4Q_RESULT_OK;
        }
    } else if (cmd == CG4Q_CMD_MCU_CHK && len == 33 && param[0] == 1 && mcu_digest_ok != 0) {
        for (i = 0; i < 32; i++) {
            mcu_sig[i] = param[1 + i];
        }
        out[0] = CG4Q_RESULT_OK;
    } else if (cmd == CG4Q_CMD_MCU_CHK && len == 33 && param[0] == 2 && mcu_digest_ok != 0) {
        u8 st;

        for (i = 0; i < 32; i++) {
            mcu_sig[32 + i] = param[1 + i];
        }
        mcu_digest_ok = 0;
        st = se_mcu_check(mcu_ver, mcu_digest, mcu_sig);
        out[0] = (st == SE_FW_OK) ? CG4Q_RESULT_OK : st;
    } else if (cmd == CG4Q_CMD_SLEEP && len == 0) {
        /* 先把应答交出去。主机读完之后，main 再进全芯片休眠。 */
        out[0] = CG4Q_RESULT_OK;
        s_sleep_req = 1;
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
    s_resp_armed = 0;
    s_sleep_req = 0;
    s_release_wait = 0;
    spi_arm();
    spi_preload(zeros);
    /* 上电先不要驱动共享线。命令到了再接回去发应答。 */
    miso_release();
    s_spi_quiet = 1;
}

int se_spi_poll(void)
{
    static u8 req[CG4Q_FRAME_LEN];
    static u8 resp[CG4Q_FRAME_LEN];
    static u16 n = 0;
    u32 spin;

    if (s_release_wait) {
        /*
         * 正常仍等 40ms。主机移走应答后，签名这种不复位的下一帧还要用这根线。
         * 节拍如果停了，g_ms 不变，这里用空转把 MISO 松开，避免数据线一直被芯片拉住。
         */
        if (g_ms != s_release_tick) {
            s_release_tick = g_ms;
            s_release_spin = 0;
        } else if (++s_release_spin > 400000u) {
            n = 0;
            spi_quiet_bus();
            return 2;
        }
        if ((u32)(g_ms - s_release_ms) >= 40u) {
            n = 0;
            spi_quiet_bus();
            return 2;
        }
    }
    if (SPI0->SPI_RXFL == 0) {
        return 0;
    }
    while (n < CG4Q_FRAME_LEN) {
        spin = 0;
        while (SPI0->SPI_RXFL == 0) {
            if (++spin > 200000u) {
                u16 dump = 0;
                while ((SPI0->SPI_RXFL != 0) && (dump < CG4Q_FRAME_LEN)) {
                    (void)SPI0->SPI_DATA;
                    dump++;
                }
                n = 0;
                return 0;
            }
        }
        req[n++] = (u8)SPI0->SPI_DATA;
    }
    n = 0;
    if (!frame_ok(req)) {
        /* 这一帧是刚把应答移出去的空时钟，不是新命令。开始松开 MISO。 */
        if (s_resp_armed) {
            s_resp_armed = 0;
            s_release_wait = 1;
            s_release_ms = g_ms;
            s_release_tick = g_ms;
            s_release_spin = 0;
            return 1;
        }
        /* 门锁的包也走这根线。不是芯片命令，线继续松开，也不延长醒着的时间。 */
        return 0;
    }
    s_release_wait = 0;
    miso_gpio_level(0);
    handle_frame(req, resp);
    if (req[4] != CG4Q_CMD_SLEEP) {
        s_sleep_req = 0;
    }
    /* 计算期间若线上有残留时钟，先丢掉，再装真正的应答。 */
    spi_drop_early_clocks();
    spi_preload(resp);
    miso_gpio_level(1);
    /* 高电平保持 30ms，主机按 1ms 查询也能看到。随后切回 SPI，主机再来读。 */
    se_delay_ms(30);
    GPIO->DIR0 &= ~MISO_BIT;
    miso_drive();
    if (s_spi_quiet != 0) {
        s_spi_quiet = 0;
    }
    s_resp_armed = 1;
    return 1;
}

/*
 * 全芯片休眠。正常时 WAKE_LP_PAD 保持高。置 POWER_CTRL.chip_sleep 后执行
 * WFI。唤醒只认该脚上的低脉冲，宽度至少 160ns；变回高电平约 300us 后从复位执行。
 */
int se_spi_resp_pending(void)
{
    return s_resp_armed ? 1 : 0;
}

int se_spi_releasing(void)
{
    return s_release_wait ? 1 : 0;
}

int se_spi_sleep_requested(void)
{
    return s_sleep_req ? 1 : 0;
}

void se_spi_sleep_clear(void)
{
    s_sleep_req = 0;
}

void se_idle_sleep(void)
{
    u16 dump;

    /*
     * 收到休眠命令，或保底空闲已经到了。接收标志卡着不掉时不能因此不睡，否则整机停在 10mA。
     * 先把残留字节读掉，再关掉 SPI。
     */
    /* 先松开 MISO，再关 SPI。线不能被拉进休眠。 */
    spi_quiet_bus();
    dump = 0;
    while ((SPI0->SPI_RXFL != 0) && (dump < CG4Q_FRAME_LEN)) {
        (void)SPI0->SPI_DATA;
        dump++;
    }
    /*
     * 一次真实收发后 SPI 可能一直报忙。这时 WFI 能停住 CPU，主电源却
     * 不关，整机停在 8mA 左右；7258 被按键唤醒不会脉冲 WAKE 脚，芯片
     * 就一直停在这个状态。先复位 SPI，不改 CPU 时钟。
     */
    SPI_DISABLE(SPI0);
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
    /* 没进成全芯片休眠才会回到这里。复位醒来不会走到这行。 */
    spi_rearm();
}
