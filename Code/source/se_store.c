#include "se_store.h"
#include "flash.h"
#include "chip_reg.h"
#include "core_cm3.h"
#include "random.h"
#include "sha1_sm3.h"
#include "sm2.h"
#include "common_tool.h"

#include <stddef.h>
#include <string.h>

#define SE_MAGIC                0x43473451u
#define SE_VERSION              5u
#define SE_VERSION_V4           4u
#define SE_VERSION_V3           3u
#define SE_VERSION_V2           2u
/* 版本 3 记录里，crc 之前的字节数。后面加固件公钥不能把旧记录认成空白。 */
#define SE_V3_DATA              679u
/* 版本 4 记录里，crc 之前的字节数。后面加 8767 公钥不能把 7258 公钥清掉。 */
#define SE_V4_DATA              751u
#define SE_VALID                0xA5u
/* 主 Flash 里单独的一页，链接脚本不把程序放到这里。COS 掉电还在，说明这一区能保留。 */
#define SE_STORE_ADDR           0x0080FC00u

#pragma pack(1)
typedef struct {
    u8 valid;
    u8 salt[SE_SALT_LEN];
    u8 hash[SE_SM3_LEN];
} se_admin_pwd_t;

typedef struct {
    u32 magic;
    u32 version;
    u8  root_valid;
    u8  rsv[3];
    u8  root_key[SE_ROOT_LEN];
    se_admin_pwd_t admin[SE_ADMIN_SLOTS];
    u32 fail_face;
    u32 fail_pwd;
    u32 fail_temp;
    u8  audit_root[SE_SM3_LEN];
    u32 audit_count;
    u8  sm2_valid;
    u8  sm2_pri[SM2_BYTE_LEN];
    u8  sm2_pub[SM2_BYTE_LEN * 2];
    /* 固件验签公钥，和设备 SM2 不是同一把。fw_ver 只给 7258 防回滚用。 */
    u8  fw_valid;
    u8  fw_ver_set;
    u8  fw_rsv[2];
    u8  fw_pub[SM2_BYTE_LEN * 2];
    u32 fw_ver;
    /* 8767 固件验签公钥和单调版本。和上面的 7258 不是同一把。 */
    u8  mcu_valid;
    u8  mcu_ver_set;
    u8  mcu_rsv[2];
    u8  mcu_pub[SM2_BYTE_LEN * 2];
    u32 mcu_ver;
    u32 crc;
} se_record_t;
#pragma pack()

typedef char se_v2_layout_ok[(offsetof(se_record_t, sm2_valid) == 582) ? 1 : -1];
typedef char se_v3_layout_ok[(offsetof(se_record_t, fw_valid) == SE_V3_DATA) ? 1 : -1];
typedef char se_v4_layout_ok[(offsetof(se_record_t, mcu_valid) == SE_V4_DATA) ? 1 : -1];
typedef char se_v5_layout_ok[(offsetof(se_record_t, crc) == (SE_V4_DATA + 72)) ? 1 : -1];
typedef char se_page_ok[(sizeof(se_record_t) <= 1024) ? 1 : -1];

static se_record_t g_rec;
static u8 g_ready;
static u8 g_created;

static u32 crc32_calc(const u8 *data, u16 len)
{
    u32 crc = 0xFFFFFFFFu;
    u16 i;
    u8 b;

    for (i = 0; i < len; i++) {
        crc ^= data[i];
        for (b = 0; b < 8; b++) {
            if (crc & 1u) {
                crc = (crc >> 1) ^ 0xEDB88320u;
            } else {
                crc >>= 1;
            }
        }
    }
    return ~crc;
}

static void sm3_256(const u8 *msg, u32 len, u8 out[SE_SM3_LEN])
{
    SM3_CTX ctx;

    SM3_Init(&ctx, 2);
    SM3_Update(&ctx, (u8 *)msg, len);
    SM3_Final(&ctx, out);
}

static u8 same_bytes(const u8 *a, const u8 *b, u16 len)
{
    u8 diff = 0;
    u16 i;

    for (i = 0; i < len; i++) {
        diff |= (u8)(a[i] ^ b[i]);
    }
    return (diff == 0) ? 1 : 0;
}

static u32 *fail_slot(u8 type)
{
    if (type == SE_FAIL_FACE) {
        return &g_rec.fail_face;
    }
    if (type == SE_FAIL_PWD) {
        return &g_rec.fail_pwd;
    }
    if (type == SE_FAIL_TEMP) {
        return &g_rec.fail_temp;
    }
    return NULL;
}

static SE_STATUS store_commit(void)
{
    static u32 page[FLASH_PAGE_BYTESIZE / 4];
    u16 i;
    u8 *raw;
    u32 n;
    u32 primask;
    SE_STATUS st;

    g_rec.crc = crc32_calc((const u8 *)&g_rec, (u16)(sizeof(g_rec) - sizeof(g_rec.crc)));
    for (i = 0; i < (FLASH_PAGE_BYTESIZE / 4); i++) {
        page[i] = 0xFFFFFFFFu;
    }
    raw = (u8 *)page;
    for (i = 0; i < sizeof(g_rec); i++) {
        raw[i] = ((const u8 *)&g_rec)[i];
    }
    /*
     * 用芯片库的主 Flash 整页编程。这个函数被链接到 RAM。
     * 先冲刷 cache，再关掉。数据才会进到 Flash 阵列。
     * 擦写时如果来了 SysTick，CPU 要去 Flash 里取中断函数，
     * 擦写就停住，芯片一直醒着，电流下不来。这段先关中断。
     */
    flash_init(160);
    primask = __get_PRIMASK();
    __disable_irq();
    CACHE->CFLUSH_REG = 1;
    n = 2000000u;
    while (((CACHE->CFLUSH_REG & 1u) != 0u) && (n != 0u)) {
        n--;
    }
    CACHE->CENABLE_REG = 0;
    __DSB();
    st = flash_page_write_main(SE_STORE_ADDR, page, 0, 0);
    CACHE->CENABLE_REG = 1;
    __DSB();
    if (primask == 0u) {
        __enable_irq();
    }
    if (st != SE_TRUE) {
        return SE_FALSE;
    }
    if (Mem_compare((void *)SE_STORE_ADDR, raw, FLASH_PAGE_BYTESIZE) != 0) {
        return SE_FALSE;
    }
    return SE_TRUE;
}

static u8 page_is_blank(const u8 *page)
{
    u16 i;

    for (i = 0; i < sizeof(se_record_t); i++) {
        if (page[i] != 0xFF) {
            return 0;
        }
    }
    return 1;
}

/* 工程是大端（Keil BigEnd）。多字节字段在内存里高字节在前。 */
static u32 read_u32(const u8 *p)
{
    return ((u32)p[0] << 24) | ((u32)p[1] << 16) | ((u32)p[2] << 8) | (u32)p[3];
}

static SE_STATUS upgrade_v2(const u8 *page);
static SE_STATUS upgrade_v3(const u8 *page);
static SE_STATUS upgrade_v4(const u8 *page);
static SE_STATUS fill_factory_psw(void);

static SE_STATUS load_record(void)
{
    const u8 *page = (const u8 *)SE_STORE_ADDR;
    u32 crc;
    u16 i;

    if (page_is_blank(page)) {
        return SE_FALSE;
    }
    if (read_u32(page) != SE_MAGIC) {
        return SE_FALSE;
    }
    if (read_u32(page + 4) == SE_VERSION_V2) {
        return upgrade_v2(page);
    }
    if (read_u32(page + 4) == SE_VERSION_V3) {
        return upgrade_v3(page);
    }
    if (read_u32(page + 4) == SE_VERSION_V4) {
        return upgrade_v4(page);
    }
    for (i = 0; i < sizeof(g_rec); i++) {
        ((u8 *)&g_rec)[i] = page[i];
    }
    if ((g_rec.magic != SE_MAGIC) || (g_rec.version != SE_VERSION) || (g_rec.root_valid != SE_VALID)) {
        return SE_FALSE;
    }
    crc = crc32_calc((const u8 *)&g_rec, (u16)(sizeof(g_rec) - sizeof(g_rec.crc)));
    if (crc != g_rec.crc) {
        return SE_FALSE;
    }
    return SE_TRUE;
}

static void record_clear(void)
{
    u16 i;
    u8 *p = (u8 *)&g_rec;

    for (i = 0; i < sizeof(g_rec); i++) {
        p[i] = 0;
    }
    g_rec.magic = SE_MAGIC;
    g_rec.version = SE_VERSION;
}

static SE_STATUS fill_sm2(void)
{
    u8 pub[SM2_BYTE_LEN * 2];
    u8 pri[SM2_BYTE_LEN];
    u8 i;

    if (SM2_GenKey(pub, pri, 0) != 0) {
        return SE_FALSE;
    }
    if ((SM2_Check_Prikey(pri) != 0) || (SM2_Check_Pubkey(pub) != 0)) {
        return SE_FALSE;
    }
    g_rec.sm2_valid = SE_VALID;
    for (i = 0; i < SM2_BYTE_LEN; i++) {
        g_rec.sm2_pri[i] = pri[i];
        pri[i] = 0;
    }
    for (i = 0; i < (SM2_BYTE_LEN * 2); i++) {
        g_rec.sm2_pub[i] = pub[i];
    }
    return SE_TRUE;
}

static SE_STATUS upgrade_v2(const u8 *page)
{
    u16 i;
    u32 crc;

    if (read_u32(page + 4) != SE_VERSION_V2) {
        return SE_FALSE;
    }
    crc = crc32_calc(page, (u16)offsetof(se_record_t, sm2_valid));
    if (crc != read_u32(page + offsetof(se_record_t, sm2_valid))) {
        return SE_FALSE;
    }
    record_clear();
    for (i = 0; i < offsetof(se_record_t, sm2_valid); i++) {
        ((u8 *)&g_rec)[i] = page[i];
    }
    g_rec.version = SE_VERSION;
    if (fill_sm2() != SE_TRUE) {
        return SE_FALSE;
    }
    return store_commit();
}

/* 版本 3 只多了设备 SM2。这里原样保留前面的记录，固件公钥先空着，不重新生成 RootKey。 */
static SE_STATUS upgrade_v3(const u8 *page)
{
    u16 i;
    u32 crc;

    if (read_u32(page + 4) != SE_VERSION_V3) {
        return SE_FALSE;
    }
    crc = crc32_calc(page, (u16)SE_V3_DATA);
    if (crc != read_u32(page + SE_V3_DATA)) {
        return SE_FALSE;
    }
    record_clear();
    for (i = 0; i < SE_V3_DATA; i++) {
        ((u8 *)&g_rec)[i] = page[i];
    }
    g_rec.version = SE_VERSION;
    g_rec.fw_valid = 0;
    g_rec.fw_ver_set = 0;
    g_rec.fw_ver = 0;
    return store_commit();
}

/* 版本 4 已有 7258 公钥和版本。只补 8767 字段，不重写 RootKey、设备 SM2、7258 公钥。 */
static SE_STATUS upgrade_v4(const u8 *page)
{
    u16 i;
    u32 crc;

    if (read_u32(page + 4) != SE_VERSION_V4) {
        return SE_FALSE;
    }
    crc = crc32_calc(page, (u16)SE_V4_DATA);
    if (crc != read_u32(page + SE_V4_DATA)) {
        return SE_FALSE;
    }
    record_clear();
    for (i = 0; i < SE_V4_DATA; i++) {
        ((u8 *)&g_rec)[i] = page[i];
    }
    g_rec.version = SE_VERSION;
    g_rec.mcu_valid = 0;
    g_rec.mcu_ver_set = 0;
    g_rec.mcu_ver = 0;
    return store_commit();
}

static SE_STATUS create_root(void)
{
    record_clear();
    if (GetRandom(g_rec.root_key, SE_ROOT_LEN, 4) != SE_TRUE) {
        return SE_FALSE;
    }
    g_rec.root_valid = SE_VALID;
    if (fill_sm2() != SE_TRUE) {
        return SE_FALSE;
    }
    if (fill_factory_psw() != SE_TRUE) {
        return SE_FALSE;
    }
    return store_commit();
}

SE_STATUS se_init(void)
{
    g_ready = 0;
    g_created = 0;
    flash_init(160);
    if (load_record() != SE_TRUE) {
        g_created = 1;
        if (create_root() != SE_TRUE) {
            return SE_FALSE;
        }
    }
    g_ready = 1;
    return SE_TRUE;
}

u8 se_boot_is_new(void)
{
    return g_created;
}

SE_STATUS se_root_ready(void)
{
    if ((g_ready == 0) || (g_rec.root_valid != SE_VALID)) {
        return SE_FALSE;
    }
    return SE_TRUE;
}

SE_STATUS se_sm2_pubkey(u8 out[64])
{
    u8 i;

    if ((g_ready == 0) || (out == NULL) || (g_rec.sm2_valid != SE_VALID)) {
        return SE_FALSE;
    }
    for (i = 0; i < (SM2_BYTE_LEN * 2); i++) {
        out[i] = g_rec.sm2_pub[i];
    }
    return SE_TRUE;
}

static void wipe_bytes(u8 *p, u16 n)
{
    u16 i;

    for (i = 0; i < n; i++) {
        p[i] = 0;
    }
}

SE_STATUS se_sm2_sign(const u8 *msg, u16 len, u8 sig[64])
{
    static const u8 sm2_id[16] = {
        '1', '2', '3', '4', '5', '6', '7', '8',
        '1', '2', '3', '4', '5', '6', '7', '8'
    };
    static u8 pri[SM2_BYTE_LEN];
    static u8 pub[SM2_BYTE_LEN * 2];
    static u8 excerpt[SM2_BYTE_LEN];
    static u32 pre[SM2_WORD_LEN];
    static user_id_t uid;
    static SM2_excerpt_t ctx;
    static SM2_sign_t signed_msg;
    u8 i;

    if ((g_ready == 0) || (msg == NULL) || (sig == NULL) || (len == 0) || (g_rec.sm2_valid != SE_VALID)) {
        return SE_FALSE;
    }
    for (i = 0; i < SM2_BYTE_LEN; i++) {
        pri[i] = g_rec.sm2_pri[i];
    }
    for (i = 0; i < (SM2_BYTE_LEN * 2); i++) {
        pub[i] = g_rec.sm2_pub[i];
    }
    wipe_bytes((u8 *)&uid, sizeof(uid));
    for (i = 0; i < sizeof(sm2_id); i++) {
        uid.id[i] = sm2_id[i];
    }
    uid.bytelen = (u8)sizeof(sm2_id);
    wipe_bytes((u8 *)&ctx, sizeof(ctx));
    SM2_GetExcerpt_Init(&ctx, &uid, pub);
    SM2_GetExcerpt_Update(&ctx, (u8 *)msg, len);
    SM2_GetExcerpt_Final(&ctx, excerpt);
    if (SM2_PreCalc(pre, pri) != 0) {
        wipe_bytes(pri, sizeof(pri));
        wipe_bytes((u8 *)pre, sizeof(pre));
        return SE_FALSE;
    }
    if (SM2_Sign(&signed_msg, excerpt, pre) != 0) {
        wipe_bytes(pri, sizeof(pri));
        wipe_bytes((u8 *)pre, sizeof(pre));
        return SE_FALSE;
    }
    for (i = 0; i < SM2_BYTE_LEN; i++) {
        sig[i] = signed_msg.r[i];
        sig[SM2_BYTE_LEN + i] = signed_msg.s[i];
    }
    wipe_bytes(pri, sizeof(pri));
    wipe_bytes((u8 *)pre, sizeof(pre));
    wipe_bytes((u8 *)&signed_msg, sizeof(signed_msg));
    return SE_TRUE;
}

SE_STATUS se_sm2_decrypt(const u8 *cipher, u16 cipher_len, u8 *out, u16 out_max, u16 *out_len)
{
    static u32 pri[SM2_WORD_LEN];
    u16 plain_len;
    u16 i;
    u8 *pri_bytes;

    if ((g_ready == 0) || (cipher == NULL) || (out == NULL) || (out_len == NULL) || (g_rec.sm2_valid != SE_VALID)) {
        return SE_FALSE;
    }
    if (cipher_len <= (SM2_BYTE_LEN * 3)) {
        return SE_FALSE;
    }
    plain_len = (u16)(cipher_len - (SM2_BYTE_LEN * 3));
    if (plain_len > out_max) {
        return SE_FALSE;
    }
    pri_bytes = (u8 *)pri;
    for (i = 0; i < SM2_BYTE_LEN; i++) {
        pri_bytes[i] = g_rec.sm2_pri[i];
    }
    if (SM2_Decrypt(out, (u8 *)cipher, cipher_len, pri) != 0) {
        wipe_bytes(pri_bytes, SM2_BYTE_LEN);
        wipe_bytes(out, plain_len);
        return SE_FALSE;
    }
    *out_len = plain_len;
    wipe_bytes(pri_bytes, SM2_BYTE_LEN);
    return SE_TRUE;
}

/*
 * 一律走一次性 SM2_Encrypt。云端已经解开过这条路径的密文。
 * 明文可以到 256 字节。算完后应答会在缓冲里保留，主机等几秒再读。
 */
static __align(4) u8 s_enc_pub[SM2_BYTE_LEN * 2];
static __align(4) SM2_EncDec_t s_enc_ctx;
static __align(4) u8 s_enc_part[128];
static u8 s_enc_on;

SE_STATUS se_sm2_encrypt(const u8 pubkey[64], const u8 *msg, u16 msg_len,
                         u8 *out, u16 out_max, u16 *out_len)
{
    static __align(4) u8 pub[SM2_BYTE_LEN * 2];
    u16 need;
    u16 got;
    u16 i;

    if ((g_ready == 0) || (pubkey == NULL) || (msg == NULL) || (out == NULL) || (out_len == NULL)) {
        return SE_FALSE;
    }
    if ((msg_len == 0) || (msg_len > 256)) {
        return SE_FALSE;
    }
    need = (u16)(msg_len + (SM2_BYTE_LEN * 3));
    if (need > out_max) {
        return SE_FALSE;
    }
    for (i = 0; i < (SM2_BYTE_LEN * 2); i++) {
        pub[i] = pubkey[i];
    }
    if (SM2_Check_Pubkey(pub) != 0) {
        wipe_bytes(pub, sizeof(pub));
        return SE_FALSE;
    }
    got = SM2_Encrypt(out, (u8 *)msg, msg_len, pub, 0);
    wipe_bytes(pub, sizeof(pub));
    if (got != need) {
        wipe_bytes(out, need);
        return SE_FALSE;
    }
    *out_len = got;
    return SE_TRUE;
}

SE_STATUS se_sm2_enc_begin(const u8 pubkey[64], u8 c1_out[64])
{
    u16 i;
    int rc;

    s_enc_on = 0;
    if ((g_ready == 0) || (pubkey == NULL) || (c1_out == NULL)) {
        return SE_FALSE;
    }
    for (i = 0; i < 64; i++) {
        s_enc_pub[i] = pubkey[i];
    }
    if (SM2_Check_Pubkey(s_enc_pub) != 0) {
        wipe_bytes(s_enc_pub, sizeof(s_enc_pub));
        return SE_FALSE;
    }
    memset(&s_enc_ctx, 0, sizeof(s_enc_ctx));
    rc = SM2_Encrypt_Init(&s_enc_ctx, s_enc_pub, 0, c1_out);
    if (rc != 0) {
        wipe_bytes((u8 *)&s_enc_ctx, sizeof(s_enc_ctx));
        wipe_bytes(s_enc_pub, sizeof(s_enc_pub));
        return SE_FALSE;
    }
    s_enc_on = 1;
    return SE_TRUE;
}

SE_STATUS se_sm2_enc_update(const u8 plain[128], u8 c2_out[128])
{
    u16 i;
    int rc;

    if ((s_enc_on == 0) || (plain == NULL) || (c2_out == NULL)) {
        return SE_FALSE;
    }
    for (i = 0; i < 128; i++) {
        s_enc_part[i] = plain[i];
    }
    rc = SM2_Encrypt_Update(&s_enc_ctx, s_enc_part, c2_out);
    if (rc != 0) {
        s_enc_on = 0;
        return SE_FALSE;
    }
    return SE_TRUE;
}

SE_STATUS se_sm2_enc_final(const u8 *plain, u16 rem, u8 c3_out[32], u8 *c2_last)
{
    u16 i;
    int rc;

    if ((s_enc_on == 0) || (rem >= 128) || (c3_out == NULL) || (c2_last == NULL)
        || ((rem != 0) && (plain == NULL))) {
        s_enc_on = 0;
        return SE_FALSE;
    }
    for (i = 0; i < rem; i++) {
        s_enc_part[i] = plain[i];
    }
    rc = SM2_Encrypt_Final(&s_enc_ctx, s_enc_part, rem, c3_out, c2_last);
    s_enc_on = 0;
    wipe_bytes((u8 *)&s_enc_ctx, sizeof(s_enc_ctx));
    wipe_bytes(s_enc_pub, sizeof(s_enc_pub));
    wipe_bytes(s_enc_part, sizeof(s_enc_part));
    return (rc == 0) ? SE_TRUE : SE_FALSE;
}

SE_STATUS se_sm2_verify(const u8 pubkey[64], const u8 *msg, u16 len, const u8 sig[64])
{
    static const u8 sm2_id[16] = {
        '1', '2', '3', '4', '5', '6', '7', '8',
        '1', '2', '3', '4', '5', '6', '7', '8'
    };
    static u8 pub[SM2_BYTE_LEN * 2];
    static u8 excerpt[SM2_BYTE_LEN];
    static user_id_t uid;
    static SM2_excerpt_t ctx;
    static SM2_sign_t signed_msg;
    u8 i;

    if ((g_ready == 0) || (pubkey == NULL) || (msg == NULL) || (sig == NULL) || (len == 0)) {
        return SE_FALSE;
    }
    for (i = 0; i < (SM2_BYTE_LEN * 2); i++) {
        pub[i] = pubkey[i];
    }
    if (SM2_Check_Pubkey(pub) != 0) {
        wipe_bytes(pub, sizeof(pub));
        return SE_FALSE;
    }
    wipe_bytes((u8 *)&uid, sizeof(uid));
    for (i = 0; i < sizeof(sm2_id); i++) {
        uid.id[i] = sm2_id[i];
    }
    uid.bytelen = (u8)sizeof(sm2_id);
    wipe_bytes((u8 *)&ctx, sizeof(ctx));
    SM2_GetExcerpt_Init(&ctx, &uid, pub);
    SM2_GetExcerpt_Update(&ctx, (u8 *)msg, len);
    SM2_GetExcerpt_Final(&ctx, excerpt);
    for (i = 0; i < SM2_BYTE_LEN; i++) {
        signed_msg.r[i] = sig[i];
        signed_msg.s[i] = sig[SM2_BYTE_LEN + i];
    }
    if (SM2_Verify_Sign(&signed_msg, excerpt, pub, NULL) != 0) {
        wipe_bytes(pub, sizeof(pub));
        wipe_bytes((u8 *)&signed_msg, sizeof(signed_msg));
        return SE_FALSE;
    }
    wipe_bytes(pub, sizeof(pub));
    wipe_bytes((u8 *)&signed_msg, sizeof(signed_msg));
    return SE_TRUE;
}

static SE_STATUS hash_password(const u8 pwd[SE_PWD_LEN], const u8 salt[SE_SALT_LEN], u8 out[SE_SM3_LEN])
{
    u8 msg[SE_SALT_LEN + SE_PWD_LEN];
    u8 i;

    if (pwd == NULL) {
        return SE_FALSE;
    }
    for (i = 0; i < SE_SALT_LEN; i++) {
        msg[i] = salt[i];
    }
    for (i = 0; i < SE_PWD_LEN; i++) {
        msg[SE_SALT_LEN + i] = pwd[i];
    }
    sm3_256(msg, sizeof(msg), out);
    return SE_TRUE;
}

static se_admin_pwd_t *admin_slot(u8 id)
{
    if ((id < 1u) || (id > SE_ADMIN_SLOTS)) {
        return NULL;
    }
    return &g_rec.admin[id - 1u];
}

/* 仅第一次建档。数字按 0~9 存放，和门锁录入一致。 */
static SE_STATUS fill_factory_slot(u8 id, const u8 pwd[SE_PWD_LEN])
{
    se_admin_pwd_t *slot;
    u8 hash[SE_SM3_LEN];

    slot = admin_slot(id);
    if (slot == NULL) {
        return SE_FALSE;
    }
    if (GetRandom(slot->salt, SE_SALT_LEN, 4) != SE_TRUE) {
        return SE_FALSE;
    }
    if (hash_password(pwd, slot->salt, hash) != SE_TRUE) {
        return SE_FALSE;
    }
    memcpy(slot->hash, hash, SE_SM3_LEN);
    slot->valid = SE_VALID;
    return SE_TRUE;
}

static SE_STATUS fill_factory_psw(void)
{
    static const u8 super_pwd[SE_PWD_LEN] = {1, 4, 7, 2, 5, 8, 3, 6};
    static const u8 common_pwd[SE_PWD_LEN] = {1, 2, 3, 4, 5, 6, 7, 8};

    if (fill_factory_slot(1, super_pwd) != SE_TRUE) {
        return SE_FALSE;
    }
    return fill_factory_slot(2, common_pwd);
}

static u8 password_matches(const u8 pwd[SE_PWD_LEN], const se_admin_pwd_t *slot)
{
    u8 hash[SE_SM3_LEN];

    if ((slot == NULL) || (slot->valid != SE_VALID)) {
        return 0;
    }
    if (hash_password(pwd, slot->salt, hash) != SE_TRUE) {
        return 0;
    }
    return same_bytes(hash, slot->hash, SE_SM3_LEN);
}

u8 se_pwd_any(void)
{
    u8 i;

    if (g_ready == 0) {
        return 0;
    }
    for (i = 0; i < SE_ADMIN_SLOTS; i++) {
        if (g_rec.admin[i].valid == SE_VALID) {
            return 1;
        }
    }
    return 0;
}

SE_STATUS se_pwd_enroll(u8 id, const u8 pwd[SE_PWD_LEN])
{
    se_admin_pwd_t *slot;
    u8 hash[SE_SM3_LEN];
    u8 i;

    slot = admin_slot(id);
    if ((g_ready == 0) || (pwd == NULL) || (slot == NULL)) {
        return SE_FALSE;
    }
    for (i = 0; i < SE_ADMIN_SLOTS; i++) {
        if ((u8)(i + 1u) == id) {
            continue;
        }
        if (password_matches(pwd, &g_rec.admin[i])) {
            return SE_FALSE;
        }
    }
    if (GetRandom(slot->salt, SE_SALT_LEN, 4) != SE_TRUE) {
        return SE_FALSE;
    }
    if (hash_password(pwd, slot->salt, hash) != SE_TRUE) {
        return SE_FALSE;
    }
    memcpy(slot->hash, hash, SE_SM3_LEN);
    slot->valid = SE_VALID;
    g_rec.fail_pwd = 0;
    return store_commit();
}

SE_STATUS se_pwd_clear(u8 id)
{
    se_admin_pwd_t *slot;
    u8 i;

    slot = admin_slot(id);
    if ((g_ready == 0) || (slot == NULL)) {
        return SE_FALSE;
    }
    slot->valid = 0;
    for (i = 0; i < SE_SALT_LEN; i++) {
        slot->salt[i] = 0;
    }
    for (i = 0; i < SE_SM3_LEN; i++) {
        slot->hash[i] = 0;
    }
    return store_commit();
}

SE_STATUS se_factory_restore(void)
{
    u8 id;
    u8 i;
    se_admin_pwd_t *slot;

    if (g_ready == 0) {
        return SE_FALSE;
    }
    for (id = 1; id <= SE_ADMIN_SLOTS; id++) {
        slot = admin_slot(id);
        slot->valid = 0;
        for (i = 0; i < SE_SALT_LEN; i++) {
            slot->salt[i] = 0;
        }
        for (i = 0; i < SE_SM3_LEN; i++) {
            slot->hash[i] = 0;
        }
    }
    if (fill_factory_psw() != SE_TRUE) {
        return SE_FALSE;
    }
    g_rec.fail_face = 0;
    g_rec.fail_pwd = 0;
    g_rec.fail_temp = 0;
    return store_commit();
}

SE_STATUS se_pwd_verify(const u8 *pwd, u8 len, u8 *slot_id)
{
    u8 i;
    u8 start;
    u8 any = 0;
    u8 windows;

    if (slot_id != NULL) {
        *slot_id = 0;
    }
    if ((g_ready == 0) || (pwd == NULL) || (len < SE_PWD_LEN) || (len > SE_PWD_INPUT_MAX)) {
        return SE_FALSE;
    }
    for (i = 0; i < SE_ADMIN_SLOTS; i++) {
        if (g_rec.admin[i].valid == SE_VALID) {
            any = 1;
        }
    }
    windows = (u8)(len - SE_PWD_LEN + 1u);
    for (start = 0; start < windows; start++) {
        for (i = 0; i < SE_ADMIN_SLOTS; i++) {
            if (password_matches(&pwd[start], &g_rec.admin[i])) {
                /* 次数本来就是 0 就不要再写 Flash。每次写都超过门锁等待，正确密码会读成没应答。 */
                if (g_rec.fail_pwd != 0) {
                    g_rec.fail_pwd = 0;
                    if (store_commit() != SE_TRUE) {
                        return SE_FALSE;
                    }
                }
                if (slot_id != NULL) {
                    *slot_id = (u8)(i + 1u);
                }
                return SE_TRUE;
            }
        }
    }
    if (any == 0) {
        if (slot_id != NULL) {
            *slot_id = 0xFF;
        }
        return SE_FALSE;
    }
    g_rec.fail_pwd++;
    if (store_commit() != SE_TRUE) {
        return SE_FALSE;
    }
    return SE_FALSE;
}

SE_STATUS se_fail_add(u8 type)
{
    u32 *slot;

    if (g_ready == 0) {
        return SE_FALSE;
    }
    slot = fail_slot(type);
    if (slot == NULL) {
        return SE_FALSE;
    }
    (*slot)++;
    return store_commit();
}

SE_STATUS se_fail_get(u8 type, u32 *count)
{
    u32 *slot;

    if ((g_ready == 0) || (count == NULL)) {
        return SE_FALSE;
    }
    slot = fail_slot(type);
    if (slot == NULL) {
        return SE_FALSE;
    }
    *count = *slot;
    return SE_TRUE;
}

SE_STATUS se_fail_clear(u8 type)
{
    u32 *slot;

    if (g_ready == 0) {
        return SE_FALSE;
    }
    /* 已经是 0 就别擦页。连续擦三次时，最后一次经常写失败。 */
    if (type == SE_FAIL_ALL) {
        if ((g_rec.fail_face == 0) && (g_rec.fail_pwd == 0) && (g_rec.fail_temp == 0)) {
            return SE_TRUE;
        }
        g_rec.fail_face = 0;
        g_rec.fail_pwd = 0;
        g_rec.fail_temp = 0;
        return store_commit();
    }
    slot = fail_slot(type);
    if (slot == NULL) {
        return SE_FALSE;
    }
    if (*slot == 0) {
        return SE_TRUE;
    }
    *slot = 0;
    return store_commit();
}

SE_STATUS se_audit_append(const u8 *event, u16 len)
{
    u8 msg[SE_SM3_LEN + 64];
    u16 i;

    if ((g_ready == 0) || (event == NULL) || (len == 0) || (len > 64)) {
        return SE_FALSE;
    }
    for (i = 0; i < SE_SM3_LEN; i++) {
        msg[i] = g_rec.audit_root[i];
    }
    for (i = 0; i < len; i++) {
        msg[SE_SM3_LEN + i] = event[i];
    }
    sm3_256(msg, (u32)(SE_SM3_LEN + len), g_rec.audit_root);
    g_rec.audit_count++;
    return store_commit();
}

SE_STATUS se_audit_root_get(u8 out[SE_SM3_LEN], u32 *count)
{
    u8 i;

    if ((g_ready == 0) || (out == NULL)) {
        return SE_FALSE;
    }
    for (i = 0; i < SE_SM3_LEN; i++) {
        out[i] = g_rec.audit_root[i];
    }
    if (count != NULL) {
        *count = g_rec.audit_count;
    }
    return SE_TRUE;
}

SE_STATUS se_fw_pub_ready(void)
{
    if ((g_ready == 0) || (g_rec.fw_valid != SE_VALID)) {
        return SE_FALSE;
    }
    return SE_TRUE;
}

SE_STATUS se_fw_pub_set(const u8 pub[64])
{
    u8 i;

    if ((g_ready == 0) || (pub == NULL)) {
        return SE_FALSE;
    }
    if (SM2_Check_Pubkey((u8 *)pub) != 0) {
        return SE_FALSE;
    }
    /* 已是同一把公钥则不重写 Flash，方便 7258 上电自动补钥。 */
    if (g_rec.fw_valid == SE_VALID) {
        for (i = 0; i < (SM2_BYTE_LEN * 2); i++) {
            if (g_rec.fw_pub[i] != pub[i]) {
                break;
            }
        }
        if (i == (SM2_BYTE_LEN * 2)) {
            return SE_TRUE;
        }
    }
    for (i = 0; i < (SM2_BYTE_LEN * 2); i++) {
        g_rec.fw_pub[i] = pub[i];
    }
    g_rec.fw_valid = SE_VALID;
    return store_commit();
}

u8 se_fw_ver_too_old(u32 ver)
{
    if ((g_ready == 0) || (g_rec.fw_ver_set == 0)) {
        return 0;
    }
    return (ver < g_rec.fw_ver) ? 1u : 0u;
}

u8 se_fw_check(u32 ver, const u8 digest[32], const u8 sig[64])
{
    static const u8 fw_id[16] = {
        '7', '2', '5', '8', 'F', 'W', 'S', 'I',
        'G', 'N', '0', '0', '0', '0', '0', '1'
    };
    static user_id_t uid;
    static SM2_excerpt_t ctx;
    static SM2_sign_t signed_msg;
    static u8 excerpt[SM2_BYTE_LEN];
    static u8 pub[SM2_BYTE_LEN * 2];
    u8 i;

    if ((g_ready == 0) || (digest == NULL) || (sig == NULL)) {
        return 0xFF;
    }
    if (g_rec.fw_valid != SE_VALID) {
        return SE_FW_NOKEY;
    }
    /* 先比版本，旧包不必再做 SM2。 */
    if (se_fw_ver_too_old(ver) != 0) {
        return SE_FW_OLD;
    }
    for (i = 0; i < (SM2_BYTE_LEN * 2); i++) {
        pub[i] = g_rec.fw_pub[i];
    }
    wipe_bytes((u8 *)&uid, sizeof(uid));
    for (i = 0; i < sizeof(fw_id); i++) {
        uid.id[i] = fw_id[i];
    }
    uid.bytelen = (u8)sizeof(fw_id);
    wipe_bytes((u8 *)&ctx, sizeof(ctx));
    SM2_GetExcerpt_Init(&ctx, &uid, pub);
    SM2_GetExcerpt_Update(&ctx, (u8 *)digest, SE_SM3_LEN);
    SM2_GetExcerpt_Final(&ctx, excerpt);
    for (i = 0; i < SM2_BYTE_LEN; i++) {
        signed_msg.r[i] = sig[i];
        signed_msg.s[i] = sig[SM2_BYTE_LEN + i];
    }
    if (SM2_Verify_Sign(&signed_msg, excerpt, pub, NULL) != 0) {
        return SE_FW_BAD;
    }
    if ((g_rec.fw_ver_set == 0) || (ver != g_rec.fw_ver)) {
        g_rec.fw_ver_set = SE_VALID;
        g_rec.fw_ver = ver;
        if (store_commit() != SE_TRUE) {
            return 0xFF;
        }
    }
    return SE_FW_OK;
}

SE_STATUS se_mcu_pub_ready(void)
{
    if ((g_ready == 0) || (g_rec.mcu_valid != SE_VALID)) {
        return SE_FALSE;
    }
    return SE_TRUE;
}

SE_STATUS se_mcu_pub_set(const u8 pub[64])
{
    u8 i;

    if ((g_ready == 0) || (pub == NULL)) {
        return SE_FALSE;
    }
    if (SM2_Check_Pubkey((u8 *)pub) != 0) {
        return SE_FALSE;
    }
    if (g_rec.mcu_valid == SE_VALID) {
        for (i = 0; i < (SM2_BYTE_LEN * 2); i++) {
            if (g_rec.mcu_pub[i] != pub[i]) {
                break;
            }
        }
        if (i == (SM2_BYTE_LEN * 2)) {
            return SE_TRUE;
        }
    }
    for (i = 0; i < (SM2_BYTE_LEN * 2); i++) {
        g_rec.mcu_pub[i] = pub[i];
    }
    g_rec.mcu_valid = SE_VALID;
    return store_commit();
}

u8 se_mcu_ver_too_old(u32 ver)
{
    if ((g_ready == 0) || (g_rec.mcu_ver_set == 0)) {
        return 0;
    }
    return (ver < g_rec.mcu_ver) ? 1u : 0u;
}

u8 se_mcu_check(u32 ver, const u8 digest[32], const u8 sig[64])
{
    static const u8 mcu_id[16] = {
        '8', '7', '6', '7', 'F', 'W', 'S', 'I',
        'G', 'N', '0', '0', '0', '0', '0', '1'
    };
    static user_id_t uid;
    static SM2_excerpt_t ctx;
    static SM2_sign_t signed_msg;
    static u8 excerpt[SM2_BYTE_LEN];
    static u8 pub[SM2_BYTE_LEN * 2];
    u8 i;

    if ((g_ready == 0) || (digest == NULL) || (sig == NULL)) {
        return 0xFF;
    }
    if (g_rec.mcu_valid != SE_VALID) {
        return SE_FW_NOKEY;
    }
    if (se_mcu_ver_too_old(ver) != 0) {
        return SE_FW_OLD;
    }
    for (i = 0; i < (SM2_BYTE_LEN * 2); i++) {
        pub[i] = g_rec.mcu_pub[i];
    }
    wipe_bytes((u8 *)&uid, sizeof(uid));
    for (i = 0; i < sizeof(mcu_id); i++) {
        uid.id[i] = mcu_id[i];
    }
    uid.bytelen = (u8)sizeof(mcu_id);
    wipe_bytes((u8 *)&ctx, sizeof(ctx));
    SM2_GetExcerpt_Init(&ctx, &uid, pub);
    SM2_GetExcerpt_Update(&ctx, (u8 *)digest, SE_SM3_LEN);
    SM2_GetExcerpt_Final(&ctx, excerpt);
    for (i = 0; i < SM2_BYTE_LEN; i++) {
        signed_msg.r[i] = sig[i];
        signed_msg.s[i] = sig[SM2_BYTE_LEN + i];
    }
    if (SM2_Verify_Sign(&signed_msg, excerpt, pub, NULL) != 0) {
        return SE_FW_BAD;
    }
    if ((g_rec.mcu_ver_set == 0) || (ver != g_rec.mcu_ver)) {
        g_rec.mcu_ver_set = SE_VALID;
        g_rec.mcu_ver = ver;
        if (store_commit() != SE_TRUE) {
            return 0xFF;
        }
    }
    return SE_FW_OK;
}
