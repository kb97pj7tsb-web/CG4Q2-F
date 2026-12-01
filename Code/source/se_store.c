#include "se_store.h"
#include "flash.h"
#include "random.h"
#include "sha1_sm3.h"
#include "common_tool.h"

#include <string.h>

#define SE_MAGIC                0x43473451u
#define SE_VERSION              2u
#define SE_VALID                0xA5u
#define SE_STORE_ADDR           (FLASH_BASEADDR + 0x0007FC00u)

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
    u32 crc;
} se_record_t;
#pragma pack()

static se_record_t g_rec;
static u8 g_ready;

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

    g_rec.crc = crc32_calc((const u8 *)&g_rec, (u16)(sizeof(g_rec) - sizeof(g_rec.crc)));
    for (i = 0; i < (FLASH_PAGE_BYTESIZE / 4); i++) {
        page[i] = 0xFFFFFFFFu;
    }
    raw = (u8 *)page;
    for (i = 0; i < sizeof(g_rec); i++) {
        raw[i] = ((const u8 *)&g_rec)[i];
    }
    if (flash_page_write_main(SE_STORE_ADDR, page, 0, 0) != SE_TRUE) {
        return SE_FALSE;
    }
    if (Mem_compare((u8 *)SE_STORE_ADDR, raw, FLASH_PAGE_BYTESIZE) != 0) {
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

static void record_clear(void);

static u32 read_u32(const u8 *p)
{
    return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}

static SE_STATUS migrate_v1(const u8 *page)
{
    u16 i;
    u32 crc;

    crc = crc32_calc(page, 140);
    if (crc != read_u32(page + 140)) {
        return SE_FALSE;
    }
    record_clear();
    g_rec.root_valid = page[8];
    for (i = 0; i < SE_ROOT_LEN; i++) {
        g_rec.root_key[i] = page[12 + i];
    }
    g_rec.fail_face = read_u32(page + 92);
    g_rec.fail_pwd = read_u32(page + 96);
    g_rec.fail_temp = read_u32(page + 100);
    for (i = 0; i < SE_SM3_LEN; i++) {
        g_rec.audit_root[i] = page[104 + i];
    }
    g_rec.audit_count = read_u32(page + 136);
    if (g_rec.root_valid != SE_VALID) {
        return SE_FALSE;
    }
    return store_commit();
}

static SE_STATUS load_record(void)
{
    const u8 *page = (const u8 *)SE_STORE_ADDR;
    u32 crc;
    u16 i;
    u32 version;

    if (page_is_blank(page)) {
        return SE_FALSE;
    }
    if (read_u32(page) != SE_MAGIC) {
        return SE_FALSE;
    }
    version = read_u32(page + 4);
    if (version == 1u) {
        return migrate_v1(page);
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

static SE_STATUS create_root(void)
{
    record_clear();
    if (GetRandom(g_rec.root_key, SE_ROOT_LEN, 4) != SE_TRUE) {
        return SE_FALSE;
    }
    g_rec.root_valid = SE_VALID;
    return store_commit();
}

SE_STATUS se_init(void)
{
    g_ready = 0;
    flash_init(160);
    if (load_record() != SE_TRUE) {
        if (!page_is_blank((const u8 *)SE_STORE_ADDR)) {
            if (flash_page_erase(SE_STORE_ADDR, 0) != SE_TRUE) {
                return SE_FALSE;
            }
        }
        if (create_root() != SE_TRUE) {
            return SE_FALSE;
        }
    }
    g_ready = 1;
    return SE_TRUE;
}

SE_STATUS se_root_ready(void)
{
    if ((g_ready == 0) || (g_rec.root_valid != SE_VALID)) {
        return SE_FALSE;
    }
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

SE_STATUS se_pwd_verify(const u8 pwd[SE_PWD_LEN], u8 *slot_id)
{
    u8 i;
    u8 any = 0;

    if (slot_id != NULL) {
        *slot_id = 0;
    }
    if ((g_ready == 0) || (pwd == NULL)) {
        return SE_FALSE;
    }
    for (i = 0; i < SE_ADMIN_SLOTS; i++) {
        if (g_rec.admin[i].valid == SE_VALID) {
            any = 1;
        }
        if (password_matches(pwd, &g_rec.admin[i])) {
            g_rec.fail_pwd = 0;
            if (store_commit() != SE_TRUE) {
                return SE_FALSE;
            }
            if (slot_id != NULL) {
                *slot_id = (u8)(i + 1u);
            }
            return SE_TRUE;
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
    slot = fail_slot(type);
    if (slot == NULL) {
        return SE_FALSE;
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
