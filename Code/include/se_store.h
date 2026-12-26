#ifndef SE_STORE_H
#define SE_STORE_H

#include "datatype.h"

/* 已实现：RootKey、设备 SM2 密钥（只导出公钥）、10 个管理员槽的 8 位常驻密码 SM3、
 * 三套试错计数、门锁原有记录的审计哈希根。
 * 平台 CA 根证书等对方把证书原文发来再写入。报文双向认证还没接。
 * 片内已能用设备私钥做 SM2 签名和解密。私钥不出片。签名的用户标识是 1234567812345678。
 * 以后再加，等报文或模组能力：
 * 3 人脸特征模板进芯片并在芯片内比对（模组须先导出特征）
 * 5 临时密码加密包，芯片内解密、验签、派生
 * 7 防重放单调计数器
 * 8 安全策略四项数值
 * 9 的后半：临时密码下发、实名绑定这两类记录进哈希
 */

#define SE_PWD_LEN              8
/* 开门时允许前后虚位，总长仍不超过门锁按键上限。录入仍必须刚好 8 位。 */
#define SE_PWD_INPUT_MAX        20
#define SE_ADMIN_SLOTS          10
#define SE_ROOT_LEN             32
#define SE_SALT_LEN             16
#define SE_SM3_LEN              32

#define SE_FAIL_FACE            0
#define SE_FAIL_PWD             1
#define SE_FAIL_TEMP            2
/* 三套一次清掉，只写一次 Flash。 */
#define SE_FAIL_ALL             0xFFu

/* 上电加载安全区。已有有效记录则沿用，不改已有密码。
 * 空白或认不出来时重新生成 RootKey，并写入两把出厂密码。 */
SE_STATUS se_init(void);

/* 本次上电是新生成的记录时返回 1。沿用 NVR 里已有记录时返回 0。 */
u8 se_boot_is_new(void);

/* 只返回 RootKey 是否已就绪，不导出密钥内容。 */
SE_STATUS se_root_ready(void);

/* 设备 SM2 公钥 64 字节（X||Y）。私钥不提供读接口。 */
SE_STATUS se_sm2_pubkey(u8 out[64]);

/* 用设备私钥对 msg 做 SM2 签名。sig 为 r(32) || s(32)。每次签名值不同，都能用公钥验过。 */
SE_STATUS se_sm2_sign(const u8 *msg, u16 len, u8 sig[64]);

/* 用设备私钥解开 SM2 密文。密文顺序 C1 || C3 || C2，长度 = 明文长度 + 96。 */
SE_STATUS se_sm2_decrypt(const u8 *cipher, u16 cipher_len, u8 *out, u16 out_max, u16 *out_len);

/* 用外部公钥做 SM2 加密。明文最长 256。密文 C1||C3||C2，长度 = 明文 + 96。 */
SE_STATUS se_sm2_encrypt(const u8 pubkey[64], const u8 *msg, u16 msg_len,
                         u8 *out, u16 out_max, u16 *out_len);
/* 长明文分步加密。Update 的明文必须正好 128 字节。Final 的剩余长度必须小于 128。 */
SE_STATUS se_sm2_enc_begin(const u8 pubkey[64], u8 c1_out[64]);
SE_STATUS se_sm2_enc_update(const u8 plain[128], u8 c2_out[128]);
SE_STATUS se_sm2_enc_final(const u8 *plain, u16 rem, u8 c3_out[32], u8 *c2_last);

/* 用外部公钥验 SM2 签名。用户标识 1234567812345678。sig 为 r||s。 */
SE_STATUS se_sm2_verify(const u8 pubkey[64], const u8 *msg, u16 len, const u8 sig[64]);

/* 是否已有任意一个常驻密码。只查看，不加试错次数。1 有，0 没有。 */
u8 se_pwd_any(void);

/* 登记某个管理员槽的 8 位密码。id 为 1~10。片内保存 SM3(盐||密码) 和盐。 */
SE_STATUS se_pwd_enroll(u8 id, const u8 pwd[SE_PWD_LEN]);

/* 删除某个管理员槽。 */
SE_STATUS se_pwd_clear(u8 id);

/* 恢复出厂：清掉 1~10 号槽，写回两把默认密码，并清零三套试错次数。根密钥和设备私钥不动。只写一次 Flash。 */
SE_STATUS se_factory_restore(void);

/* 在全部管理员槽里比较。匹配时 *slot 为 1~10，并清零密码计数。
 * 没有任何已登记密码时 *slot 为 0xFF，且不加计数。
 * 有登记但不匹配时 *slot 为 0，并加一。 */
/* len 为实际按键个数。芯片在里面滑动取连续 8 位，整串只记一次失败。 */
SE_STATUS se_pwd_verify(const u8 *pwd, u8 len, u8 *slot);

SE_STATUS se_fail_add(u8 type);
SE_STATUS se_fail_get(u8 type, u32 *count);
SE_STATUS se_fail_clear(u8 type);

/* 新根 = SM3(旧根 || 事件)。事件正文不写入芯片。 */
SE_STATUS se_audit_append(const u8 *event, u16 len);
SE_STATUS se_audit_root_get(u8 out[SE_SM3_LEN], u32 *count);

/* 固件验签公钥，和设备 SM2 分开。私钥不进芯片。 */
#define SE_FW_OK                0
#define SE_FW_NOKEY             2
#define SE_FW_BAD               3
#define SE_FW_OLD               4

SE_STATUS se_fw_pub_set(const u8 pub[64]);
/* 固件验签公钥是否已就绪。 */
SE_STATUS se_fw_pub_ready(void);
/* 1：包里的 ver 比芯片里已存的小，应直接拒绝。0：可通过或不曾记过版本。 */
u8 se_fw_ver_too_old(u32 ver);
/* digest 是待签内容的 SM3。用户标识固定为 7258FWSIGN000001。ver 只增不减。 */
u8 se_fw_check(u32 ver, const u8 digest[32], const u8 sig[64]);

/* 8767 固件验签，和 7258 的公钥、版本分开。用户标识固定为 8767FWSIGN000001。 */
SE_STATUS se_mcu_pub_set(const u8 pub[64]);
SE_STATUS se_mcu_pub_ready(void);
u8 se_mcu_ver_too_old(u32 ver);
u8 se_mcu_check(u32 ver, const u8 digest[32], const u8 sig[64]);

#endif
