#ifndef SE_STORE_H
#define SE_STORE_H

#include "datatype.h"

/* 已实现：RootKey、10 个管理员槽的 8 位常驻密码 SM3、三套试错计数、门锁原有记录的审计哈希根。
 * 以后再加，等报文或模组能力：
 * 2 设备 SM2 证书和报文签名
 * 3 人脸特征模板进芯片并在芯片内比对（模组须先导出特征）
 * 5 临时密码加密包，芯片内解密、验签、派生
 * 7 防重放单调计数器
 * 8 安全策略四项数值
 * 9 的后半：临时密码下发、实名绑定这两类记录进哈希
 */

#define SE_PWD_LEN              8
#define SE_ADMIN_SLOTS          10
#define SE_ROOT_LEN             32
#define SE_SALT_LEN             16
#define SE_SM3_LEN              32

#define SE_FAIL_FACE            0
#define SE_FAIL_PWD             1
#define SE_FAIL_TEMP            2

/* 上电加载安全区。已有有效记录则沿用。空白或认不出来时，擦掉这一页并重新生成 RootKey。 */
SE_STATUS se_init(void);

/* 只返回 RootKey 是否已就绪，不导出密钥内容。 */
SE_STATUS se_root_ready(void);

/* 登记某个管理员槽的 8 位密码。id 为 1~10。片内保存 SM3(盐||密码) 和盐。 */
SE_STATUS se_pwd_enroll(u8 id, const u8 pwd[SE_PWD_LEN]);

/* 删除某个管理员槽。 */
SE_STATUS se_pwd_clear(u8 id);

/* 在全部管理员槽里比较。匹配时 *slot 为 1~10，并清零密码计数。
 * 没有任何已登记密码时 *slot 为 0xFF，且不加计数。
 * 有登记但不匹配时 *slot 为 0，并加一。 */
SE_STATUS se_pwd_verify(const u8 pwd[SE_PWD_LEN], u8 *slot);

SE_STATUS se_fail_add(u8 type);
SE_STATUS se_fail_get(u8 type, u32 *count);
SE_STATUS se_fail_clear(u8 type);

/* 新根 = SM3(旧根 || 事件)。事件正文不写入芯片。 */
SE_STATUS se_audit_append(const u8 *event, u16 len);
SE_STATUS se_audit_root_get(u8 out[SE_SM3_LEN], u32 *count);

#endif
