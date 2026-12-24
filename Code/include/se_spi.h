#ifndef SE_SPI_H
#define SE_SPI_H

void se_spi_init(void);
int se_spi_poll(void);
/* 应答已放入发送缓冲、主机还没时钟读走时为 1。这段时间不能进休眠。 */
int se_spi_resp_pending(void);
/* 应答刚被读走、数据线还在松开窗口里时为 1。 */
int se_spi_releasing(void);
/* 收到休眠命令后为 1。主机一直不发时，由 main 的 3 分钟保底决定。 */
int se_spi_sleep_requested(void);
void se_spi_sleep_clear(void);
void se_idle_sleep(void);

#endif
