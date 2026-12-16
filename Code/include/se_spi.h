#ifndef SE_SPI_H
#define SE_SPI_H

void se_spi_init(void);
int se_spi_poll(void);
/* 应答已放入发送缓冲、主机还没时钟读走时为 1。这段时间不能进休眠。 */
int se_spi_resp_pending(void);
void se_idle_sleep(void);

#endif
