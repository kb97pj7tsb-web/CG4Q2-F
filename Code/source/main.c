#include "core_cm3.h"
#include "common_tool.h"
#include "cpr.h"
#include "icache.h"
#include "uart.h"
#include "chip_reg.h"
#include "se_store.h"
#include "se_spi.h"

static void uart0_init(void)
{
    Uart_Config cfg;

    cfg.Baudrate = BAUD_115200;
    cfg.Uart_mode = UART_NO_PARITY_BIT | UART_STOP_1BIT | UART_DATA_8BIT;
    Uart_Init(UART_0, &cfg);
}

static void uart0_putc(char c)
{
    u32 spin = 0;

    /* 发送状态卡死时不能一直等，否则进不了休眠。 */
    while (((UART0->LSR & TEMT) == 0) && (spin < 100000u)) {
        spin++;
    }
    UART0->T_D_R_union.THR = (u8)c;
}

static void uart0_puts(const char *s)
{
    while (*s) {
        uart0_putc(*s++);
    }
}

static void print_u32(u32 v)
{
    char buf[11];
    u8 i = 10;

    buf[i] = 0;
    if (v == 0) {
        uart0_putc('0');
        return;
    }
    while (v > 0) {
        buf[--i] = (char)('0' + (v % 10u));
        v /= 10u;
    }
    uart0_puts(&buf[i]);
}

volatile u32 g_ms;

int main(void)
{
    SE_STATUS st;

    init_cache_enable();
    Sysclk_Config(PLLOUT, CLK_Div_One_Point_Five, 30, 2, 0);
    Cryclk_Switch(DEV_CLK_SRC_PLLOUT, CLK_Div_2);
    uart0_init();
    uart0_puts("\r\nSE BOOT\r\n");

    st = se_init();
    se_spi_init();
    if (st == SE_TRUE) {
        if (se_boot_is_new() != 0) {
            uart0_puts("\r\nSE NEW\r\n");
        } else {
            uart0_puts("\r\nSE KEEP\r\n");
        }
    } else {
        uart0_puts("\r\nSE FAIL\r\n");
    }
    uart0_puts("\r\nRST ");
    print_u32(SYSCTRL->ABNORMAL_RST);
    uart0_puts(" STA ");
    print_u32(SYSCTRL->ABNORMAL_STATUS);
    uart0_puts("\r\nSE SLEEP19\r\n>");

    /* 160MHz CPU clock, 1ms tick. Counts only while interrupts are on. */
    dev1_clk_enable(SYSTICK_REFCLK_GATE_BIT);
    SysTick_Config(160000);

    while (1) {
        static u32 idle_ms = 0;
        static u32 tick_seen = 0;
        static u32 quiet_spins = 0;
        int alive;

        /* 应答之后数据线松开，SPI 仍可接收。
         * 醒着期间等休眠命令。主机一直不发，空闲满 3 分钟再睡。 */
        alive = se_spi_poll();
        if (alive != 0) {
            idle_ms = g_ms;
            quiet_spins = 0;
        }
        /*
         * 应答还在发送缓冲里。主机这次要等几秒才来读。
         * 若这时进休眠，MISO 会先松开，主机读到的全是 00。
         * 从应答放进缓冲起保留 8 秒；没人来读再按后面的条件睡。
         */
        if (se_spi_resp_pending() && ((u32)(g_ms - idle_ms) < 8000u)) {
            quiet_spins = 0;
            continue;
        }
        if (se_spi_releasing()) {
            quiet_spins = 0;
            continue;
        }
        if (g_ms != tick_seen) {
            tick_seen = g_ms;
            quiet_spins = 0;
        } else if (alive == 0) {
            quiet_spins++;
        }
        /*
         * 正常只在收到休眠命令后睡。主机若一直不发，空闲满 3 分钟仍睡。
         * 节拍停了，空转够久也要睡，不能停在 160MHz。
         */
        if (!se_spi_sleep_requested()
            && ((u32)(g_ms - idle_ms) < 180000u)
            && (quiet_spins < 16000000u)) {
            continue;
        }
        uart0_puts("\r\nIN\r\n");
        se_spi_sleep_clear();
        se_idle_sleep();
        __enable_irq();
        dev1_clk_enable(SYSTICK_REFCLK_GATE_BIT);
        SysTick_Config(160000);
        uart0_puts("SLEEP NOT HELD\r\n");
        idle_ms = g_ms;
        tick_seen = g_ms;
        quiet_spins = 0;
    }
}

void SysTick_Handler(void)
{
    g_ms++;
}

void SystemInit(void)
{
    NVIC->ICPR[0] = 0xFFFFFFFF;
    NVIC->ICPR[1] = 0xFFFFFFFF;
    SCB->SHCSR |= (SCB_SHCSR_USGFAULTENA_Msk | SCB_SHCSR_BUSFAULTENA_Msk | SCB_SHCSR_MEMFAULTENA_Msk);
    REG_SET_BIT_VALUE(SYSCTRL->SYS_CLK_DIV_CON, 4, 0, 0);
    __enable_irq();
}

void SVC_Handler(void)
{
    __nop();
}

void HardFault_Handler(void)
{
    while (1) {
    }
}

void MemManage_Handler(void)
{
    while (1) {
    }
}

void BusFault_Handler(void)
{
    while (1) {
    }
}

void UsageFault_Handler(void)
{
    while (1) {
    }
}
