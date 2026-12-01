#include "core_cm3.h"
#include "common_tool.h"
#include "cpr.h"
#include "icache.h"
#include "uart.h"
#include "chip_reg.h"
#include "se_store.h"
#include "se_spi.h"

#define CMD_MAX 80

static void uart0_init(void)
{
    Uart_Config cfg;

    cfg.Baudrate = BAUD_115200;
    cfg.Uart_mode = UART_NO_PARITY_BIT | UART_STOP_1BIT | UART_DATA_8BIT;
    Uart_Init(UART_0, &cfg);
}

static void uart0_puts(const char *s)
{
    while (*s) {
        Uart_putchar(UART_0, (u8)(*s++));
    }
}

static void uart0_putc(char c)
{
    while ((UART0->LSR & TEMT) == 0) {
    }
    UART0->T_D_R_union.THR = (u8)c;
}

static void print_ok(void)
{
    uart0_puts("OK\r\n");
}

static void print_fail(void)
{
    uart0_puts("FAIL\r\n");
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

static void print_hex(const u8 *data, u16 len)
{
    static const char hex[] = "0123456789ABCDEF";
    u16 i;

    for (i = 0; i < len; i++) {
        uart0_putc(hex[(data[i] >> 4) & 0x0F]);
        uart0_putc(hex[data[i] & 0x0F]);
    }
}

static void print_help(void)
{
    uart0_puts("\r\nCG4Q test cmds:\r\n");
    uart0_puts("H          help\r\n");
    uart0_puts("R          root ready?\r\n");
    uart0_puts("E12345678  enroll admin1\r\n");
    uart0_puts("V12345678  verify admin\r\n");
    uart0_puts("A0/A1/A2   fail++ face/pwd/temp\r\n");
    uart0_puts("Q0/Q1/Q2   query fail count\r\n");
    uart0_puts("C0/C1/C2   clear fail count\r\n");
    uart0_puts("Tevent     audit append\r\n");
    uart0_puts("G          audit root+count\r\n");
}

static u8 is_digit8(const char *s)
{
    u8 i;

    for (i = 0; i < SE_PWD_LEN; i++) {
        if ((s[i] < '0') || (s[i] > '9')) {
            return 0;
        }
    }
    return (s[SE_PWD_LEN] == 0) ? 1 : 0;
}

static void handle_cmd(char *line)
{
    u8 pwd[SE_PWD_LEN];
    u8 type;
    u32 count;
    u8 root[SE_SM3_LEN];
    u8 i;

    if ((line[0] == 'H') || (line[0] == 'h')) {
        print_help();
        return;
    }

    if ((line[0] == 'R') || (line[0] == 'r')) {
        if (se_root_ready() == SE_TRUE) {
            uart0_puts("ROOT READY\r\n");
        } else {
            uart0_puts("ROOT MISSING\r\n");
        }
        return;
    }

    if (((line[0] == 'E') || (line[0] == 'e')) && is_digit8(&line[1])) {
        for (i = 0; i < SE_PWD_LEN; i++) {
            pwd[i] = (u8)line[1 + i];
        }
        if (se_pwd_enroll(1, pwd) == SE_TRUE) {
            print_ok();
        } else {
            print_fail();
        }
        return;
    }

    if (((line[0] == 'V') || (line[0] == 'v')) && is_digit8(&line[1])) {
        u8 slot = 0;
        for (i = 0; i < SE_PWD_LEN; i++) {
            pwd[i] = (u8)line[1 + i];
        }
        if (se_pwd_verify(pwd, &slot) == SE_TRUE) {
            print_ok();
        } else {
            print_fail();
        }
        return;
    }

    if ((((line[0] == 'A') || (line[0] == 'a') ||
          (line[0] == 'Q') || (line[0] == 'q') ||
          (line[0] == 'C') || (line[0] == 'c')) &&
         ((line[1] == '0') || (line[1] == '1') || (line[1] == '2')) &&
         (line[2] == 0))) {
        type = (u8)(line[1] - '0');
        if ((line[0] == 'A') || (line[0] == 'a')) {
            if (se_fail_add(type) == SE_TRUE) {
                print_ok();
            } else {
                print_fail();
            }
            return;
        }
        if ((line[0] == 'Q') || (line[0] == 'q')) {
            if (se_fail_get(type, &count) == SE_TRUE) {
                uart0_puts("CNT=");
                print_u32(count);
                uart0_puts("\r\n");
            } else {
                print_fail();
            }
            return;
        }
        if (se_fail_clear(type) == SE_TRUE) {
            print_ok();
        } else {
            print_fail();
        }
        return;
    }

    if (((line[0] == 'T') || (line[0] == 't')) && (line[1] != 0)) {
        i = 0;
        while ((line[1 + i] != 0) && (i < 64)) {
            i++;
        }
        if (se_audit_append((const u8 *)&line[1], i) == SE_TRUE) {
            print_ok();
        } else {
            print_fail();
        }
        return;
    }

    if (((line[0] == 'G') || (line[0] == 'g')) && (line[1] == 0)) {
        if (se_audit_root_get(root, &count) == SE_TRUE) {
            uart0_puts("ROOT=");
            print_hex(root, SE_SM3_LEN);
            uart0_puts(" CNT=");
            print_u32(count);
            uart0_puts("\r\n");
        } else {
            print_fail();
        }
        return;
    }

    uart0_puts("ERR CMD\r\n");
}

static void read_line(char *buf, u8 max_len)
{
    u8 n = 0;
    u8 ch;

    while (1) {
        ch = Uart_getchar(UART_0);
        if ((ch == '\r') || (ch == '\n')) {
            buf[n] = 0;
            uart0_puts("\r\n");
            return;
        }
        if ((ch == 0x08) || (ch == 0x7F)) {
            if (n > 0) {
                n--;
                uart0_puts("\b \b");
            }
            continue;
        }
        if ((n + 1) < max_len) {
            buf[n++] = (char)ch;
            uart0_putc((char)ch);
        }
    }
}

volatile u32 g_ms;

int main(void)
{
    char line[CMD_MAX];
    SE_STATUS st;

    init_cache_enable();
    Sysclk_Config(PLLOUT, CLK_Div_One_Point_Five, 30, 2, 0);
    Cryclk_Switch(DEV_CLK_SRC_PLLOUT, CLK_Div_2);
    uart0_init();

    st = se_init();
    se_spi_init();
    if (st == SE_TRUE) {
        uart0_puts("\r\nSE OK\r\n");
    } else {
        uart0_puts("\r\nSE FAIL\r\n");
    }
    print_help();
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
        if (se_spi_poll() != 0) {
            idle_ms = g_ms;
        }
        if ((UART0->LSR & DR) != 0) {
            read_line(line, CMD_MAX);
            handle_cmd(line);
            uart0_puts(">");
            idle_ms = g_ms;
            continue;
        }
        if ((u32)(g_ms - idle_ms) < 2000u) {
            continue;
        }
        uart0_puts("\r\nIN\r\n");
        se_idle_sleep();
        __enable_irq();
        uart0_puts("SLEEP NOT HELD\r\n");
        idle_ms = g_ms;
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
