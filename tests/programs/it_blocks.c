/* Conditional (IT) blocks of every length, for testing the skip fault. */
#include "platform.h"
__attribute__((naked, noreturn, used)) void halt_device(void) { __asm__ volatile("b .\n"); }
__attribute__((naked)) void boot_main(void)
{
  __asm__ volatile(
      "movs r0, #5 \n movs r1, #7 \n movs r2, #0 \n movs r3, #0 \n movs r4, #0 \n movs r5, #0 \n"
      "cmp r0, r1 \n it lt \n addlt r2, r2, #1 \n"
      "cmp r0, r1 \n ite ge \n addge.w r2, r2, #0x100 \n addlt r3, r3, #2 \n"
      "cmp r0, #5 \n ittet eq \n addeq r4, r4, #1 \n subeq.w r4, r4, #0x20 \n movne r4, #9 \n addeq r5, r5, #3 \n"
      "cmp r0, #6 \n itttt eq \n moveq r2, #1 \n moveq.w r3, #2 \n moveq r4, #3 \n moveq r5, #4 \n"
      "cmp r1, #7 \n itt ne \n addne r2, #1 \n bne halt_device \n"
      "adds r2, r2, r3 \n adds r4, r4, r5 \n b halt_device \n");
}
