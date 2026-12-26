/* Reset code and the two end points. Shared by all three levels. */
#include "hardening.h"
#include "platform.h"

extern uint32_t __stack_top, __bss_start, __bss_end;
void reset_handler(void) __attribute__((noreturn));

__attribute__((section(".vectors"), used)) static const void *const vectors[2] = {
    &__stack_top, (const void *)reset_handler};

void reset_handler(void)
{
  for (volatile uint32_t *p = &__bss_start; p < &__bss_end; p++)
  {
    *p = 0;
  }
  boot_main();
#if LEVEL >= 1
  STOP(); /* in case the call above is skipped */
#endif
}

/* Jump to the firmware. Reaching the first instruction of launch_image counts as "accepted".
 * r0 = slot. The entry address is slot + header + entry_offset, with the Thumb bit set. */
#define LAUNCH               \
  "ldr  r1, [r0, #16]   \n"  \
  "add  r1, r1, r0      \n"  \
  "add  r1, r1, #33     \n"  \
  "bx   r1              \n"

#if LEVEL == 0
__attribute__((naked, noreturn, used)) void launch_image(const uint8_t *slot __attribute__((unused)))
{
  __asm__ volatile(LAUNCH);
}
#else
/* The same code behind a guard. Code that runs on by accident from whatever the linker
 * put in front of it stops here and doesn't slide into launch_image. */
__attribute__((naked, used)) void launch_guard(void)
{
  __asm__ volatile(
      "bl   halt_device     \n"
      "bl   halt_device     \n"
      "udf  #1              \n"
      ".global launch_image \n"
      ".type launch_image, %function \n"
      ".thumb_func          \n"
      "launch_image:        \n" LAUNCH);
}
#endif
