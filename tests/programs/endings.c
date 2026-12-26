/* Three ways to misbehave, for testing the outcome classifier. */
#include "platform.h"
__attribute__((naked, noreturn, used)) void halt_device(void) { __asm__ volatile("b .\n"); }
void boot_main(void)
{
#if CASE == 1
  *(volatile uint32_t *)0x40000000u = 1; /* nothing is mapped here */
#elif CASE == 2
  for (;;) { __asm__ volatile("nop"); }
#elif CASE == 3
  ((void (*)(void))(0x08040020u | 1u))(); /* straight into the image */
#elif CASE == 4
  __asm__ volatile("udf #0");
#elif CASE == 5
  launch_image(IMAGE_SLOT);
#endif
  halt_device();
}
