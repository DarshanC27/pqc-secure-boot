/* A tiny firmware. It writes a marker to memory so a test can see that it ran. */
#include <stdint.h>
#ifndef MARKER
#error "MARKER must be set"
#endif
__attribute__((naked, noreturn, section(".text.start"))) void start(void)
{
  __asm__ volatile(
      "ldr r0, =0x20000F00 \n"
      "ldr r1, =%c0        \n"
      "str r1, [r0]        \n"
      "b .                 \n"
      ".ltorg              \n" ::"i"(MARKER));
}
/* Padding, so the image has a realistic size. */
__attribute__((used, section(".rodata.pad"))) const uint8_t pad[1000] = {MARKER & 0xff, 1, 2, 3};
