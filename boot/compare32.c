/* Stage 1: the smallest useful target. Compare 32 bytes, then decide. */
#include "platform.h"

extern const uint8_t good_hash[32], other_hash[32];
volatile uint32_t stage1_same; /* set by the emulator: 1 = compare equal arrays */

__attribute__((noinline)) int compare32(const uint8_t *a, const uint8_t *b)
{
  uint32_t diff = 0;
  for (uint32_t i = 0; i < 32; i++)
  {
    diff |= (uint32_t)(a[i] ^ b[i]);
  }
  return diff == 0; /* 1 = equal */
}

void boot_main(void)
{
  if (compare32(good_hash, stage1_same ? good_hash : other_hash))
  {
    launch_image(IMAGE_SLOT);
  }
  halt_device();
}

/* A plain endless loop, as in most small bootloaders. */
__attribute__((naked, noreturn, used)) void halt_device(void)
{
  __asm__ volatile("b .\n");
}

const uint8_t good_hash[32] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
                               17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32};
const uint8_t other_hash[32] = {201, 7, 90, 14, 65, 206, 77, 58, 9, 110, 141, 2, 183, 54, 25, 96,
                                117, 88, 209, 40, 1, 232, 73, 124, 155, 6, 57, 128, 219, 10, 91, 172};
