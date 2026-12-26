/* Level 0: no protections. Check once, then branch. */
#include "mldsa_native.h"
#include "platform.h"

static int image_is_valid(const uint8_t *slot)
{
  const image_header_t *h = (const image_header_t *)(const void *)slot;
  if (h->magic != IMAGE_MAGIC || h->header_size != IMAGE_HEADER_SIZE ||
      h->payload_size == 0 || h->payload_size > IMAGE_MAX_PAYLOAD ||
      h->entry_offset >= h->payload_size)
  {
    return 0;
  }
  uint32_t signed_size = IMAGE_HEADER_SIZE + h->payload_size;
  return mldsa_verify(slot + signed_size, slot, signed_size, (const uint8_t *)SIGN_CONTEXT,
                      SIGN_CONTEXT_LEN, boot_public_key) == 0;
}

void boot_main(void)
{
  if (image_is_valid(IMAGE_SLOT))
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
