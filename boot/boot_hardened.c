/* Levels 1 and 2.
 * Level 1 protects the bootloader's own code only.
 * Level 2 is the same code plus a check of the proof left by the hardened comparison
 * inside the signature check. Everything that differs is under "#if LEVEL >= 2". */
#include "hardening.h"
#include "mldsa_native.h"
#include "platform.h"

#if LEVEL < 1
#error "LEVEL must be 1 or 2"
#endif

static uint32_t check_layout(const uint8_t *slot)
{
  const image_header_t *h = (const image_header_t *)(const void *)slot;
  if (h->magic != IMAGE_MAGIC || h->header_size != IMAGE_HEADER_SIZE ||
      h->payload_size == 0 || h->payload_size > IMAGE_MAX_PAYLOAD ||
      h->entry_offset >= h->payload_size)
  {
    return V_BAD;
  }
  return V_GOOD;
}

void boot_main(void)
{
  const uint8_t *const slot = IMAGE_SLOT;
  /* Everything starts at "bad". "volatile" makes the compiler really store and re-read. */
  volatile uint32_t steps = STEPS_START;
  volatile uint32_t layout = V_BAD, first = V_BAD, second = V_BAD;
  volatile int result_a = -1, result_b = -1;

  layout = check_layout(slot);
  CHECK(layout, V_GOOD);
  CHECK(layout, V_GOOD);
  steps += STEP_LAYOUT;

#if LEVEL >= 2
  pqclab_proof_a = V_BAD;
  pqclab_proof_b = V_BAD;
#endif

  const uint32_t signed_size =
      IMAGE_HEADER_SIZE + ((const image_header_t *)(const void *)slot)->payload_size;
  int result = -1; /* bad until the library says otherwise, in case the store below is skipped */
  result = mldsa_verify(slot + signed_size, slot, signed_size,
                        (const uint8_t *)SIGN_CONTEXT, SIGN_CONTEXT_LEN, boot_public_key);
  result_a = result;
  result_b = result;
  steps += STEP_VERIFY;

  /* The same result, turned into an unusual constant in two different ways. */
  if (result_a == 0)
  {
    first = HIDDEN(V_GOOD);
  }
  steps += STEP_FIRST;
  second = HIDDEN(V_GOOD) ^ (uint32_t)result_b;
  steps += STEP_SECOND;

  /* Halting is the default: every check must pass, and each one stands alone.
   * Then everything is read from memory and checked a second time. */
  CHECK(first, V_GOOD);
  CHECK(second, V_GOOD);
#if LEVEL >= 2
  CHECK(pqclab_proof_a, PROOF_A_DONE);
  CHECK(pqclab_proof_b, PROOF_B_DONE);
#endif
  CHECK(steps, STEPS_DONE);

  CHECK(first, V_GOOD);
  CHECK(second, V_GOOD);
#if LEVEL >= 2
  CHECK(pqclab_proof_a, PROOF_A_DONE);
  CHECK(pqclab_proof_b, PROOF_B_DONE);
#endif
  CHECK(steps, STEPS_DONE);

  launch_image(slot);
}

/* Several loops in a row: skipping one lands on the next, which jumps back. */
__attribute__((naked, noreturn, used)) void halt_device(void)
{
  __asm__ volatile(
      "b .            \n"
      "b halt_device  \n"
      "b halt_device  \n"
      "b halt_device  \n");
}
