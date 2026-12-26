/* Level 2: compare the 32-byte hash twice, in two different ways, and leave proof. */
#include "hardening.h"

volatile uint32_t pqclab_proof_a, pqclab_proof_b;

/* Byte by byte, first to last. Differences are collected with OR. */
__attribute__((noinline)) void pqclab_compare_forward(const uint8_t *copy, const uint8_t *computed)
{
  volatile uint32_t proof = PROOF_A_START;
  uint32_t diff = 0;
  for (uint32_t i = 0; i < 32; i++)
  {
    diff |= (uint32_t)(copy[i] ^ computed[i]);
    proof += PROOF_A_STEP;
  }
  pqclab_proof_a = proof + diff * 0x01010101u;
}

/* Word by word, last to first. Differences are mixed into the proof as it grows. */
__attribute__((noinline)) void pqclab_compare_backward(const uint8_t *computed, const uint8_t *original)
{
  volatile uint32_t proof = PROOF_B_START;
  for (uint32_t i = 32; i != 0; i -= 4)
  {
    const uint8_t *x = computed + i - 4, *y = original + i - 4;
    uint32_t wx = x[0] | (uint32_t)x[1] << 8 | (uint32_t)x[2] << 16 | (uint32_t)x[3] << 24;
    uint32_t wy = y[0] | (uint32_t)y[1] << 8 | (uint32_t)y[2] << 16 | (uint32_t)y[3] << 24;
    proof = (proof ^ (wx - wy)) + PROOF_B_STEP;
  }
  pqclab_proof_b = proof;
}
