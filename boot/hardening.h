/* Constants for levels 1 and 2. Good and bad differ in every bit, and neither is 0 or 1. */
#ifndef HARDENING_H
#define HARDENING_H
#include <stdint.h>

#define V_GOOD 0x3CA5965Au
#define V_BAD 0xC35A69A5u

/* Step counter: every stage adds its own number, so a missing stage shows in the total. */
#define STEPS_START 0x1F2E3D4Cu
#define STEP_LAYOUT 0x01030507u
#define STEP_VERIFY 0x020B0D11u
#define STEP_FIRST 0x04131719u
#define STEP_SECOND 0x081D1F25u
#define STEPS_DONE (STEPS_START + STEP_LAYOUT + STEP_VERIFY + STEP_FIRST + STEP_SECOND)

/* Level 2: what the two comparisons must leave behind. The value is built up inside the
 * loops, so it is only right when every pass ran and every byte matched. */
#define PROOF_A_START 0x51C64E6Du
#define PROOF_A_STEP 0x01234567u
#define PROOF_A_DONE (PROOF_A_START + 32u * PROOF_A_STEP)
#define PROOF_B_START 0x6C078965u
#define PROOF_B_STEP 0x02468ACFu
#define PROOF_B_DONE (PROOF_B_START + 8u * PROOF_B_STEP)

extern volatile uint32_t pqclab_proof_a, pqclab_proof_b;
void pqclab_compare_forward(const uint8_t *copy, const uint8_t *computed);
void pqclab_compare_backward(const uint8_t *computed, const uint8_t *original);

/* Stop here. The call is written twice and followed by an undefined instruction, so
 * skipping one instruction can't run on into the code that comes next. */
#define STOP()                                                       \
  do                                                                 \
  {                                                                  \
    __asm__ volatile("bl halt_device\n bl halt_device\n udf #1\n"); \
    __builtin_unreachable();                                         \
  } while (0)

/* A constant that the optimiser can't see, built on the spot each time it is used.
 * Without this, two things went wrong at -O2 and -Os (see REPORT.md):
 *  - The compiler reasoned that a value which passed its first check must equal the constant,
 *    and turned the second check into "is it still the same as before?".
 *  - It loaded the constant once and shared it, so one skipped load could spoil both checks. */
#define HIDDEN(constant)                                                       \
  __extension__({                                                              \
    uint32_t c_;                                                               \
    __asm__ volatile("movw %0, %1\n movt %0, %2\n"                             \
                     : "=r"(c_)                                                \
                     : "i"((constant) & 0xFFFFu), "i"((constant) >> 16));      \
    c_;                                                                        \
  })

#define CHECK(value, expected)      \
  do                                \
  {                                 \
    if ((value) != HIDDEN(expected)) \
    {                               \
      STOP();                       \
    }                               \
  } while (0)
#endif
