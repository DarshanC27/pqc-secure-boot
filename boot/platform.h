/* The emulated board. Fixed addresses, no peripherals. */
#ifndef PLATFORM_H
#define PLATFORM_H
#include <stddef.h>
#include <stdint.h>

#ifndef LEVEL
#define LEVEL 0
#endif

#define IMAGE_SLOT ((const uint8_t *)0x08040000u) /* where the firmware image sits */
#define IMAGE_SLOT_SIZE 0x10000u

#define IMAGE_MAGIC 0x424C4350u /* "PCLB" */
#define IMAGE_HEADER_SIZE 32u
#define IMAGE_MAX_PAYLOAD 0x8000u
#define SIGNATURE_SIZE 2420u /* ML-DSA-44 */

/* Layout of the slot: header (32) | payload | signature (2420).
 * The signature covers the header and the payload. */
typedef struct
{
  uint32_t magic;
  uint32_t header_size;
  uint32_t payload_size;
  uint32_t version;
  uint32_t entry_offset; /* first instruction, counted from the payload start */
  uint32_t reserved[3];
} image_header_t;

#define SIGN_CONTEXT "pqclab-secure-boot"
#define SIGN_CONTEXT_LEN 18u

extern const uint8_t boot_public_key[1312]; /* written by tools/sign.py */

/* The two ways a start-up can end. The emulator watches these two addresses. */
void launch_image(const uint8_t *slot) __attribute__((noreturn));
void halt_device(void) __attribute__((noreturn));

/* At levels 1 and 2 the compiler isn't told that boot_main never returns, so that it
 * keeps the stop that follows the call. */
#if LEVEL == 0
void boot_main(void) __attribute__((noreturn));
#else
void boot_main(void);
#endif

#endif
