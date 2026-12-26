/* The two C library functions that mldsa-native needs. */
#ifndef PQCLAB_STRING_H
#define PQCLAB_STRING_H
#include <stddef.h>
void *memcpy(void *restrict dst, const void *restrict src, size_t n);
void *memset(void *dst, int c, size_t n);
#endif
