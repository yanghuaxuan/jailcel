#ifndef __XSNPRINTF
#define __XSNPRINTF
#endif

#include <stdio.h>

// // snprintf(), but returns 0 on success, and -1 otherwise. Overflows also count as error.
// #define xsnprintf(BUF,SIZE,...) ((snprintf(BUF, SIZE, __VA_ARGS__) >= SIZE) ? -1 : 0)

// snprintf(), but returns 0 on success, and -1 otherwise. Overflows also count as error.
int xsnprintf(char* buf, size_t size, const char* restrict format, ...);
