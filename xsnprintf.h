#ifndef __XSNPRINTF
#define __XSNPRINTF
#endif

#include <stdio.h>

// snprintf(), but returns 0 on success, and -1 otherwise. Overflows also count as error.
int xsnprintf(char* buf, size_t size, const char* restrict format, ...);
