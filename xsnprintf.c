#include <stdio.h>
#include <stdarg.h>

int xsnprintf(char* buf, size_t size, const char* restrict format, ...) {
	va_list ap;
	int status = 0;

	va_start(ap, format);
	status = vsnprintf(buf, size, format, ap);
	if (status >= size || status < 0) {
		return -1;
	}
	va_end(ap);

	return status;
}
