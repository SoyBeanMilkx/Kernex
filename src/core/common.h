#ifndef KERNEX_COMMON_H
#define KERNEX_COMMON_H

#include "kernex.h"

#ifndef __ASSEMBLER__

#define KX_ARRAY_SIZE(a)    (sizeof(a) / sizeof((a)[0]))
#define KX_ALIGN_UP(x, a)   (((x) + ((a) - 1)) & ~((a) - 1))
#define KX_ALIGN_DOWN(x, a) ((x) & ~((a) - 1))
#define KX_MIN(a, b)        ((a) < (b) ? (a) : (b))

#define KX_LIKELY(x)   __builtin_expect(!!(x), 1)
#define KX_UNLIKELY(x) __builtin_expect(!!(x), 0)

#define KX_SECTION(s) __attribute__((section(s)))
#define KX_USED       __attribute__((used))
#define KX_ALIGNED(n) __attribute__((aligned(n)))
#define KX_WEAK       __attribute__((weak))

static inline int kx_count_fmt_args(const char *fmt) {
	int n = 0;
	for (const char *p = fmt; *p && n < 6; p++) {
		if (*p != '%')
			continue;
		p++;
		if (!*p)
			break;
		if (*p == '%')
			continue;
		while (*p == '-' || *p == '+' || *p == ' ' || *p == '#' || *p == '0')
			p++;
		if (*p == '*') {
			n++;
			p++;
		} else {
			while (*p >= '0' && *p <= '9')
				p++;
		}
		if (*p == '.') {
			p++;
			if (*p == '*') {
				n++;
				p++;
			} else {
				while (*p >= '0' && *p <= '9')
					p++;
			}
		}
		while (*p == 'h' || *p == 'l' || *p == 'z' || *p == 't' || *p == 'j')
			p++;
		if (!*p)
			break;
		n++;
	}
	return (n > 6) ? 6 : n;
}

#endif

#endif
