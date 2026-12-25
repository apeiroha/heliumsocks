#ifndef UI_SOCKS5_COMPAT_H
#define UI_SOCKS5_COMPAT_H

#include <stddef.h>

/* C23 / C11 portability macros */
#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 202311L
#  define S5_NODISCARD [[nodiscard]]
#  define S5_NULL nullptr
#else
#  if defined(__GNUC__) || defined(__clang__)
#    define S5_NODISCARD __attribute__((warn_unused_result))
#  else
#    define S5_NODISCARD
#  endif
#  define S5_NULL NULL
#endif

#endif /* UI_SOCKS5_COMPAT_H */
