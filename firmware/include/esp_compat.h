/*===========================================================================*/
/* esp_compat.h — glue so the vendored hcxdumptool headers build on ESP-IDF.  */
/*===========================================================================*/
#ifndef ESP_COMPAT_H
#define ESP_COMPAT_H

#include <stdint.h>
#include <stddef.h>
#include <string.h>

/* The hcxdumptool headers gate layout on __BYTE_ORDER / __LITTLE_ENDIAN /
 * __BIG_ENDIAN (double underscore). ESP-IDF's newlib exposes the single
 * underscore variants (_BYTE_ORDER) and GCC exposes __BYTE_ORDER__. Provide
 * the names the headers expect. Xtensa is little endian. */
#if defined(__BYTE_ORDER__) && !defined(__BYTE_ORDER)
#define __BYTE_ORDER __BYTE_ORDER__
#endif
#if defined(__ORDER_LITTLE_ENDIAN__) && !defined(__LITTLE_ENDIAN)
#define __LITTLE_ENDIAN __ORDER_LITTLE_ENDIAN__
#endif
#if defined(__ORDER_BIG_ENDIAN__) && !defined(__BIG_ENDIAN)
#define __BIG_ENDIAN __ORDER_BIG_ENDIAN__
#endif

#if !defined(__BYTE_ORDER) && defined(_BYTE_ORDER)
#define __BYTE_ORDER _BYTE_ORDER
#endif
#if !defined(__LITTLE_ENDIAN) && defined(_LITTLE_ENDIAN)
#define __LITTLE_ENDIAN _LITTLE_ENDIAN
#endif
#if !defined(__BIG_ENDIAN) && defined(_BIG_ENDIAN)
#define __BIG_ENDIAN _BIG_ENDIAN
#endif

#ifndef __BYTE_ORDER
#error "esp_compat.h: cannot determine byte order"
#endif

/* ieee80211.h uses ETH_ALEN (Linux <net/ethernet.h>); provide the constant. */
#ifndef ETH_ALEN
#define ETH_ALEN 6
#endif

#endif /* ESP_COMPAT_H */
/*===========================================================================*/
