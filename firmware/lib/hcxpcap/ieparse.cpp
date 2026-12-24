/*===========================================================================*/
/* ieparse.cpp — parsing compartido de Information Elements (IEs) 802.11.    */
/* Host-testable: sin dependencias de Arduino/ESP.                            */
/*===========================================================================*/
#include "ieparse.h"

#include "esp_compat.h"
#include "types.h"
#include "ieee80211.h"

#include <string.h>

namespace hcxpcap {

uint16_t ieOffset(uint8_t subtype)
{
    /* beacon / probe response: cabecera MAC(24) + ts(8) + interval(2) + cap(2) */
    if (subtype == 0x8 || subtype == 0x5) return 24 + 12;
    /* probe request / assoc req / auth: cabecera MAC(24) + cuerpo variable */
    return 24;
}

int extractSsid(const uint8_t *frame, uint16_t len, uint8_t subtype,
                char *out, size_t outmax)
{
    if (outmax == 0) return -1;
    out[0] = '\0';
    uint16_t off = ieOffset(subtype);
    while (off + 2 <= len) {
        uint8_t id  = frame[off];
        uint8_t ln  = frame[off + 1];
        off += 2;
        if (off + ln > len) break;
        if (id == 0x00) { /* SSID */
            size_t n = ln < (outmax - 1) ? ln : (outmax - 1);
            memcpy(out, frame + off, n);
            out[n] = '\0';
            return ln;
        }
        off += ln;
    }
    return -1;
}

bool akmIsPsk(const uint8_t *suite)
{
    if (suite[0] == 0x00 && suite[1] == 0x0f && suite[2] == 0xac)
        return (suite[3] == 2 || suite[3] == 4 || suite[3] == 6);  /* PSK/FT-PSK/PSK-256 */
    if (suite[0] == 0x00 && suite[1] == 0x50 && suite[2] == 0xf2)
        return (suite[3] == 2);  /* WPA PSK */
    return false;
}

bool beaconIsPsk(const uint8_t *frame, uint16_t len)
{
    uint16_t off = ieOffset(0x8);  /* beacon/probe response */
    while (off + 2 <= len) {
        uint8_t id = frame[off];
        uint8_t ln = frame[off + 1];
        off += 2;
        if (off + ln > len) break;
        if (id == 0x30 && ln >= 12) {
            /* RSN IE: version(2) + group(4) + pcount(2) + pairwise + acount(2) + akm */
            const uint8_t *p = frame + off + 6;
            const uint8_t *end = frame + off + ln;
            if (p + 2 > end) { off += ln; continue; }
            uint16_t pcount = p[0] | (p[1] << 8);
            p += 2 + pcount * 4;
            if (p + 2 > end) { off += ln; continue; }
            uint16_t acount = p[0] | (p[1] << 8);
            p += 2;
            for (int a = 0; a < acount; a++) {
                if (p + 4 > end) break;
                if (akmIsPsk(p)) return true;
                p += 4;
            }
        } else if (id == 0xdd && ln >= 4 &&
                   frame[off] == 0x00 && frame[off + 1] == 0x50 &&
                   frame[off + 2] == 0xf2 && frame[off + 3] == 0x01) {
            return true;  /* WPA (PSK, simplificado) */
        }
        off += ln;
    }
    return false;
}

bool extractPmkidFromIEs(const uint8_t *ies, uint16_t len, uint8_t pmkid[16])
{
    uint16_t off = 0;
    while (off + 2 <= len) {
        uint8_t id = ies[off];
        uint8_t ln = ies[off + 1];
        off += 2;
        if (off + ln > len) break;

        if (id == TAG_VENDOR && ln >= 20) {
            /* vendor IE: tag + len + pmkoui(4) + pmkid(16) */
            if (memcmp(ies + off, rsnpmkid, SUITE_SIZE) == 0) {
                memcpy(pmkid, ies + off + 4, PMKID_MAX);
                return true;
            }
        } else if (id == 0x30) {
            /* RSN IE: ...+pmkid_count(2)+pmkid(16) */
            const uint8_t *p = ies + off;
            const uint8_t *end = ies + off + ln;
            p += 6;  /* version(2) + group(4) */
            if (p + 2 > end) { off += ln; continue; }
            uint16_t pcount = p[0] | (p[1] << 8);
            p += 2;
            if (pcount > (uint16_t)(end - p) / 4) { off += ln; continue; }
            p += pcount * 4;
            if (p + 2 > end) { off += ln; continue; }
            uint16_t acount = p[0] | (p[1] << 8);
            p += 2;
            if (acount > (uint16_t)(end - p) / 4) { off += ln; continue; }
            p += acount * 4;
            p += 2;  /* capabilities(2) */
            if (p + 2 > end) { off += ln; continue; }
            uint16_t pc = p[0] | (p[1] << 8);
            p += 2;
            if (pc >= 1 && p + 16 <= end) {
                memcpy(pmkid, p, 16);
                return true;
            }
        }
        off += ln;
    }
    return false;
}

bool extractPmkidFromAssoc(const uint8_t *frame, uint16_t len, uint8_t pmkid[16])
{
    uint8_t subtype = (frame[0] >> 4) & 0x0F;
    /* assoc req: MAC(24)+cap(2)+listen(2); reassoc req: +current_ap(6) */
    uint16_t off = (subtype == 0x2) ? 24 + 2 + 2 + 6 : 24 + 2 + 2;
    if (off >= len) return false;
    return extractPmkidFromIEs(frame + off, (uint16_t)(len - off), pmkid);
}

uint16_t getRsnCaps(const uint8_t *frame, uint16_t len)
{
    uint16_t off = ieOffset(0x8);  /* beacon/probe response */
    while (off + 2 <= len) {
        uint8_t id = frame[off];
        uint8_t ln = frame[off + 1];
        off += 2;
        if (off + ln > len) break;
        if (id == 0x30 && ln >= 8) {
            const uint8_t *p = frame + off + 6;   /* version(2) + group(4) */
            const uint8_t *end = frame + off + ln;
            if (p + 2 > end) break;
            uint16_t pcount = p[0] | (p[1] << 8);
            p += 2;
            if (pcount > (uint16_t)(end - p) / 4) break;
            p += pcount * 4;
            if (p + 2 > end) break;
            uint16_t acount = p[0] | (p[1] << 8);
            p += 2;
            if (acount > (uint16_t)(end - p) / 4) break;
            p += acount * 4;
            if (p + 2 > end) break;
            return (uint16_t)(p[0] | (p[1] << 8));  /* capabilities(2) */
        }
        off += ln;
    }
    return 0;
}

bool mfpRequired(const uint8_t *frame, uint16_t len)
{
    /* MFPR (required) = bit 6 = 0x0040; 0x0080 es MFPC (capable). */
    return (getRsnCaps(frame, len) & 0x0040) != 0;
}

bool extractRsnSelectors(const uint8_t *frame, uint16_t len,
                         uint8_t gcs[4], uint8_t pcs[4], uint8_t akm[4])
{
    uint16_t off = ieOffset(0x8);  /* beacon/probe response */
    while (off + 2 <= len) {
        uint8_t id = frame[off];
        uint8_t ln = frame[off + 1];
        off += 2;
        if (off + ln > len) break;
        if (id == 0x30 && ln >= 12) {
            const uint8_t *p = frame + off;   /* version(2) + group(4) + pcount(2) */
            const uint8_t *end = frame + off + ln;
            if (p + 8 > end) break;
            memcpy(gcs, p + 2, 4);            /* group cipher suite */
            uint16_t pcount = p[6] | (p[7] << 8);
            if (pcount < 1) break;
            const uint8_t *q = p + 8;
            if (q + (size_t)pcount * 4 > end) break;
            memcpy(pcs, q, 4);                /* primer pairwise cipher suite */
            q += (size_t)pcount * 4;
            if (q + 2 > end) break;
            uint16_t acount = q[0] | (q[1] << 8);
            q += 2;
            if (acount < 1) break;
            if (q + (size_t)acount * 4 > end) break;
            memcpy(akm, q, 4);                /* primer AKM suite */
            return true;
        }
        off += ln;
    }
    return false;
}

uint8_t assocReqVariant(const uint8_t *frame, uint16_t len)
{
    uint8_t subtype = (frame[0] >> 4) & 0x0F;
    /* assoc req: MAC(24)+cap(2)+listen(2); reassoc req: +current_ap(6) */
    uint16_t off = (subtype == 0x2) ? 24 + 2 + 2 + 6 : 24 + 2 + 2;
    uint8_t variant = 0;
    while (off + 2 <= len) {
        uint8_t id = frame[off];
        uint8_t ln = frame[off + 1];
        off += 2;
        if (off + ln > len) break;
        if (id == 0x30 && ln >= 2) {
            variant = 2;
        } else if (id == 0xdd && ln >= 4 &&
                   frame[off] == 0x00 && frame[off + 1] == 0x50 &&
                   frame[off + 2] == 0xf2 && frame[off + 3] == 0x01) {
            if (variant == 0) variant = 1;
        }
        off += ln;
    }
    return variant;
}

} /* namespace hcxpcap */
/*===========================================================================*/
