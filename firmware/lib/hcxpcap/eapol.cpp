/*===========================================================================*/
/* eapol.cpp — EAPOL-Key frame parsing (port of hcxdumptool's logic).        */
/*===========================================================================*/
#include "eapol.h"

#include "esp_compat.h"
#include "types.h"
#include "ieee80211.h"

#include <string.h>

namespace hcxpcap {

/* radiotap-less 802.11 frame helpers */
static inline uint16_t be16(const uint8_t *p)
{
    return (uint16_t)((p[0] << 8) | p[1]);
}

static inline uint64_t be64(const uint8_t *p)
{
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | p[i];
    return v;
}

/* MAC header length in bytes for a data frame (24 + 2 if QoS data). */
static inline uint16_t macHeaderLen(uint8_t fc0)
{
    uint8_t subtype = (fc0 >> 4) & 0x0F;
    return (uint16_t)(24 + ((subtype & 0x08) ? 2 : 0));
}

bool isEapolFrame(const uint8_t *frame, uint16_t len)
{
    if (frame == nullptr || len < 32) return false;
    uint8_t fc0 = frame[0];
    uint8_t type = (fc0 >> 2) & 0x03;
    if (type != IEEE80211_FTYPE_DATA) return false;

    uint16_t llc = macHeaderLen(fc0);
    if (len < llc + 8) return false;
    /* LLC/SNAP EtherType (big endian) at llc+6 */
    return be16(frame + llc + 6) == LLC_TYPE_AUTH; /* 0x888e */
}

/* busca el PMKID en un buffer de IEs (vendor IE 0xdd o RSN IE 0x30) */
static bool extractPmkidFromIEs(const uint8_t *ies, uint16_t len, uint8_t pmkid[16])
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

bool parseEapol(const uint8_t *frame, uint16_t len, eapol_info_t &out)
{
    out = eapol_info_t{};
    if (frame == nullptr || len < 32) return false;

    uint8_t fc0 = frame[0];
    uint8_t fc1 = frame[1];
    uint8_t type = (fc0 >> 2) & 0x03;
    if (type != IEEE80211_FTYPE_DATA) return false;

    uint16_t llc = macHeaderLen(fc0);
    if (len < llc + 12 + 8) return false;          /* hasta keyinfo */
    if (be16(frame + llc + 6) != LLC_TYPE_AUTH) return false;

    /* EAPOL header: version(llc+8) type(llc+9) len(llc+10..11) */
    uint8_t eapolType = frame[llc + 9];
    if (eapolType != EAPOL_KEY) return false;      /* 3 */

    /* WPA key: keyinfo at llc+13 (big endian) */
    uint16_t keyinfo = be16(frame + llc + 13);
    int hs = 0;
    if (keyinfo & WPA_KEY_INFO_ACK) {
        hs = (keyinfo & WPA_KEY_INFO_INSTALL) ? 3 : 1;
    } else {
        hs = (keyinfo & WPA_KEY_INFO_SECURE) ? 4 : 2;
    }

    /* addresses: addr1 = frame[4..9], addr2 = frame[10..15] */
    bool fromAp = (keyinfo & WPA_KEY_INFO_ACK) != 0;
    if (fromAp) {
        memcpy(out.mac_ap, frame + 10, 6);     /* TA */
        memcpy(out.mac_client, frame + 4, 6);  /* RA/DA */
    } else {
        memcpy(out.mac_ap, frame + 4, 6);      /* RA (BSSID) */
        memcpy(out.mac_client, frame + 10, 6); /* TA */
    }

    out.is_key    = true;
    out.handshake = hs;
    out.replay_count = be64(frame + llc + 17);
    out.nonce     = frame + llc + 25;           /* ANONCE (M1/M3) o SNONCE (M2) */

    /* PMKID: solo en M1 (key data: vendor IE 0xdd o RSN IE 0x30).
     * El MIC puede ser de 16 bytes (CCMP, lo común) o de 24 bytes
     * (GCMP-256 / AKM 00-0F-AC:12). Probamos los dos candidatos y nos
     * quedamos con el primero cuyo key_data_len sea consistente con el
     * largo real del frame (offset_keydata + key_data_len <= len). */
    if (hs == 1) {
        for (int c = 0; c < 2; c++) {
            uint16_t dlen_off = (c == 0) ? 105 : 113;  /* MIC 16 / MIC 24 */
            uint16_t data_off = (c == 0) ? 107 : 115;
            if (len < llc + dlen_off + 2) continue;
            uint16_t wpadatalen = be16(frame + llc + dlen_off);
            if (llc + data_off + wpadatalen > len) continue;  /* no consistente */
            if (wpadatalen >= (1 + 1 + 4 + 16) &&
                extractPmkidFromIEs(frame + llc + data_off, wpadatalen, out.pmkid)) {
                out.has_pmkid = true;
            }
            break;  /* candidato consistente: no probar el siguiente */
        }
    }
    return true;
}

} /* namespace hcxpcap */
/*===========================================================================*/
