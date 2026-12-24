/*===========================================================================*/
/* test_ieparse.cpp — test host de ieparse (sin dependencias Arduino/ESP).   */
/* Ejecutar con: make -C test  (o: g++ -std=c++17 -I../lib/hcxpcap -I../include */
/*   test/test_ieparse.cpp lib/hcxpcap/ieparse.cpp -o test_ieparse && ./test_ieparse) */
/*===========================================================================*/
#include "ieparse.h"

#include <cassert>
#include <cstdio>
#include <cstring>

/* Beacon WPA2-PSK: SSID "test", RSN AKM PSK (00-0F-AC:02), caps=0x0000. */
static const uint8_t beacon_psk[] = {
    0x80, 0x00,                                   /* frame control: beacon */
    0x00, 0x00,                                   /* duration */
    0xff,0xff,0xff,0xff,0xff,0xff,                /* addr1 = broadcast */
    0x02,0x00,0x00,0x00,0x00,0x01,                /* addr2 = BSSID */
    0x02,0x00,0x00,0x00,0x00,0x01,                /* addr3 = BSSID */
    0x00, 0x00,                                   /* sequence */
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,      /* timestamp */
    0x64, 0x00,                                   /* beacon interval = 100 */
    0x31, 0x04,                                   /* capability = 0x0431 */
    0x00, 0x04, 't','e','s','t',                  /* SSID IE */
    0x30, 0x14,                                   /* RSN IE, len=20 */
    0x01, 0x00,                                   /* version */
    0x00, 0x0f, 0xac, 0x04,                       /* group cipher CCMP */
    0x01, 0x00,                                   /* pairwise count */
    0x00, 0x0f, 0xac, 0x04,                       /* pairwise CCMP */
    0x01, 0x00,                                   /* AKM count */
    0x00, 0x0f, 0xac, 0x02,                       /* AKM PSK */
    0x00, 0x00                                    /* RSN caps = 0x0000 */
};

/* Beacon WPA2-PSK con PMF requerido: SSID "mfpr", caps=0x0040 (MFPR, bit 6). */
static const uint8_t beacon_mfpr[] = {
    0x80, 0x00,
    0x00, 0x00,
    0xff,0xff,0xff,0xff,0xff,0xff,
    0x02,0x00,0x00,0x00,0x00,0x02,
    0x02,0x00,0x00,0x00,0x00,0x02,
    0x00, 0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x64, 0x00,
    0x31, 0x04,
    0x00, 0x04, 'm','f','p','r',
    0x30, 0x14,
    0x01, 0x00,
    0x00, 0x0f, 0xac, 0x04,
    0x01, 0x00,
    0x00, 0x0f, 0xac, 0x04,
    0x01, 0x00,
    0x00, 0x0f, 0xac, 0x02,
    0x40, 0x00                                    /* RSN caps = 0x0040 (MFPR) */
};

/* Beacon WPA2-PSK con PMF solo capaz: SSID "mfpc", caps=0x0080 (MFPC, bit 7). */
static const uint8_t beacon_mfpc[] = {
    0x80, 0x00,
    0x00, 0x00,
    0xff,0xff,0xff,0xff,0xff,0xff,
    0x02,0x00,0x00,0x00,0x00,0x03,
    0x02,0x00,0x00,0x00,0x00,0x03,
    0x00, 0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x64, 0x00,
    0x31, 0x04,
    0x00, 0x04, 'm','f','p','c',
    0x30, 0x14,
    0x01, 0x00,
    0x00, 0x0f, 0xac, 0x04,
    0x01, 0x00,
    0x00, 0x0f, 0xac, 0x04,
    0x01, 0x00,
    0x00, 0x0f, 0xac, 0x02,
    0x80, 0x00                                    /* RSN caps = 0x0080 (MFPC) */
};

/* Buffer crudo de IEs: key data de un M1 con PMKID en vendor IE (00-0F-AC:04). */
static const uint8_t m1_ies[] = {
    0xdd, 0x14,                                   /* vendor IE, len=20 */
    0x00, 0x0f, 0xac, 0x04,                       /* pmkoui (rsnpmkid) */
    0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x00,0x11,
    0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99       /* PMKID */
};

/* Assoc req con RSN IE que incluye un PMKID. */
static const uint8_t assoc_req[] = {
    0x00, 0x00,                                   /* frame control: assoc req */
    0x00, 0x00,
    0x02,0x00,0x00,0x00,0x00,0x01,                /* addr1 = AP */
    0x02,0x00,0x00,0x00,0x00,0x02,                /* addr2 = cliente */
    0x02,0x00,0x00,0x00,0x00,0x01,                /* addr3 = BSSID */
    0x00, 0x00,
    0x31, 0x04,                                   /* capability */
    0x05, 0x00,                                   /* listen interval */
    0x30, 0x26,                                   /* RSN IE, len=38 */
    0x01, 0x00,
    0x00, 0x0f, 0xac, 0x04,
    0x01, 0x00,
    0x00, 0x0f, 0xac, 0x04,
    0x01, 0x00,
    0x00, 0x0f, 0xac, 0x02,
    0x00, 0x00,                                   /* RSN caps */
    0x01, 0x00,                                   /* pmkid count = 1 */
    0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,
    0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x00       /* PMKID */
};

int main()
{
    char ssid[33];

    /* 1. Beacon WPA2-PSK sin MFPR. */
    int slen = hcxpcap::extractSsid(beacon_psk, sizeof(beacon_psk), 0x8, ssid, sizeof(ssid));
    assert(slen == 4);
    assert(std::strcmp(ssid, "test") == 0);
    assert(hcxpcap::beaconIsPsk(beacon_psk, sizeof(beacon_psk)) == true);
    assert(hcxpcap::getRsnCaps(beacon_psk, sizeof(beacon_psk)) == 0x0000);
    assert(hcxpcap::mfpRequired(beacon_psk, sizeof(beacon_psk)) == false);

    /* 2. Beacon con MFPR (0x0040) -> required. */
    slen = hcxpcap::extractSsid(beacon_mfpr, sizeof(beacon_mfpr), 0x8, ssid, sizeof(ssid));
    assert(slen == 4);
    assert(std::strcmp(ssid, "mfpr") == 0);
    assert(hcxpcap::beaconIsPsk(beacon_mfpr, sizeof(beacon_mfpr)) == true);
    assert(hcxpcap::getRsnCaps(beacon_mfpr, sizeof(beacon_mfpr)) == 0x0040);
    assert(hcxpcap::mfpRequired(beacon_mfpr, sizeof(beacon_mfpr)) == true);

    /* 2b. Beacon con MFPC (0x0080) -> capaz, pero NO required. */
    slen = hcxpcap::extractSsid(beacon_mfpc, sizeof(beacon_mfpc), 0x8, ssid, sizeof(ssid));
    assert(slen == 4);
    assert(std::strcmp(ssid, "mfpc") == 0);
    assert(hcxpcap::beaconIsPsk(beacon_mfpc, sizeof(beacon_mfpc)) == true);
    assert(hcxpcap::getRsnCaps(beacon_mfpc, sizeof(beacon_mfpc)) == 0x0080);
    assert(hcxpcap::mfpRequired(beacon_mfpc, sizeof(beacon_mfpc)) == false);

    /* 3. PMKID en vendor IE (key data de un M1). */
    uint8_t pmkid[16];
    assert(hcxpcap::extractPmkidFromIEs(m1_ies, sizeof(m1_ies), pmkid) == true);
    {
        static const uint8_t exp[16] = {
            0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x00,0x11,
            0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99
        };
        assert(std::memcmp(pmkid, exp, 16) == 0);
    }

    /* 4. PMKID en RSN IE de un assoc req + variante WPA2. */
    assert(hcxpcap::extractPmkidFromAssoc(assoc_req, sizeof(assoc_req), pmkid) == true);
    {
        static const uint8_t exp[16] = {
            0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,
            0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x00
        };
        assert(std::memcmp(pmkid, exp, 16) == 0);
    }
    assert(hcxpcap::assocReqVariant(assoc_req, sizeof(assoc_req)) == 2);

    std::printf("OK: ieparse host test passed\n");
    return 0;
}
/*===========================================================================*/
