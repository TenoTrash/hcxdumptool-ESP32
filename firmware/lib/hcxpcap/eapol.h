/*===========================================================================*/
/* eapol.h — EAPOL-Key frame parsing for the ESP32 port.                     */
/* Host-testable (no Arduino dependencies).                                  */
/*===========================================================================*/
#ifndef HCXPCAP_EAPOL_H
#define HCXPCAP_EAPOL_H

#include <stdint.h>
#include <stddef.h>

namespace hcxpcap {

struct eapol_info_t {
    bool   is_key     = false;   /* EAPOL-Key (type 3) */
    int    handshake  = 0;       /* 1..4, 0 = not a key frame */
    bool   has_pmkid  = false;
    uint8_t pmkid[16] = {0};
    uint8_t mac_ap[6]     = {0};
    uint8_t mac_client[6] = {0};
    uint64_t replay_count = 0;
    const uint8_t *nonce  = nullptr;   /* 32 bytes (ANONCE o SNONCE) */
};

/* Parse a raw 802.11 frame (NO radiotap header). Returns true and fills
 * `out` when the frame is an EAPOL-Key (WPA/WPA2 4-way handshake) frame. */
bool parseEapol(const uint8_t *frame, uint16_t len, eapol_info_t &out);

/* Cheap predicate: is this 802.11 frame an EAPOL frame? (data + LLC 0x888E) */
bool isEapolFrame(const uint8_t *frame, uint16_t len);

} /* namespace hcxpcap */

#endif /* HCXPCAP_EAPOL_H */
/*===========================================================================*/
