/*===========================================================================*/
/* attack.h — 802.11 attack frame builders (host-testable, no ESP deps).     */
/*===========================================================================*/
#ifndef HCXPCAP_ATTACK_H
#define HCXPCAP_ATTACK_H

#include <stdint.h>
#include <stddef.h>

namespace hcxpcap {

/* Deauthentication frame (26 bytes). */
size_t buildDeauth(uint8_t *dst, const uint8_t *client, const uint8_t *ap,
                   uint16_t reason);

/* Disassociation frame (26 bytes). */
size_t buildDisassoc(uint8_t *dst, const uint8_t *client, const uint8_t *ap,
                     uint16_t reason);

/* Authentication request (open system) — 30 bytes. */
size_t buildAuthReq(uint8_t *dst, const uint8_t *ap, const uint8_t *client);

/* Association request with PMKID (AP-less attack), variable length. */
size_t buildAssocReq(uint8_t *dst, const uint8_t *ap, const uint8_t *client,
                     const uint8_t *essid, uint8_t essid_len);

} /* namespace hcxpcap */

#endif /* HCXPCAP_ATTACK_H */
/*===========================================================================*/
