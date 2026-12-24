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

/* Association request (clientless PMKID attack): el RSN IE no lleva PMKID;
 * el PMKID lo aporta la respuesta M1 del AP. Largo variable. `gcs`/`pcs`/`akm`
 * son los selectores RSN reales del AP (4 bytes c/u); si alguno es nullptr se
 * usa el fallback CCMP/CCMP/PSK. */
size_t buildAssocReq(uint8_t *dst, const uint8_t *ap, const uint8_t *client,
                     const uint8_t *essid, uint8_t essid_len,
                     const uint8_t *gcs, const uint8_t *pcs, const uint8_t *akm);

/* Null-function data frame (24 bytes, sin cuerpo): type=DATA, subtype=NULL(0x4),
 * to_ds=1, addr1=BSSID(ap), addr2=cliente, addr3=BSSID. Usado como keepalive
 * best-effort para sostener la pseudo-sesión del ataque clientless. */
size_t buildNull(uint8_t *dst, const uint8_t *ap, const uint8_t *client);

/* --- Rogue AP (AP-less real de ZerBea): builders de CUERPO de trama. ---
 * Devuelven el largo del CUERPO (sin cabecera MAC 802.11) y no dependen de
 * Arduino/ESP (host-testable). La cabecera MAC se arma aparte con las
 * funciones de abajo. */

/* Cabecera MAC de gestión (24 bytes). */
size_t buildMgmtHdr(uint8_t *dst, uint8_t subtype,
                    const uint8_t *addr1, const uint8_t *addr2,
                    const uint8_t *addr3);

/* Cabecera MAC de datos (24 bytes): type=DATA, subtype=DATA, from_ds=1. */
size_t buildDataHdr(uint8_t *dst, const uint8_t *addr1, const uint8_t *addr2,
                    const uint8_t *addr3);

/* Probe response (cuerpo): ts(8)+interval(2)+cap(2)+SSID+rates+DS+rates2+RSN.
 * `channel` se escribe en el DS Parameter set. */
size_t buildProbeResp(uint8_t *dst, const uint8_t *essid, uint8_t essid_len,
                      uint8_t channel);

/* Auth response (cuerpo, 6 bytes): open, seq=2, status=0. */
size_t buildAuthResp(uint8_t *dst);

/* Assoc response (cuerpo): cap(2)+status(2)+aid(2)+rates+rates2. */
size_t buildAssocResp(uint8_t *dst);

/* EAPOL M1 (cuerpo, empieza en LLC/SNAP, 107 bytes, sin key data).
 * anonce[32] y replay (u16) se escriben en los offsets de hcxdumptool:
 * replay_hi en [0x17], replay_lo en [0x18], ANONCE en [0x19..0x38]. */
size_t buildEapolM1Wpa1(uint8_t *dst, const uint8_t *anonce, uint16_t replay);
size_t buildEapolM1Wpa2(uint8_t *dst, const uint8_t *anonce, uint16_t replay);

} /* namespace hcxpcap */

#endif /* HCXPCAP_ATTACK_H */
/*===========================================================================*/
