/*===========================================================================*/
/* ieparse.h — parsing compartido de Information Elements (IEs) 802.11.      */
/* Host-testable: sin dependencias de Arduino/ESP.                            */
/*===========================================================================*/
#ifndef HCXPCAP_IEPARSE_H
#define HCXPCAP_IEPARSE_H

#include <stdint.h>
#include <stddef.h>

namespace hcxpcap {

/* Offset (en bytes) donde empiezan los IEs en una trama de gestión. */
uint16_t ieOffset(uint8_t subtype);

/* Extrae el SSID (tag 0) de una trama de gestión; devuelve longitud o -1. */
int extractSsid(const uint8_t *frame, uint16_t len, uint8_t subtype,
                char *out, size_t outmax);

/* ¿Es un AKM suite PSK (RSN PSK/FT-PSK/PSK-256 o WPA-PSK)? */
bool akmIsPsk(const uint8_t *suite4);

/* ¿El beacon/probe response declara un AKM PSK? */
bool beaconIsPsk(const uint8_t *frame, uint16_t len);

/* Extrae un PMKID de un buffer crudo de IEs (empieza en el primer tag). */
bool extractPmkidFromIEs(const uint8_t *ies, uint16_t len, uint8_t pmkid[16]);

/* Extrae el PMKID de un (re)association request. */
bool extractPmkidFromAssoc(const uint8_t *frame, uint16_t len, uint8_t pmkid[16]);

/* RSN capabilities (16 bits) del beacon/probe response; 0 si no hay RSN IE. */
uint16_t getRsnCaps(const uint8_t *frame, uint16_t len);

/* ¿El beacon/probe response exige PMF (bit MFPR = 0x0040 de las RSN capabilities)? */
bool mfpRequired(const uint8_t *frame, uint16_t len);

/* Extrae del RSN IE del beacon/probe response los 3 selectores que interesan
 * al ataque AP-less: group cipher (gcs[4]), primer pairwise cipher (pcs[4]) y
 * primer AKM (akm[4]). Devuelve false si no hay RSN IE válida. */
bool extractRsnSelectors(const uint8_t *frame, uint16_t len,
                         uint8_t gcs[4], uint8_t pcs[4], uint8_t akm[4]);

/* Variante de seguridad de un (re)assoc request: 0=none, 1=WPA, 2=WPA2. */
uint8_t assocReqVariant(const uint8_t *frame, uint16_t len);

} /* namespace hcxpcap */

#endif /* HCXPCAP_IEPARSE_H */
/*===========================================================================*/
