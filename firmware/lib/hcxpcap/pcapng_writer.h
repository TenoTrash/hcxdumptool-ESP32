/*===========================================================================*/
/* pcapng_writer.h — minimal pcapng emitter for the ESP32 port.              */
/*===========================================================================*/
#ifndef HCXPCAP_PCAPNG_WRITER_H
#define HCXPCAP_PCAPNG_WRITER_H

#include <stdint.h>
#include <stddef.h>

namespace hcxpcap {

/* Generic output sink so the writer stays independent of the file backend
 * (SdFat's File on M5Stack, Arduino fs::File, a FIFO, ...). */
typedef bool (*WriteFn)(const uint8_t *data, size_t len, void *ctx);

/* Writes Section Header Block + Interface Description Block.
 * `appname` se escribe en la opción SHB_USER_APPL (debe ser un C-string
 * NUL-terminado; se copia con strlen, no es retenido por la lib). */
bool writeHeader(WriteFn out, void *ctx, const uint8_t mac[6], uint32_t snaplen,
                 const char *appname);

/* Writes one Enhanced Packet Block: minimal radiotap header + 802.11 frame.
 * `has_fcs` setea la flag FCS del radiotap: las tramas RX del ESP32 incluyen
 * el FCS de 4 bytes, las tramas TX inyectadas (p. ej. el EAPOL M1 del rogue
 * AP) no. */
bool writePacket(WriteFn out, void *ctx,
                 uint64_t tsNs,
                 uint16_t freqMHz,
                 int8_t rssi,
                 const uint8_t *frame,
                 size_t frameLen,
                 bool has_fcs);

/* Metadata for the hcxdumptool custom block (PMKID / roaming attack). Pass
 * nullptr for fields that are not known yet (they are written as zeros). */
struct custom_block_meta_t {
    const uint8_t *mac_ap = nullptr;     /* 6 bytes or nullptr */
    const uint8_t *mac_client = nullptr; /* 6 bytes or nullptr */
    const uint8_t *anonce = nullptr;     /* 32 bytes or nullptr */
    const uint8_t *snonce = nullptr;     /* 32 bytes or nullptr */
    uint64_t replay_count = 0;
    const uint8_t *weak_candidate = nullptr; /* or nullptr */
    uint16_t weak_candidate_len = 0;
};

/* Writes the hcxdumptool Custom Block (CBID 0x00000bad) after SHB+IDB. */
bool writeCustomBlock(WriteFn out, void *ctx, const custom_block_meta_t &meta);

} /* namespace hcxpcap */

#endif /* HCXPCAP_PCAPNG_WRITER_H */
/*===========================================================================*/
