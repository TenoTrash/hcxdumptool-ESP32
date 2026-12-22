/*===========================================================================*/
/* pcapng_writer.cpp — little-endian pcapng emitter (ESP32 is LE).           */
/*===========================================================================*/
#include "pcapng_writer.h"

#include "esp_compat.h"
#include "types.h"
#include "pcapng.h"
#include "radiotap.h"

#include <string.h>

namespace hcxpcap {

/* Minimal radiotap header:
 *   version=0, pad=0, len=16, present=FLAGS|CHANNEL|DBM_ANTSIGNAL
 *   flags=FCS (solo RX), channel (freq + flags=0), dbm signal (rssi).
 * Field alignment is relative to the start of the radiotap header:
 *   [0..7] header, [8] flags, [9] pad, [10..13] channel, [14] dbm, [15] pad. */
static constexpr size_t RADIOTAP_LEN = 16;

static void buildRadiotap(uint8_t rt[RADIOTAP_LEN],
                          uint16_t freqMHz,
                          int8_t rssi,
                          bool has_fcs)
{
    memset(rt, 0, RADIOTAP_LEN);
    rt[0] = 0x00; /* version */
    rt[1] = 0x00; /* pad */
    rt[2] = (uint8_t)(RADIOTAP_LEN & 0xff);
    rt[3] = (uint8_t)(RADIOTAP_LEN >> 8);

    const uint32_t present = IEEE80211_RADIOTAP_FLAGS |
                             IEEE80211_RADIOTAP_CHANNEL |
                             IEEE80211_RADIOTAP_DBM_ANTSIGNAL;
    rt[4] = (uint8_t)(present & 0xff);
    rt[5] = (uint8_t)((present >> 8) & 0xff);
    rt[6] = (uint8_t)((present >> 16) & 0xff);
    rt[7] = (uint8_t)((present >> 24) & 0xff);

    /* rt[8] flags: RX del ESP32 incluye el FCS de 4 bytes; TX inyectado no. */
    rt[8] = has_fcs ? (uint8_t)IEEE80211_RADIOTAP_F_FCS : 0;
    /* rt[9] pad for 2-byte channel alignment */
    rt[10] = (uint8_t)(freqMHz & 0xff);
    rt[11] = (uint8_t)(freqMHz >> 8);
    rt[12] = 0x00; /* channel flags */
    rt[13] = 0x00;
    rt[14] = (uint8_t)rssi;
    /* rt[15] pad to keep it_len a multiple of 8 */
}

/* Write an option: 2-byte code, 2-byte length, data padded to 4 bytes.
 * Returns bytes written (header + data + padding). A zero-length option
 * (opt_endofopt) still writes its 4-byte header. */
static size_t putOption(uint8_t *dst, uint16_t code, uint16_t len, const void *data)
{
    dst[0] = (uint8_t)(code & 0xff);
    dst[1] = (uint8_t)(code >> 8);
    dst[2] = (uint8_t)(len & 0xff);
    dst[3] = (uint8_t)(len >> 8);
    size_t off = 4;
    if (len != 0 && data != nullptr) {
        memcpy(dst + off, data, len);
    }
    off += len;
    const size_t pad = (4 - (len % 4)) % 4;
    memset(dst + off, 0, pad);
    off += pad;
    return off;
}

static uint32_t g_snaplen = 1024;

bool writeHeader(WriteFn out, void *ctx, const uint8_t mac[6], uint32_t snaplen)
{
    if (out == nullptr) return false;
    g_snaplen = (snaplen != 0) ? snaplen : 1024;

    uint8_t buf[PCAPNG_BLOCK_SIZE];

    /* --- Section Header Block --- */
    memset(buf, 0, sizeof(buf));
    size_t off = 0;
    section_header_block_t *shb = (section_header_block_t *)buf;
    shb->block_type = PCAPNGBLOCKTYPE;
    shb->byte_order_magic = PCAPNGMAGICNUMBER;
    shb->major_version = PCAPNG_MAJOR_VER;
    shb->minor_version = PCAPNG_MINOR_VER;
    shb->section_length = -1;
    off = SHB_SIZE;

    static const char hw[] = "esp32s3";
    off += putOption(buf + off, SHB_HARDWARE, (uint16_t)(sizeof(hw) - 1), hw);
    static const char os[] = "ESP-IDF";
    off += putOption(buf + off, SHB_OS, (uint16_t)(sizeof(os) - 1), os);
    static const char app[] = "hcxdumptool-esp32 0.2.0";
    off += putOption(buf + off, SHB_USER_APPL, (uint16_t)(sizeof(app) - 1), app);
    off += putOption(buf + off, SHB_EOC, 0, nullptr);

    total_length_t *tl = (total_length_t *)(buf + off);
    off += TOTAL_SIZE;
    shb->total_length = (uint32_t)off;
    tl->total_length = (uint32_t)off;
    if (!out(buf, off, ctx)) return false;

    /* --- Interface Description Block --- */
    memset(buf, 0, sizeof(buf));
    off = 0;
    interface_description_block_t *idb = (interface_description_block_t *)buf;
    idb->block_type = IDBID;
    idb->linktype = DLT_IEEE802_11_RADIO;
    idb->reserved = 0;
    idb->snaplen = g_snaplen;
    off = IDB_SIZE;

    static const char ifname[] = "wlan0";
    off += putOption(buf + off, IF_NAME, (uint16_t)(sizeof(ifname) - 1), ifname);
    off += putOption(buf + off, IF_MACADDR, 6, mac);
    const uint8_t tsresol = TSRESOL_NSEC;
    off += putOption(buf + off, IF_TSRESOL, 1, &tsresol);
    off += putOption(buf + off, SHB_EOC, 0, nullptr);

    tl = (total_length_t *)(buf + off);
    off += TOTAL_SIZE;
    idb->total_length = (uint32_t)off;
    tl->total_length = (uint32_t)off;
    return out(buf, off, ctx);
}

bool writePacket(WriteFn out, void *ctx,
                 uint64_t tsNs,
                 uint16_t freqMHz,
                 int8_t rssi,
                 const uint8_t *frame,
                 size_t frameLen,
                 bool has_fcs)
{
    if (out == nullptr) return false;
    if (frame == nullptr && frameLen != 0) return false;
    if (frameLen > g_snaplen) frameLen = g_snaplen;

    uint8_t buf[PCAPNG_BLOCK_SIZE];
    size_t off = 0;

    enhanced_packet_block_t *epb = (enhanced_packet_block_t *)buf;
    epb->block_type = EPBID;
    epb->interface_id = 0;
    epb->timestamp_high = (uint32_t)(tsNs >> 32);
    epb->timestamp_low = (uint32_t)(tsNs & 0xffffffffULL);
    epb->cap_len = (uint32_t)(RADIOTAP_LEN + frameLen);
    epb->org_len = (uint32_t)(RADIOTAP_LEN + frameLen);
    off = EPB_SIZE;

    uint8_t rt[RADIOTAP_LEN];
    buildRadiotap(rt, freqMHz, rssi, has_fcs);
    memcpy(buf + off, rt, RADIOTAP_LEN);
    off += RADIOTAP_LEN;

    if (frameLen != 0) {
        memcpy(buf + off, frame, frameLen);
        off += frameLen;
    }

    const size_t pad = (4 - (off % 4)) % 4;
    memset(buf + off, 0, pad);
    off += pad;

    off += putOption(buf + off, SHB_EOC, 0, nullptr);

    total_length_t *tl = (total_length_t *)(buf + off);
    off += TOTAL_SIZE;
    epb->total_length = (uint32_t)off;
    tl->total_length = (uint32_t)off;

    return out(buf, off, ctx);
}

bool writeCustomBlock(WriteFn out, void *ctx, const custom_block_meta_t &meta)
{
    if (out == nullptr) return false;

    uint8_t buf[PCAPNG_BLOCK_SIZE];
    memset(buf, 0, sizeof(buf));
    size_t off = 0;

    custom_block_t *cb = (custom_block_t *)buf;
    cb->block_type = CBID;
    memcpy(cb->pen, hcxmagic, 4);
    memcpy(cb->hcxm, hcxmagic, 32);
    off = CB_SIZE;

    static const uint8_t zero6[6] = {0};
    static const uint8_t zero32[32] = {0};

    off += putOption(buf + off, OPTIONCODE_MACAP, 6,
                     meta.mac_ap ? meta.mac_ap : zero6);

    optionfield64_t *of = (optionfield64_t *)(buf + off);
    of->option_code = OPTIONCODE_RC;
    of->option_length = 8;
    of->option_value = meta.replay_count;
    off += OPTIONFIELD64_SIZE;

    off += putOption(buf + off, OPTIONCODE_ANONCE, 32,
                     meta.anonce ? meta.anonce : zero32);
    off += putOption(buf + off, OPTIONCODE_MACCLIENT, 6,
                     meta.mac_client ? meta.mac_client : zero6);
    off += putOption(buf + off, OPTIONCODE_SNONCE, 32,
                     meta.snonce ? meta.snonce : zero32);

    if (meta.weak_candidate != nullptr && meta.weak_candidate_len != 0) {
        off += putOption(buf + off, OPTIONCODE_WEAKCANDIDATE,
                         meta.weak_candidate_len, meta.weak_candidate);
    }

    off += putOption(buf + off, SHB_EOC, 0, nullptr);

    total_length_t *tl = (total_length_t *)(buf + off);
    off += TOTAL_SIZE;
    cb->total_length = (uint32_t)off;
    tl->total_length = (uint32_t)off;

    return out(buf, off, ctx);
}

} /* namespace hcxpcap */
/*===========================================================================*/
