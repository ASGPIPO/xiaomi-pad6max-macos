/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* Darwin27 WifiNet calls the Ath12kWifi mainline entry points. The yudi
 * QCA6490 path runs the legacy station runtime in nw_sta.c, so these
 * wrappers map those calls onto the station queue and copy each frame
 * before the caller releases its mbuf. */
#include "lx_os.h"
#include "nw_abi.h"
#include "nw_board.h"
#include "nw_control_endpoint.h"
#include "nw_events.h"
#include <errno.h>
#include <string.h>

int nw_wifi_scan(const uint8_t *ssid, size_t len);
int nw_wifi_tx(const uint8_t *eth, size_t len);
void nw_wifi_disconnect(void);

int nw_wifi_scan_frequencies(const uint8_t *ssid, size_t len, const uint32_t *mhz, size_t count)
{
    if (len > 32 || (len && !ssid) || count > NW_WIFI_SCAN_FREQUENCIES_MAX || (count && !mhz))
        return -EINVAL;
    for (size_t i = 0; i < count; i++)
        if (mhz[i] < 2400 || mhz[i] > 7125)
            return -EINVAL;
    return nw_wifi_scan(ssid, len);
}

void nw_wifi_power(int enabled)
{
    if (!enabled)
        nw_wifi_disconnect();
}

int nw_wifi_tx_packet(void *context, size_t length, nw_packet_reader reader, void (*release)(void *))
{
    uint8_t bytes[2000];
    int error;
    int queued;

    if (!context || !reader || !release || length < 14 || length > sizeof bytes)
        return -EINVAL;
    error = reader(context, 0, bytes, length);
    if (error)
        return error;
    queued = nw_wifi_tx(bytes, length);
    if (queued)
        return queued;
    release(context);
    return 0;
}

void nw_wifi_control_stats_get(struct nw_control_stats *out)
{
    if (out)
        memset(out, 0, sizeof *out);
}

void nw_wifi_irq_mode(int delivered)
{
    lx_irq_polling(!delivered);
}

void nw_wifi_irq_pending(uint32_t vectors)
{
    if (!nw_board)
        return;
    while (vectors) {
        unsigned bit = (unsigned)__builtin_ctz(vectors);
        vectors &= vectors - 1u;
        lx_irq_raise((unsigned)nw_board->irq_base + bit);
    }
}

void nw_wifi_poll(void)
{
    lx_pump();
    /* Flush queued Ethernet frames per poll so TCP ACKs are never delayed across 64-step drains. */
    if (nw_events.rx_flush) nw_events.rx_flush();
}

void nw_wifi_rx_flush(void)
{
    if (nw_events.rx_flush) nw_events.rx_flush();
}
