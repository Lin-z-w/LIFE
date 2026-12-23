/**
 * @file xqc_sw_fec.h
 * @brief Sliding-Window GF(2^8) LIFE-Aware FEC with SW_RECOVERED frame and ARQ Grace Window.
 */

#ifndef _XQC_SW_FEC_H_INCLUDED_
#define _XQC_SW_FEC_H_INCLUDED_

#include <xquic/xquic_typedef.h>
#include <xquic/xquic.h>

#ifdef XQC_ENABLE_FEC

#define XQC_FRAME_TYPE_SW_SID       0xfec7ULL
#define XQC_FRAME_TYPE_SW_REPAIR    0xfec8ULL
#define XQC_FRAME_TYPE_SW_RECOVERED 0xfec9ULL

#define XQC_SW_FEC_MAX_PAYLOAD      1450
#define XQC_SW_FEC_TX_WIN_CAP       32
#define XQC_SW_FEC_RX_SRC_CAP       64
#define XQC_SW_FEC_RX_EQ_CAP        16
#define XQC_SW_FEC_MAX_WIN_LEN      12
#define XQC_SW_FEC_RECOVERED_Q_CAP  32

typedef struct {
    uint64_t        sw_seq;
    uint16_t        payload_len;
    uint8_t         valid;
    unsigned char   payload[XQC_SW_FEC_MAX_PAYLOAD];
} xqc_sw_fec_src_slot_t;

typedef struct {
    uint8_t         active;
    uint64_t        win_start;
    uint8_t         win_len;
    uint16_t        payload_len;
    uint8_t         unknown_cnt;
    uint8_t         coeffs[XQC_SW_FEC_MAX_WIN_LEN];
    unsigned char   payload[XQC_SW_FEC_MAX_PAYLOAD];
} xqc_sw_fec_eq_t;

typedef struct xqc_sw_fec_ctx_s {
    /* Sender state */
    uint64_t                tx_next_seq;        /* starts at 1 */
    uint64_t                tx_last_repair_seq; /* highest sw_seq covered by a sent repair */
    uint32_t                tx_since_repair;
    uint8_t                 tx_repair_seed;
    xqc_sw_fec_src_slot_t   tx_ring[XQC_SW_FEC_TX_WIN_CAP];

    /* Receiver state */
    uint64_t                rx_max_seq;
    xqc_sw_fec_src_slot_t   rx_src[XQC_SW_FEC_RX_SRC_CAP];
    xqc_sw_fec_eq_t         rx_eqs[XQC_SW_FEC_RX_EQ_CAP];

    /* Pending SW_RECOVERED feedback queue (receiver -> sender) */
    uint64_t                rec_q[XQC_SW_FEC_RECOVERED_Q_CAP];
    uint32_t                rec_q_head;
    uint32_t                rec_q_tail;
    uint32_t                rec_q_cnt;

    /* Telemetry counters */
    uint64_t                stat_src_protected;
    uint64_t                stat_repair_sent;
    uint64_t                stat_repair_recv;
    uint64_t                stat_recovered_pkts;
    uint64_t                stat_recovered_frames_sent;
    uint64_t                stat_arq_suppressed;
    uint64_t                stat_grace_deferred;
} xqc_sw_fec_ctx_t;

xqc_sw_fec_ctx_t *xqc_sw_fec_create(void);
void xqc_sw_fec_destroy(xqc_sw_fec_ctx_t *ctx);

xqc_bool_t xqc_sw_fec_is_enabled(xqc_connection_t *conn);

/* Sender-side hooks */
xqc_int_t xqc_sw_fec_on_packet_send(xqc_connection_t *conn, xqc_path_ctx_t *path,
    xqc_packet_out_t *packet_out, xqc_bool_t *inserted_repair);

xqc_bool_t xqc_sw_fec_should_defer_arq(xqc_connection_t *conn, xqc_send_ctl_t *send_ctl,
    xqc_packet_out_t *po, xqc_usec_t now);

/* Wire frame generation & parsing */
ssize_t xqc_sw_fec_write_recovered_frame(xqc_connection_t *conn, xqc_packet_out_t *packet_out);
xqc_int_t xqc_sw_fec_process_sid_frame(xqc_connection_t *conn, xqc_packet_in_t *packet_in);
xqc_int_t xqc_sw_fec_process_repair_frame(xqc_connection_t *conn, xqc_packet_in_t *packet_in);
xqc_int_t xqc_sw_fec_process_recovered_frame(xqc_connection_t *conn, xqc_packet_in_t *packet_in);

#endif /* XQC_ENABLE_FEC */

#endif /* _XQC_SW_FEC_H_INCLUDED_ */
