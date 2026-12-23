/**
 * @file xqc_sw_fec.c
 * @brief Sliding-Window GF(2^8) LIFE-Aware FEC with SW_RECOVERED frame and ARQ Grace Window.
 */

#include "src/transport/xqc_sw_fec.h"

#ifdef XQC_ENABLE_FEC

#include "src/transport/xqc_conn.h"
#include "src/transport/xqc_send_ctl.h"
#include "src/transport/xqc_send_queue.h"
#include "src/transport/xqc_packet_out.h"
#include "src/transport/xqc_packet_in.h"
#include "src/transport/xqc_frame.h"
#include "src/transport/xqc_fec.h"
#include "src/transport/xqc_fec_scheme.h"
#include "src/transport/fec_schemes/xqc_galois_calculation.h"
#include "src/common/utils/vint/xqc_variable_len_int.h"

#ifdef XQC_ENABLE_LIFE
#include "src/congestion_control/xqc_life.h"
#endif

static inline uint8_t
xqc_sw_fec_coeff(uint8_t seed, uint8_t idx)
{
    /* Cauchy matrix entry 1 / ((seed + 1) ^ (idx + 32)) over GF(2^8):
     * guaranteed non-zero and every square submatrix is invertible. */
    uint8_t x = (uint8_t)((seed & 0x0F) + 1);
    uint8_t y = (uint8_t)(idx + 32);
    return xqc_galois_inversion((uint8_t)(x ^ y));
}

static inline void
xqc_sw_fec_gf_mul_add(unsigned char *dst, const unsigned char *src, uint16_t len, uint8_t coeff)
{
    if (coeff == 0) {
        return;
    }
    if (coeff == 1) {
        for (uint16_t i = 0; i < len; i++) {
            dst[i] ^= src[i];
        }
        return;
    }
    for (uint16_t i = 0; i < len; i++) {
        dst[i] ^= xqc_galois_multiply(src[i], coeff);
    }
}

static inline void
xqc_sw_fec_gf_scale(unsigned char *dst, uint16_t len, uint8_t coeff)
{
    if (coeff == 1) {
        return;
    }
    for (uint16_t i = 0; i < len; i++) {
        dst[i] = xqc_galois_multiply(dst[i], coeff);
    }
}

xqc_sw_fec_ctx_t *
xqc_sw_fec_create(void)
{
    xqc_sw_fec_ctx_t *ctx = xqc_calloc(1, sizeof(xqc_sw_fec_ctx_t));
    if (ctx == NULL) {
        return NULL;
    }
    ctx->tx_next_seq = 1;
    return ctx;
}

void
xqc_sw_fec_destroy(xqc_sw_fec_ctx_t *ctx)
{
    if (ctx != NULL) {
        xqc_free(ctx);
    }
}

xqc_bool_t
xqc_sw_fec_is_enabled(xqc_connection_t *conn)
{
    if (conn == NULL || conn->sw_fec_ctx == NULL) {
        return XQC_FALSE;
    }
    if ((conn->conn_settings.enable_encode_fec
         && conn->conn_settings.fec_params.fec_encoder_scheme == XQC_SLIDING_WINDOW_CODE)
        || (conn->conn_settings.enable_decode_fec
            && conn->conn_settings.fec_params.fec_decoder_scheme == XQC_SLIDING_WINDOW_CODE))
    {
        return XQC_TRUE;
    }
    return XQC_FALSE;
}

/* Determine LIFE-aware FEC operating mode:
 * returns 0 (disabled in PO/NC), or repair step interval (every N source pkts). */
static uint32_t
xqc_sw_fec_life_repair_step(xqc_connection_t *conn, xqc_path_ctx_t *path,
    xqc_bool_t is_tail_fin, uint8_t *out_win_len)
{
    *out_win_len = 8;

    if (path == NULL || path->path_send_ctl == NULL) {
        return is_tail_fin ? 1 : 0;
    }

    xqc_send_ctl_t *sctl = path->path_send_ctl;
    double recent_loss = xqc_conn_recent_loss_rate(conn);

#ifdef XQC_ENABLE_LIFE
    if (sctl->ctl_cong_callback && sctl->ctl_cong_callback->xqc_cong_ctl_init_life != NULL) {
        xqc_usec_t qdelay = (sctl->life_base_rtt > 0 && sctl->ctl_srtt > sctl->life_base_rtt)
                            ? (sctl->ctl_srtt - sctl->life_base_rtt) : 0;

        /* Silence FEC during LIFE Freeze / RTT Rebase baseline probing so
         * repair traffic cannot inflate the post-handover queue and poison base_rtt. */
        if (sctl->life_rtt_rebase_started_at != 0
            || sctl->life_loss_quarantine_active)
        {
            return 0;
        }

        /* Hard PO (Persistent Overload) stop: always disable FEC on true congestion. */
        if (sctl->life_loss_congestion_active
            || sctl->life_persistent_queue_started_at != 0)
        {
            return 0;
        }

        /* PAS-LIFE coupling fix: during transition_rearm_pending (WAITING),
         * base_rtt may be retained/stale, so do not let qdelay falsely disable FEC. */
        if (sctl->life_transition_rearm_pending) {
            if (is_tail_fin) {
                *out_win_len = 8;
                return 1;
            }
            *out_win_len = 10;
            return 10; /* ~9% light protection during WAITING */
        }

        /* Regime-aware qdelay gate:
         * - In SI rain-fade / micro-burst regime (>= 2% loss or burst >= 2),
         *   relax qdelay gate to LIFE's own acc_queue guard (life_delay_guard, ~20ms)
         *   so transient short-flow burst queueing does not shut off FEC prematurely.
         * - In low-loss / clean regime, keep the tight 6-8ms gate for 0% bandwidth tax. */
        xqc_bool_t si_rain_fade = (recent_loss >= 2.0 || sctl->life_loss_burst_count >= 2);
        xqc_usec_t base_delay_guard = sctl->life_adaptive_profile_ready
            ? sctl->life_delay_guard : (xqc_usec_t)DELAY_OFFSET;
        xqc_usec_t fec_qdelay_gate = si_rain_fade
            ? xqc_max(base_delay_guard, (xqc_usec_t)20000)
            : (sctl->life_adaptive_profile_ready
                ? xqc_max((xqc_usec_t)6000, base_delay_guard / 2)
                : (xqc_usec_t)8000);
        if (qdelay > fec_qdelay_gate) {
            return 0;
        }

        /* Tail / FIN protection on non-congested links: 0-RTT tail rescue */
        if (is_tail_fin && (recent_loss >= 0.3 || sctl->ctl_lost_count > 0)) {
            *out_win_len = 8;
            return 1;
        }

        /* NC (Clean link) gate: 0% bandwidth tax */
        if (recent_loss < 0.5 && sctl->life_loss_burst_count == 0) {
            return 0;
        }

        /* SI / micro-burst NH: adaptive sliding-window redundancy (capped to protect goodput) */
        if (recent_loss >= 6.0 || sctl->life_loss_burst_count >= 2) {
            *out_win_len = 10;
            return 6; /* ~14% overhead, overlapping window recovers 2-pkt bursts */
        }
        if (recent_loss >= 2.5) {
            *out_win_len = 10;
            return 8; /* ~11% overhead */
        }
        *out_win_len = 12;
        return 12; /* ~8% overhead */
    }
#endif

    if (is_tail_fin) {
        *out_win_len = 6;
        return 1;
    }
    if (recent_loss < 0.5) {
        return 0;
    }
    *out_win_len = 8;
    return 6;
}

static xqc_bool_t
xqc_sw_fec_po_has_fin(xqc_packet_out_t *po)
{
    for (unsigned int i = 0; i < po->po_stream_frames_idx; i++) {
        if (po->po_stream_frames[i].ps_has_fin) {
            return XQC_TRUE;
        }
    }
    return XQC_FALSE;
}

static xqc_int_t
xqc_sw_fec_emit_repair(xqc_connection_t *conn, xqc_packet_out_t *trigger_po,
    uint8_t req_win_len)
{
    xqc_sw_fec_ctx_t *ctx = conn->sw_fec_ctx;
    uint64_t last_seq = ctx->tx_next_seq - 1;
    if (last_seq == 0) {
        return XQC_OK;
    }

    uint8_t win_len = req_win_len;
    if (win_len > XQC_SW_FEC_MAX_WIN_LEN) {
        win_len = XQC_SW_FEC_MAX_WIN_LEN;
    }
    if (last_seq < win_len) {
        win_len = (uint8_t)last_seq;
    }
    uint64_t win_start = last_seq - win_len + 1;

    uint16_t max_len = 0;
    uint8_t valid_cnt = 0;
    for (uint8_t i = 0; i < win_len; i++) {
        uint64_t seq = win_start + i;
        xqc_sw_fec_src_slot_t *slot = &ctx->tx_ring[seq % XQC_SW_FEC_TX_WIN_CAP];
        if (!slot->valid || slot->sw_seq != seq) {
            return XQC_OK;
        }
        if (slot->payload_len > max_len) {
            max_len = slot->payload_len;
        }
        valid_cnt++;
    }
    if (valid_cnt == 0 || max_len == 0) {
        return XQC_OK;
    }

    uint8_t seed = ctx->tx_repair_seed;
    ctx->tx_repair_seed = (uint8_t)((ctx->tx_repair_seed + 1) & 0x0F);

    unsigned char coded[XQC_SW_FEC_MAX_PAYLOAD];
    xqc_memset(coded, 0, max_len);

    for (uint8_t i = 0; i < win_len; i++) {
        uint64_t seq = win_start + i;
        xqc_sw_fec_src_slot_t *slot = &ctx->tx_ring[seq % XQC_SW_FEC_TX_WIN_CAP];
        uint8_t c = xqc_sw_fec_coeff(seed, i);
        xqc_sw_fec_gf_mul_add(coded, slot->payload, slot->payload_len, c);
    }

    xqc_packet_out_t *rpr_po = xqc_write_new_packet(conn, XQC_PTYPE_SHORT_HEADER);
    if (rpr_po == NULL) {
        return -XQC_EWRITE_PKT;
    }

    unsigned char *dst = rpr_po->po_buf + rpr_po->po_used_size;
    unsigned char *end = rpr_po->po_buf + rpr_po->po_buf_size;

    unsigned type_bits = xqc_vint_get_2bit(XQC_FRAME_TYPE_SW_REPAIR);
    unsigned ws_bits = xqc_vint_get_2bit(win_start);
    unsigned wl_bits = xqc_vint_get_2bit(win_len);
    unsigned ml_bits = xqc_vint_get_2bit(max_len);

    size_t need = xqc_vint_len(type_bits) + xqc_vint_len(ws_bits)
                + xqc_vint_len(wl_bits) + 1 + xqc_vint_len(ml_bits) + max_len;

    if (dst + need > end) {
        xqc_send_queue_remove_send(&rpr_po->po_list);
        xqc_send_queue_insert_free(rpr_po, &conn->conn_send_queue->sndq_free_packets,
                                   conn->conn_send_queue);
        return XQC_OK;
    }

    xqc_vint_write(dst, XQC_FRAME_TYPE_SW_REPAIR, type_bits, xqc_vint_len(type_bits));
    dst += xqc_vint_len(type_bits);
    xqc_vint_write(dst, win_start, ws_bits, xqc_vint_len(ws_bits));
    dst += xqc_vint_len(ws_bits);
    xqc_vint_write(dst, win_len, wl_bits, xqc_vint_len(wl_bits));
    dst += xqc_vint_len(wl_bits);
    *dst++ = seed;
    xqc_vint_write(dst, max_len, ml_bits, xqc_vint_len(ml_bits));
    dst += xqc_vint_len(ml_bits);
    xqc_memcpy(dst, coded, max_len);
    dst += max_len;

    rpr_po->po_used_size = (unsigned int)(dst - rpr_po->po_buf);
    rpr_po->po_frame_types |= XQC_FRAME_BIT_REPAIR_SYMBOL;
    rpr_po->po_path_id = trigger_po->po_path_id;
    /* Repair packet is fire-and-forget (not retransmitted on loss). */
    xqc_send_queue_move_to_head(&rpr_po->po_list, &trigger_po->po_list);

    ctx->tx_last_repair_seq = last_seq;
    ctx->stat_repair_sent++;
    if (conn->fec_ctl) {
        conn->fec_ctl->fec_send_repair_num_total++;
    }
    return XQC_OK;
}

xqc_int_t
xqc_sw_fec_on_packet_send(xqc_connection_t *conn, xqc_path_ctx_t *path,
    xqc_packet_out_t *packet_out, xqc_bool_t *inserted_repair)
{
    *inserted_repair = XQC_FALSE;

    if (conn == NULL || conn->sw_fec_ctx == NULL
        || !conn->conn_settings.enable_encode_fec
        || conn->conn_settings.fec_params.fec_encoder_scheme != XQC_SLIDING_WINDOW_CODE)
    {
        return XQC_OK;
    }

    /* Strictly protect pure 1-RTT STREAM packets (no ACK/CRYPTO/CONTROL frames)
     * so FEC recovery never replays control frames into xqc_process_frames(). */
    if (packet_out->po_pkt.pkt_type != XQC_PTYPE_SHORT_HEADER) {
        return XQC_OK;
    }
    xqc_frame_type_bit_t allowed = XQC_FRAME_BIT_STREAM | XQC_FRAME_BIT_PADDING;
    if (!(packet_out->po_frame_types & XQC_FRAME_BIT_STREAM)
        || (packet_out->po_frame_types & ~allowed) != 0)
    {
        return XQC_OK;
    }

    xqc_bool_t is_fin = xqc_sw_fec_po_has_fin(packet_out);
    uint8_t win_len = 8;
    uint32_t step = xqc_sw_fec_life_repair_step(conn, path, is_fin, &win_len);
    if (step == 0) {
        /* Gated off in NC or PO: 0% overhead */
        return XQC_OK;
    }

    xqc_sw_fec_ctx_t *ctx = conn->sw_fec_ctx;
    size_t header_len = (size_t)(packet_out->po_payload - packet_out->po_buf);
    if (packet_out->po_used_size <= header_len) {
        return XQC_OK;
    }
    size_t payload_len = packet_out->po_used_size - header_len;
    if (payload_len == 0 || payload_len > XQC_SW_FEC_MAX_PAYLOAD) {
        return XQC_OK;
    }

    uint64_t sw_seq = ctx->tx_next_seq;
    unsigned type_bits = xqc_vint_get_2bit(XQC_FRAME_TYPE_SW_SID);
    unsigned seq_bits = xqc_vint_get_2bit(sw_seq);
    size_t sid_len = xqc_vint_len(type_bits) + xqc_vint_len(seq_bits);

    /* Ensure room for SW_SID trailer inside packet MTU */
    if (packet_out->po_used_size + sid_len > packet_out->po_buf_size) {
        return XQC_OK;
    }

    /* Save clean STREAM payload (BEFORE appending SW_SID) into sliding window */
    xqc_sw_fec_src_slot_t *slot = &ctx->tx_ring[sw_seq % XQC_SW_FEC_TX_WIN_CAP];
    slot->sw_seq = sw_seq;
    slot->payload_len = (uint16_t)payload_len;
    slot->valid = 1;
    xqc_memcpy(slot->payload, packet_out->po_payload, payload_len);

    /* Append SW_SID trailer frame to outgoing packet */
    unsigned char *dst = packet_out->po_buf + packet_out->po_used_size;
    xqc_vint_write(dst, XQC_FRAME_TYPE_SW_SID, type_bits, xqc_vint_len(type_bits));
    dst += xqc_vint_len(type_bits);
    xqc_vint_write(dst, sw_seq, seq_bits, xqc_vint_len(seq_bits));
    packet_out->po_used_size += (unsigned int)sid_len;
    packet_out->po_frame_types |= XQC_FRAME_BIT_SID;
    packet_out->po_sw_fec_seq = sw_seq;

    ctx->tx_next_seq++;
    ctx->tx_since_repair++;
    ctx->stat_src_protected++;

    if (is_fin) {
        /* Emit 2 independent Cauchy repairs at stream FIN to survive 2-pkt tail bursts in 0-RTT */
        if (xqc_sw_fec_emit_repair(conn, packet_out, win_len) == XQC_OK) {
            *inserted_repair = XQC_TRUE;
            xqc_sw_fec_emit_repair(conn, packet_out, win_len);
            ctx->tx_since_repair = 0;
        }
    } else if (ctx->tx_since_repair >= step) {
        if (xqc_sw_fec_emit_repair(conn, packet_out, win_len) == XQC_OK) {
            ctx->tx_since_repair = 0;
            *inserted_repair = XQC_TRUE;
        }
    }

    return XQC_OK;
}

xqc_bool_t
xqc_sw_fec_should_defer_arq(xqc_connection_t *conn, xqc_send_ctl_t *send_ctl,
    xqc_packet_out_t *po, xqc_usec_t now)
{
    if (conn == NULL || conn->sw_fec_ctx == NULL || po->po_sw_fec_seq == 0) {
        return XQC_FALSE;
    }
    xqc_sw_fec_ctx_t *ctx = conn->sw_fec_ctx;
    /* Only defer ARQ if at least one repair packet covering this sw_seq was sent */
    if (po->po_sw_fec_seq > ctx->tx_last_repair_seq) {
        return XQC_FALSE;
    }

    xqc_usec_t srtt = send_ctl->ctl_srtt > 0 ? send_ctl->ctl_srtt : 50000;
    xqc_usec_t grace_span = xqc_min(srtt / 8, (xqc_usec_t)6000);
    if (po->po_sw_fec_grace_until == 0) {
        po->po_sw_fec_grace_until = now + grace_span;
        ctx->stat_grace_deferred++;
        return XQC_TRUE;
    }
    if (now < po->po_sw_fec_grace_until) {
        return XQC_TRUE;
    }
    return XQC_FALSE;
}

/* ---------------- Receiver: Incremental GF(2^8) Solver + RECOVERED Queue ---------------- */

static void
xqc_sw_fec_enqueue_recovered(xqc_sw_fec_ctx_t *ctx, uint64_t sw_seq)
{
    if (ctx->rec_q_cnt >= XQC_SW_FEC_RECOVERED_Q_CAP) {
        ctx->rec_q_head = (ctx->rec_q_head + 1) % XQC_SW_FEC_RECOVERED_Q_CAP;
        ctx->rec_q_cnt--;
    }
    ctx->rec_q[ctx->rec_q_tail] = sw_seq;
    ctx->rec_q_tail = (ctx->rec_q_tail + 1) % XQC_SW_FEC_RECOVERED_Q_CAP;
    ctx->rec_q_cnt++;
}

static xqc_sw_fec_src_slot_t *
xqc_sw_fec_rx_get(xqc_sw_fec_ctx_t *ctx, uint64_t sw_seq)
{
    xqc_sw_fec_src_slot_t *slot = &ctx->rx_src[sw_seq % XQC_SW_FEC_RX_SRC_CAP];
    if (slot->valid && slot->sw_seq == sw_seq) {
        return slot;
    }
    return NULL;
}

static void
xqc_sw_fec_rx_store(xqc_sw_fec_ctx_t *ctx, uint64_t sw_seq,
    const unsigned char *payload, uint16_t payload_len)
{
    if (payload_len > XQC_SW_FEC_MAX_PAYLOAD) {
        return;
    }
    xqc_sw_fec_src_slot_t *slot = &ctx->rx_src[sw_seq % XQC_SW_FEC_RX_SRC_CAP];
    slot->sw_seq = sw_seq;
    slot->payload_len = payload_len;
    slot->valid = 1;
    xqc_memcpy(slot->payload, payload, payload_len);
    if (sw_seq > ctx->rx_max_seq) {
        ctx->rx_max_seq = sw_seq;
    }
}

static void
xqc_sw_fec_substitute_eq(xqc_sw_fec_ctx_t *ctx, xqc_sw_fec_eq_t *eq)
{
    if (!eq->active) {
        return;
    }
    uint8_t unk = 0;
    for (uint8_t i = 0; i < eq->win_len; i++) {
        if (eq->coeffs[i] == 0) {
            continue;
        }
        uint64_t seq = eq->win_start + i;
        xqc_sw_fec_src_slot_t *slot = xqc_sw_fec_rx_get(ctx, seq);
        if (slot != NULL) {
            uint16_t len = xqc_min(slot->payload_len, eq->payload_len);
            xqc_sw_fec_gf_mul_add(eq->payload, slot->payload, len, eq->coeffs[i]);
            eq->coeffs[i] = 0;
        } else {
            unk++;
        }
    }
    eq->unknown_cnt = unk;
    if (unk == 0) {
        eq->active = 0;
    }
}

static void
xqc_sw_fec_deliver_recovered(xqc_connection_t *conn, uint64_t sw_seq,
    unsigned char *payload, uint16_t payload_len)
{
    xqc_sw_fec_ctx_t *ctx = conn->sw_fec_ctx;
    if (xqc_sw_fec_rx_get(ctx, sw_seq) != NULL) {
        return;
    }
    /* Trim trailing zero padding (QUIC PADDING frame is 0x00, safe to pass directly) */
    xqc_sw_fec_rx_store(ctx, sw_seq, payload, payload_len);

    xqc_int_t ret = xqc_process_recovered_packet(conn, payload, payload_len);
    if (ret == XQC_OK) {
        ctx->stat_recovered_pkts++;
        xqc_sw_fec_enqueue_recovered(ctx, sw_seq);
        if (conn->fec_ctl) {
            conn->fec_ctl->fec_fix_block_cnt++;
        }
    }
}

static void
xqc_sw_fec_try_solve(xqc_connection_t *conn)
{
    xqc_sw_fec_ctx_t *ctx = conn->sw_fec_ctx;
    xqc_bool_t progress = XQC_TRUE;

    /* Pass 1: Fast iterative 1-unknown peeling */
    while (progress) {
        progress = XQC_FALSE;
        for (int e = 0; e < XQC_SW_FEC_RX_EQ_CAP; e++) {
            xqc_sw_fec_eq_t *eq = &ctx->rx_eqs[e];
            if (!eq->active) {
                continue;
            }
            xqc_sw_fec_substitute_eq(ctx, eq);
            if (eq->active && eq->unknown_cnt == 1) {
                for (uint8_t i = 0; i < eq->win_len; i++) {
                    if (eq->coeffs[i] != 0) {
                        uint8_t inv = xqc_galois_inversion(eq->coeffs[i]);
                        xqc_sw_fec_gf_scale(eq->payload, eq->payload_len, inv);
                        uint64_t seq = eq->win_start + i;
                        eq->active = 0;
                        xqc_sw_fec_deliver_recovered(conn, seq, eq->payload, eq->payload_len);
                        progress = XQC_TRUE;
                        break;
                    }
                }
            }
        }
    }

    /* Pass 2: Small-system GF(2^8) Gaussian elimination (up to 6 unknowns) for burst losses */
    uint64_t unk_seqs[6];
    int unk_n = 0;
    int active_eqs[8];
    int eq_n = 0;
    uint16_t max_plen = 0;

    for (int e = 0; e < XQC_SW_FEC_RX_EQ_CAP && eq_n < 8; e++) {
        xqc_sw_fec_eq_t *eq = &ctx->rx_eqs[e];
        if (!eq->active || eq->unknown_cnt < 2 || eq->unknown_cnt > 6) {
            continue;
        }
        /* Check if adding this equation keeps total unknowns <= 6 */
        uint64_t tmp_seqs[6];
        int tmp_n = unk_n;
        for (int k = 0; k < unk_n; k++) tmp_seqs[k] = unk_seqs[k];
        xqc_bool_t fits = XQC_TRUE;
        for (uint8_t i = 0; i < eq->win_len; i++) {
            if (eq->coeffs[i] == 0) continue;
            uint64_t s = eq->win_start + i;
            int found = 0;
            for (int k = 0; k < tmp_n; k++) {
                if (tmp_seqs[k] == s) { found = 1; break; }
            }
            if (!found) {
                if (tmp_n >= 6) { fits = XQC_FALSE; break; }
                tmp_seqs[tmp_n++] = s;
            }
        }
        if (fits) {
            for (int k = 0; k < tmp_n; k++) unk_seqs[k] = tmp_seqs[k];
            unk_n = tmp_n;
            active_eqs[eq_n++] = e;
            if (eq->payload_len > max_plen) max_plen = eq->payload_len;
        }
    }

    if (eq_n >= 2 && eq_n >= unk_n && unk_n >= 2 && max_plen > 0) {
        uint8_t mat[8][6];
        unsigned char rhs[8][XQC_SW_FEC_MAX_PAYLOAD];
        xqc_memset(mat, 0, sizeof(mat));
        xqc_memset(rhs, 0, sizeof(rhs));

        for (int r = 0; r < eq_n; r++) {
            xqc_sw_fec_eq_t *eq = &ctx->rx_eqs[active_eqs[r]];
            xqc_memcpy(rhs[r], eq->payload, eq->payload_len);
            for (uint8_t i = 0; i < eq->win_len; i++) {
                if (eq->coeffs[i] == 0) continue;
                uint64_t s = eq->win_start + i;
                for (int c = 0; c < unk_n; c++) {
                    if (unk_seqs[c] == s) {
                        mat[r][c] = eq->coeffs[i];
                        break;
                    }
                }
            }
        }

        /* Gauss-Jordan elimination over GF(2^8) */
        int pivot_row = 0;
        for (int col = 0; col < unk_n && pivot_row < eq_n; col++) {
            int sel = -1;
            for (int r = pivot_row; r < eq_n; r++) {
                if (mat[r][col] != 0) { sel = r; break; }
            }
            if (sel < 0) continue;
            if (sel != pivot_row) {
                for (int c = 0; c < unk_n; c++) {
                    uint8_t t = mat[pivot_row][c];
                    mat[pivot_row][c] = mat[sel][c];
                    mat[sel][c] = t;
                }
                unsigned char tmp_buf[XQC_SW_FEC_MAX_PAYLOAD];
                xqc_memcpy(tmp_buf, rhs[pivot_row], max_plen);
                xqc_memcpy(rhs[pivot_row], rhs[sel], max_plen);
                xqc_memcpy(rhs[sel], tmp_buf, max_plen);
            }
            uint8_t inv = xqc_galois_inversion(mat[pivot_row][col]);
            for (int c = col; c < unk_n; c++) {
                mat[pivot_row][c] = xqc_galois_multiply(mat[pivot_row][c], inv);
            }
            xqc_sw_fec_gf_scale(rhs[pivot_row], max_plen, inv);

            for (int r = 0; r < eq_n; r++) {
                if (r == pivot_row || mat[r][col] == 0) continue;
                uint8_t factor = mat[r][col];
                for (int c = col; c < unk_n; c++) {
                    mat[r][c] ^= xqc_galois_multiply(mat[pivot_row][c], factor);
                }
                xqc_sw_fec_gf_mul_add(rhs[r], rhs[pivot_row], max_plen, factor);
            }
            pivot_row++;
        }

        /* Extract any uniquely solved unknowns */
        for (int r = 0; r < eq_n; r++) {
            int nz_cnt = 0, nz_col = -1;
            for (int c = 0; c < unk_n; c++) {
                if (mat[r][c] != 0) { nz_cnt++; nz_col = c; }
            }
            if (nz_cnt == 1 && mat[r][nz_col] == 1) {
                xqc_sw_fec_deliver_recovered(conn, unk_seqs[nz_col], rhs[r], max_plen);
            }
        }
        /* Clean up solved equations */
        for (int r = 0; r < eq_n; r++) {
            xqc_sw_fec_substitute_eq(ctx, &ctx->rx_eqs[active_eqs[r]]);
        }
    }
}

xqc_int_t
xqc_sw_fec_process_sid_frame(xqc_connection_t *conn, xqc_packet_in_t *packet_in)
{
    const unsigned char *p = packet_in->pos;
    const unsigned char *end = packet_in->last;
    uint64_t frame_type = 0, sw_seq = 0;

    int vlen = xqc_vint_read(p, end, &frame_type);
    if (vlen < 0 || frame_type != XQC_FRAME_TYPE_SW_SID) {
        return -XQC_EILLEGAL_FRAME;
    }
    p += vlen;

    vlen = xqc_vint_read(p, end, &sw_seq);
    if (vlen < 0) {
        return -XQC_EILLEGAL_FRAME;
    }
    p += vlen;

    /* Clean source payload is everything before this SW_SID trailer */
    size_t src_len = (size_t)(packet_in->pos - packet_in->decode_payload);
    packet_in->pos = (unsigned char *)p;
    packet_in->pi_frame_types |= XQC_FRAME_BIT_SID;

    if (conn->sw_fec_ctx != NULL && src_len > 0 && src_len <= XQC_SW_FEC_MAX_PAYLOAD) {
        xqc_sw_fec_rx_store(conn->sw_fec_ctx, sw_seq, packet_in->decode_payload, (uint16_t)src_len);
        xqc_sw_fec_try_solve(conn);
    }
    return XQC_OK;
}

xqc_int_t
xqc_sw_fec_process_repair_frame(xqc_connection_t *conn, xqc_packet_in_t *packet_in)
{
    const unsigned char *p = packet_in->pos;
    const unsigned char *end = packet_in->last;
    uint64_t frame_type = 0, win_start = 0, win_len = 0, payload_len = 0;

    int vlen = xqc_vint_read(p, end, &frame_type);
    if (vlen < 0 || frame_type != XQC_FRAME_TYPE_SW_REPAIR) {
        return -XQC_EILLEGAL_FRAME;
    }
    p += vlen;

    vlen = xqc_vint_read(p, end, &win_start);
    if (vlen < 0) return -XQC_EILLEGAL_FRAME;
    p += vlen;

    vlen = xqc_vint_read(p, end, &win_len);
    if (vlen < 0 || win_len == 0 || win_len > XQC_SW_FEC_MAX_WIN_LEN) return -XQC_EILLEGAL_FRAME;
    p += vlen;

    if (p >= end) return -XQC_EILLEGAL_FRAME;
    uint8_t seed = *p++;

    vlen = xqc_vint_read(p, end, &payload_len);
    if (vlen < 0 || payload_len == 0 || payload_len > XQC_SW_FEC_MAX_PAYLOAD) return -XQC_EILLEGAL_FRAME;
    p += vlen;

    if ((size_t)(end - p) < payload_len) return -XQC_EILLEGAL_FRAME;

    const unsigned char *coded = p;
    packet_in->pos = (unsigned char *)(p + payload_len);
    packet_in->pi_frame_types |= XQC_FRAME_BIT_REPAIR_SYMBOL;

    if (conn->sw_fec_ctx == NULL) {
        return XQC_OK;
    }
    xqc_sw_fec_ctx_t *ctx = conn->sw_fec_ctx;
    ctx->stat_repair_recv++;
    if (conn->fec_ctl) {
        conn->fec_ctl->fec_recv_repair_num_total++;
    }

    /* Find an inactive or oldest slot in equation bank */
    int slot_idx = -1;
    uint64_t oldest_start = UINT64_MAX;
    int oldest_idx = 0;
    for (int i = 0; i < XQC_SW_FEC_RX_EQ_CAP; i++) {
        if (!ctx->rx_eqs[i].active) {
            slot_idx = i;
            break;
        }
        if (ctx->rx_eqs[i].win_start < oldest_start) {
            oldest_start = ctx->rx_eqs[i].win_start;
            oldest_idx = i;
        }
    }
    if (slot_idx < 0) {
        slot_idx = oldest_idx;
    }

    xqc_sw_fec_eq_t *eq = &ctx->rx_eqs[slot_idx];
    xqc_memset(eq, 0, sizeof(*eq));
    eq->active = 1;
    eq->win_start = win_start;
    eq->win_len = (uint8_t)win_len;
    eq->payload_len = (uint16_t)payload_len;
    for (uint8_t i = 0; i < eq->win_len; i++) {
        eq->coeffs[i] = xqc_sw_fec_coeff(seed, i);
    }
    xqc_memcpy(eq->payload, coded, payload_len);

    xqc_sw_fec_try_solve(conn);
    return XQC_OK;
}

ssize_t
xqc_sw_fec_write_recovered_frame(xqc_connection_t *conn, xqc_packet_out_t *packet_out)
{
    if (conn == NULL || conn->sw_fec_ctx == NULL || conn->sw_fec_ctx->rec_q_cnt == 0) {
        return 0;
    }
    xqc_sw_fec_ctx_t *ctx = conn->sw_fec_ctx;
    unsigned char *start = packet_out->po_buf + packet_out->po_used_size;
    unsigned char *dst = start;
    unsigned char *end = packet_out->po_buf + packet_out->po_buf_size;

    uint32_t max_emit = xqc_min(ctx->rec_q_cnt, 12u);
    unsigned type_bits = xqc_vint_get_2bit(XQC_FRAME_TYPE_SW_RECOVERED);
    unsigned cnt_bits = xqc_vint_get_2bit(max_emit);

    /* Calculate exact size */
    size_t need = xqc_vint_len(type_bits) + xqc_vint_len(cnt_bits);
    uint32_t actual = 0;
    for (uint32_t i = 0; i < max_emit; i++) {
        uint64_t seq = ctx->rec_q[(ctx->rec_q_head + i) % XQC_SW_FEC_RECOVERED_Q_CAP];
        size_t slen = xqc_vint_len(xqc_vint_get_2bit(seq));
        if (dst + need + slen > end) {
            break;
        }
        need += slen;
        actual++;
    }
    if (actual == 0) {
        return 0;
    }

    cnt_bits = xqc_vint_get_2bit(actual);
    xqc_vint_write(dst, XQC_FRAME_TYPE_SW_RECOVERED, type_bits, xqc_vint_len(type_bits));
    dst += xqc_vint_len(type_bits);
    xqc_vint_write(dst, actual, cnt_bits, xqc_vint_len(cnt_bits));
    dst += xqc_vint_len(cnt_bits);

    for (uint32_t i = 0; i < actual; i++) {
        uint64_t seq = ctx->rec_q[ctx->rec_q_head];
        ctx->rec_q_head = (ctx->rec_q_head + 1) % XQC_SW_FEC_RECOVERED_Q_CAP;
        ctx->rec_q_cnt--;
        unsigned sb = xqc_vint_get_2bit(seq);
        xqc_vint_write(dst, seq, sb, xqc_vint_len(sb));
        dst += xqc_vint_len(sb);
    }

    ssize_t written = dst - start;
    packet_out->po_used_size += (unsigned int)written;
    ctx->stat_recovered_frames_sent++;
    return written;
}

xqc_int_t
xqc_sw_fec_process_recovered_frame(xqc_connection_t *conn, xqc_packet_in_t *packet_in)
{
    const unsigned char *p = packet_in->pos;
    const unsigned char *end = packet_in->last;
    uint64_t frame_type = 0, count = 0;

    int vlen = xqc_vint_read(p, end, &frame_type);
    if (vlen < 0 || frame_type != XQC_FRAME_TYPE_SW_RECOVERED) {
        return -XQC_EILLEGAL_FRAME;
    }
    p += vlen;

    vlen = xqc_vint_read(p, end, &count);
    if (vlen < 0 || count > 64) {
        return -XQC_EILLEGAL_FRAME;
    }
    p += vlen;

    xqc_send_queue_t *sq = conn->conn_send_queue;
    xqc_path_ctx_t *path = conn->conn_initial_path;
    xqc_send_ctl_t *sctl = path ? path->path_send_ctl : NULL;

    for (uint64_t i = 0; i < count; i++) {
        uint64_t sw_seq = 0;
        vlen = xqc_vint_read(p, end, &sw_seq);
        if (vlen < 0) {
            return -XQC_EILLEGAL_FRAME;
        }
        p += vlen;

        if (sq == NULL || sctl == NULL) {
            continue;
        }

        /* 1. Suppress any queued ARQ retransmission in sndq_lost_packets */
        xqc_list_head_t *pos, *next;
        xqc_list_for_each_safe(pos, next, &sq->sndq_lost_packets) {
            xqc_packet_out_t *lpo = xqc_list_entry(pos, xqc_packet_out_t, po_list);
            if (lpo->po_sw_fec_seq == sw_seq
                || (lpo->po_origin && lpo->po_origin->po_sw_fec_seq == sw_seq))
            {
                xqc_send_queue_remove_lost(&lpo->po_list);
                xqc_send_queue_insert_free(lpo, &sq->sndq_free_packets, sq);
                if (conn->sw_fec_ctx) {
                    conn->sw_fec_ctx->stat_arq_suppressed++;
                }
            }
        }

        /* 2. Indirectly acknowledge original unacked packet (updates stream FIN / inflight
         * WITHOUT forging QUIC ACK or corrupting RTT / LIFE loss stats!) */
        xqc_list_for_each_safe(pos, next, &sq->sndq_unacked_packets[XQC_PNS_APP_DATA]) {
            xqc_packet_out_t *upo = xqc_list_entry(pos, xqc_packet_out_t, po_list);
            if (upo->po_sw_fec_seq == sw_seq && !upo->po_acked) {
                xqc_send_ctl_on_packet_acked(sctl, upo, 0, 0);
                xqc_send_queue_maybe_remove_unacked(upo, sq, path);
                if (conn->sw_fec_ctx) {
                    conn->sw_fec_ctx->stat_arq_suppressed++;
                }
                break;
            }
        }
    }

    packet_in->pos = (unsigned char *)p;
    return XQC_OK;
}

#endif /* XQC_ENABLE_FEC */
