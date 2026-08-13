/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 * 
 * CUBIC based on https://tools.ietf.org/html/rfc8312
 */

#include "src/congestion_control/xqc_life.h"
#include "src/congestion_control/xqc_cubic_commom.h"
#include <math.h>

xqc_bool_t
xqc_life_is_frozen(void *cong_ctl, xqc_usec_t now)
{
    xqc_life_t *life = (xqc_life_t *)cong_ctl;
    (void)now;
    return life->freeze_started_at != 0;
}

xqc_bool_t
xqc_life_start_freeze(void *cong_ctl, xqc_usec_t now)
{
    xqc_life_t *life = (xqc_life_t *)cong_ctl;

    if (xqc_life_is_frozen(cong_ctl, now)
        || life->send_ctl->ctl_pto_count > 0)
    {
        return XQC_FALSE;
    }

    life->freeze_started_at = now;
    life->rtt_reset_pending = XQC_TRUE;
    return XQC_TRUE;
}

void
xqc_life_on_pto(void *cong_ctl, xqc_usec_t now)
{
    xqc_life_t *life = (xqc_life_t *)cong_ctl;

    if (!xqc_life_is_frozen(cong_ctl, now)) {
        return;
    }

    xqc_log(life->send_ctl->ctl_conn->log, XQC_LOG_REPORT,
            "|life_action:unfreeze|reason:pto|duration:%ui|",
            now - life->freeze_started_at);
    life->freeze_started_at = 0;
}

xqc_bool_t
xqc_life_take_rtt_reset(void *cong_ctl)
{
    xqc_life_t *life = (xqc_life_t *)cong_ctl;

    if (!life->rtt_reset_pending) {
        return XQC_FALSE;
    }

    life->rtt_reset_pending = XQC_FALSE;
    return XQC_TRUE;
}
    

/*
 * Compute congestion window to use.
 * W_life(t) = C*(t-K)^3 + W_max (Eq. 1)
 * K = life_root(W_max*(1-beta_life)/C) (Eq. 2)
 * t: the time difference between the current time and the last window reduction
 * K: the time period for the function to grow from W to Wmax
 * C: window growth factor
 * beta: window reduction factor
 */
static void
xqc_life_update(void *cong_ctl, uint32_t acked_bytes, xqc_usec_t now)
{
    xqc_life_t    *life = (xqc_life_t *)(cong_ctl);
    uint64_t        t;      /* unit: ms */
    uint64_t        offs;   /* offs = |t - K| */
    uint64_t        delta, bic_target;  /* delta = C*(t-K)^3 */

    /* First ACK after a loss event. */
    if (life->epoch_start == 0) {
        life->epoch_start = now;

        /* take max(last_max_cwnd, cwnd) as current Wmax origin point */
        if (life->cwnd >= life->last_max_cwnd) {
            /* exceed origin point, use cwnd as the new point */
            life->bic_K = 0;
            life->bic_origin_point = life->cwnd;

        } else {
            /*
             * K = life_root(W_max*(1-beta_life)/C) = life_root((W_max-cwnd)/C)
             * cube_factor = (1ull << XQC_CUBE_SCALE) / XQC_CUBIC_C / XQC_MSS
             *             = 2^40 / (410 * MSS) = 2^30 / (410/1024*MSS)
             *             = 2^30 / (C*MSS)
             */
            life->bic_K = cbrt(xqc_cube_factor * (life->last_max_cwnd - life->cwnd));
            life->bic_origin_point = life->last_max_cwnd;
        }
    }

    /*
     * t = elapsed_time * 1024 / 1000000, convert microseconds to milliseconds,
     * multiply by 1024 in order to be able to use bit operations later.
     */
    t = (now + life->min_rtt - life->epoch_start) << XQC_CUBIC_TIME_SCALE;
    t /= XQC_MICROS_PER_SECOND;

    /* calculate |t - K| */
    if (t < life->bic_K) {
        offs = life->bic_K - t;

    } else {
        offs = t - life->bic_K;
    }

    /* 410/1024 * off/1024 * off/1024 * off/1024 * MSS */
    delta = (XQC_CUBIC_C * offs * offs * offs) >> XQC_CUBE_SCALE;
    delta *= XQC_CUBIC_MSS;

    if (t < life->bic_K) {
        bic_target = life->bic_origin_point - delta;

    } else {
        bic_target = life->bic_origin_point + delta;
    }

    /* the maximum growth rate of CUBIC is 1.5x per RTT, i.e. 1 window every 2 ack. */
    bic_target = xqc_min(bic_target, life->cwnd + acked_bytes / 2);

    /* take the maximum of the cwnd of TCP reno and the cwnd of life */
    bic_target = xqc_max(life->tcp_cwnd, bic_target);

    if (bic_target == 0) {
        bic_target = life->init_cwnd;
    }

    life->cwnd = bic_target;
}

/* https://datatracker.ietf.org/doc/html/rfc9002#appendix-B.5 */
static int
xqc_life_in_congestion_recovery(void *cong_ctl, xqc_usec_t sent_time)
{
    xqc_life_t *life = (xqc_life_t*)(cong_ctl);
    return sent_time <= life->congestion_recovery_start_time
        || xqc_life_is_frozen(cong_ctl, xqc_now());
}

size_t
xqc_life_size()
{
    return sizeof(xqc_life_t);
}

static void
xqc_life_init(void *cong_ctl, xqc_send_ctl_t *ctl_ctx, xqc_cc_params_t cc_params)
{
    xqc_life_t *life = (xqc_life_t *)(cong_ctl);

    life->init_cwnd = XQC_CUBIC_INIT_WIN;
    life->min_cwnd = XQC_CUBIC_MIN_WIN;

    if (cc_params.customize_on) {
        cc_params.min_cwnd *= XQC_CUBIC_MSS;
        cc_params.init_cwnd *= XQC_CUBIC_MSS;
        life->init_cwnd =
                cc_params.init_cwnd >= XQC_CUBIC_MIN_WIN && cc_params.init_cwnd <= XQC_CUBIC_MAX_INIT_WIN ?
                cc_params.init_cwnd : XQC_CUBIC_INIT_WIN;
        life->min_cwnd = 
                cc_params.min_cwnd >= XQC_CUBIC_MIN_WIN && cc_params.min_cwnd <= XQC_CUBIC_MAX_MIN_WIN ?
                cc_params.min_cwnd : XQC_CUBIC_MIN_WIN;
    }

    uint64_t configured_init_cwnd = xqc_min(
        (uint64_t)XQC_LIFE_INITIAL_CWND_PACKETS * XQC_CUBIC_MSS,
        (uint64_t)XQC_CUBIC_MAX_INIT_WIN);
    life->init_cwnd = xqc_max(life->init_cwnd, configured_init_cwnd);

    life->epoch_start = 0;
    life->cwnd = life->init_cwnd;
    life->tcp_cwnd = life->init_cwnd;
    life->tcp_cwnd_cnt = 0;
    life->last_max_cwnd = life->init_cwnd;
    life->ssthresh = XQC_CUBIC_MAX_SSTHRESH;
    life->congestion_recovery_start_time = 0;
    life->freeze_started_at = 0;
    life->rtt_reset_pending = XQC_FALSE;
    life->send_ctl = ctl_ctx;

    xqc_log(ctl_ctx->ctl_conn->log, XQC_LOG_REPORT,
            "|life_config|initial_cwnd_packets:%ud|",
            (uint32_t)(life->init_cwnd / XQC_CUBIC_MSS));
}


static void
xqc_life_on_lost(void *cong_ctl, xqc_usec_t lost_sent_time)
{
    xqc_life_t *life = (xqc_life_t*)(cong_ctl);

    life->tcp_cwnd_cnt = 0;

    /* No reaction if already in a recovery period. */
    if (lost_sent_time != 0 && xqc_life_in_congestion_recovery(cong_ctl, lost_sent_time)) {
        return;
    }

    life->congestion_recovery_start_time = xqc_monotonic_timestamp();
    life->epoch_start = 0;

    /* should we make room for others */
    if (XQC_CUBIC_FAST_CONVERGENCE && life->cwnd < life->last_max_cwnd) {
        /* (1.0f + XQC_CUBIC_BETA) / 2.0f convert to bitwise operations */
        life->last_max_cwnd = life->cwnd * (XQC_CUBIC_BETA_SCALE + XQC_CUBIC_BETA) / (2 * XQC_CUBIC_BETA_SCALE);

    } else {
        life->last_max_cwnd = life->cwnd;
    }

    /* Multiplicative Decrease */
    life->cwnd = life->cwnd * XQC_CUBIC_BETA / XQC_CUBIC_BETA_SCALE;
    life->cwnd = xqc_max(life->cwnd, life->min_cwnd);
    life->tcp_cwnd = life->cwnd;
    life->ssthresh = life->cwnd;
}


static void
xqc_life_on_ack(void *cong_ctl, xqc_packet_out_t *po, xqc_usec_t now)
{
    xqc_life_t *life = (xqc_life_t *)(cong_ctl);
    xqc_usec_t  sent_time = po->po_sent_time;
    uint32_t    acked_bytes = po->po_used_size;

    xqc_usec_t  rtt = now - sent_time;

    if (life->min_rtt == 0 || rtt < life->min_rtt) {
        life->min_rtt = rtt;
    }

    if (xqc_life_is_frozen(cong_ctl, now)
        && sent_time >= life->freeze_started_at)
    {
        xqc_log(life->send_ctl->ctl_conn->log, XQC_LOG_REPORT,
                "|life_action:unfreeze|reason:fresh_ack|duration:%ui|",
                now - life->freeze_started_at);
        life->freeze_started_at = 0;
    }

    /* Do not increase congestion window in recovery period. */
    if (xqc_life_in_congestion_recovery(cong_ctl, po->po_sent_time)) {
        return;
    }

    if (life->cwnd < life->ssthresh) {
        /* slow start */
        life->tcp_cwnd += acked_bytes;
        life->cwnd += acked_bytes;

    } else {
        /* congestion avoidance */
        life->tcp_cwnd_cnt += acked_bytes;
        if (life->tcp_cwnd_cnt >= life->tcp_cwnd) {
            life->tcp_cwnd += XQC_CUBIC_MSS;
            life->tcp_cwnd_cnt = 0;
        }
        xqc_life_update(cong_ctl, acked_bytes, now);
    }
}

uint64_t
xqc_life_get_cwnd(void *cong_ctl)
{
    xqc_life_t *life = (xqc_life_t *)(cong_ctl);
    return life->cwnd;
}

void
xqc_life_reset_cwnd(void *cong_ctl)
{
    xqc_life_t *life = (xqc_life_t *)(cong_ctl);
    life->epoch_start = 0;
    life->cwnd = life->min_cwnd;
    life->tcp_cwnd = life->min_cwnd;
    life->last_max_cwnd = life->min_cwnd;
}

int32_t
xqc_life_in_slow_start(void *cong_ctl)
{
    xqc_life_t *life = (xqc_life_t *)(cong_ctl);
    return life->cwnd < life->ssthresh ? 1 : 0;
}

void
xqc_life_restart_from_idle(void *cong_ctl, uint64_t arg)
{
    return;
}

static int
xqc_life_in_recovery(void *cong_ctl)
{
    return 0;
}

void
xqc_cong_ctl_init_life()
{
    return;
}

const xqc_cong_ctrl_callback_t xqc_life_cb = {
    .xqc_cong_ctl_size              = xqc_life_size,
    .xqc_cong_ctl_init              = xqc_life_init,
    .xqc_cong_ctl_on_lost           = xqc_life_on_lost,
    .xqc_cong_ctl_on_ack            = xqc_life_on_ack,
    .xqc_cong_ctl_get_cwnd          = xqc_life_get_cwnd,
    .xqc_cong_ctl_reset_cwnd        = xqc_life_reset_cwnd,
    .xqc_cong_ctl_in_slow_start     = xqc_life_in_slow_start,
    .xqc_cong_ctl_restart_from_idle = xqc_life_restart_from_idle,
    .xqc_cong_ctl_in_recovery       = xqc_life_in_recovery,
    .xqc_cong_ctl_init_life         = xqc_cong_ctl_init_life,
};
