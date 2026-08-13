/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#ifndef _XQC_LIFE_H_INCLUDED_
#define _XQC_LIFE_H_INCLUDED_

#include <xquic/xquic_typedef.h>
#include <xquic/xquic.h>
#include "src/transport/xqc_send_ctl.h"
#include "src/transport/xqc_packet_out.h"

#ifndef XQC_LIFE_INITIAL_CWND_PACKETS
#define XQC_LIFE_INITIAL_CWND_PACKETS   32
#endif

typedef struct {
    uint32_t        min_cwnd;
    uint64_t        init_cwnd;          /* initial window size in MSS */
    uint64_t        cwnd;               /* current window size in bytes */
    uint64_t        tcp_cwnd;           /* cwnd calculated according to Reno's algorithm */
    uint64_t        tcp_cwnd_cnt;       /* Linear increase counter */
    uint64_t        last_max_cwnd;      /* last max window size */
    uint64_t        ssthresh;           /* slow start threshold */
    uint64_t        bic_origin_point;   /* Wmax origin point */
    uint64_t        bic_K;              /* time period from W growth to Wmax */
    xqc_usec_t      epoch_start;        /* the moment when congestion switchover begins, in microseconds */
    xqc_usec_t      min_rtt;
    xqc_usec_t      congestion_recovery_start_time;
    xqc_usec_t      freeze_started_at;
    xqc_bool_t      rtt_reset_pending;
    xqc_send_ctl_t  *send_ctl;
} xqc_life_t;

xqc_bool_t xqc_life_is_frozen(void *cong_ctl, xqc_usec_t now);
xqc_bool_t xqc_life_start_freeze(void *cong_ctl, xqc_usec_t now);
void xqc_life_on_pto(void *cong_ctl, xqc_usec_t now);
xqc_bool_t xqc_life_take_rtt_reset(void *cong_ctl);

extern const xqc_cong_ctrl_callback_t xqc_life_cb;

#endif /* _XQC_LIFE_H_INCLUDED_ */
