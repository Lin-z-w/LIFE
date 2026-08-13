/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#ifndef XQC_HQ_REQUEST_H
#define XQC_HQ_REQUEST_H

#include "aqc_hq.h"

typedef struct xqc_hq_request_s {
    /**
     * transport-level callback functions, taken over by hq request
     */
    xqc_hq_request_callbacks_t *hqr_cbs;

    /**
     * app-level user_data, which will be used when hq-level callback functions are triggered
     */
    void                       *user_data;

    /* 
     * quic-level stream, we will always make xqc_hq_request_t instance the user_data of
     * xqc_stream_t. if the user_data of stream callback functions is NULL, it means 
     * xqc_hq_request_t has not been created yet.
     */
    xqc_stream_t               *stream;

    /**
     * send buffer
     */
    uint8_t                    *send_buf;
    size_t                      send_buf_len;
    size_t                      sent_cnt;

    /**
     * request recv buffer
     */
    uint8_t                    *req_recv_buf;
    size_t                      recv_buf_len;
    size_t                      recv_cnt;

    /**
     * buffer for read request
     */
    uint8_t                    *resource_buf;
    size_t                      resource_buf_sz;
    size_t                      resource_read_offset;
    uint8_t                     fin;
} xqc_hq_request_s;

extern const xqc_stream_callbacks_t hq_stream_callbacks;

#endif