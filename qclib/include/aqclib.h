/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */
#ifndef AQC_LIB_H
#define AQC_LIB_H

typedef enum xqc_api_alpn_type_s {
    ALPN_HQ,
    ALPN_H3,
    ALPN_OTHERS,
} xqc_api_alpn_type_t;

#define XQC_PACKET_TMP_BUF_LEN 1500
#define MAX_BUF_SIZE (100*1024*1024)

#define XQC_ALPN_TRANSPORT "transport"
#endif