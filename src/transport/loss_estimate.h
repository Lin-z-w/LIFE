#include "src/common/xqc_list.h"
#include "src/common/xqc_malloc.h"

typedef struct loss_pkt_info_s {
    xqc_list_head_t list_node;   // Required for linking into the list
    uint64_t        pkt_num;     // Your custom data
    xqc_usec_t      pkt_send_time;
} loss_pkt_info_t;

typedef struct loss_rate_s {
    xqc_list_head_t list_node;   // Required for linking into the list
    uint64_t        loss_rate;
} loss_rate_t;

void add_pkt_to_list(xqc_list_head_t *head, uint64_t pkt_num, uint64_t pkt_send_time);

xqc_uint_t remove_pkts_leq_number(xqc_list_head_t *queue, uint64_t pn);

xqc_uint_t delete_pkt_by_number(xqc_list_head_t *queue, uint64_t pn);

xqc_bool_t has_downward_trend(xqc_list_head_t *queue);

xqc_bool_t has_downward_trend_ma(xqc_list_head_t *queue);

xqc_uint_t update_loss_rate_list(xqc_list_head_t *head, uint64_t loss_rate, uint64_t cur_num, uint64_t max_num);

xqc_bool_t is_loss_rate_trending_up(xqc_list_head_t *head);