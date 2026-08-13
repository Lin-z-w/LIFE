#include "src/transport/loss_estimate.h"

void
add_pkt_to_list(xqc_list_head_t *head, uint64_t pkt_num, uint64_t pkt_send_time) {
    loss_pkt_info_t *loss_pkt_info = (loss_pkt_info_t *)xqc_calloc(1, sizeof(loss_pkt_info_t));
    loss_pkt_info->pkt_num = pkt_num;
    loss_pkt_info->pkt_send_time = pkt_send_time;
    xqc_init_list_head(&loss_pkt_info->list_node);
    xqc_list_add_tail(&loss_pkt_info->list_node, head);
}

xqc_uint_t 
delete_pkt_by_number(xqc_list_head_t *queue, uint64_t pn) {
    xqc_list_head_t *pos, *next;
    loss_pkt_info_t *entry;

    xqc_list_for_each_safe(pos, next, queue) {
        entry = xqc_list_entry(pos, loss_pkt_info_t, list_node);
        if (entry->pkt_num == pn) {
            xqc_list_del(pos);
            xqc_free(entry);
            return 1;
        }
        else if (entry->pkt_num > pn) {
            break;
        }
    }

    return 0;
}

xqc_uint_t
remove_pkts_leq_number(xqc_list_head_t *queue, uint64_t pn) {
    xqc_uint_t rm_cnt = 0;
    xqc_list_head_t *pos, *next;
    loss_pkt_info_t *entry;

    xqc_list_for_each_safe(pos, next, queue) {
        entry = xqc_list_entry(pos, loss_pkt_info_t, list_node);
        if (entry->pkt_num <= pn) {
            xqc_list_del(pos);
            rm_cnt++;
            xqc_free(entry);
        }
        else {
            break;
        }
    }
    return rm_cnt;
}

xqc_bool_t
has_downward_trend(xqc_list_head_t *queue) {
    if (xqc_list_empty(queue) || queue->next->next == queue) {
        // Need at least 3 elements to compute 2 intervals
        return XQC_FALSE;
    }

    xqc_list_head_t *pos = queue->next;
    loss_pkt_info_t *prev = xqc_list_entry(pos, loss_pkt_info_t, list_node);
    loss_pkt_info_t *curr, *next;

    xqc_usec_t last_interval = 0;
    int total_intervals = 0;
    int decreasing_count = 0;

    while (pos->next != queue && pos->next->next != queue) {
        curr = xqc_list_entry(pos->next, loss_pkt_info_t, list_node);
        next = xqc_list_entry(pos->next->next, loss_pkt_info_t, list_node);

        xqc_usec_t interval1 = curr->pkt_send_time - prev->pkt_send_time;
        xqc_usec_t interval2 = next->pkt_send_time - curr->pkt_send_time;

        if (interval2 < interval1) {
            decreasing_count++;
        }

        total_intervals++;
        prev = curr;
        pos = pos->next;
    }

    // Consider it a downward trend if more than half of the intervals are decreasing
    return (decreasing_count > total_intervals * 3 / 5) ? XQC_TRUE : XQC_FALSE;
}

xqc_uint_t update_loss_rate_list(xqc_list_head_t *head, uint64_t loss_rate, uint64_t cur_num, uint64_t max_num) {
    loss_rate_t *new_node = (loss_rate_t *)xqc_calloc(1, sizeof(loss_rate_t));
    new_node->loss_rate = loss_rate;
    xqc_init_list_head(&new_node->list_node);
    xqc_list_add_tail(&new_node->list_node, head);

    if (cur_num == max_num && !xqc_list_empty(head)) {
        xqc_list_head_t *to_remove = head->next;
        xqc_list_del(to_remove);

        loss_rate_t *old = xqc_list_entry(to_remove, loss_rate_t, list_node);
        xqc_free(old);
        return cur_num;
    }
    return cur_num + 1;
}

xqc_bool_t 
is_loss_rate_trending_up(xqc_list_head_t *head) {
    if (xqc_list_empty(head) || head->next->next == head) {
        // Need at least two elements to compare
        return XQC_FALSE;
    }

    int increase_count = 0;
    int total_comparisons = 0;

    xqc_list_head_t *pos = head->next;
    loss_rate_t *prev = xqc_list_entry(pos, loss_rate_t, list_node);
    loss_rate_t *curr;

    while (pos->next != head) {
        pos = pos->next;
        curr = xqc_list_entry(pos, loss_rate_t, list_node);

        if (curr->loss_rate >= prev->loss_rate) {
            increase_count++;
        }
        total_comparisons++;
        prev = curr;
    }

    return (increase_count > (total_comparisons * 3 / 5)) ? XQC_TRUE : XQC_FALSE;
}

#define MAX_INTERVALS 1024  // adjust as needed
#define MA_WINDOW 3         // window size for moving average
xqc_bool_t
has_downward_trend_ma(xqc_list_head_t *queue) {
    if (xqc_list_empty(queue) || queue->next->next == queue) {
        return XQC_FALSE;
    }

    xqc_usec_t intervals[MAX_INTERVALS];
    int count = 0;

    xqc_list_head_t *pos = queue->next;
    loss_pkt_info_t *prev = xqc_list_entry(pos, loss_pkt_info_t, list_node);
    loss_pkt_info_t *curr;

    // Step 1: Collect intervals
    while (pos->next != queue && count < MAX_INTERVALS) {
        pos = pos->next;
        curr = xqc_list_entry(pos, loss_pkt_info_t, list_node);
        intervals[count++] = curr->pkt_send_time - prev->pkt_send_time;
        prev = curr;
    }

    if (count < MA_WINDOW * 2) {
        // Not enough data to form even 2 moving averages
        return XQC_FALSE;
    }

    // Step 2: Compute moving averages and compare
    double last_avg = 0.0;
    xqc_bool_t first = XQC_TRUE;
    int decreasing_count = 0;
    int total_ma = 0;

    for (int i = 0; i <= count - MA_WINDOW; ++i) {
        double sum = 0.0;
        for (int j = 0; j < MA_WINDOW; ++j) {
            sum += intervals[i + j];
        }
        double avg = sum / MA_WINDOW;

        if (!first) {
            if (avg < last_avg)
                decreasing_count++;
            total_ma++;
        } else {
            first = XQC_FALSE;
        }

        last_avg = avg;
    }

    // Threshold: over 50% of the moving averages are decreasing
    return ((total_ma > 0) && (decreasing_count > total_ma * 2 / 3)) ? XQC_TRUE : XQC_FALSE;
}


