/*
 * life_bench.c - Minimal, zero-bloat QUIC benchmark tool for LIFE / PAS-LIFE / SW-FEC
 *
 * Modes:
 *   bulk  : Saturated long-lived flow (Goodput, Roughness, SRTT, FEC overhead/recovery)
 *   fct   : Short/chunk flow completion time (FCT Mean/Med/P90/P95/P99, SRTT, FEC)
 *   frame : App-limited real-time CBR frame stream (Frame Latency P50/P95/P99,
 *           Excess Tail Latency, Deadline Miss Rate, Playback Stall Ratio, FEC)
 *
 * Zero HTTP/3, zero 0-RTT token files, zero libevent dependency (pure POSIX poll).
 */

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <math.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include <xquic/xquic.h>
#include <xquic/xquic_typedef.h>

#define BENCH_ALPN        "life-bench"
#define BENCH_REQ_MAGIC   0x4C494645u /* "LIFE" */
#define BENCH_FRM_MAGIC   0x4652414Du /* "FRAM" */
#define BENCH_CHUNK_SZ    32768
#define BENCH_MAX_SAMPLES 100000

typedef enum {
    MODE_BULK  = 1,
    MODE_FCT   = 2,
    MODE_FRAME = 3,
} bench_mode_t;

typedef struct __attribute__((packed)) {
    uint32_t magic;
    uint32_t mode;
    uint64_t param_bytes;
    uint32_t duration_ms;
    uint32_t fps;
    uint64_t reserved;
} bench_req_t;

typedef struct __attribute__((packed)) {
    uint32_t magic;
    uint32_t frame_id;
    uint64_t send_ts_us;
    uint32_t payload_len;
    uint32_t flags;
} bench_frame_hdr_t;

/* ---------- Time & Math Helpers ---------- */

static volatile sig_atomic_t g_stop = 0;
static void on_sigint(int sig) { (void)sig; g_stop = 1; }

static uint64_t now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)ts.tv_nsec / 1000ULL;
}

static uint64_t xqc_wall_us(void) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (uint64_t)tv.tv_sec * 1000000ULL + (uint64_t)tv.tv_usec;
}

static int cmp_double(const void *a, const void *b) {
    double da = *(const double *)a, db = *(const double *)b;
    return (da > db) - (da < db);
}

static double percentile(double *arr, size_t n, double p) {
    if (n == 0) return 0.0;
    double *tmp = malloc(n * sizeof(double));
    memcpy(tmp, arr, n * sizeof(double));
    qsort(tmp, n, sizeof(double), cmp_double);
    double idx = (p / 100.0) * (double)(n - 1);
    size_t lo = (size_t)floor(idx), hi = (size_t)ceil(idx);
    double val = (lo == hi) ? tmp[lo] : tmp[lo] + (tmp[hi] - tmp[lo]) * (idx - (double)lo);
    free(tmp);
    return val;
}

static double mean_val(const double *arr, size_t n) {
    if (n == 0) return 0.0;
    double s = 0.0;
    for (size_t i = 0; i < n; i++) s += arr[i];
    return s / (double)n;
}

/* ---------- Config & Contexts ---------- */

typedef struct {
    int             is_server;
    char            addr[64];
    int             port;
    char            cert_path[256];
    char            key_path[256];
    char            cc_name[32];
    char            fec_name[32];
    bench_mode_t    mode;
    uint32_t        duration_sec;
    uint64_t        bytes_cap;
    uint64_t        fct_size;
    uint32_t        fct_count;
    uint32_t        fps;
    uint32_t        frame_size;
    double          deadline_ms;
    double          jitter_budget_ms;
    int             json_out;
    char            csv_path[256];
    char            log_path[256];
} bench_cfg_t;

typedef struct bench_stream_s bench_stream_t;
typedef struct bench_conn_s   bench_conn_t;

typedef struct {
    /* Zero-initialized ABI pad: LIFE's xqc_packet_out.c casts engine->user_data
     * to xqc_api_svr_ctx_t/xqc_api_cli_ctx_t and checks ->qc_stats != NULL. */
    uint8_t         qclib_abi_zero_pad[4096];
    bench_cfg_t     cfg;
    int             fd;
    xqc_engine_t   *engine;
    uint64_t        next_wake_us;
    FILE           *log_fp;
    int             client_done;

    /* Parsed from XQUIC connection-close report log */
    uint32_t        rep_snd_pkt;
    uint32_t        rep_rtx_pkt;
    uint32_t        rep_send_fec;
    uint32_t        rep_rec_fec;
    uint32_t        rep_spurious;
    uint32_t        rep_detected_loss;

    /* Active client connection */
    bench_conn_t   *cli_conn;

    /* Active server streams list for frame pacing */
    bench_stream_t *active_streams;
} bench_ctx_t;

struct bench_conn_s {
    bench_ctx_t        *ctx;
    xqc_connection_t   *conn;
    xqc_cid_t           cid;
    struct sockaddr_in  peer_addr;
    socklen_t           peer_len;
    uint64_t            start_us;
    uint64_t            end_us;

    /* Client sampling state */
    uint64_t            total_rx_bytes;
    uint64_t            last_sample_us;
    uint64_t            last_sample_bytes;
    uint32_t            fct_started;
    uint32_t            fct_completed;

    double             *tput_samples;
    size_t              tput_n;
    double             *srtt_samples;
    size_t              srtt_n;
    double             *fct_samples;
    size_t              fct_n;

    /* Frame-mode client metrics */
    double             *frame_lat_ms;
    size_t              frame_n;
    uint64_t           *frame_send_ts;
    uint64_t           *frame_recv_ts;

    FILE               *csv_fp;
};

typedef struct frame_node_s {
    uint8_t            *buf;
    size_t              len;
    size_t              sent;
    struct frame_node_s *next;
} frame_node_t;

struct bench_stream_s {
    bench_conn_t       *bconn;
    xqc_stream_t       *stream;
    bench_req_t         req;
    size_t              req_got;
    int                 req_ready;
    int                 fin_sent;

    /* Server sending state */
    uint64_t            send_start_us;
    uint64_t            bytes_sent;
    uint32_t            next_frame_id;
    uint64_t            next_frame_us;
    frame_node_t       *q_head;
    frame_node_t       *q_tail;

    /* Client stream state */
    uint64_t            cli_stream_start_us;
    uint64_t            cli_rx_bytes;
    /* Frame reassembly buffer on client */
    uint8_t             hdr_buf[sizeof(bench_frame_hdr_t)];
    size_t              hdr_got;
    bench_frame_hdr_t   cur_hdr;
    size_t              payload_rem;

    struct bench_stream_s *next_active;
};

static uint8_t g_tx_zero[BENCH_CHUNK_SZ];
static uint8_t g_rx_tmp[65536];

/* ---------- Engine / CC / FEC Helpers ---------- */

static xqc_cong_ctrl_callback_t pick_cc(const char *name) {
    if (strcmp(name, "life")  == 0) return xqc_life_cb;
    if (strcmp(name, "bbr")   == 0) return xqc_bbr_cb;
    if (strcmp(name, "bbr2")  == 0) return xqc_bbr2_cb;
    if (strcmp(name, "cubic") == 0) return xqc_cubic_cb;
    if (strcmp(name, "reno")  == 0) return xqc_reno_cb;
    if (strcmp(name, "copa")  == 0) return xqc_copa_cb;
    fprintf(stderr, "Unknown CC '%s', defaulting to life\n", name);
    return xqc_life_cb;
}

static int parse_fec_scheme(const char *name, xqc_fec_schemes_e *out) {
    if (strcmp(name, "none") == 0 || strcmp(name, "0") == 0) return 0;
    if (strcmp(name, "sw")   == 0 || strcmp(name, "13") == 0) { *out = XQC_SLIDING_WINDOW_CODE; return 1; }
    if (strcmp(name, "xor")  == 0 || strcmp(name, "11") == 0) { *out = XQC_XOR_CODE; return 1; }
    if (strcmp(name, "rs")   == 0 || strcmp(name, "8")  == 0) { *out = XQC_REED_SOLOMON_CODE; return 1; }
    if (strcmp(name, "pm")   == 0 || strcmp(name, "12") == 0) { *out = XQC_PACKET_MASK_CODE; return 1; }
    fprintf(stderr, "Unknown FEC '%s', disabling FEC\n", name);
    return 0;
}

static void fill_conn_settings(const bench_cfg_t *cfg, xqc_conn_settings_t *cs) {
    memset(cs, 0, sizeof(*cs));
    cs->pacing_on = 1;
    cs->cong_ctrl_callback = pick_cc(cfg->cc_name);
    cs->cc_params.customize_on = 1;
    cs->cc_params.init_cwnd = 32;
    cs->spurious_loss_detect_on = 1;
    cs->idle_time_out = 15000;

    xqc_fec_schemes_e sch = XQC_SLIDING_WINDOW_CODE;
    int fec_on = parse_fec_scheme(cfg->fec_name, &sch);
    if (fec_on) {
        cs->enable_encode_fec = 1;
        cs->enable_decode_fec = 1;
        if (cfg->is_server) {
            xqc_fec_schemes_e all[4] = {
                XQC_XOR_CODE, XQC_REED_SOLOMON_CODE,
                XQC_PACKET_MASK_CODE, XQC_SLIDING_WINDOW_CODE
            };
            for (int i = 0; i < 4; i++) {
                cs->fec_params.fec_encoder_schemes[i] = all[i];
                cs->fec_params.fec_decoder_schemes[i] = all[i];
            }
            cs->fec_params.fec_encoder_schemes_num = 4;
            cs->fec_params.fec_decoder_schemes_num = 4;
        } else {
            cs->fec_params.fec_encoder_schemes[0] = sch;
            cs->fec_params.fec_decoder_schemes[0] = sch;
            cs->fec_params.fec_encoder_schemes_num = 1;
            cs->fec_params.fec_decoder_schemes_num = 1;
        }
        cs->fec_params.fec_max_window_size = 8;
        cs->fec_params.fec_code_rate = 1;
        cs->fec_params.fec_max_symbol_num_per_block = 3;
        cs->fec_params.fec_mp_mode = XQC_FEC_MP_USE_STB;
    }
}

/* ---------- XQUIC Callbacks ---------- */

static void cb_set_timer(xqc_usec_t wake_after, void *user_data) {
    bench_ctx_t *ctx = (bench_ctx_t *)user_data;
    ctx->next_wake_us = now_us() + (uint64_t)wake_after;
}

static void parse_u32_field(const char *s, const char *key, uint32_t *dst) {
    const char *p = strstr(s, key);
    if (p) *dst = (uint32_t)strtoul(p + strlen(key), NULL, 10);
}

static void cb_write_log(xqc_log_level_t lvl, const void *buf, size_t count, void *user_data) {
    bench_ctx_t *ctx = (bench_ctx_t *)user_data;
    if (ctx->log_fp) {
        fwrite(buf, 1, count, ctx->log_fp);
        fputc('\n', ctx->log_fp);
    }
    /* Capture connection-close report stats without modifying XQUIC core */
    if (lvl == XQC_LOG_REPORT && count > 0) {
        char *tmp = malloc(count + 1);
        memcpy(tmp, buf, count);
        tmp[count] = '\0';
        if (strstr(tmp, "recovered_fec_num:")) {
            parse_u32_field(tmp, "snd_pkt:",           &ctx->rep_snd_pkt);
            parse_u32_field(tmp, "rtx_pkt:",           &ctx->rep_rtx_pkt);
            parse_u32_field(tmp, "send_fec_pkts:",     &ctx->rep_send_fec);
            parse_u32_field(tmp, "recovered_fec_num:", &ctx->rep_rec_fec);
            parse_u32_field(tmp, "spurious_loss:",     &ctx->rep_spurious);
            parse_u32_field(tmp, "detected_loss:",     &ctx->rep_detected_loss);
        }
        free(tmp);
    }
}

static ssize_t cb_write_socket(const unsigned char *buf, size_t size,
                               const struct sockaddr *peer_addr, socklen_t peer_addrlen,
                               void *conn_user_data) {
    bench_conn_t *bconn = (bench_conn_t *)conn_user_data;
    ssize_t res = sendto(bconn->ctx->fd, buf, size, 0, peer_addr, peer_addrlen);
    if (res < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) return XQC_SOCKET_EAGAIN;
        return XQC_SOCKET_ERROR;
    }
    return res;
}

static void cb_update_cid(xqc_connection_t *conn, const xqc_cid_t *retire_cid,
                          const xqc_cid_t *new_cid, void *user_data) {
    (void)conn; (void)retire_cid;
    bench_conn_t *bconn = (bench_conn_t *)user_data;
    if (bconn && new_cid) memcpy(&bconn->cid, new_cid, sizeof(xqc_cid_t));
}

static void cb_save_token(const unsigned char *token, unsigned token_len, void *user_data) {
    (void)token; (void)token_len; (void)user_data;
}
static void cb_save_session(const char *data, size_t data_len, void *user_data) {
    (void)data; (void)data_len; (void)user_data;
}
static void cb_save_tp(const char *data, size_t data_len, void *user_data) {
    (void)data; (void)data_len; (void)user_data;
}

/* ---------- Active Server Stream List ---------- */

static void server_add_active_stream(bench_ctx_t *ctx, bench_stream_t *bs) {
    bs->next_active = ctx->active_streams;
    ctx->active_streams = bs;
}

static void server_remove_active_stream(bench_ctx_t *ctx, bench_stream_t *bs) {
    bench_stream_t **pp = &ctx->active_streams;
    while (*pp) {
        if (*pp == bs) { *pp = bs->next_active; break; }
        pp = &(*pp)->next_active;
    }
    while (bs->q_head) {
        frame_node_t *n = bs->q_head;
        bs->q_head = n->next;
        free(n->buf);
        free(n);
    }
    bs->q_tail = NULL;
}

/* ---------- Server Sending Logic ---------- */

static void server_drive_stream(bench_stream_t *bs) {
    if (!bs->req_ready || bs->fin_sent) return;
    uint64_t now = now_us();

    if (bs->req.mode == MODE_BULK) {
        uint64_t dur_us = (uint64_t)bs->req.duration_ms * 1000ULL;
        for (;;) {
            int done_time  = (dur_us > 0 && now - bs->send_start_us >= dur_us);
            int done_bytes = (bs->req.param_bytes > 0 && bs->bytes_sent >= bs->req.param_bytes);
            if (done_time || done_bytes) {
                ssize_t r = xqc_stream_send(bs->stream, g_tx_zero, 0, 1);
                if (r >= 0) bs->fin_sent = 1;
                return;
            }
            size_t to_send = BENCH_CHUNK_SZ;
            uint8_t fin = 0;
            if (bs->req.param_bytes > 0 && bs->bytes_sent + to_send >= bs->req.param_bytes) {
                to_send = (size_t)(bs->req.param_bytes - bs->bytes_sent);
                fin = 1;
            }
            ssize_t r = xqc_stream_send(bs->stream, g_tx_zero, to_send, fin);
            if (r == -XQC_EAGAIN) return;
            if (r < 0) { bs->fin_sent = 1; return; }
            bs->bytes_sent += (uint64_t)r;
            if (fin && (size_t)r == to_send) { bs->fin_sent = 1; return; }
            now = now_us();
        }
    } else if (bs->req.mode == MODE_FCT) {
        while (bs->bytes_sent < bs->req.param_bytes) {
            size_t rem = (size_t)(bs->req.param_bytes - bs->bytes_sent);
            size_t to_send = rem < BENCH_CHUNK_SZ ? rem : BENCH_CHUNK_SZ;
            uint8_t fin = (to_send == rem) ? 1 : 0;
            ssize_t r = xqc_stream_send(bs->stream, g_tx_zero, to_send, fin);
            if (r == -XQC_EAGAIN) return;
            if (r < 0) { bs->fin_sent = 1; return; }
            bs->bytes_sent += (uint64_t)r;
            if (fin && (size_t)r == to_send) { bs->fin_sent = 1; return; }
        }
    } else if (bs->req.mode == MODE_FRAME) {
        uint64_t dur_us = (uint64_t)bs->req.duration_ms * 1000ULL;
        uint64_t interval_us = (bs->req.fps > 0) ? (1000000ULL / bs->req.fps) : 33333ULL;

        /* Enqueue any frames whose scheduled time has arrived */
        while (now - bs->send_start_us < dur_us && now >= bs->next_frame_us) {
            size_t total = sizeof(bench_frame_hdr_t) + (size_t)bs->req.param_bytes;
            frame_node_t *node = calloc(1, sizeof(*node));
            node->buf = calloc(1, total);
            node->len = total;
            bench_frame_hdr_t hdr = {
                .magic       = BENCH_FRM_MAGIC,
                .frame_id    = bs->next_frame_id++,
                .send_ts_us  = now,
                .payload_len = (uint32_t)bs->req.param_bytes,
                .flags       = 0,
            };
            memcpy(node->buf, &hdr, sizeof(hdr));
            if (bs->q_tail) { bs->q_tail->next = node; bs->q_tail = node; }
            else            { bs->q_head = bs->q_tail = node; }
            bs->next_frame_us += interval_us;
        }

        /* Drain frame queue into QUIC stream */
        while (bs->q_head) {
            frame_node_t *n = bs->q_head;
            size_t rem = n->len - n->sent;
            ssize_t r = xqc_stream_send(bs->stream, n->buf + n->sent, rem, 0);
            if (r == -XQC_EAGAIN) return;
            if (r < 0) { bs->fin_sent = 1; return; }
            n->sent += (size_t)r;
            bs->bytes_sent += (uint64_t)r;
            if (n->sent >= n->len) {
                bs->q_head = n->next;
                if (!bs->q_head) bs->q_tail = NULL;
                free(n->buf);
                free(n);
            }
        }

        if (now - bs->send_start_us >= dur_us && !bs->q_head) {
            ssize_t r = xqc_stream_send(bs->stream, g_tx_zero, 0, 1);
            if (r >= 0) bs->fin_sent = 1;
        }
    }
}

/* ---------- Client Request & Metric Logic ---------- */

static void client_start_stream(bench_conn_t *bconn) {
    bench_ctx_t *ctx = bconn->ctx;
    bench_stream_t *bs = calloc(1, sizeof(*bs));
    bs->bconn = bconn;
    bs->cli_stream_start_us = now_us();

    bs->stream = xqc_stream_create(ctx->engine, &bconn->cid, NULL, bs);
    if (!bs->stream) {
        fprintf(stderr, "xqc_stream_create failed\n");
        free(bs);
        return;
    }

    bench_req_t req;
    memset(&req, 0, sizeof(req));
    req.magic = BENCH_REQ_MAGIC;
    req.mode  = (uint32_t)ctx->cfg.mode;
    if (ctx->cfg.mode == MODE_BULK) {
        req.param_bytes = ctx->cfg.bytes_cap;
        req.duration_ms = ctx->cfg.duration_sec * 1000u;
    } else if (ctx->cfg.mode == MODE_FCT) {
        req.param_bytes = ctx->cfg.fct_size;
        bconn->fct_started++;
    } else if (ctx->cfg.mode == MODE_FRAME) {
        req.param_bytes = ctx->cfg.frame_size;
        req.duration_ms = ctx->cfg.duration_sec * 1000u;
        req.fps         = ctx->cfg.fps;
    }

    ssize_t r = xqc_stream_send(bs->stream, (unsigned char *)&req, sizeof(req), 1);
    if (r != (ssize_t)sizeof(req)) {
        fprintf(stderr, "Failed to send bench_req (r=%zd)\n", r);
    }
}

static void client_parse_frame_bytes(bench_stream_t *bs, const uint8_t *data, size_t len) {
    bench_conn_t *bconn = bs->bconn;
    size_t off = 0;
    while (off < len) {
        if (bs->payload_rem == 0) {
            size_t need = sizeof(bench_frame_hdr_t) - bs->hdr_got;
            size_t take = (len - off < need) ? (len - off) : need;
            memcpy(bs->hdr_buf + bs->hdr_got, data + off, take);
            bs->hdr_got += take;
            off += take;
            if (bs->hdr_got == sizeof(bench_frame_hdr_t)) {
                memcpy(&bs->cur_hdr, bs->hdr_buf, sizeof(bench_frame_hdr_t));
                bs->hdr_got = 0;
                if (bs->cur_hdr.magic != BENCH_FRM_MAGIC) {
                    fprintf(stderr, "Frame sync error (magic=0x%x)\n", bs->cur_hdr.magic);
                    return;
                }
                bs->payload_rem = bs->cur_hdr.payload_len;
            }
        } else {
            size_t take = (len - off < bs->payload_rem) ? (len - off) : bs->payload_rem;
            bs->payload_rem -= take;
            off += take;
            if (bs->payload_rem == 0) {
                uint64_t rts = now_us();
                double lat_ms = (rts >= bs->cur_hdr.send_ts_us)
                                    ? (double)(rts - bs->cur_hdr.send_ts_us) / 1000.0
                                    : 0.0;
                if (bconn->frame_n < BENCH_MAX_SAMPLES) {
                    bconn->frame_lat_ms[bconn->frame_n]  = lat_ms;
                    bconn->frame_send_ts[bconn->frame_n] = bs->cur_hdr.send_ts_us;
                    bconn->frame_recv_ts[bconn->frame_n] = rts;
                    bconn->frame_n++;
                }
                if (bconn->csv_fp) {
                    fprintf(bconn->csv_fp, "%u,%.3f\n", bs->cur_hdr.frame_id, lat_ms);
                }
            }
        }
    }
}

/* ---------- Stream & Connection Callbacks ---------- */

static int cb_stream_create(xqc_stream_t *stream, void *strm_user_data) {
    (void)strm_user_data;
    bench_conn_t *bconn = (bench_conn_t *)xqc_get_conn_user_data_by_stream(stream);
    if (!bconn || !bconn->ctx->cfg.is_server) return 0;

    bench_stream_t *bs = calloc(1, sizeof(*bs));
    bs->bconn  = bconn;
    bs->stream = stream;
    xqc_stream_set_user_data(stream, bs);
    server_add_active_stream(bconn->ctx, bs);
    return 0;
}

static int cb_stream_read(xqc_stream_t *stream, void *strm_user_data) {
    bench_stream_t *bs = (bench_stream_t *)strm_user_data;
    bench_conn_t *bconn = bs->bconn;
    unsigned char fin = 0;

    for (;;) {
        ssize_t n = xqc_stream_recv(stream, g_rx_tmp, sizeof(g_rx_tmp), &fin);
        if (n == -XQC_EAGAIN) break;
        if (n < 0) return 0;

        if (bconn->ctx->cfg.is_server) {
            if (!bs->req_ready && n > 0) {
                size_t need = sizeof(bench_req_t) - bs->req_got;
                size_t take = ((size_t)n < need) ? (size_t)n : need;
                memcpy(((uint8_t *)&bs->req) + bs->req_got, g_rx_tmp, take);
                bs->req_got += take;
                if (bs->req_got == sizeof(bench_req_t) && bs->req.magic == BENCH_REQ_MAGIC) {
                    bs->req_ready = 1;
                    bs->send_start_us = now_us();
                    bs->next_frame_us = bs->send_start_us;
                    server_drive_stream(bs);
                }
            }
        } else {
            if (n > 0) {
                bconn->total_rx_bytes += (uint64_t)n;
                bs->cli_rx_bytes += (uint64_t)n;
                if (bconn->ctx->cfg.mode == MODE_FRAME) {
                    client_parse_frame_bytes(bs, g_rx_tmp, (size_t)n);
                }
            }
            if (fin) {
                uint64_t t_end = now_us();
                if (bconn->ctx->cfg.mode == MODE_FCT) {
                    double fct_ms = (double)(t_end - bs->cli_stream_start_us) / 1000.0;
                    if (bconn->fct_n < BENCH_MAX_SAMPLES) {
                        bconn->fct_samples[bconn->fct_n++] = fct_ms;
                    }
                    if (bconn->csv_fp) {
                        fprintf(bconn->csv_fp, "%u,%.3f,%llu\n",
                                bconn->fct_completed, fct_ms, (unsigned long long)bs->cli_rx_bytes);
                    }
                    bconn->fct_completed++;
                    if (bconn->fct_completed < bconn->ctx->cfg.fct_count) {
                        client_start_stream(bconn);
                    } else {
                        bconn->end_us = t_end;
                        xqc_conn_close(bconn->ctx->engine, &bconn->cid);
                    }
                } else {
                    bconn->end_us = t_end;
                    xqc_conn_close(bconn->ctx->engine, &bconn->cid);
                }
                break;
            }
        }
        if (fin) break;
    }
    return 0;
}

static int cb_stream_write(xqc_stream_t *stream, void *strm_user_data) {
    (void)stream;
    bench_stream_t *bs = (bench_stream_t *)strm_user_data;
    if (bs && bs->bconn && bs->bconn->ctx->cfg.is_server) {
        server_drive_stream(bs);
    }
    return 0;
}

static int cb_stream_close(xqc_stream_t *stream, void *strm_user_data) {
    (void)stream;
    bench_stream_t *bs = (bench_stream_t *)strm_user_data;
    if (!bs) return 0;
    if (bs->bconn && bs->bconn->ctx->cfg.is_server) {
        server_remove_active_stream(bs->bconn->ctx, bs);
    }
    free(bs);
    return 0;
}

static int cb_server_accept(xqc_engine_t *engine, xqc_connection_t *conn,
                            const xqc_cid_t *cid, void *user_data) {
    (void)engine;
    bench_ctx_t *ctx = (bench_ctx_t *)user_data;
    bench_conn_t *bconn = calloc(1, sizeof(*bconn));
    bconn->ctx = ctx;
    bconn->conn = conn;
    memcpy(&bconn->cid, cid, sizeof(xqc_cid_t));
    bconn->start_us = now_us();
    xqc_conn_set_transport_user_data(conn, bconn);
    return 0;
}

static int cb_conn_create(xqc_connection_t *conn, const xqc_cid_t *cid,
                          void *conn_user_data, void *conn_proto_data) {
    (void)conn; (void)cid; (void)conn_user_data; (void)conn_proto_data;
    return 0;
}

static void cb_conn_handshake_finished(xqc_connection_t *conn, void *conn_user_data,
                                       void *conn_proto_data) {
    (void)conn; (void)conn_proto_data;
    bench_conn_t *bconn = (bench_conn_t *)conn_user_data;
    if (!bconn || bconn->ctx->cfg.is_server) return;
    bconn->start_us = now_us();
    bconn->last_sample_us = bconn->start_us;
    client_start_stream(bconn);
}

static void print_client_report(bench_conn_t *bconn) {
    bench_ctx_t *ctx = bconn->ctx;
    bench_cfg_t *cfg = &ctx->cfg;
    double elapsed_s = (bconn->end_us > bconn->start_us)
                           ? (double)(bconn->end_us - bconn->start_us) / 1e6
                           : 0.001;
    double goodput_mbps = ((double)bconn->total_rx_bytes * 8.0) / (elapsed_s * 1e6);

    double srtt_mean = mean_val(bconn->srtt_samples, bconn->srtt_n);
    double srtt_med  = percentile(bconn->srtt_samples, bconn->srtt_n, 50.0);
    double srtt_p95  = percentile(bconn->srtt_samples, bconn->srtt_n, 95.0);
    double srtt_p99  = percentile(bconn->srtt_samples, bconn->srtt_n, 99.0);

    if (cfg->mode == MODE_BULK) {
        double tp_med = percentile(bconn->tput_samples, bconn->tput_n, 50.0);
        double tp_p10 = percentile(bconn->tput_samples, bconn->tput_n, 10.0);
        double tp_p90 = percentile(bconn->tput_samples, bconn->tput_n, 90.0);
        double rough = 0.0;
        if (bconn->tput_n > 1 && goodput_mbps > 0.0) {
            double diff_sum = 0.0;
            for (size_t i = 1; i < bconn->tput_n; i++) {
                diff_sum += fabs(bconn->tput_samples[i] - bconn->tput_samples[i - 1]);
            }
            rough = (diff_sum / (double)(bconn->tput_n - 1)) / goodput_mbps;
        }
        if (cfg->json_out) {
            printf("{\"mode\":\"bulk\",\"cc\":\"%s\",\"fec\":\"%s\",\"duration_s\":%.3f,"
                   "\"rx_bytes\":%llu,\"goodput_mbps\":%.3f,\"tput_med\":%.3f,\"tput_p10\":%.3f,"
                   "\"tput_p90\":%.3f,\"roughness\":%.4f,\"srtt_mean_ms\":%.2f,\"srtt_med_ms\":%.2f,"
                   "\"srtt_p95_ms\":%.2f,\"srtt_p99_ms\":%.2f,\"fec_recovered\":%u}\n",
                   cfg->cc_name, cfg->fec_name, elapsed_s,
                   (unsigned long long)bconn->total_rx_bytes, goodput_mbps, tp_med, tp_p10, tp_p90,
                   rough, srtt_mean, srtt_med, srtt_p95, srtt_p99, ctx->rep_rec_fec);
        } else {
            printf("[BULK] cc=%s fec=%s | dur=%.2fs rx=%.2fMB | goodput=%.2f Mbps (med=%.2f p10=%.2f p90=%.2f rough=%.4f) | "
                   "srtt=%.2fms (med=%.2f p95=%.2f p99=%.2f) | fec_rec=%u\n",
                   cfg->cc_name, cfg->fec_name, elapsed_s, (double)bconn->total_rx_bytes / 1e6,
                   goodput_mbps, tp_med, tp_p10, tp_p90, rough,
                   srtt_mean, srtt_med, srtt_p95, srtt_p99, ctx->rep_rec_fec);
        }
    } else if (cfg->mode == MODE_FCT) {
        double f_mean = mean_val(bconn->fct_samples, bconn->fct_n);
        double f_med  = percentile(bconn->fct_samples, bconn->fct_n, 50.0);
        double f_p90  = percentile(bconn->fct_samples, bconn->fct_n, 90.0);
        double f_p95  = percentile(bconn->fct_samples, bconn->fct_n, 95.0);
        double f_p99  = percentile(bconn->fct_samples, bconn->fct_n, 99.0);
        double f_max  = percentile(bconn->fct_samples, bconn->fct_n, 100.0);
        if (cfg->json_out) {
            printf("{\"mode\":\"fct\",\"cc\":\"%s\",\"fec\":\"%s\",\"count\":%zu,\"size_bytes\":%llu,"
                   "\"fct_mean_ms\":%.2f,\"fct_med_ms\":%.2f,\"fct_p90_ms\":%.2f,\"fct_p95_ms\":%.2f,"
                   "\"fct_p99_ms\":%.2f,\"fct_max_ms\":%.2f,\"srtt_mean_ms\":%.2f,\"srtt_p95_ms\":%.2f,"
                   "\"fec_recovered\":%u}\n",
                   cfg->cc_name, cfg->fec_name, bconn->fct_n, (unsigned long long)cfg->fct_size,
                   f_mean, f_med, f_p90, f_p95, f_p99, f_max, srtt_mean, srtt_p95, ctx->rep_rec_fec);
        } else {
            printf("[FCT] cc=%s fec=%s | n=%zu size=%lluB | fct mean=%.2fms med=%.2fms p90=%.2fms p95=%.2fms p99=%.2fms max=%.2fms | "
                   "srtt=%.2fms (p95=%.2f) | fec_rec=%u\n",
                   cfg->cc_name, cfg->fec_name, bconn->fct_n, (unsigned long long)cfg->fct_size,
                   f_mean, f_med, f_p90, f_p95, f_p99, f_max, srtt_mean, srtt_p95, ctx->rep_rec_fec);
        }
    } else if (cfg->mode == MODE_FRAME) {
        size_t n = bconn->frame_n;
        double lat_mean = mean_val(bconn->frame_lat_ms, n);
        double lat_med  = percentile(bconn->frame_lat_ms, n, 50.0);
        double lat_p90  = percentile(bconn->frame_lat_ms, n, 90.0);
        double lat_p95  = percentile(bconn->frame_lat_ms, n, 95.0);
        double lat_p99  = percentile(bconn->frame_lat_ms, n, 99.0);
        double lat_min  = percentile(bconn->frame_lat_ms, n, 0.0);
        double lat_max  = percentile(bconn->frame_lat_ms, n, 100.0);

        /* Excess tail latency (clock-skew-free) & deadline miss rate */
        double *excess = malloc((n ? n : 1) * sizeof(double));
        size_t miss_abs = 0, miss_rel = 0;
        for (size_t i = 0; i < n; i++) {
            excess[i] = bconn->frame_lat_ms[i] - lat_min;
            if (bconn->frame_lat_ms[i] > cfg->deadline_ms) miss_abs++;
            if (excess[i] > cfg->jitter_budget_ms)         miss_rel++;
        }
        double ex_mean = mean_val(excess, n);
        double ex_p95  = percentile(excess, n, 95.0);
        double ex_p99  = percentile(excess, n, 99.0);
        free(excess);

        double miss_abs_pct = n ? (100.0 * (double)miss_abs / (double)n) : 0.0;
        double miss_rel_pct = n ? (100.0 * (double)miss_rel / (double)n) : 0.0;

        /* Receiver jitter-buffer playback stall simulation (playout_offset = min_lat + jitter_budget) */
        double stall_ms = 0.0;
        if (n > 1) {
            double playout_base = (double)bconn->frame_send_ts[0] / 1000.0 + lat_min + cfg->jitter_budget_ms;
            double shift = 0.0;
            for (size_t i = 0; i < n; i++) {
                double sched_play = playout_base + (double)(bconn->frame_send_ts[i] - bconn->frame_send_ts[0]) / 1000.0 + shift;
                double arr = (double)bconn->frame_recv_ts[i] / 1000.0;
                if (arr > sched_play) {
                    double gap = arr - sched_play;
                    stall_ms += gap;
                    shift += gap;
                }
            }
        }
        double stall_pct = (elapsed_s > 0.0) ? (100.0 * (stall_ms / 1000.0) / elapsed_s) : 0.0;

        if (cfg->json_out) {
            printf("{\"mode\":\"frame\",\"cc\":\"%s\",\"fec\":\"%s\",\"frames\":%zu,\"fps\":%u,"
                   "\"frame_size\":%u,\"goodput_mbps\":%.3f,\"lat_min_ms\":%.2f,\"lat_mean_ms\":%.2f,\"lat_med_ms\":%.2f,"
                   "\"lat_p90_ms\":%.2f,\"lat_p95_ms\":%.2f,\"lat_p99_ms\":%.2f,\"lat_max_ms\":%.2f,"
                   "\"excess_mean_ms\":%.2f,\"excess_p95_ms\":%.2f,\"excess_p99_ms\":%.2f,"
                   "\"deadline_ms\":%.1f,\"deadline_miss_pct\":%.2f,\"jitter_budget_ms\":%.1f,"
                   "\"rel_miss_pct\":%.2f,\"stall_ms\":%.1f,\"stall_pct\":%.2f,"
                   "\"srtt_mean_ms\":%.2f,\"srtt_p95_ms\":%.2f,\"fec_recovered\":%u}\n",
                   cfg->cc_name, cfg->fec_name, n, cfg->fps, cfg->frame_size, goodput_mbps,
                   lat_min, lat_mean, lat_med, lat_p90, lat_p95, lat_p99, lat_max,
                   ex_mean, ex_p95, ex_p99, cfg->deadline_ms, miss_abs_pct,
                   cfg->jitter_budget_ms, miss_rel_pct, stall_ms, stall_pct,
                   srtt_mean, srtt_p95, ctx->rep_rec_fec);
        } else {
            printf("[FRAME] cc=%s fec=%s | frames=%zu (%ufps x %uB, %.2f Mbps) | "
                   "lat min=%.2fms mean=%.2fms med=%.2fms p95=%.2fms p99=%.2fms max=%.2fms | "
                   "excess(p95=%.2fms p99=%.2fms) | miss(>%.0fms)=%.2f%% rel(>%.0fms)=%.2f%% | "
                   "stall=%.1fms (%.2f%%) | srtt=%.2fms | fec_rec=%u\n",
                   cfg->cc_name, cfg->fec_name, n, cfg->fps, cfg->frame_size, goodput_mbps,
                   lat_min, lat_mean, lat_med, lat_p95, lat_p99, lat_max, ex_p95, ex_p99,
                   cfg->deadline_ms, miss_abs_pct, cfg->jitter_budget_ms, miss_rel_pct,
                   stall_ms, stall_pct, srtt_mean, ctx->rep_rec_fec);
        }
    }
    fflush(stdout);
}

static int cb_conn_close(xqc_connection_t *conn, const xqc_cid_t *cid,
                         void *conn_user_data, void *conn_proto_data) {
    (void)cid; (void)conn_proto_data;
    bench_conn_t *bconn = (bench_conn_t *)conn_user_data;
    if (!bconn) return 0;
    bench_ctx_t *ctx = bconn->ctx;

    xqc_conn_stats_t st = xqc_conn_get_stats(ctx->engine, &bconn->cid);
    if (ctx->cfg.is_server) {
        uint32_t data_pkts = (st.send_count > st.send_fec_cnt) ? (st.send_count - st.send_fec_cnt) : 1;
        double fec_oh = 100.0 * (double)st.send_fec_cnt / (double)data_pkts;
        printf("[SERVER] cc=%s fec=%s | snd_pkt=%u rtx=%u spurious=%u | fec_tx=%u (%.2f%%) | srtt=%.2fms\n",
               ctx->cfg.cc_name, ctx->cfg.fec_name,
               st.send_count, st.lost_count, st.spurious_loss_count,
               st.send_fec_cnt, fec_oh, (double)st.srtt / 1000.0);
        fflush(stdout);
        free(bconn);
    } else {
        if (bconn->end_us == 0) bconn->end_us = now_us();
        if (bconn->csv_fp) fclose(bconn->csv_fp);
        print_client_report(bconn);
        free(bconn->tput_samples);
        free(bconn->srtt_samples);
        free(bconn->fct_samples);
        free(bconn->frame_lat_ms);
        free(bconn->frame_send_ts);
        free(bconn->frame_recv_ts);
        free(bconn);
        ctx->cli_conn = NULL;
        ctx->client_done = 1;
    }
    (void)conn;
    return 0;
}

/* ---------- Socket & Main Event Loop ---------- */

static int make_udp_socket(int is_server, int port) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) { perror("socket"); return -1; }
    int flags = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    int buf_sz = 4 * 1024 * 1024;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buf_sz, sizeof(buf_sz));
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &buf_sz, sizeof(buf_sz));

    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = INADDR_ANY;
    sin.sin_port = is_server ? htons((uint16_t)port) : 0;
    if (bind(fd, (struct sockaddr *)&sin, sizeof(sin)) < 0) {
        perror("bind");
        close(fd);
        return -1;
    }
    return fd;
}

static void client_periodic_sample(bench_conn_t *bconn, uint64_t now) {
    if (!bconn || bconn->start_us == 0) return;
    if (now - bconn->last_sample_us < 200000ULL) return; /* 200 ms */

    double dt_s = (double)(now - bconn->last_sample_us) / 1e6;
    double mbps = ((double)(bconn->total_rx_bytes - bconn->last_sample_bytes) * 8.0) / (dt_s * 1e6);
    xqc_conn_stats_t st = xqc_conn_get_stats(bconn->ctx->engine, &bconn->cid);
    double srtt_ms = (double)st.srtt / 1000.0;

    if (bconn->tput_n < BENCH_MAX_SAMPLES) bconn->tput_samples[bconn->tput_n++] = mbps;
    if (srtt_ms > 0.0 && srtt_ms < 2000.0 && bconn->srtt_n < BENCH_MAX_SAMPLES) {
        bconn->srtt_samples[bconn->srtt_n++] = srtt_ms;
    }
    if (bconn->csv_fp && bconn->ctx->cfg.mode == MODE_BULK) {
        fprintf(bconn->csv_fp, "%.3f,%.3f,%.2f\n",
                (double)(now - bconn->start_us) / 1e6, mbps, srtt_ms);
    }
    bconn->last_sample_us = now;
    bconn->last_sample_bytes = bconn->total_rx_bytes;
}

static void usage(const char *prog) {
    fprintf(stderr,
        "Usage:\n"
        "  %s server -p <port> [--cert server.crt] [--key server.key] [--cc life] [--fec sw] [--log file]\n"
        "  %s client -a <ip> -p <port> --mode bulk|fct|frame [options]\n"
        "Options:\n"
        "  --cc <life|bbr|bbr2|cubic|reno|copa>   Congestion control (default: life)\n"
        "  --fec <none|sw|xor|rs|pm>              FEC scheme (default: none)\n"
        "  --mode <bulk|fct|frame>                Benchmark workload (default: bulk)\n"
        "  --duration <sec>                       Duration for bulk/frame (default: 10)\n"
        "  --bytes <N>                            Optional byte cap for bulk (default: 0)\n"
        "  --size <bytes>                         Chunk size for fct (default: 65536)\n"
        "  --count <N>                            Stream count for fct (default: 20)\n"
        "  --fps <N>                              Frame rate for frame mode (default: 30)\n"
        "  --frame-size <bytes>                   Frame payload bytes (default: 25000)\n"
        "  --deadline <ms>                        Absolute frame deadline (default: 100)\n"
        "  --jitter-budget <ms>                   Relative excess budget (default: 35)\n"
        "  --json                                 Output summary as single-line JSON\n"
        "  --csv <path>                           Write per-interval / per-stream / per-frame CSV\n"
        "  --log <path>                           Write XQUIC engine logs to file\n",
        prog, prog);
}

int main(int argc, char **argv) {
    if (argc < 2) { usage(argv[0]); return 1; }

    bench_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    strcpy(ctx.cfg.addr, "127.0.0.1");
    ctx.cfg.port = 8443;
    strcpy(ctx.cfg.cert_path, "server.crt");
    strcpy(ctx.cfg.key_path,  "server.key");
    strcpy(ctx.cfg.cc_name,   "life");
    strcpy(ctx.cfg.fec_name,  "none");
    ctx.cfg.mode             = MODE_BULK;
    ctx.cfg.duration_sec     = 10;
    ctx.cfg.fct_size         = 65536;
    ctx.cfg.fct_count        = 20;
    ctx.cfg.fps              = 30;
    ctx.cfg.frame_size       = 25000;
    ctx.cfg.deadline_ms      = 100.0;
    ctx.cfg.jitter_budget_ms = 35.0;

    if (strcmp(argv[1], "server") == 0)      ctx.cfg.is_server = 1;
    else if (strcmp(argv[1], "client") == 0) ctx.cfg.is_server = 0;
    else { usage(argv[0]); return 1; }

    static struct option long_opts[] = {
        {"addr",          required_argument, 0, 'a'},
        {"port",          required_argument, 0, 'p'},
        {"cert",          required_argument, 0, 1001},
        {"key",           required_argument, 0, 1002},
        {"cc",            required_argument, 0, 1003},
        {"fec",           required_argument, 0, 1004},
        {"mode",          required_argument, 0, 1005},
        {"duration",      required_argument, 0, 1006},
        {"bytes",         required_argument, 0, 1007},
        {"size",          required_argument, 0, 1008},
        {"count",         required_argument, 0, 1009},
        {"fps",           required_argument, 0, 1010},
        {"frame-size",    required_argument, 0, 1011},
        {"deadline",      required_argument, 0, 1012},
        {"jitter-budget", required_argument, 0, 1013},
        {"json",          no_argument,       0, 1014},
        {"csv",           required_argument, 0, 1015},
        {"log",           required_argument, 0, 1016},
        {0, 0, 0, 0}
    };

    int opt;
    optind = 2;
    while ((opt = getopt_long(argc, argv, "a:p:", long_opts, NULL)) != -1) {
        switch (opt) {
            case 'a': strncpy(ctx.cfg.addr, optarg, sizeof(ctx.cfg.addr) - 1); break;
            case 'p': ctx.cfg.port = atoi(optarg); break;
            case 1001: strncpy(ctx.cfg.cert_path, optarg, sizeof(ctx.cfg.cert_path) - 1); break;
            case 1002: strncpy(ctx.cfg.key_path,  optarg, sizeof(ctx.cfg.key_path) - 1); break;
            case 1003: strncpy(ctx.cfg.cc_name,   optarg, sizeof(ctx.cfg.cc_name) - 1); break;
            case 1004: strncpy(ctx.cfg.fec_name,  optarg, sizeof(ctx.cfg.fec_name) - 1); break;
            case 1005:
                if (strcmp(optarg, "bulk") == 0)       ctx.cfg.mode = MODE_BULK;
                else if (strcmp(optarg, "fct") == 0)   ctx.cfg.mode = MODE_FCT;
                else if (strcmp(optarg, "frame") == 0) ctx.cfg.mode = MODE_FRAME;
                else { fprintf(stderr, "Invalid --mode %s\n", optarg); return 1; }
                break;
            case 1006: ctx.cfg.duration_sec     = (uint32_t)atoi(optarg); break;
            case 1007: ctx.cfg.bytes_cap        = strtoull(optarg, NULL, 10); break;
            case 1008: ctx.cfg.fct_size         = strtoull(optarg, NULL, 10); break;
            case 1009: ctx.cfg.fct_count        = (uint32_t)atoi(optarg); break;
            case 1010: ctx.cfg.fps              = (uint32_t)atoi(optarg); break;
            case 1011: ctx.cfg.frame_size       = (uint32_t)atoi(optarg); break;
            case 1012: ctx.cfg.deadline_ms      = atof(optarg); break;
            case 1013: ctx.cfg.jitter_budget_ms = atof(optarg); break;
            case 1014: ctx.cfg.json_out         = 1; break;
            case 1015: strncpy(ctx.cfg.csv_path, optarg, sizeof(ctx.cfg.csv_path) - 1); break;
            case 1016: strncpy(ctx.cfg.log_path, optarg, sizeof(ctx.cfg.log_path) - 1); break;
            default: usage(argv[0]); return 1;
        }
    }

    signal(SIGINT, on_sigint);
    signal(SIGTERM, on_sigint);
    signal(SIGPIPE, SIG_IGN);

    if (ctx.cfg.log_path[0]) {
        ctx.log_fp = fopen(ctx.cfg.log_path, "w");
    }

    ctx.fd = make_udp_socket(ctx.cfg.is_server, ctx.cfg.port);
    if (ctx.fd < 0) return 1;

    xqc_config_t ecfg;
    if (xqc_engine_get_default_config(&ecfg, ctx.cfg.is_server ? XQC_ENGINE_SERVER : XQC_ENGINE_CLIENT) < 0) {
        fprintf(stderr, "xqc_engine_get_default_config failed\n");
        return 1;
    }
    ecfg.cfg_log_level = ctx.log_fp ? XQC_LOG_INFO : XQC_LOG_REPORT;

    xqc_engine_ssl_config_t ssl_cfg;
    memset(&ssl_cfg, 0, sizeof(ssl_cfg));
    ssl_cfg.ciphers = XQC_TLS_CIPHERS;
    ssl_cfg.groups  = XQC_TLS_GROUPS;
    if (ctx.cfg.is_server) {
        ssl_cfg.private_key_file = ctx.cfg.key_path;
        ssl_cfg.cert_file        = ctx.cfg.cert_path;
    }

    xqc_engine_callback_t ecbs;
    memset(&ecbs, 0, sizeof(ecbs));
    ecbs.set_event_timer                  = cb_set_timer;
    ecbs.log_callbacks.xqc_log_write_err  = cb_write_log;
    ecbs.log_callbacks.xqc_log_write_stat = cb_write_log;

    xqc_transport_callbacks_t tcbs;
    memset(&tcbs, 0, sizeof(tcbs));
    tcbs.write_socket           = cb_write_socket;
    tcbs.conn_update_cid_notify = cb_update_cid;
    tcbs.save_token             = cb_save_token;
    tcbs.save_session_cb        = cb_save_session;
    tcbs.save_tp_cb             = cb_save_tp;
    if (ctx.cfg.is_server) {
        tcbs.server_accept = cb_server_accept;
    }

    ctx.engine = xqc_engine_create(ctx.cfg.is_server ? XQC_ENGINE_SERVER : XQC_ENGINE_CLIENT,
                                   &ecfg, &ssl_cfg, &ecbs, &tcbs, &ctx);
    if (!ctx.engine) {
        fprintf(stderr, "xqc_engine_create failed (check --cert / --key on server)\n");
        return 1;
    }

    xqc_app_proto_callbacks_t ap_cbs;
    memset(&ap_cbs, 0, sizeof(ap_cbs));
    ap_cbs.conn_cbs.conn_create_notify      = cb_conn_create;
    ap_cbs.conn_cbs.conn_close_notify       = cb_conn_close;
    ap_cbs.conn_cbs.conn_handshake_finished = cb_conn_handshake_finished;
    ap_cbs.stream_cbs.stream_create_notify  = cb_stream_create;
    ap_cbs.stream_cbs.stream_read_notify    = cb_stream_read;
    ap_cbs.stream_cbs.stream_write_notify   = cb_stream_write;
    ap_cbs.stream_cbs.stream_close_notify   = cb_stream_close;

    if (xqc_engine_register_alpn(ctx.engine, BENCH_ALPN, strlen(BENCH_ALPN), &ap_cbs, NULL) != XQC_OK) {
        fprintf(stderr, "xqc_engine_register_alpn failed\n");
        return 1;
    }

    xqc_conn_settings_t cs;
    fill_conn_settings(&ctx.cfg, &cs);

    if (ctx.cfg.is_server) {
        xqc_server_set_conn_settings(ctx.engine, &cs);
    } else {
        bench_conn_t *bconn = calloc(1, sizeof(*bconn));
        bconn->ctx = &ctx;
        bconn->tput_samples  = calloc(BENCH_MAX_SAMPLES, sizeof(double));
        bconn->srtt_samples  = calloc(BENCH_MAX_SAMPLES, sizeof(double));
        bconn->fct_samples   = calloc(BENCH_MAX_SAMPLES, sizeof(double));
        bconn->frame_lat_ms  = calloc(BENCH_MAX_SAMPLES, sizeof(double));
        bconn->frame_send_ts = calloc(BENCH_MAX_SAMPLES, sizeof(uint64_t));
        bconn->frame_recv_ts = calloc(BENCH_MAX_SAMPLES, sizeof(uint64_t));
        if (ctx.cfg.csv_path[0]) {
            bconn->csv_fp = fopen(ctx.cfg.csv_path, "w");
            if (bconn->csv_fp) {
                if (ctx.cfg.mode == MODE_BULK)       fprintf(bconn->csv_fp, "time_s,goodput_mbps,srtt_ms\n");
                else if (ctx.cfg.mode == MODE_FCT)   fprintf(bconn->csv_fp, "stream_idx,fct_ms,bytes\n");
                else if (ctx.cfg.mode == MODE_FRAME) fprintf(bconn->csv_fp, "frame_id,latency_ms\n");
            }
        }

        bconn->peer_addr.sin_family = AF_INET;
        bconn->peer_addr.sin_port   = htons((uint16_t)ctx.cfg.port);
        inet_pton(AF_INET, ctx.cfg.addr, &bconn->peer_addr.sin_addr);
        bconn->peer_len = sizeof(bconn->peer_addr);

        xqc_conn_ssl_config_t c_ssl;
        memset(&c_ssl, 0, sizeof(c_ssl));
        c_ssl.cert_verify_flag = 0;

        const xqc_cid_t *cid = xqc_connect(ctx.engine, &cs, NULL, 0,
                                           "localhost", 0, &c_ssl,
                                           (struct sockaddr *)&bconn->peer_addr, bconn->peer_len,
                                           BENCH_ALPN, bconn);
        if (!cid) {
            fprintf(stderr, "xqc_connect failed\n");
            return 1;
        }
        memcpy(&bconn->cid, cid, sizeof(xqc_cid_t));
        ctx.cli_conn = bconn;
    }

    struct sockaddr_in local_addr;
    socklen_t local_len = sizeof(local_addr);
    getsockname(ctx.fd, (struct sockaddr *)&local_addr, &local_len);

    uint8_t pkt_buf[65536];
    while (!g_stop && !ctx.client_done) {
        uint64_t now = now_us();

        if (ctx.cfg.is_server) {
            for (bench_stream_t *bs = ctx.active_streams; bs; bs = bs->next_active) {
                server_drive_stream(bs);
            }
        } else if (ctx.cli_conn) {
            client_periodic_sample(ctx.cli_conn, now);
        }

        xqc_engine_main_logic(ctx.engine);
        now = now_us();

        int timeout_ms = 5;
        if (ctx.next_wake_us > now) {
            uint64_t diff_ms = (ctx.next_wake_us - now) / 1000ULL;
            if (diff_ms < (uint64_t)timeout_ms) timeout_ms = (int)diff_ms;
        } else if (ctx.next_wake_us > 0) {
            timeout_ms = 0;
        }
        if (ctx.cfg.is_server && ctx.active_streams && timeout_ms > 2) {
            timeout_ms = 2;
        }

        struct pollfd pfd = { .fd = ctx.fd, .events = POLLIN };
        int pr = poll(&pfd, 1, timeout_ms);
        if (pr > 0 && (pfd.revents & POLLIN)) {
            int batch = 0;
            for (; batch < 128; batch++) {
                struct sockaddr_in peer;
                socklen_t plen = sizeof(peer);
                ssize_t n = recvfrom(ctx.fd, pkt_buf, sizeof(pkt_buf), 0,
                                     (struct sockaddr *)&peer, &plen);
                if (n <= 0) break;
                xqc_engine_packet_process(ctx.engine, pkt_buf, (size_t)n,
                                          (struct sockaddr *)&local_addr, local_len,
                                          (struct sockaddr *)&peer, plen,
                                          xqc_wall_us(), &ctx);
            }
            if (batch > 0) xqc_engine_finish_recv(ctx.engine);
        }
    }

    xqc_engine_destroy(ctx.engine);
    close(ctx.fd);
    if (ctx.log_fp) fclose(ctx.log_fp);
    return 0;
}
