/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#define _GNU_SOURCE
#include "src/http3/xqc_h3_request.h"
#include "src/http3/xqc_h3_ctx.h"
#include "src/transport/xqc_conn.h"
#include "src/transport/xqc_engine.h"
#include <xquic/xquic_typedef.h>
#include <xquic/xqc_http3.h>
#include <xquic/xqc_http3.h>
#include <ctype.h>

#ifndef XQC_SYS_WINDOWS
#include <unistd.h>
#include <sys/wait.h>
#else
#include "../tests/getopt.h"
#pragma comment(lib,"ws2_32.lib")
#pragma comment(lib,"event.lib")
#pragma comment(lib, "Iphlpapi.lib")
#pragma comment(lib, "Bcrypt.lib")
#endif

#include "aqclib_api.h"

/**
 * ============================================================================
 * the network config definition section
 * network config is those arguments about socket connection
 * all configuration on network should be put under this section
 * ============================================================================
 */
#define DEFAULT_IP   "127.0.0.1"
#define DEFAULT_LoopIP "2.2.2.2"
#define DEFAULT_PORT 8443

/**
 * ============================================================================
 * the environment config definition section
 * environment config is those arguments about IO inputs and outputs
 * all configuration on environment should be put under this section
 * ============================================================================
 */
//#define SOURCE_DIR  "stmp/"
#define PRIV_KEY_PATH "server.key"
#define CERT_PEM_PATH "server.crt"
#define XQC_FIRST_OCTET 1

#define REQ_BUF_SIZE        2048
#define REQ_H3_BODY_SIZE    1024 * 1024

// 创建全局变量并初始化
globalLogConfig g_svr_log_cfg = {
    .lock = PTHREAD_MUTEX_INITIALIZER,
    .max_logs = 6,//日志个数
    .max_log_size = 256 * 1024, // 256KB
    .logs_per_process = 2,
    .log_dir = "/logs/rdtrans",
    .log_prefix = "s"
};
extern void qc_cleanup_old_logs(globalLogConfig *g_log_config);
/* the global unique server context */
int qc_svr_send_res_data(xqc_api_svr_user_stream_t *user_stream, xqc_api_alpn_type_t type);
ssize_t qc_svr_socket_write(const unsigned char *buf, size_t size, const struct sockaddr *peer_addr,
                            socklen_t peer_addrlen, int fd);
ssize_t qc_svr_socket_write_ex(uint64_t path_id, const unsigned char *buf, size_t size, 
                               const struct sockaddr *peer_addr,socklen_t peer_addrlen, void *conn_user_data);
ssize_t xqc_api_svr_request_send_body(xqc_api_svr_user_stream_t *user_stream, char *data, ssize_t len,
                                   int fin);
int
xqc_api_svr_handle_h3_request(xqc_api_svr_user_stream_t *user_stream,
    xqc_http_headers_t *req_hdrs);

/******************************************************************************
 *                   start of engine callback functions                       *
 ******************************************************************************/
void
xqc_api_svr_set_event_timer(xqc_usec_t wake_after, void *eng_user_data)
{
    xqc_api_svr_ctx_t *ctx = (xqc_api_svr_ctx_t *)eng_user_data;

    struct timeval tv;
    tv.tv_sec = wake_after / 1000000;
    tv.tv_usec = wake_after % 1000000;
    event_add(ctx->ev_engine, &tv);
}


int
xqc_api_svr_accept(xqc_engine_t *engine, xqc_connection_t *conn, const xqc_cid_t *cid,
    void *eng_user_data)
{
    DEBUG;
    xqc_api_svr_user_conn_t *user_conn = calloc(1, sizeof(*user_conn));
    //user_conn_t *user_conn = calloc(1, sizeof(*user_conn));
    xqc_conn_set_transport_user_data(conn, user_conn);/*conn->user_data = from ctx to user_conn*/
    user_conn->ctx = (xqc_api_svr_ctx_t *)eng_user_data;
    user_conn->quic_conn = conn;
    user_conn->ctx->al_accepted = 1;
    user_conn->al_accepted = 1;
    xqc_int_t ret = xqc_conn_get_peer_addr(conn, (struct sockaddr *)&user_conn->peer_addr,
                                           sizeof(user_conn->peer_addr), &user_conn->peer_addrlen);
                                           
    if (ret != XQC_OK) {
        if (engine)
        xqc_log(engine->log, XQC_LOG_ERROR,"|-- server_accept failed user_conn: %p, %d", user_conn, get_sys_errno());
        return -1;
    }
    //xqc_log(engine->log, XQC_LOG_ERROR,"|-- server_accept user_conn: %p", user_conn);
    memcpy(&user_conn->cid, cid, sizeof(*cid));
    if (engine->config->sendmmsg_on) {
        int ret = connect(user_conn->ctx->fd, (struct sockaddr *)&user_conn->peer_addr, user_conn->peer_addrlen);
        if (ret != 0) {
            if (engine)
            xqc_log(engine->log, XQC_LOG_ERROR,"|connect error, errno: %d", get_sys_errno());
            return ret;
        }
    }

    return 0;
}

void
xqc_api_svr_refuse(xqc_engine_t *engine, xqc_connection_t *conn,
    const xqc_cid_t *cid, void *user_data)
{
    xqc_api_svr_user_conn_t *user_conn = (xqc_api_svr_user_conn_t *)user_data;
    // xqc_log(engine->log, XQC_LOG_ERROR,"|-- server_refuse user_conn: %p", user_conn);

    free(user_conn);
    user_conn = NULL;
}

void
xqc_api_svr_conn_update_cid_notify(xqc_connection_t *conn, const xqc_cid_t *retire_cid, const xqc_cid_t *new_cid, void *user_data)
{
    DEBUG;
    xqc_api_svr_user_conn_t *user_conn = (xqc_api_svr_user_conn_t *) user_data;//user_conn_t
    memcpy(&user_conn->cid, new_cid, sizeof(*new_cid));
    if (conn) {
        xqc_log(conn->log, XQC_LOG_DEBUG,"|==>RETIRE SCID:%s SCID:%s DCID:%s",
                xqc_scid_str(user_conn->ctx->engine, retire_cid),
                xqc_scid_str(user_conn->ctx->engine, new_cid),
                xqc_dcid_str_by_scid(user_conn->ctx->engine, new_cid));
    }
}

static uint64_t last_snd_ts;
ssize_t
xqc_server_write_socket(const unsigned char *buf, size_t size,
    const struct sockaddr *peer_addr,
    socklen_t peer_addrlen, void *user_data)
{   
    xqc_api_svr_ctx_t *ctx = (xqc_api_svr_ctx_t*)(user_data);
    xqc_api_svr_user_conn_t *user_conn = NULL;
    if (ctx->reset_flag == 1) {
        ctx->reset_flag == 0;
    } else if (ctx->al_accepted == 1){
        user_conn = (xqc_api_svr_user_conn_t*)(user_data);
        ctx = user_conn->ctx;
    }
    //user_data may be empty when "reset" is sent
    ssize_t res;
    static ssize_t last_snd_sum = 0;
    static ssize_t snd_sum = 0;
    int fd = ctx->current_fd;

    /* COPY to run corruption test cases */
    unsigned char send_buf[XQC_PACKET_TMP_BUF_LEN];
    size_t send_buf_size = 0;

    if (size > XQC_PACKET_TMP_BUF_LEN) {
        if (ctx->engine)
        xqc_log(ctx->engine->log, XQC_LOG_ERROR,"|xqc_server_write_socket err: size=%zu is too long", size);
        return XQC_SOCKET_ERROR;
    }
    send_buf_size = size;
    memcpy(send_buf, buf, send_buf_size);
    do {
        set_sys_errno(0);
        res = sendto(fd, send_buf, send_buf_size, 0, peer_addr, peer_addrlen);
        // xqc_log(ctx->engine->log, XQC_LOG_ERROR,"|xqc_server_send write %zd, %s", res, strerror(get_sys_errno()));
        if (res < 0) {
            if (ctx->engine)
            xqc_log(ctx->engine->log, XQC_LOG_ERROR, "|xqc_server_write_socket err %zd %s|", res, strerror(get_sys_errno()));
            if (get_sys_errno() == EAGAIN) {
                res = XQC_SOCKET_EAGAIN;
            }
        } else {
            snd_sum += res;
        }
    } while ((res < 0) && (EINTR== get_sys_errno()));

    // if ((xqc_now() - last_snd_ts) > 200000) {
    //     // mpshell
    //     xqc_log(ctx->engine->log, XQC_LOG_ERROR,"|sending rate: %.3f Kbps", (snd_sum - last_snd_sum) * 8.0 * 1000 / (xqc_now() - last_snd_ts));
    //     last_snd_ts = xqc_now();
    //     last_snd_sum = snd_sum;
    // }

    return res;
}

ssize_t
xqc_server_write_socket_ex(uint64_t path_id,
    const unsigned char *buf, size_t size,
    const struct sockaddr *peer_addr, socklen_t peer_addrlen, void *user_data)
{
    return xqc_server_write_socket(buf, size, peer_addr, peer_addrlen, user_data);
}

ssize_t
xqc_api_svr_stateless_reset(const unsigned char *buf, size_t size,
    const struct sockaddr *peer_addr, socklen_t peer_addrlen,
    const struct sockaddr *local_addr, socklen_t local_addrlen, void *user_data)
{
    xqc_api_svr_ctx_t *ctx = (xqc_api_svr_ctx_t*)(user_data);
    ctx->reset_flag = 1;
    return xqc_server_write_socket(buf, size, peer_addr, peer_addrlen, user_data);//user_data = xqc_conn_get_user_data(conn) is ctx for server ep/xqc_api_cli_user_conn_t for client ep
    /*
    return xqc_server_write_socket(buf, size, peer_addr, peer_addrlen, user_data); 
    无状态重置回调函数，当处理与 QUIC 连接无关的 UDP 数据包时会触发该回调函数。
    该回调函数是可选的，如果不设置，将忽略导致无状态重置事件的数据包。
    return qc_svr_socket_write(buf, size, peer_addr, peer_addrlen, user_data, fd);
    */
   //return 0;
}

void
xqc_api_svr_conn_peer_addr_changed_notify(xqc_connection_t *conn, void *conn_user_data)
{
    if (conn)
    xqc_log(conn->log, XQC_LOG_DEBUG,"|xqc_server_conn_peer_addr_changed_notify");
}

void
xqc_api_svr_path_peer_addr_changed_notify(xqc_connection_t *conn, uint64_t path_id, void *conn_user_data)
{
    if (conn)
    xqc_log(conn->log, XQC_LOG_DEBUG,"|xqc_server_path_peer_addr_changed_notify");
}

void
xqc_api_svr_path_removed_notify(const xqc_cid_t *scid, uint64_t path_id,
    void *conn_user_data)
{
    xqc_api_svr_user_conn_t *user_conn = (xqc_api_svr_user_conn_t *) conn_user_data;
    if (!user_conn) return;
//engine->default_conn_settings.enable_multipath
    if(!user_conn->quic_conn->conn_settings.enable_multipath) {
        return;
    }
    if (user_conn->quic_conn)
    xqc_log(user_conn->quic_conn->log, XQC_LOG_DEBUG,"|***** path removed. path_id: %" PRIu64 "", path_id);
}


/**
 * start of server keylog functions
 */
int
xqc_api_svr_open_log_file(xqc_api_svr_ctx_t *ctx)
{
    ctx->log_fd = open(ctx->args->env_cfg.log_path, (O_WRONLY | O_APPEND | O_CREAT), 0644);
    if (ctx->log_fd <= 0) {
        return -1;
    }
    qc_cleanup_old_logs(&g_svr_log_cfg);
    return 0;
}

int
xqc_api_svr_close_log_file(xqc_api_svr_ctx_t *ctx)
{
    if (ctx->log_fd <= 0) {
        return -1;
    }
    pthread_mutex_lock(&g_svr_log_cfg.lock);
    close(ctx->log_fd);
    qc_cleanup_old_logs(&g_svr_log_cfg);
    pthread_mutex_unlock(&g_svr_log_cfg.lock);
    return 0;
}

void
xqc_api_svr_write_log_file(xqc_log_level_t lvl, const void *buf, size_t size, void *eng_user_data)
{
    xqc_api_svr_ctx_t *ctx = (xqc_api_svr_ctx_t*)eng_user_data;
    if (ctx->log_fd <= 0) {
        return;
    }
    pthread_mutex_lock(&g_svr_log_cfg.lock);
    int write_len = write(ctx->log_fd, buf, size);
    if (write_len < 0) {
        if (ctx->engine)
        xqc_log(ctx->engine->log, XQC_LOG_ERROR,"|write log failed, errno: %d", get_sys_errno());
        pthread_mutex_unlock(&g_svr_log_cfg.lock);
        return;
    }
    ctx->args->env_cfg.log_size += write_len;
    write_len = write(ctx->log_fd, line_break, 1);
    if (write_len < 0) {
        if (ctx->engine)
        xqc_log(ctx->engine->log, XQC_LOG_ERROR,"|write log failed, errno: %d", get_sys_errno());
    } else {
        ctx->args->env_cfg.log_size += write_len;
    }
    if (ctx->args->env_cfg.log_size >= g_svr_log_cfg.max_log_size) {
        xqc_api_svr_close_log_file(ctx);
        ctx->args->env_cfg.cur_log_index = (ctx->args->env_cfg.cur_log_index+1)%g_svr_log_cfg.logs_per_process;
        xqc_api_svr_open_log_file(ctx);
        ctx->args->env_cfg.log_size = 0;
    }
    pthread_mutex_unlock(&g_svr_log_cfg.lock);
    return;
}

void
xqc_api_svr_write_qlog_file(qlog_event_importance_t imp, const void *buf, size_t size, void *eng_user_data)
{
    xqc_api_svr_ctx_t *ctx = (xqc_api_svr_ctx_t*)eng_user_data;
    if (ctx->log_fd <= 0) {
        return;
    }
    pthread_mutex_lock(&g_svr_log_cfg.lock);
    int write_len = write(ctx->log_fd, buf, size);
    if (write_len < 0) {
        if (ctx->engine)
        xqc_log(ctx->engine->log, XQC_LOG_ERROR,"|write qlog failed, errno: %d", get_sys_errno());
        pthread_mutex_unlock(&g_svr_log_cfg.lock);
        return;
    }
    ctx->args->env_cfg.log_size += write_len;
    write_len = write(ctx->log_fd, line_break, 1);
    if (write_len < 0) {
        if (ctx->engine)
        xqc_log(ctx->engine->log, XQC_LOG_ERROR,"|write qlog failed, errno: %d", get_sys_errno());
    } else {
        ctx->args->env_cfg.log_size += write_len;
    }
    if (ctx->args->env_cfg.log_size >=  g_svr_log_cfg.max_log_size) {
        xqc_api_svr_close_log_file(ctx);
        ctx->args->env_cfg.cur_log_index = (ctx->args->env_cfg.cur_log_index+1)%g_svr_log_cfg.logs_per_process;
        xqc_api_svr_open_log_file(ctx);
        ctx->args->env_cfg.log_size = 0;
    }
    pthread_mutex_unlock(&g_svr_log_cfg.lock);
    return;
}

/**
 * start of server keylog functions
 */
int
xqc_api_svr_open_keylog_file(xqc_api_svr_ctx_t *ctx)
{
    ctx->keylog_fd = open(ctx->args->env_cfg.key_out_path, (O_WRONLY | O_APPEND | O_CREAT), 0644);
    if (ctx->keylog_fd <= 0) {
        if (ctx->engine)
        xqc_log(ctx->engine->log, XQC_LOG_ERROR,"|open %s %d failed!", ctx->args->env_cfg.key_out_path, ctx->keylog_fd);
        return -1;
    }
    qc_cleanup_old_logs(&g_svr_log_cfg);
    return 0;
}

int
xqc_api_svr_close_keylog_file(xqc_api_svr_ctx_t *ctx)
{
    if (ctx->keylog_fd <= 0) {
        return -1;
    }
    pthread_mutex_lock(&g_svr_log_cfg.lock);
    close(ctx->keylog_fd);
    ctx->keylog_fd = 0;
    qc_cleanup_old_logs(&g_svr_log_cfg);
    pthread_mutex_unlock(&g_svr_log_cfg.lock);
    return 0;
}

void
xqc_api_svr_keylog_cb(const xqc_cid_t *scid, const char *line, void *eng_user_data)
{
    xqc_api_svr_ctx_t *ctx = (xqc_api_svr_ctx_t*)eng_user_data;
    if (ctx->keylog_fd <= 0) {
        if (ctx->engine)
        xqc_log(ctx->engine->log, XQC_LOG_ERROR,"|write keys error!");
        return;
    }
    pthread_mutex_lock(&g_svr_log_cfg.lock);
    int write_len = write(ctx->keylog_fd, line, strlen(line));
    if (write_len < 0) {
        if (ctx->engine)
        xqc_log(ctx->engine->log, XQC_LOG_ERROR,"|write keys failed, errno: %d", get_sys_errno());
        pthread_mutex_unlock(&g_svr_log_cfg.lock);
        return;
    }
    ctx->args->env_cfg.key_log_size += write_len;
    write_len = write(ctx->keylog_fd, line_break, 1);
    if (write_len < 0) {
        if (ctx->engine)
        xqc_log(ctx->engine->log, XQC_LOG_ERROR,"|write keys failed, errno: %d", get_sys_errno());
    } else {
        ctx->args->env_cfg.key_log_size += write_len;
    }
    if (ctx->args->env_cfg.key_log_size >= g_svr_log_cfg.max_log_size) {
        xqc_api_svr_close_keylog_file(ctx);
        ctx->args->env_cfg.cur_key_log_index = (ctx->args->env_cfg.cur_key_log_index+1)%g_svr_log_cfg.logs_per_process;
        xqc_api_svr_open_keylog_file(ctx);
        ctx->args->env_cfg.key_log_size = 0;
    }
    pthread_mutex_unlock(&g_svr_log_cfg.lock);
    return;
}

/******************************************************************************
 *                   start of common callback functions                       *
 ******************************************************************************/
void
xqc_api_svr_tls_key_cb(char *key, void *conn_user_data)
{
    xqc_api_svr_user_conn_t *user_conn = (xqc_api_svr_user_conn_t*)conn_user_data;
    /*if (user_conn->ctx->args->env_cfg.key_output_flag
        && strlen(user_conn->ctx->args->env_cfg.key_out_path))*/
    if (strlen(user_conn->ctx->args->env_cfg.key_out_path))
    {
        FILE* pkey = fopen(user_conn->ctx->args->env_cfg.key_out_path, "a+");
        if (NULL == pkey) {
            return;
        }
        pthread_mutex_lock(&g_svr_log_cfg.lock);
        fprintf(pkey, key);
        fclose(pkey);
        qc_cleanup_old_logs(&g_svr_log_cfg);
        pthread_mutex_unlock(&g_svr_log_cfg.lock);
    }
}

#if 0
void
xqc_api_svr_conn_update_cid_notify(xqc_connection_t *conn, const xqc_cid_t *retire_cid,
    const xqc_cid_t *new_cid, void *user_data)
{
    // xqc_api_svr_user_conn_t *user_conn = (xqc_api_svr_user_conn_t *)user_data;
    // memcpy(&user_conn->cid, new_cid, sizeof(*new_cid));
}
#endif 
/******************************************************************************
 *                              common functions                              *
 ******************************************************************************/

void
xqc_api_svr_close_user_stream_resource(xqc_api_svr_user_stream_t * user_stream)
{
    if (user_stream->res.buf) {
        free(user_stream->res.buf);
        user_stream->res.buf = NULL;
    }

    if (user_stream->res.fp) {
        fclose(user_stream->res.fp);
        user_stream->res.fp = NULL;
    }
    if (user_stream->recv_buf) {
        free(user_stream->recv_buf);
        user_stream->recv_buf = NULL;
    }
    //event_free(user_stream->ev_timeout);
}

/******************************************************************************
 *                       start of hq callback functions                       *
 ******************************************************************************/

int
xqc_api_svr_hq_conn_create_notify(xqc_hq_conn_t *hqc, const xqc_cid_t *cid, void *conn_user_data)
{
    DEBUG;
    xqc_api_svr_user_conn_t *user_conn = (xqc_api_svr_user_conn_t *)conn_user_data;//calloc(1, sizeof(xqc_api_svr_user_conn_t));
    xqc_hq_conn_set_user_data(hqc, conn_user_data);
    /* set ctx */
    //user_conn->ctx = svr_ctx; accept() has set ctx
    user_conn->quic_conn = hqc->conn;
    memcpy(&user_conn->cid, cid, sizeof(*cid));

    /* set addr info */
    xqc_hq_conn_get_peer_addr(hqc, (struct sockaddr *)&user_conn->peer_addr, 
                              sizeof(user_conn->peer_addr), &user_conn->peer_addrlen);

    return 0;
}

int
xqc_api_svr_hq_conn_close_notify(xqc_hq_conn_t *conn, const xqc_cid_t *cid, void *conn_user_data)
{
    DEBUG;

    // if (conn_user_data == svr_ctx) {
    //     return 0;
    // }

    xqc_api_svr_user_conn_t *user_conn = (xqc_api_svr_user_conn_t*)conn_user_data;
    xqc_conn_stats_t stats = xqc_conn_get_stats(user_conn->ctx->engine, cid);
    // xqc_log(user_conn->ctx->engine->log, XQC_LOG_ERROR,"|send_count:%u, lost_count:%u, tlp_count:%u, recv_count:%u, srtt:%"PRIu64" "
    //         "early_data_flag:%d, conn_err:%d, ack_info:%s, path_info:%s", stats.send_count,
    //         stats.lost_count, stats.tlp_count, stats.recv_count, stats.srtt,
    //         stats.early_data_flag, stats.conn_err, stats.ack_info, stats.conn_info);
    if (user_conn && user_conn->ctx && user_conn->ctx->engine)
    xqc_log(user_conn->ctx->engine->log, XQC_LOG_DEBUG,"|[Hq-conn-s] send_count:%u, tlp_count:%u, recv_count:%u, srtt:%"PRIu64" "
        "early_data_flag:%d, conn_err:%d, ack_info:%s ", stats.send_count,
        stats.tlp_count, stats.recv_count, stats.srtt,
        stats.early_data_flag, stats.conn_err, stats.ack_info);
    free(user_conn);
    user_conn = NULL;
    return 0;
}

void
xqc_api_svr_hq_conn_handshake_finished(xqc_hq_conn_t *conn, void *conn_user_data)
{
    DEBUG;
    // xqc_log(user_conn->ctx->engine->log, XQC_LOG_ERROR,"|xqc_api_svr_conn_handshake_finished, user_data: %p, conn: %p", conn_user_data, conn);
    xqc_api_svr_user_conn_t *user_conn = (xqc_api_svr_user_conn_t *)conn_user_data;
    xqc_conn_stats_t stats = xqc_conn_get_stats(user_conn->ctx->engine, &user_conn->cid);
    // xqc_log(user_conn->ctx->engine->log, XQC_LOG_ERROR,"|0rtt_flag:%d", stats.early_data_flag);
    // xqc_log(user_conn->ctx->engine->log, XQC_LOG_ERROR,"|hqc[%p] handshake finished", conn);
}


ssize_t
xqc_api_svr_send_rsp_resource(xqc_api_svr_user_stream_t *user_stream, char *data, ssize_t len,
    int fin)
{
    ssize_t ret = xqc_hq_request_send_rsp(user_stream->hq_request, data, len, fin);
    if (ret == -XQC_EAGAIN) {
        ret = 0;
    }

    return ret;
}

int
xqc_api_svr_hq_req_create_notify(xqc_hq_request_t *hqr, void *req_user_data)
{
    DEBUG;
    xqc_api_svr_user_stream_t *user_stream = calloc(1, sizeof(xqc_api_svr_user_stream_t));
    user_stream->hq_request = hqr;
    if (req_user_data != NULL) {
        user_stream->user_conn = (xqc_api_svr_user_conn_t *)(req_user_data);/* just borrowed to pass user_conn as user_stream */ 
    }
    memset(&user_stream->res, 0, sizeof(xqc_api_svr_resource_t));
    xqc_hq_request_set_user_data(hqr, user_stream);/*restored to user_stream */
    user_stream->recv_buf = calloc(1, REQ_BUF_SIZE);

    return 0;
}

int
xqc_api_svr_hq_req_close_notify(xqc_hq_request_t *hqr, void *req_user_data)
{
    DEBUG;
    xqc_api_svr_user_stream_t *user_stream = (xqc_api_svr_user_stream_t*)req_user_data;
    xqc_request_stats_t stats;
    stats = xqc_hq_request_get_stats(hqr);
    if (user_stream && user_stream->user_conn && user_stream->user_conn->ctx && user_stream->user_conn->ctx->engine)
    xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_DEBUG,"|\033[33m[Hq-req-s] send_bytes:%zu, recv_bytes:%zu, path_info:%s\n\033[0m", 
        stats.send_body_size + stats.send_header_size, 
        stats.recv_body_size + stats.recv_header_size,
        stats.stream_info);
    xqc_api_svr_close_user_stream_resource(user_stream);
    free(user_stream);
    return 0;
}

int
xqc_api_svr_hs_send_data(xqc_api_svr_user_stream_t *user_stream, xqc_api_alpn_type_t type) {
    ssize_t ret = 0;
    xqc_api_svr_resource_t *res = &user_stream->res;
    while (res->total_offset < res->total_len) {
        char* send_buf = NULL;
        ssize_t send_len = 0;
        // 若存在文件指针，从文件读取；否则使用缓冲区数据
        if (res->fp) {
            // 继续发送上次未完成的缓冲区或读取新数据
            if (res->buf_offset < res->buf_len) {
                send_buf = res->buf + res->buf_offset;
                send_len = res->buf_len - res->buf_offset;
            } else {
                res->buf_offset = 0;
                res->buf_len = fread(res->buf, 1, res->buf_size, res->fp);
                if (res->buf_len <= 0) {
                    if (user_stream && user_stream->user_conn && user_stream->user_conn->ctx && user_stream->user_conn->ctx->engine)
                    xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_ERROR,"|fread failed!!");
                    return -1;
                }
                send_buf = res->buf;
                send_len = res->buf_len;
            }
        } else {
            send_buf = res->buf + res->total_offset;  // 直接指向剩余数据位置
            send_len = res->total_len - res->total_offset;
        }
        ssize_t remaining = res->total_len - res->total_offset;
        if (send_len > remaining) {
            send_len = remaining;
        }
        // 判断是否为最后一个分片
        int fin = send_len + res->total_offset == res->total_len? 1 : 0;
        if (type == ALPN_HQ) {
            ret = xqc_api_svr_send_rsp_resource(user_stream, send_buf, send_len, fin);
        } else if (type == ALPN_H3) {
            ret = xqc_api_svr_request_send_body(user_stream, send_buf, send_len, fin);
        }
        if (ret > 0) {
            res->buf_offset += ret;
            res->total_offset += ret;
            if (type == ALPN_HQ) user_stream->hq_request->sent_cnt = res->total_offset;
        } else if (ret == 0) {
            break;
        } else {
            if (user_stream && user_stream->user_conn && user_stream->user_conn->ctx && user_stream->user_conn->ctx->engine)
            xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_ERROR,"|send file data failed!!: ret: %ld", ret);
            return -1;
        }
    }
    user_stream->send_body_len = res->total_offset;
    return res->total_offset == res->total_len;
}

int
qc_svr_send_res_data(xqc_api_svr_user_stream_t *user_stream,
						   xqc_api_alpn_type_t type) {
	ssize_t ret = 0;
    if (user_stream == NULL || (type != ALPN_HQ && type != ALPN_H3)) {
        //xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_ERROR,"|invalid user_stream or types!!");
	  	return ret; 
    }
    if (user_stream->app_rdy_snd_data_flag != APP_SND_DATA_RDY) {
		//xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_ERROR,"|stream state not ready %p!!", user_stream);
		return ret;
	}
    xqc_api_svr_user_conn_t *user_conn = user_stream->user_conn;
    if (user_conn == NULL) {
        //xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_ERROR,"|invalid user_conn!!");
        return ret;
    }
    xqc_api_svr_ctx_t *ctx = user_conn->ctx;
    if (ctx == NULL) {
        //xqc_log(ctx->engine->log, XQC_LOG_ERROR,"|invalid svr_ctx!!");
        return ret;
    }
    if (type == ALPN_H3) {
        ret = xqc_api_svr_handle_h3_request(user_stream, user_stream->headers);
        if (ret < 0) return ret;
    } else {
        ret = xqc_api_svr_hs_send_data(user_stream, type);
    }
    if (user_stream->res.total_offset != 0 && user_stream->res.total_offset == user_stream->res.total_len) {
        user_stream->app_rdy_snd_data_flag &= ~APP_SND_DATA_RDY;
    }
    return ret;
}

void
xqc_api_svr_handle_hq_request(xqc_api_svr_user_stream_t *user_stream, xqc_hq_request_t *hqr,
    char *resource, ssize_t len)
{
    int ret = 0;
    if (!user_stream->user_conn->ctx->args->quic_cfg.dummy_mode) {
        /* format file path */
        char file_name[TLS_GROUPS_LEN] = {0};
        char file_path[PATH_LEN+TLS_GROUPS_LEN] = {0};
        //char file_data[RESOURCE_LEN] = {0};
        char *sp_ptr;
        sp_ptr = strchr(resource, '/');
        if (sp_ptr != NULL) {
            size_t len = ((sp_ptr - resource) > (TLS_GROUPS_LEN-1))?(TLS_GROUPS_LEN-1):(sp_ptr - resource);
            strncpy(file_name, resource, len);
            file_name[len] = '\0';
            //strcpy(file_data, sp_ptr + 1);
        } else {
            strcpy(file_name, resource);
            //file_data[0] = '\0';
        }
        int written = snprintf(file_path, sizeof(file_path), "%s%s", 
            user_stream->user_conn->ctx->args->env_cfg.source_file_dir, file_name);
        if (written < 0 || written >= sizeof(file_path)) {
            fprintf(stderr, "Error: Output was truncated.");
        }
        if (user_stream->res.fp == NULL) {
            user_stream->res.fp = fopen(file_path, "r+b");
            if (NULL == user_stream->res.fp) {
                if (user_stream && user_stream->user_conn && user_stream->user_conn->ctx && user_stream->user_conn->ctx->engine)
                xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_ERROR,"|error open file [%s]", file_path);
                goto handle_error;
            }
        }
        
//         /* get total len */
//         fseek(user_stream->res.fp, 0, SEEK_END);
// #ifdef XQC_SYS_WINDOWS
//         user_stream->res.total_len = ftell(user_stream->res.fp);
// #else
//         user_stream->res.total_len = ftello(user_stream->res.fp);
// #endif
//         fseek(user_stream->res.fp, 0, SEEK_SET);

    } else {
        user_stream->res.total_len = atoi(resource + 1);
        if (user_stream->res.total_len == 0) {
            user_stream->res.total_len = 1;
        }
    }

    // xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_ERROR,"|open file[%s] suc, user_conn: %p", file_path, user_stream->user_conn);
    /* create buf */
    if (user_stream->res.buf == NULL) {
        user_stream->res.buf = (char *)malloc(READ_FILE_BUF_LEN);
        if (NULL == user_stream->res.buf) {
            if (user_stream->user_conn && user_stream->user_conn->ctx && user_stream->user_conn->ctx->engine)
            xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_ERROR,"|error create resource buf");
            goto handle_error;
        }
        user_stream->res.buf_size = READ_FILE_BUF_LEN;
    }
    /* begin to send file */
    //ret = xqc_api_svr_hs_send_data(user_stream);
    if (ret == 0) {
        return;
    }

handle_error:
    xqc_api_svr_close_user_stream_resource(user_stream);
}

#if 1
int
xqc_api_svr_hq_req_read_notify(xqc_hq_request_t *hqr, void *req_user_data)
{
    DEBUG;
    unsigned char fin = 0;
    xqc_api_svr_user_stream_t *user_stream = (xqc_api_svr_user_stream_t *)req_user_data;
    ssize_t read = 0;
    
    if (user_stream->user_conn->ctx->args->quic_cfg.gsave_body
        && user_stream->res.fp == NULL) {
        memset(user_stream->res.file_name, 0, sizeof(user_stream->res.file_name));
        snprintf(user_stream->res.file_name, sizeof(user_stream->res.file_name), "%p.dat", user_stream);
        user_stream->res.fp = fopen(user_stream->res.file_name, "a+b");
        if (NULL == user_stream->res.fp) {
            if (user_stream && user_stream->user_conn && user_stream->user_conn->ctx && user_stream->user_conn->ctx->engine)
            xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_ERROR,"|error open file [%s]", user_stream->res.file_name);
        }
    }
    do {
        memset(user_stream->recv_buf, 0, REQ_BUF_SIZE);
        read = xqc_stream_recv(hqr->stream, user_stream->recv_buf, REQ_BUF_SIZE, &fin);
        if (read == -XQC_EAGAIN) {
            break;

        } else if (read < 0) {
            if (user_stream && user_stream->user_conn && user_stream->user_conn->ctx && user_stream->user_conn->ctx->engine)
            xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_ERROR,"|xqc_stream_recv error %zd", read);
            return 0;
        }
        if (user_stream->user_conn->ctx->args->quic_cfg.gsave_body 
            && fwrite(user_stream->recv_buf, 1, read, user_stream->res.fp) != read && fflush(user_stream->res.fp) < 0) {
            if (user_stream && user_stream->user_conn && user_stream->user_conn->ctx && user_stream->user_conn->ctx->engine)
            xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_ERROR,"|fwrite error");
            fclose(user_stream->res.fp);
            user_stream->res.fp = NULL;
            return -1;
        }
        user_stream->recv_body_len += read;
        if (fin && user_stream->user_conn->ctx->args->quic_cfg.gsave_body
            && user_stream->res.fp) {
            fclose(user_stream->res.fp);
            user_stream->res.fp = NULL;
        }
        hqr->recv_cnt = user_stream->recv_body_len;
        hqr->hqr_cbs->rcv_data_app(user_stream->recv_buf, read, user_stream, fin);
    } while (read > 0 && !fin);
    if (fin) {
        // xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_ERROR,"|\033[33m>>>>>>>>stream_conn: %p user_stream[%p stream_id %lu] send_body_size:%zu, recv_body_size:%zu \033[0m",
        //        hqr->stream->stream_conn, user_stream, user_stream->hq_request->stream->stream_id,
        //        user_stream->send_body_len, user_stream->recv_body_len);
#if 0
        user_stream->recv_fin = 1;
        xqc_usec_t now_us = xqc_now();
        xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_DEBUG,"|\033[33m>>>>>>>> request time cost:%"PRIu64" us, speed:%"PRIu64" Kbit/s "
               ">>>>>>>> send_body_size:%zu, recv_body_size:%zu \033[0m",
               now_us - user_stream->start_time,
               (user_stream->send_body_len + user_stream->recv_body_len)*8000/(now_us - user_stream->start_time),
               user_stream->send_body_len, user_stream->recv_body_len);
        
        xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_DEBUG,"|test_result_speed: %"PRIu64" Kbit/s", 
                (user_stream->send_body_len + user_stream->recv_body_len)*8000/(now_us - user_stream->start_time));

        xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_DEBUG,"|[rr_benchmark]|request_time:%"PRIu64"|"
               "request_size:%zu|response_size:%zu|",
               now_us - user_stream->start_time,
               user_stream->send_body_len, user_stream->recv_body_len);
#endif
    }

    return 0;
}
#else

int
xqc_api_svr_hq_req_read_notify(xqc_hq_request_t *hqr, void *req_user_data)
{
    DEBUG;
    unsigned char fin = 0;
    xqc_api_svr_user_stream_t *user_stream = (xqc_api_svr_user_stream_t *)req_user_data;
    ssize_t read = 0;
    hqr->resource_read_offset =  0;
    do {
        char *buf = user_stream->recv_buf + user_stream->recv_body_len;
        size_t buf_size = REQ_BUF_SIZE - user_stream->recv_body_len;
        
        read = xqc_hq_request_recv_req(hqr, buf, buf_size, &fin);
        if (read == -XQC_EAGAIN) {
            break;

        } else if (read < 0) {
            if (user_stream && user_stream->user_conn && user_stream->user_conn->ctx && user_stream->user_conn->ctx->engine)
            xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_ERROR,"|xqc_stream_recv error %zd", read);
            return 0;
        }
        user_stream->recv_body_len += read;
    } while (read > 0 && !fin);

    if (fin) {
        xqc_api_svr_handle_hq_request(user_stream, hqr, user_stream->recv_buf,
            user_stream->recv_body_len);
        hqr->hqr_cbs->rcv_data_app(user_stream->recv_buf, read, user_stream, fin);///GET "resourse" is enough
#if 0
        user_stream->recv_fin = 1;
        xqc_usec_t now_us = xqc_now();
        xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_DEBUG,"|\033[33m>>>>>>>> request time cost:%"PRIu64" us, speed:%"PRIu64" Kbit/s "
               ">>>>>>>> send_body_size:%zu, recv_body_size:%zu \033[0m",
               now_us - user_stream->start_time,
               (user_stream->send_body_len + user_stream->recv_body_len)*8000/(now_us - user_stream->start_time),
               user_stream->send_body_len, user_stream->recv_body_len);
        
        xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_DEBUG,"|test_result_speed: %"PRIu64" Kbit/s", 
                (user_stream->send_body_len + user_stream->recv_body_len)*8000/(now_us - user_stream->start_time));

        xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_DEBUG,"|[rr_benchmark]|request_time:%"PRIu64"|"
               "request_size:%zu|response_size:%zu|",
               now_us - user_stream->start_time,
               user_stream->send_body_len, user_stream->recv_body_len);
#endif
    }

    return 0;
}
xqc_server_stream_read_notify(xqc_stream_t *stream, void *user_data)

#endif
int
xqc_api_svr_hq_req_write_notify(xqc_hq_request_t *hqr, void *req_user_data)
{
    DEBUG;
    //xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_DEBUG,"|xqc_api_svr_hq_req_write_notify user_data: %p", user_data);
    xqc_api_svr_user_stream_t *user_stream = (xqc_api_svr_user_stream_t*)req_user_data;
    int ret = qc_svr_send_res_data(user_stream, ALPN_HQ);
	#if 0
    xqc_api_svr_hs_send_data(xqc_api_svr_user_stream_t *user_stream)
	  ret = qc_svr_send_res_data(snd_data, snd_len, &hqr->stream->stream_conn->scid_set.user_scid,
    hqr->stream->stream_id, hqr->stream->stream_conn->engine, ALPN_HQ);
	#endif
    if (ret < 0) {
        /* error or finish, close user_stream */
        xqc_api_svr_close_user_stream_resource(user_stream);
    }
    if (user_stream->res.total_offset != 0 && user_stream->res.total_offset == user_stream->res.total_len) {
    // End timing
        user_stream->res.end_time = current_time_millis();
        // xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_DEBUG,"|File sent successfully");
        if (!user_stream->user_conn->ctx->args->quic_cfg.dummy_mode) {
            fclose(user_stream->res.fp);
            user_stream->res.fp = NULL;
        }
        // Calculate bandwidth
        double elapsed_time_seconds = (user_stream->res.end_time - user_stream->res.start_time) / 1000.0;
        double bandwidth_mbps = (user_stream->res.total_len * 8.0) / (1024 * 1024 * elapsed_time_seconds);
        if (user_stream && user_stream->user_conn && user_stream->user_conn->ctx && user_stream->user_conn->ctx->engine)
        xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_DEBUG,"|[hq]Bytes sent: %zd Elapsed time: %.3f seconds Bandwidth: %.2f Mbps",
                user_stream->res.total_len, elapsed_time_seconds, bandwidth_mbps);
    }

    return 0;
}



/******************************************************************************
 *                     start of http/3 callback functions                     *
 ******************************************************************************/

int
xqc_api_svr_h3_conn_create_notify(xqc_h3_conn_t *h3_conn, const xqc_cid_t *cid,
    void *conn_user_data)
{
    DEBUG;
    xqc_api_svr_user_conn_t *user_conn = (xqc_api_svr_user_conn_t *)conn_user_data;
    // xqc_api_svr_user_conn_t *user_conn = calloc(1, sizeof(xqc_api_svr_user_conn_t));
    // user_conn->ctx = svr_ctx;
    xqc_h3_conn_set_user_data(h3_conn, user_conn);

/*
    xqc_log(user_conn->ctx->engine->log, XQC_LOG_DEBUG,"|xqc_api_svr_h3_conn_create_notify, user_conn: %p, h3_conn: %p, ctx: %p", user_conn,
        h3_conn, ctx);
*/
    xqc_h3_conn_get_peer_addr(h3_conn, (struct sockaddr *)&user_conn->peer_addr,
                              sizeof(user_conn->peer_addr), &user_conn->peer_addrlen);

    memcpy(&user_conn->cid, cid, sizeof(*cid));
    return 0;
}


int
xqc_api_svr_h3_conn_close_notify(xqc_h3_conn_t *h3_conn, const xqc_cid_t *cid,
    void *conn_user_data)
{
    DEBUG;
    xqc_api_svr_user_conn_t *user_conn = (xqc_api_svr_user_conn_t*)conn_user_data;
    xqc_conn_stats_t stats = xqc_conn_get_stats(user_conn->ctx->engine, cid);
    // xqc_log(user_conn->ctx->engine->log, XQC_LOG_DEBUG,"|send_count:%u, lost_count:%u, tlp_count:%u, recv_count:%u, srtt:%"PRIu64" "
    //         "early_data_flag:%d, conn_err:%d, ack_info:%s, path_info:%s", stats.send_count,
    //         stats.lost_count, stats.tlp_count, stats.recv_count, stats.srtt,
    //         stats.early_data_flag, stats.conn_err, stats.ack_info, stats.conn_info);
    if (user_conn && user_conn->ctx && user_conn->ctx->engine)
    xqc_log(user_conn->ctx->engine->log, XQC_LOG_DEBUG,"|[H3-conn-s] send_count:%u, tlp_count:%u, recv_count:%u, srtt:%"PRIu64" "
        "early_data_flag:%d, conn_err:%d, ack_info:%s ", stats.send_count,
        stats.tlp_count, stats.recv_count, stats.srtt,
        stats.early_data_flag, stats.conn_err, stats.ack_info);

    free(user_conn);
    user_conn = NULL;
    return 0;
}


void 
xqc_api_svr_h3_conn_handshake_finished(xqc_h3_conn_t *h3_conn, void *conn_user_data)
{
    DEBUG;
    xqc_api_svr_user_conn_t *user_conn = (xqc_api_svr_user_conn_t *)conn_user_data;
    xqc_conn_stats_t stats = xqc_conn_get_stats(user_conn->ctx->engine, &user_conn->cid);
}


int
xqc_api_svr_h3_request_create_notify(xqc_h3_request_t *h3_request, void *strm_user_data)
{
    DEBUG;
/*
    xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_DEBUG,"|xqc_api_svr_h3_request_create_notify, h3_request: %p, strm_user_data: %p",
        h3_request, strm_user_data);
*/
    xqc_api_svr_user_stream_t *user_stream = calloc(1, sizeof(*user_stream));
    user_stream->h3_request = h3_request;
    if (strm_user_data != NULL) {
        user_stream->user_conn = (xqc_api_svr_user_conn_t*)strm_user_data;/*just borrowed to pass user_conn as user_stream */
    }

    xqc_h3_request_set_user_data(h3_request, user_stream);/*restored to user_stream */
    user_stream->recv_buf = calloc(1, REQ_BUF_SIZE);

    return 0;
}


int
xqc_api_svr_h3_request_close_notify(xqc_h3_request_t *h3_request, void *strm_user_data)
{
    DEBUG;
    xqc_request_stats_t stats = xqc_h3_request_get_stats(h3_request);
    xqc_api_svr_user_stream_t *user_stream = (xqc_api_svr_user_stream_t*)strm_user_data;
    if (user_stream && user_stream->user_conn && user_stream->user_conn->ctx && user_stream->user_conn->ctx->engine)
    xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_DEBUG,"|\033[33m[H3-req-s] send_bytes:%zu, recv_bytes:%zu, path_info:%s, cwnd_blocked:%"PRIu64"\n\033[0m", 
        stats.send_body_size + stats.send_header_size, 
        stats.recv_body_size + stats.recv_header_size,
        stats.stream_info, stats.cwnd_blocked_ms);
    xqc_api_svr_close_user_stream_resource(user_stream);
    free(user_stream);

    return 0;
}


void
xqc_api_svr_set_rsp_header_value_str(xqc_http_headers_t *rsp_hdrs, H3_HDR_TYPE hdr_type, char *v)
{
    rsp_hdrs->headers[hdr_type].value.iov_base = v;
    rsp_hdrs->headers[hdr_type].value.iov_len = strlen(v);
}


void
xqc_api_svr_set_rsp_header_value_int(xqc_http_headers_t *rsp_hdrs, H3_HDR_TYPE hdr_type, int v)
{
    sprintf(rsp_hdrs->headers[hdr_type].value.iov_base, "%d", v);
    rsp_hdrs->headers[hdr_type].value.iov_len = strlen(
        (char *)rsp_hdrs->headers[hdr_type].value.iov_base);
}


ssize_t
xqc_api_svr_request_send_body(xqc_api_svr_user_stream_t *user_stream, char *data, ssize_t len,
    int fin)
{
    ssize_t ret = xqc_h3_request_send_body(user_stream->h3_request, data, len, fin);
    if (ret == -XQC_EAGAIN) {
        ret = 0;
    }
    return ret;
}


int
xqc_api_svr_send_body(xqc_api_svr_user_stream_t *user_stream)
{
    int ret = 0;
    xqc_api_svr_resource_t *res = &user_stream->res;
    while (res->total_offset < res->total_len) {    /* still have bytes to be sent */
        char *send_buf = NULL;  /* the buf need to be sent */
        int send_len = 0;       /* len of the the buf gonna be sent */
        if (res->buf_offset < res->buf_len) {
            /* prev buf not sent completely, continue send from last offset */
            send_buf = res->buf + res->buf_offset;
            send_len = res->buf_len - res->buf_offset;

        } else {
            /* prev buf sent, read new buf and send */
            res->buf_offset = 0;
            if (!user_stream->user_conn->ctx->args->quic_cfg.dummy_mode) {
                res->buf_len = fread(res->buf, 1, res->buf_size, res->fp);
                if (res->buf_len <= 0) {
                    return -1;
                }

            } else {
                res->buf_len = res->total_len - res->total_offset;
                res->buf_len = res->buf_len > res->buf_size ? res->buf_size : res->buf_len;
                memset(res->buf, 'D', res->buf_len);
            }

            send_buf = res->buf;
            send_len = res->buf_len;
        }

        /* send buf */
        int fin = send_len + res->total_offset == res->total_len ? 1 : 0;
        ret = xqc_api_svr_request_send_body(user_stream, send_buf, send_len, fin);

        if (ret > 0) {
            res->buf_offset += ret;
            res->total_offset += ret;

        } else if (ret == 0) {
            break;

        } else {
            if (user_stream && user_stream->user_conn && user_stream->user_conn->ctx && user_stream->user_conn->ctx->engine)
            xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_ERROR,"|send file data failed!!: ret: %d", ret);
            return -1;
        }
    }

    return res->total_offset == res->total_len;
}


int
xqc_api_svr_handle_h3_request(xqc_api_svr_user_stream_t *user_stream,
    xqc_http_headers_t *req_hdrs)
{
    DEBUG;
    ssize_t ret = 0;

    /* response header buf list */
    char rsp_hdr_buf[H3_HDR_CNT][RSP_HDR_BUF_LEN];
    xqc_http_header_t rsp_hdr[] = {
        {
            .name = {.iov_base = ":status", .iov_len = 7},
            .value = {.iov_base = rsp_hdr_buf[H3_HDR_STATUS], .iov_len = 0},
            .flags = 0,
        },
        {
            .name = {.iov_base = "content-type", .iov_len = 12},
            .value = {.iov_base = "text/plain", .iov_len = 10},
            .flags = 0,
        },
        {
            .name = {.iov_base = "content-length", .iov_len = 14},
            .value = {.iov_base = rsp_hdr_buf[H3_HDR_CONTENT_LENGTH], .iov_len = 0},
            .flags = 0,
        }
    };
    /* response header */
    xqc_http_headers_t rsp_hdrs;
    rsp_hdrs.headers = rsp_hdr;
    rsp_hdrs.count = sizeof(rsp_hdr) / sizeof(rsp_hdr[0]);
    if (!user_stream->user_conn->ctx->args->quic_cfg.dummy_mode) {
        if (NULL == user_stream->res.fp) {
            xqc_api_svr_set_rsp_header_value_int(&rsp_hdrs, H3_HDR_STATUS, 404);
            goto h3_handle_error;
        }
    } else {
        user_stream->res.total_len = atoi(user_stream->recv_buf + 1);
        if (user_stream->res.total_len == 0) {
            user_stream->res.total_len = 1;
        }
    }
    if (NULL == user_stream->res.buf) {
        xqc_api_svr_set_rsp_header_value_int(&rsp_hdrs, H3_HDR_STATUS, 500);
        goto h3_handle_error;
    }

    xqc_api_svr_set_rsp_header_value_int(&rsp_hdrs, H3_HDR_CONTENT_LENGTH,
        user_stream->res.total_len);
    xqc_api_svr_set_rsp_header_value_int(&rsp_hdrs, H3_HDR_STATUS, 200);

    /* send header first */
    if (user_stream->header_sent == 0) {
        ret = xqc_h3_request_send_headers(user_stream->h3_request, &rsp_hdrs, 0);
        if (ret < 0) {
            if (user_stream && user_stream->user_conn && user_stream->user_conn->ctx && user_stream->user_conn->ctx->engine)
            xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_ERROR,"|xqc_h3_request_send_headers error %zd", ret);
            return ret;
        } else {
            // xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_ERROR,"|xqc_h3_request_send_headers success size=%zd", ret);
            user_stream->header_sent = 1;
        }
    }
    // ret = xqc_api_svr_send_body(user_stream);
    if (ret >= 0) {
        return 0;
    }

h3_handle_error:
    xqc_api_svr_close_user_stream_resource(user_stream);
    return -1;
}


int
xqc_api_svr_h3_request_read_notify(xqc_h3_request_t *h3_request, xqc_request_notify_flag_t flag,
    void *strm_user_data)
{
    DEBUG;
    int ret;
    unsigned char fin = 0;
    xqc_api_svr_user_stream_t *user_stream = (xqc_api_svr_user_stream_t *)strm_user_data;

    /* recv headers */
    xqc_http_headers_t *headers = NULL;
    if (flag & XQC_REQ_NOTIFY_READ_HEADER) {
        headers = xqc_h3_request_recv_headers(h3_request, &fin);
        if (headers == NULL) {
            if (user_stream && user_stream->user_conn && user_stream->user_conn->ctx && user_stream->user_conn->ctx->engine)
            xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_ERROR,"|xqc_h3_request_recv_headers error");
            return -1;
        }

        /* print headers */
        for (int i = 0; i < headers->count; i++) {
            /* save path */
            if (strcmp((char *)headers->headers[i].name.iov_base, ":path") == 0) {
                int len = (headers->headers[i].value.iov_len > (RESOURCE_LEN-1)) ? (RESOURCE_LEN-1):(headers->headers[i].value.iov_len);
                strncpy(user_stream->res.file_name, (char *)headers->headers[i].value.iov_base, len);
                user_stream->res.file_name[len] = '\0';
            }
        }
        /* TODO: if recv headers once for all? */
        user_stream->header_recvd = 1;
        user_stream->headers = headers;
        h3_request->request_if->rcv_data_app(NULL, 0, user_stream, fin);
    } else if (flag & XQC_REQ_NOTIFY_READ_BODY) {   /* recv body */
        memset(user_stream->recv_buf, 0, REQ_BUF_SIZE);
        ssize_t read = 0;
        ssize_t read_sum = 0;
        do {
            read = xqc_h3_request_recv_body(h3_request, user_stream->recv_buf, REQ_BUF_SIZE, &fin);
            if (read == -XQC_EAGAIN) {
                break;

            } else if (read < 0) {
                if (user_stream->user_conn && user_stream->user_conn->ctx && user_stream->user_conn->ctx->engine)
                xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_ERROR,"|xqc_h3_request_recv_body error %zd", read);
                return 0;
            }
            read_sum += read;
            user_stream->recv_body_len += read;
            h3_request->request_if->rcv_data_app(user_stream->recv_buf, read, user_stream, fin);
        } while (read > 0 && !fin);

        // xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_DEBUG,"|xqc_h3_request_recv_body read:%zd, offset:%zu, fin:%d", read_sum,
        //     user_stream->recv_body_len, fin);
    }

    if (fin) {
        // xqc_api_svr_handle_h3_request(user_stream, headers);
        // xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_DEBUG,"|\033[33m>>>>>>>>stream_conn: %p user_stream[%p stream_id %lu] send_body_size:%zu, recv_body_size:%zu \033[0m",
        //     h3_request->h3_stream->stream->stream_conn, user_stream, h3_request->h3_stream->stream_id,
        //     user_stream->send_body_len, user_stream->recv_body_len);
    }

    return 0;
}


int
xqc_api_svr_h3_request_write_notify(xqc_h3_request_t *h3_request, void *strm_user_data)
{
    DEBUG;
    int ret = 0;
    xqc_api_svr_user_stream_t *user_stream = (xqc_api_svr_user_stream_t *)strm_user_data;
    //ret = xqc_api_svr_send_body(user_stream);
    ret = qc_svr_send_res_data(user_stream, ALPN_H3);
    if (ret < 0) {
        /* error or finish, close user_stream */
        xqc_api_svr_close_user_stream_resource(user_stream);
    }
    if (user_stream->res.total_offset != 0 && user_stream->res.total_offset == user_stream->res.total_len) {
    // End timing
        user_stream->res.end_time = current_time_millis();
        // xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_DEBUG,"|File sent successfully");
        if (!user_stream->user_conn->ctx->args->quic_cfg.dummy_mode) {
            fclose(user_stream->res.fp);
            user_stream->res.fp = NULL;
        }
        // Calculate bandwidth
        double elapsed_time_seconds = (user_stream->res.end_time - user_stream->res.start_time) / 1000.0;
        double bandwidth_mbps = (user_stream->res.total_len * 8.0) / (1024 * 1024 * elapsed_time_seconds);
        // xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_DEBUG,"|Bytes sent: %zd", user_stream->res.total_len);
        // xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_DEBUG,"|Elapsed time: %.3f seconds", elapsed_time_seconds);
        // xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_DEBUG,"|Bandwidth: %.2f Mbps", bandwidth_mbps);
        if (user_stream->user_conn && user_stream->user_conn->ctx && user_stream->user_conn->ctx->engine)
        xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_DEBUG,"|[h3]Bytes sent: %zd Elapsed time: %.3f seconds Bandwidth: %.2f Mbps",
            user_stream->res.total_len, elapsed_time_seconds, bandwidth_mbps);
    }
    return ret;
}


/******************************************************************************
 *                     start of socket operation function                     *
 ******************************************************************************/
ssize_t
qc_svr_socket_write(const unsigned char *buf, size_t size, const struct sockaddr *peer_addr,
                    socklen_t peer_addrlen, int fd)
{
    ssize_t res;
    do {
        set_sys_errno(0);
        res = sendto(fd, buf, size, 0, peer_addr, peer_addrlen);
        if (res < 0) {
            //printf("xqc_api_svr_write_socket err %zd %s, fd: %d", 
            //    res, strerror(get_sys_errno()), fd);
            if (get_sys_errno() == EAGAIN) {
                res = XQC_SOCKET_EAGAIN;
            }
        }
    } while ((res < 0) && (get_sys_errno() == EINTR));

    return res;
}

// ssize_t
// qc_svr_socket_write_ex(uint64_t path_id, const unsigned char *buf, size_t size, 
//     const struct sockaddr *peer_addr,socklen_t peer_addrlen, void *conn_user_data)
// {
// 	int fd = svr_ctx->current_fd;
//     return qc_svr_socket_write(buf, size, peer_addr, peer_addrlen, fd);
// }

void
qc_svr_socket_write_handler(xqc_api_svr_ctx_t *ctx, int fd)
{
    DEBUG;
	xqc_engine_main_logic(ctx->engine);
	//xqc_api_svr_write_socket(buf, size, peer_addr, peer_addrlen, conn_user_data);
}

ssize_t
qc_svr_socket_read(int fd, struct sockaddr *peer_addr, socklen_t *peer_addrlen, 
								 unsigned char packet_buf[], size_t buf_len, int *current_fd) {
    ssize_t recv_sum = 0;
    ssize_t recv_size = 0;

    *current_fd = fd;

    do {
        recv_size = recvfrom(fd, packet_buf, buf_len, 0,
                             (struct sockaddr *)peer_addr, peer_addrlen);
        if (recv_size < 0 && get_sys_errno() == EAGAIN) {
            break;
        }

        if (recv_size < 0) {
            //xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_DEBUG,"|!!!!!!!!!recvfrom: recvmsg = %zd err=%s", recv_size, strerror(get_sys_errno()));
            break;
        }
        recv_sum += recv_size;
    } while (recv_size > 0);

    return recv_sum;
}

void
qc_svr_read_data_handler(xqc_api_svr_ctx_t *ctx, int fd)
{
    DEBUG;
    ssize_t recv_sum = 0;
    struct sockaddr_in6 peer_addr;
    socklen_t peer_addrlen = sizeof(peer_addr);

    ssize_t recv_size = 0;
    unsigned char packet_buf[XQC_PACKET_TMP_BUF_LEN];
    ctx->current_fd = fd;

    do {
        recv_size = recvfrom(fd, packet_buf, sizeof(packet_buf), 0,
                             (struct sockaddr *) &peer_addr, &peer_addrlen);
        if (recv_size < 0 && get_sys_errno() == EAGAIN) {
            break;
        }

        if (recv_size < 0) {
            if (ctx && ctx->engine)
            xqc_log(ctx->engine->log, XQC_LOG_ERROR,"|!!!!!!!!!recvfrom: recvmsg = %zd err=%s", recv_size, strerror(get_sys_errno()));
            break;
        }
        recv_sum += recv_size;

        uint64_t recv_time = xqc_now();
        xqc_int_t ret = xqc_engine_packet_process(ctx->engine, packet_buf, recv_size,
                                      (struct sockaddr *)(&ctx->local_addr), ctx->local_addrlen,
                                      (struct sockaddr *)(&peer_addr), peer_addrlen,
                                      (xqc_usec_t)recv_time, ctx);//user_data diff from client
        if (ret != XQC_OK) {
            if (ctx && ctx->engine)
            xqc_log(ctx->engine->log, XQC_LOG_ERROR,"|server_read_handler: packet process err, ret: %d", ret);
            return;
        }
    } while (recv_size > 0);

finish_recv:
    //xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_ERROR,"|recvfrom size:%zu", recv_sum);
    xqc_engine_finish_recv(ctx->engine);
}

/*
读写时间处理函数
*/
void
qc_svr_socket_event_process(int fd, short event, void *arg)
{
    //DEBUG;
    xqc_api_svr_ctx_t *ctx = (xqc_api_svr_ctx_t *)arg;
    if (event & EV_WRITE) {
        qc_svr_socket_write_handler(ctx, fd);

    } else if (event & EV_READ) {
        qc_svr_read_data_handler(ctx, fd);

    } else {
        if (ctx && ctx->engine)
        xqc_log(ctx->engine->log, XQC_LOG_DEBUG,"|event callback: fd=%d, what=%d", fd, event);
        exit(1);
    }
}

/* create socket and bind port */
static int
xqc_api_svr_init_socket(int family, uint16_t port, 
        struct sockaddr *local_addr, socklen_t local_addrlen)
{
    int size;
    int opt_reuseaddr;
    int flags = 1;
    int fd = socket(family, SOCK_DGRAM, 0);
    if (fd < 0) {
        //xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_ERROR,"|create socket failed, errno: %d", get_sys_errno());
        return -1;
    }

    /* non-block */
#ifdef XQC_SYS_WINDOWS
    if (ioctlsocket(fd, FIONBIO, &flags) == SOCKET_ERROR) {
		goto err;
	}
#else
    if (fcntl(fd, F_SETFL, O_NONBLOCK) == -1) {
        //xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_ERROR,"|set socket nonblock failed, errno: %d", get_sys_errno());
        goto err;
    }
#endif

    /* reuse port */
    opt_reuseaddr = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt_reuseaddr, sizeof(opt_reuseaddr)) < 0) {
        //xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_ERROR,"|setsockopt failed, errno: %d", get_sys_errno());
        goto err;
    }

    /* send/recv buffer size */
    size = 3 * 1024 * 1024;
    if (setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof(int)) < 0) {
        //xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_ERROR,"|setsockopt failed, errno: %d", get_sys_errno());
        goto err;
    }
    if (setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &size, sizeof(int)) < 0) {
        //xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_ERROR,"|setsockopt failed, errno: %d", get_sys_errno());
        goto err;
    }

    /* bind port */
    if (bind(fd, local_addr, local_addrlen) < 0) {
        //xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_ERROR,"|bind socket failed, family: %d, errno: %d, %s", family, 
        //    get_sys_errno(), strerror(get_sys_errno()));
        goto err;
    }

    return fd;

err:
    close(fd);
    return -1;
}

static int
xqc_api_svr_create_socket(xqc_api_svr_ctx_t *ctx, xqc_api_svr_net_config_t* cfg)
{
    memset(&ctx->local_addr, 0, sizeof(ctx->local_addr));
    /* ipv4 socket */
    if (cfg->afi == AF_INET) {
        struct sockaddr *saddr = (struct sockaddr *)&ctx->local_addr;
        memset(saddr, 0, sizeof(struct sockaddr_in));
        struct sockaddr_in *addr_v4 = (struct sockaddr_in *)saddr;
        addr_v4->sin_family = AF_INET;
        addr_v4->sin_port = htons(cfg->port);
        if (cfg->ip_valid) {
            addr_v4->sin_addr.s_addr = inet_addr(cfg->ip);
        } else {
            addr_v4->sin_addr.s_addr = htonl(INADDR_ANY);
        }
        ctx->local_addrlen = sizeof(struct sockaddr_in);
        ctx->fd = xqc_api_svr_init_socket(AF_INET, cfg->port, saddr, 
            ctx->local_addrlen);
        // xqc_log(ctx->engine->log, XQC_LOG_DEBUG,"|create ipv4 socket fd: %d", ctx->fd);
    } else if (cfg->afi == AF_INET6) {
        /* ipv6 socket */
        #if 0
        memset(&ctx->local_addr6, 0, sizeof(ctx->local_addr6));
        ctx->local_addr6.sin6_family = AF_INET6;
        ctx->local_addrlen6 = sizeof(struct sockaddr_in6);
        ctx->local_addr6.sin6_port = htons(cfg->port);
        if (cfg->ip_valid) {
            inet_pton(AF_INET6, cfg->ip, &ctx->local_addr6.sin6_addr);
        } else {
            ctx->local_addr6.sin6_addr = in6addr_any;
        }
        ctx->fd6 = xqc_api_svr_init_socket(AF_INET6, cfg->port, (struct sockaddr*)&ctx->local_addr6, 
            ctx->local_addrlen6);
        if (ctx->engine)
        //xqc_log(ctx->engine->log, XQC_LOG_DEBUG,"|create ipv6 socket fd: %d", ctx->fd6);
        #else
        struct sockaddr *saddr = (struct sockaddr *)&ctx->local_addr;
        memset(saddr, 0, sizeof(struct sockaddr_in6));
        struct sockaddr_in6 *addr_v6 = (struct sockaddr_in6 *)saddr;
        addr_v6->sin6_family = AF_INET6;
        addr_v6->sin6_port = htons(cfg->port);
        if (cfg->ip_valid) {
            inet_pton(AF_INET6, cfg->ip, &addr_v6->sin6_addr);
        } else {
            addr_v6->sin6_addr = in6addr_any;
        }
        ctx->local_addrlen = sizeof(struct sockaddr_in6);
        ctx->fd = xqc_api_svr_init_socket(AF_INET6, cfg->port, saddr, 
            ctx->local_addrlen);
        // xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_DEBUG,"|create ipv6 socket fd: %d", ctx->fd);
        
        #endif
    }

    if (!ctx->fd) {//} && !ctx->fd6) {
        return -1;
    }

    return 0;
}


void
qc_svr_engine_callback(int fd, short what, void *arg)
{
    xqc_api_svr_ctx_t *ctx = (xqc_api_svr_ctx_t *) arg;
    xqc_engine_main_logic(ctx->engine);
}


void
xqc_api_svr_usage(int argc, char *argv[])
{
    char *prog = argv[0];
    char *const slash = strrchr(prog, '/');
    if (slash) {
        prog = slash + 1;
    }
    printf(
            "Usage: %s [Options]"
            ""
            "Options:"
            "   -p    Server port."
            "   -c    Congestion Control Algorithm. r:reno b:bbr c:cubic P:copa "
            "   -C    Pacing on."
            "   -l    Log level. e:error d:debug."
            "   -L    xquic log directory."
            "   -6    IPv6"
            "   -k    Key output file path"
            "   -r    retry"
            "   -d    do not read responses from files"
            "   -i    use interop mode"
            "   -M    enable MPQUIC."
            "   -P    enable MPQUIC to return ACK_MPs on any paths."
            "   -s    multipath scheduler (interop, minrtt, backup), default: interop"
            "   -R    Reinjection (1,2,4) "
            "   -u    Keyupdate packet threshold"
            "   -F    MTU size (default: 1200)"
            , prog);
}


void
xqc_api_svr_init_0rtt(xqc_api_svr_args_t *args)
{
    /* read session ticket key */
    int ret = xqc_api_read_file_data(args->quic_cfg.stk,
            SESSION_TICKET_KEY_BUF_LEN, SESSION_TICKET_KEY_FILE);
    args->quic_cfg.stk_len = ret > 0 ? ret : 0;
}

int mkdir_p(const char *path) {
    char *dup_path = strdup(path); // 复制字符串到可写内存
    if (!dup_path) {
        errno = ENOMEM;
        return -1;
    }
    
    int ret = 0;
    char *p = dup_path;
    
    // 处理绝对路径
    if (*p == '/') {
        p++;
    }
    
    // 逐级创建目录
    while ((p = strchr(p, '/')) != NULL) {
        *p = '\0'; // 临时截断路径
        
        // 创建目录（忽略已存在的错误）
        if (mkdir(dup_path, 0755) != 0 && errno != EEXIST) {
            ret = -1;
            goto cleanup;
        }
        
        *p = '/'; // 恢复路径
        p++;
    }
    
    // 创建最后一级目录
    if (mkdir(dup_path, 0755) != 0 && errno != EEXIST) {
        ret = -1;
    }
    
cleanup:
    free(dup_path); // 释放复制的内存
    return ret;
}

void
xqc_api_svr_init_args(xqc_api_svr_args_t *args)
{
    quic_config_t qc_cfg;
    pid_t pid = getpid();
    memset(args, 0, sizeof(xqc_api_svr_args_t));
    parse_quic_config_file(&qc_cfg);
    // if (!qc_cfg.quic_enabled) return;
    /* net cfg */
    strncpy(args->net_cfg.ip, DEFAULT_IP, sizeof(args->net_cfg.ip) - 1);
    args->net_cfg.port = DEFAULT_PORT;
    args->net_cfg.afi = AF_INET;
    args->net_cfg.ip_valid = 1;
    if (qc_cfg.congestion_algorithm == CC_TYPE_RENO || qc_cfg.congestion_algorithm == CC_TYPE_CUBIC || qc_cfg.congestion_algorithm == CC_TYPE_COPA) {
        args->net_cfg.cc = qc_cfg.congestion_algorithm;
    } else {
        args->net_cfg.cc = CC_TYPE_BBR;
    }
    args->net_cfg.pacing = 0;
    args->net_cfg.conn_timeout = qc_cfg.conn_timeout * 1000;

    /* quic cfg */
    xqc_api_svr_init_0rtt(args);
    strncpy(args->quic_cfg.cipher_suit, XQC_TLS_CIPHERS, CIPHER_SUIT_LEN - 1);
    strncpy(args->quic_cfg.groups, XQC_TLS_GROUPS, TLS_GROUPS_LEN - 1);

    /* env cfg */
    args->env_cfg.log_level = qc_cfg.log_level;
    args->env_cfg.cur_log_index = 0;
    args->env_cfg.cur_key_log_index = 0;
    // 创建日志目录（如果不存在）
    if (mkdir_p(g_svr_log_cfg.log_dir) != 0) {
        perror("Failed to create log directory");
        return -1;
    }
    snprintf(args->env_cfg.log_path, sizeof(args->env_cfg.log_path),
             "%s/%s_%d.log.%d", g_svr_log_cfg.log_dir, g_svr_log_cfg.log_prefix, pid, args->env_cfg.cur_log_index);
    snprintf(args->env_cfg.key_out_path, sizeof(args->env_cfg.key_out_path),
             "%s/%sk_%d.log.%d", g_svr_log_cfg.log_dir, g_svr_log_cfg.log_prefix, pid, args->env_cfg.cur_key_log_index);
    args->env_cfg.cur_log_index = 0;
    args->env_cfg.cur_key_log_index = 0;
    //xqc_memzero(args->env_cfg.log_path, PATH_LEN);
    //xqc_memzero(args->env_cfg.key_out_path, PATH_LEN);
    //strncpy(args->env_cfg.log_path, LOG_PATH, TLS_GROUPS_LEN - 1);
    //strncpy(args->env_cfg.source_file_dir, SOURCE_DIR, RESOURCE_LEN - 1);
    //strncpy(args->env_cfg.key_out_path, KEY_PATH, PATH_LEN - 1);
    strncpy(args->env_cfg.priv_key_path, PRIV_KEY_PATH, PATH_LEN - 1);
    strncpy(args->env_cfg.cert_pem_path, CERT_PEM_PATH, PATH_LEN - 1);
    args->env_cfg.direct_send = 0;

    args->quic_cfg.keyupdate_pkt_threshold = UINT64_MAX;
    args->quic_cfg.least_available_cid_count = 1;
    args->quic_cfg.max_pkt_sz = 1200;
    args->quic_cfg.gsave_body = 0;
    args->quic_cfg.dummy_mode = 0;
    args->quic_cfg.is_interop_mode = 0;
    if (qc_cfg.fec_enabled) {
        args->quic_cfg.enable_fec = qc_cfg.fec_enabled;
        args->quic_cfg.fec_code_rate = (qc_cfg.fec_encoding_rate > 0 && qc_cfg.fec_encoding_rate < 100)?qc_cfg.fec_encoding_rate:75;
        args->quic_cfg.fec_ele_bit_size = qc_cfg.fec_field_bits;
        args->quic_cfg.fec_max_symbol_num_per_block = qc_cfg.fec_max_symbols;
        args->quic_cfg.fec_max_symbol_size = qc_cfg.fec_symbol_size;
        args->quic_cfg.fec_protected_frames = qc_cfg.fec_frame_types;
        args->quic_cfg.fec_max_window_size = qc_cfg.fec_max_blocks;
    } else {
        args->quic_cfg.enable_fec = 0;
    }
    args->quic_cfg.reinjection = qc_cfg.reinjection_mode;
}


ssize_t xqc_server_write_mmsg(const struct iovec *msg_iov, unsigned int vlen,
                                const struct sockaddr *peer_addr,
                                socklen_t peer_addrlen, void *user)
{
    const int MAX_SEG = 128;
    xqc_api_svr_user_conn_t *user_conn = (xqc_api_svr_user_conn_t *) user;
    ssize_t res = 0;
    if (!user_conn || !user_conn->ctx) return 0;
    int fd = user_conn->ctx->fd;
    struct mmsghdr mmsg[MAX_SEG];
    memset(&mmsg, 0, sizeof(mmsg));
    for (int i = 0; i < vlen; i++) {
        mmsg[i].msg_hdr.msg_iov = (struct iovec *)&msg_iov[i];
        mmsg[i].msg_hdr.msg_iovlen = 1;
    }
    do {
        set_sys_errno(0);
        res = sendmmsg(fd, mmsg, vlen, 0);
        if (res < 0) {
            if (user_conn->ctx->engine)
            xqc_log(user_conn->ctx->engine->log, XQC_LOG_ERROR, "|xqc_server_write_mmsg err %zd %s|",
                res, strerror(errno));
            if (errno == EAGAIN) {
                res = XQC_SOCKET_EAGAIN;
            }
        }
    } while ((res < 0) && (errno == EINTR));
    return res;
}

ssize_t xqc_server_mp_write_mmsg(uint64_t path_id,
    const struct iovec *msg_iov, unsigned int vlen,
    const struct sockaddr *peer_addr, socklen_t peer_addrlen, void *user)
{
    return xqc_server_write_mmsg(msg_iov, vlen, peer_addr, peer_addrlen, user);
}

void
xqc_api_svr_parse_args(int argc, char *argv[], xqc_api_svr_args_t *args)
{
    int ch = 0;
    while ((ch = getopt(argc, argv, "a:bp:c:CD:l:L:6wvk:rdMiPs:R:u:t:F:f:H:")) != -1) {
        switch (ch) {
        /* listen port */
         /* server ip */
        case 'a':
            printf("option addr :%s", optarg);
            snprintf(args->net_cfg.ip, sizeof(args->net_cfg.ip), optarg);
            break;
        case 'p':
            printf("option port :%s", optarg);
            args->net_cfg.port = atoi(optarg);
            break;
        case 'b':
            printf("option sendmmsg :on");
            args->net_cfg.batch = 1;
            break;
        /* congestion control */
        case 'c':
            printf("option cong_ctl :%s", optarg);
            /* r:reno b:bbr c:cubic P:copa */
            switch (*optarg) {
            case 'b':
                args->net_cfg.cc = CC_TYPE_BBR;
                break;
            case 'c':
                args->net_cfg.cc = CC_TYPE_CUBIC;
                break;
            case 'r':
                args->net_cfg.cc = CC_TYPE_RENO;
                break;
            case 'P':
                args->net_cfg.cc = CC_TYPE_COPA;
                break;
            default:
                break;
            }
            break;

        /* pacing */
        case 'C':
            printf("option pacing :%s", "on");
            args->net_cfg.pacing = 1;
            break;

        /* server resource dir */
        case 'D':
            printf("option read dir :%s", optarg);
            //strncpy(args->env_cfg.source_file_dir, optarg, RESOURCE_LEN - 1);
            break;

        /* log level */
        case 'l':
            printf("option log level :%s", optarg);
            args->env_cfg.log_level = optarg[0];
            break;

        /* log event */
        case 'H':
            printf("option log event :%s", optarg);
            args->env_cfg.log_event_level = optarg[0];
            break;

        /* log path */
        case 'L': /* log directory */
            printf("option log directory :%s", optarg);
            snprintf(args->env_cfg.log_path, sizeof(args->env_cfg.log_path), "%s", optarg);
            break;

        /* ipv6 */
        case '6': //IPv6
            printf("option IPv6 :%s", "on");
            args->net_cfg.afi = AF_INET6;
            break;
        
        case 'v': //performance
            printf("option directly send :%s", "on");
            args->env_cfg.direct_send = 1;
            break;

        /* key out path */
        case 'k': /* key out path */
            printf("option key output file: %s", optarg);
            args->env_cfg.key_output_flag = 1;
            strncpy(args->env_cfg.key_out_path, optarg, sizeof(args->env_cfg.key_out_path) - 1);
            break;

        /* retry */
        case 'r':
            printf("option validate addr with retry packet");
            args->quic_cfg.retry_on = 1;
            break;

        case 'd':
            printf("option dummpy mode on");
            args->quic_cfg.dummy_mode = 1;
            break;

        case 'i':
            printf("set interop mode");
            args->quic_cfg.is_interop_mode = 1;
            break;

        case 'M':
            printf("option multipath enabled");
            args->quic_cfg.multipath = 1;
            break;

        case 'V':
            printf("option multipath version: %s", optarg);
            args->quic_cfg.multipath_version = atoi(optarg);
            break;

        case 'P':
            printf("option ACK_MP on any path enabled");
            args->quic_cfg.mp_ack_on_any_path = 1;
            break;

        case 's':
            printf("option scheduler: %s", optarg);
            strncpy(args->quic_cfg.mp_sched, optarg, 32);
            break;

        case 'R':
            printf("option reinjection: %s", optarg);
            args->quic_cfg.reinjection = atoi(optarg);
            break;

        case 'u': /* key update packet threshold */
            printf("key update packet threshold: %s", optarg);
            args->quic_cfg.keyupdate_pkt_threshold = atoi(optarg);
            break;

        case 't': /* key update packet threshold */
            printf("least Available cid counts: %s", optarg);
            args->quic_cfg.least_available_cid_count = atoi(optarg);
            break;

        case 'F':
            printf("MTU size: %s", optarg);
            args->quic_cfg.max_pkt_sz = atoi(optarg);
            break;

        case 'f':
            printf("option fec: on fec rate: %s", optarg);
            args->quic_cfg.enable_fec = 1;
            args->quic_cfg.fec_code_rate = atoi(optarg);
            break;
        case 'w': /* Write received body to file. */
            printf("option save body on");
            //snprintf(gwrite_file, sizeof(gwrite_file), optarg);
            args->quic_cfg.gsave_body = 1;
            break;

        default:
            printf("other option :%c", ch);
            xqc_api_svr_usage(argc, argv);
            exit(0);
        }
    }
}

static ssize_t
qc_server_cid_generate(const xqc_cid_t *ori_cid, uint8_t *cid_buf, size_t cid_buflen, void *engine_user_data)
{
    ssize_t              cid_buf_index = 0, i;
    ssize_t              cid_len, sid_len, nonce_len;
    xqc_quic_lb_ctx_t   *quic_lb_ctx;
    xqc_flag_t           encrypt_cid_on;
    uint8_t              out_buf[XQC_MAX_CID_LEN];
    xqc_api_svr_ctx_t   *ctx = (xqc_api_svr_ctx_t *)engine_user_data;
    quic_lb_ctx = &(ctx->quic_lb_ctx);
    cid_len = quic_lb_ctx->cid_len;
    sid_len = quic_lb_ctx->sid_len;
    nonce_len = cid_len - sid_len - XQC_FIRST_OCTET;

    if (sid_len < 0 || sid_len > cid_len || cid_len > cid_buflen) {
        return XQC_ERROR;
    }

    cid_buf[cid_buf_index] = quic_lb_ctx->conf_id;
    cid_buf_index += XQC_FIRST_OCTET;

    memcpy(cid_buf + cid_buf_index, quic_lb_ctx->sid_buf, sid_len);
    cid_buf_index += sid_len;

    for (i = cid_buf_index; i < cid_len; i++) {
        cid_buf[i] = (uint8_t)rand();
    }

    memcpy(out_buf, cid_buf, cid_len);

    encrypt_cid_on = quic_lb_ctx->lb_cid_enc_on;
    if (encrypt_cid_on) {
        int res = xqc_lb_cid_encryption(cid_buf, sid_len + nonce_len, out_buf, XQC_MAX_CID_LEN, quic_lb_ctx->lb_cid_key, XQC_LB_CID_KEY_LEN, ctx->engine);
        if (res != XQC_OK) {
            if (ctx->engine)
            xqc_log(ctx->engine->log, XQC_LOG_ERROR,"||xquic|lb-cid encryption error|");
            return -XQC_EENCRYPT_LB_CID;
        }
    }

    memcpy(cid_buf, out_buf, cid_len);

    return cid_len;

}

void
xqc_api_svr_init_callback(xqc_engine_callback_t *cb, xqc_transport_callbacks_t *transport_cbs,
    xqc_api_svr_args_t* args)
{
    static xqc_engine_callback_t callback = {
        .set_event_timer = xqc_api_svr_set_event_timer,
        .log_callbacks = {
            .xqc_log_write_err = xqc_api_svr_write_log_file,
            .xqc_log_write_stat = xqc_api_svr_write_log_file,
            .xqc_qlog_event_write = xqc_api_svr_write_qlog_file
        },
        .keylog_cb = xqc_api_svr_keylog_cb,
        //.cid_generate_cb = qc_server_cid_generate,
    };


    static xqc_transport_callbacks_t tcb = {
        .server_accept = xqc_api_svr_accept,
        .server_refuse = xqc_api_svr_refuse,
        .write_socket = xqc_server_write_socket,
        .write_socket_ex = xqc_server_write_socket_ex,//qc_svr_socket_write_ex
        .conn_update_cid_notify = xqc_api_svr_conn_update_cid_notify,
    		.stateless_reset = xqc_api_svr_stateless_reset,
    		.conn_peer_addr_changed_notify = xqc_api_svr_conn_peer_addr_changed_notify,
    		.path_peer_addr_changed_notify = xqc_api_svr_path_peer_addr_changed_notify,
    		.path_removed_notify = xqc_api_svr_path_removed_notify,
    };

#if 0
	xqc_transport_callbacks_t tcbs = {
		  .server_accept = xqc_server_accept,
		  .server_refuse = xqc_server_refuse,
		  .write_socket = xqc_server_write_socket,
		  .write_socket_ex = xqc_server_write_socket_ex,
		  .conn_update_cid_notify = xqc_server_conn_update_cid_notify,
		  .stateless_reset = xqc_server_stateless_reset,
		  .conn_peer_addr_changed_notify = xqc_server_conn_peer_addr_changed_notify,
		  .path_peer_addr_changed_notify = xqc_server_path_peer_addr_changed_notify,
		  .path_removed_notify = xqc_server_path_removed_notify,
	  };
		 
#endif
    *cb = callback;
    *transport_cbs = tcb;
}

/* init server ctx */
void
xqc_api_svr_init_ctx(xqc_api_svr_ctx_t *ctx, xqc_api_svr_args_t *args)
{
    memset(ctx, 0, sizeof(xqc_api_svr_ctx_t));
    ctx->current_fd = -1;
    ctx->args = args;
    xqc_api_svr_open_log_file(ctx);
    xqc_api_svr_open_keylog_file(ctx);
}

/* init ssl config */
void
xqc_api_svr_init_ssl_config(xqc_engine_ssl_config_t *cfg, xqc_api_svr_args_t *args)
{
    cfg->private_key_file = args->env_cfg.priv_key_path;
    cfg->cert_file = args->env_cfg.cert_pem_path;
    cfg->ciphers = args->quic_cfg.cipher_suit;
    cfg->groups = args->quic_cfg.groups;

    if (args->quic_cfg.stk_len <= 0) {
        cfg->session_ticket_key_data = NULL;
        cfg->session_ticket_key_len = 0;

    } else {
        cfg->session_ticket_key_data = args->quic_cfg.stk;
        cfg->session_ticket_key_len = args->quic_cfg.stk_len;
    }
}

void
xqc_api_svr_init_conn_settings(xqc_engine_t *engine, xqc_api_svr_args_t *args)
{
    xqc_cong_ctrl_callback_t ccc = {0};
    memset(&ccc, 0, sizeof(xqc_cong_ctrl_callback_t));
    ccc = xqc_bbr2_cb;
#if 0
    xqc_cong_ctrl_callback_t cong_ctrl;
    uint32_t cong_flags = 0;
    if (c_cong_ctl == 'b') {
        cong_ctrl = xqc_bbr_cb;
        cong_flags = XQC_BBR_FLAG_NONE;
#if XQC_BBR_RTTVAR_COMPENSATION_ENABLED
        if (c_cong_plus) {
            cong_flags |= XQC_BBR_FLAG_RTTVAR_COMPENSATION;
        }
#endif
    }
#ifdef XQC_ENABLE_RENO
    else if (c_cong_ctl == 'r') {
        cong_ctrl = xqc_reno_cb;
    }
#endif
    else if (c_cong_ctl == 'c') {
        cong_ctrl = xqc_cubic_cb;
    }
#ifdef XQC_ENABLE_BBR2
    else if (c_cong_ctl == 'B') {
        cong_ctrl = xqc_bbr2_cb;
#if XQC_BBR2_PLUS_ENABLED
        if (c_cong_plus) {
            cong_flags |= XQC_BBR2_FLAG_RTTVAR_COMPENSATION;
            cong_flags |= XQC_BBR2_FLAG_FAST_CONVERGENCE;
        }
#endif
    }
#endif
#ifdef XQC_ENABLE_UNLIMITED
    else if (c_cong_ctl == 'u') {
        cong_ctrl = xqc_unlimited_cc_cb;

    } 
#endif
#ifdef XQC_ENABLE_COPA
    else if (c_cong_ctl == 'P') {
        cong_ctrl = xqc_copa_cb;

    }
#endif
    else {
        if (engine)
        xqc_log(engine->log, XQC_LOG_DEBUG,"|unknown cong_ctrl, option is b, r, c, u");
        return -1;
    }
    if (engine)
    xqc_log(engine->log, XQC_LOG_DEBUG,"|congestion control flags: %x", cong_flags);
if (strncmp("bbr2+", optarg, 5) == 0
    || strncmp("bbr+", optarg, 4) == 0)
{
    c_cong_plus = 1;
}
 if (c_cong_plus) {
    cong_flags |= XQC_BBR_FLAG_RTTVAR_COMPENSATION;
}
#endif
    switch (args->net_cfg.cc) {
    case CC_TYPE_BBR:
        ccc = xqc_bbr2_cb;
        break;
    case CC_TYPE_CUBIC:
        ccc = xqc_cubic_cb;
        break;
#ifdef XQC_ENABLE_COPA
    case CC_TYPE_COPA:
        ccc = xqc_copa_cb;
        break;
#endif
#ifdef XQC_ENABLE_RENO
    case CC_TYPE_RENO:
        ccc = xqc_reno_cb;
        break;
#endif
    default:
        break;
    }

    xqc_scheduler_callback_t sched = {0};
    memset(&sched, 0, sizeof(xqc_scheduler_callback_t));
    if (strncmp(args->quic_cfg.mp_sched, "minrtt", strlen("minrtt")) == 0) {
        sched = xqc_minrtt_scheduler_cb;

    } if (strncmp(args->quic_cfg.mp_sched, "backup", strlen("backup")) == 0) {
        sched = xqc_backup_scheduler_cb;

    } else {
#ifdef XQC_ENABLE_MP_INTEROP
        sched = xqc_interop_scheduler_cb;
#endif
    }

    /* init connection settings */
    xqc_conn_settings_t conn_settings = {
        .pacing_on  =   args->net_cfg.pacing,
        .ping_on  =   args->net_cfg.ping_on,
        .cong_ctrl_callback = ccc,
        .cc_params = {
            .customize_on = 1,
            .init_cwnd = 32,
            .bbr_enable_lt_bw = args->net_cfg.bbr_enable_lt_bw,//1,
            .copa_delta_ai_unit = 1.0, 
            .copa_delta_base = 0.05,
        },
        .spurious_loss_detect_on = 0,//1,
        .init_idle_time_out = (args->net_cfg.conn_timeout > 0)?(args->net_cfg.conn_timeout):300,//300 msecs
        .enable_multipath = args->quic_cfg.multipath,
        .multipath_version = args->quic_cfg.multipath_version,
        .mp_ack_on_any_path = args->quic_cfg.mp_ack_on_any_path,
        .scheduler_callback = sched,
        .reinj_ctl_callback = xqc_deadline_reinj_ctl_cb,
        .mp_enable_reinjection = 0,
        .standby_path_probe_timeout = 1000,
        .keyupdate_pkt_threshold = args->quic_cfg.keyupdate_pkt_threshold,
        .least_available_cid_count = args->quic_cfg.least_available_cid_count,
        .is_interop_mode = args->quic_cfg.is_interop_mode,
        .max_pkt_out_size = args->quic_cfg.max_pkt_sz,
        .adaptive_ack_frequency = 1,
        .anti_amplification_limit = 4,
        .marking_reinjection = 1,
        .enable_encode_fec = 0,
        .enable_decode_fec =0,
#ifdef XQC_PROTECT_POOL_MEM
        .protect_pool_mem = 1,
#endif
       /* 
        * fec option:
        * 0: don't support fec
        * 1: supports fec 
        */
        // uint64_t                    enable_encode_fec;
        // uint64_t                    enable_decode_fec;
        // xqc_fec_params_t            fec_params;
        // xqc_fec_code_callback_t     fec_encode_callback;
        // xqc_fec_code_callback_t     fec_decode_callback;
    };
     /* enable_reinjection */
     if (args->quic_cfg.reinjection & XQC_REINJ_UNACK_AFTER_SCHED) {
        conn_settings.reinj_ctl_callback    = xqc_default_reinj_ctl_cb;
        conn_settings.mp_enable_reinjection = XQC_REINJ_UNACK_AFTER_SCHED;

    } else if (args->quic_cfg.reinjection & XQC_REINJ_UNACK_AFTER_SCHED) {
        conn_settings.reinj_ctl_callback    = xqc_deadline_reinj_ctl_cb;
        conn_settings.mp_enable_reinjection = XQC_REINJ_UNACK_AFTER_SCHED;

    } else if (args->quic_cfg.reinjection & XQC_REINJ_UNACK_AFTER_SEND) {
        conn_settings.reinj_ctl_callback    = xqc_dgram_reinj_ctl_cb;
        conn_settings.mp_enable_reinjection = XQC_REINJ_UNACK_AFTER_SEND;
        conn_settings.scheduler_callback    = xqc_rap_scheduler_cb;
    }
     // if (g_mp_backup_mode) {
    //     conn_settings.scheduler_callback = xqc_backup_scheduler_cb;
    // }
    if (args->quic_cfg.enable_fec) { //xqc_engine_create 已经分配默认值
        conn_settings.enable_encode_fec = args->quic_cfg.enable_fec;
        conn_settings.enable_decode_fec = args->quic_cfg.enable_fec;
        xqc_fec_params_t fec_params;
        memset(&fec_params, 0, sizeof(xqc_fec_params_t));
        xqc_fec_schemes_e fec_schemes[XQC_FEC_MAX_SCHEME_NUM] = {XQC_XOR_CODE, XQC_REED_SOLOMON_CODE, XQC_PACKET_MASK_CODE};
        for (xqc_int_t i = 0; i < XQC_FEC_MAX_SCHEME_NUM-2; i++) {
            fec_params.fec_encoder_schemes[i] = fec_schemes[i];
            fec_params.fec_decoder_schemes[i] = fec_schemes[i];
        }
        fec_params.fec_encoder_schemes_num = 3;
        fec_params.fec_decoder_schemes_num = 3;//fec_schemes[3]
        fec_params.fec_code_rate = (float)(args->quic_cfg.fec_code_rate/100.0);//75
        fec_params.fec_ele_bit_size = (args->quic_cfg.fec_ele_bit_size != 0) ? args->quic_cfg.fec_ele_bit_size : fec_params.fec_ele_bit_size;
        fec_params.fec_max_symbol_num_per_block = (args->quic_cfg.fec_max_symbol_num_per_block != 0) ? args->quic_cfg.fec_max_symbol_num_per_block : fec_params.fec_max_symbol_num_per_block;
        fec_params.fec_max_symbol_size = (args->quic_cfg.fec_max_symbol_size != 0) ? args->quic_cfg.fec_max_symbol_size : fec_params.fec_max_symbol_size;//3
        fec_params.fec_protected_frames = (args->quic_cfg.fec_protected_frames != 0) ? args->quic_cfg.fec_protected_frames : fec_params.fec_protected_frames;
        fec_params.fec_max_window_size = (args->quic_cfg.fec_max_window_size != 0) ? args->quic_cfg.fec_max_window_size :fec_params.fec_max_window_size;//QUIC_FEC_MAX_BLOCKS 10
        //fec_params.fec_mp_mode = XQC_FEC_MP_USE_STB;
        conn_settings.fec_params = fec_params;
       // conn_settings.scheduler_callback = xqc_backup_fec_scheduler_cb;
    }

    xqc_server_set_conn_settings(engine, &conn_settings);
}


int
xqc_api_svr_init_alpn_ctx(xqc_api_svr_ctx_t *ctx, xqc_srv_app_alpn_opt_t *ap_cbs)
{
    int ret = 0;

    xqc_hq_callbacks_t hq_cbs = {
        .hqc_cbs = {
            .conn_create_notify = xqc_api_svr_hq_conn_create_notify,
            .conn_close_notify = xqc_api_svr_hq_conn_close_notify,
            .conn_handshake_finished = xqc_api_svr_hq_conn_handshake_finished,
        },
        .hqr_cbs = {
            .req_create_notify = xqc_api_svr_hq_req_create_notify,
            .req_close_notify = xqc_api_svr_hq_req_close_notify,
            .req_read_notify = xqc_api_svr_hq_req_read_notify,
            .req_write_notify = xqc_api_svr_hq_req_write_notify,
            .rcv_data_app = ap_cbs->rcv_data_cb,
            .snd_data_app = ap_cbs->snd_data_cb,
        }
    };

    /* init hq context */
    ret = xqc_hq_ctx_init(ctx->engine, &hq_cbs);
    if (ret != XQC_OK) {
        if (ctx->engine)
        xqc_log(ctx->engine->log, XQC_LOG_ERROR,"|init hq context error, ret: %d", ret);
        return ret;
    }

    xqc_h3_callbacks_t h3_cbs = {
        .h3c_cbs = {
            .h3_conn_create_notify = xqc_api_svr_h3_conn_create_notify,
            .h3_conn_close_notify = xqc_api_svr_h3_conn_close_notify,
            .h3_conn_handshake_finished = xqc_api_svr_h3_conn_handshake_finished,
        },
        .h3r_cbs = {
            .h3_request_create_notify = xqc_api_svr_h3_request_create_notify,
            .h3_request_close_notify = xqc_api_svr_h3_request_close_notify,
            .h3_request_read_notify = xqc_api_svr_h3_request_read_notify,
            .h3_request_write_notify = xqc_api_svr_h3_request_write_notify,
            .rcv_data_app = ap_cbs->rcv_data_cb_h3,
            .snd_data_app = ap_cbs->snd_data_cb_h3,
        }
    };

    /* init http3 context */
    ret = xqc_h3_ctx_init(ctx->engine, &h3_cbs);
    if (ret != XQC_OK) {
        if (ctx->engine)
        xqc_log(ctx->engine->log, XQC_LOG_ERROR,"|init h3 context error, ret: %d", ret);
        return ret;
    }
        /* register transport callbacks */
    // xqc_app_proto_callbacks_t trans_cbs = {
    //     .conn_cbs = {
    //         .conn_create_notify = xqc_server_conn_create_notify,
    //         .conn_close_notify = xqc_server_conn_close_notify,
    //         .conn_handshake_finished = xqc_server_conn_handshake_finished,
    //     },
    //     .stream_cbs = {
    //         .stream_write_notify = xqc_server_stream_write_notify,
    //         .stream_read_notify = xqc_server_stream_read_notify,
    //         .stream_create_notify = xqc_server_stream_create_notify,
    //         .stream_close_notify = xqc_server_stream_close_notify,
    //     },
    //     .dgram_cbs = {
    //         .datagram_acked_notify = xqc_server_datagram_acked_callback,
    //         .datagram_lost_notify = xqc_server_datagram_lost_callback,
    //         .datagram_read_notify = xqc_server_datagram_read_callback,
    //         .datagram_write_notify = xqc_server_datagram_write_callback,
    //         .datagram_mss_updated_notify = xqc_server_datagram_mss_updated_callback,
    //     },
    // };
    // xqc_engine_register_alpn(ctx->engine, XQC_ALPN_TRANSPORT, strlen(XQC_ALPN_TRANSPORT), &trans_cbs, NULL);
    return ret;
}

/* init xquic server engine xqc_api_svr_init_xquic_engine*/
int
qc_svr_engine_create_reg(xqc_api_svr_ctx_t *ctx, xqc_api_svr_args_t *args, xqc_srv_app_alpn_opt_t *ap_cbs)
{
    /* init engine ssl config */
    xqc_engine_ssl_config_t engine_ssl_config;
    memset(&engine_ssl_config, 0, sizeof(engine_ssl_config));
    xqc_api_svr_init_ssl_config(&engine_ssl_config, args);

    /* init engine callbacks */
    xqc_engine_callback_t callback;
    xqc_transport_callbacks_t transport_cbs;
    memset(&callback, 0, sizeof(xqc_engine_callback_t));
    memset(&transport_cbs, 0, sizeof(xqc_transport_callbacks_t));
    xqc_api_svr_init_callback(&callback, &transport_cbs, args);

    /* init engine config */
    xqc_config_t config;
    /*
    config.cid_negotiate = 1;
    config.cid_len = XQC_MAX_CID_LEN;
    */
    if (xqc_engine_get_default_config(&config, XQC_ENGINE_SERVER) < 0) {
        return XQC_ERROR;
    }
    //config.enable_h3_ext = 1;
    config.cfg_log_event = 0;//默认关闭log event
    /*
    if (args->env_cfg.log_event_level) {
        switch (args->env_cfg.log_event_level) {
        case 's': config.cfg_qlog_importance = EVENT_IMPORTANCE_SELECTED; config.cfg_log_event = 1; break;
        case 'c': config.cfg_qlog_importance = EVENT_IMPORTANCE_CORE; config.cfg_log_event = 1; break;
        case 'b': config.cfg_qlog_importance = EVENT_IMPORTANCE_BASE; config.cfg_log_event = 1; break;
        case 'e': config.cfg_qlog_importance = EVENT_IMPORTANCE_EXTRA; config.cfg_log_event = 1; break;
        case 'r': config.cfg_qlog_importance = EVENT_IMPORTANCE_REMOVED; config.cfg_log_event = 1; break;
        default: config.cfg_qlog_importance = EVENT_IMPORTANCE_EXTRA; config.cfg_log_event = 1; break;
        }
    }*/

    switch (args->env_cfg.log_level) {
    case QC_LOG_DEBUG:
        config.cfg_log_level = XQC_LOG_DEBUG;
        config.cfg_qlog_importance = EVENT_IMPORTANCE_BASE; config.cfg_log_event = 1;
        break;
    case QC_LOG_INFO:
        config.cfg_log_level = XQC_LOG_INFO;
        config.cfg_qlog_importance = EVENT_IMPORTANCE_CORE; config.cfg_log_event = 1;
        break;
    case QC_LOG_WARN:
        config.cfg_log_level = XQC_LOG_WARN;
        config.cfg_qlog_importance = EVENT_IMPORTANCE_SELECTED; config.cfg_log_event = 1;
        break;
    case QC_LOG_ERR:
        config.cfg_log_level = XQC_LOG_ERROR;
        config.cfg_qlog_importance = EVENT_IMPORTANCE_SELECTED; config.cfg_log_event = 1;
        break;
    default:
        config.cfg_log_level = XQC_LOG_ERROR;
        break;
    }
    if (args->net_cfg.batch == 1) {
        transport_cbs.write_mmsg = xqc_server_write_mmsg,
        transport_cbs.write_mmsg_ex = xqc_server_mp_write_mmsg;
        config.sendmmsg_on = 1;
    }

    /* create server engine */
    ctx->engine = xqc_engine_create(XQC_ENGINE_SERVER, &config, &engine_ssl_config,
                                    &callback, &transport_cbs, ctx);
    if (ctx->engine == NULL) {
        //xqc_log(ctx->engine->log, XQC_LOG_ERROR,"|xqc_engine_create error");
        return -1;
    }

    /* init server connection settings */
    xqc_api_svr_init_conn_settings(ctx->engine, args);

    if (xqc_api_svr_init_alpn_ctx(ctx, ap_cbs) < 0) {
        if (ctx->engine)
        xqc_log(ctx->engine->log, XQC_LOG_ERROR,"|init alpn ctx error!");
        return -1;
    }

   /* for lb cid generate */
    //memcpy(ctx.quic_lb_ctx.sid_buf, g_sid, g_sid_len);
    //memcpy(ctx.quic_lb_ctx.lb_cid_key, g_lb_cid_enc_key, XQC_LB_CID_KEY_LEN);
    ctx->quic_lb_ctx.lb_cid_enc_on = 0;//g_lb_cid_encryption_on;
    ctx->quic_lb_ctx.sid_len = 0;//g_sid_len;
    ctx->quic_lb_ctx.conf_id = 0;
    ctx->quic_lb_ctx.cid_len = XQC_MAX_CID_LEN;
    return 0;
}


#if 0
void stop(int signo)
{
    event_base_loopbreak(eb);
    xqc_engine_destroy(ctx.engine);
    fflush(stdout);
    exit(0);
}
#endif

void
th3_api_proxy_sig_hndlr(int signo) {
    //if (signo == SIGTERM) {
    return;
//     if(eb == NULL) {
//         return;
//     }
//     event_base_loopbreak(eb);
//     qc_engine_destroy_dereg(svr_ctx->engine);
//     qc_svr_free(svr_ctx);
//     exit(0);
}

/*
释放server资源
*/
void
qc_svr_free(xqc_api_svr_ctx_t *ctx)
{
    xqc_api_svr_close_keylog_file(ctx);
    xqc_api_svr_close_log_file(ctx);
    if (ctx->args) {
        xqc_free(ctx->args);
        ctx->args = NULL;
    }
    if (ctx->ev_engine) {
        event_free(ctx->ev_engine);
        ctx->ev_engine = NULL;
    }
    if(ctx->ev_socket) {
        event_free(ctx->ev_socket);
        ctx->ev_socket = NULL;
    }
    if (ctx->eb) {
        event_base_free(ctx->eb);
        ctx->eb = NULL;
    }
    if (ctx->fd > 0) {
        close(ctx->fd);
        ctx->fd = -1;
    }
    //close(ctx->fd6);
    xqc_free(ctx);
    return;
}

/*
server初始化
1. 初始化环境
2. 初始化
1.内存管理：数据包缓冲, 连接信息
2.日志管理：debug info error log
3.配置/session管理：服务器地址，端口号, 拥塞控制参数，连接超时时间, 会话状态，会话参数，body size，默认配置等
4.加密初始化TLS/SSL
5.命令行参数
*/
void qc_svr_init(xqc_api_svr_args_t **srv_cfg, xqc_api_svr_ctx_t **ctx,
                    const char* val, config_update_callback config_update_cb,
                    void *handler) {
    /* init env if necessary */
    if (*ctx == NULL) {
        *ctx = (xqc_api_svr_ctx_t *)xqc_malloc(sizeof(xqc_api_svr_ctx_t));
    }
    if (*srv_cfg == NULL) {
        *srv_cfg = (xqc_api_svr_args_t *)xqc_malloc(sizeof(xqc_api_svr_args_t));
    }
    if (*ctx == NULL || *srv_cfg == NULL) {
        //printf("malloc error");
        return;
    }
    memset(*ctx, 0, sizeof(xqc_api_svr_ctx_t));
    memset(*srv_cfg, 0, sizeof(xqc_api_svr_args_t));
    xqc_platform_init_env();
    (*srv_cfg)->quic_cfg.config_update_cb = NULL;
    // signal(SIGTERM, stop);
    // signal(SIGINT, stop);
    if (handler != NULL) {
        signal(SIGTERM, handler);
        signal(SIGINT, handler);
    } else {
        signal(SIGTERM, th3_api_proxy_sig_hndlr);
        signal(SIGINT, th3_api_proxy_sig_hndlr);
    }
	  /* get input server args */
    xqc_api_svr_init_args(*srv_cfg);
	  xqc_api_svr_init_ctx(*ctx, *srv_cfg);
    if (val != NULL && config_update_cb != NULL) {
        (*srv_cfg)->quic_cfg.config_update_cb = config_update_cb;
        (*srv_cfg)->quic_cfg.config_update_cb(*ctx, val);
    } else {
        (*srv_cfg)->quic_cfg.config_update_cb = NULL;
    }
    return;
}	

// int qc_svr_engine_create_reg(xqc_api_svr_ctx_t *ctx, xqc_api_svr_args_t *args,
//                              xqc_srv_app_alpn_opt_t *ap_cbs) {
//     if (xqc_api_svr_init_xquic_engine(ctx, args, ap_cbs) < 0) {
//         return -1;
//     }
//     return 0;
// }

int qc_svr_socket_create(xqc_api_svr_ctx_t *ctx, xqc_api_svr_args_t *args) {
	  int ret = xqc_api_svr_create_socket(ctx, &args->net_cfg);
    if (ret < 0) {
        if (ctx->engine)
        xqc_log(ctx->engine->log, XQC_LOG_ERROR,"|xqc_create_socket error");
    }
	  return ret;
}

int qc_svr_engine_destroy_dereg(xqc_api_svr_ctx_t *ctx) {
    int ret = 0;
    ret = xqc_hq_ctx_destroy(ctx->engine);
    if (0 != ret) {
        if (ctx->engine)
        xqc_log(ctx->engine->log, XQC_LOG_ERROR,"|xqc_hq_ctx_destroy error");
        return ret;
    }
    ret = xqc_h3_ctx_destroy(ctx->engine);
    if (0 != ret) {
        if (ctx->engine)
        xqc_log(ctx->engine->log, XQC_LOG_ERROR,"|xqc_h3_ctx_destroy error");
        return ret;
    }
    xqc_engine_destroy(ctx->engine);
    qc_svr_free(ctx);
    return ret;
}
