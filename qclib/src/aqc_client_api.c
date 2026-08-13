/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#define _GNU_SOURCE

#include "src/http3/xqc_h3_request.h"
#include "src/transport/xqc_conn.h"
#include "src/transport/xqc_engine.h"
#include <xquic/xquic_typedef.h>
#include <xquic/xqc_http3.h>

#ifdef XQC_SYS_WINDOWS
#pragma comment(lib,"ws2_32.lib")
#pragma comment(lib,"event.lib")
#pragma comment(lib, "Iphlpapi.lib")
#pragma comment(lib, "Bcrypt.lib")
#include "../tests/getopt.h"
#else
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <unistd.h>
#include <netdb.h>
#endif

#include "aqclib_api.h"

#define XQC_INTEROP_TLS_GROUPS  "X25519:P-256:P-384:P-521"
//#define OUT_DIR  "ctmp/"
#define SESSION_TICKET_FILE         "session_ticket"
#define TRANSPORT_PARAMS_FILE       "transport_params"
#define TOKEN_FILE                  "token"
#define MAX_REQ_BUF_LEN 1500

// 创建全局变量并初始化
globalLogConfig g_cli_log_cfg = {
    .lock = PTHREAD_MUTEX_INITIALIZER,
    .max_logs = 6,//日志个数
    .max_log_size = 256 * 1024, // 256KB
    .logs_per_process = 2,
    .log_dir = "/logs/rdtrans",
    .log_prefix = "c"
};

long long current_time_millis() {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return tv.tv_sec * 1000LL + tv.tv_usec / 1000;
}
static void
xqc_api_cli_delayed_idle_restart(int fd, short what, void *arg);

void xqc_cli_user_conn_resource_free(xqc_api_cli_user_conn_t *user_conn, xqc_engine_t *engine);

void
xqc_api_cli_continue_send_reqs(xqc_api_cli_user_conn_t *user_conn);
extern int mkdir_p(const char *path);
int
xqc_api_cli_send_requests(xqc_api_cli_user_conn_t *user_conn, 
    xqc_api_cli_args_t *args,
    xqc_api_cli_request_t *reqs, int req_cnt);


int xqc_api_cli_init_user_path(xqc_api_cli_user_conn_t *user_conn, 
    int path_seq, uint64_t path_id);

int
xqc_api_cli_close_task(xqc_api_cli_task_t *task, xqc_engine_t *engine)
{
    if (!task) return 0;
    xqc_api_cli_user_conn_t *user_conn = task->user_conn;
    if (!user_conn || !engine) {
        return 0;
    }
    xqc_cli_user_conn_resource_free(user_conn, engine);
    task->user_conn = NULL;
    return 0;
}

/**
 * [return] 1: all req suc, task finished, 0: still got req underway
 */
void
xqc_api_cli_on_stream_fin(xqc_api_cli_user_stream_t *user_stream)
{
    if (!user_stream || !user_stream->user_conn || !user_stream->user_conn->task || 
        !user_stream->user_conn->ctx || !user_stream->user_conn->ctx->task_ctx.schedule.schedule_info) {
        return;
    }
    xqc_api_cli_task_ctx_t *ctx = &user_stream->user_conn->ctx->task_ctx;
    xqc_api_cli_user_conn_t *user_conn = user_stream->user_conn;
    xqc_api_cli_ctx_t *conn_ctx = user_conn->ctx;
    int task_idx = user_stream->user_conn->task->task_idx;

    /* all reqs are finished, close the connection */
    if (++ctx->schedule.schedule_info[task_idx].req_fin_cnt
        == ctx->tasks[task_idx].req_cnt)
    {
        ctx->schedule.schedule_info[task_idx].fin_flag = 1;
        /* close xquic conn */
        if (conn_ctx->args->quic_cfg.alpn_type == ALPN_H3) {
            xqc_h3_conn_close(conn_ctx->engine, &user_conn->cid);

        } else if (conn_ctx->args->quic_cfg.alpn_type == ALPN_HQ) {
            xqc_hq_conn_close(conn_ctx->engine, user_conn->hqc_handle, &user_conn->cid);
        } else {
            xqc_conn_close(conn_ctx->engine, &user_conn->cid);
        }
    }
    // xqc_log(conn_ctx->engine->log, XQC_LOG_ERROR,"|task[%d], fin_cnt: %d, fin_flag: %d", task_idx, 
    //     ctx->schedule.schedule_info[task_idx].req_fin_cnt,
    //     ctx->schedule.schedule_info[task_idx].fin_flag);
}

/* directly finish a task */
void
qc_api_cli_on_task_finish(xqc_api_cli_ctx_t *ctx, xqc_api_cli_task_t *task)
{
    if (!ctx || !ctx->engine || !task || !ctx->task_ctx.schedule.schedule_info) return;
    xqc_api_cli_close_task(task, ctx->engine);
    ctx->task_ctx.schedule.schedule_info[task->task_idx].status = TASK_STATUS_FINISHED;
    // xqc_log(ctx->engine->log, XQC_LOG_ERROR,"|task finished, total task_req_cnt: %d, req_fin_cnt: %d, req_sent_cnt: %d, "
    //         "req_create_cnt: %d", task->req_cnt, 
    //         ctx->task_ctx.schedule.schedule_info[task->task_idx].req_fin_cnt,
    //         ctx->task_ctx.schedule.schedule_info[task->task_idx].req_sent_cnt,
    //         ctx->task_ctx.schedule.schedule_info[task->task_idx].req_create_cnt);
}

/* directly fail a task */
void
xqc_api_cli_on_task_fail(xqc_api_cli_ctx_t *ctx, xqc_api_cli_task_t *task)
{
    if (!ctx || !task || !ctx->task_ctx.schedule.schedule_info) return;
    ctx->task_ctx.schedule.schedule_info[task->task_idx].status = TASK_STATUS_FAILED;
    if (ctx->engine)
    xqc_log(ctx->engine->log, XQC_LOG_DEBUG,"|task closed, total task_req_cnt: %d, req_fin_cnt: %d, req_sent_cnt: %d, "
           "req_create_cnt: %d", task->req_cnt, 
           ctx->task_ctx.schedule.schedule_info[task->task_idx].req_fin_cnt,
           ctx->task_ctx.schedule.schedule_info[task->task_idx].req_sent_cnt,
           ctx->task_ctx.schedule.schedule_info[task->task_idx].req_create_cnt);
}


/******************************************************************************
 *                   start of engine callback functions                       *
 ******************************************************************************/

void
xqc_api_cli_set_event_timer(xqc_usec_t wake_after, void *eng_user_data)
{
    xqc_api_cli_ctx_t *ctx = (xqc_api_cli_ctx_t *) eng_user_data;
    //xqc_log(ctx->engine->log, XQC_LOG_ERROR,"|xqc_engine_wakeup_after %llu us, now %llu", wake_after, xqc_now());

    struct timeval tv;
    tv.tv_sec = wake_after / 1000000;
    tv.tv_usec = wake_after % 1000000;
    event_add(ctx->ev_engine, &tv);

}

void qc_cleanup_old_logs(globalLogConfig *g_log_config) {
    // 使用系统命令获取所有日志文件并按修改时间排序
    char cmd[512];
    snprintf(cmd, sizeof(cmd),
             "find %s -name '%s*.log*' -type f -printf '%%T@ %%p\\n' | sort -n | head -n -%d | awk '{print $2}'",
              g_log_config->log_dir, g_log_config->log_prefix, g_log_config->max_logs);
    // 执行命令并删除最旧的文件
    FILE *fp = popen(cmd, "r");
    if (fp) {
        char file_path[256];
        while (fgets(file_path, sizeof(file_path), fp)) {
            file_path[strcspn(file_path, "\n")] = 0;
            // 现在可以安全地删除文件
            if (remove(file_path) != 0) {
                perror("Failed to remove file");
            }
        }
        pclose(fp);
    }
}

int
xqc_api_cli_open_log_file(xqc_api_cli_ctx_t *ctx)
{
    ctx->log_fd = open(ctx->log_path, (O_WRONLY | O_APPEND | O_CREAT), 0644);
    if (ctx->log_fd <= 0) {
        return -1;
    }
    qc_cleanup_old_logs(&g_cli_log_cfg);
    return 0;
}

int
xqc_api_cli_close_log_file(xqc_api_cli_ctx_t *ctx)
{
    if (ctx->log_fd <= 0) {
        return -1;
    }
    pthread_mutex_lock(&g_cli_log_cfg.lock);
    close(ctx->log_fd);
    qc_cleanup_old_logs(&g_cli_log_cfg);
    pthread_mutex_unlock(&g_cli_log_cfg.lock);
    return 0;
}

void
xqc_api_cli_write_log_file(xqc_log_level_t lvl, const void *buf, size_t size, void *engine_user_data)
{
    xqc_api_cli_ctx_t *ctx = (xqc_api_cli_ctx_t*)engine_user_data;
    if (ctx->log_fd <= 0) {
        return;
    }
    pthread_mutex_lock(&g_cli_log_cfg.lock);
    //printf("%s", (char *)buf);
    int write_len = write(ctx->log_fd, buf, size);
    if (write_len < 0) {
        if (ctx->engine)
        xqc_log(ctx->engine->log, XQC_LOG_ERROR,"|write log failed, errno: %d", get_sys_errno());
        pthread_mutex_unlock(&g_cli_log_cfg.lock);
        return;
    }
    write_len = write(ctx->log_fd, line_break, 1);
    if (write_len < 0) {
        if (ctx->engine)
        xqc_log(ctx->engine->log, XQC_LOG_ERROR,"|write log failed, errno: %d", get_sys_errno());
    } else {
        ctx->args->env_cfg.log_size += write_len;
    }
    if (ctx->args->env_cfg.cur_log_size >= g_cli_log_cfg.max_log_size) {
        xqc_api_cli_close_log_file(ctx);
        ctx->args->env_cfg.cur_log_index = (ctx->args->env_cfg.cur_log_index+1)%g_cli_log_cfg.logs_per_process;
        xqc_api_cli_open_log_file(ctx);
        ctx->args->env_cfg.cur_log_size = 0;
    }
    pthread_mutex_unlock(&g_cli_log_cfg.lock);
    return;
}

void
xqc_api_cli_write_qlog_file(qlog_event_importance_t imp, const void *buf, size_t size, void *engine_user_data)
{
    xqc_api_cli_ctx_t *ctx = (xqc_api_cli_ctx_t*)engine_user_data;
    if (ctx->log_fd <= 0) {
        return;
    }
    pthread_mutex_lock(&g_cli_log_cfg.lock);
    int write_len = write(ctx->log_fd, buf, size);
    if (write_len < 0) {
        if (ctx->engine)
        xqc_log(ctx->engine->log, XQC_LOG_ERROR,"|write qlog failed, errno: %d", get_sys_errno());
        pthread_mutex_unlock(&g_cli_log_cfg.lock);
        return;
    }
    write_len = write(ctx->log_fd, line_break, 1);
    if (write_len < 0) {
        if (ctx->engine)
        xqc_log(ctx->engine->log, XQC_LOG_ERROR,"|write qlog failed, errno: %d", get_sys_errno());
    } else {
        ctx->args->env_cfg.log_size += write_len;
    }
    if (ctx->args->env_cfg.log_size >= g_cli_log_cfg.max_log_size) {
        xqc_api_cli_close_log_file(ctx);
        ctx->args->env_cfg.cur_log_index = (ctx->args->env_cfg.cur_log_index+1)%g_cli_log_cfg.logs_per_process;
        xqc_api_cli_open_log_file(ctx);
        ctx->args->env_cfg.log_size = 0;
    }
    pthread_mutex_unlock(&g_cli_log_cfg.lock);
    return;
}


int
xqc_api_cli_open_keylog_file(xqc_api_cli_ctx_t *ctx)
{
    if (ctx->args->env_cfg.key_output_flag) {
        ctx->keylog_fd = open(ctx->args->env_cfg.key_out_path, (O_WRONLY | O_APPEND | O_CREAT), 0644);
        if (ctx->keylog_fd <= 0) {
            return -1;
        }
        qc_cleanup_old_logs(&g_cli_log_cfg);
    }
    return 0;
}

int
xqc_api_cli_close_keylog_file(xqc_api_cli_ctx_t *ctx)
{
    if (ctx->args->env_cfg.key_output_flag == 0) {
        return 0;
    }
    if (ctx->keylog_fd <= 0) {
        return -1;
    }
    pthread_mutex_lock(&g_cli_log_cfg.lock);
    close(ctx->keylog_fd);
    ctx->keylog_fd = 0;
    qc_cleanup_old_logs(&g_cli_log_cfg);
    pthread_mutex_unlock(&g_cli_log_cfg.lock);
    return 0;
}

void
xqc_api_cli_keylog_cb(const xqc_cid_t *scid, const char *line, void *engine_user_data)
{
    xqc_api_cli_ctx_t *ctx = (xqc_api_cli_ctx_t*)engine_user_data;

    if (ctx->args->env_cfg.key_output_flag == 0) {
        return;
    }

    if (ctx->keylog_fd <= 0) {
        if (ctx->engine)
        xqc_log(ctx->engine->log, XQC_LOG_ERROR,"|write keys error!");
        return;
    }
    pthread_mutex_lock(&g_cli_log_cfg.lock);
    int write_len = write(ctx->keylog_fd, line, strlen(line));
    if (write_len < 0) {
        if (ctx->engine)
        xqc_log(ctx->engine->log, XQC_LOG_ERROR,"|write keys failed, errno: %d", get_sys_errno());
        pthread_mutex_unlock(&g_cli_log_cfg.lock);
        return;
    }
    write_len = write(ctx->keylog_fd, line_break, 1);
    if (write_len < 0) {
        if (ctx->engine)
        xqc_log(ctx->engine->log, XQC_LOG_ERROR,"|write keys failed, errno: %d", get_sys_errno());
    } else {
        ctx->args->env_cfg.key_log_size += write_len;
    }
    if (ctx->args->env_cfg.key_log_size >= g_cli_log_cfg.max_log_size) {
        xqc_api_cli_close_keylog_file(ctx);
        ctx->args->env_cfg.cur_key_log_index = (ctx->args->env_cfg.cur_key_log_index+1)%g_cli_log_cfg.logs_per_process;
        xqc_api_cli_open_keylog_file(ctx);
        ctx->args->env_cfg.key_log_size = 0;
    }
    pthread_mutex_unlock(&g_cli_log_cfg.lock);
    return;
}


/******************************************************************************
 *                   start of common callback functions                       *
 ******************************************************************************/

void
xqc_api_cli_save_session_cb(const char *data, size_t data_len, void *conn_user_data)
{
    xqc_api_cli_user_conn_t *user_conn = (xqc_api_cli_user_conn_t*)conn_user_data;

    FILE * fp  = fopen(SESSION_TICKET_FILE, "wb");
    int write_size = fwrite(data, 1, data_len, fp);
    if (data_len != write_size) {
        if (user_conn && user_conn->ctx && user_conn->ctx->engine)
        xqc_log(user_conn->ctx->engine->log, XQC_LOG_ERROR,"|save _session_cb error");
        fclose(fp);
        return;
    }
    fclose(fp);
    return;
}


void
xqc_api_cli_save_tp_cb(const char *data, size_t data_len, void *conn_user_data)
{
    xqc_api_cli_user_conn_t *user_conn = (xqc_api_cli_user_conn_t*)conn_user_data;
    FILE * fp = fopen(TRANSPORT_PARAMS_FILE, "wb");
    if (NULL == fp) {
        if (user_conn->ctx && user_conn->ctx->engine)
        xqc_log(user_conn->ctx->engine->log, XQC_LOG_ERROR,"|open file for transport parameter error");
        return;
    }

    int write_size = fwrite(data, 1, data_len, fp);
    if (data_len != write_size) {
        fclose(fp);
        return;
    }
    fclose(fp);
    return;
}


void
xqc_api_cli_save_token(const unsigned char *token, uint32_t token_len, void *conn_user_data)
{
    xqc_api_cli_user_conn_t *user_conn = (xqc_api_cli_user_conn_t*)conn_user_data;

    int fd = open(TOKEN_FILE, O_TRUNC | O_CREAT | O_WRONLY, 0666);
    if (fd < 0) {
        return;
    }

    ssize_t n = write(fd, token, token_len);
    if (n < token_len) {
        close(fd);
        return;
    }
    close(fd);
}

int
xqc_api_cli_read_token(unsigned char *token, unsigned token_len)
{
    int fd = open(TOKEN_FILE, O_RDONLY);
    if (fd < 0) {
        return -1;
    }

    ssize_t n = read(fd, token, token_len);
    close(fd);
    return n;
}

void qc_clnt_conn_socket_destroy(xqc_api_cli_user_conn_t *user_conn, xqc_engine_t *engine) {
    if (!user_conn || !engine) return;
    xqc_connection_t *conn =  xqc_engine_conns_hash_find(engine, &user_conn->cid, 's');
    if (!conn) {
        return;
    }
    xqc_conn_destroy(conn);
    return;
}
const char* sockaddr_to_string(const struct sockaddr *peer_addr, char *buffer, size_t buffer_len) {
    if (peer_addr->sa_family == AF_INET) {
        const struct sockaddr_in *sockaddr_in = (const struct sockaddr_in *)peer_addr;
        return inet_ntop(AF_INET, &sockaddr_in->sin_addr, buffer, buffer_len);
    } else if (peer_addr->sa_family == AF_INET6) {
        const struct sockaddr_in6 *sockaddr_in6 = (const struct sockaddr_in6 *)peer_addr;
        return inet_ntop(AF_INET6, &sockaddr_in6->sin6_addr, buffer, buffer_len);
    } else {
        return NULL; // 不支持的地址族
    }
}
ssize_t
xqc_api_cli_write_socket_ex(uint64_t path_id, const unsigned char *buf, size_t size,
    const struct sockaddr *peer_addr, socklen_t peer_addrlen, void *conn_user_data)
{
    xqc_api_cli_user_conn_t *user_conn = (xqc_api_cli_user_conn_t *)(conn_user_data);
    ssize_t res = 0;
    xqc_api_cli_user_path_t *user_path = NULL;
    int i;
    char ip_str[INET6_ADDRSTRLEN];

    for (i = 0; i < user_conn->total_path_cnt; i++) {
        if (user_conn->paths[i].is_active 
            && user_conn->paths[i].path_id == path_id) 
        {
            user_path = &user_conn->paths[i];
        }
    }

    if (user_path == NULL) {
        // xqc_log(user_conn->ctx->engine->log, XQC_LOG_ERROR,"|path %"PRIu64" is not avaliable!", path_id);
        return XQC_SOCKET_ERROR;
    }

    // xqc_log(user_conn->ctx->engine->log, XQC_LOG_ERROR,"|path %"PRIu64" with fd:%d", path_id, user_path->fd);

    do {
        set_sys_errno(0);
        res = sendto(user_path->fd, buf, size, 0, peer_addr, peer_addrlen);
        if (res < 0) {
            // xqc_log(user_conn->ctx->engine->log, XQC_LOG_ERROR,"|xqc_api_cli_write_socket err %zd %s, fd: %d, buf: %p, size: %zu, "
            //     "server_addr: %s", res, strerror(get_sys_errno()), user_path->fd, buf, size,
            //     user_conn->ctx->args->net_cfg.server_addr);
            if (user_conn->ctx && user_conn->ctx->engine)
            xqc_log(user_conn->ctx->engine->log, XQC_LOG_ERROR, "|xqc_api_cli_write_socket err %zd %s,"
                "fd: %d, buf: %p, size: %zu, server_addr: %s|",
                 res, strerror(get_sys_errno()), user_path->fd, buf, size,
                 sockaddr_to_string((struct sockaddr *)(user_conn->peer_addr), ip_str, sizeof(ip_str)));
            if (get_sys_errno() == EAGAIN) {
                res = XQC_SOCKET_EAGAIN;
            }
        }
        user_path->last_sock_op_time = xqc_now();
    } while ((res < 0) && (get_sys_errno() == EINTR));

    return res;
}


ssize_t
xqc_api_cli_write_socket(const unsigned char *buf, size_t size, const struct sockaddr *peer_addr,
    socklen_t peer_addrlen, void *conn_user_data)
{
    return xqc_api_cli_write_socket_ex(0, buf, size, peer_addr, peer_addrlen, conn_user_data);
}

//#if defined(XQC_SUPPORT_SENDMMSG) && !defined(XQC_SYS_WINDOWS)
ssize_t
xqc_client_write_mmsg(const struct iovec *msg_iov, unsigned int vlen,
    const struct sockaddr *peer_addr, socklen_t peer_addrlen, void *conn_user_data)
{
    const int MAX_SEG = 128;
    int fd = 0;
    xqc_api_cli_user_conn_t *user_conn = (xqc_api_cli_user_conn_t *)conn_user_data;
    ssize_t res = 0;
    for (int i = 0; i < user_conn->total_path_cnt; i++) {
        if (user_conn->paths[i].is_active) {
            fd = user_conn->paths[i].fd;
            if (fd >= 0) {
                break;
            }
        }
    }
    //int fd = user_conn->paths[0].fd;
    struct mmsghdr mmsg[MAX_SEG];
    memset(&mmsg, 0, sizeof(mmsg));
    for (int i = 0; i < vlen; i++) {
        mmsg[i].msg_hdr.msg_iov = (struct iovec *)&msg_iov[i];
        mmsg[i].msg_hdr.msg_iovlen = 1;
    }
    do {
        errno = 0;
        res = sendmmsg(fd, mmsg, vlen, 0);
        if (res < 0) {
            if (user_conn->ctx && user_conn->ctx->engine)
            xqc_log(user_conn->ctx->engine->log, XQC_LOG_ERROR, "|xqc_client_mp_write_mmsg err %zd %s|",
                res, strerror(errno));
            if (errno == EAGAIN) {
                res = XQC_SOCKET_EAGAIN;
            }
        }

    } while ((res < 0) && (get_sys_errno() == EINTR));
    return res;
}

ssize_t
xqc_client_mp_write_mmsg(uint64_t path_id,
    const struct iovec *msg_iov, unsigned int vlen,
    const struct sockaddr *peer_addr, socklen_t peer_addrlen, void *user)
{
    const int MAX_SEG = 128;
    xqc_api_cli_user_conn_t *user_conn = (xqc_api_cli_user_conn_t *)user;
    int fd = user_conn->paths[path_id].fd;
    ssize_t res = 0;
    struct mmsghdr mmsg[MAX_SEG];
    memset(&mmsg, 0, sizeof(mmsg));
    for (int i = 0; i < vlen; i++) {
        mmsg[i].msg_hdr.msg_iov = (struct iovec *)&msg_iov[i];
        mmsg[i].msg_hdr.msg_iovlen = 1;
    }
    do {
        errno = 0;
        //if (TEST_DROP) return vlen;
        res = sendmmsg(fd, mmsg, vlen, 0);
        if (res < 0) {
            if (user_conn->ctx && user_conn->ctx->engine)
            xqc_log(user_conn->ctx->engine->log, XQC_LOG_ERROR, "|xqc_client_mp_write_mmsg err %zd %s|",
                res, strerror(errno));
            if (errno == EAGAIN) {
                res = XQC_SOCKET_EAGAIN;
            }
        }
    } while ((res < 0) && (errno == EINTR));
    return res;
}
//#endif

void
xqc_api_cli_conn_update_cid_notify(xqc_connection_t *conn, const xqc_cid_t *retire_cid,
    const xqc_cid_t *new_cid, void *user_data)
{
    xqc_api_cli_user_conn_t *user_conn = (xqc_api_cli_user_conn_t *)user_data;
    memcpy(&user_conn->cid, new_cid, sizeof(*new_cid));
}

void
xqc_api_cli_conn_create_path(const xqc_cid_t *cid, void *conn_user_data)
{
    xqc_api_cli_user_conn_t *user_conn = conn_user_data;
    xqc_api_cli_ctx_t *ctx = user_conn->ctx;
    uint64_t path_id;
    int ret;
    int backup = 0;
    if (user_conn->total_path_cnt < ctx->args->net_cfg.ifcnt
        && user_conn->total_path_cnt < MAX_PATH_CNT) 
    {

        if (user_conn->total_path_cnt == 1 && ctx->args->quic_cfg.mp_backup) {
            backup = 1;
        }

        ret = xqc_conn_create_path(ctx->engine, &(user_conn->cid), &path_id, backup);
        if (ret < 0) {
            if (ctx->engine)
            xqc_log(ctx->engine->log, XQC_LOG_DEBUG,"|not support mp, xqc_conn_create_path err = %d", ret);
            return;
        }

        if (backup == 1) {
            if (ctx->engine)
            xqc_log(ctx->engine->log, XQC_LOG_DEBUG,"|Init No.%d path (id = %"PRIu64") to STANDBY state", 1, path_id);
        }

        ret = xqc_api_cli_init_user_path(user_conn, user_conn->total_path_cnt, path_id);
        if (ret < 0) {
            xqc_conn_close_path(ctx->engine, &(user_conn->cid), path_id);
            return;
        }

        if ((user_conn->total_path_cnt == 2 && ctx->args->quic_cfg.mp_backup ) || ctx->args->quic_cfg.enable_fec) {
            if (ctx->engine)
            xqc_log(ctx->engine->log, XQC_LOG_DEBUG,"|set No.%d path (id = %"PRIu64") to STANDBY state", 1, path_id);
            xqc_conn_mark_path_standby(ctx->engine, &(user_conn->cid), path_id);
        }
        
    }
}

void
xqc_api_cli_path_removed(const xqc_cid_t *scid, uint64_t path_id,
    void *conn_user_data)
{
    xqc_api_cli_user_conn_t *user_conn = conn_user_data;
    int i;
    for (i = 0; i < user_conn->total_path_cnt; i++) {
        if (user_conn->paths[i].is_active
            && user_conn->paths[i].path_id == path_id)
        {
            user_conn->paths[i].is_active = 0;
            user_conn->active_path_cnt--;
            /* remove event handle */
            if (user_conn->paths[i].ev_socket) {
                event_del(user_conn->paths[i].ev_socket);
                event_free(user_conn->paths[i].ev_socket);
                user_conn->paths[i].ev_socket = NULL;
            }
            event_del(user_conn->paths[i].ev_timeout);
            event_free(user_conn->paths[i].ev_timeout);
            user_conn->paths[i].ev_timeout = NULL;
            /* close socket */
            close(user_conn->paths[i].fd);
            user_conn->paths[i].fd = -1;

            if (user_conn->paths[i].ev_rebind_socket) {
                event_del(user_conn->paths[i].ev_rebind_socket);
                event_free(user_conn->paths[i].ev_rebind_socket);
                user_conn->paths[i].ev_rebind_socket = NULL;
            }

            if (user_conn->paths[i].rebind_fd != -1) {
                close(user_conn->paths[i].rebind_fd);
                user_conn->paths[i].rebind_fd = -1;
            }
            if (user_conn && user_conn->ctx && user_conn->ctx->engine)
            xqc_log(user_conn->ctx->engine->log, XQC_LOG_DEBUG,"|No.%d path removed id = %"PRIu64"", i, path_id);   
        }
    }

}

xqc_int_t 
xqc_api_cli_conn_closing_notify(xqc_connection_t *conn,
    const xqc_cid_t *cid, xqc_int_t err_code, void *conn_user_data)
{
    // xqc_log(conn->log, XQC_LOG_ERROR,"|conn closing: %d", err_code);
    return XQC_OK;
}


/******************************************************************************
 *                       start of hq callback functions                       *
 ******************************************************************************/

int
xqc_api_cli_hq_conn_create_notify(xqc_hq_conn_t *hqc, const xqc_cid_t *cid, void *user_data)
{
    DEBUG;

    // xqc_log(user_conn->ctx->engine->log, XQC_LOG_ERROR,"|xqc_api_cli_hq_conn_create_notify, conn: %p, user_conn: %p", conn, user_data);
    xqc_api_cli_user_conn_t *user_conn = (xqc_api_cli_user_conn_t *)user_data;
    user_conn->hqc_handle = hqc;
    memcpy(&user_conn->cid, cid, sizeof(xqc_cid_t));
    return 0;
}

void xqc_cli_user_conn_resource_free(xqc_api_cli_user_conn_t *user_conn, xqc_engine_t *engine) {
    if (!user_conn || !engine) return;
    int i = 0;
    for (i = 0; i < user_conn->total_path_cnt; i++) {
        if (user_conn->paths[i].is_active) {
            user_conn->paths[i].is_active = 0;
            user_conn->active_path_cnt--;
            /* remove event handle */
            if (user_conn->paths[i].ev_socket) {
                event_del(user_conn->paths[i].ev_socket);
                event_free(user_conn->paths[i].ev_socket);
                user_conn->paths[i].ev_socket = NULL;
            }
            event_del(user_conn->paths[i].ev_timeout);
            event_free(user_conn->paths[i].ev_timeout);
            user_conn->paths[i].ev_timeout = NULL;
            /* close socket */
            close(user_conn->paths[i].fd);
            user_conn->paths[i].fd = -1;
            user_conn->ctx->args->net_cfg.bound_fd = -1;
            if (user_conn->paths[i].ev_rebind_socket) {
                event_del(user_conn->paths[i].ev_rebind_socket);
                event_free(user_conn->paths[i].ev_rebind_socket);
                user_conn->paths[i].ev_rebind_socket = NULL;
            }

            if (user_conn->paths[i].rebind_fd != -1) {
                close(user_conn->paths[i].rebind_fd);
                user_conn->paths[i].rebind_fd = -1;
            }
        }
    }

    if (user_conn->ev_delay_req) {
        event_del(user_conn->ev_delay_req);
        event_free(user_conn->ev_delay_req);
        user_conn->ev_delay_req = NULL;
    }

    if (user_conn->ev_idle_restart) {
        event_del(user_conn->ev_idle_restart);
        event_free(user_conn->ev_idle_restart);
        user_conn->ev_idle_restart = NULL;
    }

    if (user_conn->ev_close_path) {
        event_del(user_conn->ev_close_path);
        event_free(user_conn->ev_close_path);
        user_conn->ev_close_path = NULL;
    }

    if (user_conn->ev_rebinding_p0) {
        event_del(user_conn->ev_rebinding_p0);
        event_free(user_conn->ev_rebinding_p0);
        user_conn->ev_rebinding_p0 =  NULL;
    }

    if (user_conn->ev_rebinding_p1) {
        event_del(user_conn->ev_rebinding_p1);
        event_free(user_conn->ev_rebinding_p1);
        user_conn->ev_rebinding_p1 =  NULL;
    }
    if (user_conn->local_addr) {
        free(user_conn->local_addr);
        user_conn->local_addr = NULL;
        user_conn->local_addrlen = 0;
    }
    if (user_conn->peer_addr) {
        free(user_conn->peer_addr);
        user_conn->peer_addr = NULL;
        user_conn->peer_addrlen = 0;
    }
    if (user_conn->task && user_conn->task->quic_req_stm) {
        free(user_conn->task->quic_req_stm);
        user_conn->task->quic_req_stm = NULL;
    }
    if (user_conn->hqc_handle) {
        user_conn->hqc_handle->user_data = NULL;
    }
}
int
xqc_api_cli_hq_conn_close_notify(xqc_hq_conn_t *hqc, const xqc_cid_t *cid, void *user_data)
{
    DEBUG;
    // xqc_log(user_conn->ctx->engine->log, XQC_LOG_ERROR,"|xqc_api_cli_hq_conn_close_notify, conn: %p, user_conn: %p", conn, user_data);
    if (!user_data) return 0;
    xqc_api_cli_user_conn_t *user_conn = (xqc_api_cli_user_conn_t *) user_data;
    qc_api_cli_on_task_finish(user_conn->ctx, user_conn->task);
    xqc_conn_stats_t stats = xqc_conn_get_stats(user_conn->ctx->engine, cid);
    if (user_conn && user_conn->ctx && user_conn->ctx->engine)
    xqc_log(user_conn->ctx->engine->log, XQC_LOG_DEBUG,"|[Hq-conn-c] send_count:%u, tlp_count:%u, recv_count:%u, srtt:%"PRIu64", early_data_flag:%d, conn_err:%d, ack_info:%s", stats.send_count, stats.tlp_count, stats.recv_count, stats.srtt, stats.early_data_flag, stats.conn_err, stats.ack_info);
    free(user_conn);
    hqc->user_data = NULL;
    return 0;
}

void
xqc_api_cli_hq_conn_handshake_finished(xqc_hq_conn_t *hqc, void *conn_user_data)
{
    DEBUG;
    xqc_api_cli_user_conn_t *user_conn = (xqc_api_cli_user_conn_t *)conn_user_data;
     xqc_conn_stats_t stats = xqc_conn_get_stats(user_conn->ctx->engine, &user_conn->cid);
    // xqc_log(user_conn->ctx->engine->log, XQC_LOG_ERROR,"|0rtt_flag:%d", stats.early_data_flag);
    // xqc_log(user_conn->ctx->engine->log, XQC_LOG_ERROR,"|hqc[%p] handshake finished", hqc);
    //  xqc_h3_conn_send_ping(user_conn->ctx->engine, &user_conn->cid, NULL);
    //  xqc_h3_conn_send_ping(user_conn->ctx->engine, &user_conn->cid, &g_ping_id);
}

int
xqc_api_cli_hq_req_send(xqc_hq_request_t *hqr, xqc_api_cli_user_stream_t *user_stream) {
     ssize_t ret = 0;
     if (user_stream->req->snd_data == NULL) {
        if (user_stream->user_conn && user_stream->user_conn->ctx && user_stream->user_conn->ctx->engine)
        xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_DEBUG,"|user_stream send data NULL!");
        return ret;
     }
     if (user_stream->start_time == 0) {
        user_stream->start_time = xqc_now();
     }
     while(user_stream->req->total_offset < user_stream->req->snd_len) {
        char* send_buf = NULL;
        ssize_t send_len = 0;
        if (user_stream->req->buf_offset < user_stream->send_len) {
            send_buf = user_stream->send_buf + user_stream->req->buf_offset;
            send_len = user_stream->send_len - user_stream->req->buf_offset;
        } else {
            user_stream->req->buf_offset = 0;
            ssize_t remainingDataLen = user_stream->req->snd_len - user_stream->req->total_offset;
            memset(user_stream->send_buf, 0, MAX_REQ_BUF_LEN);
            user_stream->send_len = remainingDataLen > MAX_REQ_BUF_LEN ? MAX_REQ_BUF_LEN : remainingDataLen;
            memcpy(user_stream->send_buf, user_stream->req->snd_data + user_stream->req->buf_offset, user_stream->send_len);
            send_buf = user_stream->send_buf;
            send_len = user_stream->send_len;
        }
        int fin = send_len + user_stream->req->total_offset == user_stream->req->snd_len ? 1 : 0;
        //ret = xqc_api_svr_send_rsp_resource(user_stream, send_buf, send_len, fin);
        //ret = xqc_hq_request_send_req(hqr, send_buf);
        ret = xqc_stream_send(hqr->stream, send_buf,  send_len, fin);

        if (ret > 0) {
            user_stream->req->buf_offset += ret;
            user_stream->req->total_offset += ret;
            user_stream->send_offset += ret;
            //user_stream->send_body_len += ret;
            hqr->sent_cnt = user_stream->req->total_offset;
        } else if (ret == 0) {
            break;
        } else {
            switch (-ret) {
            case XQC_EAGAIN:
                return 0;

            default:
                if (user_stream->user_conn && user_stream->user_conn->ctx && user_stream->user_conn->ctx->engine)
                xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_ERROR,"|send stream failed, ret: %zd", ret);
                return -1;
            }
        }
     }
     return ret;
}

#if 0
{
    ssize_t ret = 0;
    uint8_t once = 0;
    ssize_t need_send = user_stream->req->snd_len-user_stream->req->offset;
    if (user_stream->req->offset == 0) {
        once = 1;
        hqr->send_buf = xqc_malloc(MAX_REQ_BUF_LEN+AQC_HQ_REQUEST_BASE_LEN);
        if (NULL == hqr->send_buf) {
            if (user_stream->user_conn && user_stream->user_conn->ctx && user_stream->user_conn->ctx->engine)
            xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_ERROR,"||request exists on stream|stream_id:%"PRIu64"|", hqr->stream->stream_id);
            return -XQC_EMALLOC;
        }
    }
    if (user_stream->start_time == 0) {
        user_stream->start_time = xqc_now();
    }

    while (need_send > 0) {
        if (user_stream->req->offset != 0) {
            user_stream->send_len = (need_send > MAX_REQ_BUF_LEN) ? (MAX_REQ_BUF_LEN):(need_send);
            memset(user_stream->send_buf, 0, MAX_REQ_BUF_LEN);
            memcpy(user_stream->send_buf, user_stream->req->snd_data + user_stream->req->offset, user_stream->send_len);
        }
        memset(hqr->send_buf, 0, MAX_REQ_BUF_LEN+AQC_HQ_REQUEST_BASE_LEN);
        uint8_t fin = need_send > user_stream->send_len ? 0 : 1;
        size_t max_req_buf_len = user_stream->send_len + AQC_HQ_REQUEST_BASE_LEN;
        /* format HQ request */
        hqr->send_buf_len = snprintf(hqr->send_buf, max_req_buf_len, "%s\r", user_stream->send_buf);
        int rt = xqc_hq_request_send_data(hqr, hqr->send_buf, hqr->send_buf_len, fin);
        ret = (rt > 0) ? (strlen(user_stream->send_buf)):(rt);
        //ret = xqc_stream_send(hqr->stream, user_stream->send_buf, user_stream->send_len, fin);
        //ret = xqc_hq_request_send_req(hqr, user_stream->send_buf);
        if (ret <= 0) {
            if (once == 1) return 0;
            switch (-ret) {
            case XQC_EAGAIN:
                return 0;

            default:
                if (user_stream->user_conn && user_stream->user_conn->ctx && user_stream->user_conn->ctx->engine)
                xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_ERROR,"|send stream failed, ret: %zd", ret);
                return -1;
            }
        } else {
            user_stream->send_offset += ret;
            //user_stream->send_body_len += ret;
            user_stream->req->offset += user_stream->send_len;
        }
        need_send = user_stream->req->snd_len-user_stream->req->offset;
    }
    return ret;
}
#endif

int
xqc_api_cli_hq_req_write_notify(xqc_hq_request_t *hqr, void *req_user_data)
{
    DEBUG;
    ssize_t ret = 0;
    xqc_api_cli_user_stream_t *user_stream = (xqc_api_cli_user_stream_t *)req_user_data;
    if (!user_stream || !user_stream->user_conn || !user_stream->user_conn->ctx ||
        !user_stream->user_conn->ctx->task_ctx.schedule.schedule_info) return 0;
    if (user_stream->req->snd_len > user_stream->send_offset)//总长度和总偏移
    {
        ret = xqc_api_cli_hq_req_send(hqr, user_stream);
        if (ret >= 0 && user_stream->req->snd_len == user_stream->send_offset) {
            if (user_stream->req->snd_data) {
                free(user_stream->req->snd_data);
                user_stream->req->snd_data = NULL;
                user_stream->req = NULL;
            }
        }
        if (ret == user_stream->send_len) {
            user_stream->user_conn->ctx->task_ctx.schedule.schedule_info->req_sent_cnt++;
        }
        // xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_ERROR,"|xqc_api_cli_hq_req_write_notify, user_stream[%p] send_cnt: %d", user_stream, ret);
    }

    return 0;
}

void
xqc_api_path_status_trigger(xqc_api_cli_user_conn_t *user_conn)
{
    xqc_usec_t ts_now = xqc_now(), path_status_time = 0;

    if (user_conn->send_path_standby) {

        /* set initial path standby here */
        if (user_conn->path_status == 0
            && xqc_conn_available_paths(user_conn->ctx->engine, &user_conn->cid) >= 2)
        {
            if (ts_now > user_conn->path_status_time + user_conn->path_status_timer_threshold) {
                xqc_conn_mark_path_standby(user_conn->ctx->engine, &user_conn->cid, 0);
                user_conn->path_status = 1; /* 1:standby */
                user_conn->path_status_time = ts_now;
                if (user_conn && user_conn->ctx && user_conn->ctx->engine)
                xqc_log(user_conn->ctx->engine->log, XQC_LOG_DEBUG,"|mark_path_standby: path_id=0 path_status=%d now=%"PRIu64" pre=%"PRIu64" threshold=%"PRIu64"",
                            user_conn->path_status, ts_now, user_conn->path_status_time, user_conn->path_status_timer_threshold);
            }

        } else if (user_conn->path_status == 1) {

            if (ts_now > user_conn->path_status_time + user_conn->path_status_timer_threshold) {
                xqc_conn_mark_path_available(user_conn->ctx->engine, &user_conn->cid, 0);
                user_conn->path_status = 0; /* 0:available */
                user_conn->path_status_time = ts_now;
                if (user_conn && user_conn->ctx && user_conn->ctx->engine)
                xqc_log(user_conn->ctx->engine->log, XQC_LOG_DEBUG,"|mark_path_available: path_id=0 path_status=%d now=%"PRIu64" pre=%"PRIu64" threshold=%"PRIu64"",
                       user_conn->path_status, ts_now, user_conn->path_status_time, user_conn->path_status_timer_threshold);
            }
        }
    }
}

int
xqc_api_cli_hq_req_read_notify(xqc_hq_request_t *hqr, void *req_user_data)
{
    DEBUG;
    unsigned char fin = 0;
    xqc_api_cli_user_stream_t *user_stream = (xqc_api_cli_user_stream_t *)req_user_data;
    char buff[4096] = {0};
    size_t buff_size = 4096;
    xqc_usec_t last_recv_ts;
    ssize_t last_rcv_sum = 0;
    ssize_t rcv_sum = 0;
    xqc_usec_t last_time = 0;
    int i = 1;

    xqc_api_path_status_trigger(user_stream->user_conn);
    ssize_t read = 0;
    ssize_t read_sum = 0;
    do {
        read = xqc_hq_request_recv_rsp(hqr, buff, buff_size, &fin);
        if (read == -XQC_EAGAIN) {
            break;

        } else if (read < 0) {
            if (user_stream->user_conn && user_stream->user_conn->ctx && user_stream->user_conn->ctx->engine)
            xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_DEBUG,"|xqc_stream_recv error %zd", read);
            return 0;
        }
        read_sum += read;
        user_stream->recv_body_len += read;
        if (!user_stream->user_conn->ctx->args->env_cfg.dis_writefile) {
            // if (user_stream->recv_body_fp) {
            //     int nwrite = fwrite(buff, 1, read, user_stream->recv_body_fp);
            //     if (nwrite != read) {
            //         xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_ERROR,"|fwrite error");
            //         return -1;
            //     }
            //     fflush(user_stream->recv_body_fp);
            // }
            hqr->hqr_cbs->rcv_data_app(buff, read, user_stream, fin);
        } else {
            if (user_stream->recv_reset == 0) {
                xqc_usec_t now = xqc_now();
                user_stream->recv_reset = read;
                user_stream->start_time = now;
                last_recv_ts = now;
                last_rcv_sum = read;
            }
            if (user_stream->user_conn->ctx->args->env_cfg.per_sec_stat) {
                xqc_usec_t now = xqc_now();
                last_time = (last_time == 0) ? now:last_time;
                if ((now - last_time) > 1000000) {
                    if (user_stream->user_conn && user_stream->user_conn->ctx && user_stream->user_conn->ctx->engine)
                    xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_DEBUG,"|[%d s]recving rate: %.3lf Mbps", i,(user_stream->recv_body_len - rcv_sum) * 8.0 / (now - last_time));
                    rcv_sum = user_stream->recv_body_len;
                    last_time = now;
                    i++;
                } else if (fin == 1) {
                    if (user_stream->user_conn && user_stream->user_conn->ctx && user_stream->user_conn->ctx->engine)
                    xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_DEBUG,"|[%d s]recving rate: %.3lf Mbps fin =1 ", i,(user_stream->recv_body_len - rcv_sum) * 8.0 / (now - last_time));
                }
            }
        }
    } while (read > 0 && !fin);

    if (fin) {
        user_stream->recv_fin = 1;
        xqc_usec_t now_us = xqc_now();
        if (!user_stream->user_conn->ctx->args->env_cfg.dis_writefile) {
            // xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_ERROR,"|\033[33m>>>>>>>> request time cost:%"PRIu64" us, speed:%"PRIu64" Mb/s "
            //     ">>>>>>>> user_conn: %p user_stream[%p stream_id %ld], req: %s, send_body_size:%zu, recv_body_size:%zu \033[0m",
            //     now_us - user_stream->start_time,
            //     (user_stream->send_body_len + user_stream->recv_body_len)*8/(now_us - user_stream->start_time), user_stream->user_conn->cid.cid_buf,
            //     user_stream, user_stream->hq_request->stream->stream_id, user_stream->file_name, user_stream->send_body_len, user_stream->recv_body_len);
        } else {
            if (user_stream->user_conn && user_stream->user_conn->ctx && user_stream->user_conn->ctx->engine)
            xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_DEBUG,"|\033[33m>>>>>>>> request time cost:%"PRIu64" us, speed:%"PRIu64" Mb/s "
                ">>>>>>>> user_conn: %p user_stream[%p stream_id %ld], req: %s, send_body_size:%zu, recv_body_size:%zu \033[0m",
                now_us - user_stream->start_time,
                (now_us - user_stream->start_time) == 0 ? 0 : (user_stream->recv_body_len - user_stream->recv_reset) * 8 / (now_us - user_stream->start_time),
                user_stream->user_conn->cid.cid_buf,
                user_stream, user_stream->hq_request->stream->stream_id, user_stream->file_name, user_stream->send_body_len, user_stream->recv_body_len);
            user_stream->recv_reset = 0;
        }
        /* close file */
        if (user_stream->recv_body_fp) {
            fclose(user_stream->recv_body_fp);
            user_stream->recv_body_fp = NULL;
        }

        // xqc_api_cli_on_stream_fin(user_stream);
    }
    return 0;
}


int
xqc_api_cli_hq_req_close_notify(xqc_hq_request_t *hqr, void *req_user_data)
{
    DEBUG;
    // xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_ERROR,"|xqc_api_cli_hq_req_close_notify, stream: %p, user_conn: %p", stream, user_data);
    if (hqr == NULL || req_user_data == NULL) {
        return 0;
    }
    xqc_api_cli_user_stream_t *user_stream = (xqc_api_cli_user_stream_t *)req_user_data;
    
    /* print stats */
    xqc_request_stats_t stats = xqc_hq_request_get_stats(hqr);
    if (user_stream->user_conn && user_stream->user_conn->ctx && user_stream->user_conn->ctx->engine)
    xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_DEBUG,"|\033[33m[Hq-req-c] send_bytes:%zu, recv_bytes:%zu, path_info:%s\n\033[0m", 
           stats.send_body_size, stats.recv_body_size, stats.stream_info);

    /* task schedule */
    xqc_api_cli_continue_send_reqs(user_stream->user_conn);
    xqc_api_cli_on_stream_fin(user_stream);
    if (user_stream->recv_body_fp) {
        fclose(user_stream->recv_body_fp);
    }
    if (user_stream->send_buf) {
        free(user_stream->send_buf);
    }
    free(user_stream);
    return 0;
}


/******************************************************************************
 *                     start of http/3 callback functions                     *
 ******************************************************************************/

ssize_t
xqc_api_cli_h3_request_send(xqc_api_cli_user_stream_t *user_stream)
{
    ssize_t ret = 0;
    uint8_t fin  = 0;
    if (!user_stream->hdr_sent) {
        if (user_stream->req->snd_data == NULL) {
            //xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_ERROR,"|user_stream send data NULL!");
            fin = 1;
        }
        if (user_stream->start_time == 0) {
            user_stream->start_time = xqc_now();
            user_stream->recv_reset = 0;
        }
        ret = xqc_h3_request_send_headers(user_stream->h3_request, &user_stream->h3_hdrs, fin);
        if (ret < 0) {
            if (user_stream->user_conn && user_stream->user_conn->ctx && user_stream->user_conn->ctx->engine)
            xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_ERROR,"|xqc_api_cli_h3_request_send error %zd", ret);
        } else {
            // xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_ERROR,"|xqc_api_cli_h3_request_send success size=%zd", ret);
            user_stream->hdr_sent = 1;
        }

    }
    while (user_stream->send_offset < user_stream->send_body_len) {
        char* send_buf = NULL;
        ssize_t send_len = 0;
        if (user_stream->req->buf_offset < user_stream->send_len) {
            send_buf = user_stream->send_buf + user_stream->req->buf_offset;
            send_len = user_stream->send_len - user_stream->req->buf_offset;
        } else {
            user_stream->req->buf_offset = 0;
            ssize_t remainingDataLen = user_stream->send_body_len - user_stream->send_offset;
            memset(user_stream->send_buf, 0, MAX_REQ_BUF_LEN);
            user_stream->send_len = remainingDataLen > MAX_REQ_BUF_LEN ? MAX_REQ_BUF_LEN : remainingDataLen;
            memcpy(user_stream->send_buf, user_stream->req->snd_data + user_stream->req->buf_offset, user_stream->send_len);
            send_buf = user_stream->send_buf;
            send_len = user_stream->send_len;
        }
        int fin = send_len + user_stream->send_offset == user_stream->send_body_len ? 1 : 0;
        ret = xqc_h3_request_send_body(user_stream->h3_request, send_buf, send_len, fin);
        // size_t data_size = user_stream->send_body_len - user_stream->send_offset < 4096 ?
        //              user_stream->send_body_len - user_stream->send_offset : 4096;
        // fin = user_stream->send_offset + data_size == user_stream->send_body_len ? 1 : 0;
         //xqc_h3_request_send_body(user_stream->h3_request, user_stream->send_buf + user_stream->send_offset,
        //     data_size, fin);
        if (ret > 0) {
            user_stream->req->buf_offset += ret;
            user_stream->send_offset += ret;
            user_stream->h3_request->body_sent = user_stream->send_offset;
        } else if (ret == 0) {
            break;
        } else {
            switch (-ret) {
            case XQC_EAGAIN:
                return 0;

            default:
                if (user_stream->user_conn && user_stream->user_conn->ctx && user_stream->user_conn->ctx->engine)
                xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_ERROR,"|send stream failed, ret: %zd", ret);
                return -1;
            }
        }
    }
    return ret;
}

int
xqc_api_cli_h3_request_write_notify(xqc_h3_request_t *h3_request, void *user_data)
{
    DEBUG;
    ssize_t ret = 0;
    xqc_api_cli_user_stream_t *user_stream = (xqc_api_cli_user_stream_t *) user_data;
    // xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_ERROR,"|xqc_api_cli_h3_request_write_notify, h3_request: %p, user_stream: %p", h3_request, user_stream);
    if (user_stream->send_body_len > user_stream->send_offset)//总长度和总偏移
    {
        ret = xqc_api_cli_h3_request_send(user_stream);
        if (ret >= 0 && user_stream->send_body_len == user_stream->send_offset) {
            if (user_stream->req->snd_data) {
                free(user_stream->req->snd_data);
                user_stream->req->snd_data = NULL;
                user_stream->req = NULL;
            }
        }
        if (ret == user_stream->send_len) {
            user_stream->user_conn->ctx->task_ctx.schedule.schedule_info->req_sent_cnt++;
        }
        // xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_ERROR,"|xqc_api_cli_hq_req_write_notify, user_stream[%p] send_cnt: %d", user_stream, ret);
    }

    return 0;
}


int
xqc_api_cli_h3_request_read_notify(xqc_h3_request_t *h3_request, xqc_request_notify_flag_t flag,
    void *user_data)
{
    DEBUG;
    unsigned char fin = 0;
    xqc_api_cli_user_stream_t *user_stream = (xqc_api_cli_user_stream_t *) user_data;
    if (!user_stream || !user_stream->user_conn || !user_stream->user_conn->ctx ||
        !user_stream->user_conn->task || !user_stream->user_conn->ctx->task_ctx.schedule.schedule_info) return 0;
    xqc_api_cli_task_ctx_t *ctx = &user_stream->user_conn->ctx->task_ctx;
    xqc_api_cli_user_conn_t *user_conn = user_stream->user_conn;
    uint32_t task_idx = user_conn->task->task_idx;

    xqc_api_path_status_trigger(user_conn);
    // xqc_log(user_conn->ctx->engine->log, XQC_LOG_ERROR,"|xqc_api_cli_h3_request_read_notify, h3_request: %p, user_stream: %p", h3_request, user_stream);
    if (flag & XQC_REQ_NOTIFY_READ_HEADER) {
        xqc_http_headers_t *headers;
        headers = xqc_h3_request_recv_headers(h3_request, &fin);
        if (headers == NULL) {
            if (user_conn && user_conn->ctx && user_conn->ctx->engine)
            xqc_log(user_conn->ctx->engine->log, XQC_LOG_ERROR,"|xqc_h3_request_recv_headers error");
            return -1;
        }
        user_stream->headers = headers;
        h3_request->request_if->rcv_data_app(NULL, 0, user_stream, fin);
        if (fin) {
            /* only header in request */
            user_stream->recv_fin = 1;
            return 0;
        }
    }

    /* continue to recv body */
    if (!(flag & XQC_REQ_NOTIFY_READ_BODY)) {
        return 0;
    }

    char buff[4096] = {0};
    size_t buff_size = 4096;
    ssize_t read = 0;
    ssize_t read_sum = 0;
    do {
        read = xqc_h3_request_recv_body(h3_request, buff, buff_size, &fin);
        if (read == -XQC_EAGAIN) {
            break;

        } else if (read < 0) {
            if (user_conn && user_conn->ctx && user_conn->ctx->engine)
            xqc_log(user_conn->ctx->engine->log, XQC_LOG_ERROR,"|xqc_h3_request_recv_body error %zd", read);
            return 0;
        }
        read_sum += read;
        user_stream->recv_body_len += read;
        if (!user_conn->ctx->args->env_cfg.dis_writefile) {
            // if (user_stream->recv_body_fp) {
            //     if (fwrite(buff, 1, read, user_stream->recv_body_fp) != read) {
            //         xqc_log(user_conn->ctx->engine->log, XQC_LOG_ERROR,"|fwrite error");
            //         return -1;
            //     }
            //     fflush(user_stream->recv_body_fp);
            // }
            h3_request->request_if->rcv_data_app(buff, read, user_stream, fin);
        } else {
            if (user_stream->recv_reset == 0) {
                user_stream->recv_reset = read;
                user_stream->start_time = xqc_now();
            }
        }
    } while (read > 0 && !fin);

    if (read > 0) {
        // xqc_log(user_conn->ctx->engine->log, XQC_LOG_ERROR,"|xqc_h3_request_recv_body size %zd, fin:%d", read, fin);
    }

    if (fin) {
        user_stream->recv_fin = 1;
        xqc_request_stats_t stats;
        stats = xqc_h3_request_get_stats(h3_request);
        xqc_usec_t now_us = xqc_now();
        
        if (!user_conn->ctx->args->env_cfg.dis_writefile) {
            // xqc_log(user_conn->ctx->engine->log, XQC_LOG_ERROR,"|\033[33m>>>>>>>> request time cost:%"PRIu64" us, speed:%"PRIu64" Mbps "
            //     ">>>>>>>> send_body_size:%zu, recv_body_size:%zu \033[0m"
            //     "stream_info:%s",
            //     now_us - user_stream->start_time,
            //     (stats.send_body_size + stats.recv_body_size) * 8 / (now_us - user_stream->start_time),
            //     stats.send_body_size, stats.recv_body_size, stats.stream_info);
        } else {
            if (user_conn && user_conn->ctx && user_conn->ctx->engine)
            xqc_log(user_conn->ctx->engine->log, XQC_LOG_DEBUG,"|\033[33m>>>>>>>> request time cost:%"PRIu64" us, speed:%"PRIu64" Mbps "
                ">>>>>>>> send_body_size:%zu, recv_body_size:%zu \033[0m"
                "stream_info:%s",
                now_us - user_stream->start_time,
                (now_us - user_stream->start_time) == 0 ? 0 : (stats.recv_body_size-user_stream->recv_reset) * 8 / (now_us - user_stream->start_time),
                stats.send_body_size, stats.recv_body_size, stats.stream_info);
            user_stream->recv_reset = 0;
        }
        if (user_stream->recv_body_fp) {
            fclose(user_stream->recv_body_fp);
            user_stream->recv_body_fp = NULL;
        }
        // xqc_api_cli_on_stream_fin(user_stream);
        task_idx = user_conn->task->task_idx;
        if (ctx->schedule.schedule_info[task_idx].req_create_cnt
            < ctx->tasks[task_idx].user_conn->task->req_cnt)
        {
            if (user_conn->ctx->args->req_cfg.idle_gap) {
                user_conn->ev_idle_restart = event_new(user_conn->ctx->eb, -1, 0, 
                                                       xqc_api_cli_delayed_idle_restart, 
                                                       user_conn);
                struct timeval tv = {
                    .tv_sec = user_conn->ctx->args->req_cfg.idle_gap / 1000,
                    .tv_usec = (user_conn->ctx->args->req_cfg.idle_gap % 1000) * 1000,
                };
                event_add(user_conn->ev_idle_restart, &tv);  

            } else {
                xqc_api_cli_continue_send_reqs(ctx->tasks[task_idx].user_conn);
            }
            
        }
    }

    return 0;
}

int
xqc_api_cli_h3_request_create_notify(xqc_h3_request_t *h3_request, void *user_data)
{
    DEBUG;
    //"xqc_api_cli_h3_request_create_notify, h3_request: %p, user_data: %p", h3_request, user_data);

    return 0;
}

int
xqc_api_cli_h3_request_close_notify(xqc_h3_request_t *h3_request, void *user_data)
{
    DEBUG;
    if (h3_request == NULL || user_data == NULL) {
        return 0;
    }
    xqc_api_cli_user_stream_t *user_stream = (xqc_api_cli_user_stream_t *)user_data;
    // xqc_api_cli_user_conn_t *user_conn = user_stream->user_conn;

    /* task schedule */
    xqc_api_cli_on_stream_fin(user_stream);

    xqc_request_stats_t stats;
    stats = xqc_h3_request_get_stats(h3_request);
    // xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_ERROR,"|\033[33m[H3-req-c] send_body_size:%zu, recv_body_size:%zu, send_header_size:%zu, recv_header_size:%zu, "
    //        "recv_fin:%d, err:%d, rate_limit:%"PRIu64", mp_state:%d, early_data:%d, avail_send_weight:%.3lf, avail_recv_weight:%.3lf, cwnd_blk:%"PRIu64"", 
    //        stats.send_body_size, stats.recv_body_size, stats.send_header_size, stats.recv_header_size, 
    //        user_stream->recv_fin, stats.stream_err, stats.rate_limit, stats.mp_state, stats.early_data_state,
    //        stats.mp_default_path_send_weight, stats.mp_default_path_recv_weight, stats.cwnd_blocked_ms);
    if (user_stream->user_conn && user_stream->user_conn->ctx && user_stream->user_conn->ctx->engine)
    xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_DEBUG,"|\033[33m[H3-req-c] send_bytes:%zu, recv_bytes:%zu, path_info:%s\n\033[0m", 
           stats.send_body_size + stats.send_header_size, 
           stats.recv_body_size + stats.recv_header_size,
           stats.stream_info);
    if (user_stream->recv_body_fp) {
        fclose(user_stream->recv_body_fp);
    }
    if (user_stream->send_buf) {
	    free(user_stream->send_buf);
    }
    free(user_stream);
    return 0;
}


/******************************************************************************
 *                     start of socket callback functions                     *
 ******************************************************************************/

void
qc_clnt_write_data_handler(xqc_api_cli_user_conn_t *user_conn, int fd)
{
    DEBUG;
    // xqc_conn_continue_send(user_conn->ctx->engine, &user_conn->cid);
}

void
qc_clnt_read_data_handler(xqc_api_cli_user_conn_t *user_conn, int fd)
{
    DEBUG;
    ssize_t recv_size = 0;
    ssize_t recv_sum = 0;
    struct sockaddr addr;
    socklen_t addr_len = 0;
    unsigned char packet_buf[XQC_PACKET_TMP_BUF_LEN];
    int i;
    xqc_api_cli_user_path_t *user_path = NULL;
    for (i = 0; i < user_conn->total_path_cnt; i++) {
        if (user_conn->paths[i].is_active
            && user_conn->paths[i].fd == fd)
        {
            user_path = &user_conn->paths[i];
        }
    }

    if (user_path == NULL) {
        return;
    }

    // xqc_log(user_conn->ctx->engine->log, XQC_LOG_ERROR,"|socket read: path%"PRIu64" fd:%d", user_path->path_id, user_path->fd);

    do {
        recv_size = recvfrom(user_path->fd, packet_buf, sizeof(packet_buf), 0,
                            (struct sockaddr *)&addr, &addr_len);
        if (recv_size < 0 && get_sys_errno() == EAGAIN) {
            break;
        }

        if (recv_size <= 0) {
            break;
        }

        user_path->local_addrlen = sizeof(struct sockaddr_in6);
        xqc_int_t ret = getsockname(user_path->fd, (struct sockaddr*)&user_path->local_addr,
                                    &user_path->local_addrlen);
        if (ret != 0) {
            if (user_conn && user_conn->ctx && user_conn->ctx->engine)
            xqc_log(user_conn->ctx->engine->log, XQC_LOG_ERROR,"|getsockname error, errno: %d", get_sys_errno());
        }

        recv_sum += recv_size;
        uint64_t recv_time = xqc_now();
        user_path->last_sock_op_time = recv_time;
        if (xqc_engine_packet_process(user_conn->ctx->engine, packet_buf, recv_size,
                                      (struct sockaddr *)(&user_path->local_addr),
                                      user_path->local_addrlen, (struct sockaddr *)(&addr),
                                      addr_len, (xqc_usec_t)recv_time,
                                      user_conn) != XQC_OK)
        {
            return;
        }
    } while (recv_size > 0);

finish_recv:
    xqc_engine_finish_recv(user_conn->ctx->engine);
}


static void
qc_clnt_socket_event_process(int fd, short evt, void *arg)
{
    //DEBUG;
    xqc_api_cli_user_conn_t *user_conn = (xqc_api_cli_user_conn_t *) arg;

    if (evt & EV_WRITE) {
        qc_clnt_write_data_handler(user_conn, fd);

    } else if (evt & EV_READ) {
        qc_clnt_read_data_handler(user_conn, fd);

    } else {
        if (user_conn && user_conn->ctx && user_conn->ctx->engine)
        xqc_log(user_conn->ctx->engine->log, XQC_LOG_DEBUG,"|event callback: evt=%d", evt);
        exit(1);
    }
}


/******************************************************************************
 *                     start of engine callback functions                     *
 ******************************************************************************/

void
qc_api_cli_engine_callback(int fd, short what, void *arg)
{
    // xqc_log(ctx->engine->log, XQC_LOG_ERROR,"|timer wakeup now:%"PRIu64"", xqc_now());
    xqc_api_cli_ctx_t *ctx = (xqc_api_cli_ctx_t *) arg;
    xqc_engine_main_logic(ctx->engine);
}


static void
xqc_api_cli_idle_callback(int fd, short what, void *arg)
{
    int rc = 0;
    xqc_api_cli_user_path_t *user_path = (xqc_api_cli_user_path_t*) arg;
    xqc_api_cli_user_conn_t *user_conn = user_path->user_conn;

    if (xqc_now() - user_path->last_sock_op_time < (uint64_t)user_conn->ctx->args->net_cfg.conn_timeout * 1000000) {
        struct timeval tv;
        tv.tv_sec = user_conn->ctx->args->net_cfg.conn_timeout;
        tv.tv_usec = 0;
        event_add(user_path->ev_timeout, &tv);
    } else {
        if (user_conn->active_path_cnt > 1) {
            /* close path first */
            rc = xqc_conn_close_path(user_conn->ctx->engine, &user_conn->cid, user_path->path_id);
        } 
        /* if there is only one path, we close the connection */
        if (user_conn->active_path_cnt <= 1 || rc == -XQC_EMP_NO_ACTIVE_PATH)
        {
            if (user_conn->ctx->args->quic_cfg.alpn_type == ALPN_H3) {
                rc = xqc_h3_conn_close(user_conn->ctx->engine, &user_conn->cid);
            } else {
                rc = xqc_hq_conn_close(user_conn->ctx->engine, user_conn->hqc_handle, &user_conn->cid);
            }

            if (user_conn->ev_delay_req) {
                event_del(user_conn->ev_delay_req);
                event_free(user_conn->ev_delay_req);
                user_conn->ev_delay_req = NULL;
            }

            if (user_conn->ev_idle_restart) {
                event_del(user_conn->ev_idle_restart);
                event_free(user_conn->ev_idle_restart);
                user_conn->ev_idle_restart = NULL;
            }

            if (user_conn->ev_close_path) {
                event_del(user_conn->ev_close_path);
                event_free(user_conn->ev_close_path);
                user_conn->ev_close_path = NULL;
            }

            if (user_conn->ev_rebinding_p0) {
                event_del(user_conn->ev_rebinding_p0);
                event_free(user_conn->ev_rebinding_p0);
                user_conn->ev_rebinding_p0 =  NULL;
            }

            if (user_conn->ev_rebinding_p1) {
                event_del(user_conn->ev_rebinding_p1);
                event_free(user_conn->ev_rebinding_p1);
                user_conn->ev_rebinding_p1 =  NULL;
            }
            if (user_conn->task && user_conn->task->quic_req_stm) {
                free(user_conn->task->quic_req_stm);
                user_conn->task->quic_req_stm = NULL;
            }

            // xqc_log(user_conn->ctx->engine->log, XQC_LOG_ERROR,"|socket idle timeout, task failed, total task_cnt: %d, req_fin_cnt: %d, req_sent_cnt: %d, req_create_cnt: %d",
            //        user_conn->ctx->task_ctx.tasks[user_conn->task->task_idx].req_cnt, 
            //        user_conn->ctx->task_ctx.schedule.schedule_info[user_conn->task->task_idx].req_fin_cnt, 
            //        user_conn->ctx->task_ctx.schedule.schedule_info[user_conn->task->task_idx].req_sent_cnt,
            //        user_conn->ctx->task_ctx.schedule.schedule_info[user_conn->task->task_idx].req_create_cnt);
            //xqc_api_cli_on_task_fail(user_conn->ctx, user_conn->task);
        }

        if (rc) {
            if (user_conn && user_conn->ctx && user_conn->ctx->engine)
            xqc_log(user_conn->ctx->engine->log, XQC_LOG_DEBUG,"|close path or conn error, path_id %"PRIu64"", user_path->path_id);
            return;
        }
    }
}

static void
xqc_api_cli_delayed_req_start(int fd, short what, void *arg)
{
    xqc_api_cli_user_conn_t *user_conn = (xqc_api_cli_user_conn_t *) arg;
    if (!user_conn || !user_conn->task) return;
    int req_cnt = user_conn->task->req_cnt;
    if (user_conn->ctx->args->req_cfg.serial) {
        req_cnt = req_cnt > 1 ? 1 : req_cnt;
    }
    xqc_api_cli_send_requests(user_conn, user_conn->ctx->args,
                               user_conn->task->reqs, req_cnt);
}

static void
xqc_api_cli_delayed_idle_restart(int fd, short what, void *arg) 
{
    xqc_api_cli_user_conn_t *user_conn = (xqc_api_cli_user_conn_t *)arg;
    if (!user_conn->ctx || !user_conn->task) return;
    xqc_api_cli_task_ctx_t *ctx = &user_conn->ctx->task_ctx;
    int task_idx = user_conn->task->task_idx;
    xqc_api_cli_continue_send_reqs(ctx->tasks[task_idx].user_conn);
}

static void
xqc_api_cli_close_path_timeout(int fd, short what, void *arg)
{
    xqc_api_cli_user_conn_t *user_conn = (xqc_api_cli_user_conn_t *) arg;
    if (user_conn->active_path_cnt > 1) 
    {
        xqc_conn_close_path(user_conn->ctx->engine, &(user_conn->cid), user_conn->paths[1].path_id);
    }
}

static void
xqc_api_cli_rebind_path0(int fd, short what, void *arg)
{
    xqc_api_cli_user_conn_t *user_conn = (xqc_api_cli_user_conn_t *) arg;
    if (user_conn->paths[0].is_active) {
        // change fd
        int temp = user_conn->paths[0].fd;
        user_conn->paths[0].fd = user_conn->paths[0].rebind_fd;
        user_conn->paths[0].rebind_fd = user_conn->paths[0].fd;

        //stop read from the old socket
        event_del(user_conn->paths[0].ev_socket);
        event_free(user_conn->paths[0].ev_socket);
        user_conn->paths[0].ev_socket = NULL;

        xqc_h3_conn_send_ping(user_conn->ctx->engine, &user_conn->cid, NULL);
    }
}

static void
xqc_api_cli_rebind_path1(int fd, short what, void *arg)
{
    xqc_api_cli_user_conn_t *user_conn = (xqc_api_cli_user_conn_t *) arg;
    if (user_conn->paths[1].is_active) {
        // change fd
        int temp = user_conn->paths[1].fd;
        user_conn->paths[1].fd = user_conn->paths[1].rebind_fd;
        user_conn->paths[1].rebind_fd = user_conn->paths[1].fd;

        event_del(user_conn->paths[1].ev_socket);
        event_free(user_conn->paths[1].ev_socket);
        user_conn->paths[1].ev_socket = NULL;

        xqc_h3_conn_send_ping(user_conn->ctx->engine, &user_conn->cid, NULL);
    }
}


/******************************************************************************
 *                        start of client init functions                      *
 ******************************************************************************/

void
xqc_api_cli_init_0rtt(xqc_api_cli_args_t *args)
{
    /* read session ticket */
    int ret = xqc_api_read_file_data(args->quic_cfg.st,
        MAX_SESSION_TICKET_LEN, SESSION_TICKET_FILE);
    args->quic_cfg.st_len = ret > 0 ? ret : 0;

    /* read transport params */
    ret = xqc_api_read_file_data(args->quic_cfg.tp, 
        MAX_TRANSPORT_PARAMS_LEN, TRANSPORT_PARAMS_FILE);
    args->quic_cfg.tp_len = ret > 0 ? ret : 0;

    /* read token */
    ret = xqc_api_cli_read_token(
        args->quic_cfg.token, XQC_MAX_TOKEN_LEN);
    args->quic_cfg.token_len = ret > 0 ? ret : 0;
}


void
xqc_api_cli_init_engine_ssl_config(xqc_engine_ssl_config_t* cfg, xqc_api_cli_args_t *args)
{
    memset(cfg, 0, sizeof(xqc_engine_ssl_config_t));
    if (args->quic_cfg.cipher_suites) {
        cfg->ciphers = args->quic_cfg.cipher_suites;

    } else {
        cfg->ciphers = XQC_TLS_CIPHERS;
    }

    cfg->groups = XQC_INTEROP_TLS_GROUPS;
}

void
xqc_api_cli_init_conn_ssl_config(xqc_conn_ssl_config_t *conn_ssl_config,
    xqc_api_cli_args_t *args)
{
    memset(conn_ssl_config, 0, sizeof(xqc_conn_ssl_config_t));

    /* set session ticket and transport parameter args */
    if (args->quic_cfg.st_len < 0 || args->quic_cfg.tp_len < 0) {
        conn_ssl_config->session_ticket_data = NULL;
        conn_ssl_config->transport_parameter_data = NULL;

    } else {
        conn_ssl_config->session_ticket_data = args->quic_cfg.st;
        conn_ssl_config->session_ticket_len = args->quic_cfg.st_len;
        conn_ssl_config->transport_parameter_data = args->quic_cfg.tp;
        conn_ssl_config->transport_parameter_data_len = args->quic_cfg.tp_len;
    }
}

xqc_int_t
xqc_client_set_fec_scheme(uint64_t in, xqc_fec_schemes_e *out)
{
    switch (in) {
    case XQC_REED_SOLOMON_CODE:
        *out = XQC_REED_SOLOMON_CODE;
        return XQC_OK;
    case XQC_XOR_CODE:
        *out = XQC_XOR_CODE;
        return XQC_OK;
    case XQC_PACKET_MASK_CODE:
        *out = XQC_PACKET_MASK_CODE;
        return XQC_OK;
    default:
        break;
    }

    return -XQC_EFEC_SCHEME_ERROR;
}

void
xqc_api_cli_init_conneciton_settings(xqc_conn_settings_t* settings,
    xqc_api_cli_args_t *args)
{
    xqc_cong_ctrl_callback_t cong_ctrl = xqc_bbr2_cb;//xqc_bbr_cb;
    switch (args->net_cfg.cc) {
    case CC_TYPE_BBR:
        cong_ctrl = xqc_bbr2_cb;//xqc_bbr_cb;
        break;

    case CC_TYPE_CUBIC:
        cong_ctrl = xqc_cubic_cb;
        break;
#ifdef XQC_ENABLE_COPA
    case CC_TYPE_COPA:
        cong_ctrl = xqc_copa_cb;
        break;
#endif
#ifdef XQC_ENABLE_RENO
    case CC_TYPE_RENO:
        cong_ctrl = xqc_reno_cb;
        break;
#endif

    default:
        break;
    }

    xqc_scheduler_callback_t sched = xqc_minrtt_scheduler_cb;
    if (strncmp(args->quic_cfg.mp_sched, "minrtt", strlen("minrtt")) == 0) {
        sched = xqc_minrtt_scheduler_cb;

    } if (strncmp(args->quic_cfg.mp_sched, "backup", strlen("backup")) == 0) {
        sched = xqc_backup_scheduler_cb;

    } else {
#ifdef XQC_ENABLE_MP_INTEROP
        sched = xqc_interop_scheduler_cb;
#endif
    }

    memset(settings, 0, sizeof(xqc_conn_settings_t));
    settings->pacing_on = args->net_cfg.pacing;
    settings->ping_on = args->net_cfg.ping_on;
    settings->cc_params.bbr_enable_lt_bw = args->net_cfg.bbr_enable_lt_bw;
    settings->cong_ctrl_callback = cong_ctrl;
    settings->cc_params.customize_on = 1,
    settings->cc_params.init_cwnd = 96,
    settings->so_sndbuf = 1024*1024;
    settings->proto_version = XQC_VERSION_V1;
    settings->spurious_loss_detect_on = 1;
    settings->keyupdate_pkt_threshold = args->quic_cfg.keyupdate_pkt_threshold;
    settings->enable_multipath = args->net_cfg.multipath;
    settings->mp_ack_on_any_path = args->quic_cfg.mp_ack_on_any_path;
    settings->scheduler_callback = sched;
    settings->recv_rate_bytes_per_sec = args->quic_cfg.recv_rate;
    settings->mp_enable_reinjection = 0;
    settings->reinj_ctl_callback = xqc_deadline_reinj_ctl_cb;
    settings->standby_path_probe_timeout = 1000;
    settings->multipath_version = args->quic_cfg.mp_version;
    settings->mp_ping_on = 1;
    settings->is_interop_mode = args->quic_cfg.is_interop_mode;
    settings->max_pkt_out_size = args->quic_cfg.max_pkt_sz;
    settings->adaptive_ack_frequency = 1;
    settings->enable_encode_fec = 0;
    settings->enable_decode_fec = 0;
#ifdef XQC_PROTECT_POOL_MEM
    settings->protect_pool_mem = 1;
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
    if (args->req_cfg.throttled_req != -1) {
        settings->enable_stream_rate_limit = 1;
        settings->recv_rate_bytes_per_sec = 0;
    }
    /* enable_reinjection */
    if (args->quic_cfg.reinjection & XQC_REINJ_UNACK_AFTER_SCHED) {
        settings->reinj_ctl_callback    = xqc_default_reinj_ctl_cb;
        settings->mp_enable_reinjection = XQC_REINJ_UNACK_AFTER_SCHED;

    } else if (args->quic_cfg.reinjection & XQC_REINJ_UNACK_AFTER_SCHED) {
        settings->reinj_ctl_callback    = xqc_deadline_reinj_ctl_cb;
        settings->mp_enable_reinjection = XQC_REINJ_UNACK_AFTER_SCHED;

    } else if (args->quic_cfg.reinjection & XQC_REINJ_UNACK_AFTER_SEND) {
        settings->reinj_ctl_callback    = xqc_dgram_reinj_ctl_cb;
        settings->mp_enable_reinjection = XQC_REINJ_UNACK_AFTER_SEND;
        settings->scheduler_callback    = xqc_rap_scheduler_cb;
    }
    if (args->quic_cfg.enable_fec) {//xqc_engine_create 已经分配默认值
        xqc_fec_params_t fec_params;
        memset(&fec_params, 0, sizeof(xqc_fec_params_t));
        if (xqc_client_set_fec_scheme(args->quic_cfg.fec_encoder_scheme, &fec_params.fec_encoder_schemes[0]) == XQC_OK) {
            fec_params.fec_encoder_schemes_num = 1;
            // limit repair number if fec scheme is xor
            fec_params.fec_code_rate = (float)(args->quic_cfg.fec_code_rate/100.0);//1
            fec_params.fec_ele_bit_size = (args->quic_cfg.fec_ele_bit_size != 0) ? args->quic_cfg.fec_ele_bit_size : fec_params.fec_ele_bit_size;
            fec_params.fec_max_symbol_num_per_block = (args->quic_cfg.fec_max_symbol_num_per_block != 0) ? args->quic_cfg.fec_max_symbol_num_per_block : fec_params.fec_max_symbol_num_per_block;//3
            fec_params.fec_max_symbol_size = (args->quic_cfg.fec_max_symbol_size != 0) ? args->quic_cfg.fec_max_symbol_size : fec_params.fec_max_symbol_size;//3
            fec_params.fec_protected_frames = (args->quic_cfg.fec_protected_frames != 0) ? args->quic_cfg.fec_protected_frames : fec_params.fec_protected_frames;
            fec_params.fec_max_window_size = (args->quic_cfg.fec_max_window_size != 0) ? args->quic_cfg.fec_max_window_size :fec_params.fec_max_window_size;//QUIC_FEC_MAX_BLOCKS 10
            // fec_params.fec_mp_mode = XQC_FEC_MP_USE_STB;
            settings->enable_encode_fec = args->quic_cfg.enable_fec;
        } else {
            settings->enable_encode_fec = 0;
        }

        if (xqc_client_set_fec_scheme(args->quic_cfg.fec_decoder_scheme, &fec_params.fec_decoder_schemes[0]) == XQC_OK) {
            fec_params.fec_decoder_schemes_num = 1;
            settings->enable_decode_fec = args->quic_cfg.enable_fec;
        } else {
            settings->enable_decode_fec = 0;
        }

        settings->fec_params = fec_params;
        //settings->scheduler_callback = xqc_backup_fec_scheduler_cb;
    }
    strncpy(settings->conn_option_str, args->quic_cfg.co_str, XQC_CO_STR_MAX_LEN);
}

/* set client args to default values */
void
xqc_api_cli_init_args(xqc_api_cli_args_t *args)
{
    quic_config_t qc_cfg;
    parse_quic_config_file(&qc_cfg);
    pid_t pid = getpid();
    //if (!qc_cfg.quic_enabled) return;
    memset(args, 0, sizeof(xqc_api_cli_args_t));
    memset(args->net_cfg.local_addr, 0, sizeof(args->net_cfg.local_addr));

    /* net cfg */
    args->net_cfg.conn_timeout = (qc_cfg.conn_timeout > 0)?(qc_cfg.conn_timeout):3;
    strncpy(args->net_cfg.server_addr, "127.0.0.1", sizeof(args->net_cfg.server_addr));//2.2.2.2
    args->net_cfg.server_port = 8443;
    snprintf(args->net_cfg.host, sizeof(args->net_cfg.host),"%s:%d", args->net_cfg.server_addr, args->net_cfg.server_port);
    args->net_cfg.ip_type = AF_INET;//ipv4
    args->net_cfg.pacing = 0;
    if (qc_cfg.congestion_algorithm == CC_TYPE_RENO || qc_cfg.congestion_algorithm == CC_TYPE_CUBIC || qc_cfg.congestion_algorithm == CC_TYPE_COPA) {
        args->net_cfg.cc = qc_cfg.congestion_algorithm;
    } else {
        args->net_cfg.cc = CC_TYPE_BBR;
    }
    args->net_cfg.multipath = 0;
    args->net_cfg.bound_fd = -1;


    /* env cfg */
    args->env_cfg.log_level = qc_cfg.log_level;
    args->env_cfg.cur_log_index = 0;
    args->env_cfg.cur_key_log_index = 0;
    // 创建日志目录（如果不存在）
    if (mkdir_p(g_cli_log_cfg.log_dir) != 0) {
        perror("Failed to create log directory");
        return -1;
    }
    snprintf(args->env_cfg.log_path, sizeof(args->env_cfg.log_path),
             "%s/%s_%d.log.%d", g_cli_log_cfg.log_dir, g_cli_log_cfg.log_prefix, pid, args->env_cfg.cur_log_index);
    snprintf(args->env_cfg.key_out_path, sizeof(args->env_cfg.key_out_path),
             "%s/%sk_%d.log.%d", g_cli_log_cfg.log_dir, g_cli_log_cfg.log_prefix, pid, args->env_cfg.cur_key_log_index); 
    //strncpy(args->env_cfg.log_path, g_cli_log_cfg.log_dir, sizeof(args->env_cfg.log_path));
    //strncpy(args->env_cfg.out_file_dir, OUT_DIR, sizeof(args->env_cfg.out_file_dir));
    //strncpy(args->env_cfg.key_out_path, g_cli_log_cfg.log_dir, sizeof(args->env_cfg.out_file_dir));
    args->env_cfg.dis_writefile = 0;
    args->env_cfg.key_output_flag = 0;

    /* quic cfg */
    args->quic_cfg.alpn_type = ALPN_HQ;
    strncpy(args->quic_cfg.alpn, "hq-interop", sizeof(args->quic_cfg.alpn));
    args->quic_cfg.keyupdate_pkt_threshold = UINT64_MAX;
    /* default 04 */
    args->quic_cfg.mp_version = XQC_MULTIPATH_10;
    args->quic_cfg.max_pkt_sz = 1200;
    args->quic_cfg.enable_fec = 0;
    args->quic_cfg.use_0rtt = 1;
    args->quic_cfg.no_encryption = 1;
    // args->quic_cfg.fec_code_rate = 10;
    args->quic_cfg.mp_ack_on_any_path = 0;
    args->quic_cfg.least_available_cid_count = 1;
    args->quic_cfg.is_interop_mode = 0;

    if (qc_cfg.fec_enabled) {
        args->quic_cfg.enable_fec = qc_cfg.fec_enabled;
        args->quic_cfg.fec_code_rate = (qc_cfg.fec_encoding_rate > 0 && qc_cfg.fec_encoding_rate < 100)?qc_cfg.fec_encoding_rate:75;
        args->quic_cfg.fec_ele_bit_size = qc_cfg.fec_field_bits;
        args->quic_cfg.fec_max_symbol_num_per_block = qc_cfg.fec_max_symbols;
        args->quic_cfg.fec_max_symbol_size = qc_cfg.fec_symbol_size;
        args->quic_cfg.fec_protected_frames = qc_cfg.fec_frame_types;
        args->quic_cfg.fec_max_window_size = qc_cfg.fec_max_blocks;
        args->quic_cfg.fec_encoder_scheme = (qc_cfg.fec_scheme_type == 0)?(XQC_REED_SOLOMON_CODE):(XQC_XOR_CODE);
        args->quic_cfg.fec_decoder_scheme = (qc_cfg.fec_scheme_type == 0)?(XQC_REED_SOLOMON_CODE):(XQC_XOR_CODE);
    } else {
        args->quic_cfg.enable_fec = 0;
    }
    args->quic_cfg.reinjection = qc_cfg.reinjection_mode;
    args->req_cfg.dummy_mode = 0;
    args->req_cfg.throttled_req = -1;
}

void
xqc_api_cli_parse_server_addr(char *url, xqc_api_cli_net_config_t *cfg)
{
    /* get hostname and port */
    char s_port[16] = {0};
    sscanf(url, "%*[^://]://%[^:]:%[^/]", cfg->host, s_port);

    /* parse port */
    cfg->server_port = atoi(s_port);

    /* set hint for hostname resolve */
    struct addrinfo hints = {0};
    memset(&hints, 0, sizeof(struct addrinfo));
    hints.ai_family = AF_UNSPEC;    /* Allow IPv4 or IPv6 */
    hints.ai_socktype = SOCK_DGRAM; /* Datagram socket */
    hints.ai_flags = AI_PASSIVE;    /* For wildcard IP address */
    hints.ai_protocol = 0;          /* Any protocol */
    hints.ai_canonname = NULL;
    hints.ai_addr = NULL;
    hints.ai_next = NULL;

    /* resolve server's ip from hostname */
    struct addrinfo *result = NULL;
    int rv = getaddrinfo(cfg->host, s_port, &hints, &result);
    if (rv != 0) {
        //printf("get addr info from hostname: %s", gai_strerror(rv));
    }
    memcpy(&cfg->server_addr, result->ai_addr, result->ai_addrlen);
    cfg->addr_len = result->ai_addrlen;

    /* convert to string. */
    if (result->ai_family == AF_INET6) {
        inet_ntop(result->ai_family, &(((struct sockaddr_in6*)result->ai_addr)->sin6_addr),
            cfg->server_addr, sizeof(cfg->server_addr));
    } else {
        inet_ntop(result->ai_family, &(((struct sockaddr_in*)result->ai_addr)->sin_addr),
            cfg->server_addr, sizeof(cfg->server_addr));
    }

    //printf("server[%s] addr: %s:%d.", cfg->host, cfg->server_addr, cfg->server_port);
    freeaddrinfo(result);
}

void
xqc_api_cli_parse_files(char *files, xqc_api_cli_args_t *args)
{
    /* split urls */
    int cnt = 0;
    static char *separator = " ,";
    char *token = strtok(files, separator);
    while (token != NULL) {
        if (token) {
            strncpy(args->req_cfg.reqs[cnt].path, token, RESOURCE_LEN - 1);
        }
        cnt++;
        token = strtok(NULL, separator);
    }
    args->req_cfg.request_cnt = cnt;
}

void
xqc_api_cli_parse_urls(char *urls, xqc_api_cli_args_t *args)
{
    /* split urls */
    int cnt = 0;
    strncpy(args->req_cfg.reqs[0].path, optarg, strlen(optarg));
    static char *separator = " ";
    char *token = strtok(urls, separator);
    while (token != NULL) {
        if (token) {
            strncpy(args->req_cfg.reqs[cnt].path, token, RESOURCE_LEN - 1);
            sscanf(token, "%[^://]://%[^/]%s", args->req_cfg.reqs[cnt].scheme,
                args->req_cfg.reqs[cnt].auth, args->req_cfg.reqs[cnt].path);
        }
        cnt++;
        token = strtok(NULL, separator);
    }
    if (cnt > 0 && args->req_cfg.request_cnt != cnt) {
        //printf("req cnt: %d, %d", args->req_cfg.request_cnt, cnt);
        args->req_cfg.request_cnt = cnt;
    }

    /* parse the server addr */
    if (args->req_cfg.request_cnt > 0) {
        xqc_api_cli_parse_server_addr(args->req_cfg.reqs[0].url, &args->net_cfg);
    }
}

void
xqc_api_cli_usage(int argc, char *argv[])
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
        "   -a    Server addr."
        "   -p    Server port."
        "   -6    Enable IPv6."
        "   -c    Congestion Control Algorithm. r:reno b:bbr c:cubic P:copa"
        "   -C    Pacing on."
        "   -t    Connection timeout. Default 3 seconds."
        "   -S    cipher suites"
        "   -0    use 0-RTT"
        "   -A    alpn selection: h3/hq"
        "   -D    save request body directory"
        "   -l    Log level. e:error d:debug."
        "   -L    xquic log directory."
        "   -U    Url. "
        "   -k    key out path"
        "   -K    Client's life circle time"
        "   -u    key update packet threshold"
        "   -d    do not save responses to files"
        "   -M    enable multipath"
        "   -o    use interop mode"
        "   -i    interface to create a path. For instance, we can use '-i lo -i lo' to create two paths via lo."
        "   -w    waiting N ms to start the first request."
        "   -P    enable MPQUIC to return ACK_MPs on any paths."
        "   -s    multipath scheduler (interop, minrtt, backup), default: interop"
        "   -b    set the second path as a backup path"
        "   -Z    close one path after X ms"
        "   -N    No encryption (default disabled)"
        "   -Q    Send requests one by one (default disabled)"
        "   -T    Throttle recving rate (Bps)"
        "   -R    Reinjection (1,2,4) "
        "   -V    Multipath Version (4,5,6)"
        "   -B    Set initial path standby after recvd first application data, and set initial path available after X ms"
        "   -I    Idle interval between requests (ms)"
        "   -n    Throttling the {1,2,...}xn-th requests"
        "   -e    NAT rebinding on path 0"
        "   -E    NAT rebinding on path 1"
        "   -F    MTU size (default: 1200)"
        "   -G    Google connection options (e.g. CBBR,TBBR)"
        , prog);
}

void
xqc_api_cli_parse_args(int argc, char *argv[], xqc_api_cli_args_t *args)
{
    int ch = 0;
    while ((ch = getopt(argc, argv, "a:bp:6:4:h:c:Cvjt:S:0m:A:D:l:L:k:K:H:U:u:dMoi:w:Ps:bZ:NQT:R:V:B:I:n:eEF:G:f:r:g:O:")) != -1) {
        switch (ch) {
        /* server ip */
        case 'a':
            printf("option addr :%s", optarg);
            snprintf(args->net_cfg.server_addr, sizeof(args->net_cfg.server_addr), optarg);
            snprintf(args->net_cfg.host, sizeof(args->net_cfg.host),"%s:%d", args->net_cfg.server_addr, args->net_cfg.server_port);
            break;

        /* server port */
        case 'p':
            printf("option port :%s", optarg);
            args->net_cfg.server_port = atoi(optarg);
            snprintf(args->net_cfg.host, sizeof(args->net_cfg.host),"%s:%d", args->net_cfg.server_addr, args->net_cfg.server_port);
            break;

        case 'b':
            printf("option sendmmsg :on");
            args->net_cfg.batch = 1;
            break;
        
        case '6':
            printf("option IPv6, addr: %s", optarg);
            args->net_cfg.ip_type = AF_INET6;//IPv6
            snprintf(args->net_cfg.local_addr, sizeof(args->net_cfg.local_addr), optarg);
            break;
        case '4':
            printf("option IPv4, addr: %s", optarg);
            args->net_cfg.ip_type = AF_INET;//IPv4
            snprintf(args->net_cfg.local_addr, sizeof(args->net_cfg.local_addr), optarg);
            break;
        case 'h':
            printf("option port :%s", optarg);
            args->net_cfg.port = atoi(optarg);
            break;
        /* congestion control */
        case 'c':
            printf("option cong_ctl :%s", optarg);
            /* r:reno b:bbr c:cubic p:copa */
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

        /* idle persist timeout */
        case 't':
            printf("option connection timeout :%s", optarg);
            args->net_cfg.conn_timeout = atoi(optarg);
            break;

        case 'v':
            printf("option disable write recvd to file");
            args->env_cfg.dis_writefile = 1;
            break;
        
        case 'j':
            printf("option per sec stat on");
            args->env_cfg.per_sec_stat = 1;
            break;
    
        /* ssl cipher suites */
        case 'S':
            printf("option cipher suites: %s", optarg);
            args->quic_cfg.cipher_suites = optarg;
            break;

        /* 0rtt option */
        case '0':
            printf("option 0rtt");
            args->quic_cfg.use_0rtt = 1;
            break;

        /* multi connections */
        case 'm':
            printf("option multi connection: on");
            switch (atoi(optarg)) {
            case 0:
                args->net_cfg.mode = MODE_SCMR;
                break;
            case 1:
                args->net_cfg.mode = MODE_SCSR_SERIAL;
                break;
            case 2:
                args->net_cfg.mode = MODE_SCSR_CONCURRENT;
            default:
                break;
            }
            break;

        /* alpn */
        case 'A':
            printf("option set ALPN[%s]", optarg);
            if (strcmp(optarg, "h3") == 0) {
                args->quic_cfg.alpn_type = ALPN_H3;
                strncpy(args->quic_cfg.alpn, "h3", 3);

            } else if (strcmp(optarg, "hq") == 0) {
                args->quic_cfg.alpn_type = ALPN_HQ;
                strncpy(args->quic_cfg.alpn, "hq-interop", 11);
            }

            break;

        /* out file directory */
        case 'D':
            printf("option save body dir: %s", optarg);
            //strncpy(args->env_cfg.out_file_dir, optarg, sizeof(args->env_cfg.out_file_dir) - 1);
            break;

        /* log level */
        case 'l':
            printf("option log level :%s", optarg);
            /* e:error d:debug */
            args->env_cfg.log_level = optarg[0];
            break;
        
        /* log event */
        case 'H':
            printf("option log event :%s", optarg);
            args->env_cfg.log_event_level = optarg[0];
            break;

        /* log directory */
        case 'L':
            printf("option log directory :%s", optarg);
            strncpy(args->env_cfg.log_path, optarg, sizeof(args->env_cfg.log_path) - 1);
            break;

        /* key out path */
        case 'k':
            printf("key output file: %s", optarg);
            args->env_cfg.key_output_flag = 1;
            strncpy(args->env_cfg.key_out_path, optarg, sizeof(args->env_cfg.key_out_path) - 1);
            break;

        /* client life time circle */
        case 'K':
            printf("client life circle time: %s", optarg);
            args->env_cfg.life = atoi(optarg);
            break;

        /* request urls */
        case 'U': // request URL, address is parsed from the request
            printf("option url only:%s", optarg);
            xqc_api_cli_parse_urls(optarg, args);
            break;

        /* key update packet threshold */
        case 'u':
            printf("key update packet threshold: %s", optarg);
            args->quic_cfg.keyupdate_pkt_threshold = atoi(optarg);
            break;

        case 'd':
            printf("option dummy mode on");
            args->req_cfg.dummy_mode = 1;
            break;

        case 'M':
            printf("option multipath on");
            args->net_cfg.multipath = 1;
            break;

        case 'o':
            printf("set interop mode");
            args->quic_cfg.is_interop_mode = 1;
            break;
        case 'i':
            printf("option adding interface: %s", optarg);
            if (args->net_cfg.ifcnt < MAX_PATH_CNT) {
                strncpy(args->net_cfg.iflist[args->net_cfg.ifcnt++], optarg, strlen(optarg));
            } else {
                printf("too many interfaces (two at most)!");
                exit(0);
            }
            break;

        case 'w':
            printf("option first req delay: %s", optarg);
            args->req_cfg.req_start_delay = atoi(optarg);
            break;
        
        case 'P':
            printf("option ACK_MP on any path on");
            args->quic_cfg.mp_ack_on_any_path = 1;
            break;

        case 's':
            printf("option scheduler: %s", optarg);
            strncpy(args->quic_cfg.mp_sched, optarg, 32);
            break;

        // case '':
        //     printf("option backup path on");
        //     args->quic_cfg.mp_backup = 1;
        //     break;
        
        case 'Z':
            printf("option close a path after %s ms", optarg);
            args->quic_cfg.close_path = atoi(optarg);
            break;

        case 'N':
            printf("option no encryption on");
            args->quic_cfg.no_encryption = 1;
            break;

        case 'Q':
            printf("option serial requests on");
            args->req_cfg.serial = 1;
            break;

        case 'T':
            printf("option recv rate limit: %s", optarg);
            args->quic_cfg.recv_rate = atoi(optarg);
            break;

        case 'R':
            printf("option reinjection: %s", optarg);
            args->quic_cfg.reinjection = atoi(optarg);
            break;
        
        case 'V':
            printf("option multipath version: %s", optarg);
            args->quic_cfg.mp_version = atoi(optarg);
            break;

        case 'B':
            printf("option multipath set path status: %s ms", optarg);
            args->quic_cfg.send_path_standby = 1;
            args->quic_cfg.path_status_timer_threshold = atoi(optarg) * 1000;
            break;

        case 'I':
            printf("option idle gap: %s", optarg);
            args->req_cfg.idle_gap = atoi(optarg);
            break;

        case 'n':
            printf("option throttled reqs: %s", optarg);
            args->req_cfg.throttled_req = atoi(optarg);
            break;

        case 'e':
            printf("option rebinding path0 after 2s");
            args->net_cfg.rebind_p0 = 1;
            break;

        case 'E':
            printf("option rebinding path1 after 3s");
            args->net_cfg.rebind_p1 = 1;
            break;     

        case 'F':
            printf("MTU size: %s", optarg);
            args->quic_cfg.max_pkt_sz = atoi(optarg);
            break;
        
        case 'G':
            printf("Google connection options: %s", optarg);
            strncpy(args->quic_cfg.co_str, optarg, XQC_CO_STR_MAX_LEN);
            break;
        
        case 'f':
            printf("option encode fec with scheme: %s", optarg);
            args->quic_cfg.enable_fec = 1;
            args->quic_cfg.fec_encoder_scheme = atoi(optarg);
            if ((args->quic_cfg.fec_encoder_scheme != XQC_REED_SOLOMON_CODE) &&
                (args->quic_cfg.fec_encoder_scheme != XQC_XOR_CODE)) {
                args->quic_cfg.fec_encoder_scheme = XQC_XOR_CODE;
            }
            break;
        case 'r':
            printf("fec rate: %s", optarg);
            args->quic_cfg.fec_code_rate = atoi(optarg);
            break;
        case 'g':
            printf("option decode fec with scheme: %s", optarg);
            args->quic_cfg.enable_fec = 1;
            args->quic_cfg.fec_decoder_scheme = atoi(optarg);
            if ((args->quic_cfg.fec_decoder_scheme != XQC_REED_SOLOMON_CODE) &&
                (args->quic_cfg.fec_decoder_scheme != XQC_XOR_CODE)) {
                args->quic_cfg.fec_decoder_scheme = XQC_XOR_CODE;
            }
            break;
        /* request filename */
        case 'O': // request URL, address is parsed from the request
            printf("option filenane :%s", optarg);
            xqc_api_cli_parse_files(optarg, args);
            //strncpy(args->req_cfg.reqs[0].path, optarg, strlen(optarg));
            //args->req_cfg.request_cnt = 1;
            break;

        default:
            printf("other option :%c", ch);
            xqc_api_cli_usage(argc, argv);
            exit(0);
        }
    }
}

void
xqc_api_cli_format_hq_req(xqc_api_cli_user_stream_t *user_stream, xqc_api_cli_request_t* req)
{
    if (user_stream->file_name[0] == '\0' && req->snd_data) {
        memcpy(user_stream->send_buf, req->snd_data, user_stream->send_len);//若为0也能拷贝
    } else {
        snprintf(user_stream->send_buf, user_stream->send_len+1, "%s%s", user_stream->file_name, req->snd_data);//最后默认\0
    }
}

int
xqc_api_cli_send_hq_req(xqc_api_cli_user_conn_t *user_conn,
    xqc_api_cli_user_stream_t *user_stream, xqc_api_cli_request_t *req)
{
    /* create request */
    int ret = 0;
    user_stream->hq_request = xqc_hq_request_create(user_conn->ctx->engine, user_conn->hqc_handle,
                                                    &user_conn->cid, user_stream);
    if (user_stream->hq_request == NULL) {
        // xqc_log(user_conn->ctx->engine->log, XQC_LOG_ERROR,"|user_conn: %p, create stream failed, will try later", user_stream);
        return -1;
    }
    ret = xqc_api_cli_hq_req_send(user_stream->hq_request, user_stream);
    if (ret  < 0 ) {
        // xqc_log(user_conn->ctx->engine->log, XQC_LOG_ERROR,"|send hq req blocked, will try later, total sent_cnt: %d", 
        //         user_conn->ctx->task_ctx.schedule.schedule_info[user_conn->task->task_idx].req_create_cnt);
        // free(user_stream->send_buf); close回收
        return ret;
    }
    //xqc_log(user_conn->ctx->engine->log, XQC_LOG_ERROR,"|xqc_api_cli_hq_req_write_notify, user_stream[%p] send_cnt: %d", user_stream, ret);
	return ret;
}


int
xqc_api_cli_format_h3_req(xqc_http_header_t *headers, size_t sz, xqc_api_cli_request_t* req)
{
    /* response header buf list */
    xqc_http_header_t req_hdr[] = {
        {
            .name = {.iov_base = ":method", .iov_len = 7},
            .value = {.iov_base = method_s[req->method], .iov_len = strlen(method_s[req->method])},
            .flags = 0,
        },
        {
            .name = {.iov_base = ":scheme", .iov_len = 7},
            .value = {.iov_base = req->scheme, .iov_len = strlen(req->scheme)},
            .flags = 0,
        },
        {
            .name = {.iov_base = ":path", .iov_len = 5},
            .value = {.iov_base = req->path, .iov_len = strlen(req->path)},
            .flags = 0,
        },
        {
            .name = {.iov_base = ":authority", .iov_len = 10},
            .value = {.iov_base = req->auth, .iov_len = strlen(req->auth)},
            .flags = 0,
        }
    };

    size_t req_sz = sizeof(req_hdr) / sizeof(req_hdr[0]);
    if (sz < req_sz) {
        return -1;
    }

    for (size_t i = 0; i < req_sz; i++) {
        headers[i] = req_hdr[i];
    }

    return req_sz;
}

int
xqc_api_cli_send_h3_req(xqc_api_cli_user_conn_t *user_conn,
    xqc_api_cli_user_stream_t *user_stream, xqc_api_cli_request_t *req)
{
    if (!user_stream || !user_conn || !user_conn->task || !user_conn->ctx ||
        !user_conn->ctx->task_ctx.schedule.schedule_info) return 0;
    xqc_stream_settings_t settings = { .recv_rate_bytes_per_sec = 0 };
    int task_idx = user_conn->task->task_idx;
	  int ret = 0;
    int req_create_cnt = user_conn->ctx->task_ctx.schedule.schedule_info[task_idx].req_create_cnt;
    if (user_conn->ctx->args->req_cfg.throttled_req != -1) {
        if (req_create_cnt == user_conn->ctx->args->req_cfg.throttled_req) {
            settings.recv_rate_bytes_per_sec = user_conn->ctx->args->quic_cfg.recv_rate;
        }
        if (req_create_cnt != 0
            && user_conn->ctx->args->req_cfg.throttled_req != 0 
            && (req_create_cnt % user_conn->ctx->args->req_cfg.throttled_req) == 0)
        {
            settings.recv_rate_bytes_per_sec = user_conn->ctx->args->quic_cfg.recv_rate;
        }
    }
    user_stream->h3_request = xqc_h3_request_create(user_conn->ctx->engine, &user_conn->cid,
        &settings, user_stream);
    if (user_stream->h3_request == NULL) {
        if (user_conn && user_conn->ctx && user_conn->ctx->engine)
        xqc_log(user_conn->ctx->engine->log, XQC_LOG_ERROR,"|xqc_h3_request_create error");
        return -1;
    }
    //char req_buf[MAX_REQ_BUF_LEN] = {0};
    xqc_http_header_t header[H3_HDR_CNT];
    int hdr_cnt = xqc_api_cli_format_h3_req(header, H3_HDR_CNT, req);
    if (hdr_cnt > 0) {
        user_stream->req = req;
        user_stream->h3_hdrs.headers = header;
        user_stream->h3_hdrs.count = hdr_cnt;
        xqc_api_cli_h3_request_send(user_stream);
    }
    return ret;
}

void
xqc_api_cli_open_file(xqc_api_cli_user_stream_t *user_stream, const char *save_path,
    const char *req_path)
{
    char file_path[512] = {0};
    snprintf(file_path, sizeof(file_path), "%s%s", save_path, req_path);
    if (user_stream->user_conn->ctx->args->req_cfg.dummy_mode) {
        if (user_stream->user_conn->ctx && user_stream->user_conn->ctx->engine)
        xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_DEBUG,"|dummy mode: do not open file[%s]", file_path);
        user_stream->recv_body_fp = NULL;
        return;
    }

    user_stream->recv_body_fp = fopen(file_path, "w+b");
    if (NULL == user_stream->recv_body_fp && user_stream->user_conn->ctx && user_stream->user_conn->ctx->engine) {
        xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_DEBUG,"|open file[%s] error", file_path);
    }
    // xqc_log(user_stream->user_conn->ctx->engine->log, XQC_LOG_ERROR,"|open file[%s] fp:[%p] success", file_path, user_stream->recv_body_fp);
}

void
xqc_api_cli_on_task_req_sent(xqc_api_cli_ctx_t *ctx, int task_id)
{
    if (!ctx || !ctx->task_ctx.schedule.schedule_info) return;
    ctx->task_ctx.schedule.schedule_info[task_id].req_create_cnt++;
}

int
xqc_api_cli_send_requests(xqc_api_cli_user_conn_t *user_conn, xqc_api_cli_args_t *args,
                          xqc_api_cli_request_t *reqs, int req_cnt)
{
   DEBUG;
   for (int i = 0; i < req_cnt; i++) {
       if (!reqs[i].snd_data) continue;
       /* user handle of stream */
       xqc_api_cli_user_stream_t *user_stream = calloc(1, sizeof(xqc_api_cli_user_stream_t));
       user_stream->user_conn = user_conn;
       if (user_conn->task && user_conn->task->quic_req_stm) {
          user_conn->task->quic_req_stm[i] = user_stream;
       }
       // xqc_log(user_conn->ctx->engine->log, XQC_LOG_ERROR,"|   .. user_stream: %p", user_stream);

      /* open save file */
      user_stream->send_body_len = reqs[i].snd_len;
      if (strlen(reqs[i].path) > 0) {
          // xqc_api_cli_open_file(user_stream, args->env_cfg.out_file_dir, reqs[i].path);
          reqs[i].snd_len += strlen(reqs[i].path);
          //snprintf(buf, len, "%s %s\r", method_s[req->method], req->path);
          snprintf(user_stream->file_name, sizeof(user_stream->file_name), "%s", reqs[i].path);
          user_stream->file_name[strlen(reqs[i].path)] = '/';
          reqs[i].snd_len += 1;
      } else {
          user_stream->file_name[0] = '\0';
      }
      user_stream->req = &reqs[i];
      user_stream->req->total_offset = 0;
      user_stream->req->buf_offset = 0;
      /* prepare stream data, which will be sent on callback */
      user_stream->send_buf = calloc(1, MAX_REQ_BUF_LEN);
      if (!user_stream->send_buf) {
          if (user_conn->ctx && user_conn->ctx->engine)
          xqc_log(user_conn->ctx->engine->log, XQC_LOG_ERROR,"|calloc failed for userstream!");
          free(user_stream);
          return -1;
      }
      if (args->quic_cfg.alpn_type == ALPN_HQ) {
          user_stream->send_len = (user_stream->req->snd_len > MAX_REQ_BUF_LEN) ? (MAX_REQ_BUF_LEN):(user_stream->req->snd_len);
          xqc_api_cli_format_hq_req(user_stream, reqs + i);//一次可发送的长度
          if (xqc_api_cli_send_hq_req(user_conn, user_stream, reqs + i) < 0) {
               /*xqc_log(user_conn->ctx->engine->log, XQC_LOG_ERROR,"|send hq req blocked, will try later, total sent_cnt: %d",
                   user_conn->ctx->task_ctx.schedule.schedule_info[user_conn->task->task_idx].req_create_cnt);*/
              if (user_stream->hq_request == NULL) {
                  if (user_stream->recv_body_fp) {
                      fclose(user_stream->recv_body_fp);
                      user_stream->recv_body_fp = NULL;
                  }
                  if (user_stream->send_buf) {
                      free(user_stream->send_buf);
                      user_stream->send_buf = NULL;
                  }
                  if (reqs[i].snd_data) {
                      free(reqs[i].snd_data);
                      reqs[i].snd_data = NULL;
                  }
                  free(user_stream);
                  return -1;
              }
              return 0;
              //  if (user_stream->recv_body_fp) {
              //      fclose(user_stream->recv_body_fp);
              //  }
              //  if (user_stream->send_buf) {
              //     free(user_stream->send_buf);
              //  }
              //  if (user_stream->hq_request) {
              //     // free(user_stream->hq_request->user_data);=user_stream
              //     if (user_stream->hq_requeset->stream) {
              //         xqc_destroy_stream(user_stream->hq_request->stream);
              //     } else {
              //         xqc_hq_request_destroy(user_stream->hq_request);
              //     }
              //  }
              //  if (reqs[i].snd_data) {
              //     free(reqs[i].snd_data);
              //  }
              //  free(user_stream);
           }
       } else if (args->quic_cfg.alpn_type == ALPN_H3) {
           user_stream->send_len = (user_stream->send_body_len > MAX_REQ_BUF_LEN) ? (MAX_REQ_BUF_LEN):(user_stream->send_body_len);
           //snprintf(user_stream->send_buf, user_stream->send_len, "%s", reqs[i].snd_data);最后字节send_len添加\0
           memcpy(user_stream->send_buf, reqs[i].snd_data, user_stream->send_len);// 复制个字符，src长度小于n，会添加\0 否则不会
           if (xqc_api_cli_send_h3_req(user_conn, user_stream, reqs + i) < 0) {
              /*printf("send h3 req blocked, will try later, total sent_cnt: %d",
                   user_conn->ctx->task_ctx.schedule.schedule_info[user_conn->task->task_idx].req_create_cnt);*/
              if (user_stream->recv_body_fp) {
                  fclose(user_stream->recv_body_fp);
                  user_stream->recv_body_fp = NULL;
              }
              if (user_stream->send_buf) {
                  free(user_stream->send_buf);
                  user_stream->send_buf = NULL;
              }
              if (reqs[i].snd_data) {
                  free(reqs[i].snd_data);
                  reqs[i].snd_data = NULL;
              }
              free(user_stream);
              return -1;
           }
       }

       if(reqs[i].snd_data && reqs[i].snd_len == user_stream->send_offset) {
          free(reqs[i].snd_data);
          reqs[i].snd_data = NULL;
          user_stream->req = NULL;
       }
       xqc_api_cli_on_task_req_sent(user_conn->ctx, user_conn->task->task_idx);
   }
   return 0;
}
 
void
xqc_api_cli_continue_send_reqs(xqc_api_cli_user_conn_t *user_conn)
{
    if (!user_conn || !user_conn->task || !user_conn->ctx || !user_conn->task->reqs ||
        !user_conn->ctx->task_ctx.schedule.schedule_info) return;
    xqc_api_cli_ctx_t *ctx = user_conn->ctx;
    int task_idx = user_conn->task->task_idx;
    int req_create_cnt = ctx->task_ctx.schedule.schedule_info[task_idx].req_create_cnt;
    int req_cnt = user_conn->task->req_cnt - req_create_cnt;
    if (ctx->args->req_cfg.serial) {
        req_cnt = req_cnt > 1 ? 1 : req_cnt;
    }
    if (req_cnt > 0) {
        xqc_api_cli_request_t *reqs = user_conn->task->reqs + req_create_cnt;
        xqc_api_cli_send_requests(user_conn, ctx->args, reqs, req_cnt);
    }
}

#if 0
void on_max_streams(xqc_connection_t *conn, void *user_data, uint64_t max_streams, int type)
{
    xqc_log(conn->log, XQC_LOG_DEBUG,"|--- on_max_streams: %Zu, type: %d, continue to send", max_streams, type);
    xqc_api_cli_user_conn_t *user_conn = (xqc_api_cli_user_conn_t *)user_data;
    xqc_api_cli_continue_send_reqs(user_conn);
}
#endif

/******************************************************************************
 *                     start of http/3 callback functions                     *
 ******************************************************************************/

int
xqc_api_cli_h3_conn_create_notify(xqc_h3_conn_t *h3_conn, const xqc_cid_t *cid, void *user_data)
{
    DEBUG;
    xqc_api_cli_user_conn_t *user_conn = (xqc_api_cli_user_conn_t *) user_data;
    // xqc_log(user_conn->ctx->engine->log, XQC_LOG_ERROR,"|xqc_h3_conn_is_ready_to_send_early_data:%d", xqc_h3_conn_is_ready_to_send_early_data(h3_conn));
    return 0;
}

int
xqc_api_cli_h3_conn_close_notify(xqc_h3_conn_t *h3_conn, const xqc_cid_t *cid, void *user_data)
{
    if (!user_data) return 0;
    DEBUG;
    xqc_api_cli_user_conn_t *user_conn = (xqc_api_cli_user_conn_t *)user_data;
    xqc_conn_stats_t stats = xqc_conn_get_stats(user_conn->ctx->engine, cid);
    // xqc_log(user_conn->ctx->engine->log, XQC_LOG_ERROR,"|\033[33m[H3-req-c] send_count:%u, lost_count:%u, tlp_count:%u, recv_count:%u, srtt:%"PRIu64" "
    //        "early_data_flag:%d, conn_err:%d, ack_info:%s, conn_info:%s", stats.send_count, stats.lost_count,
    //        stats.tlp_count, stats.recv_count, stats.srtt, stats.early_data_flag, stats.conn_err,
    //        stats.ack_info, stats.conn_info);
    if (user_conn->ctx && user_conn->ctx->engine)
    xqc_log(user_conn->ctx->engine->log, XQC_LOG_DEBUG,"|[H3-conn-c] send_count:%u, tlp_count:%u, recv_count:%u, srtt:%"PRIu64", early_data_flag:%d, conn_err:%d, ack_info:%s", stats.send_count, stats.tlp_count, stats.recv_count, stats.srtt, stats.early_data_flag, stats.conn_err, stats.ack_info);
    qc_api_cli_on_task_finish(user_conn->ctx, user_conn->task);
    free(user_conn);
    h3_conn->user_data = NULL;
    return 0;
}

void
xqc_api_cli_h3_conn_handshake_finished(xqc_h3_conn_t *h3_conn, void *user_data)
{
    DEBUG;
    xqc_api_cli_user_conn_t *user_conn = (xqc_api_cli_user_conn_t *) user_data;
    xqc_conn_stats_t stats = xqc_conn_get_stats(user_conn->ctx->engine, &user_conn->cid);
    // xqc_log(user_conn->ctx->engine->log, XQC_LOG_ERROR,"|0rtt_flag:%d", stats.early_data_flag);

}

void
xqc_api_cli_h3_conn_ping_acked_notify(xqc_h3_conn_t *h3_conn, const xqc_cid_t *cid,
    void *ping_user_data, void *user_data)
{
    if (ping_user_data) {
        // xqc_log(user_conn->ctx->engine->log, XQC_LOG_ERROR,"|ping_id:%d", *(int *) ping_user_data);
    }
}

#if 0
void
client_h3_conn_max_streams(xqc_h3_conn_t *conn, void *user_data, uint64_t max_streams, int type)
{
    DEBUG;
    xqc_api_cli_user_conn_t *user_conn = (xqc_api_cli_user_conn_t *)user_data;
    xqc_api_cli_continue_send_reqs(user_conn);
}
#endif

// static ssize_t
// xqc_qch_ddos_cid_generate(const xqc_cid_t *ori_cid, uint8_t *cid_buf, size_t cid_buflen, void *engine_user_data)
// {

//     ssize_t              cid_buf_index = 0, i;
//     cid_buf[0] = 0;
//     cid_buf_index += XQC_FIRST_OCTET;
//     if (g_random_cid == 0) {
//         memcpy(cid_buf + cid_buf_index, "123", 3);
//         cid_buf_index += 3;
//         return cid_buf_index;
//     } else {
//         if (g_random_cid > XQC_CID_ARRAY_SIZE) {
//             g_random_cid = XQC_CID_ARRAY_SIZE;
//         }
//         int index = xqc_random()%g_random_cid;
//         printf("%s", g_cid_array[index]);
//         memcpy(cid_buf + cid_buf_index, g_cid_array[index], 3);
//         cid_buf_index += 3;
//         return cid_buf_index;
//     }
// }

void
xqc_api_cli_init_callback(xqc_engine_callback_t *cb, xqc_transport_callbacks_t *transport_cbs,
    xqc_api_cli_args_t* args)
{
    static xqc_engine_callback_t callback = {
        .log_callbacks = {
            .xqc_log_write_err = xqc_api_cli_write_log_file,
            .xqc_log_write_stat = xqc_api_cli_write_log_file,
            .xqc_qlog_event_write = xqc_api_cli_write_qlog_file,
        },
        .keylog_cb = xqc_api_cli_keylog_cb,
        .set_event_timer = xqc_api_cli_set_event_timer,
        //.cid_generate_cb = xqc_qch_ddos_cid_generate, /* 设置 随机产生cid 回调函数 */
    };

    static xqc_transport_callbacks_t tcb = {
        .write_socket = xqc_api_cli_write_socket,
        .write_socket_ex = xqc_api_cli_write_socket_ex,
        .save_token = xqc_api_cli_save_token, /* save token */
        .save_session_cb = xqc_api_cli_save_session_cb,
        .save_tp_cb = xqc_api_cli_save_tp_cb,
        .conn_update_cid_notify = xqc_api_cli_conn_update_cid_notify,
        .ready_to_create_path_notify = xqc_api_cli_conn_create_path,
        .path_removed_notify = xqc_api_cli_path_removed,
        .conn_closing = xqc_api_cli_conn_closing_notify,
    };

    *cb = callback;
    *transport_cbs = tcb;
}	

int qc_clnt_app_alpn_init_ctx_reg(xqc_clnt_app_alpn_opt_t *ap_cbs, xqc_api_cli_ctx_t *ctx,
											xqc_api_alpn_type_t alpn_type) {
	int ret = 0;
	if (alpn_type == ALPN_HQ) {
		/*QUIC transfer layer*/
		xqc_hq_callbacks_t hq_cbs = {
		   .hqc_cbs = {
			   .conn_create_notify = xqc_api_cli_hq_conn_create_notify,
			   .conn_close_notify = xqc_api_cli_hq_conn_close_notify,
               .conn_handshake_finished = xqc_api_cli_hq_conn_handshake_finished,
		   },
		   .hqr_cbs = {
			   .req_close_notify = xqc_api_cli_hq_req_close_notify,
			   .req_read_notify = xqc_api_cli_hq_req_read_notify,
			   .req_write_notify = xqc_api_cli_hq_req_write_notify,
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
	}else if (alpn_type == ALPN_H3) {
		xqc_h3_callbacks_t h3_cbs = {
		   .h3c_cbs = {
			   .h3_conn_create_notify = xqc_api_cli_h3_conn_create_notify,
			   .h3_conn_close_notify = xqc_api_cli_h3_conn_close_notify,
			   .h3_conn_handshake_finished = xqc_api_cli_h3_conn_handshake_finished,
		   },
		   .h3r_cbs = {
			   .h3_request_create_notify = xqc_api_cli_h3_request_create_notify,
			   .h3_request_close_notify = xqc_api_cli_h3_request_close_notify,
			   .h3_request_read_notify = xqc_api_cli_h3_request_read_notify,
			   .h3_request_write_notify = xqc_api_cli_h3_request_write_notify,
			   .rcv_data_app = ap_cbs->rcv_data_cb,
			   .snd_data_app = ap_cbs->snd_data_cb,
		   }
		   /*
		   .h3_ext_dgram_cbs = {
		   .dgram_read_notify = xqc_server_h3_ext_datagram_read_callback,
		   .dgram_write_notify = xqc_server_h3_ext_datagram_write_callback,
		   .dgram_acked_notify = xqc_server_h3_ext_datagram_acked_callback,
		   .dgram_lost_notify = xqc_server_h3_ext_datagram_lost_callback,
		   .dgram_mss_updated_notify = xqc_server_h3_ext_datagram_mss_updated_callback,
		   },
		   .h3_ext_bs_cbs = {
			 .bs_read_notify = xqc_h3_ext_bytestream_read_callback,
			 .bs_write_notify = xqc_h3_ext_bytestream_write_callback,
			 .bs_create_notify = xqc_h3_ext_bytestream_create_callback,
			 .bs_close_notify = xqc_h3_ext_bytestream_close_callback,
		   }*/
		};

		/* init http3 context */
		ret = xqc_h3_ctx_init(ctx->engine, &h3_cbs);
		if (ret != XQC_OK) {
           if (ctx->engine)
		   xqc_log(ctx->engine->log, XQC_LOG_ERROR,"|init h3 context error, ret: %d", ret);
		   return ret;
		}
	} else {
		//XQC_ALPN_TRANSPORT
    	ret = xqc_engine_register_alpn(ctx->engine, XQC_ALPN_TRANSPORT, strlen(XQC_ALPN_TRANSPORT), &ap_cbs->app_cbs, NULL);
        if (ret != XQC_OK) {
           if (ctx->engine)
		   xqc_log(ctx->engine->log, XQC_LOG_ERROR,"|init alpn trans context error, ret: %d", ret);
		   return ret;
		}
	}
    return ret;
	//client_create_ctx
}

#if 0
int
xqc_api_cli_init_alpn_ctx(xqc_api_cli_ctx_t *ctx, xqc_hq_callbacks_t hq_cbs)
{
    int ret = 0;
	/*QUIC transfer layer*/
    xqc_hq_callbacks_t hq_cbs = {
        .hqc_cbs = {
            .conn_create_notify = xqc_api_cli_hq_conn_create_notify,
            .conn_close_notify = xqc_api_cli_hq_conn_close_notify,
        },
        .hqr_cbs = {
            .req_close_notify = xqc_api_cli_hq_req_close_notify,
            .req_read_notify = xqc_api_cli_hq_req_read_notify,
            .req_write_notify = xqc_api_cli_hq_req_write_notify,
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
            .h3_conn_create_notify = xqc_api_cli_h3_conn_create_notify,
            .h3_conn_close_notify = xqc_api_cli_h3_conn_close_notify,
            .h3_conn_handshake_finished = xqc_api_cli_h3_conn_handshake_finished,
        },
        .h3r_cbs = {
            .h3_request_create_notify = xqc_api_cli_h3_request_create_notify,
            .h3_request_close_notify = xqc_api_cli_h3_request_close_notify,
            .h3_request_read_notify = xqc_api_cli_h3_request_read_notify,
            .h3_request_write_notify = xqc_api_cli_h3_request_write_notify,
        }
		/*
		.h3_ext_dgram_cbs = {
		.dgram_read_notify = xqc_server_h3_ext_datagram_read_callback,
		.dgram_write_notify = xqc_server_h3_ext_datagram_write_callback,
		.dgram_acked_notify = xqc_server_h3_ext_datagram_acked_callback,
		.dgram_lost_notify = xqc_server_h3_ext_datagram_lost_callback,
		.dgram_mss_updated_notify = xqc_server_h3_ext_datagram_mss_updated_callback,
		},
		.h3_ext_bs_cbs = {
		  .bs_read_notify = xqc_h3_ext_bytestream_read_callback,
		  .bs_write_notify = xqc_h3_ext_bytestream_write_callback,
		  .bs_create_notify = xqc_h3_ext_bytestream_create_callback,
		  .bs_close_notify = xqc_h3_ext_bytestream_close_callback,
		}
		*/
    };

    /* init http3 context */
    ret = xqc_h3_ctx_init(ctx->engine, &h3_cbs);
    if (ret != XQC_OK) {
        if (ctx->engine)
        xqc_log(ctx->engine->log, XQC_LOG_ERROR,"|init h3 context error, ret: %d", ret);
        return ret;
    }

    return ret;
}
#endif

int
xqc_api_cli_init_xquic_engine(xqc_api_cli_ctx_t *ctx, xqc_api_cli_args_t *args)
{
    /* init engine ssl config */
    xqc_engine_ssl_config_t engine_ssl_config;
    xqc_transport_callbacks_t transport_cbs;
    xqc_api_cli_init_engine_ssl_config(&engine_ssl_config, args);

    /* init engine callbacks */
    xqc_engine_callback_t callback;
    xqc_api_cli_init_callback(&callback, &transport_cbs, args);

    xqc_config_t config;
    if (xqc_engine_get_default_config(&config, XQC_ENGINE_CLIENT) < 0) {
        return XQC_ERROR;
    }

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
        transport_cbs.write_mmsg = xqc_client_write_mmsg,
        transport_cbs.write_mmsg_ex = xqc_client_mp_write_mmsg;
        config.sendmmsg_on = 1;
    }

    ctx->engine = xqc_engine_create(XQC_ENGINE_CLIENT, &config, 
                                     &engine_ssl_config, &callback, &transport_cbs, ctx);
    if (ctx->engine == NULL) {
        //xqc_log(ctx->engine->log, XQC_LOG_ERROR,"|xqc_engine_create error");
        return XQC_ERROR;
    }

    return XQC_OK;
}


int
xqc_api_cli_init_xquic_connection(xqc_api_cli_user_conn_t *user_conn,
    xqc_api_cli_args_t *args)
{
    /* load 0-rtt args before create connection */
    xqc_api_cli_init_0rtt(args);

    /* init connection settings */
    xqc_conn_settings_t conn_settings;
    xqc_api_cli_init_conneciton_settings(&conn_settings, args);

    xqc_conn_ssl_config_t conn_ssl_config;
    xqc_api_cli_init_conn_ssl_config(&conn_ssl_config, args);

    if (args->quic_cfg.alpn_type == ALPN_H3) {
        // const xqc_cid_t *cid = xqc_h3_connect(user_conn->ctx->engine, &conn_settings,
        //     args->quic_cfg.token, args->quic_cfg.token_len, args->net_cfg.host, args->quic_cfg.no_encryption, &conn_ssl_config, 
        //     (struct sockaddr*)&args->net_cfg.addr, args->net_cfg.addr_len, user_conn);
        const xqc_cid_t *cid = xqc_h3_connect(user_conn->ctx->engine, &conn_settings,
                            args->quic_cfg.token, args->quic_cfg.token_len, args->net_cfg.host, args->quic_cfg.no_encryption, &conn_ssl_config, 
                            user_conn->peer_addr, user_conn->peer_addrlen, user_conn);
        /*const xqc_cid_t *cid = xqc_h3_connect(user_conn->ctx->engine, &conn_settings,
                            args->quic_cfg.token, args->quic_cfg.token_len,
                            args->net_cfg.servers[user_conn->task->server_index].host,
                            args->quic_cfg.no_encryption, &conn_ssl_config, 
                            user_conn->peer_addr, user_conn->peer_addrlen, user_conn);*/
        if (cid == NULL) {
            return -1;
        }

        memcpy(&user_conn->cid, cid, sizeof(xqc_cid_t));
    } else if (args->quic_cfg.alpn_type == ALPN_HQ) {
        const xqc_cid_t *cid = xqc_hq_connect(user_conn->ctx->engine, &conn_settings,
            args->quic_cfg.token, args->quic_cfg.token_len, args->net_cfg.host, args->quic_cfg.no_encryption, &conn_ssl_config, 
            user_conn->peer_addr, user_conn->peer_addrlen, user_conn);
            /*const xqc_cid_t *cid = xqc_h3_connect(user_conn->ctx->engine, &conn_settings,
                            args->quic_cfg.token, args->quic_cfg.token_len,
                            args->net_cfg.servers[user_conn->task->server_index].host,
                            args->quic_cfg.no_encryption, &conn_ssl_config, 
                            user_conn->peer_addr, user_conn->peer_addrlen, user_conn);*/
            //(struct sockaddr*)&args->net_cfg.addr, args->net_cfg.addr_len, user_conn);

        if (cid == NULL) {
            return -1;
        }

        memcpy(&user_conn->cid, cid, sizeof(xqc_cid_t));
    } else {//others app alpn
		const xqc_cid_t *cid = xqc_connect(user_conn->ctx->engine, &conn_settings, args->quic_cfg.token, args->quic_cfg.token_len,
								 args->net_cfg.host, args->quic_cfg.no_encryption, &conn_ssl_config,
								 user_conn->peer_addr, user_conn->peer_addrlen, XQC_ALPN_TRANSPORT, user_conn);
                                 //args->net_cfg.servers[user_conn->task->server_index].host,
                                 //args->net_cfg.addr_len, XQC_ALPN_TRANSPORT, user_conn);//args->quic_cfg.alpn_type
		if (cid == NULL) {
            if (user_conn && user_conn->ctx && user_conn->ctx->engine)
			xqc_log(user_conn->ctx->engine->log, XQC_LOG_ERROR,"|xqc_connect error");
			return -1;
        }
        memcpy(&user_conn->cid, cid, sizeof(xqc_cid_t));
	}

    if (conn_settings.enable_multipath
        && conn_settings.multipath_version >= XQC_MULTIPATH_10
        && args->quic_cfg.send_path_standby == 1)
    {
        user_conn->send_path_standby = 1;
        user_conn->path_status = 0;
        user_conn->path_status_timer_threshold = args->quic_cfg.path_status_timer_threshold;
        user_conn->path_status_time = 0;
    }

    return 0;
}


uint8_t
xqc_api_cli_is_0rtt_compliant(xqc_api_cli_args_t *args)
{
    return (args->quic_cfg.use_0rtt
        && args->quic_cfg.st_len > 0 && args->quic_cfg.tp_len > 0);
}


int
qc_clnt_send_request(xqc_api_cli_user_conn_t *user_conn, xqc_api_cli_args_t *args,
    xqc_api_cli_request_t *reqs, int req_cnt) {
    if (xqc_api_cli_is_0rtt_compliant(args)) {
        // xqc_log(user_conn->ctx->engine->log, XQC_LOG_ERROR,"|0rtt compliant, send 0rtt streams");
        if (xqc_api_cli_send_requests(user_conn, args, reqs, req_cnt) < 0) {
            if (user_conn && user_conn->ctx && user_conn->ctx->engine)
            xqc_log(user_conn->ctx->engine->log, XQC_LOG_ERROR,"|client send reqs failed!");
            return XQC_ERROR;
        } else {
            return XQC_OK;
        }
    }

    if (args->quic_cfg.close_path) {
        user_conn->ev_close_path = event_new(user_conn->ctx->eb, -1, 0, 
                                            xqc_api_cli_close_path_timeout, 
                                            user_conn);
        struct timeval tv = {
            .tv_sec = args->quic_cfg.close_path / 1000,
            .tv_usec = (args->quic_cfg.close_path % 1000) * 1000,
        };
        event_add(user_conn->ev_close_path, &tv);
    }

    if (args->net_cfg.rebind_p0) {
        user_conn->ev_rebinding_p0 = event_new(user_conn->ctx->eb, -1, 0, 
                                               xqc_api_cli_rebind_path0, 
                                               user_conn);
        struct timeval tv = {
            .tv_sec = 2,
            .tv_usec = 0,
        };
        event_add(user_conn->ev_rebinding_p0, &tv);
    }

    if (args->net_cfg.rebind_p1) {
        user_conn->ev_rebinding_p1 = event_new(user_conn->ctx->eb, -1, 0, 
                                               xqc_api_cli_rebind_path1, 
                                               user_conn);
        struct timeval tv = {
            .tv_sec = 3,
            .tv_usec = 0,
        };
        event_add(user_conn->ev_rebinding_p1, &tv);
    }

    if (args->req_cfg.req_start_delay) {
        user_conn->ev_delay_req = event_new(user_conn->ctx->eb, -1, 0, 
                                            xqc_api_cli_delayed_req_start, 
                                            user_conn);
        struct timeval tv = {
            .tv_sec = args->req_cfg.req_start_delay / 1000,
            .tv_usec = (args->req_cfg.req_start_delay % 1000) * 1000,
        };
        event_add(user_conn->ev_delay_req, &tv);

    } else {
        /* TODO: fix MAX_STREAMS bug */
        if (args->req_cfg.serial) {
            if (xqc_api_cli_send_requests(user_conn, args, reqs, req_cnt > 1 ? 1 : req_cnt) < 0) {
                if (user_conn && user_conn->ctx && user_conn->ctx->engine)
				xqc_log(user_conn->ctx->engine->log, XQC_LOG_ERROR,"|client send reqs failed!");
				return XQC_ERROR;
			}
        } else {
        	if (xqc_api_cli_send_requests(user_conn, args, reqs, req_cnt) < 0) {
                if (user_conn && user_conn->ctx && user_conn->ctx->engine)
				xqc_log(user_conn->ctx->engine->log, XQC_LOG_ERROR,"|client send reqs failed!");
				return XQC_ERROR;
			}
        }
        #if 0
        if (req_cnt > user_conn->ctx->task_ctx.schedule.schedule_info[user_conn->task->task_idx].req_create_cnt
            && args->req_cfg.idle_gap 
            && args->req_cfg.batch_cnt
            && !args->req_cfg.serial) 
        {

            user_conn->ev_idle_restart = event_new(user_conn->ctx->eb, -1, 0, 
                                                    xqc_demo_cli_delayed_idle_restart, 
                                                    user_conn);
            struct timeval tv = {
                .tv_sec = args->req_cfg.idle_gap / 1000,
                .tv_usec = (args->req_cfg.idle_gap % 1000) * 1000,
            };
            event_add(user_conn->ev_idle_restart, &tv); 
        }
        #endif
    }
	return XQC_OK;
}

void
xqc_api_cli_init_ctx(xqc_api_cli_ctx_t *pctx, xqc_api_cli_args_t *args)
{
    strncpy(pctx->log_path, args->env_cfg.log_path, sizeof(pctx->log_path) - 1);
    pctx->args = args;
    xqc_api_cli_open_log_file(pctx);
    xqc_api_cli_open_keylog_file(pctx);
}


int
xqc_api_cli_all_tasks_finished(xqc_api_cli_ctx_t *ctx)
{
    if (!ctx || !ctx->task_ctx.schedule.schedule_info) return 0;
    for (size_t i = 0; i < ctx->task_ctx.task_cnt; i++) {
        if (ctx->task_ctx.schedule.schedule_info[i].status <= TASK_STATUS_RUNNING) {
            return 0;
        }
    }
    return 1;
}


/* get an waiting task while task scheduler is idle */
int
xqc_api_cli_get_idle_waiting_task(xqc_api_cli_ctx_t *ctx)
{
    if (!ctx || !ctx->task_ctx.schedule.schedule_info) return 0;
    int waiting_idx = -1;
    int idle_flag = 1;
    for (size_t i = 0; i < ctx->task_ctx.task_cnt; i++) {
        /* if any task is running, break loop, and return no task */
        if (ctx->task_ctx.schedule.schedule_info[i].status == TASK_STATUS_RUNNING) {
            idle_flag = 0;
            break;
        }

        if (waiting_idx < 0
            && ctx->task_ctx.schedule.schedule_info[i].status == TASK_STATUS_WAITTING)
        {
            /* mark the first idle task */
            waiting_idx = i;
        }

    }

    return idle_flag ? waiting_idx : -1;
}

#if 0
static int 
xqc_client_create_socket(int type, const struct sockaddr *saddr, socklen_t saddr_len, char *interface_type)
{
    int size;
    int fd = -1;
    int flags;

    /* create fd & set socket option */
    fd = socket(type, SOCK_DGRAM, 0);
    if (fd < 0) {
        printf("create socket failed, errno: %d", get_sys_errno());
        return -1;
    }

#ifdef XQC_SYS_WINDOWS
    if (ioctlsocket(fd, FIONBIO, &flags) == SOCKET_ERROR) {
		goto err;
	}
#else
    if (fcntl(fd, F_SETFL, O_NONBLOCK) == -1) {
        printf("set socket nonblock failed, errno: %d", get_sys_errno());
        goto err;
    }
#endif

    size = 1 * 1024 * 1024;
    if (setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof(int)) < 0) {
        printf("setsockopt failed, errno: %d", get_sys_errno());
        goto err;
    }

    if (setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &size, sizeof(int)) < 0) {
        printf("setsockopt failed, errno: %d", get_sys_errno());
        goto err;
    }

#if !defined(__APPLE__)
    int val = IP_PMTUDISC_DO;
    setsockopt(fd, IPPROTO_IP, IP_MTU_DISCOVER, &val, sizeof(val));
#endif

    g_last_sock_op_time = xqc_now();

    if (interface_type != NULL
        && xqc_client_bind_to_interface(fd, interface_type) < 0) 
    {
        printf("|xqc_client_bind_to_interface error|");
        goto err;
    }

    /* connect to peer addr */
#if !defined(__APPLE__)
    if (connect(fd, (struct sockaddr *)saddr, saddr_len) < 0) {
        printf("connect socket failed, errno: %d", get_sys_errno());
        goto err;
    }
#endif

    return fd;

err:
    close(fd);
    return -1;
}
#endif

void 
qc_convert_addr_text_to_sockaddr(int type,
    const char *addr_text, unsigned int port,
    struct sockaddr *saddr, socklen_t *saddr_len)
{
    if (type == AF_INET6) {
        struct sockaddr_in6 *addr_v6 = (struct sockaddr_in6 *)saddr;
        memset(addr_v6, 0, sizeof(struct sockaddr_in6));
        inet_pton(type, addr_text, &(addr_v6->sin6_addr.s6_addr));
        addr_v6->sin6_family = type;
        addr_v6->sin6_port = htons(port);
        *saddr_len = sizeof(struct sockaddr_in6);

    } else {
        struct sockaddr_in *addr_v4 = (struct sockaddr_in *)saddr;
        memset(addr_v4, 0, sizeof(struct sockaddr_in));
        inet_pton(type, addr_text, &(addr_v4->sin_addr.s_addr));
        addr_v4->sin_family = type;
        addr_v4->sin_port = htons(port);
        *saddr_len = sizeof(struct sockaddr_in);
    }
}

static int
xqc_api_cli_create_socket(int type, xqc_api_cli_user_path_t *user_path, 
                            xqc_api_cli_net_config_t* cfg,
                            int path_seq)
{

    if (cfg->ifcnt && path_seq >= cfg->ifcnt) {
        if (user_path && user_path->user_conn && user_path->user_conn->ctx && user_path->user_conn->ctx->engine)
        xqc_log(user_path->user_conn->ctx->engine->log, XQC_LOG_ERROR,"|too many sockets (ifcnt:%d)", cfg->ifcnt);
        return -1;
    }
    if (cfg->bound_fd != -1) {
        user_path->last_sock_op_time = xqc_now();
             /* connect to peer addr */
        #if !defined(__APPLE__)
        if (connect(cfg->bound_fd, (struct sockaddr *)&user_path->peer_addr, user_path->peer_addrlen) < 0) {
            if (user_path && user_path->user_conn && user_path->user_conn->ctx && user_path->user_conn->ctx->engine)
            xqc_log(user_path->user_conn->ctx->engine->log, XQC_LOG_ERROR,"|connect socket failed, errno: %d", get_sys_errno());
            goto err;
        }
        #endif
        // 复用之前的 fd
        return cfg->bound_fd;
    }
    int size;
    int fd = 0;
    int ret;
    int flags = 1;
    socklen_t  local_addrlen;
    struct sockaddr_in local_addr;
    struct sockaddr_in6 local_addr6;

    fd = socket(type, SOCK_DGRAM, 0);
    if (fd < 0) {
        if (user_path && user_path->user_conn && user_path->user_conn->ctx && user_path->user_conn->ctx->engine)
        xqc_log(user_path->user_conn->ctx->engine->log, XQC_LOG_ERROR,"|create socket failed, errno: %d", get_sys_errno());
        return -1;
    }
#ifdef XQC_SYS_WINDOWS
    if (ioctlsocket(fd, FIONBIO, &flags) == SOCKET_ERROR) {
		goto err;
	}
#else
    if (fcntl(fd, F_SETFL, O_NONBLOCK) == -1) {
        if (user_path && user_path->user_conn && user_path->user_conn->ctx && user_path->user_conn->ctx->engine)
        xqc_log(user_path->user_conn->ctx->engine->log, XQC_LOG_ERROR,"|set socket nonblock failed, errno: %d", get_sys_errno());
        goto err;
    }
#endif
    size = 3 * 1024 * 1024;
    if (setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof(int)) < 0) {
        if (user_path && user_path->user_conn && user_path->user_conn->ctx && user_path->user_conn->ctx->engine)
        xqc_log(user_path->user_conn->ctx->engine->log, XQC_LOG_ERROR,"|setsockopt failed, errno: %d", get_sys_errno());
        goto err;
    }

    if (setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &size, sizeof(int)) < 0) {
        if (user_path && user_path->user_conn && user_path->user_conn->ctx && user_path->user_conn->ctx->engine)
        xqc_log(user_path->user_conn->ctx->engine->log, XQC_LOG_ERROR,"|setsockopt failed, errno: %d", get_sys_errno());
        goto err;
    }

    if (cfg->ifcnt) {
#if !defined(XQC_SYS_WINDOWS)
        struct ifreq ifr;
        memset(&ifr, 0x00, sizeof(ifr));
        strncpy(ifr.ifr_name, cfg->iflist[path_seq], sizeof(ifr.ifr_name) - 1);

#if !defined(__APPLE__)
        if (user_path && user_path->user_conn && user_path->user_conn->ctx && user_path->user_conn->ctx->engine)
        xqc_log(user_path->user_conn->ctx->engine->log, XQC_LOG_DEBUG,"|fd: %d. bind to nic: %s", fd, cfg->iflist[path_seq]);
        if (setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, (char *)&ifr, sizeof(ifr)) < 0) {
            if (user_path && user_path->user_conn && user_path->user_conn->ctx && user_path->user_conn->ctx->engine)
            xqc_log(user_path->user_conn->ctx->engine->log, XQC_LOG_ERROR,"|bind to nic error: %d, try use sudo", errno);
            goto err;
        }
#endif
#endif
    }
    user_path->last_sock_op_time = xqc_now();
    char zero_array[64] = {0};
    if (memcmp(cfg->local_addr, zero_array, sizeof(cfg->local_addr)) != 0 && cfg->port > 0) {
        memset(&local_addr6, 0, sizeof(local_addr6));
        memset(&local_addr, 0, sizeof(local_addr));
        struct sockaddr *addr = (AF_INET6 == type) ? (struct sockaddr*)&local_addr6 : (struct sockaddr*)&local_addr;
        qc_convert_addr_text_to_sockaddr(type, cfg->local_addr, cfg->port, addr, &local_addrlen);
        if (bind(fd, addr, local_addrlen) < 0) {
            if (user_path && user_path->user_conn && user_path->user_conn->ctx && user_path->user_conn->ctx->engine)
            xqc_log(user_path->user_conn->ctx->engine->log, XQC_LOG_ERROR,"|bind socket failed, errno: %d", get_sys_errno());
            goto err;
        }
    }

    /* connect to peer addr */
#if !defined(__APPLE__)
    if (connect(fd, (struct sockaddr *)&user_path->peer_addr, user_path->peer_addrlen) < 0) {
        if (user_path && user_path->user_conn && user_path->user_conn->ctx && user_path->user_conn->ctx->engine)
        xqc_log(user_path->user_conn->ctx->engine->log, XQC_LOG_ERROR,"|connect socket failed, errno: %d", get_sys_errno());
        goto err;
    }
#endif
    cfg->bound_fd = fd;
    return fd;

err:
    close(fd);
    return -1;
}

void qc_client_init_addr(xqc_api_cli_user_conn_t *user_conn,
    const char *server_addr, int server_port, int ip_type)
{
    if (ip_type == AF_INET6) {
        user_conn->local_addr = (struct sockaddr *)calloc(1, sizeof(struct sockaddr_in6));
        user_conn->local_addrlen = sizeof(struct sockaddr_in6);
        user_conn->peer_addr = (struct sockaddr *)calloc(1, sizeof(struct sockaddr_in6));
        user_conn->peer_addrlen = sizeof(struct sockaddr_in6);

    } else {
        user_conn->local_addr = (struct sockaddr *)calloc(1, sizeof(struct sockaddr_in));
        user_conn->local_addrlen = sizeof(struct sockaddr_in);
        user_conn->peer_addr = (struct sockaddr *)calloc(1, sizeof(struct sockaddr_in));
        user_conn->peer_addrlen = sizeof(struct sockaddr_in);
    }
    qc_convert_addr_text_to_sockaddr(ip_type, 
            server_addr, server_port,
            user_conn->peer_addr, 
            &user_conn->peer_addrlen);
}

//xqc_client_create_path
int xqc_api_cli_init_user_path(xqc_api_cli_user_conn_t *user_conn, 
								int path_seq, uint64_t path_id) {
	xqc_api_cli_ctx_t *ctx = user_conn->ctx;
	xqc_api_cli_user_path_t *user_path = &user_conn->paths[path_seq];
	/* create the initial path */
    if (user_path->peer_addrlen <= 0 || IN6_IS_ADDR_UNSPECIFIED(&user_path->peer_addr.sin6_addr)) {
        user_path->peer_addrlen = user_conn->peer_addrlen;
        memcpy(&user_path->peer_addr, user_conn->peer_addr, user_path->peer_addrlen);
    }
    //xqc_client_create_conn_socket(user_conn)
    //xqc_client_create_conn_socket
	user_path->fd = xqc_api_cli_create_socket(user_conn->ip_type, user_path, &ctx->args->net_cfg, path_seq);
	if (user_path->fd < 0) {
        if (ctx->engine)
		xqc_log(ctx->engine->log, XQC_LOG_ERROR,"|xqc_create_socket error");
		return -1;
	}

	user_path->rebind_fd = -1;
	user_path->ev_rebind_socket = NULL;

	if (ctx->args->net_cfg.rebind_p0 && path_seq == 0) {
		user_path->rebind_fd = xqc_api_cli_create_socket(user_conn->ip_type, user_path, &ctx->args->net_cfg, path_seq);
		if (user_path->rebind_fd < 0) {
            if (ctx->engine)
			xqc_log(ctx->engine->log, XQC_LOG_ERROR,"|xqc_create_rebind_socket error");
			return -1;
		}
	}

	if (ctx->args->net_cfg.rebind_p1 && path_seq == 1) {
		user_path->rebind_fd = xqc_api_cli_create_socket(user_conn->ip_type, user_path, &ctx->args->net_cfg, path_seq);
		if (user_path->rebind_fd < 0) {
            if (ctx->engine)
			xqc_log(ctx->engine->log, XQC_LOG_ERROR,"|xqc_create_rebind_socket error");
			return -1;
		}
	}

	/* socket event */
	user_path->ev_socket = event_new(ctx->eb, user_path->fd, EV_READ | EV_PERSIST,
									 qc_clnt_socket_event_process, user_conn);
	event_add(user_path->ev_socket, NULL);

	if (user_path->rebind_fd != -1) {
		user_path->ev_rebind_socket = event_new(ctx->eb, user_path->rebind_fd, EV_READ | EV_PERSIST,
												qc_clnt_socket_event_process, user_conn);
		event_add(user_path->ev_rebind_socket, NULL);
	}

	/* xquic timer */
	user_path->ev_timeout = event_new(ctx->eb, -1, 0, xqc_api_cli_idle_callback, user_path);
	struct timeval tv;
	tv.tv_sec = ctx->args->net_cfg.conn_timeout;
	tv.tv_usec = 0;
	event_add(user_path->ev_timeout, &tv);

	user_conn->active_path_cnt++;
	user_conn->total_path_cnt++;
	user_path->is_active = 1;
	user_path->user_conn = user_conn;
	user_path->path_id = path_id;

	// xqc_log(ctx->engine->log, XQC_LOG_ERROR,"|No.%d path created id = %"PRIu64"", user_conn->total_path_cnt - 1, path_id);
	return 0;
}
int
qc_clnt_conn_socket_create(xqc_api_cli_user_conn_t *user_conn, int path_seq, 
									uint64_t path_id, xqc_api_cli_args_t *args) {
  /* create the initial path & socket */
  user_conn->ip_type = user_conn->ctx->args->net_cfg.ip_type;
  qc_client_init_addr(user_conn, user_conn->ctx->args->net_cfg.server_addr, 
                      user_conn->ctx->args->net_cfg.server_port, user_conn->ip_type);
  /*qc_client_init_addr(user_conn, args->net_cfg.servers[user_conn->task->server_index].server_addr, 
                      args->net_cfg.servers[user_conn->task->server_index].server_port,
                      user_conn->ip_type);*/
	if (XQC_OK != xqc_api_cli_init_user_path(user_conn, path_seq, path_id)) {
    if (user_conn->ctx->engine)
    xqc_log(user_conn->ctx->engine->log, XQC_LOG_ERROR,"||xqc_api_cli_init_user_path FAILED|");
    user_conn->paths[path_seq].is_active = 0;
    if (user_conn->active_path_cnt > 0) {
            user_conn->active_path_cnt--;
    }
    /* remove event handle */
    if (user_conn->paths[path_seq].ev_socket) {
        event_del(user_conn->paths[path_seq].ev_socket);
        event_free(user_conn->paths[path_seq].ev_socket);
        user_conn->paths[path_seq].ev_socket = NULL;
    }
    if (user_conn->paths[path_seq].ev_timeout > 0) {
        event_del(user_conn->paths[path_seq].ev_timeout);
        event_free(user_conn->paths[path_seq].ev_timeout);
        user_conn->paths[path_seq].ev_timeout = NULL;
    }
    if (user_conn->paths[path_seq].ev_rebind_socket) {
        event_del(user_conn->paths[path_seq].ev_rebind_socket);
        event_free(user_conn->paths[path_seq].ev_rebind_socket);
        user_conn->paths[path_seq].ev_rebind_socket = NULL;
    }
    if (user_conn->paths[path_seq].fd != -1) {
        close(user_conn->paths[path_seq].fd);
        user_conn->paths[path_seq].fd = -1;
    }
    if (user_conn->paths[path_seq].rebind_fd != -1) {
        close(user_conn->paths[path_seq].rebind_fd);
        user_conn->paths[path_seq].rebind_fd = -1;
    }
    if (user_conn->local_addr) {
        free(user_conn->local_addr);
        user_conn->local_addr = NULL;
        user_conn->local_addrlen = 0;
    }
    if (user_conn->peer_addr) {
        free(user_conn->peer_addr);
        user_conn->peer_addr = NULL;
        user_conn->peer_addrlen = 0;
    }
		return XQC_ERROR;
	}
	/*init client connection*/
  if (XQC_OK != xqc_api_cli_init_xquic_connection(user_conn, args)) {
    if (user_conn->ctx->engine)
    xqc_log(user_conn->ctx->engine->log, XQC_LOG_ERROR,"||xqc_api_cli_start FAILED|");
    user_conn->paths[path_seq].is_active = 0;
    if (user_conn->active_path_cnt > 0) {
            user_conn->active_path_cnt--;
    }
    /* remove event handle */
    if (user_conn->paths[path_seq].ev_socket) {
        event_del(user_conn->paths[path_seq].ev_socket);
        event_free(user_conn->paths[path_seq].ev_socket);
        user_conn->paths[path_seq].ev_socket = NULL;
    }
    if (user_conn->paths[path_seq].ev_timeout > 0) {
        event_del(user_conn->paths[path_seq].ev_timeout);
        event_free(user_conn->paths[path_seq].ev_timeout);
        user_conn->paths[path_seq].ev_timeout = NULL;
    }
    if (user_conn->paths[path_seq].ev_rebind_socket) {
        event_del(user_conn->paths[path_seq].ev_rebind_socket);
        event_free(user_conn->paths[path_seq].ev_rebind_socket);
        user_conn->paths[path_seq].ev_rebind_socket = NULL;
    }
    if (user_conn->paths[path_seq].fd != -1) {
        close(user_conn->paths[path_seq].fd);
        user_conn->paths[path_seq].fd = -1;
    }
    if (user_conn->paths[path_seq].rebind_fd != -1) {
        close(user_conn->paths[path_seq].rebind_fd);
        user_conn->paths[path_seq].rebind_fd = -1;
    }
    if (user_conn->local_addr) {
        free(user_conn->local_addr);
        user_conn->local_addr = NULL;
        user_conn->local_addrlen = 0;
    }
    if (user_conn->peer_addr) {
        free(user_conn->peer_addr);
        user_conn->peer_addr = NULL;
        user_conn->peer_addrlen = 0;
    }
    return XQC_ERROR;
  }

	//xqc_client_user_conn_create no need
  return XQC_OK;
}

void
xqc_api_cli_init_scmr(xqc_api_cli_task_ctx_t *tctx, xqc_api_cli_args_t *args)
{
    if (!tctx || !args) return;
    tctx->task_cnt = 1; /* one task, one connection, all requests */

    /* init task list */
    tctx->tasks = calloc(1, sizeof(xqc_api_cli_task_t) * 1);
    tctx->tasks->req_cnt = args->req_cfg.request_cnt;
    tctx->tasks->reqs = args->req_cfg.reqs;

    /* init schedule */
    tctx->schedule.schedule_info = calloc(1, sizeof(xqc_api_cli_task_schedule_info_t) * 1);
}


void
xqc_api_cli_init_scsr(xqc_api_cli_task_ctx_t *tctx, xqc_api_cli_args_t *args)
{
    if (!tctx || !args) return;
    if (args->req_cfg.request_cnt < 1) {
        tctx->task_cnt = 1;
    } else {
        tctx->task_cnt = args->req_cfg.request_cnt;
    }
    /* init task list */
    tctx->tasks = calloc(1, sizeof(xqc_api_cli_task_t) * tctx->task_cnt);
    for (int i = 0; i < tctx->task_cnt; i++) {
        tctx->tasks[i].task_idx = i;
        tctx->tasks[i].req_cnt = 1;
        tctx->tasks[i].reqs = (xqc_api_cli_request_t*)args->req_cfg.reqs + i;
    }

    /* init schedule */
    tctx->schedule.schedule_info = calloc(1, sizeof(xqc_api_cli_task_schedule_info_t) * tctx->task_cnt);
}


/* create task info according to args */
void
qc_api_cli_init_tasks(xqc_api_cli_ctx_t *ctx)
{
    if (!ctx) return;
    ctx->task_ctx.mode = ctx->args->net_cfg.mode;
    switch (ctx->args->net_cfg.mode) {
    case MODE_SCMR:
        xqc_api_cli_init_scmr(&ctx->task_ctx, ctx->args);
        break;

    case MODE_SCSR_SERIAL:
    case MODE_SCSR_CONCURRENT:
        xqc_api_cli_init_scsr(&ctx->task_ctx, ctx->args);
        break;

    default:
        break;
    }
}

void
xqc_api_cli_free_ctx(xqc_api_cli_ctx_t *ctx)
{
    xqc_api_cli_close_keylog_file(ctx);
    xqc_api_cli_close_log_file(ctx);

    if (ctx->args) {
        free(ctx->args);
        ctx->args = NULL;
    }
    if (ctx->task_ctx.tasks) {
        free(ctx->task_ctx.tasks);
        ctx->task_ctx.tasks = NULL;
    }
    if (ctx->task_ctx.schedule.schedule_info) {
        free(ctx->task_ctx.schedule.schedule_info);
        ctx->task_ctx.schedule.schedule_info = NULL;
    }
    if (ctx->ev_engine) {
        event_free(ctx->ev_engine);
        ctx->ev_engine = NULL;
    }
    if (ctx->ev_task) {
        event_free(ctx->ev_task);
        ctx->ev_engine = NULL;
    }
    if (ctx->ev_kill) {
        event_free(ctx->ev_kill);
        ctx->ev_kill = NULL;
    }
    if (ctx->eb) {
        event_base_free(ctx->eb);
        ctx->eb = NULL;
    }
    free(ctx);
}

int qc_clnt_init(xqc_api_cli_args_t **clnt_cfg, xqc_api_cli_ctx_t **ctx,
                 const char* val ,
                 config_update_callback config_update_cb) {
    if (*clnt_cfg == NULL) {
        *clnt_cfg = (xqc_api_cli_args_t *)calloc(1, sizeof(xqc_api_cli_args_t));
    }
    if (*ctx == NULL) {
        *ctx = (xqc_api_cli_ctx_t *)calloc(1, sizeof(xqc_api_cli_ctx_t));
    }
    if (*clnt_cfg == NULL || *ctx == NULL) {
        //printf("calloc args or ctx error");
        return -1;
    }
    /* init env if necessary */
    xqc_platform_init_env();
    xqc_api_cli_init_args(*clnt_cfg);
	  /* init client ctx */
	  xqc_api_cli_init_ctx(*ctx, *clnt_cfg);
    if (val != NULL && config_update_cb != NULL) {
        (*clnt_cfg)->quic_cfg.config_update_cb = config_update_cb;
        (*clnt_cfg)->quic_cfg.config_update_cb(*ctx, val);
    } else {
        (*clnt_cfg)->quic_cfg.config_update_cb = NULL;
    }
  	return 0;
}

int qc_clnt_engine_create_reg(xqc_api_cli_ctx_t *ctx, xqc_api_cli_args_t *args,
										xqc_clnt_app_alpn_opt_t *ap_cbs) {
	if (xqc_api_cli_init_xquic_engine(ctx, args) < 0) {
        return -1;
    }
	
	if (qc_clnt_app_alpn_init_ctx_reg(ap_cbs, ctx, args->quic_cfg.alpn_type) < 0) {
        if (ctx->engine)
		xqc_log(ctx->engine->log, XQC_LOG_ERROR,"|reg app callback error!");
		return -1;
	}
	return 0;
}

int qc_clnt_engine_destroy_dereg(xqc_api_cli_ctx_t *ctx) {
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
    if (ctx->args->net_cfg.servers) {
        free(ctx->args->net_cfg.servers);
        pthread_mutex_destroy(&ctx->args->net_cfg.svr_lock);
    }
	xqc_api_cli_free_ctx(ctx);
	return 0;
}
