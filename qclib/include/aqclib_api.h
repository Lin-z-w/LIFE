/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */
#ifndef AQC_LIB_API_H
#define AQC_LIB_API_H
#define _GNU_SOURCE
#include <xquic/xquic.h>
#include "xqc_defs.h"
#include <stdio.h>
#include <memory.h>
#include <errno.h>
#include <signal.h>
#include <fcntl.h>
#include <stdlib.h>
#include <time.h>
#include <inttypes.h>
#include <string.h>
#include <event2/event.h>
#include <netinet/in.h>
#include <sys/time.h>
#include <time.h>
#include "common.h"
#include "aqc_hq_request.h"
#include "aqc_hq.h"
#include "platform.h"
#include "aqc_hq_conn.h"
#include "aqclib.h"
// #include "src/common/xqc_common.h"
// #include "src/common/xqc_memory_pool.h"
#include "aqc_config.h"
#include <pthread.h>
#include "xqc_h3_conn.h"
#include "xqc_log.h"
#include "xqc_engine.h"

#define MAX_PATH_CNT            2
#define MAX_HEADER 100

typedef enum xqc_api_afi_s {
    QC_AF_INET_DEF,
    QC_AF_INET4,
    QC_AF_INET6,
} xqc_api_afi_t;
/* server's structs */
typedef void(*signal_handler)(int signo);
typedef void(*config_update_callback)(void *ctx, const char *cfg);

typedef enum app_rdy_snd_data_flag_s {
	APP_SND_DATA_INIT = 0x0,
	APP_SND_DATA_BGN  = 0x01,
	APP_SND_DATA_FILD = 0x02,
	APP_SND_DATA_RDY  = 0x03,
}app_rdy_snd_data_flag_t;

/**
 * ============================================================================
 * the quic config definition section
 * quic config is those arguments about quic connection
 * all configuration on network should be put under this section
 * ============================================================================
 */

#define SESSION_TICKET_KEY_FILE     "session_ticket.key"
#define SESSION_TICKET_KEY_BUF_LEN  2048

typedef struct {
    pthread_mutex_t lock;      // 全局互斥锁
    char log_prefix[8];       // 日志前缀（不含PID）
    uint32_t max_logs;         // 最大日志文件数（12个）
    uint32_t max_log_size;     // 单个日志最大大小（256K）
    uint32_t logs_per_process; // 每个进程的日志数（2个）
    char log_dir[64];          // 日志路径
} globalLogConfig;

typedef struct xqc_api_svr_net_config_s {
    /* server addr info */
    struct sockaddr addr;
    int     addr_len;
    char    ip[64];
    uint8_t afi;
    uint8_t ip_valid;
    uint8_t bbr_enable_lt_bw;
    uint8_t ping_on;
    short   port;
    /* congestion control algorithm */
    CC_TYPE cc;     /* congestion control algorithm */
    int     pacing; /* is pacing on */

    /* idle persist timeout */
    int     conn_timeout;
    int     batch;
} xqc_api_svr_net_config_t;

typedef struct xqc_api_svr_quic_config_s {
    /* cipher config */
    char cipher_suit[CIPHER_SUIT_LEN];
    char groups[TLS_GROUPS_LEN];

    /* 0-rtt config */
    int  stk_len;                           /* session ticket len */
    char stk[SESSION_TICKET_KEY_BUF_LEN];   /* session ticket buf */

    /* retry */
    int  retry_on;

    /* dummy mode */
    int  dummy_mode;

    /* multipath */
    int  multipath;

    /* multipath version */
    int  multipath_version;
    /* support interop test */
    int is_interop_mode;

    /* ack on any path */
    int  mp_ack_on_any_path;

    /* scheduler */
    char mp_sched[32];
    uint8_t gsave_body;
    uint8_t fec_code_rate;

    uint32_t reinjection;
    uint32_t cid_len;
    uint64_t keyupdate_pkt_threshold;
    uint64_t least_available_cid_count;

    uint32_t enable_fec;
    xqc_int_t fec_ele_bit_size;

    size_t max_pkt_sz;
    size_t fec_max_symbol_size;
    uint64_t fec_max_symbol_num_per_block;
    uint64_t fec_protected_frames;
    uint64_t fec_max_window_size;
    config_update_callback config_update_cb;
} xqc_api_svr_quic_config_t;

/* environment config */
typedef struct xqc_api_env_config_s {
    /* log path */
    char    log_path[PATH_LEN];
    /* out file */
    //char    out_file_dir[PATH_LEN];
    /* source file dir */
    char    source_file_dir[RESOURCE_LEN];
    int     key_output_flag;
    char    key_out_path[PATH_LEN];
    
    size_t  cur_log_size;  //记录当前日志文件的大小
    size_t  cur_key_log_size;
    /* life cycle */
    int     life;
    /* tls certs */
    char    priv_key_path[PATH_LEN];
    char    cert_pem_path[PATH_LEN];

    uint8_t cur_key_log_index;
    uint8_t cur_log_index;
    uint8_t log_level;
    uint8_t log_event_level;
    uint8_t direct_send;
    uint8_t per_sec_stat;
    uint8_t dis_writefile;
    size_t  key_log_size;
    size_t  log_size;  //记录当前日志文件的大小
} xqc_api_env_config_t;
    
typedef struct xqc_api_svr_args_s {
    /* network args */
    xqc_api_svr_net_config_t    net_cfg;

    /* quic args */
    xqc_api_svr_quic_config_t   quic_cfg;

    /* environment args */
    xqc_api_env_config_t        env_cfg;
} xqc_api_svr_args_t;

typedef struct xqc_quic_lb_ctx_s {
    uint8_t    sid_len;
    uint8_t    sid_buf[XQC_MAX_CID_LEN];
    uint8_t    conf_id;
    uint8_t    cid_len;
    uint8_t    cid_buf[XQC_MAX_CID_LEN];
    uint8_t    lb_cid_key[XQC_LB_CID_KEY_LEN];
    int        lb_cid_enc_on;
} xqc_quic_lb_ctx_t;

typedef struct xqc_stats_msg_s {
    uint8_t fec_rate;
    uint8_t congctrl_timeout;
    uint16_t cwnd;
    uint8_t rcv_pkts;
    uint8_t snd_pkts;
    uint16_t est_bw;
    uint8_t loss_rate;
    uint8_t fec_state;
    uint8_t reserve;
} __attribute__((packed)) qc_stats_msg_t, *qc_stats_msg_pt;

typedef struct xqc_stats_ctx_s {
    //uint8_t fec_rate;        // 前向纠错率(0.0-1.0)
    //uint8_t cong_ctl;        // 拥塞控制算法ID
    uint8_t  stat_enable;
    uint8_t  path_state;
    uint32_t rtt_bw;
    uint32_t pacing_rate;
    uint32_t cwnd;           // 拥塞窗口大小(KBytes)目前最大100KB
    float    loss_rate;      // 丢包率(0.0-1.0)
    uint32_t rcv_pkts;       // 接收包数量path
    uint32_t snd_pkts;       // 发送包数量path
    uint32_t con_rcv_pkts;   // 接收包数量conn
    uint32_t con_snd_pkts;   // 发送包数量conn
    uint32_t est_bw;         // 估计带宽(Kbps)
    xqc_engine_t  *engine;
    //uint32_t timeout;        // 超时时间(毫秒)
} __attribute__((packed)) qc_stats_t, *qc_stats_pt;

typedef struct xqc_api_svr_ctx_s {
    uint8_t             al_accepted;    /* already accepted peers*/
    uint8_t             reset_flag;
    struct event_base   *eb;
    xqc_engine_t        *engine;
    struct event        *ev_engine;
    struct event        *ev_timeout;
    int                 activity_flag;
    qc_stats_pt         qc_stats;
#if 0
    /* ipv4 server */
    int                 fd;
    struct sockaddr_in  local_addr;
    socklen_t           local_addrlen;
    struct event        *ev_socket;

    /* ipv6 server */
    int                 fd6;
    struct sockaddr_in6 local_addr6;
    socklen_t           local_addrlen6;
    struct event        *ev_socket6;
#else
    int                 fd;
    struct sockaddr_in6 local_addr;
    socklen_t           local_addrlen;
    struct event        *ev_socket;
#endif
    /* used to remember fd type to send stateless reset */
    int                 current_fd;

    int                 log_fd;
    int                 keylog_fd;
    xqc_quic_lb_ctx_t   quic_lb_ctx;
    xqc_api_svr_args_t *args;
} xqc_api_svr_ctx_t;


typedef struct xqc_api_svr_user_conn_s {
    uint8_t                 al_accepted;    /* already accepted peers*/
    uint8_t                 reset_flag;
    struct event           *ev_timeout;
    struct sockaddr_in6     peer_addr;
    socklen_t               peer_addrlen;
    xqc_cid_t               cid;
    xqc_api_svr_ctx_t      *ctx;
    xqc_connection_t       *quic_conn;//xc
} xqc_api_svr_user_conn_t;

typedef struct user_datagram_block_s {
    unsigned char *recv_data;
    unsigned char *data;
    size_t         data_len;
    size_t         data_sent;
    size_t         data_recv;
    size_t         data_lost;
    size_t         dgram_lost;
    uint32_t       dgram_id;
} user_dgram_blk_t;

#if 1
typedef struct user_conn_s {
    int                 fd;
    xqc_cid_t           cid;

    struct sockaddr_in6 peer_addr;
    socklen_t           peer_addrlen;
    struct sockaddr_in6 local_addr;
    socklen_t           local_addrlen;
    xqc_flag_t          get_local_addr;

    unsigned char      *token;
    unsigned            token_len;

    struct event       *ev_socket;
    struct event       *ev_timeout;
    struct event       *ev_abs_timeout;
    uint64_t            conn_create_time;

    /* 用于路径增删debug */
    struct event       *ev_path;
    struct event       *ev_epoch;

    struct event       *ev_request;


    int                 h3;

    user_dgram_blk_t   *dgram_blk;
    size_t              dgram_mss;
    uint8_t             dgram_not_supported;
    int                 dgram_retry_in_hs_cb;

    xqc_connection_t   *quic_conn;
    xqc_h3_conn_t      *h3_conn;
    xqc_api_svr_ctx_t *ctx;
    //client_ctx_t       *ctx;
    int                 cur_stream_num;

    uint64_t            black_hole_start_time;
    int                 tracked_pkt_cnt;
} user_conn_t;
#endif

typedef struct xqc_api_svr_resource_s {
    FILE       *fp;
    uint8_t     read_file;
    uint8_t     write_file;
    char        file_name[64];
    off_t       total_len;      /* total len of file */
    off_t       total_offset;   /* total sent offset of file */
    char       *buf;            /* send buf */
    int         buf_size;       /* send buf size */
    int         buf_len;        /* send buf len */
    int         buf_offset;     /* send buf offset */
    long long   start_time;
    long long   end_time;
} xqc_api_svr_resource_t;

typedef struct xqc_api_svr_user_stream_s {
    xqc_hq_request_t           *hq_request;
    xqc_h3_request_t           *h3_request;
	  int                         app_rdy_snd_data_flag;

    // uint64_t            send_offset;
    xqc_http_headers_t         *headers;
    int                         header_sent;
    int                         header_recvd;
    size_t                      send_body_len;
    size_t                      recv_body_len;
    char                       *recv_buf;
    xqc_api_svr_user_conn_t    *user_conn;
    xqc_api_svr_resource_t      res;  /* resource info for sending*/
} xqc_api_svr_user_stream_t;

/* args of one single request */
typedef struct xqc_srv_app_alpn_opt_s {
	xqc_app_data_send_callback_pt snd_data_cb;
	xqc_app_data_recv_callback_pt rcv_data_cb;
    xqc_app_data_send_callback_pt snd_data_cb_h3;
	xqc_app_data_recv_callback_pt rcv_data_cb_h3;
} xqc_srv_app_alpn_opt_t;

/* client's structs */
/* args of one single request */
typedef struct xqc_clnt_app_alpn_opt_s {
	xqc_app_proto_callbacks_t app_cbs;
	xqc_app_data_send_callback_pt snd_data_cb;
	xqc_app_data_recv_callback_pt rcv_data_cb;
} xqc_clnt_app_alpn_opt_t;

#define MAX_REQUEST_CNT 8    /* client might deal MAX_REQUEST_CNT requests once */
#define MAX_REQUEST_LEN 256     /* the max length of a request */

typedef struct xqc_api_cli_request_s {
    char            path[RESOURCE_LEN];         /* request path， file_name for hq*/
    char            scheme[8];                  /* request scheme, http/https */
    REQUEST_METHOD  method;
    char            auth[AUTHORITY_LEN];
    char            url[URL_LEN];               /* original url */
	  char            *snd_data;
    size_t          snd_len;
    off_t           total_offset;
    int             buf_offset;
    // char            file_name[RESOURCE_LEN];    /* file name */
    // char            headers[MAX_HEADER][256];   /* field line of h3 */
} xqc_api_cli_request_t;

typedef struct xqc_api_cli_user_conn_s xqc_api_cli_user_conn_t;
typedef struct xqc_api_cli_user_stream_s {
    xqc_api_cli_user_conn_t   *user_conn;
    xqc_api_cli_request_t     *req;
    xqc_http_headers_t        *headers;

    /* save file */
    char                        file_name[RESOURCE_LEN];
    FILE                        *recv_body_fp;

    /* stat for IO */
    size_t                      send_body_len;
    size_t                      recv_body_len;
    int                         recv_fin;
    xqc_usec_t                  start_time;
    size_t                      recv_reset;

    /* hq request content */
    xqc_hq_request_t           *hq_request;
    char                       *send_buf;
    size_t                      send_len;
    size_t                      send_offset;

    /* h3 request content */
    xqc_h3_request_t           *h3_request;
    xqc_http_headers_t          h3_hdrs;
    uint8_t                     hdr_sent;
	/* other app stream content for other ALPN type*/
	//user_stream_t              *user_stream;
} xqc_api_cli_user_stream_t;


/**
 * ============================================================================
 * the network config definition section
 * network config is those arguments about socket connection
 * all configuration on network should be put under this section
 * ============================================================================
 */

typedef enum xqc_api_cli_task_mode_s {
    /* send multi requests in single connection with multi streams */
    MODE_SCMR,

    /* serially send multi requests in multi connections, with one request each connection */
    MODE_SCSR_SERIAL,

    /* concurrently send multi requests in multi connections, with one request each connection */
    MODE_SCSR_CONCURRENT,
} xqc_api_cli_task_mode_t;

typedef struct xqc_api_cli_server_info_s {
    char server_addr[64];
    short server_port;
    char  host[128];
} xqc_api_cli_server_info_t;

// 线程池结构体
typedef struct app_recv_data_task_s{
    char *data;
    int len;
    void *stream;
    unsigned char fin;
} app_recv_data_task_t;

typedef struct {
    // 原有的任务类型
    xqc_api_cli_user_conn_t *user_conn;
    // 新增的任务类型
    app_recv_data_task_t *recv_task;
    // 任务类型标识
    int task_type;
} ThreadPoolTask;

typedef struct {
    pthread_t *threads;
    int thread_count;
    pthread_mutex_t mutex;
    pthread_cond_t empty;
    pthread_cond_t full;
    ThreadPoolTask **tasks;
    int task_count;
    int task_start;
    int task_end;
    int shutdown;  // 线程池关闭标志
} ThreadPool;
/* network arguments */
typedef struct xqc_api_cli_net_config_s {
    /* server addr info */
    struct sockaddr_in6 addr;
    int                 addr_len;
    char                host[256];
    char                server_addr[64];
    xqc_api_cli_server_info_t *servers;   // 服务器列表
    int                 server_capacity;  // 服务器列表的容量
    int                 server_cnt;  // 当前服务器数量
    pthread_mutex_t     svr_lock;
    short               port;
    short               server_port;
    ThreadPool         *thread_pool;
    char                local_addr[64];

    /* ipv4 or ipv6 */
    int                 ip_type;

    /* congestion control algorithm */
    CC_TYPE             cc;     /* congestion control algorithm */
    int                 pacing; /* is pacing on */

    /* idle persist timeout */
    int                 conn_timeout;

    xqc_api_cli_task_mode_t mode;

    char iflist[MAX_PATH_CNT][128];     /* list of interfaces */
    int ifcnt;
    int batch;
    int multipath;
    int bound_fd;

    uint8_t rebind_p0;
    uint8_t rebind_p1;
    uint8_t ping_on;
    uint8_t bbr_enable_lt_bw;
} xqc_api_cli_net_config_t;

/**
 * ============================================================================
 * the quic config definition section
 * quic config is those arguments about quic connection
 * all configuration on network should be put under this section
 * ============================================================================
 */

/* definition for quic */
#define MAX_SESSION_TICKET_LEN      8192    /* session ticket len */
#define MAX_TRANSPORT_PARAMS_LEN    8192    /* transport parameter len */
//#define XQC_MAX_TOKEN_LEN           8192     /* token len */

typedef struct xqc_api_cli_quic_config_s {
    /* alpn protocol of client */
    xqc_api_alpn_type_t alpn_type;
    char alpn[16];

    /* 0-rtt config */
    int  st_len;                        /* session ticket len */
    char st[MAX_SESSION_TICKET_LEN];    /* session ticket buf */
    int  tp_len;                        /* transport params len */
    char tp[MAX_TRANSPORT_PARAMS_LEN];  /* transport params buf */
    int  token_len;                     /* token len */
    char token[XQC_MAX_TOKEN_LEN];      /* token buf */

    char *cipher_suites;                /* cipher suites */

    uint8_t use_0rtt;                   /* 0-rtt switch, default turned off */
    uint8_t mp_ack_on_any_path;
    uint8_t mp_backup;
    uint8_t no_encryption;
    char mp_sched[32];
    uint64_t keyupdate_pkt_threshold;   /* packet limit of a single 1-rtt key, 0 for unlimited */

    uint64_t close_path;
    uint64_t recv_rate;
    uint32_t reinjection;               /* reinjection_mode */
    uint8_t mp_version;
    uint8_t send_path_standby;
    uint8_t enable_fec;
    uint8_t fec_code_rate;              /* fec_encoding_rate */

    /* support interop test */
    int is_interop_mode;
    xqc_usec_t path_status_timer_threshold;
    uint64_t least_available_cid_count;
    size_t max_pkt_sz;
    char co_str[XQC_CO_STR_MAX_LEN];
    xqc_int_t fec_ele_bit_size;         /* fec_field_bits */
    size_t fec_max_symbol_size;         /* fec_max_symbols */
    uint64_t fec_max_symbol_num_per_block; /* fec_symbol_size */
    uint64_t fec_protected_frames;      /* fec_frame_types */
    uint64_t fec_max_window_size;       /* fec_max_blocks */
    xqc_fec_schemes_e fec_encoder_scheme;
    xqc_fec_schemes_e fec_decoder_scheme;
    config_update_callback config_update_cb;
} xqc_api_cli_quic_config_t;
        
/**
 * ============================================================================
 * the environment config definition section
 * environment config is those arguments about IO inputs and outputs
 * all configuration on environment should be put under this section
 * ============================================================================
 */

/* environment config */
//typedef struct xqc_api_cli_env_config_s {

/**
 * ============================================================================
 * the request config definition section
 * all configuration on request should be put under this section
 * ============================================================================
 */

/* request bundle args */
typedef struct xqc_api_cli_requests_s {
    /* requests */
    char                    urls[MAX_REQUEST_CNT * MAX_REQUEST_LEN];
    char                    files[MAX_REQUEST_CNT];
    int                     request_cnt;    /* requests cnt in urls */
    xqc_api_cli_request_t  reqs[MAX_REQUEST_CNT];

    /* do not save responses to files */
    int dummy_mode;

    /* delay X us to start reqs */
    uint64_t req_start_delay; 

    uint64_t idle_gap;

    /* serial requests */
    uint8_t serial;

    int throttled_req;

} xqc_api_cli_requests_t;


/**
 * ============================================================================
 * the client args definition section
 * client initial args
 * ============================================================================
 */
typedef struct xqc_api_cli_client_args_s {
    /* network args */
    xqc_api_cli_net_config_t   net_cfg;

    /* quic args */
    xqc_api_cli_quic_config_t  quic_cfg;

    /* environment args */
    xqc_api_env_config_t       env_cfg;

    /* request args */
    xqc_api_cli_requests_t     req_cfg;
} xqc_api_cli_args_t;

typedef enum xqc_api_cli_task_status_s {
    TASK_STATUS_WAITTING,
    TASK_STATUS_RUNNING,
    TASK_STATUS_FINISHED,
    TASK_STATUS_FAILED,
    TASK_STATUS_CLEANED,
} xqc_api_cli_task_status_t;

typedef struct xqc_api_cli_task_schedule_info_s {
    xqc_api_cli_task_status_t  status;         /* task status */
    int                         req_create_cnt; /* streams created */
    int                         req_sent_cnt;
    int                         req_fin_cnt;    /* the req cnt which have received FIN */
    uint8_t                     fin_flag;       /* all reqs finished, need close */
} xqc_api_cli_task_schedule_info_t;


/* 
 * the task schedule info, used to mark the operation 
 * info of all requests, the client will exit when all
 * tasks are finished or closed
 */
typedef struct xqc_api_cli_task_schedule_s {
    /* the cnt of tasks that been running or have been ran */
    int idx;

    /* the task status, 0: not executed; 1: suc; -1: failed */
    xqc_api_cli_task_schedule_info_t   *schedule_info;
} xqc_api_cli_task_schedule_t;

/* 
 * task info structure. 
 * a task is strongly correlate to a net connection
 */
typedef struct xqc_api_cli_task_s {
    int         task_idx;
    int         req_cnt;
    int         req_rec; /*Recyclable Quantity */
    int         server_index;
    void        **quic_req_stm;
    xqc_api_cli_request_t   *reqs;      /* a task could contain multipule requests, which wil be sent  */
    xqc_api_cli_user_conn_t *user_conn; /* user_conn handle */
} xqc_api_cli_task_t;


typedef struct xqc_api_cli_task_ctx_s {
    /* task mode */
    xqc_api_cli_task_mode_t        mode;

    /* total task cnt */
    int                            task_cnt;
    int                            current_req_index;

    /* task list */
    xqc_api_cli_task_t            *tasks;

    /* current task schedule info */
    xqc_api_cli_task_schedule_t    schedule;        /* current task index */
} xqc_api_cli_task_ctx_t;


typedef struct xqc_api_cli_ctx_s {
    /* xquic engine context */
    xqc_engine_t    *engine;
    qc_stats_pt     qc_stats;
    /* libevent context */
    struct event    *ev_engine;
    struct event    *ev_task;
    struct event    *ev_kill;
    struct event_base *eb;  /* handle of libevent */

    /* log context */
    int             log_fd;
    char            log_path[256];

    /* key log context */
    int             keylog_fd;

    /* client context */
    xqc_api_cli_args_t  *args;

    /* task schedule context */
    xqc_api_cli_task_ctx_t     task_ctx;
} xqc_api_cli_ctx_t;

typedef struct xqc_api_cli_user_path_s {

    uint64_t                path_id;
    uint8_t                 is_active;

    int                     fd;
    int                     rebind_fd;

    struct sockaddr_in6     local_addr;
    socklen_t               local_addrlen;
    struct sockaddr_in6     peer_addr;
    socklen_t               peer_addrlen;
    
    struct event           *ev_socket;
    struct event           *ev_rebind_socket;
    struct event           *ev_timeout;

    uint64_t                last_sock_op_time;

    xqc_api_cli_user_conn_t *user_conn;

} xqc_api_cli_user_path_t;

typedef struct xqc_api_cli_user_conn_s {
    
    xqc_cid_t               cid;
    xqc_hq_conn_t           *hqc_handle;
    struct sockaddr *       local_addr;
    socklen_t               local_addrlen;
    struct sockaddr *       peer_addr;
    socklen_t               peer_addrlen;
    int                     ip_type;

    xqc_api_cli_user_path_t paths[MAX_PATH_CNT];
    int                      active_path_cnt;
    int                      total_path_cnt;

    struct event            *ev_delay_req;
    struct event            *ev_idle_restart;
    struct event            *ev_close_path;
    struct event            *ev_rebinding_p0;
    struct event            *ev_rebinding_p1;

    xqc_api_cli_ctx_t      *ctx;
    xqc_api_cli_task_t     *task;

    int                     send_path_standby;
    int                     path_status; /* 0:available 1:standby */
    xqc_usec_t              path_status_time;
    xqc_usec_t              path_status_timer_threshold;
} xqc_api_cli_user_conn_t;

/*end of client structs*/

/*
server/client初始化
1. 初始化环境
2. 初始化
1.内存管理：数据包缓冲, 连接信息
2.日志管理：debug info error log
3.配置/session管理：服务器地址，端口号, 拥塞控制参数，连接超时时间, 会话状态，会话参数，body size，默认配置等
4.加密初始化TLS/SSL
5.命令行参数
*/
// extern xqc_api_svr_ctx_t *svr_ctx;
// extern struct event_base *eb;
// extern char gwrite_file[256];
// extern uint8_t gsave_body;
extern int qc_svr_send_res_data(xqc_api_svr_user_stream_t *user_stream, xqc_api_alpn_type_t type);
extern void qc_svr_socket_event_process(int fd, short event, void *arg);
extern void qc_svr_engine_callback(int fd, short what, void *arg);
extern int qc_svr_engine_create_reg(xqc_api_svr_ctx_t *ctx, xqc_api_svr_args_t *args, xqc_srv_app_alpn_opt_t *ap_cbs);
extern void qc_svr_init(xqc_api_svr_args_t **clnt_cfg, xqc_api_svr_ctx_t **ctx,
    const char* val ,config_update_callback cb, void *handler);
extern int qc_svr_socket_create(xqc_api_svr_ctx_t *ctx, xqc_api_svr_args_t *args);
extern int qc_svr_engine_destroy_dereg(xqc_api_svr_ctx_t *ctx);
extern void xqc_api_svr_parse_args(int argc, char *argv[], xqc_api_svr_args_t *args);

extern int qc_clnt_init(xqc_api_cli_args_t **clnt_cfg, xqc_api_cli_ctx_t **ctx,
    const char* val ,config_update_callback cb);
extern void qc_api_cli_engine_callback(int fd, short what, void *arg);
extern int qc_clnt_engine_create_reg(xqc_api_cli_ctx_t *ctx, xqc_api_cli_args_t *args,
										xqc_clnt_app_alpn_opt_t *ap_cbs);
extern void qc_api_cli_init_tasks(xqc_api_cli_ctx_t *ctx);
extern int qc_clnt_engine_destroy_dereg(xqc_api_cli_ctx_t *ctx);
extern int qc_clnt_conn_socket_create(xqc_api_cli_user_conn_t *user_conn, int path_seq, 
									uint64_t path_id, xqc_api_cli_args_t *args);
extern int qc_clnt_send_request(xqc_api_cli_user_conn_t *user_conn, xqc_api_cli_args_t *args,
									xqc_api_cli_request_t *reqs, int req_cnt);
extern void qc_api_cli_on_task_finish(xqc_api_cli_ctx_t *ctx, xqc_api_cli_task_t *task);
extern long long current_time_millis();
extern void xqc_api_cli_parse_files(char *files, xqc_api_cli_args_t *args);
extern void xqc_api_cli_parse_urls(char *urls, xqc_api_cli_args_t *args);
extern void xqc_api_cli_parse_args(int argc, char *argv[], xqc_api_cli_args_t *args);
extern void xqc_api_cli_open_file(xqc_api_cli_user_stream_t *user_stream, const char *save_path,
    const char *req_path);
extern void qc_clnt_conn_socket_destroy(xqc_api_cli_user_conn_t *user_conn, xqc_engine_t *engine);
extern void qc_set_log_parameters(int size);
#endif