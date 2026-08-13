#ifndef QUIC_CONFIG_H
#define QUIC_CONFIG_H

#include <stdint.h>

/* 配置文件路径 */
#define QUIC_CONFIG_FILE "/etc/quic_config"

/* 配置项键值对最大长度 */
#define MAX_KEY_LENGTH 64
#define MAX_VALUE_LENGTH 4
typedef enum qcc_type_s {
    QCC_TYPE_BBR,
    QCC_TYPE_CUBIC,
    QCC_TYPE_RENO,
    QCC_TYPE_COPA,
    QCC_TYPE_DEF,
    QCC_TYPE_INV,
} QCC_TYPE;

typedef enum qc_log_s {
    QC_LOG_ERR,
    QC_LOG_WARN,
    QC_LOG_INFO,
    QC_LOG_DEBUG,
    QC_LOG_INV,
} qc_log_t;

typedef enum {
    QC_REINJ_UNACK_AFTER_SCHED   = 1 << 0,
    QC_REINJ_UNACK_BEFORE_SCHED  = 1 << 1,
    QC_REINJ_UNACK_AFTER_SEND    = 1 << 2,
} qc_reinjection_mode_t;

typedef enum {
    QC_REED_SOLOMON_CODE  = 8,
    QC_XOR_CODE = 11, /* 测试用，没有在IANA登记过*/
    QC_PACKET_MASK_CODE = 12,
} qc_fec_schemes_e;

typedef struct quic_config_s {
    uint8_t  quic_enabled;
    uint8_t  fec_enabled;
    uint8_t  fec_encoding_rate;
    uint8_t  congestion_algorithm;
    uint8_t  fec_scheme_type; /* QUIC_FEC_ENCODING_MODE */
    uint8_t  log_level;
    uint16_t reinjection_mode;
    uint32_t conn_timeout;
    uint32_t fec_field_bits;
    uint64_t fec_max_symbols;
    uint64_t fec_symbol_size;
    uint64_t fec_frame_types; /* QUIC_FEC_SAFE_FRAME_TYPES */
    uint64_t fec_max_blocks;
}quic_config_t, *quic_config_pt;
/**
 * @brief 写入配置项
 * @param[in] key 配置项名称
 * @param[in] value 配置项值
 * @return int 成功返回0，失败返回-1
 */
extern int config_write(const char* key, const char* value);

/**
 * @brief 读取配置项
 * @param[in] key 配置项名称
 * @param[out] value 配置项值的缓冲区
 * @param[in] value_size 缓冲区大小
 * @return int 成功返回0，失败返回-1
 */
extern int config_read(const char* key, char* value, size_t value_size);

extern void parse_quic_config_file(quic_config_t *quic_res);

#endif /* QUIC_CONFIG_H */ 
