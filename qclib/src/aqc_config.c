#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include "aqc_config.h"

/* 文件锁结构体 */
static struct flock lock = {
    .l_type = F_WRLCK,
    .l_whence = SEEK_SET,
    .l_start = 0,
    .l_len = 0
};


int config_write(const char* key, const char* value)
{
    if (!key || !value) {
        return -1;
    }

    FILE *fp = fopen(QUIC_CONFIG_FILE, "a+");
    if (!fp) {
        return -1;
    }

    // 获取文件锁
    int fd = fileno(fp);
    lock.l_type = F_WRLCK;
    if (fcntl(fd, F_SETLKW, &lock) == -1) {
        fclose(fp);
        return -1;
    }

    // 初始化缓冲区
    size_t buffer_size = 1;  // 为结尾的\0预留空间
    char *buffer = calloc(1, buffer_size);  // 使用calloc初始化为0
    if (!buffer) {
        lock.l_type = F_UNLCK;
        fcntl(fd, F_SETLK, &lock);
        fclose(fp);
        return -1;
    }

    char line[MAX_KEY_LENGTH + MAX_VALUE_LENGTH + 2];
    int key_found = 0;
    
    rewind(fp);  // 确保从文件开始读取
    while (fgets(line, sizeof(line), fp)) {
        char curr_key[MAX_KEY_LENGTH];
        if (sscanf(line, "%[^=]", curr_key) == 1) {
            if (strcmp(curr_key, key) == 0) {
                // 找到key，添加新的键值对
                size_t new_line_len = snprintf(NULL, 0, "%s=%s\n", key, value);
                char *new_buffer = realloc(buffer, buffer_size + new_line_len);
                if (!new_buffer) {
                    free(buffer);
                    lock.l_type = F_UNLCK;
                    fcntl(fd, F_SETLK, &lock);
                    fclose(fp);
                    return -1;
                }
                buffer = new_buffer;
                snprintf(buffer + buffer_size - 1, new_line_len + 1, "%s=%s\n", key, value);
                buffer_size += new_line_len;
                key_found = 1;
            } else {
                // 保留其他行
                size_t line_len = strlen(line);
                char *new_buffer = realloc(buffer, buffer_size + line_len);
                if (!new_buffer) {
                    free(buffer);
                    lock.l_type = F_UNLCK;
                    fcntl(fd, F_SETLK, &lock);
                    fclose(fp);
                    return -1;
                }
                buffer = new_buffer;
                memcpy(buffer + buffer_size - 1, line, line_len);
                buffer_size += line_len;
            }
        }
    }

    // 如果key不存在，追加新的键值对
    if (!key_found) {
        size_t new_line_len = snprintf(NULL, 0, "%s=%s\n", key, value);
        char *new_buffer = realloc(buffer, buffer_size + new_line_len);
        if (!new_buffer) {
            free(buffer);
            lock.l_type = F_UNLCK;
            fcntl(fd, F_SETLK, &lock);
            fclose(fp);
            return -1;
        }
        buffer = new_buffer;
        snprintf(buffer + buffer_size - 1, new_line_len + 1, "%s=%s\n", key, value);
        buffer_size += new_line_len;
    }

    // 清空文件并写入新内容
    rewind(fp);
    if (ftruncate(fd, 0) == 0) {
        fwrite(buffer, 1, buffer_size - 1, fp);  // 不写入最后的\0
        fflush(fp);  // 确保内容写入磁盘
    }

    // 释放资源
    free(buffer);
    lock.l_type = F_UNLCK;
    fcntl(fd, F_SETLK, &lock);
    fclose(fp);
    return 0;
}

int config_read(const char* key, char* value, size_t value_size)
{
    if (!key || !value || value_size == 0) {
        return -1;
    }

    FILE *fp = fopen(QUIC_CONFIG_FILE, "r");
    if (!fp) {
        return -1;
    }

    // 获取共享读锁
    int fd = fileno(fp);
    lock.l_type = F_RDLCK;
    if (fcntl(fd, F_SETLKW, &lock) == -1) {
        fclose(fp);
        return -1;
    }

    char line[MAX_KEY_LENGTH + MAX_VALUE_LENGTH + 2];
    int found = 0;

    while (fgets(line, sizeof(line), fp)) {
        char curr_key[MAX_KEY_LENGTH];
        char curr_value[MAX_VALUE_LENGTH];
        
        if (sscanf(line, "%[^=]=%s", curr_key, curr_value) == 2) {
            if (strcmp(curr_key, key) == 0) {
                strncpy(value, curr_value, value_size - 1);
                value[value_size - 1] = '\0';
                found = 1;
                break;
            }
        }
    }

    // 释放文件锁
    lock.l_type = F_UNLCK;
    fcntl(fd, F_SETLK, &lock);

    fclose(fp);
    return found ? 0 : -1;
}

void parse_quic_config_file(quic_config_t *quic_res) {
    char value[MAX_VALUE_LENGTH] = {0};
    memset(quic_res, 0, sizeof(quic_config_t));
    const char* keys[] = {
        "QUIC_ENABLE",
        "QUIC_FEC_ENABLE",
        "QUIC_FEC_ENCODING_RATE",
        "QUIC_FEC_FIELD_BITS",
        "QUIC_FEC_MAX_SYMBOLS",
        "QUIC_FEC_MAX_SYMBOL_SIZE",
        "QUIC_FEC_MAX_BLOCKS_NUM",
        "QUIC_FEC_SAFE_FRAME_TYPES",
        "QUIC_CONGESTION_ALGORITHM",
        "QUIC_CONNECTION_TIMEOUT",
        "QUIC_REINJECTION_MODE",
        "QUIC_FEC_ENCODING_MODE",
        "QUIC_LOG_LEVEL"
    };
    for (int i = 0; i < sizeof(keys)/sizeof(keys[0]); i++) {
        if (config_read(keys[i], value, sizeof(value))!= 0) {
             switch (i) {
                case 0: quic_res->quic_enabled = 0; break;
                case 1: quic_res->fec_enabled = 0; break;
                case 2: quic_res->fec_encoding_rate = 75; break;
                case 3: quic_res->fec_field_bits = 8; break;
                case 4: quic_res->fec_max_symbols = 4; break;
                case 5: quic_res->fec_symbol_size = 0; break;
                case 6: quic_res->fec_max_blocks = 10; break;
                case 7: quic_res->fec_frame_types = 0; break;
                case 8: quic_res->congestion_algorithm = QCC_TYPE_DEF; break;
                case 9: quic_res->conn_timeout = 3; break;
                case 10: quic_res->reinjection_mode = 0; break;
                case 11: quic_res->fec_scheme_type = 0; break;//QUIC_FEC_ENCODING_MODE
                case 12: quic_res->log_level = 0; break;
            }
            continue;
        } else {
            switch (i) {
                case 0: quic_res->quic_enabled = (uint8_t)atoi(value); break;
                case 1: quic_res->fec_enabled = (uint8_t)atoi(value); break;
                case 2: quic_res->fec_encoding_rate = (uint8_t)atof(value); break;
                case 3: 
                    uint8_t field_bits_value = (uint8_t)atoi(value) & 0x07;
                    switch (field_bits_value) {
                        case 0x00:
                            quic_res->fec_field_bits = 8;
                            break;
                        case 0x01:
                            quic_res->fec_field_bits = 16;
                            break;
                        case 0x02:
                            quic_res->fec_field_bits = 32;
                            break;
                        case 0x04:
                            quic_res->fec_field_bits = 64;
                            break;
                        default:
                            quic_res->fec_field_bits = 0;
                            break;
                    }
                    break;
                case 4:
                    uint8_t fec_max_symbols = (uint8_t)atoi(value) & 0x07;
                    switch (fec_max_symbols) {
                        case 0x00:
                            quic_res->fec_max_symbols = 4;
                            break;
                        default:
                            quic_res->fec_max_symbols = 0;
                            break;
                    }
                    break;
                case 5:
                    uint8_t fec_symbol_size = (uint8_t)atoi(value) & 0x03;
                    switch (fec_symbol_size) {
                        case 0x00:
                            quic_res->fec_symbol_size = 0;
                            break;
                    }
                    break;
                case 6:
                    uint8_t fec_max_blocks = (uint8_t)atoi(value) & 0x07;
                    switch (fec_max_blocks) {
                        case 0x00:
                            quic_res->fec_max_blocks = 10;
                            break;
                        default:
                            quic_res->fec_max_blocks = 0;
                            break;
                    }
                    break;
                case 7: quic_res->fec_frame_types = (uint64_t)atoi(value); break;
                case 8: 
                    // 拥塞算法
                    uint8_t congestion_algorithm_value = (uint8_t)atoi(value) & 0x07;
                    switch (congestion_algorithm_value) {
                        case 0x00:
                            quic_res->congestion_algorithm = QCC_TYPE_DEF;
                            break;
                        case 0x01:
                            quic_res->congestion_algorithm = QCC_TYPE_RENO;
                            break;
                        case 0x02:
                            quic_res->congestion_algorithm = QCC_TYPE_BBR;
                            break;
                        case 0x03:
                            quic_res->congestion_algorithm = QCC_TYPE_CUBIC;
                            break;
                        case 0x04:
                            quic_res->congestion_algorithm = QCC_TYPE_COPA;
                            break;
                        default:
                            quic_res->congestion_algorithm = QCC_TYPE_INV;
                            break;
                    }
                    break;
                case 9:
                    uint8_t conn_timeout = (uint8_t)atoi(value) & 0x07;
                    switch (conn_timeout) {
                        case 0x00:
                            quic_res->conn_timeout = 1;
                            break;
                        case 0x01:
                            quic_res->conn_timeout = 15;
                            break;
                        case 0x02:
                            quic_res->conn_timeout = 30;
                            break;
                        case 0x03:
                            quic_res->conn_timeout = 60;
                            break;
                        case 0x04:
                            quic_res->conn_timeout = 240;
                            break;
                        default:
                            quic_res->conn_timeout = 3;
                            break;
                     }
                             break;
                case 10:
                    uint8_t reinjection_value = (uint8_t)atoi(value) & 0x03;
                    switch (reinjection_value) {
                          case 0x00:
                              quic_res->reinjection_mode = 0;
                              break;
                          case 0x01:
                              quic_res->reinjection_mode = QC_REINJ_UNACK_AFTER_SCHED;
                              break;
                          case 0x02:
                              quic_res->reinjection_mode = QC_REINJ_UNACK_BEFORE_SCHED;
                              break;
                          case 0x03:
                              quic_res->reinjection_mode = QC_REINJ_UNACK_AFTER_SEND;
                              break;
                          default:
                              quic_res->reinjection_mode = -1;
                              break;
                    }
                    break;
                case 11:
                    uint8_t fec_scheme_type = (uint8_t)atoi(value) & 0x03;
                    switch (fec_scheme_type) {
                          case 0x00:
                              quic_res->fec_scheme_type = QC_XOR_CODE;
                              break;
                          case 0x01:
                              quic_res->fec_scheme_type = QC_REED_SOLOMON_CODE;
                              break;
                          case 0x02:
                              quic_res->fec_scheme_type = QC_PACKET_MASK_CODE;
                              break;
                          default:
                              quic_res->reinjection_mode = -1;
                              break;
                    }
                    break;
                case 12:
                    uint8_t log_level = (uint8_t)atoi(value) & 0x03;
                    switch (log_level) {
                          case 0x00:
                              quic_res->log_level = QC_LOG_ERR;
                              break;
                          case 0x01:
                              quic_res->log_level = QC_LOG_WARN;
                              break;
                          case 0x02:
                              quic_res->log_level = QC_LOG_INFO;
                              break;
                          case 0x03:
                              quic_res->log_level = QC_LOG_DEBUG;
                              break;
                          default:
                              quic_res->log_level = -1;
                              break;
                    }
                    break;
              }
         }
    }
    return;
}
