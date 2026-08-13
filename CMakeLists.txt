# Copyright (c) 2022, Alibaba Group Holding Limited

cmake_minimum_required (VERSION 3.16)
project (xquic)

set (xquic_VERSION_MAJOR 0)
set (xquic_VERSION_MINOR 1)
set (CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")

option (XQC_ENABLE_BBR2 "enable bbr2" ON)
option (XQC_ENABLE_COPA "enable copa" ON)
option (XQC_ENABLE_RENO "enable reno" ON)
option (XQC_ENABLE_LIFE "enable life" ON)
option (XQC_ENABLE_UNLIMITED "enable unlimited cc" OFF)
option (XQC_ENABLE_MP_INTEROP "enable MPQUIC interop" OFF)
option (XQC_NO_PID_PACKET_PROCESS "do not expose path_id in xqc_engine_packet_process" OFF)
option (XQC_PROTECT_POOL_MEM "enable write protection for pool memory (for debug)" OFF)
option (XQC_COMPAT_DUPLICATE "qpack compat dup" OFF)
option (XQC_ENABLE_FEC "enable fec" ON)
option (XQC_ENABLE_XOR "enable fec scheme xor" OFF)
option (XQC_ENABLE_RSC "enable fec scheme reed-solomon code" OFF)
option (XQC_ENABLE_PKM "enable fec scheme packet mask" OFF)
option (XQC_ENABLE_XOR "enable max delay reordered" OFF)
option (DISABLE_WARNINGS "Disable all compiler warnings" ON)
option (XQC_PRINT_SECRET "enable TLS secret printing" OFF)
option (USE_STATIC_LIBS "Use static-libxquic" OFF)
option (COMBINED_BUILD "enable combined main/server Test" OFF)
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()
# SSL lib type, xquic support babassl and boringssl interfaces
if(NOT SSL_TYPE)
    set(SSL_TYPE "babassl")
    message(NOTICE "-- SSL_TYPE not set, use default babassl")
endif()

# PATH of ssl
if(NOT SSL_PATH)
    #set(SSL_PATH "/usr/local/babassl")
    set(SSL_PATH "${CMAKE_CURRENT_SOURCE_DIR}/third_party/babassl")
endif()
# ssl include path
if(NOT SSL_INC_PATH)
    set(SSL_INC_PATH
        ${SSL_PATH}/include
    )
endif()
if(NOT SSL_DIR)
    if(NOT SSL_PATH)
        message(FATAL_ERROR "SSL_PATH not set")
    else()
        set(SSL_DIR ${SSL_PATH})
    endif()
endif()
# SSL_INC_PATH and SSL_LIB_PATH handling
if(NOT SSL_INC_PATH OR NOT SSL_LIB_PATH)
    find_package(SSL)
    if(NOT SSL_FOUND)
        message(FATAL_ERROR "ssl module not found")
    endif(NOT SSL_FOUND)
    if(SSL_DYNAMIC)
        set(SSL_LIB_PATH ${SSL_LIBRARIES})
    else()
        set(SSL_LIB_PATH ${SSL_LIBRARIES_STATIC})
    endif()
    set(SSL_INC_PATH ${SSL_INCLUDE_DIR})
else()
    if(NOT EXISTS ${SSL_INC_PATH})
        message(FATAL_ERROR "ssl include path not found")
    endif()
    foreach(LIB IN LISTS SSL_LIB_PATH)
        if(NOT EXISTS ${LIB})
            message(FATAL_ERROR "ssl lib not found ${LIB}")
        endif()
    endforeach()
endif()
# 判断是否为交叉编译
if(CMAKE_CROSSCOMPILING)
    message(STATUS "Cross compiling detected")
    # 判断目标处理器架构
    if(CMAKE_SYSTEM_PROCESSOR STREQUAL "aarch64")
        message(STATUS "Target processor is aarch64")
        # 为aarch64架构设置特定编译选项
        set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -march=armv8-a")
        set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -march=armv8-a")
        set(CMAKE_SHARED_LINKER_FLAGS "${CMAKE_SHARED_LINKER_FLAGS} -Wl,-soname,libxquic.so")
    else()
        message(STATUS "Target processor is ${CMAKE_SYSTEM_PROCESSOR}")
    endif()
else()
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -march=x86-64")
    set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -march=x86-64")
    message(STATUS "Native x86-64 compiling")
    # 本地编译相关设置
endif()

# find LibEvent include and library path
#find_package(LibEvent 2.0.21)
if(NOT LibEvent_FOUND)
  message(STATUS "find_package(LibEvent) failed. Trying manual search...")
  # 设置查找路径模式
  set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE BOTH)
  set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY BOTH)
  message(STATUS "LIBEVENT_DIR: ${LIBEVENT_DIR}")
  find_path(LIBEVENT_INCLUDE_DIR event2/event.h PATHS ${LIBEVENT_DIR}/../../ "/usr/lib" "/usr/local/lib"
            PATH_SUFFIXES "sysroot/usr/include" "include/libevent" NO_DEFAULT_PATH)
  find_library(EVENT_LIB event PATHS ${LIBEVENT_DIR} "/usr/lib" "/usr/local/lib" NO_DEFAULT_PATH)
  find_library(EVENT_CORE_LIB event_core PATHS ${LIBEVENT_DIR} "/usr/lib" "/usr/local/lib" NO_DEFAULT_PATH)
  find_library(EVENT_PTHREADS_LIB event_pthreads PATHS ${LIBEVENT_DIR} "/usr/lib" "/usr/local/lib" NO_DEFAULT_PATH)
  if(NOT EVENT_LIB OR NOT EVENT_CORE_LIB OR NOT EVENT_PTHREADS_LIB OR NOT LIBEVENT_INCLUDE_DIR)
      message(FATAL_ERROR "libevent not found. Please install libevent-dev.")
  else()
      # 合并库文件路径
      set(LIBEVENT_LIBRARY ${EVENT_LIB} ${EVENT_CORE_LIB} ${EVENT_PTHREADS_LIB})
      message(STATUS "libevent found manually. Include dir: ${LIBEVENT_INCLUDE_DIR}, Libraries: ${LIBEVENT_LIBRARY}")
  endif()
else()
    message(STATUS "libevent found using find_package. Include dir: \${LIBEVENT_INCLUDE_DIR}, Libraries: \${LIBEVENT_LIBRARY}")
endif()

#find_package(CUnit 2.1)
#enable_testing()
#set(HAVE_CUNIT ${CUNIT_FOUND})
#if(HAVE_CUNIT)
#    add_custom_target(check COMMAND ${CMAKE_CTEST_COMMAND})
#endif()
# 输出路径信息
MESSAGE("-- SSL_TYPE: ${SSL_TYPE}")
MESSAGE("-- SSL_PATH: ${SSL_PATH}")
MESSAGE("-- SSL_LIB_PATH: ${SSL_LIB_PATH}")
MESSAGE("-- SSL_INC_PATH: ${SSL_INC_PATH}")
MESSAGE("-- LIBEVENT_INCLUDE_DIR: ${LIBEVENT_INCLUDE_DIR}")
MESSAGE("-- LIBEVENT_LIBRARY: ${LIBEVENT_LIBRARY}")

set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -g -O2 -std=gnu11 -Wall ${CMAKE_C_FLAGS_OPTION} -DNDEBUG_PRINT -DNPRINT_MALLOC ")
set(CMAKE_C_FLAGS_DEBUG "${CMAKE_C_FLAGS} -g -O0 -std=gnu11 -Wall ${CMAKE_C_FLAGS_OPTION} -DNDEBUG_PRINT -DNPRINT_MALLOC -DXQC_DEBUG ")

# configure file
configure_file (
    "${CMAKE_CURRENT_SOURCE_DIR}/xqc_configure.h.in"
    "${CMAKE_CURRENT_SOURCE_DIR}/include/xquic/xqc_configure.h"
)

set(QCLIB_INCLUDE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/qclib/include")
set(PLATFORM_INCLUDE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/src/common/platform")
set(
    QUICLIB_SOURCES
    "qclib/src/aqc_client_api.c"
    "qclib/src/aqc_hq_conn.c"
    "qclib/src/aqc_hq_ctx.c"
    "qclib/src/aqc_hq_request.c"
    "qclib/src/aqc_server_api.c"
    "qclib/src/aqc_config.c"
)
MESSAGE("-- QUICLIB_SOURCES: ${QUICLIB_SOURCES}")
include_directories(include
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${SSL_INC_PATH}
    ${CMAKE_SOURCE_DIR}
    ${PLATFORM_INCLUDE_DIR}
    ${LIBEVENT_INCLUDE_DIR}
    ${QCLIB_INCLUDE_DIR}
    "${CMAKE_CURRENT_SOURCE_DIR}/src/transport"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/http3"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/common"
)

# print tls traffic secret in keylog
if(XQC_PRINT_SECRET)
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -DXQC_PRINT_SECRET")
endif()

# compat with the stateless reset before version v1.6.0
if(XQC_COMPAT_GENERATE_SR_PKT)
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -DXQC_COMPAT_GENERATE_SR_PKT")
endif()

# print only error log
if(XQC_ONLY_ERROR_LOG)
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -DXQC_ONLY_ERROR_LOG ")
endif()

# enable event log
if(XQC_ENABLE_EVENT_LOG)
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -DXQC_ENABLE_EVENT_LOG ")
endif()

# sendmmsg
if(XQC_SUPPORT_SENDMMSG_BUILD)
    add_definitions(-DXQC_SUPPORT_SENDMMSG)
endif()

if(ENABLE_PRINT_MALLOC)
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -DPRINT_MALLOC")
endif()

# coverity
if(GCOV STREQUAL "on")
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fprofile-arcs -ftest-coverage")
else()
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fno-profile-arcs -fno-test-coverage")
    message(STATUS "Disabled code coverage (GCOV is off by default)")
    # 若需显式关闭，可添加（冗余但更安全）
endif()

option (DISABLE_WARNINGS "Disable all compiler warnings" ON)

if(DISABLE_WARNINGS)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -w")
        set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -w")
    endif()
endif()
# testing
if(XQC_ENABLE_TESTING)
    add_subdirectory(tests)
    add_subdirectory(demo)
    # add_subdirectory(mini)
    add_subdirectory(xqperf)
endif(XQC_ENABLE_TESTING)


# http3/qpack source
set(
    HTTP3_SOURCES
    "src/http3/xqc_h3_conn.c"
    "src/http3/xqc_h3_stream.c"
    "src/http3/xqc_h3_request.c"
    "src/http3/frame/xqc_h3_frame.c"
    "src/http3/xqc_h3_header.c"
    "src/http3/xqc_h3_ctx.c"
    "src/http3/xqc_h3_defs.c"
    "src/http3/qpack/xqc_qpack.c"
    "src/http3/qpack/xqc_prefixed_int.c"
    "src/http3/qpack/xqc_prefixed_str.c"
    "src/http3/qpack/xqc_decoder.c"
    "src/http3/qpack/xqc_encoder.c"
    "src/http3/qpack/xqc_rep.c"
    "src/http3/qpack/xqc_ins.c"
    "src/http3/qpack/stable/xqc_stable.c"
    "src/http3/qpack/dtable/xqc_dtable.c"
    "src/http3/xqc_h3_ext_dgram.c"
    "src/http3/xqc_h3_ext_bytestream.c"
)

# Transport source
set(
    TRANSPORT_SOURCES
    "src/transport/loss_estimate.c"
    "src/transport/xqc_engine.c"
    "src/transport/xqc_conn.c"
    "src/transport/xqc_client.c"
    "src/transport/xqc_cid.c"
    "src/transport/xqc_packet_parser.c"
    "src/transport/xqc_frame_parser.c"
    "src/transport/xqc_stream.c"
    "src/transport/xqc_datagram.c"
    "src/transport/xqc_packet_out.c"
    "src/transport/xqc_packet_in.c"
    "src/transport/xqc_send_ctl.c"
    "src/transport/xqc_send_queue.c"
    "src/transport/xqc_packet.c"
    "src/transport/xqc_frame.c"
    "src/transport/xqc_recv_record.c"
    "src/transport/xqc_pacing.c"
    "src/transport/xqc_utils.c"
    "src/transport/xqc_multipath.c"
    "src/transport/xqc_defs.c"
    "src/transport/xqc_transport_params.c"
    "src/transport/xqc_quic_lb.c"
    "src/transport/xqc_timer.c"
    "src/transport/xqc_reinjection.c"
    "src/transport/reinjection_control/xqc_reinj_default.c"
    "src/transport/reinjection_control/xqc_reinj_deadline.c"
    "src/transport/reinjection_control/xqc_reinj_dgram.c"
    "src/transport/scheduler/xqc_scheduler_minrtt.c"
    "src/transport/scheduler/xqc_scheduler_common.c"
    "src/transport/scheduler/xqc_scheduler_backup.c"
    "src/transport/scheduler/xqc_scheduler_backup_fec.c"
    "src/transport/scheduler/xqc_scheduler_rap.c"
)

if(XQC_ENABLE_MP_INTEROP)
    set(
        TRANSPORT_SOURCES
        ${TRANSPORT_SOURCES}
        "src/transport/scheduler/xqc_scheduler_interop.c"
    )
endif()


# fec framework
set(
    FEC_FRAMEWORK_SOURCE
    "src/transport/xqc_fec.c"
    "src/transport/xqc_fec_scheme.c"
    "src/transport/fec_schemes/xqc_galois_calculation.c"
)

if(XQC_ENABLE_XOR)
    set(
        FEC_FRAMEWORK_SOURCE
        ${FEC_FRAMEWORK_SOURCE}
        "src/transport/fec_schemes/xqc_xor.c"
    )
endif()

if(XQC_ENABLE_RSC)
    set(
        FEC_FRAMEWORK_SOURCE
        ${FEC_FRAMEWORK_SOURCE}
        "src/transport/fec_schemes/xqc_reed_solomon.c"
    )
endif()

if(XQC_ENABLE_PKM)
    set(
        FEC_FRAMEWORK_SOURCE
        ${FEC_FRAMEWORK_SOURCE}
        "src/transport/fec_schemes/xqc_packet_mask.c"
    )
endif()

if(XQC_ENABLE_FEC)
    set(
        TRANSPORT_SOURCES
        ${TRANSPORT_SOURCES}
        ${FEC_FRAMEWORK_SOURCE}
    )
endif()

# TLS source
set (
    TLS_SOURCE
    "src/tls/xqc_hkdf.c"
    "src/tls/xqc_null_crypto.c"
    "src/tls/xqc_crypto.c"
    "src/tls/xqc_tls_ctx.c"
    "src/tls/xqc_tls.c"
)

if(${SSL_TYPE} MATCHES "babassl")
    set(
        TLS_SOURCE
        ${TLS_SOURCE}
        "src/tls/babassl/xqc_hkdf_impl.c"
        "src/tls/babassl/xqc_crypto_impl.c"
        "src/tls/babassl/xqc_ssl_if_impl.c"
    )
endif()

# common source
set(
    COMMON_SOURCES
    "src/common/xqc_random.c"
    "src/common/xqc_str.c"
    "src/common/xqc_log.c"
    "src/common/xqc_log_event_callback.c"
    "src/common/xqc_time.c"
    "src/common/utils/huffman/xqc_huffman_code.c"
    "src/common/utils/huffman/xqc_huffman.c"
    "src/common/utils/vint/xqc_discrete_int_parser.c"
    "src/common/utils/vint/xqc_variable_len_int.c"
    "src/common/utils/ringarray/xqc_ring_array.c"
    "src/common/utils/ringmem/xqc_ring_mem.c"
    "src/common/utils/2d_hash/xqc_2d_hash_table.c"
    "src/common/utils/var_buf/xqc_var_buf.c"
    "src/common/platform/platform.c"
)
if(CMAKE_SYSTEM_NAME MATCHES "Windows")
    list(APPEND COMMON_SOURCES "src/common/platform/getopt.c")
endif()


# congestion control
set(
    CONGESTION_CONTROL_SOURCES
    "src/congestion_control/xqc_cubic.c"
    "src/congestion_control/xqc_bbr.c"
    "src/congestion_control/xqc_window_filter.c"
    "src/congestion_control/xqc_sample.c"
)

if(XQC_ENABLE_RENO)
    set(
        CONGESTION_CONTROL_SOURCES
        ${CONGESTION_CONTROL_SOURCES}
        "src/congestion_control/xqc_new_reno.c"
    )
endif()

if(XQC_ENABLE_BBR2)
    set(
        CONGESTION_CONTROL_SOURCES
        ${CONGESTION_CONTROL_SOURCES}
        "src/congestion_control/xqc_bbr2.c"
    )
endif()

if(XQC_ENABLE_COPA)
    set(
        CONGESTION_CONTROL_SOURCES
        ${CONGESTION_CONTROL_SOURCES}
        "src/congestion_control/xqc_copa.c"
    )
endif()

if(XQC_ENABLE_UNLIMITED)
    set(
        CONGESTION_CONTROL_SOURCES
        ${CONGESTION_CONTROL_SOURCES}
        "src/congestion_control/xqc_unlimited_cc.c"
    )
endif()

if(XQC_ENABLE_LIFE)
    set(
        CONGESTION_CONTROL_SOURCES
        ${CONGESTION_CONTROL_SOURCES}
        "src/congestion_control/xqc_life.c"
    )
endif()

# xquic source
set (
    XQC_SOURCE
    ${XQC_SOURCE}
    ${HTTP3_SOURCES}
    ${TRANSPORT_SOURCES}
    ${TLS_SOURCE}
    ${COMMON_SOURCES}
    ${CONGESTION_CONTROL_SOURCES}
    ${QUICLIB_SOURCES}
    ${LIBEVENT_LIBRARY}
)
# target
add_library(
    xquic-static
    STATIC
    ${XQC_SOURCE}
)

add_library(
    xquic
    SHARED
    ${XQC_SOURCE}
)
set_target_properties(xquic-static PROPERTIES
    ARCHIVE_OUTPUT_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/sdk/lib"
)
set_target_properties(xquic PROPERTIES POSITION_INDEPENDENT_CODE ON
    LIBRARY_OUTPUT_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/sdk/lib"
    #RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/build"
)
#add_dependencies(xquic babassl)
#add_dependencies(xquic-static babassl)
if(PLATFORM MATCHES "mac")
    target_link_libraries(
        xquic
        "-ldl -Wl,-all_load"
        ${SSL_LIB_PATH}
        ${LIBEVENT_LIBRARY}
        "-Wl"
        -lpthread
        -lstdc++
        -lm  # 添加数学库
    )
else()
target_link_libraries(
    xquic
    "-ldl -Wl,--whole-archive -Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/scripts/xquic.lds"
    ${SSL_LIB_PATH}
    ${LIBEVENT_LIBRARY}
    "-Wl,--no-whole-archive"
    -lpthread
    -lm  # 添加数学库
)
target_link_libraries(
    xquic-static
    ${SSL_LIB_PATH}
    ${LIBEVENT_LIBRARY}
    -lpthread
    -lm
    -latomic
    )
endif()
# Strip binary for release builds
if(CMAKE_BUILD_TYPE STREQUAL MinSizeRel)
    add_custom_command(TARGET ${PROJECT_NAME} POST_BUILD
            COMMAND ${CMAKE_STRIP} libxquic.so)
endif()
message(STATUS "CMAKE_C_COMPILER = ${CMAKE_C_COMPILER}")
message(STATUS "CMAKE_CXX_COMPILER = ${CMAKE_CXX_COMPILER}")