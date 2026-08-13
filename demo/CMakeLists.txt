### hq demo client/server ###
include_directories(
    "${CMAKE_SOURCE_DIR}/include"
    ${SSL_INC_PATH}
    ${PLATFORM_INCLUDE_DIR}
    ${LIBEVENT_INCLUDE_DIR}
)

set(
    HQ_SOURCES
    "xqc_hq_ctx.c"
    "xqc_hq_conn.c"
    "xqc_hq_request.c"
)

set(
    DEMO_CLIENT_SOURCES
    ${HQ_SOURCES}
    "demo_client.c"
)

set(
    DEMO_SERVER_SOURCES
    ${HQ_SOURCES}
    "demo_server.c"
)

if(USE_STATIC_LIBS)
    set(XQUIC_LIB xquic-static)
else()
    set(XQUIC_LIB xquic)
endif()

# 链接库配置（继承根目录的库路径）
set(APP_DEPEND_LIBS
    ${XQUIC_LIB}            # 根据选项链接静态或共享库
    ${LIBEVENT_LIBRARY}     # 链接 libevent 库
    -lpthread               # 链接线程库
    -ldl                    # 链接动态加载库
    -lm                     # 添加数学库
)

# 根据系统添加额外链接选项（可选）
if(CMAKE_SYSTEM_NAME MATCHES "Linux")
    list(APPEND APP_DEPEND_LIBS -lstdc++)
endif()

# 添加可执行文件并链接库
add_executable(demo_server ${DEMO_SERVER_SOURCES})
add_executable(demo_client ${DEMO_CLIENT_SOURCES})

target_link_libraries(demo_server ${APP_DEPEND_LIBS})
target_link_libraries(demo_client ${APP_DEPEND_LIBS})
