##### build test_client/test_server, demo_client/demo_server #####
# CUnit TODO: fix test unit on windows
cmake_minimum_required(VERSION 2.6)
project(xquic_examples)

include_directories(
    ${CMAKE_SOURCE_DIR}
    ${CMAKE_SOURCE_DIR}/include
    ${SSL_INC_PATH}
    ${PLATFORM_INCLUDE_DIR}
    ${LIBEVENT_INCLUDE_DIR}
    ${CUNIT_INCLUDE_DIRS}
)

set(TEST_SERVER_SOURCES test_server.c)
set(TEST_CLIENT_SOURCES test_client.c)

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
add_executable(test_server ${TEST_SERVER_SOURCES})
add_executable(test_client ${TEST_CLIENT_SOURCES})

target_link_libraries(test_server ${APP_DEPEND_LIBS})
target_link_libraries(test_client ${APP_DEPEND_LIBS})


