/*
 * 高性能 HTTP/HTTPS 代理服务器
 * 使用 epoll 单线程处理所有连接
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/epoll.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <stdarg.h>
#include <time.h>
#include <signal.h>

#define BUFFER_SIZE 16384
#define MAX_EVENTS 4096
#define MAX_CONNECTIONS 4096
#define MAX_REQUEST_SIZE 65536    /* 请求最大 64KB */
#define MAX_CONN_PER_IP 50       /* 单 IP 最大连接数 */
#define CONN_TIMEOUT_MS 60000   /* 连接超时 60秒 */
#define DEFAULT_PORT 8080
#define LOG_FILE "proxy.log"

/* 日志级别 */
#define LOG_ERROR   0  /* 错误 - 始终记录 */
#define LOG_INFO    1  /* 信息 - 仅 debug 模式记录 */
#define LOG_DEBUG   2  /* 调试 - 仅 debug 模式记录 */

/* 连接对结构 - 用于管理每个代理连接 */
typedef struct {
    int client_fd;
    int target_fd;
    int req_id;
    long start_ms;
    long last_active_ms;  /* 最后活跃时间，用于超时检测 */
    char client_ip[24];   /* 客户端 IP，用于 IP 计数 */
    char target_host[256]; /* 目标域名，用于超时统计 */
    int active;  /* 1=活跃, 0=已关闭 */
} connection_pair_t;

/* IP 连接计数 */
typedef struct {
    char ip[24];
    int count;
    long expire_ms;
} ip_conn_t;

/* 动态黑名单条目 */
typedef struct {
    char domain[256];           /* 域名 */
    int timeout_count;           /* 滑动窗口内超时次数 */
    long first_timeout_ms;       /* 首次超时时间（用于滑动窗口） */
    long last_timeout_ms;        /* 最后超时时间 */
    int blocked;                 /* 是否因超时被封禁 */
    long block_expire_ms;        /* 超时封禁过期时间 */
    int fail_count;              /* 连接失败总次数 */
    int fail_count_per_sec;      /* 每秒失败计数 */
    long last_fail_check_ms;     /* 最后失败计数重置时间 */
    int fail_blocked;            /* 是否因连接失败被封禁 */
    long fail_block_expire_ms;   /* 失败封禁过期时间 */
} dynamic_block_t;

#define MAX_DYNAMIC_BLOCK 256  /* 最大动态黑名单条目数 */

/* 全局变量 */
static int g_request_id = 0;
static connection_pair_t g_connections[MAX_CONNECTIONS];
static int g_fd_to_idx[65536];  /* fd -> idx 映射，O(1)查找 */
static FILE *g_log_fp = NULL;   /* 日志文件句柄，保持打开 */
static int g_epoll_fd = -1;
static int g_debug_mode = 0;  /* 0=关闭, 1=开启 */
static ip_conn_t g_ip_conns[256];  /* IP 连接计数，最多 256 个不同 IP */
static dynamic_block_t g_dynamic_blocks[MAX_DYNAMIC_BLOCK];  /* 动态黑名单 */
static int g_timeout_window_ms = 5 * 60 * 1000;    /* 超时滑动窗口5分钟 */
static int g_timeout_count_threshold = 10;         /* 5分钟内超10次封禁 */
static int g_fail_threshold_per_sec = 10;           /* 每秒连接失败10次封禁 */
static int g_block_duration_ms = 30 * 60 * 1000;   /* 封禁时长30分钟 */

/* ==================== 日志函数 ==================== */
static long get_timestamp_ms() {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return tv.tv_sec * 1000 + tv.tv_usec / 1000;
}

/* 日志记录 - 带级别检查 */
static void log_msg(int req_id, long start_ms, int level, const char *format, ...) {
    /* 非 debug 模式下，只记录错误 */
    if (!g_debug_mode && level != LOG_ERROR) {
        return;
    }
    
    long now = get_timestamp_ms();
    long elapsed = (start_ms > 0) ? (now - start_ms) : 0;
    
    char buffer[1024];
    va_list args;
    va_start(args, format);
    vsnprintf(buffer, sizeof(buffer), format, args);
    va_end(args);
    
    /* 使用保持打开的文件句柄写入日志 */
    if (g_log_fp) {
        struct tm *tm_info = localtime(&(time_t){now/1000});
        char time_str[32];
        strftime(time_str, sizeof(time_str), "%Y-%m-%d %H:%M:%S", tm_info);
        fprintf(g_log_fp, "[%s.%03ld] ", time_str, now % 1000);
        if (req_id > 0) {
            fprintf(g_log_fp, "[REQ#%04d] [+%5ldms] ", req_id, elapsed);
        }
        fprintf(g_log_fp, "%s\n", buffer);
        fflush(g_log_fp);  /* 确保写入 */
    }
    
    /* debug 模式或错误都输出到控制台 */
    if (g_debug_mode || level == LOG_ERROR) {
        printf("[%ld] %s\n", now, buffer);
    }
}

/* ==================== IP 限流 ==================== */
static int get_ip_conn_count(const char *ip) {
    long now = get_timestamp_ms();
    for (int i = 0; i < 256; i++) {
        if (g_ip_conns[i].count > 0 && strcmp(g_ip_conns[i].ip, ip) == 0) {
            if (now > g_ip_conns[i].expire_ms) {
                g_ip_conns[i].count = 0;  /* 已过期 */
                return 0;
            }
            return g_ip_conns[i].count;
        }
    }
    return 0;
}

static void inc_ip_conn(const char *ip) {
    long now = get_timestamp_ms();
    for (int i = 0; i < 256; i++) {
        if (g_ip_conns[i].count == 0 || strcmp(g_ip_conns[i].ip, ip) == 0) {
            strncpy(g_ip_conns[i].ip, ip, 23);
            g_ip_conns[i].count++;
            g_ip_conns[i].expire_ms = now + 60000;  /* 1分钟有效 */
            return;
        }
    }
}

static void dec_ip_conn(const char *ip) {
    for (int i = 0; i < 256; i++) {
        if (strcmp(g_ip_conns[i].ip, ip) == 0) {
            g_ip_conns[i].count--;
            if (g_ip_conns[i].count <= 0) {
                g_ip_conns[i].count = 0;
                g_ip_conns[i].ip[0] = '\0';
            }
            return;
        }
    }
}

/* 检查 IP 是否超过限制 */
static int check_ip_limit(const char *ip) {
    int count = get_ip_conn_count(ip);
    if (count >= MAX_CONN_PER_IP) {
        return 1;  /* 超过限制 */
    }
    return 0;
}

/* 设置非阻塞 */
static void set_nonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

/* 创建监听 socket */
static int create_listen_socket(int port) {
    int sockfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sockfd < 0) return -1;
    
    int opt = 1;
    setsockopt(sockfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(port);
    
    if (bind(sockfd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(sockfd);
        return -1;
    }
    
    listen(sockfd, SOMAXCONN);
    return sockfd;
}

/* 域名过滤层 - 静态过滤 */
static const char *STATIC_BLOCKED_DOMAINS[] = {
    "google.com",
    "googleapis.com",
    "googleusercontent.com",
    "gstatic.com",
    "android.clients.google.com",
    NULL
};

static int is_domain_blocked_static(const char *host) {
    for (int i = 0; STATIC_BLOCKED_DOMAINS[i] != NULL; i++) {
        const char *blocked = STATIC_BLOCKED_DOMAINS[i];
        int blocked_len = strlen(blocked);
        int host_len = strlen(host);
        
        if (strcmp(host, blocked) == 0 ||
            (host_len > blocked_len && strcmp(host + host_len - blocked_len, blocked) == 0 &&
             *(host + host_len - blocked_len - 1) == '.')) {
            return 1;
        }
    }
    return 0;
}

/* ==================== 动态黑名单函数 ==================== */

/* 初始化动态黑名单 */
static void init_dynamic_blocks() {
    memset(g_dynamic_blocks, 0, sizeof(g_dynamic_blocks));
}

/* 查找域名在黑名单中的索引 */
static int find_dynamic_block(const char *domain) {
    for (int i = 0; i < MAX_DYNAMIC_BLOCK; i++) {
        if (g_dynamic_blocks[i].domain[0] != '\0' && 
            strcmp(g_dynamic_blocks[i].domain, domain) == 0) {
            return i;
        }
    }
    return -1;
}

/* 获取或创建域名黑名单条目 */
static int get_or_create_dynamic_block(const char *domain) {
    int idx = find_dynamic_block(domain);
    if (idx >= 0) {
        return idx;
    }
    
    /* 找一个空位 */
    for (int i = 0; i < MAX_DYNAMIC_BLOCK; i++) {
        if (g_dynamic_blocks[i].domain[0] == '\0') {
            strncpy(g_dynamic_blocks[i].domain, domain, sizeof(g_dynamic_blocks[i].domain) - 1);
            g_dynamic_blocks[i].domain[sizeof(g_dynamic_blocks[i].domain) - 1] = '\0';
            g_dynamic_blocks[i].timeout_count = 0;
            g_dynamic_blocks[i].blocked = 0;
            return i;
        }
    }
    return -1;
}

/* 检查域名是否被动态封禁 */
static int is_domain_blocked_dynamic(const char *host) {
    int idx = find_dynamic_block(host);
    if (idx >= 0 && (g_dynamic_blocks[idx].blocked || g_dynamic_blocks[idx].fail_blocked)) {
        return 1;
    }
    return 0;
}

/* 域名超时处理 */
static void handle_domain_timeout(const char *domain) {
    long now = get_timestamp_ms();
    int idx = get_or_create_dynamic_block(domain);
    if (idx < 0) return;
    
    /* 检查是否已过期，解封 */
    if (g_dynamic_blocks[idx].blocked && now >= g_dynamic_blocks[idx].block_expire_ms) {
        g_dynamic_blocks[idx].blocked = 0;
        g_dynamic_blocks[idx].timeout_count = 0;
        log_msg(0, 0, LOG_INFO, "[动态封禁] 域名 %s 超时封禁已过期", domain);
    }
    
    if (g_dynamic_blocks[idx].blocked) {
        return; /* 已被封禁，不计数 */
    }
    
    /* 滑动窗口：超出5分钟的重置计数 */
    if (g_dynamic_blocks[idx].first_timeout_ms > 0 && 
        (now - g_dynamic_blocks[idx].first_timeout_ms) > g_timeout_window_ms) {
        g_dynamic_blocks[idx].timeout_count = 0;
        g_dynamic_blocks[idx].first_timeout_ms = now;
    }
    
    /* 首次超时记录时间 */
    if (g_dynamic_blocks[idx].first_timeout_ms == 0) {
        g_dynamic_blocks[idx].first_timeout_ms = now;
    }
    
    g_dynamic_blocks[idx].timeout_count++;
    g_dynamic_blocks[idx].last_timeout_ms = now;
    
    /* 5分钟内超10次则封禁30分钟 */
    if (g_dynamic_blocks[idx].timeout_count >= g_timeout_count_threshold && !g_dynamic_blocks[idx].blocked) {
        g_dynamic_blocks[idx].blocked = 1;
        g_dynamic_blocks[idx].block_expire_ms = now + g_block_duration_ms;
        log_msg(0, 0, LOG_ERROR, "[动态封禁] 域名 %s 5分钟内超时%d次，封禁30分钟", 
                domain, g_dynamic_blocks[idx].timeout_count);
    }
}

/* 域名连接失败处理 - 每秒超过阈值则封禁 */
static void handle_domain_fail(const char *domain) {
    long now = get_timestamp_ms();
    int idx = get_or_create_dynamic_block(domain);
    if (idx < 0) return;
    
    /* 检查是否已过期，解封 */
    if (g_dynamic_blocks[idx].fail_blocked && now >= g_dynamic_blocks[idx].fail_block_expire_ms) {
        g_dynamic_blocks[idx].fail_blocked = 0;
        g_dynamic_blocks[idx].fail_count = 0;
        g_dynamic_blocks[idx].fail_count_per_sec = 0;
        log_msg(0, 0, LOG_INFO, "[动态封禁] 域名 %s 连接失败封禁已过期", domain);
    }
    
    if (g_dynamic_blocks[idx].fail_blocked) {
        return; /* 已被封禁，不计数 */
    }
    
    /* 每秒清零一次计数 */
    if (now - g_dynamic_blocks[idx].last_fail_check_ms >= 1000) {
        g_dynamic_blocks[idx].fail_count_per_sec = 0;
        g_dynamic_blocks[idx].last_fail_check_ms = now;
    }
    
    g_dynamic_blocks[idx].fail_count_per_sec++;
    g_dynamic_blocks[idx].fail_count++;
    g_dynamic_blocks[idx].last_fail_check_ms = now;
    
    /* 每秒失败次数超过阈值则封禁30分钟 */
    if (g_dynamic_blocks[idx].fail_count_per_sec >= g_fail_threshold_per_sec && !g_dynamic_blocks[idx].fail_blocked) {
        g_dynamic_blocks[idx].fail_blocked = 1;
        g_dynamic_blocks[idx].fail_block_expire_ms = now + g_block_duration_ms;
        log_msg(0, 0, LOG_ERROR, "[动态封禁] 域名 %s 连接失败每秒%d次，封禁30分钟", 
                domain, g_dynamic_blocks[idx].fail_count_per_sec);
    }
}

/* 清除域名计数（连接成功时调用） */
static void clear_domain_timeout(const char *domain) {
    int idx = find_dynamic_block(domain);
    if (idx >= 0) {
        g_dynamic_blocks[idx].timeout_count = 0;
        g_dynamic_blocks[idx].first_timeout_ms = 0;
        g_dynamic_blocks[idx].fail_count = 0;
        g_dynamic_blocks[idx].fail_count_per_sec = 0;
    }
}

/* 解除域名封禁 */
static void unblock_domain(const char *domain) {
    int idx = find_dynamic_block(domain);
    if (idx >= 0) {
        g_dynamic_blocks[idx].blocked = 0;
        g_dynamic_blocks[idx].fail_blocked = 0;
        g_dynamic_blocks[idx].block_expire_ms = 0;
        g_dynamic_blocks[idx].fail_block_expire_ms = 0;
        g_dynamic_blocks[idx].timeout_count = 0;
        g_dynamic_blocks[idx].fail_count = 0;
        g_dynamic_blocks[idx].first_timeout_ms = 0;
        log_msg(0, 0, LOG_INFO, "[动态封禁] 域名 %s 已解除封禁", domain);
    }
}

/* 显示动态黑名单状态 */
static void show_dynamic_blocks() {
    long now = get_timestamp_ms();
    log_msg(0, 0, LOG_INFO, "=== 动态黑名单状态 ===");
    for (int i = 0; i < MAX_DYNAMIC_BLOCK; i++) {
        if (g_dynamic_blocks[i].domain[0] != '\0') {
            char status[128] = "正常";
            char remain[64] = "";
            
            if (g_dynamic_blocks[i].blocked) {
                long remain_ms = g_dynamic_blocks[i].block_expire_ms - now;
                if (remain_ms > 0) {
                    snprintf(remain, sizeof(remain), " (超时剩余%ld秒)", remain_ms / 1000);
                }
            }
            if (g_dynamic_blocks[i].fail_blocked) {
                long remain_ms = g_dynamic_blocks[i].fail_block_expire_ms - now;
                if (remain_ms > 0) {
                    char fail_remain[64];
                    snprintf(fail_remain, sizeof(fail_remain), " (失败剩余%ld秒)", remain_ms / 1000);
                    strncat(remain, fail_remain, sizeof(remain) - strlen(remain) - 1);
                }
            }
            
            if (g_dynamic_blocks[i].blocked || g_dynamic_blocks[i].fail_blocked) {
                if (g_dynamic_blocks[i].blocked && g_dynamic_blocks[i].fail_blocked) {
                    snprintf(status, sizeof(status), "超时+失败均已封禁%s", remain);
                } else if (g_dynamic_blocks[i].blocked) {
                    snprintf(status, sizeof(status), "超时已封禁%s", remain);
                } else {
                    snprintf(status, sizeof(status), "失败已封禁%s", remain);
                }
            }
            
            log_msg(0, 0, LOG_INFO, "  %s: 超时=%d次, 失败=%d次, 状态=%s", 
                    g_dynamic_blocks[i].domain, 
                    g_dynamic_blocks[i].timeout_count,
                    g_dynamic_blocks[i].fail_count,
                    status);
        }
    }
}

/* 连接目标服务器 */
static int connect_target(const char *host, int port) {
    struct addrinfo hints, *result;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    
    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%d", port);
    
    if (getaddrinfo(host, port_str, &hints, &result) != 0) {
        return -1;
    }
    
    int sockfd = socket(result->ai_family, result->ai_socktype, result->ai_protocol);
    if (sockfd < 0) {
        freeaddrinfo(result);
        return -1;
    }
    
    set_nonblocking(sockfd);
    
    int ret = connect(sockfd, result->ai_addr, result->ai_addrlen);
    freeaddrinfo(result);
    
    if (ret == 0) {
        return sockfd;
    }
    
    if (errno != EINPROGRESS) {
        close(sockfd);
        return -1;
    }
    
    /* 等待连接完成，3秒超时 */
    fd_set wset;
    FD_ZERO(&wset);
    FD_SET(sockfd, &wset);
    struct timeval tv = {3, 0};
    
    ret = select(sockfd + 1, NULL, &wset, NULL, &tv);
    if (ret <= 0) {
        close(sockfd);
        return -1;
    }
    
    int err;
    socklen_t len = sizeof(err);
    getsockopt(sockfd, SOL_SOCKET, SO_ERROR, &err, &len);
    if (err != 0) {
        close(sockfd);
        return -1;
    }
    
    return sockfd;
}

/* 添加连接到 epoll - 完整版本 */
static int add_connection_to_epoll_full(int client_fd, int target_fd, int req_id, long start_ms, const char *client_ip, const char *target_host) {
    /* 找一个空位 */
    int idx = -1;
    for (int i = 0; i < MAX_CONNECTIONS; i++) {
        if (!g_connections[i].active) {
            idx = i;
            break;
        }
    }
    
    if (idx < 0) {
        log_msg(req_id, start_ms, LOG_ERROR, "[epoll] 连接已满，无法添加");
        return -1;
    }
    
    g_connections[idx].client_fd = client_fd;
    g_connections[idx].target_fd = target_fd;
    g_connections[idx].req_id = req_id;
    g_connections[idx].start_ms = start_ms;
    g_connections[idx].last_active_ms = start_ms;
    if (client_ip) {
        strncpy(g_connections[idx].client_ip, client_ip, 23);
    }
    if (target_host) {
        strncpy(g_connections[idx].target_host, target_host, sizeof(g_connections[idx].target_host) - 1);
    }
    g_connections[idx].active = 1;
    
    /* 建立 fd -> idx 映射，实现 O(1) 查找 */
    if (client_fd >= 0 && client_fd < 65536) g_fd_to_idx[client_fd] = idx;
    if (target_fd >= 0 && target_fd < 65536) g_fd_to_idx[target_fd] = idx;
    
    struct epoll_event ev;
    ev.events = EPOLLIN | EPOLLOUT | EPOLLERR | EPOLLHUP;
    
    /* 添加客户端fd - 用data.fd存储 */
    ev.data.fd = client_fd;
    if (epoll_ctl(g_epoll_fd, EPOLL_CTL_ADD, client_fd, &ev) < 0) {
        g_connections[idx].active = 0;
        return -1;
    }

    /* 添加目标服务器fd - 用data.fd存储 */
    ev.data.fd = target_fd;
    if (epoll_ctl(g_epoll_fd, EPOLL_CTL_ADD, target_fd, &ev) < 0) {
        epoll_ctl(g_epoll_fd, EPOLL_CTL_DEL, client_fd, NULL);
        g_connections[idx].active = 0;
        return -1;
    }
    
    /* 增加 IP 连接计数 */
    if (client_ip) {
        inc_ip_conn(client_ip);
    }
    
    return idx;
}

/* 从 epoll 移除连接 */
static void remove_connection_from_epoll(int idx) {
    if (idx < 0 || idx >= MAX_CONNECTIONS || !g_connections[idx].active) {
        return;
    }
    
    connection_pair_t *conn = &g_connections[idx];
    
    /* 减少 IP 连接计数 */
    if (conn->client_ip[0] != '\0') {
        dec_ip_conn(conn->client_ip);
    }
    
    /* 清理 fd 映射 */
    if (conn->client_fd >= 0 && conn->client_fd < 65536) g_fd_to_idx[conn->client_fd] = -1;
    if (conn->target_fd >= 0 && conn->target_fd < 65536) g_fd_to_idx[conn->target_fd] = -1;
    
    if (conn->client_fd >= 0) {
        epoll_ctl(g_epoll_fd, EPOLL_CTL_DEL, conn->client_fd, NULL);
        close(conn->client_fd);
    }
    if (conn->target_fd >= 0) {
        epoll_ctl(g_epoll_fd, EPOLL_CTL_DEL, conn->target_fd, NULL);
        close(conn->target_fd);
    }
    
    conn->active = 0;
    conn->client_ip[0] = '\0';
}

/* 处理 CONNECT 请求 (HTTPS) */
static void handle_connect(int client_fd, const char *host, int port, const char *client_ip) {
    int req_id = ++g_request_id;
    long start_ms = get_timestamp_ms();
    
    log_msg(req_id, start_ms, LOG_INFO, "[CONNECT] ========== 开始处理 %s:%d ==========", host, port);
    
    /* 静态过滤检查 */
    if (is_domain_blocked_static(host)) {
        log_msg(req_id, start_ms, LOG_ERROR, "[过滤层] 静态过滤拒绝: %s", host);
        send(client_fd, "HTTP/1.1 403 Forbidden\r\n\r\n", 25, 0);
        close(client_fd);
        return;
    }
    
    /* 动态黑名单检查 */
    if (is_domain_blocked_dynamic(host)) {
        log_msg(req_id, start_ms, LOG_ERROR, "[过滤层] 动态封禁拒绝: %s", host);
        send(client_fd, "HTTP/1.1 403 Forbidden\r\n\r\n", 25, 0);
        close(client_fd);
        return;
    }
    
    /* 连接目标服务器 */
    int target_fd = connect_target(host, port);
    
    if (target_fd < 0) {
        handle_domain_fail(host);
        log_msg(req_id, start_ms, LOG_ERROR, "[CONNECT] 连接目标失败: %s:%d", host, port);
        send(client_fd, "HTTP/1.1 502 Bad Gateway\r\n\r\n", 28, 0);
        close(client_fd);
        return;
    }
    
    log_msg(req_id, start_ms, LOG_INFO, "[CONNECT]   [发送响应] 发送200到客户端");
    
    /* 发送 200 到客户端 */
    send(client_fd, "HTTP/1.1 200 Connection Established\r\n\r\n", 39, 0);
    
    /* 连接成功，清除超时计数 */
    clear_domain_timeout(host);
    
    /* 添加到 epoll 管理 */
    add_connection_to_epoll_full(client_fd, target_fd, req_id, start_ms, client_ip, host);
}

/* 处理 HTTP 请求 */
static void handle_http(int client_fd, const char *request, const char *client_ip) {
    int req_id = ++g_request_id;
    long start_ms = get_timestamp_ms();
    
    log_msg(req_id, start_ms, LOG_INFO, "[HTTP] ========== 开始处理 ==========");
    
    char host[256] = {0};
    int port = 80;
    
    /* 解析 Host */
    char *line = strtok((char *)request, "\r\n");
    while (line) {
        if (strncasecmp(line, "Host:", 5) == 0) {
            strncpy(host, line + 5, 255);
            char *p = host;
            while (*p == ' ') p++;
            memmove(host, p, strlen(p) + 1);
            char *colon = strchr(host, ':');
            if (colon) {
                *colon = '\0';
                port = atoi(colon + 1);
            }
            break;
        }
        line = strtok(NULL, "\r\n");
    }
    
    if (strlen(host) == 0) {
        log_msg(req_id, start_ms, LOG_ERROR, "[HTTP]   [解析] 未找到 Host");
        close(client_fd);
        return;
    }
    
    log_msg(req_id, start_ms, LOG_INFO, "[HTTP]   [解析] 目标: %s:%d", host, port);
    
    /* 静态过滤检查 */
    if (is_domain_blocked_static(host)) {
        log_msg(req_id, start_ms, LOG_ERROR, "[过滤层] 静态过滤拒绝: %s", host);
        send(client_fd, "HTTP/1.1 403 Forbidden\r\n\r\n", 25, 0);
        close(client_fd);
        return;
    }
    
    /* 动态黑名单检查 */
    if (is_domain_blocked_dynamic(host)) {
        log_msg(req_id, start_ms, LOG_ERROR, "[过滤层] 动态封禁拒绝: %s", host);
        send(client_fd, "HTTP/1.1 403 Forbidden\r\n\r\n", 25, 0);
        close(client_fd);
        return;
    }
    
    /* 连接目标服务器 */
    int target_fd = connect_target(host, port);
    
    if (target_fd < 0) {
        handle_domain_fail(host);
        log_msg(req_id, start_ms, LOG_ERROR, "[HTTP]   [连接] 失败");
        send(client_fd, "HTTP/1.1 502 Bad Gateway\r\n\r\n", 28, 0);
        close(client_fd);
        return;
    }
    
    /* 连接成功，清除超时计数 */
    clear_domain_timeout(host);
    
    log_msg(req_id, start_ms, LOG_INFO, "[HTTP]   [连接] 成功");
    
    /* 转发请求到目标服务器 */
    send(target_fd, request, strlen(request), 0);
    
    /* 添加到 epoll 管理 */
    add_connection_to_epoll_full(client_fd, target_fd, req_id, start_ms, client_ip, host);
}

/* 处理客户端数据 - ET模式需要循环读取 */
static void handle_client_data(connection_pair_t *conn) {
    char buffer[BUFFER_SIZE];
    ssize_t total_sent = 0;
    
    /* ET模式需要循环读取直到返回EAGAIN */
    while (1) {
        ssize_t n = recv(conn->client_fd, buffer, BUFFER_SIZE, 0);
        
        if (n <= 0) {
            if (n < 0 && errno == EAGAIN) {
                /* 没有更多数据 */
                break;
            }
            /* 客户端关闭 */
            remove_connection_from_epoll(conn - g_connections);
            return;
        }
        
        /* 转发到目标 */
        ssize_t sent = send(conn->target_fd, buffer, n, 0);
        if (sent < 0) {
            if (errno == EAGAIN) {
                /* 发送缓冲区满，等待下次事件 */
                break;
            }
            remove_connection_from_epoll(conn - g_connections);
            return;
        }
        total_sent += sent;
    }
    
    if (total_sent > 0) {
        log_msg(conn->req_id, conn->start_ms, LOG_DEBUG, "[转发] 客户端->目标 %zd bytes", total_sent);
    }
}

/* 处理目标服务器数据 - ET模式需要循环读取 */
static void handle_target_data(connection_pair_t *conn) {
    char buffer[BUFFER_SIZE];
    ssize_t total_sent = 0;
    
    /* ET模式需要循环读取直到返回EAGAIN */
    while (1) {
        ssize_t n = recv(conn->target_fd, buffer, BUFFER_SIZE, 0);
        
        if (n <= 0) {
            if (n < 0 && errno == EAGAIN) {
                /* 没有更多数据 */
                break;
            }
            /* 目标关闭 */
            remove_connection_from_epoll(conn - g_connections);
            return;
        }
        
        /* 转发到客户端 */
        ssize_t sent = send(conn->client_fd, buffer, n, 0);
        if (sent < 0) {
            if (errno == EAGAIN) {
                /* 发送缓冲区满，等待下次事件 */
                break;
            }
            remove_connection_from_epoll(conn - g_connections);
            return;
        }
        total_sent += sent;
    }
    
    if (total_sent > 0) {
        log_msg(conn->req_id, conn->start_ms, LOG_DEBUG, "[转发] 目标->客户端 %zd bytes", total_sent);
    }
}

int main(int argc, char *argv[]) {
    /* 初始化 fd 映射数组 */
    memset(g_fd_to_idx, -1, sizeof(g_fd_to_idx));
    
    /* 初始化 IP 连接计数 */
    memset(g_ip_conns, 0, sizeof(g_ip_conns));
    
    /* 初始化动态黑名单 */
    init_dynamic_blocks();
    
    /* 如果日志文件存在，则备份 */
    if (access(LOG_FILE, F_OK) == 0) {
        time_t now = time(NULL);
        struct tm *tm_info = localtime(&now);
        char backup_name[128];
        strftime(backup_name, sizeof(backup_name), "proxy.log.%Y%m%d_%H%M%S", tm_info);
        rename(LOG_FILE, backup_name);
        printf("[日志] 旧日志已备份为: %s\n", backup_name);
    }
    
    /* 打开日志文件并保持句柄 */
    g_log_fp = fopen(LOG_FILE, "a");
    if (!g_log_fp) {
        fprintf(stderr, "无法打开日志文件 %s\n", LOG_FILE);
        return 1;
    }

    /* 解析参数: port [debug]
     *   port: 代理端口 (默认 8080)
     *   debug: 可选，传入任意值则开启 debug 模式
     */
    int port = DEFAULT_PORT;
    if (argc > 1) {
        port = atoi(argv[1]);
        if (port <= 0) port = DEFAULT_PORT;
    }
    if (argc > 2) {
        g_debug_mode = 1;  /* 开启 debug 模式 */
    }
    
    printf("[配置] 端口: %d, Debug模式: %s\n", port, g_debug_mode ? "开启" : "关闭");

    /* 忽略 SIGPIPE */
    signal(SIGPIPE, SIG_IGN);
    
    /* 初始化连接数组 */
    memset(g_connections, 0, sizeof(g_connections));
    for (int i = 0; i < MAX_CONNECTIONS; i++) {
        g_connections[i].client_fd = -1;
        g_connections[i].target_fd = -1;
    }
    
    log_msg(0, 0, LOG_INFO, "=== 高性能 HTTP/HTTPS 代理服务器 (epoll 单线程) ===");
    log_msg(0, 0, LOG_INFO, "端口: %d, Debug: %s", port, g_debug_mode ? "开启" : "关闭");
    log_msg(0, 0, LOG_INFO, "最大连接数: %d", MAX_CONNECTIONS);
    
    int listen_fd = create_listen_socket(port);
    if (listen_fd < 0) {
        fprintf(stderr, "监听端口 %d 失败\n", port);
        return 1;
    }
    
    set_nonblocking(listen_fd);
    
    /* 创建 epoll 实例 */
    g_epoll_fd = epoll_create1(0);
    if (g_epoll_fd < 0) {
        perror("epoll_create1");
        return 1;
    }
    
    struct epoll_event ev;
    ev.events = EPOLLIN | EPOLLET;
    ev.data.fd = listen_fd;
    
    if (epoll_ctl(g_epoll_fd, EPOLL_CTL_ADD, listen_fd, &ev) < 0) {
        perror("epoll_ctl");
        return 1;
    }
    
    log_msg(0, 0, LOG_INFO, "运行中，监听端口 %d", port);
    
    struct epoll_event events[MAX_EVENTS];
    
    while (1) {
        int n = epoll_wait(g_epoll_fd, events, MAX_EVENTS, -1);
        
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        
        for (int i = 0; i < n; i++) {
            uint32_t events_mask = events[i].events;
            
            if (events[i].data.fd == listen_fd) {
                /* 监听 socket 有事件 - 接受新连接 */
                while (1) {
                    struct sockaddr_in client_addr;
                    socklen_t len = sizeof(client_addr);
                    
                    int client_fd = accept(listen_fd, (struct sockaddr *)&client_addr, &len);
                    if (client_fd < 0) {
                        if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                        break;
                    }
                    
                    set_nonblocking(client_fd);
                    
                    /* 获取客户端 IP */
                    char client_ip[24] = {0};
                    inet_ntop(AF_INET, &(client_addr.sin_addr), client_ip, sizeof(client_ip));
                    
                    /* IP 限流检查 */
                    if (check_ip_limit(client_ip)) {
                        log_msg(0, 0, LOG_ERROR, "[限流] IP %s 超过连接限制", client_ip);
                        send(client_fd, "HTTP/1.1 503 Service Unavailable\r\n\r\n", 37, 0);
                        close(client_fd);
                        continue;
                    }
                    
                    /* 读取请求 (带长度限制) */
                    char buffer[MAX_REQUEST_SIZE];
                    ssize_t n = recv(client_fd, buffer, MAX_REQUEST_SIZE - 1, 0);
                    
                    if (n <= 0) {
                        close(client_fd);
                        continue;
                    }
                    buffer[n] = '\0';
                    
                    /* 检查请求是否超长 (可能收到完整请求但缓冲区已满) */
                    if (n == MAX_REQUEST_SIZE - 1) {
                        /* 尝试读取更多数据确认是否还有内容 */
                        char test[1];
                        ssize_t more = recv(client_fd, test, 1, MSG_PEEK);
                        if (more > 0) {
                            log_msg(0, 0, LOG_ERROR, "[安全] IP %s 发送超大请求 %d bytes，拒绝", client_ip, n);
                            send(client_fd, "HTTP/1.1 400 Bad Request\r\n\r\n", 25, 0);
                            close(client_fd);
                            continue;
                        }
                    }
                    
                    /* 检查是否为 CONNECT */
                    if (strncmp(buffer, "CONNECT ", 8) == 0) {
                        char host[256] = {0};
                        int port = 443;
                        
                        char *space = strchr(buffer + 8, ' ');
                        if (space) {
                            int len = space - (buffer + 8);
                            if (len > 255) len = 255;
                            strncpy(host, buffer + 8, len);
                            host[len] = '\0';
                            
                            char *colon = strchr(host, ':');
                            if (colon) {
                                *colon = '\0';
                                port = atoi(colon + 1);
                            }
                        }
                        
                        handle_connect(client_fd, host, port, client_ip);
                    } else {
                        /* HTTP 请求 */
                        handle_http(client_fd, buffer, client_ip);
                    }
                }
            } else {
                /* 客户端或目标服务器有事件 */
                int fd = events[i].data.fd;
                
                /* O(1) 查找：使用 fd -> idx 映射 */
                int conn_idx = -1;
                if (fd >= 0 && fd < 65536) {
                    conn_idx = g_fd_to_idx[fd];
                }
                
                connection_pair_t *conn = NULL;
                if (conn_idx >= 0 && conn_idx < MAX_CONNECTIONS) {
                    conn = &g_connections[conn_idx];
                }
                
                if (!conn) {
                    continue;
                }

                if (events_mask & (EPOLLERR | EPOLLHUP)) {
                    remove_connection_from_epoll(conn_idx);
                    continue;
                }

                if (events_mask & EPOLLIN) {
                    long now = get_timestamp_ms();
                    if (fd == conn->client_fd) {
                        conn->last_active_ms = now;
                        handle_client_data(conn);
                    } else if (fd == conn->target_fd) {
                        conn->last_active_ms = now;
                        handle_target_data(conn);
                    }
                }
                
                /* 超时检测 */
                long now = get_timestamp_ms();
                if (conn && conn->active && (now - conn->last_active_ms) > CONN_TIMEOUT_MS) {
                    /* 记录域名超时次数 */
                    if (conn->target_host[0] != '\0') {
                        handle_domain_timeout(conn->target_host);
                    }
                    log_msg(conn->req_id, conn->start_ms, LOG_INFO, "[超时] 连接 %d 秒无活动，关闭", CONN_TIMEOUT_MS / 1000);
                    remove_connection_from_epoll(conn_idx);
                    continue;
                }
            }
        }
    }
    
    close(g_epoll_fd);
    close(listen_fd);
    if (g_log_fp) fclose(g_log_fp);
    
    return 0;
}
