# HTTP/HTTPS 高性能代理服务器

## 一、功能说明

**本程序和说明文件是由WorkBuddy生成，用于熟悉WorkBuddy的使用。代理服务没有加认证服务，请勿放到正式环境使用。**

**生成步骤：**
1. 让WorkBuddy安装它方便调用的浏览器。没错直接写：安装一个你方便调用的浏览器。
2. 服务端放在虚拟机 (192.168.2.140)，给了帐号密码让WorkBuddy连接。
3. 让WorkBuddy用C语言实现http代理功能，并放到远程服务运行。
4. 运行不了或有报错，直接扔回给WorkBuddy解决，直到程序没问题。
5. 让WorkBuddy安装一个它自己方便调用的并发工具。从并发20没问题，到并发500没问题。如果有问题让WorkBuddy自己解决。

本代理服务器是一个基于 epoll 事件驱动模型的高性能 HTTP/HTTPS 代理，支持以下功能：

### 1. 核心功能
- **HTTP 代理**：支持 HTTP 协议的普通代理请求
- **HTTPS 代理**：支持 CONNECT 方法的 HTTPS 隧道代理
- **epoll 高性能架构**：单线程处理所有连接，支持数千并发

### 2. 性能优化
- **fd → idx O(1) 查找**：使用数组映射实现文件描述符到连接对象的快速查找
- **日志句柄保持**：日志文件句柄保持打开，避免频繁打开/关闭
- **非阻塞 I/O**：所有 socket 设为非阻塞模式

### 3. 安全特性
- **请求长度限制**：单个请求最大 64KB，防止恶意大请求攻击
- **单 IP 连接限制**：单个客户端 IP 最多 50 个并发连接
- **连接超时检测**：超过 60 秒无活动的连接会被自动关闭
- **SIGPIPE 处理**：忽略 SIGPIPE 信号，防止程序异常退出
- **静态域名过滤**：内置 Google 相关域名过滤（可选）
- **动态域名过滤**：自动检测并封禁异常的域名
  - **超时封禁**：5分钟内触发10次超时，封禁30分钟
  - **连接失败封禁**：每秒触发10次连接失败，封禁30分钟
  - 封禁到期后自动解封

### 4. 配置参数
| 参数 | 默认值 | 说明 |
|------|--------|------|
| 端口 | 8080 | 监听端口，可通过命令行参数指定 |
| 最大连接数 | 4096 | 支持的最大并发连接数 |
| 请求最大长度 | 64KB | 单个请求缓冲区大小 |
| 单IP最大连接 | 50 | 单个客户端IP的最大并发数 |
| 连接超时 | 60秒 | 空闲连接超时时间 |
| 超时滑动窗口 | 5分钟 | 超时计数的时间窗口 |
| 超时封禁阈值 | 10次 | 窗口内超多少次触发封禁 |
| 失败封禁阈值 | 10次/秒 | 每秒失败多少次触发封禁 |
| 封禁时长 | 30分钟 | 封禁持续时间 |

---

## 二、使用说明

### 1. 编译环境

#### 需要的软件包
```bash
# CentOS/RHEL
yum install -y gcc make

# Ubuntu/Debian
apt-get install -y gcc make
```

#### 编译命令
```bash
gcc -o proxy_server proxy_server.c -Wall -O2
```

### 2. 服务启动

#### 基本启动（默认端口 8080）
```bash
./proxy_server
```

#### 指定端口启动
```bash
./proxy_server 18456
```

#### 开启调试模式（显示详细日志）
```bash
./proxy_server 18456 debug
```

#### 后台运行
```bash
nohup ./proxy_server 18456 > /dev/null 2>&1 &
```

### 3. 服务停止

#### 方法一：使用 killall
```bash
killall -9 proxy_server
```

#### 方法二：使用 pkill
```bash
pkill -9 proxy_server
```

#### 方法三：指定 PID
```bash
# 查看 PID
ps aux | grep proxy_server

# 杀掉进程
kill -9 <PID>
```

### 4. 日志查看

```bash
# 查看实时日志
tail -f proxy.log

# 查看最近 50 行
tail -50 proxy.log
```

### 5. Windows 客户端配置

#### 方法一：WinHTTP 代理（全局）
```cmd
netsh winhttp set proxy proxy-server="http=服务器IP:端口" bypass-list="<local>"
```

示例：
```cmd
netsh winhttp set proxy proxy-server="http=192.168.2.140:18456" bypass-list="<local>"
```

#### 方法二：PowerShell 指定代理
```powershell
Invoke-WebRequest -Uri 'https://www.baidu.com' -Proxy 'http://192.168.2.140:18456'
```

#### 取消代理设置
```cmd
netsh winhttp reset proxy
```

---

## 三、运行状态检查

```bash
# 检查端口是否监听
ss -tlnp | grep 18456

# 或
netstat -tlnp | grep 18456

# 查看进程
ps aux | grep proxy_server
```

---

## 四、注意事项

1. **端口权限**：如果端口低于 1024，需要使用 root 权限运行
2. **防火墙**：确保防火墙允许相应端口的入站连接
3. **日志清理**：长期运行需要定期清理日志文件
4. **调试模式**：生产环境建议关闭 debug 模式以减少日志输出
