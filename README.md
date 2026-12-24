# dns-server

高性能 DNS 服务器（Go 实现，单二进制，纯静态编译，适配 OpenWrt/ARM64 等嵌入式平台）。

## 功能特性

- **多协议服务端**：UDP :53 / TCP :53 / DoT :853 / DoH (RFC 8484)
- **三种工作模式**：
  - `forward` 转发模式：多上游按序容错，上游支持 udp / tcp / dot / doh 四种协议
  - `split` 分流模式：使用自己的国内上游和境外上游（不共用转发列表）。两组同时查询，不维护域名列表；国内结果含境内地址则采用国内，否则采用境外返回的境外地址。境外上游若只返回境内地址则丢弃
  - `recursive` 递归模式：内置 13 台根服务器，从根开始迭代解析（含 CNAME 追链、glue 处理、环路保护）
- **SQLite 缓存**：应答缓存 + TTL 递减 + 负缓存（NXDOMAIN/NODATA）+ 过期自动清理
- **查询日志**：记录谁（客户端 IP）、何时（时间戳）、通过什么协议、查了什么（域名/类型）、结果（完整应答记录）、来源（缓存/递归/哪个上游）、耗时；支持保留天数配置与自动清理
- **Cloudflare 强制 ECH**（默认关闭）：域名解析到 Cloudflare CDN 时，应答附带带 `ech` 参数的 HTTPS 记录，供浏览器启用 Encrypted Client Hello
- **Web 管理后台**：
  - 账户密码登录（bcrypt 存储、会话管理、登录失败锁定）
  - 仪表盘：运行统计、协议分布、域名/客户端 Top 10
  - 缓存管理：搜索 / 删除 / 清空
  - 查询历史：多条件筛选、分页、明细展开
  - 系统设置：**实时修改配置**（模式、转发上游、分流的国内/境外上游、缓存 TTL、日志保留天数、监听端口、Web 端口/用户名），修改监听端口自动重启监听器，不中断服务
- **TLS**：可配置证书，或首次启动自动生成自签名证书（SAN 含本机所有 IP）
- **procd 服务**：OpenWrt 开机自启、崩溃自动拉起

## 构建

```bash
# 本机
go build -o dns-server .

# OpenWrt MT7981 (aarch64)
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o dns-server-linux-arm64 .
```

## 使用

```bash
./dns-server -c /etc/dns-server/config.yaml          # 启动
./dns-server -c config.yaml -chpass '新密码'          # 修改 Web 密码
```

配置文件首次运行自动生成（默认用户名 `admin`，密码 `admin`，请立即修改）。

## 部署结构（OpenWrt）

```
/usr/bin/dns-server                 # 二进制
/etc/dns-server/config.yaml         # 配置（Web 修改会写回此文件）
/etc/dns-server/dns.db              # SQLite（缓存 + 查询日志）
/etc/init.d/dnsserver               # procd 服务
```

## 测试工具

```bash
go run ./cmd/dnstest udp 127.0.0.1:53 example.com
go run ./cmd/dnstest dot 127.0.0.1:853 example.com
go run ./cmd/dnstest doh https://127.0.0.1:8444/dns-query example.com
```

## 关键设计

- 每请求一个 goroutine（miekg/dns），上游 DoH 连接池复用
- SQLite WAL 模式 + 单写连接，读并发
- 配置 copy-on-write 原子热替换，写盘临时文件 + rename
- 负缓存：NXDOMAIN 按 SOA minimum TTL，NODATA 固定 30s
- 上游 UDP 截断自动升级 TCP 重试
- 分流模式两组并发。国内上游先返回且地址在境内时立即采用，不必等境外。境内地址库内置（IPv4: 17mon/china_ip_list，IPv6: gaoyifan/china-operator-ip），只用来判断应答 IP，不维护域名列表

## 分流规则

`mode: split` 时忽略 `upstreams`，只使用 `split.cn` 和 `split.overseas`。

| 国内上游 | 境外上游 | 采用 |
| --- | --- | --- |
| 返回了境内地址 | 任意 | 国内 |
| 返回境外地址，或失败 | 返回境外地址 | 境外 |
| 返回境外地址 | 只返回境内地址或失败 | 国内（境外的境内地址丢弃） |
| 失败 | 只返回境内地址 | 境外，来源标记 `cn-ip`，仅作兜底 |
| 都失败 | 都失败 | SERVFAIL |

A / AAAA 以外的类型没有地址可判断，国内有结果就用国内。组内上游仍按顺序容错，传输失败以及 SERVFAIL / REFUSED 才换下一个。

## 许可证

本项目采用 MIT + NO CLAUDE License（MITNC-1.0），见 [LICENSE](LICENSE)。
