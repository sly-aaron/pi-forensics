---
name: expert-network
description: 网络流量分析。适用于 pcap/pcapng：协议统计、HTTP/DNS/TLS、会话、提取文件、追踪流。基于 Wireshark/tshark。
---

# 专家：网络流量

## 触发条件

- 检材是 `.pcap`、`.pcapng`、`.cap`
- 题目问：HTTP 请求、DNS、IP 通信、木马回连、传输文件

## 工具

- `D:\Programs\Wireshark\tshark.exe`（CLI）
- `D:\Programs\Wireshark\dumpcap.exe`（抓包，需授权）
- `D:\Programs\Nmap\nmap.EXE`（扫描，需授权，不要在比赛中乱扫）
- MCP：`mcp__pf-tools__tshark_query`

## 常用命令

```bash
TS="D:\Programs\Wireshark\tshark.exe"
PCAP=<file.pcap>

# 概况/协议分层
"$TS" -r "$PCAP" -q -z io,phs
"$TS" -r "$PCAP" -q -z conv,tcp

# HTTP 请求（字段输出，省上下文）
"$TS" -r "$PCAP" -Y "http.request" -T fields -e frame.number -e ip.src -e http.host -e http.request.uri | head -50

# DNS 查询
"$TS" -r "$PCAP" -Y "dns.flags.response==0" -T fields -e ip.src -e dns.qry.name | sort -u | head -50

# 提取 HTTP 对象到 work（注意输出目录）
"$TS" -r "$PCAP" --export-objects http,work/<QX>/http_objects -q

# 追踪某条流
"$TS" -r "$PCAP" -z follow,tcp,ascii,0 -q
```

## 判断要点

- 先 `io,phs` 看协议构成，再针对性过滤
- 回连地址：看 `tcp.flags.syn==1 && tcp.flags.ack==0` 的外网目的
- 文件传输：HTTP export-objects / SMB / FTP
- 大 pcap：先 `-c 10000` 限包或按时间过滤 `-Y "frame.time >= ..."`

## 证据纪律

输出落盘；字段模式比全文模式省上下文；结论引用帧号/流号。

## 缺失

Zeek/Suricata。tshark 足够本机使用。
