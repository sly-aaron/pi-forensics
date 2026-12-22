---
name: chain-net_traffic
description: 流量分析链。适用于 pcap/pcapng/cap、USBpcap、NetFlow；从协议层次、会话、文件导出、私密协议到回连与 DNS 对齐。
---

# 专家链：net_traffic

## 入口判断

- 文件为 `.pcap/.pcapng/.cap`，或含 tshark/tcpdump 输出文本；
- 题面问：协议、会话、下载文件、C2/回连、外联 IP/域名、USB 流量。

## 主路径

0. **镜像内嵌流量包先定位（磁盘镜像必做）**：若授权检材是 Linux/Windows/手机磁盘镜像（如树莓派 `IMG-LINUX-02`）而非裸 `.pcap`，先在挂载根目录检索全部 `*.pcap` / `*.pcapng` / `*.cap`（重点 `/home/*/Desktop`、`/root`、`/tmp`、`/var`、下载目录及 `bash_history`）；定位后一次性提取 HTTP POST/DNS/DHCP/会话汇总落盘到共享 `scratch/`，供同板块后续题目复用。
1. **协议层次统计**：`tshark -z io,phs`，记录协议分布与异常协议。
   → 产出：协议分布、异常协议。
2. **会话重组**：`tshark -z conv,tcp`，找 Top 会话、非标端口、长连接。
   → 产出：Top 会话、非标端口。
3. **文件对象导出**：HTTP/SMB/FTP 导出对象，逐个 `file`/`binwalk`/哈希。
   → 产出：导出文件 + 哈希 + 真实类型。
4. **私密协议定位**：固定包长、固定周期、非标端口、明文特征串。
   → 产出：疑似 C2 通道。
5. **回连对齐**：提取回连域名/IP，与 DNS 查询记录、时间线对齐。
   → 产出：域名→IP→时间。
6. **USB 流量**：USBpcap 转 HID 解析，重建键盘/存储行为。

## 分支

- 只有 NetFlow 无载荷：只能做时序与体量分析，明确声明能力边界。
- 流量里有压缩包/图片/文档：先导出，再同会话调用 `{"action":"load_expert","name":"file_stego"}` 二次分析，防“流量套娃”。
- 加密流量：先看 SNI/证书/JA3/握手，不要盲猜内容。

## 陷阱

- **工具调用方式**：`tshark`/`tcpdump` 属于本机外部 CLI，**严禁直接作为 `"tool":"tshark"` 调用**；必须用 `run_python` 读取 `PF_META_DIR/tools_index.json` 获取路径后通过 `run_command`/`run_python` 或 `run_adapter("tshark", ...)` 执行；
- 流量里“什么都有”：木马、压缩包、图片、隐写都可能在 HTTP body；
- 所有导出文件必须再过 `file`/`binwalk`，不要假设扩展名正确；
- 时间戳基准可能是抓包机本地时间，注意时区。

## 自检

- 回连结论是否有“周期证据 + 载荷证据”两条；
- 外联 IP/域名是否有 DNS 或会话佐证；
- 导出文件哈希是否落盘。

## 退出条款（强制）

若文件不是流量包、或题面问的是磁盘/内存/手机证据，立即停止并输出：

```
STATUS: EXIT
REASON: <一句话>
SUGGEST: open_ended 或 <其他链名>
```
