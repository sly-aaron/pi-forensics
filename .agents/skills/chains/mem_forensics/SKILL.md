---
name: chain-mem_forensics
description: 内存取证链。适用于 .raw/.mem/.dmp/.vmem 或数 GB 无扩展名镜像；从系统信息、进程树、网络、注入、命令历史到凭据。
---

# 专家链：mem_forensics

## 入口判断

- 存在 `.raw/.mem/.dmp/.vmem`，或检材盘里有数 GB 的无扩展名镜像；
- 题面问：主机名/系统版本、进程、恶意程序、网络连接、登录用户、凭据。

若没有内存镜像，或题目问的是磁盘文件，立即走退出条款。

## 主路径

0. **大内存镜像共享缓存 Fast-Path（必走）**：超过 512MB 的 `.dmp/.raw/.vmem` 无需经 `files` 暂存（直接传 `files=[]`，在 `run_python` 中读取 `inputs/manifest.json["readonly_files"]` 里的只读 `original_path`）。先查 `scratch/shared_facts.json` 与 `scratch/vol/` 是否已有同板块缓存；若无，通过 `PF_META_DIR/tools_index.json` 读取 `volatility3` 路径，在单次脚本内依次输出 `windows.info`、`windows.pslist`、`windows.cmdline`、`windows.netscan` 落盘到 `scratch/vol/{info,pslist,cmdline,netscan}.txt`，并把路径与关键进程/系统信息写入 `scratch/shared_facts.json`，供同板块全部内存题直接复用（严禁每题重复全盘扫描数 GB `.dmp`）；检索特定魔数/密钥标记（如勒索脚本标记）时用 Python 64MB 分块流式扫描，禁止一次性 `read()` 整份镜像。
1. **确认 profile**：`windows.info` / `banners`，记录 OS 版本、kernel、架构。
   → 产出：OS 版本、kernel 版本。
2. **进程三表交叉**：`pslist` + `pstree` + `psscan`，找“用户目录下的系统同名进程”、孤儿进程、已退出但残留的进程。
   → 产出：可疑进程列表（名/PID/PPID/路径/创建时间）。
3. **网络**：`netscan` 取五元组，按“固定周期心跳/非标端口/外联 IP”筛 C2。
   → 产出：外联 IP:port、心跳间隔。
4. **注入**：`malfind` 找 RWX 内存区与注入模块，记录模块哈希。
   → 产出：注入模块哈希/路径。
5. **操作痕迹**：`cmdline` / `consolehost_history` / `clipboard`。
   → 产出：命令行历史、剪贴板内容。
6. **凭据**：题目要账号口令时，`hashdump` / `lsass dump`。
   → 产出：用户名 + NTLM 前缀（不要明文传播）。

## 分支

- 镜像分段（多个 `.vmem`）：先合并，或用 MemProcFS 直读目录。
- `volatility3` 报 `unsupported`：降级 MemProcFS 或 Volatility2。
- 大镜像扫描慢：先 info/pslist，再按需 netscan/filescan；输出落盘后 grep。

## 陷阱

- 内存镜像的“系统时间”通常是采集时刻，不是案发时刻；
- `psscan` 会列出已终止进程，不要把“已退出”当“正在运行”；
- 进程路径里的 `\Users\...` 与系统目录同名，是最常见的伪装点。

## 自检

- 每个可疑结论至少有 `pslist`/`netscan`/`malfind` 两处独立支持；
- 进程树异常是否单独出证；
- 凭据结论是否注明来源插件与偏移/哈希。

## 退出条款（强制）

若镜像不是内存镜像、`windows.info` 无法识别、或题目问的是磁盘/手机证据，立即停止并输出：

```
STATUS: EXIT
REASON: <一句话>
SUGGEST: open_ended 或 <其他链名>
```
