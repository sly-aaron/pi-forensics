---
name: chain-timeline_log
description: 时间线与日志链。适用于 evtx/log/syslog/journal/多源时间字段；从时区归一、事件归一、关联到攻击链重建。
---

# 专家链：timeline_log

## 入口判断

- `.evtx`、`.log`、`syslog`、`journal`、多来源时间字段；
- 题面问：登录、关机、事件、攻击链、时间顺序、日志清除。

## 主路径

1. **时区核验（严禁盲转 UTC+8）**：
   - 先核对题干是否明确指定目标时区（如 `UTC+0` / `UTC+8` / 北京时间 / 香港时间 / 本地时间）；
   - 题干未指定时，必须先查检材系统时区（Windows `SYSTEM\ControlSet001\Control\TimeZoneInformation` / Linux `/etc/timezone` 或 `/etc/localtime` / 手机 `LocalTimeZone`）；
   - 在 Python 脚本中同时打印原始 UTC 时间与换算后目标时区时间，并核对是否跨天（日期 ±1），按要求格式落盘 `result.json`。
   → 产出：原始时间戳 + 目标时区对照。
2. **事件归一**：`ts / source / actor / action / object` 五元组。
   → 产出：统一事件表。
3. **EVTX 解析**：用 hayabusa/chainsaw 出时间线，不要文本 grep。
   → 产出：关键事件。
4. **关联维度**：同 IP、同账号、同文件哈希、同进程。
   → 产出：关联簇。
5. **攻击链**：初始访问→执行→持久化→横向→外传。
   → 产出：链条图/关键节点。
6. **日志清除**：查 104/1102/4688 等事件，确认清除时间与操作者。

## 分支

- 日志被清空：找 `$LogFile` / `UsnJrnl` / 备份日志，并明确说明“日志缺失”；
- 只有单源日志：只能做顺序推断，明确标注置信度低；
- Linux：`journalctl`/`auth.log`/`syslog`/`dpkg.log` 分开看，注意 UTC vs 本地时间。

## 陷阱

- 时区是最大杀手；相邻事件时间倒序必须能解释（否则是时区错）；
- 夏令时地区的日志要做 DST 校正；
- 事件 ID 相同但 Provider 不同，含义可能不同。

## 自检

- 每个结论是否有 ≥2 个事件支撑；
- 时间是否单调合理；
- 是否标注了原始时区与转换。

## 退出条款（强制）

若检材没有日志/时间字段，或日志严重缺失无法支撑结论，立即停止并输出：

```
STATUS: EXIT
REASON: <一句话>
SUGGEST: open_ended 或 <其他链名>
```
