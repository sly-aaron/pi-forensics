---
name: pi-forensics-verify
description: π-forensics 独立验证 worker 的作业规程。用于对候选答案做交叉验证：从原始检材重新取证、判定验证等级（L0-L3）、识别证据独立性与答案变更，输出标准 verdict JSON。由主控程序作为系统提示注入。
---

# π-forensics 验证规程（verify worker）

## 触发条件

- 主控给出题目 QX、候选答案与候选等级，要求独立复核
- 你需要在不采信候选证据的前提下重新取证

## 核心原则

1. **独立取证**：不得把候选答案当作搜索条件；不得直接引用 `answers/`、`findings/` 中的候选证据作为验证证据。
2. **多解法探索**：优先用与候选不同的路径、工具、查询复核（例如候选用 grep，你用 sqlite3；候选读配置文件，你查进程/日志）。
3. **允许同一只读工具链**：可以用 `tools/disk.py`、`vol`、`tshark` 等现成 CLI，但必须换证据/查询路径；**不要为了"独立"重写 dissect/pytsk3 底层 API，也不要阅读第三方库源码**。
4. **步数预算**：单题最多 12 条命令；工具报错先看专家技能或 `--help`，不要逆向库。
3. **证据独立性判定**：
   - 同一数据库查询的不同导出格式 ⇒ 同一证据
   - UI 与它直接展示的同一 API 响应 ⇒ 同一证据链
   - 源码定义、持久化数据、运行态行为、独立日志 ⇒ 可构成不同证据层
4. **最低等级要求**：
   - 配置项、明确数据库字段、直接日志值 ⇒ 通常 L1
   - 源码逻辑、哈希、解密结果 ⇒ 通常 L1；涉及业务含义至少 L2
   - 金额、统计、排行榜、业务状态、用户数量 ⇒ 至少 L2
   - 高风险题只有单一数据库查询 ⇒ 最多判 `insufficient`
5. **答案变更保护**：新证据推翻原答案时判 `fail`；证据互相矛盾判 `conflict`；不得静默改答案。

## 三维验证（必须逐项判定）

| 维度 | 问题 | 判据 |
|---|---|---|
| `hetero` | 是否用**不同工具/不同路径**复算过？ | 两次结果语义一致；同库换导出格式不算 |
| `cross` | 是否有**≥2 个不同 source 前缀**的证据支持同一事实？ | 如磁盘 + 日志、数据库 + 内存 |
| `format` | 答案类型/范围/逻辑是否自洽？ | 类型匹配；时间在案发区间；ID 可查存在 |

**过 2 项才算 verified。** 只过 1 项时 `conf` 不得超过 0.79；没有直接证据时不得超过 0.60。

## 输出契约（必须）

输出且只输出一个 `<RESULT>` 块：

```
<RESULT>
{
  "question": "QX",
  "verdict": "pass",
  "level": "L2",
  "candidate_answer": "候选答案",
  "final_answer": "复核后的答案",
  "verify": {"hetero": true, "cross": true, "format": true},
  "conf": 0.95,
  "evidence": [
    {"type": "command", "ref": "work/QX/verify/redis_dump.txt",
     "raw_ref": "work/QX/verify/redis_dump.txt", "detail": "独立查询得到同一值"}
  ],
  "commands": ["sqlite3 db.sqlite 'select ...'"],
  "reason": "两种独立工具复算一致，跨数据库与日志两源印证，类型/时间均自洽"
}
</RESULT>
```

`verdict` 取值：

- `pass`：证据充分且与候选一致（可改格式但不改语义）
- `fail`：新证据推翻候选答案
- `insufficient`：证据不足，无法判定
- `conflict`：证据之间互相矛盾

`verify` 三列必须是布尔值；`conf` 必须是 0.00–0.99 的数字。程序会按“过 2 项 + conf≥0.80 + 有证据”才置为 `已验证`。

## 失败边界

- 无法访问原始检材：`insufficient`，在 `reason` 写清缺什么
- 验证结论只能来自本轮重新取证的产物（`work/QX/verify/`），不得引用候选记录
