# 比赛平台接口导入 / 抓题 / 提交

日期：2026-11-26

## 1. 范围

适配 `/path/to/evidence` / `endpoints.json` 描述的考试平台：

- 导入接口文档
- 使用 token 抓取试卷题目
- 建立本地任务与平台题号映射
- 将本地答案提交回平台（单题/批量，必须人工确认）
- 不自动 OCR/破解登录验证码
- 不在正式赛启用（组委会手册禁止外部 AI）

## 2. 模块

| 文件 | 作用 |
|---|---|
| `tools/exam_platform.py` | 平台 HTTP client、题型映射、答案格式化、抓题 |
| `ctl/forensics_ctl.py` | `platform-import-doc` / `platform-fetch` / `platform-status` / `platform-submit` / `platform-submit-all` |
| `gui/server.py` | `/api/action` 的 platform_* 动作 |
| `gui/index.html` | 顶部“平台”按钮与导入/抓题/提交面板 |

## 3. 使用流程

1. 平台网页登录（人工验证码），从 `sessionStorage.access_token` 取 token。
2. GUI → 平台 → 填接口文档路径 → “导入接口文档”。
   - 支持 `endpoints.json`；
   - 也支持 `答题平台Agent操作面.md`：扫描所有 ```json 块，只选含 `endpoints` 的“附录A”，不会误取正文第一个带注释的 JSON。
   - 导入不要求任务已初始化。
3. 填 Base URL、token、userId、examinationId、examRecordId。
4. “抓取题目” → 生成 `tasks/<task>/questions/Q*.md`、`important/platform.json`、`P1` 板块。
   - 只抓当前可读题；锁定题失败会记录在 `platform.json.read_errors`；
   - 阶段解锁后再次“抓取题目”会按 subjectId 增量合并，不覆盖已有答案。
5. 用 solve/verify 流程做题。
6. “提交预检” → 只读显示每题答案、submitCount、readLock。
7. “提交当前题” → 人工确认 → 调用 `saveAndNext`。
8. “批量提交（不交卷）” → 人工确认；可选“自动阶段解锁”：
   - 按 `subject-status.readLock` 只提交当前可答题；
   - 无可答题时调用 `stageSubmit`，刷新 readLock 后继续；
   - 默认跳过 `submitCount>=2`，避免把最后一次额度浪费在重复提交上。
9. 交卷只能 CLI 显式 `platform-submit-all --yes --finish`；GUI 不提供交卷按钮。

## 4. 安全边界

- token 只在内存/参数/环境变量中；`platform.json` 不存 token。
- 写操作必须 `--yes` / GUI confirm。
- 不处理保存验证码图片；验证码人工输入。
- 正式赛禁止外部 AI，本模块只用于平台授权的赛前测试/演练。
- 不自动交卷；`platform-submit-all --finish` 也必须显式传参。

## 5. 题型映射

| 平台 type | 本地 | 提交格式 |
|---|---|---|
| 0 | 单选 | `C` |
| 3 | 多选/不定项 | `A,C` |
| 5 | 填空 | JSON 字符串数组，如 `["3"]` |
| 1 | 简答 | 未实现附件上传 |
| 2 | 判断 | 未验证 |

## 6. 离线验证

`scripts/test_platform_flow.py` 启动本地假平台，覆盖：

- Markdown 中带干扰 JSON 的 endpoints 提取；
- 首次抓题 + 自动 init；
- 锁定题读取被拒时只导入可读题，并记录 read_errors；
- 阶段解锁后再次抓题，按 subjectId 增量合并 Q3/Q4，不覆盖 Q1/Q2；
- `--plan` 读取 readLock/submitCount；
- 批量提交遇到锁定题 → `stageSubmit` → 继续；
- 单选/多选/填空的 payload 格式。

运行：

```bash
python -I -X utf8 scripts/test_platform_flow.py
# PLATFORM_FLOW_OK
```

该测试不访问真实平台、不需要 token、不写入检材。

## 7. 已知缺口

- `startVerify` / `start` 未集成到 GUI（避免误触开始考试）。
- 附件上传/简答题未实现。
- 成绩查询/详情未实现。
- 无法自动获取验证码；token 需人工粘贴。
- 平台返回 200 + `body.code=401` 的业务拒绝需要人工判断。
- 真实平台的锁定题 `subjectAnswer` 行为尚未用授权账号验证；当前实现按“可读就抓、不可读记录并稍后合并”处理。
- 批量提交的 `stageSubmit` 边界来自 readLock；若平台还有其它解锁条件，需要按真实返回调整。
