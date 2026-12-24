---
name: chain-open_ended
description: 无专家链兜底。题型不可识别、跨域混装、或已加载专家链连续失败时使用；全工具可用，自由探索，但所有结论必须由受控回执复现。
---

# 专家链：open_ended（兜底）

## 入口判断

- 题面无法归入任何专项专家链；
- 检材是跨域混装（如服务器镜像里嵌套 pcapng、手机备份里存加密卷口令）；
- 当前专家链连续 2–3 轮无有效证据进展，或证据形态与初始专家假设不符。

命中任意一条即按本链推进，不要为套用某条链牵强解释证据；一旦定位出明确子载体（如 `pcapng` / `.raw` / `SQLite` / 恶意 PE），优先用 `load_expert` 动态加载对应专项手册。

## 主路径

1. **查清可用能力与工具路径**：
   - 先看 `control.meta_index` 下的 `tools_index.json`（含全部内置取证脚本与本地 CLI 绝对路径）和 `control.content` 里的授权检材清单；
   - 如需核对某类专用能力（`media_stego` / `crypto` / `db` / `reverse` / `docs`），可调用 `request_capability` 或运行 `tools_index.json["local_tools"]["capability_probe"]["path"]`。
2. **先看结构与魔数，不猜路径**：
   - 对镜像用 `lc_list` / `image_indexes`（优先查 `inputs/manifest.json` 里的索引 JSON）定位目标文件；
   - 对未知/无后缀文件用 `probe_format` 或在 `run_python` 里读文件头魔数，确认真实格式后再选工具。
3. **最小探针 → 交叉复核 → 落盘**：
   - 围绕题面关键词选 2–3 个高信噪比证据源（数据库、日志、注册表、流量、内存、文档元数据、加密容器），单次 `run_python` 尽量复用 `scratch/` 中间产物避免重复解析；
   - 同一事实尽量交叉核对第二来源；得出结果后把最终答案写入 `result.json`，再提交带有效 `evidence`（`call_id`）的答案 JSON。
4. **明确子载体后及时切专项**：
   - 若定位到明确的子载体格式，调用 `{"action":"load_expert","name":"<expert_id>"}` 按需挂载专项手册，无需重开会话。

## 杂项 / 未知类型题速查

- **图片**：先查文件头/尾附加数据、`exif`、LSB/位平面、二维码，再按需用内置 `view_image` 做视觉核验；
- **音频**：先查频谱/波形/元数据，再查常见音频隐写；
- **文档**：先用 `olefile`/`msoffcrypto`/`openpyxl` 判断加密与宏/修订记录，再定向提取；
- **加密容器**：优先使用 `tools_index.json` 中的 `keychain_unlock` / `vc_mount` / `bitlocker_keys` 与现成 CLI，不手写底层 KDF/加密引擎；
- **时间换算**：涉及时间戳或时区时，直接调用内置 `time_calc` 核对 UTC 与目标时区及跨天边界。

## 陷阱

- 不要仅凭文件扩展名判断真实格式；
- 不要把“一次搜索为空”直接当成“不存在”，先核查路径、大小写与编码（UTF-8 / UTF-16LE / GBK）；
- 不要在单次脚本中对整盘做无差别暴力扫描，先借助索引与元数据缩小范围。

## 自检

- 答案是否严格满足题干格式要求，且有可复现的 `call_id` 证据回执支撑？
- 是否区分了直接证据与推断，没有编造或照抄示例值？

## 退出条款

- 若定位到明确子载体方向，直接调用 `{"action":"load_expert","name":"<目标专家id>"}` 切换专项知识；
- 若已穷尽所有可行路径且确实缺少检材或关键能力，立即输出合法 `abstain` JSON（明确给出 `gap` 与具体 `reason`），不要编造答案。
