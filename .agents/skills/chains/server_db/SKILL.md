---
name: chain-server_db
description: 服务器与数据库链。适用于 /var/lib/mysql、Web 根目录、Docker overlay、站点配置；从服务指纹、配置凭据、库文件直读到业务表与日志。
---

# 专家链：server_db

## 入口判断

- 检材含 `/var/lib/mysql`、`/etc/my.cnf`、`*.sql`、Web 根目录（`www/wwwroot`）、Docker overlay；
- 题面问：站点、数据库、管理员、订单、访问日志、服务器配置。

## 主路径

1. **服务指纹**：端口配置、nginx/apache 站点配置（`server_name/root`）。
   → 产出：站点清单。
2. **配置取凭据**：`/etc/my.cnf`、`wp-config.php`、`config.php`、`.env`。
   → 产出：库连接参数（不要外传明文）。
3. **数据库直读**：`ibdata1/.MYD/.ibd` 或起临时实例（只读副本）。
   → 产出：可查询的库。
4. **表结构**：`sqlite_master`/`information_schema`，找 users/orders/admin 等业务表。
   → 产出：目标表。
5. **日志对齐**：`access.log`/`error.log`/`auth.log` 与数据库时间对齐。
   → 产出：访问时间线。
6. **业务结论**：账号、订单、金额、状态；每条结论回到表+字段。

## 数据恢复顺序（先选对 artifact，再谈恢复）

0. **全盘数据库清单先行（防旧备份诱饵！）**：先读 `inputs/manifest.json["image_indexes"]`（`fs_index.jsonl.gz`）或跑 `tools/db_inventory.py --root <目录>`，**全盘枚举** `.sql`/`.sql.gz`/`.ibd`/`ibdata*`/`mysql-bin*`/`.frm`/`.sqlite`（必查 `/var/lib/docker/overlay2`、`/var/lib/docker/volumes`、`/data`、`/home`、`/backup`、`/opt`、其他分区与隐藏目录），对照 `years_seen`/`latest_year` 确认目标年份！
1. **警惕旧年份诱饵与空包**：发现 20 字节空 `.sql.gz` 或仅有旧年份（如 2023 年仅 3 条记录）的 `.sql` 绝不可直接当业务库定案，立刻追查实际生效的容器数据卷、隐藏备份、独立 `.ibd` 或 `mysql-bin` binlog。
2. **免启动物理直读 `.ibd`/`.frm`（首选，含已删记录恢复！）**：从 `PF_META_DIR/tools_index.json["local_tools"]["mysql_ibd_reader"]` 调 `python mysql_ibd_reader.py export --ibd <t.ibd> [--frm <t.frm>] --out scratch/<t>.sqlite`（自动支持 MySQL 8.0 SDI 与 5.7 `.frm`，`_deleted=1` 为已删记录）。若业务表位于共享表空间 `ibdata1` 或非标结构，复制数据目录起临时只读 `mysqld --innodb-force-recovery=1..6` 或结合 `binlog` 还原。
3. **binlog 行事件解析（还原篡改前后值）**：用 `python mysql_ibd_reader.py binlog --input <binlog.000xxx> --out scratch/binlog.sqlite` 免 `mysqlbinlog` 直接提取 `QUERY` 与 `WRITE/UPDATE/DELETE_ROWS` 前后镜像（`before_json`/`after_json`）。
4. **后台路径/支付对接/账号映射**：核实配置表、Nginx 实际 `location`/`alias`/`root` 与代码路由文件，不可仅凭单条访问日志或注释定案；缺失映射表时先查订单外键或 binlog。

## 分支

- 多站点多库：先用题面线索（受害人 ID/域名）反查目标库，不要全部起起来；
- 量级放大（40/400 个）：先全库文本搜线索关键字，再反查站点配置；
- Docker：先看 overlay2 的 merged 目录与容器配置，再定位 volume。

## 陷阱

- 库名相似（db/db2/backup_db），要核对配置文件里的实际库名；
- 数据目录可能只读挂载，起实例要用副本；
- 站点配置里的 `root` 可能不是实际运行目录，需与进程/日志交叉。

## 自检

- 站点→库→表→记录，每一跳是否有配置或结构证据；
- 金额/统计类是否用 SQL 聚合复算；
- 是否避免了把配置里的“示例库名”当真实库。

## 退出条款（强制）

若检材不是服务器/数据库、或目标库文件损坏且无备份，立即停止并输出：

```
STATUS: EXIT
REASON: <一句话>
SUGGEST: open_ended 或 human
```
