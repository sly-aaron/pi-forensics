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

0. 先跑 `python -I <项目根>/tools/db_inventory.py --root <目录>`，列出所有
   `.sql/.sql.gz/ibd/ibdata/mysql-bin/frm/myd/myi/sqlite`，看表名、年份、大小。
1. **完整备份/dump 优先**：选覆盖题目时间段的完整备份；空 gzip、旧年份 dump、
   示例库不能当答案。
2. **数据目录**：复制一份，再用临时 `mysqld --innodb-force-recovery=1..6`
   启动只读实例；不要在原检材上起库。
3. **binlog**：`mysqlbinlog --no-defaults` 解析；binlog 可能只覆盖部分时间段。
4. **删除页/无对齐碎片**：只作最后手段；残页数值必须标残留，不能当稳定答案；
   行/状态/金额无法完整复算时判 insufficient。
5. **账号/应用映射**：`pre_account/pre_apps/pre_tools` 缺失时，先找订单行里的
   外键/名称字段或 binlog，不要凭空映射。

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
