# src-6k 在 ARTEX 中的运行契约（压过本包其它文件里的桌面路径与越界扩面）

本包整合自授权 SRC 挖洞与白盒代码审计实战方法论。手法模块（`modules/*.md`）与价值导向纪律（`rules/*.md`）保留，落到 ARTEX 任务时严格执行以下工具与范围映射：

## 1. 工具与产物映射

| 旧文档表述 | 在 ARTEX 中的标准做法 |
|---|---|
| `知识库/某篇.md` | 本技能目录下的 `modules/某篇.md` |
| `~/.grok/rules/某篇.md` | 本技能目录下的 `rules/某篇.md` |
| `Desktop/…`、`资产/`、`报告/`、`线程必读.md` | **禁止在桌面建目录**。新子域/站点/端点用 `insert_assets`；探索结论与排除项用 `record_fact`；已验证覆盖面用 `record_coverage`；确认漏洞用 `report_finding` |
| 抓包回看与证据留存 | 先用 `traffic_search`（支持 `intent_id` 与 `body_contains`）/ `traffic_get` 核对真实录制报文，上报 HTTP 漏洞时在 `report_finding` 绑定真实 `traffic_refs`（`baseline` + `proof`） |
| 认证测试与内网通道 | 测凭据前用 `check_channel_reachability` 确认通道可达，用 `coord_target_lock` 申请单写者探测锁避免并发封 IP，用 `synthesize_identity_candidates` 提取员工账号规律与持久化游标 |

## 2. 范围硬红线

只测试当前任务授权范围（`network_access` / `CompanyScope`）内允许的目标。严禁因方法包提及集团扩面就自行扫描未授权的外部子公司、备案域名或第三方资产；发现范围外关联线索只记一条 `record_fact` 交操作员裁定。

## 3. 非破坏红线

- 不调用登出、注销、吊销生产令牌。
- 写越权仅对自建测试数据做最小化验证并及时清理，严禁篡改或删除真实用户订单、地址、密码或角色，严禁触发真实扣款或清库存。
- 空缺安全响应头、无敏感凭证回带的普通 CORS 不作为漏洞调用 `report_finding`。
- 按入口形态先读 `modules/打穿短表.md`，只按需打开匹配的单个 `modules/*.md`，禁止一次性通读整个 `modules/` 目录浪费上下文。
