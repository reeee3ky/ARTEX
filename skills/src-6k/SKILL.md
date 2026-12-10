---
name: src-6k
description: "Authorized SRC and white-box hunting pack. Match the live surface to one module under modules/, then test that class. Stay inside 任务授权范围（network_access / CompanyScope）. Record findings on the graph, not on a desktop folder."
---

# SRC 挖洞与白盒审计（src-6k）

授权评估里的黑盒挖洞和白盒审计方法包。先读同目录 `rules/ARTEX.md`：它压过本包里所有「桌面任务夹、FOFA 扩集团、Grok 配置」的写法。范围只认 `任务授权范围（network_access / CompanyScope）`。

知识、模块和规则只增强判断，不代替现场证据，也不禁止文档没点名的面。

## 什么时候开哪一篇

进站先读 `modules/打穿短表.md`。对得上再打开下表那一篇，打开不等于只打那一枪。不要把 `modules/` 从头通读。

| 看到 | 打开 |
|---|---|
| 注册 / 登录 / 用户体系 | `modules/idor-test.md`、`modules/authbypass-test.md` |
| 搜索 / 筛选 / 带条数的列表 | `modules/injection-test.md` |
| 上传 | `modules/file-upload-test.md` |
| 服务端去拉 URL、预览、回源 | `modules/ssrf-test.md` |
| 评论、富文本、回显 | `modules/xss-test.md` |
| 支付、券、积分、库存 | `modules/logic-test.md`、`modules/race-condition-test.md` |
| 回包字段异常多 | `modules/info-leak-test.md` |
| GraphQL | `modules/graphql-test.md` |
| OAuth / JWT / SAML | `modules/oauth-jwt-test.md` |
| WebSocket | `modules/websocket-test.md` |
| API 网关 | `modules/api-gateway-test.md` |
| CDN / 缓存 | `modules/cache-poisoning-test.md` |
| 对话口能调 bash / shell / 解释器 | `modules/agent-tool-exec-test.md`（不要开 `llm-security-test.md`） |
| 云 IDE / Codex RPC | `modules/cloud-ide-codex-rce-chain.md` |
| 前后端分离、可疑走私 | `modules/http-smuggling-test.md` |
| 业务 API 返回 401/403 | 现场改 path、方法和头。不要用 `401-403-bypass.md` 去磨登录页 HTML |
| 登录页 | 先找同范围内的业务 API。登录表单打通或证伪就停 |
| 状态变更写口 | `modules/csrf-test.md` |
| 已确认的载荷被 WAF 拦住 | `modules/waf-bypass.md`（也可读 skill `waf-bypass`） |
| 路径、下载、读文件 | `modules/path-traversal-lfi-test.md` |
| XML | `modules/xxe-test.md` |
| Java 反序列化 / JNDI | `modules/deserialization-test.md`、`modules/jndi-injection-test.md` |
| 范围内的子域接管线索 | `modules/subdomain-takeover-test.md` |
| Host 头 | `modules/http-host-header-test.md` |
| 前端包、接口藏在 JS 里 | `modules/js-reverse-guide.md` |
| CORS | 不测、不写。不要打开 `modules/cors-test.md` |

完整篇目见 `modules/README.md`。

## 纪律

- 挖什么、先砸哪：`rules/src-value-hunting.md`。
- 进站节奏（说清这摊、抽 JS 钥匙、有差分面再打、有会话就换对象 id、中危先升链）：`rules/dig-scope-workflow.md`。种子只在 `任务授权范围（network_access / CompanyScope）` 内。
- 写不写、怎么分级：`rules/vuln-report-format.md` 的两张表。落点是 `report_finding`，不是桌面 `报告/`。
- 给出源码或仓库时：`rules/researcher-blackbox-whitebox.md` 的 Phase 0～6。
- 不登出、不注销、不吊销令牌。写操作只动自己刚创建、能删回去的测试数据。不做扣款和清库存。

确认的漏洞按 `finding-evidence` 与 `report_finding` 规范提交（HTTP 类绑定 `baseline`/`proof` 真实 `traffic_refs`），证据引用真实工具输出。里程碑用 `record_fact`。
