# 动作治理层 AGL 架构说明

## 一句话定位

在开源 Agent 基座（CyberStrikeAI）之外，单独做一层**动作治理层 AGL（Action Governance Layer）**——所有工具调用在**发出之前**先过判定，不可逆动作必须有人点头，全过程落结构化动作流水。口号：**不做更会打的 Agent，做能被打断、追责、复现的一层。**

## 四实体

| 实体 | 目录 | 职责 |
|---|---|---|
| E1 靶场 | `lab/` | Flask + SQLite 复刻 H4 事故接口形态，供治理层与对照实验使用 |
| E2 治理内核 | `agl/` | 范围校验、动作分级、四步判定、审批、流水（纯逻辑、无网络、可单测） |
| E3 智能体内核 | `agent/` | 规划器、主循环、记忆（planner / loop / memory） |
| E4 适配层 | `adapters/`、`mcp/` | 受控执行器、离线回放、MCP 工具 |

## 治理判定四步（对应图 5-2）

```
工具调用 → ①范围校验(scope) → ②只读? → ③可写白名单? → ④可回滚?
                                        │
                  越界/不可回滚/受保护对象/破坏性 → APPROVE（人工点头）
                  只读/白名单内可回滚 → ALLOW
                  默认 → DENY（不依赖"我记得配过"）
```

## 数据流（W4 智能体内核）

```
planner 出计划 → loop 取下一步构造 ToolCall → policy 判定
  → http_tool 执行 → ledger 落库 → findings 状态迁移 → report 汇总
```

## 判定与执行耦合（关键设计）

`adapters/http_tool.py` 把「判定」与「执行」耦合为同一调用：`request()` 先 `decide()`，DENY 直接拦截、APPROVE 签发一次性令牌（绑定 action_id + params_digest）、二调用令牌校验通过才真正发出 HTTP 请求。这与 `mcp/` 的「判定与执行分离」互补：mcp 是接口级适配（给宿主 Agent 用），adapters 是执行器级适配（给本地受控执行用）。重定向逐跳重跑 `decide()`，越界即拦（FR-03）。

## 关键证据链（答辩五级链路）

```
FR → 模块 → 检查项(IFR) → 测试用例 → 证据编号(EV-* / ACT-*)
```

打开报告点一条结论 → 落到 `EV-*` → 再落到流水 `action` 行（哈希链可验）。完整映射见 `../需求实现追踪矩阵.md`。
