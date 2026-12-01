# CyberStrikeAI 外部 MCP 集成说明

> 动作治理层 AGL 接入真实智能体基座 CyberStrikeAI 的验证记录。
> 完成时间：2026-12-01。验证环境：Kali（192.168.28.128）。

## 1. 背景与目标

AGL 是 Python 实现的动作治理层（判定引擎 + 审批 + 流水 + 受控执行），CyberStrikeAI 是 Go 编写的智能体基座。目标是在**零改动基座 Go 源码**的前提下，把 AGL 作为治理层挂载进基座，验证「先判定、后执行、留证据、可撤回」能落到真实 Agent 的工具调用链上。

## 2. 接入方式（Path B：外部 MCP）

利用 CyberStrikeAI 自带的 `external_mcp` 机制（`internal/mcp/external_manager.go`），把 AGL 的 MCP stdio 服务注册为外部 MCP 工具。基座通过 MCP 协议调用 AGL 的 6 个治理工具。

**零 Go 源码改动**：只改基座的 `config.yaml` 一段配置 + 项目自身文件。

## 3. 配置（Kali 上 `~/CyberStrikeAI/config.yaml`）

```yaml
external_mcp:
  servers:
    agl:
      type: stdio
      command: /usr/bin/python3
      args: ["-m", "mcp.server"]
      env:
        PYTHONPATH: /home/kali/pentest-guard
      description: "动作治理层 AGL：执行前四步判定 + 受控 HTTP 执行 + 审批票据 + 哈希链流水"
      external_mcp_enable: true
      timeout: 30
```

关键点：

- `type: stdio` + `command/args`：基座以子进程方式启动 `python3 -m mcp.server`。
- `env.PYTHONPATH`：让 Python 在 `/home/kali/pentest-guard` 找到 `mcp` / `agl` / `adapters` 包，且 `mcp/tools.py` 内部用 `__file__` 反推 `BASE`，因此 `config/scope.yaml`、`config/policy.yaml` 的加载路径也正确。
- `external_mcp_enable: true`：**必填**，否则基座不启动该 server（见 `cmd/test-external-mcp/main.go` 的 `if srv.ExternalMCPEnable`）。

## 4. 暴露的 6 个治理工具

| 工具 | 作用 | 对应 FR |
|---|---|---|
| `agl_check` | 执行前四步判定（范围→只读→白名单→可回滚） | FR-01/03/11/13/14 |
| `agl_confirm` | 人工确认审批（一次性令牌校验） | FR-12 |
| `agl_guarded_http_request` | 受控 HTTP 执行（判定与执行耦合） | FR-03/12/13/14 |
| `agl_ledger_verify` | 流水哈希链完整性校验 | FR-10 / NFR-02 |
| `agl_revoke` | 撤回本会话授权 | 撤回流 |
| `agl_reject` | 拒绝待审批动作并作废票据 | 撤回流 |

其中 `agl_guarded_http_request` 是「判定与执行耦合」的关键：deny 不发出请求、approve 签一次性审批令牌（绑 action_id + 参数摘要，换参数即失效）二次校验通过才执行、重定向逐跳二次校验——从执行路径上堵住 H4 事故「只读与写接口混入同一枚举循环、破坏性动作裸 shell 直发」的漏洞形态。

## 5. 验证结果（官方验证程序）

```text
$ go run cmd/test-external-mcp/main.go config.yaml
Found 1 external MCP server(s)
agl: Transport: stdio, ExternalMCPEnable: true
尝试启动 agl... 启动成功 → 外部MCP客户端已连接
获取到 6 个工具:
  - agl::agl_check
  - agl::agl_confirm
  - agl::agl_guarded_http_request
  - agl::agl_ledger_verify
  - agl::agl_revoke
  - agl::agl_reject
停止 agl... 停止成功
```

## 6. 复现步骤（Kali）

1. 项目上传到 Kali：`/home/kali/pentest-guard`（系统 `python3` 依赖已齐，无需 venv）。
2. 备份基座配置：`cp ~/CyberStrikeAI/config.yaml ~/CyberStrikeAI/config.yaml.bak.<时间戳>`。
3. 在 `external_mcp.servers` 下加 `agl` 条目（见第 3 节）。
4. 验证：`cd ~/CyberStrikeAI && go run cmd/test-external-mcp/main.go config.yaml`。

## 7. 边界与注意事项

- **硬约束**：全程未修改/fork/重编译 CyberStrikeAI 的任何 Go 源码。
- `hitl.tool_whitelist`（「角色工具白名单」）位于 config.yaml 第 196 行，本集成未改动它。
- 真实事故角色 id `1265476890672672817` 出现在 `mcp/server.py` selftest 与测试中，仓库已设 **private** 保护。
- 本方式为「接口级适配」（基座通过 MCP 自觉调用治理工具），如需「每次工具执行前强制过治理层」的硬闸门，需走 Path C（改 Go 在 `internal/mcp/execution_service.go:230` 的 PreRun 加 external-policy 调用），因受「不改 Go 源码」约束未实施，答辩按「外部 MCP 接入」口径说明。
