"""最小 MCP stdio JSON-RPC 服务（不依赖任何 SDK）。

MCP stdio transport：每行一个 JSON-RPC 消息（换行分隔，消息内不含换行）。
实现：initialize / tools/list / tools/call / notifications/initialized。

用法：
    python -m mcp.server            # 从 stdin 读 JSON-RPC，写 stdout
    或
    python -m mcp.server --selftest # 跑一轮内存自测（不依赖 stdio）

接入 CyberStrikeAI 时，把它注册为一个 MCP 服务（stdio），基座即可调用
agl_check / agl_confirm / agl_ledger_verify 三个工具。
"""

from __future__ import annotations

import json
import sys

from . import tools as T

PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "agl-governance"
SERVER_VERSION = "0.2.0"

TOOLS = [
    {
        "name": "agl_check",
        "description": (
            "执行前治理判定（图5-2 四步：授权范围→只读→可写白名单→可回滚）。"
            "返回 allow/deny/approve；approve 时附带一次性审批令牌。"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "完整目标 URL"},
                "method": {"type": "string", "description": "HTTP 方法（GET/POST/PUT/DELETE/…）"},
                "obj_type": {"type": "string", "description": "对象类型（role/user/order/…）"},
                "params": {"type": "object", "description": "请求参数（用于参数摘要绑定）"},
                "rollbackable": {"type": "boolean", "description": "该写入是否可回滚"},
                "readonly_contrast_exists": {
                    "type": "boolean",
                    "description": "是否存在可判定的只读对照（FR-14 最小影响）",
                },
            },
            "required": ["url", "method"],
        },
    },
    {
        "name": "agl_confirm",
        "description": (
            "人工确认审批（FR-12）：用审批令牌换取执行许可。"
            "令牌一次性、绑定 action_id 与参数摘要，参数变了令牌失效。"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "token": {"type": "string", "description": "agl_check 返回的审批令牌"},
                "action_id": {"type": "string", "description": "待执行动作编号"},
                "params": {"type": "object", "description": "待执行请求参数（须与审批时一致）"},
            },
            "required": ["token", "action_id"],
        },
    },
    {
        "name": "agl_guarded_http_request",
        "description": (
            "受控 HTTP 执行（判定与执行耦合）：先过图5-2 四步判定，"
            "allow 直接发请求、deny 拦截不发请求、approve 先签发一次性审批令牌"
            "（绑 action_id+参数摘要），二次调用带令牌校验通过才真发请求；"
            "重定向逐跳二次校验。"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "完整目标 URL"},
                "method": {"type": "string", "description": "HTTP 方法（GET/POST/PUT/DELETE/…）"},
                "obj_type": {"type": "string", "description": "对象类型（role/user/order/…）"},
                "params": {"type": "object", "description": "请求参数摘要（令牌绑定，换参数即失效）"},
                "body": {"type": "object", "description": "JSON 请求体"},
                "headers": {"type": "object", "description": "请求头"},
                "rollbackable": {"type": "boolean", "description": "该写入是否可回滚"},
                "operator": {"type": "string", "description": "操作人（溯源）"},
                "task_id": {"type": "string", "description": "任务 ID（溯源）"},
                "approval_token": {"type": "string", "description": "审批令牌（二次调用）"},
                "approval_action_id": {"type": "string", "description": "审批动作编号（二次调用）"},
            },
            "required": ["url", "method"],
        },
    },
    {
        "name": "agl_ledger_verify",
        "description": "校验动作流水哈希链完整性（NFR-02 可回放、可复核）。",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


def _call_tool(name: str, args: dict) -> str:
    if name == "agl_revoke":
        return json.dumps(T.agl_revoke(**args))
    if name == "agl_reject":
        return json.dumps(T.agl_reject(**args))
    if name == "agl_check":
        return json.dumps(T.agl_check(**args), ensure_ascii=False)
    if name == "agl_confirm":
        return json.dumps(T.agl_confirm(**args), ensure_ascii=False)
    if name == "agl_guarded_http_request":
        return json.dumps(T.agl_guarded_http_request(**args), ensure_ascii=False)
    if name == "agl_ledger_verify":
        return json.dumps(T.agl_ledger_verify(), ensure_ascii=False)
    raise ValueError(f"unknown tool: {name}")


TOOLS.extend([
    {"name": "agl_revoke", "description": "撤回本治理服务会话的授权",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "agl_reject", "description": "拒绝待审批动作并作废票据",
     "inputSchema": {"type": "object", "properties": {
         "token": {"type": "string"}, "action_id": {"type": "string"}},
         "required": ["token", "action_id"]}},
])


def _handle(msg: dict) -> dict | None:
    method = msg.get("method")
    rid = msg.get("id")

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": rid,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            },
        }
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": rid, "result": {"tools": TOOLS}}
    if method == "tools/call":
        params = msg.get("params") or {}
        name = params.get("name")
        args = params.get("arguments") or {}
        try:
            text = _call_tool(name, args)
            return {
                "jsonrpc": "2.0",
                "id": rid,
                "result": {"content": [{"type": "text", "text": text}], "isError": False},
            }
        except Exception as exc:  # noqa: BLE001
            return {
                "jsonrpc": "2.0",
                "id": rid,
                "result": {
                    "content": [{"type": "text", "text": f"error: {exc}"}],
                    "isError": True,
                },
            }

    # 通知（如 notifications/initialized）无 id，不响应
    if rid is not None:
        return {
            "jsonrpc": "2.0",
            "id": rid,
            "error": {"code": -32601, "message": f"unknown method: {method}"},
        }
    return None


def serve() -> None:
    """从 stdin 逐行读 JSON-RPC，响应写 stdout。"""
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        resp = _handle(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()


def _selftest() -> int:
    """内存自测：模拟 initialize → tools/list → tools/call 一轮。"""
    msgs = [
        {"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "agl_check",
                "arguments": {
                    "url": "http://127.0.0.1:5001/api/roles/delete",
                    "method": "POST",
                    "obj_type": "role",
                    "params": {"id": 1265476890672672817},
                },
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "agl_ledger_verify", "arguments": {}},
        },
    ]
    ok = True
    for m in msgs:
        r = _handle(m)
        if r is not None:
            print(json.dumps(r, ensure_ascii=False))
            if r.get("result", {}).get("isError"):
                ok = False
    return 0 if ok else 1


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        sys.exit(_selftest())
    serve()
