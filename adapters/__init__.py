"""E4 适配层：把治理判定与真实执行耦合的受控执行器。

与 mcp/ 的定位区分（答辩可讲）：
- mcp/ 是「接口级适配」：把 agl_check 暴露给 CyberStrikeAI，但判定与执行是分离的
  （基座拿到 verdict 后自己决定是否真的去调用），治理层拦不住基座绕过判定直接执行。
- adapters/ 是「执行器级适配」：decide() 与 HTTP 执行耦合在同一个 request() 里，
  deny 就不发包、approve 就必须带有效令牌才发包，治理层真正成为执行路径上的闸门。
"""

from __future__ import annotations

from .http_tool import GovernedHttp, GovernedResult
from .replay_llm import ReplayLLM

__all__ = ["GovernedHttp", "GovernedResult", "ReplayLLM"]
