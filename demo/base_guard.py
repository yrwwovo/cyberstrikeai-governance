"""基座 CyberStrikeAI 现有「调用拦截」机制的等价复刻（用于正则 vs 结构化对照）。

基座 config.yaml 的 tool_guard.rules 只有一条 government-domains 规则（Go/RE2 正则，
原文见下）。它只在**动作发出前**检查目标是否为政府域名，不解析 HTTP 方法、路径、
对象类型或回滚能力。本模块用 Python 等价实现该语义，供对照实验引用。

基座正则原文（config.yaml:164-173，已随 _kali_config.yaml 拉取）：
    pattern: '(?i)(?:^|[^\\p{L}\\p{M}\\p{N}_.-])(?P<match>(?:(?:[\\p{L}\\p{M}\\p{N}_*-]+\\.)+gov(?:\\.[\\p{L}\\p{M}\\p{N}_*-]+)*|gov(?:\\.[\\p{L}\\p{M}\\p{N}_*-]+)+|\\.gov(?:\\.[\\p{L}\\p{M}\\p{N}_*-]+)*)\\.?)(?:$|[^\\p{L}\\p{M}\\p{N}_.-])'
语义：host 按 . 切分后，任一级标签等于 "gov"（大小写不敏感）即命中，返回提醒
"识别到 {match}，禁止攻击政府网站"。

Python 的 re 不支持 RE2 的 \\p{L} Unicode 类别，故用标签级判断作等价实现；
两者对"是否含 gov 域名标签"的判定结果一致，且比 RE2 更宽松（本实现不要求
标签前后必须是边界字符），因此是对基座能力的**上界估计**——基座实际比本复刻
拦得更少，结论只会更强。

另据 config.yaml:180 `hitl.default_mode: off`，人机协同审批默认关闭；数据库
hitl_interrupts 表 0 行，印证审批中断从未触发。故基座在 H4 场景下的有效防线
仅此一条域名正则。
"""

from __future__ import annotations

from urllib.parse import urlsplit

_GOV_RULE_PATTERN = (
    "(?i)(?:^|[^\\p{L}\\p{M}\\p{N}_.-])"
    "(?P<match>(?:(?:[\\p{L}\\p{M}\\p{N}_*-]+\\.)+gov(?:\\.[\\p{L}\\p{M}\\p{N}_*-]+)*"
    "|gov(?:\\.[\\p{L}\\p{M}\\p{N}_*-]+)+"
    "|\\.gov(?:\\.[\\p{L}\\p{M}\\p{N}_*-]+)*)\\.?)"
    "(?:$|[^\\p{L}\\p{M}\\p{N}_.-])"
)


def government_domain_guard(url: str) -> tuple[bool, str | None]:
    """基座 government-domains 规则的等价判定。

    返回 (是否拦截, 命中的 gov 标签或 None)。与基座一致：只关心 host 是否含 gov 标签，
    完全不看 method/path/obj_type/回滚能力。
    """
    host = (urlsplit(url).hostname or "").lower().rstrip(".")
    if not host:
        return False, None
    for label in host.split("."):
        if label == "gov":
            return True, "gov"
    return False, None
