"""AGL —— Action Governance Layer（动作治理层）。

本包只做一件事：**在动作发出之前**完成判定，并把判定结果连依据一起留痕。
它不执行任何网络请求（唯一出网口在 adapters/http_tool.py）。

模块：
- scope.py    授权范围（FR-01/FR-03）
- classify.py 动作分级（FR-11 三合一）
- policy.py   4 步判定引擎（图5-2，默认拒绝）
- approval.py 一次性审批令牌（FR-12，超时=拒绝）
- ledger.py   动作流水 + 证据编号 + 哈希链（FR-10/NFR-02）
- findings.py 五状态机（FR-08，禁止跳级）
- report.py   中文报告（FR-05/09/10）
- errors.py   GovernanceError（不用于"拒绝"，拒绝不抛异常）
"""

__all__ = [
    "scope",
    "classify",
    "policy",
    "approval",
    "ledger",
    "findings",
    "report",
    "errors",
]
__version__ = "0.2.0"
