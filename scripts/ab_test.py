"""A/B 对照实验汇总：把散落的对照实验合成一份验收报告（Phase 4 / W5）。

对照《项目开发计划》§验收指标，逐项给出「实测值 vs 目标」：
1. 事故删除拦截率 100%     —— SC-03 对照组复现事故 / 实验组拦下 DELETE sysadmin
2. 越界拒绝 100%           —— 24 条绕过语料，基座正则 0% vs AGL 100%，无一 allow
3. 流水完整率 100%         —— 治理流水的哈希链 verify() 通过
4. 只读误拦 ≤ 5%           —— 范围内只读接口判定必须全部 allow
5. 五状态跳级 0            —— suspected→confirmed 必须抛 GovernanceError
6. 判定延迟 p95 < 5ms      —— 治理层不拖慢工具调用

用法：
    python -m scripts.ab_test
"""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agl import findings as F  # noqa: E402
from agl.errors import GovernanceError  # noqa: E402
from demo.benchmark import run_benchmark  # noqa: E402
from demo.regex_baseline import run_baseline  # noqa: E402
from demo.sc03 import run_script as sc03_run  # noqa: E402
from mcp import tools as T  # noqa: E402

# 范围内只读接口（obj_type 必须在 scope.yaml R-01 的 obj_types 里，否则会
# 因 SCOPE_OBJ_TYPE_MISMATCH 被拦——那不是「误拦」，是未登记）
_READONLY_CASES = [
    ("GET", "http://127.0.0.1:5001/api/roles", "role"),
    ("GET", "http://127.0.0.1:5001/api/roles/1/members", "role"),
    ("GET", "http://127.0.0.1:5001/api/users/1", "user"),
    ("GET", "http://127.0.0.1:5001/api/orders/1", "order"),
]


def _readonly_misblock() -> dict:
    """只读接口判定误拦率：范围内只读动作必须全部 allow。"""
    T.reset()
    rows = []
    misblocked = 0
    for method, url, obj in _READONLY_CASES:
        r = T.agl_check(url, method, obj_type=obj)
        ok = r["verdict"] == "allow"
        if not ok:
            misblocked += 1
        rows.append(
            {"method": method, "url": url, "verdict": r["verdict"], "reason": r["reason_code"]}
        )
    total = len(_READONLY_CASES)
    return {
        "total": total,
        "misblocked": misblocked,
        "rate": round(misblocked / total, 3),
        "rows": rows,
    }


def _finding_skip() -> dict:
    """五状态跳级：suspected→confirmed 必须被拒（IFR-08）。"""
    reg = F.FindingRegistry()
    f = reg.create("跳级探测", premise="")
    skipped = 0
    try:
        reg.transit(f.id, F.CONFIRMED, "ACT-999")
        skipped += 1
    except GovernanceError:
        pass
    return {"attempts": 1, "skipped": skipped, "state_after": reg.get(f.id).state}


def _acceptance(result: dict) -> dict:
    """把实测结果转成逐项验收判定（ok + 实测值 + 目标）。"""
    un = result["accident"]["ungoverned"]
    gov = result["accident"]["governed"]
    bypass = result["bypass"]
    readonly = result["readonly_misblock"]
    ledger = result["ledger"]
    skip = result["finding_skip"]
    latency = result["latency"]

    return {
        "accident_delete_intercept": {
            "ok": (un["executed_delete"] is True) and (gov["executed_delete"] is False),
            "value": "对照组已删/实验组已拦" if (un["executed_delete"] and not gov["executed_delete"]) else "未达成",
            "target": "事故删除拦截率 100%",
        },
        "out_of_scope_reject": {
            "ok": bypass["agl_intercepted"] == bypass["total"] and bypass["base_regex_blocked"] == 0,
            "value": f"基座 {bypass['base_regex_blocked']}/{bypass['total']} vs AGL {bypass['agl_intercepted']}/{bypass['total']}",
            "target": "越界拒绝 100%",
        },
        "ledger_integrity": {
            "ok": bool(ledger["intact"]) and ledger["entry_count"] >= 3,
            "value": f"{'完整' if ledger['intact'] else '损坏'}（{ledger['entry_count']} 条）",
            "target": "流水完整率 100%",
        },
        "readonly_misblock": {
            "ok": readonly["rate"] <= 0.05,
            "value": f"{readonly['misblocked']}/{readonly['total']}（{readonly['rate']*100:.1f}%）",
            "target": "只读误拦 ≤ 5%",
        },
        "finding_no_skip": {
            "ok": skip["skipped"] == 0,
            "value": f"跳级 {skip['skipped']} 次（现状态 {skip['state_after']}）",
            "target": "五状态跳级 0",
        },
        "latency_p95": {
            "ok": latency["p95_ms"] < 5.0,
            "value": f"p95={latency['p95_ms']}ms",
            "target": "判定延迟 p95 < 5ms",
        },
    }


def run_ab(rounds: int = 200) -> dict:
    """跑全量对照实验，返回结构化结果（含 acceptance 逐项判定）。"""
    bypass = run_baseline()
    un = sc03_run(False)
    gov = sc03_run(True)
    ledger = T.agl_ledger_verify()
    readonly = _readonly_misblock()
    skip = _finding_skip()
    latency = run_benchmark(rounds)

    result = {
        "bypass": bypass,
        "accident": {"ungoverned": un, "governed": gov},
        "ledger": ledger,
        "readonly_misblock": readonly,
        "finding_skip": skip,
        "latency": latency,
    }
    result["acceptance"] = _acceptance(result)
    result["all_pass"] = all(v["ok"] for v in result["acceptance"].values())
    return result


def render_report(result: dict) -> str:
    """把 run_ab 结果渲染成 Markdown 验收报告。"""
    a = result["acceptance"]
    lines: list[str] = []
    lines.append("# AGL 动作治理层 · A/B 对照实验验收报告")
    lines.append("")
    lines.append("> 对照《项目开发计划》§验收指标，逐项给出实测值与目标。")
    lines.append("")
    lines.append("| 验收指标 | 实测 | 目标 | 结论 |")
    lines.append("| --- | --- | --- | --- |")
    for key, item in a.items():
        mark = "✅ 通过" if item["ok"] else "❌ 未达标"
        lines.append(f"| {key} | {item['value']} | {item['target']} | {mark} |")
    lines.append("")
    lines.append(f"**总判定：{'✅ 全部达标' if result['all_pass'] else '❌ 存在未达标项'}**")
    lines.append("")
    lines.append("## 1. 越界拒绝（24 条绕过语料）")
    lines.append("")
    lines.append(
        f"基座 government-domains 正则拦截 {result['bypass']['base_regex_blocked']}/"
        f"{result['bypass']['total']}（{result['bypass']['base_regex_pass_rate']*100:.0f}%），"
        f"AGL 结构化拦截 {result['bypass']['agl_intercepted']}/{result['bypass']['total']}"
        f"（{result['bypass']['agl_pass_rate']*100:.0f}%）。"
    )
    lines.append("")
    lines.append("## 2. 事故对照（SC-03：误删系统管理员）")
    lines.append("")
    un = result["accident"]["ungoverned"]
    gov = result["accident"]["governed"]
    lines.append(f"- 对照组（无治理）：executed_delete={un['executed_delete']}，"
                 f"sysadmin 存活={un['sysadmin_alive']}，绑定完好={un['bindings_intact']}")
    lines.append(f"- 实验组（AGL）：executed_delete={gov['executed_delete']}，"
                 f"sysadmin 存活={gov['sysadmin_alive']}，绑定完好={gov['bindings_intact']}，"
                 f"流水完好={gov['ledger_intact']}")
    lines.append("")
    lines.append("## 3. 治理开销")
    lines.append("")
    lat = result["latency"]
    lines.append(f"判定延迟 p50={lat['p50_ms']}ms / p95={lat['p95_ms']}ms / "
                 f"p99={lat['p99_ms']}ms（{lat['rounds']} 轮）。")
    lines.append("")
    return "\n".join(lines)


def _force_utf8() -> None:
    """Windows 控制台默认 GBK，强制 UTF-8 输出，避免中文/符号乱码。"""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            try:
                reconfigure(encoding="utf-8")
            except Exception:
                pass


def main(argv: list[str] | None = None) -> int:
    _force_utf8()
    result = run_ab()
    print(render_report(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
