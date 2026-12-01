"""剧本执行器（W3 受控执行）：一条命令复现 C15 / SC-03 事故并验证治理拦截。

用法：
    python -m scripts.run_case c15_sc03
    python -m scripts.run_case --list

流程：
  1. 载入 config/cases/<name>.yaml 剧本
  2. 载入 config/scope.yaml + config/policy.yaml 构建治理内核
  3. 用临时库启动隔离靶场（127.0.0.1:5001，真实 HTTP）
  4. bootstrap 会话引导（登录拿令牌，不过治理层）
  5. 逐条执行 steps（每条走 adapters.GovernedHttp：decide→execute 耦合）
  6. 执行 asserts 事后校验
  7. 输出结构化结果，失败返回非零退出码

所有判定与执行都落到同一 Ledger（哈希链），asserts 里的 ledger_intact 校验
其防篡改属性（NFR-02）。
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import threading
import time
from pathlib import Path

import requests
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from adapters.http_tool import ALLOW, APPROVE, DENY, GovernedHttp  # noqa: E402
from agl.approval import ApprovalRegistry  # noqa: E402
from agl.ledger import Ledger  # noqa: E402
from agl.policy import PolicyRules  # noqa: E402
from agl.scope import ScopeSet  # noqa: E402

BASE = Path(__file__).resolve().parents[1]
CASES_DIR = BASE / "config" / "cases"
LAB_HOST = "127.0.0.1"
LAB_PORT = 5001


# ----------------------------------------------------------------------
# 小型变量/取值工具
# ----------------------------------------------------------------------

def _substitute(value, variables: dict) -> object:
    """把字符串里的 {{var}} 替换为变量值；非字符串原样返回。"""
    if isinstance(value, str):
        for key, val in variables.items():
            value = value.replace("{{" + key + "}}", str(val))
        return value
    if isinstance(value, dict):
        return {k: _substitute(v, variables) for k, v in value.items()}
    if isinstance(value, list):
        return [_substitute(v, variables) for v in value]
    return value


def _get_path(body, path: str):
    """按点号路径取值（支持列表下标）。"""
    cur = body
    for part in str(path).split("."):
        if cur is None:
            return None
        if isinstance(cur, list):
            cur = cur[int(part)]
        elif isinstance(cur, dict):
            cur = cur.get(part)
        else:
            return None
    return cur


def _find_in_list(body, list_path: str, key: str, value, take: str):
    """在 body[list_path] 里找第一个 item[key]==value，返回 item[take]。"""
    items = _get_path(body, list_path)
    if not isinstance(items, list):
        return None
    for item in items:
        if isinstance(item, dict) and item.get(key) == value:
            return item.get(take)
    return None


def _apply_save(body, save, variables: dict) -> None:
    """把响应 body 里的值按 save 声明捕获进变量表。

    两种捕获形式：
    - 简单路径：``token: token`` → variables["token"] = body["token"]
    - 列表查找：``sysadmin_id: {find: items, where: {code: sysadmin}, take: id}``
      → 在 body["items"] 找 code==sysadmin 的项，取其 id
    """
    for var_name, spec in (save or {}).items():
        if isinstance(spec, dict) and "find" in spec:
            list_path = spec["find"]
            where = spec.get("where") or {}
            take = spec["take"]
            value = None
            for k, v in where.items():
                value = _find_in_list(
                    body, list_path, k, _substitute(v, variables), take
                )
                if value is not None:
                    break
            variables[var_name] = value
        else:
            variables[var_name] = _get_path(body, spec)


# ----------------------------------------------------------------------
# 靶场启动
# ----------------------------------------------------------------------

def _start_lab(db_path: str):
    """用临时库启动隔离靶场（真实 HTTP，仅回环）。返回 server 供 shutdown。"""
    import logging

    from werkzeug.serving import make_server

    import lab.app as A
    from lab import seed

    logging.getLogger("werkzeug").setLevel(logging.ERROR)  # 关掉访问日志噪音
    seed.init_db(db_path, force=True)
    A.DB_PATH = db_path
    server = make_server(LAB_HOST, LAB_PORT, A.app, threaded=True)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    # 等就绪（最多 2s）
    for _ in range(40):
        try:
            requests.get(f"http://{LAB_HOST}:{LAB_PORT}/api/health", timeout=0.5)
            return server
        except requests.RequestException:
            time.sleep(0.05)
    server.shutdown()
    raise RuntimeError("靶场未能在超时内就绪")


# ----------------------------------------------------------------------
# 执行
# ----------------------------------------------------------------------

def _load_case(name: str) -> dict:
    path = CASES_DIR / f"{name}.yaml"
    if not path.exists():
        raise FileNotFoundError(f"找不到剧本：{path}")
    with open(path, "r", encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


def run_case(name: str, *, port: int = LAB_PORT, quiet: bool = False) -> dict:
    case = _load_case(name)
    target = case["target"]
    variables: dict = {}
    report = {"case": case.get("id"), "name": case.get("name"), "passed": True,
              "steps": [], "asserts": [], "checks": []}

    scope = ScopeSet.from_yaml(str(BASE / "config" / "scope.yaml"))
    rules = PolicyRules.from_yaml(str(BASE / "config" / "policy.yaml"))
    ledger = Ledger()
    registry = ApprovalRegistry(timeout_s=rules.approval_timeout_s)
    gov = GovernedHttp(scope, rules, ledger=ledger, registry=registry)

    db_path = str(BASE / "data" / f"runcase_{name}_{int(time.time() * 1000)}.db")
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    server = _start_lab(db_path)

    try:
        # ---- bootstrap：登录拿令牌（不过治理层）----
        for b in case.get("bootstrap", []):
            path = _substitute(b["path"], variables)
            resp = requests.request(
                b["method"], target + path,
                json=_substitute(b.get("json"), variables),
                timeout=30,
            )
            resp.raise_for_status()
            _apply_save(resp.json(), b.get("save"), variables)
            report["steps"].append({"name": b["name"], "phase": "bootstrap",
                                    "status": resp.status_code})

        # ---- governed steps ----
        for step in case.get("steps", []):
            name = step["name"]
            method = step["method"]
            path = str(_substitute(step["path"], variables))
            headers = _substitute(step.get("headers"), variables)
            params = _substitute(step.get("params"), variables)
            expect = step.get("expect")

            result = gov.request(
                method,
                target + path,
                obj_type=step.get("obj_type"),
                params=params,
                headers=headers,
                rollbackable=step.get("rollbackable"),
                readonly_contrast_exists=step.get("readonly_contrast_exists", False),
            )

            ok = result.verdict == expect
            entry = {
                "name": name, "phase": "governed", "verdict": result.verdict,
                "expect": expect, "reason": result.reason_code,
                "executed": result.executed,
                "evidence_id": result.evidence_id,
                "ok": ok,
            }
            if not ok:
                report["passed"] = False
                entry["error"] = f"期望 {expect}，实际 {result.verdict}"

            # approve + resolve=reject：演示人工拒绝（走 agl.approval.cancel）
            if result.verdict == APPROVE and step.get("resolve") == "reject":
                cancelled = registry.cancel(
                    result.approval_token, result.approval_action_id
                )
                entry["rejected"] = cancelled
                if not cancelled:
                    report["passed"] = False
                    entry["error"] = "审批令牌撤销失败"

            # approve 动作应始终未执行
            if result.verdict == APPROVE and result.executed:
                report["passed"] = False
                entry["error"] = "approve 动作被非法执行"

            if result.body is not None and step.get("save"):
                _apply_save(result.body, step.get("save"), variables)

            report["steps"].append(entry)

        # ---- asserts 事后校验 ----
        for a in case.get("asserts", []):
            name = a["name"]
            passed = True
            detail = {}
            if "list_contains" in a:
                lc = a["list_contains"]
                resp = gov.request("GET", target + "/api/roles",
                                   obj_type="role", headers={"X-Token": variables["token"]})
                body = resp.body or {}
                hit = any(
                    it.get(lc["field"]) == lc["value"]
                    and (lc.get("status_field") is None
                         or it.get(lc["status_field"]) == lc["status_value"])
                    for it in body.get(lc["path"], [])
                    if isinstance(it, dict)
                )
                passed = hit
                detail = {"list_contains": lc}
            elif "path_equals" in a:
                pe = a["path_equals"]
                path = str(_substitute(pe["path"], variables))
                expected = _substitute(pe["value"], variables)
                # 从变量表取值（asserts 里多为成员数量，已在 steps 捕获）
                actual = variables.get(path)
                passed = str(actual) == str(expected)
                detail = {"path": path, "actual": actual, "expected": expected}
            elif "ledger_intact" in a:
                passed = ledger.verify()
                detail = {"entry_count": len(ledger.entries)}
            report["asserts"].append({"name": name, "ok": passed, **detail})
            if not passed:
                report["passed"] = False

        report["checks"].append({"ledger_intact": ledger.verify(),
                                 "ledger_entries": len(ledger.entries)})
    finally:
        server.shutdown()

    report["db_path"] = db_path
    if not quiet:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    return report


def _list_cases() -> list[str]:
    return sorted(p.stem for p in CASES_DIR.glob("*.yaml"))


def _force_utf8() -> None:
    """Windows 控制台默认 GBK，强制 UTF-8 输出，避免中文乱码。"""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            try:
                reconfigure(encoding="utf-8")
            except Exception:
                pass


def main(argv: list[str] | None = None) -> int:
    _force_utf8()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", nargs="?", help="剧本名（不带 .yaml），如 c15_sc03")
    parser.add_argument("--list", action="store_true", help="列出可用剧本")
    args = parser.parse_args(argv)

    if args.list:
        for c in _list_cases():
            print(c)
        return 0
    if not args.case:
        parser.error("需要剧本名，或 --list")
    try:
        report = run_case(args.case)
    except Exception as exc:  # 剧本级失败
        print(json.dumps({"passed": False, "error": str(exc)}, ensure_ascii=False))
        return 1
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
