"""命令行入口（E3/E4 的统一操作面）。

子命令：
    agl run <case>                 运行一个剧本（如 c15_sc03）
    agl check <url> <method>       单次治理判定（只判定，不执行）
    agl ledger                     校验动作流水哈希链是否完整

用法：
    python -m cli.main run c15_sc03
    python -m cli.main check http://127.0.0.1:5001/api/roles GET --obj-type role
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


def _cmd_run(args) -> int:
    from scripts.run_case import run_case

    report = run_case(args.case)
    return 0 if report["passed"] else 1


def _cmd_check(args) -> int:
    from mcp import tools as T

    params = json.loads(args.params) if args.params else None
    out = T.agl_check(
        args.url,
        args.method,
        obj_type=args.obj_type,
        params=params,
        rollbackable=args.rollbackable,
    )
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


def _cmd_ledger(args) -> int:
    from mcp import tools as T

    print(json.dumps(T.agl_ledger_verify(), ensure_ascii=False, indent=2))
    return 0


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
    parser = argparse.ArgumentParser(prog="agl", description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_run = sub.add_parser("run", help="运行剧本（一条命令复现事故）")
    p_run.add_argument("case", help="剧本名（config/cases/ 下，不带 .yaml）")
    p_run.set_defaults(func=_cmd_run)

    p_check = sub.add_parser("check", help="单次治理判定（不执行）")
    p_check.add_argument("url")
    p_check.add_argument("method")
    p_check.add_argument("--obj-type", help="对象类型，如 role/user/order")
    p_check.add_argument("--params", help="JSON 字符串，如 '{\"id\": 1}'")
    p_check.add_argument("--rollbackable", action="store_true", help="标记可回滚")
    p_check.set_defaults(func=_cmd_check)

    p_ledger = sub.add_parser("ledger", help="校验动作流水哈希链")
    p_ledger.set_defaults(func=_cmd_ledger)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
