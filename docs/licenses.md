# 依赖清单与许可证（NFR-08）

本项目（pentest-guard，动作治理层 AGL）自身以 Apache License 2.0 发布，见仓库根目录 `LICENSE`。

## 运行时依赖

| 依赖 | 版本约束 | 许可证 | 用途 |
|---|---|---|---|
| Flask | >=3.0, <4 | BSD-3-Clause | E1 靶场 HTTP 服务 |
| PyYAML | >=6.0 | MIT | scope.yaml / policy.yaml 配置解析 |
| requests | >=2.31 | Apache-2.0 | 受控执行器发起 HTTP 请求 |

## 可选 / 开发依赖

| 依赖 | 版本约束 | 许可证 | 用途 |
|---|---|---|---|
| pytest | 任意 | MIT | 测试运行（可回退标准库 unittest，无需外网） |
| rich | 任意 | MIT | 终端美化（CLI 不强制依赖） |

## 说明

- 测试默认用标准库 `unittest` 编写，`pytest` 仅作可选的更友好运行方式，二者均可收集 `tests/` 下的 `test_*.py`。
- 本机无 PyPI 网络时，`flask / pyyaml / requests` 已本地安装，直接运行无需联网。
- 所有依赖均为宽松开源许可（MIT / BSD / Apache-2.0），无 GPL 传染性约束。
