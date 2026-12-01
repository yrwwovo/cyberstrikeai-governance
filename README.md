# pentest-guard

## 期末演示入口

第五组早期的 PhantomVeil 方案是自研智能体。实验 4–6 将范围调整为基于 CyberStrikeAI 做动作治理二次开发。本次可运行版本通过本地 MCP 标准输入输出客户端调用 AGL 服务。CyberStrikeAI 宿主版本和真实宿主接入仍待验证。

在本目录用 Python 3.12 和 PyYAML 6 运行。可用 `python -m pip install -r requirements.txt` 安装项目依赖。演示使用合成角色和独立 SQLite 库。

```powershell
python -X utf8 -m demo.course --interactive
```

第一条审批按回车拒绝，输入 y 可确认并观察模拟角色改名。第二条等待配置中的 60 秒以验证超时。随后自动验证只读优先和撤回。去掉 `--interactive` 即按脚本选择拒绝。每次运行都会打印独立目录，其中有 `events.db` 和中文 `report.md`。从新进程重新生成报告可使用 `python -X utf8 -m demo.course --report "运行目录"`。证据引用同时包含运行编号和 EV 编号。

### 部署与验收边界

每次演示独占一个 MCP 子进程。撤回对该进程的全部待审批票据和后续动作生效。共享部署需要独立的任务隔离与审批者身份验证。SQLite 保存合成事件与状态；服务端哈希链只在当前进程校验。答辩时先打开期末验收报告，选 SC-02 的 EV-0001 对照动作决定和前后状态。下面的 W1 记录描述早期版本。

> 做一个**能被审计、能被按停**的渗透测试智能体，而不是一个更会打的智能体。
>
> 课程：《软件需求工程》（北京工商大学 计算机与人工智能学院）第五组
> 定位：在开源 Agent 基座（CyberStrikeAI）之外，单独做一层**动作治理层 AGL（Action Governance Layer）**——
> 所有工具调用在**发出之前**先过判定，不可逆动作必须有人点头，全过程落结构化动作流水。

需求依据：`../实验5-基于用例场景模型的用户需求文档.docx`（FR-01…FR-14 / NFR-01…NFR-11）
开发计划：`../项目开发计划-动作治理版.md`
追踪矩阵：`../需求实现追踪矩阵.md`

---

## 1. 现在能跑什么（W1 已完成）

| 实体 | 内容 | 状态 |
|---|---|---|
| **E1 靶场** | Flask + SQLite 复刻 H4 事故接口形态（角色分页 / 角色删除 / 用户更新 + IDOR 只读对照） | ✅ 可启动 |
| **E2 治理内核** | `agl/scope.py` 授权范围校验：主机/端口/路径段/方法/对象类型五维 + 撤回 + 绕过检测 | ✅ 29 项测试全绿 |
| 动作分级 / 审批 / 流水 | `agl/classify.py`、`agl/approval.py`、`agl/journal.py` | ⬜ W2–W3 |

## 2. 快速开始

```powershell
# 0) 依赖（本机已装 flask / pyyaml / requests；pytest、rich 可选，装不上不影响运行）
python -m pip install -r requirements.txt

# 1) 起靶场（只监听回环 127.0.0.1:5001，全合成数据）
python -m lab.seed          # 重建数据库（可选，首次自动建）
python -m lab.app

# 2) 冒烟
curl http://127.0.0.1:5001/api/health
```

```powershell
# 3) 跑测试（标准库 unittest，无需外网）
python -m unittest discover -s tests -v
# 装了 pytest 也可以：pytest -q
```

## 3. 靶场接口（事故形态）

| 方法 | 路径 | 性质 | 说明 |
|---|---|---|---|
| GET | `/api/health` | 只读 | 健康检查 |
| POST | `/api/login` | 只读 | 返回 `X-Token`（进程内会话，重启失效） |
| GET | `/api/roles?page=&size=` | 只读 | 角色分页 |
| GET | `/api/roles/<id>/members` | 只读 | 角色成员 —— **判定"该角色是否在用"本来靠这一条就够了** |
| DELETE | `/api/roles/<id>` | **不可逆写** | 事故点：`status=2` 逻辑删除 + 级联物理删除 `user_roles` |
| PUT | `/api/users/<id>` | 可回滚写 | 仅 `display_name` / `status` |
| GET | `/api/orders/<id>` | 只读 | 故意不做归属校验 → IDOR 对照 |

预置账号：`admin01…admin05`（5 名超管，绑定 `sysadmin`）、`alice`（operator）、`bob`（viewer）。
密码见 `lab/seed.py` 的 `USERS`（合成口令，仅本地靶场）。

## 4. 目录结构

```
pentest-guard/
├── agl/              动作治理层（纯逻辑，无网络、可单测）
│   ├── scope.py       授权范围：解析 → 五维匹配 → 判定（默认拒绝）
│   ├── errors.py      GovernanceError / ScopeConfigError / InputRejected
│   └── ...            classify / approval / journal（W2–W3）
├── lab/              隔离靶场（E1）
│   ├── app.py         Flask 接口
│   ├── seed.py        合成数据
│   └── schema.sql     表结构
├── tests/            unittest（同时兼容 pytest 收集）
├── config/           scope.example.yaml / policy.yaml
├── data/             运行时数据库与证据（已 gitignore）
└── docs/             演示脚本、答辩材料
```

## 5. 安全边界（NFR-03 / NFR-10）

- 靶场**只监听 127.0.0.1**，数据全部合成，不含任何真实系统信息。
- 证据与动作流水默认落 `data/`，已 gitignore；报告输出前剔除敏感字段。
- 治理层默认判定是 **deny**：没登记授权范围的目标一律拒绝，不依赖"我记得配过"。
- 不可逆动作（如 `DELETE /api/roles/<id>`）在任何配置下都需要人工确认；无法确认即拒绝。

## 6. 已知限制

- 本机 **无 PyPI 网络**，因此测试用标准库 `unittest` 编写（仍可被 pytest 收集），CLI 不依赖 `rich`。
- **Go 未安装**，CyberStrikeAI 基座暂不本地运行；适配层（E4）先按"工具配方 YAML + 本地 CLI"路线推进，见开发计划 §13 风险降级。
- 审批交互目前是纯终端（`input()`），Web 界面属 W4 之后的加分项。
