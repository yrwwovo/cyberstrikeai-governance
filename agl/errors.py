"""治理层异常。

注意：**"拒绝执行"不是异常**（NFR-04）。拒绝通过 policy.Decision 正常返回，
上层必须把它当正常业务结果渲染成中文提示。这里只放"程序级错误"：
配置错误、不变量被破坏（如状态跳级）、非法输入。
"""


class GovernanceError(Exception):
    """治理层内部的不变量被破坏时抛出（例如五状态跳级、令牌伪造）。"""

    def __init__(self, code: str, message: str):
        self.code = code
        self.message = message
        super().__init__(f"[{code}] {message}")


class ScopeConfigError(GovernanceError):
    """授权范围配置本身不合法（无法解析、字段缺失）。"""


class InputRejected(GovernanceError):
    """输入无法判定（URL 不可解析、编码可疑）。属于"拒绝判定"，不是拒绝执行。"""
