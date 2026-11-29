"""巡护记录领域服务：字段、状态和动作来自业务配置，数据处理骨架由基类复用。"""
from __future__ import annotations

from app.services.base import BaseModuleService


class PatrolRecordService(BaseModuleService):
    MODULE = "patrol_record"
    ENTITY = "巡护日志"
    OPERATION_TERM = "提交日志"
    ACTION_HOLD = None
    LIST_FIELDS = [
        "巡护路线", "巡护人员", "发现情况", "威胁类型", "处置措施",
        "巡护日期", "环境条件", "巡护片区", "样点编号", "备注说明",
    ]
    REQUIRED_FIELDS = ["巡护路线", "巡护人员", "发现情况"]
    STATUS_ORDER = ["待填写", "已填写", "已审阅", "需跟进"]
    ACTION_RULES = {"提交日志": "已填写", "审阅通过": "已审阅", "标记跟进": "需跟进"}
    NEGATIVE_ACTIONS = []

    # 疑点并案在日志上的运行时标记（不进入通用 LIST_FIELDS，避免污染通用表格列）。
    SUSPECT_STATUS_FIELD = "疑点状态"
    SUSPECT_RECEIPT_FIELD = "并案回执"
    SUSPECT_OPEN = "已并案"
    SUSPECT_ADOPTED = "已采用"
    SUSPECT_REJECTED = "未采用"

    def mark_suspect(self, row: dict, receipt_no: str, adopted: bool) -> None:
        """并案提交后在巡护日志上留下回执痕迹，重复提交沿用同一轮回执。"""
        row[self.SUSPECT_STATUS_FIELD] = self.SUSPECT_ADOPTED if adopted else self.SUSPECT_REJECTED
        row[self.SUSPECT_RECEIPT_FIELD] = receipt_no
