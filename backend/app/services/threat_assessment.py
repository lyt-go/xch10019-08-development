"""威胁评估领域服务：字段、状态和动作来自业务配置，数据处理骨架由基类复用。

并案报告与独立登记报告共用同一张表，通过并案轮次键区分：
- 并案报告：签发时冻结实际采用的来源集合与影响范围，没有实际来源不得结案；
- 独立登记报告：保持原有来源（登记内容）与签发结果，不被并案流程改写。
"""
from __future__ import annotations

from app.services.base import BaseModuleService
from app.services.suspicion_merge import (
    BASIS_FIELD,
    MERGE_MODULE,
    READY_FIELD,
    RECEIPT_ISSUED,
    RECEIPT_OPEN,
    RECEIPT_REVIEW,
    REVIEW_FIELD,
    SCOPE_DETAIL_FIELD,
    SOURCE_IDS_FIELD,
    SOURCE_POINTS_FIELD,
    RECEIPTS_FIELD,
    ROUND_KEY_FIELD,
    merge_service,
)
from app.services.patrol_record import PatrolRecordService
from app.store import store


class ThreatAssessmentService(BaseModuleService):
    MODULE = "threat_assessment"
    ENTITY = "评估报告"
    OPERATION_TERM = "开始评估"
    ACTION_HOLD = None
    LIST_FIELDS = ["评估对象", "威胁类别", "威胁程度", "影响范围", "缓解建议", "评估人", "评估日期", "备注说明"]
    REQUIRED_FIELDS = ["评估对象", "威胁类别", "威胁程度"]
    STATUS_ORDER = ["待评估", "评估中", "已签发", "需更新"]
    ACTION_RULES = {"开始评估": "评估中", "签发报告": "已签发", "申请更新": "需更新"}
    NEGATIVE_ACTIONS = []

    def run_action(self, entry_id: int, action: str):
        if action == "签发报告":
            # 签发并案报告会同时确认回执状态与来源日志标记，需要跨模块同一事务。
            with store.edit_many(self.MODULE, MERGE_MODULE, PatrolRecordService.MODULE):
                return self._run_action(entry_id, action)
        return super().run_action(entry_id, action)

    def _run_action(self, entry_id: int, action: str):
        entry = store.find(self.MODULE, entry_id)
        if entry is None:
            return None, f"{self.ENTITY} {entry_id} 不存在或已归档"
        target = self.ACTION_RULES.get(action)
        if target is None:
            return None, f"动作「{action}」不属于{self.MODULE}可执行范围"

        # 非并案（独立登记）报告：完全沿用基类的通用状态流转，保持原来源与签发结果。
        if action != "签发报告" or not entry.get(ROUND_KEY_FIELD):
            entry["status"] = target
            entry["pending"] = target not in ("已确认", self.STATUS_ORDER[-1])
            entry["abnormal"] = action in self.NEGATIVE_ACTIONS
            return entry, f"{self.ENTITY}已{action}"

        return self._issue_merged_report(entry)

    def _issue_merged_report(self, entry: dict):
        """签发并案报告：确认实际采用的来源集合和影响范围，没有依据不算结案。"""
        if entry.get("status") == "已签发":
            return None, f"评估报告#{entry['id']} 已签发，无需重复签发"
        if entry.get(REVIEW_FIELD):
            return None, (
                f"评估报告#{entry['id']} 含结案后补报，需先完成复核"
                "（POST /api/threat_assessment/{id}/review）后再签发"
            )

        # 以当前全部并案回执为准重新汇总一次，确保签发结果与来源一致。
        merge_service._recompute_report(entry)
        source_ids = list(entry.get(SOURCE_IDS_FIELD, []))
        scope = list(entry.get(SCOPE_DETAIL_FIELD, []))
        if not source_ids or not scope:
            return None, (
                f"评估报告#{entry['id']} 没有可依据的实际来源，"
                "疑点并案回执未提供任何有效巡护日志，不能签发结案"
            )

        entry["status"] = "已签发"
        entry["pending"] = False
        entry["abnormal"] = False
        entry[READY_FIELD] = True
        entry[BASIS_FIELD] = {
            "来源类型": "疑点并案",
            "实际来源日志": source_ids,
            "实际来源样点": list(entry.get(SOURCE_POINTS_FIELD, [])),
            "影响范围明细": scope,
            "并案批次": list(entry.get(RECEIPTS_FIELD, [])),
        }

        # 回执与来源日志随签发确认采用结果。
        patrol = PatrolRecordService()
        receipt_ids = set(entry.get(RECEIPTS_FIELD, []))
        for receipt in store.rows(MERGE_MODULE):
            if receipt.get("id") in receipt_ids and receipt.get("status") in (RECEIPT_OPEN, RECEIPT_REVIEW):
                receipt["status"] = RECEIPT_ISSUED
                receipt["pending"] = False
        for row in store.rows(patrol.MODULE):
            if int(row.get("id", -1)) in source_ids:
                row[patrol.SUSPECT_STATUS_FIELD] = patrol.SUSPECT_ADOPTED
        return entry, (
            f"评估报告已签发：实际采用来源 {len(source_ids)} 条巡护日志、"
            f"影响范围覆盖 {len(entry.get(SOURCE_POINTS_FIELD, []))} 个样点，"
            f"可通过 GET /api/threat_assessment/{entry['id']}/sources 回查全部依据"
        )
