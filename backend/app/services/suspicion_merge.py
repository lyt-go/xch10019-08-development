"""疑点并案领域服务。

巡护人员可批量提交同一地点（同一巡护片区、同一威胁类别）的巡护日志疑点，
服务生成并案回执并把来源汇总到对应轮次的威胁评估报告：

- 并案范围严格限定同一巡护片区、同一威胁类别，越界条目逐条退回并说明原因；
- 同一日志在同一轮评估中重复提交（批次内重复或再次提交）只计算一次，
  来源集合与影响范围不重复累加；
- 评估轮次以「巡护片区 + 威胁类别」划分，报告签发即本轮结案，
  结案后的补报进入新一轮并案并标记「需另开复核」；
- 独立登记的威胁报告不带并案轮次键，保持原有来源与签发结果。
"""
from __future__ import annotations

from datetime import date
from typing import Any

from app.services.base import BaseModuleService
from app.services.patrol_record import PatrolRecordService
from app.store import store

MERGE_MODULE = "suspicion_merge"
PATROL_MODULE = "patrol_record"
THREAT_MODULE = "threat_assessment"

# 评估报告运行时字段（不进通用 LIST_FIELDS，随 JSON 持久化）。
ROUND_KEY_FIELD = "并案轮次键"
SOURCE_IDS_FIELD = "并案来源"
SOURCE_POINTS_FIELD = "并案样点"
SCOPE_DETAIL_FIELD = "影响范围明细"
RECEIPTS_FIELD = "并案回执"
READY_FIELD = "可如期签发"
REVIEW_FIELD = "需另开复核"
REVIEW_HINT_FIELD = "复核提示"
BASIS_FIELD = "签发依据"

RECEIPT_OPEN = "已提交"
RECEIPT_ISSUED = "已随报签发"
RECEIPT_REVIEW = "需另开复核"


def round_key(area: str, category: str) -> str:
    return f"{area}||{category}"


class SuspicionMergeService(BaseModuleService):
    """疑点批量并案：校验、去重、回执由批量提交生成，不允许手工登记/执行动作。"""

    MODULE = MERGE_MODULE
    ENTITY = "并案回执"
    LIST_FIELDS = [
        "并案批次号", "评估对象", "威胁类别", "巡护片区", "提交样点",
        "接收日志", "评估报告", "原评估报告", "提交人", "备注说明",
    ]
    REQUIRED_FIELDS: list[str] = []
    STATUS_ORDER = [RECEIPT_OPEN, RECEIPT_ISSUED, RECEIPT_REVIEW]
    ACTION_RULES: dict[str, str] = {}
    NEGATIVE_ACTIONS: list[str] = []

    def __init__(self) -> None:
        self.patrol = PatrolRecordService()

    def create_entry(self, values: dict[str, Any]):
        return None, ["并案回执只能通过成批提交疑点（/api/patrol_record/suspicions/batch）生成"]

    def run_action(self, entry_id: int, action: str):
        return None, "并案回执没有可执行动作，复核请走评估报告的 review 接口"

    def list_receipts(self) -> list[dict[str, Any]]:
        return list(store.rows(MERGE_MODULE))

    def find_open_report(self, area: str, category: str) -> dict[str, Any] | None:
        """返回该片区+威胁类别当前未结案的评估报告；独立登记报告不参与匹配。"""
        key = round_key(area, category)
        return next(
            (
                row for row in store.rows(THREAT_MODULE)
                if row.get(ROUND_KEY_FIELD) == key and row.get("status") in ("待评估", "评估中")
            ),
            None,
        )

    def find_last_closed_report(self, area: str, category: str) -> dict[str, Any] | None:
        key = round_key(area, category)
        closed = [
            row for row in store.rows(THREAT_MODULE)
            if row.get(ROUND_KEY_FIELD) == key and row.get("status") == "已签发"
        ]
        return max(closed, key=lambda row: int(row.get("id", 0)), default=None)

    # -------------------------------------------------------------- 批量提交
    def submit_batch(
        self,
        references: list[str],
        *,
        operator: str = "",
        target_report_id: int | None = None,
        remark: str = "",
    ) -> dict[str, Any]:
        refs = [str(item).strip() for item in references if str(item).strip()]
        if not refs:
            return {"ok": False, "message": "至少选择一条巡护日志才能成批提交疑点",
                    "accepted": [], "rejected": []}

        with store.edit_many(PATROL_MODULE, MERGE_MODULE, THREAT_MODULE):
            return self._submit_batch(refs, operator, target_report_id, remark)

    def _resolve_ref(self, ref: str) -> dict[str, Any] | None:
        rows = store.rows(PATROL_MODULE)
        if ref.isdigit():
            by_id = next((row for row in rows if int(row.get("id", -1)) == int(ref)), None)
            if by_id is not None:
                return by_id
        return next((row for row in rows if str(row.get("样点编号", "")).strip() == ref), None)

    def _submit_batch(
        self, refs: list[str], operator: str,
        target_report_id: int | None, remark: str,
    ) -> dict[str, Any]:
        patrol_rows = store.rows(PATROL_MODULE)
        resolved: list[tuple[str, dict[str, Any] | None]] = [
            (ref, self._resolve_ref(ref)) for ref in refs
        ]
        found = [(ref, row) for ref, row in resolved if row is not None]
        if not found:
            return {
                "ok": False,
                "message": "提交的巡护日志或样点编号均不存在，未生成并案回执",
                "accepted": [],
                "rejected": [{"ref": ref, "原因": "巡护日志/样点不存在"} for ref, _ in resolved],
            }

        anchor_ref, anchor = found[0]
        area = str(anchor.get("巡护片区", "")).strip()
        category = str(anchor.get("威胁类型", "")).strip()

        accepted: list[dict[str, Any]] = []
        rejected: list[dict[str, Any]] = []
        seen_refs: set[str] = set()
        accepted_ids: set[int] = set()

        for ref, row in resolved:
            if row is None:
                rejected.append({"ref": ref, "原因": "巡护日志/样点不存在"})
                continue
            row_area = str(row.get("巡护片区", "")).strip()
            row_category = str(row.get("威胁类型", "")).strip()
            if not row_area or not row_category:
                rejected.append({"ref": ref, "原因": "缺少巡护片区或威胁类型，无法核验并案范围"})
                continue
            if ref in seen_refs:
                rejected.append({
                    "ref": ref,
                    "原因": "同一日志在本轮评估中重复提交，来源和影响范围不重复计算",
                })
                continue
            seen_refs.add(ref)
            if row_area != area or row_category != category:
                rejected.append({
                    "ref": ref,
                    "原因": f"超出并案范围：并案仅限同一巡护片区（{area}）和同一威胁类别（{category}），"
                            f"该日志为 {row_area}/{row_category}",
                })
                continue
            entry_id = int(row["id"])
            if entry_id in accepted_ids:
                rejected.append({
                    "ref": ref,
                    "原因": "同一日志在本轮评估中重复提交，来源和影响范围不重复计算",
                })
                continue
            accepted.append({"ref": ref, "row": row})
            accepted_ids.add(entry_id)

        if not accepted:
            return {
                "ok": False,
                "message": "没有符合并案范围的有效日志，未生成并案回执",
                "accepted": [],
                "rejected": rejected,
            }

        # 判定轮次：目标报告优先；否则找当前未结案报告；再否则看上一轮是否已结案。
        review_reason = ""
        prior_report: dict[str, Any] | None = None
        report = None
        if target_report_id is not None:
            report = next(
                (row for row in store.rows(THREAT_MODULE)
                 if int(row.get("id", -1)) == target_report_id),
                None,
            )
            if report is None:
                return {"ok": False, "message": f"评估报告 {target_report_id} 不存在",
                        "accepted": [], "rejected": rejected}
            if report.get(ROUND_KEY_FIELD) != round_key(area, category):
                return {"ok": False,
                        "message": "目标评估报告与本次并案的巡护片区/威胁类别不一致",
                        "accepted": [], "rejected": rejected}
            if report.get("status") == "已签发":
                prior_report = report
                report = None
        if report is None:
            report = self.find_open_report(area, category)
        if report is None:
            prior_report = prior_report or self.find_last_closed_report(area, category)
            report = self._create_report(area, category)
            if prior_report is not None:
                review_reason = (
                    f"本批为已签发评估报告#{prior_report['id']}结案后的补报，"
                    "需另开复核后再签发，不能按原轮次如期签发"
                )

        # 同一轮评估内去重：已经挂在当前报告上的日志不再重复计算。
        round_sources = set(report.get(SOURCE_IDS_FIELD, []))
        fresh: list[dict[str, Any]] = []
        for item in accepted:
            entry_id = int(item["row"]["id"])
            if entry_id in round_sources:
                rejected.append({
                    "ref": item["ref"],
                    "原因": f"巡护日志#{entry_id} 已在本轮评估（评估报告#{report['id']}）提交过，"
                            "来源和影响范围不重复计算",
                })
            else:
                fresh.append(item)

        if not fresh:
            return {
                "ok": False,
                "message": f"全部日志已计入本轮评估报告#{report['id']}，未生成新回执",
                "accepted": [],
                "rejected": rejected,
                "report": report,
            }

        receipt = self._create_receipt(
            fresh, area, category, report, prior_report, operator, remark, review_reason,
        )
        self._recompute_report(report)
        if review_reason:
            report[REVIEW_FIELD] = True
            report[READY_FIELD] = False
            report[REVIEW_HINT_FIELD] = review_reason
            receipt["status"] = RECEIPT_REVIEW
            receipt["pending"] = True
            receipt[REVIEW_HINT_FIELD] = review_reason

        for item in fresh:
            self.patrol.mark_suspect(item["row"], str(receipt["并案批次号"]), adopted=True)

        accepted_view = [
            {
                "ref": item["ref"],
                "日志": int(item["row"]["id"]),
                "样点编号": item["row"].get("样点编号", ""),
                "巡护片区": item["row"].get("巡护片区", ""),
                "威胁类别": item["row"].get("威胁类型", ""),
            }
            for item in fresh
        ]
        message = self._build_message(report, fresh, rejected, bool(review_reason))
        return {
            "ok": True,
            "message": message,
            "receipt": receipt,
            "report": report,
            "accepted": accepted_view,
            "rejected": rejected,
            READY_FIELD: report.get(READY_FIELD, False),
            REVIEW_FIELD: report.get(REVIEW_FIELD, False),
            "下一次评估入口": f"评估报告#{report['id']}",
        }

    # ------------------------------------------------------------- 内部装配
    def _next_id(self, module: str) -> int:
        return max((int(row.get("id", 0)) for row in store.rows(module)), default=0) + 1

    def _create_report(self, area: str, category: str) -> dict[str, Any]:
        report = {
            "id": self._next_id(THREAT_MODULE),
            "评估对象": f"{area}-{category}威胁评估",
            "威胁类别": category,
            "威胁程度": "待评估",
            "影响范围": "",
            "缓解建议": "",
            "评估人": "",
            "评估日期": "",
            "备注说明": "由疑点并案回执自动汇总生成",
            "status": "待评估",
            "pending": True,
            "abnormal": False,
            ROUND_KEY_FIELD: round_key(area, category),
            SOURCE_IDS_FIELD: [],
            SOURCE_POINTS_FIELD: [],
            SCOPE_DETAIL_FIELD: [],
            RECEIPTS_FIELD: [],
            READY_FIELD: False,
            REVIEW_FIELD: False,
            REVIEW_HINT_FIELD: "",
            BASIS_FIELD: {},
        }
        store.rows(THREAT_MODULE).append(report)
        return report

    def _create_receipt(
        self, fresh, area, category, report, prior_report,
        operator, remark, review_reason,
    ) -> dict[str, Any]:
        receipt_id = self._next_id(MERGE_MODULE)
        batch_no = f"BR-{date.today():%Y%m%d}-{receipt_id}"
        points = [str(item["row"].get("样点编号", "")).strip() or f"日志#{item['row']['id']}"
                  for item in fresh]
        entry_ids = [int(item["row"]["id"]) for item in fresh]
        receipt = {
            "id": receipt_id,
            "status": RECEIPT_OPEN,
            "pending": True,
            "abnormal": False,
            "并案批次号": batch_no,
            "评估对象": report["评估对象"],
            "威胁类别": category,
            "巡护片区": area,
            "提交样点": "、".join(points),
            "接收日志": "、".join(f"巡护日志#{entry_id}" for entry_id in entry_ids),
            "评估报告": report["id"],
            "原评估报告": prior_report["id"] if prior_report else "",
            "提交人": operator,
            "备注说明": remark,
            "来源日志": entry_ids,
            "来源样点": points,
            "影响范围明细": [self._scope_item(item["row"], category) for item in fresh],
            "拒绝明细": [],
            REVIEW_HINT_FIELD: review_reason,
        }
        store.rows(MERGE_MODULE).append(receipt)
        return receipt

    @staticmethod
    def _scope_item(row: dict[str, Any], category: str) -> dict[str, Any]:
        return {
            "日志": int(row["id"]),
            "样点编号": row.get("样点编号", ""),
            "巡护片区": row.get("巡护片区", ""),
            "威胁类别": category,
            "发现情况": row.get("发现情况", ""),
        }

    def _recompute_report(self, report: dict[str, Any]) -> None:
        """按本轮全部回执重算来源集合与影响范围，天然完成跨回执去重。"""
        receipts = [
            row for row in store.rows(MERGE_MODULE)
            if row.get("评估报告") == report["id"]
        ]
        source_ids: list[int] = []
        points: list[str] = []
        scope: list[dict[str, Any]] = []
        for receipt in receipts:
            for entry_id in receipt.get("来源日志", []):
                if entry_id not in source_ids:
                    source_ids.append(entry_id)
            for point in receipt.get("来源样点", []):
                if point not in points:
                    points.append(point)
            for item in receipt.get("影响范围明细", []):
                if item.get("日志") not in [existing.get("日志") for existing in scope]:
                    scope.append(item)
        area = str(report.get(ROUND_KEY_FIELD, "")).split("||", 1)[0]
        report[SOURCE_IDS_FIELD] = source_ids
        report[SOURCE_POINTS_FIELD] = points
        report[SCOPE_DETAIL_FIELD] = scope
        report[RECEIPTS_FIELD] = [receipt["id"] for receipt in receipts]
        report["影响范围"] = f"{area}；样点 {('、'.join(points)) or '无'}；共 {len(source_ids)} 处来源"
        report[READY_FIELD] = bool(source_ids) and not report.get(REVIEW_FIELD, False)

    def _build_message(self, report, fresh, rejected, needs_review) -> str:
        parts = [
            f"已接收 {len(fresh)} 条巡护日志并生成并案回执，"
            f"汇总至评估报告#{report['id']}（实际来源 {len(report.get(SOURCE_IDS_FIELD, []))} 条，"
            f"影响范围样点 {len(report.get(SOURCE_POINTS_FIELD, []))} 个）"
        ]
        if rejected:
            parts.append(f"退回 {len(rejected)} 条（详见 rejected 明细）")
        if needs_review:
            parts.append("该批为结案后补报，本次不能如期签发，需另开复核")
        elif report.get(READY_FIELD):
            parts.append("当前报告可如期签发，补报无需另开复核")
        return "；".join(parts)

    # ------------------------------------------------------------- 复核与回查
    def complete_review(self, report_id: int) -> tuple[dict[str, Any] | None, str]:
        with store.edit_many(THREAT_MODULE, MERGE_MODULE):
            report = next(
                (row for row in store.rows(THREAT_MODULE) if int(row.get("id", -1)) == report_id),
                None,
            )
            if report is None:
                return None, f"评估报告 {report_id} 不存在或已归档"
            if not report.get(ROUND_KEY_FIELD):
                return None, "独立登记的威胁报告没有并案复核流程"
            if not report.get(REVIEW_FIELD):
                return report, "该报告没有待处理的复核项"
            report[REVIEW_FIELD] = False
            report[READY_FIELD] = bool(report.get(SOURCE_IDS_FIELD))
            report[REVIEW_HINT_FIELD] = "补报复核已完成，可进入签发"
            for receipt in store.rows(MERGE_MODULE):
                if receipt.get("评估报告") == report_id and receipt.get("status") == RECEIPT_REVIEW:
                    receipt["status"] = RECEIPT_OPEN
                    receipt["pending"] = True
                    receipt[REVIEW_HINT_FIELD] = "补报复核已完成"
            return report, f"评估报告#{report_id} 的补报复核已完成，可执行签发报告"

    def report_sources(self, report_id: int) -> dict[str, Any] | None:
        """回查一份评估报告的全部实际来源；未签发时返回当前轮次的在途汇总。"""
        report = next(
            (row for row in store.rows(THREAT_MODULE) if int(row.get("id", -1)) == report_id),
            None,
        )
        if report is None:
            return None
        if not report.get(ROUND_KEY_FIELD):
            return {
                "报告": report_id,
                "来源类型": "独立登记威胁报告",
                "已签发": report.get("status") == "已签发",
                "签发依据": report.get(BASIS_FIELD, {}),
                "实际来源": [],
            }
        receipts = [
            row for row in store.rows(MERGE_MODULE)
            if row.get("评估报告") == report_id
        ]
        if report.get("status") == "已签发":
            basis = report.get(BASIS_FIELD, {})
            return {
                "报告": report_id,
                "来源类型": "疑点并案",
                "已签发": True,
                "签发依据": basis,
                "实际来源": basis.get("影响范围明细", []),
                "并案批次": basis.get("并案批次", []),
            }
        return {
            "报告": report_id,
            "来源类型": "疑点并案",
            "已签发": False,
            "实际来源": report.get(SCOPE_DETAIL_FIELD, []),
            "来源日志": report.get(SOURCE_IDS_FIELD, []),
            "并案批次": [receipt["id"] for receipt in receipts],
            READY_FIELD: report.get(READY_FIELD, False),
            REVIEW_FIELD: report.get(REVIEW_FIELD, False),
            REVIEW_HINT_FIELD: report.get(REVIEW_HINT_FIELD, ""),
        }


merge_service = SuspicionMergeService()
