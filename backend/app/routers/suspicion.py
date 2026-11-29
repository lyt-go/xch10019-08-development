"""疑点并案专用接口：批量提交、并案回执查询、来源回查与补报复核。

与通用资源路由分开，路由在资源路由之前注册，避免动态模块路径抢先匹配。
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException

from app.schemas import ActionResult, BatchSuspicionPayload
from app.services.suspicion_merge import MERGE_MODULE, merge_service
from app.store import store

router = APIRouter(prefix="/api", tags=["疑点并案"])


@router.post("/patrol_record/suspicions/batch", response_model=dict)
def submit_suspicion_batch(payload: BatchSuspicionPayload) -> dict[str, Any]:
    """成批提交疑点，返回并案回执、接收/退回明细和下一次评估入口。"""
    result = merge_service.submit_batch(
        payload.references,
        operator=(payload.operator or "").strip(),
        target_report_id=payload.target_report_id,
        remark=(payload.remark or "").strip(),
    )
    return result


@router.get("/suspicion_merge/receipts", response_model=dict)
def list_receipts() -> dict[str, Any]:
    rows = merge_service.list_receipts()
    return {"items": rows, "total": len(rows)}


@router.get("/suspicion_merge/receipts/{receipt_id}", response_model=dict)
def get_receipt(receipt_id: int) -> dict[str, Any]:
    receipt = next(
        (row for row in store.rows(MERGE_MODULE) if int(row.get("id", -1)) == receipt_id),
        None,
    )
    if receipt is None:
        raise HTTPException(status_code=404, detail=f"并案回执 {receipt_id} 不存在")
    return receipt


@router.get("/threat_assessment/{report_id}/sources", response_model=dict)
def report_sources(report_id: int) -> dict[str, Any]:
    """回查一份签发报告（或在途评估）的全部实际来源。"""
    result = merge_service.report_sources(report_id)
    if result is None:
        raise HTTPException(status_code=404, detail=f"评估报告 {report_id} 不存在或已归档")
    return result


@router.post("/threat_assessment/{report_id}/review", response_model=ActionResult)
def complete_review(report_id: int) -> ActionResult:
    """完成结案后补报的另开复核，解除签发拦截。"""
    report, message = merge_service.complete_review(report_id)
    return ActionResult(ok=report is not None, message=message, entry=report)
