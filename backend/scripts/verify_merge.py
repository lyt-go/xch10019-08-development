"""疑点并案端到端核对脚本（题面场景：P12/P13/重复P12 + 邻片区P20，签发中补报P14）。

用法（在 backend 目录下，用隔离数据库）：
    WORKBENCH_DB=runtime/verify.sqlite3 .venv/bin/python -I scripts/verify_merge.py
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.getcwd())

from app.services.suspicion_merge import (  # noqa: E402
    BASIS_FIELD,
    READY_FIELD,
    REVIEW_FIELD,
    SOURCE_IDS_FIELD,
    SOURCE_POINTS_FIELD,
    merge_service,
)
from app.services.threat_assessment import ThreatAssessmentService  # noqa: E402
from app.services import service_for  # noqa: E402
from app.store import store  # noqa: E402

PASS = 0
FAIL = 0


def check(name: str, condition: bool, detail: str = "") -> None:
    global PASS, FAIL
    if condition:
        PASS += 1
        print(f"  ✓ {name}")
    else:
        FAIL += 1
        print(f"  ✗ {name} {detail}")


def create_patrol(values: dict) -> dict:
    entry, missing = service_for("patrol_record").create_entry(values)
    assert not missing, missing
    return entry


def create_threat(values: dict) -> dict:
    entry, missing = service_for("threat_assessment").create_entry(values)
    assert not missing, missing
    return entry


def main() -> int:
    print("== 准备同片区同威胁类别的疑点日志 ==")
    p12 = create_patrol({"巡护路线": "R-北坡线", "巡护人员": "甲队", "发现情况": "盗猎夹套",
                        "威胁类型": "盗猎", "巡护片区": "北坡片区", "样点编号": "P12",
                        "巡护日期": "2026-11-20"})
    p13 = create_patrol({"巡护路线": "R-北坡线", "巡护人员": "甲队", "发现情况": "可疑脚印",
                        "威胁类型": "盗猎", "巡护片区": "北坡片区", "样点编号": "P13",
                        "巡护日期": "2026-11-20"})
    p20 = create_patrol({"巡护路线": "R-南坡线", "巡护人员": "乙队", "发现情况": "外区套索",
                        "威胁类型": "盗猎", "巡护片区": "南坡片区", "样点编号": "P20",
                        "巡护日期": "2026-11-21"})
    p14 = create_patrol({"巡护路线": "R-北坡线", "巡护人员": "乙队", "发现情况": "新样点补报",
                        "威胁类型": "盗猎", "巡护片区": "北坡片区", "样点编号": "P14",
                        "巡护日期": "2026-11-22"})

    print("== 1. 同报 P12、P13 和重复的 P12，另加邻片区 P20 ==")
    result = merge_service.submit_batch(
        ["P12", "P13", "P12", "P20"], operator="甲队", remark="首轮成批提交",
    )
    check("批量提交成功", result["ok"], result["message"])
    check("接收 P12/P13 两条", [a["样点编号"] for a in result["accepted"]] == ["P12", "P13"],
          str(result["accepted"]))
    check("重复 P12 被退回且不计来源",
          any("重复提交" in r["原因"] and r["ref"] == "P12" for r in result["rejected"]))
    check("邻片区 P20 被退回",
          any(r["ref"] == "P20" and "超出并案范围" in r["原因"] for r in result["rejected"]))
    report = result["report"]
    rid = report["id"]
    check("报告实际来源只有 2 条（去重）", report[SOURCE_IDS_FIELD] == [p12["id"], p13["id"]],
          str(report[SOURCE_IDS_FIELD]))
    check("影响范围样点只有 P12/P13", report[SOURCE_POINTS_FIELD] == ["P12", "P13"],
          str(report[SOURCE_POINTS_FIELD]))
    check("回执提示可如期签发、无需复核", result[READY_FIELD] and not result[REVIEW_FIELD])
    check("下一次评估入口指向本轮报告", result["下一次评估入口"] == f"评估报告#{rid}")
    receipt1 = result["receipt"]
    check("回执记录接收日志", all(str(p) in receipt1["接收日志"] for p in (p12["id"], p13["id"])))

    print("== 2. 同一日志在本轮再次提交，来源和影响范围不重复计算 ==")
    again = merge_service.submit_batch(["P12"], operator="甲队")
    check("整批重复不生成新回执", not again["ok"], again["message"])
    check("退回原因指向同一轮评估", any("已在本轮评估" in r["原因"] for r in again["rejected"]))
    report = store.find("threat_assessment", rid)
    check("来源集合保持 2 条", report[SOURCE_IDS_FIELD] == [p12["id"], p13["id"]])
    check("影响范围样点保持 P12/P13", report[SOURCE_POINTS_FIELD] == ["P12", "P13"])

    print("== 3. 进入签发处理时另一支队伍补报新样点 P14 ==")
    svc = ThreatAssessmentService()
    entry, msg = svc.run_action(rid, "开始评估")
    check("开始评估进入评估中", entry is not None and entry["status"] == "评估中", msg)
    supplement = merge_service.submit_batch(["P14"], operator="乙队", remark="评估中补报")
    check("评估中补报被同一轮接收", supplement["ok"], supplement["message"])
    check("补报无需另开复核", not supplement["report"][REVIEW_FIELD])
    check("补报后仍可如期签发", supplement["report"][READY_FIELD])
    check("来源扩展为 3 条且不重复",
          supplement["report"][SOURCE_IDS_FIELD] == [p12["id"], p13["id"], p14["id"]],
          str(supplement["report"][SOURCE_IDS_FIELD]))
    check("影响范围新增 P14", supplement["report"][SOURCE_POINTS_FIELD] == ["P12", "P13", "P14"])

    print("== 4. 签发确认实际采用的来源集合和影响范围 ==")
    issued, msg = svc.run_action(rid, "签发报告")
    check("签发成功", issued is not None and issued["status"] == "已签发", msg)
    basis = issued[BASIS_FIELD]
    check("签发冻结 3 条实际来源", basis["实际来源日志"] == [p12["id"], p13["id"], p14["id"]])
    check("签发冻结影响范围样点", basis["实际来源样点"] == ["P12", "P13", "P14"])
    check("签发依据含 3 个明细样点", len(basis["影响范围明细"]) == 3)
    check("两份并案批次都被采用", basis["并案批次"] == [receipt1["id"], supplement["receipt"]["id"]])

    print("== 5. 签发报告可回查全部实际来源 ==")
    sources = merge_service.report_sources(rid)
    check("回查标记为已签发", sources["已签发"] is True)
    check("回查来源明细为 3 条", len(sources["实际来源"]) == 3)
    check("回查样点含 P12/P13/P14",
          {item["样点编号"] for item in sources["实际来源"]} == {"P12", "P13", "P14"})
    marked = {row["id"]: row.get("疑点状态") for row in store.rows("patrol_record")}
    check("来源日志标记为已采用", all(marked[i] == "已采用" for i in (p12["id"], p13["id"], p14["id"])))
    check("越界日志 P20 未被并案标记", marked[p20["id"]] is None, str(marked[p20["id"]]))

    print("== 6. 结案后再补报：不能如期签发，需另开复核 ==")
    other = merge_service.submit_batch(["P20"], operator="乙队")
    check("邻片区 P20 独立成案，不并入北坡轮次",
          other["ok"] and other["report"]["id"] != rid
          and other["report"][SOURCE_IDS_FIELD] == [p20["id"]])
    check("北坡已签发报告来源不被邻片区污染",
          store.find("threat_assessment", rid)[BASIS_FIELD]["实际来源日志"]
          == [p12["id"], p13["id"], p14["id"]])
    p15 = create_patrol({"巡护路线": "R-北坡线", "巡护人员": "乙队", "发现情况": "结案后新情况",
                        "威胁类型": "盗猎", "巡护片区": "北坡片区", "样点编号": "P15"})
    mixed = merge_service.submit_batch(["P15", "P20"], operator="乙队")
    check("同批混入邻片区样点时越界条目被退回、合法条目仍接收",
          mixed["ok"]
          and any(r["ref"] == "P20" and "超出并案范围" in r["原因"] for r in mixed["rejected"])
          and [a["样点编号"] for a in mixed["accepted"]] == ["P15"])
    after = mixed
    check("结案后补报生成新一轮报告", after["ok"] and after["report"]["id"] != rid)
    new_rid = after["report"]["id"]
    check("新轮次不能如期签发", after["report"][READY_FIELD] is False)
    check("新轮次标记需另开复核", after["report"][REVIEW_FIELD] is True)
    check("回执处于需另开复核状态", after["receipt"]["status"] == "需另开复核")
    blocked, block_msg = ThreatAssessmentService().run_action(new_rid, "签发报告")
    check("复核前签发被拦截", blocked is None and "复核" in block_msg, block_msg)
    reviewed, review_msg = merge_service.complete_review(new_rid)
    check("完成复核后解除拦截", reviewed is not None and not reviewed[REVIEW_FIELD], review_msg)
    reissued, re_msg = ThreatAssessmentService().run_action(new_rid, "签发报告")
    check("复核后可正常签发", reissued is not None and reissued["status"] == "已签发", re_msg)
    check("新轮次来源仅 P15，不与上轮混算",
          reissued[BASIS_FIELD]["实际来源日志"] == [p15["id"]])

    print("== 7. 独立登记的威胁报告保持原来源和签发结果 ==")
    solo = create_threat({"评估对象": "独立事件X", "威胁类别": "栖息地破坏", "威胁程度": "中"})
    check("独立报告无并案轮次键", not solo.get("并案轮次键"))
    svc.run_action(solo["id"], "开始评估")
    solo_issued, solo_msg = svc.run_action(solo["id"], "签发报告")
    check("独立报告按原流程直接签发",
          solo_issued is not None and solo_issued["status"] == "已签发", solo_msg)
    solo_sources = merge_service.report_sources(solo["id"])
    check("回查标明独立登记来源", solo_sources["来源类型"] == "独立登记威胁报告"
          and solo_sources["实际来源"] == [])

    print("== 8. 无依据的并案项目不能结案 ==")
    empty = merge_service.submit_batch([])
    check("空批次被拒绝", not empty["ok"])
    ghost = merge_service.submit_batch(["P999"])
    check("不存在样点不产生报告", not ghost["ok"])

    print("== 9. 结案后同一日志再次提交：进入新一轮，不污染上轮依据 ==")
    re_round = merge_service.submit_batch(["P12"], operator="甲队", remark="新一轮同点再报")
    check("同日志可在新一轮受理", re_round["ok"], re_round["message"])
    check("生成新的评估轮次", re_round["report"]["id"] != rid)
    check("新轮次来源重新计为 1 条",
          re_round["report"][SOURCE_IDS_FIELD] == [p12["id"]])
    check("上轮已签发依据保持 3 条不变",
          store.find("threat_assessment", rid)[BASIS_FIELD]["实际来源日志"]
          == [p12["id"], p13["id"], p14["id"]])
    p12_row = store.find("patrol_record", p12["id"])
    check("日志回执标记更新为最新批次",
          p12_row["并案回执"] == re_round["receipt"]["并案批次号"])
    check("新轮次因上轮已结案标记需复核", re_round["report"][REVIEW_FIELD] is True)

    print(f"\n结果：通过 {PASS} 项，失败 {FAIL} 项")
    return 1 if FAIL else 0


if __name__ == "__main__":
    raise SystemExit(main())
