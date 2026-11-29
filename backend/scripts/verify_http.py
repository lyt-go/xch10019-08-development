"""HTTP 层核对：覆盖批量并案、回执、来源回查、复核与通用资源路由共存。"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.getcwd())

from fastapi.testclient import TestClient  # noqa: E402

from app.main import app  # noqa: E402

client = TestClient(app)
failures = []


def check(name: str, condition: bool, detail: str = "") -> None:
    print(("  ✓ " if condition else "  ✗ ") + name + ("" if condition else f" {detail}"))
    if not condition:
        failures.append(name)


def create(module: str, values: dict) -> dict:
    resp = client.post(f"/api/{module}", json={"values": values})
    body = resp.json()
    assert body["ok"], body
    return body["entry"]


def main() -> int:
    print("== 健康检查与模块表 ==")
    check("health 正常", client.get("/api/health").json()["ok"] is True)
    keys = {m["name"] for m in client.get("/api/overview").json()["modules"]}
    check("并案模块已注册", "suspicion_merge" in keys, str(keys))

    print("== 准备样点 ==")
    for point, area in (("P12", "北坡片区"), ("P13", "北坡片区"),
                        ("P14", "北坡片区"), ("P20", "南坡片区")):
        create("patrol_record", {
            "巡护路线": "R1", "巡护人员": "甲队", "发现情况": f"疑点{point}",
            "威胁类型": "盗猎", "巡护片区": area, "样点编号": point,
        })

    print("== POST /api/patrol_record/suspicions/batch ==")
    resp = client.post("/api/patrol_record/suspicions/batch",
                       json={"references": ["P12", "P13", "P12", "P20"], "operator": "甲队"})
    check("路由命中并案接口而非通配资源路由", resp.status_code == 200, str(resp.status_code))
    body = resp.json()
    check("接收两条", [a["样点编号"] for a in body["accepted"]] == ["P12", "P13"])
    check("重复与越界各退回一条",
          {r["ref"] for r in body["rejected"]} == {"P12", "P20"})
    rid = body["report"]["id"]
    check("可如期签发", body["可如期签发"] is True and body["需另开复核"] is False)

    print("== 评估中补报 P14 ==")
    client.post(f"/api/threat_assessment/{rid}/actions", json={"action": "开始评估"})
    sup = client.post("/api/patrol_record/suspicions/batch",
                      json={"references": ["P14"], "operator": "乙队"}).json()
    check("补报同轮接收", sup["ok"] and sup["report"]["id"] == rid)
    check("补报后影响范围含三个样点",
          sup["report"]["并案样点"] == ["P12", "P13", "P14"])

    print("== 签发与来源回查 ==")
    issue = client.post(f"/api/threat_assessment/{rid}/actions", json={"action": "签发报告"})
    check("签发成功", issue.json()["entry"]["status"] == "已签发", issue.text)
    sources = client.get(f"/api/threat_assessment/{rid}/sources").json()
    check("回查全部实际来源",
          sources["已签发"] and {s["样点编号"] for s in sources["实际来源"]}
          == {"P12", "P13", "P14"})

    print("== 回执列表/详情 ==")
    receipts = client.get("/api/suspicion_merge/receipts").json()
    check("回执总数为 2", receipts["total"] == 2, str(receipts["total"]))
    receipt_id = receipts["items"][0]["id"]
    check("回执详情可取", client.get(f"/api/suspicion_merge/receipts/{receipt_id}").status_code == 200)
    check("缺失回执返回 404",
          client.get("/api/suspicion_merge/receipts/9999").status_code == 404)
    generic = client.get("/api/suspicion_merge?size=10").json()
    check("回执模块通用分页接口可用", generic["total"] == 2)
    refused = client.post("/api/suspicion_merge", json={"values": {}}).json()
    check("回执禁止手工登记", not refused["ok"] and "成批提交疑点" in refused["message"], refused.get("message", ""))
    no_action = client.post(f"/api/suspicion_merge/{receipt_id}/actions",
                            json={"action": "x"}).json()
    check("回执没有可执行动作", not no_action["ok"])

    print("== 结案后补报与另开复核 ==")
    create("patrol_record", {"巡护路线": "R1", "巡护人员": "乙队", "发现情况": "新疑点P15",
                             "威胁类型": "盗猎", "巡护片区": "北坡片区", "样点编号": "P15"})
    late = client.post("/api/patrol_record/suspicions/batch",
                       json={"references": ["P15"]}).json()
    new_rid = late["report"]["id"]
    check("补报标记需复核", late["需另开复核"] is True and late["可如期签发"] is False)
    blocked = client.post(f"/api/threat_assessment/{new_rid}/actions", json={"action": "签发报告"})
    check("复核前签发被拦截", blocked.json()["ok"] is False)
    review = client.post(f"/api/threat_assessment/{new_rid}/review")
    check("复核接口成功", review.json()["ok"], review.text)
    check("复核后签发成功",
          client.post(f"/api/threat_assessment/{new_rid}/actions",
                      json={"action": "签发报告"}).json()["entry"]["status"] == "已签发")

    print("== 通用资源接口仍可用 ==")
    check("巡护日志分页正常", client.get("/api/patrol_record?size=5").json()["total"] >= 5)
    check("评估报告分页正常", client.get("/api/threat_assessment").status_code == 200)
    solo = create("threat_assessment", {"评估对象": "独立事件", "威胁类别": "栖息地破坏", "威胁程度": "低"})
    client.post(f"/api/threat_assessment/{solo['id']}/actions", json={"action": "开始评估"})
    solo_issue = client.post(f"/api/threat_assessment/{solo['id']}/actions",
                             json={"action": "签发报告"}).json()
    check("独立报告原流程签发", solo_issue["entry"]["status"] == "已签发")

    print(f"\n结果：失败 {len(failures)} 项")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
