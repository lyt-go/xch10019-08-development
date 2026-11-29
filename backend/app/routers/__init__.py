"""业务路由汇总：所有模块共用一套资源路由，由领域服务完成分派。"""
from __future__ import annotations

from app.routers import resource, suspicion

# 并案专用路由含固定路径，必须放在通配的资源路由之前，否则会被 /api/{module} 抢先匹配。
ROUTERS = [suspicion, resource]
