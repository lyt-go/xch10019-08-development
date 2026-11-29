# 野生动物追踪与研究系统

生态学家、野外考察队员和数据分析师共同追踪野生动物活动轨迹，记录行为观测数据，分析种群迁徙规律后按研究周期汇总报告。

界面使用 Vue 3 + Vite + TypeScript，服务使用 FastAPI（Python）。
两边各自独立启动，前端 dev server 已关掉自动打开页面，启动后按终端打印的地址手工打开。

## 目录结构

```text
.
├── frontend/                 Vue 3 + Vite + TypeScript 前端
│   ├── src/views/WorkbenchView.vue|tsx  全部模块共享工作台
│   ├── src/data/modules.ts              18个业务模块配置
│   ├── src/api/              统一请求封装
│   └── vite.config.ts        dev server 配置（open: false）
├── backend/                  FastAPI（Python） 后端
│   ├── app/routers/resource.py  通用查询/导出/登记/动作接口
│   ├── app/services/<key>.py    每个模块独立领域逻辑
│   ├── app/services/base.py     共享服务骨架
│   └── app/store.py          内存数据仓库与示例数据
├── .gitignore
└── docker-compose.yml
```

## 启动

### 后端

```bash
cd backend
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
./run.sh
```

健康检查：`curl http://127.0.0.1:8000/api/health`

### 前端

```bash
cd frontend
npm ci
npm run dev
```

前端默认监听 `http://127.0.0.1:5173/`，dev server 不会自动打开浏览器，
需要自己访问。`/api` 由 vite 代理到后端 `http://127.0.0.1:8000`。

## 业务模块

| 模块 | 目录 | 业务对象 | 主要字段 |
| --- | --- | --- | --- |
| 物种登记 | `species_register` | 物种档案 | 物种名称、保护等级、分布区域 |
| 追踪设备 | `tracking_device` | 设备档案 | 设备编号、设备类型、佩戴对象 |
| 位置记录 | `location_record` | 位置数据 | 设备编号、经纬度、海拔高度 |
| 行为观测 | `behavior_observe` | 观测记录 | 观测对象、行为类型、起止时间 |
| 栖息地调查 | `habitat_survey` | 调查数据 | 调查区域、植被类型、水源距离 |
| 种群普查 | `population_census` | 普查记录 | 普查区域、目标物种、调查方法 |
| 迁徙路线 | `migration_track` | 迁徙路径 | 追踪个体、起点区域、途经区域 |
| 救护记录 | `rescue_record` | 救护档案 | 救护对象、发现地点、伤病情況 |
| 遗传样本 | `genetic_sample` | 样本档案 | 样本编号、来源个体、样本类型 |
| 巡护记录 | `patrol_record` | 巡护日志 | 巡护路线、巡护人员、发现情况、威胁类型、巡护片区、样点编号 |
| 影像档案 | `photo_archive` | 影像记录 | 拍摄对象、拍摄地点、影像类型 |
| 研究成果 | `research_output` | 研究产出 | 成果标题、研究主题、作者团队 |
| 威胁评估 | `threat_assessment` | 评估报告 | 评估对象、威胁类别、威胁程度、影响范围、实际来源 |
| 疑点并案回执 | `suspicion_merge` | 并案回执 | 批次号、巡护片区、威胁类别、提交样点、接收日志、复核状态 |
| 装备管理 | `equipment_mgmt` | 装备档案 | 装备名称、装备类型、购入日期 |
| 公众宣教 | `public_education` | 宣教资料 | 资料名称、宣教主题、目标受众 |
| 合作项目 | `cooperation_project` | 项目档案 | 项目名称、合作机构、项目周期 |
| 数据分析 | `data_analysis` | 分析记录 | 分析主题、数据来源、分析方法 |
| 年度总结 | `annual_summary` | 总结报告 | 报告年份、覆盖物种、主要发现 |

## 约定

- 全部模块共享`frontend/src/views/WorkbenchView.vue|tsx`和一套资源路由。
- 各模块的校验和状态流转位于对应的服务文件中。
- 列表接口统一返回 `{ items, total, page, size }`，动作接口统一返回 `{ ok, message }`。
- 状态流转只允许在 `app/services` 里改，路由层不做业务判断。

## 疑点并案

巡护人员可在「巡护记录」勾选多条日志成批提交疑点，由并案领域服务生成回执并汇入威胁评估。

- **并案范围**：仅限同一巡护片区、同一威胁类别；越界条目逐条退回并在回执中说明原因。
- **去重规则**：同一日志在同一轮评估中重复提交（批次内重复或再次提交）只计一次，来源集合与影响范围不重复累加。
- **评估轮次**：按「巡护片区 + 威胁类别」划分。报告未结案时补报进入同一轮、可如期签发；报告已签发后的补报自动开新一轮，回执标记「需另开复核」，复核前不能签发。
- **签发依据**：签发动作冻结实际采用的来源集合和影响范围，写入 `签发依据`；没有实际来源的并案项目不能结案。独立登记的威胁报告没有轮次键，保持原来源与签发结果。
- **来源回查**：每份签发报告可通过来源回查接口查看全部实际来源。

专用接口（路由在通用资源路由之前注册）：

| 接口 | 说明 |
| --- | --- |
| `POST /api/patrol_record/suspicions/batch` | 成批提交疑点，`references` 可混合日志 id 与样点编号（如 `P12`） |
| `GET /api/suspicion_merge/receipts` | 并案回执列表 |
| `GET /api/suspicion_merge/receipts/{id}` | 回执详情 |
| `GET /api/threat_assessment/{id}/sources` | 评估报告全部实际来源回查 |
| `POST /api/threat_assessment/{id}/review` | 完成结案后补报的另开复核 |

## 核对脚本

```bash
cd backend
WORKBENCH_DB=runtime/verify.sqlite3 .venv/bin/python -I scripts/verify_merge.py   # 领域规则（51 项）
WORKBENCH_DB=runtime/http-verify.sqlite3 .venv/bin/python -I scripts/verify_http.py  # HTTP 路由
```
