/** 工作台的记录、分页结果与操作回执。 */

export type EntryRow = {
  id: number
  status: string
  pending: boolean
  abnormal: boolean
  [field: string]: string | number | boolean | object | null
}

export type SuspicionRef = string | number

export type SuspicionBatchResult = {
  ok: boolean
  message: string
  receipt?: EntryRow
  report?: EntryRow
  accepted?: { ref: string; 日志: number; 样点编号: string; 巡护片区: string; 威胁类别: string }[]
  rejected?: { ref: string; 原因: string }[]
  可如期签发?: boolean
  需另开复核?: boolean
  下一次评估入口?: string
}

export type SourceTrace = {
  报告: number
  来源类型: string
  已签发: boolean
  实际来源: { 日志: number; 样点编号: string; 巡护片区: string; 威胁类别: string; 发现情况: string }[]
  签发依据?: EntryRow
  可如期签发?: boolean
  需另开复核?: boolean
  复核提示?: string
  并案批次?: number[]
}

export type ModuleMeta = {
  key: string
  name: string
  entity: string
  desc: string
  fields: string[]
  statuses: string[]
  actions: string[]
  actionTargets: Record<string, string>
  hold?: { action: string; source: string; match_field: string; source_status: string; message: string } | null
  metrics: string[]
  /** 巡护记录模块：展示多选与成批提交疑点入口。 */
  batchSuspicion?: boolean
  /** 威胁评估模块：展示来源回查与补报复核入口。 */
  sourceTrace?: boolean
  /** 回执类模块：不开放手工登记，只由领域动作生成。 */
  noCreate?: boolean
}

export type PageResult = {
  items: EntryRow[]
  total: number
  page: number
  size: number
}

export type ActionResult = {
  ok: boolean
  message: string
}

export type OverviewResult = {
  cards: { label: string; value: number }[]
  modules: { name: string; created: number; pending: number; abnormal: number }[]
}
