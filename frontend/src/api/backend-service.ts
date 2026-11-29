import { request } from './client'
import { moduleMeta } from '@/data/modules'
import type {
  ActionResult,
  EntryRow,
  OverviewResult,
  PageResult,
  SourceTrace,
  SuspicionBatchResult,
  SuspicionRef,
} from '@/data/types'

export { moduleMeta }

export async function listEntries(
  key: string,
  filters: Record<string, string> = {},
): Promise<PageResult> {
  const query = new URLSearchParams(filters)
  query.set('size', '200')
  const items: EntryRow[] = []
  for (let page = 1; ; page++) {
    query.set('page', String(page))
    const response = await request(`/api/${key}?${query}`)
    if (!response.ok) throw new Error('业务数据读取失败')
    const result: PageResult = await response.json()
    items.push(...result.items)
    if (!result.items.length || items.length >= result.total) {
      return { ...result, items, total: items.length }
    }
  }
}

export async function createEntry(
  key: string,
  values: Record<string, string>,
): Promise<ActionResult> {
  const response = await request(`/api/${key}`, {
    method: 'POST',
    body: JSON.stringify({ values }),
  })
  return await response.json()
}

export async function runAction(
  key: string,
  id: number,
  action: string,
): Promise<ActionResult> {
  const response = await request(`/api/${key}/${id}/actions`, {
    method: 'POST',
    body: JSON.stringify({ action }),
  })
  return await response.json()
}

export async function downloadEntries(
  key: string,
  filters: Record<string, string> = {},
): Promise<void> {
  const query = new URLSearchParams(filters).toString()
  const response = await request(`/api/${key}/export?${query}`)
  if (!response.ok) throw new Error('业务数据导出失败')
  const url = URL.createObjectURL(await response.blob())
  const anchor = document.createElement('a')
  anchor.href = url
  anchor.download = `${key}.csv`
  document.body.appendChild(anchor)
  anchor.click()
  document.body.removeChild(anchor)
  URL.revokeObjectURL(url)
}

export async function loadOverview(): Promise<OverviewResult> {
  const response = await request('/api/overview')
  if (!response.ok) throw new Error('运营概览读取失败')
  return await response.json()
}

/** 成批提交疑点：references 可混合巡护日志 id 与样点编号（如 P12）。 */
export async function submitSuspicionBatch(
  references: SuspicionRef[],
  extra: { operator?: string; targetReportId?: number; remark?: string } = {},
): Promise<SuspicionBatchResult> {
  const response = await request('/api/patrol_record/suspicions/batch', {
    method: 'POST',
    body: JSON.stringify({
      references: references.map(String),
      operator: extra.operator ?? '',
      target_report_id: extra.targetReportId ?? null,
      remark: extra.remark ?? '',
    }),
  })
  if (!response.ok) throw new Error('疑点并案提交失败')
  return await response.json()
}

export async function listReceipts(): Promise<{ items: EntryRow[]; total: number }> {
  const response = await request('/api/suspicion_merge/receipts')
  if (!response.ok) throw new Error('并案回执读取失败')
  return await response.json()
}

export async function fetchReportSources(reportId: number): Promise<SourceTrace> {
  const response = await request(`/api/threat_assessment/${reportId}/sources`)
  if (!response.ok) throw new Error('报告来源回查失败')
  return await response.json()
}

export async function completeReportReview(reportId: number): Promise<ActionResult> {
  const response = await request(`/api/threat_assessment/${reportId}/review`, {
    method: 'POST',
  })
  return await response.json()
}
