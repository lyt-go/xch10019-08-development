<template>
  <section class="page" :data-module="meta.key">
    <header class="page-head">
      <div>
        <h2>{{ meta.name }}</h2>
        <p class="page-desc">{{ meta.desc }}</p>
      </div>
      <div class="page-actions">
        <button v-if="!meta.noCreate" class="btn primary" data-testid="open-create" type="button" @click="openCreate">
          登记{{ meta.entity }}
        </button>
        <button class="btn" data-testid="export" type="button" @click="exportRows">
          导出{{ meta.name }}清单
        </button>
      </div>
    </header>

    <div class="stat-row">
      <article v-for="item in stats" :key="item.label" class="stat-card">
        <span class="stat-label">{{ item.label }}</span>
        <strong class="stat-value">{{ item.value }}</strong>
      </article>
    </div>

    <p class="status-legend">
      <span v-for="item in statusSummary" :key="item.status" class="legend-item">
        {{ item.status }}：{{ item.count }}
      </span>
    </p>

    <form class="filter-bar" @submit.prevent="reload">
      <label v-for="field in filterFields" :key="field" class="filter-item">
        <span>{{ field }}</span>
        <input v-model="filters[field]" :data-testid="`filter-${field}`" :placeholder="`按${field}检索`" />
      </label>
      <button class="btn" data-testid="query" type="submit">查询</button>
      <button class="btn ghost" data-testid="reset" type="button" @click="resetFilters">重置条件</button>
    </form>

    <div v-if="meta.batchSuspicion" class="batch-bar" data-testid="batch-bar">
      <span>已勾选 <strong>{{ selectedIds.size }}</strong> 条巡护日志</span>
      <button
        class="btn primary"
        data-testid="batch-submit"
        type="button"
        :disabled="!selectedIds.size || submitting"
        @click="submitBatch"
      >
        {{ submitting ? '提交中…' : '成批提交疑点并案' }}
      </button>
      <button class="btn ghost" type="button" :disabled="!selectedIds.size" @click="selectedIds.clear()">
        清空选择
      </button>
      <span class="batch-hint">并案仅限同一巡护片区和同一威胁类别；重复提交不会重复计算来源。</span>
    </div>

    <div class="table-scroll"><table class="data-table">
      <thead>
        <tr>
          <th v-if="meta.batchSuspicion" class="col-check">选择</th>
          <th v-for="column in meta.fields" :key="column">{{ column }}</th>
          <th v-if="meta.batchSuspicion">疑点状态</th>
          <th v-if="meta.sourceTrace">并案状态</th>
          <th>当前状态</th>
          <th>可执行动作</th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="row in rows" :key="String(row.id)" :data-testid="`row-${row.id}`" :data-status="String(row.status)">
          <td v-if="meta.batchSuspicion" class="col-check">
            <input
              type="checkbox"
              :data-testid="`select-${row.id}`"
              :checked="selectedIds.has(Number(row.id))"
              @change="toggleSelect(Number(row.id))"
            />
          </td>
          <td v-for="column in meta.fields" :key="column">{{ row[column] ?? '—' }}</td>
          <td v-if="meta.batchSuspicion">
            <span v-if="row['疑点状态']" class="tag" :data-testid="`suspect-${row.id}`">{{ row['疑点状态'] }}</span>
            <span v-else>—</span>
          </td>
          <td v-if="meta.sourceTrace" class="merge-cell">
            <span v-if="row['需另开复核']" class="tag warn" data-testid="need-review">需另开复核</span>
            <span v-else-if="row['可如期签发']" class="tag ok">可如期签发</span>
            <span v-else-if="row['并案轮次键']" class="tag">并案在途</span>
            <span v-else class="tag muted">独立登记</span>
          </td>
          <td>{{ row.status }}</td>
          <td class="row-actions">
            <button
              v-for="action in meta.actions"
              :key="action"
              class="link"
              type="button"
              :data-testid="`action-${row.id}-${action}`"
              @click="runAction(action, row)"
            >
              {{ action }}
            </button>
            <button
              v-if="meta.sourceTrace && row['并案轮次键']"
              class="link"
              type="button"
              :data-testid="`sources-${row.id}`"
              @click="openSources(Number(row.id))"
            >
              来源回查
            </button>
            <button
              v-if="meta.sourceTrace && row['需另开复核']"
              class="link"
              type="button"
              :data-testid="`review-${row.id}`"
              @click="resolveReview(Number(row.id))"
            >
              完成复核
            </button>
          </td>
        </tr>
        <tr v-if="!rows.length">
          <td :colspan="tableColspan" class="empty-state">
            暂无{{ meta.name }}数据，可先登记{{ meta.entity }}
          </td>
        </tr>
      </tbody>
    </table></div>

    <div v-if="showCreate" class="modal-backdrop" data-testid="create-modal">
      <form class="modal" @submit.prevent="submitCreate">
        <h3>登记{{ meta.entity }}</h3>
        <label v-for="field in meta.fields" :key="field" class="create-field">
          <span>{{ field }}</span>
          <input v-model="createValues[field]" :data-testid="`create-${field}`" :required="meta.fields.slice(0, 3).includes(field)" />
        </label>
        <div class="page-actions">
          <button class="btn" type="button" @click="showCreate = false">取消</button>
          <button class="btn primary" data-testid="submit-create" type="submit" :disabled="creating">
            {{ creating ? '提交中…' : '确认登记' }}
          </button>
        </div>
      </form>
    </div>

    <div v-if="batchResult" class="modal-backdrop" data-testid="batch-result">
      <div class="modal">
        <h3>疑点并案回执</h3>
        <p :class="batchResult.ok ? 'ok-text' : 'error-text'">{{ batchResult.message }}</p>
        <template v-if="batchResult.receipt">
          <p>
            批次号 <strong>{{ batchResult.receipt['并案批次号'] }}</strong>，
            下一次评估入口：<strong>{{ batchResult['下一次评估入口'] }}</strong>
          </p>
          <p>
            <span :class="batchResult['可如期签发'] ? 'tag ok' : 'tag warn'">
              {{ batchResult['可如期签发'] ? '可如期签发' : '暂不可如期签发' }}
            </span>
            <span v-if="batchResult['需另开复核']" class="tag warn">需另开复核</span>
          </p>
        </template>
        <div v-if="batchResult.accepted?.length" class="result-block">
          <h4>接收 {{ batchResult.accepted.length }} 条</h4>
          <ul>
            <li v-for="item in batchResult.accepted" :key="item.ref">
              {{ item.ref }}（巡护日志#{{ item.日志 }}，{{ item.巡护片区 }} / {{ item.威胁类别 }}）
            </li>
          </ul>
        </div>
        <div v-if="batchResult.rejected?.length" class="result-block">
          <h4>退回 {{ batchResult.rejected.length }} 条</h4>
          <ul>
            <li v-for="item in batchResult.rejected" :key="item.ref">{{ item.ref }}：{{ item.原因 }}</li>
          </ul>
        </div>
        <div class="page-actions">
          <button class="btn primary" type="button" @click="closeBatchResult">知道了</button>
        </div>
      </div>
    </div>

    <div v-if="sourceTrace" class="modal-backdrop" data-testid="source-trace">
      <div class="modal">
        <h3>评估报告#{{ sourceTrace.报告 }} 实际来源回查</h3>
        <p>
          来源类型：<strong>{{ sourceTrace.来源类型 }}</strong>，
          <span :class="sourceTrace.已签发 ? 'tag ok' : 'tag'">
            {{ sourceTrace.已签发 ? '已签发（依据已冻结）' : '评估在途' }}
          </span>
          <span v-if="sourceTrace.需另开复核" class="tag warn">需另开复核：{{ sourceTrace.复核提示 }}</span>
        </p>
        <div v-if="sourceTrace.实际来源.length" class="result-block">
          <h4>全部实际来源（{{ sourceTrace.实际来源.length }} 条）</h4>
          <ul>
            <li v-for="item in sourceTrace.实际来源" :key="item.日志">
              巡护日志#{{ item.日志 }} / 样点 {{ item.样点编号 }}（{{ item.巡护片区 }}，{{ item.威胁类别 }}）：{{ item.发现情况 }}
            </li>
          </ul>
        </div>
        <p v-else class="error-text">该报告没有可回查的并案来源，无依据项目不算结案。</p>
        <div class="page-actions">
          <button class="btn primary" type="button" @click="sourceTrace = null">关闭</button>
        </div>
      </div>
    </div>

    <footer class="page-foot">
      <span>共 {{ total }} 条{{ meta.name }}记录</span>
      <span v-if="errorMessage" class="error-text">{{ errorMessage }}</span>
    </footer>
  </section>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'

import {
  completeReportReview,
  createEntry,
  downloadEntries,
  fetchReportSources,
  listEntries,
  moduleMeta,
  runAction as applyAction,
  submitSuspicionBatch,
} from '@/api/backend-service'
import type { EntryRow, SourceTrace, SuspicionBatchResult } from '@/data/types'

const props = defineProps<{ moduleKey: string }>()
const meta = moduleMeta(props.moduleKey)
const rows = ref<EntryRow[]>([])
const total = ref(0)
const errorMessage = ref('')
const filters = ref<Record<string, string>>({})
const filterFields = meta.fields.slice(0, 3)
const showCreate = ref(false)
const creating = ref(false)
const createValues = ref<Record<string, string>>({})
const selectedIds = ref<Set<number>>(new Set())
const submitting = ref(false)
const batchResult = ref<SuspicionBatchResult | null>(null)
const sourceTrace = ref<SourceTrace | null>(null)

const tableColspan = computed(
  () =>
    meta.fields.length +
    2 +
    (meta.batchSuspicion ? 1 : 0) +
    (meta.sourceTrace ? 1 : 0),
)
const stats = computed(() => [
  { label: meta.metrics[0], value: total.value },
  { label: meta.metrics[1], value: rows.value.filter((row) => row.status === meta.statuses[1]).length },
  {
    label: meta.metrics[2],
    value: rows.value.filter((row) => row.status === (meta.statuses.includes('已确认') ? '已确认' : meta.statuses[meta.statuses.length - 1])).length,
  },
])
const statusSummary = computed(() =>
  meta.statuses.map((status) => ({
    status,
    count: rows.value.filter((row) => String(row.status) === status).length,
  })),
)

function resetFilters() {
  filters.value = {}
  void reload()
}

async function exportRows() {
  errorMessage.value = ''
  try {
    await downloadEntries(meta.key, filters.value)
  } catch (error) {
    errorMessage.value = error instanceof Error ? error.message : '导出失败'
  }
}

function openCreate() {
  createValues.value = Object.fromEntries(meta.fields.map((field) => [field, '']))
  errorMessage.value = ''
  showCreate.value = true
}

async function submitCreate() {
  creating.value = true
  errorMessage.value = ''
  try {
    const result = await createEntry(meta.key, createValues.value)
    if (!result.ok) throw new Error(result.message)
    showCreate.value = false
    await reload()
  } catch (error) {
    errorMessage.value = error instanceof Error ? error.message : '登记失败'
  } finally {
    creating.value = false
  }
}

async function runAction(action: string, row: EntryRow) {
  errorMessage.value = ''
  try {
    const result = await applyAction(meta.key, Number(row.id), action)
    if (!result.ok) throw new Error(result.message)
    await reload()
  } catch (error) {
    errorMessage.value = error instanceof Error ? error.message : '操作失败'
  }
}

function toggleSelect(id: number) {
  const next = new Set(selectedIds.value)
  if (next.has(id)) next.delete(id)
  else next.add(id)
  selectedIds.value = next
}

async function submitBatch() {
  submitting.value = true
  errorMessage.value = ''
  try {
    batchResult.value = await submitSuspicionBatch([...selectedIds.value])
    selectedIds.value = new Set()
    await reload()
  } catch (error) {
    errorMessage.value = error instanceof Error ? error.message : '疑点并案提交失败'
  } finally {
    submitting.value = false
  }
}

function closeBatchResult() {
  batchResult.value = null
}

async function openSources(reportId: number) {
  errorMessage.value = ''
  try {
    sourceTrace.value = await fetchReportSources(reportId)
  } catch (error) {
    errorMessage.value = error instanceof Error ? error.message : '来源回查失败'
  }
}

async function resolveReview(reportId: number) {
  errorMessage.value = ''
  try {
    const result = await completeReportReview(reportId)
    if (!result.ok) throw new Error(result.message)
    await reload()
    await openSources(reportId)
  } catch (error) {
    errorMessage.value = error instanceof Error ? error.message : '复核处理失败'
  }
}

let requestNumber = 0
async function reload() {
  const current = ++requestNumber
  errorMessage.value = ''
  try {
    const payload = await listEntries(meta.key, filters.value)
    if (current !== requestNumber) return
    rows.value = payload.items
    total.value = payload.total
    selectedIds.value = new Set(
      [...selectedIds.value].filter((id) => rows.value.some((row) => Number(row.id) === id)),
    )
  } catch (error) {
    if (current === requestNumber) errorMessage.value = error instanceof Error ? error.message : '业务列表读取失败'
  }
}

onMounted(reload)
</script>
