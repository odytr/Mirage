<template>
  <AppLayout>
    <div class="p-6 space-y-6">

      <!-- Header -->
      <div>
        <h1 class="text-2xl font-bold text-gray-900 dark:text-slate-100">Daily Reports</h1>
        <p class="text-gray-500 dark:text-slate-400 text-sm mt-0.5">AI-generated threat digests - one per day.</p>
      </div>

      <!-- Date filter -->
      <div class="flex flex-wrap items-center gap-3">
        <select
          v-model="filterYear"
          @change="filterMonth = ''; fetchList()"
          class="text-sm px-3 py-1.5 rounded-lg border border-gray-300 dark:border-slate-600
                 bg-white dark:bg-surface-800 text-gray-700 dark:text-slate-300
                 focus:outline-none focus:border-accent-500 transition"
        >
          <option value="">All years</option>
          <option v-for="y in availableYears" :key="y" :value="y">{{ y }}</option>
        </select>

        <select
          v-model="filterMonth"
          @change="fetchList()"
          :disabled="!filterYear"
          class="text-sm px-3 py-1.5 rounded-lg border border-gray-300 dark:border-slate-600
                 bg-white dark:bg-surface-800 text-gray-700 dark:text-slate-300
                 focus:outline-none focus:border-accent-500 transition
                 disabled:opacity-40 disabled:cursor-not-allowed"
        >
          <option value="">All months</option>
          <option v-for="m in months" :key="m.value" :value="m.value">{{ m.label }}</option>
        </select>

        <button
          v-if="filterYear"
          @click="filterYear = ''; filterMonth = ''; fetchList()"
          class="text-xs text-gray-400 dark:text-slate-500 hover:text-gray-600 dark:hover:text-slate-300 transition"
        >Clear</button>

        <span class="text-xs text-gray-400 dark:text-slate-500 ml-auto">
          {{ reports.length }} report{{ reports.length !== 1 ? 's' : '' }}
        </span>
      </div>

      <!-- Loading -->
      <div v-if="listLoading" class="space-y-3">
        <div v-for="i in 4" :key="i" class="h-16 bg-gray-200 dark:bg-slate-700 animate-pulse" />
      </div>

      <!-- Empty -->
      <div
        v-else-if="!reports.length"
        class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 px-5 py-16 text-center"
      >
        <p class="text-gray-500 dark:text-slate-400 text-sm">No daily reports yet.</p>
        <p class="text-gray-300 dark:text-slate-600 text-xs mt-1">The AI engine writes one report per day after its first analysis cycle.</p>
      </div>

      <!-- Two-column layout: list + detail -->
      <div v-else class="flex gap-5 items-start">

        <!-- Report list -->
        <div class="w-72 flex-shrink-0 space-y-1.5">
          <button
            v-for="r in reports"
            :key="r.report_date"
            @click="selectReport(r.report_date)"
            class="w-full text-left px-4 py-3 border transition"
            :class="selectedDate === r.report_date
              ? 'border-accent-500 bg-accent-500/8 dark:bg-accent-500/10'
              : 'border-gray-200 dark:border-slate-700 bg-white dark:bg-surface-800 hover:border-gray-300 dark:hover:border-slate-600'"
          >
            <div class="flex items-center gap-2">
              <span
                class="flex-shrink-0 text-[10px] font-bold px-1.5 py-0.5 rounded-full"
                :class="riskClass(r.risk_level)"
              >
                {{ r.risk_level.toUpperCase() }}
              </span>
              <span class="text-xs font-mono text-gray-500 dark:text-slate-400">{{ r.report_date }}</span>
            </div>
            <p class="mt-1.5 text-xs text-gray-700 dark:text-slate-300 leading-snug line-clamp-2">{{ r.headline }}</p>
          </button>
        </div>

        <!-- Report detail -->
        <div class="flex-1 min-w-0 bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 overflow-hidden">

          <!-- Detail loading -->
          <div v-if="detailLoading" class="p-6 space-y-3">
            <div class="h-5 w-2/3 bg-gray-200 dark:bg-slate-700 rounded animate-pulse" />
            <div class="h-3 w-full bg-gray-200 dark:bg-slate-700 rounded animate-pulse" />
            <div class="h-3 w-5/6 bg-gray-200 dark:bg-slate-700 rounded animate-pulse" />
            <div class="h-3 w-4/5 bg-gray-200 dark:bg-slate-700 rounded animate-pulse" />
          </div>

          <!-- Detail content -->
          <div v-else-if="detail" class="p-6 space-y-5">

            <!-- Date bar + actions -->
            <div class="flex items-center justify-between">
              <div class="flex items-center gap-3">
                <span class="text-xs font-mono text-gray-400 dark:text-slate-500">{{ detail.report_date }}</span>
                <span
                  class="text-xs font-bold px-2 py-0.5 rounded-full"
                  :class="riskClass(detail.risk_level)"
                >
                  {{ detail.risk_level.toUpperCase() }}
                </span>
              </div>
              <div class="flex items-center gap-2">
                <button
                  v-if="auth.isAdmin"
                  @click="refreshReport"
                  :disabled="refreshing"
                  :class="detail.risk_level === 'heartbeat'
                    ? 'border-amber-500/40 text-amber-400 hover:bg-amber-500/10'
                    : 'border-accent-500/40 text-accent-400 hover:bg-accent-500/10'"
                  :title="detail.risk_level === 'heartbeat'
                    ? 'Heartbeat report - regenerate with Gemini AI'
                    : 'Re-compute stats from current enrichment data'"
                  class="flex items-center gap-1.5 text-xs px-3 py-1.5 rounded-lg border disabled:opacity-50 disabled:cursor-wait transition"
                >
                  <svg class="w-3.5 h-3.5" :class="refreshing ? 'animate-spin' : ''" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
                    <path stroke-linecap="round" stroke-linejoin="round" d="M4 4v5h.582m15.356 2A8.001 8.001 0 004.582 9m0 0H9m11 11v-5h-.581m0 0a8.003 8.003 0 01-15.357-2m15.357 2H15" />
                  </svg>
                  {{ refreshing ? (detail.risk_level === 'heartbeat' ? 'Generating...' : 'Updating...') : (detail.risk_level === 'heartbeat' ? 'Generate Report' : 'Update') }}
                </button>
                <button
                  v-if="auth.canEdit"
                  @click="downloadReport"
                  :disabled="downloading"
                  class="flex items-center gap-1.5 text-xs px-3 py-1.5 rounded-lg border border-gray-200 dark:border-slate-600 text-gray-600 dark:text-slate-300 hover:bg-gray-50 dark:hover:bg-slate-700 disabled:opacity-50 disabled:cursor-wait transition"
                  title="Download as PDF"
                >
                  <svg class="w-3.5 h-3.5" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
                    <path stroke-linecap="round" stroke-linejoin="round" d="M4 16v1a3 3 0 003 3h10a3 3 0 003-3v-1m-4-4l-4 4m0 0l-4-4m4 4V4" />
                  </svg>
                  {{ downloading ? 'Generating...' : 'Download PDF' }}
                </button>
              </div>
            </div>

            <!-- Headline -->
            <p class="text-base font-semibold text-gray-900 dark:text-slate-100 leading-snug">{{ detail.headline }}</p>

            <!-- Analysis -->
            <div class="text-sm text-gray-700 dark:text-slate-300 leading-relaxed space-y-3">
              <p v-for="(para, i) in analysisParagraphs" :key="i">{{ para }}</p>
            </div>

            <!-- TTP badges -->
            <div v-if="detail.ttps?.length" class="flex flex-wrap gap-1.5">
              <a
                v-for="ttp in detail.ttps"
                :key="ttp.id"
                :href="mitreUrl(ttp.id)"
                target="_blank"
                rel="noopener noreferrer"
                :class="['text-[10px] px-2 py-0.5 rounded-full border font-mono cursor-pointer hover:opacity-80 transition', tacticColor(ttp.tactic)]"
                :title="ttp.tactic + ' - click to view on MITRE ATT&CK'"
                @click="logTtpClick(ttp)"
              >
                {{ ttp.id }} · {{ ttp.name }}
              </a>
            </div>

            <!-- Meta row -->
            <div class="flex flex-wrap gap-4 pt-4 border-t border-gray-200 dark:border-slate-700">
              <div v-for="m in detailMeta" :key="m.label" class="space-y-0.5">
                <p class="text-[10px] text-gray-400 dark:text-slate-500 uppercase tracking-wider">{{ m.label }}</p>
                <p class="text-xs text-gray-700 dark:text-slate-300">{{ m.value }}</p>
              </div>
            </div>

            <!-- IP Narratives section -->
            <div v-if="detail.narratives?.length" class="pt-2 border-t border-gray-200 dark:border-slate-700 space-y-3">
              <div class="flex items-center justify-between">
                <p class="text-xs font-semibold text-gray-500 dark:text-slate-400 uppercase tracking-wider">
                  Analyzed IPs ({{ detail.narratives.length }})
                </p>
                <button
                  @click="narrativesExpanded = !narrativesExpanded"
                  class="text-[10px] text-accent-500 hover:underline"
                >
                  {{ narrativesExpanded ? 'Collapse' : 'Expand' }}
                </button>
              </div>

              <div class="overflow-x-auto rounded-lg border border-gray-100 dark:border-slate-700">
                <table class="w-full text-xs">
                  <thead>
                    <tr class="bg-gray-50 dark:bg-slate-700/50">
                      <th class="text-left px-3 py-2 font-medium text-gray-500 dark:text-slate-400">IP</th>
                      <th class="text-left px-3 py-2 font-medium text-gray-500 dark:text-slate-400">Risk</th>
                      <th class="text-left px-3 py-2 font-medium text-gray-500 dark:text-slate-400 hidden sm:table-cell">Country</th>
                      <th class="text-left px-3 py-2 font-medium text-gray-500 dark:text-slate-400 hidden sm:table-cell">TTPs</th>
                    </tr>
                  </thead>
                  <tbody class="divide-y divide-gray-100 dark:divide-slate-700">
                    <template v-for="n in detail.narratives" :key="n.ip">
                      <tr
                        class="cursor-pointer hover:bg-gray-50 dark:hover:bg-slate-700/30 transition"
                        @click="toggleNarrative(n.ip)"
                      >
                        <td class="px-3 py-2 font-mono text-gray-800 dark:text-slate-200">{{ n.ip }}</td>
                        <td class="px-3 py-2">
                          <span :class="['text-[10px] font-bold px-1.5 py-0.5 rounded-full', riskClass(n.risk_level)]">
                            {{ n.risk_level?.toUpperCase() }}
                          </span>
                        </td>
                        <td class="px-3 py-2 hidden sm:table-cell text-xs text-gray-500 dark:text-slate-400">
                          {{ n.country || '-' }}
                        </td>
                        <td class="px-3 py-2 hidden sm:table-cell">
                          <div class="flex flex-wrap gap-1">
                            <a
                              v-for="ttp in (n.ttps || [])"
                              :key="ttp.id"
                              :href="mitreUrl(ttp.id)"
                              target="_blank"
                              rel="noopener noreferrer"
                              :class="['text-[10px] px-1.5 py-0.5 rounded-full border font-mono hover:opacity-80 transition', tacticColor(ttp.tactic)]"
                              :title="ttp.name + ' - ' + ttp.tactic"
                              @click.stop="logTtpClick(ttp)"
                            >
                              {{ ttp.id }}
                            </a>
                            <span v-if="!n.ttps?.length" class="text-gray-400 dark:text-slate-500">-</span>
                          </div>
                        </td>
                      </tr>
                      <!-- Expanded narrative row -->
                      <tr v-if="narrativesExpanded || expandedIp === n.ip" :key="n.ip + '-detail'">
                        <td colspan="3" class="px-3 pb-3 pt-1">
                          <p class="text-xs text-gray-600 dark:text-slate-400 leading-relaxed bg-gray-50 dark:bg-slate-700/40 rounded-lg p-3">
                            {{ n.analysis }}
                          </p>
                        </td>
                      </tr>
                    </template>
                  </tbody>
                </table>
              </div>
            </div>

          </div>

        </div>
      </div>

    </div>
  </AppLayout>
</template>

<script setup>
import { ref, computed, onMounted } from 'vue'
import AppLayout from '../components/AppLayout.vue'
import api from '../api/client.js'
import { useAuthStore } from '../stores/auth.js'
import { jsPDF } from 'jspdf'

const auth = useAuthStore()

const reports            = ref([])
const listLoading        = ref(true)
const selectedDate       = ref(null)
const detail             = ref(null)
const detailLoading      = ref(false)
const narrativesExpanded = ref(false)
const expandedIp         = ref(null)
const downloading        = ref(false)
const refreshing         = ref(false)
const filterYear  = ref('')
const filterMonth = ref('')

const availableYears = computed(() => {
  const start = 2026
  const end   = new Date().getFullYear()
  const years = []
  for (let y = end; y >= start; y--) years.push(y)
  return years
})

const months = [
  { value: '01', label: 'January'   },
  { value: '02', label: 'February'  },
  { value: '03', label: 'March'     },
  { value: '04', label: 'April'     },
  { value: '05', label: 'May'       },
  { value: '06', label: 'June'      },
  { value: '07', label: 'July'      },
  { value: '08', label: 'August'    },
  { value: '09', label: 'September' },
  { value: '10', label: 'October'   },
  { value: '11', label: 'November'  },
  { value: '12', label: 'December'  },
]

async function fetchList() {
  listLoading.value = true
  try {
    const params = { limit: 90 }
    if (filterYear.value) {
      const y = filterYear.value
      const m = filterMonth.value
      if (m) {
        // last day of the selected month
        const lastDay = new Date(y, parseInt(m), 0).getDate()
        params.from_date = `${y}-${m}-01`
        params.to_date   = `${y}-${m}-${String(lastDay).padStart(2, '0')}`
      } else {
        params.from_date = `${y}-01-01`
        params.to_date   = `${y}-12-31`
      }
    }
    const { data } = await api.get('/api/reports/', { params })
    reports.value = data
    console.log(`[Reports] Loaded ${data.length} report(s)`)
    if (data.length) selectReport(data[0].report_date)
  } catch (e) {
    console.error('[Reports] Failed to load report list:', e)
    reports.value = []
  } finally {
    listLoading.value = false
  }
}

async function selectReport(date) {
  if (selectedDate.value === date) return
  selectedDate.value = date
  detailLoading.value = true
  detail.value = null
  narrativesExpanded.value = false
  expandedIp.value = null
  try {
    const { data } = await api.get(`/api/reports/${date}`)
    detail.value = data
    console.log(`[Reports] Report ${date} loaded - risk: ${data.risk_level}, IPs: ${data.narratives?.length ?? 0}`)
  } catch (e) {
    console.error(`[Reports] Failed to load report ${date}:`, e)
    detail.value = null
  } finally {
    detailLoading.value = false
  }
}

function toggleNarrative(ip) {
  const next = expandedIp.value === ip ? null : ip
  console.log(`[Reports] IP narrative ${next ? 'expanded' : 'collapsed'}: ${ip}`)
  expandedIp.value = next
}

function mitreUrl(id) {
  if (!id) return '#'
  const parts = id.split('.')
  return parts.length === 2
    ? `https://attack.mitre.org/techniques/${parts[0]}/${parts[1]}/`
    : `https://attack.mitre.org/techniques/${id}/`
}

function logTtpClick(ttp) {
  console.log(`[Reports] TTP clicked: ${ttp.id} "${ttp.name}" (${ttp.tactic}) → ${mitreUrl(ttp.id)}`)
}

async function downloadReport() {
  const d = detail.value
  if (!d || downloading.value) return
  downloading.value = true
  console.log(`[Reports] PDF download started for report: ${d.report_date}`)

  try {
    const doc  = new jsPDF({ unit: 'mm', format: 'a4' })
    const pw   = doc.internal.pageSize.getWidth()
    const ph   = doc.internal.pageSize.getHeight()
    const ml   = 18   // left margin
    const mr   = 18   // right margin
    const tw   = pw - ml - mr
    let   y    = 20

    const RISK_COLORS = {
      critical: [239, 68, 68],
      high:     [249, 115, 22],
      medium:   [59, 130, 246],
      low:      [34, 197, 94],
    }
    const riskRgb = RISK_COLORS[d.risk_level] ?? [107, 114, 128]

    // Helpers
    function checkPage(needed = 8) {
      if (y + needed > ph - 15) {
        doc.addPage()
        y = 20
      }
    }

    function writeLine(text, fontSize, isBold, color) {
      doc.setFontSize(fontSize)
      doc.setFont('helvetica', isBold ? 'bold' : 'normal')
      if (color) doc.setTextColor(...color)
      else       doc.setTextColor(30, 30, 30)
      checkPage(fontSize * 0.5)
      doc.text(text, ml, y)
      y += fontSize * 0.45
    }

    function writeBlock(text, fontSize, color) {
      doc.setFontSize(fontSize)
      doc.setFont('helvetica', 'normal')
      if (color) doc.setTextColor(...color)
      else       doc.setTextColor(60, 60, 60)
      const lines = doc.splitTextToSize(text, tw)
      lines.forEach(line => {
        checkPage(fontSize * 0.45)
        doc.text(line, ml, y)
        y += fontSize * 0.45
      })
    }

    function drawDivider() {
      checkPage(6)
      doc.setDrawColor(210, 210, 210)
      doc.setLineWidth(0.3)
      doc.line(ml, y, pw - mr, y)
      y += 5
    }

    function sectionTitle(title) {
      y += 4
      checkPage(10)
      doc.setFontSize(10)
      doc.setFont('helvetica', 'bold')
      doc.setTextColor(80, 80, 80)
      doc.text(title.toUpperCase(), ml, y)
      y += 5
    }

    // Cover / header
    // Red accent bar
    doc.setFillColor(239, 68, 68)
    doc.rect(0, 0, pw, 6, 'F')

    // Title
    doc.setFontSize(20)
    doc.setFont('helvetica', 'bold')
    doc.setTextColor(20, 20, 20)
    doc.text('Mirage Threat Report', ml, y)
    y += 9

    // Date + risk badge
    doc.setFontSize(10)
    doc.setFont('helvetica', 'normal')
    doc.setTextColor(120, 120, 120)
    doc.text(d.report_date, ml, y)

    const badge = d.risk_level?.toUpperCase() ?? '-'
    const bw    = doc.getTextWidth(badge) + 6
    doc.setFillColor(...riskRgb)
    doc.roundedRect(pw - mr - bw, y - 4.5, bw, 6, 1.5, 1.5, 'F')
    doc.setTextColor(255, 255, 255)
    doc.setFontSize(8)
    doc.setFont('helvetica', 'bold')
    doc.text(badge, pw - mr - bw + 3, y)
    y += 6

    drawDivider()

    // Meta row
    const meta = [
      ['Generated',         d.analyzed_at ? formatTime(d.analyzed_at) : '-'],
      ['High+Critical IPs', String(d.top_ip_count ?? '-')],
      ['Narratives',        String(d.input_narratives ?? '-')],
      ['Campaigns',         String(d.input_campaigns ?? '-')],
    ]
    const colW = tw / meta.length
    meta.forEach(([label, value], i) => {
      const x = ml + i * colW
      doc.setFontSize(7)
      doc.setFont('helvetica', 'normal')
      doc.setTextColor(150, 150, 150)
      doc.text(label.toUpperCase(), x, y)
      doc.setFontSize(9)
      doc.setFont('helvetica', 'bold')
      doc.setTextColor(30, 30, 30)
      doc.text(value, x, y + 4.5)
    })
    y += 12
    drawDivider()

    // Headline
    sectionTitle('Headline')
    writeBlock(d.headline, 12, [20, 20, 20])
    y += 3

    // Executive Summary
    sectionTitle('Executive Summary')
    const paras = (d.analysis || '').split('\n\n').filter(Boolean)
    paras.forEach(p => {
      writeBlock(p, 9.5)
      y += 3
    })

    // MITRE ATT&CK TTPs
    if (d.ttps?.length) {
      drawDivider()
      sectionTitle('MITRE ATT&CK Techniques')
      d.ttps.forEach(t => {
        checkPage(7)
        doc.setFontSize(9)
        doc.setFont('helvetica', 'bold')
        doc.setTextColor(30, 30, 30)
        doc.text(`${t.id} · ${t.name}`, ml + 2, y)
        doc.setFont('helvetica', 'normal')
        doc.setFontSize(8)
        doc.setTextColor(120, 120, 120)
        doc.text(t.tactic ?? '', ml + 2 + doc.getTextWidth(`${t.id} · ${t.name}`) + 3, y)
        doc.setTextColor(99, 102, 241)
        doc.text(mitreUrl(t.id), pw - mr, y, { align: 'right' })
        y += 5.5
      })
    }

    // IP Narratives
    if (d.narratives?.length) {
      drawDivider()
      sectionTitle(`Analyzed IPs (${d.narratives.length})`)

      d.narratives.forEach(n => {
        checkPage(20)
        const nr = RISK_COLORS[n.risk_level] ?? [107, 114, 128]

        // IP + risk chip
        doc.setFontSize(10)
        doc.setFont('helvetica', 'bold')
        doc.setTextColor(20, 20, 20)
        doc.text(n.ip ?? '-', ml + 2, y)

        const chip  = (n.risk_level ?? '').toUpperCase()
        const chipW = doc.getTextWidth(chip) + 4
        doc.setFillColor(...nr)
        doc.roundedRect(pw - mr - chipW, y - 4, chipW, 5, 1, 1, 'F')
        doc.setTextColor(255, 255, 255)
        doc.setFontSize(7)
        doc.setFont('helvetica', 'bold')
        doc.text(chip, pw - mr - chipW + 2, y)
        y += 5

        // TTP IDs
        if (n.ttps?.length) {
          doc.setFontSize(7.5)
          doc.setFont('helvetica', 'normal')
          doc.setTextColor(99, 102, 241)
          doc.text('TTPs: ' + n.ttps.map(t => t.id).join(', '), ml + 2, y)
          y += 4.5
        }

        // Analysis text
        writeBlock(n.analysis ?? '', 8.5, [70, 70, 70])
        y += 4

        // Light rule between IPs
        doc.setDrawColor(230, 230, 230)
        doc.setLineWidth(0.2)
        doc.line(ml, y, pw - mr, y)
        y += 4
      })
    }

    // Captured Malware
    const malwareIps = (d.narratives || []).filter(n => n.malware_families?.length)
    if (malwareIps.length) {
      drawDivider()
      sectionTitle('Captured Malware')
      malwareIps.forEach(n => {
        checkPage(7)
        doc.setFontSize(9)
        doc.setFont('helvetica', 'bold')
        doc.setTextColor(30, 30, 30)
        doc.text(n.ip ?? '-', ml + 2, y)
        doc.setFont('helvetica', 'normal')
        doc.setFontSize(8.5)
        doc.setTextColor(239, 68, 68)
        doc.text('  ' + (n.malware_families || []).join(', '), ml + 2 + doc.getTextWidth(n.ip ?? '-'), y)
        y += 5.5
      })
    }

    // Footer on every page
    const pages = doc.internal.getNumberOfPages()
    for (let i = 1; i <= pages; i++) {
      doc.setPage(i)
      doc.setFontSize(7)
      doc.setFont('helvetica', 'normal')
      doc.setTextColor(180, 180, 180)
      doc.text('Mirage Honeypot Intelligence Platform', ml, ph - 8)
      doc.text(`Page ${i} / ${pages}`, pw - mr, ph - 8, { align: 'right' })
    }

    doc.save(`mirage-report-${d.report_date}.pdf`)
    console.log(`[Reports] PDF saved: mirage-report-${d.report_date}.pdf (${pages} page(s))`)
  } catch (e) {
    console.error('[Reports] PDF generation failed:', e)
  } finally {
    downloading.value = false
  }
}

async function refreshReport() {
  const d = detail.value
  if (!d || refreshing.value) return
  refreshing.value = true
  try {
    const isHeartbeat = d.risk_level === 'heartbeat'
    const endpoint = isHeartbeat
      ? `/api/reports/${d.report_date}/regenerate`
      : `/api/reports/${d.report_date}/refresh`
    const { data: updated } = await api.post(endpoint)
    // For regenerate the full new doc is returned directly;
    // for refresh only the updated fields are returned so we reload.
    if (isHeartbeat) {
      detail.value = updated
      // Also update the list entry so the sidebar badge reflects the new risk level
      const idx = reports.value.findIndex(r => r.report_date === d.report_date)
      if (idx >= 0) {
        reports.value[idx] = { ...reports.value[idx], ...updated }
      }
    } else {
      detailLoading.value = true
      const { data } = await api.get(`/api/reports/${d.report_date}`)
      detail.value = data
    }
  } catch (e) {
    console.error('[Reports] Refresh/regenerate failed:', e)
  } finally {
    refreshing.value    = false
    detailLoading.value = false
  }
}

const analysisParagraphs = computed(() =>
  detail.value?.analysis?.split('\n\n').filter(Boolean) ?? []
)

const detailMeta = computed(() => {
  const d = detail.value
  if (!d) return []
  const narratives    = d.narratives ?? []
  const narrativeCount = narratives.length
  const highCritCount  = narratives.filter(n => n.risk_level === 'high' || n.risk_level === 'critical').length
  const topCountry = d.top_countries?.find(c => c.country && c.country !== 'Unknown')?.country
    ?? (d.top_countries?.length ? d.top_countries[0].country : '-')
  return [
    { label: 'High+Critical IPs', value: highCritCount || d.top_ip_count || '-' },
    { label: 'Narratives',        value: narrativeCount || d.input_narratives || '-' },
    { label: 'Campaigns',         value: d.input_campaigns ?? '-' },
    { label: 'Top Country',       value: topCountry },
    { label: 'Generated',         value: d.analyzed_at ? formatTime(d.analyzed_at) : '-' },
  ]
})

function riskClass(level) {
  const map = {
    critical: 'bg-danger-500/20 text-danger-400 border border-danger-500/30',
    high:     'bg-warning-500/20 text-warning-400 border border-warning-500/30',
    medium:   'bg-orange-500/20 text-orange-400 border border-orange-500/30',
    low:      'bg-success-500/20 text-success-400 border border-success-500/30',
  }
  return map[level] ?? 'bg-gray-100 dark:bg-slate-700 text-gray-500 dark:text-slate-400 border border-gray-300 dark:border-slate-600'
}

function tacticColor(_tactic) {
  return 'bg-slate-500/15 text-slate-400 border-slate-500/20'
}

function formatTime(ts) {
  if (!ts) return ''
  return new Date(ts).toLocaleString('en-GB', {
    year: 'numeric', month: 'short', day: 'numeric',
    hour: '2-digit', minute: '2-digit',
  })
}

onMounted(fetchList)
</script>
