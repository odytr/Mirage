<template>
  <AppLayout>
    <div class="p-6 space-y-6">

      <!-- Header -->
      <div class="flex items-center justify-between flex-wrap gap-3">
        <div>
          <h1 class="text-2xl font-bold text-gray-900 dark:text-slate-100">IDS Alerts</h1>
          <p class="text-gray-500 dark:text-slate-400 text-sm mt-0.5">
            Suricata Emerging Threats - critical and major alerts only.
          </p>
        </div>
        <div class="flex items-center gap-2">
          <select
            v-model="filterMaxSeverity"
            class="text-sm px-3 py-1.5 rounded-lg border bg-white dark:bg-surface-800
                   border-gray-300 dark:border-slate-600 text-gray-700 dark:text-slate-300
                   focus:outline-none focus:border-accent-500 transition"
            @change="resetAndLoad"
          >
            <option value="1">Critical only</option>
            <option value="2">Critical + Major</option>
            <option value="3">All severities</option>
          </select>
          <select
            v-model="filterHours"
            class="text-sm px-3 py-1.5 rounded-lg border bg-white dark:bg-surface-800
                   border-gray-300 dark:border-slate-600 text-gray-700 dark:text-slate-300
                   focus:outline-none focus:border-accent-500 transition"
            @change="resetAndLoad"
          >
            <option value="1">Last 1h</option>
            <option value="6">Last 6h</option>
            <option value="24">Last 24h</option>
            <option value="72">Last 3d</option>
            <option value="168">Last 7d</option>
          </select>
        </div>
      </div>

      <!-- Stats row -->
      <div v-if="stats" class="grid grid-cols-2 sm:grid-cols-4 gap-4">
        <div class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 px-4 py-3">
          <p class="text-xs text-gray-500 dark:text-slate-400 uppercase tracking-wider">Showing</p>
          <p class="text-2xl font-bold text-gray-900 dark:text-slate-100 mt-1">{{ totalAlerts.toLocaleString() }}</p>
        </div>
        <div class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 px-4 py-3">
          <p class="text-xs text-gray-500 dark:text-slate-400 uppercase tracking-wider">Critical</p>
          <p class="text-2xl font-bold text-red-500 mt-1">{{ stats.by_severity['1'] || 0 }}</p>
        </div>
        <div class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 px-4 py-3">
          <p class="text-xs text-gray-500 dark:text-slate-400 uppercase tracking-wider">Major</p>
          <p class="text-2xl font-bold text-orange-400 mt-1">{{ stats.by_severity['2'] || 0 }}</p>
        </div>
        <div class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 px-4 py-3">
          <p class="text-xs text-gray-500 dark:text-slate-400 uppercase tracking-wider">Minor</p>
          <p class="text-2xl font-bold text-yellow-400 mt-1">{{ stats.by_severity['3'] || 0 }}</p>
        </div>
      </div>

      <!-- Top signatures + top IPs -->
      <div v-if="stats" class="grid grid-cols-1 md:grid-cols-2 gap-4">
        <div class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 p-4">
          <p class="text-xs font-semibold text-gray-500 dark:text-slate-400 uppercase tracking-wider mb-3">Top Signatures</p>
          <div v-if="!stats.top_signatures.length" class="text-xs text-gray-400 dark:text-slate-500">No data</div>
          <div v-else class="space-y-1.5">
            <div v-for="s in stats.top_signatures" :key="s.signature" class="flex items-center justify-between gap-2">
              <span class="text-xs text-gray-700 dark:text-slate-300 truncate">{{ s.signature }}</span>
              <span class="text-xs font-semibold text-gray-500 dark:text-slate-400 flex-shrink-0">{{ s.count }}</span>
            </div>
          </div>
        </div>
        <div class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 p-4">
          <p class="text-xs font-semibold text-gray-500 dark:text-slate-400 uppercase tracking-wider mb-3">Top Source IPs</p>
          <div v-if="!stats.top_src_ips.length" class="text-xs text-gray-400 dark:text-slate-500">No data</div>
          <div v-else class="space-y-1.5">
            <div v-for="ip in stats.top_src_ips" :key="ip.ip" class="flex items-center justify-between gap-2">
              <span class="font-mono text-xs text-gray-700 dark:text-slate-300">{{ ip.ip }}</span>
              <span class="text-xs font-semibold text-gray-500 dark:text-slate-400">{{ ip.count }}</span>
            </div>
          </div>
        </div>
      </div>

      <!-- Loading -->
      <div v-if="loading" class="space-y-2">
        <div v-for="i in 8" :key="i" class="h-12 bg-gray-200 dark:bg-slate-700 animate-pulse rounded" />
      </div>

      <!-- No alerts -->
      <div
        v-else-if="!alerts.length"
        class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 px-5 py-14 text-center"
      >
        <p class="text-gray-500 dark:text-slate-400 text-sm">No alerts matched the selected filters.</p>
        <p class="text-gray-300 dark:text-slate-600 text-xs mt-1">Try broadening the severity or time window.</p>
      </div>

      <!-- Alert table -->
      <div v-else class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 overflow-hidden">
        <table class="w-full text-sm">
          <thead>
            <tr class="border-b border-gray-200 dark:border-slate-700">
              <th class="text-left px-4 py-3 text-xs font-semibold text-gray-500 dark:text-slate-400 uppercase tracking-wider w-6"></th>
              <th class="text-left px-4 py-3 text-xs font-semibold text-gray-500 dark:text-slate-400 uppercase tracking-wider">Time</th>
              <th class="text-left px-4 py-3 text-xs font-semibold text-gray-500 dark:text-slate-400 uppercase tracking-wider w-20">Sev</th>
              <th class="text-left px-4 py-3 text-xs font-semibold text-gray-500 dark:text-slate-400 uppercase tracking-wider">Source</th>
              <th class="text-left px-4 py-3 text-xs font-semibold text-gray-500 dark:text-slate-400 uppercase tracking-wider">Destination</th>
              <th class="text-left px-4 py-3 text-xs font-semibold text-gray-500 dark:text-slate-400 uppercase tracking-wider w-14">Proto</th>
              <th class="text-left px-4 py-3 text-xs font-semibold text-gray-500 dark:text-slate-400 uppercase tracking-wider">Signature</th>
              <th class="text-left px-4 py-3 text-xs font-semibold text-gray-500 dark:text-slate-400 uppercase tracking-wider hidden xl:table-cell">Category</th>
            </tr>
          </thead>
          <tbody>
            <template v-for="(a, idx) in alerts" :key="idx">
              <!-- Main row -->
              <tr
                class="border-b border-gray-100 dark:border-slate-700/60 cursor-pointer transition-colors"
                :class="expandedIdx === idx
                  ? 'bg-gray-50 dark:bg-surface-700/60'
                  : 'hover:bg-gray-50 dark:hover:bg-surface-700/40'"
                @click="expandedIdx = expandedIdx === idx ? null : idx"
              >
                <td class="px-3 py-3 text-gray-400 dark:text-slate-500">
                  <svg class="w-3.5 h-3.5 transition-transform duration-150"
                    :class="expandedIdx === idx ? 'rotate-90 text-accent-400' : ''"
                    fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2.5">
                    <path stroke-linecap="round" stroke-linejoin="round" d="M9 5l7 7-7 7"/>
                  </svg>
                </td>
                <td class="px-4 py-3 text-xs text-gray-500 dark:text-slate-400 tabular-nums whitespace-nowrap">
                  {{ formatTime(a.timestamp) }}
                </td>
                <td class="px-4 py-3">
                  <span :class="sevClass(a.severity)" class="text-[10px] font-bold px-1.5 py-0.5 rounded">
                    {{ sevLabel(a.severity) }}
                  </span>
                </td>
                <td class="px-4 py-3 font-mono text-xs text-gray-800 dark:text-slate-200 whitespace-nowrap">
                  {{ a.src_ip || '-' }}<span v-if="a.src_port" class="text-gray-400 dark:text-slate-500">:{{ a.src_port }}</span>
                </td>
                <td class="px-4 py-3 font-mono text-xs text-gray-700 dark:text-slate-300 whitespace-nowrap">
                  {{ a.dst_ip || '-' }}<span v-if="a.dst_port" class="text-gray-400 dark:text-slate-500">:{{ a.dst_port }}</span>
                </td>
                <td class="px-4 py-3 text-xs text-gray-500 dark:text-slate-400 uppercase font-mono">
                  {{ a.proto || '-' }}
                </td>
                <td class="px-4 py-3 text-xs text-gray-700 dark:text-slate-300 max-w-xs">
                  <span class="line-clamp-2" :title="a.signature">{{ a.signature || '-' }}</span>
                </td>
                <td class="px-4 py-3 text-xs text-gray-500 dark:text-slate-400 max-w-[180px] truncate hidden xl:table-cell" :title="a.category">
                  {{ a.category || '-' }}
                </td>
              </tr>

              <!-- Expanded detail row -->
              <tr v-if="expandedIdx === idx" class="border-b border-gray-200 dark:border-slate-700">
                <td colspan="8" class="px-6 py-4 bg-gray-50/70 dark:bg-surface-700/40">
                  <div class="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-4">
                    <div class="space-y-0.5">
                      <p class="text-[10px] text-gray-400 dark:text-slate-500 uppercase tracking-wider">Full Signature</p>
                      <p class="text-xs text-gray-800 dark:text-slate-200 font-medium break-words">{{ a.signature || '-' }}</p>
                    </div>
                    <div class="space-y-0.5">
                      <p class="text-[10px] text-gray-400 dark:text-slate-500 uppercase tracking-wider">Category</p>
                      <p class="text-xs text-gray-800 dark:text-slate-200">{{ a.category || '-' }}</p>
                    </div>
                    <div class="space-y-0.5">
                      <p class="text-[10px] text-gray-400 dark:text-slate-500 uppercase tracking-wider">Action</p>
                      <span
                        class="text-[10px] font-bold px-1.5 py-0.5 rounded"
                        :class="a.action === 'blocked' ? 'bg-red-500/15 text-red-400 border border-red-500/30' : 'bg-gray-100 dark:bg-surface-600 text-gray-500 dark:text-slate-400 border border-gray-300 dark:border-slate-600'"
                      >{{ (a.action || 'alert').toUpperCase() }}</span>
                    </div>
                    <div class="space-y-0.5">
                      <p class="text-[10px] text-gray-400 dark:text-slate-500 uppercase tracking-wider">Signature ID</p>
                      <p class="text-xs font-mono text-gray-700 dark:text-slate-300">{{ a.signature_id ?? '-' }}</p>
                    </div>
                    <div class="space-y-0.5">
                      <p class="text-[10px] text-gray-400 dark:text-slate-500 uppercase tracking-wider">Flow ID</p>
                      <p class="text-xs font-mono text-gray-500 dark:text-slate-400">{{ a.flow_id ?? '-' }}</p>
                    </div>
                  </div>
                  <div class="mt-3 pt-3 border-t border-gray-200 dark:border-slate-700 flex items-center gap-2 flex-wrap">
                    <router-link
                      :to="{ path: '/threats', query: { q: a.src_ip } }"
                      class="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-medium rounded border transition
                             border-accent-500/40 text-accent-400 hover:bg-accent-500/10"
                    >Threat profile →</router-link>
                    <router-link
                      :to="{ path: '/session-replay', query: { ip: a.src_ip } }"
                      class="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-medium rounded border transition
                             border-gray-300 dark:border-slate-600 text-gray-500 dark:text-slate-400
                             hover:border-accent-500/40 hover:text-accent-400"
                    >View sessions →</router-link>
                  </div>
                </td>
              </tr>
            </template>
          </tbody>
        </table>

        <!-- Pagination footer -->
        <div class="flex items-center justify-between px-4 py-3 border-t border-gray-200 dark:border-slate-700">
          <span class="text-xs text-gray-500 dark:text-slate-400">
            Showing {{ pageStart }}-{{ pageEnd }} of {{ totalAlerts.toLocaleString() }} alerts
          </span>
          <div class="flex items-center gap-1">
            <button @click="goToPage(1)" :disabled="currentPage === 1"
              class="px-2 py-1 rounded text-xs font-medium transition disabled:opacity-30 disabled:cursor-not-allowed text-gray-600 dark:text-slate-400 hover:bg-gray-100 dark:hover:bg-slate-700"
            >«</button>
            <button @click="goToPage(currentPage - 1)" :disabled="currentPage === 1"
              class="px-2.5 py-1 rounded text-xs font-medium transition disabled:opacity-30 disabled:cursor-not-allowed text-gray-600 dark:text-slate-400 hover:bg-gray-100 dark:hover:bg-slate-700"
            >Prev</button>
            <template v-for="p in visiblePages" :key="p">
              <span v-if="p === '...'" class="px-1.5 text-xs text-gray-400 dark:text-slate-500">...</span>
              <button v-else @click="goToPage(p)"
                :class="['px-2.5 py-1 rounded text-xs font-medium transition',
                  p === currentPage ? 'bg-accent-500 text-white' : 'text-gray-600 dark:text-slate-400 hover:bg-gray-100 dark:hover:bg-slate-700']"
              >{{ p }}</button>
            </template>
            <button @click="goToPage(currentPage + 1)" :disabled="currentPage === totalPages"
              class="px-2.5 py-1 rounded text-xs font-medium transition disabled:opacity-30 disabled:cursor-not-allowed text-gray-600 dark:text-slate-400 hover:bg-gray-100 dark:hover:bg-slate-700"
            >Next</button>
            <button @click="goToPage(totalPages)" :disabled="currentPage === totalPages"
              class="px-2 py-1 rounded text-xs font-medium transition disabled:opacity-30 disabled:cursor-not-allowed text-gray-600 dark:text-slate-400 hover:bg-gray-100 dark:hover:bg-slate-700"
            >»</button>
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

const PAGE_SIZE = 50

const alerts          = ref([])
const stats           = ref(null)
const loading         = ref(true)
const filterHours     = ref('24')
const filterMaxSeverity = ref('2')   // default: critical + major only
const currentPage     = ref(1)
const totalAlerts     = ref(0)
const totalPages      = ref(1)
const expandedIdx     = ref(null)

const pageStart = computed(() => totalAlerts.value === 0 ? 0 : (currentPage.value - 1) * PAGE_SIZE + 1)
const pageEnd   = computed(() => Math.min(currentPage.value * PAGE_SIZE, totalAlerts.value))

const visiblePages = computed(() => {
  const total = totalPages.value
  const cur   = currentPage.value
  if (total <= 7) return Array.from({ length: total }, (_, i) => i + 1)
  const pages = [1]
  if (cur > 3) pages.push('...')
  for (let p = Math.max(2, cur - 1); p <= Math.min(total - 1, cur + 1); p++) pages.push(p)
  if (cur < total - 2) pages.push('...')
  pages.push(total)
  return pages
})

async function load() {
  loading.value  = true
  expandedIdx.value = null
  const params = {
    hours: filterHours.value,
    max_severity: filterMaxSeverity.value,
    limit: PAGE_SIZE,
    page: currentPage.value,
  }

  const [alertRes, statsRes] = await Promise.allSettled([
    api.get('/api/suricata/alerts', { params }),
    api.get('/api/suricata/stats',  { params: { hours: filterHours.value } }),
  ])

  if (alertRes.status === 'fulfilled') {
    alerts.value      = alertRes.value.data.alerts
    totalAlerts.value = alertRes.value.data.total
    totalPages.value  = alertRes.value.data.pages
  } else {
    alerts.value = []; totalAlerts.value = 0; totalPages.value = 1
  }
  stats.value   = statsRes.status === 'fulfilled' ? statsRes.value.data : null
  loading.value = false
}

function resetAndLoad() { currentPage.value = 1; load() }

function goToPage(p) {
  if (p < 1 || p > totalPages.value || p === currentPage.value) return
  currentPage.value = p
  load()
}

function sevClass(sev) {
  if (sev === 1) return 'bg-red-500/15 text-red-400 border border-red-500/30'
  if (sev === 2) return 'bg-orange-500/15 text-orange-400 border border-orange-500/30'
  return 'bg-yellow-500/15 text-yellow-400 border border-yellow-500/30'
}

function sevLabel(sev) {
  if (sev === 1) return 'CRIT'
  if (sev === 2) return 'MAJOR'
  return 'MINOR'
}

function formatTime(ts) {
  if (!ts) return ''
  return new Date(ts).toLocaleString('en-GB', {
    month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit',
  })
}

onMounted(load)
</script>
