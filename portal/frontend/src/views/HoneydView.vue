<template>
  <AppLayout>
    <div class="p-6 space-y-5">

      <!-- Header -->
      <div class="flex items-start justify-between gap-4 flex-wrap">
        <div>
          <h1 class="text-2xl font-bold text-gray-900 dark:text-slate-100">Honeyd Virtual Hosts</h1>
          <p class="text-gray-500 dark:text-slate-400 text-sm mt-0.5">
            Five decoy machines on 172.20.0.50-54, showing which fake OS each attacker probed.
          </p>
        </div>
        <select
          v-model="window"
          @change="load"
          class="text-sm px-3 py-1.5 rounded-lg border bg-white dark:bg-surface-800
                 border-gray-300 dark:border-slate-600 text-gray-700 dark:text-slate-300
                 focus:outline-none focus:border-accent-500 transition"
        >
          <option value="24">Last 24 hours</option>
          <option value="168">Last 7 days</option>
          <option value="720">Last 30 days</option>
          <option value="2160">Last 90 days</option>
          <option value="8760">All time</option>
        </select>
      </div>

      <!-- Stat cards -->
      <div v-if="stats" class="grid grid-cols-2 sm:grid-cols-4 gap-4">
        <div class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 px-4 py-3">
          <p class="text-xs text-gray-500 dark:text-slate-400 uppercase tracking-wider">Total Probes</p>
          <p class="text-2xl font-bold text-gray-900 dark:text-slate-100 mt-1">{{ fmt(stats.total_events) }}</p>
        </div>
        <div class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 px-4 py-3">
          <p class="text-xs text-gray-500 dark:text-slate-400 uppercase tracking-wider">Unique Attacker IPs</p>
          <p class="text-2xl font-bold text-accent-400 mt-1">{{ fmt(stats.unique_ips) }}</p>
        </div>
        <div class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 px-4 py-3">
          <p class="text-xs text-gray-500 dark:text-slate-400 uppercase tracking-wider">Active Hosts</p>
          <p class="text-2xl font-bold text-orange-400 mt-1">{{ activeHosts }} / {{ stats.hosts.length }}</p>
        </div>
        <div class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 px-4 py-3">
          <p class="text-xs text-gray-500 dark:text-slate-400 uppercase tracking-wider">Top Protocol</p>
          <p class="text-2xl font-bold text-green-400 mt-1 uppercase">{{ topProto }}</p>
        </div>
      </div>

      <!-- Virtual host cards -->
      <div v-if="stats" class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div
          v-for="h in stats.hosts" :key="h.ip"
          @click="filterHost = filterHost === h.ip ? '' : h.ip; loadEvents(1)"
          class="bg-white dark:bg-surface-800 border p-4 cursor-pointer transition-colors"
          :class="filterHost === h.ip
            ? 'border-accent-500 ring-1 ring-accent-500/40'
            : 'border-gray-200 dark:border-slate-700 hover:border-accent-500/50'"
        >
          <div class="flex items-center justify-between">
            <span class="text-sm font-bold" :class="osClass(h.os)">{{ h.os }}</span>
            <span class="text-[10px] font-mono text-gray-400 dark:text-slate-500">.{{ h.ip.split('.').pop() }}</span>
          </div>
          <p class="text-[11px] text-gray-500 dark:text-slate-400 mt-0.5">{{ h.role }}</p>
          <p class="text-2xl font-bold text-gray-900 dark:text-slate-100 mt-2">{{ fmt(h.events) }}</p>
          <p class="text-[11px] text-gray-500 dark:text-slate-400">probes · {{ fmt(h.unique_ips) }} IPs</p>
          <div class="mt-2 flex flex-wrap gap-1">
            <span v-for="p in h.top_ports.slice(0,4)" :key="p.port"
                  class="inline-block px-1.5 py-0.5 rounded text-[10px] bg-gray-100 dark:bg-surface-600 text-gray-600 dark:text-slate-400 font-mono">
              :{{ p.port }}
            </span>
            <span v-if="!h.events" class="text-[10px] text-gray-400 dark:text-slate-600 italic">no traffic (not exposed)</span>
          </div>
        </div>
      </div>

      <!-- Top sources + ports -->
      <div v-if="stats" class="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 p-4">
          <p class="text-xs font-semibold text-gray-500 dark:text-slate-400 uppercase tracking-wider mb-3">Top Attacker IPs</p>
          <div v-if="!stats.top_sources.length" class="text-xs text-gray-400 dark:text-slate-500">No data</div>
          <div v-else class="space-y-1.5">
            <div v-for="s in stats.top_sources" :key="s.ip"
                 @click="filterSrc = s.ip; loadEvents(1)"
                 class="flex items-center gap-2 cursor-pointer hover:bg-gray-50 dark:hover:bg-surface-700 px-1 py-0.5 rounded">
              <span class="font-mono text-xs text-gray-600 dark:text-slate-300 w-32 truncate">{{ s.ip }}</span>
              <span v-if="s.country" class="text-[10px] text-gray-400 dark:text-slate-500 w-7">{{ s.country }}</span>
              <span v-if="s.threat_score != null"
                    :class="threatClass(s.threat_score)" class="text-[10px] font-bold px-1.5 py-0.5 rounded-full">{{ s.threat_score }}</span>
              <div class="flex-1 bg-gray-200 dark:bg-slate-700 rounded-full h-1">
                <div class="bg-accent-500 h-1 rounded-full" :style="{ width: srcPct(s) + '%' }" />
              </div>
              <span class="text-xs text-gray-500 dark:text-slate-400 w-12 text-right">{{ fmt(s.count) }}</span>
            </div>
          </div>
        </div>
        <div class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 p-4">
          <p class="text-xs font-semibold text-gray-500 dark:text-slate-400 uppercase tracking-wider mb-3">Most Probed Ports</p>
          <div v-if="!stats.top_ports.length" class="text-xs text-gray-400 dark:text-slate-500">No data</div>
          <div v-else class="space-y-1.5">
            <div v-for="p in stats.top_ports" :key="p.port"
                 @click="filterPort = String(p.port); loadEvents(1)"
                 class="flex items-center gap-2 cursor-pointer hover:bg-gray-50 dark:hover:bg-surface-700 px-1 py-0.5 rounded">
              <span class="font-mono text-xs text-gray-700 dark:text-slate-300 w-16">:{{ p.port }}</span>
              <div class="flex-1 bg-gray-200 dark:bg-slate-700 rounded-full h-1">
                <div class="bg-orange-400 h-1 rounded-full" :style="{ width: portPct(p) + '%' }" />
              </div>
              <span class="text-xs text-gray-500 dark:text-slate-400 w-12 text-right">{{ fmt(p.count) }}</span>
            </div>
          </div>
        </div>
      </div>

      <!-- Raw probe log -->
      <div class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 overflow-hidden">
        <div class="flex items-center gap-3 px-4 py-3 border-b border-gray-100 dark:border-slate-700 flex-wrap">
          <p class="text-xs font-semibold text-gray-500 dark:text-slate-400 uppercase tracking-wider">Raw Probe Log</p>
          <div class="flex items-center gap-2 ml-auto text-xs">
            <span v-if="filterHost" class="px-2 py-0.5 rounded-full bg-accent-500/15 text-accent-400">
              host {{ filterHost }} ✕</span>
            <span v-if="filterPort" class="px-2 py-0.5 rounded-full bg-orange-500/15 text-orange-400">
              port :{{ filterPort }} ✕</span>
            <span v-if="filterSrc" class="px-2 py-0.5 rounded-full bg-green-500/15 text-green-400">
              ip {{ filterSrc }} ✕</span>
            <button v-if="filterHost || filterPort || filterSrc"
              @click="filterHost=''; filterPort=''; filterSrc=''; loadEvents(1)"
              class="text-gray-400 dark:text-slate-500 hover:text-gray-600 dark:hover:text-slate-300">Clear</button>
          </div>
        </div>

        <div v-if="eventsLoading" class="p-10 text-center text-gray-400 dark:text-slate-500 text-sm">Loading...</div>
        <div v-else-if="!events.length" class="p-10 text-center text-gray-400 dark:text-slate-500 text-sm">
          No probes match the current filters.
        </div>
        <table v-else class="w-full text-sm">
          <thead>
            <tr class="border-b border-gray-100 dark:border-slate-700 text-xs text-gray-400 dark:text-slate-500 uppercase tracking-wide">
              <th class="px-4 py-2.5 text-left">Time</th>
              <th class="px-4 py-2.5 text-left">Source IP</th>
              <th class="px-4 py-2.5 text-left">Target Host</th>
              <th class="px-4 py-2.5 text-left">Port</th>
              <th class="px-4 py-2.5 text-left">Proto</th>
              <th class="px-4 py-2.5 text-left">Bytes</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="(e, i) in events" :key="i"
                class="border-b border-gray-50 dark:border-slate-800 hover:bg-gray-50 dark:hover:bg-surface-700">
              <td class="px-4 py-2 text-gray-500 dark:text-slate-400 text-xs whitespace-nowrap">{{ fmtDate(e['@timestamp']) }}</td>
              <td class="px-4 py-2 font-mono text-xs text-gray-600 dark:text-slate-300">{{ e.src_ip }}<span class="text-gray-400 dark:text-slate-600">:{{ e.src_port }}</span></td>
              <td class="px-4 py-2 text-xs">
                <span :class="osClass(e.host_os)">{{ e.host_os || e.dst_ip }}</span>
                <span class="text-gray-400 dark:text-slate-600 font-mono ml-1">.{{ (e.dst_ip||'').split('.').pop() }}</span>
              </td>
              <td class="px-4 py-2 font-mono text-xs text-orange-400">:{{ e.dst_port }}</td>
              <td class="px-4 py-2 text-xs uppercase text-gray-500 dark:text-slate-400">{{ e.protocol }}</td>
              <td class="px-4 py-2 text-xs text-gray-500 dark:text-slate-400">{{ (e.bytes_rcvd ?? 0) }} ↓ / {{ (e.bytes_sent ?? 0) }} ↑</td>
            </tr>
          </tbody>
        </table>

        <div v-if="pages > 1" class="flex items-center justify-between px-4 py-3 border-t border-gray-100 dark:border-slate-700">
          <span class="text-xs text-gray-400 dark:text-slate-500">Page {{ page }} of {{ pages }} · {{ fmt(total) }} probes</span>
          <div class="flex gap-2">
            <button :disabled="page <= 1" @click="loadEvents(page - 1)"
              class="px-3 py-1 text-xs rounded border border-gray-200 dark:border-slate-600 text-gray-600 dark:text-slate-400 disabled:opacity-40 hover:bg-gray-50 dark:hover:bg-surface-700 transition">Prev</button>
            <button :disabled="page >= pages" @click="loadEvents(page + 1)"
              class="px-3 py-1 text-xs rounded border border-gray-200 dark:border-slate-600 text-gray-600 dark:text-slate-400 disabled:opacity-40 hover:bg-gray-50 dark:hover:bg-surface-700 transition">Next</button>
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

const window        = ref('720')
const stats         = ref(null)
const events        = ref([])
const eventsLoading = ref(false)
const total = ref(0); const page = ref(1); const pages = ref(1)
const filterHost = ref(''); const filterPort = ref(''); const filterSrc = ref('')

const activeHosts = computed(() => stats.value?.hosts.filter(h => h.events > 0).length ?? 0)
const topProto    = computed(() => stats.value?.protocols?.[0]?.protocol ?? '-')

async function loadStats() {
  try {
    const { data } = await api.get('/api/honeyd/stats', { params: { hours: window.value } })
    stats.value = data
  } catch { stats.value = null }
}

async function loadEvents(p = 1) {
  eventsLoading.value = true
  try {
    const params = { hours: window.value, page: p, page_size: 50 }
    if (filterHost.value) params.host = filterHost.value
    if (filterPort.value) params.port = filterPort.value
    if (filterSrc.value)  params.src_ip = filterSrc.value
    const { data } = await api.get('/api/honeyd/events', { params })
    events.value = data.items; total.value = data.total
    page.value = data.page; pages.value = data.pages
  } catch { events.value = [] } finally { eventsLoading.value = false }
}

function load() { loadStats(); loadEvents(1) }
onMounted(load)

function fmt(n) { return (n ?? 0).toLocaleString() }
function fmtDate(s) {
  if (!s) return '-'
  return new Date(s).toLocaleString('en-GB', { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' })
}
function srcPct(s)  { const m = stats.value?.top_sources?.[0]?.count || 1; return Math.round((s.count / m) * 100) }
function portPct(p) { const m = stats.value?.top_ports?.[0]?.count || 1; return Math.round((p.count / m) * 100) }
function osClass(os) {
  const o = (os || '').toLowerCase()
  if (o.includes('windows')) return 'text-blue-400'
  if (o.includes('ubuntu') || o.includes('linux')) return 'text-green-400'
  if (o.includes('cisco')) return 'text-orange-400'
  if (o.includes('freebsd')) return 'text-red-400'
  return 'text-gray-400'
}
function threatClass(score) {
  if (score >= 60) return 'bg-red-100 dark:bg-red-900/30 text-red-600 dark:text-red-400'
  if (score >= 30) return 'bg-orange-100 dark:bg-orange-900/30 text-orange-600 dark:text-orange-400'
  return 'bg-gray-100 dark:bg-surface-600 text-gray-500 dark:text-slate-400'
}
</script>
