<template>
  <AppLayout>
    <div class="p-6 space-y-6">

       <!-- Services -->
      <div>
        <div class="flex items-center justify-between mb-3">
          <div>
            <h1 class="text-2xl font-bold text-gray-900 dark:text-slate-100">Services</h1>
            <p class="text-gray-500 dark:text-slate-400 text-sm mt-0.5">Container status and controls.</p>
          </div>
          <button
            @click="refreshServices"
            :disabled="servicesLoading"
            class="flex items-center gap-2 px-4 py-2 text-sm font-medium rounded-lg border
                   border-gray-300 dark:border-slate-600 text-gray-600 dark:text-slate-300
                   hover:bg-gray-50 dark:hover:bg-surface-700
                   disabled:opacity-40 disabled:cursor-not-allowed transition"
          >
            <svg class="w-4 h-4" :class="servicesLoading ? 'animate-spin' : ''" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
              <path stroke-linecap="round" stroke-linejoin="round"
                d="M16.023 9.348h4.992v-.001M2.985 19.644v-4.992m0 0h4.992m-4.993 0
                   l3.181 3.183a8.25 8.25 0 0013.803-3.7M4.031 9.865a8.25 8.25 0
                   0113.803-3.7l3.181 3.182m0-4.991v4.99"/>
            </svg>
            {{ servicesLoading ? 'Loading...' : 'Refresh' }}
          </button>
        </div>

        <div v-if="servicesError" class="bg-danger-500/10 border border-danger-500/30 text-danger-400 text-sm rounded-lg px-4 py-3">
          {{ servicesError }}
        </div>

        <div v-else-if="services.length" class="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
          <div
            v-for="svc in services"
            :key="svc.service"
            class="bg-white dark:bg-surface-800 border rounded-lg p-4 space-y-3 transition-colors"
            :class="svcBorderClass(svc.state)"
          >
            <div class="flex items-start justify-between gap-2">
              <span class="text-sm font-semibold text-gray-800 dark:text-slate-200">{{ svc.service }}</span>
              <span class="flex-shrink-0 text-[10px] font-bold px-2 py-0.5 rounded-full" :class="svcBadgeClass(svc.state)">
                {{ svc.state.toUpperCase() }}
              </span>
            </div>

            <div class="flex items-center gap-2">
              <span class="w-2 h-2 rounded-full flex-shrink-0" :class="svcDotClass(svc.state)" />
              <p class="text-xs text-gray-500 dark:text-slate-400 font-mono leading-snug truncate">{{ svc.status }}</p>
            </div>

            <button
              @click="restart(svc.service)"
              :disabled="restartPending === svc.service"
              class="w-full inline-flex items-center justify-center gap-1.5 px-3 py-1.5 text-xs font-medium
                     rounded-lg border transition
                     border-blue-300 dark:border-blue-700 text-blue-600 dark:text-blue-400
                     hover:bg-blue-50 dark:hover:bg-blue-900/20
                     disabled:opacity-50 disabled:cursor-wait"
            >
              <svg class="w-3 h-3" :class="restartPending === svc.service ? 'animate-spin' : ''" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
                <path stroke-linecap="round" stroke-linejoin="round"
                  d="M16.023 9.348h4.992v-.001M2.985 19.644v-4.992m0 0h4.992m-4.993 0
                     l3.181 3.183a8.25 8.25 0 0013.803-3.7M4.031 9.865a8.25 8.25 0
                     0113.803-3.7l3.181 3.182m0-4.991v4.99"/>
              </svg>
              {{ restartPending === svc.service ? 'Restarting...' : 'Restart' }}
            </button>
          </div>
        </div>

        <div v-else-if="!servicesLoading" class="text-sm text-gray-400 dark:text-slate-500">
          No services available.
        </div>

        <p v-if="restartMsg" class="mt-2 text-xs" :class="restartOk ? 'text-success-400' : 'text-danger-400'">
          {{ restartMsg }}
        </p>
      </div>

       <!-- System Resources -->
      <div>
        <div class="flex items-center justify-between mb-3">
          <div>
            <h2 class="text-xl font-bold text-gray-900 dark:text-slate-100">System Resources</h2>
            <p class="text-gray-500 dark:text-slate-400 text-sm mt-0.5">Host CPU, memory, and disk.</p>
          </div>
          <button
            @click="refreshSysinfo"
            :disabled="sysinfoLoading"
            class="flex items-center gap-2 px-4 py-2 text-sm font-medium rounded-lg border
                   border-gray-300 dark:border-slate-600 text-gray-600 dark:text-slate-300
                   hover:bg-gray-50 dark:hover:bg-surface-700
                   disabled:opacity-40 disabled:cursor-not-allowed transition"
          >
            <svg class="w-4 h-4" :class="sysinfoLoading ? 'animate-spin' : ''" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
              <path stroke-linecap="round" stroke-linejoin="round" d="M16.023 9.348h4.992v-.001M2.985 19.644v-4.992m0 0h4.992m-4.993 0 l3.181 3.183a8.25 8.25 0 0013.803-3.7M4.031 9.865a8.25 8.25 0 0113.803-3.7l3.181 3.182m0-4.991v4.99"/>
            </svg>
            {{ sysinfoLoading ? 'Loading...' : 'Refresh' }}
          </button>
        </div>

        <div v-if="sysinfoError" class="bg-danger-500/10 border border-danger-500/30 text-danger-400 text-sm rounded-lg px-4 py-3">
          {{ sysinfoError }}
        </div>

        <div v-else-if="sysinfo" class="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">

          <!-- CPU -->
          <div class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 rounded-lg p-4 space-y-3">
            <div class="flex items-center justify-between">
              <span class="text-sm font-semibold text-gray-800 dark:text-slate-200">CPU</span>
              <span class="text-[10px] text-gray-400 dark:text-slate-500">{{ sysinfo.cpu_cores ?? '?' }} cores</span>
            </div>
            <div class="space-y-1">
              <div class="flex justify-between text-xs text-gray-500 dark:text-slate-400">
                <span>Load avg</span>
                <span class="font-mono" :class="cpuLoadColor">{{ sysinfo.cpu_load_1?.toFixed(2) ?? '?' }}</span>
              </div>
              <div class="w-full bg-gray-100 dark:bg-slate-700 rounded-full h-1.5">
                <div class="h-1.5 rounded-full transition-all" :class="cpuLoadColor.replace('text-','bg-')" :style="{ width: cpuLoadPct + '%' }" />
              </div>
            </div>
            <div class="text-[10px] text-gray-400 dark:text-slate-500 space-y-0.5">
              <div>5m: {{ sysinfo.cpu_load_5?.toFixed(2) ?? '?' }} &nbsp;·&nbsp; 15m: {{ sysinfo.cpu_load_15?.toFixed(2) ?? '?' }}</div>
              <div>Uptime: {{ uptimeStr }}</div>
            </div>
          </div>

          <!-- RAM -->
          <div class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 rounded-lg p-4 space-y-3">
            <div class="flex items-center justify-between">
              <span class="text-sm font-semibold text-gray-800 dark:text-slate-200">Memory</span>
              <span class="text-[10px] text-gray-400 dark:text-slate-500">{{ fmtBytes(sysinfo.mem_total) }} total</span>
            </div>
            <div class="space-y-1">
              <div class="flex justify-between text-xs text-gray-500 dark:text-slate-400">
                <span>Used</span>
                <span class="font-mono" :class="memColor">{{ fmtBytes(sysinfo.mem_used) }} ({{ memPct }}%)</span>
              </div>
              <div class="w-full bg-gray-100 dark:bg-slate-700 rounded-full h-1.5">
                <div class="h-1.5 rounded-full transition-all" :class="memColor.replace('text-','bg-')" :style="{ width: memPct + '%' }" />
              </div>
            </div>
            <div class="text-[10px] text-gray-400 dark:text-slate-500 space-y-0.5">
              <div>Available: {{ fmtBytes(sysinfo.mem_available) }}</div>
              <div v-if="sysinfo.swap_total">Swap: {{ fmtBytes(sysinfo.swap_used) }} / {{ fmtBytes(sysinfo.swap_total) }}</div>
            </div>
          </div>

          <!-- Disk / -->
          <div class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 rounded-lg p-4 space-y-3">
            <div class="flex items-center justify-between">
              <span class="text-sm font-semibold text-gray-800 dark:text-slate-200">Disk <span class="font-normal text-gray-400 dark:text-slate-500">/</span></span>
              <span class="text-[10px] text-gray-400 dark:text-slate-500">{{ fmtBytes(sysinfo.disk_total) }} total</span>
            </div>
            <div class="space-y-1">
              <div class="flex justify-between text-xs text-gray-500 dark:text-slate-400">
                <span>Used</span>
                <span class="font-mono" :class="diskColor(sysinfo.disk_pct)">{{ fmtBytes(sysinfo.disk_used) }} ({{ sysinfo.disk_pct }}%)</span>
              </div>
              <div class="w-full bg-gray-100 dark:bg-slate-700 rounded-full h-1.5">
                <div class="h-1.5 rounded-full transition-all" :class="diskColor(sysinfo.disk_pct).replace('text-','bg-')" :style="{ width: (sysinfo.disk_pct ?? 0) + '%' }" />
              </div>
            </div>
            <div class="text-[10px] text-gray-400 dark:text-slate-500">Free: {{ fmtBytes(sysinfo.disk_free) }}</div>
          </div>

          <!-- ES Data -->
          <div v-if="sysinfo.esdata_total" class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 rounded-lg p-4 space-y-3">
            <div class="flex items-center justify-between">
              <span class="text-sm font-semibold text-gray-800 dark:text-slate-200">Disk <span class="font-normal text-gray-400 dark:text-slate-500">ES data</span></span>
              <span class="text-[10px] text-gray-400 dark:text-slate-500">{{ fmtBytes(sysinfo.esdata_total) }} total</span>
            </div>
            <div class="space-y-1">
              <div class="flex justify-between text-xs text-gray-500 dark:text-slate-400">
                <span>Used</span>
                <span class="font-mono" :class="diskColor(sysinfo.esdata_pct)">{{ fmtBytes(sysinfo.esdata_used) }} ({{ sysinfo.esdata_pct }}%)</span>
              </div>
              <div class="w-full bg-gray-100 dark:bg-slate-700 rounded-full h-1.5">
                <div class="h-1.5 rounded-full transition-all" :class="diskColor(sysinfo.esdata_pct).replace('text-','bg-')" :style="{ width: (sysinfo.esdata_pct ?? 0) + '%' }" />
              </div>
            </div>
            <div class="text-[10px] text-gray-400 dark:text-slate-500">Free: {{ fmtBytes(sysinfo.esdata_free) }}</div>
          </div>

        </div>
      </div>

       <!-- API Health -->
      <div>
        <div class="flex items-center justify-between mb-3">
          <div>
            <h2 class="text-xl font-bold text-gray-900 dark:text-slate-100">APIs</h2>
            <p class="text-gray-500 dark:text-slate-400 text-sm mt-0.5">Live status of all enrichment API integrations.</p>
          </div>
          <button
            @click="refresh"
            :disabled="loading"
            class="flex items-center gap-2 px-4 py-2 text-sm font-medium rounded-lg border
                   border-gray-300 dark:border-slate-600 text-gray-600 dark:text-slate-300
                   hover:bg-gray-50 dark:hover:bg-surface-700
                   disabled:opacity-40 disabled:cursor-not-allowed transition"
          >
            <svg class="w-4 h-4" :class="loading ? 'animate-spin' : ''" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
              <path stroke-linecap="round" stroke-linejoin="round"
                d="M16.023 9.348h4.992v-.001M2.985 19.644v-4.992m0 0h4.992m-4.993 0
                   l3.181 3.183a8.25 8.25 0 0013.803-3.7M4.031 9.865a8.25 8.25 0
                   0113.803-3.7l3.181 3.182m0-4.991v4.99"/>
            </svg>
            {{ loading ? 'Checking...' : 'Refresh' }}
          </button>
        </div>

        <div v-if="apis.length" class="flex items-center gap-4 text-xs text-gray-500 dark:text-slate-400 mb-3">
          <span><span class="font-semibold text-success-400">{{ okCount }}</span> healthy</span>
          <span v-if="errorCount"><span class="font-semibold text-danger-400">{{ errorCount }}</span> error{{ errorCount !== 1 ? 's' : '' }}</span>
          <span v-if="unconfiguredCount"><span class="font-semibold text-gray-400 dark:text-slate-500">{{ unconfiguredCount }}</span> unconfigured</span>
          <span class="ml-auto" v-if="checkedAt">Last checked {{ checkedAt }}</span>
        </div>

        <div v-if="loading && !apis.length" class="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
          <div v-for="i in 8" :key="i" class="h-28 bg-gray-200 dark:bg-slate-700 rounded-lg animate-pulse" />
        </div>

        <div v-else-if="error" class="bg-danger-500/10 border border-danger-500/30 text-danger-400 text-sm rounded-lg px-4 py-3">
          {{ error }}
        </div>

        <div v-else-if="apis.length" class="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
          <div
            v-for="api in apis"
            :key="api.name"
            class="bg-white dark:bg-surface-800 border rounded-lg p-4 space-y-3 transition-colors"
            :class="borderClass(api.status)"
          >
            <div class="flex items-start justify-between gap-2">
              <span class="text-sm font-semibold text-gray-800 dark:text-slate-200">{{ api.name }}</span>
              <span class="flex-shrink-0 text-[10px] font-bold px-2 py-0.5 rounded-full" :class="badgeClass(api.status)">
                {{ statusLabel(api.status) }}
              </span>
            </div>
            <div class="flex items-start gap-2">
              <span class="mt-0.5 flex-shrink-0 w-2 h-2 rounded-full" :class="dotClass(api.status)" />
              <p class="text-xs text-gray-500 dark:text-slate-400 leading-snug">{{ api.message }}</p>
            </div>
            <div class="text-[10px] text-gray-400 dark:text-slate-500">{{ api.latency_ms }}ms response time</div>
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

// API health
const apis      = ref([])
const loading   = ref(false)
const error     = ref(null)
const checkedAt = ref(null)

const okCount           = computed(() => apis.value.filter(a => a.status === 'ok').length)
const errorCount        = computed(() => apis.value.filter(a => a.status === 'error').length)
const unconfiguredCount = computed(() => apis.value.filter(a => a.status === 'unconfigured').length)

async function refresh() {
  loading.value = true
  error.value   = null
  try {
    const { data } = await api.get('/api/admin/api-health')
    apis.value      = data.apis
    checkedAt.value = new Date().toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit', second: '2-digit' })
  } catch {
    error.value = 'Failed to check API health. Make sure you are signed in as admin.'
  } finally {
    loading.value = false
  }
}

// System info
const sysinfo        = ref(null)
const sysinfoLoading = ref(false)
const sysinfoError   = ref(null)

async function refreshSysinfo() {
  sysinfoLoading.value = true
  sysinfoError.value   = null
  try {
    const { data } = await api.get('/api/admin/sysinfo')
    sysinfo.value = data
  } catch {
    sysinfoError.value = 'Could not reach firewall-agent for system metrics.'
  } finally {
    sysinfoLoading.value = false
  }
}

function fmtBytes(bytes) {
  if (bytes == null) return '?'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let v = bytes, i = 0
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++ }
  return `${v.toFixed(i === 0 ? 0 : 1)} ${units[i]}`
}

const memPct = computed(() => {
  if (!sysinfo.value?.mem_total) return 0
  return Math.round(sysinfo.value.mem_used / sysinfo.value.mem_total * 100)
})
const memColor = computed(() => {
  const p = memPct.value
  if (p >= 90) return 'text-danger-400'
  if (p >= 70) return 'text-warning-400'
  return 'text-success-400'
})
const cpuLoadPct = computed(() => {
  if (!sysinfo.value?.cpu_cores || !sysinfo.value?.cpu_load_1) return 0
  return Math.min(100, Math.round(sysinfo.value.cpu_load_1 / sysinfo.value.cpu_cores * 100))
})
const cpuLoadColor = computed(() => {
  const p = cpuLoadPct.value
  if (p >= 90) return 'text-danger-400'
  if (p >= 60) return 'text-warning-400'
  return 'text-success-400'
})
const uptimeStr = computed(() => {
  const s = sysinfo.value?.uptime_seconds
  if (!s) return '?'
  const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60)
  return d > 0 ? `${d}d ${h}h` : h > 0 ? `${h}h ${m}m` : `${m}m`
})
function diskColor(pct) {
  if (pct >= 90) return 'text-danger-400'
  if (pct >= 75) return 'text-warning-400'
  return 'text-success-400'
}

// Services
const services        = ref([])
const servicesLoading = ref(false)
const servicesError   = ref(null)
const restartPending  = ref(null)
const restartMsg      = ref(null)
const restartOk       = ref(true)

async function refreshServices() {
  servicesLoading.value = true
  servicesError.value   = null
  try {
    const { data } = await api.get('/api/admin/services')
    services.value = data.services
  } catch {
    servicesError.value = 'Could not reach firewall-agent to get service status.'
  } finally {
    servicesLoading.value = false
  }
}

async function restart(service) {
  restartPending.value = service
  restartMsg.value     = null
  try {
    await api.post(`/api/admin/restart/${service}`)
    restartMsg.value = `${service} restarted successfully.`
    restartOk.value  = true
    setTimeout(refreshServices, 3000)
  } catch (e) {
    restartMsg.value = e?.response?.data?.detail || `Failed to restart ${service}.`
    restartOk.value  = false
  } finally {
    restartPending.value = null
  }
}

function svcBorderClass(state) {
  if (state === 'running') return 'border-success-500/30'
  if (state === 'exited')  return 'border-danger-500/30'
  return 'border-gray-200 dark:border-slate-700'
}
function svcBadgeClass(state) {
  if (state === 'running') return 'bg-success-500/20 text-success-400'
  if (state === 'exited')  return 'bg-danger-500/20 text-danger-400'
  return 'bg-gray-200 dark:bg-surface-600 text-gray-400 dark:text-slate-500'
}
function svcDotClass(state) {
  if (state === 'running') return 'bg-success-400'
  if (state === 'exited')  return 'bg-danger-400'
  return 'bg-gray-300 dark:bg-slate-600'
}

function statusLabel(status) {
  if (status === 'ok')           return 'OK'
  if (status === 'error')        return 'ERROR'
  if (status === 'unconfigured') return 'NO KEY'
  return status.toUpperCase()
}
function badgeClass(status) {
  if (status === 'ok')           return 'bg-success-500/20 text-success-400'
  if (status === 'error')        return 'bg-danger-500/20 text-danger-400'
  if (status === 'unconfigured') return 'bg-gray-200 dark:bg-surface-600 text-gray-400 dark:text-slate-500'
  return 'bg-gray-200 dark:bg-surface-600 text-gray-400 dark:text-slate-500'
}
function dotClass(status) {
  if (status === 'ok')           return 'bg-success-400'
  if (status === 'error')        return 'bg-danger-400'
  if (status === 'unconfigured') return 'bg-gray-300 dark:bg-slate-600'
  return 'bg-gray-300 dark:bg-slate-600'
}
function borderClass(status) {
  if (status === 'ok')           return 'border-success-500/30'
  if (status === 'error')        return 'border-danger-500/30'
  if (status === 'unconfigured') return 'border-gray-200 dark:border-slate-700'
  return 'border-gray-200 dark:border-slate-700'
}

onMounted(() => {
  refresh()
  refreshServices()
  refreshSysinfo()
})
</script>
