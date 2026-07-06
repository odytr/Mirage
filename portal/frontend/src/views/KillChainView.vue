<template>
  <AppLayout>
  <div class="p-6 space-y-6">

    <!-- Header -->
    <div class="flex items-start justify-between">
      <div>
        <h1 class="text-xl font-semibold text-gray-900 dark:text-slate-100">Kill Chain Analysis</h1>
        <p class="text-sm text-gray-500 dark:text-slate-400 mt-0.5">
          Attackers tracked across multiple honeypot stages, mapped to MITRE ATT&amp;CK
        </p>
      </div>
      <button
        @click="load"
        :disabled="loading"
        class="text-xs px-3 py-1.5 rounded bg-gray-100 dark:bg-surface-700 text-gray-600 dark:text-slate-300
               hover:bg-gray-200 dark:hover:bg-surface-600 disabled:opacity-40 transition"
      >Refresh</button>
    </div>

    <!-- Stats bar -->
    <div class="grid grid-cols-2 sm:grid-cols-4 gap-3">
      <div class="bg-white dark:bg-surface-800 rounded border border-gray-200 dark:border-surface-600 px-4 py-3">
        <div class="text-2xl font-bold text-gray-900 dark:text-slate-100">{{ items.length }}</div>
        <div class="text-xs text-gray-500 dark:text-slate-400 mt-0.5">Multi-stage Attackers</div>
      </div>
      <div class="bg-white dark:bg-surface-800 rounded border border-gray-200 dark:border-surface-600 px-4 py-3">
        <div class="text-2xl font-bold text-indigo-600 dark:text-indigo-400">{{ fullChainCount }}</div>
        <div class="text-xs text-gray-500 dark:text-slate-400 mt-0.5">Full 3-Stage Kill Chains</div>
      </div>
      <div class="bg-white dark:bg-surface-800 rounded border border-gray-200 dark:border-surface-600 px-4 py-3">
        <div class="text-2xl font-bold text-amber-600 dark:text-amber-400">{{ twoStageCount }}</div>
        <div class="text-xs text-gray-500 dark:text-slate-400 mt-0.5">2-Stage Progressions</div>
      </div>
      <div class="bg-white dark:bg-surface-800 rounded border border-gray-200 dark:border-surface-600 px-4 py-3">
        <div class="text-2xl font-bold text-red-600 dark:text-red-400">{{ highThreatCount }}</div>
        <div class="text-xs text-gray-500 dark:text-slate-400 mt-0.5">High-Risk (score ≥ 60)</div>
      </div>
    </div>

    <!-- MITRE legend -->
    <div class="flex flex-wrap gap-3">
      <div v-for="stage in STAGES" :key="stage.source"
           class="flex items-center gap-2 px-3 py-1.5 rounded text-xs font-medium border"
           :class="stageLegendClass(stage.color)">
        <span class="font-bold">{{ stage.stage }}</span>
        <span>{{ stage.tactic }}</span>
        <span class="opacity-60">{{ stage.technique_id }}</span>
      </div>
    </div>

    <!-- Loading -->
    <div v-if="loading" class="text-center py-16 text-gray-400 dark:text-slate-500 text-sm">
      Loading kill chain data...
    </div>

    <!-- Error -->
    <div v-else-if="error" class="text-center py-16 text-red-500 text-sm">{{ error }}</div>

    <!-- Empty -->
    <div v-else-if="!items.length" class="text-center py-16 text-gray-400 dark:text-slate-500 text-sm">
      No multi-stage attackers found yet.
    </div>

    <!-- Table -->
    <div v-else class="bg-white dark:bg-surface-800 rounded border border-gray-200 dark:border-surface-600 overflow-hidden">

      <!-- Filter bar -->
      <div class="flex items-center gap-3 px-4 py-3 border-b border-gray-100 dark:border-surface-600">
        <div class="flex gap-1">
          <button v-for="f in FILTERS" :key="f.value"
                  @click="filter = f.value"
                  :class="filter === f.value
                    ? 'bg-accent-500 text-white'
                    : 'bg-gray-100 dark:bg-surface-700 text-gray-600 dark:text-slate-300 hover:bg-gray-200 dark:hover:bg-surface-600'"
                  class="text-xs px-3 py-1 rounded transition">
            {{ f.label }}
          </button>
        </div>
        <span class="text-xs text-gray-400 dark:text-slate-500 ml-auto">
          {{ filteredItems.length }} attacker{{ filteredItems.length === 1 ? '' : 's' }}
        </span>
      </div>

      <table class="w-full text-xs">
        <thead class="bg-gray-50 dark:bg-surface-700 text-gray-500 dark:text-slate-400 uppercase tracking-wide">
          <tr>
            <th class="text-left px-4 py-2 w-8"></th>
            <th class="text-left px-4 py-2">IP Address</th>
            <th class="text-left px-4 py-2">Score</th>
            <th class="text-left px-4 py-2">Country</th>
            <th class="text-left px-4 py-2">Kill Chain Progression</th>
            <th class="text-left px-4 py-2">Events</th>
            <th class="text-left px-4 py-2">Duration</th>
            <th class="text-left px-4 py-2">First Seen</th>
          </tr>
        </thead>
        <tbody>
          <template v-for="item in filteredItems" :key="item.ip">

            <!-- Main row -->
            <tr
              @click="toggleExpand(item.ip)"
              class="border-t border-gray-100 dark:border-surface-600 cursor-pointer
                     hover:bg-gray-50 dark:hover:bg-surface-700 transition"
              :class="expanded === item.ip ? 'bg-gray-50 dark:bg-surface-700' : ''"
            >
              <td class="px-4 py-2.5">
                <svg class="w-3.5 h-3.5 text-gray-400 dark:text-slate-500 transition-transform"
                     :class="expanded === item.ip ? 'rotate-90' : ''"
                     fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2.5">
                  <path stroke-linecap="round" stroke-linejoin="round" d="M9 5l7 7-7 7"/>
                </svg>
              </td>
              <td class="px-4 py-2.5 font-mono font-medium text-gray-900 dark:text-slate-100">
                {{ item.ip }}
              </td>
              <td class="px-4 py-2.5">
                <span v-if="item.threat_score != null"
                      class="px-1.5 py-0.5 rounded text-[10px] font-semibold"
                      :class="scoreClass(item.threat_score)">
                  {{ item.threat_score }}
                </span>
                <span v-else class="text-gray-300 dark:text-slate-600">-</span>
              </td>
              <td class="px-4 py-2.5 text-gray-600 dark:text-slate-300">
                {{ item.country || '-' }}
              </td>
              <td class="px-4 py-2.5">
                <div class="flex items-center gap-1">
                  <template v-for="(stage, idx) in item.stages" :key="stage.source">
                    <span class="px-2 py-0.5 rounded-full text-[10px] font-medium"
                          :class="stagePillClass(stage.color)">
                      {{ stageShortLabel(stage.source) }}
                    </span>
                    <svg v-if="idx < item.stages.length - 1"
                         class="w-3 h-3 text-gray-300 dark:text-slate-600 flex-shrink-0"
                         fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
                      <path stroke-linecap="round" stroke-linejoin="round" d="M9 5l7 7-7 7"/>
                    </svg>
                  </template>
                  <span v-if="item.stage_count === 3"
                        class="ml-1 px-1.5 py-0.5 rounded text-[9px] font-bold
                               bg-red-100 dark:bg-red-900/40 text-red-600 dark:text-red-400">
                    FULL
                  </span>
                </div>
              </td>
              <td class="px-4 py-2.5 text-gray-600 dark:text-slate-300">
                {{ totalEvents(item) }}
              </td>
              <td class="px-4 py-2.5 text-gray-600 dark:text-slate-300">
                {{ formatDuration(item.duration_seconds) }}
              </td>
              <td class="px-4 py-2.5 text-gray-500 dark:text-slate-400">
                {{ formatDate(item.first_seen) }}
              </td>
            </tr>

            <!-- Expanded detail -->
            <tr v-if="expanded === item.ip"
                class="border-t border-gray-100 dark:border-surface-600 bg-gray-50 dark:bg-surface-700">
              <td colspan="8" class="px-6 py-5">
                <div class="space-y-4">

                  <!-- IP context bar -->
                  <div class="flex flex-wrap items-center gap-4 text-xs">
                    <span v-if="item.org" class="text-gray-500 dark:text-slate-400">
                      <span class="text-gray-400 dark:text-slate-500">Org:</span>
                      <span class="ml-1 text-gray-700 dark:text-slate-200">{{ item.org }}</span>
                    </span>
                    <span v-if="item.country_name" class="text-gray-500 dark:text-slate-400">
                      <span class="text-gray-400 dark:text-slate-500">Country:</span>
                      <span class="ml-1 text-gray-700 dark:text-slate-200">{{ item.country_name }}</span>
                    </span>
                    <span v-if="item.threat_score != null" class="text-gray-500 dark:text-slate-400">
                      <span class="text-gray-400 dark:text-slate-500">Threat Score:</span>
                      <span class="ml-1 font-semibold" :class="scoreTextClass(item.threat_score)">{{ item.threat_score }}</span>
                    </span>
                    <button
                      @click.stop="goToThreat(item.ip)"
                      class="ml-auto text-xs text-accent-500 hover:text-accent-400 font-medium transition">
                      View Full Threat Profile →
                    </button>
                  </div>

                  <!-- Kill chain timeline -->
                  <div class="relative pl-1">
                    <!-- Connecting line -->
                    <div class="absolute left-[19px] top-5 bottom-5 w-px bg-gray-200 dark:bg-surface-600"></div>

                    <div class="space-y-3">
                      <div v-for="(stage, idx) in item.stages" :key="stage.source" class="flex gap-4">

                        <!-- Stage dot -->
                        <div class="relative z-10 flex-shrink-0 w-10 h-10 rounded-full flex items-center justify-center
                                    text-white font-bold text-sm shadow-md"
                             :class="stageDotClass(stage.color)">
                          {{ stage.stage }}
                        </div>

                        <!-- Stage card -->
                        <div class="flex-1 bg-white dark:bg-surface-800 rounded border border-gray-200 dark:border-surface-600 p-3">
                          <div class="flex items-start justify-between gap-2">
                            <div>
                              <div class="flex items-center gap-2 flex-wrap">
                                <span class="font-semibold text-sm text-gray-900 dark:text-slate-100">
                                  {{ sourceLabel(stage.source) }}
                                </span>
                                <span class="text-xs px-2 py-0.5 rounded font-medium"
                                      :class="stagePillClass(stage.color)">
                                  {{ stage.tactic }}
                                </span>
                              </div>
                              <div class="mt-1 text-xs text-gray-500 dark:text-slate-400">
                                {{ stage.description }}
                              </div>
                            </div>
                            <div class="text-right flex-shrink-0">
                              <div class="text-xs font-mono font-semibold text-gray-700 dark:text-slate-200">
                                {{ stage.technique_id }}
                              </div>
                              <div class="text-[10px] text-gray-400 dark:text-slate-500 mt-0.5">
                                {{ stage.technique }}
                              </div>
                            </div>
                          </div>

                          <div class="mt-2.5 flex flex-wrap gap-x-5 gap-y-1 text-xs text-gray-500 dark:text-slate-400">
                            <span>
                              <span class="text-gray-400 dark:text-slate-500">First hit:</span>
                              <span class="ml-1 text-gray-700 dark:text-slate-200">{{ formatDate(stage.first_seen) || '-' }}</span>
                            </span>
                            <span>
                              <span class="text-gray-400 dark:text-slate-500">Last hit:</span>
                              <span class="ml-1 text-gray-700 dark:text-slate-200">{{ formatDate(stage.last_seen) || '-' }}</span>
                            </span>
                            <span>
                              <span class="text-gray-400 dark:text-slate-500">Events:</span>
                              <span class="ml-1 text-gray-700 dark:text-slate-200">{{ stage.count.toLocaleString() }}</span>
                            </span>
                          </div>

                          <div class="mt-2 text-[10px] text-gray-400 dark:text-slate-500 font-mono">
                            MITRE ATT&amp;CK · {{ stage.tactic_id }} · {{ stage.technique_id }}
                          </div>
                        </div>
                      </div>
                    </div>
                  </div>

                  <!-- Duration summary -->
                  <div v-if="item.duration_seconds != null"
                       class="ml-14 text-xs text-gray-500 dark:text-slate-400">
                    Total attack duration:
                    <span class="font-semibold text-gray-700 dark:text-slate-200">
                      {{ formatDuration(item.duration_seconds) }}
                    </span>
                    from first probe to last exploitation event
                  </div>

                </div>
              </td>
            </tr>

          </template>
        </tbody>
      </table>
    </div>

  </div>
  </AppLayout>
</template>

<script setup>
import { ref, computed, onMounted } from 'vue'
import { useRouter } from 'vue-router'
import { useAuthStore } from '../stores/auth.js'
import AppLayout from '../components/AppLayout.vue'

const router = useRouter()
const auth   = useAuthStore()

const items    = ref([])
const loading  = ref(false)
const error    = ref('')
const expanded = ref(null)
const filter   = ref('all')

const FILTERS = [
  { value: 'all', label: 'All' },
  { value: '3',   label: 'Full Kill Chain (3)' },
  { value: '2',   label: '2-Stage' },
]

const STAGES = [
  { source: 'honeyd',  tactic: 'Reconnaissance',   technique_id: 'T1595', color: 'indigo', stage: 1 },
  { source: 'cowrie',  tactic: 'Credential Access', technique_id: 'T1110', color: 'amber',  stage: 2 },
  { source: 'dionaea', tactic: 'Initial Access',    technique_id: 'T1190', color: 'red',    stage: 3 },
]

async function load() {
  loading.value = true
  error.value   = ''
  try {
    const resp = await fetch('/api/killchain', {
      headers: { Authorization: `Bearer ${auth.token}` },
    })
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`)
    items.value = await resp.json()
  } catch (e) {
    error.value = e.message || 'Failed to load kill chain data'
  } finally {
    loading.value = false
  }
}

onMounted(load)

// Computed

const fullChainCount  = computed(() => items.value.filter(i => i.stage_count === 3).length)
const twoStageCount   = computed(() => items.value.filter(i => i.stage_count === 2).length)
const highThreatCount = computed(() => items.value.filter(i => (i.threat_score || 0) >= 60).length)

const filteredItems = computed(() => {
  if (filter.value === '3') return items.value.filter(i => i.stage_count === 3)
  if (filter.value === '2') return items.value.filter(i => i.stage_count === 2)
  return items.value
})

// Helpers

function toggleExpand(ip) {
  expanded.value = expanded.value === ip ? null : ip
}

function goToThreat(ip) {
  router.push('/threats?ip=' + ip)
}

function totalEvents(item) {
  return item.stages.reduce((s, st) => s + (st.count || 0), 0).toLocaleString()
}


function formatDuration(seconds) {
  if (seconds == null) return '-'
  if (seconds < 60)   return `${seconds}s`
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ${seconds % 60}s`
  const h = Math.floor(seconds / 3600)
  const m = Math.floor((seconds % 3600) / 60)
  return m > 0 ? `${h}h ${m}m` : `${h}h`
}

function formatDate(ts) {
  if (!ts) return ''
  try {
    return new Date(ts).toLocaleString('en-GB', {
      day: '2-digit', month: 'short', year: 'numeric',
      hour: '2-digit', minute: '2-digit',
    })
  } catch {
    return ts
  }
}

function stageShortLabel(source) {
  return { honeyd: 'Recon', cowrie: 'Brute', dionaea: 'Exploit' }[source] || source
}

function sourceLabel(source) {
  return {
    honeyd:  'Honeyd - Network Probe',
    cowrie:  'Cowrie - SSH/Telnet',
    dionaea: 'Dionaea - Service Exploitation',
  }[source] || source
}

function scoreClass(score) {
  if (score >= 80) return 'bg-red-100 dark:bg-red-900/40 text-red-700 dark:text-red-300'
  if (score >= 60) return 'bg-orange-100 dark:bg-orange-900/40 text-orange-700 dark:text-orange-300'
  if (score >= 40) return 'bg-yellow-100 dark:bg-yellow-900/40 text-yellow-700 dark:text-yellow-300'
  return 'bg-gray-100 dark:bg-surface-700 text-gray-600 dark:text-slate-300'
}

function scoreTextClass(score) {
  if (score >= 80) return 'text-red-600 dark:text-red-400'
  if (score >= 60) return 'text-orange-600 dark:text-orange-400'
  if (score >= 40) return 'text-yellow-600 dark:text-yellow-400'
  return 'text-gray-700 dark:text-slate-200'
}

function stagePillClass(_color) {
  return 'bg-gray-100 dark:bg-surface-700 text-gray-600 dark:text-slate-300'
}

function stageDotClass(_color) {
  return 'bg-gray-500 dark:bg-slate-600'
}

function stageLegendClass(_color) {
  return 'bg-gray-100 dark:bg-surface-700 border-gray-200 dark:border-surface-600 text-gray-600 dark:text-slate-300'
}
</script>
