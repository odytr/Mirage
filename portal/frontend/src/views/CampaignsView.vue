<template>
  <AppLayout>
    <div class="p-6 space-y-5">

      <div class="flex items-center justify-between">
        <div>
          <h1 class="text-2xl font-bold text-gray-900 dark:text-slate-100">Attack Campaigns</h1>
          <p class="text-gray-500 dark:text-slate-400 text-sm mt-0.5">
            Attacker IPs grouped by shared malware, SSH tooling, or credentials.
          </p>
        </div>
        <div v-if="result" class="text-right">
          <p class="text-2xl font-bold text-gray-900 dark:text-slate-100">{{ result.total.toLocaleString() }}</p>
          <p class="text-xs text-gray-400 dark:text-slate-500">cluster{{ result.total !== 1 ? 's' : '' }}</p>
        </div>
      </div>

      <!-- Filters -->
      <div class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 p-4">
        <div class="flex items-center gap-2 flex-wrap mb-3">
          <span class="text-xs text-gray-400 dark:text-slate-500 uppercase tracking-wider shrink-0">Basis</span>
          <button
            v-for="b in basisOpts" :key="b.value"
            @click="setBasis(b.value)"
            class="px-3 py-1 text-xs rounded-full border transition"
            :class="selectedBasis === b.value
              ? 'bg-accent-500 border-accent-500 text-white font-medium'
              : 'border-gray-300 dark:border-slate-600 text-gray-500 dark:text-slate-400 hover:border-accent-500 hover:text-accent-500'"
          >{{ b.label }}</button>
        </div>
        <div class="flex items-center gap-3">
          <input
            v-model="searchQ"
            @keydown.enter="load(1)"
            type="text"
            placeholder="Search by name or signal..."
            class="flex-1 max-w-sm bg-gray-50 dark:bg-surface-700 border border-gray-300 dark:border-slate-600
                   rounded-lg px-3 py-2 text-sm text-gray-800 dark:text-slate-200
                   placeholder-gray-300 dark:placeholder-slate-600
                   focus:outline-none focus:border-accent-500 transition"
          />
          <button
            @click="load(1)"
            :disabled="loading"
            class="px-4 py-2 bg-accent-500 hover:bg-accent-400 text-white text-sm font-medium
                   rounded-lg disabled:opacity-40 transition"
          >Search</button>
          <button
            @click="clearFilters"
            class="px-4 py-2 text-sm text-gray-500 dark:text-slate-400
                   border border-gray-300 dark:border-slate-600 rounded-lg
                   hover:text-gray-800 dark:hover:text-slate-200 transition"
          >Clear</button>
          <span v-if="result" class="text-xs text-gray-400 dark:text-slate-500 ml-auto">
            {{ result.total.toLocaleString() }} cluster{{ result.total !== 1 ? 's' : '' }}
            &nbsp;·&nbsp; page {{ result.page }} of {{ result.pages }}
          </span>
        </div>
      </div>

      <!-- Error -->
      <div v-if="error" class="bg-danger-500/10 border border-danger-500/30 text-danger-400 text-sm rounded-lg px-4 py-3">
        {{ error }}
      </div>

      <!-- Loading skeleton -->
      <div v-if="loading" class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 p-4 space-y-3">
        <div v-for="i in 8" :key="i" class="h-12 bg-gray-100 dark:bg-slate-700 rounded animate-pulse" />
      </div>

      <!-- Results table -->
      <div
        v-else-if="result && result.items.length"
        class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 overflow-hidden"
      >
        <table class="w-full text-sm">
          <thead>
            <tr class="border-b border-gray-200 dark:border-slate-700">
              <th class="px-4 py-3 text-left text-xs font-medium text-gray-400 dark:text-slate-500 uppercase tracking-wider w-8"></th>
              <th class="px-4 py-3 text-left text-xs font-medium text-gray-400 dark:text-slate-500 uppercase tracking-wider">Campaign</th>
              <th class="px-4 py-3 text-left text-xs font-medium text-gray-400 dark:text-slate-500 uppercase tracking-wider w-28">Basis</th>
              <th class="px-4 py-3 text-center text-xs font-medium text-gray-400 dark:text-slate-500 uppercase tracking-wider w-20">IPs</th>
              <th class="px-4 py-3 text-center text-xs font-medium text-gray-400 dark:text-slate-500 uppercase tracking-wider w-24">Avg Score</th>
              <th class="px-4 py-3 text-left text-xs font-medium text-gray-400 dark:text-slate-500 uppercase tracking-wider w-16">Top CC</th>
              <th class="px-4 py-3 text-left text-xs font-medium text-gray-400 dark:text-slate-500 uppercase tracking-wider hidden xl:table-cell">Last Seen</th>
            </tr>
          </thead>
          <tbody>
            <template v-for="c in result.items" :key="c.campaign_id">
              <tr
                class="border-b border-gray-200/50 dark:border-slate-700/50
                       hover:bg-gray-50 dark:hover:bg-surface-700 cursor-pointer transition-colors"
                @click="toggleExpand(c.campaign_id)"
              >
                <td class="px-4 py-3 text-gray-400 dark:text-slate-500">
                  <svg
                    class="w-4 h-4 transition-transform duration-200"
                    :class="expandedId === c.campaign_id ? 'rotate-90 text-accent-400' : ''"
                    fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2"
                  >
                    <path stroke-linecap="round" stroke-linejoin="round" d="M9 5l7 7-7 7"/>
                  </svg>
                </td>

                <td class="px-4 py-3">
                  <div class="flex items-center gap-2 flex-wrap">
                    <span class="font-semibold text-gray-800 dark:text-slate-200">{{ c.name }}</span>
                    <span
                      v-if="c.dominant_malware_families?.length"
                      class="text-[10px] px-1.5 py-0.5 rounded font-mono
                             bg-warning-500/15 text-warning-400 border border-warning-500/30"
                    >{{ c.dominant_malware_families[0] }}</span>
                    <span
                      v-else-if="c.dominant_ssh_banners?.length"
                      class="text-[10px] px-1.5 py-0.5 rounded font-mono
                             bg-accent-500/15 text-accent-400 border border-accent-500/30 truncate max-w-[160px]"
                      :title="c.dominant_ssh_banners[0]"
                    >{{ c.dominant_ssh_banners[0] }}</span>
                  </div>
                </td>

                <td class="px-4 py-3">
                  <span class="text-[10px] px-2 py-0.5 rounded-full font-medium border"
                        :class="basisStyle(c.cluster_basis)">
                    {{ basisLabel(c.cluster_basis) }}
                  </span>
                </td>

                <td class="px-4 py-3 text-center">
                  <span class="text-sm font-bold text-gray-700 dark:text-slate-300">
                    {{ c.member_count.toLocaleString() }}
                  </span>
                </td>

                <td class="px-4 py-3 text-center">
                  <span
                    class="inline-block w-11 text-center text-xs font-bold px-1.5 py-0.5 rounded"
                    :class="scoreClass(c.threat_score_avg)"
                  >{{ c.threat_score_avg }}</span>
                </td>

                <td class="px-4 py-3 text-xs font-medium text-gray-500 dark:text-slate-400">
                  {{ c.top_country ?? '-' }}
                </td>

                <td class="px-4 py-3 text-xs text-gray-400 dark:text-slate-500 hidden xl:table-cell">
                  {{ c.last_seen ? formatDate(c.last_seen) : '-' }}
                </td>
              </tr>

              <!-- Expanded detail row -->
              <tr v-if="expandedId === c.campaign_id" class="border-b border-gray-200/50 dark:border-slate-700/50">
                <td colspan="7" class="px-6 py-5 bg-gray-50/50 dark:bg-surface-700/50">
                  <div class="space-y-4">

                    <!-- Signals summary -->
                    <div class="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-3">
                      <div class="space-y-0.5">
                        <p class="text-[10px] text-gray-400 dark:text-slate-500 uppercase tracking-wider">Cluster Basis</p>
                        <p class="text-xs font-semibold text-gray-800 dark:text-slate-200">{{ basisLabel(c.cluster_basis) }}</p>
                      </div>
                      <div class="space-y-0.5">
                        <p class="text-[10px] text-gray-400 dark:text-slate-500 uppercase tracking-wider">Member IPs</p>
                        <p class="text-xs font-semibold text-gray-800 dark:text-slate-200">{{ c.member_count.toLocaleString() }}</p>
                      </div>
                      <div class="space-y-0.5">
                        <p class="text-[10px] text-gray-400 dark:text-slate-500 uppercase tracking-wider">Score Range</p>
                        <p class="text-xs font-semibold text-gray-800 dark:text-slate-200">
                          {{ c.threat_score_min }}-{{ c.threat_score_max }}
                          <span class="font-normal text-gray-400 dark:text-slate-500">(avg {{ c.threat_score_avg }})</span>
                        </p>
                      </div>
                      <div class="space-y-0.5">
                        <p class="text-[10px] text-gray-400 dark:text-slate-500 uppercase tracking-wider">First Seen</p>
                        <p class="text-xs font-semibold text-gray-800 dark:text-slate-200">{{ c.first_seen ? formatDate(c.first_seen) : '-' }}</p>
                      </div>
                      <div class="space-y-0.5">
                        <p class="text-[10px] text-gray-400 dark:text-slate-500 uppercase tracking-wider">Last Seen</p>
                        <p class="text-xs font-semibold text-gray-800 dark:text-slate-200">{{ c.last_seen ? formatDate(c.last_seen) : '-' }}</p>
                      </div>
                    </div>

                    <!-- Malware families -->
                    <div v-if="c.dominant_malware_families?.length">
                      <p class="text-[10px] text-gray-400 dark:text-slate-500 uppercase tracking-wider mb-1.5">Malware Families</p>
                      <div class="flex flex-wrap gap-1.5">
                        <span v-for="fam in c.dominant_malware_families" :key="fam"
                              class="text-[10px] px-2 py-0.5 rounded-full font-medium
                                     bg-warning-500/15 text-warning-400 border border-warning-500/30">
                          {{ fam }}
                        </span>
                      </div>
                    </div>

                    <!-- SSH banners -->
                    <div v-if="c.dominant_ssh_banners?.length">
                      <p class="text-[10px] text-gray-400 dark:text-slate-500 uppercase tracking-wider mb-1.5">SSH Client Banners</p>
                      <div class="flex flex-wrap gap-1.5">
                        <span v-for="banner in c.dominant_ssh_banners" :key="banner"
                              class="text-[10px] font-mono px-2 py-0.5 rounded
                                     bg-gray-100 dark:bg-surface-600
                                     text-gray-700 dark:text-slate-300
                                     border border-gray-300 dark:border-slate-600">
                          {{ banner }}
                        </span>
                      </div>
                    </div>

                    <!-- Credentials -->
                    <div v-if="c.dominant_credentials?.length">
                      <p class="text-[10px] text-gray-400 dark:text-slate-500 uppercase tracking-wider mb-1.5">Credential Pairs</p>
                      <div class="flex flex-wrap gap-1.5">
                        <span v-for="(pair, i) in c.dominant_credentials" :key="i"
                              class="text-[10px] font-mono px-2 py-0.5 rounded
                                     bg-gray-100 dark:bg-surface-600
                                     text-gray-700 dark:text-slate-300
                                     border border-gray-300 dark:border-slate-600">
                          {{ Array.isArray(pair) ? pair.join(' / ') : pair }}
                        </span>
                      </div>
                    </div>

                    <!-- Country breakdown -->
                    <div v-if="c.country_breakdown && Object.keys(c.country_breakdown).length">
                      <p class="text-[10px] text-gray-400 dark:text-slate-500 uppercase tracking-wider mb-1.5">Country Breakdown</p>
                      <div class="flex flex-wrap gap-x-4 gap-y-1">
                        <div v-for="(count, cc) in c.country_breakdown" :key="cc"
                             class="flex items-center gap-1.5 text-[10px]">
                          <span class="font-mono font-semibold text-gray-700 dark:text-slate-300 w-6">{{ cc }}</span>
                          <div class="w-16 bg-gray-200 dark:bg-slate-700 rounded-full h-1">
                            <div class="h-1 rounded-full bg-accent-500/60"
                                 :style="{ width: countryBarPct(c.country_breakdown, count) + '%' }"/>
                          </div>
                          <span class="text-gray-500 dark:text-slate-400">{{ count }}</span>
                        </div>
                      </div>
                    </div>

                    <!-- Member IPs -->
                    <div>
                      <div class="flex items-center justify-between mb-2">
                        <p class="text-[10px] text-gray-400 dark:text-slate-500 uppercase tracking-wider">
                          Member IPs
                          <span v-if="ipResult" class="normal-case font-normal">
                            - showing {{ ipResult.items.length }} of {{ ipResult.total.toLocaleString() }}
                          </span>
                        </p>
                        <div class="flex items-center gap-2">
                          <button
                            v-if="!ipResult && !ipLoading"
                            @click="loadIps(c.campaign_id, 1)"
                            class="text-xs text-accent-500 hover:underline"
                          >Load IPs</button>
                          <button
                            v-if="ipResult?.items?.length"
                            @click="viewSessions(ipResult.items.map(i => i.ip))"
                            class="flex items-center gap-1 text-[11px] px-2 py-1 rounded-lg border
                                   border-accent-500/30 text-accent-400 hover:bg-accent-500/10 transition"
                          >
                            <svg class="w-3 h-3" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
                              <path stroke-linecap="round" stroke-linejoin="round"
                                d="M5.25 5.653c0-.856.917-1.398 1.667-.986l11.54 6.347a1.125 1.125 0 010 1.972l-11.54 6.347a1.125 1.125 0 01-1.667-.986V5.653z"/>
                            </svg>
                            View sessions
                          </button>
                        </div>
                      </div>

                      <div v-if="ipLoading" class="space-y-1.5">
                        <div v-for="i in 5" :key="i" class="h-8 bg-gray-100 dark:bg-slate-700 rounded animate-pulse" />
                      </div>

                      <div v-else-if="ipResult">
                        <div class="space-y-1 max-h-64 overflow-y-auto">
                          <div
                            v-for="ip in ipResult.items" :key="ip.ip"
                            class="flex items-center gap-3 px-3 py-1.5 rounded
                                   hover:bg-gray-100 dark:hover:bg-surface-600 transition cursor-pointer"
                            @click="goToThreat(ip.ip)"
                          >
                            <span class="font-mono text-xs text-gray-700 dark:text-slate-300 w-32 shrink-0">{{ ip.ip }}</span>
                            <span
                              v-if="ip.threat_score != null"
                              class="text-[10px] font-bold px-1.5 py-0.5 rounded w-10 text-center shrink-0"
                              :class="scoreClass(ip.threat_score)"
                            >{{ ip.threat_score }}</span>
                            <span class="text-[10px] text-gray-400 dark:text-slate-500 w-6 shrink-0">{{ ip.country ?? '' }}</span>
                            <span class="text-[10px] text-gray-500 dark:text-slate-400 truncate">{{ ip.org ?? '' }}</span>
                            <svg class="w-3 h-3 text-gray-300 dark:text-slate-600 shrink-0 ml-auto" fill="none"
                                 viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
                              <path stroke-linecap="round" stroke-linejoin="round" d="M9 5l7 7-7 7"/>
                            </svg>
                          </div>
                        </div>

                        <!-- IP pagination -->
                        <div v-if="ipResult.pages > 1" class="flex items-center justify-between mt-3 pt-3 border-t border-gray-100 dark:border-slate-700">
                          <button
                            @click="loadIps(c.campaign_id, ipResult.page - 1)"
                            :disabled="ipResult.page <= 1"
                            class="px-3 py-1 text-xs text-gray-500 dark:text-slate-400
                                   border border-gray-300 dark:border-slate-600 rounded-lg
                                   hover:text-gray-800 dark:hover:text-slate-200
                                   disabled:opacity-30 disabled:cursor-not-allowed transition"
                          >← Prev</button>
                          <span class="text-xs text-gray-400 dark:text-slate-500">
                            {{ ipResult.page }} / {{ ipResult.pages }}
                          </span>
                          <button
                            @click="loadIps(c.campaign_id, ipResult.page + 1)"
                            :disabled="ipResult.page >= ipResult.pages"
                            class="px-3 py-1 text-xs text-gray-500 dark:text-slate-400
                                   border border-gray-300 dark:border-slate-600 rounded-lg
                                   hover:text-gray-800 dark:hover:text-slate-200
                                   disabled:opacity-30 disabled:cursor-not-allowed transition"
                          >Next →</button>
                        </div>
                      </div>
                    </div>

                  </div>
                </td>
              </tr>
            </template>
          </tbody>
        </table>

        <!-- Pagination -->
        <div v-if="result.pages > 1"
             class="px-5 py-4 border-t border-gray-200 dark:border-slate-700 flex items-center justify-between">
          <button
            @click="load(result.page - 1)"
            :disabled="result.page <= 1"
            class="px-3 py-1.5 text-xs text-gray-500 dark:text-slate-400
                   border border-gray-300 dark:border-slate-600 rounded-lg
                   hover:text-gray-800 dark:hover:text-slate-200
                   disabled:opacity-30 disabled:cursor-not-allowed transition"
          >← Prev</button>
          <div class="flex items-center gap-1">
            <button
              v-for="p in pageRange"
              :key="p"
              @click="load(p)"
              class="w-8 h-8 text-xs rounded-lg transition"
              :class="p === result.page
                ? 'bg-accent-500 text-white font-semibold'
                : 'text-gray-500 dark:text-slate-400 hover:bg-gray-100 dark:hover:bg-surface-600'"
            >{{ p }}</button>
          </div>
          <button
            @click="load(result.page + 1)"
            :disabled="result.page >= result.pages"
            class="px-3 py-1.5 text-xs text-gray-500 dark:text-slate-400
                   border border-gray-300 dark:border-slate-600 rounded-lg
                   hover:text-gray-800 dark:hover:text-slate-200
                   disabled:opacity-30 disabled:cursor-not-allowed transition"
          >Next →</button>
        </div>
      </div>

      <!-- No results -->
      <div
        v-else-if="result && !result.items.length"
        class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 px-5 py-16 text-center"
      >
        <p class="text-gray-500 dark:text-slate-400 text-sm">No campaigns found.</p>
        <p class="text-gray-300 dark:text-slate-600 text-xs mt-1">
          Campaign clustering runs every 6 hours. Check back after the first cycle completes.
        </p>
      </div>

      <!-- Initial state -->
      <div
        v-else-if="!result && !loading"
        class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 px-5 py-16 text-center"
      >
        <p class="text-gray-400 dark:text-slate-500 text-sm">Loading campaigns...</p>
      </div>

    </div>
  </AppLayout>
</template>

<script setup>
import { ref, computed, onMounted } from 'vue'
import { useRouter } from 'vue-router'
import AppLayout from '../components/AppLayout.vue'
import api from '../api/client.js'

const router  = useRouter()
const result  = ref(null)
const loading = ref(false)
const error   = ref(null)

const searchQ      = ref('')
const selectedBasis = ref(null)

const expandedId = ref(null)
const ipResult   = ref(null)
const ipLoading  = ref(false)

const basisOpts = [
  { label: 'All',          value: null              },
  { label: 'Malware',      value: 'malware_family'  },
  { label: 'SSH Banner',   value: 'ssh_banner'      },
  { label: 'Credentials',  value: 'credential'      },
]

function setBasis(v) {
  selectedBasis.value = v
  load(1)
}

function clearFilters() {
  searchQ.value      = ''
  selectedBasis.value = null
  load(1)
}

async function load(page = 1) {
  loading.value = true
  error.value   = null
  const params  = { page, page_size: 20 }
  if (selectedBasis.value) params.basis = selectedBasis.value
  if (searchQ.value.trim()) params.q    = searchQ.value.trim()
  try {
    const { data } = await api.get('/api/campaigns', { params })
    result.value = data
  } catch (e) {
    error.value = e.response?.data?.detail || 'Failed to load campaigns.'
  } finally {
    loading.value = false
  }
}

function toggleExpand(id) {
  if (expandedId.value === id) {
    expandedId.value = null
    ipResult.value   = null
    return
  }
  expandedId.value = id
  ipResult.value   = null
}

async function loadIps(campaignId, page = 1) {
  ipLoading.value = true
  try {
    const { data } = await api.get(`/api/campaigns/${campaignId}/ips`, {
      params: { page, page_size: 50 },
    })
    ipResult.value = data
  } catch {
    ipResult.value = { items: [], total: 0, page: 1, pages: 1 }
  } finally {
    ipLoading.value = false
  }
}

function goToThreat(ip) {
  router.push(`/threats?ip=${ip}`)
}

function viewSessions(ips) {
  router.push(`/sessions?ips=${ips.join(',')}`)
}

// Helpers

function basisLabel(basis) {
  const map = { malware_family: 'Malware', ssh_banner: 'SSH Banner', credential: 'Credential' }
  return map[basis] ?? basis
}

function basisStyle(basis) {
  const map = {
    malware_family: 'bg-warning-500/15 text-warning-400 border-warning-500/30',
    ssh_banner:     'bg-accent-500/15 text-accent-400 border-accent-500/30',
    credential:     'bg-success-500/15 text-success-400 border-success-500/30',
  }
  return map[basis] ?? 'bg-gray-100 dark:bg-surface-600 text-gray-500 dark:text-slate-400 border-gray-300 dark:border-slate-600'
}

function scoreClass(score) {
  if (score >= 80) return 'bg-danger-500/20 text-danger-400'
  if (score >= 60) return 'bg-orange-400/20 text-orange-400'
  if (score >= 30) return 'bg-warning-400/20 text-warning-400'
  return 'bg-success-500/20 text-success-500'
}

function formatDate(ts) {
  if (!ts) return ''
  return new Date(ts).toLocaleString('en-GB', {
    month: 'short', day: 'numeric',
    hour: '2-digit', minute: '2-digit',
  })
}

function countryBarPct(breakdown, count) {
  const max = Math.max(...Object.values(breakdown))
  return max ? Math.round((count / max) * 100) : 0
}

const pageRange = computed(() => {
  if (!result.value) return []
  const { page, pages } = result.value
  const range = []
  const start = Math.max(1, page - 2)
  const end   = Math.min(pages, page + 2)
  for (let p = start; p <= end; p++) range.push(p)
  return range
})

onMounted(() => load(1))
</script>
