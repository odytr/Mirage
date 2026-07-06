<template>
  <AppLayout>
    <div class="p-6 space-y-6">

      <!-- Header -->
      <div class="flex items-center justify-between flex-shrink-0">
        <div>
          <h1 class="text-2xl font-bold text-gray-900 dark:text-slate-100">Session Replay</h1>
          <p class="text-gray-500 dark:text-slate-400 text-sm mt-0.5">
            Replay attacker SSH sessions captured by Cowrie - every command they typed, live.
          </p>
        </div>
      </div>

      <!-- Main layout: session list + terminal -->
      <div class="flex gap-4 h-[720px]">

         <!-- Session list (left panel) -->
        <div class="w-72 flex-shrink-0 flex flex-col">
          <div class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700
                      flex flex-col overflow-hidden flex-1">

            <!-- List header -->
            <div class="px-4 py-3 border-b border-gray-200 dark:border-slate-700 flex items-center justify-between">
              <span class="text-sm font-semibold text-gray-800 dark:text-slate-200">Sessions</span>
              <span class="text-xs text-gray-400 dark:text-slate-500">{{ total }} total</span>
            </div>

            <!-- Filters -->
            <div class="px-3 py-2.5 border-b border-gray-200 dark:border-slate-700 space-y-2">
              <!-- Campaign multi-IP mode -->
              <div v-if="filterIpList.length" class="space-y-1.5">
                <div class="flex items-center justify-between">
                  <span class="text-[10px] text-accent-500 font-semibold uppercase tracking-wider">Campaign filter</span>
                  <button @click="clearCampaignFilter"
                    class="text-[10px] text-gray-400 hover:text-red-400 transition">Clear</button>
                </div>
                <div class="flex flex-wrap gap-1 max-h-20 overflow-y-auto">
                  <span v-for="ip in filterIpList" :key="ip"
                    class="text-[10px] font-mono px-1.5 py-0.5 rounded
                           bg-accent-500/10 text-accent-400 border border-accent-500/20">
                    {{ ip }}
                  </span>
                </div>
              </div>
              <!-- Single IP filter (hidden in campaign mode) -->
              <div v-else class="relative">
                <input
                  v-model="filterIp"
                  @keyup.enter="applyFilters"
                  type="text"
                  placeholder="Filter by IP... (press Enter)"
                  class="w-full text-xs px-2.5 py-1.5 rounded-lg border
                         bg-gray-50 dark:bg-surface-700
                         border-gray-300 dark:border-slate-600
                         text-gray-700 dark:text-slate-300
                         placeholder-gray-400 dark:placeholder-slate-500
                         focus:outline-none focus:border-accent-500 transition"
                  :class="filterIp ? 'pr-6' : ''"
                />
                <button v-if="filterIp" @click="filterIp = ''; applyFilters()"
                  class="absolute right-1.5 top-1/2 -translate-y-1/2 text-gray-400 hover:text-gray-600 dark:hover:text-slate-300">
                  <svg class="w-3 h-3" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2.5">
                    <path stroke-linecap="round" stroke-linejoin="round" d="M6 18L18 6M6 6l12 12"/>
                  </svg>
                </button>
              </div>
              <div class="flex gap-1.5">
                <button
                  v-for="opt in typeOpts"
                  :key="opt.value"
                  @click="filterType = opt.value; applyFilters()"
                  class="flex-1 text-[11px] py-1 rounded-lg border transition"
                  :class="filterType === opt.value
                    ? opt.value === 'pinned'
                      ? 'bg-accent-500/15 text-accent-400 border-accent-500/30'
                      : 'bg-accent-500/15 text-accent-400 border-accent-500/30'
                    : 'text-gray-500 dark:text-slate-400 border-gray-200 dark:border-slate-700 hover:border-gray-400 dark:hover:border-slate-500'"
                >{{ opt.label }}</button>
              </div>
            </div>

            <!-- Loading skeleton -->
            <div v-if="listLoading" class="p-3 space-y-2">
              <div v-for="i in 8" :key="i"
                   class="h-16 bg-gray-100 dark:bg-slate-700 rounded-lg animate-pulse" />
            </div>

            <!-- Empty state -->
            <div v-else-if="!sessions.length"
                 class="flex-1 flex flex-col items-center justify-center p-6 text-center">
              <svg class="w-10 h-10 text-gray-300 dark:text-slate-600 mb-3" fill="none"
                   viewBox="0 0 24 24" stroke="currentColor" stroke-width="1.5">
                <path stroke-linecap="round" stroke-linejoin="round"
                  d="M6.75 7.5l3 2.25-3 2.25m4.5 0h3m-9 8.25h13.5A2.25 2.25 0
                     0021 18V6a2.25 2.25 0 00-2.25-2.25H5.25A2.25 2.25 0 003
                     6v12a2.25 2.25 0 002.25 2.25z" />
              </svg>
              <p class="text-sm text-gray-500 dark:text-slate-400">No sessions yet</p>
              <p class="text-xs text-gray-400 dark:text-slate-500 mt-1">
                Sessions appear once real SSH attackers connect to Cowrie.
                Run <code class="font-mono bg-gray-100 dark:bg-slate-700 px-1 rounded">bash scripts/attack.sh</code>
                to generate demo traffic.
              </p>
            </div>

            <!-- Session items -->
            <div v-else class="flex-1 overflow-y-auto divide-y divide-gray-100 dark:divide-slate-700 sessions-scroll">
              <button
                v-for="s in sessions"
                :key="s.session_id"
                @click="selectSession(s)"
                class="w-full text-left px-4 py-3 transition hover:bg-gray-50 dark:hover:bg-surface-700"
                :class="selectedSession?.session_id === s.session_id
                  ? 'bg-accent-500/10 border-l-2 border-accent-500'
                  : ''"
              >
                <!-- IP + badges row -->
                <div class="flex items-center gap-2 mb-1">
                  <span class="font-mono text-sm font-semibold text-gray-800 dark:text-slate-200 truncate">
                    {{ s.src_ip || 'unknown' }}
                  </span>
                  <span
                    class="ml-auto flex-shrink-0 text-[10px] font-bold px-1.5 py-0.5 rounded-full"
                    :class="s.login_success
                      ? 'bg-danger-500/20 text-danger-400 border border-danger-500/30'
                      : 'bg-gray-100 dark:bg-slate-700 text-gray-500 dark:text-slate-400 border border-gray-200 dark:border-slate-600'"
                  >
                    {{ s.login_success ? 'BREACH' : 'PROBE' }}
                  </span>
                </div>

                <!-- Meta row -->
                <div class="flex items-center gap-3 text-[11px] text-gray-400 dark:text-slate-500">
                  <span>{{ timeAgo(s.started_at) }}</span>
                  <span v-if="s.command_count" class="flex items-center gap-1">
                    <svg class="w-3 h-3" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
                      <path stroke-linecap="round" stroke-linejoin="round"
                        d="M6.75 7.5l3 2.25-3 2.25m4.5 0h3" />
                    </svg>
                    {{ s.command_count }} cmd{{ s.command_count !== 1 ? 's' : '' }}
                  </span>
                  <span>{{ s.event_count }} events</span>
                </div>
              </button>
            </div>

            <!-- Pagination -->
            <div v-if="pages > 1"
                 class="px-4 py-2 border-t border-gray-200 dark:border-slate-700 flex items-center justify-between">
              <button
                @click="prevPage"
                :disabled="page <= 1"
                class="text-xs text-gray-400 dark:text-slate-500 hover:text-gray-700 dark:hover:text-slate-300
                       disabled:opacity-30 disabled:cursor-not-allowed transition"
              >← Prev</button>
              <span class="text-xs text-gray-400 dark:text-slate-500">{{ page }} / {{ pages }}</span>
              <button
                @click="nextPage"
                :disabled="page >= pages"
                class="text-xs text-gray-400 dark:text-slate-500 hover:text-gray-700 dark:hover:text-slate-300
                       disabled:opacity-30 disabled:cursor-not-allowed transition"
              >Next →</button>
            </div>

          </div>
        </div>

         <!-- Terminal panel (right) -->
        <div class="flex-1 min-w-0 flex flex-col">
          <div class="flex-1 flex flex-col bg-[#0d1117] border border-slate-700 overflow-hidden">

            <!-- Terminal title bar -->
            <div class="flex items-center gap-2 px-4 py-2.5 border-b border-slate-700 bg-[#161b22] flex-wrap">
              <div class="flex gap-1.5">
                <div class="w-3 h-3 rounded-full bg-red-500/70" />
                <div class="w-3 h-3 rounded-full bg-yellow-500/70" />
                <div class="w-3 h-3 rounded-full bg-green-500/70" />
              </div>
              <span class="ml-2 text-xs text-slate-400 font-mono">
                {{ selectedSession ? `cowrie - ${selectedSession.src_ip}` : 'cowrie - no session selected' }}
              </span>
              <!-- SSH client banner chip -->
              <span v-if="sshClient"
                    class="font-mono text-[10px] px-1.5 py-0.5 rounded
                           bg-slate-700/60 text-slate-300 border border-slate-600/50"
                    :title="`SSH client banner: ${sshClient}`"
              >
                {{ shortSshClient }}
              </span>
              <!-- Session ID chip -->
              <span v-if="selectedSession"
                    class="ml-auto font-mono text-[10px] text-slate-600 truncate max-w-[140px]">
                {{ selectedSession.session_id }}
              </span>
            </div>

            <!-- Search bar -->
            <div v-if="selectedSession && !eventsLoading && completedLines.length > 0"
                 class="px-4 py-2 border-b border-slate-700 bg-[#161b22] flex items-center gap-2">
              <svg class="w-3.5 h-3.5 text-slate-500 flex-shrink-0" fill="none" viewBox="0 0 24 24"
                   stroke="currentColor" stroke-width="2">
                <path stroke-linecap="round" stroke-linejoin="round"
                  d="M21 21l-4.35-4.35M17 11A6 6 0 1 1 5 11a6 6 0 0 1 12 0z"/>
              </svg>
              <input
                v-model="searchQuery"
                type="text"
                placeholder="Search session..."
                class="flex-1 bg-transparent text-xs text-slate-300 placeholder-slate-600
                       focus:outline-none font-mono"
              />
              <span v-if="searchQuery.trim()" class="text-[10px] text-slate-500 flex-shrink-0">
                {{ matchCount }} match{{ matchCount !== 1 ? 'es' : '' }}
              </span>
            </div>

            <!-- Terminal body -->
            <div
              ref="terminalEl"
              class="flex-1 overflow-y-auto overflow-x-hidden px-4 py-3 font-mono text-sm leading-relaxed"
            >
              <!-- Empty / no selection -->
              <div v-if="!selectedSession" class="text-slate-600 text-sm mt-4">
                <span class="text-green-500">mirage@honeypot</span>
                <span class="text-slate-400">:~$</span>
                <span class="ml-2 text-slate-500 italic">select a session from the list to begin replay</span>
              </div>

              <!-- Loading events -->
              <div v-else-if="eventsLoading" class="text-slate-500 animate-pulse mt-4">
                loading session events...
              </div>

              <!-- Session output -->
              <template v-else>
                <!-- Breach credentials banner -->
                <div v-if="breachCreds"
                     class="mb-3 px-3 py-2 rounded border border-danger-500/40 bg-danger-500/10
                            text-xs font-mono text-danger-300 flex items-center gap-2 flex-wrap">
                  <span class="font-bold tracking-wide text-danger-400">⚠ BREACH</span>
                  <span class="text-slate-400">logged in with</span>
                  <span>username:
                    <span class="text-danger-200 font-bold">{{ breachCreds.username || '(empty)' }}</span>
                  </span>
                  <span class="text-slate-600">·</span>
                  <span>password:
                    <span class="text-danger-200 font-bold">{{ breachCreds.password || '(empty)' }}</span>
                  </span>
                </div>

                <!-- AI analysis result -->
                <div v-if="sessionAnalysis"
                     class="mb-3 px-3 py-2 rounded border border-purple-500/40 bg-purple-500/10 text-xs font-mono space-y-1 overflow-hidden">
                  <div class="flex items-center gap-2 mb-1">
                    <span class="font-bold text-purple-400 tracking-wide">AI ANALYSIS</span>
                    <span class="text-[10px] px-1.5 py-0.5 rounded-full font-bold"
                          :class="{
                            'bg-danger-500/20 text-danger-400': sessionAnalysis.risk === 'critical',
                            'bg-warning-500/20 text-warning-400': sessionAnalysis.risk === 'high',
                            'bg-orange-500/20 text-orange-400': sessionAnalysis.risk === 'medium',
                            'bg-success-500/20 text-success-400': sessionAnalysis.risk === 'low',
                          }">{{ (sessionAnalysis.risk || 'unknown').toUpperCase() }}</span>
                    <span class="text-slate-500 text-[10px]">{{ sessionAnalysis.intent }}</span>
                  </div>
                  <p class="text-slate-300 leading-relaxed break-words">{{ sessionAnalysis.summary }}</p>
                  <div v-if="sessionAnalysis.techniques?.length" class="flex flex-wrap gap-1 mt-1">
                    <span v-for="t in sessionAnalysis.techniques" :key="t"
                          class="text-[10px] px-1.5 py-0.5 rounded bg-slate-700 text-slate-400">{{ t }}</span>
                  </div>
                  <div v-if="sessionAnalysis.indicators?.length" class="text-[10px] text-slate-500 mt-1 break-all">
                    IOCs: {{ sessionAnalysis.indicators.join(' | ') }}
                  </div>
                </div>

                <!-- Analyzing spinner -->
                <div v-else-if="analyzing" class="mb-3 px-3 py-2 rounded border border-purple-500/30 bg-purple-500/10 text-xs text-purple-400 flex items-center gap-2">
                  <svg class="w-3.5 h-3.5 animate-spin" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
                    <path stroke-linecap="round" stroke-linejoin="round" d="M16.023 9.348h4.992v-.001M2.985 19.644v-4.992m0 0h4.992m-4.993 0l3.181 3.183a8.25 8.25 0 0013.803-3.7M4.031 9.865a8.25 8.25 0 0113.803-3.7l3.181 3.182m0-4.991v4.99"/>
                  </svg>
                  Analyzing session with AI...
                </div>

                <div
                  v-for="(line, i) in completedLines"
                  :key="i"
                  :class="[lineColorClass(line.type), searchQuery.trim() && !lineMatches(line) ? 'opacity-25' : '']"
                  class="whitespace-pre-wrap break-all w-full min-w-0"
                  v-html="highlightText(line.text)"
                />

                <!-- Empty session -->
                <div v-if="completedLines.length === 0"
                     class="text-slate-500 mt-2">
                  <span class="text-green-500">root@honeypot</span>
                  <span class="text-slate-400">:~#</span>
                  <span class="ml-1 animate-pulse">█</span>
                </div>

                <!-- End marker -->
                <div v-if="completedLines.length > 0"
                     class="text-slate-600 mt-2 border-t border-slate-800 pt-2 text-xs">
                  - session ended -
                </div>
              </template>
            </div>

            <!-- Status bar + tag actions -->
            <div class="flex items-center gap-2 px-4 py-2 border-t border-slate-700 bg-[#161b22]">
              <span class="text-xs text-slate-600 mr-auto">
                {{ selectedSession && events.length > 0 ? events.length + ' events' : '' }}
              </span>

              <template v-if="selectedSession">
                <!-- Pin -->
                <button
                  @click="toggleTag('pinned')"
                  :title="hasTag('pinned') ? 'Unpin session' : 'Pin session'"
                  class="p-1.5 rounded transition"
                  :class="hasTag('pinned')
                    ? 'text-accent-400 bg-accent-500/20'
                    : 'text-slate-600 hover:text-slate-300'"
                >
                  <svg class="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
                    <path stroke-linecap="round" stroke-linejoin="round" d="M5 5a2 2 0 012-2h10a2 2 0 012 2v16l-7-3.5L5 21V5z"/>
                  </svg>
                </button>


                <!-- Analyze -->
                <button
                  @click="triggerAnalyze"
                  :disabled="analyzing"
                  :title="hasTag('analyze') ? 'Re-run AI analysis' : 'Analyze session with AI'"
                  class="p-1.5 rounded transition"
                  :class="hasTag('analyze')
                    ? 'text-purple-400 bg-purple-500/20'
                    : 'text-slate-600 hover:text-slate-300'"
                >
                  <svg class="w-4 h-4" :class="analyzing ? 'animate-spin' : ''" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
                    <path stroke-linecap="round" stroke-linejoin="round" d="M9.75 3.104v5.714a2.25 2.25 0 01-.659 1.591L5 14.5M9.75 3.104c-.251.023-.501.05-.75.082m.75-.082a24.301 24.301 0 014.5 0m0 0v5.714c0 .597.237 1.17.659 1.591L19.8 15M14.25 3.104c.251.023.501.05.75.082M19.8 15a2.25 2.25 0 01-2.15 1.625H6.35A2.25 2.25 0 014.2 15m15.6 0l-1.35-.675M4.2 15l1.35-.675m13.5 0l-13.5 0"/>
                  </svg>
                </button>
              </template>
            </div>
          </div>
        </div>

      </div>

      <!-- Credential Stats -->
      <div class="grid grid-cols-2 gap-4">

        <!-- List: Top Tried Usernames -->
        <div class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 p-5 flex flex-col">
          <h2 class="text-xs font-semibold text-gray-400 dark:text-slate-400 uppercase tracking-wider mb-3">
            Top Tried Usernames
          </h2>
          <div v-if="credsLoading" class="space-y-2">
            <div v-for="i in 5" :key="i" class="h-5 bg-gray-200 dark:bg-slate-700 rounded animate-pulse" />
          </div>
          <div v-else-if="!credentials?.usernames?.length" class="text-xs text-gray-400 dark:text-slate-500 text-center mt-6">
            No login attempts yet
          </div>
          <template v-else>
            <input v-model="usernameFilter" type="text" placeholder="Search usernames..."
              class="w-full text-xs px-2.5 py-1.5 rounded-lg border mb-3
                     bg-gray-50 dark:bg-surface-700 border-gray-200 dark:border-slate-600
                     text-gray-700 dark:text-slate-300 placeholder-gray-400 dark:placeholder-slate-500
                     focus:outline-none focus:border-accent-500 transition"/>
            <div class="space-y-1.5 overflow-y-auto pr-1 scrollbar-accent" style="max-height:220px">
              <div v-for="item in filteredUsernames" :key="item.value" class="flex items-center gap-2">
                <span class="text-xs font-mono text-gray-600 dark:text-slate-300 w-28 truncate flex-shrink-0">
                  {{ item.value || '(empty)' }}
                </span>
                <div class="flex-1 bg-gray-100 dark:bg-slate-700 rounded-full h-1">
                  <div class="bg-accent-500 h-1 rounded-full transition-all duration-300"
                       :style="{ width: item.pct + '%' }"/>
                </div>
                <span class="text-xs text-gray-400 dark:text-slate-500 w-8 text-right flex-shrink-0">
                  {{ item.count.toLocaleString() }}
                </span>
              </div>
              <div v-if="!filteredUsernames.length" class="text-xs text-gray-400 dark:text-slate-500 text-center py-3">
                No matches
              </div>
            </div>
          </template>
        </div>

        <!-- List: Top Tried Passwords -->
        <div class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 p-5 flex flex-col">
          <h2 class="text-xs font-semibold text-gray-400 dark:text-slate-400 uppercase tracking-wider mb-3">
            Top Tried Passwords
          </h2>
          <div v-if="credsLoading" class="space-y-2">
            <div v-for="i in 5" :key="i" class="h-5 bg-gray-200 dark:bg-slate-700 rounded animate-pulse" />
          </div>
          <div v-else-if="!credentials?.passwords?.length" class="text-xs text-gray-400 dark:text-slate-500 text-center mt-6">
            No login attempts yet
          </div>
          <template v-else>
            <input v-model="passwordFilter" type="text" placeholder="Search passwords..."
              class="w-full text-xs px-2.5 py-1.5 rounded-lg border mb-3
                     bg-gray-50 dark:bg-surface-700 border-gray-200 dark:border-slate-600
                     text-gray-700 dark:text-slate-300 placeholder-gray-400 dark:placeholder-slate-500
                     focus:outline-none focus:border-danger-500 transition"/>
            <div class="space-y-1.5 overflow-y-auto pr-1 scrollbar-purple" style="max-height:220px">
              <div v-for="item in filteredPasswords" :key="item.value" class="flex items-center gap-2">
                <span class="text-xs font-mono text-gray-600 dark:text-slate-300 w-28 truncate flex-shrink-0">
                  {{ item.value || '(empty)' }}
                </span>
                <div class="flex-1 bg-gray-100 dark:bg-slate-700 rounded-full h-1">
                  <div class="bg-danger-500 h-1 rounded-full transition-all duration-300"
                       :style="{ width: item.pct + '%' }"/>
                </div>
                <span class="text-xs text-gray-400 dark:text-slate-500 w-8 text-right flex-shrink-0">
                  {{ item.count.toLocaleString() }}
                </span>
              </div>
              <div v-if="!filteredPasswords.length" class="text-xs text-gray-400 dark:text-slate-500 text-center py-3">
                No matches
              </div>
            </div>
          </template>
        </div>

      </div>

    </div>
  </AppLayout>
</template>

<script setup>
import { ref, computed, nextTick, onMounted } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import AppLayout from '../components/AppLayout.vue'
import api from '../api/client.js'

// Credential lists

const credentials  = ref(null)
const credsLoading = ref(true)
const usernameFilter = ref('')
const passwordFilter = ref('')

const filteredUsernames = computed(() => {
  const q = usernameFilter.value.trim().toLowerCase()
  const list = credentials.value?.usernames ?? []
  return q ? list.filter(i => (i.value ?? '').toLowerCase().includes(q)) : list
})

const filteredPasswords = computed(() => {
  const q = passwordFilter.value.trim().toLowerCase()
  const list = credentials.value?.passwords ?? []
  return q ? list.filter(i => (i.value ?? '').toLowerCase().includes(q)) : list
})

// Session list state

const sessions    = ref([])
const total       = ref(0)
const page        = ref(1)
const pages       = ref(1)
const listLoading = ref(true)

// Filters
const filterIp      = ref('')
const filterIpList  = ref([])   // campaign multi-IP mode
const filterType    = ref('breach')   // 'all' | 'breach' | 'probe' | 'pinned'

const typeOpts = [
  { label: 'All',    value: 'all'    },
  { label: 'Breach', value: 'breach' },
  { label: 'Probe',  value: 'probe'  },
  { label: 'Pinned', value: 'pinned' },
]

function applyFilters() {
  page.value = 1
  // When searching by IP, switch to All so breach/probe mode doesn't silently
  // hide sessions from IPs that never had a successful login.
  if (filterIp.value.trim() && filterType.value !== 'all') {
    filterType.value = 'all'
  }
  loadSessions()
}

async function loadSessions() {
  listLoading.value = true

  if (filterType.value === 'pinned') {
    try {
      const { data } = await api.get('/api/sessions/tagged', { params: { tag: 'pinned' } })
      sessions.value = data.map(d => ({
        session_id:    d.session_id,
        src_ip:        d.src_ip ?? '',
        started_at:    d.started_at ?? d.tagged_at,
        ended_at:      null,
        event_count:   d.event_count ?? 0,
        command_count: d.command_count ?? 0,
        login_success: d.login_success ?? false,
      }))
      total.value = sessions.value.length
      pages.value = 1
    } catch {
      sessions.value = []
    } finally {
      listLoading.value = false
    }
    return
  }

  const params = { page: page.value, page_size: 20 }
  if (filterIpList.value.length)      params.src_ips = filterIpList.value.join(',')
  else if (filterIp.value.trim())     params.src_ip  = filterIp.value.trim()
  if (filterType.value === 'breach')  params.breach_only = true
  if (filterType.value === 'probe')   params.breach_only = false
  try {
    const { data } = await api.get('/api/sessions', { params })
    sessions.value = data.items
    total.value    = data.total
    pages.value    = data.pages
  } catch {
    sessions.value = []
  } finally {
    listLoading.value = false
  }
}

function prevPage() { page.value--; loadSessions() }
function nextPage() { page.value++; loadSessions() }

// Session tags

const sessionTags    = ref([])
const sessionAnalysis = ref(null)
const analyzing      = ref(false)

function hasTag(tag) {
  return sessionTags.value.includes(tag)
}

async function loadTags(session_id) {
  try {
    const { data } = await api.get(`/api/sessions/${session_id}/tags`)
    sessionTags.value = data.tags ?? []
    if (data.analysis) {
      try { sessionAnalysis.value = JSON.parse(data.analysis) }
      catch { sessionAnalysis.value = null }
    } else {
      sessionAnalysis.value = null
    }
  } catch {
    sessionTags.value = []
    sessionAnalysis.value = null
  }
}

async function toggleTag(tag) {
  if (!selectedSession.value) return
  const current = [...sessionTags.value]
  const next = current.includes(tag)
    ? current.filter(t => t !== tag)
    : [...current, tag]

  if (next.length === 0) {
    await api.delete(`/api/sessions/${selectedSession.value.session_id}/tags`)
    sessionTags.value = []
    return
  }
  const s = selectedSession.value
  const { data } = await api.post(`/api/sessions/${s.session_id}/tags`, {
    tags:          next,
    src_ip:        s.src_ip        ?? '',
    started_at:    s.started_at    ?? null,
    login_success: s.login_success ?? false,
    command_count: s.command_count ?? 0,
    event_count:   s.event_count   ?? 0,
  })
  sessionTags.value = data.tags ?? next
  if (filterType.value === 'pinned') loadSessions()
}

async function triggerAnalyze() {
  if (!selectedSession.value || analyzing.value) return
  analyzing.value = true
  try {
    const { data } = await api.post(
      `/api/sessions/${selectedSession.value.session_id}/analyze`,
      null,
      { params: { src_ip: selectedSession.value.src_ip ?? '' } }
    )
    sessionTags.value    = data.tags ?? ['analyze']
    sessionAnalysis.value = data.analysis_result ?? null
  } catch (e) {
    const msg = e.response?.data?.detail ?? e.message
    const status = e.response?.status
    alert(status === 429
      ? 'Groq is rate limited right now. Wait a minute and try again.'
      : `Analysis failed: ${msg}`)
  } finally {
    analyzing.value = false
  }
}

// Selected session + events

const selectedSession = ref(null)
const events          = ref([])
const eventsLoading   = ref(false)
const terminalEl      = ref(null)
const completedLines  = ref([])

async function selectSession(s) {
  if (selectedSession.value?.session_id === s.session_id) return
  selectedSession.value = s
  completedLines.value  = []
  events.value          = []
  searchQuery.value     = ''
  sessionTags.value     = []
  sessionAnalysis.value = null
  loadTags(s.session_id)

  eventsLoading.value = true
  try {
    const { data } = await api.get(`/api/sessions/${s.session_id}`)
    events.value = data.events
    completedLines.value = renderAll(data.events)
  } catch {
    events.value = []
  } finally {
    eventsLoading.value = false
    nextTick(() => {
      if (terminalEl.value) terminalEl.value.scrollTop = terminalEl.value.scrollHeight
    })
  }
}

// Derived insights for the selected session

const breachCreds = computed(() => {
  if (!selectedSession.value?.login_success) return null
  const ev = events.value.find(e => e.eventid === 'cowrie.login.success')
  if (!ev) return null
  return { username: ev.username ?? '', password: ev.password ?? '' }
})

// SSH client banner sent by the attacker during protocol handshake. Tells us
// at a glance whether the visitor is a scripted tool (libssh, Go-http-client,
// paramiko) or a human-driven client (PuTTY, OpenSSH).
const sshClient = computed(() => {
  const ev = events.value.find(e => e.eventid === 'cowrie.client.version')
  return ev?.version || null
})

const shortSshClient = computed(() => {
  const v = sshClient.value
  if (!v) return ''
  const stripped = v.replace(/^SSH-\d+(\.\d+)?-/, '')
  return stripped.length > 28 ? stripped.slice(0, 26) + '...' : stripped
})

// Search

const searchQuery = ref('')

const matchCount = computed(() => {
  if (!searchQuery.value.trim()) return 0
  return completedLines.value.filter(l => lineMatches(l)).length
})

function lineMatches(line) {
  if (!searchQuery.value.trim()) return true
  return line.text.toLowerCase().includes(searchQuery.value.toLowerCase().trim())
}

function escapeHtml(str) {
  return str.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
}

function highlightText(text) {
  const q = searchQuery.value.trim()
  const safe = escapeHtml(text)
  if (!q) return safe
  const pattern = new RegExp(q.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'gi')
  return safe.replace(pattern, m => `<mark class="bg-yellow-500/40 text-yellow-100 rounded-sm">${m}</mark>`)
}

function renderAll(evts) {
  const lines = []
  for (const evt of evts) {
    try {
      if (evt.eventid === 'cowrie.command.input' && evt.message) {
        lines.push({ text: 'root@honeypot:~# ' + evt.message, type: 'command' })
      } else {
        const line = formatEvent(evt)
        if (line) lines.push(line)
      }
    } catch (e) {
      // One malformed event must not blank out the entire replay.
      console.warn('renderAll: failed to format event', evt, e)
    }
  }
  return lines
}

// Event formatting

function formatEvent(evt) {
  const ts = new Date(evt['@timestamp']).toLocaleTimeString('en-GB', {
    hour: '2-digit', minute: '2-digit', second: '2-digit',
  })

  switch (evt.eventid) {
    case 'cowrie.session.connect':
      return {
        text: `[${ts}]  ⟶  New connection from ${evt.src_ip}${evt.src_port ? ':' + evt.src_port : ''} → port ${evt.dst_port ?? 22}`,
        type: 'connect',
      }
    case 'cowrie.login.failed':
      return {
        text: `[${ts}]  ✗  Login failed     ${padR(evt.username ?? '', 16)}  password: ${evt.password ?? ''}`,
        type: 'failed',
      }
    case 'cowrie.login.success':
      return {
        text: `[${ts}]  ✓  Login SUCCESS    ${padR(evt.username ?? '', 16)}  password: ${evt.password ?? ''}`,
        type: 'success',
      }
    case 'cowrie.session.file_download':
      return {
        text: `[${ts}]  ↓  Downloaded  ${evt.url ?? evt.outfile ?? '?'}${evt.shasum ? '  sha256:' + evt.shasum.slice(0, 12) + '...' : ''}`,
        type: 'download',
      }
    case 'cowrie.session.closed': {
      // Logstash/Cowrie sometimes ships duration as a string, sometimes as a number.
      const dur = evt.duration != null ? Number(evt.duration) : NaN
      const durTxt = Number.isFinite(dur) ? dur.toFixed(1) + 's' : '?'
      return {
        text: `[${ts}]  ×  Session closed   duration: ${durTxt}`,
        type: 'closed',
      }
    }
    case 'cowrie.session.connect.failed':
      return {
        text: `[${ts}]  ✗  Connection failed from ${evt.src_ip ?? '?'}`,
        type: 'failed',
      }
    // Internal Cowrie protocol-negotiation events - not meaningful to display
    case 'cowrie.client.version':
    case 'cowrie.client.kex':
    case 'cowrie.client.size':
    case 'cowrie.client.var':
    case 'cowrie.client.fingerprint':
    case 'cowrie.session.params':
    case 'cowrie.log.closed':
      return null
    default:
      return null
  }
}

function padR(str, len) {
  return String(str).padEnd(len)
}

function lineColorClass(type) {
  const map = {
    'connect':       'text-cyan-400',
    'failed':        'text-yellow-400',
    'success':       'text-green-400',
    'command':       'text-slate-100',
    'command-prompt':'text-slate-100',
    'download':      'text-orange-400',
    'closed':        'text-slate-500',
    'other':         'text-slate-500',
  }
  return map[type] ?? 'text-slate-400'
}

// Helpers

function timeAgo(ts) {
  if (!ts) return ''
  const diff = Math.floor((Date.now() - new Date(ts).getTime()) / 1000)
  if (diff < 0)      return 'just now'
  if (diff < 60)     return `${diff}s ago`
  if (diff < 3600)   return `${Math.floor(diff / 60)}m ago`
  if (diff < 86400)  return `${Math.floor(diff / 3600)}h ago`
  return `${Math.floor(diff / 86400)}d ago`
}

// Lifecycle

const route  = useRoute()
const router = useRouter()

async function loadCredentials() {
  credsLoading.value = true
  try {
    const { data } = await api.get('/api/stats/credentials')
    credentials.value = data
  } catch {
    // non-critical
  } finally {
    credsLoading.value = false
  }
}

function clearCampaignFilter() {
  filterIpList.value = []
  router.replace({ query: { ...route.query, ips: undefined } })
  loadSessions()
}

onMounted(() => {
  const ip  = route.query.ip
  const ips = route.query.ips
  if (ips) {
    filterIpList.value = ips.split(',').map(s => s.trim()).filter(Boolean)
    filterType.value   = 'all'
  } else if (ip) {
    filterIp.value = ip
  }
  loadSessions()
  loadCredentials()
})
</script>

<style scoped>
.sessions-scroll::-webkit-scrollbar {
  width: 4px;
}
.sessions-scroll::-webkit-scrollbar-track {
  background: transparent;
}
.sessions-scroll::-webkit-scrollbar-thumb {
  background: rgba(148, 163, 184, 0.2);
  border-radius: 2px;
}
.sessions-scroll::-webkit-scrollbar-thumb:hover {
  background: rgba(148, 163, 184, 0.4);
}
</style>
