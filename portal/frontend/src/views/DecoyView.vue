<template>
  <AppLayout>
    <div class="p-6 space-y-6">

      <!-- Header -->
      <div class="flex items-center justify-between flex-wrap gap-3">
        <div>
          <h1 class="text-2xl font-bold text-gray-900 dark:text-slate-100">Decoy Captures</h1>
          <p class="text-gray-500 dark:text-slate-400 text-sm mt-0.5">
            Credentials and probe paths captured by the public-facing fake VPN portal (Nexus Secure Access) at example.com.
          </p>
        </div>
        <div class="flex items-center gap-2">
          <select
            v-model="filterHours"
            class="text-sm px-3 py-1.5 rounded-lg border
                   bg-white dark:bg-surface-800
                   border-gray-300 dark:border-slate-600
                   text-gray-700 dark:text-slate-300
                   focus:outline-none focus:border-accent-500 transition"
            @change="resetAndLoad"
          >
            <option value="1">Last 1h</option>
            <option value="6">Last 6h</option>
            <option value="24">Last 24h</option>
            <option value="72">Last 3d</option>
            <option value="168">Last 7d</option>
            <option value="720">Last 30d</option>
          </select>
          <button
            v-if="auth.isAdmin"
            @click="showResetModal = true"
            class="flex items-center gap-2 px-3 py-1.5 text-xs font-medium
                   text-danger-400
                   border border-danger-500/30 rounded-lg
                   hover:bg-danger-500/10 hover:border-danger-500/60
                   transition"
          >
            <svg class="w-3.5 h-3.5" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
              <path stroke-linecap="round" stroke-linejoin="round"
                d="M19 7l-.867 12.142A2 2 0 0116.138 21H7.862a2 2 0 01-1.995-1.858L5 7m5
                   4v6m4-6v6m1-10V4a1 1 0 00-1-1h-4a1 1 0 00-1 1v3M4 7h16"/>
            </svg>
            Reset Decoy Data
          </button>
        </div>
      </div>

      <!-- Reset confirmation modal -->
      <Teleport to="body">
        <div
          v-if="showResetModal"
          class="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-sm"
          @click.self="closeResetModal"
        >
          <div class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700
                      shadow-xl w-full max-w-md mx-4 p-6 space-y-4">
            <div class="flex items-center gap-3">
              <div class="w-9 h-9 rounded-full bg-danger-500/15 flex items-center justify-center flex-shrink-0">
                <svg class="w-4 h-4 text-danger-400" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
                  <path stroke-linecap="round" stroke-linejoin="round"
                    d="M12 9v3.75m-9.303 3.376c-.866 1.5.217 3.374 1.948 3.374h14.71c1.73
                       0 2.813-1.874 1.948-3.374L13.949 3.378c-.866-1.5-3.032-1.5-3.898
                       0L2.697 16.126z"/>
                  <path stroke-linecap="round" stroke-linejoin="round" d="M12 15.75h.007v.008H12v-.008z"/>
                </svg>
              </div>
              <div>
                <h3 class="text-sm font-semibold text-gray-900 dark:text-slate-100">Reset Decoy Data</h3>
                <p class="text-xs text-gray-400 dark:text-slate-500">This cannot be undone</p>
              </div>
            </div>

            <p class="text-xs text-gray-500 dark:text-slate-400 leading-relaxed">
              This will delete only decoy capture indices (<code>mirage-decoy-*</code>) - credentials
              and probe paths from example.com. Honeypot events, enrichment, AI analysis, and all
              other data are preserved. New decoy captures will appear automatically as scanners
              hit the public site.
            </p>

            <div>
              <label class="block text-xs text-gray-500 dark:text-slate-400 mb-1">
                Enter portal password to confirm
              </label>
              <input
                v-model="resetPassword"
                type="password"
                placeholder="Password"
                @keyup.enter="confirmReset"
                class="w-full px-3 py-2 text-sm rounded-lg
                       bg-gray-50 dark:bg-surface-900
                       border border-gray-300 dark:border-slate-600
                       text-gray-900 dark:text-slate-100
                       placeholder-gray-400 dark:placeholder-slate-500
                       focus:outline-none focus:ring-2 focus:ring-danger-500/40
                       focus:border-danger-500"
              />
              <p v-if="resetError" class="text-xs text-danger-400 mt-1">{{ resetError }}</p>
            </div>

            <div class="flex justify-end gap-2 pt-1">
              <button
                @click="closeResetModal"
                class="px-4 py-2 text-xs font-medium rounded-lg
                       text-gray-500 dark:text-slate-400
                       border border-gray-300 dark:border-slate-600
                       hover:text-gray-900 dark:hover:text-slate-100 transition"
              >
                Cancel
              </button>
              <button
                @click="confirmReset"
                :disabled="resetting || !resetPassword"
                class="px-4 py-2 text-xs font-medium rounded-lg
                       bg-danger-500 text-white
                       hover:bg-danger-600
                       disabled:opacity-50 disabled:cursor-not-allowed transition"
              >
                {{ resetting ? 'Deleting...' : 'Delete Decoy Data' }}
              </button>
            </div>
          </div>
        </div>
      </Teleport>

      <!-- Stats row -->
      <div v-if="stats" class="grid grid-cols-2 sm:grid-cols-4 gap-4">
        <div class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 px-4 py-3">
          <p class="text-xs text-gray-500 dark:text-slate-400 uppercase tracking-wider">Total events</p>
          <p class="text-2xl font-bold text-gray-900 dark:text-slate-100 mt-1">{{ stats.total }}</p>
        </div>
        <div class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 px-4 py-3">
          <p class="text-xs text-gray-500 dark:text-slate-400 uppercase tracking-wider">Credentials captured</p>
          <p class="text-2xl font-bold text-red-500 mt-1">{{ stats.by_action.credential_capture || 0 }}</p>
        </div>
        <div class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 px-4 py-3">
          <p class="text-xs text-gray-500 dark:text-slate-400 uppercase tracking-wider">Path probes</p>
          <p class="text-2xl font-bold text-orange-400 mt-1">{{ stats.by_action.probe_404 || 0 }}</p>
        </div>
        <div class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 px-4 py-3">
          <p class="text-xs text-gray-500 dark:text-slate-400 uppercase tracking-wider">Unique source IPs</p>
          <p class="text-2xl font-bold text-yellow-400 mt-1">{{ stats.unique_ips }}</p>
        </div>
      </div>

      <!-- Top usernames + passwords -->
      <div v-if="stats" class="grid grid-cols-1 md:grid-cols-2 gap-4">
        <div class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 p-4">
          <p class="text-xs font-semibold text-gray-500 dark:text-slate-400 uppercase tracking-wider mb-3">Top tried usernames</p>
          <div v-if="!stats.top_usernames.length" class="text-xs text-gray-400 dark:text-slate-500">No credential captures yet</div>
          <div v-else class="space-y-1.5">
            <div v-for="u in stats.top_usernames" :key="u.value" class="flex items-center justify-between gap-2">
              <span class="font-mono text-xs text-gray-700 dark:text-slate-300 truncate">{{ u.value || '(empty)' }}</span>
              <span class="text-xs font-semibold text-gray-500 dark:text-slate-400 flex-shrink-0">{{ u.count }}</span>
            </div>
          </div>
        </div>
        <div class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 p-4">
          <p class="text-xs font-semibold text-gray-500 dark:text-slate-400 uppercase tracking-wider mb-3">Top tried passwords</p>
          <div v-if="!stats.top_passwords.length" class="text-xs text-gray-400 dark:text-slate-500">No credential captures yet</div>
          <div v-else class="space-y-1.5">
            <div v-for="p in stats.top_passwords" :key="p.value" class="flex items-center justify-between gap-2">
              <span class="font-mono text-xs text-gray-700 dark:text-slate-300 truncate">{{ p.value || '(empty)' }}</span>
              <span class="text-xs font-semibold text-gray-500 dark:text-slate-400 flex-shrink-0">{{ p.count }}</span>
            </div>
          </div>
        </div>
      </div>

      <!-- Tab toggle -->
      <div class="flex items-center gap-1 border-b border-gray-200 dark:border-slate-700">
        <button
          v-for="t in tabs"
          :key="t.id"
          @click="setTab(t.id)"
          :class="[
            'px-4 py-2 text-sm font-medium transition border-b-2 -mb-px',
            activeTab === t.id
              ? 'border-accent-500 text-gray-900 dark:text-slate-100'
              : 'border-transparent text-gray-500 dark:text-slate-400 hover:text-gray-700 dark:hover:text-slate-200'
          ]"
        >{{ t.label }}</button>
      </div>

      <!-- Loading -->
      <div v-if="loading" class="space-y-2">
        <div v-for="i in 8" :key="i" class="h-10 bg-gray-200 dark:bg-slate-700 animate-pulse" />
      </div>

      <!-- Empty -->
      <div
        v-else-if="!rows.length"
        class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 px-5 py-14 text-center"
      >
        <p class="text-gray-500 dark:text-slate-400 text-sm">
          {{ activeTab === 'credentials' ? 'No credential captures in this window.' : 'No probe paths in this window.' }}
        </p>
      </div>

      <!-- Credentials table -->
      <div
        v-else-if="activeTab === 'credentials'"
        class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 overflow-hidden"
      >
        <table class="w-full text-sm">
          <thead>
            <tr class="border-b border-gray-200 dark:border-slate-700">
              <th class="text-left px-4 py-3 text-xs font-semibold text-gray-500 dark:text-slate-400 uppercase tracking-wider">Time</th>
              <th class="text-left px-4 py-3 text-xs font-semibold text-gray-500 dark:text-slate-400 uppercase tracking-wider">Source IP</th>
              <th class="text-left px-4 py-3 text-xs font-semibold text-gray-500 dark:text-slate-400 uppercase tracking-wider">Username</th>
              <th class="text-left px-4 py-3 text-xs font-semibold text-gray-500 dark:text-slate-400 uppercase tracking-wider">Password</th>
              <th class="text-left px-4 py-3 text-xs font-semibold text-gray-500 dark:text-slate-400 uppercase tracking-wider">User-Agent</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-gray-100 dark:divide-slate-700/60">
            <tr
              v-for="(r, idx) in rows"
              :key="idx"
              class="hover:bg-gray-50 dark:hover:bg-surface-700/40 transition"
            >
              <td class="px-4 py-2.5 text-xs text-gray-500 dark:text-slate-400 tabular-nums whitespace-nowrap">
                {{ formatTime(r.timestamp) }}
              </td>
              <td class="px-4 py-2.5 font-mono text-xs font-semibold text-gray-800 dark:text-slate-200">
                {{ r.src_ip || '-' }}
              </td>
              <td class="px-4 py-2.5 font-mono text-xs text-red-500 dark:text-red-400 break-all max-w-xs">
                {{ r.username || '(empty)' }}
              </td>
              <td class="px-4 py-2.5 font-mono text-xs text-red-500 dark:text-red-400 break-all max-w-xs">
                {{ r.password || '(empty)' }}
              </td>
              <td class="px-4 py-2.5 text-xs text-gray-500 dark:text-slate-400 break-all max-w-sm">
                {{ r.user_agent || '-' }}
              </td>
            </tr>
          </tbody>
        </table>
        <Pagination :current="currentPage" :pages="totalPages" :start="pageStart" :end="pageEnd" :total="totalRows" :label="'captures'" @go="goToPage" />
      </div>

      <!-- Probes table -->
      <div
        v-else
        class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 overflow-hidden"
      >
        <table class="w-full text-sm">
          <thead>
            <tr class="border-b border-gray-200 dark:border-slate-700">
              <th class="text-left px-4 py-3 text-xs font-semibold text-gray-500 dark:text-slate-400 uppercase tracking-wider">Time</th>
              <th class="text-left px-4 py-3 text-xs font-semibold text-gray-500 dark:text-slate-400 uppercase tracking-wider">Source IP</th>
              <th class="text-left px-4 py-3 text-xs font-semibold text-gray-500 dark:text-slate-400 uppercase tracking-wider">Method</th>
              <th class="text-left px-4 py-3 text-xs font-semibold text-gray-500 dark:text-slate-400 uppercase tracking-wider">Path</th>
              <th class="text-left px-4 py-3 text-xs font-semibold text-gray-500 dark:text-slate-400 uppercase tracking-wider">User-Agent</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-gray-100 dark:divide-slate-700/60">
            <tr
              v-for="(r, idx) in rows"
              :key="idx"
              class="hover:bg-gray-50 dark:hover:bg-surface-700/40 transition"
            >
              <td class="px-4 py-2.5 text-xs text-gray-500 dark:text-slate-400 tabular-nums whitespace-nowrap">
                {{ formatTime(r.timestamp) }}
              </td>
              <td class="px-4 py-2.5 font-mono text-xs font-semibold text-gray-800 dark:text-slate-200">
                {{ r.src_ip || '-' }}
              </td>
              <td class="px-4 py-2.5 text-xs">
                <span class="text-[10px] font-bold px-1.5 py-0.5 rounded bg-gray-100 dark:bg-slate-700 text-gray-600 dark:text-slate-300">
                  {{ r.method }}
                </span>
              </td>
              <td class="px-4 py-2.5 font-mono text-xs text-gray-700 dark:text-slate-300 break-all max-w-md" :title="r.path">
                {{ r.path }}
              </td>
              <td class="px-4 py-2.5 text-xs text-gray-500 dark:text-slate-400 break-all max-w-sm">
                {{ r.user_agent || '-' }}
              </td>
            </tr>
          </tbody>
        </table>
        <Pagination :current="currentPage" :pages="totalPages" :start="pageStart" :end="pageEnd" :total="totalRows" :label="'probes'" @go="goToPage" />
      </div>

    </div>
  </AppLayout>
</template>

<script setup>
import { ref, computed, onMounted, h } from 'vue'
import AppLayout from '../components/AppLayout.vue'
import api from '../api/client.js'
import { useAuthStore } from '../stores/auth.js'

const auth = useAuthStore()

const PAGE_SIZE = 50

const tabs = [
  { id: 'credentials', label: 'Captured Credentials' },
  { id: 'probes',      label: 'Path Probes' },
]

const activeTab    = ref('credentials')
const rows         = ref([])
const stats        = ref(null)
const loading      = ref(true)
const filterHours  = ref('168')
const currentPage  = ref(1)
const totalRows    = ref(0)
const totalPages   = ref(1)

const pageStart = computed(() => totalRows.value === 0 ? 0 : (currentPage.value - 1) * PAGE_SIZE + 1)
const pageEnd   = computed(() => Math.min(currentPage.value * PAGE_SIZE, totalRows.value))

async function load() {
  loading.value = true
  try {
    const params = { hours: filterHours.value, limit: PAGE_SIZE, page: currentPage.value }
    const endpoint = activeTab.value === 'credentials' ? '/api/decoy/credentials' : '/api/decoy/probes'
    const [listResp, statsResp] = await Promise.all([
      api.get(endpoint, { params }),
      api.get('/api/decoy/stats', { params: { hours: filterHours.value } }),
    ])
    rows.value       = listResp.data.items
    totalRows.value  = listResp.data.total
    totalPages.value = listResp.data.pages
    stats.value      = statsResp.data
  } catch {
    rows.value = []
    totalRows.value = 0
    totalPages.value = 1
    stats.value = null
  } finally {
    loading.value = false
  }
}

function resetAndLoad() {
  currentPage.value = 1
  load()
}

function setTab(t) {
  if (activeTab.value === t) return
  activeTab.value = t
  resetAndLoad()
}

function goToPage(p) {
  if (p < 1 || p > totalPages.value || p === currentPage.value) return
  currentPage.value = p
  load()
}

function formatTime(ts) {
  if (!ts) return ''
  return new Date(ts).toLocaleString('en-GB', {
    month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit',
  })
}

// Reset state
const showResetModal = ref(false)
const resetPassword  = ref('')
const resetError     = ref('')
const resetting      = ref(false)

function closeResetModal() {
  showResetModal.value = false
  resetPassword.value  = ''
  resetError.value     = ''
}

async function confirmReset() {
  if (!resetPassword.value) return
  resetting.value  = true
  resetError.value = ''
  try {
    await api.post('/api/admin/reset/decoy', { password: resetPassword.value })
    closeResetModal()
    rows.value      = []
    totalRows.value = 0
    stats.value     = null
    await load()
  } catch (e) {
    resetError.value = e?.response?.data?.detail ?? 'Reset failed'
  } finally {
    resetting.value = false
  }
}

onMounted(load)

// Inline pagination component (kept simple; same look as IDSView)
const Pagination = {
  props: ['current', 'pages', 'start', 'end', 'total', 'label'],
  emits: ['go'],
  setup(props, { emit }) {
    const visible = computed(() => {
      const total = props.pages
      const cur   = props.current
      if (total <= 7) return Array.from({ length: total }, (_, i) => i + 1)
      const ps = []
      ps.push(1)
      if (cur > 3) ps.push('...')
      for (let p = Math.max(2, cur - 1); p <= Math.min(total - 1, cur + 1); p++) ps.push(p)
      if (cur < total - 2) ps.push('...')
      ps.push(total)
      return ps
    })
    return () => h('div', {
      class: 'flex items-center justify-between px-4 py-3 border-t border-gray-200 dark:border-slate-700',
    }, [
      h('span', { class: 'text-xs text-gray-500 dark:text-slate-400' },
        `Showing ${props.start}-${props.end} of ${props.total} ${props.label}`),
      h('div', { class: 'flex items-center gap-1' }, [
        h('button', {
          onClick: () => emit('go', props.current - 1),
          disabled: props.current === 1,
          class: 'px-2.5 py-1 rounded text-xs font-medium transition disabled:opacity-30 disabled:cursor-not-allowed text-gray-600 dark:text-slate-400 hover:bg-gray-100 dark:hover:bg-slate-700',
        }, 'Prev'),
        ...visible.value.map(p => p === '...'
          ? h('span', { class: 'px-1.5 text-xs text-gray-400 dark:text-slate-500' }, '...')
          : h('button', {
              onClick: () => emit('go', p),
              class: [
                'px-2.5 py-1 rounded text-xs font-medium transition',
                p === props.current
                  ? 'bg-accent-500 text-white'
                  : 'text-gray-600 dark:text-slate-400 hover:bg-gray-100 dark:hover:bg-slate-700',
              ],
            }, p)
        ),
        h('button', {
          onClick: () => emit('go', props.current + 1),
          disabled: props.current === props.pages,
          class: 'px-2.5 py-1 rounded text-xs font-medium transition disabled:opacity-30 disabled:cursor-not-allowed text-gray-600 dark:text-slate-400 hover:bg-gray-100 dark:hover:bg-slate-700',
        }, 'Next'),
      ]),
    ])
  },
}
</script>
