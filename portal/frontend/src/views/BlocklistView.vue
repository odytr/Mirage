<template>
  <AppLayout>
    <div class="p-6 space-y-6">

      <div class="flex items-center justify-between">
        <div>
          <h1 class="text-2xl font-bold text-gray-900 dark:text-slate-100">IP Blocklist</h1>
          <p class="text-gray-500 dark:text-slate-400 text-sm mt-0.5">
            Blocked IPs have iptables DROP rules applied via the firewall agent.
          </p>
        </div>
        <div class="flex items-center gap-2">
          <span v-if="agentOk === true"  class="text-[11px] px-2 py-1 rounded-full bg-success-500/15 text-success-400 border border-success-500/30">Firewall agent online</span>
          <span v-else-if="agentOk === false" class="text-[11px] px-2 py-1 rounded-full bg-warning-500/15 text-warning-400 border border-warning-500/30">Firewall agent offline - rules stored only</span>
        </div>
      </div>

      <div v-if="auth.isAdmin" class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 p-4">
        <p class="text-xs font-semibold text-gray-500 dark:text-slate-400 uppercase tracking-wider mb-3">Block an IP</p>
        <div class="flex gap-2 flex-wrap">
          <input
            v-model="newIp"
            type="text"
            placeholder="IP address (e.g. 1.2.3.4)"
            class="flex-1 min-w-[180px] text-sm px-3 py-2 rounded-lg border
                   bg-gray-50 dark:bg-surface-700
                   border-gray-300 dark:border-slate-600
                   text-gray-800 dark:text-slate-200
                   placeholder-gray-400 dark:placeholder-slate-500
                   focus:outline-none focus:border-accent-500 transition"
            @keyup.enter="addBlock"
          />
          <input
            v-model="newReason"
            type="text"
            placeholder="Reason (optional)"
            class="flex-1 min-w-[200px] text-sm px-3 py-2 rounded-lg border
                   bg-gray-50 dark:bg-surface-700
                   border-gray-300 dark:border-slate-600
                   text-gray-800 dark:text-slate-200
                   placeholder-gray-400 dark:placeholder-slate-500
                   focus:outline-none focus:border-accent-500 transition"
          />
          <button
            @click="addBlock"
            :disabled="adding || !newIp.trim()"
            class="px-4 py-2 text-sm font-medium rounded-lg bg-red-500/90 text-white
                   hover:bg-red-600 disabled:opacity-50 disabled:cursor-not-allowed transition"
          >{{ adding ? 'Blocking...' : 'Block IP' }}</button>
        </div>
        <p v-if="addError" class="text-xs text-warning-400 mt-2">{{ addError }}</p>
      </div>

      <div v-if="loading" class="space-y-2">
        <div v-for="i in 4" :key="i" class="h-12 bg-gray-200 dark:bg-slate-700 animate-pulse" />
      </div>

      <div
        v-else-if="!blocklist.length"
        class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 px-5 py-14 text-center"
      >
        <p class="text-gray-500 dark:text-slate-400 text-sm">No IPs blocked yet.</p>
        <p class="text-gray-300 dark:text-slate-600 text-xs mt-1">Block IPs from the Threats page or using the form above.</p>
      </div>

      <div v-else class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 overflow-hidden">
        <table class="w-full text-sm">
          <thead>
            <tr class="border-b border-gray-200 dark:border-slate-700">
              <th class="text-left px-5 py-3 text-xs font-semibold text-gray-500 dark:text-slate-400 uppercase tracking-wider">IP</th>
              <th class="text-left px-5 py-3 text-xs font-semibold text-gray-500 dark:text-slate-400 uppercase tracking-wider">Reason</th>
              <th class="text-left px-5 py-3 text-xs font-semibold text-gray-500 dark:text-slate-400 uppercase tracking-wider">Blocked At</th>
              <th class="px-5 py-3"></th>
            </tr>
          </thead>
          <tbody class="divide-y divide-gray-100 dark:divide-slate-700/60">
            <tr
              v-for="entry in blocklist"
              :key="entry.ip"
              class="hover:bg-gray-50 dark:hover:bg-surface-700/40 transition"
            >
              <td class="px-5 py-3 font-mono text-sm font-semibold text-gray-800 dark:text-slate-200">{{ entry.ip }}</td>
              <td class="px-5 py-3 text-xs text-gray-500 dark:text-slate-400">{{ entry.reason || '-' }}</td>
              <td class="px-5 py-3 text-xs text-gray-500 dark:text-slate-400 tabular-nums">{{ formatTime(entry.blocked_at) }}</td>
              <td class="px-5 py-3 text-right">
                <button
                  v-if="auth.isAdmin"
                  @click="removeBlock(entry.ip)"
                  :disabled="removing === entry.ip"
                  class="text-xs px-3 py-1 rounded-lg border border-gray-200 dark:border-slate-600
                         text-gray-500 dark:text-slate-400 hover:bg-gray-100 dark:hover:bg-surface-700
                         disabled:opacity-50 disabled:cursor-wait transition"
                >{{ removing === entry.ip ? 'Removing...' : 'Unblock' }}</button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>

      <div class="space-y-3">
        <div class="flex items-center gap-3">
          <span class="text-xs font-semibold text-gray-500 dark:text-slate-400 uppercase tracking-wider">Alert Suppressions</span>
          <div class="flex-1 h-px bg-gray-200 dark:bg-slate-700"></div>
        </div>

        <div v-if="!suppressions.length" class="text-xs text-gray-400 dark:text-slate-500">No active alert suppressions.</div>

        <div v-else class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 overflow-hidden">
          <table class="w-full text-sm">
            <thead>
              <tr class="border-b border-gray-200 dark:border-slate-700">
                <th class="text-left px-5 py-3 text-xs font-semibold text-gray-500 dark:text-slate-400 uppercase tracking-wider">IP</th>
                <th class="text-left px-5 py-3 text-xs font-semibold text-gray-500 dark:text-slate-400 uppercase tracking-wider">Reason</th>
                <th class="text-left px-5 py-3 text-xs font-semibold text-gray-500 dark:text-slate-400 uppercase tracking-wider">Expires</th>
                <th class="px-5 py-3"></th>
              </tr>
            </thead>
            <tbody class="divide-y divide-gray-100 dark:divide-slate-700/60">
              <tr
                v-for="s in suppressions"
                :key="s.ip"
                class="hover:bg-gray-50 dark:hover:bg-surface-700/40 transition"
                :class="isExpired(s) ? 'opacity-40' : ''"
              >
                <td class="px-5 py-3 font-mono text-sm font-semibold text-gray-800 dark:text-slate-200">{{ s.ip }}</td>
                <td class="px-5 py-3 text-xs text-gray-500 dark:text-slate-400">{{ s.reason || '-' }}</td>
                <td class="px-5 py-3 text-xs text-gray-500 dark:text-slate-400">
                  <span v-if="!s.suppressed_until" class="text-orange-400">Permanent</span>
                  <span v-else-if="isExpired(s)" class="text-gray-400 dark:text-slate-600">Expired</span>
                  <span v-else>{{ formatTime(s.suppressed_until) }}</span>
                </td>
                <td class="px-5 py-3 text-right">
                  <button
                    v-if="auth.isAdmin"
                    @click="removeSuppress(s.ip)"
                    :disabled="removingSuppress === s.ip"
                    class="text-xs px-3 py-1 rounded-lg border border-gray-200 dark:border-slate-600
                           text-gray-500 dark:text-slate-400 hover:bg-gray-100 dark:hover:bg-surface-700
                           disabled:opacity-50 disabled:cursor-wait transition"
                  >{{ removingSuppress === s.ip ? 'Removing...' : 'Remove' }}</button>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

    </div>
  </AppLayout>
</template>

<script setup>
import { ref, onMounted } from 'vue'
import AppLayout from '../components/AppLayout.vue'
import api from '../api/client.js'
import { useAuthStore } from '../stores/auth.js'

const auth = useAuthStore()

const blocklist  = ref([])
const suppressions = ref([])
const loading    = ref(true)
const adding     = ref(false)
const removing   = ref(null)
const removingSuppress = ref(null)
const addError   = ref('')
const newIp      = ref('')
const newReason  = ref('')
const agentOk    = ref(null)

async function fetchAll() {
  loading.value = true
  try {
    const [blkResp, supResp] = await Promise.all([
      api.get('/api/blocklist/'),
      api.get('/api/alerts/suppressed'),
    ])
    blocklist.value    = blkResp.data
    suppressions.value = supResp.data
  } catch {
    blocklist.value    = []
    suppressions.value = []
  } finally {
    loading.value = false
  }
}

async function checkAgent() {
  try {
    await api.get('/api/blocklist/')
    agentOk.value = null
  } catch { agentOk.value = null }
}

async function addBlock() {
  addError.value = ''
  const ip = newIp.value.trim()
  if (!ip) return
  adding.value = true
  try {
    const { data } = await api.post('/api/blocklist/', { ip, reason: newReason.value.trim() })
    blocklist.value = [data, ...blocklist.value]
    agentOk.value   = data.firewall_enforced
    newIp.value     = ''
    newReason.value = ''
  } catch (e) {
    addError.value = e.response?.data?.detail ?? 'Failed to block IP'
  } finally {
    adding.value = false
  }
}

async function removeBlock(ip) {
  removing.value = ip
  try {
    await api.delete(`/api/blocklist/${ip}`)
    blocklist.value = blocklist.value.filter(b => b.ip !== ip)
  } catch {} finally {
    removing.value = null
  }
}

async function removeSuppress(ip) {
  removingSuppress.value = ip
  try {
    await api.delete(`/api/alerts/suppress/${ip}`)
    suppressions.value = suppressions.value.filter(s => s.ip !== ip)
  } catch {} finally {
    removingSuppress.value = null
  }
}

function isExpired(s) {
  return s.suppressed_until && new Date(s.suppressed_until).getTime() < Date.now()
}

function formatTime(ts) {
  if (!ts) return ''
  return new Date(ts).toLocaleString('en-GB', {
    month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit',
  })
}

onMounted(fetchAll)
</script>
