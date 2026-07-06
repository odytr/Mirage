<template>
  <AppLayout>
    <div class="p-6 space-y-5">

      <!-- Header -->
      <div class="flex items-start justify-between gap-4 flex-wrap">
        <div>
          <h1 class="text-2xl font-bold text-gray-900 dark:text-slate-100">Phishing &amp; Spam</h1>
          <p class="text-gray-500 dark:text-slate-400 text-sm mt-0.5">
            Unsolicited mail captured by the accept-only SMTP sink. Links are defanged; attachments are hashed, never executed.
          </p>
        </div>
        <div class="flex items-center gap-2">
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
          <button
            @click="exportCsv"
            :disabled="exporting"
            class="text-sm px-3 py-1.5 rounded-lg bg-accent-500 hover:bg-accent-600 text-white
                   disabled:opacity-50 transition flex items-center gap-1.5"
          >
            <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
              <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2"
                    d="M4 16v2a2 2 0 002 2h12a2 2 0 002-2v-2M7 10l5 5 5-5M12 15V3" />
            </svg>
            {{ exporting ? 'Exporting...' : 'Export CSV' }}
          </button>
        </div>
      </div>

      <!-- Stat cards -->
      <div v-if="stats" class="grid grid-cols-2 sm:grid-cols-4 gap-4">
        <div class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 px-4 py-3">
          <p class="text-xs text-gray-500 dark:text-slate-400 uppercase tracking-wider">Messages Captured</p>
          <p class="text-2xl font-bold text-gray-900 dark:text-slate-100 mt-1">{{ fmt(stats.total) }}</p>
        </div>
        <div class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 px-4 py-3">
          <p class="text-xs text-gray-500 dark:text-slate-400 uppercase tracking-wider">Unique Sender IPs</p>
          <p class="text-2xl font-bold text-accent-400 mt-1">{{ fmt(stats.unique_senders) }}</p>
        </div>
        <div class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 px-4 py-3">
          <p class="text-xs text-gray-500 dark:text-slate-400 uppercase tracking-wider">With Attachments</p>
          <p class="text-2xl font-bold text-red-400 mt-1">{{ fmt(stats.with_attachment) }}</p>
        </div>
        <div class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 px-4 py-3">
          <p class="text-xs text-gray-500 dark:text-slate-400 uppercase tracking-wider">Distinct From Addresses</p>
          <p class="text-2xl font-bold text-orange-400 mt-1">{{ fmt(stats.unique_from) }}</p>
        </div>
      </div>

      <!-- Top sender IPs + top link domains -->
      <div v-if="stats" class="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 p-4">
          <p class="text-xs font-semibold text-gray-500 dark:text-slate-400 uppercase tracking-wider mb-3">Top Sender IPs</p>
          <div v-if="!stats.top_src_ips.length" class="text-xs text-gray-400 dark:text-slate-500">No data</div>
          <div v-else class="space-y-1.5">
            <div v-for="s in stats.top_src_ips" :key="s.key"
                 @click="filterSrc = s.key; loadList(1)"
                 class="flex items-center gap-2 cursor-pointer hover:bg-gray-50 dark:hover:bg-surface-700 px-1 py-0.5 rounded">
              <span class="font-mono text-xs text-gray-600 dark:text-slate-300 w-32 truncate">{{ s.key }}</span>
              <span v-if="s.country" class="text-[11px] text-gray-500 dark:text-slate-400 w-12 truncate">{{ flag(s.country) }} {{ s.country }}</span>
              <span v-if="s.threat_score != null"
                    :class="threatClass(s.threat_score)" class="text-[10px] font-bold px-1.5 py-0.5 rounded-full">{{ s.threat_score }}</span>
              <div class="flex-1 bg-gray-200 dark:bg-slate-700 rounded-full h-1">
                <div class="bg-accent-500 h-1 rounded-full" :style="{ width: pct(s.count, stats.top_src_ips) + '%' }" />
              </div>
              <span class="text-xs text-gray-500 dark:text-slate-400 w-12 text-right">{{ fmt(s.count) }}</span>
            </div>
          </div>
        </div>
        <div class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 p-4">
          <p class="text-xs font-semibold text-gray-500 dark:text-slate-400 uppercase tracking-wider mb-3">Top Link Domains (defanged)</p>
          <div v-if="!stats.top_url_domains.length" class="text-xs text-gray-400 dark:text-slate-500">No links seen yet</div>
          <div v-else class="space-y-1.5">
            <div v-for="d in stats.top_url_domains" :key="d.key"
                 class="flex items-center gap-2 px-1 py-0.5">
              <span class="font-mono text-xs text-gray-700 dark:text-slate-300 flex-1 truncate">{{ defang(d.key) }}</span>
              <div class="w-24 bg-gray-200 dark:bg-slate-700 rounded-full h-1">
                <div class="bg-orange-400 h-1 rounded-full" :style="{ width: pct(d.count, stats.top_url_domains) + '%' }" />
              </div>
              <span class="text-xs text-gray-500 dark:text-slate-400 w-12 text-right">{{ fmt(d.count) }}</span>
            </div>
          </div>
        </div>
      </div>

      <!-- Top trap addresses hit - which seeded address received the mail -->
      <div v-if="stats && stats.top_recipients && stats.top_recipients.length"
           class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 p-4">
        <p class="text-xs font-semibold text-gray-500 dark:text-slate-400 uppercase tracking-wider mb-3">
          Top Trap Addresses Hit
          <span class="normal-case font-normal text-gray-400 dark:text-slate-500">- which seeded address received the mail</span>
        </p>
        <div class="grid grid-cols-1 sm:grid-cols-2 gap-x-8 gap-y-1.5">
          <div v-for="r in stats.top_recipients" :key="r.key"
               class="flex items-center gap-2 px-1 py-0.5">
            <span class="font-mono text-xs text-accent-600 dark:text-accent-400 flex-1 truncate">{{ r.key }}</span>
            <div class="w-24 bg-gray-200 dark:bg-slate-700 rounded-full h-1">
              <div class="bg-accent-500 h-1 rounded-full" :style="{ width: pct(r.count, stats.top_recipients) + '%' }" />
            </div>
            <span class="text-xs text-gray-500 dark:text-slate-400 w-12 text-right">{{ fmt(r.count) }}</span>
          </div>
        </div>
      </div>

      <!-- Message log -->
      <div class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 overflow-hidden">
        <div class="flex items-center gap-3 px-4 py-3 border-b border-gray-100 dark:border-slate-700 flex-wrap">
          <p class="text-xs font-semibold text-gray-500 dark:text-slate-400 uppercase tracking-wider">Captured Messages</p>
          <input
            v-model="q"
            @keyup.enter="loadList(1)"
            placeholder="Search subject, body, sender..."
            class="text-xs px-2.5 py-1 rounded border bg-white dark:bg-surface-900
                   border-gray-300 dark:border-slate-600 text-gray-700 dark:text-slate-300
                   focus:outline-none focus:border-accent-500 w-56"
          />
          <label class="flex items-center gap-1.5 text-xs text-gray-500 dark:text-slate-400 cursor-pointer">
            <input type="checkbox" v-model="hasAttachment" @change="loadList(1)" class="accent-accent-500" />
            Has attachment
          </label>
          <div class="flex items-center gap-2 ml-auto text-xs">
            <span v-if="filterSrc" class="px-2 py-0.5 rounded-full bg-accent-500/15 text-accent-400">ip {{ filterSrc }} ✕</span>
            <button v-if="filterSrc || q || hasAttachment"
              @click="filterSrc=''; q=''; hasAttachment=false; loadList(1)"
              class="text-gray-400 dark:text-slate-500 hover:text-gray-600 dark:hover:text-slate-300">Clear</button>
          </div>
        </div>

        <div v-if="listLoading" class="p-10 text-center text-gray-400 dark:text-slate-500 text-sm">Loading...</div>
        <div v-else-if="!rows.length" class="p-10 text-center text-gray-400 dark:text-slate-500 text-sm">
          No messages match the current filters.
        </div>
        <table v-else class="w-full text-sm">
          <thead>
            <tr class="border-b border-gray-100 dark:border-slate-700 text-xs text-gray-400 dark:text-slate-500 uppercase tracking-wide">
              <th class="px-4 py-2.5 text-left">Time</th>
              <th class="px-4 py-2.5 text-left">Sender IP</th>
              <th class="px-4 py-2.5 text-left">From</th>
              <th class="px-4 py-2.5 text-left">To (trap addr)</th>
              <th class="px-4 py-2.5 text-left">Subject</th>
              <th class="px-4 py-2.5 text-center">URLs</th>
              <th class="px-4 py-2.5 text-center">Attach</th>
            </tr>
          </thead>
          <tbody>
            <template v-for="r in rows" :key="r.id">
              <tr
                @click="expanded = expanded === r.id ? null : r.id"
                class="border-b border-gray-50 dark:border-slate-800 hover:bg-gray-50 dark:hover:bg-surface-700 cursor-pointer">
                <td class="px-4 py-2 text-gray-500 dark:text-slate-400 text-xs whitespace-nowrap">{{ fmtDate(r.timestamp) }}</td>
                <td class="px-4 py-2 font-mono text-xs text-gray-600 dark:text-slate-300">
                  {{ r.src_ip }}
                  <span v-if="r.country" class="text-gray-500 dark:text-slate-400 ml-1">{{ flag(r.country) }} {{ r.country }}</span>
                  <span v-if="r.threat_score != null" :class="threatClass(r.threat_score)"
                        class="text-[10px] font-bold px-1.5 py-0.5 rounded-full ml-1">{{ r.threat_score }}</span>
                </td>
                <td class="px-4 py-2 text-xs text-gray-600 dark:text-slate-300 max-w-[16rem] truncate">{{ r.from.join(', ') || r.mail_from }}</td>
                <td class="px-4 py-2 font-mono text-xs text-accent-600 dark:text-accent-400 max-w-[16rem] truncate">{{ r.rcpt_to.join(', ') || '-' }}</td>
                <td class="px-4 py-2 text-xs text-gray-800 dark:text-slate-200 max-w-[22rem] truncate">{{ r.subject || '(no subject)' }}</td>
                <td class="px-4 py-2 text-center text-xs text-gray-500 dark:text-slate-400">{{ r.urls_defanged.length || '' }}</td>
                <td class="px-4 py-2 text-center text-xs">
                  <span v-if="r.attachment_count" class="text-red-400 font-semibold">{{ r.attachment_count }}</span>
                </td>
              </tr>
              <!-- Expanded detail -->
              <tr v-if="expanded === r.id" class="bg-gray-50 dark:bg-surface-900/60 border-b border-gray-100 dark:border-slate-700">
                <td colspan="7" class="px-6 py-3 text-xs space-y-2">
                  <div class="grid grid-cols-1 md:grid-cols-2 gap-x-8 gap-y-1">
                    <div><span class="text-gray-400 dark:text-slate-500">HELO:</span> <span class="font-mono">{{ r.helo || '-' }}</span></div>
                    <div><span class="text-gray-400 dark:text-slate-500">MAIL FROM:</span> <span class="font-mono">{{ r.mail_from || '-' }}</span></div>
                    <div><span class="text-gray-400 dark:text-slate-500">Reply-To:</span> <span class="font-mono">{{ r.reply_to.join(', ') || '-' }}</span></div>
                    <div><span class="text-gray-400 dark:text-slate-500">RCPT TO:</span> <span class="font-mono">{{ r.rcpt_to.join(', ') || '-' }}</span></div>
                  </div>
                  <div v-if="r.urls_defanged.length">
                    <span class="text-gray-400 dark:text-slate-500">Links (defanged):</span>
                    <div class="mt-1 space-y-0.5">
                      <div v-for="(u, i) in r.urls_defanged" :key="i" class="font-mono text-orange-500 dark:text-orange-400 break-all">{{ u }}</div>
                    </div>
                  </div>
                  <div v-if="r.attachments.length">
                    <span class="text-gray-400 dark:text-slate-500">Attachments:</span>
                    <div class="mt-1 space-y-0.5">
                      <div v-for="(a, i) in r.attachments" :key="i" class="font-mono break-all">
                        <span class="text-red-400">{{ a.filename || '(unnamed)' }}</span>
                        <span class="text-gray-400 dark:text-slate-500"> · {{ a.content_type }} · {{ a.size }} B · sha256 {{ a.sha256 }}</span>
                      </div>
                    </div>
                  </div>
                  <div v-if="r.body_preview">
                    <span class="text-gray-400 dark:text-slate-500">Body preview:</span>
                    <pre class="mt-1 whitespace-pre-wrap break-words text-gray-600 dark:text-slate-300 font-sans">{{ r.body_preview }}</pre>
                  </div>
                  <div class="pt-1">
                    <button v-if="r.has_eml" @click.stop="downloadEml(r)"
                      class="inline-flex items-center gap-1.5 text-xs px-3 py-1.5 rounded-lg border
                             border-gray-300 dark:border-slate-600 text-gray-700 dark:text-slate-300
                             hover:bg-gray-100 dark:hover:bg-surface-700 transition">
                      <svg class="w-3.5 h-3.5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2"
                              d="M4 16v2a2 2 0 002 2h12a2 2 0 002-2v-2M7 10l5 5 5-5M12 15V3" />
                      </svg>
                      Download .eml
                    </button>
                    <span v-else class="text-[11px] text-gray-400 dark:text-slate-500 italic">raw .eml not available</span>
                  </div>
                </td>
              </tr>
            </template>
          </tbody>
        </table>

        <div v-if="pages > 1" class="flex items-center justify-between px-4 py-3 border-t border-gray-100 dark:border-slate-700">
          <span class="text-xs text-gray-400 dark:text-slate-500">Page {{ page }} of {{ pages }} · {{ fmt(total) }} messages</span>
          <div class="flex gap-2">
            <button :disabled="page <= 1" @click="loadList(page - 1)"
              class="px-3 py-1 text-xs rounded border border-gray-200 dark:border-slate-600 text-gray-600 dark:text-slate-400 disabled:opacity-40 hover:bg-gray-50 dark:hover:bg-surface-700 transition">Prev</button>
            <button :disabled="page >= pages" @click="loadList(page + 1)"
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

const window      = ref('720')
const stats       = ref(null)
const rows        = ref([])
const listLoading = ref(false)
const exporting   = ref(false)
const total = ref(0); const page = ref(1)
const size = ref(50)
const q = ref(''); const hasAttachment = ref(false); const filterSrc = ref('')
const expanded = ref(null)

const pages = computed(() => Math.max(1, Math.ceil(total.value / size.value)))

function listParams(extra = {}) {
  const p = { hours: window.value }
  if (q.value) p.q = q.value
  if (hasAttachment.value) p.has_attachment = true
  if (filterSrc.value) p.src_ip = filterSrc.value
  return { ...p, ...extra }
}

async function loadStats() {
  try {
    const { data } = await api.get('/api/mail/stats', { params: { hours: window.value } })
    stats.value = data
  } catch { stats.value = null }
}

async function loadList(p = 1) {
  listLoading.value = true
  expanded.value = null
  try {
    const { data } = await api.get('/api/mail/list', { params: listParams({ page: p, size: size.value }) })
    rows.value = data.rows; total.value = data.total; page.value = data.page
  } catch { rows.value = [] } finally { listLoading.value = false }
}

async function downloadEml(r) {
  try {
    const { data } = await api.get(`/api/mail/${r.id}/eml`, { responseType: 'blob' })
    const url = URL.createObjectURL(new Blob([data], { type: 'message/rfc822' }))
    const a = document.createElement('a')
    a.href = url
    a.download = `mirage-spamtrap-${r.src_ip || 'unknown'}-${r.id.slice(0, 8)}.eml`
    document.body.appendChild(a); a.click(); a.remove()
    URL.revokeObjectURL(url)
  } catch (e) {
    alert('Download failed: ' + (e.response?.status || e.message))
  }
}

async function exportCsv() {
  exporting.value = true
  try {
    const { data } = await api.get('/api/mail/export.csv', { params: listParams(), responseType: 'blob' })
    const url = URL.createObjectURL(new Blob([data], { type: 'text/csv' }))
    const a = document.createElement('a')
    a.href = url
    a.download = `mirage-spamtrap-${new Date().toISOString().slice(0, 19).replace(/[:T]/g, '')}.csv`
    document.body.appendChild(a); a.click(); a.remove()
    URL.revokeObjectURL(url)
  } catch (e) {
    alert('Export failed: ' + (e.response?.status || e.message))
  } finally { exporting.value = false }
}

function load() { loadStats(); loadList(1) }
onMounted(load)

function fmt(n) { return (n ?? 0).toLocaleString() }
function fmtDate(s) {
  if (!s) return '-'
  return new Date(s).toLocaleString('en-GB', { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' })
}
function pct(count, arr) { const m = arr?.[0]?.count || 1; return Math.round((count / m) * 100) }
function defang(d) { return (d || '').replace(/\./g, '[.]') }
function flag(cc) {
  if (!cc || cc.length !== 2) return ''
  return String.fromCodePoint(...[...cc.toUpperCase()].map(c => 0x1F1E6 + c.charCodeAt(0) - 65))
}
function threatClass(score) {
  if (score >= 60) return 'bg-red-100 dark:bg-red-900/30 text-red-600 dark:text-red-400'
  if (score >= 30) return 'bg-orange-100 dark:bg-orange-900/30 text-orange-600 dark:text-orange-400'
  return 'bg-gray-100 dark:bg-surface-600 text-gray-500 dark:text-slate-400'
}
</script>
