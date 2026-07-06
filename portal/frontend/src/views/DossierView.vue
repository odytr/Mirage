<template>
  <AppLayout>
    <div class="p-6 space-y-5">

       <!-- Header -->
      <div class="flex items-start justify-between gap-4 flex-wrap">
        <div class="flex items-center gap-3">
          <button
            @click="goBack"
            class="text-gray-400 hover:text-accent-400 transition shrink-0"
            title="Back"
          >
            <svg class="w-5 h-5" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
              <path stroke-linecap="round" stroke-linejoin="round" d="M10.5 19.5L3 12m0 0l7.5-7.5M3 12h18"/>
            </svg>
          </button>
          <div>
            <p class="text-xs text-gray-400 dark:text-slate-500 uppercase tracking-wider">Attacker Dossier</p>
            <div class="flex items-center gap-3">
              <h1 class="text-2xl font-bold font-mono text-gray-900 dark:text-slate-100">{{ ip }}</h1>
              <span
                v-if="detail"
                class="inline-block text-sm font-bold px-2 py-0.5 rounded"
                :class="scoreClass(detail.threat_score)"
              >{{ detail.threat_score }}</span>
              <span v-if="detail?.country" class="text-sm text-gray-500 dark:text-slate-400">
                {{ flagEmoji(detail.country) }} {{ countryName(detail.country) }}
              </span>
            </div>
          </div>
        </div>

        <div class="flex items-center gap-2 flex-wrap">
          <router-link
            :to="{ path: '/sessions', query: { ip } }"
            class="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border transition
                   border-gray-300 dark:border-slate-600 text-gray-500 dark:text-slate-400 hover:border-accent-500 hover:text-accent-400"
          >
            <svg class="w-3.5 h-3.5" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
              <path stroke-linecap="round" stroke-linejoin="round" d="M5.25 5.653c0-.856.917-1.398 1.667-.986l11.54 6.347a1.125 1.125 0 010 1.972l-11.54 6.347a1.125 1.125 0 01-1.667-.986V5.653z"/>
            </svg>
            Sessions
          </router-link>
          <router-link
            :to="{ path: '/threats', query: { ip } }"
            class="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border transition
                   border-gray-300 dark:border-slate-600 text-gray-500 dark:text-slate-400 hover:border-accent-500 hover:text-accent-400"
          >Threats table</router-link>
          <button
            v-if="auth.isAdmin"
            @click="rescan"
            :disabled="rescanPending"
            class="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border transition
                   border-blue-300 dark:border-blue-700 text-blue-600 dark:text-blue-400 hover:bg-blue-50 dark:hover:bg-blue-900/20 disabled:opacity-50"
          >
            <svg class="w-3.5 h-3.5" :class="rescanPending ? 'animate-spin' : ''" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
              <path stroke-linecap="round" stroke-linejoin="round" d="M16.023 9.348h4.992v-.001M2.985 19.644v-4.992m0 0h4.992m-4.993 0l3.181 3.183a8.25 8.25 0 0013.803-3.7M4.031 9.865a8.25 8.25 0 0113.803-3.7l3.181 3.182m0-4.991v4.99"/>
            </svg>
            {{ rescanPending ? 'Queued...' : 'Re-scan' }}
          </button>
          <span v-if="actionMsg" class="text-[11px]" :class="actionMsgOk ? 'text-success-400' : 'text-warning-400'">{{ actionMsg }}</span>
        </div>
      </div>

       <!-- Loading / error -->
      <div v-if="loading" class="grid grid-cols-1 lg:grid-cols-3 gap-5">
        <div v-for="i in 3" :key="i" class="h-64 bg-gray-100 dark:bg-surface-800 border border-gray-200 dark:border-slate-700 rounded-lg animate-pulse" />
      </div>
      <div v-else-if="error" class="bg-danger-500/10 border border-danger-500/30 text-danger-400 text-sm rounded-lg px-4 py-3">
        {{ error }}
      </div>

       <!-- Body -->
      <div v-else class="grid grid-cols-1 lg:grid-cols-3 gap-5 items-start">

         <!-- IDENTITY -->
        <section class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 rounded-lg p-5 space-y-4">
          <div class="flex items-center gap-2">
            <svg class="w-4 h-4 text-accent-500" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
              <path stroke-linecap="round" stroke-linejoin="round" d="M15.75 6a3.75 3.75 0 11-7.5 0 3.75 3.75 0 017.5 0zM4.501 20.118a7.5 7.5 0 0114.998 0A17.933 17.933 0 0112 21.75c-2.676 0-5.216-.584-7.499-1.632z"/>
            </svg>
            <h2 class="text-sm font-semibold text-gray-900 dark:text-slate-100">Identity</h2>
          </div>

          <!-- Geo / org -->
          <div class="grid grid-cols-2 gap-3">
            <div v-for="f in identityFields" :key="f.label" class="space-y-0.5">
              <p class="text-[10px] text-gray-400 dark:text-slate-500 uppercase tracking-wider">{{ f.label }}</p>
              <p class="text-xs text-gray-800 dark:text-slate-200 font-medium break-words">{{ f.value }}</p>
            </div>
          </div>

          <!-- RDAP ownership -->
          <div v-if="hasRdap" class="pt-3 border-t border-gray-100 dark:border-slate-700 space-y-3">
            <p class="text-[10px] text-gray-400 dark:text-slate-500 uppercase tracking-wider">Registration (RDAP)</p>
            <div class="grid grid-cols-2 gap-3">
              <div v-for="f in rdapFields" :key="f.label" class="space-y-0.5">
                <p class="text-[10px] text-gray-400 dark:text-slate-500">{{ f.label }}</p>
                <p class="text-xs text-gray-800 dark:text-slate-200 font-medium break-words">{{ f.value }}</p>
              </div>
            </div>
            <a
              v-if="detail.rdap_abuse_email"
              :href="`mailto:${detail.rdap_abuse_email}?subject=Abuse report for ${ip}`"
              class="inline-flex items-center gap-1.5 text-[11px] text-accent-500 hover:underline"
            >
              <svg class="w-3.5 h-3.5" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
                <path stroke-linecap="round" stroke-linejoin="round" d="M21.75 6.75v10.5a2.25 2.25 0 01-2.25 2.25h-15a2.25 2.25 0 01-2.25-2.25V6.75m19.5 0A2.25 2.25 0 0019.5 4.5h-15a2.25 2.25 0 00-2.25 2.25m19.5 0v.243a2.25 2.25 0 01-1.07 1.916l-7.5 4.615a2.25 2.25 0 01-2.36 0L3.32 8.91a2.25 2.25 0 01-1.07-1.916V6.75"/>
              </svg>
              Report to {{ detail.rdap_abuse_email }}
            </a>
          </div>

          <!-- Passive DNS related domains -->
          <div v-if="detail.pdns_domains?.length" class="pt-3 border-t border-gray-100 dark:border-slate-700">
            <p class="text-[10px] text-gray-400 dark:text-slate-500 uppercase tracking-wider mb-1.5">
              Related domains
              <span class="normal-case font-normal text-gray-400 dark:text-slate-600">
                (passive DNS · {{ detail.pdns_domain_count ?? detail.pdns_domains.length }} total{{ detail.pdns_sources?.length ? ' · ' + detail.pdns_sources.join(', ') : '' }})
              </span>
            </p>
            <div class="flex flex-wrap gap-1.5">
              <span
                v-for="dom in detail.pdns_domains"
                :key="dom"
                class="text-[10px] font-mono px-2 py-0.5 rounded bg-gray-100 dark:bg-surface-600 text-gray-700 dark:text-slate-300 border border-gray-300 dark:border-slate-600 break-all"
              >{{ dom }}</span>
            </div>
          </div>
        </section>

         <!-- BEHAVIOR -->
        <section class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 rounded-lg p-5 space-y-4">
          <div class="flex items-center gap-2">
            <svg class="w-4 h-4 text-accent-500" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
              <path stroke-linecap="round" stroke-linejoin="round" d="M3 13.125C3 12.504 3.504 12 4.125 12h2.25c.621 0 1.125.504 1.125 1.125v6.75C7.5 20.496 6.996 21 6.375 21h-2.25A1.125 1.125 0 013 19.875v-6.75zM9.75 8.625c0-.621.504-1.125 1.125-1.125h2.25c.621 0 1.125.504 1.125 1.125v11.25c0 .621-.504 1.125-1.125 1.125h-2.25a1.125 1.125 0 01-1.125-1.125V8.625zM16.5 4.125c0-.621.504-1.125 1.125-1.125h2.25C20.496 3 21 3.504 21 4.125v15.75c0 .621-.504 1.125-1.125 1.125h-2.25a1.125 1.125 0 01-1.125-1.125V4.125z"/>
            </svg>
            <h2 class="text-sm font-semibold text-gray-900 dark:text-slate-100">Behavior</h2>
            <span v-if="isRepeatAttacker" class="ml-auto text-[10px] px-2 py-0.5 rounded-full font-semibold bg-orange-100 dark:bg-orange-900/30 text-orange-600 dark:text-orange-400 border border-orange-200 dark:border-orange-800">
              Repeat attacker
            </span>
          </div>

          <!-- Activity stats -->
          <div v-if="stats" class="grid grid-cols-2 gap-3">
            <div class="space-y-0.5">
              <p class="text-[10px] text-gray-400 dark:text-slate-500 uppercase tracking-wider">First seen</p>
              <p class="text-xs text-gray-800 dark:text-slate-200 font-medium">{{ stats.first_seen ? formatTs(stats.first_seen) : '-' }}</p>
            </div>
            <div class="space-y-0.5">
              <p class="text-[10px] text-gray-400 dark:text-slate-500 uppercase tracking-wider">Last seen</p>
              <p class="text-xs text-gray-800 dark:text-slate-200 font-medium">{{ stats.last_seen ? formatTs(stats.last_seen) : '-' }}</p>
            </div>
            <div class="space-y-0.5">
              <p class="text-[10px] text-gray-400 dark:text-slate-500 uppercase tracking-wider">Total events</p>
              <p class="text-xs text-gray-800 dark:text-slate-200 font-medium">{{ stats.total_events?.toLocaleString() ?? '-' }}</p>
            </div>
            <div class="space-y-0.5">
              <p class="text-[10px] text-gray-400 dark:text-slate-500 uppercase tracking-wider">Sensors hit</p>
              <div class="flex gap-1 flex-wrap mt-0.5">
                <span
                  v-for="src in (stats.sources || [])" :key="src"
                  class="text-[10px] px-1.5 py-0.5 rounded font-medium border" :class="sourceStyle(src).badge"
                >{{ src }}</span>
                <span v-if="!stats.sources?.length" class="text-xs text-gray-400 dark:text-slate-500">-</span>
              </div>
            </div>
          </div>

          <!-- Score breakdown -->
          <div v-if="scoreBreakdown.length" class="pt-3 border-t border-gray-100 dark:border-slate-700">
            <p class="text-[10px] text-gray-400 dark:text-slate-500 uppercase tracking-wider mb-2">Score breakdown</p>
            <div class="space-y-1.5">
              <div v-for="item in scoreBreakdown" :key="item.label" class="flex items-center gap-2">
                <span class="text-[10px] text-gray-500 dark:text-slate-400 w-28 shrink-0">{{ item.label }}</span>
                <div class="flex-1 bg-gray-200 dark:bg-slate-700 rounded-full h-1">
                  <div class="h-1 rounded-full transition-all duration-500" :class="item.pts > 0 ? item.barColor : 'bg-gray-300 dark:bg-slate-600'" :style="{ width: item.pct + '%' }" />
                </div>
                <span class="text-[10px] font-semibold w-14 text-right shrink-0" :class="item.textColor">
                  {{ item.pts >= 0 ? '+' : '' }}{{ item.pts }} / {{ item.max }}
                </span>
              </div>
            </div>
            <p class="text-[10px] text-gray-400 dark:text-slate-500 mt-1.5">
              Total: <span class="font-semibold text-gray-700 dark:text-slate-300">{{ detail.threat_score }}</span> / 100
            </p>
          </div>

          <!-- Network exposure -->
          <div v-if="exposurePorts.length || exposureVulns.length" class="pt-3 border-t border-gray-100 dark:border-slate-700">
            <p class="text-[10px] text-gray-400 dark:text-slate-500 uppercase tracking-wider mb-1.5">Network exposure</p>
            <div class="flex flex-wrap gap-1.5">
              <span v-for="port in exposurePorts" :key="'p'+port" class="text-[10px] font-mono px-1.5 py-0.5 rounded bg-gray-100 dark:bg-surface-600 text-gray-600 dark:text-slate-400 border border-gray-300 dark:border-slate-600">:{{ port }}</span>
              <span v-for="v in exposureVulns" :key="'v'+v" class="text-[10px] font-mono px-1.5 py-0.5 rounded bg-danger-500/15 text-danger-400 border border-danger-500/30">{{ v }}</span>
            </div>
          </div>

          <!-- SSH clients -->
          <div v-if="detail.ssh_clients?.length" class="pt-3 border-t border-gray-100 dark:border-slate-700">
            <p class="text-[10px] text-gray-400 dark:text-slate-500 uppercase tracking-wider mb-1.5">SSH clients</p>
            <div class="flex flex-wrap gap-1.5">
              <span v-for="b in detail.ssh_clients" :key="b" class="text-[10px] font-mono px-2 py-0.5 rounded bg-gray-100 dark:bg-surface-600 text-gray-700 dark:text-slate-300 border border-gray-300 dark:border-slate-600">{{ b }}</span>
            </div>
          </div>

          <!-- Malware families -->
          <div v-if="detail.mb_malware_families?.length" class="pt-3 border-t border-gray-100 dark:border-slate-700">
            <p class="text-[10px] text-gray-400 dark:text-slate-500 uppercase tracking-wider mb-1.5">Malware families</p>
            <div class="flex flex-wrap gap-1.5">
              <span v-for="fam in detail.mb_malware_families" :key="fam" class="text-[10px] px-2 py-0.5 rounded-full bg-warning-500/15 text-warning-400 border border-warning-500/30">{{ fam }}</span>
            </div>
          </div>

          <!-- Threat tags -->
          <div v-if="detail.threat_tags?.length" class="pt-3 border-t border-gray-100 dark:border-slate-700">
            <p class="text-[10px] text-gray-400 dark:text-slate-500 uppercase tracking-wider mb-1.5">Threat tags</p>
            <div class="flex flex-wrap gap-1.5">
              <span v-for="tag in detail.threat_tags" :key="tag" class="text-[10px] px-2 py-0.5 rounded-full bg-gray-100 dark:bg-surface-600 text-gray-600 dark:text-slate-400 border border-gray-300 dark:border-slate-600">{{ tag }}</span>
            </div>
          </div>
        </section>

         <!-- AI NARRATIVE -->
        <section class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 rounded-lg p-5 space-y-4">
          <div class="flex items-center gap-2">
            <svg class="w-4 h-4 text-accent-500" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
              <path stroke-linecap="round" stroke-linejoin="round" d="M9.813 15.904L9 18.75l-.813-2.846a4.5 4.5 0 00-3.09-3.09L2.25 12l2.846-.813a4.5 4.5 0 003.09-3.09L9 5.25l.813 2.846a4.5 4.5 0 003.09 3.09L15.75 12l-2.846.813a4.5 4.5 0 00-3.09 3.09zM18.259 8.715L18 9.75l-.259-1.035a3.375 3.375 0 00-2.456-2.456L14.25 6l1.035-.259a3.375 3.375 0 002.456-2.456L18 2.25l.259 1.035a3.375 3.375 0 002.456 2.456L21.75 6l-1.035.259a3.375 3.375 0 00-2.456 2.456z"/>
            </svg>
            <h2 class="text-sm font-semibold text-gray-900 dark:text-slate-100">AI Narrative</h2>
          </div>

          <div v-if="narrativeLoading" class="py-4 text-xs text-gray-400 dark:text-slate-500">Loading...</div>

          <div v-else-if="narrativeGenerating" class="py-4 flex items-center gap-2 text-xs text-accent-400">
            <svg class="w-4 h-4 animate-spin" fill="none" viewBox="0 0 24 24">
              <circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4"/>
              <path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.4 0 0 5.4 0 12h4z"/>
            </svg>
            Generating narrative... the AI engine is analyzing this IP (usually ~10-30s).
          </div>

          <div v-else-if="!narrative" class="py-4 space-y-3">
            <p class="text-xs text-gray-400 dark:text-slate-500">No AI narrative yet for this IP.</p>
            <button
              @click="generateNarrative"
              class="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-accent-500/40 text-accent-400 hover:bg-accent-500/10 transition"
            >
              <svg class="w-3.5 h-3.5" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
                <path stroke-linecap="round" stroke-linejoin="round" d="M13 10V3L4 14h7v7l9-11h-7z"/>
              </svg>
              Generate narrative
            </button>
            <p v-if="narrativeError" class="text-[10px] text-red-400">{{ narrativeError }}</p>
          </div>

          <div v-else class="space-y-4">
            <div class="flex items-center gap-2 flex-wrap">
              <span class="text-[10px] font-bold px-2 py-0.5 rounded-full" :class="riskBadgeClass(narrative.risk_level)">
                {{ (narrative.risk_level ?? 'unknown').toUpperCase() }}
              </span>
              <span v-if="narrative.confidence != null" class="text-xs font-semibold px-2 py-0.5 rounded-full border" :class="confidenceBadgeClass(narrative.confidence)">{{ narrative.confidence }}% conf</span>
              <span v-if="narrative.false_positive_probability != null" class="text-xs font-semibold px-2 py-0.5 rounded-full border" :class="fpBadgeClass(narrative.false_positive_probability)">{{ narrative.false_positive_probability }}% FP</span>
              <span class="text-[10px] text-gray-400 dark:text-slate-500 ml-auto">{{ formatTs(narrative.analyzed_at) }}</span>
            </div>
            <p class="text-sm text-gray-700 dark:text-slate-300 leading-relaxed whitespace-pre-line">{{ narrative.analysis }}</p>
            <div v-if="narrative.ttps?.length">
              <p class="text-[10px] text-gray-400 dark:text-slate-500 uppercase tracking-wider mb-1.5">MITRE ATT&CK Techniques</p>
              <div class="flex flex-wrap gap-1.5">
                <a
                  v-for="ttp in narrative.ttps" :key="ttp.id"
                  :href="mitreUrl(ttp.id)" target="_blank" rel="noopener noreferrer"
                  class="text-[10px] px-2 py-0.5 rounded-full border font-mono bg-slate-500/15 text-slate-400 border-slate-500/20 hover:opacity-80 transition"
                  :title="ttp.tactic"
                >{{ ttp.id }} · {{ ttp.name }}</a>
              </div>
            </div>
            <p class="text-[10px] text-gray-300 dark:text-slate-600">Model: {{ narrative.model || '-' }}</p>
          </div>
        </section>

      </div>
    </div>
  </AppLayout>
</template>

<script setup>
import { ref, computed, onMounted, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import AppLayout from '../components/AppLayout.vue'
import api from '../api/client.js'
import { useAuthStore } from '../stores/auth.js'

const auth   = useAuthStore()
const route  = useRoute()
const router = useRouter()

const ip = computed(() => route.params.ip)

const detail    = ref(null)
const stats     = ref(null)
const narrative = ref(null)
const loading   = ref(true)
const error     = ref(null)

const narrativeLoading    = ref(false)
const narrativeGenerating = ref(false)
const narrativeError      = ref('')

const rescanPending = ref(false)
const actionMsg     = ref('')
const actionMsgOk   = ref(true)
let   actionMsgTimer = null

function goBack() {
  if (window.history.length > 1) router.back()
  else router.push('/threats')
}

async function load() {
  loading.value = true
  error.value   = null
  detail.value = stats.value = narrative.value = null
  try {
    const [enr, st] = await Promise.all([
      api.get(`/api/threats/${ip.value}`).then(r => r.data),
      api.get(`/api/threats/${ip.value}/stats`).then(r => r.data).catch(() => null),
    ])
    detail.value = enr
    stats.value  = st
  } catch (e) {
    error.value = e?.response?.status === 404
      ? `No enrichment data for ${ip.value} yet. Queue a re-scan to enrich it.`
      : 'Failed to load dossier.'
    loading.value = false
    return
  }
  loading.value = false
  loadNarrative()
}

async function loadNarrative() {
  narrativeLoading.value = true
  try {
    const { data } = await api.get(`/api/threats/${ip.value}/narrative`)
    narrative.value = data
  } catch {
    narrative.value = null
  } finally {
    narrativeLoading.value = false
  }
}

async function generateNarrative() {
  narrativeError.value = ''
  narrativeGenerating.value = true
  try {
    await api.post(`/api/threats/${ip.value}/narrative/generate`)
  } catch (e) {
    narrativeGenerating.value = false
    narrativeError.value = e?.response?.status === 409
      ? 'This IP has not been enriched yet - it must be enriched before a narrative can be generated.'
      : 'Could not queue narrative generation. Please try again.'
    return
  }
  const target = ip.value
  for (let attempt = 0; attempt < 30; attempt++) {
    await new Promise(r => setTimeout(r, 3000))
    if (ip.value !== target) { narrativeGenerating.value = false; return }
    try {
      const { data } = await api.get(`/api/threats/${target}/narrative`)
      narrative.value = data
      narrativeGenerating.value = false
      return
    } catch { /* not ready - keep polling */ }
  }
  narrativeGenerating.value = false
  narrativeError.value = 'Still generating - check back in a moment (the AI engine may be busy or rate-limited).'
}

async function rescan() {
  rescanPending.value = true
  try {
    await api.post(`/api/threats/${ip.value}/rescan`)
    showMsg('Re-scan queued - refresh in ~5 min', true)
  } catch {
    showMsg('Failed to queue re-scan', false)
  } finally {
    rescanPending.value = false
  }
}

function showMsg(msg, ok) {
  clearTimeout(actionMsgTimer)
  actionMsg.value = msg
  actionMsgOk.value = ok
  actionMsgTimer = setTimeout(() => { actionMsg.value = '' }, 6000)
}

// Derived display data
const _countryNames = new Intl.DisplayNames(['en'], { type: 'region' })
function countryName(code) {
  if (!code) return null
  try { return _countryNames.of(code.toUpperCase()) } catch { return code }
}
function flagEmoji(code) {
  if (!code || code.length !== 2) return ''
  return code.toUpperCase().replace(/./g, c => String.fromCodePoint(127397 + c.charCodeAt(0)))
}

const identityFields = computed(() => {
  const d = detail.value
  if (!d) return []
  const PLACEHOLDER = ['Offline Reputation', 'unknown', 'Unknown', '']
  const raw = [
    { label: 'Country',  value: countryName(d.country) },
    { label: 'City',     value: d.ipinfo_city },
    { label: 'Org',      value: d.org },
    { label: 'ASN',      value: d.asn || d.rdap_asn },
    { label: 'Hostname', value: d.hostname },
  ]
  return raw.filter(f => f.value && !PLACEHOLDER.includes(f.value))
})

const hasRdap = computed(() => {
  const d = detail.value
  return !!(d && (d.rdap_net_name || d.rdap_cidr || d.rdap_registrant || d.rdap_abuse_email))
})

const rdapFields = computed(() => {
  const d = detail.value
  if (!d) return []
  const raw = [
    { label: 'Netblock',     value: d.rdap_net_name },
    { label: 'CIDR',         value: d.rdap_cidr },
    { label: 'Registrant',   value: d.rdap_registrant },
    { label: 'Abuse contact',value: d.rdap_abuse_name },
    { label: 'Allocated',    value: d.rdap_registration_date ? d.rdap_registration_date.slice(0, 10) : null },
    { label: 'Last changed', value: d.rdap_last_changed ? d.rdap_last_changed.slice(0, 10) : null },
  ]
  return raw.filter(f => f.value)
})

const exposurePorts = computed(() => {
  const d = detail.value || {}
  return d.internetdb_open_ports?.length ? d.internetdb_open_ports : (d.shodan_ports || [])
})
const exposureVulns = computed(() => {
  const d = detail.value || {}
  return d.internetdb_vulns?.length ? d.internetdb_vulns : (d.shodan_vulns || [])
})

const isRepeatAttacker = computed(() => {
  const s = stats.value
  if (!s?.first_seen || !s?.last_seen) return false
  return (new Date(s.last_seen) - new Date(s.first_seen)) / 3_600_000 > 24
})

const scoreBreakdown = computed(() => {
  const b = detail.value?.score_breakdown
  if (!b) return []
  const rows = [
    { label: 'VirusTotal',     pts: b.vt              ?? 0, max: 25, barColor: 'bg-danger-500'  },
    { label: 'AbuseIPDB',      pts: b.abuseipdb       ?? 0, max: 25, barColor: 'bg-warning-500' },
    { label: 'Threat feeds',   pts: b.feeds           ?? 0, max: 30, barColor: 'bg-rose-500'    },
    { label: 'Malware uploads',pts: b.malware_uploads ?? 0, max: 20, barColor: 'bg-fuchsia-500' },
    { label: 'MetaDefender',   pts: b.metadefender    ?? 0, max: 15, barColor: 'bg-cyan-500'    },
    { label: 'OTX',            pts: b.otx             ?? 0, max: 15, barColor: 'bg-accent-500'  },
    { label: 'GreyNoise',      pts: b.greynoise       ?? 0, max: 10, barColor: 'bg-success-500' },
    { label: 'InternetDB',     pts: b.internetdb      ?? 0, max: 8,  barColor: 'bg-teal-500'    },
    { label: 'MalwareBazaar',  pts: b.malwarebazaar   ?? 0, max: 5,  barColor: 'bg-purple-500'  },
    { label: 'Shodan CVEs',    pts: b.shodan          ?? 0, max: 5,  barColor: 'bg-orange-500'  },
  ]
  return rows
    .filter(r => r.pts !== 0)
    .map(r => {
      const pts = Math.min(r.max, r.pts)
      return {
        ...r, pts,
        pct: r.max > 0 ? Math.min(100, Math.max(0, Math.round((Math.abs(pts) / r.max) * 100))) : 0,
        textColor: pts > 0 ? r.barColor.replace('bg-', 'text-').replace('-500', '-400')
                 : pts < 0 ? 'text-danger-400' : 'text-gray-400 dark:text-slate-500',
      }
    })
})

// Shared style/format helpers
const _SOURCE_STYLES = {
  cowrie:   { dot: 'bg-blue-500',    badge: 'bg-blue-500/15 text-blue-400 border-blue-500/30'     },
  dionaea:  { dot: 'bg-red-500',     badge: 'bg-red-500/15 text-red-400 border-red-500/30'        },
  honeyd:   { dot: 'bg-green-500',   badge: 'bg-green-500/15 text-green-400 border-green-500/30'   },
  web:      { dot: 'bg-amber-500',   badge: 'bg-amber-500/15 text-amber-400 border-amber-500/30'   },
  zeek:     { dot: 'bg-slate-400',   badge: 'bg-slate-400/15 text-slate-400 border-slate-400/30'   },
  suricata: { dot: 'bg-purple-500',  badge: 'bg-purple-500/15 text-purple-400 border-purple-500/30'},
}
function sourceStyle(src) {
  return _SOURCE_STYLES[src] ?? { dot: 'bg-gray-400', badge: 'bg-gray-200 dark:bg-surface-600 text-gray-500 dark:text-slate-400 border-gray-300 dark:border-slate-600' }
}
function formatTs(ts) {
  if (!ts) return ''
  const d = new Date(String(ts).replace(/(\.\d{3})\d+/, '$1'))
  if (isNaN(d.getTime())) return ''
  return d.toLocaleString('en-GB', { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' })
}
function scoreClass(score) {
  if (score >= 80) return 'bg-danger-500/20 text-danger-400 border border-danger-500/30'
  if (score >= 60) return 'bg-warning-500/20 text-warning-400 border border-warning-500/30'
  return 'bg-success-500/20 text-success-400 border border-success-500/30'
}
function riskBadgeClass(level) {
  const map = {
    critical: 'bg-danger-500/20 text-danger-400 border border-danger-500/30',
    high:     'bg-warning-500/20 text-warning-400 border border-warning-500/30',
    medium:   'bg-orange-500/20 text-orange-400 border border-orange-500/30',
    low:      'bg-success-500/20 text-success-400 border border-success-500/30',
  }
  return map[level] ?? 'bg-gray-100 dark:bg-surface-600 text-gray-500 dark:text-slate-400 border border-gray-300 dark:border-slate-600'
}
function confidenceBadgeClass(score) {
  if (score >= 75) return 'bg-success-500/15 text-success-400 border-success-500/30'
  if (score >= 50) return 'bg-warning-500/15 text-warning-400 border-warning-500/30'
  return 'bg-gray-100 dark:bg-surface-600 text-gray-400 dark:text-slate-500 border-gray-300 dark:border-slate-600'
}
function fpBadgeClass(score) {
  if (score <= 25) return 'bg-success-500/15 text-success-400 border-success-500/30'
  if (score <= 60) return 'bg-warning-500/15 text-warning-400 border-warning-500/30'
  return 'bg-orange-500/15 text-orange-400 border-orange-500/30'
}
function mitreUrl(id) {
  if (!id) return '#'
  const parts = id.split('.')
  return parts.length === 2
    ? `https://attack.mitre.org/techniques/${parts[0]}/${parts[1]}/`
    : `https://attack.mitre.org/techniques/${id}/`
}

onMounted(load)
watch(ip, (v) => { if (v) load() })
</script>
