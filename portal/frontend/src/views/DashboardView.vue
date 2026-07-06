<template>
  <AppLayout>
    <div class="p-6 space-y-6">

      <div class="flex items-start justify-between">
        <div>
          <h1 class="text-2xl font-bold text-gray-900 dark:text-slate-100">Dashboard</h1>
          <p v-if="stats?.active_since" class="text-gray-500 dark:text-slate-400 text-sm mt-0.5">
            Monitoring since {{ formatDate(stats.active_since) }}
          </p>
          <p v-else class="text-gray-400 dark:text-slate-500 text-sm mt-0.5">Loading...</p>
        </div>
        <div class="flex items-center gap-2">
          <router-link
            to="/map"
            class="flex items-center gap-2 px-3 py-1.5 text-xs font-medium
                   text-accent-400
                   border border-accent-500/30 rounded-lg
                   hover:bg-accent-500/10 hover:border-accent-500/60
                   transition"
          >
            <svg class="w-3.5 h-3.5" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
              <circle cx="12" cy="12" r="9" />
              <path stroke-linecap="round" stroke-linejoin="round"
                d="M12 3a15.3 15.3 0 014 9 15.3 15.3 0 01-4 9 15.3 15.3 0 01-4-9 15.3 15.3 0 014-9zM3 12h18" />
            </svg>
            Attack Map
          </router-link>
          <button
            v-if="auth.isAdmin"
            @click="openResetModal('all')"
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
            Reset Data
          </button>
          <button
            v-if="auth.isAdmin"
            @click="openResetModal('zeek')"
            class="flex items-center gap-2 px-3 py-1.5 text-xs font-medium
                   text-warning-400
                   border border-warning-500/30 rounded-lg
                   hover:bg-warning-500/10 hover:border-warning-500/60
                   transition"
          >
            <svg class="w-3.5 h-3.5" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
              <path stroke-linecap="round" stroke-linejoin="round"
                d="M19 7l-.867 12.142A2 2 0 0116.138 21H7.862a2 2 0 01-1.995-1.858L5 7m5
                   4v6m4-6v6m1-10V4a1 1 0 00-1-1h-4a1 1 0 00-1 1v3M4 7h16"/>
            </svg>
            Reset Zeek
          </button>
        </div>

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
                  <h3 class="text-sm font-semibold text-gray-900 dark:text-slate-100">
                    {{ resetMode === 'zeek' ? 'Reset Zeek Data' : 'Reset All Data' }}
                  </h3>
                  <p class="text-xs text-gray-400 dark:text-slate-500">This cannot be undone</p>
                </div>
              </div>

              <p v-if="resetMode === 'zeek'" class="text-xs text-gray-500 dark:text-slate-400 leading-relaxed">
                This will delete only Zeek indices (<code>mirage-zeek-*</code>).
                Cowrie, Dionaea, Honeyd, enrichment results, AI analysis, and malware data are preserved.
                New Zeek logs will appear automatically as traffic resumes.
              </p>
              <p v-else class="text-xs text-gray-500 dark:text-slate-400 leading-relaxed">
                This will permanently delete all honeypot events, enrichment results, and AI analysis.
                Index templates and service configuration are preserved - new data will appear automatically
                once attacks resume.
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
                  class="px-4 py-2 text-xs font-medium rounded-lg text-white
                         disabled:opacity-50 disabled:cursor-not-allowed transition"
                  :class="resetMode === 'zeek'
                    ? 'bg-warning-500 hover:bg-warning-600'
                    : 'bg-danger-500 hover:bg-danger-600'"
                >
                  {{ resetting
                    ? 'Deleting...'
                    : (resetMode === 'zeek' ? 'Delete Zeek Data' : 'Delete Everything') }}
                </button>
              </div>

            </div>
          </div>
        </Teleport>
      </div>

      <div
        v-if="error"
        class="bg-danger-500/10 border border-danger-500/30 text-danger-400
               text-sm rounded-lg px-4 py-3"
      >
        {{ error }}
      </div>

      <!-- Daily Digest Banner -->
      <div
        v-if="digest"
        class="flex items-center gap-3 px-4 py-3
               bg-white dark:bg-surface-800
               border border-gray-200 dark:border-slate-700"
      >
        <div class="flex items-center gap-2 shrink-0">
          <span class="text-xs font-semibold text-gray-400 dark:text-slate-500 uppercase tracking-wider">
            Daily Digest
          </span>
          <span class="text-xs text-gray-400 dark:text-slate-500">{{ digest.report_date }}</span>
          <span
            class="text-xs font-semibold px-1.5 py-0.5 rounded uppercase tracking-wide"
            :class="{
              'bg-danger-500/15  text-danger-400':  digest.risk_level === 'critical',
              'bg-orange-500/15  text-orange-400':  digest.risk_level === 'high',
              'bg-warning-500/15 text-warning-400': digest.risk_level === 'medium',
              'bg-success-500/15 text-success-400': digest.risk_level === 'low',
            }"
          >{{ digest.risk_level }}</span>
        </div>
        <span class="text-sm text-gray-700 dark:text-slate-300 truncate flex-1">
          {{ digest.headline }}
        </span>
        <router-link
          to="/reports"
          class="shrink-0 text-xs text-accent-400 hover:underline"
        >Full report →</router-link>
      </div>

      <div class="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-4">
        <div
          v-for="card in kpiCards"
          :key="card.label"
          class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 p-5"
        >
          <p class="text-xs font-medium text-gray-400 dark:text-slate-500 uppercase tracking-wider mb-2">
            {{ card.label }}
          </p>
          <p
            v-if="!loading.stats"
            class="text-3xl font-bold"
            :class="card.color"
          >
            {{ card.value }}
          </p>
          <div v-else class="h-9 w-20 bg-gray-200 dark:bg-slate-700 rounded animate-pulse mt-1" />
          <p v-if="card.sub && !loading.stats" class="text-[10px] text-gray-400 dark:text-slate-500 mt-1">{{ card.sub }}</p>
        </div>
      </div>

      

      <div class="grid grid-cols-1 md:grid-cols-3 gap-4">

        <div class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 p-5">
          <h2 class="text-xs font-semibold text-gray-400 dark:text-slate-400 uppercase tracking-wider mb-4">
            Attack Sources
          </h2>
          <div v-if="loading.stats" class="flex justify-center items-center h-44">
            <div class="w-36 h-36 rounded-full bg-gray-200 dark:bg-slate-700 animate-pulse" />
          </div>
          <div v-else-if="!donutSegments.length" class="text-xs text-gray-400 dark:text-slate-500 text-center mt-10">
            No events yet
          </div>
          <div v-else class="flex flex-col items-center gap-4">
            <div class="relative w-40 h-40 flex-shrink-0">
              <svg width="160" height="160" viewBox="0 0 160 160" class="-rotate-90">
                <circle cx="80" cy="80" r="58" fill="none"
                  :stroke="isDark ? '#1e293b' : '#f1f5f9'"
                  stroke-width="18"/>
                <circle v-for="seg in donutSegments" :key="seg.label"
                  cx="80" cy="80" r="58" fill="none"
                  :stroke="seg.color" stroke-width="18" stroke-linecap="butt"
                  :stroke-dasharray="`${seg.len} ${364.42 - seg.len}`"
                  :stroke-dashoffset="-seg.offset"
                  class="transition-all duration-700"/>
              </svg>
            </div>
            <div class="w-full space-y-2.5">
              <div v-for="seg in donutSegments" :key="seg.label" class="space-y-1">
                <div class="flex items-center gap-2">
                  <span class="w-2.5 h-2.5 rounded-sm flex-shrink-0" :style="{ background: seg.color }"/>
                  <span class="text-xs text-gray-600 dark:text-slate-300 flex-1">{{ seg.label }}</span>
                  <span class="text-xs font-mono text-gray-400 dark:text-slate-500">
                    {{ seg.value.toLocaleString() }}
                  </span>
                  <span class="text-xs font-bold w-8 text-right tabular-nums" :style="{ color: seg.color }">
                    {{ seg.pct }}%
                  </span>
                </div>
                <div class="h-0.5 rounded-full bg-gray-100 dark:bg-slate-700 overflow-hidden">
                  <div class="h-0.5 rounded-full transition-all duration-700"
                       :style="{ width: seg.pct + '%', background: seg.color }"/>
                </div>
              </div>
            </div>
          </div>
        </div>

        <div class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 p-5">
          <h2 class="text-xs font-semibold text-gray-400 dark:text-slate-400 uppercase tracking-wider mb-4">
            Top Attacker Countries
          </h2>
          <div v-if="loading.threats" class="flex justify-center items-center h-32">
            <div class="w-28 h-28 rounded-full bg-gray-200 dark:bg-slate-700 animate-pulse" />
          </div>
          <div v-else-if="!countriesRadar" class="text-xs text-gray-400 dark:text-slate-500 mt-6 text-center">
            No data yet
          </div>
          <div v-else class="flex justify-center">
            <svg viewBox="0 0 240 240" class="w-full max-w-[300px]">
              <polygon v-for="(grid, gi) in countriesRadar.grids" :key="gi"
                :points="grid" fill="none"
                :stroke="isDark ? '#334155' : '#e8edf5'"
                stroke-width="0.7"/>
              <line v-for="tip in countriesRadar.axisTips" :key="`c-ax-${tip.x}-${tip.y}`"
                x1="120" y1="120" :x2="tip.x" :y2="tip.y"
                :stroke="isDark ? '#334155' : '#e8edf5'"
                stroke-width="0.7"/>
              <polygon :points="countriesRadar.dataPolygon"
                fill="rgba(34,197,94,0.15)" stroke="#22c55e"
                stroke-width="1.5" stroke-linejoin="round"/>
              <circle v-for="pt in countriesRadar.dataPoints" :key="`c-pt-${pt.x}-${pt.y}`"
                :cx="pt.x" :cy="pt.y" r="2.5" fill="#22c55e"/>
              <text v-for="lbl in countriesRadar.labels" :key="`c-lbl-${lbl.text}`"
                :x="lbl.x" :y="lbl.y" :text-anchor="lbl.anchor"
                dominant-baseline="middle" font-size="8" font-family="monospace"
                :fill="isDark ? '#94a3b8' : '#64748b'">{{ lbl.text }}</text>
            </svg>
          </div>
        </div>

        <div class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 p-5">
          <h2 class="text-xs font-semibold text-gray-400 dark:text-slate-400 uppercase tracking-wider mb-4">
            Threat Risk Levels
          </h2>
          <div v-if="loading.stats" class="flex justify-center items-center h-32">
            <div class="w-28 h-28 rounded-full bg-gray-200 dark:bg-slate-700 animate-pulse" />
          </div>
          <div v-else-if="!stats?.enriched_ips" class="text-xs text-gray-400 dark:text-slate-500 mt-6 text-center">
            No data yet
          </div>
          <div v-else class="flex flex-col items-center gap-3">
            <svg viewBox="0 0 120 110" class="w-56">
              <g transform="rotate(150 60 60)">
                <circle cx="60" cy="60" r="46" fill="none"
                  :stroke="isDark ? '#1e293b' : '#e2e8f0'"
                  stroke-width="12" stroke-linecap="butt"
                  stroke-dasharray="192.69 96.34"/>
                <circle v-for="seg in riskGaugeSegs" :key="seg.label"
                  cx="60" cy="60" r="46" fill="none"
                  :stroke="seg.color" stroke-width="12" stroke-linecap="butt"
                  :stroke-dasharray="`${seg.dash} ${289.03 - seg.dash}`"
                  :stroke-dashoffset="-seg.offset"/>
              </g>
              <text x="60" y="53" text-anchor="middle" font-size="17" font-weight="bold"
                :fill="isDark ? '#f1f5f9' : '#1e293b'">{{ stats?.enriched_ips ?? 0 }}</text>
              <text x="60" y="66" text-anchor="middle" font-size="6.5" letter-spacing="1.5"
                :fill="isDark ? '#64748b' : '#94a3b8'">THREATS</text>
            </svg>
            <div class="grid grid-cols-2 gap-x-5 gap-y-1.5 w-full">
              <div v-for="l in riskLevels" :key="l.label" class="flex items-center gap-1.5">
                <span class="w-2 h-2 rounded-sm flex-shrink-0" :style="{ background: riskColors[l.label] }"/>
                <span class="text-xs" :class="l.textColor">{{ l.label }}</span>
                <span class="text-xs font-semibold text-gray-700 dark:text-slate-300 ml-auto">{{ l.count }}</span>
              </div>
            </div>
          </div>
        </div>

      </div>
      <div class="grid grid-cols-2 xl:grid-cols-4 gap-4">

        <div class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 p-4">
          <div class="flex items-center gap-2 mb-3">
            <span class="text-[10px] font-bold px-2 py-0.5 rounded-full bg-accent-500/15 text-accent-400 uppercase tracking-wider">Cowrie</span>
            <span class="text-[10px] text-gray-400 dark:text-slate-500">SSH / Telnet</span>
          </div>
          <div v-if="loading.honeypots" class="space-y-2">
            <div v-for="i in 4" :key="i" class="h-4 bg-gray-200 dark:bg-slate-700 rounded animate-pulse" />
          </div>
          <div v-else class="grid grid-cols-2 gap-2">
            <div class="bg-gray-50 dark:bg-surface-900 rounded-lg px-3 py-2 text-center">
              <p class="text-lg font-bold text-danger-400">{{ (honeypotStats?.cowrie?.login_failed ?? 0).toLocaleString() }}</p>
              <p class="text-[10px] text-gray-400 dark:text-slate-500 mt-0.5">Failed</p>
            </div>
            <div class="bg-gray-50 dark:bg-surface-900 rounded-lg px-3 py-2 text-center">
              <p class="text-lg font-bold text-success-400">{{ (honeypotStats?.cowrie?.login_success ?? 0).toLocaleString() }}</p>
              <p class="text-[10px] text-gray-400 dark:text-slate-500 mt-0.5">Success</p>
            </div>
            <div class="bg-gray-50 dark:bg-surface-900 rounded-lg px-3 py-2 text-center">
              <p class="text-lg font-bold text-accent-400">{{ (honeypotStats?.cowrie?.commands ?? 0).toLocaleString() }}</p>
              <p class="text-[10px] text-gray-400 dark:text-slate-500 mt-0.5">Commands</p>
            </div>
            <div class="bg-gray-50 dark:bg-surface-900 rounded-lg px-3 py-2 text-center">
              <p class="text-lg font-bold text-gray-700 dark:text-slate-300">{{ (honeypotStats?.cowrie?.sessions ?? 0).toLocaleString() }}</p>
              <p class="text-[10px] text-gray-400 dark:text-slate-500 mt-0.5">Sessions</p>
            </div>
          </div>
        </div>

        <div class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 p-4">
          <div class="flex items-center gap-2 mb-3">
            <span class="text-[10px] font-bold px-2 py-0.5 rounded-full bg-warning-500/15 text-warning-400 uppercase tracking-wider">Dionaea</span>
            <span class="text-[10px] text-gray-400 dark:text-slate-500">Malware Capture</span>
          </div>
          <div v-if="loading.honeypots" class="space-y-2">
            <div v-for="i in 4" :key="i" class="h-4 bg-gray-200 dark:bg-slate-700 rounded animate-pulse" />
          </div>
          <div v-else-if="!honeypotStats?.dionaea?.top_protocols?.length" class="text-[10px] text-gray-400 dark:text-slate-500 text-center mt-4">No data yet</div>
          <div v-else class="space-y-2">
            <div v-for="p in honeypotStats.dionaea.top_protocols.slice(0, 5)" :key="p.label" class="flex items-center gap-2">
              <span class="text-[10px] font-mono text-gray-500 dark:text-slate-400 w-16 truncate flex-shrink-0">{{ p.label }}</span>
              <div class="flex-1 bg-gray-200 dark:bg-slate-700 rounded-full h-1">
                <div class="bg-warning-400 h-1 rounded-full" :style="{ width: p.pct + '%' }" />
              </div>
              <span class="text-[10px] text-gray-400 dark:text-slate-500 w-8 text-right flex-shrink-0">{{ p.count }}</span>
            </div>
          </div>
        </div>

        <div class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 p-4">
          <div class="flex items-center gap-2 mb-3">
            <span class="text-[10px] font-bold px-2 py-0.5 rounded-full bg-danger-500/15 text-danger-400 uppercase tracking-wider">Honeyd</span>
            <span class="text-[10px] text-gray-400 dark:text-slate-500">Virtual Network</span>
          </div>
          <div v-if="loading.honeypots" class="space-y-2">
            <div v-for="i in 4" :key="i" class="h-4 bg-gray-200 dark:bg-slate-700 rounded animate-pulse" />
          </div>
          <div v-else-if="!honeypotStats?.honeyd?.top_hosts?.length && !honeypotStats?.honeyd?.top_ports?.length"
               class="text-[10px] text-gray-400 dark:text-slate-500 text-center mt-4">No data yet</div>
          <div v-else class="space-y-3">
            <div v-if="honeypotStats.honeyd.top_hosts?.length" class="space-y-1.5">
              <p class="text-[9px] uppercase tracking-widest text-gray-400 dark:text-slate-600">Virtual Hosts</p>
              <div v-for="h in honeypotStats.honeyd.top_hosts.slice(0, 5)" :key="h.ip" class="flex items-center gap-2">
                <span class="text-[10px] font-mono text-gray-500 dark:text-slate-400 w-16 truncate flex-shrink-0">{{ h.label }}</span>
                <div class="flex-1 bg-gray-200 dark:bg-slate-700 rounded-full h-1">
                  <div class="bg-danger-400 h-1 rounded-full" :style="{ width: h.pct + '%' }" />
                </div>
                <span class="text-[10px] text-gray-400 dark:text-slate-500 w-8 text-right flex-shrink-0">{{ h.count }}</span>
              </div>
            </div>
            <div v-if="honeypotStats.honeyd.top_ports?.length" class="space-y-1.5">
              <p class="text-[9px] uppercase tracking-widest text-gray-400 dark:text-slate-600">Top Ports</p>
              <div v-for="p in honeypotStats.honeyd.top_ports.slice(0, 3)" :key="p.label" class="flex items-center gap-2">
                <span class="text-[10px] font-mono text-gray-500 dark:text-slate-400 w-16 flex-shrink-0">
                  {{ p.label }}<span class="text-gray-300 dark:text-slate-600 ml-1">{{ PORT_LABELS[p.label] ?? '' }}</span>
                </span>
                <div class="flex-1 bg-gray-200 dark:bg-slate-700 rounded-full h-1">
                  <div class="bg-danger-400/60 h-1 rounded-full" :style="{ width: p.pct + '%' }" />
                </div>
                <span class="text-[10px] text-gray-400 dark:text-slate-500 w-8 text-right flex-shrink-0">{{ p.count }}</span>
              </div>
            </div>
          </div>
        </div>

        <div class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 p-4">
          <div class="flex items-center gap-2 mb-3">
            <span class="text-[10px] font-bold px-2 py-0.5 rounded-full bg-success-500/15 text-success-400 uppercase tracking-wider">Zeek</span>
            <span class="text-[10px] text-gray-400 dark:text-slate-500">Network Monitor</span>
          </div>
          <div v-if="loading.honeypots" class="space-y-2">
            <div v-for="i in 4" :key="i" class="h-4 bg-gray-200 dark:bg-slate-700 rounded animate-pulse" />
          </div>
          <div v-else-if="!honeypotStats?.zeek?.top_log_types?.length" class="text-[10px] text-gray-400 dark:text-slate-500 text-center mt-4">No data yet</div>
          <div v-else class="space-y-2">
            <div v-for="t in honeypotStats.zeek.top_log_types" :key="t.label" class="flex items-center gap-2">
              <span class="text-[10px] font-mono text-gray-500 dark:text-slate-400 w-16 truncate flex-shrink-0">{{ t.label }}</span>
              <div class="flex-1 bg-gray-200 dark:bg-slate-700 rounded-full h-1">
                <div class="bg-success-400 h-1 rounded-full" :style="{ width: t.pct + '%' }" />
              </div>
              <span class="text-[10px] text-gray-400 dark:text-slate-500 w-8 text-right flex-shrink-0">{{ t.count }}</span>
            </div>
          </div>
        </div>

      </div>
      <div class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 overflow-hidden">
        <div class="px-5 py-4 border-b border-gray-200 dark:border-slate-700 flex items-center justify-between">
          <h2 class="text-sm font-semibold text-gray-800 dark:text-slate-200">Recent Captured Malware</h2>
          <router-link to="/malware" class="text-xs text-accent-500 hover:underline">View all →</router-link>
        </div>
        <div v-if="loading.malware" class="p-4 space-y-2">
          <div v-for="i in 4" :key="i" class="h-8 bg-gray-200 dark:bg-slate-700 rounded animate-pulse" />
        </div>
        <div v-else-if="!recentMalware.length" class="px-5 py-8 text-center text-xs text-gray-400 dark:text-slate-500">
          No malware captured yet - Dionaea populates this.
        </div>
        <table v-else class="w-full text-xs">
          <thead>
            <tr class="border-b border-gray-100 dark:border-slate-700">
              <th class="px-4 py-2.5 text-left font-medium text-gray-400 dark:text-slate-500 uppercase tracking-wider">Family</th>
              <th class="px-4 py-2.5 text-left font-medium text-gray-400 dark:text-slate-500 uppercase tracking-wider">Type</th>
              <th class="px-4 py-2.5 text-left font-medium text-gray-400 dark:text-slate-500 uppercase tracking-wider">VT Score</th>
              <th class="px-4 py-2.5 text-left font-medium text-gray-400 dark:text-slate-500 uppercase tracking-wider">Source IP</th>
              <th class="px-4 py-2.5 text-left font-medium text-gray-400 dark:text-slate-500 uppercase tracking-wider">Captured</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-gray-50 dark:divide-slate-800">
            <tr v-for="m in recentMalware" :key="m.sha256" class="hover:bg-gray-50 dark:hover:bg-surface-700 transition">
              <td class="px-4 py-2.5 font-medium text-gray-800 dark:text-slate-200">
                <span v-if="m.mb_malware_family" class="text-red-500 dark:text-red-400">{{ m.mb_malware_family }}</span>
                <span v-else class="text-gray-400 dark:text-slate-500">Unknown</span>
              </td>
              <td class="px-4 py-2.5 text-gray-500 dark:text-slate-400">{{ m.mb_file_type || '-' }}</td>
              <td class="px-4 py-2.5">
                <span v-if="m.vt_total_engines" :class="vtDashClass(m)" class="font-medium">
                  {{ m.vt_detection_count }}/{{ m.vt_total_engines }}
                </span>
                <span v-else class="text-gray-400 dark:text-slate-500">-</span>
              </td>
              <td class="px-4 py-2.5 font-mono text-gray-600 dark:text-slate-300">{{ m.src_ip || '-' }}</td>
              <td class="px-4 py-2.5 text-gray-400 dark:text-slate-500">{{ timeAgo(m.captured_at) }}</td>
            </tr>
          </tbody>
        </table>
      </div>

      <div class="grid grid-cols-1 xl:grid-cols-5 gap-6">

        <div class="xl:col-span-3 bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 overflow-hidden">
          <div class="px-5 py-4 border-b border-gray-200 dark:border-slate-700 flex items-center justify-between">
            <h2 class="text-sm font-semibold text-gray-800 dark:text-slate-200">Top Threats</h2>
            <div class="flex items-center gap-3">
              <span class="text-xs text-gray-400 dark:text-slate-500">Sorted by risk score</span>
              <router-link to="/threats" class="text-xs text-accent-400 hover:text-accent-300 transition">View All →</router-link>
            </div>
          </div>

          <div v-if="loading.threats" class="p-4 space-y-3">
            <div v-for="i in 8" :key="i" class="h-10 bg-gray-200 dark:bg-slate-700 rounded animate-pulse" />
          </div>

          <div
            v-else-if="!threats.length"
            class="px-5 py-12 text-center text-gray-400 dark:text-slate-500 text-sm"
          >
            No enriched threats yet.
          </div>

          <div v-else class="overflow-auto max-h-[640px] scrollbar-subtle">
            <table class="w-full text-sm">
              <thead class="sticky top-0 bg-white dark:bg-surface-800 z-10">
                <tr class="text-left border-b border-gray-200 dark:border-slate-700">
                  <th class="px-4 py-3 text-xs font-medium text-gray-400 dark:text-slate-500 uppercase tracking-wider w-32">IP</th>
                  <th class="px-4 py-3 text-xs font-medium text-gray-400 dark:text-slate-500 uppercase tracking-wider w-20 text-center">Score</th>
                  <th class="px-4 py-3 text-xs font-medium text-gray-400 dark:text-slate-500 uppercase tracking-wider w-12">CC</th>
                  <th class="px-4 py-3 text-xs font-medium text-gray-400 dark:text-slate-500 uppercase tracking-wider">Org</th>
                  <th class="px-4 py-3 text-xs font-medium text-gray-400 dark:text-slate-500 uppercase tracking-wider">Tags</th>
                </tr>
              </thead>
              <tbody class="divide-y divide-gray-100 dark:divide-slate-700/50">
                <tr
                  v-for="t in threats"
                  :key="t.ip"
                  class="hover:bg-gray-50 dark:hover:bg-surface-700 transition-colors"
                >
                  <td class="px-4 py-3 font-mono text-xs text-gray-700 dark:text-slate-300">{{ t.ip }}</td>
                  <td class="px-4 py-3 text-center">
                    <span
                      class="inline-block w-11 text-center text-xs font-bold px-1.5 py-0.5 rounded"
                      :class="scoreClass(t.threat_score)"
                    >
                      {{ t.threat_score }}
                    </span>
                  </td>
                  <td class="px-4 py-3 text-xs text-gray-500 dark:text-slate-400 font-medium">
                    {{ t.country ?? '-' }}
                  </td>
                  <td class="px-4 py-3 text-xs text-gray-500 dark:text-slate-400 truncate max-w-[140px]">
                    {{ t.org ?? '-' }}
                  </td>
                  <td class="px-4 py-3">
                    <div class="flex flex-wrap gap-1">
                      <span
                        v-for="tag in t.threat_tags.slice(0, 3)"
                        :key="tag"
                        class="text-[10px] px-1.5 py-0.5 rounded
                               bg-gray-100 dark:bg-surface-600
                               text-gray-600 dark:text-slate-400
                               border border-gray-300 dark:border-slate-600"
                      >
                        {{ tag }}
                      </span>
                      <span
                        v-if="t.threat_tags.length > 3"
                        class="text-[10px] px-1.5 py-0.5 rounded
                               bg-gray-100 dark:bg-surface-600
                               text-gray-400 dark:text-slate-500"
                      >
                        +{{ t.threat_tags.length - 3 }}
                      </span>
                    </div>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>

        <div class="xl:col-span-2 bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 overflow-hidden flex flex-col">
          <div class="px-5 py-4 border-b border-gray-200 dark:border-slate-700 flex items-center justify-between flex-shrink-0">
            <h2 class="text-sm font-semibold text-gray-800 dark:text-slate-200">Live Events</h2>
            <div class="flex items-center gap-2">
            </div>
          </div>

          <div v-if="loading.events" class="p-4 space-y-2.5">
            <div v-for="i in 12" :key="i" class="h-8 bg-gray-200 dark:bg-slate-700 rounded animate-pulse" />
          </div>

          <div
            v-else-if="!events.length"
            class="flex-1 flex items-center justify-center text-gray-400 dark:text-slate-500 text-sm"
          >
            No events yet.
          </div>

          <div v-else class="overflow-y-auto max-h-[640px] divide-y divide-gray-100 dark:divide-slate-700/40 scrollbar-subtle">
            <div
              v-for="(ev, idx) in events"
              :key="idx"
              class="px-4 py-2.5 hover:bg-gray-50 dark:hover:bg-surface-700 transition-colors"
            >
              <div class="flex items-center gap-2 mb-0.5">
                <span
                  class="text-[10px] font-bold uppercase px-1.5 py-0.5 rounded"
                  :class="sourceClass(ev.source_type)"
                >
                  {{ ev.source_type }}
                </span>
                <span class="font-mono text-xs text-gray-700 dark:text-slate-300">{{ ev.src_ip ?? '-' }}</span>
                <span v-if="ev.dst_port" class="text-xs text-gray-300 dark:text-slate-600">:{{ ev.dst_port }}</span>
              </div>
              <div class="flex items-center justify-between">
                <span class="text-xs text-gray-500 dark:text-slate-500 truncate">
                  {{ eventDescription(ev) }}
                </span>
                <span class="text-[10px] text-gray-300 dark:text-slate-600 ml-2 flex-shrink-0">
                  {{ timeAgo(ev['@timestamp']) }}
                </span>
              </div>
            </div>
          </div>
        </div>

      </div>

      <div class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 p-5">
        <div class="flex items-center justify-between mb-4">
          <h2 class="text-sm font-semibold text-gray-800 dark:text-slate-200">Attacker Origins</h2>
          <router-link to="/threats" class="text-xs text-accent-500 hover:underline">View threats →</router-link>
        </div>

        <div v-if="loading.geo" class="space-y-2">
          <div v-for="i in 6" :key="i" class="h-6 bg-gray-100 dark:bg-slate-700 rounded animate-pulse" />
        </div>

        <div v-else-if="!geoStats.length"
             class="text-xs text-gray-400 dark:text-slate-500 text-center py-6">
          No enriched IPs yet - run attack.sh to generate demo data.
        </div>

        <div v-else class="space-y-2">
          <div v-for="row in geoStats" :key="row.country" class="flex items-center gap-3">
            <span class="text-base w-6 text-center flex-shrink-0">{{ countryFlag(row.country) }}</span>
            <span class="font-mono text-xs text-gray-500 dark:text-slate-400 w-8 flex-shrink-0 uppercase">
              {{ row.country }}
            </span>
            <div class="flex-1 bg-gray-100 dark:bg-slate-700 rounded-full h-1 overflow-hidden">
              <div
                class="h-1 rounded-full bg-accent-500 transition-all duration-500"
                :style="{ width: (row.count / geoStats[0].count * 100) + '%' }"
              />
            </div>
            <span class="text-xs text-gray-500 dark:text-slate-400 w-6 text-right flex-shrink-0">
              {{ row.count }}
            </span>
          </div>
        </div>
      </div>

      <div class="mt-6 bg-white dark:bg-slate-800 border border-gray-200 dark:border-slate-700 p-5">
        <h2 class="text-sm font-semibold text-gray-700 dark:text-slate-300 uppercase tracking-wider mb-4">
          Alert Channels
        </h2>

        <div v-if="alertConfig" class="flex flex-wrap gap-6 items-center">
          <div class="flex items-center gap-2">
            <span
              class="w-2.5 h-2.5 rounded-full flex-shrink-0"
              :class="alertConfig.discord_configured
                ? (alertConfig.discord_enabled ? 'bg-success-400' : 'bg-amber-400')
                : 'bg-gray-300 dark:bg-slate-600'"
            ></span>
            <span class="text-sm text-gray-700 dark:text-slate-300">Discord</span>
            <span class="text-xs text-gray-400 dark:text-slate-500">
              {{ !alertConfig.discord_configured ? 'not configured'
                 : (alertConfig.discord_enabled ? 'on' : 'off') }}
            </span>
            <button
              v-if="auth.isAdmin && alertConfig.discord_configured"
              @click="toggleChannel('discord')"
              :disabled="togglingChannel"
              role="switch"
              :aria-checked="alertConfig.discord_enabled"
              :title="alertConfig.discord_enabled ? 'Turn Discord alerts off' : 'Turn Discord alerts on'"
              class="relative inline-flex h-5 w-9 flex-shrink-0 rounded-full transition-colors
                     disabled:opacity-50 disabled:cursor-not-allowed"
              :class="alertConfig.discord_enabled ? 'bg-success-500' : 'bg-gray-300 dark:bg-slate-600'"
            >
              <span
                class="inline-block h-4 w-4 transform rounded-full bg-white shadow transition-transform translate-y-0.5"
                :class="alertConfig.discord_enabled ? 'translate-x-4' : 'translate-x-0.5'"
              ></span>
            </button>
          </div>

          <div class="flex items-center gap-2">
            <span
              class="w-2.5 h-2.5 rounded-full flex-shrink-0"
              :class="alertConfig.email_configured
                ? (alertConfig.email_enabled ? 'bg-success-400' : 'bg-amber-400')
                : 'bg-gray-300 dark:bg-slate-600'"
            ></span>
            <span class="text-sm text-gray-700 dark:text-slate-300">Email</span>
            <span class="text-xs text-gray-400 dark:text-slate-500">
              {{ !alertConfig.email_configured ? 'not configured'
                 : (alertConfig.email_enabled ? alertConfig.email_address : 'off · ' + alertConfig.email_address) }}
            </span>
            <button
              v-if="auth.isAdmin && alertConfig.email_configured"
              @click="toggleChannel('email')"
              :disabled="togglingChannel"
              role="switch"
              :aria-checked="alertConfig.email_enabled"
              :title="alertConfig.email_enabled ? 'Turn email alerts off' : 'Turn email alerts on'"
              class="relative inline-flex h-5 w-9 flex-shrink-0 rounded-full transition-colors
                     disabled:opacity-50 disabled:cursor-not-allowed"
              :class="alertConfig.email_enabled ? 'bg-success-500' : 'bg-gray-300 dark:bg-slate-600'"
            >
              <span
                class="inline-block h-4 w-4 transform rounded-full bg-white shadow transition-transform translate-y-0.5"
                :class="alertConfig.email_enabled ? 'translate-x-4' : 'translate-x-0.5'"
              ></span>
            </button>
          </div>

          <div class="ml-auto flex items-center gap-3 flex-wrap">
            <span
              v-if="toggleError"
              class="text-xs text-danger-400"
            >{{ toggleError }}</span>

            <span
              v-if="testResult"
              class="text-xs"
              :class="testResult.success ? 'text-success-400' : 'text-danger-400'"
            >
              {{ testResult.success ? '✓ ' + testResult.channel + ' sent' : '✗ ' + testResult.detail }}
            </span>

            <button
              v-if="alertConfig.discord_configured"
              @click="sendTestDiscord"
              :disabled="alertTesting"
              class="px-3 py-1.5 text-xs font-medium rounded-lg border transition-colors
                     border-gray-300 dark:border-slate-600
                     text-gray-600 dark:text-slate-300
                     hover:border-accent-500 hover:text-accent-400
                     disabled:opacity-50 disabled:cursor-not-allowed"
            >
              {{ alertTesting === 'discord' ? 'Sending...' : 'Test Discord' }}
            </button>

            <button
              v-if="alertConfig.email_configured"
              @click="sendTestEmail"
              :disabled="alertTesting"
              class="px-3 py-1.5 text-xs font-medium rounded-lg border transition-colors
                     border-gray-300 dark:border-slate-600
                     text-gray-600 dark:text-slate-300
                     hover:border-accent-500 hover:text-accent-400
                     disabled:opacity-50 disabled:cursor-not-allowed"
            >
              {{ alertTesting === 'email' ? 'Sending...' : 'Test Email' }}
            </button>
          </div>
        </div>

        <p v-else class="text-xs text-gray-400 dark:text-slate-500">Loading alert config...</p>
      </div>

    </div>
  </AppLayout>
</template>

<script setup>
import { ref, computed, onMounted, onUnmounted } from 'vue'
import AppLayout from '../components/AppLayout.vue'
import api from '../api/client.js'
import { useTheme } from '../composables/useTheme.js'
import { useAuthStore } from '../stores/auth.js'

const auth = useAuthStore()

const { isDark } = useTheme()

const stats         = ref(null)
const threats       = ref([])
const events        = ref([])
const recentMalware = ref([])
const honeypotStats = ref(null)
const error         = ref(null)
const geoStats      = ref([])
const digest        = ref(null)
const loading       = ref({ stats: false, threats: false, events: false, malware: false, honeypots: false, geo: false })

const PORT_LABELS = {
  21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 80: 'HTTP',
  135: 'RPC', 139: 'NBT', 161: 'SNMP', 443: 'HTTPS', 445: 'SMB',
  1433: 'MSSQL', 3306: 'MySQL', 3389: 'RDP', 5060: 'SIP', 8080: 'HTTP',
}
const alertConfig     = ref(null)
const alertTesting    = ref(null)
const testResult      = ref(null)
const togglingChannel = ref(null)
const toggleError     = ref('')

const showResetModal = ref(false)
const resetPassword  = ref('')
const resetError     = ref('')
const resetting      = ref(false)
const resetMode      = ref('all')

let eventsTimer = null
let ws = null
const wsConnected = ref(false)

const kpiCards = computed(() => [
  {
    label: 'Total Events',
    value: stats.value?.total_events.toLocaleString() ?? '-',
    color: 'text-gray-900 dark:text-slate-100',
  },
  {
    label: 'Unique Attackers',
    value: stats.value?.unique_attacker_ips.toLocaleString() ?? '-',
    color: 'text-accent-400',
  },
  {
    label: 'High Threat IPs',
    value: stats.value?.high_threat_ips.toLocaleString() ?? '-',
    sub:   'High + Critical',
    color: 'text-danger-400',
  },
  {
    label: 'Enriched IPs',
    value: stats.value?.enriched_ips.toLocaleString() ?? '-',
    color: 'text-success-400',
  },
  {
    label: 'Captured Malware',
    value: stats.value?.captured_malware?.toLocaleString() ?? '-',
    color: 'text-warning-400',
  },
])

const sourceCards = computed(() => {
  const src = stats.value?.events_by_source
  return [
    { label: 'Cowrie',  value: src?.cowrie  ?? 0, badge: 'bg-accent-500/15 text-accent-400'   },
    { label: 'Zeek',    value: src?.zeek    ?? 0, badge: 'bg-success-500/15 text-success-400'  },
    { label: 'Dionaea', value: src?.dionaea ?? 0, badge: 'bg-warning-500/15 text-warning-400'  },
    { label: 'Honeyd',  value: src?.honeyd  ?? 0, badge: 'bg-danger-500/15 text-danger-400'    },
  ]
})

const donutSegments = computed(() => {
  const src = stats.value?.events_by_source
  if (!src) return []
  const entries = [
    { label: 'Cowrie',  value: src.cowrie  ?? 0, color: '#22d3ee' },
    { label: 'Zeek',    value: src.zeek    ?? 0, color: '#86efac' },
    { label: 'Dionaea', value: src.dionaea ?? 0, color: '#fb923c' },
    { label: 'Honeyd',  value: src.honeyd  ?? 0, color: '#f87171' },
  ].filter(e => e.value > 0)
  const total = entries.reduce((s, e) => s + e.value, 0)
  if (!total) return []
  const C = 2 * Math.PI * 58
  let offset = 0
  return entries.map(e => {
    const len = (e.value / total) * C
    const seg = { ...e, len, offset, pct: Math.round((e.value / total) * 100) }
    offset += len
    return seg
  })
})

const totalSourceEvents = computed(() =>
  donutSegments.value.reduce((s, e) => s + e.value, 0)
)

const topCountries = computed(() => {
  if (!threats.value.length) return []
  const counts = {}
  for (const t of threats.value) {
    const c = t.country || ''
    counts[c] = (counts[c] || 0) + 1
  }
  const sorted = Object.entries(counts)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 5)
  const max = sorted[0]?.[1] ?? 1
  return sorted.map(([code, count]) => ({
    code,
    count,
    pct: Math.round((count / max) * 100),
  }))
})

const riskLevels = computed(() => {
  if (!stats.value) return []
  const critical = stats.value.critical_threat_ips ?? 0
  const high     = Math.max(0, (stats.value.high_threat_ips ?? 0) - critical)
  const medium   = stats.value.medium_threat_ips ?? 0
  const low      = Math.max(0, (stats.value.enriched_ips ?? 0) - (stats.value.high_threat_ips ?? 0) - medium)
  const max = Math.max(critical, high, medium, low, 1)
  return [
    { label: 'Critical', count: critical, pct: Math.round((critical / max) * 100), barColor: 'bg-danger-500',  textColor: 'text-danger-400'  },
    { label: 'High',     count: high,     pct: Math.round((high     / max) * 100), barColor: 'bg-warning-500', textColor: 'text-warning-400' },
    { label: 'Medium',   count: medium,   pct: Math.round((medium   / max) * 100), barColor: 'bg-accent-500',  textColor: 'text-accent-400'  },
    { label: 'Low',      count: low,      pct: Math.round((low      / max) * 100), barColor: 'bg-gray-400 dark:bg-slate-500', textColor: 'text-gray-400 dark:text-slate-400' },
  ]
})

const riskColors = { Critical: '#ef4444', High: '#f97316', Medium: '#22d3ee', Low: '#94a3b8' }

const riskGaugeSegs = computed(() => {
  const levels = [...riskLevels.value].reverse()
  if (!levels.length) return []
  const total = levels.reduce((s, l) => s + l.count, 0)
  if (!total) return []
  const C = 2 * Math.PI * 46
  const gaugeArc = (240 / 360) * C
  let cumOffset = 0
  return levels.map(l => {
    const dash = +(((l.count / total) * gaugeArc).toFixed(3))
    const seg = { ...l, dash, offset: +cumOffset.toFixed(3), color: riskColors[l.label] }
    cumOffset += dash
    return seg
  })
})

function buildRadar(items) {
  const data = (items || []).slice(0, 6)
  const n = data.length
  if (!n) return null
  const cx = 120, cy = 120, maxR = 60, labelR = 78
  const maxCount = data[0].count || 1
  const angles = Array.from({ length: n }, (_, i) => (i / n) * 2 * Math.PI - Math.PI / 2)
  const grids = [0.25, 0.5, 0.75, 1].map(scale =>
    angles.map(a =>
      `${(cx + maxR * scale * Math.cos(a)).toFixed(1)},${(cy + maxR * scale * Math.sin(a)).toFixed(1)}`
    ).join(' ')
  )
  const axisTips = angles.map(a => ({
    x: +(cx + maxR * Math.cos(a)).toFixed(1),
    y: +(cy + maxR * Math.sin(a)).toFixed(1),
  }))
  const dataPoints = data.map((item, i) => ({
    x: +(cx + (item.count / maxCount) * maxR * Math.cos(angles[i])).toFixed(1),
    y: +(cy + (item.count / maxCount) * maxR * Math.sin(angles[i])).toFixed(1),
  }))
  const labels = data.map((item, i) => {
    const cosA = Math.cos(angles[i])
    return {
      x: +(cx + labelR * cosA).toFixed(1),
      y: +(cy + labelR * Math.sin(angles[i])).toFixed(1),
      text: (item.value || '(empty)').substring(0, 10),
      anchor: cosA > 0.1 ? 'start' : cosA < -0.1 ? 'end' : 'middle',
    }
  })
  return { grids, axisTips, dataPolygon: dataPoints.map(p => `${p.x},${p.y}`).join(' '), dataPoints, labels }
}

const countriesRadar = computed(() => buildRadar(topCountries.value.map(c => ({ value: c.code || '??', count: c.count }))))


async function fetchStats() {
  loading.value.stats = true
  try {
    const { data } = await api.get('/api/stats/overview')
    stats.value = data
  } catch {
    error.value = 'Failed to load stats.'
  } finally {
    loading.value.stats = false
  }
}

async function fetchThreats() {
  loading.value.threats = true
  try {
    const { data } = await api.get('/api/threats/top', { params: { limit: 15 } })
    threats.value = data
  } catch {
    error.value = 'Failed to load threats.'
  } finally {
    loading.value.threats = false
  }
}

async function fetchEvents() {
  loading.value.events = true
  try {
    const { data } = await api.get('/api/events/recent', { params: { limit: 50 } })
    events.value = data
  } catch {
  } finally {
    loading.value.events = false
  }
}


async function fetchHoneypotStats() {
  loading.value.honeypots = true
  try {
    const { data } = await api.get('/api/stats/honeypots')
    honeypotStats.value = data
  } catch {
  } finally {
    loading.value.honeypots = false
  }
}

async function fetchRecentMalware() {
  loading.value.malware = true
  try {
    const { data } = await api.get('/api/malware/', { params: { page: 1, page_size: 6 } })
    recentMalware.value = data.items ?? []
  } catch {
    recentMalware.value = []
  } finally {
    loading.value.malware = false
  }
}

async function fetchDigest() {
  try {
    const { data } = await api.get('/api/reports/latest')
    digest.value = data
  } catch {
    digest.value = null
  }
}

async function refreshAll() {
  error.value = null
  await Promise.all([fetchStats(), fetchThreats(), fetchEvents(), fetchRecentMalware(), fetchHoneypotStats(), fetchGeoStats(), fetchDigest()])
}

async function fetchGeoStats() {
  loading.value.geo = true
  try {
    const { data } = await api.get('/api/stats/geo', { params: { limit: 12 } })
    geoStats.value = data
  } catch {
    geoStats.value = []
  } finally {
    loading.value.geo = false
  }
}

async function silentRefresh() {
  try {
    const [s, t, e, m, h, g] = await Promise.all([
      api.get('/api/stats/overview'),
      api.get('/api/threats/top', { params: { limit: 50 } }),
      api.get('/api/events/recent', { params: { limit: 50 } }),
      api.get('/api/malware/', { params: { page: 1, page_size: 6 } }),
      api.get('/api/stats/honeypots'),
      api.get('/api/stats/geo', { params: { limit: 12 } }),
    ])
    stats.value         = s.data
    threats.value       = t.data
    events.value        = e.data
    recentMalware.value = m.data.items ?? []
    honeypotStats.value = h.data
    geoStats.value      = g.data
  } catch {
  }
}

async function fetchAlertConfig() {
  try {
    const { data } = await api.get('/api/alerts/config')
    alertConfig.value = data
  } catch {
  }
}

async function _sendTest(channel) {
  alertTesting.value = channel
  testResult.value = null
  try {
    const { data } = await api.post(`/api/alerts/test/${channel}`)
    testResult.value = data
  } catch (e) {
    testResult.value = {
      channel,
      success: false,
      detail: e?.response?.data?.detail ?? 'Request failed',
    }
  } finally {
    alertTesting.value = null
  }
}

const sendTestDiscord = () => _sendTest('discord')
const sendTestEmail   = () => _sendTest('email')

async function toggleChannel(channel) {
  if (!alertConfig.value || togglingChannel.value) return
  togglingChannel.value = channel
  toggleError.value = ''
  const key = `${channel}_enabled`
  const desired = !alertConfig.value[key]
  try {
    const { data } = await api.put('/api/alerts/config', {
      discord_enabled: channel === 'discord' ? desired : alertConfig.value.discord_enabled,
      email_enabled:   channel === 'email'   ? desired : alertConfig.value.email_enabled,
    })
    alertConfig.value = data
  } catch (e) {
    toggleError.value = e?.response?.data?.detail ?? 'Could not update notifications'
  } finally {
    togglingChannel.value = null
  }
}

function openResetModal(mode) {
  resetMode.value      = mode === 'zeek' ? 'zeek' : 'all'
  resetPassword.value  = ''
  resetError.value     = ''
  showResetModal.value = true
}

function closeResetModal() {
  showResetModal.value = false
  resetPassword.value  = ''
  resetError.value     = ''
}

async function confirmReset() {
  if (!resetPassword.value) return
  resetting.value  = true
  resetError.value = ''
  const url = resetMode.value === 'zeek' ? '/api/admin/reset/zeek' : '/api/admin/reset'
  try {
    await api.post(url, { password: resetPassword.value })
    closeResetModal()
    if (resetMode.value === 'all') {
      stats.value   = null
      threats.value = []
      events.value  = []
    }
    await refreshAll()
  } catch (e) {
    resetError.value = e?.response?.data?.detail ?? 'Reset failed'
  } finally {
    resetting.value = false
  }
}

function vtDashClass(m) {
  if (!m.vt_total_engines) return 'text-gray-400 dark:text-slate-500'
  const r = m.vt_detection_count / m.vt_total_engines
  if (r >= 0.3) return 'text-red-500 dark:text-red-400'
  if (r >  0)   return 'text-orange-500 dark:text-orange-400'
  return 'text-gray-400 dark:text-slate-500'
}

function scoreClass(score) {
  if (score >= 80) return 'bg-danger-500/20 text-danger-400 border border-danger-500/30'
  if (score >= 60) return 'bg-warning-500/20 text-warning-400 border border-warning-500/30'
  return 'bg-success-500/20 text-success-400 border border-success-500/30'
}

function sourceClass(src) {
  const map = {
    cowrie:  'bg-accent-500/20 text-accent-400',
    zeek:    'bg-success-500/20 text-success-400',
    dionaea: 'bg-warning-500/20 text-warning-400',
    honeyd:  'bg-danger-500/20 text-danger-400',
  }
  return map[src] ?? 'bg-gray-100 dark:bg-slate-700 text-gray-500 dark:text-slate-400'
}

function eventDescription(ev) {
  if (ev.eventid === 'cowrie.login.success') return `Login OK: ${ev.username}`
  if (ev.eventid === 'cowrie.login.failed')  return `Login fail: ${ev.username}`
  if (ev.eventid === 'cowrie.command.input') return 'Command executed'
  if (ev.eventid === 'cowrie.session.connect') return 'Session started'
  if (ev.source_type === 'dionaea' && ev.shasum) return `Malware captured: ${ev.shasum.slice(0, 12)}...`
  if (ev.source_type === 'dionaea') return `Service probe${ev.protocol ? `: ${ev.protocol}` : ''}`
  if (ev.source_type === 'honeyd') return `Virtual host probe${ev.dst_port ? ` → port ${ev.dst_port}` : ''}${ev.dst_ip ? ` (${ev.dst_ip})` : ''}`
  if (ev.zeek_log_type)  return `Zeek: ${ev.zeek_log_type}${ev.protocol ? ` (${ev.protocol})` : ''}`
  if (ev.protocol)       return `Proto: ${ev.protocol}`
  return ev.eventid ?? 'Event'
}

function countryFlag(code) {
  if (!code || code.length !== 2) return '🌐'
  return String.fromCodePoint(...[...code.toUpperCase()].map(c => 0x1F1E6 + c.charCodeAt(0) - 65))
}

function timeAgo(ts) {
  if (!ts) return ''
  const diff = Math.floor((Date.now() - new Date(ts).getTime()) / 1000)
  if (diff < 0)    return 'just now'
  if (diff < 60)   return `${diff}s`
  if (diff < 3600) return `${Math.floor(diff / 60)}m`
  if (diff < 86400) return `${Math.floor(diff / 3600)}h`
  return `${Math.floor(diff / 86400)}d`
}

function formatDate(ts) {
  if (!ts) return ''
  return new Date(ts).toLocaleDateString('en-GB', {
    year: 'numeric', month: 'short', day: 'numeric',
  })
}

function connectWebSocket() {
  const token = localStorage.getItem('mirage_token')
  if (!token) return

  const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
  ws = new WebSocket(`${proto}//${window.location.host}/ws/events?token=${token}`)

  ws.onopen = () => { wsConnected.value = true }

  ws.onmessage = (e) => {
    try {
      const msg = JSON.parse(e.data)
      if (msg.type === 'events' && msg.data?.length) {
        events.value = [...msg.data, ...events.value].slice(0, 50)
      }
    } catch {}
  }

  ws.onclose = () => {
    wsConnected.value = false
    ws = null
    setTimeout(() => { if (eventsTimer !== null) connectWebSocket() }, 10_000)
  }

  ws.onerror = () => { ws?.close() }
}

onMounted(() => {
  refreshAll()
  fetchAlertConfig()
  eventsTimer = setInterval(silentRefresh, 30_000)
  connectWebSocket()
})

onUnmounted(() => {
  clearInterval(eventsTimer)
  eventsTimer = null
  ws?.close()
})
</script>
