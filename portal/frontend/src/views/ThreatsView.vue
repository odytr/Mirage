<template>
  <AppLayout>
    <div class="p-6 space-y-5">

      <!-- Page-level tab switcher -->

      <div class="flex items-center gap-1 bg-gray-100 dark:bg-surface-700 rounded-lg p-1 w-fit">
        <button v-for="pt in pageTabs" :key="pt.id" @click="pageTab = pt.id"
          class="px-4 py-1.5 rounded-md text-sm font-medium transition"
          :class="pageTab === pt.id
            ? 'bg-white dark:bg-surface-600 text-gray-900 dark:text-slate-100 shadow-sm'
            : 'text-gray-500 dark:text-slate-400 hover:text-gray-700 dark:hover:text-slate-200'">
          {{ pt.label }}
        </button>
      </div>

       <!-- IOC Reporting tab -->
      <ReportingContent v-if="pageTab === 'reporting'" />

       <!-- Threats tab -->
      <div v-if="pageTab === 'threats'" class="space-y-5">

      <div class="flex items-center justify-between">
        <div>
          <h1 class="text-2xl font-bold text-gray-900 dark:text-slate-100">Threats</h1>
          <p class="text-gray-500 dark:text-slate-400 text-sm mt-0.5">Search and filter enriched attacker IPs.</p>
        </div>
        <button
          @click="rawIpsOpen = true"
          class="flex items-center gap-2 px-4 py-2 text-sm font-medium rounded-lg border
                 border-gray-300 dark:border-slate-600 text-gray-600 dark:text-slate-300
                 hover:bg-gray-50 dark:hover:bg-surface-700 transition"
        >
          <svg class="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
            <path stroke-linecap="round" stroke-linejoin="round" d="M8.25 6.75h12M8.25 12h12m-12 5.25h12M3.75 6.75h.007v.008H3.75V6.75zm.375 0a.375.375 0 1 1-.75 0 .375.375 0 0 1 .75 0zM3.75 12h.007v.008H3.75V12zm.375 0a.375.375 0 1 1-.75 0 .375.375 0 0 1 .75 0zm-.375 5.25h.007v.008H3.75v-.008zm.375 0a.375.375 0 1 1-.75 0 .375.375 0 0 1 .75 0z"/>
          </svg>
          All Attacker IPs
        </button>
      </div>

      <div class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 p-5">
        <div class="flex items-center gap-2 mb-4 flex-wrap">
          <span class="text-xs text-gray-400 dark:text-slate-500 uppercase tracking-wider shrink-0">Last seen</span>
          <button
            v-for="opt in timeOpts" :key="opt.label"
            type="button"
            @click="setTimeFilter(opt.hours)"
            class="px-3 py-1 text-xs rounded-full border transition"
            :class="selectedHours === opt.hours
              ? 'bg-accent-500 border-accent-500 text-white font-medium'
              : 'border-gray-300 dark:border-slate-600 text-gray-500 dark:text-slate-400 hover:border-accent-500 hover:text-accent-500'"
          >{{ opt.label }}</button>
        </div>
        <form @submit.prevent="search(1)" class="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-3">
          <div class="xl:col-span-2">
            <label class="block text-xs text-gray-400 dark:text-slate-500 mb-1">Org / Hostname / IP</label>
            <input
              v-model="form.q"
              type="text"
              placeholder="e.g. 89.187.80.32, linode"
              class="w-full bg-gray-50 dark:bg-surface-700 border border-gray-300 dark:border-slate-600
                     rounded-lg px-3 py-2 text-sm text-gray-800 dark:text-slate-200
                     placeholder-gray-300 dark:placeholder-slate-600
                     focus:outline-none focus:border-accent-500 transition"
            />
          </div>

          <div>
            <label class="block text-xs text-gray-400 dark:text-slate-500 mb-1">Country (ISO)</label>
            <input
              v-model="form.country"
              type="text"
              maxlength="2"
              placeholder="CN, RU, US..."
              class="w-full bg-gray-50 dark:bg-surface-700 border border-gray-300 dark:border-slate-600
                     rounded-lg px-3 py-2 text-sm text-gray-800 dark:text-slate-200
                     placeholder-gray-300 dark:placeholder-slate-600
                     focus:outline-none focus:border-accent-500 transition uppercase"
            />
          </div>

          <div>
            <label class="block text-xs text-gray-400 dark:text-slate-500 mb-1">Threat Tag</label>
            <input
              v-model="form.tag"
              type="text"
              placeholder="vt:malicious..."
              class="w-full bg-gray-50 dark:bg-surface-700 border border-gray-300 dark:border-slate-600
                     rounded-lg px-3 py-2 text-sm text-gray-800 dark:text-slate-200
                     placeholder-gray-300 dark:placeholder-slate-600
                     focus:outline-none focus:border-accent-500 transition"
            />
          </div>

          <div>
            <label class="block text-xs text-gray-400 dark:text-slate-500 mb-1">Min Score</label>
            <input
              v-model.number="form.min_score"
              type="number"
              min="0" max="100"
              placeholder="0"
              class="w-full bg-gray-50 dark:bg-surface-700 border border-gray-300 dark:border-slate-600
                     rounded-lg px-3 py-2 text-sm text-gray-800 dark:text-slate-200
                     placeholder-gray-300 dark:placeholder-slate-600
                     focus:outline-none focus:border-accent-500 transition"
            />
          </div>

          <div>
            <label class="block text-xs text-gray-400 dark:text-slate-500 mb-1">Max Score</label>
            <input
              v-model.number="form.max_score"
              type="number"
              min="0" max="100"
              placeholder="100"
              class="w-full bg-gray-50 dark:bg-surface-700 border border-gray-300 dark:border-slate-600
                     rounded-lg px-3 py-2 text-sm text-gray-800 dark:text-slate-200
                     placeholder-gray-300 dark:placeholder-slate-600
                     focus:outline-none focus:border-accent-500 transition"
            />
          </div>

          <div class="xl:col-span-6 flex items-center gap-3">
            <button
              type="submit"
              :disabled="loading"
              class="px-4 py-2 bg-accent-500 hover:bg-accent-400 text-white text-sm font-medium
                     rounded-lg disabled:opacity-40 disabled:cursor-not-allowed transition"
            >
              Search
            </button>
            <button
              type="button"
              @click="clearForm"
              class="px-4 py-2 text-sm text-gray-500 dark:text-slate-400
                     border border-gray-300 dark:border-slate-600 rounded-lg
                     hover:text-gray-800 dark:hover:text-slate-200
                     hover:border-gray-400 dark:hover:border-slate-500 transition"
            >
              Clear
            </button>
            <button
              v-if="auth.canEdit"
              type="button"
              @click="exportCsv"
              :disabled="exporting"
              class="px-4 py-2 text-sm text-gray-500 dark:text-slate-400
                     border border-gray-300 dark:border-slate-600 rounded-lg
                     hover:text-gray-800 dark:hover:text-slate-200
                     hover:border-gray-400 dark:hover:border-slate-500
                     disabled:opacity-40 disabled:cursor-not-allowed transition"
            >
              {{ exporting ? 'Exporting...' : 'Export CSV' }}
            </button>
            <button
              v-if="auth.isAdmin"
              type="button"
              @click="exportStix"
              :disabled="stixExporting"
              class="px-4 py-2 text-sm text-gray-500 dark:text-slate-400
                     border border-gray-300 dark:border-slate-600 rounded-lg
                     hover:text-gray-800 dark:hover:text-slate-200
                     hover:border-gray-400 dark:hover:border-slate-500
                     disabled:opacity-40 disabled:cursor-not-allowed transition"
              title="Export all threats as a STIX 2.1 Bundle (compatible with MISP, Sentinel, Splunk)"
            >
              {{ stixExporting ? 'Exporting...' : 'Export STIX' }}
            </button>
            <span v-if="result" class="text-xs text-gray-400 dark:text-slate-500 ml-auto">
              {{ result.total.toLocaleString() }} result{{ result.total !== 1 ? 's' : '' }}
              &nbsp;·&nbsp; page {{ result.page }} of {{ result.pages }}
            </span>
          </div>
        </form>

        <!-- Add IP to enrichment queue -->
        <div v-if="auth.canEdit" class="border-t border-gray-200 dark:border-slate-700 mt-4 pt-4 space-y-3">

          <!-- Input row -->
          <div class="flex items-center gap-3 flex-wrap">
            <span class="text-xs text-gray-400 dark:text-slate-500 uppercase tracking-wider shrink-0">Add to queue</span>
            <input
              v-model="enqueueIp"
              @keydown.enter.prevent="submitEnqueue"
              type="text"
              placeholder="1.2.3.4 or 2001:db8::1"
              class="w-52 bg-gray-50 dark:bg-surface-700 border border-gray-300 dark:border-slate-600
                     rounded-lg px-3 py-1.5 text-sm text-gray-800 dark:text-slate-200
                     placeholder-gray-300 dark:placeholder-slate-600
                     focus:outline-none focus:border-accent-500 transition"
            />
            <button
              type="button"
              @click="submitEnqueue"
              :disabled="enqueuing || !enqueueIp.trim()"
              class="px-3 py-1.5 text-sm font-medium rounded-lg border transition
                     border-accent-500 text-accent-500 hover:bg-accent-500 hover:text-white
                     disabled:opacity-40 disabled:cursor-not-allowed"
            >
              {{ enqueuing ? 'Adding...' : 'Add' }}
            </button>
            <span v-if="enqueueMsg" :class="enqueueOk ? 'text-green-500 dark:text-green-400' : 'text-danger-400'" class="text-xs">
              {{ enqueueMsg }}
            </span>
          </div>

          <!-- Queue counts -->
          <div class="flex items-center gap-3">
            <span class="text-xs text-gray-400 dark:text-slate-500 uppercase tracking-wider">Queues</span>
            <template v-if="queueLoading">
              <span class="text-xs text-gray-400 dark:text-slate-500">...</span>
            </template>
            <template v-else>
              <!-- Enrichment queue -->
              <span class="text-xs text-gray-600 dark:text-slate-300">
                Enrichment
                <span class="font-semibold">{{ queueStats.enrichment_pending.toLocaleString() }}</span> pending
                <span class="text-gray-400 dark:text-slate-500">·</span>
                <span class="font-semibold">{{ queueStats.enriched.toLocaleString() }}</span> done
                <span class="text-gray-400 dark:text-slate-500">·</span>
                <span class="font-semibold">{{ queueStats.enrichment_failed.toLocaleString() }}</span> failed
                <span class="text-gray-400 dark:text-slate-500">/ {{ queueStats.total.toLocaleString() }}</span>
              </span>
              <span class="text-gray-300 dark:text-slate-600">|</span>
              <!-- AI Narrative queue -->
              <span class="text-xs text-gray-600 dark:text-slate-300">
                AI Narrative <span class="font-semibold">{{ queueStats.narrative_pending.toLocaleString() }}</span> pending
                <span class="text-gray-400 dark:text-slate-500">/ {{ queueStats.enriched.toLocaleString() }}</span>
              </span>
            </template>
            <button
              type="button"
              @click="loadQueue"
              :disabled="queueLoading"
              class="text-xs text-accent-500 hover:underline disabled:opacity-40"
            >Refresh</button>
          </div>

        </div>
      </div>

      <div
        v-if="error"
        class="bg-danger-500/10 border border-danger-500/30 text-danger-400 text-sm rounded-lg px-4 py-3"
      >
        {{ error }}
      </div>

      <div v-if="loading" class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 overflow-hidden">
        <div class="p-4 space-y-3">
          <div v-for="i in 10" :key="i" class="h-10 bg-gray-200 dark:bg-slate-700 rounded animate-pulse" />
        </div>
      </div>

      <div
        v-else-if="result && result.items.length"
        class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 overflow-hidden"
      >
        <table class="w-full text-sm">
          <thead>
            <tr class="border-b border-gray-200 dark:border-slate-700">
              <th class="px-4 py-3 text-left text-xs font-medium text-gray-400 dark:text-slate-500 uppercase tracking-wider w-8"></th>
              <th class="px-4 py-3 text-left text-xs font-medium text-gray-400 dark:text-slate-500 uppercase tracking-wider">IP</th>
              <th class="px-4 py-3 text-center text-xs font-medium text-gray-400 dark:text-slate-500 uppercase tracking-wider w-20">Score</th>
              <th class="px-4 py-3 text-left text-xs font-medium text-gray-400 dark:text-slate-500 uppercase tracking-wider w-12">CC</th>
              <th class="px-4 py-3 text-left text-xs font-medium text-gray-400 dark:text-slate-500 uppercase tracking-wider">Org</th>
              <th class="px-4 py-3 text-left text-xs font-medium text-gray-400 dark:text-slate-500 uppercase tracking-wider">Tags</th>
              <th class="px-4 py-3 text-left text-xs font-medium text-gray-400 dark:text-slate-500 uppercase tracking-wider hidden xl:table-cell">Last Seen</th>
            </tr>
          </thead>
          <tbody>
            <template v-for="t in result.items" :key="t.ip">
              <tr
                class="border-b border-gray-200/50 dark:border-slate-700/50
                       hover:bg-gray-50 dark:hover:bg-surface-700 cursor-pointer transition-colors"
                @click="toggleDetail(t.ip)"
              >
                <td class="px-4 py-3 text-gray-400 dark:text-slate-500">
                  <svg
                    class="w-4 h-4 transition-transform duration-200"
                    :class="expandedIp === t.ip ? 'rotate-90 text-accent-400' : ''"
                    fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2"
                  >
                    <path stroke-linecap="round" stroke-linejoin="round" d="M9 5l7 7-7 7"/>
                  </svg>
                </td>
                <td class="px-4 py-3 font-mono text-xs text-gray-700 dark:text-slate-300">
                  <div class="flex items-center gap-1.5 flex-wrap">
                    <span>{{ t.ip }}</span>
                    <span
                      v-if="t.ssh_clients?.length"
                      class="font-sans text-[10px] px-1.5 py-0.5 rounded
                             bg-gray-100 dark:bg-surface-600
                             text-gray-500 dark:text-slate-400
                             border border-gray-200 dark:border-slate-600"
                      :title="`SSH client${t.ssh_clients.length > 1 ? 's' : ''} observed: ${t.ssh_clients.join(', ')}`"
                    >
                      {{ shortenSshBanner(t.ssh_clients[0]) }}<span v-if="t.ssh_clients.length > 1" class="text-gray-400 dark:text-slate-500 ml-0.5">+{{ t.ssh_clients.length - 1 }}</span>
                    </span>
                  </div>
                </td>
                <td class="px-4 py-3 text-center">
                  <span
                    class="inline-block w-11 text-center text-xs font-bold px-1.5 py-0.5 rounded"
                    :class="scoreClass(t.threat_score)"
                  >
                    {{ t.threat_score }}
                  </span>
                </td>
                <td class="px-4 py-3 text-xs text-gray-500 dark:text-slate-400 font-medium">{{ t.country ?? '-' }}</td>
                <td class="px-4 py-3 text-xs text-gray-500 dark:text-slate-400 max-w-[180px] truncate">{{ t.org ?? '-' }}</td>
                <td class="px-4 py-3">
                  <div class="flex flex-wrap gap-1">
                    <button
                      v-for="tag in t.threat_tags.slice(0, 3)"
                      :key="tag"
                      @click.stop="filterByTag(tag)"
                      class="text-[10px] px-1.5 py-0.5 rounded cursor-pointer transition
                             bg-gray-100 dark:bg-surface-600
                             text-gray-600 dark:text-slate-400
                             border border-gray-300 dark:border-slate-600
                             hover:bg-accent-500/15 hover:text-accent-500 hover:border-accent-500/30"
                      :title="`Filter by: ${tag}`"
                    >
                      {{ tag }}
                    </button>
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
                <td class="px-4 py-3 text-xs text-gray-400 dark:text-slate-500 hidden xl:table-cell">
                  {{ t.last_seen ? formatDate(t.last_seen) : '-' }}
                </td>
              </tr>

              <tr v-if="expandedIp === t.ip" class="border-b border-gray-200/50 dark:border-slate-700/50">
                <td colspan="7" class="px-6 py-5 bg-gray-50/50 dark:bg-surface-700/50">
                  <div v-if="detailLoading" class="flex items-center gap-2 text-xs text-gray-400 dark:text-slate-500">
                    <svg class="w-4 h-4 animate-spin" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
                      <path stroke-linecap="round" stroke-linejoin="round"
                        d="M16.023 9.348h4.992v-.001M2.985 19.644v-4.992m0 0h4.992m-4.993 0
                           l3.181 3.183a8.25 8.25 0 0013.803-3.7M4.031 9.865a8.25 8.25 0
                           0113.803-3.7l3.181 3.182m0-4.991v4.99"/>
                    </svg>
                    Loading enrichment detail...
                  </div>

                  <div v-else-if="detailData" class="space-y-4">

                    <div class="flex gap-1 border-b border-gray-200 dark:border-slate-700 pb-0">
                      <button
                        @click="detailTab = 'enrichment'"
                        class="px-3 py-1.5 text-xs font-medium rounded-t transition"
                        :class="detailTab === 'enrichment'
                          ? 'text-accent-500 border-b-2 border-accent-500 -mb-px bg-transparent'
                          : 'text-gray-400 dark:text-slate-500 hover:text-gray-700 dark:hover:text-slate-300'"
                      >Enrichment</button>
                      <button
                        @click="loadTimeline(t.ip)"
                        class="px-3 py-1.5 text-xs font-medium rounded-t transition flex items-center gap-1.5"
                        :class="detailTab === 'timeline'
                          ? 'text-accent-500 border-b-2 border-accent-500 -mb-px bg-transparent'
                          : 'text-gray-400 dark:text-slate-500 hover:text-gray-700 dark:hover:text-slate-300'"
                      >
                        Timeline
                        <span v-if="timelineData" class="text-[10px] px-1 py-0.5 rounded bg-gray-200 dark:bg-surface-600 text-gray-500 dark:text-slate-400">
                          {{ timelineData.count }}
                        </span>
                      </button>
                      <button
                        @click="loadNarrative(t.ip)"
                        class="px-3 py-1.5 text-xs font-medium rounded-t transition flex items-center gap-1.5"
                        :class="detailTab === 'narrative'
                          ? 'text-accent-500 border-b-2 border-accent-500 -mb-px bg-transparent'
                          : 'text-gray-400 dark:text-slate-500 hover:text-gray-700 dark:hover:text-slate-300'"
                      >AI Narrative</button>
                      <button
                        @click="router.push(`/sessions?ip=${t.ip}`)"
                        class="ml-auto flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg
                               border border-accent-500/30 text-accent-400 hover:bg-accent-500/10 transition my-0.5"
                      >
                        <svg class="w-3 h-3" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
                          <path stroke-linecap="round" stroke-linejoin="round"
                            d="M5.25 5.653c0-.856.917-1.398 1.667-.986l11.54 6.347a1.125 1.125 0 010 1.972l-11.54 6.347a1.125 1.125 0 01-1.667-.986V5.653z"/>
                        </svg>
                        View sessions
                      </button>
                    </div>

                    <template v-if="detailTab === 'enrichment'">
                      <div class="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-3">
                        <div v-for="field in identityFields" :key="field.label" class="space-y-0.5">
                          <p class="text-[10px] text-gray-400 dark:text-slate-500 uppercase tracking-wider">{{ field.label }}</p>
                          <p class="text-xs text-gray-800 dark:text-slate-200 font-medium">{{ field.value ?? '-' }}</p>
                        </div>
                      </div>

                      <div v-if="eventStats" class="flex flex-wrap gap-4 p-3 rounded-lg bg-gray-50 dark:bg-surface-700/50 border border-gray-100 dark:border-slate-700">
                        <div class="space-y-0.5">
                          <p class="text-[10px] text-gray-400 dark:text-slate-500 uppercase tracking-wider">First seen</p>
                          <p class="text-xs text-gray-800 dark:text-slate-200 font-medium">{{ eventStats.first_seen ? formatTs(eventStats.first_seen) : '-' }}</p>
                        </div>
                        <div class="space-y-0.5">
                          <p class="text-[10px] text-gray-400 dark:text-slate-500 uppercase tracking-wider">Last seen</p>
                          <p class="text-xs text-gray-800 dark:text-slate-200 font-medium">{{ eventStats.last_seen ? formatTs(eventStats.last_seen) : '-' }}</p>
                        </div>
                        <div class="space-y-0.5">
                          <p class="text-[10px] text-gray-400 dark:text-slate-500 uppercase tracking-wider">Total events</p>
                          <p class="text-xs text-gray-800 dark:text-slate-200 font-medium">{{ eventStats.total_events?.toLocaleString() ?? '-' }}</p>
                        </div>
                        <div class="space-y-0.5">
                          <p class="text-[10px] text-gray-400 dark:text-slate-500 uppercase tracking-wider">Honeypot sources</p>
                          <div class="flex gap-1 flex-wrap mt-0.5">
                            <span
                              v-for="src in eventStats.sources.filter(s => s !== 'zeek')" :key="src"
                              class="text-[10px] px-1.5 py-0.5 rounded font-medium border"
                              :class="sourceStyle(src).badge"
                            >{{ src }}</span>
                          </div>
                        </div>
                        <div v-if="isRepeatAttacker" class="self-center">
                          <span class="text-[10px] px-2 py-0.5 rounded-full font-semibold bg-orange-100 dark:bg-orange-900/30 text-orange-600 dark:text-orange-400 border border-orange-200 dark:border-orange-800">
                            Repeat attacker
                          </span>
                        </div>
                      </div>

                      <div>
                        <p class="text-[10px] text-gray-400 dark:text-slate-500 uppercase tracking-wider mb-2">API Signals</p>
                        <div class="grid grid-cols-2 sm:grid-cols-4 gap-3">
                          <div v-for="sig in apiSignals" :key="sig.label" class="space-y-0.5">
                            <p class="text-[10px] text-gray-400 dark:text-slate-500">{{ sig.label }}</p>
                            <p class="text-xs font-semibold" :class="sig.color ?? 'text-gray-800 dark:text-slate-200'">
                              {{ sig.value ?? '-' }}
                            </p>
                          </div>
                        </div>
                      </div>

                      <div v-if="scoreBreakdown.length">
                        <p class="text-[10px] text-gray-400 dark:text-slate-500 uppercase tracking-wider mb-2">Score Breakdown</p>
                        <div class="space-y-1.5">
                          <div v-for="item in scoreBreakdown" :key="item.label" class="flex items-center gap-2">
                            <span class="text-[10px] text-gray-500 dark:text-slate-400 w-28 shrink-0">{{ item.label }}</span>
                            <div class="flex-1 bg-gray-200 dark:bg-slate-700 rounded-full h-1">
                              <div
                                class="h-1 rounded-full transition-all duration-500"
                                :class="item.pts > 0 ? item.barColor : 'bg-gray-300 dark:bg-slate-600'"
                                :style="{ width: item.pct + '%' }"
                              />
                            </div>
                            <span class="text-[10px] font-semibold w-14 text-right shrink-0" :class="item.textColor">
                              {{ item.pts >= 0 ? '+' : '' }}{{ item.pts }} / {{ item.max }}
                            </span>
                          </div>
                        </div>
                        <p class="text-[10px] text-gray-400 dark:text-slate-500 mt-1.5">
                          Total: <span class="font-semibold text-gray-700 dark:text-slate-300">{{ detailData.threat_score }}</span> / 100
                        </p>
                      </div>

                      <div v-if="detailData.shodan_ports?.length || detailData.shodan_vulns?.length">
                        <p class="text-[10px] text-gray-400 dark:text-slate-500 uppercase tracking-wider mb-1.5">Network Exposure</p>
                        <div class="flex flex-wrap gap-1.5">
                          <span
                            v-for="port in detailData.shodan_ports"
                            :key="'port-' + port"
                            class="text-[10px] font-mono px-1.5 py-0.5 rounded
                                   bg-gray-100 dark:bg-surface-600
                                   text-gray-600 dark:text-slate-400
                                   border border-gray-300 dark:border-slate-600"
                          >:{{ port }}</span>
                          <span
                            v-for="vuln in detailData.shodan_vulns"
                            :key="'vuln-' + vuln"
                            class="text-[10px] font-mono px-1.5 py-0.5 rounded bg-danger-500/15 text-danger-400 border border-danger-500/30"
                          >{{ vuln }}</span>
                        </div>
                      </div>

                      <div v-if="detailData.ssh_clients?.length">
                        <p class="text-[10px] text-gray-400 dark:text-slate-500 uppercase tracking-wider mb-1.5">
                          SSH Clients Observed
                          <span class="normal-case font-normal text-gray-400 dark:text-slate-600">
                            ({{ detailData.ssh_clients.length }} distinct banner{{ detailData.ssh_clients.length !== 1 ? 's' : '' }} from Cowrie + Zeek)
                          </span>
                        </p>
                        <div class="flex flex-wrap gap-1.5">
                          <span
                            v-for="banner in detailData.ssh_clients"
                            :key="'ssh-' + banner"
                            class="text-[10px] font-mono px-2 py-0.5 rounded
                                   bg-gray-100 dark:bg-surface-600
                                   text-gray-700 dark:text-slate-300
                                   border border-gray-300 dark:border-slate-600"
                          >{{ banner }}</span>
                        </div>
                      </div>

                      <div v-if="detailData.threat_tags?.length">
                        <p class="text-[10px] text-gray-400 dark:text-slate-500 uppercase tracking-wider mb-1.5">All Threat Tags <span class="normal-case font-normal">(click to filter)</span></p>
                        <div class="flex flex-wrap gap-1.5">
                          <button
                            v-for="tag in detailData.threat_tags"
                            :key="tag"
                            @click="filterByTag(tag)"
                            class="text-[10px] px-2 py-0.5 rounded-full cursor-pointer transition
                                   bg-gray-100 dark:bg-surface-600
                                   text-gray-600 dark:text-slate-400
                                   border border-gray-300 dark:border-slate-600
                                   hover:bg-accent-500/15 hover:text-accent-500 hover:border-accent-500/30"
                            :title="`Filter all threats by tag: ${tag}`"
                          >{{ tag }}</button>
                        </div>
                      </div>

                      <div v-if="detailData.mb_malware_families?.length">
                        <p class="text-[10px] text-gray-400 dark:text-slate-500 uppercase tracking-wider mb-1.5">Malware Families</p>
                        <div class="flex flex-wrap gap-1.5">
                          <span
                            v-for="fam in detailData.mb_malware_families"
                            :key="fam"
                            class="text-[10px] px-2 py-0.5 rounded-full bg-warning-500/15 text-warning-400 border border-warning-500/30"
                          >{{ fam }}</span>
                        </div>
                      </div>
                    </template>

                    <template v-else-if="detailTab === 'narrative'">
                      <div v-if="narrativeLoading" class="py-4 text-xs text-gray-400 dark:text-slate-500">Loading...</div>
                      <div v-else-if="narrativeGenerating" class="py-4 flex items-center gap-2 text-xs text-accent-400">
                        <svg class="w-4 h-4 animate-spin" fill="none" viewBox="0 0 24 24">
                          <circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4"/>
                          <path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.4 0 0 5.4 0 12h4z"/>
                        </svg>
                        Generating narrative... the AI engine is analyzing this IP (usually ~10-30s).
                      </div>
                      <div v-else-if="!narrativeData" class="py-4 space-y-3">
                        <p class="text-xs text-gray-400 dark:text-slate-500">
                          No AI narrative yet for this IP.
                        </p>
                        <button
                          @click="generateNarrative(expandedIp)"
                          class="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border
                                 border-accent-500/40 text-accent-400 hover:bg-accent-500/10 transition"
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
                          <span class="text-[10px] font-bold px-2 py-0.5 rounded-full" :class="riskBadgeClass(narrativeData.risk_level)">
                            {{ (narrativeData.risk_level ?? 'unknown').toUpperCase() }}
                          </span>
                          <span
                            v-if="narrativeData.confidence != null"
                            class="text-xs font-semibold px-2 py-0.5 rounded-full border"
                            :class="confidenceBadgeClass(narrativeData.confidence)"
                            title="AI confidence in this assessment"
                          >{{ narrativeData.confidence }}% conf</span>
                          <span
                            v-if="narrativeData.false_positive_probability != null"
                            class="text-xs font-semibold px-2 py-0.5 rounded-full border"
                            :class="fpBadgeClass(narrativeData.false_positive_probability)"
                            :title="`False positive probability: ${narrativeData.false_positive_probability}% - likelihood this is benign traffic`"
                          >{{ narrativeData.false_positive_probability }}% FP</span>
                          <span class="text-[10px] text-gray-400 dark:text-slate-500 ml-auto">{{ formatTs(narrativeData.analyzed_at) }}</span>
                        </div>
                        <p class="text-sm text-gray-700 dark:text-slate-300 leading-relaxed">{{ narrativeData.analysis }}</p>
                        <div v-if="narrativeData.ttps?.length">
                          <p class="text-[10px] text-gray-400 dark:text-slate-500 uppercase tracking-wider mb-1.5">MITRE ATT&CK Techniques</p>
                          <div class="flex flex-wrap gap-1.5">
                            <a
                              v-for="ttp in narrativeData.ttps" :key="ttp.id"
                              :href="mitreUrl(ttp.id)" target="_blank" rel="noopener noreferrer"
                              class="text-[10px] px-2 py-0.5 rounded-full border font-mono hover:opacity-80 transition"
                              :class="tacticColor(ttp.tactic)"
                              :title="ttp.tactic"
                            >{{ ttp.id }} · {{ ttp.name }}</a>
                          </div>
                        </div>
                        <p class="text-[10px] text-gray-300 dark:text-slate-600">Model: {{ narrativeData.model || '-' }}</p>
                      </div>
                    </template>

                    <template v-else-if="detailTab === 'timeline'">
                      <div v-if="timelineLoading" class="flex items-center gap-2 text-xs text-gray-400 dark:text-slate-500 py-4">
                        <svg class="w-4 h-4 animate-spin" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
                          <path stroke-linecap="round" stroke-linejoin="round"
                            d="M16.023 9.348h4.992v-.001M2.985 19.644v-4.992m0 0h4.992m-4.993 0
                               l3.181 3.183a8.25 8.25 0 0013.803-3.7M4.031 9.865a8.25 8.25 0
                               0113.803-3.7l3.181 3.182m0-4.991v4.99"/>
                        </svg>
                        Loading timeline...
                      </div>

                      <div v-else-if="timelineData && !timelineData.events.length" class="py-4 text-xs text-gray-400 dark:text-slate-500">
                        No events found for this IP across any honeypot source.
                      </div>

                      <div v-else-if="timelineData" class="relative">
                        <div class="flex items-center gap-4 mb-3 pb-2 border-b border-gray-100 dark:border-slate-700 text-[10px] text-gray-500 dark:text-slate-400 flex-wrap">
                          <span><span class="font-semibold text-gray-700 dark:text-slate-300">{{ timelineData.count }}</span> events</span>
                          <span><span class="font-semibold text-gray-700 dark:text-slate-300">{{ timelineSensors.length }}</span> sensor{{ timelineSensors.length !== 1 ? 's' : '' }}</span>
                          <span>First: <span class="font-mono text-gray-600 dark:text-slate-300">{{ formatTs(timelineData.events[0]?.['@timestamp']) }}</span></span>
                          <span>Last: <span class="font-mono text-gray-600 dark:text-slate-300">{{ formatTs(timelineData.events[timelineData.events.length - 1]?.['@timestamp']) }}</span></span>
                          <div class="flex gap-1 flex-wrap">
                            <span v-for="src in timelineSensors" :key="src"
                              class="px-1.5 py-0.5 rounded text-[9px] font-medium border"
                              :class="sourceStyle(src).badge">{{ src }}</span>
                          </div>
                        </div>

                        <div class="absolute left-[7px] top-[calc(2rem+1px)] bottom-2 w-px bg-gray-200 dark:bg-slate-700"></div>

                        <div class="space-y-1 max-h-96 overflow-y-auto pr-1">
                          <div
                            v-for="(ev, idx) in timelineData.events"
                            :key="idx"
                            class="relative pl-6 py-1.5"
                          >
                            <div
                              class="absolute left-0 top-2.5 w-3.5 h-3.5 rounded-full border-2 border-white dark:border-surface-700"
                              :class="sourceStyle(ev.source_type).dot"
                            ></div>

                            <div class="flex items-start gap-2 flex-wrap">
                              <span
                                class="text-[10px] px-1.5 py-0.5 rounded font-medium border shrink-0"
                                :class="sourceStyle(ev.source_type).badge"
                              >{{ ev.source_type ?? 'unknown' }}</span>

                              <span class="text-[11px] text-gray-700 dark:text-slate-300 font-medium">
                                {{ eventLabel(ev) }}
                              </span>

                              <span class="text-[10px] text-gray-400 dark:text-slate-500 ml-auto shrink-0">
                                {{ formatTs(ev['@timestamp']) }}
                              </span>
                            </div>

                            <p v-if="eventDetail(ev)" class="pl-0 text-[10px] text-gray-500 dark:text-slate-400 font-mono truncate mt-0.5">
                              {{ eventDetail(ev) }}
                            </p>
                          </div>
                        </div>
                      </div>
                    </template>

                    <div class="flex items-center gap-2 pt-3 border-t border-gray-100 dark:border-slate-700 flex-wrap">
                      <span class="text-[10px] text-gray-400 dark:text-slate-500 uppercase tracking-wider mr-1">Actions</span>

                      <div v-if="auth.isAdmin" class="relative">
                        <button
                          v-if="!suppressedIps.has(expandedIp)"
                          @click="suppressMenuIp = suppressMenuIp === expandedIp ? null : expandedIp"
                          class="inline-flex items-center gap-1.5 px-3 py-1 text-xs font-medium rounded-lg border transition
                                 border-yellow-300 dark:border-yellow-700 text-yellow-600 dark:text-yellow-400
                                 hover:bg-yellow-50 dark:hover:bg-yellow-900/20"
                        >
                          <svg class="w-3 h-3" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
                            <path stroke-linecap="round" stroke-linejoin="round" d="M15 17h5l-1.405-1.405A2.032 2.032 0 0118 14.158V11a6.002 6.002 0 00-4-5.659V5a2 2 0 10-4 0v.341C7.67 6.165 6 8.388 6 11v3.159c0 .538-.214 1.055-.595 1.436L4 17h5m6 0v1a3 3 0 11-6 0v-1m6 0H9" />
                          </svg>
                          Suppress Alerts
                        </button>
                        <button
                          v-else
                          @click="unsuppressIp(expandedIp)"
                          class="inline-flex items-center gap-1.5 px-3 py-1 text-xs font-medium rounded-lg border transition
                                 border-gray-300 dark:border-slate-600 text-gray-500 dark:text-slate-400
                                 hover:bg-gray-50 dark:hover:bg-surface-700"
                        >Suppressed - Click to Remove</button>

                        <div
                          v-if="suppressMenuIp === expandedIp"
                          class="absolute left-0 top-8 z-10 bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 shadow-lg p-2 space-y-1 w-44"
                        >
                          <p class="text-[10px] text-gray-400 dark:text-slate-500 px-2 pb-1 uppercase tracking-wider">Suppress for</p>
                          <button v-for="opt in suppressOpts" :key="opt.hours"
                            @click="suppressIp(expandedIp, opt.hours)"
                            class="w-full text-left px-3 py-1.5 text-xs rounded-lg hover:bg-gray-50 dark:hover:bg-surface-700 text-gray-700 dark:text-slate-300 transition"
                          >{{ opt.label }}</button>
                        </div>
                      </div>

                      <template v-if="auth.isAdmin">
                        <button
                          v-if="!blockedIps.has(expandedIp)"
                          @click="blockIp(expandedIp)"
                          :disabled="blockPending === expandedIp"
                          class="inline-flex items-center gap-1.5 px-3 py-1 text-xs font-medium rounded-lg border transition
                                 border-red-300 dark:border-red-800 text-red-600 dark:text-red-400
                                 hover:bg-red-50 dark:hover:bg-red-900/20 disabled:opacity-50 disabled:cursor-wait"
                        >
                          <svg class="w-3 h-3" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
                            <path stroke-linecap="round" stroke-linejoin="round" d="M18.364 18.364A9 9 0 005.636 5.636m12.728 12.728A9 9 0 015.636 5.636m12.728 12.728L5.636 5.636" />
                          </svg>
                          {{ blockPending === expandedIp ? 'Blocking...' : 'Block IP' }}
                        </button>
                        <button
                          v-else
                          @click="unblockIp(expandedIp)"
                          class="inline-flex items-center gap-1.5 px-3 py-1 text-xs font-medium rounded-lg border transition
                                 border-gray-300 dark:border-slate-600 text-gray-500 dark:text-slate-400
                                 hover:bg-gray-50 dark:hover:bg-surface-700"
                        >Blocked - Click to Unblock</button>
                      </template>

                      <router-link
                        :to="{ path: `/dossier/${expandedIp}` }"
                        class="inline-flex items-center gap-1.5 px-3 py-1 text-xs font-medium rounded-lg border transition
                               border-accent-500/40 text-accent-400 hover:bg-accent-500/10"
                      >
                        <svg class="w-3 h-3" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
                          <path stroke-linecap="round" stroke-linejoin="round"
                            d="M19.5 14.25v-2.625a3.375 3.375 0 00-3.375-3.375h-1.5A1.125 1.125 0 0113.5 7.125v-1.5a3.375 3.375 0 00-3.375-3.375H8.25m2.25 0H5.625c-.621 0-1.125.504-1.125 1.125v17.25c0 .621.504 1.125 1.125 1.125h12.75c.621 0 1.125-.504 1.125-1.125V11.25a9 9 0 00-9-9z"/>
                        </svg>
                        Open Dossier
                      </router-link>

                      <router-link
                        :to="{ path: '/session-replay', query: { ip: expandedIp } }"
                        class="inline-flex items-center gap-1.5 px-3 py-1 text-xs font-medium rounded-lg border transition
                               border-gray-300 dark:border-slate-600 text-gray-500 dark:text-slate-400
                               hover:border-accent-500 hover:text-accent-400"
                      >
                        <svg class="w-3 h-3" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
                          <path stroke-linecap="round" stroke-linejoin="round"
                            d="M6.75 7.5l3 2.25-3 2.25m4.5 0h3M3.75 21h16.5a1.5 1.5 0 001.5-1.5V6a1.5 1.5 0 00-1.5-1.5H3.75A1.5 1.5 0 002.25 6v13.5A1.5 1.5 0 003.75 21z"/>
                        </svg>
                        View Sessions
                      </router-link>

                      <button
                        v-if="auth.isAdmin"
                        @click="rescanIp(expandedIp)"
                        :disabled="rescanPending === expandedIp"
                        class="inline-flex items-center gap-1.5 px-3 py-1 text-xs font-medium rounded-lg border transition
                               border-blue-300 dark:border-blue-700 text-blue-600 dark:text-blue-400
                               hover:bg-blue-50 dark:hover:bg-blue-900/20 disabled:opacity-50 disabled:cursor-wait"
                      >
                        <svg class="w-3 h-3" :class="rescanPending === expandedIp ? 'animate-spin' : ''" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
                          <path stroke-linecap="round" stroke-linejoin="round" d="M16.023 9.348h4.992v-.001M2.985 19.644v-4.992m0 0h4.992m-4.993 0l3.181 3.183a8.25 8.25 0 0013.803-3.7M4.031 9.865a8.25 8.25 0 0113.803-3.7l3.181 3.182m0-4.991v4.99" />
                        </svg>
                        {{ rescanPending === expandedIp ? 'Queued...' : 'Re-scan' }}
                      </button>

                      <span v-if="actionMsg" class="text-[11px] ml-auto" :class="actionMsgOk ? 'text-success-400' : 'text-warning-400'">
                        {{ actionMsg }}
                      </span>
                    </div>

                  </div>
                </td>
              </tr>
            </template>
          </tbody>
        </table>

        <div
          v-if="result.pages > 1"
          class="px-5 py-4 border-t border-gray-200 dark:border-slate-700 flex items-center justify-between"
        >
          <button
            @click="search(result.page - 1)"
            :disabled="result.page <= 1"
            class="px-3 py-1.5 text-xs text-gray-500 dark:text-slate-400
                   border border-gray-300 dark:border-slate-600 rounded-lg
                   hover:text-gray-800 dark:hover:text-slate-200
                   hover:border-gray-400 dark:hover:border-slate-500
                   disabled:opacity-30 disabled:cursor-not-allowed transition"
          >
            ← Prev
          </button>
          <div class="flex items-center gap-1">
            <button
              v-for="p in pageRange"
              :key="p"
              @click="search(p)"
              class="w-8 h-8 text-xs rounded-lg transition"
              :class="p === result.page
                ? 'bg-accent-500 text-white font-semibold'
                : 'text-gray-500 dark:text-slate-400 hover:text-gray-900 dark:hover:text-slate-100 hover:bg-gray-100 dark:hover:bg-surface-600'"
            >
              {{ p }}
            </button>
          </div>
          <button
            @click="search(result.page + 1)"
            :disabled="result.page >= result.pages"
            class="px-3 py-1.5 text-xs text-gray-500 dark:text-slate-400
                   border border-gray-300 dark:border-slate-600 rounded-lg
                   hover:text-gray-800 dark:hover:text-slate-200
                   hover:border-gray-400 dark:hover:border-slate-500
                   disabled:opacity-30 disabled:cursor-not-allowed transition"
          >
            Next →
          </button>
        </div>
      </div>

      <div
        v-else-if="result && !result.items.length"
        class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 px-5 py-16 text-center"
      >
        <p class="text-gray-500 dark:text-slate-400 text-sm">No threats matched your filters.</p>
        <p class="text-gray-300 dark:text-slate-600 text-xs mt-1">Try broadening the search or clearing the score range.</p>
      </div>

      <div
        v-else-if="!result && !loading"
        class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 px-5 py-16 text-center"
      >
        <p class="text-gray-400 dark:text-slate-500 text-sm">Enter filters above and click Search, or leave all fields empty to list all threats.</p>
      </div>

      <div class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 p-4">
        <p class="text-xs font-semibold text-gray-500 dark:text-slate-400 uppercase tracking-wider mb-3">Score Reference</p>
        <div class="text-xs text-gray-500 dark:text-slate-400">
          <div>
            <p class="font-semibold text-gray-700 dark:text-slate-300 mb-1">Threat Score (0-100)</p>
            <p class="leading-relaxed">Internal composite score combining abuse reports, VT detections, OTX pulses, and GreyNoise classification.</p>
            <div class="mt-1.5 space-y-0.5">
              <p><span class="inline-block w-2 h-2 rounded-full bg-green-500 mr-1"></span>0-29 - Low (scanners, likely benign)</p>
              <p><span class="inline-block w-2 h-2 rounded-full bg-yellow-400 mr-1"></span>30-59 - Medium (suspicious activity)</p>
              <p><span class="inline-block w-2 h-2 rounded-full bg-orange-400 mr-1"></span>60-79 - High (confirmed malicious)</p>
              <p><span class="inline-block w-2 h-2 rounded-full bg-red-500 mr-1"></span>80-100 - Critical (active threat, dropper, botnet)</p>
            </div>
          </div>
        </div>
      </div>

    </div>

     <!-- Raw IPs Drawer -->
    <Teleport to="body">
      <Transition name="drawer">
        <div v-if="rawIpsOpen" class="fixed inset-0 z-50 flex justify-end">
          <!-- backdrop -->
          <div class="absolute inset-0 bg-black/40" @click="rawIpsOpen = false" />

          <!-- panel -->
          <div class="relative w-full max-w-md bg-white dark:bg-surface-800 shadow-2xl flex flex-col h-full">

            <!-- header -->
            <div class="flex items-center justify-between px-5 py-4 border-b border-gray-200 dark:border-slate-700">
              <div>
                <h2 class="text-base font-semibold text-gray-900 dark:text-slate-100">
                  All Attacker IPs
                  <span v-if="rawIpsTotal !== null" class="ml-2 text-xs font-normal text-gray-400 dark:text-slate-500">
                    {{ rawIpsTotal.toLocaleString() }} total
                  </span>
                </h2>
                <p class="text-xs text-gray-400 dark:text-slate-500 mt-0.5">Every unique source IP across all honeypots</p>
              </div>
              <div class="flex items-center gap-2">
                <button
                  @click="rawIpsDownload"
                  :disabled="rawIpsDownloading"
                  title="Download all IPs as CSV"
                  class="text-gray-400 hover:text-accent-400 disabled:opacity-40 transition"
                >
                  <svg v-if="!rawIpsDownloading" class="w-5 h-5" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
                    <path stroke-linecap="round" stroke-linejoin="round" d="M3 16.5v2.25A2.25 2.25 0 005.25 21h13.5A2.25 2.25 0 0021 18.75V16.5M16.5 12L12 16.5m0 0L7.5 12m4.5 4.5V3"/>
                  </svg>
                  <svg v-else class="w-5 h-5 animate-spin" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
                    <path stroke-linecap="round" stroke-linejoin="round" d="M16.023 9.348h4.992v-.001M2.985 19.644v-4.992m0 0h4.992m-4.993 0l3.181 3.183a8.25 8.25 0 0013.803-3.7M4.031 9.865a8.25 8.25 0 0113.803-3.7l3.181 3.182m0-4.991v4.99"/>
                  </svg>
                </button>
                <button @click="rawIpsOpen = false" class="text-gray-400 hover:text-gray-600 dark:hover:text-slate-200 transition">
                  <svg class="w-5 h-5" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
                    <path stroke-linecap="round" stroke-linejoin="round" d="M6 18L18 6M6 6l12 12"/>
                  </svg>
                </button>
              </div>
            </div>

            <!-- search -->
            <div class="px-5 py-3 border-b border-gray-200 dark:border-slate-700">
              <input
                v-model="rawIpsQuery"
                @input="rawIpsSearch"
                placeholder="Search IP..."
                class="w-full px-3 py-2 text-sm rounded-lg border border-gray-300 dark:border-slate-600
                       bg-gray-50 dark:bg-surface-900 text-gray-800 dark:text-slate-200
                       placeholder-gray-400 dark:placeholder-slate-500
                       focus:outline-none focus:ring-2 focus:ring-accent-500/50 font-mono"
              />
            </div>

            <!-- list -->
            <div class="flex-1 overflow-y-auto" ref="rawIpsScroll">
              <div v-if="rawIpsLoading && !rawIpsList.length" class="p-5 space-y-2">
                <div v-for="i in 12" :key="i" class="h-8 bg-gray-100 dark:bg-slate-700 rounded animate-pulse" />
              </div>

              <div v-else-if="!rawIpsList.length && !rawIpsLoading"
                   class="p-8 text-center text-sm text-gray-400 dark:text-slate-500">
                No IPs found.
              </div>

              <div v-else>
                <div
                  v-for="item in rawIpsList" :key="item.ip"
                  class="flex items-center justify-between px-5 py-2.5 border-b border-gray-100 dark:border-slate-700/50
                         hover:bg-gray-50 dark:hover:bg-surface-700 transition cursor-pointer"
                  @click="rawIpsOpen = false; $router.push(`/threats?ip=${item.ip}`)"
                >
                  <span class="font-mono text-sm text-gray-800 dark:text-slate-200">{{ item.ip }}</span>
                  <span class="text-xs text-gray-400 dark:text-slate-500 shrink-0 ml-3">{{ item.hits.toLocaleString() }} hits</span>
                </div>

                <div v-if="rawIpsNextAfter" class="p-4 flex justify-center">
                  <button
                    @click="rawIpsLoadMore"
                    :disabled="rawIpsLoading"
                    class="px-4 py-2 text-sm font-medium rounded-lg border border-gray-300 dark:border-slate-600
                           text-gray-600 dark:text-slate-300 hover:bg-gray-50 dark:hover:bg-surface-700
                           disabled:opacity-40 transition"
                  >
                    {{ rawIpsLoading ? 'Loading...' : 'Load more' }}
                  </button>
                </div>
              </div>
            </div>

          </div>
        </div>
      </Transition>
    </Teleport>

      </div> <!-- end pageTab === 'threats' -->

     <!-- Bulk Report Drawer -->
    <Teleport to="body">
      <div v-if="bulkDrawer" class="fixed inset-0 z-50 flex">
        <div class="absolute inset-0 bg-black/40 backdrop-blur-sm" @click="bulkDrawer = false"/>
        <div class="relative ml-auto w-full max-w-lg bg-white dark:bg-surface-800 shadow-2xl flex flex-col overflow-hidden">
          <div class="px-5 py-4 border-b border-gray-200 dark:border-slate-700 flex items-center justify-between shrink-0">
            <div>
              <h2 class="text-base font-semibold text-gray-900 dark:text-slate-100">
                Bulk Report to AbuseIPDB
              </h2>
              <p class="text-xs text-gray-400 dark:text-slate-500 mt-0.5">{{ selectedIps.size }} IPs selected</p>
            </div>
            <button @click="bulkDrawer = false" class="text-gray-400 hover:text-gray-600 dark:hover:text-slate-200">
              <svg class="w-5 h-5" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
                <path stroke-linecap="round" stroke-linejoin="round" d="M6 18L18 6M6 6l12 12"/>
              </svg>
            </button>
          </div>
          <div class="flex-1 overflow-y-auto px-5 py-4 space-y-5">
            <!-- Selected IPs list -->
            <div>
              <div class="text-xs font-medium text-gray-500 dark:text-slate-400 uppercase tracking-wide mb-2">
                Selected IPs
                <button @click="selectedIps.clear(); selectedIps = new Set()" class="ml-2 text-red-400 hover:text-red-500 normal-case font-normal">Clear all</button>
              </div>
              <div class="max-h-32 overflow-y-auto space-y-1">
                <div v-for="ip in [...selectedIps]" :key="ip"
                  class="flex items-center justify-between text-sm px-2 py-1 rounded bg-gray-50 dark:bg-surface-700">
                  <span class="font-mono text-gray-700 dark:text-slate-300">{{ ip }}</span>
                  <button @click="toggleSelect(ip)" class="text-gray-300 hover:text-red-400 transition">
                    <svg class="w-3.5 h-3.5" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2.5">
                      <path stroke-linecap="round" stroke-linejoin="round" d="M6 18L18 6M6 6l12 12"/>
                    </svg>
                  </button>
                </div>
              </div>
            </div>
            <!-- Categories -->
            <div>
              <div class="text-xs font-medium text-gray-500 dark:text-slate-400 uppercase tracking-wide mb-2">Categories</div>
              <div class="grid grid-cols-2 gap-1.5">
                <label v-for="(label, id) in bulkCategoriesMap" :key="id"
                  class="flex items-center gap-2 text-sm cursor-pointer px-2 py-1.5 rounded hover:bg-gray-50 dark:hover:bg-surface-700">
                  <input type="checkbox" :value="Number(id)" v-model="bulkCategories" class="rounded text-accent-500"/>
                  <span class="text-gray-700 dark:text-slate-300">{{ label }}</span>
                </label>
              </div>
            </div>
            <!-- Comment -->
            <div>
              <div class="text-xs font-medium text-gray-500 dark:text-slate-400 uppercase tracking-wide mb-2">Comment</div>
              <textarea v-model="bulkComment" rows="4"
                class="w-full text-sm px-3 py-2 rounded-lg border border-gray-300 dark:border-slate-600
                       bg-white dark:bg-surface-700 text-gray-700 dark:text-slate-200
                       focus:outline-none focus:border-accent-500 resize-none transition"
                placeholder="Observed attacking honeypots..."/>
            </div>
            <!-- Progress -->
            <div v-if="bulkProgress" class="text-sm text-gray-500 dark:text-slate-400 space-y-1">
              <div class="flex justify-between">
                <span>Submitting...</span>
                <span>{{ bulkProgress.done }} / {{ bulkProgress.total }}</span>
              </div>
              <div class="w-full bg-gray-200 dark:bg-surface-600 rounded-full h-1.5">
                <div class="bg-accent-500 h-1.5 rounded-full transition-all"
                  :style="`width: ${(bulkProgress.done / bulkProgress.total) * 100}%`"/>
              </div>
            </div>
          </div>
          <div class="px-5 py-4 border-t border-gray-200 dark:border-slate-700 flex items-center justify-between shrink-0">
            <button @click="bulkDrawer = false" class="text-sm text-gray-500 dark:text-slate-400">Cancel</button>
            <button @click="submitBulk"
              :disabled="bulkSubmitting || !bulkCategories.length || !selectedIps.size"
              class="px-5 py-2 text-sm font-medium rounded-lg bg-accent-500 hover:bg-accent-600 text-white
                     disabled:opacity-40 disabled:cursor-not-allowed transition flex items-center gap-2">
              <svg v-if="bulkSubmitting" class="w-4 h-4 animate-spin" fill="none" viewBox="0 0 24 24">
                <circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4"/>
                <path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8v8z"/>
              </svg>
              Submit {{ selectedIps.size }} IPs
            </button>
          </div>
        </div>
      </div>
    </Teleport>

    <!-- Bulk toast -->
    <Teleport to="body">
      <Transition enter-from-class="opacity-0 translate-y-2" leave-to-class="opacity-0 translate-y-2"
        enter-active-class="transition duration-200" leave-active-class="transition duration-200">
        <div v-if="bulkToast" class="fixed bottom-6 right-6 z-[60] px-4 py-3 rounded-lg shadow-lg text-sm font-medium"
          :class="bulkToast.type === 'success' ? 'bg-green-600 text-white' : 'bg-red-600 text-white'">
          {{ bulkToast.msg }}
        </div>
      </Transition>
    </Teleport>

  </AppLayout>
</template>

<script setup>
import { ref, computed, onMounted, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import AppLayout from '../components/AppLayout.vue'
import ReportingContent from './ReportingView.vue'
import api from '../api/client.js'
import { useAuthStore } from '../stores/auth.js'

const auth   = useAuthStore()
const route  = useRoute()
const router = useRouter()

// Page tabs
const pageTabs = [
  { id: 'threats',   label: 'Threats'       },
  { id: 'reporting', label: 'IOC Reporting' },
]
const pageTab = ref('threats')

// Bulk selection
const selectedIps = ref(new Set())

const pageAllSelected = computed(() => {
  const items = result.value?.items || []
  return items.length > 0 && items.every(t => selectedIps.value.has(t.ip))
})

function toggleSelect(ip) {
  const s = new Set(selectedIps.value)
  s.has(ip) ? s.delete(ip) : s.add(ip)
  selectedIps.value = s
}

function togglePageSelect() {
  const items = result.value?.items || []
  const s = new Set(selectedIps.value)
  if (pageAllSelected.value) {
    items.forEach(t => s.delete(t.ip))
  } else {
    items.forEach(t => s.add(t.ip))
  }
  selectedIps.value = s
}

// Bulk report drawer
const bulkDrawer      = ref(false)
const bulkCategories  = ref([18, 22])
const bulkComment     = ref('Observed attacking honeypots (SSH brute-force, port scan, malware delivery). Reported by Mirage Honeypot Platform.')
const bulkSubmitting  = ref(false)
const bulkProgress    = ref(null)
const bulkToast       = ref(null)
let   bulkToastTimer  = null

const bulkCategoriesMap = {
  9:  'Open Proxy',
  14: 'Port Scan',
  15: 'Hacking',
  18: 'Brute-Force',
  20: 'Exploited Host',
  21: 'Web App Attack',
  22: 'SSH',
  23: 'IoT Targeted',
}

async function submitBulk() {
  if (!bulkCategories.value.length || !selectedIps.value.size) return
  bulkSubmitting.value = true
  bulkProgress.value   = { done: 0, total: selectedIps.value.size }

  try {
    const { data } = await api.post('/api/submit/bulk/ips', {
      ips:        [...selectedIps.value],
      categories: bulkCategories.value,
      comment:    bulkComment.value,
    })
    bulkProgress.value = { done: bulkProgress.value.total, total: bulkProgress.value.total }
    const submitted = data.submitted?.length || 0
    const skipped   = data.skipped?.length || 0
    const failed    = data.failed?.length || 0
    showBulkToast('success', `Submitted ${submitted} IPs${skipped ? `, ${skipped} skipped (already reported)` : ''}${failed ? `, ${failed} failed` : ''}`)
    selectedIps.value = new Set()
    bulkDrawer.value  = false
  } catch (e) {
    showBulkToast('error', e.response?.data?.detail || 'Bulk submission failed')
  } finally {
    bulkSubmitting.value = false
    bulkProgress.value   = null
  }
}

function showBulkToast(type, msg) {
  clearTimeout(bulkToastTimer)
  bulkToast.value = { type, msg }
  bulkToastTimer = setTimeout(() => { bulkToast.value = null }, 5000)
}

const form      = ref({ q: '', country: '', tag: '', min_score: null, max_score: null })
const result    = ref(null)
const loading   = ref(false)
const error     = ref(null)
const exporting = ref(false)

const selectedHours = ref(null)
const timeOpts = [
  { label: 'All',     hours: null },
  { label: 'Last 1h', hours: 1    },
  { label: 'Last 6h', hours: 6    },
  { label: 'Last 24h',hours: 24   },
  { label: 'Last 3d', hours: 72   },
  { label: 'Last 7d', hours: 168  },
  { label: 'Last 30d',hours: 720  },
]

function setTimeFilter(hours) {
  selectedHours.value = hours
  search(1)
}

const expandedIp    = ref(null)
const detailData    = ref(null)
const detailLoading = ref(false)
const detailCache   = new Map()
const detailTab     = ref('enrichment')

const timelineData    = ref(null)
const timelineLoading = ref(false)
const timelineCache   = new Map()

const narrativeData      = ref(null)
const narrativeLoading   = ref(false)
const narrativeGenerating = ref(false)
const narrativeError     = ref('')
const narrativeCache     = new Map()

const eventStats = ref(null)
const statsCache = new Map()

async function toggleDetail(ip) {
  if (expandedIp.value === ip) {
    expandedIp.value   = null
    detailData.value   = null
    timelineData.value = null
    narrativeData.value = null
    eventStats.value   = null
    detailTab.value    = 'enrichment'
    return
  }

  expandedIp.value    = ip
  detailData.value    = null
  timelineData.value  = null
  narrativeData.value = null
  narrativeGenerating.value = false
  narrativeError.value = ''
  detailTab.value     = 'enrichment'

  const enrichmentPromise = detailCache.has(ip)
    ? Promise.resolve(detailCache.get(ip))
    : api.get(`/api/threats/${ip}`).then(r => { detailCache.set(ip, r.data); return r.data })

  const statsPromise = statsCache.has(ip)
    ? Promise.resolve(statsCache.get(ip))
    : api.get(`/api/threats/${ip}/stats`).then(r => { statsCache.set(ip, r.data); return r.data })

  detailLoading.value = true
  try {
    const [enr, stats] = await Promise.all([enrichmentPromise, statsPromise])
    detailData.value = enr
    eventStats.value = stats
  } catch {
    detailData.value = null
    eventStats.value = null
  } finally {
    detailLoading.value = false
  }
}

async function loadNarrative(ip) {
  detailTab.value = 'narrative'
  narrativeError.value = ''
  if (narrativeCache.has(ip)) {
    narrativeData.value = narrativeCache.get(ip)
    return
  }
  narrativeLoading.value = true
  try {
    const { data } = await api.get(`/api/threats/${ip}/narrative`)
    narrativeCache.set(ip, data)
    narrativeData.value = data
  } catch {
    narrativeData.value = null
    narrativeCache.set(ip, null)
  } finally {
    narrativeLoading.value = false
  }
}

// On-demand: queue a narrative, then poll until the AI engine writes it.
async function generateNarrative(ip) {
  narrativeError.value = ''
  narrativeGenerating.value = true
  try {
    await api.post(`/api/threats/${ip}/narrative/generate`)
  } catch (e) {
    narrativeGenerating.value = false
    narrativeError.value = e?.response?.status === 409
      ? 'This IP has not been enriched yet - it must be enriched before a narrative can be generated.'
      : 'Could not queue narrative generation. Please try again.'
    return
  }
  // Poll up to ~90s (30 × 3s) for the narrative to appear.
  for (let attempt = 0; attempt < 30; attempt++) {
    await new Promise(r => setTimeout(r, 3000))
    // Analyst navigated away from this IP - stop polling.
    if (expandedIp.value !== ip || detailTab.value !== 'narrative') {
      narrativeGenerating.value = false
      return
    }
    try {
      const { data } = await api.get(`/api/threats/${ip}/narrative`)
      narrativeCache.set(ip, data)
      narrativeData.value = data
      narrativeGenerating.value = false
      return
    } catch { /* not ready yet - keep polling */ }
  }
  narrativeGenerating.value = false
  narrativeError.value = 'Still generating - check back in a moment (the AI engine may be busy or rate-limited).'
}

async function loadTimeline(ip) {
  detailTab.value = 'timeline'
  if (timelineCache.has(ip)) {
    timelineData.value = timelineCache.get(ip)
    return
  }
  timelineLoading.value = true
  try {
    const { data } = await api.get(`/api/threats/${ip}/timeline`)
    timelineCache.set(ip, data)
    timelineData.value = data
  } catch {
    timelineData.value = { ip, count: 0, events: [] }
  } finally {
    timelineLoading.value = false
  }
}

const _SOURCE_STYLES = {
  cowrie:   { dot: 'bg-accent-500',  badge: 'bg-accent-500/15 text-accent-400 border-accent-500/30'   },
  zeek:     { dot: 'bg-success-500', badge: 'bg-success-500/15 text-success-400 border-success-500/30' },
  dionaea:  { dot: 'bg-warning-500', badge: 'bg-warning-500/15 text-warning-400 border-warning-500/30' },
  honeyd:   { dot: 'bg-danger-500',  badge: 'bg-danger-500/15 text-danger-400 border-danger-500/30'   },
  suricata: { dot: 'bg-purple-500',  badge: 'bg-purple-500/15 text-purple-400 border-purple-500/30'   },
}

const timelineSensors = computed(() => {
  if (!timelineData.value?.events) return []
  return [...new Set(timelineData.value.events.map(e => e.source_type).filter(Boolean))]
})

function sourceStyle(src) {
  return _SOURCE_STYLES[src] ?? { dot: 'bg-gray-400', badge: 'bg-gray-200 dark:bg-surface-600 text-gray-500 dark:text-slate-400 border-gray-300 dark:border-slate-600' }
}

function eventLabel(ev) {
  const id = ev.eventid ?? ''
  if (id === 'cowrie.login.success')   return 'Login success'
  if (id === 'cowrie.login.failed')    return 'Login failed'
  if (id === 'cowrie.command.input')   return 'Command input'
  if (id === 'cowrie.session.connect') return 'Session connect'
  if (id === 'cowrie.session.closed')  return 'Session closed'
  if (id.startsWith('cowrie.'))        return id.replace('cowrie.', '')
  if (ev.source_type === 'suricata')   return ev.alert?.signature ?? 'IDS Alert'
  if (ev.source_type === 'zeek')       return ev.zeek_log_type ? `Zeek ${ev.zeek_log_type}` : 'Zeek event'
  if (ev.source_type === 'dionaea')    return 'Malware probe'
  if (ev.source_type === 'honeyd')     return 'Probe'
  return id || 'Event'
}

function eventDetail(ev) {
  const id = ev.eventid ?? ''
  if (id === 'cowrie.login.success' || id === 'cowrie.login.failed')
    return [ev.username, ev.password].filter(Boolean).join(' / ')
  if (id === 'cowrie.command.input')
    return ev.message ?? ''
  if (ev.source_type === 'suricata')
    return ev.alert?.category ?? `Severity ${ev.alert?.severity ?? '?'}`
  if (ev.dst_port)
    return `port ${ev.dst_port}${ev.protocol ? ' · ' + ev.protocol : ''}`
  return ''
}

function formatTs(ts) {
  if (!ts) return ''
  const d = new Date(ts)
  return d.toLocaleString('en-GB', { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' })
}

const isRepeatAttacker = computed(() => {
  const s = eventStats.value
  if (!s?.first_seen || !s?.last_seen) return false
  const diffHours = (new Date(s.last_seen) - new Date(s.first_seen)) / 3_600_000
  return diffHours > 24
})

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

function tacticColor(_tactic) {
  return 'bg-slate-500/15 text-slate-400 border-slate-500/20'
}

function mitreUrl(id) {
  if (!id) return '#'
  const parts = id.split('.')
  return parts.length === 2
    ? `https://attack.mitre.org/techniques/${parts[0]}/${parts[1]}/`
    : `https://attack.mitre.org/techniques/${id}/`
}

const _countryNames = new Intl.DisplayNames(['en'], { type: 'region' })
function countryName(code) {
  if (!code) return null
  try { return _countryNames.of(code.toUpperCase()) } catch { return code }
}

const identityFields = computed(() => {
  const d = detailData.value
  if (!d) return []
  const PLACEHOLDER = ['Offline Reputation', 'unknown', 'Unknown', '']
  const raw = [
    { label: 'IP',       value: d.ip },
    { label: 'Country',  value: countryName(d.country) },
    { label: 'City',     value: d.ipinfo_city },
    { label: 'Org',      value: d.org },
    { label: 'Hostname', value: d.hostname },
  ]
  return raw.filter(f => f.value && !PLACEHOLDER.includes(f.value))
})

const apiSignals = computed(() => {
  const d = detailData.value
  if (!d) return []
  return [
    {
      label: 'VT Malicious',
      value: d.vt_malicious != null ? `${d.vt_malicious} / ${d.vt_total ?? '?'}` : null,
      color: d.vt_malicious > 0 ? 'text-danger-400' : 'text-gray-800 dark:text-slate-200',
    },
    {
      label: 'Abuse Score',
      value: d.abuse_score != null ? `${d.abuse_score}%` : null,
      color: d.abuse_score >= 50 ? 'text-danger-400' : d.abuse_score >= 20 ? 'text-warning-400' : 'text-gray-800 dark:text-slate-200',
    },
    {
      label: 'GreyNoise',
      value: d.gn_classification ?? null,
      color: d.gn_classification === 'malicious' ? 'text-danger-400'
           : d.gn_classification === 'benign'    ? 'text-success-400'
           : 'text-gray-800 dark:text-slate-200',
    },
    {
      label: 'OTX Pulses',
      value: d.otx_pulse_count != null ? String(d.otx_pulse_count) : null,
      color: d.otx_pulse_count > 0 ? 'text-warning-400' : 'text-gray-800 dark:text-slate-200',
    },
  ]
})

async function search(page = 1) {
  loading.value = true
  error.value   = null
  expandedIp.value = null
  detailData.value  = null

  const params = { page, page_size: 20 }
  if (form.value.q)         params.q         = form.value.q
  if (form.value.country)   params.country   = form.value.country.toUpperCase()
  if (form.value.tag)       params.tag       = form.value.tag
  if (form.value.min_score != null) params.min_score = form.value.min_score
  if (form.value.max_score != null) params.max_score = form.value.max_score
  if (selectedHours.value != null)  params.hours     = selectedHours.value

  try {
    const { data } = await api.get('/api/threats/search', { params })
    result.value = data
  } catch {
    error.value = 'Search failed. Check your filters and try again.'
  } finally {
    loading.value = false
  }
}

function filterByTag(tag) {
  form.value.tag = tag
  expandedIp.value = null
  detailData.value = null
  search(1)
}

function clearForm() {
  form.value = { q: '', country: '', tag: '', min_score: null, max_score: null }
  selectedHours.value = null
  error.value = null
  search(1)
}

async function searchAndMaybeExpand(page = 1) {
  await search(page)
  if (result.value?.items?.length === 1) {
    toggleDetail(result.value.items[0].ip)
  }
}

onMounted(() => {
  const ip = route.query.ip
  if (ip) {
    form.value.q = ip
    searchAndMaybeExpand(1)
  } else {
    search(1)
  }
  loadSuppressedAndBlocked()
  loadQueue()
})

const suppressedIps  = ref(new Set())
const suppressMenuIp = ref(null)
const suppressOpts   = [
  { label: '24 hours',  hours: 24   },
  { label: '7 days',    hours: 168  },
  { label: '30 days',   hours: 720  },
  { label: 'Permanent', hours: 0    },
]

const blockedIps  = ref(new Set())
const blockPending = ref(null)

const actionMsg   = ref('')
const actionMsgOk = ref(true)
let   actionTimer = null

function showMsg(msg, ok = true) {
  actionMsg.value   = msg
  actionMsgOk.value = ok
  clearTimeout(actionTimer)
  actionTimer = setTimeout(() => { actionMsg.value = '' }, 3000)
}

async function loadSuppressedAndBlocked() {
  try {
    const [supResp, blkResp] = await Promise.all([
      api.get('/api/alerts/suppressed'),
      api.get('/api/blocklist/'),
    ])
    const now = Date.now()
    suppressedIps.value = new Set(
      supResp.data
        .filter(s => !s.suppressed_until || new Date(s.suppressed_until).getTime() > now)
        .map(s => s.ip)
    )
    blockedIps.value = new Set(blkResp.data.map(b => b.ip))
  } catch {}
}

async function suppressIp(ip, hours) {
  suppressMenuIp.value = null
  try {
    await api.post('/api/alerts/suppress', { ip, hours, reason: 'Reviewed via portal' })
    suppressedIps.value = new Set([...suppressedIps.value, ip])
    showMsg(hours === 0 ? 'Alerts permanently suppressed' : `Alerts suppressed for ${hours}h`, true)
  } catch {
    showMsg('Failed to suppress alerts', false)
  }
}

async function unsuppressIp(ip) {
  try {
    await api.delete(`/api/alerts/suppress/${ip}`)
    const next = new Set(suppressedIps.value)
    next.delete(ip)
    suppressedIps.value = next
    showMsg('Alert suppression removed', true)
  } catch {
    showMsg('Failed to remove suppression', false)
  }
}

async function blockIp(ip) {
  blockPending.value = ip
  try {
    const { data } = await api.post('/api/blocklist/', { ip, reason: 'Blocked via portal' })
    blockedIps.value = new Set([...blockedIps.value, ip])
    showMsg(data.firewall_enforced ? 'IP blocked and firewall rule applied' : 'IP added to blocklist (firewall sync pending)', data.firewall_enforced)
  } catch {
    showMsg('Failed to block IP', false)
  } finally {
    blockPending.value = null
  }
}

async function unblockIp(ip) {
  try {
    await api.delete(`/api/blocklist/${ip}`)
    const next = new Set(blockedIps.value)
    next.delete(ip)
    blockedIps.value = next
    showMsg('IP unblocked', true)
  } catch {
    showMsg('Failed to unblock IP', false)
  }
}

const enqueueIp  = ref('')
const enqueuing  = ref(false)
const enqueueMsg = ref('')
const enqueueOk  = ref(true)
const queueStats   = ref({ total: 0, enriched: 0, enrichment_failed: 0, enrichment_pending: 0, narrative_pending: 0 })
const queueLoading = ref(false)

async function loadQueue() {
  queueLoading.value = true
  try {
    const { data } = await api.get('/api/threats/queue')
    queueStats.value = data
  } catch { /* silently ignore */ } finally {
    queueLoading.value = false
  }
}


async function submitEnqueue() {
  const ip = enqueueIp.value.trim()
  if (!ip) return
  enqueuing.value = true
  enqueueMsg.value = ''
  try {
    await api.post(`/api/threats/${encodeURIComponent(ip)}/rescan`)
    enqueueMsg.value = `${ip} added to queue`
    enqueueOk.value = true
    enqueueIp.value = ''
    setTimeout(() => { enqueueMsg.value = '' }, 4000)
    loadQueue()
  } catch (e) {
    enqueueMsg.value = e.response?.data?.detail || 'Invalid IP or request failed'
    enqueueOk.value = false
  } finally {
    enqueuing.value = false
  }
}

const rescanPending = ref(null)
async function rescanIp(ip) {
  rescanPending.value = ip
  try {
    await api.post(`/api/threats/${ip}/rescan`)
    detailCache.delete(ip)
    showMsg('Re-scan queued - refresh in ~5 min', true)
  } catch {
    showMsg('Failed to queue re-scan', false)
  } finally {
    rescanPending.value = null
  }
}

const scoreBreakdown = computed(() => {
  const b = detailData.value?.score_breakdown
  if (!b) return []
  const rows = [
    { label: 'VirusTotal',    pts: b.vt            ?? 0, max: 25, barColor: 'bg-danger-500'  },
    { label: 'AbuseIPDB',     pts: b.abuseipdb     ?? 0, max: 25, barColor: 'bg-warning-500' },
    { label: 'MetaDefender',  pts: b.metadefender  ?? 0, max: 15, barColor: 'bg-cyan-500'    },
    { label: 'OTX',           pts: b.otx           ?? 0, max: 15, barColor: 'bg-accent-500'  },
    { label: 'GreyNoise',     pts: b.greynoise     ?? 0, max: 10, barColor: 'bg-success-500' },
    { label: 'MalwareBazaar', pts: b.malwarebazaar ?? 0, max: 5,  barColor: 'bg-purple-500'  },
    { label: 'Shodan CVEs',   pts: b.shodan        ?? 0, max: 5,  barColor: 'bg-orange-500'  },
  ]
  return rows.map(r => {
    const pts = Math.min(r.max, r.pts)   // cap display value at max
    return {
      ...r,
      pts,
      pct: r.max > 0 ? Math.min(100, Math.max(0, Math.round((Math.abs(pts) / r.max) * 100))) : 0,
      textColor: pts > 0
        ? r.barColor.replace('bg-', 'text-').replace('-500', '-400')
        : pts < 0 ? 'text-danger-400' : 'text-gray-400 dark:text-slate-500',
    }
  })
})

const stixExporting = ref(false)

async function exportStix() {
  stixExporting.value = true
  try {
    const params = {}
    if (form.value.min_score != null) params.min_score = form.value.min_score
    const response = await api.get('/api/stix/bundle', { params, responseType: 'blob' })
    const date = new Date().toISOString().slice(0, 10)
    const url = URL.createObjectURL(new Blob([response.data], { type: 'application/json' }))
    const a = document.createElement('a')
    a.href = url
    a.download = `mirage-stix-${date}.json`
    a.click()
    URL.revokeObjectURL(url)
  } catch {
    error.value = 'STIX export failed.'
  } finally {
    stixExporting.value = false
  }
}

async function exportCsv() {
  exporting.value = true
  try {
    const params = {}
    if (form.value.q)         params.q         = form.value.q
    if (form.value.country)   params.country   = form.value.country.toUpperCase()
    if (form.value.tag)       params.tag       = form.value.tag
    if (form.value.min_score != null) params.min_score = form.value.min_score
    if (form.value.max_score != null) params.max_score = form.value.max_score

    const response = await api.get('/api/threats/export', {
      params,
      responseType: 'blob',
    })

    const disposition = response.headers['content-disposition'] ?? ''
    const match = disposition.match(/filename="([^"]+)"/)
    const filename = match ? match[1] : 'mirage-threats.csv'

    const url = URL.createObjectURL(new Blob([response.data], { type: 'text/csv' }))
    const a = document.createElement('a')
    a.href = url
    a.download = filename
    a.click()
    URL.revokeObjectURL(url)
  } catch {
    error.value = 'Export failed. Try again.'
  } finally {
    exporting.value = false
  }
}

const pageRange = computed(() => {
  if (!result.value) return []
  const { page, pages } = result.value
  const delta = 2
  const start = Math.max(1, page - delta)
  const end   = Math.min(pages, page + delta)
  return Array.from({ length: end - start + 1 }, (_, i) => start + i)
})

function scoreClass(score) {
  if (score >= 80) return 'bg-danger-500/20 text-danger-400 border border-danger-500/30'
  if (score >= 60) return 'bg-warning-500/20 text-warning-400 border border-warning-500/30'
  return 'bg-success-500/20 text-success-400 border border-success-500/30'
}

function formatDate(ts) {
  if (!ts) return ''
  // Truncate microseconds to ms so all browsers parse it (.880777 → .880)
  const normalised = String(ts).replace(/(\.\d{3})\d+/, '$1')
  const d = new Date(normalised)
  if (isNaN(d.getTime()) || d.getFullYear() < 2000) return '-'
  return d.toLocaleDateString('en-GB', { year: 'numeric', month: 'short', day: 'numeric' })
}

function shortenSshBanner(banner) {
  if (!banner) return ''
  // SSH banners look like "SSH-2.0-libssh_0.9.4" or "SSH-2.0-Go-http-client".
  // Strip the "SSH-x.y-" prefix and truncate so the row stays compact;
  // the full string is in the title attribute for hover.
  const stripped = banner.replace(/^SSH-\d+(\.\d+)?-/, '')
  return stripped.length > 22 ? stripped.slice(0, 20) + '...' : stripped
}

// Raw IPs Drawer
const rawIpsOpen        = ref(false)
const rawIpsList        = ref([])
const rawIpsNextAfter   = ref(null)
const rawIpsTotal       = ref(null)
const rawIpsLoading     = ref(false)
const rawIpsDownloading = ref(false)
const rawIpsQuery       = ref('')
let   rawIpsDebounce    = null

async function rawIpsFetch(reset = false) {
  rawIpsLoading.value = true
  try {
    const params = { page_size: 50 }
    if (rawIpsQuery.value.trim()) params.q = rawIpsQuery.value.trim()
    if (!reset && rawIpsNextAfter.value)  params.after = rawIpsNextAfter.value
    const { data } = await api.get('/api/threats/raw-ips', { params })
    rawIpsList.value      = reset ? data.ips : [...rawIpsList.value, ...data.ips]
    rawIpsNextAfter.value = data.next_after
    if (data.total !== null && data.total !== undefined) rawIpsTotal.value = data.total
  } finally {
    rawIpsLoading.value = false
  }
}

async function rawIpsDownload() {
  rawIpsDownloading.value = true
  try {
    const { data } = await api.get('/api/threats/raw-ips/export', { responseType: 'blob' })
    const url  = URL.createObjectURL(new Blob([data], { type: 'text/csv' }))
    const link = document.createElement('a')
    link.href  = url
    link.download = 'attacker-ips.csv'
    link.click()
    URL.revokeObjectURL(url)
  } finally {
    rawIpsDownloading.value = false
  }
}

function rawIpsSearch() {
  clearTimeout(rawIpsDebounce)
  rawIpsDebounce = setTimeout(() => rawIpsFetch(true), 300)
}

function rawIpsLoadMore() {
  rawIpsFetch(false)
}

watch(rawIpsOpen, open => {
  if (open && !rawIpsList.value.length) rawIpsFetch(true)
})
</script>

<style scoped>
.drawer-enter-active,
.drawer-leave-active { transition: opacity 0.2s ease; }
.drawer-enter-active .relative,
.drawer-leave-active .relative { transition: transform 0.25s ease; }
.drawer-enter-from,
.drawer-leave-to { opacity: 0; }
.drawer-enter-from .relative,
.drawer-leave-to .relative { transform: translateX(100%); }
</style>
