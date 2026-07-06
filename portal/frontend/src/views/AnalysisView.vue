<template>
  <AppLayout>
    <div class="p-6 space-y-6">

      <!-- Header -->
      <div>
        <h1 class="text-2xl font-bold text-gray-900 dark:text-slate-100">AI Analysis</h1>
        <p class="text-gray-500 dark:text-slate-400 text-sm mt-0.5">Daily threat digest, per-IP narratives, and campaign summaries.</p>
      </div>

      <!-- Daily report panel -->
      <div class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 overflow-hidden">
        <div class="px-5 py-4 border-b border-gray-200 dark:border-slate-700 flex items-center justify-between">
          <h2 class="text-sm font-semibold text-gray-800 dark:text-slate-200">Daily Threat Digest</h2>
          <span v-if="report" class="text-xs text-gray-400 dark:text-slate-500">{{ report.report_date }}</span>
        </div>

        <div v-if="reportLoading" class="p-6 space-y-3">
          <div class="h-5 w-2/3 bg-gray-200 dark:bg-slate-700 rounded animate-pulse" />
          <div class="h-3 w-full bg-gray-200 dark:bg-slate-700 rounded animate-pulse" />
          <div class="h-3 w-5/6 bg-gray-200 dark:bg-slate-700 rounded animate-pulse" />
        </div>

        <div v-else-if="!report" class="px-5 py-12 text-center">
          <p class="text-gray-500 dark:text-slate-400 text-sm">No daily report yet.</p>
          <p class="text-gray-300 dark:text-slate-600 text-xs mt-1">The AI engine generates one report per day after its first analysis cycle.</p>
        </div>

        <div v-else class="p-5 space-y-4">
          <div class="flex items-start gap-3">
            <span class="flex-shrink-0 text-xs font-bold px-2 py-0.5 rounded-full mt-0.5" :class="riskClass(report.risk_level)">
              {{ report.risk_level.toUpperCase() }}
            </span>
            <p class="text-base font-semibold text-gray-900 dark:text-slate-100 leading-snug">{{ report.headline }}</p>
          </div>
          <div class="text-sm text-gray-700 dark:text-slate-300 leading-relaxed space-y-3">
            <p v-for="(para, i) in report.analysis.split('\n\n').filter(Boolean)" :key="i">{{ para }}</p>
          </div>
          <div v-if="report.ttps?.length" class="flex flex-wrap gap-1.5">
            <a
              v-for="ttp in report.ttps" :key="ttp.id"
              :href="mitreUrl(ttp.id)" target="_blank" rel="noopener noreferrer"
              :class="['text-[10px] px-2 py-0.5 rounded-full border font-mono cursor-pointer hover:opacity-80 transition', tacticColor(ttp.tactic)]"
              :title="ttp.tactic + ' - click to view on MITRE ATT&CK'"
            >{{ ttp.id }} · {{ ttp.name }}</a>
          </div>
          <div class="flex flex-wrap gap-4 pt-1 border-t border-gray-200 dark:border-slate-700">
            <div v-for="m in reportMeta" :key="m.label" class="space-y-0.5">
              <p class="text-[10px] text-gray-400 dark:text-slate-500 uppercase tracking-wider">{{ m.label }}</p>
              <p class="text-xs text-gray-700 dark:text-slate-300">{{ m.value }}</p>
            </div>
          </div>
        </div>
      </div>

      <!-- Narratives / Campaigns tabs -->
      <div class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 overflow-hidden">
        <div class="flex border-b border-gray-200 dark:border-slate-700">
          <button
            v-for="tab in tabs" :key="tab.key"
            @click="activeTab = tab.key; tabPage = 1; if (tab.key === 'campaigns') ipFilter = ''; loadTab()"
            class="px-5 py-3.5 text-sm font-medium transition border-b-2"
            :class="activeTab === tab.key
              ? 'border-accent-500 text-gray-900 dark:text-slate-100'
              : 'border-transparent text-gray-500 dark:text-slate-400 hover:text-gray-800 dark:hover:text-slate-200'"
          >{{ tab.label }}</button>

          <div class="ml-auto flex items-center px-4 gap-3">
            <template v-if="activeTab !== 'campaigns'">
              <div class="relative">
                <input
                  v-model="ipFilter"
                  @input="tabPage = 1; loadTab()"
                  type="text"
                  placeholder="Filter by IP..."
                  class="bg-gray-50 dark:bg-surface-700 border border-gray-300 dark:border-slate-600
                         text-xs text-gray-700 dark:text-slate-300 rounded-lg
                         pl-2 pr-6 py-1 w-36 focus:outline-none focus:border-accent-500 transition
                         placeholder-gray-300 dark:placeholder-slate-600"
                />
                <button
                  v-if="ipFilter"
                  @click="ipFilter = ''; tabPage = 1; loadTab()"
                  class="absolute right-1.5 top-1/2 -translate-y-1/2 text-gray-400 dark:text-slate-500 hover:text-gray-600 dark:hover:text-slate-300"
                  title="Clear"
                >✕</button>
              </div>
            </template>
            <label class="text-xs text-gray-400 dark:text-slate-500">Risk:</label>
            <select
              v-model="riskFilter" @change="tabPage = 1; loadTab()"
              class="bg-gray-50 dark:bg-surface-700 border border-gray-300 dark:border-slate-600
                     text-xs text-gray-700 dark:text-slate-300 rounded-lg
                     px-2 py-1 focus:outline-none focus:border-accent-500 transition"
            >
              <option value="">All</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
          </div>
        </div>

        <div class="p-5">
          <div v-if="tabLoading" class="space-y-3">
            <div v-for="i in 5" :key="i" class="h-28 bg-gray-200 dark:bg-slate-700 rounded animate-pulse" />
          </div>

          <div v-else-if="!tabResult || !tabResult.items.length"
               class="py-12 text-center text-gray-400 dark:text-slate-500 text-sm">
            <template v-if="activeTab === 'sigma'">
              No Sigma rules found{{ riskFilter ? ` for risk level "${riskFilter}"` : '' }}.
              <p class="text-xs mt-1">Enable rule generation by setting <code class="font-mono">SIGMA_ENABLED=true</code> in the AI engine environment.</p>
            </template>
            <template v-else>
              No {{ activeTab === 'narratives' ? 'narratives' : 'campaigns' }} found
              {{ riskFilter ? `for risk level "${riskFilter}"` : '' }}.
            </template>
          </div>

           <!-- Narratives -->
          <div v-else-if="activeTab === 'narratives'" class="space-y-3">
            <div
              v-for="item in tabResult.items"
              :key="item.ip + item.analyzed_at"
              class="border border-gray-200 dark:border-slate-700 overflow-hidden"
            >
              <!-- Card header row -->
              <div
                class="flex items-center gap-2 px-4 py-3 bg-gray-50 dark:bg-surface-700/50 flex-wrap cursor-pointer"
                @click="toggleExpand(item)"
              >
                <!-- Risk + confidence -->
                <span class="text-[10px] font-bold px-2 py-0.5 rounded-full flex-shrink-0" :class="riskClass(item.risk_level)">
                  {{ (item.risk_level ?? 'unknown').toUpperCase() }}
                </span>
                <span
                  v-if="item.confidence != null"
                  class="text-[10px] px-2 py-0.5 rounded-full flex-shrink-0 border"
                  :class="confidenceClass(item.confidence)"
                  title="AI confidence - how certain the model is based on evidence quality (100 = strong multi-source confirmation)"
                >{{ item.confidence }}% confidence</span>
                <span
                  v-if="item.false_positive_probability != null"
                  class="text-[10px] px-2 py-0.5 rounded-full flex-shrink-0 border"
                  :class="fpClass(item.false_positive_probability)"
                  title="False positive probability - likelihood this IP is benign (scanner/researcher). Low = real threat, High = probably noise"
                >{{ item.false_positive_probability }}% false positive</span>

                <!-- IP (clickable to threats page) -->
                <router-link
                  :to="`/threats`"
                  @click.stop
                  class="font-mono text-sm font-semibold text-accent-500 hover:text-accent-400 transition"
                  :title="`View threat detail for ${item.ip}`"
                >{{ item.ip }}</router-link>

                <!-- Enrichment pills -->
                <template v-if="item.enrichment">
                  <span v-if="item.enrichment.country"
                        class="text-[10px] px-1.5 py-0.5 rounded bg-gray-200 dark:bg-surface-600 text-gray-600 dark:text-slate-400">
                    {{ item.enrichment.country }}
                  </span>
                  <span v-if="item.enrichment.org"
                        class="text-[10px] text-gray-500 dark:text-slate-400 truncate max-w-[180px]"
                        :title="item.enrichment.org">
                    {{ item.enrichment.org }}
                  </span>
                  <span v-if="item.enrichment.threat_score != null"
                        class="text-[10px] px-1.5 py-0.5 rounded bg-gray-200 dark:bg-surface-600 text-gray-600 dark:text-slate-400"
                        title="Threat score">
                    Score {{ item.enrichment.threat_score }}
                  </span>
                  <span v-if="item.enrichment.vt_malicious"
                        class="text-[10px] px-1.5 py-0.5 rounded bg-gray-200 dark:bg-surface-600 text-gray-600 dark:text-slate-400"
                        title="VirusTotal malicious detections">
                    VT {{ item.enrichment.vt_malicious }}/{{ item.enrichment.vt_total }}
                  </span>
                  <span v-if="item.enrichment.abuse_score"
                        class="text-[10px] px-1.5 py-0.5 rounded bg-gray-200 dark:bg-surface-600 text-gray-600 dark:text-slate-400"
                        title="AbuseIPDB confidence score">
                    Abuse {{ item.enrichment.abuse_score }}%
                  </span>
                  <span v-if="item.enrichment.gn_classification === 'malicious'"
                        class="text-[10px] px-1.5 py-0.5 rounded bg-red-100 dark:bg-red-900/30 text-red-500 dark:text-red-400">
                    GreyNoise
                  </span>
                  <span v-if="item.enrichment.ipinfo_is_vpn"
                        class="text-[10px] px-1.5 py-0.5 rounded bg-orange-100 dark:bg-orange-900/30 text-orange-600 dark:text-orange-400">
                    VPN
                  </span>
                  <span
                    v-if="item.enrichment.mb_malware_families?.length"
                    class="text-[10px] px-1.5 py-0.5 rounded bg-red-100 dark:bg-red-900/30 text-red-600 dark:text-red-400 font-medium"
                    :title="'Malware: ' + item.enrichment.mb_malware_families.join(', ')"
                  >
                    {{ item.enrichment.mb_malware_families.slice(0, 2).join(', ') }}
                  </span>
                </template>

                <span class="ml-auto text-[10px] text-gray-300 dark:text-slate-600 flex-shrink-0">{{ timeAgo(item.analyzed_at) }}</span>
                <span class="text-gray-300 dark:text-slate-600 text-xs flex-shrink-0">{{ expandedKey === itemKey(item) ? '▾' : '▸' }}</span>
              </div>

              <!-- Expanded body -->
              <div v-if="expandedKey === itemKey(item)" class="px-4 py-4 space-y-4 border-t border-gray-100 dark:border-slate-700">

                <!-- Analysis text -->
                <p class="text-sm text-gray-700 dark:text-slate-300 leading-relaxed">{{ item.analysis }}</p>

                <!-- TTP badges -->
                <div v-if="item.ttps?.length" class="flex flex-wrap gap-1.5">
                  <a
                    v-for="ttp in item.ttps" :key="ttp.id"
                    :href="mitreUrl(ttp.id)" target="_blank" rel="noopener noreferrer"
                    :class="['text-[10px] px-2 py-0.5 rounded-full border font-mono cursor-pointer hover:opacity-80 transition', tacticColor(ttp.tactic)]"
                    :title="ttp.tactic + ' - click to view on MITRE ATT&CK'"
                  >{{ ttp.id }} · {{ ttp.name }}</a>
                </div>

                <!-- Sigma rule (if one exists for this IP) -->
                <div v-if="item.sigma_rule?.rule_yaml"
                     class="pt-2 border-t border-gray-100 dark:border-slate-700">
                  <div class="flex items-center justify-between mb-2 flex-wrap gap-2">
                    <button
                      @click.stop="toggleSigmaExpand(item)"
                      class="flex items-center gap-1.5 text-[10px] uppercase tracking-wider text-gray-500 dark:text-slate-400 hover:text-gray-700 dark:hover:text-slate-200 transition"
                    >
                      <span class="text-gray-400 dark:text-slate-500 text-xs">{{ sigmaExpandedKey === itemKey(item) ? '▾' : '▸' }}</span>
                      Sigma Detection Rule
                    </button>
                    <div class="flex items-center gap-1.5">
                      <button
                        @click.stop="copySigma(item.sigma_rule.rule_yaml, item.ip)"
                        class="inline-flex items-center gap-1 px-2.5 py-1 text-[10px] font-medium rounded-lg border transition
                               border-accent-400 text-accent-500 dark:text-accent-400
                               hover:bg-accent-50 dark:hover:bg-accent-900/20"
                        :title="`Copy Sigma rule for ${item.ip}`"
                      >
                        <svg class="w-3 h-3" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
                          <path stroke-linecap="round" stroke-linejoin="round" d="M9 5H7a2 2 0 00-2 2v12a2 2 0 002 2h10a2 2 0 002-2V7a2 2 0 00-2-2h-2M9 5a2 2 0 002 2h2a2 2 0 002-2M9 5a2 2 0 012-2h2a2 2 0 012 2"/>
                        </svg>
                        {{ copiedKey === itemKey(item) ? 'Copied!' : 'Copy' }}
                      </button>
                      <button
                        v-if="auth.canEdit"
                        @click.stop="downloadSigmaInline(item)"
                        class="inline-flex items-center gap-1 px-2.5 py-1 text-[10px] font-medium rounded-lg border transition
                               border-gray-300 dark:border-slate-600 text-gray-600 dark:text-slate-300
                               hover:border-accent-400 hover:text-accent-500 dark:hover:text-accent-400"
                      >
                        <svg class="w-3 h-3" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
                          <path stroke-linecap="round" stroke-linejoin="round" d="M4 16v1a3 3 0 003 3h10a3 3 0 003-3v-1m-4-4l-4 4m0 0l-4-4m4 4V4"/>
                        </svg>
                        Download
                      </button>
                    </div>
                  </div>
                  <pre v-if="sigmaExpandedKey === itemKey(item)"
                       class="px-4 py-3 text-[11px] font-mono text-green-400 dark:text-green-300
                              bg-gray-900 dark:bg-surface-900 overflow-x-auto rounded
                              whitespace-pre leading-relaxed max-h-96 overflow-y-auto">{{ item.sigma_rule.rule_yaml }}</pre>
                </div>

                <!-- Captured malware -->
                <div v-if="item.captured_malware?.length"
                     class="pt-2 border-t border-gray-100 dark:border-slate-700 space-y-2">
                  <p class="text-[10px] uppercase tracking-wider text-gray-400 dark:text-slate-500">
                    Captured Malware - {{ item.captured_malware.length }} file{{ item.captured_malware.length !== 1 ? 's' : '' }}
                  </p>
                  <div class="space-y-1">
                    <div v-for="f in item.captured_malware" :key="f.sha256"
                         class="flex items-center gap-2 text-xs font-mono">
                      <span class="w-2 h-2 rounded-full flex-shrink-0"
                            :class="f.known_malware ? 'bg-red-500' : 'bg-gray-400 dark:bg-slate-600'" />
                      <span class="text-red-500 dark:text-red-400 font-medium flex-shrink-0">
                        {{ f.mb_malware_family || 'Unknown' }}
                      </span>
                      <span class="text-gray-400 dark:text-slate-500 flex-shrink-0">{{ f.mb_file_type || '-' }}</span>
                      <span v-if="f.vt_total_engines" class="text-gray-400 dark:text-slate-500 flex-shrink-0">
                        VT {{ f.vt_detection_count }}/{{ f.vt_total_engines }}
                      </span>
                      <span class="text-gray-300 dark:text-slate-700 truncate">{{ f.sha256?.slice(0, 16) }}...</span>
                    </div>
                  </div>
                </div>

                <!-- Enrichment detail grid -->
                <div v-if="item.enrichment" class="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-4 gap-x-6 gap-y-2 pt-2 border-t border-gray-100 dark:border-slate-700">
                  <div v-for="[label, value] in enrichmentRows(item.enrichment)" :key="label">
                    <p class="text-[10px] text-gray-400 dark:text-slate-500 uppercase tracking-wider mb-0.5">{{ label }}</p>
                    <p class="text-xs text-gray-700 dark:text-slate-300 font-mono">{{ value }}</p>
                  </div>
                </div>

                <!-- Model + timestamp footer -->
                <div class="flex items-center gap-4 pt-1 text-[10px] text-gray-300 dark:text-slate-600">
                  <span>Model: {{ item.model || '-' }}</span>
                  <span>Analyzed: {{ formatTime(item.analyzed_at) }}</span>
                </div>
              </div>
            </div>
          </div>

           <!-- Campaigns -->
          <div v-else-if="activeTab === 'campaigns'" class="space-y-3">
            <div
              v-for="item in tabResult.items"
              :key="item.group_key + item.analyzed_at"
              class="border border-gray-200 dark:border-slate-700 overflow-hidden"
            >
              <!-- Campaign header -->
              <div
                class="flex items-center gap-2 px-4 py-3 bg-gray-50 dark:bg-surface-700/50 flex-wrap cursor-pointer"
                @click="toggleExpand(item)"
              >
                <span class="text-[10px] font-bold px-2 py-0.5 rounded-full flex-shrink-0" :class="riskClass(item.risk_level)">
                  {{ (item.risk_level ?? 'unknown').toUpperCase() }}
                </span>
                <span
                  v-if="item.confidence != null"
                  class="text-[10px] px-1.5 py-0.5 rounded-full flex-shrink-0 border"
                  :class="confidenceClass(item.confidence)"
                >{{ item.confidence }}% conf</span>
                <span
                  v-if="item.false_positive_probability != null"
                  class="text-[10px] px-1.5 py-0.5 rounded-full flex-shrink-0 border"
                  :class="fpClass(item.false_positive_probability)"
                  :title="`False positive probability: ${item.false_positive_probability}%`"
                >{{ item.false_positive_probability }}% FP</span>

                <!-- Country + tag parsed from group_key -->
                <span v-if="campaignCountry(item)" class="text-[10px] px-1.5 py-0.5 rounded bg-gray-200 dark:bg-surface-600 text-gray-600 dark:text-slate-400">
                  {{ campaignCountry(item) }}
                </span>
                <span class="text-sm font-semibold text-gray-800 dark:text-slate-200 font-mono">{{ campaignTag(item) }}</span>
                <span class="text-xs text-gray-400 dark:text-slate-500">{{ item.input_count }} IPs</span>
                <span class="ml-auto text-[10px] text-gray-300 dark:text-slate-600 flex-shrink-0">{{ timeAgo(item.analyzed_at) }}</span>
                <span class="text-gray-300 dark:text-slate-600 text-xs flex-shrink-0">{{ expandedKey === itemKey(item) ? '▾' : '▸' }}</span>
              </div>

              <!-- Expanded body -->
              <div v-if="expandedKey === itemKey(item)" class="px-4 py-4 space-y-4 border-t border-gray-100 dark:border-slate-700">
                <p class="text-sm text-gray-700 dark:text-slate-300 leading-relaxed">{{ item.analysis }}</p>

                <div v-if="item.ttps?.length" class="flex flex-wrap gap-1.5">
                  <a
                    v-for="ttp in item.ttps" :key="ttp.id"
                    :href="mitreUrl(ttp.id)" target="_blank" rel="noopener noreferrer"
                    :class="['text-[10px] px-2 py-0.5 rounded-full border font-mono cursor-pointer hover:opacity-80 transition', tacticColor(ttp.tactic)]"
                    :title="ttp.tactic + ' - click to view on MITRE ATT&CK'"
                  >{{ ttp.id }} · {{ ttp.name }}</a>
                </div>

                <details v-if="item.ips?.length" class="group">
                  <summary class="text-[10px] text-gray-400 dark:text-slate-500 cursor-pointer hover:text-gray-600 dark:hover:text-slate-400 transition list-none">
                    <span class="group-open:hidden">Show {{ item.ips.length }} IPs ▸</span>
                    <span class="hidden group-open:inline">Hide IPs ▾</span>
                  </summary>
                  <div class="mt-2 flex flex-wrap gap-1.5">
                    <span
                      v-for="ip in item.ips" :key="ip"
                      class="font-mono text-[10px] px-1.5 py-0.5 rounded
                             bg-gray-100 dark:bg-surface-600
                             text-gray-600 dark:text-slate-400
                             border border-gray-300 dark:border-slate-600"
                    >{{ ip }}</span>
                  </div>
                </details>

                <div class="flex items-center gap-4 pt-1 text-[10px] text-gray-300 dark:text-slate-600">
                  <span>Model: {{ item.model || '-' }}</span>
                  <span>Analyzed: {{ formatTime(item.analyzed_at) }}</span>
                </div>
              </div>
            </div>
          </div>

           <!-- Sigma Rules -->
          <div v-else-if="activeTab === 'sigma'" class="space-y-3">
            <!-- Bulk download toolbar -->
            <div class="flex items-center justify-between px-1 pb-2 flex-wrap gap-2">
              <span class="text-xs text-gray-500 dark:text-slate-400">
                {{ tabResult.total }} rule{{ tabResult.total !== 1 ? 's' : '' }}
                {{ riskFilter ? `(risk: ${riskFilter})` : '(all risk levels)' }}
              </span>
              <div class="relative" v-click-outside="() => bulkMenuOpen = false">
                <button
                  @click="bulkMenuOpen = !bulkMenuOpen"
                  :disabled="bulkDownloading || tabResult.total === 0"
                  class="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border transition
                         border-accent-400 text-accent-500 dark:text-accent-400
                         hover:bg-accent-50 dark:hover:bg-accent-900/20
                         disabled:opacity-50 disabled:cursor-not-allowed"
                >
                  <svg class="w-3.5 h-3.5" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
                    <path stroke-linecap="round" stroke-linejoin="round" d="M4 16v1a3 3 0 003 3h10a3 3 0 003-3v-1m-4-4l-4 4m0 0l-4-4m4 4V4"/>
                  </svg>
                  {{ bulkDownloading ? 'Preparing...' : 'Download All' }}
                  <svg class="w-3 h-3 ml-0.5" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
                    <path stroke-linecap="round" stroke-linejoin="round" d="M19 9l-7 7-7-7" />
                  </svg>
                </button>
                <div v-if="bulkMenuOpen"
                     class="absolute right-0 mt-1 w-56 bg-white dark:bg-surface-800
                            border border-gray-200 dark:border-slate-700 rounded-lg shadow-lg z-20 overflow-hidden">
                  <button
                    @click="downloadAllSigma('zip')"
                    class="w-full text-left px-3 py-2 text-xs hover:bg-gray-50 dark:hover:bg-surface-700 transition"
                  >
                    <div class="font-semibold text-gray-800 dark:text-slate-200">ZIP archive</div>
                    <div class="text-[10px] text-gray-400 dark:text-slate-500 mt-0.5">One .yml file per rule</div>
                  </button>
                  <button
                    @click="downloadAllSigma('yaml')"
                    class="w-full text-left px-3 py-2 text-xs hover:bg-gray-50 dark:hover:bg-surface-700 transition border-t border-gray-100 dark:border-slate-700"
                  >
                    <div class="font-semibold text-gray-800 dark:text-slate-200">Single YAML</div>
                    <div class="text-[10px] text-gray-400 dark:text-slate-500 mt-0.5">All rules concatenated with '---'</div>
                  </button>
                </div>
              </div>
            </div>

            <div
              v-for="item in tabResult.items"
              :key="item.ip + item.analyzed_at"
              class="border border-gray-200 dark:border-slate-700 overflow-hidden"
            >
              <!-- Rule header -->
              <div
                class="flex items-center gap-2 px-4 py-3 bg-gray-50 dark:bg-surface-700/50 flex-wrap cursor-pointer"
                @click="toggleExpand(item)"
              >
                <span class="text-[10px] font-bold px-2 py-0.5 rounded-full flex-shrink-0" :class="riskClass(item.risk_level)">
                  {{ (item.risk_level ?? 'unknown').toUpperCase() }}
                </span>
                <span class="text-xs font-mono font-semibold text-gray-800 dark:text-slate-200">{{ item.ip }}</span>
                <div v-if="item.ttps?.length" class="flex flex-wrap gap-1">
                  <span
                    v-for="ttp in item.ttps.slice(0, 3)" :key="ttp.id"
                    class="text-[10px] px-1.5 py-0.5 rounded-full border font-mono"
                    :class="tacticColor(ttp.tactic)"
                  >{{ ttp.id }}</span>
                  <span v-if="item.ttps.length > 3" class="text-[10px] text-gray-400 dark:text-slate-500 self-center">+{{ item.ttps.length - 3 }}</span>
                </div>
                <span class="ml-auto text-[10px] text-gray-300 dark:text-slate-600 flex-shrink-0">{{ timeAgo(item.analyzed_at) }}</span>
                <span class="text-gray-300 dark:text-slate-600 text-xs flex-shrink-0">{{ expandedKey === itemKey(item) ? '▾' : '▸' }}</span>
              </div>

              <!-- Expanded: YAML + download -->
              <div v-if="expandedKey === itemKey(item)" class="border-t border-gray-100 dark:border-slate-700">
                <div class="flex items-center justify-between px-4 py-2 bg-gray-50 dark:bg-surface-700/30">
                  <span class="text-[10px] text-gray-400 dark:text-slate-500 uppercase tracking-wider font-semibold">Sigma YAML</span>
                  <button
                    v-if="auth.canEdit"
                    @click.stop="downloadSigma(item)"
                    class="inline-flex items-center gap-1 px-2.5 py-1 text-[10px] font-medium rounded-lg border transition
                           border-accent-400 text-accent-500 dark:text-accent-400
                           hover:bg-accent-50 dark:hover:bg-accent-900/20"
                  >
                    <svg class="w-3 h-3" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
                      <path stroke-linecap="round" stroke-linejoin="round" d="M4 16v1a3 3 0 003 3h10a3 3 0 003-3v-1m-4-4l-4 4m0 0l-4-4m4 4V4"/>
                    </svg>
                    Download .yml
                  </button>
                </div>
                <pre class="px-4 py-4 text-[11px] font-mono text-green-400 dark:text-green-300
                             bg-gray-900 dark:bg-surface-900 overflow-x-auto
                             whitespace-pre leading-relaxed max-h-96 overflow-y-auto">{{ item.rule_yaml }}</pre>
              </div>
            </div>
          </div>

          <!-- Pagination -->
          <div v-if="tabResult && tabResult.pages > 1" class="mt-4 flex items-center justify-between">
            <button
              @click="tabPage--; loadTab()" :disabled="tabPage <= 1"
              class="px-3 py-1.5 text-xs text-gray-500 dark:text-slate-400
                     border border-gray-300 dark:border-slate-600 rounded-lg
                     hover:text-gray-800 dark:hover:text-slate-200
                     hover:border-gray-400 dark:hover:border-slate-500
                     disabled:opacity-30 disabled:cursor-not-allowed transition"
            >← Prev</button>
            <span class="text-xs text-gray-400 dark:text-slate-500">
              Page {{ tabResult.page }} of {{ tabResult.pages }} ({{ tabResult.total }} total)
            </span>
            <button
              @click="tabPage++; loadTab()" :disabled="tabPage >= tabResult.pages"
              class="px-3 py-1.5 text-xs text-gray-500 dark:text-slate-400
                     border border-gray-300 dark:border-slate-600 rounded-lg
                     hover:text-gray-800 dark:hover:text-slate-200
                     hover:border-gray-400 dark:hover:border-slate-500
                     disabled:opacity-30 disabled:cursor-not-allowed transition"
            >Next →</button>
          </div>
        </div>
      </div>

      <!-- Score legend -->
      <div class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 p-4">
        <p class="text-xs font-semibold text-gray-500 dark:text-slate-400 uppercase tracking-wider mb-3">Score Reference</p>
        <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4 text-xs text-gray-500 dark:text-slate-400">
          <div>
            <p class="font-semibold text-gray-700 dark:text-slate-200 mb-1">Risk Level</p>
            <p><span class="text-green-500 font-medium">Low</span> - isolated or likely automated noise, no significant indicators</p>
            <p><span class="text-yellow-500 font-medium">Medium</span> - some suspicious behavior, worth monitoring</p>
            <p><span class="text-orange-500 font-medium">High</span> - active exploitation attempts or confirmed malicious patterns</p>
            <p><span class="text-red-500 font-medium">Critical</span> - targeted attack, malware delivery, or APT indicators</p>
          </div>
          <div>
            <p class="font-semibold text-gray-700 dark:text-slate-200 mb-1">Confidence Score (0-100)</p>
            <p>How certain the AI is about its assessment based on the volume and consistency of evidence.</p>
            <p class="mt-1"><span class="text-green-500 font-medium">80-100</span> Strong evidence &nbsp;·&nbsp; <span class="text-yellow-500 font-medium">50-79</span> Moderate &nbsp;·&nbsp; <span class="text-red-500 font-medium">&lt; 50</span> Limited data</p>
          </div>
          <div>
            <p class="font-semibold text-gray-700 dark:text-slate-200 mb-1">False Positive Probability (0-100)</p>
            <p>Estimated likelihood that the activity is benign (scanner, researcher, misconfigured device).</p>
            <p class="mt-1"><span class="text-green-500 font-medium">&lt; 20</span> Likely malicious &nbsp;·&nbsp; <span class="text-yellow-500 font-medium">20-60</span> Uncertain &nbsp;·&nbsp; <span class="text-red-500 font-medium">&gt; 60</span> Possibly benign</p>
          </div>
          <div>
            <p class="font-semibold text-gray-700 dark:text-slate-200 mb-1">TTPs (MITRE ATT&amp;CK)</p>
            <p>Tactics, Techniques &amp; Procedures mapped to the MITRE ATT&amp;CK framework. IDs starting with <span class="font-mono">T</span> are techniques (e.g. T1110 = Brute Force). Look them up at <span class="font-mono">attack.mitre.org</span>.</p>
          </div>
          <div>
            <p class="font-semibold text-gray-700 dark:text-slate-200 mb-1">Campaign Summary</p>
            <p>Aggregated AI narrative across multiple attackers sharing similar patterns, infrastructure, or timing - indicating a coordinated campaign rather than isolated scans.</p>
          </div>
          <div>
            <p class="font-semibold text-gray-700 dark:text-slate-200 mb-1">Threat Narrative</p>
            <p>Per-IP AI analysis combining honeypot activity, enrichment data, IDS signatures, and threat intelligence into a plain-language assessment of attacker intent and capability.</p>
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
import { useAuthStore } from '../stores/auth.js'

const auth = useAuthStore()

// Daily report

const report        = ref(null)
const reportLoading = ref(true)

async function fetchReport() {
  reportLoading.value = true
  try {
    const { data } = await api.get('/api/reports/latest')
    report.value = data
  } catch (e) {
    if (e.response?.status !== 404) console.error('[Analysis] Failed to load daily report:', e)
    report.value = null
  } finally {
    reportLoading.value = false
  }
}

const reportMeta = computed(() => {
  const r = report.value
  if (!r) return []
  return [
    { label: 'High+Critical IPs', value: r.top_ip_count ?? '-' },
    { label: 'Narratives',        value: r.input_narratives ?? '-' },
    { label: 'Campaigns',         value: r.input_campaigns ?? '-' },
    { label: 'Generated',         value: r.analyzed_at ? formatTime(r.analyzed_at) : '-' },
  ]
})

// Tab state

const tabs = [
  { key: 'narratives', label: 'IP Narratives' },
  { key: 'campaigns',  label: 'Campaign Summaries' },
  { key: 'sigma',      label: 'Sigma Rules' },
]

const activeTab        = ref('narratives')
const riskFilter       = ref('')
const ipFilter         = ref('')
const tabPage          = ref(1)
const tabResult        = ref(null)
const tabLoading       = ref(false)
const expandedKey      = ref(null)
const sigmaExpandedKey = ref(null)
const copiedKey        = ref(null)
const bulkMenuOpen     = ref(false)
const bulkDownloading  = ref(false)

function itemKey(item) {
  return item.ip ? `${item.ip}|${item.analyzed_at}` : `${item.group_key}|${item.analyzed_at}`
}

function toggleExpand(item) {
  const k = itemKey(item)
  expandedKey.value = expandedKey.value === k ? null : k
}

async function loadTab() {
  tabLoading.value = true
  expandedKey.value = null
  const endpointMap = { narratives: '/api/analysis/narratives', campaigns: '/api/analysis/campaigns', sigma: '/api/analysis/sigma' }
  const endpoint = endpointMap[activeTab.value]
  const params = { page: tabPage.value, page_size: 10 }
  if (riskFilter.value) params.risk_level = riskFilter.value
  if (ipFilter.value && activeTab.value !== 'campaigns') params.ip = ipFilter.value.trim()
  try {
    const { data } = await api.get(endpoint, { params })
    tabResult.value = data
  } catch (e) {
    console.error(`[Analysis] Failed to load tab "${activeTab.value}":`, e)
    tabResult.value = null
  } finally {
    tabLoading.value = false
  }
}

// Enrichment helpers

function enrichmentRows(e) {
  if (!e) return []
  const rows = []
  if (e.ipinfo_city)       rows.push(['City',       e.ipinfo_city])
  if (e.org)               rows.push(['Org / ASN',  e.org])
  if (e.otx_pulse_count)   rows.push(['OTX pulses', e.otx_pulse_count])
  if (e.gn_name)           rows.push(['GreyNoise',  e.gn_name])
  if (e.shodan_ports?.length) rows.push(['Open ports', e.shodan_ports.slice(0, 8).join(', ')])
  if (e.shodan_vulns?.length) rows.push(['CVEs',      e.shodan_vulns.slice(0, 4).join(', ')])
  if (e.mb_malware_families?.length) rows.push(['Malware families', e.mb_malware_families.slice(0, 3).join(', ')])
  if (e.threat_tags?.length) rows.push(['Threat tags', e.threat_tags.slice(0, 4).join(', ')])
  return rows
}

function campaignCountry(item) {
  return item.group_key?.split(':')[0] || null
}

function campaignTag(item) {
  const parts = item.group_key?.split(':') || []
  return parts.length > 1 ? parts.slice(1).join(':') : item.group_key
}

// Style helpers

function scoreClass(score) {
  if (score >= 80) return 'bg-red-100 dark:bg-red-900/30 text-red-600 dark:text-red-400'
  if (score >= 60) return 'bg-orange-100 dark:bg-orange-900/30 text-orange-600 dark:text-orange-400'
  if (score >= 30) return 'bg-yellow-100 dark:bg-yellow-900/20 text-yellow-700 dark:text-yellow-400'
  return 'bg-gray-100 dark:bg-surface-600 text-gray-500 dark:text-slate-400'
}

function confidenceClass(score) {
  if (score >= 75) return 'bg-success-500/15 text-success-400 border-success-500/30'
  if (score >= 50) return 'bg-warning-500/15 text-warning-400 border-warning-500/30'
  return 'bg-gray-100 dark:bg-surface-600 text-gray-400 dark:text-slate-500 border-gray-300 dark:border-slate-600'
}

function fpClass(score) {
  // Low FP = good (likely real threat) → green. High FP = suspicious (likely benign) → amber/red.
  if (score <= 25) return 'bg-success-500/15 text-success-400 border-success-500/30'
  if (score <= 60) return 'bg-warning-500/15 text-warning-400 border-warning-500/30'
  return 'bg-orange-500/15 text-orange-400 border-orange-500/30'
}

function riskClass(level) {
  const map = {
    critical: 'bg-danger-500/20 text-danger-400 border border-danger-500/30',
    high:     'bg-warning-500/20 text-warning-400 border border-warning-500/30',
    medium:   'bg-orange-500/20 text-orange-400 border border-orange-500/30',
    low:      'bg-success-500/20 text-success-400 border border-success-500/30',
  }
  return map[level] ?? 'bg-gray-100 dark:bg-slate-700 text-gray-500 dark:text-slate-400 border border-gray-300 dark:border-slate-600'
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

function timeAgo(ts) {
  if (!ts) return ''
  const diff = Math.floor((Date.now() - new Date(ts).getTime()) / 1000)
  if (diff < 60)    return `${diff}s ago`
  if (diff < 3600)  return `${Math.floor(diff / 60)}m ago`
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`
  return `${Math.floor(diff / 86400)}d ago`
}

function formatTime(ts) {
  if (!ts) return ''
  return new Date(ts).toLocaleString('en-GB', {
    year: 'numeric', month: 'short', day: 'numeric',
    hour: '2-digit', minute: '2-digit',
  })
}

function downloadSigma(item) {
  const blob = new Blob([item.rule_yaml || ''], { type: 'text/yaml' })
  const url  = URL.createObjectURL(blob)
  const a    = document.createElement('a')
  a.href     = url
  a.download = `mirage-sigma-${item.ip?.replace(/\./g, '_') || 'rule'}.yml`
  a.click()
  URL.revokeObjectURL(url)
}

function downloadSigmaInline(item) {
  // Same as downloadSigma but for the narrative card where the YAML lives at item.sigma_rule.rule_yaml
  const blob = new Blob([item.sigma_rule?.rule_yaml || ''], { type: 'text/yaml' })
  const url  = URL.createObjectURL(blob)
  const a    = document.createElement('a')
  a.href     = url
  a.download = `mirage-sigma-${item.ip?.replace(/\./g, '_') || 'rule'}.yml`
  a.click()
  URL.revokeObjectURL(url)
}

function toggleSigmaExpand(item) {
  const k = itemKey(item)
  sigmaExpandedKey.value = sigmaExpandedKey.value === k ? null : k
}

async function copySigma(yamlText, ip) {
  if (!yamlText) return
  try {
    await navigator.clipboard.writeText(yamlText)
  } catch {
    // Fallback for older browsers / non-HTTPS contexts
    const ta = document.createElement('textarea')
    ta.value = yamlText
    ta.style.position = 'fixed'
    ta.style.opacity = '0'
    document.body.appendChild(ta)
    ta.select()
    try { document.execCommand('copy') } catch {}
    document.body.removeChild(ta)
  }
  // Briefly show "Copied!" feedback on the matching narrative card
  const matchingKey = tabResult.value?.items?.find(i => i.ip === ip)
  if (matchingKey) {
    copiedKey.value = itemKey(matchingKey)
    setTimeout(() => { copiedKey.value = null }, 1500)
  }
}

async function downloadAllSigma(fmt) {
  bulkMenuOpen.value = false
  bulkDownloading.value = true
  try {
    const params = { format: fmt }
    if (riskFilter.value) params.risk_level = riskFilter.value
    const { data, headers } = await api.get('/api/analysis/sigma/bundle', {
      params,
      responseType: 'blob',
    })
    const blob = new Blob([data], {
      type: headers['content-type'] || (fmt === 'zip' ? 'application/zip' : 'application/x-yaml'),
    })
    const url = URL.createObjectURL(blob)
    const a   = document.createElement('a')
    a.href    = url
    // Pull filename from Content-Disposition if the server provided one
    const cd = headers['content-disposition'] || ''
    const m  = cd.match(/filename="([^"]+)"/)
    a.download = m ? m[1] : `mirage-sigma-bundle.${fmt === 'zip' ? 'zip' : 'yml'}`
    a.click()
    URL.revokeObjectURL(url)
  } catch (e) {
    console.error('[Analysis] Sigma bulk download failed:', e)
    alert('Failed to download Sigma bundle. Check the console for details.')
  } finally {
    bulkDownloading.value = false
  }
}

// Click-outside directive for the bulk download dropdown
const vClickOutside = {
  mounted(el, binding) {
    el._clickOutside = (event) => {
      if (!(el === event.target || el.contains(event.target))) {
        binding.value(event)
      }
    }
    document.addEventListener('click', el._clickOutside)
  },
  unmounted(el) {
    document.removeEventListener('click', el._clickOutside)
  },
}

// Lifecycle

onMounted(() => {
  fetchReport()
  loadTab()
})
</script>
