<template>
  <div class="flex flex-col h-full bg-gray-50 dark:bg-surface-900 overflow-hidden">

    <!-- Header -->
    <div class="px-6 py-4 bg-white dark:bg-surface-800 border-b border-gray-200 dark:border-slate-700 shrink-0">
      <div class="flex items-center justify-between">
        <div>
          <h1 class="text-xl font-semibold text-gray-900 dark:text-slate-100">IOC Reporting</h1>
          <p class="text-sm text-gray-500 dark:text-slate-400 mt-0.5">
            Review and submit attacker IPs to AbuseIPDB · malware hashes to MalwareBazaar
          </p>
        </div>
        <!-- Tab switcher -->
        <div class="flex gap-1 bg-gray-100 dark:bg-surface-700 rounded-lg p-1">
          <button v-for="tab in tabs" :key="tab.id"
            @click="activeTab = tab.id"
            class="px-4 py-1.5 rounded-md text-sm font-medium transition"
            :class="activeTab === tab.id
              ? 'bg-white dark:bg-surface-600 text-gray-900 dark:text-slate-100 shadow-sm'
              : 'text-gray-500 dark:text-slate-400 hover:text-gray-700 dark:hover:text-slate-200'">
            {{ tab.label }}
            <span v-if="tab.id === 'history' && historyTotal"
              class="ml-1.5 text-xs bg-accent-500/20 text-accent-400 rounded px-1">
              {{ historyTotal }}
            </span>
          </button>
        </div>
      </div>
    </div>

    <!-- IP Candidates Tab -->
    <div v-if="activeTab === 'ips'" class="flex-1 overflow-hidden flex flex-col">
      <!-- Toolbar -->
      <div class="px-6 py-3 bg-white dark:bg-surface-800 border-b border-gray-200 dark:border-slate-700 flex items-center gap-3 shrink-0">
        <div class="flex items-center gap-2 text-sm text-gray-500 dark:text-slate-400">
          <span>Min score:</span>
          <select v-model="ipMinScore" @change="loadIps(1)"
            class="text-xs px-2 py-1 rounded border border-gray-300 dark:border-slate-600 bg-white dark:bg-surface-700 text-gray-700 dark:text-slate-200">
            <option :value="40">40+</option>
            <option :value="60">60+</option>
            <option :value="75">75+</option>
            <option :value="90">90+</option>
          </select>
        </div>
        <div class="flex items-center gap-2 ml-auto text-sm text-gray-500 dark:text-slate-400">
          <span v-if="ipTotal !== null">{{ ipTotal.toLocaleString() }} IPs</span>
          <label class="flex items-center gap-1.5 cursor-pointer">
            <input type="checkbox" v-model="hideReported" @change="loadIps(1)" class="rounded"/>
            <span>Hide reported</span>
          </label>
          <label class="flex items-center gap-1.5 cursor-pointer">
            <input type="checkbox" v-model="hideScanners" @change="loadIps(1)" class="rounded"/>
            <span>Hide scanners</span>
          </label>
          <button v-if="selectedReportIps.size > 0"
            @click="bulkDrawer = true"
            class="px-3 py-1.5 text-xs font-medium rounded-lg bg-accent-500 hover:bg-accent-600 text-white transition flex items-center gap-1.5">
            <svg class="w-3.5 h-3.5" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
              <path stroke-linecap="round" stroke-linejoin="round" d="M3 16.5v2.25A2.25 2.25 0 005.25 21h13.5A2.25 2.25 0 0021 18.75V16.5m-13.5-9L12 3m0 0l4.5 4.5M12 3v13.5"/>
            </svg>
            Report Selected ({{ selectedReportIps.size }})
          </button>
        </div>
      </div>

      <!-- IP Table -->
      <div class="flex-1 overflow-auto">
        <div v-if="ipLoading && !ipItems.length" class="flex items-center justify-center h-32">
          <svg class="w-5 h-5 animate-spin text-accent-400" fill="none" viewBox="0 0 24 24">
            <circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4"/>
            <path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8v8z"/>
          </svg>
        </div>
        <table v-else class="w-full text-sm">
          <thead class="sticky top-0 bg-gray-50 dark:bg-surface-800 border-b border-gray-200 dark:border-slate-700">
            <tr>
              <th class="px-3 py-2.5 w-8">
                <input type="checkbox" class="rounded text-accent-500"
                  :checked="pageAllSelectedReport"
                  @change="togglePageSelectReport"
                  title="Select all on this page"
                />
              </th>
              <th class="text-left px-4 py-2.5 text-xs font-medium text-gray-500 dark:text-slate-400 uppercase tracking-wide">IP</th>
              <th class="text-left px-4 py-2.5 text-xs font-medium text-gray-500 dark:text-slate-400 uppercase tracking-wide">Score</th>
              <th class="text-left px-4 py-2.5 text-xs font-medium text-gray-500 dark:text-slate-400 uppercase tracking-wide">Country / Org</th>
              <th class="text-left px-4 py-2.5 text-xs font-medium text-gray-500 dark:text-slate-400 uppercase tracking-wide">Tags</th>
              <th class="text-left px-4 py-2.5 text-xs font-medium text-gray-500 dark:text-slate-400 uppercase tracking-wide">Status</th>
              <th class="px-4 py-2.5"></th>
            </tr>
          </thead>
          <tbody class="divide-y divide-gray-100 dark:divide-slate-700/50">
            <template v-for="ip in filteredIps" :key="ip.ip">
              <tr class="hover:bg-gray-50 dark:hover:bg-surface-750 transition"
                :class="selectedReportIps.has(ip.ip) ? 'bg-accent-50 dark:bg-accent-900/10' : ''">
                <td class="px-3 py-2.5">
                  <input type="checkbox" class="rounded text-accent-500"
                    :checked="selectedReportIps.has(ip.ip)"
                    @change="toggleReportSelect(ip.ip)"
                    :disabled="ip.reported"
                  />
                </td>
                <td class="px-4 py-2.5 font-mono text-gray-900 dark:text-slate-100">{{ ip.ip }}</td>
                <td class="px-4 py-2.5">
                  <span class="font-semibold" :class="scoreColor(ip.threat_score)">{{ ip.threat_score }}</span>
                </td>
                <td class="px-4 py-2.5">
                  <div class="text-gray-700 dark:text-slate-300">{{ ip.country }}</div>
                  <div class="text-xs text-gray-400 dark:text-slate-500 truncate max-w-[180px]">{{ ip.org }}</div>
                </td>
                <td class="px-4 py-2.5">
                  <div class="flex flex-wrap gap-1">
                    <span v-for="tag in (ip.threat_tags || []).slice(0,4)" :key="tag"
                      class="text-[10px] px-1.5 py-0.5 rounded bg-gray-100 dark:bg-surface-700 text-gray-600 dark:text-slate-300">
                      {{ tag }}
                    </span>
                  </div>
                </td>
                <td class="px-4 py-2.5">
                  <span v-if="ip.reported"
                    class="text-xs px-2 py-0.5 rounded-full bg-green-100 dark:bg-green-900/30 text-green-700 dark:text-green-400 font-medium">
                    Reported
                  </span>
                  <span v-else-if="ip.scanner"
                    class="text-xs px-2 py-0.5 rounded-full bg-blue-100 dark:bg-blue-900/30 text-blue-700 dark:text-blue-400 font-medium"
                    :title="ip.scanner.name">
                    Scanner
                  </span>
                </td>
                <td class="px-4 py-2.5 text-right">
                  <button @click="openIpReview(ip)"
                    class="text-xs px-3 py-1 rounded border border-gray-300 dark:border-slate-600
                           text-gray-600 dark:text-slate-300 hover:bg-gray-100 dark:hover:bg-surface-700 transition">
                    Review
                  </button>
                </td>
              </tr>
            </template>
            <tr v-if="!filteredIps.length && !ipLoading">
              <td colspan="6" class="px-4 py-12 text-center text-gray-400 dark:text-slate-500">No IPs match the current filters</td>
            </tr>
          </tbody>
        </table>
      </div>

      <!-- Pagination -->
      <div v-if="ipTotalPages > 1" class="px-6 py-3 border-t border-gray-200 dark:border-slate-700 flex items-center justify-between bg-white dark:bg-surface-800 shrink-0">
        <span class="text-xs text-gray-400">Page {{ ipPage }} / {{ ipTotalPages }}</span>
        <div class="flex gap-2">
          <button @click="loadIps(ipPage - 1)" :disabled="ipPage === 1"
            class="text-xs px-3 py-1 rounded border border-gray-300 dark:border-slate-600 disabled:opacity-40 hover:bg-gray-50 dark:hover:bg-surface-700">Prev</button>
          <button @click="loadIps(ipPage + 1)" :disabled="ipPage >= ipTotalPages"
            class="text-xs px-3 py-1 rounded border border-gray-300 dark:border-slate-600 disabled:opacity-40 hover:bg-gray-50 dark:hover:bg-surface-700">Next</button>
        </div>
      </div>
    </div>

    <!-- Hash Candidates Tab -->
    <div v-if="activeTab === 'hashes'" class="flex-1 overflow-hidden flex flex-col">
      <div class="flex-1 overflow-auto">
        <div v-if="hashLoading && !hashItems.length" class="flex items-center justify-center h-32">
          <svg class="w-5 h-5 animate-spin text-accent-400" fill="none" viewBox="0 0 24 24">
            <circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4"/>
            <path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8v8z"/>
          </svg>
        </div>
        <table v-else class="w-full text-sm">
          <thead class="sticky top-0 bg-gray-50 dark:bg-surface-800 border-b border-gray-200 dark:border-slate-700">
            <tr>
              <th class="text-left px-4 py-2.5 text-xs font-medium text-gray-500 dark:text-slate-400 uppercase tracking-wide">SHA-256</th>
              <th class="text-left px-4 py-2.5 text-xs font-medium text-gray-500 dark:text-slate-400 uppercase tracking-wide">File / Type</th>
              <th class="text-left px-4 py-2.5 text-xs font-medium text-gray-500 dark:text-slate-400 uppercase tracking-wide">Family</th>
              <th class="text-left px-4 py-2.5 text-xs font-medium text-gray-500 dark:text-slate-400 uppercase tracking-wide">Source IP</th>
              <th class="text-left px-4 py-2.5 text-xs font-medium text-gray-500 dark:text-slate-400 uppercase tracking-wide">Captured</th>
              <th class="text-left px-4 py-2.5 text-xs font-medium text-gray-500 dark:text-slate-400 uppercase tracking-wide">Status</th>
              <th class="px-4 py-2.5"></th>
            </tr>
          </thead>
          <tbody class="divide-y divide-gray-100 dark:divide-slate-700/50">
            <tr v-for="h in hashItems" :key="h.sha256" class="hover:bg-gray-50 dark:hover:bg-surface-750 transition">
              <td class="px-4 py-2.5 font-mono text-xs text-gray-600 dark:text-slate-400 max-w-[140px] truncate" :title="h.sha256">
                {{ h.sha256?.slice(0, 16) }}...
              </td>
              <td class="px-4 py-2.5">
                <div class="text-gray-700 dark:text-slate-300 truncate max-w-[140px]">{{ h.filename || '-' }}</div>
                <div class="text-xs text-gray-400 dark:text-slate-500">{{ h.mb_file_type || h.file_type || '-' }}</div>
              </td>
              <td class="px-4 py-2.5 text-gray-700 dark:text-slate-300">{{ h.malware_family || h.mb_malware_family || '-' }}</td>
              <td class="px-4 py-2.5 font-mono text-xs text-gray-600 dark:text-slate-400">{{ h.src_ip || '-' }}</td>
              <td class="px-4 py-2.5 text-xs text-gray-400 dark:text-slate-500">{{ fmtDate(h.captured_at) }}</td>
              <td class="px-4 py-2.5">
                <span v-if="h.reported"
                  class="text-xs px-2 py-0.5 rounded-full bg-green-100 dark:bg-green-900/30 text-green-700 dark:text-green-400 font-medium">
                  Reported
                </span>
                <span v-else-if="!malwareBazaarConfigured"
                  class="text-xs px-2 py-0.5 rounded-full bg-yellow-100 dark:bg-yellow-900/30 text-yellow-700 dark:text-yellow-400"
                  title="Set MALWAREBAZAAR_API_KEY in .env to enable submissions">
                  Key missing
                </span>
              </td>
              <td class="px-4 py-2.5 text-right">
                <button @click="openHashReview(h)"
                  class="text-xs px-3 py-1 rounded border border-gray-300 dark:border-slate-600
                         text-gray-600 dark:text-slate-300 hover:bg-gray-100 dark:hover:bg-surface-700 transition">
                  Review
                </button>
              </td>
            </tr>
            <tr v-if="!hashItems.length && !hashLoading">
              <td colspan="7" class="px-4 py-12 text-center text-gray-400 dark:text-slate-500">No captured malware files found</td>
            </tr>
          </tbody>
        </table>
      </div>
      <div v-if="hashTotalPages > 1" class="px-6 py-3 border-t border-gray-200 dark:border-slate-700 flex items-center justify-between bg-white dark:bg-surface-800 shrink-0">
        <span class="text-xs text-gray-400">Page {{ hashPage }} / {{ hashTotalPages }}</span>
        <div class="flex gap-2">
          <button @click="loadHashes(hashPage - 1)" :disabled="hashPage === 1"
            class="text-xs px-3 py-1 rounded border border-gray-300 dark:border-slate-600 disabled:opacity-40">Prev</button>
          <button @click="loadHashes(hashPage + 1)" :disabled="hashPage >= hashTotalPages"
            class="text-xs px-3 py-1 rounded border border-gray-300 dark:border-slate-600 disabled:opacity-40">Next</button>
        </div>
      </div>
    </div>

    <!-- History Tab -->
    <div v-if="activeTab === 'history'" class="flex-1 overflow-auto">
      <div v-if="historyLoading && !historyItems.length" class="flex items-center justify-center h-32">
        <svg class="w-5 h-5 animate-spin text-accent-400" fill="none" viewBox="0 0 24 24">
          <circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4"/>
          <path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8v8z"/>
        </svg>
      </div>
      <table v-else class="w-full text-sm">
        <thead class="sticky top-0 bg-gray-50 dark:bg-surface-800 border-b border-gray-200 dark:border-slate-700">
          <tr>
            <th class="text-left px-4 py-2.5 text-xs font-medium text-gray-500 dark:text-slate-400 uppercase tracking-wide">IOC</th>
            <th class="text-left px-4 py-2.5 text-xs font-medium text-gray-500 dark:text-slate-400 uppercase tracking-wide">Type</th>
            <th class="text-left px-4 py-2.5 text-xs font-medium text-gray-500 dark:text-slate-400 uppercase tracking-wide">Destination</th>
            <th class="text-left px-4 py-2.5 text-xs font-medium text-gray-500 dark:text-slate-400 uppercase tracking-wide">Submitted by</th>
            <th class="text-left px-4 py-2.5 text-xs font-medium text-gray-500 dark:text-slate-400 uppercase tracking-wide">Date</th>
            <th class="text-left px-4 py-2.5 text-xs font-medium text-gray-500 dark:text-slate-400 uppercase tracking-wide">Status</th>
          </tr>
        </thead>
        <tbody class="divide-y divide-gray-100 dark:divide-slate-700/50">
          <tr v-for="r in historyItems" :key="r.id" class="hover:bg-gray-50 dark:hover:bg-surface-750">
            <td class="px-4 py-2.5 font-mono text-xs text-gray-700 dark:text-slate-300 max-w-[200px] truncate" :title="r.ioc">{{ r.ioc }}</td>
            <td class="px-4 py-2.5">
              <span class="text-xs px-1.5 py-0.5 rounded"
                :class="r.report_type === 'ip' ? 'bg-blue-100 dark:bg-blue-900/30 text-blue-700 dark:text-blue-300' : 'bg-purple-100 dark:bg-purple-900/30 text-purple-700 dark:text-purple-300'">
                {{ r.report_type.toUpperCase() }}
              </span>
            </td>
            <td class="px-4 py-2.5 text-gray-600 dark:text-slate-400">{{ r.destination }}</td>
            <td class="px-4 py-2.5 text-gray-600 dark:text-slate-400">{{ r.submitted_by }}</td>
            <td class="px-4 py-2.5 text-xs text-gray-400 dark:text-slate-500">{{ fmtDate(r.submitted_at) }}</td>
            <td class="px-4 py-2.5">
              <span class="text-xs px-2 py-0.5 rounded-full font-medium"
                :class="{
                  'bg-green-100 dark:bg-green-900/30 text-green-700 dark:text-green-400': r.status === 'submitted',
                  'bg-yellow-100 dark:bg-yellow-900/30 text-yellow-700 dark:text-yellow-400': r.status === 'duplicate',
                  'bg-red-100 dark:bg-red-900/30 text-red-700 dark:text-red-400': r.status === 'failed',
                }">
                {{ r.status }}
              </span>
            </td>
          </tr>
          <tr v-if="!historyItems.length && !historyLoading">
            <td colspan="6" class="px-4 py-12 text-center text-gray-400 dark:text-slate-500">No reports submitted yet</td>
          </tr>
        </tbody>
      </table>
    </div>

     <!-- IP Review Drawer -->
    <Teleport to="body">
      <div v-if="ipDrawer" class="fixed inset-0 z-50 flex">
        <div class="absolute inset-0 bg-black/40 backdrop-blur-sm" @click="ipDrawer = false"/>
        <div class="relative ml-auto w-full max-w-xl bg-white dark:bg-surface-800 shadow-2xl flex flex-col overflow-hidden">

          <!-- Drawer header -->
          <div class="px-5 py-4 border-b border-gray-200 dark:border-slate-700 flex items-start justify-between shrink-0">
            <div>
              <div class="flex items-center gap-2">
                <span class="font-mono font-semibold text-gray-900 dark:text-slate-100 text-lg">{{ reviewIp?.ip }}</span>
                <span v-if="reviewIp?.scanner"
                  class="text-xs px-2 py-0.5 rounded-full bg-blue-100 dark:bg-blue-900/30 text-blue-700 dark:text-blue-300 font-medium"
                  :title="'Known scanner: ' + reviewIp.scanner.name">
                  ⚠ {{ reviewIp.scanner.name }}
                </span>
                <span v-if="reviewIp?.reported"
                  class="text-xs px-2 py-0.5 rounded-full bg-green-100 dark:bg-green-900/30 text-green-700 dark:text-green-300 font-medium">
                  Already Reported
                </span>
              </div>
              <p class="text-xs text-gray-400 dark:text-slate-500 mt-0.5">
                {{ reviewIp?.org }} · {{ reviewIp?.country_name || reviewIp?.country }}
              </p>
            </div>
            <button @click="ipDrawer = false" class="text-gray-400 hover:text-gray-600 dark:hover:text-slate-200 mt-0.5">
              <svg class="w-5 h-5" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
                <path stroke-linecap="round" stroke-linejoin="round" d="M6 18L18 6M6 6l12 12"/>
              </svg>
            </button>
          </div>

          <!-- Drawer body -->
          <div class="flex-1 overflow-y-auto px-5 py-4 space-y-5">

            <!-- Score + key metrics -->
            <div class="grid grid-cols-3 gap-3">
              <div class="bg-gray-50 dark:bg-surface-700 rounded-lg p-3 text-center">
                <div class="text-2xl font-bold" :class="scoreColor(reviewIp?.threat_score)">{{ reviewIp?.threat_score }}</div>
                <div class="text-xs text-gray-400 dark:text-slate-500 mt-0.5">Threat Score</div>
              </div>
              <div class="bg-gray-50 dark:bg-surface-700 rounded-lg p-3 text-center">
                <div class="text-2xl font-bold text-gray-700 dark:text-slate-200">{{ reviewIp?.abuse_score ?? '-' }}</div>
                <div class="text-xs text-gray-400 dark:text-slate-500 mt-0.5">AbuseIPDB</div>
              </div>
              <div class="bg-gray-50 dark:bg-surface-700 rounded-lg p-3 text-center">
                <div class="text-2xl font-bold text-gray-700 dark:text-slate-200">
                  {{ reviewIp?.vt_malicious != null ? `${reviewIp.vt_malicious}/${reviewIp.vt_total}` : '-' }}
                </div>
                <div class="text-xs text-gray-400 dark:text-slate-500 mt-0.5">VirusTotal</div>
              </div>
            </div>

            <!-- Scanner warning -->
            <div v-if="reviewIp?.scanner"
              class="flex gap-2 p-3 rounded-lg bg-blue-50 dark:bg-blue-900/20 border border-blue-200 dark:border-blue-800 text-sm text-blue-800 dark:text-blue-300">
              <svg class="w-4 h-4 shrink-0 mt-0.5" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
                <path stroke-linecap="round" stroke-linejoin="round" d="M13 16h-1v-4h-1m1-4h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z"/>
              </svg>
              <span>
                This IP is associated with <strong>{{ reviewIp.scanner.name }}</strong>, a known internet scanner.
                Reporting it to AbuseIPDB may be inaccurate. Proceed only if you have confirmed malicious activity.
              </span>
            </div>

            <!-- Threat tags -->
            <div v-if="reviewIp?.threat_tags?.length">
              <div class="text-xs font-medium text-gray-500 dark:text-slate-400 uppercase tracking-wide mb-2">Threat Tags</div>
              <div class="flex flex-wrap gap-1.5">
                <span v-for="tag in reviewIp.threat_tags" :key="tag"
                  class="text-xs px-2 py-0.5 rounded bg-gray-100 dark:bg-surface-700 text-gray-600 dark:text-slate-300">
                  {{ tag }}
                </span>
              </div>
            </div>

            <!-- Categories -->
            <div>
              <div class="text-xs font-medium text-gray-500 dark:text-slate-400 uppercase tracking-wide mb-2">
                AbuseIPDB Categories
                <span class="text-gray-400 dark:text-slate-500 font-normal normal-case ml-1">(select all that apply)</span>
              </div>
              <div class="grid grid-cols-2 gap-1.5">
                <label v-for="(label, id) in categoriesMap" :key="id"
                  class="flex items-center gap-2 text-sm cursor-pointer px-2 py-1.5 rounded hover:bg-gray-50 dark:hover:bg-surface-700 transition">
                  <input type="checkbox" :value="Number(id)" v-model="selectedCategories" class="rounded text-accent-500"/>
                  <span class="text-gray-700 dark:text-slate-300">{{ label }}</span>
                </label>
              </div>
            </div>

            <!-- Comment -->
            <div>
              <div class="text-xs font-medium text-gray-500 dark:text-slate-400 uppercase tracking-wide mb-2">Comment</div>
              <textarea v-model="reportComment" rows="5"
                class="w-full text-sm px-3 py-2 rounded-lg border border-gray-300 dark:border-slate-600
                       bg-white dark:bg-surface-700 text-gray-700 dark:text-slate-200
                       focus:outline-none focus:border-accent-500 resize-none transition"/>
              <p class="text-xs text-gray-400 dark:text-slate-500 mt-1">{{ reportComment.length }}/1024 chars</p>
            </div>
          </div>

          <!-- Drawer footer -->
          <div class="px-5 py-4 border-t border-gray-200 dark:border-slate-700 flex items-center justify-between shrink-0">
            <button @click="ipDrawer = false" class="text-sm text-gray-500 dark:text-slate-400 hover:text-gray-700 dark:hover:text-slate-200">
              Cancel
            </button>
            <button @click="submitIp"
              :disabled="submitting || !selectedCategories.length || reviewIp?.reported"
              class="px-5 py-2 text-sm font-medium rounded-lg bg-accent-500 hover:bg-accent-600 text-white
                     disabled:opacity-40 disabled:cursor-not-allowed transition flex items-center gap-2">
              <svg v-if="submitting" class="w-4 h-4 animate-spin" fill="none" viewBox="0 0 24 24">
                <circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4"/>
                <path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8v8z"/>
              </svg>
              {{ reviewIp?.reported ? 'Already Reported' : 'Submit to AbuseIPDB' }}
            </button>
          </div>
        </div>
      </div>
    </Teleport>

     <!-- Hash Review Drawer -->
    <Teleport to="body">
      <div v-if="hashDrawer" class="fixed inset-0 z-50 flex">
        <div class="absolute inset-0 bg-black/40 backdrop-blur-sm" @click="hashDrawer = false"/>
        <div class="relative ml-auto w-full max-w-xl bg-white dark:bg-surface-800 shadow-2xl flex flex-col overflow-hidden">

          <div class="px-5 py-4 border-b border-gray-200 dark:border-slate-700 flex items-start justify-between shrink-0">
            <div>
              <div class="flex items-center gap-2">
                <span class="font-mono text-sm font-semibold text-gray-900 dark:text-slate-100 truncate max-w-[280px]">
                  {{ reviewHash?.sha256 }}
                </span>
                <span v-if="reviewHash?.reported"
                  class="text-xs px-2 py-0.5 rounded-full bg-green-100 dark:bg-green-900/30 text-green-700 dark:text-green-300 font-medium">
                  Already Reported
                </span>
              </div>
              <p class="text-xs text-gray-400 dark:text-slate-500 mt-0.5">
                {{ reviewHash?.malware_family || reviewHash?.mb_malware_family || 'Unknown family' }}
                · {{ reviewHash?.mb_file_type || reviewHash?.file_type || 'Unknown type' }}
              </p>
            </div>
            <button @click="hashDrawer = false" class="text-gray-400 hover:text-gray-600 dark:hover:text-slate-200">
              <svg class="w-5 h-5" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
                <path stroke-linecap="round" stroke-linejoin="round" d="M6 18L18 6M6 6l12 12"/>
              </svg>
            </button>
          </div>

          <div class="flex-1 overflow-y-auto px-5 py-4 space-y-4">

            <!-- Key fields -->
            <div class="space-y-2">
              <div v-for="(val, key) in hashFields" :key="key"
                class="flex items-start gap-3 text-sm">
                <span class="w-28 text-xs text-gray-400 dark:text-slate-500 shrink-0 pt-0.5">{{ key }}</span>
                <span class="text-gray-700 dark:text-slate-300 font-mono text-xs break-all">{{ val || '-' }}</span>
              </div>
            </div>

            <!-- MalwareBazaar warning if no key -->
            <div v-if="!malwareBazaarConfigured"
              class="flex gap-2 p-3 rounded-lg bg-yellow-50 dark:bg-yellow-900/20 border border-yellow-200 dark:border-yellow-800 text-sm text-yellow-800 dark:text-yellow-300">
              <svg class="w-4 h-4 shrink-0 mt-0.5" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
                <path stroke-linecap="round" stroke-linejoin="round" d="M12 9v3.75m-9.303 3.376c-.866 1.5.217 3.374 1.948 3.374h14.71c1.73 0 2.813-1.874 1.948-3.374L13.949 3.378c-.866-1.5-3.032-1.5-3.898 0L2.697 16.126zM12 15.75h.007v.008H12v-.008z"/>
              </svg>
              <span>
                <strong>MALWAREBAZAAR_API_KEY</strong> is not set in <code>.env</code>.
                Add it to enable hash submissions. Free account at <strong>abuse.ch</strong>.
              </span>
            </div>

            <!-- Comment -->
            <div>
              <div class="text-xs font-medium text-gray-500 dark:text-slate-400 uppercase tracking-wide mb-2">Comment</div>
              <textarea v-model="hashComment" rows="4"
                class="w-full text-sm px-3 py-2 rounded-lg border border-gray-300 dark:border-slate-600
                       bg-white dark:bg-surface-700 text-gray-700 dark:text-slate-200
                       focus:outline-none focus:border-accent-500 resize-none transition"/>
            </div>
          </div>

          <div class="px-5 py-4 border-t border-gray-200 dark:border-slate-700 flex items-center justify-between shrink-0">
            <button @click="hashDrawer = false" class="text-sm text-gray-500 dark:text-slate-400 hover:text-gray-700">
              Cancel
            </button>
            <button @click="submitHash"
              :disabled="hashSubmitting || !malwareBazaarConfigured || reviewHash?.reported"
              class="px-5 py-2 text-sm font-medium rounded-lg bg-accent-500 hover:bg-accent-600 text-white
                     disabled:opacity-40 disabled:cursor-not-allowed transition flex items-center gap-2">
              <svg v-if="hashSubmitting" class="w-4 h-4 animate-spin" fill="none" viewBox="0 0 24 24">
                <circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4"/>
                <path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8v8z"/>
              </svg>
              {{ reviewHash?.reported ? 'Already Reported' : 'Submit to MalwareBazaar' }}
            </button>
          </div>
        </div>
      </div>
    </Teleport>

     <!-- Bulk Report Drawer -->
    <Teleport to="body">
      <div v-if="bulkDrawer" class="fixed inset-0 z-50 flex">
        <div class="absolute inset-0 bg-black/40 backdrop-blur-sm" @click="bulkDrawer = false"/>
        <div class="relative ml-auto w-full max-w-lg bg-white dark:bg-surface-800 shadow-2xl flex flex-col overflow-hidden">
          <div class="px-5 py-4 border-b border-gray-200 dark:border-slate-700 flex items-center justify-between shrink-0">
            <div>
              <h2 class="text-base font-semibold text-gray-900 dark:text-slate-100">Bulk Report to AbuseIPDB</h2>
              <p class="text-xs text-gray-400 dark:text-slate-500 mt-0.5">{{ selectedReportIps.size }} IPs selected</p>
            </div>
            <button @click="bulkDrawer = false" class="text-gray-400 hover:text-gray-600 dark:hover:text-slate-200">
              <svg class="w-5 h-5" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
                <path stroke-linecap="round" stroke-linejoin="round" d="M6 18L18 6M6 6l12 12"/>
              </svg>
            </button>
          </div>
          <div class="flex-1 overflow-y-auto px-5 py-4 space-y-5">
            <!-- Selected IPs -->
            <div>
              <div class="flex items-center justify-between mb-2">
                <span class="text-xs font-medium text-gray-500 dark:text-slate-400 uppercase tracking-wide">Selected IPs</span>
                <button @click="clearReportSelection" class="text-xs text-red-400 hover:text-red-500">Clear all</button>
              </div>
              <div class="max-h-32 overflow-y-auto space-y-1">
                <div v-for="ip in [...selectedReportIps]" :key="ip"
                  class="flex items-center justify-between text-sm px-2 py-1 rounded bg-gray-50 dark:bg-surface-700">
                  <span class="font-mono text-gray-700 dark:text-slate-300">{{ ip }}</span>
                  <button @click="toggleReportSelect(ip)" class="text-gray-300 hover:text-red-400 transition">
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
                       focus:outline-none focus:border-accent-500 resize-none transition"/>
            </div>
            <!-- Progress bar -->
            <div v-if="bulkProgress" class="space-y-1">
              <div class="flex justify-between text-xs text-gray-400 dark:text-slate-500">
                <span>Submitting...</span><span>{{ bulkProgress.done }} / {{ bulkProgress.total }}</span>
              </div>
              <div class="w-full bg-gray-200 dark:bg-surface-600 rounded-full h-1.5">
                <div class="bg-accent-500 h-1.5 rounded-full transition-all"
                  :style="`width:${(bulkProgress.done/bulkProgress.total)*100}%`"/>
              </div>
            </div>
          </div>
          <div class="px-5 py-4 border-t border-gray-200 dark:border-slate-700 flex items-center justify-between shrink-0">
            <button @click="bulkDrawer = false" class="text-sm text-gray-500 dark:text-slate-400">Cancel</button>
            <button @click="submitBulk"
              :disabled="bulkSubmitting || !bulkCategories.length || !selectedReportIps.size"
              class="px-5 py-2 text-sm font-medium rounded-lg bg-accent-500 hover:bg-accent-600 text-white
                     disabled:opacity-40 disabled:cursor-not-allowed transition flex items-center gap-2">
              <svg v-if="bulkSubmitting" class="w-4 h-4 animate-spin" fill="none" viewBox="0 0 24 24">
                <circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4"/>
                <path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8v8z"/>
              </svg>
              Submit {{ selectedReportIps.size }} IPs
            </button>
          </div>
        </div>
      </div>
    </Teleport>

    <!-- Toast -->
    <Teleport to="body">
      <Transition enter-from-class="opacity-0 translate-y-2" leave-to-class="opacity-0 translate-y-2"
        enter-active-class="transition duration-200" leave-active-class="transition duration-200">
        <div v-if="toast" class="fixed bottom-6 right-6 z-[60] px-4 py-3 rounded-lg shadow-lg text-sm font-medium flex items-center gap-2"
          :class="toast.type === 'success' ? 'bg-green-600 text-white' : 'bg-red-600 text-white'">
          <svg v-if="toast.type === 'success'" class="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2.5">
            <path stroke-linecap="round" stroke-linejoin="round" d="M5 13l4 4L19 7"/>
          </svg>
          <svg v-else class="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2.5">
            <path stroke-linecap="round" stroke-linejoin="round" d="M6 18L18 6M6 6l12 12"/>
          </svg>
          {{ toast.msg }}
        </div>
      </Transition>
    </Teleport>

  </div>
</template>

<script setup>
import { ref, computed, onMounted, watch } from 'vue'
import api from '../api/client.js'

// Tabs
const tabs = [
  { id: 'ips',     label: 'Report IPs' },
  { id: 'hashes',  label: 'Report Hashes' },
  { id: 'history', label: 'History' },
]
const activeTab = ref('ips')
watch(activeTab, tab => {
  if (tab === 'history') loadHistory()
})

// IP candidates
const ipItems       = ref([])
const ipTotal       = ref(null)
const ipPage        = ref(1)
const ipPageSize    = 50
const ipLoading     = ref(false)
const ipMinScore    = ref(40)
const hideReported  = ref(false)
const hideScanners  = ref(false)

// Bulk selection
const selectedReportIps = ref(new Set())

const pageAllSelectedReport = computed(() => {
  const list = filteredIps.value
  return list.length > 0 && list.filter(i => !i.reported).every(i => selectedReportIps.value.has(i.ip))
})

function toggleReportSelect(ip) {
  const s = new Set(selectedReportIps.value)
  s.has(ip) ? s.delete(ip) : s.add(ip)
  selectedReportIps.value = s
}

function togglePageSelectReport() {
  const eligible = filteredIps.value.filter(i => !i.reported)
  const s = new Set(selectedReportIps.value)
  if (pageAllSelectedReport.value) {
    eligible.forEach(i => s.delete(i.ip))
  } else {
    eligible.forEach(i => s.add(i.ip))
  }
  selectedReportIps.value = s
}

function clearReportSelection() {
  selectedReportIps.value = new Set()
}

// Bulk drawer
const bulkDrawer     = ref(false)
const bulkCategories = ref([18, 22])
const bulkComment    = ref('Observed attacking honeypots (SSH brute-force, port scan, malware delivery). Reported by Mirage Honeypot Platform.')
const bulkSubmitting = ref(false)
const bulkProgress   = ref(null)

const bulkCategoriesMap = {
  9:  'Open Proxy',  14: 'Port Scan',     15: 'Hacking',
  18: 'Brute-Force', 20: 'Exploited Host', 21: 'Web App Attack',
  22: 'SSH',         23: 'IoT Targeted',
}

async function submitBulk() {
  if (!bulkCategories.value.length || !selectedReportIps.value.size) return
  bulkSubmitting.value = true
  bulkProgress.value   = { done: 0, total: selectedReportIps.value.size }
  try {
    const { data } = await api.post('/api/submit/bulk/ips', {
      ips:        [...selectedReportIps.value],
      categories: bulkCategories.value,
      comment:    bulkComment.value,
    })
    bulkProgress.value = { done: bulkProgress.value.total, total: bulkProgress.value.total }
    const submitted = data.submitted?.length || 0
    const skipped   = data.skipped?.length || 0
    const failed    = data.failed?.length || 0
    showToast('success', `Submitted ${submitted} IPs${skipped ? `, ${skipped} skipped` : ''}${failed ? `, ${failed} failed` : ''}`)
    // Mark locally as reported
    data.submitted?.forEach(ip => {
      const idx = ipItems.value.findIndex(i => i.ip === ip)
      if (idx !== -1) ipItems.value[idx].reported = true
    })
    clearReportSelection()
    bulkDrawer.value = false
  } catch (e) {
    showToast('error', e.response?.data?.detail || 'Bulk submission failed')
  } finally {
    bulkSubmitting.value = false
    bulkProgress.value   = null
  }
}

const ipTotalPages = computed(() =>
  ipTotal.value ? Math.ceil(ipTotal.value / ipPageSize) : 1
)
const filteredIps = computed(() => {
  let list = ipItems.value
  if (hideReported.value) list = list.filter(i => !i.reported)
  if (hideScanners.value)  list = list.filter(i => !i.scanner)
  return list
})

async function loadIps(page = 1) {
  ipLoading.value = true
  ipPage.value = page
  try {
    const { data } = await api.get('/api/submit/candidates/ips', {
      params: { min_score: ipMinScore.value, page, page_size: ipPageSize }
    })
    ipItems.value = data.items
    if (data.total !== null && data.total !== undefined) ipTotal.value = data.total
  } finally {
    ipLoading.value = false
  }
}

// Hash candidates
const hashItems    = ref([])
const hashTotal    = ref(null)
const hashPage     = ref(1)
const hashPageSize = 50
const hashLoading  = ref(false)
const malwareBazaarConfigured = ref(true)

const hashTotalPages = computed(() =>
  hashTotal.value ? Math.ceil(hashTotal.value / hashPageSize) : 1
)

async function loadHashes(page = 1) {
  hashLoading.value = true
  hashPage.value = page
  try {
    const { data } = await api.get('/api/submit/candidates/hashes', {
      params: { page, page_size: hashPageSize }
    })
    hashItems.value = data.items
    if (data.total !== null && data.total !== undefined) hashTotal.value = data.total
  } catch (e) {
    if (e.response?.status === 503) malwareBazaarConfigured.value = false
  } finally {
    hashLoading.value = false
  }
}

// History
const historyItems   = ref([])
const historyTotal   = ref(null)
const historyLoading = ref(false)

async function loadHistory(page = 1) {
  historyLoading.value = true
  try {
    const { data } = await api.get('/api/submit/history', { params: { page, page_size: 100 } })
    historyItems.value = data.items
    historyTotal.value = data.total
  } finally {
    historyLoading.value = false
  }
}

// Categories
const categoriesMap = ref({})

async function loadCategories() {
  const { data } = await api.get('/api/submit/categories')
  categoriesMap.value = Object.fromEntries(data.categories.map(c => [c.id, c.label]))
}

// IP Review Drawer
const ipDrawer          = ref(false)
const reviewIp          = ref(null)
const selectedCategories = ref([])
const reportComment     = ref('')
const submitting        = ref(false)

async function openIpReview(ip) {
  reviewIp.value = ip
  selectedCategories.value = [...(ip.auto_categories || [])]
  reportComment.value = ''
  ipDrawer.value = true
  // Load full preview to get auto-comment
  try {
    const { data } = await api.get(`/api/submit/preview/ip/${ip.ip}`)
    reportComment.value = data.auto_comment || ''
    if (data.auto_categories?.length) selectedCategories.value = data.auto_categories
    reviewIp.value = { ...ip, ...data.doc, scanner: data.scanner, reported: data.reported }
  } catch {}
}

async function submitIp() {
  if (!selectedCategories.value.length) return
  submitting.value = true
  try {
    await api.post('/api/submit/ip', {
      ip: reviewIp.value.ip,
      categories: selectedCategories.value,
      comment: reportComment.value,
    })
    showToast('success', `${reviewIp.value.ip} reported to AbuseIPDB`)
    ipDrawer.value = false
    // Mark as reported locally
    const idx = ipItems.value.findIndex(i => i.ip === reviewIp.value.ip)
    if (idx !== -1) ipItems.value[idx].reported = true
    historyTotal.value = (historyTotal.value || 0) + 1
  } catch (e) {
    const msg = e.response?.data?.detail || 'Submission failed'
    showToast('error', msg)
  } finally {
    submitting.value = false
  }
}

// Hash Review Drawer
const hashDrawer   = ref(false)
const reviewHash   = ref(null)
const hashComment  = ref('')
const hashSubmitting = ref(false)

const hashFields = computed(() => {
  if (!reviewHash.value) return {}
  const h = reviewHash.value
  return {
    'SHA-256':     h.sha256,
    'Filename':    h.filename,
    'File type':   h.mb_file_type || h.file_type,
    'Family':      h.malware_family || h.mb_malware_family,
    'Source IP':   h.src_ip,
    'Captured':    fmtDate(h.captured_at),
    'VT detects':  h.vt_detection_count != null ? `${h.vt_detection_count}/${h.vt_total_engines}` : null,
    'Size':        h.size_bytes ? `${(h.size_bytes / 1024).toFixed(1)} KB` : null,
  }
})

async function openHashReview(hash) {
  reviewHash.value = hash
  hashComment.value = ''
  hashDrawer.value = true
  try {
    const { data } = await api.get(`/api/submit/preview/hash/${hash.sha256}`)
    hashComment.value = data.auto_comment || ''
    reviewHash.value = { ...hash, ...data.doc, reported: data.reported }
  } catch {}
}

async function submitHash() {
  hashSubmitting.value = true
  try {
    await api.post('/api/submit/hash', {
      sha256: reviewHash.value.sha256,
      comment: hashComment.value,
    })
    showToast('success', `Hash reported to MalwareBazaar`)
    hashDrawer.value = false
    const idx = hashItems.value.findIndex(h => h.sha256 === reviewHash.value.sha256)
    if (idx !== -1) hashItems.value[idx].reported = true
    historyTotal.value = (historyTotal.value || 0) + 1
  } catch (e) {
    const msg = e.response?.data?.detail || 'Submission failed'
    showToast('error', msg)
  } finally {
    hashSubmitting.value = false
  }
}

// Toast
const toast = ref(null)
let toastTimer = null

function showToast(type, msg) {
  clearTimeout(toastTimer)
  toast.value = { type, msg }
  toastTimer = setTimeout(() => { toast.value = null }, 4000)
}

// Helpers
function scoreColor(s) {
  if (s >= 75) return 'text-red-500 dark:text-red-400'
  if (s >= 50) return 'text-orange-500 dark:text-orange-400'
  if (s >= 25) return 'text-yellow-500 dark:text-yellow-400'
  return 'text-green-500 dark:text-green-400'
}

function fmtDate(ts) {
  if (!ts) return '-'
  return new Date(ts).toLocaleDateString('en-GB', { day: '2-digit', month: 'short', year: 'numeric' })
}

// Init
onMounted(() => {
  loadIps()
  loadHashes()
  loadCategories()
})
</script>
