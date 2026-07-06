<template>
  <AppLayout>
    <div class="p-6 space-y-6">

      <!-- Password confirmation modal -->
      <teleport to="body">
        <div v-if="deleteModal.show"
             class="fixed inset-0 z-50 flex items-center justify-center bg-black/50"
             @click.self="cancelDelete">
          <div class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700
                      rounded-lg shadow-xl w-full max-w-sm p-6 space-y-4">
            <h3 class="text-sm font-semibold text-gray-900 dark:text-slate-100">Confirm Delete</h3>
            <p class="text-xs text-gray-500 dark:text-slate-400">
              You are about to delete
              <span class="font-mono text-gray-800 dark:text-slate-200">{{ deleteModal.filename }}</span>.
              This cannot be undone.
            </p>
            <div>
              <label class="block text-xs font-medium text-gray-600 dark:text-slate-400 mb-1">
                Admin password
              </label>
              <input
                v-model="deleteModal.password"
                type="password"
                placeholder="Enter your password"
                autocomplete="off"
                @keyup.enter="submitDelete"
                class="w-full px-3 py-2 text-sm rounded-lg border
                       bg-gray-50 dark:bg-surface-700
                       border-gray-300 dark:border-slate-600
                       text-gray-800 dark:text-slate-200
                       placeholder-gray-400 dark:placeholder-slate-500
                       focus:outline-none focus:border-danger-500 transition"
                ref="passwordInput"
              />
              <p v-if="deleteModal.error" class="text-xs text-danger-400 mt-1">{{ deleteModal.error }}</p>
            </div>
            <div class="flex gap-2 justify-end pt-1">
              <button
                @click="cancelDelete"
                class="px-4 py-1.5 text-xs rounded-lg border border-gray-300 dark:border-slate-600
                       text-gray-600 dark:text-slate-400 hover:bg-gray-50 dark:hover:bg-surface-700 transition"
              >Cancel</button>
              <button
                @click="submitDelete"
                :disabled="deleteModal.loading || !deleteModal.password"
                class="px-4 py-1.5 text-xs rounded-lg bg-danger-500 text-white font-medium
                       hover:bg-danger-400 disabled:opacity-40 disabled:cursor-not-allowed transition"
              >{{ deleteModal.loading ? 'Deleting...' : 'Delete' }}</button>
            </div>
          </div>
        </div>
      </teleport>

      <!-- Header -->
      <div>
        <h1 class="text-2xl font-bold text-gray-900 dark:text-slate-100">PCAP Captures</h1>
        <p class="text-gray-500 dark:text-slate-400 text-sm mt-0.5">Raw packet captures written by Zeek - download for analysis in Wireshark.</p>
      </div>

      <!-- Loading -->
      <div v-if="loading" class="space-y-3">
        <div v-for="i in 3" :key="i" class="h-14 bg-gray-200 dark:bg-slate-700 animate-pulse" />
      </div>

      <!-- Empty -->
      <div
        v-else-if="!files.length"
        class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 px-5 py-16 text-center"
      >
        <p class="text-gray-500 dark:text-slate-400 text-sm">No PCAP files yet.</p>
        <p class="text-gray-300 dark:text-slate-600 text-xs mt-1">Zeek writes a new capture-YYYY-MM-DD.pcap each day once it has seen traffic. Make sure Zeek is running.</p>
      </div>

      <!-- Grouped file list -->
      <div v-else class="space-y-4">
        <div v-for="group in groupedFiles" :key="group.label">
          <!-- Date header -->
          <div class="flex items-center gap-3 mb-2">
            <span class="text-xs font-semibold text-gray-500 dark:text-slate-400 uppercase tracking-wider">{{ group.label }}</span>
            <div class="flex-1 h-px bg-gray-200 dark:bg-slate-700"></div>
            <span class="text-[10px] text-gray-400 dark:text-slate-500">{{ group.files.length }} file{{ group.files.length !== 1 ? 's' : '' }}</span>
          </div>

          <!-- Files in this group -->
          <div class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-slate-700 overflow-hidden">
            <table class="w-full text-sm">
              <thead>
                <tr class="border-b border-gray-200 dark:border-slate-700">
                  <th class="text-left px-5 py-3 text-xs font-semibold text-gray-500 dark:text-slate-400 uppercase tracking-wider">File</th>
                  <th class="text-right px-5 py-3 text-xs font-semibold text-gray-500 dark:text-slate-400 uppercase tracking-wider">Size</th>
                  <th class="text-right px-5 py-3 text-xs font-semibold text-gray-500 dark:text-slate-400 uppercase tracking-wider">Modified</th>
                  <th class="px-5 py-3"></th>
                </tr>
              </thead>
              <tbody class="divide-y divide-gray-100 dark:divide-slate-700/60">
                <tr
                  v-for="f in group.files"
                  :key="f.filename"
                  class="hover:bg-gray-50 dark:hover:bg-surface-700/40 transition"
                >
                  <td class="px-5 py-3">
                    <div class="flex items-center gap-2">
                      <svg class="w-4 h-4 text-gray-400 dark:text-slate-500 flex-shrink-0" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="1.5">
                        <path stroke-linecap="round" stroke-linejoin="round" d="M19.5 14.25v-2.625a3.375 3.375 0 00-3.375-3.375h-1.5A1.125 1.125 0 0113.5 7.125v-1.5a3.375 3.375 0 00-3.375-3.375H8.25m2.25 0H5.625c-.621 0-1.125.504-1.125 1.125v17.25c0 .621.504 1.125 1.125 1.125h12.75c.621 0 1.125-.504 1.125-1.125V11.25a9 9 0 00-9-9z" />
                      </svg>
                      <span class="font-mono text-xs text-gray-800 dark:text-slate-200">{{ f.filename }}</span>
                    </div>
                  </td>
                  <td class="px-5 py-3 text-right text-xs text-gray-500 dark:text-slate-400 tabular-nums">{{ formatSize(f.size_bytes) }}</td>
                  <td class="px-5 py-3 text-right text-xs text-gray-500 dark:text-slate-400 tabular-nums">{{ formatTime(f.modified_at) }}</td>
                  <td class="px-5 py-3 text-right">
                    <div class="inline-flex items-center gap-2">
                      <button
                        @click="download(f.filename)"
                        class="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg
                               bg-accent-500/10 text-accent-500 border border-accent-500/20
                               hover:bg-accent-500/20 transition"
                      >
                        <svg class="w-3 h-3" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
                          <path stroke-linecap="round" stroke-linejoin="round" d="M3 16.5v2.25A2.25 2.25 0 005.25 21h13.5A2.25 2.25 0 0021 18.75V16.5M16.5 12L12 16.5m0 0L7.5 12m4.5 4.5V3" />
                        </svg>
                        Download
                      </button>
                      <button
                        v-if="auth.isAdmin"
                        @click="confirmDelete(f.filename)"
                        class="p-1.5 text-danger-400 border border-danger-500/20 rounded-lg
                               bg-danger-500/10 hover:bg-danger-500/20 transition"
                        title="Delete this PCAP file"
                      >
                        <svg class="w-3.5 h-3.5" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
                          <path stroke-linecap="round" stroke-linejoin="round" d="M19 7l-.867 12.142A2 2 0 0116.138 21H7.862a2 2 0 01-1.995-1.858L5 7m5 4v6m4-6v6m1-10V4a1 1 0 00-1-1h-4a1 1 0 00-1 1v3M4 7h16" />
                        </svg>
                      </button>
                    </div>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>
      </div>

      <!-- Note -->
      <p class="text-xs text-gray-400 dark:text-slate-500">
        Zeek writes <span class="font-mono">capture-YYYY-MM-DD.pcap</span> and rotates at midnight - one file per day.
        Open in <span class="font-mono">Wireshark</span> or analyse with <span class="font-mono">tshark</span>.
      </p>

    </div>
  </AppLayout>
</template>

<script setup>
import { ref, computed, onMounted, nextTick } from 'vue'
import AppLayout from '../components/AppLayout.vue'
import api from '../api/client.js'
import { useAuthStore } from '../stores/auth.js'

const auth    = useAuthStore()
const files   = ref([])
const loading = ref(true)

async function fetchList() {
  loading.value = true
  try {
    const { data } = await api.get('/api/pcaps/')
    files.value = data
  } catch (e) {
    console.error('[PCAPs] Failed to load file list:', e)
    files.value = []
  } finally {
    loading.value = false
  }
}

// Group files by calendar date (based on modified_at unix timestamp)
const groupedFiles = computed(() => {
  const map = new Map()
  for (const f of files.value) {
    const d = new Date(f.modified_at * 1000)
    const label = d.toLocaleDateString('en-GB', { weekday: 'long', year: 'numeric', month: 'long', day: 'numeric' })
    if (!map.has(label)) map.set(label, [])
    map.get(label).push(f)
  }
  // Newest group first
  return [...map.entries()]
    .map(([label, fs]) => ({ label, files: fs }))
    .sort((a, b) => {
      const aTime = Math.max(...a.files.map(f => f.modified_at))
      const bTime = Math.max(...b.files.map(f => f.modified_at))
      return bTime - aTime
    })
})

function download(filename) {
  const token = auth.token
  const url   = `/api/pcaps/${encodeURIComponent(filename)}?token=${encodeURIComponent(token)}`
  window.location.href = url
}

const passwordInput = ref(null)
const deleteModal = ref({ show: false, filename: '', password: '', loading: false, error: '' })

function confirmDelete(filename) {
  deleteModal.value = { show: true, filename, password: '', loading: false, error: '' }
  nextTick(() => passwordInput.value?.focus())
}

function cancelDelete() {
  deleteModal.value = { show: false, filename: '', password: '', loading: false, error: '' }
}

async function submitDelete() {
  if (!deleteModal.value.password) return
  deleteModal.value.loading = true
  deleteModal.value.error   = ''
  try {
    await api.delete(`/api/pcaps/${encodeURIComponent(deleteModal.value.filename)}`, {
      data: { password: deleteModal.value.password },
    })
    files.value = files.value.filter(f => f.filename !== deleteModal.value.filename)
    cancelDelete()
  } catch (e) {
    deleteModal.value.error   = e.response?.data?.detail ?? 'Delete failed'
    deleteModal.value.loading = false
  }
}

function formatSize(bytes) {
  if (bytes === 0) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB']
  const i = Math.floor(Math.log(bytes) / Math.log(1024))
  return (bytes / Math.pow(1024, i)).toFixed(1) + ' ' + units[i]
}

function formatTime(ts) {
  return new Date(ts * 1000).toLocaleString('en-GB', {
    hour: '2-digit', minute: '2-digit',
  })
}

onMounted(fetchList)
</script>
