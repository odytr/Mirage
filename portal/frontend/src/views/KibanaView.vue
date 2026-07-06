<template>
  <AppLayout>
    <div class="flex flex-col h-full">

      <!-- Header -->
      <div class="px-6 pt-6 pb-4 flex-shrink-0">
        <h1 class="text-2xl font-bold text-gray-900 dark:text-slate-100">Kibana Dashboards</h1>
        <p class="text-gray-500 dark:text-slate-400 text-sm mt-0.5">Embedded Kibana views for raw data exploration.</p>
      </div>

      <!-- Loading state -->
      <div v-if="loading" class="px-6 flex gap-2">
        <div v-for="i in 4" :key="i" class="h-9 w-28 bg-gray-200 dark:bg-slate-700 rounded-lg animate-pulse" />
      </div>

      <!-- Error state -->
      <div
        v-else-if="error"
        class="mx-6 bg-danger-500/10 border border-danger-500/30 text-danger-400
               text-sm rounded-lg px-4 py-3"
      >
        {{ error }}
      </div>

      <!-- Tab bar + iframe -->
      <template v-else-if="dashboards.length">
        <!-- Tabs -->
        <div class="px-6 flex-shrink-0 border-b border-gray-200 dark:border-slate-700">
          <div class="flex gap-1 overflow-x-auto">
            <button
              v-for="d in dashboards"
              :key="d.slug"
              @click="activeSlug = d.slug"
              class="flex-shrink-0 px-4 py-3 text-sm font-medium border-b-2 transition whitespace-nowrap"
              :class="activeSlug === d.slug
                ? 'border-accent-500 text-gray-900 dark:text-slate-100'
                : 'border-transparent text-gray-500 dark:text-slate-400 hover:text-gray-800 dark:hover:text-slate-200'"
            >
              {{ d.title }}
            </button>
          </div>
        </div>

        <!-- Kibana iframe -->
        <div class="flex-1 relative min-h-0">
          <iframe
            v-for="d in dashboards"
            :key="d.slug"
            :src="d.embed_url"
            :class="activeSlug === d.slug ? 'block' : 'hidden'"
            class="absolute inset-0 w-full h-full border-0 bg-gray-100 dark:bg-surface-900"
            sandbox="allow-scripts allow-same-origin allow-forms allow-popups allow-popups-to-escape-sandbox"
            referrerpolicy="no-referrer"
            @load="onIframeLoad(d.slug)"
            @error="onIframeError(d.slug)"
          />

          <!-- Kibana loading overlay -->
          <div
            v-if="!loadedSlugs.has(activeSlug)"
            class="absolute inset-0 flex flex-col items-center justify-center bg-gray-100 dark:bg-surface-900 gap-3"
          >
            <svg
              class="w-6 h-6 text-gray-300 dark:text-slate-600 animate-spin"
              fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2"
            >
              <path stroke-linecap="round" stroke-linejoin="round"
                d="M16.023 9.348h4.992v-.001M2.985 19.644v-4.992m0 0h4.992m-4.993 0
                   l3.181 3.183a8.25 8.25 0 0013.803-3.7M4.031 9.865a8.25 8.25 0
                   0113.803-3.7l3.181 3.182m0-4.991v4.99"/>
            </svg>
            <p class="text-gray-400 dark:text-slate-500 text-sm">Loading Kibana...</p>
            <p class="text-gray-300 dark:text-slate-600 text-xs max-w-xs text-center">
              Kibana must be reachable at the URL in
              <code class="text-gray-400 dark:text-slate-500">KIBANA_EXTERNAL_URL</code>.
              Access via SSH tunnel if running locally.
            </p>
          </div>
        </div>
      </template>

    </div>
  </AppLayout>
</template>

<script setup>
import { ref, onMounted } from 'vue'
import AppLayout from '../components/AppLayout.vue'
import api from '../api/client.js'

const dashboards  = ref([])
const activeSlug  = ref('')
const loading     = ref(true)
const error       = ref(null)
const loadedSlugs = ref(new Set())

async function fetchDashboards() {
  loading.value = true
  try {
    const { data } = await api.get('/api/kibana/dashboards')
    dashboards.value = data
    if (data.length) activeSlug.value = data[0].slug
  } catch {
    error.value = 'Failed to load dashboard list from the portal API.'
  } finally {
    loading.value = false
  }
}

function onIframeLoad(slug) {
  const next = new Set(loadedSlugs.value)
  next.add(slug)
  loadedSlugs.value = next
}

function onIframeError(slug) {
  onIframeLoad(slug)
}

onMounted(fetchDashboards)
</script>
