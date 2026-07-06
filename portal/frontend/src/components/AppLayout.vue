<template>
  <div class="flex h-screen bg-gray-100 dark:bg-surface-900 overflow-hidden">

    <!-- Sidebar -->
    <aside
      :class="collapsed ? 'w-14' : 'w-52'"
      class="flex-shrink-0 bg-white dark:bg-surface-800 border-r border-gray-200 dark:border-surface-600 flex flex-col transition-all duration-200"
    >
      <!-- Top: toggle arrow + logo + name -->
      <div class="flex items-center border-b border-gray-200 dark:border-surface-600 min-h-[52px]"
           :class="collapsed ? 'justify-center px-0' : 'gap-2 px-3'">
        <button
          @click="toggleCollapse"
          :title="collapsed ? 'Expand' : 'Collapse'"
          class="flex-shrink-0 flex items-center justify-center w-7 h-7
                 text-gray-400 dark:text-slate-500
                 hover:text-gray-700 dark:hover:text-slate-200
                 hover:bg-gray-100 dark:hover:bg-surface-700 transition"
        >
          <svg class="w-4 h-4 transition-transform duration-200" :class="collapsed ? 'rotate-0' : 'rotate-180'"
               fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2.5">
            <path stroke-linecap="round" stroke-linejoin="round" d="M9 5l7 7-7 7" />
          </svg>
        </button>

        <template v-if="!collapsed">
          <img
            :src="isDark ? '/logo-dark.png' : '/logo-light.png'"
            alt="Mirage"
            class="h-9 w-auto object-contain flex-shrink-0"
          />
          <span class="font-semibold text-sm text-gray-900 dark:text-slate-100 tracking-wide truncate">
            Mirage
          </span>
        </template>
      </div>

      <!-- Nav links -->
      <nav class="flex-1 py-2 overflow-y-auto overflow-x-hidden">
        <div
          v-for="link in navLinks"
          :key="link.to"
          class="relative group"
        >
          <router-link
            :to="link.to"
            :title="collapsed ? link.label : undefined"
            class="flex items-center gap-3 px-[11px] py-2 text-sm font-medium
                   text-gray-500 dark:text-slate-400
                   hover:text-gray-900 dark:hover:text-slate-100
                   hover:bg-gray-100 dark:hover:bg-surface-700 transition"
            active-class="!text-gray-900 dark:!text-slate-100 !bg-gray-100 dark:!bg-surface-700 border-l-2 border-accent-500 !pl-[9px]"
          >
            <img
              v-if="iconSrc(link)"
              :src="iconSrc(link)"
              :alt="link.label"
              :class="collapsed ? 'w-7 h-7' : 'w-5 h-5'"
              class="object-contain flex-shrink-0"
            />
            <!-- fallback SVG for links without a custom icon -->
            <svg v-else
              :class="collapsed ? 'w-7 h-7' : 'w-5 h-5'"
              class="flex-shrink-0 text-current" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="1.5">
              <path stroke-linecap="round" stroke-linejoin="round" v-if="link.to === '/sessions'"
                d="M6.75 7.5l3 2.25-3 2.25m4.5 0h3m-9 8.25h13.5A2.25 2.25 0 0021 18V6a2.25 2.25 0 00-2.25-2.25H5.25A2.25 2.25 0 003 6v12a2.25 2.25 0 002.25 2.25z" />
              <g v-else-if="link.to === '/map'">
                <circle cx="12" cy="12" r="9" />
                <path stroke-linecap="round" stroke-linejoin="round" d="M12 3a15.3 15.3 0 014 9 15.3 15.3 0 01-4 9 15.3 15.3 0 01-4-9 15.3 15.3 0 014-9zM3 12h18" />
              </g>
              <path stroke-linecap="round" stroke-linejoin="round" v-else-if="link.to === '/campaigns'"
                d="M18 18.72a9.094 9.094 0 003.741-.479 3 3 0 00-4.682-2.72m.94 3.198l.001.031c0 .225-.012.447-.037.666A11.944 11.944 0 0112 21c-2.17 0-4.207-.576-5.963-1.584A6.062 6.062 0 016 18.719m12 0a5.971 5.971 0 00-.941-3.197m0 0A5.995 5.995 0 0012 12.75a5.995 5.995 0 00-5.058 2.772m0 0a3 3 0 00-4.681 2.72 8.986 8.986 0 003.74.477m.94-3.197a5.971 5.971 0 00-.94 3.197M15 6.75a3 3 0 11-6 0 3 3 0 016 0zm6 3a2.25 2.25 0 11-4.5 0 2.25 2.25 0 014.5 0zm-13.5 0a2.25 2.25 0 11-4.5 0 2.25 2.25 0 014.5 0z" />
              <path stroke-linecap="round" stroke-linejoin="round" v-else-if="link.to === '/killchain'"
                d="M2.25 18 9 11.25l4.306 4.306a11.95 11.95 0 0 1 5.814-5.518l2.74-1.22m0 0-5.94-2.281m5.94 2.28-2.28 5.941" />
              <path stroke-linecap="round" stroke-linejoin="round" v-else-if="link.to === '/honeyd'"
                d="M5.25 14.25h13.5m-13.5 0a3 3 0 0 1-3-3m3 3a3 3 0 1 0 0 6h13.5a3 3 0 1 0 0-6m-16.5-3a3 3 0 0 1 3-3h13.5a3 3 0 0 1 3 3m-19.5 0a4.5 4.5 0 0 1 .9-2.7L5.737 5.1a3.375 3.375 0 0 1 2.7-1.35h7.126c1.062 0 2.062.5 2.7 1.35l2.587 3.45a4.5 4.5 0 0 1 .9 2.7m-19.5 0h19.5m-16.5 3h.008v.008H6v-.008Zm0 3h.008v.008H6V17.25Z" />
              <path stroke-linecap="round" stroke-linejoin="round" v-else
                d="M12 12m-2 0a2 2 0 104 0 2 2 0 00-4 0M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M4.93 19.07l1.41-1.41M17.66 6.34l1.41-1.41" />
            </svg>
            <span v-if="!collapsed" class="truncate">{{ link.label }}</span>
          </router-link>
        </div>
      </nav>

      <!-- Bottom controls -->
      <div class="border-t border-gray-200 dark:border-surface-600 py-2">
        <!-- Users (admin only) -->
        <router-link
          v-if="auth.isAdmin"
          to="/admin/users"
          title="Users"
          class="w-full flex items-center gap-3 px-[11px] py-2 text-xs
                 text-gray-500 dark:text-slate-400
                 hover:bg-gray-100 dark:hover:bg-surface-700
                 hover:text-gray-700 dark:hover:text-slate-300 transition"
          active-class="!text-gray-900 dark:!text-slate-100 !bg-gray-100 dark:!bg-surface-700"
        >
          <svg :class="collapsed ? 'w-7 h-7' : 'w-5 h-5'" class="flex-shrink-0" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
            <path stroke-linecap="round" stroke-linejoin="round" d="M17 20h5v-2a4 4 0 0 0-3-3.87M9 20H4v-2a4 4 0 0 1 3-3.87m6-4a4 4 0 1 1-8 0 4 4 0 0 1 8 0zm6 0a3 3 0 1 1-6 0 3 3 0 0 1 6 0z"/>
          </svg>
          <span v-if="!collapsed" class="truncate">Users</span>
        </router-link>

        <!-- Health (admin only) -->
        <router-link
          v-if="auth.isAdmin"
          to="/admin/api-health"
          title="Health"
          class="w-full flex items-center gap-3 px-[11px] py-2 text-xs
                 text-gray-500 dark:text-slate-400
                 hover:bg-gray-100 dark:hover:bg-surface-700
                 hover:text-gray-700 dark:hover:text-slate-300 transition"
          active-class="!text-gray-900 dark:!text-slate-100 !bg-gray-100 dark:!bg-surface-700"
        >
          <svg :class="collapsed ? 'w-7 h-7' : 'w-5 h-5'" class="flex-shrink-0" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
            <path stroke-linecap="round" stroke-linejoin="round" d="M9 12.75 11.25 15 15 9.75M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0z"/>
          </svg>
          <span v-if="!collapsed" class="truncate">Health</span>
        </router-link>

        <!-- Theme toggle (icon only) -->
        <button
          @click="toggleTheme"
          :title="isDark ? 'Light mode' : 'Dark mode'"
          class="w-full flex items-center justify-center px-[11px] py-2
                 text-gray-500 dark:text-slate-400
                 hover:bg-gray-100 dark:hover:bg-surface-700
                 hover:text-gray-700 dark:hover:text-slate-300 transition"
        >
          <svg v-if="isDark" class="w-5 h-5 flex-shrink-0" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
            <circle cx="12" cy="12" r="4"/>
            <path stroke-linecap="round" stroke-linejoin="round"
              d="M12 2v2m0 16v2M4.93 4.93l1.41 1.41m11.32 11.32 1.41 1.41M2 12h2m16 0h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/>
          </svg>
          <svg v-else class="w-5 h-5 flex-shrink-0" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
            <path stroke-linecap="round" stroke-linejoin="round" d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/>
          </svg>
        </button>

        <!-- User row (expanded) -->
        <div v-if="!collapsed" class="flex items-center justify-between px-3 py-2">
          <div class="flex items-center gap-1.5 min-w-0">
            <span class="text-xs text-gray-500 dark:text-slate-400 truncate">{{ auth.username }}</span>
            <span
              class="text-[9px] px-1 py-0.5 font-medium flex-shrink-0"
              :class="auth.isAdmin
                ? 'bg-accent-500/20 text-accent-400'
                : 'bg-gray-200 dark:bg-surface-600 text-gray-500 dark:text-slate-400'"
            >{{ auth.role }}</span>
          </div>
          <button
            @click="logout"
            class="text-xs text-gray-400 dark:text-slate-500 hover:text-danger-400 transition ml-2 flex-shrink-0"
            title="Sign out"
          >Sign out</button>
        </div>

        <!-- Sign out icon (collapsed) -->
        <button
          v-else
          @click="logout"
          title="Sign out"
          class="w-full flex items-center justify-center px-[11px] py-2
                 text-gray-400 dark:text-slate-500 hover:text-danger-400
                 hover:bg-gray-100 dark:hover:bg-surface-700 transition"
        >
          <svg class="w-7 h-7" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
            <path stroke-linecap="round" stroke-linejoin="round"
              d="M15.75 9V5.25A2.25 2.25 0 0013.5 3h-6a2.25 2.25 0 00-2.25 2.25v13.5A2.25 2.25 0 007.5 21h6a2.25 2.25 0 002.25-2.25V15M12 9l-3 3m0 0 3 3m-3-3h12.75" />
          </svg>
        </button>
      </div>
    </aside>

    <!-- Main content -->
    <main class="flex-1 min-w-0 overflow-y-auto overflow-x-hidden">
      <slot />
    </main>
  </div>
</template>

<script setup>
import { ref, computed } from 'vue'
import { useRouter } from 'vue-router'
import { useAuthStore } from '../stores/auth.js'
import { useTheme } from '../composables/useTheme.js'

const { isDark, toggle: toggleTheme } = useTheme()

const collapsed = ref(localStorage.getItem('mirage_sidebar') === 'collapsed')
function toggleCollapse() {
  collapsed.value = !collapsed.value
  localStorage.setItem('mirage_sidebar', collapsed.value ? 'collapsed' : 'expanded')
}

const _ALL_LINKS = [
  { to: '/',          label: 'Dashboard',        darkIcon: '/icons/dark/Dashboard.png',          lightIcon: '/icons/light/Dashboard.png',          adminOnly: false },
  { to: '/threats',   label: 'Threats',           darkIcon: '/icons/dark/Threats_Icon.png',        lightIcon: '/icons/light/Threats_Icon.png',        adminOnly: false },
  { to: '/campaigns', label: 'Campaigns',         darkIcon: null,                                   lightIcon: null,                                   adminOnly: false },
  { to: '/killchain', label: 'Kill Chain',        darkIcon: null,                                   lightIcon: null,                                   adminOnly: false },
  { to: '/analysis',  label: 'AI Analysis',       darkIcon: '/icons/dark/AI_Analysis.png',         lightIcon: '/icons/light/AI_Analysis.png',         adminOnly: false },
  { to: '/reports',   label: 'Reports',           darkIcon: '/icons/dark/Reports.png',             lightIcon: '/icons/light/Reports.png',             adminOnly: false },
  { to: '/sessions',  label: 'Session Replay',    darkIcon: '/icons/dark/Sessio_Reply.png',         lightIcon: '/icons/light/Sessio_Reply.png',        adminOnly: false },
  { to: '/pcaps',     label: 'PCAP Captures',     darkIcon: '/icons/dark/PCAP_Capture.png',        lightIcon: '/icons/light/PCAP_Capture.png',        adminOnly: false },
  { to: '/malware',    label: 'Captured Malware',  darkIcon: '/icons/dark/Captured_Malware.png',     lightIcon: '/icons/light/Captured_Malware.png',   adminOnly: false },
  { to: '/mail',      label: 'Phishing & Spam',   darkIcon: null,                                   lightIcon: null,                                   adminOnly: false },
  { to: '/blocklist', label: 'Blocklist',         darkIcon: '/icons/dark/Blocklist.png',           lightIcon: '/icons/light/Blocklist.png',           adminOnly: true  },
  { to: '/ids',       label: 'IDS Alerts',        darkIcon: '/icons/dark/Suricata.png',            lightIcon: '/icons/light/Suricata.png',            adminOnly: false },
  { to: '/decoy',     label: 'Decoy Captures',    darkIcon: null,                                   lightIcon: null,                                   adminOnly: false },
  { to: '/honeyd',    label: 'Honeyd Hosts',      darkIcon: null,                                   lightIcon: null,                                   adminOnly: false },
  { to: '/kibana',    label: 'Kibana Dashboards', darkIcon: '/icons/dark/Kibana_Dashboards.png',   lightIcon: '/icons/light/Kibana_Dashboards.png',   adminOnly: false },
]

function iconSrc(link) {
  const src = isDark.value ? link.darkIcon : link.lightIcon
  return src || null
}

const auth = useAuthStore()
const router = useRouter()

const navLinks = computed(() =>
  _ALL_LINKS.filter(l => !l.adminOnly || auth.isAdmin)
)

function logout() {
  auth.clearAuth()
  router.push('/login')
}
</script>
