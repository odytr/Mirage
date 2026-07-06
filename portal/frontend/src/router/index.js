import { createRouter, createWebHistory } from 'vue-router'
import { useAuthStore } from '../stores/auth.js'

import LoginView from '../views/LoginView.vue'
import DashboardView from '../views/DashboardView.vue'
import ThreatsView from '../views/ThreatsView.vue'
import AnalysisView from '../views/AnalysisView.vue'
import KibanaView from '../views/KibanaView.vue'
import SessionReplayView from '../views/SessionReplayView.vue'
import ReportsView from '../views/ReportsView.vue'
import PcapsView from '../views/PcapsView.vue'
import MalwareView from '../views/MalwareView.vue'
import BlocklistView from '../views/BlocklistView.vue'
import IDSView from '../views/IDSView.vue'
import AttackMapView from '../views/AttackMapView.vue'
import DecoyView from '../views/DecoyView.vue'
import HoneydView from '../views/HoneydView.vue'
import CampaignsView from '../views/CampaignsView.vue'
import KillChainView from '../views/KillChainView.vue'
import MailView from '../views/MailView.vue'
import DossierView from '../views/DossierView.vue'
import UsersView from '../views/UsersView.vue'
import ApiHealthView from '../views/ApiHealthView.vue'

const routes = [
  {
    path: '/login',
    name: 'Login',
    component: LoginView,
    meta: { requiresAuth: false },
  },
  {
    path: '/',
    name: 'Dashboard',
    component: DashboardView,
    meta: { requiresAuth: true },
  },
  {
    path: '/map',
    name: 'AttackMap',
    component: AttackMapView,
    meta: { requiresAuth: true },
  },
  {
    path: '/threats',
    name: 'Threats',
    component: ThreatsView,
    meta: { requiresAuth: true },
  },
  {
    path: '/analysis',
    name: 'Analysis',
    component: AnalysisView,
    meta: { requiresAuth: true },
  },
  {
    path: '/kibana',
    name: 'Kibana',
    component: KibanaView,
    meta: { requiresAuth: true },
  },
  {
    path: '/sessions',
    name: 'Sessions',
    component: SessionReplayView,
    meta: { requiresAuth: true },
  },
  {
    path: '/reports',
    name: 'Reports',
    component: ReportsView,
    meta: { requiresAuth: true },
  },
  {
    path: '/pcaps',
    name: 'Pcaps',
    component: PcapsView,
    meta: { requiresAuth: true },
  },
  {
    path: '/malware',
    name: 'Malware',
    component: MalwareView,
    meta: { requiresAuth: true },
  },
  {
    path: '/blocklist',
    name: 'Blocklist',
    component: BlocklistView,
    meta: { requiresAuth: true },
  },
  {
    path: '/ids',
    name: 'IDS',
    component: IDSView,
    meta: { requiresAuth: true },
  },
  {
    path: '/decoy',
    name: 'Decoy',
    component: DecoyView,
    meta: { requiresAuth: true },
  },
  {
    path: '/honeyd',
    name: 'Honeyd',
    component: HoneydView,
    meta: { requiresAuth: true },
  },
  {
    path: '/campaigns',
    name: 'Campaigns',
    component: CampaignsView,
    meta: { requiresAuth: true },
  },
  {
    path: '/killchain',
    name: 'KillChain',
    component: KillChainView,
    meta: { requiresAuth: true },
  },
  {
    path: '/mail',
    name: 'Mail',
    component: MailView,
    meta: { requiresAuth: true },
  },
  {
    path: '/dossier/:ip',
    name: 'Dossier',
    component: DossierView,
    meta: { requiresAuth: true },
  },
  {
    path: '/admin/users',
    name: 'Users',
    component: UsersView,
    meta: { requiresAuth: true, adminOnly: true },
  },
  {
    path: '/admin/api-health',
    name: 'ApiHealth',
    component: ApiHealthView,
    meta: { requiresAuth: true, adminOnly: true },
  },
  // Catch-all: redirect unknown paths to dashboard (auth guard handles the rest)
  {
    path: '/:pathMatch(.*)*',
    redirect: '/',
  },
]

const router = createRouter({
  history: createWebHistory(),
  routes,
})

router.beforeEach((to) => {
  const auth = useAuthStore()

  // Already logged in and trying to hit /login - send to dashboard
  if (to.name === 'Login' && auth.token) {
    return { name: 'Dashboard' }
  }

  // Protected route with no token - send to login
  if (to.meta.requiresAuth && !auth.token) {
    return { name: 'Login' }
  }

  // Admin-only routes - bounce non-admins to dashboard
  if (to.meta.adminOnly && !auth.isAdmin) {
    return { name: 'Dashboard' }
  }
})

export default router
