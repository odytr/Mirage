<template>
  <AppLayout>
    <div class="p-6 max-w-7xl mx-auto">
      <header class="mb-6 flex items-center justify-between">
        <div>
          <h1 class="text-2xl font-semibold text-gray-900 dark:text-slate-100">User Management</h1>
          <p class="text-sm text-gray-500 dark:text-slate-400">
            Manage portal accounts and review login history. Admin only.
          </p>
        </div>
        <button
          v-if="tab === 'users'"
          @click="openCreate"
          class="bg-accent-500 hover:bg-accent-400 text-white text-sm font-medium px-4 py-2"
        >+ Add user</button>
      </header>

      <div class="flex gap-4 border-b border-gray-200 dark:border-surface-600 mb-4">
        <button
          v-for="t in ['users', 'login-history', 'allowlist']" :key="t"
          @click="tab = t"
          :class="tab === t
            ? 'border-b-2 border-accent-500 text-gray-900 dark:text-slate-100'
            : 'text-gray-500 dark:text-slate-400 hover:text-gray-700'"
          class="px-3 py-2 text-sm font-medium -mb-px"
        >{{ { users: 'Users', 'login-history': 'Login history', allowlist: 'Admin Allowlist' }[t] }}</button>
      </div>

      <p v-if="error" class="mb-4 text-sm text-danger-400 bg-danger-500/10 px-3 py-2">{{ error }}</p>

      <!-- USERS TAB ---------------------------------------------------- -->
      <section v-if="tab === 'users'">
        <div class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-surface-600 overflow-hidden">
          <table class="w-full text-sm">
            <thead class="bg-gray-50 dark:bg-surface-700 text-xs uppercase text-gray-500 dark:text-slate-400">
              <tr>
                <th class="text-left px-4 py-2">Username</th>
                <th class="text-left px-4 py-2">Role</th>
                <th class="text-left px-4 py-2">IP allowlist</th>
                <th class="text-left px-4 py-2">Status</th>
                <th class="text-left px-4 py-2">Last login</th>
                <th class="text-right px-4 py-2">Actions</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="u in users" :key="u.id" class="border-t border-gray-100 dark:border-surface-700">
                <td class="px-4 py-2 font-mono text-gray-900 dark:text-slate-100">{{ u.username }}</td>
                <td class="px-4 py-2">
                  <span :class="roleClass(u.role)" class="text-[10px] px-2 py-0.5 uppercase font-medium">{{ u.role }}</span>
                </td>
                <td class="px-4 py-2 font-mono text-xs text-gray-600 dark:text-slate-300">
                  {{ u.ip_allowlist || '-' }}
                </td>
                <td class="px-4 py-2">
                  <span :class="u.disabled ? 'text-danger-400' : 'text-green-500'">
                    {{ u.disabled ? 'Disabled' : 'Active' }}
                  </span>
                </td>
                <td class="px-4 py-2 text-xs text-gray-500 dark:text-slate-400">
                  <div v-if="u.last_login_at">{{ fmtTime(u.last_login_at) }}</div>
                  <div v-if="u.last_login_ip" class="font-mono">{{ u.last_login_ip }}</div>
                  <span v-if="!u.last_login_at">never</span>
                </td>
                <td class="px-4 py-2 text-right space-x-2">
                  <button @click="openEdit(u)" class="text-xs text-accent-500 hover:underline">Edit</button>
                  <button
                    @click="del(u)"
                    :disabled="u.username === auth.username"
                    class="text-xs text-danger-400 hover:underline disabled:opacity-30"
                  >Delete</button>
                </td>
              </tr>
              <tr v-if="!users.length">
                <td colspan="6" class="px-4 py-6 text-center text-gray-500 dark:text-slate-400">No users yet.</td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>

      <!-- ALLOWLIST TAB --------------------------------------------------- -->
      <section v-if="tab === 'allowlist'" class="max-w-lg space-y-4">
        <p class="text-sm text-gray-500 dark:text-slate-400">
          IPs permitted to reach <span class="font-mono">admin.example.com</span> - Caddy drops everyone else with 403 before the login page is shown.
        </p>

        <div v-if="allowlistError" class="bg-danger-500/10 border border-danger-500/30 text-danger-400 text-sm rounded-lg px-4 py-3">
          {{ allowlistError }}
        </div>
        <div v-if="allowlistMsg" class="text-sm rounded-lg px-4 py-3"
          :class="allowlistOk ? 'bg-success-500/10 border border-success-500/30 text-success-400' : 'bg-danger-500/10 border border-danger-500/30 text-danger-400'">
          {{ allowlistMsg }}
        </div>

        <div class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-surface-600 p-4 space-y-3">
          <div v-if="allowlistLoading" class="space-y-2">
            <div v-for="i in 4" :key="i" class="h-8 bg-gray-100 dark:bg-slate-700 rounded animate-pulse" />
          </div>
          <div v-else class="space-y-2">
            <div v-for="ip in allowlistIps" :key="ip"
              class="flex items-center justify-between px-3 py-2 bg-gray-50 dark:bg-surface-900 text-sm font-mono">
              <span class="text-gray-800 dark:text-slate-200">{{ ip }}</span>
              <button
                v-if="ip !== '127.0.0.1' && ip !== '::1'"
                @click="removeIp(ip)"
                :disabled="allowlistSaving"
                class="text-danger-400 hover:text-danger-300 disabled:opacity-40 transition text-xs px-2 py-0.5 hover:bg-danger-500/10">
                Remove
              </button>
              <span v-else class="text-[10px] text-gray-400 dark:text-slate-500 px-2">locked</span>
            </div>
          </div>

          <div class="flex gap-2 pt-1">
            <input
              v-model="newIp"
              @keydown.enter="addIp"
              placeholder="1.2.3.4 or 1.2.3.0/24"
              class="flex-1 px-3 py-2 text-sm border border-gray-300 dark:border-slate-600
                     bg-white dark:bg-surface-900 text-gray-800 dark:text-slate-200
                     placeholder-gray-400 dark:placeholder-slate-500
                     focus:outline-none focus:ring-2 focus:ring-accent-500/50 font-mono"
            />
            <button
              @click="addIp"
              :disabled="!newIp.trim() || allowlistSaving"
              class="px-4 py-2 text-sm font-medium bg-accent-500 text-white
                     hover:bg-accent-400 disabled:opacity-40 disabled:cursor-not-allowed transition">
              {{ allowlistSaving ? 'Saving...' : 'Add IP' }}
            </button>
          </div>
        </div>
      </section>

      <!-- LOGIN HISTORY TAB --------------------------------------------- -->
      <section v-if="tab === 'login-history'">
        <div class="flex items-center gap-2 mb-3">
          <input
            v-model="historyUserFilter"
            placeholder="Filter by username"
            class="bg-white dark:bg-surface-700 border border-gray-200 dark:border-slate-600 px-2 py-1 text-sm"
          />
          <button @click="loadHistory" class="text-sm bg-accent-500 hover:bg-accent-400 text-white px-3 py-1">Search</button>
        </div>
        <div class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-surface-600 overflow-hidden">
          <table class="w-full text-sm">
            <thead class="bg-gray-50 dark:bg-surface-700 text-xs uppercase text-gray-500 dark:text-slate-400">
              <tr>
                <th class="text-left px-4 py-2">When</th>
                <th class="text-left px-4 py-2">User</th>
                <th class="text-left px-4 py-2">Action</th>
                <th class="text-left px-4 py-2">Result</th>
                <th class="text-left px-4 py-2">Client IP</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="(e, i) in history" :key="i" class="border-t border-gray-100 dark:border-surface-700">
                <td class="px-4 py-2 text-xs text-gray-500 dark:text-slate-400">{{ fmtTime(e.timestamp) }}</td>
                <td class="px-4 py-2 font-mono">{{ e.user }}</td>
                <td class="px-4 py-2">{{ humanAction(e.action) }}</td>
                <td class="px-4 py-2">
                  <span :class="e.result === 'ok' ? 'text-green-500' : 'text-danger-400'">{{ e.result }}</span>
                </td>
                <td class="px-4 py-2 font-mono text-xs">{{ e.client_ip }}</td>
              </tr>
              <tr v-if="!history.length">
                <td colspan="5" class="px-4 py-6 text-center text-gray-500 dark:text-slate-400">No login events yet.</td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>
    </div>

    <!-- CREATE/EDIT MODAL ---------------------------------------------- -->
    <div v-if="modal.open"
         class="fixed inset-0 bg-black/40 flex items-center justify-center z-50"
         @click.self="modal.open = false">
      <div class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-surface-600 w-full max-w-md p-6">
        <h2 class="text-lg font-semibold mb-4 text-gray-900 dark:text-slate-100">
          {{ modal.mode === 'create' ? 'Create user' : 'Edit user' }}
        </h2>

        <form @submit.prevent="saveModal" class="space-y-3">
          <div v-if="modal.mode === 'create'">
            <label class="block text-xs uppercase mb-1 text-gray-500 dark:text-slate-400">Username</label>
            <input v-model="modal.form.username" required minlength="3" maxlength="64" pattern="[a-z0-9._\-]+"
                   class="w-full bg-gray-50 dark:bg-surface-700 border border-gray-200 dark:border-slate-600 px-3 py-2 text-sm" />
            <p class="text-[10px] text-gray-500 mt-1">Lowercase, digits, dot, dash, underscore. 3-64 chars.</p>
          </div>

          <div>
            <label class="block text-xs uppercase mb-1 text-gray-500 dark:text-slate-400">
              {{ modal.mode === 'create' ? 'Password' : 'New password (leave blank to keep)' }}
            </label>
            <input v-model="modal.form.password" type="password"
                   :required="modal.mode === 'create'"
                   :minlength="modal.form.password ? 12 : 0" maxlength="256"
                   class="w-full bg-gray-50 dark:bg-surface-700 border border-gray-200 dark:border-slate-600 px-3 py-2 text-sm" />
            <p class="text-[10px] text-gray-500 mt-1">Min 12 characters.</p>
          </div>

          <div>
            <label class="block text-xs uppercase mb-1 text-gray-500 dark:text-slate-400">Role</label>
            <select v-model="modal.form.role"
                    class="w-full bg-gray-50 dark:bg-surface-700 border border-gray-200 dark:border-slate-600 px-3 py-2 text-sm">
              <option value="admin">Admin</option>
              <option value="analyst">Analyst</option>
              <option value="visitor">Visitor (view-only, no exports)</option>
            </select>
          </div>

          <div>
            <label class="block text-xs uppercase mb-1 text-gray-500 dark:text-slate-400">
              IP allowlist
              <span v-if="modal.form.role === 'admin'" class="text-danger-400">*</span>
            </label>
            <input v-model="modal.form.ip_allowlist" maxlength="512"
                   placeholder="e.g. 10.0.0.5, 192.168.1.0/24"
                   class="w-full bg-gray-50 dark:bg-surface-700 border border-gray-200 dark:border-slate-600 px-3 py-2 text-sm font-mono" />
            <p class="text-[10px] text-gray-500 mt-1">
              Comma-separated IPs or CIDRs. {{ modal.form.role === 'admin'
                ? 'Required for admin accounts.'
                : 'Optional. Empty = no IP restriction.' }}
            </p>
          </div>

          <div v-if="modal.mode === 'edit'" class="flex items-center gap-2">
            <input id="dis" type="checkbox" v-model="modal.form.disabled"
                   :disabled="modal.form.username === auth.username"
                   class="w-4 h-4" />
            <label for="dis" class="text-sm text-gray-700 dark:text-slate-300">Disabled (cannot log in)</label>
          </div>

          <p v-if="modal.error" class="text-xs text-danger-400 bg-danger-500/10 px-3 py-2">{{ modal.error }}</p>

          <div class="flex justify-end gap-2 pt-2">
            <button type="button" @click="modal.open = false"
                    class="text-sm px-3 py-1 text-gray-500 hover:text-gray-700">Cancel</button>
            <button type="submit"
                    class="text-sm bg-accent-500 hover:bg-accent-400 text-white px-3 py-1">Save</button>
          </div>
        </form>
      </div>
    </div>
  </AppLayout>
</template>

<script setup>
import { reactive, ref, onMounted } from 'vue'
import AppLayout from '../components/AppLayout.vue'
import { useAuthStore } from '../stores/auth.js'
import api from '../api/client.js'

const auth = useAuthStore()

const tab = ref('users')
const users = ref([])
const history = ref([])
const historyUserFilter = ref('')
const error = ref(null)

const modal = reactive({
  open: false,
  mode: 'create',
  editingId: null,
  error: null,
  form: { username: '', password: '', role: 'analyst', ip_allowlist: '', disabled: false },
})

function roleClass(r) {
  if (r === 'admin')   return 'bg-accent-500/20 text-accent-400'
  if (r === 'analyst') return 'bg-blue-500/20 text-blue-400'
  return 'bg-gray-200 dark:bg-surface-600 text-gray-500 dark:text-slate-400'
}

function fmtTime(t) {
  if (!t) return ''
  try { return new Date(t).toLocaleString() } catch { return t }
}

function humanAction(a) {
  return ({
    login: 'Login',
    login_failed: 'Login failed',
    login_disabled_account: 'Login (disabled account)',
    login_ip_blocked: 'Login (IP not allowed)',
    admin_login_wrong_host: 'Admin login from analyst host',
  })[a] || a
}

async function load() {
  error.value = null
  try {
    const { data } = await api.get('/api/admin/users')
    users.value = data
  } catch (e) {
    error.value = e.response?.data?.detail || 'Failed to load users.'
  }
}

async function loadHistory() {
  error.value = null
  try {
    const params = new URLSearchParams()
    if (historyUserFilter.value.trim()) params.set('user', historyUserFilter.value.trim())
    params.set('page_size', '100')
    const { data } = await api.get('/api/admin/users/login-history?' + params.toString())
    history.value = data.items
  } catch (e) {
    error.value = e.response?.data?.detail || 'Failed to load history.'
  }
}

function openCreate() {
  modal.mode = 'create'
  modal.editingId = null
  modal.error = null
  modal.form = { username: '', password: '', role: 'analyst', ip_allowlist: '', disabled: false }
  modal.open = true
}

function openEdit(u) {
  modal.mode = 'edit'
  modal.editingId = u.id
  modal.error = null
  modal.form = {
    username: u.username,
    password: '',
    role: u.role,
    ip_allowlist: u.ip_allowlist,
    disabled: u.disabled,
  }
  modal.open = true
}

async function saveModal() {
  modal.error = null
  try {
    if (modal.mode === 'create') {
      await api.post('/api/admin/users', {
        username: modal.form.username.trim().toLowerCase(),
        password: modal.form.password,
        role: modal.form.role,
        ip_allowlist: modal.form.ip_allowlist.trim(),
      })
    } else {
      const body = {
        role: modal.form.role,
        ip_allowlist: modal.form.ip_allowlist.trim(),
        disabled: modal.form.disabled,
      }
      if (modal.form.password) body.password = modal.form.password
      await api.patch(`/api/admin/users/${modal.editingId}`, body)
    }
    modal.open = false
    await load()
  } catch (e) {
    modal.error = e.response?.data?.detail || 'Save failed.'
  }
}

async function del(u) {
  if (!confirm(`Delete user '${u.username}'? This cannot be undone.`)) return
  try {
    await api.delete(`/api/admin/users/${u.id}`)
    await load()
  } catch (e) {
    error.value = e.response?.data?.detail || 'Delete failed.'
  }
}

// Admin Allowlist
const allowlistIps     = ref([])
const allowlistLoading = ref(false)
const allowlistSaving  = ref(false)
const allowlistError   = ref(null)
const allowlistMsg     = ref(null)
const allowlistOk      = ref(true)
const newIp            = ref('')

async function refreshAllowlist() {
  allowlistLoading.value = true
  allowlistError.value   = null
  try {
    const { data } = await api.get('/api/admin/caddy-allowlist')
    allowlistIps.value = data.ips
  } catch {
    allowlistError.value = 'Could not load allowlist - firewall-agent may be unreachable.'
  } finally {
    allowlistLoading.value = false
  }
}

async function saveAllowlist(ips) {
  allowlistSaving.value = true
  allowlistMsg.value    = null
  try {
    await api.put('/api/admin/caddy-allowlist', { ips })
    allowlistIps.value = ips
    allowlistMsg.value = 'Allowlist updated and Caddy reloaded.'
    allowlistOk.value  = true
  } catch (e) {
    allowlistMsg.value = e?.response?.data?.detail || 'Failed to update allowlist.'
    allowlistOk.value  = false
  } finally {
    allowlistSaving.value = false
  }
}

function addIp() {
  const ip = newIp.value.trim()
  if (!ip) return
  if (allowlistIps.value.includes(ip)) {
    allowlistMsg.value = `${ip} is already in the list.`
    allowlistOk.value  = false
    return
  }
  newIp.value = ''
  saveAllowlist([...allowlistIps.value, ip])
}

function removeIp(ip) {
  saveAllowlist(allowlistIps.value.filter(x => x !== ip))
}

onMounted(() => {
  load()
  loadHistory()
  refreshAllowlist()
})
</script>
