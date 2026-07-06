<template>
  <div class="min-h-screen flex items-center justify-center bg-gray-50 dark:bg-surface-900 px-4">
    <div class="w-full max-w-sm">

      <div class="mb-8 text-center">
        <img
          :src="isDark ? '/logo-dark.png' : '/logo-light.png'"
          alt="Mirage"
          class="h-16 w-auto mx-auto mb-4 object-contain"
        />
        <p class="text-sm text-gray-500 dark:text-slate-400">Honeypot Intelligence Platform</p>
      </div>

      <form
        @submit.prevent="submit"
        class="bg-white dark:bg-surface-800 border border-gray-200 dark:border-surface-600 px-8 py-8 shadow-sm"
      >
        <div class="space-y-4">
          <div>
            <label for="username" class="block text-xs font-medium text-gray-600 dark:text-slate-400 mb-1 uppercase tracking-wide">
              Username
            </label>
            <input
              id="username"
              v-model="form.username"
              type="text"
              autocomplete="username"
              required
              class="w-full bg-gray-50 dark:bg-surface-700 border border-gray-200 dark:border-slate-600 px-3 py-2
                     text-gray-900 dark:text-slate-100 placeholder-gray-400 dark:placeholder-slate-500 text-sm
                     focus:outline-none focus:ring-1 focus:ring-accent-500 focus:border-accent-500 transition"
              placeholder="admin"
            />
          </div>

          <div>
            <label for="password" class="block text-xs font-medium text-gray-600 dark:text-slate-400 mb-1 uppercase tracking-wide">
              Password
            </label>
            <input
              id="password"
              v-model="form.password"
              type="password"
              autocomplete="current-password"
              required
              class="w-full bg-gray-50 dark:bg-surface-700 border border-gray-200 dark:border-slate-600 px-3 py-2
                     text-gray-900 dark:text-slate-100 placeholder-gray-400 dark:placeholder-slate-500 text-sm
                     focus:outline-none focus:ring-1 focus:ring-accent-500 focus:border-accent-500 transition"
              placeholder="••••••••"
            />
          </div>

          <p v-if="error" class="text-xs text-danger-400 bg-danger-500/10 px-3 py-2">
            {{ error }}
          </p>

          <button
            type="submit"
            :disabled="loading"
            class="w-full bg-accent-500 hover:bg-accent-400 disabled:opacity-50
                   text-white font-medium rounded px-4 py-2 text-sm
                   transition focus:outline-none focus:ring-2 focus:ring-accent-500 focus:ring-offset-2
                   focus:ring-offset-white dark:focus:ring-offset-surface-800"
          >
            <span v-if="loading">Signing in...</span>
            <span v-else>Sign in</span>
          </button>
        </div>
      </form>

    </div>
  </div>
</template>

<script setup>
import { reactive, ref } from 'vue'
import { useRouter } from 'vue-router'
import { useAuthStore } from '../stores/auth.js'
import { useTheme } from '../composables/useTheme.js'
import axios from 'axios'

const router = useRouter()
const auth = useAuthStore()
const { isDark } = useTheme()

const form = reactive({ username: '', password: '' })
const loading = ref(false)
const error = ref(null)

async function submit() {
  loading.value = true
  error.value = null

  try {
    const params = new URLSearchParams()
    params.append('username', form.username)
    params.append('password', form.password)

    const { data } = await axios.post('/api/auth/login', params, {
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    })

    auth.setAuth(data.access_token, data.username ?? form.username, data.role ?? 'admin')
    router.push('/')
  } catch (err) {
    if (err.response?.status === 401) {
      error.value = 'Invalid username or password.'
    } else if (err.response?.status === 429) {
      error.value = 'Too many attempts. Please wait a moment.'
    } else {
      error.value = 'Could not reach the portal API. Check that the backend is running.'
    }
  } finally {
    loading.value = false
  }
}
</script>
