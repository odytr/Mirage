import { defineStore } from 'pinia'
import { ref, computed } from 'vue'

export const useAuthStore = defineStore('auth', () => {
  const token    = ref(localStorage.getItem('mirage_token') || null)
  const username = ref(localStorage.getItem('mirage_user')  || null)
  const role     = ref(localStorage.getItem('mirage_role')  || 'admin')

  const isAdmin   = computed(() => role.value === 'admin')
  const isVisitor = computed(() => role.value === 'visitor')
  const canEdit   = computed(() => role.value === 'admin' || role.value === 'analyst')

  function setAuth(accessToken, user, userRole = 'admin') {
    token.value    = accessToken
    username.value = user
    role.value     = userRole
    localStorage.setItem('mirage_token', accessToken)
    localStorage.setItem('mirage_user',  user)
    localStorage.setItem('mirage_role',  userRole)
  }

  function clearAuth() {
    token.value    = null
    username.value = null
    role.value     = 'admin'
    localStorage.removeItem('mirage_token')
    localStorage.removeItem('mirage_user')
    localStorage.removeItem('mirage_role')
  }

  return { token, username, role, isAdmin, isVisitor, canEdit, setAuth, clearAuth }
})
