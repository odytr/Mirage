import axios from 'axios'
import { useAuthStore } from '../stores/auth.js'
import router from '../router/index.js'

const api = axios.create({
  // All requests use relative paths - nginx proxies /api to the backend container.
  // The Vite dev server proxies /api to localhost:8000 (see vite.config.js).
  baseURL: '/',
  headers: { 'Content-Type': 'application/json' },
})

// Inject the Bearer token from the auth store into every outgoing request.
api.interceptors.request.use((config) => {
  const auth = useAuthStore()
  if (auth.token) {
    config.headers.Authorization = `Bearer ${auth.token}`
  }
  return config
})

// On a 401, clear credentials and redirect to login.
api.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response?.status === 401) {
      const auth = useAuthStore()
      auth.clearAuth()
      router.push('/login')
    }
    return Promise.reject(error)
  }
)

export default api
