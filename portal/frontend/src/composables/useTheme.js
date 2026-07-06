import { ref } from 'vue'

const isDark = ref(localStorage.getItem('mirage_theme') !== 'light')

function applyTheme() {
  if (isDark.value) {
    document.documentElement.classList.add('dark')
  } else {
    document.documentElement.classList.remove('dark')
  }
}

applyTheme()

export function useTheme() {
  function toggle() {
    isDark.value = !isDark.value
    localStorage.setItem('mirage_theme', isDark.value ? 'dark' : 'light')
    applyTheme()
  }
  return { isDark, toggle }
}
