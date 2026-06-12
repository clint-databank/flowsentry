export default defineNuxtRouteMiddleware(async (to) => {
  const token = useCookie<string | null>('flowsentry.token')

  if (to.path === '/login') {
    if (token.value && await tokenIsValid(token.value)) {
      return navigateTo('/')
    }
    clearToken()
    return
  }

  if (!token.value) {
    return navigateTo('/login')
  }

  if (!await tokenIsValid(token.value)) {
    clearToken()
    return navigateTo('/login')
  }
})

async function tokenIsValid(token: string) {
  const config = useRuntimeConfig()
  const apiBase = process.server ? config.apiServerBase : config.public.apiBase
  try {
    await $fetch(`${apiBase}/auth/me`, {
      headers: { Authorization: `Bearer ${token}` }
    })
    return true
  } catch {
    return false
  }
}

function clearToken() {
  const token = useCookie<string | null>('flowsentry.token')
  token.value = null
  if (process.client) {
    localStorage.removeItem('flowsentry.token')
  }
}
