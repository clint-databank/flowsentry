export function useApi() {
  const config = useRuntimeConfig()
  return $fetch.create({
    baseURL: config.public.apiBase,
    onRequest({ options }) {
      const token = process.client ? localStorage.getItem('flowsentry.token') : null
      if (token) {
        const headers = new Headers(options.headers)
        headers.set('Authorization', `Bearer ${token}`)
        options.headers = headers
      }
    }
  })
}

export function authHeaders(): HeadersInit | undefined {
  const cookieToken = useCookie<string | null>('flowsentry.token')
  const token = cookieToken.value || (process.client ? localStorage.getItem('flowsentry.token') : null)
  return token ? { Authorization: `Bearer ${token}` } : undefined
}
