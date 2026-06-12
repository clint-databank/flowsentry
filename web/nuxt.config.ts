import tailwindcss from '@tailwindcss/vite'

export default defineNuxtConfig({
  devtools: { enabled: true },
  modules: ['@pinia/nuxt'],
  app: {
    head: {
      title: 'FlowSentry',
      link: [
        { rel: 'icon', type: 'image/svg+xml', href: '/favicon.svg' },
        { rel: 'shortcut icon', href: '/favicon.svg' }
      ],
      meta: [
        { name: 'theme-color', content: '#090b0f' }
      ]
    }
  },
  typescript: {
    strict: true,
    typeCheck: true
  },
  runtimeConfig: {
    apiServerBase: import.meta.env.NUXT_API_SERVER_BASE || 'http://127.0.0.1:8080/api/v1',
    public: {
      apiBase: import.meta.env.NUXT_PUBLIC_API_BASE || '/api/v1'
    }
  },
  nitro: {
    devProxy: {
      '/api/v1': {
        target: 'http://127.0.0.1:8080/api/v1',
        changeOrigin: true
      }
    }
  },
  css: ['~/assets/css/main.css'],
  vite: {
    plugins: [tailwindcss()]
  }
})
