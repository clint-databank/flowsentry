<script setup lang="ts">
const email = ref('admin@local')
const password = ref('')
const error = ref('')
const pending = ref(false)

async function login() {
  pending.value = true
  error.value = ''
  try {
    const response = await $fetch<{ access_token: string }>('/api/v1/auth/login', {
      method: 'POST',
      body: { email: email.value, password: password.value }
    })
    const token = useCookie<string | null>('flowsentry.token', { sameSite: 'lax', maxAge: 60 * 60 * 12 })
    token.value = response.access_token
    localStorage.setItem('flowsentry.token', response.access_token)
    await navigateTo('/')
  } catch {
    error.value = 'Invalid credentials'
  } finally {
    pending.value = false
  }
}
</script>

<template>
  <main class="min-h-screen grid place-items-center px-6">
    <form class="w-full max-w-sm space-y-4" @submit.prevent="login">
      <div class="flex justify-center">
        <BrandLogo />
      </div>
      <label class="form-control">
        <span class="label-text">Email</span>
        <input v-model="email" class="input input-bordered" type="email" autocomplete="username">
      </label>
      <label class="form-control">
        <span class="label-text">Password</span>
        <input v-model="password" class="input input-bordered" type="password" autocomplete="current-password">
      </label>
      <p v-if="error" class="text-sm text-error">{{ error }}</p>
      <button class="btn btn-primary w-full" type="submit" :disabled="pending">
        {{ pending ? 'Signing in' : 'Sign in' }}
      </button>
    </form>
  </main>
</template>
