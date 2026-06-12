<script setup lang="ts">
type Me = { id: number; email: string; role: string }
const me = ref<Me | null>(null)
const error = ref('')

async function loadMe() {
  error.value = ''
  try {
    me.value = await $fetch<Me>('/api/v1/auth/me', { headers: authHeaders() })
  } catch {
    error.value = 'No active login.'
  }
}

function logout() {
  const token = useCookie<string | null>('flowsentry.token')
  token.value = null
  localStorage.removeItem('flowsentry.token')
  me.value = null
  navigateTo('/login')
}

onMounted(loadMe)
</script>

<template>
  <main class="p-6">
    <h1 class="text-xl font-semibold">Settings</h1>
    <section class="mt-4 rounded-lg border border-base-300 bg-base-200 p-4">
      <h2 class="font-medium">Session</h2>
      <div v-if="me" class="mt-3 grid gap-2 md:grid-cols-3">
        <div><span class="text-base-content/60">Email</span><div>{{ me.email }}</div></div>
        <div><span class="text-base-content/60">Role</span><div>{{ me.role }}</div></div>
        <button class="btn btn-sm" type="button" @click="logout">Log out</button>
      </div>
      <div v-else class="mt-3">
        <p class="text-sm text-base-content/70">{{ error || 'Checking session' }}</p>
        <NuxtLink class="btn btn-primary btn-sm mt-3" to="/login">Login</NuxtLink>
      </div>
    </section>
  </main>
</template>
