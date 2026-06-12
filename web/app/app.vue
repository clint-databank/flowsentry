<script setup lang="ts">
const route = useRoute()
const isLogin = computed(() => route.path === '/login')
</script>

<template>
  <div class="min-h-screen bg-base-100 text-base-content">
    <header v-if="!isLogin" class="border-b border-base-300 bg-base-200">
      <div class="flex items-center justify-between px-6 py-3">
        <NuxtLink to="/" class="text-lg">
          <BrandLogo />
        </NuxtLink>
        <nav class="flex flex-wrap gap-2 text-sm">
          <NuxtLink class="btn btn-ghost btn-sm" to="/">Dashboard</NuxtLink>
          <NuxtLink class="btn btn-ghost btn-sm" to="/attacks">Attacks</NuxtLink>
          <NuxtLink class="btn btn-ghost btn-sm" to="/mitigations">Mitigations</NuxtLink>
          <NuxtLink class="btn btn-ghost btn-sm" to="/explore">Explore</NuxtLink>
          <NuxtLink class="btn btn-ghost btn-sm" to="/network">Network</NuxtLink>
          <NuxtLink class="btn btn-ghost btn-sm" to="/onboarding">Onboarding</NuxtLink>
          <NuxtLink class="btn btn-ghost btn-sm" to="/customers">Customers</NuxtLink>
          <NuxtLink class="btn btn-ghost btn-sm" to="/policies">Policies</NuxtLink>
          <NuxtLink class="btn btn-ghost btn-sm" to="/settings">Settings</NuxtLink>
          <NuxtLink class="btn btn-primary btn-sm" to="/login">Login</NuxtLink>
        </nav>
      </div>
    </header>
    <NuxtPage />
  </div>
</template>
