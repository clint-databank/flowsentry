<script setup lang="ts">
type Check = { name: string; ok: boolean; detail: string }
type DeviceCheck = {
  id: number
  name: string
  address: string
  status: string
  status_error: string
  collector_packets: number
  collector_flows: number
  collector_errors: number
  interfaces: number
  last_seen_at?: string
  last_packet_at?: string
  checks: Check[]
}

const { data: devices, refresh } = await useFetch<DeviceCheck[]>('/api/v1/system/onboarding')

async function refreshChecks() {
  await refresh()
}
</script>

<template>
  <main class="p-6">
    <div class="flex items-center justify-between gap-4">
      <h1 class="text-xl font-semibold">Router Onboarding</h1>
      <button class="btn btn-sm" type="button" @click="refreshChecks">Refresh</button>
    </div>

    <section class="mt-4 grid gap-4">
      <div v-for="device in devices" :key="device.id" class="rounded-lg border border-base-300 bg-base-200">
        <div class="flex flex-wrap items-center justify-between gap-3 border-b border-base-300 px-4 py-3">
          <div>
            <NuxtLink class="font-medium hover:underline" :to="`/network/${device.id}`">{{ device.name }}</NuxtLink>
            <div class="text-sm opacity-70">{{ device.address }}</div>
          </div>
          <span
            class="badge"
            :class="{ 'badge-success': device.status === 'up', 'badge-error': device.status === 'down', 'badge-ghost': device.status === 'unknown' }"
          >{{ device.status }}</span>
        </div>
        <div class="grid gap-3 p-4 md:grid-cols-5">
          <div v-for="check in device.checks" :key="check.name" class="rounded border border-base-300 bg-base-100 p-3">
            <div class="flex items-center justify-between gap-2">
              <div class="text-sm font-medium">{{ check.name.replaceAll('_', ' ') }}</div>
              <span class="badge badge-sm" :class="check.ok ? 'badge-success' : 'badge-warning'">{{ check.ok ? 'ok' : 'check' }}</span>
            </div>
            <div class="mt-2 text-xs opacity-70">{{ check.detail }}</div>
          </div>
        </div>
        <div class="grid gap-3 border-t border-base-300 px-4 py-3 text-sm md:grid-cols-4">
          <div>{{ device.collector_packets }} datagrams</div>
          <div>{{ device.collector_flows }} flows</div>
          <div>{{ device.interfaces }} interfaces</div>
          <div>{{ device.last_seen_at || device.last_packet_at || 'waiting for traffic' }}</div>
        </div>
      </div>
    </section>
  </main>
</template>
