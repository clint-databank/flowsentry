<script setup lang="ts">
type Policy = {
  id: number
  name: string
  scope: string
  customer_id: number
  prefix: string
  thresholds: Record<string, number>
  action: string
  enabled: boolean
}

const { data: policies, refresh } = await useFetch<Policy[]>('/api/v1/policies')
const name = ref('demo-auto-rtbh')
const scope = ref('global')
const action = ref('alert')
const enabled = ref(true)
const pps = ref(100000)
const bps = ref(2000000000)
const error = ref('')

async function createPolicy() {
  error.value = ''
  try {
    await $fetch('/api/v1/policies', {
      method: 'POST',
      headers: authHeaders(),
      body: {
        name: name.value,
        scope: scope.value,
        action: action.value,
        enabled: enabled.value,
        thresholds: { pps: pps.value, bps: bps.value, fps: 20000, uniq_src: 5000, baseline_sigma: 4, syn_ratio: 5 }
      }
    })
    await refresh()
  } catch {
    error.value = 'Login as admin before changing policies.'
  }
}
</script>

<template>
  <main class="p-6">
    <h1 class="text-xl font-semibold">Policies</h1>
    <form class="mt-4 grid gap-3 rounded-lg border border-base-300 bg-base-200 p-4 lg:grid-cols-[1fr_auto_auto_auto_auto_auto]" @submit.prevent="createPolicy">
      <input v-model="name" class="input input-bordered input-sm" placeholder="Policy name">
      <select v-model="scope" class="select select-bordered select-sm"><option>global</option><option>customer</option><option>prefix</option></select>
      <select v-model="action" class="select select-bordered select-sm"><option>alert</option><option>auto_rtbh</option><option>auto_flowspec</option></select>
      <input v-model.number="pps" class="input input-bordered input-sm" type="number" placeholder="pps">
      <input v-model.number="bps" class="input input-bordered input-sm" type="number" placeholder="bps">
      <button class="btn btn-primary btn-sm" type="submit">Add</button>
    </form>
    <div class="mt-4 overflow-hidden rounded-lg border border-base-300 bg-base-200">
      <table class="table">
        <thead><tr><th>Name</th><th>Scope</th><th>Action</th><th>Enabled</th><th>Thresholds</th></tr></thead>
        <tbody>
          <tr v-for="policy in policies" :key="policy.id">
            <td>{{ policy.name }}</td>
            <td>{{ policy.scope }}</td>
            <td>{{ policy.action }}</td>
            <td>{{ policy.enabled }}</td>
            <td>{{ policy.thresholds }}</td>
          </tr>
        </tbody>
      </table>
    </div>
    <p v-if="error" class="mt-3 text-sm text-error">{{ error }}</p>
  </main>
</template>
