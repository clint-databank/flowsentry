<script setup lang="ts">
type Attack = {
  id: number
  started_at: string
  state: string
  victim: string
  vector: string
  severity: string
  peak_pps: number
  peak_bps: number
}

const { data: attacks } = await useFetch<Attack[]>('/api/v1/attacks')
</script>

<template>
  <main class="p-6">
    <h1 class="text-xl font-semibold">Attacks</h1>
    <div class="mt-4 overflow-hidden rounded-lg border border-base-300 bg-base-200">
      <table class="table">
        <thead><tr><th>ID</th><th>Vector</th><th>Victim</th><th>Severity</th><th>Peak pps</th><th>State</th></tr></thead>
        <tbody>
          <tr v-for="attack in attacks" :key="attack.id">
            <td><NuxtLink class="link" :to="`/attacks/${attack.id}`">{{ attack.id }}</NuxtLink></td>
            <td>{{ attack.vector }}</td>
            <td>{{ attack.victim }}</td>
            <td><span class="badge badge-error">{{ attack.severity }}</span></td>
            <td>{{ attack.peak_pps }}</td>
            <td>{{ attack.state }}</td>
          </tr>
        </tbody>
      </table>
      <div v-if="!attacks?.length" class="p-4 text-base-content/70">No attacks yet.</div>
    </div>
  </main>
</template>
