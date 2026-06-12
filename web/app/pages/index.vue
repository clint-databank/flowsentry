<script setup lang="ts">
type SystemHealth = {
  status: string
  subsystems?: Record<string, string>
}

type Attack = { id: number; state: string; vector: string; victim: string }
type Mitigation = { id: number; state: string; target: string }
type TopFlow = { dst?: string; bytes: number; packets: number; flows: number }
type Point = { time: string; bps: number; pps: number; fps: number }
type ExporterStatus = { name: string; status: string; last_seen_at?: string; status_error: string }

const { data: health } = await useFetch<SystemHealth>('/api/v1/system/health')
const { data: attacks } = await useFetch<Attack[]>('/api/v1/attacks')
const { data: mitigations } = await useFetch<Mitigation[]>('/api/v1/mitigations')
const { data: topFlows } = await useFetch<TopFlow[]>('/api/v1/flows/top?by=dst&limit=8')
const { data: series } = await useFetch<Point[]>('/api/v1/flows/timeseries')
const { data: exporters } = await useFetch<ExporterStatus[]>('/api/v1/system/exporters/status')
const demoOutput = ref('')

async function runScenario(scenario: string) {
  demoOutput.value = ''
  try {
    const response = await $fetch<{ output: string }>('/api/v1/dev/scenario', {
      method: 'POST',
      headers: authHeaders(),
      body: { scenario, rows: 1000 }
    })
    demoOutput.value = response.output
    location.reload()
  } catch {
    demoOutput.value = 'Login as admin/operator before running scenarios.'
  }
}
</script>

<template>
  <main class="min-h-screen">
    <header class="border-b border-base-300 px-6 py-4">
      <h1 class="text-xl font-semibold">FlowSentry</h1>
    </header>
    <section class="grid gap-4 p-6 lg:grid-cols-4">
      <div class="rounded-lg border border-base-300 bg-base-200 p-4">
        <div class="text-sm text-base-content/60">System</div>
        <div class="mt-2 text-2xl font-semibold">{{ health?.status || 'loading' }}</div>
      </div>
      <div class="rounded-lg border border-base-300 bg-base-200 p-4">
        <div class="text-sm text-base-content/60">Active attacks</div>
        <div class="mt-2 text-2xl font-semibold">{{ attacks?.filter((a) => a.state === 'active').length || 0 }}</div>
      </div>
      <div class="rounded-lg border border-base-300 bg-base-200 p-4">
        <div class="text-sm text-base-content/60">Mitigations</div>
        <div class="mt-2 text-2xl font-semibold">{{ mitigations?.length || 0 }}</div>
      </div>
      <div class="rounded-lg border border-base-300 bg-base-200 p-4">
        <div class="text-sm text-base-content/60">Ingest</div>
        <div class="mt-2 text-2xl font-semibold">{{ series?.at(-1)?.fps || 0 }} fps</div>
        <div class="mt-1 text-xs opacity-70">{{ exporters?.filter((e) => e.status === 'up').length || 0 }} devices up</div>
      </div>
    </section>
    <section class="px-6 pb-6">
      <div class="rounded-lg border border-base-300 bg-base-200 p-4">
        <div class="mb-3 font-medium">Demo scenarios</div>
        <div class="flex flex-wrap gap-2">
          <button class="btn btn-sm" type="button" @click="runScenario('baseline')">Baseline</button>
          <button class="btn btn-sm btn-error" type="button" @click="runScenario('ntp-amp')">NTP amp</button>
          <button class="btn btn-sm btn-error" type="button" @click="runScenario('dns-amp')">DNS amp</button>
          <button class="btn btn-sm btn-warning" type="button" @click="runScenario('syn-flood')">SYN flood</button>
          <button class="btn btn-sm btn-warning" type="button" @click="runScenario('carpet-bomb')">Carpet bomb</button>
        </div>
        <pre v-if="demoOutput" class="mt-3 overflow-auto rounded bg-base-300 p-3 text-xs">{{ demoOutput }}</pre>
      </div>
    </section>
    <section class="grid gap-4 px-6 pb-6 lg:grid-cols-2">
      <div class="rounded-lg border border-base-300 bg-base-200">
        <div class="border-b border-base-300 px-4 py-3 font-medium">Top destinations</div>
        <table class="table table-sm">
          <thead><tr><th>Destination</th><th>Flows</th><th>Bytes</th></tr></thead>
          <tbody>
            <tr v-for="row in topFlows" :key="row.dst">
              <td>{{ row.dst }}</td>
              <td>{{ row.flows }}</td>
              <td>{{ row.bytes }}</td>
            </tr>
          </tbody>
        </table>
      </div>
      <div class="rounded-lg border border-base-300 bg-base-200">
        <div class="border-b border-base-300 px-4 py-3 font-medium">Recent attacks</div>
        <table class="table table-sm">
          <thead><tr><th>Vector</th><th>Victim</th><th>State</th></tr></thead>
          <tbody>
            <tr v-for="attack in attacks?.slice(0, 8)" :key="attack.id">
              <td>{{ attack.vector }}</td>
              <td>{{ attack.victim }}</td>
              <td><span class="badge badge-error">{{ attack.state }}</span></td>
            </tr>
          </tbody>
        </table>
      </div>
      <div class="rounded-lg border border-base-300 bg-base-200 lg:col-span-2">
        <div class="border-b border-base-300 px-4 py-3 font-medium">Flow sources</div>
        <table class="table table-sm">
          <thead><tr><th>Device</th><th>Status</th><th>Last seen</th><th>Note</th></tr></thead>
          <tbody>
            <tr v-for="exporter in exporters" :key="exporter.name">
              <td>{{ exporter.name }}</td>
              <td><span class="badge" :class="{ 'badge-success': exporter.status === 'up', 'badge-error': exporter.status === 'down' }">{{ exporter.status }}</span></td>
              <td>{{ exporter.last_seen_at || 'waiting' }}</td>
              <td>{{ exporter.status_error }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>
  </main>
</template>
