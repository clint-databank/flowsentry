<script setup lang="ts">
type Exporter = {
  id: number
  name: string
  address: string
  site: string
  description: string
  flow_protocol: string
  flow_port: number
  sampling_rate: number
  snmp_version: string
  snmp_port: number
  status: string
  status_error: string
  last_seen_at?: string
  last_poll_at?: string
  collector_packets: number
  collector_flows: number
  collector_errors: number
  last_packet_at?: string
  last_error_at?: string
  last_error: string
}

type InterfaceRow = {
  if_index: number
  name: string
  alias: string
  speed_bps: number
  updated_at: string
}

const route = useRoute()
const { data: exporter } = await useFetch<Exporter>(`/api/v1/exporters/${route.params.id}`)
const { data: interfaces } = await useFetch<InterfaceRow[]>(`/api/v1/exporters/${route.params.id}/interfaces`)
</script>

<template>
  <main class="p-6">
    <div class="flex items-center justify-between gap-4">
      <div>
        <h1 class="text-xl font-semibold">{{ exporter?.name || 'Device' }}</h1>
        <div class="text-sm opacity-70">{{ exporter?.address }} · {{ exporter?.site || 'unassigned' }}</div>
      </div>
      <NuxtLink class="btn btn-sm" to="/network">Back</NuxtLink>
    </div>

    <section class="mt-4 grid gap-4 md:grid-cols-4">
      <div class="rounded-lg border border-base-300 bg-base-200 p-4">
        <div class="text-sm opacity-70">Status</div>
        <div class="mt-2 text-2xl font-semibold">{{ exporter?.status }}</div>
        <div class="mt-1 text-xs opacity-70">{{ exporter?.status_error }}</div>
      </div>
      <div class="rounded-lg border border-base-300 bg-base-200 p-4">
        <div class="text-sm opacity-70">Decoded flows</div>
        <div class="mt-2 text-2xl font-semibold">{{ exporter?.collector_flows || 0 }}</div>
        <div class="mt-1 text-xs opacity-70">{{ exporter?.collector_packets || 0 }} datagrams</div>
      </div>
      <div class="rounded-lg border border-base-300 bg-base-200 p-4">
        <div class="text-sm opacity-70">Decode errors</div>
        <div class="mt-2 text-2xl font-semibold">{{ exporter?.collector_errors || 0 }}</div>
        <div class="mt-1 text-xs text-error">{{ exporter?.last_error }}</div>
      </div>
      <div class="rounded-lg border border-base-300 bg-base-200 p-4">
        <div class="text-sm opacity-70">Protocol</div>
        <div class="mt-2 text-2xl font-semibold">{{ exporter?.flow_protocol }}</div>
        <div class="mt-1 text-xs opacity-70">:{{ exporter?.flow_port }} / {{ exporter?.sampling_rate }}:1</div>
      </div>
    </section>

    <section class="mt-4 overflow-hidden rounded-lg border border-base-300 bg-base-200">
      <div class="border-b border-base-300 px-4 py-3 font-medium">Interfaces</div>
      <table class="table">
        <thead><tr><th>Index</th><th>Name</th><th>Alias</th><th>Speed</th><th>Updated</th></tr></thead>
        <tbody>
          <tr v-for="iface in interfaces" :key="iface.if_index">
            <td>{{ iface.if_index }}</td>
            <td>{{ iface.name || `if${iface.if_index}` }}</td>
            <td>{{ iface.alias }}</td>
            <td>{{ iface.speed_bps || 'unknown' }}</td>
            <td>{{ iface.updated_at }}</td>
          </tr>
        </tbody>
      </table>
      <div v-if="!interfaces?.length" class="p-4 text-sm opacity-70">No interfaces learned yet.</div>
    </section>
  </main>
</template>
