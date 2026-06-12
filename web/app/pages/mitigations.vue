<script setup lang="ts">
type Mitigation = {
  id: number
  attack_event_id: number
  kind: string
  state: string
  target: string
  ttl: string
  expires_at: string
  created_by: string
  flowspec_action: Record<string, unknown>
  communities: string[]
  error: string
}
type PeerStatus = { address: string; asn: number; families: string[]; state: string; last_error: string }
type PeerResponse = { enabled: boolean; dry_run: boolean; router_id: string; local_asn: number; peers: PeerStatus[] }

const { data: mitigations } = await useFetch<Mitigation[]>('/api/v1/mitigations')
const { data: peerStatus } = await useFetch<PeerResponse>('/api/v1/mitigation/peers')
const error = ref('')

async function withdraw(id: number) {
  error.value = ''
  const token = localStorage.getItem('flowsentry.token')
  try {
    await $fetch(`/api/v1/mitigations/${id}`, {
      method: 'DELETE',
      headers: token ? { Authorization: `Bearer ${token}` } : undefined
    })
    location.reload()
  } catch {
    error.value = 'Login as admin/operator before withdrawing.'
  }
}
</script>

<template>
  <main class="p-6">
    <h1 class="text-xl font-semibold">Mitigations</h1>
    <section class="mt-4 grid gap-4 md:grid-cols-3">
      <div class="rounded-lg border border-base-300 bg-base-200 p-4">
        <div class="text-sm opacity-70">Execution</div>
        <div class="mt-2 text-2xl font-semibold">{{ peerStatus?.enabled ? 'enabled' : 'disabled' }}</div>
        <div class="mt-1 text-xs opacity-70">{{ peerStatus?.dry_run ? 'dry-run mode' : 'live mode' }}</div>
      </div>
      <div class="rounded-lg border border-base-300 bg-base-200 p-4">
        <div class="text-sm opacity-70">Router ID</div>
        <div class="mt-2 text-2xl font-semibold">{{ peerStatus?.router_id || '-' }}</div>
        <div class="mt-1 text-xs opacity-70">local AS {{ peerStatus?.local_asn || '-' }}</div>
      </div>
      <div class="rounded-lg border border-base-300 bg-base-200 p-4">
        <div class="text-sm opacity-70">Peers</div>
        <div class="mt-2 text-2xl font-semibold">{{ peerStatus?.peers?.length || 0 }}</div>
        <div class="mt-1 text-xs opacity-70">{{ peerStatus?.peers?.map((p) => p.state).join(', ') }}</div>
      </div>
    </section>
    <div class="mt-4 overflow-hidden rounded-lg border border-base-300 bg-base-200">
      <table class="table">
        <thead><tr><th>ID</th><th>Kind</th><th>Target</th><th>State</th><th>Payload</th><th>Expires</th><th>Actor</th><th></th></tr></thead>
        <tbody>
          <tr v-for="mitigation in mitigations" :key="mitigation.id">
            <td><NuxtLink class="link" :to="`/mitigations/${mitigation.id}`">{{ mitigation.id }}</NuxtLink></td>
            <td>{{ mitigation.kind }}</td>
            <td>{{ mitigation.target }}</td>
            <td><span class="badge badge-warning">{{ mitigation.state }}</span></td>
            <td>
              <div class="text-xs">communities {{ mitigation.communities?.join(', ') || 'none' }}</div>
              <pre class="mt-1 max-w-sm overflow-auto rounded bg-base-300 p-2 text-xs">{{ mitigation.flowspec_action }}</pre>
            </td>
            <td>{{ mitigation.expires_at }}</td>
            <td>{{ mitigation.created_by }}</td>
            <td class="flex gap-2">
              <NuxtLink class="btn btn-xs" :to="`/mitigations/${mitigation.id}`">Open</NuxtLink>
              <button class="btn btn-xs" type="button" @click="withdraw(mitigation.id)">Withdraw</button>
            </td>
          </tr>
        </tbody>
      </table>
      <div v-if="error" class="px-4 pb-4 text-sm text-error">{{ error }}</div>
      <div v-if="!mitigations?.length" class="p-4 text-base-content/70">No mitigations yet.</div>
    </div>
  </main>
</template>
