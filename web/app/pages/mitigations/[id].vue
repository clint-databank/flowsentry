<script setup lang="ts">
type Safety = { ok: boolean; checks: Array<{ name: string; ok: boolean; detail: string }> }
type Peer = { address: string; asn: number; families: string[]; state: string; last_error: string }
type Mitigation = {
  id: number
  attack_event_id: number
  kind: string
  state: string
  target: string
  ttl: string
  expires_at: string
  created_by: string
  created_at: string
  withdrawn_at?: string
  flowspec_match: Record<string, unknown>
  flowspec_action: Record<string, unknown>
  communities: string[]
  error: string
  attack: { victim: string; vector: string; severity: string; evidence: Record<string, unknown> }
  safety: Safety
  peers: Peer[]
}

const route = useRoute()
const { data: mitigation, refresh } = await useFetch<Mitigation>(`/api/v1/mitigations/${route.params.id}`)
const error = ref('')

async function execute() {
  error.value = ''
  try {
    await $fetch(`/api/v1/mitigations/${route.params.id}/execute`, {
      method: 'POST',
      headers: authHeaders()
    })
    await refresh()
  } catch {
    error.value = 'Execution failed or safety checks blocked it.'
  }
}

async function withdraw() {
  error.value = ''
  try {
    await $fetch(`/api/v1/mitigations/${route.params.id}`, {
      method: 'DELETE',
      headers: authHeaders()
    })
    await refresh()
  } catch {
    error.value = 'Withdraw failed.'
  }
}
</script>

<template>
  <main class="p-6">
    <div class="flex items-center justify-between gap-4">
      <div>
        <h1 class="text-xl font-semibold">Mitigation {{ mitigation?.id }}</h1>
        <div class="text-sm opacity-70">{{ mitigation?.target }} · {{ mitigation?.kind }}</div>
      </div>
      <NuxtLink class="btn btn-sm" to="/mitigations">Back</NuxtLink>
    </div>

    <section v-if="mitigation" class="mt-4 grid gap-4 md:grid-cols-4">
      <div class="rounded-lg border border-base-300 bg-base-200 p-4">
        <div class="text-sm opacity-70">State</div>
        <div class="mt-2 text-2xl font-semibold">{{ mitigation.state }}</div>
      </div>
      <div class="rounded-lg border border-base-300 bg-base-200 p-4">
        <div class="text-sm opacity-70">Vector</div>
        <div class="mt-2 text-2xl font-semibold">{{ mitigation.attack.vector || '-' }}</div>
      </div>
      <div class="rounded-lg border border-base-300 bg-base-200 p-4">
        <div class="text-sm opacity-70">Expires</div>
        <div class="mt-2 text-sm font-medium">{{ mitigation.expires_at }}</div>
      </div>
      <div class="rounded-lg border border-base-300 bg-base-200 p-4">
        <div class="text-sm opacity-70">Safety</div>
        <div class="mt-2 text-2xl font-semibold">{{ mitigation.safety.ok ? 'pass' : 'blocked' }}</div>
      </div>
    </section>

    <section v-if="mitigation" class="mt-4 grid gap-4 lg:grid-cols-2">
      <div class="rounded-lg border border-base-300 bg-base-200 p-4">
        <div class="font-medium">Route Payload</div>
        <pre class="mt-3 overflow-auto rounded bg-base-300 p-3 text-xs">{{ mitigation.flowspec_action }}</pre>
      </div>
      <div class="rounded-lg border border-base-300 bg-base-200 p-4">
        <div class="font-medium">Safety Checks</div>
        <div class="mt-3 grid gap-2">
          <div v-for="check in mitigation.safety.checks" :key="check.name" class="flex items-center justify-between gap-3 rounded bg-base-100 p-3 text-sm">
            <div>
              <div class="font-medium">{{ check.name.replaceAll('_', ' ') }}</div>
              <div class="text-xs opacity-70">{{ check.detail }}</div>
            </div>
            <span class="badge" :class="check.ok ? 'badge-success' : 'badge-error'">{{ check.ok ? 'ok' : 'blocked' }}</span>
          </div>
        </div>
      </div>
      <div class="rounded-lg border border-base-300 bg-base-200 p-4">
        <div class="font-medium">Peers</div>
        <table class="table table-sm mt-2">
          <thead><tr><th>Peer</th><th>ASN</th><th>State</th><th>Families</th></tr></thead>
          <tbody>
            <tr v-for="peer in mitigation.peers" :key="peer.address">
              <td>{{ peer.address }}</td>
              <td>{{ peer.asn }}</td>
              <td><span class="badge badge-ghost">{{ peer.state }}</span></td>
              <td>{{ peer.families.join(', ') }}</td>
            </tr>
          </tbody>
        </table>
      </div>
      <div class="rounded-lg border border-base-300 bg-base-200 p-4">
        <div class="font-medium">Attack Evidence</div>
        <pre class="mt-3 overflow-auto rounded bg-base-300 p-3 text-xs">{{ mitigation.attack.evidence }}</pre>
      </div>
    </section>

    <section v-if="mitigation" class="mt-4 flex flex-wrap items-center gap-3">
      <button class="btn btn-primary btn-sm" type="button" @click="execute">Execute</button>
      <button class="btn btn-warning btn-sm" type="button" @click="withdraw">Withdraw</button>
      <span v-if="error" class="text-sm text-error">{{ error }}</span>
    </section>
  </main>
</template>
