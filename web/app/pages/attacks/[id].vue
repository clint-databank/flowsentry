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
  peak_fps: number
  uniq_sources: number
  evidence: Record<string, unknown>
}
type Preview = {
  target: string
  rtbh: Record<string, unknown>
  flowspec: Record<string, unknown>
  safety: { ok: boolean; checks: Array<{ name: string; ok: boolean; detail: string }> }
}

const route = useRoute()
const { data: attack, refresh } = await useFetch<Attack>(`/api/v1/attacks/${route.params.id}`)
const { data: preview } = await useFetch<Preview>(`/api/v1/attacks/${route.params.id}/mitigation-preview`, { method: 'POST' })
const error = ref('')

async function ack() {
  error.value = ''
  const token = localStorage.getItem('flowsentry.token')
  try {
    await $fetch(`/api/v1/attacks/${route.params.id}/ack`, {
      method: 'POST',
      headers: token ? { Authorization: `Bearer ${token}` } : undefined
    })
    await refresh()
  } catch {
    error.value = 'Login as admin/operator before acknowledging.'
  }
}
</script>

<template>
  <main class="p-6">
    <h1 class="text-xl font-semibold">Attack Detail</h1>
    <section v-if="attack" class="mt-4 grid gap-4 lg:grid-cols-3">
      <div class="rounded-lg border border-base-300 bg-base-200 p-4">
        <div class="text-sm text-base-content/60">Vector</div>
        <div class="mt-2 text-2xl font-semibold">{{ attack.vector }}</div>
      </div>
      <div class="rounded-lg border border-base-300 bg-base-200 p-4">
        <div class="text-sm text-base-content/60">Victim</div>
        <div class="mt-2 text-2xl font-semibold">{{ attack.victim }}</div>
      </div>
      <div class="rounded-lg border border-base-300 bg-base-200 p-4">
        <div class="text-sm text-base-content/60">State</div>
        <div class="mt-2 text-2xl font-semibold">{{ attack.state }}</div>
      </div>
    </section>
    <section v-if="attack" class="mt-4 rounded-lg border border-base-300 bg-base-200 p-4">
      <div class="grid gap-3 md:grid-cols-4">
        <div><div class="text-sm text-base-content/60">Peak pps</div><div class="font-medium">{{ attack.peak_pps }}</div></div>
        <div><div class="text-sm text-base-content/60">Peak bps</div><div class="font-medium">{{ attack.peak_bps }}</div></div>
        <div><div class="text-sm text-base-content/60">Peak fps</div><div class="font-medium">{{ attack.peak_fps }}</div></div>
        <div><div class="text-sm text-base-content/60">Unique sources</div><div class="font-medium">{{ attack.uniq_sources }}</div></div>
      </div>
      <pre class="mt-4 overflow-auto rounded bg-base-300 p-3 text-xs">{{ attack.evidence }}</pre>
      <div class="mt-4 flex items-center gap-3">
        <button class="btn btn-primary btn-sm" type="button" @click="ack">Acknowledge</button>
        <span v-if="error" class="text-sm text-error">{{ error }}</span>
      </div>
    </section>
    <section v-if="preview" class="mt-4 grid gap-4 lg:grid-cols-2">
      <div class="rounded-lg border border-base-300 bg-base-200 p-4">
        <div class="font-medium">RTBH Preview</div>
        <pre class="mt-3 overflow-auto rounded bg-base-300 p-3 text-xs">{{ preview.rtbh }}</pre>
      </div>
      <div class="rounded-lg border border-base-300 bg-base-200 p-4">
        <div class="font-medium">FlowSpec Preview</div>
        <pre class="mt-3 overflow-auto rounded bg-base-300 p-3 text-xs">{{ preview.flowspec }}</pre>
      </div>
    </section>
  </main>
</template>
