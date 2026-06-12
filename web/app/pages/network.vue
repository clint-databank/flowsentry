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
  snmp_community: string
  snmp_v3: Record<string, string>
  status: string
  status_error: string
  last_seen_at?: string
  last_poll_at?: string
  collector_packets: number
  collector_flows: number
  collector_errors: number
  last_packet_at?: string
  last_error?: string
  enabled: boolean
}
const { data: exporters, refresh } = await useFetch<Exporter[]>('/api/v1/exporters')
const name = ref('local-sim')
const address = ref('127.0.0.1')
const site = ref('lab')
const description = ref('Synthetic local flow source')
const flowProtocol = ref('netflow_v9')
const flowPort = ref(2055)
const samplingRate = ref(1)
const snmpVersion = ref('2c')
const snmpPort = ref(161)
const snmpCommunity = ref('public')
const snmpV3User = ref('')
const snmpV3AuthProtocol = ref('SHA')
const snmpV3AuthPassword = ref('')
const snmpV3PrivacyProtocol = ref('AES')
const snmpV3PrivacyPassword = ref('')
const enabled = ref(true)
const error = ref('')

async function saveExporter() {
  error.value = ''
  try {
    await $fetch('/api/v1/exporters', {
      method: 'POST',
      headers: authHeaders(),
      body: {
        name: name.value,
        address: address.value,
        site: site.value,
        description: description.value,
        flow_protocol: flowProtocol.value,
        flow_port: Number(flowPort.value),
        sampling_rate: Number(samplingRate.value),
        snmp_version: snmpVersion.value,
        snmp_port: Number(snmpPort.value),
        snmp_community: snmpCommunity.value,
        snmp_v3: {
          username: snmpV3User.value,
          auth_protocol: snmpV3AuthProtocol.value,
          auth_password: snmpV3AuthPassword.value,
          privacy_protocol: snmpV3PrivacyProtocol.value,
          privacy_password: snmpV3PrivacyPassword.value
        },
        enabled: enabled.value
      }
    })
    await refresh()
  } catch {
    error.value = 'Login as admin before changing exporters.'
  }
}

function editExporter(exporter: Exporter) {
  name.value = exporter.name
  address.value = exporter.address.replace('/32', '')
  site.value = exporter.site
  description.value = exporter.description
  flowProtocol.value = exporter.flow_protocol
  flowPort.value = exporter.flow_port
  samplingRate.value = exporter.sampling_rate
  snmpVersion.value = exporter.snmp_version
  snmpPort.value = exporter.snmp_port
  snmpCommunity.value = exporter.snmp_community
  snmpV3User.value = exporter.snmp_v3?.username || ''
  snmpV3AuthProtocol.value = exporter.snmp_v3?.auth_protocol || 'SHA'
  snmpV3AuthPassword.value = exporter.snmp_v3?.auth_password || ''
  snmpV3PrivacyProtocol.value = exporter.snmp_v3?.privacy_protocol || 'AES'
  snmpV3PrivacyPassword.value = exporter.snmp_v3?.privacy_password || ''
  enabled.value = exporter.enabled
}

async function deleteExporter(id: number) {
  error.value = ''
  try {
    await $fetch(`/api/v1/exporters/${id}`, {
      method: 'DELETE',
      headers: authHeaders()
    })
    await refresh()
  } catch {
    error.value = 'Login as admin before deleting exporters.'
  }
}
</script>

<template>
  <main class="p-6">
    <h1 class="text-xl font-semibold">Devices & Flow Sources</h1>
    <form class="mt-4 rounded-lg border border-base-300 bg-base-200 p-4" @submit.prevent="saveExporter">
      <div class="grid gap-3 md:grid-cols-2 xl:grid-cols-4">
        <label class="form-control">
          <span class="label-text">Device name</span>
          <input v-model="name" class="input input-bordered input-sm" placeholder="edge-mx1">
        </label>
        <label class="form-control">
          <span class="label-text">Flow source IP</span>
          <input v-model="address" class="input input-bordered input-sm" placeholder="192.0.2.10">
        </label>
        <label class="form-control">
          <span class="label-text">Site</span>
          <input v-model="site" class="input input-bordered input-sm" placeholder="dfw1">
        </label>
        <label class="form-control">
          <span class="label-text">Flow protocol</span>
          <select v-model="flowProtocol" class="select select-bordered select-sm">
            <option value="netflow_v9">NetFlow v9</option>
            <option value="ipfix">IPFIX</option>
            <option value="sflow">sFlow</option>
            <option value="netflow_v5">NetFlow v5</option>
          </select>
        </label>
        <label class="form-control">
          <span class="label-text">Collector port</span>
          <input v-model.number="flowPort" class="input input-bordered input-sm" type="number" min="1" max="65535">
        </label>
        <label class="form-control">
          <span class="label-text">Sampling rate</span>
          <input v-model.number="samplingRate" class="input input-bordered input-sm" type="number" min="1">
        </label>
        <label class="form-control">
          <span class="label-text">SNMP</span>
          <select v-model="snmpVersion" class="select select-bordered select-sm">
            <option value="2c">v2c</option>
            <option value="3">v3</option>
          </select>
        </label>
        <label class="form-control">
          <span class="label-text">SNMP port</span>
          <input v-model.number="snmpPort" class="input input-bordered input-sm" type="number" min="1" max="65535">
        </label>
        <label class="form-control">
          <span class="label-text">Community / username</span>
          <input v-model="snmpCommunity" class="input input-bordered input-sm" placeholder="public">
        </label>
        <label class="form-control md:col-span-2">
          <span class="label-text">Description</span>
          <input v-model="description" class="input input-bordered input-sm" placeholder="Transit edge router">
        </label>
        <template v-if="snmpVersion === '3'">
          <label class="form-control">
            <span class="label-text">SNMPv3 username</span>
            <input v-model="snmpV3User" class="input input-bordered input-sm" autocomplete="off">
          </label>
          <label class="form-control">
            <span class="label-text">Auth protocol</span>
            <select v-model="snmpV3AuthProtocol" class="select select-bordered select-sm">
              <option>SHA</option>
              <option>MD5</option>
            </select>
          </label>
          <label class="form-control">
            <span class="label-text">Auth password</span>
            <input v-model="snmpV3AuthPassword" class="input input-bordered input-sm" type="password" autocomplete="new-password">
          </label>
          <label class="form-control">
            <span class="label-text">Privacy protocol</span>
            <select v-model="snmpV3PrivacyProtocol" class="select select-bordered select-sm">
              <option>AES</option>
              <option>DES</option>
            </select>
          </label>
          <label class="form-control">
            <span class="label-text">Privacy password</span>
            <input v-model="snmpV3PrivacyPassword" class="input input-bordered input-sm" type="password" autocomplete="new-password">
          </label>
        </template>
        <div class="flex items-end gap-4">
          <label class="label cursor-pointer justify-start gap-2 p-0 pb-1">
            <input v-model="enabled" class="checkbox checkbox-sm" type="checkbox">
            Enabled
          </label>
          <button class="btn btn-primary btn-sm" type="submit">Save device</button>
        </div>
      </div>
    </form>
    <div class="mt-4 overflow-hidden rounded-lg border border-base-300 bg-base-200">
      <table class="table">
        <thead><tr><th>Device</th><th>Flow source IP</th><th>Flow</th><th>SNMP</th><th>Status</th><th>Collector</th><th>Last seen</th><th></th></tr></thead>
        <tbody>
          <tr v-for="exporter in exporters" :key="exporter.address">
            <td>
              <div class="font-medium">{{ exporter.name }}</div>
              <div class="text-xs opacity-70">{{ exporter.site || 'unassigned' }}</div>
            </td>
            <td>{{ exporter.address }}</td>
            <td>{{ exporter.flow_protocol }} :{{ exporter.flow_port }} / {{ exporter.sampling_rate }}:1</td>
            <td>{{ exporter.snmp_version }} :{{ exporter.snmp_port }}</td>
            <td>
              <span
                class="badge"
                :class="{
                  'badge-success': exporter.status === 'up',
                  'badge-error': exporter.status === 'down',
                  'badge-ghost': exporter.status === 'unknown' || exporter.status === 'disabled'
                }"
              >{{ exporter.status }}</span>
              <div v-if="exporter.status_error" class="mt-1 text-xs opacity-70">{{ exporter.status_error }}</div>
            </td>
            <td>
              <div class="text-sm">{{ exporter.collector_flows }} flows</div>
              <div class="text-xs opacity-70">{{ exporter.collector_packets }} packets / {{ exporter.collector_errors }} errors</div>
              <div v-if="exporter.last_error" class="mt-1 text-xs text-error">{{ exporter.last_error }}</div>
            </td>
            <td>
              <div class="text-sm">{{ exporter.last_seen_at || 'waiting' }}</div>
              <div class="text-xs opacity-70">poll {{ exporter.last_poll_at || 'not yet' }}</div>
            </td>
            <td class="flex gap-2">
              <NuxtLink class="btn btn-xs" :to="`/network/${exporter.id}`">Open</NuxtLink>
              <button class="btn btn-xs" type="button" @click="editExporter(exporter)">Edit</button>
              <button class="btn btn-xs btn-error" type="button" @click="deleteExporter(exporter.id)">Delete</button>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
    <p v-if="error" class="mt-3 text-sm text-error">{{ error }}</p>
  </main>
</template>
