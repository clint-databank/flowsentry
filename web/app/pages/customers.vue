<script setup lang="ts">
type Customer = { id: number; name: string; external_id: string; prefixes: number }
type Prefix = { id: number; cidr: string; description: string; is_infrastructure: boolean }

const { data: customers, refresh } = await useFetch<Customer[]>('/api/v1/customers')
const selectedCustomer = ref<number | null>(null)
const prefixes = ref<Prefix[]>([])
const name = ref('')
const externalId = ref('')
const cidr = ref('')
const description = ref('')
const isInfrastructure = ref(false)
const error = ref('')

async function loadPrefixes(customerId: number) {
  selectedCustomer.value = customerId
  prefixes.value = await $fetch<Prefix[]>(`/api/v1/customers/${customerId}/prefixes`)
}

async function createCustomer() {
  error.value = ''
  try {
    await $fetch('/api/v1/customers', {
      method: 'POST',
      headers: authHeaders(),
      body: { name: name.value, external_id: externalId.value }
    })
    name.value = ''
    externalId.value = ''
    await refresh()
  } catch {
    error.value = 'Login as admin before changing customers.'
  }
}

async function createPrefix() {
  if (!selectedCustomer.value) return
  error.value = ''
  try {
    await $fetch(`/api/v1/customers/${selectedCustomer.value}/prefixes`, {
      method: 'POST',
      headers: authHeaders(),
      body: { cidr: cidr.value, description: description.value, is_infrastructure: isInfrastructure.value }
    })
    cidr.value = ''
    description.value = ''
    isInfrastructure.value = false
    await loadPrefixes(selectedCustomer.value)
    await refresh()
  } catch {
    error.value = 'Login as admin before changing prefixes.'
  }
}
</script>

<template>
  <main class="p-6">
    <h1 class="text-xl font-semibold">Customers</h1>
    <form class="mt-4 grid gap-3 rounded-lg border border-base-300 bg-base-200 p-4 md:grid-cols-[1fr_1fr_auto]" @submit.prevent="createCustomer">
      <input v-model="name" class="input input-bordered input-sm" placeholder="Customer name">
      <input v-model="externalId" class="input input-bordered input-sm" placeholder="External ID">
      <button class="btn btn-primary btn-sm" type="submit">Add</button>
    </form>
    <div class="mt-4 overflow-hidden rounded-lg border border-base-300 bg-base-200">
      <table class="table">
        <thead><tr><th>ID</th><th>Name</th><th>External ID</th><th>Prefixes</th></tr></thead>
        <tbody>
          <tr v-for="customer in customers" :key="customer.id" class="cursor-pointer" @click="loadPrefixes(customer.id)">
            <td>{{ customer.id }}</td>
            <td>{{ customer.name }}</td>
            <td>{{ customer.external_id }}</td>
            <td>{{ customer.prefixes }}</td>
          </tr>
        </tbody>
      </table>
    </div>
    <section v-if="selectedCustomer" class="mt-4 rounded-lg border border-base-300 bg-base-200 p-4">
      <h2 class="font-medium">Prefixes</h2>
      <form class="mt-3 grid gap-3 md:grid-cols-[1fr_1fr_auto_auto]" @submit.prevent="createPrefix">
        <input v-model="cidr" class="input input-bordered input-sm" placeholder="CIDR">
        <input v-model="description" class="input input-bordered input-sm" placeholder="Description">
        <label class="label cursor-pointer justify-start gap-2"><input v-model="isInfrastructure" type="checkbox" class="checkbox checkbox-sm"> Infrastructure</label>
        <button class="btn btn-primary btn-sm" type="submit">Add prefix</button>
      </form>
      <table class="table table-sm mt-3">
        <thead><tr><th>CIDR</th><th>Description</th><th>Infrastructure</th></tr></thead>
        <tbody>
          <tr v-for="prefix in prefixes" :key="prefix.id">
            <td>{{ prefix.cidr }}</td>
            <td>{{ prefix.description }}</td>
            <td>{{ prefix.is_infrastructure }}</td>
          </tr>
        </tbody>
      </table>
    </section>
    <p v-if="error" class="mt-3 text-sm text-error">{{ error }}</p>
  </main>
</template>
