<script setup lang="ts">
type TopFlow = { dst?: string; src?: string; dst_port?: string; customer?: string; bytes: number; packets: number; flows: number }
type Point = { time: string; bps: number; pps: number; fps: number }

const { data: topFlows } = await useFetch<TopFlow[]>('/api/v1/flows/top?by=dst&limit=20')
const { data: series } = await useFetch<Point[]>('/api/v1/flows/timeseries')
</script>

<template>
  <main class="p-6">
    <h1 class="text-xl font-semibold">Explore</h1>
    <section class="mt-4 grid gap-4 lg:grid-cols-2">
      <div class="rounded-lg border border-base-300 bg-base-200">
        <div class="border-b border-base-300 px-4 py-3 font-medium">Top destinations</div>
        <table class="table table-sm">
          <thead><tr><th>Destination</th><th>Packets</th><th>Bytes</th><th>Flows</th></tr></thead>
          <tbody>
            <tr v-for="row in topFlows" :key="row.dst">
              <td>{{ row.dst }}</td>
              <td>{{ row.packets }}</td>
              <td>{{ row.bytes }}</td>
              <td>{{ row.flows }}</td>
            </tr>
          </tbody>
        </table>
      </div>
      <div class="rounded-lg border border-base-300 bg-base-200">
        <div class="border-b border-base-300 px-4 py-3 font-medium">Recent minute rates</div>
        <table class="table table-sm">
          <thead><tr><th>Time</th><th>bps</th><th>pps</th><th>fps</th></tr></thead>
          <tbody>
            <tr v-for="point in series" :key="point.time">
              <td>{{ point.time }}</td>
              <td>{{ point.bps }}</td>
              <td>{{ point.pps }}</td>
              <td>{{ point.fps }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>
  </main>
</template>
