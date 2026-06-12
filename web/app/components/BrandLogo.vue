<template>
  <span class="inline-flex items-center gap-2">
    <img :src="logoSrc" alt="" class="h-8 w-8 shrink-0">
    <span class="font-semibold tracking-normal">FlowSentry</span>
  </span>
</template>

<script setup lang="ts">
const logoSrc = '/brand/flowsentry.svg'
</script>
