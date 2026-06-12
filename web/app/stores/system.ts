export const useSystemStore = defineStore('system', () => {
  const status = ref('unknown')
  return { status }
})
