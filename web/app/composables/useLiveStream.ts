export function useLiveStream() {
  const connected = ref(false)
  const messages = ref<unknown[]>([])
  return { connected, messages }
}
