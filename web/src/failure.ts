import { ref } from 'vue'

import { ApiError } from './api/client'
import { messageFor, type MessageKey } from './i18n'
import { useSession } from './session'

// useFailure turns a failed API call into a message to display.
export function useFailure() {
  const session = useSession()
  const failure = ref<MessageKey>()

  function report(error: unknown) {
    if (error instanceof DOMException && error.name === 'AbortError') return
    const code = error instanceof ApiError ? error.code : 'unexpected'
    if (code === 'unauthenticated') session.expire()
    failure.value = messageFor('error', code) ?? 'error.unexpected'
  }

  return { failure, report }
}
