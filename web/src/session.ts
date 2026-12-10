import { inject, reactive, type InjectionKey } from 'vue'

import { ApiError, getSession, type Role, type Session } from './api/client'

export type SessionState =
  | { kind: 'loading' }
  | { kind: 'anonymous' }
  | { kind: 'authenticated'; session: Session }
  | { kind: 'unavailable'; code: string }

const RANK: Record<Role, number> = { viewer: 1, operator: 2, admin: 3 }

export function allows(role: Role, required: Role): boolean {
  return RANK[role] >= RANK[required]
}

export interface SessionStore {
  state: SessionState
  refresh(): Promise<void>
  expire(): void
  can(required: Role): boolean
}

export function createSessionStore(load: typeof getSession = getSession): SessionStore {
  const store: SessionStore = reactive({
    state: { kind: 'loading' } as SessionState,
    async refresh() {
      try {
        store.state = { kind: 'authenticated', session: await load() }
      } catch (error) {
        const code = error instanceof ApiError ? error.code : 'unexpected'
        store.state = code === 'unauthenticated' ? { kind: 'anonymous' } : { kind: 'unavailable', code }
      }
    },
    expire() {
      store.state = { kind: 'anonymous' }
    },
    can(required: Role) {
      return store.state.kind === 'authenticated' && allows(store.state.session.role, required)
    },
  })
  return store
}

export const SESSION: InjectionKey<SessionStore> = Symbol('session')

export function useSession(): SessionStore {
  const store = inject(SESSION)
  if (!store) throw new Error('session is not provided')
  return store
}
