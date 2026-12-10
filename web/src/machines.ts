import type { Machine } from './api/client'
import type { StatusLevel } from './components/StatusMark.vue'

export const STATUS_LEVEL: Record<Machine['status'], StatusLevel> = {
  ok: 'good',
  unknown: 'warning',
  host_key_unverified: 'warning',
  failed: 'serious',
  unreachable: 'serious',
  auth_failed: 'critical',
  host_key_mismatch: 'critical',
  jump_failed: 'serious',
}

export function system(machine: Machine): string {
  return [machine.facts.osName, machine.facts.osVersion].filter(Boolean).join(' ')
}
