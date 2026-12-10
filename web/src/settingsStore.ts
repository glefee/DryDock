import { ref } from 'vue'

import { getSettings, setSettings, type Settings } from './api/client'
import { useFailure } from './failure'
import { useSettingsMenu } from './settingsMenu'

// useInstanceSettings reads and saves the instance settings of the general pages.
export function useInstanceSettings(signal: AbortSignal) {
  const { failure, report } = useFailure()
  const refreshMenu = useSettingsMenu()
  const settings = ref<Settings>()
  const busy = ref(false)

  async function load() {
    try {
      settings.value = await getSettings({ signal })
    } catch (error) {
      report(error)
    }
  }

  async function save(change: { webhookPrivateNetworks?: boolean; complianceTarget?: number }) {
    if (busy.value || !settings.value) return
    busy.value = true
    failure.value = undefined
    try {
      settings.value = await setSettings({ webhookPrivateNetworks: settings.value.webhookPrivateNetworks, ...change }, { signal })
      refreshMenu()
    } catch (error) {
      report(error)
    } finally {
      busy.value = false
    }
  }

  return { settings, busy, failure, load, save }
}
