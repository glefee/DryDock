import { inject, type InjectionKey } from 'vue'

// settingsMenuKey lets a settings page ask the side menu to read its states again.
export const settingsMenuKey: InjectionKey<() => void> = Symbol('settingsMenu')

export function useSettingsMenu(): () => void {
  return inject(settingsMenuKey, () => undefined)
}
