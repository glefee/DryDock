// The JSON forms of WebAuthn options and answers, as the server exchanges them.
type Options = Record<string, unknown>

interface JSONCredentials {
  parseCreationOptionsFromJSON(options: Options): PublicKeyCredentialCreationOptions
  parseRequestOptionsFromJSON(options: Options): PublicKeyCredentialRequestOptions
}

const credentials = (): JSONCredentials | undefined =>
  typeof PublicKeyCredential !== 'undefined' && 'parseCreationOptionsFromJSON' in PublicKeyCredential
    ? (PublicKeyCredential as unknown as JSONCredentials)
    : undefined

// keysSupported reports a browser that speaks the JSON forms of WebAuthn.
export const keysSupported = (): boolean => credentials() !== undefined

function answer(credential: Credential | null): unknown {
  if (!(credential instanceof PublicKeyCredential)) throw new DOMException('no credential', 'NotAllowedError')
  return credential.toJSON()
}

// createKey asks the browser to record a security key for the options given.
export async function createKey(publicKey: Options): Promise<unknown> {
  const api = credentials()
  if (!api) throw new DOMException('WebAuthn JSON forms unsupported', 'NotSupportedError')
  return answer(
    await navigator.credentials.create({
      publicKey: api.parseCreationOptionsFromJSON(publicKey),
    }),
  )
}

// useKey asks the browser to sign the options with a recorded key.
export async function useKey(publicKey: Options): Promise<unknown> {
  const api = credentials()
  if (!api) throw new DOMException('WebAuthn JSON forms unsupported', 'NotSupportedError')
  return answer(
    await navigator.credentials.get({
      publicKey: api.parseRequestOptionsFromJSON(publicKey),
    }),
  )
}
