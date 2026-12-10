/// <reference types="node" />
import { tmpdir } from 'node:os'
import { join } from 'node:path'

// The fake machine on 18432 trusts the SSH authority written to this file.
export const USER_CA_FILE = join(tmpdir(), 'drydock-e2e-user-ca.pub')
