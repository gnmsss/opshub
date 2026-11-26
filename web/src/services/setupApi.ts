import { apiRequest } from '../api'
import type { SupportedSetupDBDriver } from '../v21SetupUpgradeLogic.mjs'

export interface SetupDBConfigInput {
  driver: SupportedSetupDBDriver
  sqlite_path?: string
  dsn?: string
  host?: string
  port?: number
  user?: string
  password?: string
  database?: string
  sslmode?: string
}

export interface SetupTestDBResult {
  ok: boolean
  driver: string
  server_version?: string
  writable: boolean
  has_existing_data: boolean
  existing_users_count: number
  secret_key_compatible: boolean
  message?: string
}

export interface SetupCompleteRequest {
  database: SetupDBConfigInput
  admin_username: string
  admin_password: string
  panel_name?: string
  license_token?: string
  allow_existing_db?: boolean
  adopt_existing_data?: boolean
  listen?: string
  domain?: string
  tls_cert?: string
  tls_key?: string
}

export interface SetupCompleteResult {
  initialized: boolean
  restart_required: boolean
  redirect: string
}

export const setupApi = {
  testDB: (setupToken: string, input: SetupDBConfigInput): Promise<SetupTestDBResult> =>
    apiRequest<SetupTestDBResult>('POST', '/api/public/setup/test-db', input, undefined, {
      'X-Setup-Token': setupToken.trim(),
    }),

  complete: (setupToken: string, req: SetupCompleteRequest): Promise<SetupCompleteResult> =>
    apiRequest<SetupCompleteResult>('POST', '/api/public/setup/complete', req, undefined, {
      'X-Setup-Token': setupToken.trim(),
    }),
}
