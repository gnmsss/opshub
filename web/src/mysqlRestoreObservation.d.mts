export type MySQLRestoreObservation = {
  status: 'command_exit_zero_unverified' | 'not_dispatched' | 'command_nonzero_partial_possible' | 'unknown'
  title: string
  detail: string
}
export function mysqlRestoreObservation(id: number, statusCode: number, raw: unknown): MySQLRestoreObservation
export function requestMySQLRestore(id: number, send?: typeof fetch): Promise<MySQLRestoreObservation>
