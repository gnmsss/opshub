export type ComposeReceiptState =
  | { state: 'ready'; projects: string[]; truncated: boolean }
  | { state: 'denied' | 'missing' };
export type ComposeReceiptResult =
  ({ server: string; generation: number } & (ComposeReceiptState | { state: 'error' }));
export function readComposeReceipts(target: string, signal?: AbortSignal): Promise<ComposeReceiptState>;
export function currentComposeReceiptState(server: string, generation: number, result: ComposeReceiptResult | null):
  ComposeReceiptResult | { state: 'loading' };

export type ExactComposeReceipt =
  | { state: 'completed' | 'unresolved'; project: string; action: string }
  | { state: 'denied' | 'missing' };
export function composeAuditReceiptLink(entry: { action: string; target: string; id: number }): string | null;
export function readExactComposeReceipt(target: string, audit: string, signal?: AbortSignal): Promise<ExactComposeReceipt>;
