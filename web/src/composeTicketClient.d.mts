export type ComposeTicketCapability = { enabled: boolean; actor: string };
export type ComposeTicketScope = { actor: string; server: string; project: string; action: string };
export type ComposeSavedTicket = ComposeTicketScope & { ticket: string };
export type ComposeTicketPhase = 'prepared'|'unresolved'|'completed'|'not_started'|'missing';
export type ComposeTicketDeps = {
  signal?: AbortSignal; storage?: Storage; locks?: LockManager; fetcher?: typeof fetch;
};
export function readComposeCapability(signal?: AbortSignal): Promise<ComposeTicketCapability>;
export function storedComposeTicket(actor: string, storage?: Storage): ComposeSavedTicket | null;
export function ticketBelongsToView(record: ComposeSavedTicket | null, actor: string, server?: string): boolean;
export function readSavedComposeTicket(record: ComposeSavedTicket, deps: ComposeTicketDeps): Promise<{phase: ComposeTicketPhase}>;
export function beginComposeTicket(scope: ComposeTicketScope, deps: ComposeTicketDeps, published?: (record: ComposeSavedTicket)=>void): Promise<{phase: ComposeTicketPhase}>;
export function dismissConfirmedComposeTicket(record: ComposeSavedTicket, deps: ComposeTicketDeps): Promise<void>;

export function beginComposeByCapability(expected: ComposeTicketCapability, target: Omit<ComposeTicketScope, 'actor'>, deps: ComposeTicketDeps, legacy: (actor: string)=>void, published?: (record: ComposeSavedTicket)=>void): Promise<{phase: ComposeTicketPhase} | void>;
