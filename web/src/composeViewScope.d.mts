export type ComposeOverviewLease = Readonly<{signal: AbortSignal}>;
export type ComposeObservedContainer = {
  id: string;
  name: string;
  server_id: string;
  server_name: string;
  project: string;
  service: string;
  workingDir: string;
  state: string;
  running: boolean;
};
export type ComposeManagedProject = {
  server_id: string;
  server_name: string;
  name: string;
  workingDir: string;
  composeFile: string;
  managed: boolean;
  status: 'running' | 'partial' | 'stopped';
  total: number;
  running: number;
  revision: number;
};
export type ComposeOverviewSnapshot = {
  state: 'complete' | 'partial' | 'unavailable' | 'no_servers';
  readable: number;
  total: number;
  unsupported: number;
  containers: ComposeObservedContainer[];
  composeProjects?: ComposeManagedProject[];
};
export function isComposeViewTarget(server?: string): boolean;
export function composeViewKey(server?: string): string;
export function createComposeViewScope(server?: string): {
  open(): symbol;
  close(incarnation: symbol): void;
  begin(): ComposeOverviewLease | null;
  owns(lease: ComposeOverviewLease | null): boolean;
  accept(lease: ComposeOverviewLease, data: unknown): ComposeOverviewSnapshot | null;
  permits(lease: ComposeOverviewLease, target: string, project: string): boolean;
};
