export type ComposeHealthCounts = {observed:number; healthy:number; unhealthy:number; starting:number;
  not_running:number; unknown:number; excluded:number; probe_disabled?:number};
export type ComposeHealthResult = {kind:'sample';data:ComposeHealthCounts} | {kind:'unavailable'|'error'};
export function readComposeHealth(server:string, project:string, signal:AbortSignal, permits:()=>boolean,
  fetcher?:typeof fetch):Promise<ComposeHealthResult|null>;
