export interface SSHInput{name:string;host:string;port:number;username:string;auth_type:'password'|'private_key';host_public_key:string;credential?:string}
export interface SSHConnection extends Omit<SSHInput,'credential'>{server_id:string;mode:'ssh';revision:number;host_key_fingerprint:string;credential_configured:true;created_at:number;updated_at:number;loopback_check_available?:boolean}
export function publicKeyBlob(value:unknown):Uint8Array
export function fingerprintEd25519(value:string):Promise<string>
export function validateSSHInput(value:unknown,requireCredential?:boolean):SSHInput
export function validateConnection(value:unknown):SSHConnection
export function canKeepCredential(old:SSHInput,input:SSHInput):boolean
export function requiresSSHHostConfirmation(old:SSHInput,input:SSHInput):boolean
export const sshConnectionsApi:{list(signal?:AbortSignal):Promise<SSHConnection[]>;get(id:string,signal?:AbortSignal):Promise<SSHConnection>;create(input:SSHInput,signal?:AbortSignal):Promise<SSHConnection>;update(old:SSHConnection,input:SSHInput,action:'keep'|'replace',confirmation:string|undefined,signal?:AbortSignal):Promise<SSHConnection>;verifyLoopback(old:SSHConnection,signal?:AbortSignal):Promise<{id:string;revision:number;status:string;message:string}>;remove(old:SSHConnection,signal?:AbortSignal):Promise<void>}
export function canonicalSSHHost(host: string): string
