export type ProviderId='smtp'|'aliyun_sms'|'tencent_sms'|'wecom'|'feishu'|'dingtalk'|'telegram'
export interface Provider{id:ProviderId;category:string;status:'planned';implemented:false;can_enable:false;adapter_implemented:boolean;schema_version:1}
export interface Channel{id:string;name:string;provider:ProviderId;schema_version:1;revision:number;enabled:false;configured:true;created_at:number;updated_at:number}
export const providerIds:ProviderId[]
export function validateProviders(raw:unknown):Provider[]
export function validateChannel(raw:unknown):Channel
export function notificationDraftNextRevision(raw:unknown):number|null
export function validateNotificationName(name:unknown):string
export function validateNotificationConfig(provider:ProviderId,config:unknown):Record<string,unknown>
export type NotificationDraftReadinessReason='syntax_only'|'draft_fields'|'smtp_transport'|'smtp_host'|'smtp_mailboxes'|'smtp_auth_size'|'sms_key_id'|'telegram_chat_range'
export type NotificationDraftReadiness={state:'local_ready';reason:'syntax_only'}|{state:'needs_correction';reason:Exclude<NotificationDraftReadinessReason,'syntax_only'>}
export interface NotificationDraftReadinessSummary{provider:ProviderId;state:'not_checked'|'not_configured'|'saved_disabled';count:number|null}
export function checkNotificationDraftReadiness(provider:ProviderId,config:unknown):NotificationDraftReadiness
export function summarizeNotificationDraftReadiness(rows:unknown,confirmed:boolean):NotificationDraftReadinessSummary[]
export function isNotificationDraftConflict(err:unknown):boolean
export const notificationDraftsApi:{
 providers(signal?:AbortSignal):Promise<Provider[]>;
 list(signal?:AbortSignal):Promise<Channel[]>;
 get(id:string,signal?:AbortSignal):Promise<Channel>;
 create(input:{name:string;provider:ProviderId;config:unknown},signal?:AbortSignal):Promise<Channel>;
 update(old:Channel,input:{name:string;config_action:'keep'|'replace';config?:unknown},signal?:AbortSignal):Promise<Channel>;
 remove(old:Channel,signal?:AbortSignal):Promise<void>;
}
