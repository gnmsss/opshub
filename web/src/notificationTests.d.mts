export const FIXED_TEST_TEXT:string
export const FIXED_TEST_SUBJECT:string
export interface SMSProjection{sms_recipient_hint:string;sms_sign_name:string;sms_template_code:string;sms_params_json:string;sms_sdk_app_id:string;sms_region:string}
export interface TestCapability extends SMSProjection{enabled:boolean;authorized:boolean;available:boolean;halted:boolean;provider:'wecom'|'feishu'|'dingtalk'|'telegram'|'smtp'|'aliyun_sms'|'tencent_sms';channel_id:string;channel_revision:number;target_label:string;target_hint:string;smtp_recipient_hint:string;fixed_text:string;fixed_subject:string;sms_receipt_lookup?:true}
export interface TestRecord extends SMSProjection{id:string;sequence:number;actor_id:number;provider:'wecom'|'feishu'|'dingtalk'|'telegram'|'smtp'|'aliyun_sms'|'tencent_sms';channel_id:string;channel_revision:number;target_label:string;target_hint:string;smtp_recipient_hint:string;status:'prepared'|'sending'|'accepted'|'rejected'|'unknown'|'not_attempted';reason:string;created_at:number;expires_at:number;started_at:number;finished_at:number}
export interface TestAttemptEvidence {dispatch:'not_recorded'|'local_claim_recorded';provider_outcome:'not_recorded'|'accepted'|'rejected'|'unknown';delivery:'not_recorded'}
export interface TestReadRecord extends TestRecord {attempt_evidence?:TestAttemptEvidence}
export type SMSReceiptState='unsupported'|'expired'|'limited'|'unconfirmed'|'provider_processing'|'provider_reported_delivered'|'provider_reported_failed'
export function canReadSMSReceipt(c:TestCapability|null,actor:number|null,r:TestReadRecord):boolean
export interface TestPreview{record:TestRecord;confirmation_token:string;expires_at:number}
export function validateTestCapability(raw:unknown):TestCapability
export function validateTestRecord(raw:unknown):TestRecord
export function validateTestReadRecord(raw:unknown):TestReadRecord
export function sameTestIdentity(a:TestRecord,b:TestRecord):boolean
export const notificationTestsApi:{capability(signal?:AbortSignal):Promise<TestCapability>;actor(signal?:AbortSignal):Promise<number>;list(before?:number,signal?:AbortSignal):Promise<{records:TestReadRecord[];next_before:number|null}>;get(old:TestReadRecord,signal?:AbortSignal):Promise<TestReadRecord>;smsReceipt(c:TestCapability,actor:number,old:TestReadRecord,signal?:AbortSignal):Promise<SMSReceiptState>;preview(c:TestCapability,actor:number,signal?:AbortSignal):Promise<TestPreview>;execute(p:TestPreview,signal?:AbortSignal):Promise<TestRecord>}
