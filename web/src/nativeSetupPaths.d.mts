import type { NativeSetupConfig } from './nativeSetupReservation.mjs'
export function validNativePath(value: unknown): boolean
export function nativeSetupFormConfig(values: {http_port: number; https_port:number; nginx_bin?:string; nginx_conf_dir?:string}, baseDir?:string): NativeSetupConfig
