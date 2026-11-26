import test from 'node:test'
import assert from 'node:assert/strict'
import { metricValue,networkMetricValue,readMetricHistory,readAgentMetricServers } from '../src/metricValidity.mjs'
const now=1800000000000
const sample={at:now,ts:now/1000,cpu_percent:0,cpu:0,mem_used:0,mem_total:100,disk_used:0,disk_total:100,cpu_status:'valid',memory_status:'valid',disk_status:'valid'}
const network={at:now,ts:now/1000,network_status:'valid',net_rx_rate:0,net_tx_rate:0}
test('network explicit valid pair preserves zero and fractional bytes per second',()=>{
  for(const history of [false,true]) {
    assert.deepEqual(networkMetricValue(network,{now,history}),{state:'valid',rx:0,tx:0})
    assert.deepEqual(networkMetricValue({...network,net_rx_rate:0.25,net_tx_rate:12.5},{now,history}),{state:'valid',rx:0.25,tx:12.5})
    for(const status of [undefined,null,true,['valid'],'invalid','unknown']) assert.deepEqual(networkMetricValue({...network,network_status:status},{now,history}),{state:'unknown',rx:null,tx:null})
    assert.deepEqual(networkMetricValue({...network,network_status:'unavailable'},{now,history}),{state:'unavailable',rx:null,tx:null})
  }
})
test('either invalid network rate invalidates both directions without zero substitution',()=>{
  for(const field of ['net_rx_rate','net_tx_rate']) for(const value of [undefined,null,'0',NaN,Infinity,-1,Number.MAX_SAFE_INTEGER+1]) {
    assert.deepEqual(networkMetricValue({...network,[field]:value},{now}),{state:'unavailable',rx:null,tx:null})
    assert.deepEqual(networkMetricValue({...network,[field]:value},{now,history:true}),{state:'unavailable',rx:null,tx:null})
  }
  assert.equal(networkMetricValue({...network,network_status:undefined,net_rx_bytes:123,net_tx_bytes:456},{now}).state,'unknown')
})
test('network timestamps use live milliseconds and historical seconds with explicit stale policy',()=>{
  assert.equal(networkMetricValue({...network,at:now-30001},{now}).state,'stale')
  assert.equal(networkMetricValue({...network,at:now-30000},{now}).state,'valid')
  for(const at of [0,'1800000000000',now+5001,Infinity]) assert.equal(networkMetricValue({...network,at},{now}).state,'unknown')
  assert.equal(networkMetricValue({...network,ts:now/1000-3600},{now,history:true}).state,'valid')
  assert.equal(networkMetricValue({...network,ts:now/1000-3600},{now,history:true,staleAfterMs:180000}).state,'stale')
  assert.equal(networkMetricValue({...network,ts:now/1000+6},{now,history:true}).state,'unknown')
  assert.equal(networkMetricValue({...network,ts:Number.MAX_SAFE_INTEGER},{now,history:true}).state,'unknown')
})
test('explicit valid zero remains zero, missing old flags are unknown',()=>{
  for(const kind of ['cpu','memory','disk']) {
    assert.equal(metricValue(sample,kind,{now}).percent,0)
    assert.equal(metricValue(sample,kind,{history:true,now}).percent,0)
    const flag={cpu:'cpu_status',memory:'memory_status',disk:'disk_status'}[kind]
    for(const status of [undefined,null,true,['valid'],'bad']) assert.equal(metricValue({...sample,[flag]:status},kind,{now}).state,'unknown')
    assert.equal(metricValue({...sample,[flag]:'unavailable'},kind,{now}).percent,null)
  }
})
test('invalid numerics never become health zero and each metric is independent',()=>{
  for(const cpu_percent of [NaN,Infinity,-1,101,'0']) assert.equal(metricValue({...sample,cpu_percent},'cpu',{now}).percent,null)
  for(const patch of [{mem_total:0},{mem_used:101},{mem_used:-1},{mem_total:Infinity},{mem_used:'0'}]) assert.equal(metricValue({...sample,...patch},'memory',{now}).percent,null)
  assert.equal(metricValue({...sample,memory_status:'unavailable'},'cpu',{now}).percent,0)
})
test('live stale and future timestamp are not current values; historical chart stays historical',()=>{
  assert.equal(metricValue({...sample,at:now-30001},'cpu',{now}).state,'stale')
  assert.equal(metricValue({...sample,at:now+5001},'cpu',{now}).state,'unknown')
  assert.equal(metricValue({...sample,ts:'1800000000'},'cpu',{now,history:true}).state,'unknown')
  assert.equal(metricValue({...sample,ts:now/1000-3600},'cpu',{now,history:true}).percent,0)
  assert.equal(metricValue({...sample,ts:now/1000-3600},'cpu',{now,history:true,staleAfterMs:180000}).state,'stale')
})
test('bounded history validates timestamp order and does not fill missing buckets',async()=>{
  const fetcher=async()=>({ok:true,json:async()=>({bucket:60,points:[{...sample,ts:100},{...sample,ts:220}]})})
  const d=await readMetricHistory('a','1h',undefined,fetcher)
  assert.equal(d.points.length,2)
  for(const points of [[{ts:100},{ts:100}],[{ts:200},{ts:100}],[{ts:'100'}]]) await assert.rejects(readMetricHistory('a','1h',undefined,async()=>({ok:true,json:async()=>({bucket:60,points})})))
})
test('timeouts cover slow JSON and aborted late reads cannot restore old results',async()=>{
  await assert.rejects(readAgentMetricServers(undefined,async()=>({ok:true,json:()=>new Promise(()=>{})}),5))
  await assert.rejects(readMetricHistory('a','1h',undefined,async()=>({ok:true,json:()=>new Promise(()=>{})}),5))
  const controller=new AbortController();let finish
  const pending=readMetricHistory('a','1h',controller.signal,()=>new Promise(r=>{finish=r}),100)
  controller.abort();await assert.rejects(pending)
  finish({ok:true,json:async()=>({bucket:60,points:[]})})
})
test('server reads preserve explicit Agent-only filtering and reject failed lists',async()=>{
  assert.deepEqual(await readAgentMetricServers(undefined,async()=>({ok:true,json:async()=>[{id:'a',mode:'agent'},{id:'b',mode:'ssh'}]})),[{id:'a',mode:'agent'}])
  await assert.rejects(readAgentMetricServers(undefined,async()=>({ok:false})))
  await assert.rejects(readAgentMetricServers(undefined,async()=>({ok:true,json:async()=>[{id:'a'}]})))
})
