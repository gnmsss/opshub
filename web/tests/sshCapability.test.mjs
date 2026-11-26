import test from 'node:test'
import assert from 'node:assert/strict'
import { sshCapability } from '../src/sshCapability.mjs'
test('SSH saved metadata is not a connection, authentication or execution claim',()=>{
  const value=sshCapability({mode:'ssh',revision:3,confirmed:true})
  assert.equal(value.configuration,'配置已保存 · 版本 3')
  assert.equal(value.verification,'远程验证未启用')
  assert.match(value.operations,/不可用/)
  assert.match(value.evidence,/不代表远端身份或凭据已验证/)
  assert.match(value.evidence,/合成测试不代表真实连接或部署验收/)
})
test('stale reads and non-SSH or invalid metadata cannot claim saved readiness',()=>{
  for(const patch of [{confirmed:false},{mode:'agent'},{mode:undefined},{mode:['ssh']},{revision:0},{revision:'3'},{revision:NaN}])
    assert.equal(sshCapability({mode:'ssh',revision:3,confirmed:true,...patch}).configuration,'保存状态尚未确认')
  assert.equal(sshCapability().configuration,'保存状态尚未确认')
})
test('create and edit drafts never inherit saved configuration capability',()=>{
  for(const revision of [undefined,3]) {
    const value=sshCapability({mode:'ssh',revision,confirmed:true,draft:true})
    assert.equal(value.configuration,'表单草稿尚未保存')
    assert.equal(value.verification,'远程验证未启用')
  }
})
test('dispatched or uncertain submissions never claim an unsaved draft or saved metadata',()=>{
  for(const draft of [false,true]) assert.equal(sshCapability({mode:'ssh',revision:3,confirmed:true,draft,uncertain:true}).configuration,'提交结果尚未确认，可能已保存或删除')
})
