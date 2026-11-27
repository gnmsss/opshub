// A hook/element harness for dispatch contracts, not a DOM/layout substitute.
// It executes the shipped TSX handlers and effect cleanup with mocked UI widgets;
// API clients remain real and fetch is captured by each test.
import { readFile } from 'node:fs/promises'
import { transformWithOxc } from 'vite'
import { createRequestScope } from '../src/hostScope.mjs'

export function createHarness({ attachRefs = false } = {}) {
  let cursor = 0, dirty = false, closed = false, effects = [], tree, component, props
  const slots = [], confirmations = []
  const memo = (fn, deps) => {
    const i = cursor++, old = slots[i]
    if (!old || !deps || deps.some((v, j) => !Object.is(v, old.deps?.[j]))) slots[i] = { value: fn(), deps }
    return slots[i].value
  }
  const effect = (fn, deps) => {
    const i = cursor++, old = slots[i]
    if (!old || !deps || deps.some((v, j) => !Object.is(v, old.deps?.[j]))) {
      effects.push(() => { old?.cleanup?.(); const cleanup = fn(); slots[i] = { deps, cleanup } })
    }
  }
  const react = {
    useState(initial) {
      const i = cursor++
      if (!(i in slots)) slots[i] = { value: typeof initial === 'function' ? initial() : initial }
      return [slots[i].value, next => { if (closed) return; const value = typeof next === 'function' ? next(slots[i].value) : next; if (!Object.is(value, slots[i].value)) { slots[i].value = value; dirty = true } }]
    },
    useRef: value => memo(() => ({ current:value }), []), useMemo:memo,
    useCallback:(fn, deps) => memo(() => fn, deps), useEffect:effect, useLayoutEffect:effect,
    createContext: value => ({value, Provider:'Provider'}), useContext: ctx => ctx.value,
  }
  const jsx = (type, props, key) => ({ type, props:props ?? {}, key })
  const widget = name => new Proxy(function Widget() {}, { get:(_t,key) => `${name}.${String(key)}` })
  const ui = new Proxy({}, {get:(t,k) => t[k] ?? (t[k] = widget(k))})
  const notice = new Proxy(() => {}, {get:() => () => {}})
  const openDialog = kind => config => {
    const item={...config,kind,destroyed:false,destroyCalls:0,close:()=>config.afterClose?.()}
    confirmations.push(item)
    return {destroy:()=>{item.destroyed=true;item.destroyCalls++;item.close()},update:()=>{},then:fn=>Promise.resolve(false).then(fn)}
  }
  const modal=Object.fromEntries(['confirm','info','warning','error','success'].map(kind=>[kind,openDialog(kind)]))
  ui.App = { useApp:() => ({ message:notice, modal }) }
  ui.Form = Object.assign(widget('Form'), {})
  const formAPI = {
    useForm:() => [memo(() => {
      const fields={}
      return { fields, setFieldsValue:v=>{Object.assign(fields,v);dirty=true},resetFields:()=>{for(const k of Object.keys(fields))delete fields[k];dirty=true},
        getFieldValue:k=>fields[k], validateFields:async()=>({...fields}) }
    },[])],
    useWatch:(key,form)=>Array.isArray(key) ? key.reduce((v,k)=>v?.[k],form.fields) : form.fields[key],
    Item:'Form.Item', List:'Form.List',
  }
  ui.Form = new Proxy(widget('Form'),{get:(_t,k)=>formAPI[k] ?? `Form.${String(k)}`})
  const runtime = {jsx,jsxs:jsx,Fragment:'Fragment'}
  const readsHook = key => { const scope=memo(createRequestScope,[key]);effect(()=>{scope.open();return()=>scope.close()},[scope]);return scope }
  const imports = {react,antd:ui,'react/jsx-runtime':runtime,'@ant-design/icons':new Proxy({}, {get:(_t,k)=>String(k)})}
  async function compile(relative, overrides = {}) {
    const file = new URL(relative, import.meta.url)
    const {code} = await transformWithOxc(await readFile(file,'utf8'),file.pathname)
    const dependencies = {...imports, ...overrides}, names = [], pending = []
    for (const match of code.matchAll(/import\s+([^;]+?)\s+from\s+["']([^"']+)["'];/g)) {
      const path=match[2]
      if (Object.hasOwn(dependencies,path)) continue
      if (path.endsWith('/useRequestScope')) dependencies[path]={useRequestScope:readsHook}
      else if (path.endsWith('/useScopedModal')) dependencies[path]=await compile('../src/hooks/useScopedModal.ts')
      else if(path.endsWith('.mjs')) pending.push(import(new URL(path,file)).then(m=>{dependencies[path]=m}))
      else if(path==='dayjs') dependencies[path]=await import('dayjs')
      else dependencies[path]=new Proxy({default:widget(path)},{get:(t,k)=>t[k]??widget(String(k))})
    }
    await Promise.all(pending)
    let output=code.replace(/import\s+([^;]+?)\s+from\s+["']([^"']+)["'];/g,(_full,binding,path)=>{
      let b=binding.trim()
      if(b.startsWith('{'))b=b.replace(/\bas\b/g,':')
      else if(b.startsWith('* as '))b=b.slice(5)
      else if(b.includes(',')) { const comma=b.indexOf(',');return `const ${b.slice(0,comma)} = __deps[${JSON.stringify(path)}].default; const ${b.slice(comma+1).replace(/\bas\b/g,':')} = __deps[${JSON.stringify(path)}];` }
      else return `const ${b} = __deps[${JSON.stringify(path)}].default ?? __deps[${JSON.stringify(path)}];`
      return `const ${b} = __deps[${JSON.stringify(path)}];`
    }).replace(/import\s+["'][^"']+["'];/g,'')
    output=output.replace(/export default function (\w+)/g,(_m,name)=>{names.push(`default:${name}`);return `function ${name}`})
      .replace(/export (const|function|class) (\w+)/g,(_m,kind,name)=>{names.push(name);return `${kind} ${name}`})
    // Named private component is needed to drive the modal's actual effects/buttons.
    for (const name of ['EnvironmentForm','ScopedRuntimesPage']) if(output.includes(`function ${name}(`)) names.push(name)
    return new Function('__deps','window',output+`;return {${names.join(',')}}`)(dependencies,{setInterval,clearInterval,setTimeout,clearTimeout})
  }
  function render(nextComponent=component,nextProps=props) {
    component=nextComponent;props=nextProps;closed=false
    let count=0
    do { dirty=false;cursor=0;effects=[];tree=component(props);if(attachRefs)for(const el of all(tree)){if(typeof el.type==='string'&&el.props.ref&&!el.props.ref.current)el.props.ref.current={}};for(const run of effects)run();if(++count>30)throw new Error('render loop') } while(dirty)
    return tree
  }
  async function flush() { for(let i=0;i<8;i++){await new Promise(resolve=>setImmediate(resolve));if(dirty)render()} return tree }
  function all(root=tree) { const out=[];const seen=new Set(); const visit=n=>{if(!n||typeof n!=='object'||seen.has(n))return;seen.add(n);if(n.type&&n.props)out.push(n);for(const [k,v]of Object.entries(n)){if(k==='type')continue;if(Array.isArray(v))v.forEach(visit);else visit(v)}};visit(root);return out }
  return {compile,render,flush,all,ui,confirmations,get tree(){return tree},unmount(){closed=true;for(const slot of slots)slot?.cleanup?.()}, forms:()=>slots.map(s=>s?.value).filter(v=>v?.fields&&v.validateFields)}
}
