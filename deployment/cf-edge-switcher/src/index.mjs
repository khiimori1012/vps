import {pool, slots, measure, assess, decide} from './decision.mjs'

const state = 'ops_edge_switcher_state'
const alerts = 'ops_edge_alerts'
const changes = result => result.meta.changes === 1
const desired = (records,ip)=>records.every(r=>r.content===ip && r.ttl===60 && r.proxied===false)
const same = (a,b)=>a.every((r,i)=>['id','name','type','content','ttl','proxied'].every(k=>r[k]===b[i][k]))
const compact = ({id,type,name,content,ttl,proxied})=>({id,type,name,content,ttl,proxied})
export const isMutedAlert = key => typeof key === 'string' && /^(?:switch|reconcile)\//.test(key)

async function request(fetcher,url,opts={}) {
  const controller = new AbortController()
  const timer = setTimeout(()=>controller.abort(),4500)
  try {
    const r = await fetcher(url,{...opts,redirect:'error',signal:controller.signal})
    if (r.status!==200) throw Error('服务响应异常')
    const body = await r.text()
    if (body.length>65536) throw Error('响应过大')
    return JSON.parse(body)
  } finally { clearTimeout(timer) }
}

function title(key,text) {
  const type=key.split('/')[0]
  if (type==='switch') return text.includes('连续三轮最快')?'站点入口切换':'站点紧急回切'
  if (type==='quota') return key.split('/')[1]+'月流量达到70%，已移出候选'
  if (type==='removed') {
    if (key.endsWith('/expired')) return key.split('/')[1]+'到期已永久退池'
    return key.split('/')[1]+'临时退池'+(text.match(/（冷却 (?:30|60) 分钟）/)?.[0]??'')
  }
  return ({reconcile:'站点解析恢复对账',uncertain:'站点解析切换异常',rollback:'站点解析切换异常',
    drill:'站点流量保护演练',receipt:'站点通知回执演练',fastest:'站点入口择优演练'})[type] || '站点入口提醒'
}

export async function notify(env,fetcher,now,[key,text],onReserved) {
  const db = env.DB
  const reserve = await db.prepare(`INSERT OR IGNORE INTO ${alerts}(event,created_ms,status,body)
    VALUES(?,?,'pending',?)`).bind(key,now,text).run()
  if (!changes(reserve)) {
    // Never retry an in-flight or ambiguous send. Only explicit business refusal qualifies.
    await db.prepare(`UPDATE ${alerts} SET status='unknown'
      WHERE event=? AND status='pending' AND created_ms<=?`).bind(key,now-60000).run()
    const retry=await db.prepare(`UPDATE ${alerts} SET status='pending',attempts=2,created_ms=?
      WHERE event=? AND status='failed' AND attempts=1 AND created_ms<=?`).bind(now,key,now-900000).run()
    if (!changes(retry)) return
  }
  // 成功占位后才把该条从待发送转到待对账。重复键不会进入发送阶段。
  if (onReserved) await onReserved(key)
  let result = 'unknown'
  try {
    const reply = await request(fetcher,'https://sctapi.ftqq.com/'+encodeURIComponent(env.SERVERCHAN_SENDKEY)+'.send',{
      method:'POST',body:new URLSearchParams({title:title(key,text),desp:text,noip:'1'})})
    if (Number.isInteger(reply.code)) result=reply.code===0?'accepted':'failed'
  } catch { /* A timeout cannot distinguish acceptance from a lost request. */ }
  await db.prepare(`UPDATE ${alerts} SET status=? WHERE event=? AND status='pending'`).bind(result,key).run()
}

export function dns(env,fetcher) {
  const domains = JSON.parse(env.DOMAINS_JSON)
  if (!Array.isArray(domains) || domains.length !== 2 || new Set(domains).size !== 2 ||
      domains.some(d=>typeof d!=='string' || d.length>253 || !/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(d)))
    throw Error('请指定两个不同的域名')
  async function api(path,data) {
    const url='https://api.cloudflare.com/client/v4/zones/'+encodeURIComponent(env.ZONE_ID)+'/dns_records'+path
    const result=await request(fetcher,url,{method:data?'POST':'GET',headers:{
      Authorization:'Bearer '+env.CF_DNS_API_TOKEN,'Content-Type':'application/json'
    },body:data && JSON.stringify(data)})
    if (result.success!==true) throw Error('解析请求未确认')
    return result.result
  }
  async function read() {
    return Promise.all(domains.map(async name=>{
      const rows=await api('?type=A&name='+name+'&per_page=2')
      const r=rows[0]
      if (rows.length!==1 || r.type!=='A' || r.name!==name || !r.id || !r.content ||
          !Number.isInteger(r.ttl) || typeof r.proxied!=='boolean') throw Error('解析记录不唯一')
      return compact(r)
    }))
  }
  async function write(before,ip) {
    const goal=before.map(r=>({...r,content:ip,ttl:60,proxied:false}))
    try { await api('/batch',{patches:goal}) } catch { /* read back even on lost acknowledgement */ }
    const after=await read()
    if (same(after,goal)) return 'confirmed'
    if (same(after,before)) return 'unchanged'
    // Never overwrite an unrelated operator change.
    if (!after.every((r,i)=>same([r],[before[i]]) || same([r],[goal[i]]))) return 'conflict'
    try { await api('/batch',{patches:before}) } catch { /* verify below */ }
    return same(await read(),before) ? 'restored' : 'conflict'
  }
  return {read,write}
}

export const HISTORY_PARTITION_MULTIPLIER = 10_000_000_000_000
export const HISTORY_MAX_PARTITION_ID = 900
export const HISTORY_MAX_TIME_KEY = 991231235959
export const HISTORY_ID_SLACK_MS = 15_000

export function historyTimeKey(timestampMs) {
  if (typeof timestampMs !== 'number' || !Number.isFinite(timestampMs) || timestampMs <= 0) return null
  const d = new Date(timestampMs)
  const year = d.getUTCFullYear()
  if (!Number.isInteger(year) || year < 2000 || year > 2099) return null
  return Number([
    year % 100,
    d.getUTCMonth() + 1,
    d.getUTCDate(),
    d.getUTCHours(),
    d.getUTCMinutes(),
    d.getUTCSeconds()
  ].map(v => String(v).padStart(2, '0')).join(''))
}

export function historyIdRange(partitionId, sinceMs) {
  if (typeof partitionId !== 'number' || !Number.isInteger(partitionId) ||
      partitionId < 1 || partitionId > HISTORY_MAX_PARTITION_ID) return null
  if (typeof sinceMs !== 'number' || !Number.isFinite(sinceMs) || historyTimeKey(sinceMs) === null) return null
  const startKey = historyTimeKey(sinceMs - HISTORY_ID_SLACK_MS)
  if (startKey === null) return null
  const prefix = partitionId * HISTORY_PARTITION_MULTIPLIER
  return {startId: prefix + startKey, endId: prefix + HISTORY_MAX_TIME_KEY}
}

export async function metrics(db,n,now) {
  const server=await db.prepare('SELECT history_partition_id FROM servers WHERE id=?').bind(n.serverId).first()
  const range=historyIdRange(server?.history_partition_id,now-180000)
  if (!range) return []
  const cols=slots.flatMap(k=>['m.ping_'+k,'m.loss_'+k]).join(',')
  const {results}=await db.prepare(`SELECT m.ip_v4,m.timestamp,${cols} FROM metrics_history m
    INNER JOIN servers s ON s.id=m.server_id
    WHERE s.id=? AND m.id>=? AND m.id<=? AND m.server_id=? AND m.timestamp>?
    ORDER BY m.id DESC LIMIT 257`).bind(n.serverId,range.startId,range.endId,n.serverId,now-180000).all()
  return results
}

async function observe(env,fetcher,n,now,prev) {
  if (n.temporary && assess(n,null,null,now,prev).reason==='临时节点到期') return [[],null]
  return Promise.all([
    metrics(env.DB,n,now).catch(()=>[]),
    request(fetcher,'https://'+n.domain+'/_ops_edge_status',{
      headers:{'X-Ops-Edge-Token':env.EDGE_STATUS_TOKEN}}).catch(()=>null)
  ])
}

function evaluate(n,[rows,status],evalNow,prev,drill) {
  if (drill?.scenario==='traffic' && n.metered && status && typeof status==='object')
    status={...status,monthly_traffic_pct:70}
  const node=assess(n,measure(rows,n,evalNow),status,evalNow,prev)
  if (drill?.scenario==='fallback' && !n.origin && node.reason!=='临时节点到期') node.reason='受控回切演练'
  return node
}

export async function run(env,fetcher=fetch,clock=Date.now) {
  if (Object.keys(env).some(k=>k.startsWith('AWS_'))) throw Error('调度环境不得引入额外云端凭据')
  for (const k of ['CF_DNS_API_TOKEN','EDGE_STATUS_TOKEN','SERVERCHAN_SENDKEY','ZONE_ID']) {
    if (typeof env[k]!=='string' || !env[k].trim()) throw Error('缺少配置')
  }
  const list=pool(env.POOL_JSON)
  const now=clock(), owner=crypto.randomUUID(), api=dns(env,fetcher)
  const stmt=(sql,...args)=>env.DB.prepare(sql).bind(...args)
  let lock
  try {
    lock=await stmt(`UPDATE ${state} SET owner=?,until_ms=? WHERE singleton=1 AND until_ms<=?`,
      owner,now+55000,now).run()
  } catch {
    // With no durable lock only the idempotent, fixed origin is permissible.
    // Do not send an unledgered notification. Reconcile on the first recovered tick.
    const before=await api.read()
    const origin=list.find(n=>n.origin)
    if (before.some(r=>!list.some(n=>n.ip===r.content))) throw Error('解析指向未登记地址')
    if (!desired(before,origin.ip) && await api.write(before,origin.ip)!=='confirmed')
      throw Error('应急回源未确认')
    return 'origin-only'
  }
  if (!changes(lock)) return 'busy'
  async function save(data) {
    const t=clock()
    const saved=await stmt(`UPDATE ${state} SET snapshot=?,until_ms=? WHERE singleton=1 AND owner=? AND until_ms>?`,
      JSON.stringify(data),t+55000,owner,t).run()
    if (!changes(saved)) throw Error('租约失效')
  }
  try {
    let prev=JSON.parse((await stmt(`SELECT snapshot FROM ${state} WHERE singleton=1 AND owner=?`,owner).first()).snapshot)
    if (!prev.intent && prev.minute>=Math.floor(now/60000)) return 'duplicate'
    const drill=await stmt('SELECT * FROM ops_edge_drill WHERE singleton=1 AND start_ms<=? AND expires_ms>? AND expires_ms-start_ms<=300000',now,now).first()
    const records=await api.read()
    const ids=records.map(r=>list.find(n=>n.ip===r.content)?.id)
    if (ids.some(id=>!id)) throw Error('解析指向未登记地址')
    const current=ids[0]===ids[1]?ids[0]:ids.join('/')
    const pending=prev.unrecorded || []
    const notices=prev.queued || []
    if (prev.intent) {
      const intent=prev.intent
      if (desired(records,intent.ip) && current===intent.next.current) {
        prev=intent.next
        // 旧版紧急切换未更新时间，甚至带着更早的择优时间。仅以本次事件为准。
        if (current!==list.find(n=>n.origin).id && !prev.cooldown) {
          const at=Number(/^switch\/(\d+)$/.exec(intent.event[0])?.[1])
          prev.lastNormal=Number.isSafeInteger(at) && at>0 && at<=now &&
            Math.floor(at/60000)===prev.minute ? at : now
        }
      } else {
        notices.push(['uncertain/'+intent.event[0],'上次解析未确认，请核对两条记录'])
        delete prev.intent
      }
      await save({...prev,unrecorded:pending,queued:notices})
    }
    const since=clock()
    // Fetch a superset. Only the common post-I/O timestamp decides window membership.
    const samples=await Promise.all(list.map(n=>observe(env,fetcher,n,since,prev)))
    const evalNow=clock()
    const nodes=list.map((n,i)=>evaluate(n,samples[i],evalNow,prev,drill))
    // Simulated traffic may exclude healthy nodes only during the rehearsal.
    const {next,observed,events,target,message}=decide(nodes,current,prev,evalNow)
    if (drill?.scenario==='traffic') {
      next.cut={...prev.cut}
      if (observed) observed.cut=next.cut
      for (const event of events) if (event[0].startsWith('quota/')) {
        event[0]='drill/'+drill.start_ms+'/'+event[0]
        event[1]='受控演练，模拟'+event[1]
      }
    }
    if (drill?.scenario==='receipt') events.push(['receipt/'+drill.start_ms,'受控演练，核对是否只收到一次'])
    if (drill?.scenario==='fastest') {
      const best=nodes.filter(n=>!n.reason).sort((a,b)=>a.score-b.score)[0]
      events.push(['fastest/'+drill.start_ms,'正常择优演练，当前最优 '+(best?.id??'无')+'，遵守三轮和冷却限制'])
    }
    notices.push(...events)
    // 解析写入与通知发送分别存档。尚未尝试的事件随快照恢复，可能已发的键只对账。
    async function finish(snapshot,result) {
      const activePending=pending.filter(key=>!isMutedAlert(key))
      const unique=new Map(notices.filter(event=>!isMutedAlert(event?.[0])).map(event=>[event[0],event]))
      const queued=new Map()
      const unrecorded=new Set(activePending)
      for (const [key,event] of unique) {
        if (/^(quota|removed)\//.test(key) && !unrecorded.has(key)) queued.set(key,event)
        else unrecorded.add(key)
      }
      const checkpoint=()=>save({...snapshot,unrecorded:[...unrecorded],queued:[...queued.values()]})
      await checkpoint()
      let failed
      try {
        for (const key of activePending) {
          await stmt(`INSERT OR IGNORE INTO ${alerts}(event,created_ms,status) VALUES(?,?,'unknown')`,key,evalNow).run()
        }
        await stmt(`UPDATE ${alerts} SET status='unknown' WHERE status='pending' AND created_ms<=?`,evalNow-60000).run()
        failed=await stmt(`SELECT event,body FROM ${alerts}
          WHERE status='failed' AND attempts=1 AND created_ms<=? AND body IS NOT NULL
            AND event NOT LIKE 'switch/%' AND event NOT LIKE 'reconcile/%'
          LIMIT 4`,evalNow-900000).all()
      } catch {
        // 通知账本故障时沿用原有保守策略，不能绕过占位发送或在恢复后盲发。
        for (const key of queued.keys()) unrecorded.add(key)
        await save({...snapshot,unrecorded:[...unrecorded]})
        return result
      }
      async function reserved(key) {
        if (queued.delete(key)) {
          unrecorded.add(key)
          await checkpoint()
        }
      }
      try {
        for (const {event,body} of failed.results) if (!isMutedAlert(event)) await notify(env,fetcher,evalNow,[event,body],reserved)
        for (const event of unique.values()) await notify(env,fetcher,evalNow,event,reserved)
      } catch { return result } // 当前回执不确定，后续尚未尝试的流量与退池提醒仍留在队列。
      if (activePending.length || unique.size) await save({...snapshot,unrecorded:[]})
      return result
    }
    if (!target) return await finish(next,'hold')
    const event=['switch/'+evalNow,(drill?'受控演练，':'')+message]
    const intent={ip:target.ip,next,event}
    // 退池从本轮观测起算。切换目标和择优冷却时间仍须等两条解析读回确认。
    await save({...observed,unrecorded:pending,queued:notices,intent})
    let result
    try { result=await api.write(records,target.ip) }
    catch {
      notices.push(['uncertain/'+event[0],'解析读回失败，下一轮核对'])
      return await finish({...observed,intent},'unknown')
    }
    if (result!=='confirmed') {
      notices.push(['rollback/'+evalNow,'解析切换失败，'+
        ({restored:'已还原两条记录',unchanged:'当前线上记录未变',conflict:'记录不一致，请立即核对'})[result]])
      return await finish(observed,result)
    }
    return await finish(next,target.id)
  } finally {
    await stmt(`UPDATE ${state} SET owner=NULL,until_ms=0 WHERE singleton=1 AND owner=?`,owner).run()
  }
}

export default {
  fetch() { return new Response(null,{status:404}) },
  async scheduled(_event,env) {
    try { await run(env) } catch { throw Error('调度未完成，请核对绑定、解析和租约') }
  }
}
