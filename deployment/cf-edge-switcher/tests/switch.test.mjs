import {test} from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {DatabaseSync} from 'node:sqlite'
import worker, {
  run,notify,metrics,isMutedAlert,
  HISTORY_PARTITION_MULTIPLIER,HISTORY_MAX_PARTITION_ID,HISTORY_MAX_TIME_KEY,HISTORY_ID_SLACK_MS,
  historyTimeKey,historyIdRange
} from '../src/index.mjs'
import {slots,measure,pool,expiry,assess,decide,severeLoss,isSlow} from '../src/decision.mjs'

const schema=readFileSync(new URL('../schema.sql',import.meta.url),'utf8')
const start=Date.parse('2026-12-17T12:00:00Z')
const list=pool(JSON.stringify(['jp','kr','hk3','de','la'].map((id,i)=>({
  id,ip:'192.0.2.'+(i+1),serverId:'test-'+id,domain:id+'.example.test',
  origin:id==='la',metered:['jp','kr'].includes(id),temporary:id==='hk3',expiresAt:'2027-01-08'
}))))
const status=(n,now)=>({node_id:n.id,timestamp:new Date(now).toISOString(),
  edge_to_origin_health_ok:true,edge_to_origin_ms:100,cert_days_left:18,
  monthly_traffic_pct:0,monthly_traffic_stale:false})
function row(n,now,ping=110,loss=0) {
  const r={server_id:n.serverId,ip_v4:n.ip,timestamp:now}
  for (const k of slots) Object.assign(r,{['ping_'+k]:ping,['loss_'+k]:loss})
  return r
}
function historyId(partitionId,timestamp) {
  const key=historyTimeKey(timestamp)
  if (key===null) throw Error('非法测试时间戳 '+timestamp)
  return partitionId*HISTORY_PARTITION_MULTIPLIER+key
}

function fixture(index=4) {
  const db=new DatabaseSync(':memory:')
  const cols=Object.keys(row(list[0],start))
  db.exec(`CREATE TABLE servers(id TEXT PRIMARY KEY, history_partition_id INTEGER);
    CREATE TABLE settings(name TEXT);
    CREATE TABLE metrics_history(id INTEGER PRIMARY KEY, ${cols.join(',')});`)
  for (const [i,n] of list.entries()) db.prepare('INSERT INTO servers(id,history_partition_id) VALUES(?,?)').run(n.serverId,i+1)
  db.exec(schema)
  db.exec(schema)
  const queries=[]
  const db1={prepare(sql){
    assert.doesNotMatch(sql,/^(?!SELECT).*(servers|settings|metrics_history)/is)
    const stmt=db.prepare(sql)
    return {bind(...params){return {
      async run(){queries.push({op:'run',sql,params}); return {meta:stmt.run(...params)}},
      async first(){queries.push({op:'first',sql,params}); return stmt.get(...params)},
      async all(){queries.push({op:'all',sql,params}); return {results:stmt.all(...params)}}
    }}}
  }}
  const env={DOMAINS_JSON:JSON.stringify(['example.com','www.example.com']),POOL_JSON:JSON.stringify(list),ZONE_ID:'fixture',DB:db1,
    CF_DNS_API_TOKEN:crypto.randomUUID(),EDGE_STATUS_TOKEN:crypto.randomUUID(),SERVERCHAN_SENDKEY:crypto.randomUUID()}
  const f={db,env,queries,clock:start,delay:[60,89,100,105,110],loss:{},override:{},messages:[],titles:[],writes:[],
    records:['example.com','www.example.com'].map((name,i)=>({name,id:'record'+i,
      type:'A',content:list[index].ip,proxied:false,ttl:60}))}
  f.fetch=async (url,o)=>{
    assert.equal(o.redirect,'error')
    const u=new URL(url)
    if (u.host==='sctapi.ftqq.com') {
      f.titles.push(o.body.get('title'))
      f.messages.push(o.body.get('desp'))
      if (f.failure==='http500') return Response.json({code:0},{status:500})
      if (f.failure==='network') throw Error()
      return Response.json({code:f.failure==='rejected'?1:0},{status:f.failure==='busy'?503:200})
    }
    if (u.host==='api.cloudflare.com') {
      assert.equal(o.headers.Authorization,'Bearer '+env.CF_DNS_API_TOKEN)
      if (o.method==='GET') {
        if (f.unreadable && f.writes.length) throw Error()
        return Response.json({success:true,result:f.records.filter(r=>r.name===u.searchParams.get('name'))})
      }
      assert.match(url,/\/batch$/)
      const {patches}=JSON.parse(o.body)
      f.writes.push(patches)
      if (f.partial && f.writes.length===1) {
        f.records[0]=patches[0]
        throw Error()
      }
      if (!f.refuse) f.records=patches
      if (f.timeout) throw Error()
      return Response.json({success:true})
    }
    const n=list.find(n=>n.domain===u.host)
    assert.equal(u.pathname,'/_ops_edge_status')
    assert.equal(o.headers['X-Ops-Edge-Token'],env.EDGE_STATUS_TOKEN)
    return Response.json({...status(n,f.clock),...f.override[n.id]},{status:f.http??200})
  }
  f.insertMetric=(partitionId,r,id=historyId(partitionId,r.timestamp))=>
    db.prepare(`INSERT OR REPLACE INTO metrics_history(id,${cols.join(',')}) VALUES(?,${cols.map(()=>'?').join(',')})`)
      .run(id,...cols.map(c=>r[c]))
  f.seed=(overrides={})=>{
    for (const [i,n] of list.entries()) {
      const r={...row(n,f.clock,f.delay[i],f.loss[n.id]),...overrides[n.id]}
      f.insertMetric(i+1,r,overrides[n.id]?.id)
    }
  }
  f.tick=async (minutes=1,seed=true)=>{
    f.clock+=minutes*60000
    if (seed) f.seed(seed===true?{}:seed)
    return run(env,f.fetch,()=>f.clock)
  }
  f.cool=()=>db.prepare('UPDATE ops_edge_switcher_state SET snapshot=?').run(JSON.stringify({lastNormal:f.clock}))
  f.snapshot=()=>JSON.parse(db.prepare('SELECT snapshot FROM ops_edge_switcher_state').get().snapshot)
  f.removals=()=>db.prepare("SELECT event,body FROM ops_edge_alerts WHERE event LIKE 'removed/%' ORDER BY created_ms").all()
  f.mutedAlerts=()=>db.prepare("SELECT event,status,body FROM ops_edge_alerts WHERE event LIKE 'switch/%' OR event LIKE 'reconcile/%'").all()
  return f
}

test('三家权重相同，按窗口内全部八城取值',()=>{
  const n=list[0], r=row(n,start,90)
  r.ping_cm=r.ping_node_4=30
  assert.equal(measure([r],n,start).score,70)
  assert.equal(measure([r,row(n,start-60000,90,4)],n,start).loss,2)
  for (const timestamp of [start+5001,start-180000,start/1000,null])
    assert.equal(measure([{...r,timestamp}],n,start),null)
  for (const k of slots) for (const bad of [null,NaN,Infinity,-1,'20']) {
    assert.equal(measure([{...r,['loss_'+k]:bad}],n,start),null)
    assert.equal(measure([{...r,['ping_'+k]:bad}],n,start),null)
  }
  assert.equal(measure([{...r,ip_v4:list[1].ip}],n,start),null)
  assert.equal(measure([{...r,ping_node_4:0}],n,start),null)
  assert.equal(measure([{...r,loss_ct:101}],n,start),null)
})
test('三轮、恰好25毫秒、15分钟冷却，重复轮不计，原表未写',async()=>{
  const f=fixture()
  f.delay=[85,95,100,105,110]
  assert.equal(await f.tick(),'hold')
  assert.equal(await f.tick(0,false),'duplicate')
  assert.equal(await f.tick(),'hold')
  assert.equal(await f.tick(),'jp')
  assert.ok(f.records.every(r=>r.content===list[0].ip && r.proxied===false && r.ttl===60))
  f.delay[1]=45
  for (let i=0;i<14;i++) assert.equal(await f.tick(),'hold')
  assert.equal(await f.tick(),'kr')
  assert.equal(f.writes.length,2)
  assert.equal(f.messages.length,0)
  assert.equal(f.titles.length,0)
  assert.equal(f.mutedAlerts().length,0)
  assert.equal(f.db.prepare('SELECT count(*) n FROM ops_edge_alerts').get().n,0)
})
test('跳过一分钟重计，24毫秒不切，换第一重计',async()=>{
  const f=fixture()
  f.delay[0]=86
  for (const m of [1,1,1]) assert.equal(await f.tick(m),'hold')
  f.delay[0]=20
  for (const m of [1,1,2,1]) assert.equal(await f.tick(m),'hold')
  f.delay[1]=10
  assert.equal(await f.tick(3),'hold')
  assert.equal(await f.tick(),'hold')
  assert.equal(await f.tick(),'kr')
})
for (const [key,bad] of Object.entries({edge_to_origin_health_ok:[false,1],edge_to_origin_ms:[0,3000,null,'17',-1],
  node_id:['de'],cert_days_left:[7,0,null,'19'],monthly_traffic_pct:[70,100,null,-1,101,'1'],
  monthly_traffic_stale:[true,null],timestamp:['old',new Date(start).toISOString(),new Date(start+70000).toISOString()]})) {
  test('紧急切换 '+key,async()=>{
    for (const value of bad) {
      const f=fixture(0)
      f.cool()
      f.override.jp={[key]:value}
      assert.equal(await f.tick(key==='timestamp' && value===new Date(start).toISOString()?2:1),'kr')
    }
  })
}
test('69.99可用，70按月断路，次月重置',async()=>{
  const f=fixture(0)
  f.override.jp={monthly_traffic_pct:69.99}
  assert.equal(await f.tick(),'hold')
  f.override.jp.monthly_traffic_pct=70
  assert.equal(await f.tick(),'kr')
  f.override.jp.monthly_traffic_pct=10
  for (let i=0;i<4;i++) assert.equal(await f.tick(),'hold')
  assert.equal(f.messages.filter(s=>s.includes('本月')).length,1)
  f.clock=Date.parse('2027-01-01T00:00:00Z')
  for (let i=0;i<2;i++) await f.tick()
  assert.equal(await f.tick(),'jp')
})
test('连续两轮丢包立即切，单轮保留',async()=>{
  const f=fixture(0)
  f.cool()
  f.loss.jp=4
  assert.equal(await f.tick(),'hold')
  assert.equal(await f.tick(),'kr')
  assert.ok(f.records.every(r=>r.content===list[1].ip))
  assert.equal(f.messages.length,0)
  assert.equal(f.titles.length,0)
  assert.equal(f.mutedAlerts().length,0)
})
test('严格超过220且至少改善30',async()=>{
  for (const [x,y,result] of [[220,190,'hold'],[221,192,'hold'],[221,191,'kr']]) {
    const f=fixture(0)
    f.cool()
    f.delay=[x,y,250,270,300]
    assert.equal(await f.tick(),'hold')
    assert.equal(await f.tick(),result)
  }
})
test('过期、坏表、全站探测失败，无条件回美西',async()=>{
  for (const kind of ['stale','sql','http','missing']) {
    const f=fixture(0)
    f.cool()
    f.seed()
    if (kind==='sql') f.db.exec('DROP TABLE metrics_history')
    if (kind==='http') f.http=404
    if (kind==='missing') f.db.exec('DELETE FROM servers')
    assert.equal(await f.tick(kind==='stale'?3:1,false),'la')
  }
})
test('香港到期和异常，单次连续故障只退池一次',async()=>{
  for (const expiry of [true,false]) {
    const f=fixture(2)
    f.cool()
    if (expiry) f.clock=Date.parse('2027-01-07T15:59:00Z')
    else f.override.hk3={edge_to_origin_health_ok:false}
    assert.equal(await f.tick(),'jp')
    await f.tick()
    assert.equal(f.removals().length,1)
    assert.match(f.removals()[0].body,expiry?/到期已永久退池/:/冷却 30 分钟.*回源探测失败/)
  }
})
test('并发租约仅一轮写入，崩溃租约可回收',async()=>{
  const f=fixture(0)
  f.override.jp={edge_to_origin_health_ok:false}
  f.seed()
  const both=await Promise.all([f.tick(0,false),f.tick(0,false)])
  assert.deepEqual(both.sort(),['busy','kr'])
  f.db.exec('UPDATE ops_edge_switcher_state SET owner=42,until_ms='+(f.clock+61000))
  assert.equal(await f.tick(),'busy')
  assert.equal(await f.tick(),'hold')
})
test('双记录部分失败还原并读回，响应丢失以两条实际值为准',async()=>{
  for (const [kind,result] of [['partial','restored'],['timeout','kr'],['refuse','unchanged'],['unreadable','unknown']]) {
    const f=fixture(0)
    f.override.jp={edge_to_origin_health_ok:false}
    f[kind]=true
    assert.equal(await f.tick(),result)
    if (kind==='unreadable') {
      f.unreadable=false
      assert.equal(await f.tick(),'hold')
      assert.equal(f.snapshot().current,'kr')
      assert.equal(f.messages.length,1)
      assert.match(f.messages[0],/解析读回失败/)
      assert.equal(f.messages.filter(s=>s.includes('→')).length,0)
      assert.equal(f.mutedAlerts().length,0)
    }
    if (kind==='timeout') {
      assert.equal(f.messages.length,0)
      assert.equal(f.mutedAlerts().length,0)
    }
    assert.equal(f.records[0].content,f.records[1].content)
    if (kind==='partial') {
      assert.equal(f.writes.length,2)
      assert.ok(f.messages.some(s=>s.includes('已还原')))
      assert.equal(f.records[0].content,list[0].ip)
    }
  }
})
test('先写 pending，确认、异常、明确拒绝和未决均不重发',async()=>{
  for (const [failure,want] of [['network','unknown'],['busy','unknown'],['rejected','failed'],['ok','accepted']]) {
    const f=fixture()
    f.failure=failure
    const read=()=>f.db.prepare('SELECT status FROM ops_edge_alerts').get().status
    const send=()=>notify(f.env,(...args)=>{
      assert.equal(read(),'pending')
      return f.fetch(...args)
    },start,['once','提醒'])
    await Promise.all([send(),send()])
    await send()
    assert.equal(read(),want)
    assert.equal(f.messages.length,1)
  }
})
test('四项受控演练有时限',async()=>{
  for (const scenario of ['fastest','fallback','traffic','receipt']) {
    const f=fixture(0)
    f.db.prepare('INSERT INTO ops_edge_drill VALUES(1,?,?,?)').run(scenario,start,start+240000)
    assert.equal(await f.tick(),({fallback:'la',traffic:'hk3'})[scenario]??'hold')
    await f.tick()
    if (scenario==='receipt') assert.equal(f.messages.length,1)
  }
})
test('无 HTTP 控制入口，配置和错误凭据不泄露',async()=>{
  assert.equal(worker.fetch().status,404)
  assert.throws(()=>pool(JSON.stringify(list.slice(0,-1))))
  const f=fixture()
  f.env.EDGE_STATUS_TOKEN=''
  await assert.rejects(f.tick())
})

test('状态库断开只允许回美西，不发无账提醒，恢复后静默对账',async()=>{
  const f=fixture(0)
  await f.tick()
  const db=f.env.DB
  f.env.DB=null
  assert.equal(await f.tick(),'origin-only')
  assert.equal(await f.tick(),'origin-only')
  assert.equal(f.writes.length,1)
  assert.equal(f.messages.length,0)
  f.env.DB=db
  assert.equal(await f.tick(),'hold')
  assert.equal(f.snapshot().current,'la')
  assert.equal(f.messages.length,0)
  assert.equal(f.titles.length,0)
  assert.equal(f.mutedAlerts().length,0)
  assert.equal(f.db.prepare('SELECT count(*) n FROM ops_edge_alerts').get().n,0)
})
test('演练不能锁死当月流量账本，恢复后可重新择优',async()=>{
  const f=fixture(0)
  f.db.prepare('INSERT INTO ops_edge_drill VALUES(1,?,?,?)').run('traffic',start,start+120000)
  assert.equal(await f.tick(),'hk3')
  assert.deepEqual(f.snapshot().cut,{})
  for (let i=1;i<15;i++) assert.equal(await f.tick(),'hold')
  assert.equal(await f.tick(),'jp')
  assert.ok(f.messages.every(x=>!x.includes('70%') || x.includes('演练')))
})

test('DNS RTT 300ms 跨窗旧行丢弃，整个池共用探测完成时间',async()=>{
  const f=fixture(0)
  f.clock-=179900
  f.seed()
  f.clock=start
  f.seed()
  const fetcher=f.fetch
  f.fetch=(url,opts)=>{
    if (url.includes('name=example.com')) f.clock+=300
    if (url.includes('jp.example.test')) f.clock+=200
    return fetcher(url,opts)
  }
  assert.equal(await f.tick(0,false),'hold')
  assert.equal(measure([row(list[0],start-180000,500),row(list[0],start,40)],list[0],start).score,40)
})
for (const skew of [5,4000,5000,5001,60000]) test('两种时钟偏差 '+skew,async()=>{
  for (const field of ['status','metric']) {
    const f=fixture(0)
    f.seed()
    if (field==='metric') f.db.prepare('UPDATE metrics_history SET timestamp=? WHERE server_id=?').run(start+skew,'test-jp')
    else f.override.jp={timestamp:new Date(start+skew).toISOString()}
    assert.equal(await f.tick(0,false),skew<=5000?'hold':'kr')
  }
})
for (const [series,want] of [[[0,2,2],'hold'],[[0,6,0],'hold'],[[0,2.5,2.5],'hold'],[[0,4,4],'kr'],[[0,5,5],'kr']])
  test('单轮与三分钟分离 '+series,async()=>{
    const f=fixture(0)
    f.cool()
    for (const [i,loss] of series.entries()) {
      f.loss.jp=loss
      assert.equal(await f.tick(),i===2?want:'hold')
    }
    assert.equal(f.messages.length,0)
    assert.equal(f.titles.length,0)
    assert.equal(f.mutedAlerts().length,0)
    if (want==='kr') assert.ok(f.records.every(r=>r.content===list[1].ip))
  })
test('相同样本跨分钟不计两轮，候选均值恰好3不可选',async()=>{
  const f=fixture(0)
  f.loss.jp=5
  assert.equal(await f.tick(),'hold')
  assert.equal(await f.tick(1,false),'hold')
  assert.equal(await f.tick(),'kr')
  const g=fixture()
  g.loss.jp=3
  for (let i=0;i<3;i++) await g.tick()
  assert.notEqual(g.records[0].content,list[0].ip)
})
test('notice-db-error 通知表故障不挡急切和正常切换，恢复仅对账',async()=>{
  for (const emergency of [true,false]) {
    const f=fixture(emergency?0:4)
    if (emergency) f.override.jp={monthly_traffic_pct:70}
    else {await f.tick();await f.tick()}
    f.db.exec('DROP TABLE ops_edge_alerts')
    const target=emergency?'kr':'jp'
    assert.equal(await f.tick(),target)
    assert.ok(f.records.every(r=>r.content===list.find(n=>n.id===target).ip))
    const snapshot=()=>JSON.parse(f.db.prepare('SELECT snapshot FROM ops_edge_switcher_state').get().snapshot)
    assert.equal(snapshot().current,target)
    assert.ok(!snapshot().intent)
    assert.equal(snapshot().unrecorded.length,emergency?1:0)
    f.db.exec(schema)
    await f.tick()
    assert.equal(f.messages.length,0)
    assert.deepEqual(snapshot().unrecorded,[])
    assert.equal(f.db.prepare("SELECT count(*) n FROM ops_edge_alerts WHERE status='unknown'").get().n,emergency?1:0)
    assert.equal(f.mutedAlerts().length,0)
  }
})
test('quota-no-write 拒写不报成功，分事件通知',async()=>{
  const f=fixture(0)
  f.refuse=true
  f.override.jp={monthly_traffic_pct:70}
  assert.equal(await f.tick(),'unchanged')
  assert.match(f.messages.join(),/候选.*解析切换失败，当前线上记录未变/)
  assert.doesNotMatch(f.messages.join(),/已暂停|已切换|→/)
  assert.match(f.titles.join(),/70%.*解析切换异常/)
  assert.ok(f.records.every(r=>r.content===list[0].ip))
})
test('lost-ack 后通知表仍不可写，下一轮核对意图',async()=>{
  const f=fixture(0)
  f.unreadable=true
  f.override.jp={edge_to_origin_health_ok:false}
  f.db.exec('DROP TABLE ops_edge_alerts')
  assert.equal(await f.tick(),'unknown')
  f.unreadable=false
  assert.equal(await f.tick(),'hold')
  f.db.exec(schema)
  await f.tick()
  assert.equal(f.writes.length,1)
  assert.equal(f.messages.length,0)
})
test('运行时拒绝全部 AWS_* 环境变量',async()=>{
  const f=fixture()
  f.env.AWS_EXAMPLE='test'
  await assert.rejects(f.tick(),/云端凭据/)
  assert.equal(f.writes.length,0)
})
test('24.996 不切，25.000 切，登记与普通美西健康必须有效',async()=>{
  for (const [latency,expected] of [[75.004,'hold'],[75,'jp']]) {
    const f=fixture()
    f.delay=[latency,110,120,140,100]
    await f.tick();await f.tick()
    assert.equal(await f.tick(),expected)
    assert.equal(f.messages.length,0)
    assert.equal(f.mutedAlerts().length,0)
  }
  const f=fixture()
  f.db.exec("DELETE FROM servers WHERE id='test-jp'")
  f.delay=[60,110,120,140,150]
  for (const m of [0,0,0,1,8,1]) await f.tick(m)
  assert.equal(f.writes.length,0)
  assert.equal(await f.tick(),'kr')
  const g=fixture(0)
  g.delay=[120,130,140,150,60]
  g.override.la={edge_to_origin_health_ok:false}
  for (let i=0;i<3;i++) assert.equal(await g.tick(),'hold')
})
test('hk-cn 到期口径和慢速退池去重',async()=>{
  for (const t of ['2027-01-08','2027-01-08T00:00:00+08:00','2027-01-07T16:00:00Z'])
    assert.equal(expiry(t),Date.parse('2027-01-07T16:00Z'))
  for (const t of ['2027-02-30','2027-01-08T00:00:00']) assert.throws(()=>expiry(t))
  for (const index of [0,2]) {
    const f=fixture(index)
    f.delay=[100,110,245,140,150]
    for (let i=0;i<3;i++) await f.tick()
    assert.equal(f.titles.filter(t=>t.includes('hk3临时退池')).length,1)
  }
})
test('未知回执隔天不发，遗留占位转未知，明确拒收退避15分钟只重试一次',async()=>{
  for (const mode of ['timeout','network','http500','accepted','pending','rejected']) {
    const f=fixture()
    f.failure=mode
    if (mode==='pending') f.db.prepare("INSERT INTO ops_edge_alerts(event,status,created_ms) VALUES('k','pending',?)").run(start-60000)
    let calls=0
    const send=dt=>notify(f.env,(url,o)=>{
      calls++
      if (mode==='timeout') return new Promise((_,reject)=>o.signal.addEventListener('abort',()=>reject(Error())))
      return f.fetch(url,o)
    },start+dt,['k','测试'])
    await send(0);await send(899999)
    assert.equal(calls,mode==='pending'?0:1)
    await send(900000);await send(86400000)
    assert.equal(calls,mode==='pending'?0:mode==='rejected'?2:1)
    assert.equal(f.db.prepare('SELECT status FROM ops_edge_alerts').get().status,
      mode==='accepted'?'accepted':mode==='rejected'?'failed':'unknown')
  }
})

test('冷启动断库只收敛到美西，双记录外部变更按实际值处理',async()=>{
  const down=fixture(0)
  down.env.DB=null
  assert.equal(await down.tick(),'origin-only')
  assert.ok(down.records.every(r=>r.content===list[4].ip))
  assert.equal(down.messages.length,0)
  const f=fixture()
  await f.tick()
  for (const r of f.records) r.content=list[0].ip
  for (let i=0;i<3;i++) assert.equal(await f.tick(),'hold')
  assert.equal(f.writes.length,0)
  assert.equal(f.messages.length,0)
  f.records[1].content=list[1].ip
  assert.equal(await f.tick(),'jp')
  assert.ok(f.records.every(r=>r.content===list[0].ip))
  f.records[0].content='192.0.2.222'
  await assert.rejects(f.tick(),/未登记/)
  assert.equal(f.writes.length,1)
})

test('先保存意图再写，通知回执写入失败也不重发',async()=>{
  const f=fixture(0)
  f.override.jp={monthly_traffic_pct:70}
  f.db.exec("CREATE TRIGGER reject_receipt BEFORE UPDATE ON ops_edge_alerts BEGIN SELECT RAISE(FAIL, 'offline'); END")
  const fetcher=f.fetch
  let checked=false
  f.fetch=(url,opts)=>{
    if (url.endsWith('/batch')) {
      const {snapshot}=f.db.prepare('SELECT snapshot FROM ops_edge_switcher_state').get()
      checked=JSON.parse(snapshot).intent.ip===list[1].ip && !f.messages.length
    }
    return fetcher(url,opts)
  }
  assert.equal(await f.tick(),'kr')
  assert.ok(checked)
  assert.equal(f.messages.length,1)
  f.db.exec("DROP TRIGGER reject_receipt")
  await f.tick()
  assert.equal(f.messages.length,1)
  assert.equal(f.db.prepare("SELECT count(*) n FROM ops_edge_alerts WHERE status='unknown'").get().n,1)
  assert.equal(f.mutedAlerts().length,0)
})

test('一次性异常事件收到明确拒收也会退避，最多再试一次',async()=>{
  const f=fixture(0)
  f.override.jp={edge_to_origin_health_ok:false}
  f.refuse=true
  f.failure='rejected'
  assert.equal(await f.tick(),'unchanged')
  assert.equal(f.messages.length,1)
  assert.match(f.messages[0],/解析切换失败，当前线上记录未变/)
  assert.equal(f.mutedAlerts().length,0)
  f.override.jp={}
  f.refuse=false
  await f.tick(14)
  assert.equal(f.messages.length,1)
  await f.tick(1)
  await f.tick(30)
  assert.equal(f.messages.length,2)
  const retryRow=f.db.prepare("SELECT event,status,attempts FROM ops_edge_alerts WHERE event LIKE 'rollback/%'").get()
  assert.equal(retryRow?.status,'failed')
  assert.equal(retryRow?.attempts,2)
})
test('探针在本轮发起后才生成时间戳，按收包时刻校验',async()=>{
  const f=fixture(0)
  f.seed()
  const actual=f.fetch
  f.fetch=(url,options)=>{
    f.clock+=50
    return actual(url,options)
  }
  assert.equal(await f.tick(0,false),'hold')
  assert.equal(f.writes.length,0)
})

test('要求唯一源站和至少一个边缘，拒绝重名和重复登记',()=>{
  const parse=nodes=>pool(JSON.stringify(nodes))
  const [jp,kr,hk3,de,la]=list
  assert.deepEqual(parse([de,la]).map(n=>n.id),['de','la'])
  assert.deepEqual(parse([kr,hk3,de,la]),[kr,hk3,de,la])
  assert.equal(parse([{...de,id:'west'},la])[0].id,'west')
  for (const nodes of [[],[la],[jp,de],[{...jp,id:'../other'},la],[{...de,origin:true},la],
      [{...jp,id:'constructor'},la],[{...jp,temporary:true,expiresAt:'bad'},la]])
    assert.throws(()=>parse(nodes))
  for (const key of ['id','ip','domain','serverId'])
    assert.throws(()=>parse([jp,{...de,[key]:jp[key]},la]))
})

for (const ids of [['jp','hk3','de','la'],['jp','de','la']]) {
  const temporary=ids.includes('hk3')
  const reserve=temporary?'hk3':'de'
  function subset(index) {
    const f=fixture(index)
    f.env.POOL_JSON=JSON.stringify(list.filter(n=>ids.includes(n.id)))
    for (const n of list) if (!ids.includes(n.id))
      f.db.prepare('DELETE FROM servers WHERE id=?').run(n.serverId)
    f.clock=expiry('2027-01-08')+(temporary?-5:1)*60000
    return f
  }
  test(ids.join('/')+' 三轮择优、流量急切、到期退池及回源',async()=>{
    const f=subset()
    assert.equal(await f.tick(),'hold')
    assert.equal(await f.tick(),'hold')
    assert.equal(await f.tick(),'jp')
    f.override.jp={monthly_traffic_pct:70}
    assert.equal(await f.tick(),reserve)
    f.override.jp.monthly_traffic_pct=0
    assert.equal(await f.tick(),temporary?'de':'hold')
    assert.equal(f.removals().length,Number(temporary))
    assert.equal(await f.tick(3,false),'la')
    assert.ok(f.records.every(r=>r.content===list[4].ip))
    const down=subset(0)
    down.env.DB=null
    assert.equal(await down.tick(),'origin-only')
    assert.ok(down.records.every(r=>r.content===list[4].ip))
  })
  test(ids.join('/')+' 四项演练各四分钟，结束后恢复正常择优',async()=>{
    for (const scenario of ['fastest','fallback','traffic','receipt']) {
      const f=subset(0)
      if (temporary) f.clock=start
      f.db.prepare('INSERT INTO ops_edge_drill VALUES(1,?,?,?)').run(scenario,f.clock,f.clock+240000)
      const target=({fallback:'la',traffic:reserve})[scenario]
      assert.equal(await f.tick(),target??'hold')
      assert.equal(await f.tick(),'hold')
      assert.equal(await f.tick(),'hold')
      if (!target) assert.equal(f.messages.length,1)
      assert.equal(await f.tick(),'hold')
      assert.equal(await f.tick(),'hold')
      assert.equal(await f.tick(),scenario==='fallback'?'jp':'hold')
      if (scenario==='traffic') {
        for (let i=6;i<15;i++) assert.equal(await f.tick(),'hold')
        assert.equal(await f.tick(),'jp')
      }
    }
  })
}

test('wrangler.toml 启用 fetch_redirect_error 且保留每分钟定时触发',()=>{
  const toml=readFileSync(new URL('../wrangler.toml',import.meta.url),'utf8')
  const clean=toml.replace(/#.*$/gm,'')
  const head=clean.split(/^\s*\[/m)[0]
  assert.match(head,/^\s*compatibility_date\s*=\s*"2026-01-01"\s*$/m)
  assert.match(head,/^\s*compatibility_flags\s*=\s*\[\s*[^\]]*"fetch_redirect_error"[^\]]*\]\s*$/m)
  assert.match(head,/^\s*workers_dev\s*=\s*false\s*$/m)
  assert.match(head,/^\s*preview_urls\s*=\s*false\s*$/m)
  const triggers=clean.split(/^\s*\[triggers\]\s*$/m)[1]?.split(/^\s*\[/m)[0] ?? ''
  assert.match(triggers,/^\s*crons\s*=\s*\[\s*"\* \* \* \* \*"\s*\]\s*$/m)
  const src=readFileSync(new URL('../src/index.mjs',import.meta.url),'utf8')
  assert.match(src,/redirect\s*:\s*'error'/)
})

const minuteMs=60000
const pairLoss={loss_ct:16,loss_node_4:16}
const activePool=list.filter(n=>n.id!=='kr')
function active(index=0) {
  const f=fixture(index)
  f.env.POOL_JSON=JSON.stringify(activePool)
  return f
}

test('旧版2%留下的丢包记号不算新版第一轮，原有流量保护仍生效',async()=>{
  const f=active()
  const prev={current:'jp',minute:start/minuteMs,lossAt:start,cut:{kr:'2026-12'},lastNormal:start}
  f.db.prepare('UPDATE ops_edge_switcher_state SET snapshot=?').run(JSON.stringify(prev))
  assert.equal(await f.tick(1,{jp:pairLoss}),'hold')
  assert.equal(f.snapshot().lossAt,f.clock)
  assert.deepEqual(f.snapshot().cut,prev.cut)
  assert.equal(await f.tick(1,{jp:pairLoss}),'hk3')
})

test('硬故障拒写后不把更早的慢速样本当作上一轮',async()=>{
  const f=active()
  f.delay[0]=400
  assert.equal(await f.tick(),'hold')
  f.delay[0]=100
  f.override.jp={edge_to_origin_health_ok:false}
  f.refuse=true
  assert.equal(await f.tick(),'unchanged')
  assert.equal(f.snapshot().slowAt,undefined)
  f.override.jp={}
  f.refuse=false
  f.delay[0]=400
  assert.equal(await f.tick(),'hold')
  assert.equal(await f.tick(),'hk3')
})

async function interruptWrite(f) {
  const fetcher=f.fetch
  f.fetch=(url,opts)=>{
    if (url.endsWith('/batch')) f.db.exec(
      "CREATE TRIGGER IF NOT EXISTS interrupt BEFORE UPDATE OF snapshot ON ops_edge_switcher_state BEGIN SELECT RAISE(FAIL, 'offline'); END")
    return fetcher(url,opts)
  }
  await assert.rejects(f.tick(),/offline/)
  f.db.exec('DROP TRIGGER interrupt')
  f.fetch=fetcher
}

for (const mode of ['confirmed','refuse','partial']) {
  test('写后存档中断，恢复仅发送一次未尝试的流量与退池提醒 '+mode,async()=>{
    const f=active(2)
    f.override.hk3={edge_to_origin_health_ok:false}
    f.override.jp={monthly_traffic_pct:70}
    f[mode]=true
    await interruptWrite(f)
    const t=f.clock
    assert.equal(f.messages.length,0)
    assert.equal(f.snapshot().lastNormal,undefined)
    assert.equal(f.snapshot().cooldown.hk3.until,t+30*minuteMs)
    f.override={}
    f.refuse=false
    const done=mode==='confirmed'
    assert.equal(await f.tick(),done?'hold':'de')
    assert.equal(f.snapshot().lastNormal,done?t:f.clock)
    assert.equal(f.snapshot().cooldown.hk3.until,t+30*minuteMs)
    await f.tick()
    const events=f.db.prepare("SELECT event,status,attempts FROM ops_edge_alerts").all()
    for (const key of ['quota/jp/2026-12','removed/hk3/'+t/minuteMs]) {
      const saved=events.find(e=>e.event===key)
      assert.equal(saved?.status,'accepted',key)
      assert.equal(saved.attempts,1)
    }
    if (!done) {
      const uncertain=events.find(e=>e.event==='uncertain/switch/'+t)
      assert.equal(uncertain?.status,'accepted')
      assert.equal(uncertain.attempts,1)
    }
    assert.equal(f.titles.filter(s=>s.includes('临时退池')).length,1)
    assert.equal(f.titles.filter(s=>s.includes('70%')).length,1)
    assert.equal(f.messages.filter(s=>s.includes('hk3 → de')).length,0)
    assert.equal(f.mutedAlerts().length,0)
  })
}

test('单双城丢包及慢速差值精确边界',()=>{
  assert.equal(severeLoss(null),false)
  for (const [latestLoss,latestAffectedCities,expected] of [
    [2,1,false],[4.125,1,false],[4.99875,1,false],[5,1,true],[6.25,1,true],
    [3.875,2,false],[4,2,true],[4,8,true],[5,8,true]
  ]) assert.equal(severeLoss({latestLoss,latestAffectedCities}),expected)
  const best={id:'de',score:191}
  assert.equal(isSlow(null,best),false)
  for (const [id,score,latestScore,expected] of [
    ['de',240,240,false],['jp',220,221,false],['jp',221,220,false],
    ['jp',220.99,221,false],['jp',221,221,true]
  ]) assert.equal(isSlow({id,score,latestScore},best),expected)
})

test('最新一轮按三网等权、八城分别计数，窗口和上限不变',()=>{
  const n=list[0]
  const latest={...row(n,start,90),ping_cm:30,ping_node_4:30,...pairLoss}
  const m=measure([row(n,start-179999,110),latest],n,start)
  assert.deepEqual(m,{score:90,loss:2,latency:[100,100,70],latestScore:70,
    latestLoss:4,latestAffectedCities:2,sampleAt:start})
  assert.equal(measure(Array(256).fill(latest),n,start).latestScore,70)
  assert.equal(measure(Array(257).fill(latest),n,start),null)
})

test('候选逐一校验窗口均值和最新严重程度，严重单轮即使被历史稀释也不入选',()=>{
  const n=list[0]
  for (const [changes,count,denied] of [
    [{loss_node_4:16},1,false],[{loss_node_4:33},1,false],[{loss_node_4:39.99},1,false],
    [{loss_node_4:40},1,true],[{loss_node_4:50},1,true],[pairLoss,2,true],
    [{loss_ct:16,loss_cm:15.99},2,false],[row(n,start,100,4),8,true]
  ]) {
    const m=measure([{...row(n,start),...changes},row(n,start-1),row(n,start-2)],n,start)
    assert.ok(m.loss<3)
    assert.equal(m.latestAffectedCities,count)
    assert.equal(assess(n,m,status(n,start),start,{}).reason,denied?'丢包':null)
  }
  for (const loss of [2.999,3]) {
    const m=measure([row(n,start,100,loss)],n,start)
    assert.equal(assess(n,m,status(n,start),start,{}).reason,loss===3?'丢包':null)
  }
})

test('单城16%可连续入选，33%持续时不新选也不踢掉唯一在役边缘',async()=>{
  for (const value of [16,33]) {
    const g=active(4), f=active()
    f.env.POOL_JSON=JSON.stringify([list[0],list[4]])
    const seed={jp:{loss_node_4:value}}
    for (let i=1;i<=4;i++) {
      assert.equal(await f.tick(1,seed),'hold')
      assert.equal(await g.tick(1,seed),i===3 && value===16?'jp':'hold')
    }
    assert.equal(f.messages.length,0)
    assert.equal(f.snapshot().lossAt,undefined)
  }
})

for (const changes of [pairLoss,{loss_node_4:50}]) {
  test('在役香港同样等到第二个严重样本才退池 '+JSON.stringify(changes),async()=>{
    const f=active(2)
    f.cool()
    const seed={hk3:changes}
    assert.equal(await f.tick(1,seed),'hold')
    const first=f.clock
    assert.equal(await f.tick(1,false),'hold')
    assert.equal(f.snapshot().lossAt,first)
    assert.equal(f.removals().length,0)
    assert.equal(await f.tick(1,seed),'jp')
    assert.equal(f.snapshot().lossAt,undefined)
    assert.equal(f.snapshot().cooldown.hk3.until,f.clock+30*minuteMs)
    assert.equal(f.removals().length,1)
    assert.match(f.messages.join(),/连续两轮丢包/)
  })
}

test('在役仅一轮严重且其余边缘不可用，第二轮恢复或确认再决定回源',async()=>{
  for (const repeat of [false,true]) {
    const f=active()
    f.env.POOL_JSON=JSON.stringify([list[0],list[4]])
    assert.equal(await f.tick(1,{jp:pairLoss}),'hold')
    assert.equal(await f.tick(1,repeat?{jp:pairLoss}:{}),repeat?'la':'hold')
    assert.equal(f.messages.length,0)
    assert.equal(f.mutedAlerts().length,0)
    if (repeat) assert.ok(f.records.every(r=>r.content===list[4].ip))
    assert.equal(f.snapshot().lossAt,undefined)
  }
})

test('香港在役单次严重后恢复，窗口仍高也不能提前退池；数据失效立即退池',async()=>{
  const f=active(2)
  f.delay[2]=40
  assert.equal(await f.tick(1,{hk3:{loss_node_4:50}}),'hold')
  assert.equal(await f.tick(),'hold')
  assert.equal(f.snapshot().lossAt,undefined)
  assert.equal(f.removals().length,0)
  assert.equal(await f.tick(1,{hk3:{ping_ct:0}}),'jp')
  assert.equal(f.removals().length,1)
  assert.match(f.removals()[0].body,/冷却 30 分钟.*八城数据失效/)
})

test('两轮确认不能跨恢复、缺分钟或倒序样本，软故障仍可越过常规冷却',async()=>{
  for (const slow of [false,true]) {
    const f=active()
    f.cool()
    const key=slow?'slowAt':'lossAt'
    const bad=slow?{jp:Object.fromEntries(slots.map(k=>['ping_'+k,400]))}:{jp:pairLoss}
    assert.equal(await f.tick(1,bad),'hold')
    assert.equal(await f.tick(),'hold')
    assert.equal(f.snapshot()[key],undefined)
    assert.equal(await f.tick(1,bad),'hold')
    assert.equal(await f.tick(2,bad),'hold')
    const previous=f.clock
    f.db.prepare("UPDATE metrics_history SET timestamp=? WHERE server_id='test-jp'").run(previous-100)
    assert.equal(await f.tick(1,false),'hold')
    assert.equal(await f.tick(1,bad),'hk3')
    assert.equal(f.snapshot()[key],undefined)
    assert.ok(f.records.every(r=>r.content===list[2].ip))
    assert.equal(f.messages.length,0)
    assert.equal(f.mutedAlerts().length,0)
  }
})

test('窗口残留毛刺、最新恰好220与当前仍最快均不累计慢速，首轮不借常规三胜切换',async()=>{
  const f=active()
  f.delay[0]=190
  await f.tick()
  await f.tick()
  assert.equal(f.snapshot().wins,2)
  f.delay[0]=400
  assert.equal(await f.tick(),'hold')
  assert.equal(f.snapshot().slowAt,f.clock)
  assert.equal(f.snapshot().wins,0)
  f.delay[0]=220
  assert.equal(await f.tick(),'hold')
  assert.equal(f.snapshot().slowAt,undefined)
  f.delay=[280,400,350,360,370]
  assert.equal(await f.tick(3),'hold')
  assert.equal(await f.tick(),'hold')
  assert.equal(f.snapshot().slowAt,undefined)
})

test('在役及备用香港的两分钟探测，同一样本不重计，恢复清零',async()=>{
  for (const index of [0,2]) {
    const f=active(index)
    const since=()=>index===2?f.snapshot().slowAt:f.snapshot().tempSlow?.hk3
    f.delay[2]=400
    assert.equal(await f.tick(),'hold')
    const first=f.clock
    assert.equal(await f.tick(1,false),'hold')
    assert.equal(since(),first)
    f.delay[2]=100
    assert.equal(await f.tick(),'hold')
    assert.equal(since(),undefined)
    assert.equal(f.removals().length,0)
    f.delay[2]=400
    assert.equal(await f.tick(),'hold')
    assert.equal(await f.tick(1,false),'hold')
    assert.equal(f.removals().length,0)
    assert.equal(await f.tick(),index===2?'jp':'hold')
    assert.equal(f.removals().length,1)
    assert.match(f.removals()[0].body,/冷却 30 分钟.*连续两轮延迟过高/)
  }
})

test('冷却期间香港即使最快也禁选，外部强改立即切回，结束时可重新参加',async()=>{
  const f=active()
  f.delay[2]=20
  await f.tick(1,{hk3:pairLoss})
  const t=f.clock, id=Math.floor(t/minuteMs)
  const record={until:t+30*minuteMs,lastUntil:t+30*minuteMs,strikes:1,windowId:id}
  assert.deepEqual(f.snapshot().cooldown.hk3,record)
  const hk=list[2]
  const reasonAt=now=>assess(hk,measure([row(hk,now)],hk,now),status(hk,now),now,f.snapshot()).reason
  assert.equal(reasonAt(record.until-1),'临时退池冷却中')
  assert.equal(reasonAt(record.until),null)
  assert.equal(f.removals()[0].event,'removed/hk3/'+id)
  assert.match(f.titles[0],/hk3临时退池/)
  for (let i=1;i<30;i++) {
    if (i===8) for (const r of f.records) r.content=list[2].ip
    assert.equal(await f.tick(),i===8?'jp':'hold')
    assert.deepEqual(f.snapshot().cooldown.hk3,record)
    assert.equal(f.snapshot().wins,0)
  }
  assert.ok(f.records.every(r=>r.content===list[0].ip))
  assert.equal(f.messages.length,1)
  assert.equal(f.mutedAlerts().length,0)
  assert.equal(await f.tick(),'hold')
  assert.equal(f.snapshot().wins,1)
  assert.equal(await f.tick(),'hold')
  assert.equal(await f.tick(),'hk3')
  assert.equal(f.removals().length,1)
})

test('再次退池从上次结束算起，恰好两小时仍延长，超一毫秒重置',async()=>{
  for (const delta of [0,7200000,7200001]) {
    const f=active()
    f.override.hk3={cert_days_left:7}
    await f.tick()
    const first=f.snapshot().cooldown.hk3
    assert.match(f.removals()[0].body,/冷却 30 分钟.*证书不足/)
    f.clock=first.until+delta
    await f.tick(0)
    const rec=f.snapshot().cooldown.hk3
    const duration=delta<=7200000?60:30
    assert.deepEqual(rec,{until:f.clock+duration*minuteMs,lastUntil:f.clock+duration*minuteMs,
      strikes:duration===60?2:1,windowId:Math.floor(f.clock/minuteMs)})
    assert.equal(f.removals().length,2)
    assert.ok(f.removals()[1].body.includes('冷却 '+duration+' 分钟'))
    await f.tick(duration-1)
    assert.equal(f.removals().length,2)
    await f.tick()
    assert.equal(f.snapshot().cooldown.hk3.strikes,rec.strikes+1)
    assert.equal(f.snapshot().cooldown.hk3.until,f.clock+60*minuteMs)
    f.override.hk3={}
    await f.tick(181)
    assert.equal(f.snapshot().cooldown.hk3,undefined)
  }
})

test('到期覆盖冷却和回切演练，永久提醒只生成一次',async()=>{
  const f=active()
  const at=expiry('2027-01-08')
  f.clock=at-2*minuteMs
  await f.tick(1,{hk3:pairLoss})
  assert.ok(f.snapshot().cooldown.hk3.until>at)
  f.db.prepare('INSERT INTO ops_edge_drill VALUES(1,?,?,?)').run('fallback',at,at+minuteMs)
  assert.equal(await f.tick(),'la')
  assert.equal(f.removals()[1].event,'removed/hk3/expired')
  assert.match(f.removals()[1].body,/到期已永久退池（不再参与择优）/)
  assert.match(f.titles.join(),/hk3.*永久退池/)
  const n=assess(list[2],null,null,at,f.snapshot())
  assert.equal(n.reason,'临时节点到期')
  assert.deepEqual(decide([n,list[4]],'la',f.snapshot(),at+minuteMs).events,[])
  f.delay[2]=10
  for (let i=0;i<35;i++) await f.tick()
  assert.equal(f.removals().length,2)
  assert.equal(f.snapshot().current,'jp')
})

test('旧快照保留原月度断路，演练不虚构或延长冷却，美西三轮后恢复',async()=>{
  for (const cooling of [false,true]) {
    const f=active()
    const prev={current:'jp',minute:start/minuteMs,lastNormal:start,cut:{kr:'2026-12'},out:{hk3:123},wins:0}
    f.db.prepare('UPDATE ops_edge_switcher_state SET snapshot=?').run(JSON.stringify(prev))
    assert.equal(await f.tick(1,cooling?{hk3:pairLoss}:{}),'hold')
    const before=f.snapshot()
    assert.equal(before.current,'jp')
    assert.equal(before.lastNormal,start)
    assert.deepEqual(before.cut,prev.cut)
    f.db.prepare('INSERT INTO ops_edge_drill VALUES(1,?,?,?)').run('fallback',f.clock,f.clock+2*minuteMs)
    assert.equal(await f.tick(),'la')
    assert.equal(f.snapshot().lastNormal,start)
    assert.deepEqual(f.snapshot().cooldown,before.cooldown)
    assert.equal(f.removals().length,Number(cooling))
    assert.equal(await f.tick(),'hold')
    assert.equal(await f.tick(),'hold')
    assert.equal(await f.tick(),'jp')
    assert.equal(f.snapshot().lastNormal,f.clock)
    assert.equal(f.removals().length,Number(cooling))
    if (!cooling) {
      f.override.jp={edge_to_origin_health_ok:false}
      assert.equal(await f.tick(),'hk3')
    }
  }
})

test('紧急切往德国也冷却15分钟，硬故障和确认慢速仍立即生效',async()=>{
  for (const kind of ['normal','hard','slow']) {
    const f=active()
    f.delay=[50,90,100,90,150]
    f.override.jp={edge_to_origin_health_ok:false}
    assert.equal(await f.tick(),'de')
    assert.equal(f.snapshot().lastNormal,f.clock)
    f.override.jp={}
    if (kind==='normal') {
      for (let i=1;i<15;i++) assert.equal(await f.tick(),'hold')
    } else if (kind==='slow') {
      f.delay[3]=400
      assert.equal(await f.tick(),'hold')
    } else f.override.de={cert_days_left:0}
    assert.equal(await f.tick(),'jp')
    assert.equal(f.snapshot().lastNormal,f.clock)
  }
})

test('解析拒写、还原或读回不明不丢退池记录，只有读回确认才记入切换时间',async()=>{
  for (const mode of ['refuse','partial','unreadable','unconfirmed']) {
    const f=active(2)
    f.cool()
    f.override.hk3={edge_to_origin_health_ok:false}
    f[mode]=true
    if (mode==='unconfirmed') f.refuse=f.unreadable=true
    assert.equal(await f.tick(),({refuse:'unchanged',partial:'restored'})[mode]??'unknown')
    const t=f.clock
    assert.equal(f.snapshot().lastNormal,start)
    assert.equal(f.snapshot().cooldown.hk3.until,t+30*minuteMs)
    f.override.hk3={}
    f.refuse=f.unreadable=false
    assert.equal(await f.tick(),mode==='unreadable'?'hold':'jp')
    assert.equal(f.snapshot().lastNormal,mode==='unreadable'?t:f.clock)
    assert.equal(f.removals().length,1)
    assert.equal(f.snapshot().cooldown.hk3.until,t+30*minuteMs)
  }
})

test('退池提醒表故障只补未知记录，恢复后不补发',async()=>{
  const f=active()
  f.db.exec('DROP TABLE ops_edge_alerts')
  await f.tick(1,{hk3:pairLoss})
  assert.ok(f.snapshot().cooldown.hk3)
  f.db.exec(schema)
  await f.tick()
  assert.equal(f.db.prepare('SELECT status FROM ops_edge_alerts').get().status,'unknown')
  assert.equal(f.messages.length,0)
})

test('12月17日19:40–20:20 按晚高峰实证构造41轮，东京零误切，香港仅两次提醒',async()=>{
  // 已知 19:57:54 单城 1069ms、三网约 245.1ms 及丢包档位。其余数值、间隔和发生分钟均为构造。
  const f=active()
  f.clock=Date.parse('2026-12-17T19:40:54+08:00')
  f.delay=[80.32,90,30,156,186]
  const tokyoNoise=[2,3,8,12,24,35]
  for (let i=0;i<=40;i++) {
    const jp={loss_node_4:tokyoNoise.includes(i)?16:i===10?33:0}
    if (i===17) jp.ping_node_4=1069
    const hk3=i===30?{...pairLoss,loss_cm:16,loss_cu:16,loss_node_1:1,ping_cm:603,ping_node_4:1069}
      :i%5===0?pairLoss:{}
    // 第17分钟仅保留当次样本，避免前值摊薄尖峰。
    assert.equal(await f.tick(i===0?0:1,i===15 || i===16?false:{jp,hk3}),'hold')
    assert.equal(f.snapshot().current,'jp')
    if (i===17) {
      assert.equal(f.snapshot().slowAt,f.clock)
      assert.equal(measure([{...row(list[0],f.clock,80.32),...jp}],list[0],f.clock).score.toFixed(1),'245.1')
    }
    if (i===18) assert.equal(f.snapshot().slowAt,undefined)
    assert.equal(f.snapshot().cooldown.hk3.strikes,i<30?1:2)
  }
  assert.equal(f.writes.length,0)
  assert.equal(f.messages.length,2)
  assert.deepEqual(f.titles,['hk3临时退池（冷却 30 分钟）','hk3临时退池（冷却 60 分钟）'])
  assert.match(f.messages[0],/冷却 30 分钟.*丢包/)
  assert.match(f.messages[1],/冷却 60 分钟.*丢包/)
})

function snapshot(f,data) {
  f.db.prepare('UPDATE ops_edge_switcher_state SET snapshot=?').run(JSON.stringify(data))
}

for (const mode of ['edge','noTime','invalidTime','denied','split','la']) {
  test('旧版未决紧急切换仅在两条记录确认后补足边缘保护 '+mode,async()=>{
    const f=active(), old=start-40*minuteMs
    f.delay=[55,89,140,100,175]
    const target=mode==='la'?list[4]:list[3]
    const next={minute:start/minuteMs,current:target.id,lastNormal:old,wins:0,cut:{},out:{}}
    const at=mode==='noTime'?'bad':mode==='invalidTime'?old:start
    snapshot(f,{current:'jp',lastNormal:old,intent:{
      ip:target.ip,next,event:['switch/'+at,'jp → '+target.id+'，回源探测失败']}})
    if (mode!=='denied') f.records[0].content=target.ip
    if (mode!=='split') f.records[1].content=f.records[0].content
    f.refuse=mode==='split'
    assert.equal(await f.tick(),mode==='split'?'unchanged':'hold')
    if (mode==='denied' || mode==='split') {
      assert.equal(f.snapshot().lastNormal,old)
      assert.ok(!f.messages.some(s=>s.includes('jp → de')))
      return
    }
    const fallback=mode==='noTime' || mode==='invalidTime'
    assert.equal(f.snapshot().lastNormal,mode==='la'?old:fallback?f.clock:start)
    const end=mode==='la'?3:fallback?16:15
    for(let i=2;i<end;i++) assert.equal(await f.tick(),'hold')
    assert.equal(await f.tick(),'jp')
    assert.equal(f.snapshot().lastNormal,f.clock)
  })
}

test('直接决策也丢弃旧版单城丢包记号，东京和香港均重新确认',()=>{
  for (const current of [list[0],list[2]]) {
    const prev={current:current.id,minute:start/minuteMs,lossAt:start,cut:{kr:'2026-12'},lastNormal:start}
    const decideAt=(p,t)=>decide(activePool.map(n=>{
      const r=row(n,t)
      if (current===n) Object.assign(r,pairLoss)
      return assess(n,measure([r],n,t),status(n,t),t,p)
    }),current.id,p,t)
    const first=decideAt(prev,start+minuteMs)
    assert.equal(first.target,undefined)
    assert.deepEqual(first.next.cooldown,{})
    assert.equal(first.next.lossAt,start+minuteMs)
    assert.equal(decideAt(first.next,start+2*minuteMs).reason,'连续两轮丢包')
  }
})

for (const kind of ['loss','slow','temp']) {
  const key=kind==='loss'?'lossAt':'slowAt'
  const id=kind==='temp'?'hk3':'jp'
  const fault=kind==='loss'?pairLoss:Object.fromEntries(slots.map(k=>['ping_'+k,400]))
  test('时间倒退再出现同一份样本仍只算一轮 '+kind,async()=>{
    const f=active(), t=start+minuteMs
    for (const timestamp of [t,t-1000,t]) {
      f.db.prepare('DELETE FROM metrics_history WHERE server_id=?').run('test-'+id)
      assert.equal(await f.tick(1,{[id]:{...fault,timestamp}}),'hold')
      const s=f.snapshot()
      assert.equal(kind==='temp'?s.tempSlow.hk3:s[key],t)
      assert.equal(f.removals().length,0)
    }
    assert.equal(await f.tick(1,{[id]:fault}),kind==='temp'?'hold':'hk3')
    assert.equal(f.removals().length,kind==='temp'?1:0)
  })

  test('异常时间记号不是前一轮证据 '+kind,async()=>{
    for (const at of [null,false,0,-1,1.25,'123',Number.MAX_SAFE_INTEGER+1]) {
      const f=active()
      snapshot(f,{current:'jp',minute:start/minuteMs,cooldown:{},[key]:at,tempSlow:{hk3:at}})
      assert.equal(await f.tick(1,{[id]:fault}),'hold')
      assert.equal(f.removals().length,0)
    }
  })
  if (kind==='temp') continue
  for (const mode of ['refuse','partial','unknown']) {
    test('已确认后写失败，同样本下一分钟重试，恢复即清 '+kind+' '+mode,async()=>{
      for (const recovered of [false,true]) {
        const f=active(), seed={jp:fault}
        assert.equal(await f.tick(1,seed),'hold')
        f.refuse=mode!=='partial'
        f.partial=mode==='partial'
        f.unreadable=mode==='unknown'
        assert.equal(await f.tick(1,seed),({refuse:'unchanged',partial:'restored',unknown:'unknown'})[mode])
        assert.equal(f.snapshot().lastNormal,undefined)
        f.refuse=f.unreadable=f.partial=false
        assert.equal(await f.tick(1,recovered),recovered?'hold':'hk3')
        assert.equal(f.snapshot()[key],undefined)
        if (recovered) assert.equal(await f.tick(1,seed),'hold')
      }
    })
  }
}

test('拒写当轮已恢复，丢包及连续领先从零重算',async()=>{
  for (const wins of [true,false]) {
    const f=active(), seed=wins?{}:{jp:pairLoss}
    if (wins) {
      f.delay[0]=150
      await f.tick()
    }
    await f.tick(1,seed)
    f.delay[0]=60
    f.override.jp={edge_to_origin_health_ok:false}
    f.refuse=true
    assert.equal(await f.tick(),'unchanged')
    assert.equal(f.snapshot().lossAt,undefined)
    assert.equal(f.snapshot().leader,undefined)
    assert.equal(f.snapshot().wins,0)
    f.override={}
    f.refuse=false
    if (wins) f.delay[0]=250
    assert.equal(await f.tick(1,seed),'hold')
    if (wins) assert.equal(f.snapshot().wins,1)
  }
})

test('缺少或损坏的领先次数从一开始',async()=>{
  for (const wins of [undefined,'2',false,-1,2.1,Number.MAX_SAFE_INTEGER+1]) {
    const f=active(4)
    snapshot(f,{current:'la',leader:'jp',minute:start/minuteMs,wins})
    assert.equal(await f.tick(),'hold')
    assert.equal(f.snapshot().wins,1)
  }
})

test('最新单轮求和溢出不可用，缺省快照不抛错，删除已离池节点的冷却',()=>{
  const n=list[0], r=row(n,start)
  r.ping_ct=r.ping_bd=r.ping_node_1=Number.MAX_VALUE*0.45
  assert.equal(measure([r,row(n,start-1)],n,start),null)
  const nodes=[n,list[4]].map(v=>assess(v,measure([row(v,start)],v,start),status(v,start),start))
  assert.equal(nodes[0].reason,null)
  const prev={cooldown:{hk3:{until:start+minuteMs}}}
  assert.deepEqual(decide(nodes,'jp',prev,start).next.cooldown,{})
})

test('有效截止时间独立禁选，损坏或未来的结束记录不误升至60分钟',async()=>{
  for (const rec of [
    {until:String(start+2*minuteMs),lastUntil:start+2*minuteMs},
    {until:start,lastUntil:start+2*minuteMs,strikes:1},
    {until:start,lastUntil:String(start),strikes:'2'},
    {until:start+2*minuteMs,strikes:null}
  ]) {
    const f=active()
    snapshot(f,{cooldown:{hk3:rec}})
    await f.tick(1,{hk3:pairLoss})
    if (rec.strikes===null) {
      assert.deepEqual(f.snapshot().cooldown.hk3,rec)
      assert.equal(f.messages.length,0)
    } else {
      assert.equal(f.snapshot().cooldown.hk3.strikes,1)
      assert.match(f.messages[0],/冷却 30 分钟/)
    }
  }
})

test('香港是唯一边缘时，单城33%持续不提前退池，多城确认后写明回源原因',async()=>{
  const f=active(2)
  f.env.POOL_JSON=JSON.stringify([list[2],list[4]])
  for (let i=0;i<3;i++) assert.equal(await f.tick(1,{hk3:{loss_node_4:33}}),'hold')
  assert.equal(await f.tick(1,{hk3:pairLoss}),'hold')
  assert.deepEqual(f.snapshot().cooldown,{})
  assert.equal(await f.tick(1,{hk3:pairLoss}),'la')
  assert.ok(f.records.every(r=>r.content===list[4].ip))
  assert.equal(f.messages.length,1)
  assert.match(f.messages[0],/hk3 临时退池（冷却 30 分钟），连续两轮丢包/)
  assert.equal(f.mutedAlerts().length,0)
  const hkRow={...row(list[2],f.clock),...pairLoss}
  const direct=decide(
    [assess(list[2],measure([hkRow],list[2],f.clock),status(list[2],f.clock),f.clock,{}),
     assess(list[4],measure([row(list[4],f.clock)],list[4],f.clock),status(list[4],f.clock),f.clock,{})],
    'hk3',{current:'hk3',minute:f.clock/minuteMs-1,cooldown:{},lossAt:f.clock-minuteMs},f.clock
  )
  assert.match(direct.message,/hk3 → la，连续两轮丢包/)
})

test('退池明确拒收满15分钟仅重试一次，结果未知不盲发',async()=>{
  for (const failure of ['rejected','network']) {
    const f=active()
    f.failure=failure
    await f.tick(1,{hk3:pairLoss})
    f.failure=null
    await f.tick(14)
    assert.equal(f.messages.length,1)
    await f.tick()
    await f.tick(16)
    assert.equal(f.messages.length,failure==='rejected'?2:1)
    assert.ok(f.titles.every(t=>t==='hk3临时退池（冷却 30 分钟）'))
  }
})

test('连续两轮写后中断，未成功的切换不报成功，已观察事件不丢也不重',async()=>{
  const f=active(2)
  f.refuse=true
  f.override.hk3={edge_to_origin_health_ok:false}
  f.override.jp={monthly_traffic_pct:70}
  await interruptWrite(f)
  const first=f.clock
  f.override={}
  f.refuse=false
  await interruptWrite(f)
  assert.equal(f.snapshot().lastNormal,undefined)
  assert.equal(f.snapshot().cooldown.hk3.until,first+30*minuteMs)
  assert.equal(f.messages.length,0)
  assert.equal(await f.tick(),'hold')
  assert.equal(f.snapshot().lastNormal,first+minuteMs)
  await f.tick()
  for (const part of ['临时退池（冷却','本月流量','上次解析未确认'])
    assert.equal(f.messages.filter(s=>s.includes(part)).length,1,part)
  assert.equal(f.messages.filter(s=>s.includes('hk3 → de')).length,0)
  assert.equal(f.mutedAlerts().length,0)
})

test('流量提醒回执丢失时不盲重发，尚未尝试的退池提醒下轮仍可送出',async()=>{
  const f=active(2)
  f.override.jp={monthly_traffic_pct:70}
  f.override.hk3={edge_to_origin_health_ok:false}
  f.db.exec("CREATE TRIGGER lost BEFORE UPDATE ON ops_edge_alerts BEGIN SELECT RAISE(FAIL,'lost'); END")
  assert.equal(await f.tick(),'de')
  assert.equal(f.messages.length,1)
  assert.match(f.messages[0],/本月流量/)
  f.db.exec('DROP TRIGGER lost')
  f.override={}
  await f.tick()
  await f.tick()
  assert.equal(f.messages.filter(s=>s.includes('本月流量')).length,1)
  assert.equal(f.messages.filter(s=>s.includes('临时退池')).length,1)
  assert.equal(f.db.prepare("SELECT status FROM ops_edge_alerts WHERE event LIKE 'quota/%'").get().status,'unknown')
})

test('退池和流量都已发送或结果未知，未决解析恢复不得再发',async()=>{
  for (const failure of ['ok','network']) {
    const f=active(2)
    f.override.jp={monthly_traffic_pct:70}
    f.override.hk3={edge_to_origin_health_ok:false}
    f.unreadable=true
    f.failure=failure
    assert.equal(await f.tick(),'unknown')
    f.failure='ok'
    f.unreadable=false
    f.override={}
    await f.tick()
    await f.tick()
    for (const part of ['临时退池','本月流量','解析读回失败'])
      assert.equal(f.messages.filter(s=>s.includes(part)).length,1,part)
    assert.equal(f.messages.filter(s=>s.includes('hk3 → de')).length,0)
    assert.equal(f.mutedAlerts().length,0)
    const entries=f.db.prepare("SELECT status FROM ops_edge_alerts WHERE event LIKE 'removed/%' OR event LIKE 'quota/%'").all()
    assert.equal(entries.length,2)
    assert.ok(entries.every(e=>e.status===(failure==='ok'?'accepted':'unknown')))
  }
})

test('演练拒写不锁月度，备用慢速在读回失败后仍可独立连续确认',async()=>{
  const f=active()
  f.db.prepare('INSERT INTO ops_edge_drill VALUES(1,?,?,?)').run('traffic',start,start+2*minuteMs)
  f.refuse=true
  assert.equal(await f.tick(),'unchanged')
  assert.deepEqual(f.snapshot().cut,{})
  f.writes.length=0 // 只模拟下一次写后的读回失败
  f.delay[2]=600
  f.override.jp={edge_to_origin_health_ok:false}
  f.unreadable=true
  assert.equal(await f.tick(),'unknown')
  assert.equal(f.snapshot().tempSlow.hk3,f.clock)
  f.override={}
  f.unreadable=f.refuse=false
  await f.tick()
  assert.equal(f.snapshot().cooldown.hk3.until,f.clock+30*minuteMs)
  assert.deepEqual(f.snapshot().cut,{})
})

test('冷却观察窗内演练不延长，超出两小时清理',async()=>{
  for (const delta of [0,7200000,7200001]) {
    const f=active()
    await f.tick(1,{hk3:pairLoss})
    const rec=f.snapshot().cooldown.hk3
    f.clock=rec.lastUntil+delta
    f.db.prepare('INSERT INTO ops_edge_drill VALUES(1,?,?,?)').run('fallback',f.clock,f.clock+minuteMs)
    assert.equal(await f.tick(0),'la')
    assert.deepEqual(f.snapshot().cooldown.hk3,delta>7200000?undefined:rec)
    assert.equal(f.removals().length,1)
  }
})

test('未能登记发送前中断，恢复后补一次退池提醒，已有占位则不盲发',async()=>{
  for (const reserved of [false,true]) {
    const f=active()
    f.db.exec("CREATE TRIGGER stop BEFORE INSERT ON ops_edge_alerts BEGIN SELECT RAISE(FAIL,'stop'); END")
    assert.equal(await f.tick(1,{hk3:pairLoss}),'hold')
    assert.equal(f.messages.length,0)
    f.db.exec('DROP TRIGGER stop')
    const key='removed/hk3/'+f.clock/minuteMs
    if (reserved) f.db.prepare("INSERT INTO ops_edge_alerts(event,status,created_ms) VALUES(?,'pending',?)").run(key,f.clock)
    await f.tick()
    await f.tick()
    assert.equal(f.messages.length,reserved?0:1)
    assert.equal(f.db.prepare('SELECT status FROM ops_edge_alerts WHERE event=?').get(key).status,reserved?'unknown':'accepted')
  }
})

test('D1 历史主键编码与线上实证一致，非法参数严格返回 null',()=>{
  assert.equal(HISTORY_PARTITION_MULTIPLIER,10_000_000_000_000)
  assert.equal(HISTORY_MAX_PARTITION_ID,900)
  assert.equal(HISTORY_MAX_TIME_KEY,991231235959)
  assert.equal(HISTORY_ID_SLACK_MS,15_000)
  const sampleTs=Date.parse('2026-12-12T00:29:41.875Z')
  assert.equal(historyTimeKey(sampleTs),261212002941)
  assert.equal(4*HISTORY_PARTITION_MULTIPLIER+historyTimeKey(sampleTs),40261212002941)
  assert.equal(historyTimeKey(Date.parse('2000-01-01T00:00:00.000Z')),101000000)
  assert.equal(historyTimeKey(Date.parse('2099-12-31T23:59:59.999Z')),HISTORY_MAX_TIME_KEY)
  const maxRange=historyIdRange(900,Date.parse('2099-12-31T23:59:59.000Z'))
  assert.equal(maxRange.endId,9000991231235959)
  assert.ok(Number.isSafeInteger(maxRange.endId))
  assert.equal(historyIdRange(1,Date.parse('2000-01-01T00:00:15.000Z')).startId,10000101000000)
  assert.equal(historyIdRange(1,Date.parse('2000-01-01T00:00:14.999Z')),null)
  const midRange=historyIdRange(4,sampleTs)
  assert.equal(midRange.startId,40261212002926)
  assert.equal(midRange.endId,40991231235959)
  assert.ok(midRange.endId<5*HISTORY_PARTITION_MULTIPLIER)
  for (const badTs of [
    Date.parse('1999-12-31T23:59:59.999Z'),Date.parse('2100-01-01T00:00:00.000Z'),
    0,-1,1,NaN,Infinity,-Infinity,1e20,null,undefined,'2026-12-12T00:29:41Z',{}
  ]) assert.equal(historyTimeKey(badTs),null)
  for (const badPart of [null,undefined,0,-1,901,1.5,'4',NaN,Infinity,-Infinity,true,{}])
    assert.equal(historyIdRange(badPart,sampleTs),null)
  for (const badSince of [
    NaN,Infinity,-Infinity,0,-1,'1700000000000',null,undefined,
    Date.parse('1999-12-31T23:59:59.999Z'),Date.parse('2100-01-01T00:00:00.000Z'),
    Date.parse('2100-01-01T00:00:15.000Z')
  ]) assert.equal(historyIdRange(4,badSince),null)
})

test('万行无索引 metrics_history 走主键区间查询，零全表扫描且决策无串分区',async()=>{
  const f=active(3)
  assert.deepEqual(f.db.prepare("PRAGMA index_list('metrics_history')").all(),[])
  f.db.exec('DELETE FROM servers')
  const partitions=new Map(activePool.map((n,i)=>[n.id,i+1]))
  for (const n of activePool)
    f.db.prepare('INSERT INTO servers(id,history_partition_id) VALUES(?,?)').run(n.serverId,partitions.get(n.id))
  const cols=Object.keys(row(list[0],start))
  const insert=f.db.prepare(`INSERT INTO metrics_history(id,${cols.join(',')}) VALUES(?,${cols.map(()=>'?').join(',')})`)
  const now=Date.parse('2026-12-17T18:00:00Z')
  f.clock=now
  const pings={jp:50,hk3:95,de:100,la:150}
  const histBase=now-36000000
  f.db.exec('BEGIN')
  for (const n of activePool) {
    const pid=partitions.get(n.id)
    for (let i=0;i<3000;i++) {
      const ts=histBase+i*10000
      const r=row(n,ts,pings[n.id]+200,0)
      insert.run(historyId(pid,ts),...cols.map(c=>r[c]))
    }
    for (const offset of [120000,60000,0]) {
      const r=row(n,now-offset,pings[n.id],0)
      insert.run(historyId(pid,r.timestamp),...cols.map(c=>r[c]))
    }
  }
  // 在 jp 分区主键区间内塞入一条 server_id 归属 de 的异常串分区行，验证 m.server_id=? 双重过滤
  const bleed=row(list[3],now-30000,999,50)
  insert.run(historyId(partitions.get('jp'),bleed.timestamp),...cols.map(c=>bleed[c]))
  f.db.exec('COMMIT')
  assert.equal(f.db.prepare('SELECT count(*) n FROM metrics_history').get().n,12013)
  f.queries.length=0
  assert.equal(await run(f.env,f.fetch,()=>f.clock),'hold')
  assert.equal(f.snapshot().wins,1)
  assert.equal(f.snapshot().leader,'jp')
  const serverSql=f.queries.find(q=>/SELECT\s+history_partition_id\s+FROM\s+servers/i.test(q.sql))?.sql
  const metricsSql=f.queries.find(q=>/FROM\s+metrics_history\s+m/i.test(q.sql))?.sql
  assert.ok(serverSql,'应执行 servers 主键分区查询')
  assert.ok(metricsSql,'应执行 metrics_history 主键区间查询')
  for (const phase of ['before-analyze','after-analyze']) {
    if (phase==='after-analyze') f.db.exec('ANALYZE')
    const serverPlan=f.db.prepare('EXPLAIN QUERY PLAN '+serverSql).all().map(r=>r.detail).join('\n')
    assert.match(serverPlan,/SEARCH servers USING/,phase+': '+serverPlan)
    assert.doesNotMatch(serverPlan,/SCAN servers/,phase+': '+serverPlan)
    const metricsPlan=f.db.prepare('EXPLAIN QUERY PLAN '+metricsSql).all().map(r=>r.detail).join('\n')
    assert.match(metricsPlan,/SEARCH s USING/,phase+': '+metricsPlan)
    assert.match(metricsPlan,/SEARCH m USING INTEGER PRIMARY KEY/,phase+': '+metricsPlan)
    assert.doesNotMatch(metricsPlan,/SCAN m\b|SCAN metrics_history|USE TEMP B-TREE FOR ORDER BY/,phase+': '+metricsPlan)
  }
  for (const n of activePool) {
    const rows=await metrics(f.env.DB,n,now)
    assert.equal(rows.length,3,n.id)
    assert.ok(rows.every(r=>r.ip_v4===n.ip && r.ping_ct===pings[n.id]),n.id)
  }
  for (const step of [1,2]) {
    f.clock+=minuteMs
    for (const n of activePool) {
      const r=row(n,f.clock,pings[n.id],0)
      f.insertMetric(partitions.get(n.id),r)
    }
    assert.equal(await run(f.env,f.fetch,()=>f.clock),step===2?'jp':'hold')
  }
})

test('跨午夜、跨月、跨年窗口查询零漏行，15秒余量内过期样本不误算',async()=>{
  const boundaries=[
    ['midnight',Date.parse('2026-12-18T00:01:00.000Z')],
    ['month-end',Date.parse('2026-12-01T00:01:00.000Z')],
    ['year-end',Date.parse('2027-01-01T00:01:00.000Z')]
  ]
  for (const [label,now] of boundaries) {
    const f=fixture(0)
    const jp=list[0]
    const samples=[now-196000,now-190000,now-180000,now-179999,now-61000,now-60000,now]
    for (const ts of samples) {
      const r=row(jp,ts,55,0)
      const id=ts===now-179999?historyId(1,ts)+1:historyId(1,ts)
      f.insertMetric(1,r,id)
    }
    const got=await metrics(f.env.DB,jp,now)
    assert.deepEqual(got.map(r=>r.timestamp),[now,now-60000,now-61000,now-179999],label)
  }
  const f=active(0)
  const yearNow=Date.parse('2027-01-01T00:01:00.000Z')
  f.clock=yearNow
  for (const [i,n] of list.entries()) {
    for (const ts of [Date.parse('2026-12-31T23:59:59.000Z'),Date.parse('2027-01-01T00:00:00.000Z')])
      f.insertMetric(i+1,row(n,ts,f.delay[i],0))
  }
  assert.equal(await run(f.env,f.fetch,()=>f.clock),'hold')
  assert.equal(f.writes.length,0)
})

test('未来时钟超前脏样本仍被主键上界查出并严格拒收',async()=>{
  for (const skew of [60_000,3_600_000]) {
    const f=fixture(0)
    f.seed()
    const futureTs=f.clock+skew
    f.insertMetric(1,row(list[0],futureTs,40,0))
    const rows=await metrics(f.env.DB,list[0],f.clock)
    assert.equal(rows[0].timestamp,futureTs)
    assert.equal(measure(rows,list[0],f.clock),null)
    assert.equal(assess(list[0],null,status(list[0],f.clock),f.clock,{}).reason,'八城数据失效')
    assert.equal(await f.tick(0,false),'kr')
    assert.ok(f.records.every(r=>r.content===list[1].ip))
    assert.equal(f.messages.length,0)
    assert.equal(f.mutedAlerts().length,0)
  }
})

test('非法或缺失 history_partition_id 严格 fail-closed，绝不查 metrics_history 且不影响健康节点',async()=>{
  const cases=[
    ['null',db=>db.prepare("UPDATE servers SET history_partition_id=NULL WHERE id='test-jp'").run()],
    ['zero',db=>db.prepare("UPDATE servers SET history_partition_id=0 WHERE id='test-jp'").run()],
    ['negative',db=>db.prepare("UPDATE servers SET history_partition_id=-1 WHERE id='test-jp'").run()],
    ['over900',db=>db.prepare("UPDATE servers SET history_partition_id=901 WHERE id='test-jp'").run()],
    ['float',db=>db.prepare("UPDATE servers SET history_partition_id=1.5 WHERE id='test-jp'").run()],
    ['text',db=>db.prepare("UPDATE servers SET history_partition_id='bad' WHERE id='test-jp'").run()],
    ['missing',db=>db.prepare("DELETE FROM servers WHERE id='test-jp'").run()]
  ]
  for (const [label,mutate] of cases) {
    const f=fixture(0)
    f.seed()
    mutate(f.db)
    f.queries.length=0
    assert.deepEqual(await metrics(f.env.DB,list[0],f.clock),[],label)
    assert.equal(f.queries.filter(q=>/metrics_history/i.test(q.sql)).length,0,label+' 不得查询 metrics_history')
    assert.equal(f.queries.filter(q=>/FROM\s+servers/i.test(q.sql)).length,1,label)
    f.queries.length=0
    assert.equal(await f.tick(0,false),'kr',label)
    const jpHistoryQueries=f.queries.filter(q=>/metrics_history/i.test(q.sql) && q.params.includes('test-jp'))
    assert.equal(jpHistoryQueries.length,0,label+' run() 不得为非法分区查 metrics_history')
    assert.equal(f.queries.filter(q=>/metrics_history/i.test(q.sql)).length,4,label+' 其余4台健康节点正常查询')
    assert.ok(f.records.every(r=>r.content===list[1].ip),label)
    assert.equal(f.messages.length,0,label)
    assert.equal(f.mutedAlerts().length,0,label)
  }
  // 兼容 Cloudflare D1 .first() 查无记录返回 null（区别于 node:sqlite 的 undefined），且验证上限分区号 900 读写精确
  let secondQueryCalled=false
  const d1NullDb={prepare(sql){
    if (/metrics_history/i.test(sql)) secondQueryCalled=true
    return {bind(){return {async first(){return null},async all(){secondQueryCalled=true;return {results:[]}}}}}
  }}
  assert.deepEqual(await metrics(d1NullDb,list[0],start),[])
  assert.equal(secondQueryCalled,false)
  const p900=fixture(0)
  p900.db.prepare("UPDATE servers SET history_partition_id=900 WHERE id='test-jp'").run()
  p900.insertMetric(900,row(list[0],start,55,0))
  const p900Rows=await metrics(p900.env.DB,list[0],start)
  assert.equal(p900Rows.length,1)
  assert.equal(p900Rows[0].timestamp,start)
})

test('主键区间查询 LIMIT 257 与 256 样本上限溢出保护兼容',async()=>{
  for (const count of [256,257,270]) {
    const f=fixture(0)
    f.seed()
    f.db.prepare("DELETE FROM metrics_history WHERE server_id='test-jp'").run()
    const range=historyIdRange(1,f.clock-180000)
    f.db.exec('BEGIN')
    for (let i=0;i<50;i++) {
      const oldTs=f.clock-600000-i*1000
      f.insertMetric(1,row(list[0],oldTs,60,0))
    }
    for (let i=0;i<count;i++) {
      const ts=f.clock-(count-1-i)*500
      f.insertMetric(1,row(list[0],ts,60,0),range.startId+1000+i)
    }
    f.db.exec('COMMIT')
    const rows=await metrics(f.env.DB,list[0],f.clock)
    assert.equal(rows.length,Math.min(count,257),'count='+count)
    assert.equal(Boolean(measure(rows,list[0],f.clock)),count<=256,'count='+count)
    assert.equal(await f.tick(0,false),count<=256?'hold':'kr','count='+count)
    if (count>256) {
      assert.ok(f.records.every(r=>r.content===list[1].ip),'count='+count)
      assert.equal(f.messages.length,0,'count='+count)
      assert.equal(f.mutedAlerts().length,0,'count='+count)
    }
  }
})

test('告警表二级索引重复建表幂等，且两条轮询查询 EXPLAIN QUERY PLAN 均命中索引',async()=>{
  const fresh=new DatabaseSync(':memory:')
  fresh.exec(schema)
  fresh.exec(schema)
  const indexes=fresh.prepare("PRAGMA index_list('ops_edge_alerts')").all().map(r=>r.name)
  assert.ok(indexes.includes('idx_ops_edge_alerts_status_created'))
  const f=fixture(0)
  f.db.exec('BEGIN')
  const ins=f.db.prepare('INSERT INTO ops_edge_alerts(event,created_ms,body,attempts,status) VALUES(?,?,?,?,?)')
  for (let i=0;i<200;i++) {
    const st=['accepted','accepted','unknown','pending','failed'][i%5]
    const prefix=['switch/','reconcile/','quota/jp/','rollback/','uncertain/switch/'][i%5]
    ins.run(prefix+i,start-3600000+i*1000,'body',1,st)
  }
  f.db.exec('COMMIT')
  f.queries.length=0
  await f.tick()
  const pendingSql=f.queries.find(q=>/UPDATE\s+ops_edge_alerts\s+SET\s+status='unknown'\s+WHERE\s+status='pending'\s+AND\s+created_ms<=\?/i.test(q.sql))?.sql
  const failedSql=f.queries.find(q=>/SELECT\s+event,body\s+FROM\s+ops_edge_alerts\s+WHERE\s+status='failed'/i.test(q.sql))?.sql
  assert.ok(pendingSql,'应捕获 pending 扫描 SQL')
  assert.ok(failedSql,'应捕获 failed 轮询 SQL')
  assert.match(failedSql,/event\s+NOT\s+LIKE\s+'switch\/%'/i)
  assert.match(failedSql,/event\s+NOT\s+LIKE\s+'reconcile\/%'/i)
  for (const phase of ['before-analyze','after-analyze']) {
    if (phase==='after-analyze') f.db.exec('ANALYZE')
    for (const [label,sql] of [['pending',pendingSql],['failed',failedSql]]) {
      const plan=f.db.prepare('EXPLAIN QUERY PLAN '+sql).all().map(r=>r.detail).join('\n')
      assert.match(plan,/idx_ops_edge_alerts_status_created/,phase+' '+label+': '+plan)
      assert.doesNotMatch(plan,/SCAN ops_edge_alerts/,phase+' '+label+': '+plan)
    }
  }
})

test('isMutedAlert() 静音事件键正负边界',()=>{
  for (const muted of ['switch/1','switch/1797508860000','switch/','reconcile/1','reconcile/29958480','reconcile/'])
    assert.equal(isMutedAlert(muted),true,String(muted))
  for (const kept of [
    'quota/jp/2026-12','uncertain/switch/1','rollback/switch/1','rollback/1',
    'removed/hk3/1','removed/hk3/expired','drill/1/quota/jp/2026-12','receipt/1','fastest/1',
    'switch','reconcile','SWITCH/1','RECONCILE/1',' switch/1','',null,undefined,123,{},['switch/1']
  ]) assert.equal(isMutedAlert(kept),false,String(kept))
})

test('全场景线路切换与恢复对账均静默，零方糖推送且零 switch/reconcile 入表',async()=>{
  const threeNodePool=list.filter(n=>['jp','de','la'].includes(n.id))
  function threeNode(index=4) {
    const f=fixture(index)
    f.env.POOL_JSON=JSON.stringify(threeNodePool)
    return f
  }
  // 1) 正常三轮择优切换（la -> jp 再经 15 分钟冷却 jp -> de）
  {
    const f=threeNode(4)
    f.delay=[70,95,100,105,110]
    assert.equal(await f.tick(),'hold')
    assert.equal(await f.tick(),'hold')
    assert.equal(await f.tick(),'jp')
    assert.ok(f.records.every(r=>r.content===list[0].ip))
    f.delay[3]=35
    for (let i=0;i<14;i++) assert.equal(await f.tick(),'hold')
    assert.equal(await f.tick(),'de')
    assert.ok(f.records.every(r=>r.content===list[3].ip))
    assert.equal(f.messages.length,0)
    assert.equal(f.titles.length,0)
    assert.equal(f.db.prepare('SELECT count(*) n FROM ops_edge_alerts').get().n,0)
  }
  // 2) 各类紧急切换：连续两轮丢包、连续两轮高延迟、回源失败、证书不足、流量70%切换本身、fallback 演练
  for (const kind of ['loss','slow','health','cert','quota','fallback']) {
    const f=threeNode(0)
    f.cool()
    if (kind==='loss') {
      assert.equal(await f.tick(1,{jp:pairLoss}),'hold')
      assert.equal(await f.tick(1,{jp:pairLoss}),'de')
    } else if (kind==='slow') {
      f.delay=[250,95,100,110,150]
      assert.equal(await f.tick(),'hold')
      assert.equal(await f.tick(),'de')
    } else if (kind==='health') {
      f.override.jp={edge_to_origin_health_ok:false}
      assert.equal(await f.tick(),'de')
    } else if (kind==='cert') {
      f.override.jp={cert_days_left:7}
      assert.equal(await f.tick(),'de')
    } else if (kind==='quota') {
      f.override.jp={monthly_traffic_pct:70}
      assert.equal(await f.tick(),'de')
    } else if (kind==='fallback') {
      f.db.prepare('INSERT INTO ops_edge_drill VALUES(1,?,?,?)').run('fallback',f.clock,f.clock+240000)
      assert.equal(await f.tick(),'la')
    }
    const wantIp=kind==='fallback'?list[4].ip:list[3].ip
    assert.ok(f.records.every(r=>r.content===wantIp),kind)
    assert.equal(f.mutedAlerts().length,0,kind)
    if (kind==='quota') {
      assert.equal(f.messages.length,1)
      assert.match(f.titles[0],/jp月流量达到70%/)
      assert.equal(f.db.prepare("SELECT count(*) n FROM ops_edge_alerts WHERE event LIKE 'quota/%' AND status='accepted'").get().n,1)
    } else {
      assert.equal(f.messages.length,0,kind)
      assert.equal(f.db.prepare('SELECT count(*) n FROM ops_edge_alerts').get().n,0,kind)
    }
  }
  // 3) prev.intent 下一轮确认恢复：零静音推送且精确恢复 prev 与 lastNormal
  {
    const f=threeNode(3)
    const old=start-40*minuteMs
    const next={minute:start/minuteMs,current:'de',lastNormal:old,wins:0,cut:{},out:{}}
    snapshot(f,{current:'jp',lastNormal:old,intent:{
      ip:list[3].ip,next,event:['switch/'+start,'jp → de，回源探测失败']
    }})
    assert.equal(await f.tick(),'hold')
    assert.equal(f.snapshot().current,'de')
    assert.equal(f.snapshot().lastNormal,start)
    assert.equal(f.messages.length,0)
    assert.equal(f.mutedAlerts().length,0)
    assert.equal(f.db.prepare('SELECT count(*) n FROM ops_edge_alerts').get().n,0)
  }
  // 4) D1 断库 origin-only 回源后恢复对账：零 reconcile 推送且状态收敛为 la
  {
    const f=threeNode(0)
    await f.tick()
    const db=f.env.DB
    f.env.DB=null
    assert.equal(await f.tick(),'origin-only')
    f.env.DB=db
    assert.equal(await f.tick(),'hold')
    assert.equal(f.snapshot().current,'la')
    assert.equal(f.messages.length,0)
    assert.equal(f.mutedAlerts().length,0)
    assert.equal(f.db.prepare('SELECT count(*) n FROM ops_edge_alerts').get().n,0)
  }
})

test('核心异常与演练预警保留，流量70%叠加拒写/还原/冲突双告警零丢失',async()=>{
  // 1) 流量 70% 同时遇 DNS /batch 拒写、部分失败还原、外部冲突：quota/ 与 rollback/ 均不丢失
  for (const [mode,wantResult,wantRollback] of [
    ['refuse','unchanged',/当前线上记录未变/],
    ['partial','restored',/已还原两条记录/],
    ['conflict','conflict',/记录不一致，请立即核对/]
  ]) {
    const f=fixture(0)
    f.override.jp={monthly_traffic_pct:70}
    if (mode==='refuse') f.refuse=true
    else if (mode==='partial') f.partial=true
    else {
      const baseFetch=f.fetch
      f.fetch=async (url,opts)=>{
        if (url.endsWith('/batch')) {
          f.records[0]={...f.records[0],content:list[3].ip}
          return Response.json({success:false},{status:500})
        }
        return baseFetch(url,opts)
      }
    }
    assert.equal(await f.tick(),wantResult,mode)
    assert.equal(f.messages.length,2,mode)
    assert.ok(f.messages.some(m=>m.includes('本月流量达到70%')),mode)
    assert.ok(f.messages.some(m=>wantRollback.test(m)),mode)
    assert.equal(f.db.prepare("SELECT count(*) n FROM ops_edge_alerts WHERE event LIKE 'quota/%' AND status='accepted'").get().n,1,mode)
    assert.equal(f.db.prepare("SELECT count(*) n FROM ops_edge_alerts WHERE event LIKE 'rollback/%' AND status='accepted'").get().n,1,mode)
    assert.equal(f.mutedAlerts().length,0,mode)
  }
  // 2) uncertain/ 读回失败去重 + 未确认意图独立推送
  {
    const f=fixture(0)
    f.override.jp={edge_to_origin_health_ok:false}
    f.refuse=true
    f.unreadable=true
    assert.equal(await f.tick(),'unknown')
    assert.equal(f.messages.length,1)
    assert.match(f.messages[0],/解析读回失败/)
    f.override.jp={}
    f.refuse=false
    f.unreadable=false
    // 同一个 uncertain/switch/<t> 已 accepted，下一轮不重复推送
    assert.equal(await f.tick(),'hold')
    assert.equal(f.messages.length,1)
    assert.equal(f.db.prepare("SELECT count(*) n FROM ops_edge_alerts WHERE event LIKE 'uncertain/%' AND status='accepted'").get().n,1)
    assert.equal(f.mutedAlerts().length,0)
  }
  {
    const f=fixture(0)
    const next={minute:start/minuteMs,current:'kr',lastNormal:start,wins:0,cut:{},out:{}}
    snapshot(f,{current:'jp',lastNormal:start,intent:{
      ip:list[1].ip,next,event:['switch/'+start,'jp → kr，回源探测失败']
    }})
    assert.equal(await f.tick(),'hold')
    assert.equal(f.messages.length,1)
    assert.match(f.messages[0],/上次解析未确认/)
    assert.match(f.titles[0],/解析切换异常/)
    assert.equal(f.db.prepare("SELECT status FROM ops_edge_alerts WHERE event=?").get('uncertain/switch/'+start)?.status,'accepted')
    assert.equal(f.mutedAlerts().length,0)
  }
  // 3) removed/（临时退池与到期永久退池）保留推送
  for (const expired of [false,true]) {
    const f=active(2)
    if (expired) f.clock=expiry('2027-01-08')-minuteMs
    else f.override.hk3={edge_to_origin_health_ok:false}
    assert.equal(await f.tick(),'jp')
    assert.equal(f.messages.length,1)
    assert.match(f.messages[0],expired?/到期已永久退池/:/临时退池（冷却 30 分钟）/)
    assert.equal(f.db.prepare("SELECT count(*) n FROM ops_edge_alerts WHERE event LIKE 'removed/%' AND status='accepted'").get().n,1)
    assert.equal(f.mutedAlerts().length,0)
  }
  // 4) drill/、receipt/、fastest/ 均正常推送并去重
  for (const [scenario,prefix] of [['traffic','drill/'],['receipt','receipt/'],['fastest','fastest/']]) {
    const f=fixture(0)
    f.db.prepare('INSERT INTO ops_edge_drill VALUES(1,?,?,?)').run(scenario,start,start+240000)
    await f.tick()
    await f.tick()
    const rows=f.db.prepare('SELECT event,status,attempts FROM ops_edge_alerts').all()
    assert.ok(rows.length>=1 && rows.every(r=>r.event.startsWith(prefix) && r.status==='accepted' && r.attempts===1),scenario)
    assert.equal(f.mutedAlerts().length,0,scenario)
  }
  // 5) quota/ 明确拒收退避 15 分钟仅重试一次
  {
    const f=fixture(0)
    f.override.jp={monthly_traffic_pct:70}
    f.failure='rejected'
    assert.equal(await f.tick(),'kr')
    assert.equal(f.messages.length,1)
    assert.match(f.titles[0],/jp月流量达到70%/)
    f.override.jp={}
    await f.tick(14)
    assert.equal(f.messages.length,1)
    f.failure=null
    await f.tick(1)
    await f.tick(20)
    assert.equal(f.messages.length,2)
    const row=f.db.prepare("SELECT status,attempts FROM ops_edge_alerts WHERE event='quota/jp/2026-12'").get()
    assert.deepEqual({...row},{status:'accepted',attempts:2})
    assert.equal(f.mutedAlerts().length,0)
  }
})

test('升级过渡兼容：快照遗留静音项自动清空，历史失败静音行不重发且不挤占 LIMIT 4 配额',async()=>{
  // 1) 快照仅含旧版静音残留：0 推送、0 入表、自动清出快照
  {
    const f=fixture(0)
    snapshot(f,{
      current:'jp',minute:start/minuteMs,lastNormal:start,cut:{},out:{},cooldown:{},
      queued:[['switch/100','旧版切换残留'],['reconcile/10','旧版对账残留']],
      unrecorded:['switch/99','reconcile/9']
    })
    assert.equal(await f.tick(),'hold')
    assert.equal(f.messages.length,0)
    assert.equal(f.db.prepare('SELECT count(*) n FROM ops_edge_alerts').get().n,0)
    assert.deepEqual(f.snapshot().unrecorded,[])
    assert.equal((f.snapshot().queued || []).length,0)
  }
  // 2) 快照混合残留 + D1 存在 >=4 条更早的失败静音行与合法失败异常行：静音项不重发且不挤占 LIMIT 4 配额
  {
    const f=fixture(0)
    snapshot(f,{
      current:'jp',minute:start/minuteMs,lastNormal:start,cut:{},out:{},cooldown:{},
      queued:[
        ['switch/100','旧版切换残留'],
        ['reconcile/10','旧版对账残留'],
        ['quota/jp/2026-12','jp 本月流量达到70%，已从候选中摘除，线上解析以读回结果为准']
      ],
      unrecorded:['switch/99','reconcile/9','uncertain/switch/98']
    })
    const ins=f.db.prepare('INSERT INTO ops_edge_alerts(event,created_ms,body,attempts,status) VALUES(?,?,?,?,?)')
    // 6 条更早时间戳的历史失败静音行（若不过滤会 100% 占满 LIMIT 4）
    for (let i=0;i<3;i++) ins.run('switch/'+(10+i),start-7200000+i*1000,'旧版切换失败 '+i,1,'failed')
    for (let i=0;i<3;i++) ins.run('reconcile/'+(10+i),start-7100000+i*1000,'旧版对账失败 '+i,1,'failed')
    // 2 条时间戳晚于静音行、但已满 15 分钟冷却的合法异常失败行
    ins.run('quota/kr/2026-12',start-1800000,'kr 本月流量达到70%，已从候选中摘除，线上解析以读回结果为准',1,'failed')
    ins.run('rollback/1001',start-1700000,'解析切换失败，当前线上记录未变',1,'failed')

    assert.equal(await f.tick(),'hold')
    // 仅发送 2 条合法重试 + 1 条快照残留 quota/jp/2026-12，共 3 条，零静音推送
    assert.equal(f.messages.length,3)
    assert.ok(f.messages.every(m=>!m.includes('旧版切换') && !m.includes('旧版对账')))
    assert.ok(f.messages.some(m=>m.includes('kr 本月流量达到70%')))
    assert.ok(f.messages.some(m=>m.includes('解析切换失败，当前线上记录未变')))
    assert.ok(f.messages.some(m=>m.includes('jp 本月流量达到70%')))

    // 6 条历史静音行纹丝不动，且 switch/99、reconcile/9、switch/100、reconcile/10 从未写入告警表
    const mutedRows=f.mutedAlerts()
    assert.equal(mutedRows.length,6)
    assert.ok(mutedRows.every(r=>r.status==='failed'))
    assert.equal(f.db.prepare("SELECT count(*) n FROM ops_edge_alerts WHERE (event LIKE 'switch/%' OR event LIKE 'reconcile/%') AND attempts!=1").get().n,0)

    // 合法异常全部正确流转
    assert.equal(f.db.prepare("SELECT status FROM ops_edge_alerts WHERE event='uncertain/switch/98'").get()?.status,'unknown')
    const krRow=f.db.prepare("SELECT status,attempts FROM ops_edge_alerts WHERE event='quota/kr/2026-12'").get()
    assert.deepEqual({...krRow},{status:'accepted',attempts:2})
    const rbRow=f.db.prepare("SELECT status,attempts FROM ops_edge_alerts WHERE event='rollback/1001'").get()
    assert.deepEqual({...rbRow},{status:'accepted',attempts:2})
    const jpRow=f.db.prepare("SELECT status,attempts FROM ops_edge_alerts WHERE event='quota/jp/2026-12'").get()
    assert.deepEqual({...jpRow},{status:'accepted',attempts:1})

    // 快照内残留全部清零
    assert.deepEqual(f.snapshot().unrecorded,[])
    assert.equal((f.snapshot().queued || []).length,0)
  }
})


test('自定义域名和源站名称，拒绝重复或不合法的记录', async ()=>{
  const f=fixture()
  const nodes=list.map(n=>n.origin?{...n,id:'primary'}:n)
  assert.equal(pool(JSON.stringify(nodes)).find(n=>n.origin).id,'primary')
  for (const bad of [[],['a.example.com','a.example.com'],['a.example.com','b.example.com&x=1']]) {
    f.env.DOMAINS_JSON=JSON.stringify(bad)
    await assert.rejects(()=>run(f.env, f.fetch, ()=>start), /两个不同的域名/)
  }
})

test('任意源站和域名也能在故障时切回两条解析', async ()=>{
  const f=fixture(0)
  const names=['status.example.org','app.example.org']
  f.env.DOMAINS_JSON=JSON.stringify(names)
  f.records.forEach((record,i)=>{record.name=names[i]})
  f.env.POOL_JSON=JSON.stringify(list.map(n=>n.origin?{...n,id:'primary'}:n))
  f.override.la={node_id:'primary'}
  for (const n of list.filter(n=>!n.origin)) f.override[n.id]={edge_to_origin_health_ok:false}
  assert.equal(await f.tick(),'primary')
  assert.deepEqual(f.records.map(r=>r.content),[list.at(-1).ip,list.at(-1).ip])
})
