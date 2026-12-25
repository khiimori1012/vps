const carriers = [['ct','bd','node_1'], ['cu','node_2','node_3'], ['cm','node_4']]
const mean = xs => xs.reduce((sum,x) => sum+x,0)/xs.length
export const slots = carriers.flat()
export const monthly = now => new Date(now).toISOString().slice(0,7)
export function expiry(value) {
  if (typeof value !== 'string' ||
      !/^\d{4}-\d\d-\d\d(?:T(?:[01]\d|2[0-3]):[0-5]\d(?::[0-5]\d(?:\.\d{1,3})?)?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d))?$/.test(value))
    throw Error('临时节点到期时间错误')
  const date=value.slice(0,10)
  if (date.startsWith('0000') || new Date(date).toISOString().slice(0,10)!==date)
    throw Error('临时节点日期错误')
  return Date.parse(value.length===10 ? value+'T00:00:00+08:00' : value)
}
const validPct = n => Number.isFinite(n) && n >= 0 && n <= 100

export function pool(raw) {
  const list = JSON.parse(raw)
  if (!Array.isArray(list) || list.length < 2 ||
      !list.every(n=>typeof n?.id==='string' && /^[a-z][a-z0-9-]{0,31}$/.test(n.id) &&
        !Object.hasOwn(Object.prototype,n.id) &&
        ['origin','metered','temporary'].every(k=>n[k]===undefined || typeof n[k]==='boolean')) ||
      list.filter(n=>n.origin).length!==1) throw Error('请指定唯一的源站')
  for (const key of ['id','serverId','ip','domain']) {
    if (new Set(list.map(n=>n[key])).size !== list.length) throw Error('重复节点')
  }
  return list.map(n => {
    if (typeof n.serverId !== 'string' || !/^[a-zA-Z0-9_-]{1,100}$/.test(n.serverId) ||
        typeof n.ip !== 'string' || n.ip.split('.').length !== 4 ||
        n.ip.split('.').some(v=> !/^(0|[1-9]\d?\d?)$/.test(v) || +v>255) ||
        typeof n.domain !== 'string' || !/^(?:[a-z0-9-]+\.)+[a-z]{2,}$/.test(n.domain) ||
        (n.origin && (n.temporary || n.metered)) ||
        (n.temporary && !Number.isFinite(expiry(n.expiresAt)))) throw Error('节点配置错误')
    return {...n, metered:!!n.metered, temporary:!!n.temporary}
  })
}

export function measure(rows, node, now) {
  if (rows.some(r=>!Number.isSafeInteger(r.timestamp) || r.timestamp>now+5000)) return null
  rows = rows.filter(r=>now-r.timestamp<180000).sort((a,b)=>b.timestamp-a.timestamp)
  if (!rows.length || rows.length > 256) return null
  for (const r of rows) {
    if (r.ip_v4 !== node.ip ||
        slots.some(k=> !Number.isFinite(r['ping_'+k]) || r['ping_'+k]<=0 || !validPct(r['loss_'+k]))) return null
  }
  const latency = carriers.map(group=>mean(group.map(k=>mean(rows.map(r=>r['ping_'+k])))))
  const score = mean(latency)
  const losses = rows.map(r=>mean(slots.map(k=>r['loss_'+k])))
  const latestLatency = carriers.map(group=>mean(group.map(k=>rows[0]['ping_'+k])))
  const latestScore = mean(latestLatency)
  if (!Number.isFinite(score) || !Number.isFinite(latestScore)) return null
  const latestAffectedCities = slots.filter(k=>rows[0]['loss_'+k]>0).length
  return {score, loss:mean(losses), latency, latestLoss:losses[0], sampleAt:rows[0].timestamp, latestScore, latestAffectedCities}
}

export const severeLoss = m => Boolean(m) && (m.latestLoss>=5 || (m.latestLoss>=4 && m.latestAffectedCities>=2))
export const isSlow = (n,best) => Boolean(n && best && n.id!==best.id &&
  n.score>220 && n.latestScore>220 && n.score-best.score>=30)
const positiveInt = x=>Number.isSafeInteger(x) && x>0
const coolingAt = (rec,now)=>positiveInt(rec?.until) && rec.until>now

export function assess(n, metrics, status, now, state) {
  const expires = n.temporary && now >= expiry(n.expiresAt)
  const cooling = n.temporary && coolingAt(state?.cooldown?.[n.id],now)
  const age = now-Date.parse(status?.timestamp)
  const fresh = status?.node_id === n.id && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|\+00:00)$/.test(status.timestamp)
    && age >= -5000 && age < 90000
  const pct = fresh && status.monthly_traffic_stale === false && validPct(status.monthly_traffic_pct)
    ? status.monthly_traffic_pct : null
  const cut = n.metered && (pct >= 70 || state?.cut?.[n.id] === monthly(now))
  const reason = expires ? '临时节点到期' : cooling ? '临时退池冷却中' : cut ? '流量达到70%' :
    !fresh || status.edge_to_origin_health_ok !== true || !Number.isInteger(status.edge_to_origin_ms) ||
    status.edge_to_origin_ms <= 0 || status.edge_to_origin_ms >= 3000 ? '回源探测失败' :
    !Number.isFinite(status.cert_days_left) || status.cert_days_left<=7 ? '证书不足' :
    n.metered && pct===null ? '流量数据失效' : !metrics ? '八城数据失效' :
    metrics.loss>=3 || severeLoss(metrics) ? '丢包' : null
  return {...n, ...metrics, reason, pct, cut}
}

// 倒序不回卷。只有此前已确认、写入却没成功的故障才允许用同一份样本重试。
function track(dest,key,sampleAt,previous,retry=false) {
  if (!positiveInt(sampleAt)) return false
  const last=positiveInt(previous)?previous:0
  dest[key]=Math.max(last,sampleAt)
  return last>0 && (sampleAt>last || (retry===true && sampleAt===last))
}

function updateTemporary(n, best, prev, next, now, confirmed, events) {
  const {id,reason}=n
  if (reason==='临时节点到期') {
    next.out[id]='expired'
    if (prev.out?.[id]!=='expired')
      events.push(['removed/'+id+'/expired',id+' 到期已永久退池（不再参与择优）'])
    return
  }
  const rec=prev.cooldown?.[id]
  const recent=positiveInt(rec?.lastUntil) && rec.until===rec.lastUntil &&
    now>=rec.lastUntil && now-rec.lastUntil<=7200000
  if (coolingAt(rec,now) || recent) next.cooldown[id]=rec
  if (reason==='临时退池冷却中' || reason==='受控回切演练') return
  // 在役不能因候选门槛被提前踢出。备用节点独立累计慢速样本。
  let cause=reason
  if (id===next.current) {
    if (!reason || reason==='丢包') cause=confirmed
  } else if (!reason && isSlow(n,best)) {
    const last=prev.minute===next.minute-1 && prev.tempSlow?.[id]
    if (track(next.tempSlow,id,n.sampleAt,last)) cause='连续两轮延迟过高'
  }
  if (!cause) return
  delete next.tempSlow[id]
  const prior=positiveInt(rec?.strikes) && rec.strikes<Number.MAX_SAFE_INTEGER ? rec.strikes : 1
  const strikes=recent?prior+1:1
  const minutes=recent?60:30
  const until=now+minutes*60000
  next.cooldown[id]={until,strikes,lastUntil:until,windowId:next.minute}
  events.push(['removed/'+id+'/'+next.minute,id+' 临时退池（冷却 '+minutes+' 分钟），'+cause])
}

// One transition per UTC minute. Gaps, ties with the incumbent and leader changes reset the streak.
export function decide(nodes, current, prev, now) {
  const minute = Math.floor(now/60000)
  const lastNormal=positiveInt(prev.lastNormal) && prev.lastNormal<=now ? prev.lastNormal : undefined
  const next = {minute,current,lastNormal,cut:{...prev.cut},out:{},wins:0,cooldown:{},tempSlow:{}}
  const events = []
  const origin = nodes.find(n=>n.origin)
  const cur = nodes.find(n=>n.id===current)
  const consecutive = prev.minute===minute-1 && prev.current===current
  // Candidate admission uses the window. Emergency eviction uses distinct observations.
  const bad = severeLoss(cur)
  // 旧版没有 cooldown，2% 的旧记号不足以证明上一轮严重丢包。
  const modern=prev.cooldown && typeof prev.cooldown==='object' && !Array.isArray(prev.cooldown)
  const sustainedLoss = bad && track(next,'lossAt',cur.sampleAt,consecutive && modern && prev.lossAt,prev.retryLoss)
  const ranked = nodes.filter(n=>!n.reason).sort((a,b)=>a.score-b.score || a.id.localeCompare(b.id))
  let best = ranked[0]
  const slowNow = isSlow(cur,best)
  const sustainedSlow = slowNow && track(next,'slowAt',cur.sampleAt,consecutive && prev.slowAt,prev.retrySlow)
  const confirmed = sustainedLoss ? '连续两轮丢包' : sustainedSlow ? '连续两轮延迟过高' : null
  for (const n of nodes) {
    if (n.cut) {
      next.cut[n.id] = monthly(now)
      events.push(['quota/'+n.id+'/'+monthly(now), n.id+' 本月流量达到70%，已从候选中摘除，线上解析以读回结果为准'])
    }
    if (n.temporary) updateTemporary(n,best,prev,next,now,confirmed,events)
  }
  // 只剩源站可选时，也不能把单次丢包当成全池故障。
  if (cur?.reason==='丢包' && !confirmed) return {next,events}
  let reason
  if (!ranked.some(n=>!n.origin)) {
    best = origin
    reason = cur?.reason==='丢包' ? confirmed : '无健康边缘，回到源站'
  } else if (!cur) reason = '两条解析不一致'
  else if (cur.reason && cur.reason!=='丢包') reason = cur.reason
  else if (confirmed) reason = confirmed
  else if (slowNow || bad) return {next,events}
  else if (cur.score-best.score>=25) {
    next.leader = best.id
    next.wins = consecutive && prev.leader===best.id && positiveInt(prev.wins) ? Math.min(3,prev.wins+1) : 1
    if (next.wins >= 3 && (current===origin.id || now-(lastNormal??0)>=900000)) reason = '连续三轮最快'
  }
  if (!reason || current===best.id) return {next,events}
  const detail = n=>n?.latency ? n.latency.map(x=>x.toFixed(1)).join('/')+' 毫秒，丢包 '+
    n.loss.toFixed(2)+'%，最新一轮 '+n.latestLoss.toFixed(2)+'%' : '数据缺失'
  const observed = {...next}
  if (sustainedLoss) observed.retryLoss=true
  if (sustainedSlow) observed.retrySlow=true
  next.current = best.id
  if (!best.origin) next.lastNormal=now
  delete next.lossAt
  delete next.slowAt
  delete next.leader
  next.wins=0
  return {next,observed,events,target:best,reason,
    message:current+' → '+best.id+'，'+reason+'。'+new Date(now).toISOString()+' 电信/联通/移动 '+detail(cur)+' → '+detail(best)}
}
