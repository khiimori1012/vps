#!/usr/bin/env node
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import {pathToFileURL} from 'node:url';

const MB = 1048576;
class Problem extends Error {}
function requireThat(ok, why) {
  if (!ok) throw new Problem(why);
}

function config(custom = process.env.MOBILE_DROP_CONFIG) {
  const file = custom ?? path.join(os.homedir(), '.config/mobile-drop/config.json');
  if (custom !== undefined) requireThat(custom && fs.existsSync(file),"指定配置文件不存在");
  let cfg = {};
  if (fs.existsSync(file)) {
    const fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
    try {
      const info = fs.fstatSync(fd);
      requireThat(info.isFile() && info.uid === process.getuid() && (info.mode & 0o7777) === 0o600,
        '配置文件必须由自己持有，权限必须是 0600');
      try { cfg = JSON.parse(fs.readFileSync(fd,'utf8')); }
      catch { throw new Problem('配置文件格式不正确'); }
    } finally { fs.closeSync(fd); }
  }
  const base = process.env.MOBILE_DROP_URL ?? cfg?.baseUrl ?? 'https://drop.example.com';
  const token = process.env.MOBILE_DROP_TOKEN ?? cfg?.uploadToken;
  requireThat(typeof base === 'string' && /^(https:\/\/[a-zA-Z0-9.-]+|http:\/\/127\.0\.0\.1)(:\d+)?\/?$/.test(base),
    '请输入安全的取件站地址');
  requireThat(typeof token === 'string' && /^[A-Za-z0-9_-]{43,128}$/.test(token),'请配置有效的上传密钥');
  return {base:new URL(base).origin, token};
}

function parse(argv) {
  const [cmd,...args] = argv;
  requireThat(cmd === 'push','用法：mobile-drop push --title 标题 --body 正文 --media 文件');
  const opts = {media:[]};
  while (args.length) {
    const flag = args.shift();
    requireThat(/^--(title|body|body-file|media|cover|platform|slug|ttl-days|config|json)$/.test(flag),'未知参数');
    const key = flag.slice(2);
    const value = key === 'json' ? true : args.shift();
    requireThat(value && (key==='media' || !Object.hasOwn(opts,key)), '缺少参数值或参数重复');
    if (key === 'media') opts.media.push(value);
    else opts[key] = value;
  }
  requireThat(opts.title?.trim() && opts.media.length && Boolean(opts.body) !== Boolean(opts['body-file']),
    '需提供标题、媒体，正文和正文文件二选一');
  if (opts['body-file']) {
    try { opts.body = fs.readFileSync(opts['body-file'],'utf8'); }
    catch { throw new Problem('正文文件不存在或无法读取'); }
  }
  return {configPath:opts.config, title:opts.title, body:opts.body, media:opts.media, cover:opts.cover,
    ttlDays:Number(opts['ttl-days'] ?? 7), slug:opts.slug, platform:opts.platform, json:opts.json};
}

function verifyHeader(file) {
  const fd = fs.openSync(file,fs.constants.O_RDONLY);
  try {
    const head = Buffer.alloc(12);
    const n = fs.readSync(fd,head,0,head.length,0);
    const ext = path.extname(file).toLowerCase();
    const type = head.toString('latin1',4,8);
    const brand = head.toString('latin1',8);
    const valid = {
      '.png': head.subarray(0,8).equals(Buffer.from('89504e470d0a1a0a','hex')),
      '.jpg': head.readUIntBE(0,3)===0xffd8ff,
      '.jpeg': head.readUIntBE(0,3)===0xffd8ff,
      '.webp': head.toString('latin1',0,4)==='RIFF' && brand==='WEBP',
      '.mov': n===12 && type==='ftyp' && brand==='qt  ',
      '.mp4': n===12 && type==='ftyp' && brand!=='qt  ',
    };
    requireThat(valid[ext],'素材内容与文件格式不符');
  } finally { fs.closeSync(fd); }
}

function checkStatus(status) {
  requireThat(status>=200 && status<300,({400:'请检查文件格式、内容与参数',401:'上传密钥无效',
    413:'文件数量或大小超限',507:'取件站空间不足，请先清理'})[status] || '取件站未能完成请求');
}

// A streaming fetch can lose an early rejection when the peer closes its
// read side. Wait for 100 Continue and handle the status before writing.
function streamMedia(url,headers,file) {
  return new Promise((resolve,reject)=>{
    const transport = url.startsWith('https:') ? https : http;
    const input = fs.createReadStream(file,{highWaterMark:65536});
    const req = transport.request(url,{method:'POST',agent:false,
      headers:{...headers,Expect:'100-continue'},signal:AbortSignal.timeout(600000)});
    req.once('continue',()=>input.pipe(req));
    req.on('error',err=>{ input.destroy(); reject(err); });
    input.on('error',err=>req.destroy(err));
    req.once('response',res=>{
      input.destroy();
      try { checkStatus(res.statusCode); }
      catch (error) { res.destroy(); reject(error); return; }
      res.resume();
      res.once('end',resolve);
      res.on('error',reject);
    });
    req.flushHeaders();
  });
}

export async function push({configPath,title,body,media,cover,platform='xhs',slug='',ttlDays=7}) {
  requireThat(title?.trim() && body?.trim() && media?.length,'标题、正文和素材不能为空');
  requireThat(Number.isInteger(ttlDays) && ttlDays>=1 && ttlDays<=30,'有效期需为 1 到 30 天的整数');
  const video = /\.(mp4|mov)$/i.test(media[0]);
  requireThat(video ? media.length===1 : !cover && media.length<=18,'仅支持 1 条视频加可选封面，或 1 到 18 张图片');
  let total = 0;
  const files = [...media,...(cover?[cover]:[])].map((file,i)=>{
    const movie = video && i===0;
    requireThat(movie || /\.(png|jpe?g|webp)$/i.test(file),'图片仅支持 PNG、JPEG、WebP，视频仅支持 MP4、MOV');
    let info;
    try { info = fs.statSync(file); }
    catch { throw new Problem('素材文件不存在或不可读'); }
    requireThat(info.isFile() && info.size>0,'素材文件为空或不是普通文件');
    total += info.size;
    requireThat(movie || info.size<=20*MB,'单张图片不能超过 20 MB');
    requireThat(total<=180*MB,'素材总量不能超过 180 MB');
    const role = i===media.length?'cover':'item';
    const query = new URLSearchParams({role,order:role==='cover'?0:i,filename:path.basename(file)});
    return {file,size:info.size,query};
  });
  for (const {file} of files) verifyHeader(file);
  const {base,token} = config(configPath);
  async function call(suffix='',data,method='POST',capability) {
    const binary = data?.file;
    const headers = {Authorization:'Bearer '+token,'Content-Type':binary?'application/octet-stream':'application/json'};
    if (capability) headers['X-Share-Token'] = capability;
    if (binary) headers['Content-Length'] = String(data.size);
    const address = base+'/api/v1/drops'+suffix;
    try {
      if (binary) return await streamMedia(address,headers,binary);
      const res = await fetch(address,{method,headers,body:JSON.stringify(data),
        redirect:'error',signal:AbortSignal.timeout(30000)});
      checkStatus(res.status);
      return await res.json();
    } catch(e) {
      if (e instanceof Problem) throw e;
      throw new Problem('无法完成上传，请检查网络或站点配置');
    }
  }
  const draft = await call('',{title,body,platform,slug,ttlDays,kind:video?'video':'images'});
  requireThat(/^[a-f0-9-]{36}$/.test(draft.id),'取件站返回异常');
  const key = '/'+draft.id;
  try {
    requireThat(/^[A-Za-z0-9_-]{43}$/.test(draft.shareToken) && draft.url?.endsWith('/p/'+draft.shareToken),
      '取件站返回异常');
    for (const file of files) await call(key+'/media?'+file.query,file);
    const result = await call(key+'/finalize',undefined,'POST',draft.shareToken);
    requireThat(result.ok && result.id===draft.id && result.mediaCount===files.length && result.totalBytes===total &&
      result.url===draft.url &&
      /^https:\/\/[a-zA-Z0-9.-]+(:\d+)?\/p\/[a-zA-Z0-9_-]{43}$/.test(result.url) &&
      (base.startsWith('http://127.0.0.1') || new URL(result.url).origin===base),'取件站返回链接异常');
    return result;
  } catch(e) {
    await call(key,undefined,'DELETE').catch(()=>{});
    throw e;
  }
}

if (process.argv[1] && pathToFileURL(fs.realpathSync(process.argv[1])).href === import.meta.url) {
  try {
    const options = parse(process.argv.slice(2));
    const result = await push(options);
    console.log(options.json ? JSON.stringify(result) : result.url);
  } catch(e) {
    console.error(e instanceof Problem ? e.message : '请检查配置、权限与素材文件');
    process.exitCode = 1;
  }
}
