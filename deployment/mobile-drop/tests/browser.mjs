// External tooling only for acceptance. No network access beyond the loopback fixture.
import {createRequire} from 'node:module';
import {spawn,execFileSync} from 'node:child_process';
import {once} from 'node:events';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import assert from 'node:assert/strict';
import {fileURLToPath} from 'node:url';

const {chromium} = createRequire(import.meta.url)('playwright-core');
const root = fileURLToPath(new URL('../',import.meta.url));
const dir = fs.mkdtempSync(path.join(os.tmpdir(),'mobile-browser-'));
const base = 'https://drop.example.com';
const py = spawn('python3',['-B','-c',`
from pathlib import Path
import auth,app,json,sys
cfg,receipt = auth.generate()
server = app.Server(Path(sys.argv[1]),cfg,0)
print(json.dumps({**receipt,"port":server.server_address[1]}),flush=True)
server.serve_forever()
`,dir],{cwd:root,stdio:['ignore','pipe','inherit']});
let browser;
try {
  const {uploadToken,passcode,port} = JSON.parse(String((await once(py.stdout,'data'))[0]));
  const local = 'http://127.0.0.1:'+port;
  const colors = ['c25940','384f68','d09a41','577d67','735b73'];
  const title = '在海边收集五种日落的颜色', body = '沿着海边慢慢走，等天色从橘红变成深蓝。\n\n今天的五张色卡，都来自同一段海岸。\n#日落 #海边散步\n\n明天还来这里。';
  const ff = (...params)=>execFileSync('ffmpeg',['-v','error','-f','lavfi','-i',...params],{cwd:dir});
  colors.forEach((c,i)=>ff('color=c=0x'+c+':s=480x640,drawbox=x=100:y='+(160+i*60)+':w=260:h=100:color=white@0.4:t=fill','-frames:v','1',i+'.png'));
  ff('testsrc2=s=360x640:r=24:d=2','-c:v','libx264','-movflags','+faststart','small.mp4');
  fs.copyFileSync(dir+'/small.mp4',dir+'/big.mp4');
  const free = Buffer.alloc(16*1048576);
  free.writeUInt32BE(free.length);
  free.write('free',4);
  fs.appendFileSync(dir+'/big.mp4',free);
  fs.writeFileSync(dir+'/body.txt',body);
  const make = (...params)=>{
    const result = JSON.parse(execFileSync(process.execPath,[root+'/cli/mobile-drop.mjs','push','--title',title,
      '--body-file','body.txt','--json',...params],{cwd:dir,env:{HOME:dir,MOBILE_DROP_TOKEN:uploadToken,MOBILE_DROP_URL:local}}));
    assert.match(result.url,/^https:\/\/drop\.example\.com\/p\/[A-Za-z0-9_-]{43}$/);
    return result.url;
  };
  const images = n=>make(...Array.from({length:n},(_,i)=>['--media',i%5+'.png']).flat());
  const five=images(5), many=images(12), movie=make('--media','big.mp4','--cover','0.png'), small=make('--media','small.mp4');
  browser = await chromium.launch({args:['--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1','--disable-background-networking']});
  const ctx = await browser.newContext({viewport:{width:390,height:844},isMobile:true,hasTouch:true,serviceWorkers:'block'});
  const page = await ctx.newPage();
  page.setDefaultTimeout(5000);
  let videoRequests = 0, photoRequests=0, failAt=0;
  const errors = [];
  page.on('pageerror',e=>errors.push(e.name));
  page.on('console',m=>{if(/CORS/i.test(m.text()))errors.push('CORS');});
  await ctx.route('**/*',async route=>{
    const req = route.request(), u = new URL(req.url());
    if (u.origin===local) return route.continue();
    if (u.origin!==base) { errors.push('off origin'); return route.abort(); }
    if (u.pathname.includes('/media/') && u.pathname.startsWith(new URL(five).pathname)
          && ++photoRequests===failAt) return route.abort();
    const headers = await req.allHeaders();
    delete headers.host;
    const res = await ctx.request.fetch(local+u.pathname,{headers,method:req.method(),data:req.postDataBuffer()||undefined,maxRedirects:0});
    if(res.headers()['content-type']==='video/mp4') videoRequests++;
    await route.fulfill({response:res});
  });
  await page.addInitScript(()=>{
    window.historyFiles=[];
    window.copies=[];
    window.states=[];
    new MutationObserver(ms=>ms.forEach(m=>{if(m.target.id==='save') states.push(m.target.textContent);})).observe(document,{subtree:true,childList:true});
    Object.defineProperty(navigator,'clipboard',{value:{writeText:async t=>{if(window.old)throw Error();copies.push(t);}}});
    document.execCommand=cmd=>{if(cmd==='copy')copies.push(document.querySelector('textarea').value);return true;};
    if (sessionStorage.ua) Object.defineProperty(navigator,'userAgent',{value:sessionStorage.ua});
    navigator.canShare = ({files})=>(!sessionStorage.single || files.length===1) && !sessionStorage.unsupported && files.every(f=>f instanceof File);
    navigator.share = ({files})=>{
      historyFiles.push(files.map(f=>[f.name,f.type,f.size,f instanceof File]));
      return window.cancelShare ? Promise.reject(new DOMException('','AbortError')):Promise.resolve();
    };
  });
  const shot = name=>page.screenshot({path:path.resolve(name+'.png')});
  const wait = q=>page.waitForSelector(q);
  const checkSync = async (id,n)=>{
    const files = await page.evaluate(id=>{
      const before = historyFiles.length;
      document.querySelector(id).click();
      return historyFiles.length===before+1?historyFiles.at(-1):[];
    },id);
    assert.equal(files.length,n);
    assert(files.every(f=>f[3]&&f[2]>0));
    return files;
  };
  const checkScreen = async()=>assert(await page.evaluate(()=>['#copyTitle','#copyBody','#save'].every(id=>{
    const rect=document.querySelector(id).getBoundingClientRect();
    return rect.bottom<=844 && rect.height>=44;
  }) && document.body.scrollWidth<=390));
  const go = async url=>{await page.goto(url);};
  await go(five);
  await wait('#save:enabled');
  await checkScreen();
  assert.equal(await page.locator('figure img').count(),5);
  assert.equal(photoRequests,5);
  await page.tap('figure button');
  await wait('dialog[open] img');
  assert.equal(page.url(),five);
  await shot('viewer');
  await page.tap('#close');
  await page.tap('#copyTitle');
  await wait('#copyTitle.done');
  await shot('five');
  await page.evaluate(()=>window.old=true);
  await page.tap('#copyBody');
  assert.deepEqual(await page.evaluate(()=>copies),[title,body]);
  await page.tap('#expand');
  assert.equal(await page.locator('#body').textContent(),body);
  await page.tap('#expand');
  await page.waitForSelector('#copyTitle:not(.done)');
  await page.evaluate(()=>window.cancelShare=true);
  await checkSync('#save',5);
  assert(await page.isHidden('#warn'));
  await page.evaluate(()=>window.cancelShare=false);
  assert.deepEqual((await checkSync('#save',5)).map(f=>f[0]),['01.png','02.png','03.png','04.png','05.png']);
  await page.tap('#archive');
  await wait('#archive.archived');
  await page.reload();
  await wait('#archive.archived');
  await page.tap('#archive');
  await wait('#archive:not(.archived)');
  console.log('PASS five images, 390x844, copy + fallback + reset, expand, sync share, cancel, archive/undo');
  await go(many);
  await wait('#save:enabled');
  await checkScreen();
  await shot('many');
  await page.evaluate(()=>window.cancelShare=true);
  await checkSync('#save',9);
  assert(await page.isHidden('#warn'));
  await page.evaluate(()=>window.cancelShare=false);
  assert.equal((await checkSync('#second',3))[0][0],'10.png');
  await checkSync('#save',9);
  await checkSync('#second',3);
  photoRequests=0;
  failAt=3;
  await go(five);
  await wait('#save:enabled');
  assert.match(await page.textContent('#save'),/重试/);
  await shot('retry');
  await page.tap('#save');
  await wait('#save:enabled');
  await checkSync('#save',5);
  assert.equal(photoRequests,6);
  await page.evaluate(()=>sessionStorage.single='yes');
  await go(five);
  await wait('#warn');
  assert(await page.isHidden('#save'));
  assert.equal(await page.evaluate(()=>historyFiles.length),0);
  for (const ua of ['MicroMessenger','Lark','Feishu']) {
    await page.evaluate(ua=>{delete sessionStorage.single;sessionStorage.ua=ua;},ua);
    await go(five);
    await wait('#warn');
    await wait('#save:enabled');
    assert.match(await page.textContent('#warn'),/Safari/);
    await checkSync('#save',5);
  }
  await shot('in-app');
  await page.evaluate(()=>delete sessionStorage.ua);
  console.log('PASS no duplicate downloads, viewer, one failed request retried, single-file-only fallback, three embedded UAs');
  console.log('PASS 9+3');
  await go(movie);
  await wait('#cover:enabled');
  await checkScreen();
  assert.equal(videoRequests,0);
  assert.equal((await checkSync('#cover',1))[0][1],'image/png');
  await shot('video-before');
  await page.tap('#save');
  await wait('#save.done');
  assert.equal(await page.evaluate(()=>historyFiles.length),1);
  assert(await page.evaluate(()=>states.some(s=>s.includes('下载中'))));
  assert.equal(await page.locator('progress').getAttribute('value'),'100');
  assert.equal((await checkSync('#save',1))[0][2],fs.statSync(dir+'/big.mp4').size);
  await shot('video');
  await page.tap('#play');
  await page.waitForFunction(()=>document.querySelector('video').videoWidth>0);
  assert((await page.locator('video').boundingBox()).width>300);
  await shot('playback');
  await page.tap('#close');
  assert.equal(videoRequests,1);
  console.log('PASS large MP4 with independent cover, on-demand download, 100%, sync second tap');
  await go(small);
  await wait('#save.done');
  assert.equal((await checkSync('#save',1))[0][1],'video/mp4');
  console.log('PASS small MP4 auto preload');
  await page.evaluate(()=>sessionStorage.unsupported='1');
  await go(five);
  await wait('#warn');
  assert(await page.isHidden('#save'));
  await shot('fallback');
  // Native browser downloads bypass route interception. Test on the actual loopback origin.
  await go(local+new URL(five).pathname);
  await page.evaluate(()=>sessionStorage.unsupported="1");
  await page.reload();
  await wait("#warn");
  const [download] = await Promise.all([page.waitForEvent('download'),page.locator('figure a[download]').first().click()]);
  assert.equal(download.suggestedFilename(),'01.png');
  assert(fs.readFileSync(await download.path()).equals(fs.readFileSync(dir+'/0.png')));
  console.log('PASS unsupported browser + individual download');
  await go(base+'/');
  await wait('#login');
  await page.fill('input','wrong');
  await page.tap('form button');
  await page.waitForFunction(()=>document.querySelector('form p').textContent.includes('口令不对'));
  await shot('login');
  await page.fill('input',passcode);
  await page.tap('form button');
  await wait('.entry');
  assert.equal(await page.locator('.entry').count(),4);
  await shot('list');
  await page.locator('.entry').first().tap();
  await wait('#remove');
  await page.tap('#archive');
  await wait('#archive.archived');
  await page.tap('#archive');
  await wait('#archive:not(.archived)');
  await page.tap('#pickup header a');
  await wait('.entry');
  await page.locator('.entry').first().tap();
  await wait('#remove');
  await page.tap('#archive');
  await wait('#archive.archived');
  await page.tap('#pickup header a');
  await wait('.entry.archived');
  await shot('list-archived');
  page.on('dialog',dialog=>dialog.accept());
  await page.tap('#clear');
  await page.waitForFunction(()=>document.querySelectorAll('.entry').length===3);
  for (let remaining=2;remaining>=0;remaining--) {
    await page.locator('.entry').first().tap();
    await wait('#remove');
    await page.tap('#remove');
    await page.waitForFunction(n=>document.body.dataset.page==='list' && document.querySelector('#entries').children.length>0 && document.querySelectorAll('.entry').length===n,remaining);
  }
  await wait('#entries p');
  await shot('empty');
  await page.tap('#logout');
  await wait('#login');
  for(let i=1;i<=5;i++){
    await page.fill('input','wrong');
    const response=page.waitForResponse(r=>r.url().endsWith('/api/ui/login'));
    await page.tap('form button');
    assert.equal((await response).status(),i===5?429:401);
  }
  await page.waitForFunction(()=>document.querySelector('form p').textContent.includes('15 分钟'));
  await shot('locked');
  console.log('PASS archive clear, deletion, empty list, logout and 5th failure locked');
  await go(base+'/p/invalid');
  await wait('#missing');
  await shot('missing');
  assert.deepEqual(errors,[]);
  console.log('PASS login, list, session detail, invalid link, 0 CORS or page errors');
} finally {
  await browser?.close();
  py.kill();
  fs.rmSync(dir,{recursive:true,force:true});
}
