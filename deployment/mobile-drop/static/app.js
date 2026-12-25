'use strict';
const $ = s => document.querySelector(s);
const base = location.pathname;
const mb = n => n < 104858 && n > 0 ? Math.ceil(n / 1024) + ' KB' : (n / 1048576).toFixed(1) + ' MB';
const days = d => '剩余 ' + Math.max(1, Math.ceil((d.expiresAt - Date.now()/1000)/86400)) + ' 天';
const nameOf = d => (d.platform === 'xhs' ? '小红书' : d.platform) + ' · ' + (d.kind === 'video' ? '视频' : d.count + ' 图');
const message = text => $('#message').textContent = text;
const element = (tag, text='') => Object.assign(document.createElement(tag), {textContent:text});
async function request(path, method='GET', body) {
  const r = await fetch(path, {method, body:JSON.stringify(body), headers:{'Content-Type':'application/json'}});
  if (!r.ok) throw new Error(r.status);
  return r.json();
}
function failed(e) {
  if (e.message === '401') location.replace('/');
  else if (e.message === '404') document.body.dataset.page = 'missing';
  else message('操作未完成，请检查网络再试。');
}
function login() {
  $('form').onsubmit = async e => {
    e.preventDefault();
    try {
      await request('/api/ui/login','POST',{passcode:$('input').value});
      location.reload();
    } catch (err) {
      $('form p').textContent = err.message === '429' ? '错误次数过多，请 15 分钟后再试' :
        err.message === '401' ? '口令不对，请重试' : '暂时无法登录，请稍后重试';
    }
  };
}
async function list() {
  const {drops,used,limit} = await request('/api/ui/drops');
  $('#usage').textContent = '已用 ' + Math.ceil(used/1048576) + ' / ' + mb(limit);
  const archived = drops.filter(d=>d.archived);
  if (archived.length === drops.length) $('#entries').append(element('p','暂无待发内容，电脑端推送后会出现在这里'));
  for (const d of drops) {
    const a = element('a'), box = element('div');
    a.href = '/api/ui/drops/' + d.id;
    a.className = 'entry' + (d.archived ? ' archived' : '');
    const type = nameOf(d) + (d.kind==='video' ? ' ' + mb(d.itemBytes) : '');
    const stamp = Date.now()-d.createdAt*1000 < 60000 ? '刚刚推送' :
      new Date(d.createdAt*1000).toLocaleString('zh-CN',{month:'numeric',day:'numeric',hour:'2-digit',minute:'2-digit'});
    box.append(element('b', d.title),element('small',type+' · '+stamp+' · '+days(d)));
    a.append(box, element(d.archived?'span':'strong',d.archived?'已归档':'待发'));
    $('#entries').append(a);
  }
  $('#logout').onclick = () => request('/api/ui/logout','POST').then(()=>location.reload()).catch(failed);
  $('#clear').hidden = !archived.length;
  $('#clear').onclick = async () => {
    if (!confirm('确定删除这 ' + archived.length + ' 份已归档内容？')) return;
    try {
      for (const d of archived) await request('/api/ui/drops/'+d.id,'DELETE');
      location.reload();
    } catch(e) { failed(e); }
  };
}
function copyButton(button, text, label) {
  const initial = button.textContent;
  let timer;
  button.onclick = async () => {
    try { await navigator.clipboard.writeText(text); }
    catch {
      const input = element('textarea');
      input.className = 'clipboard';
      input.value = text;
      input.readOnly = true;
      document.body.append(input);
      input.select();
      input.setSelectionRange(0,text.length);
      try { if (!document.execCommand('copy')) throw new Error(); }
      catch { message('请长按文字手动复制'); return; }
      finally { input.remove(); }
    }
    clearTimeout(timer);
    button.textContent = '✓ ' + label + '已复制';
    button.classList.add('done');
    timer = setTimeout(()=>{ button.textContent = initial; button.classList.remove('done'); },2000);
  };
}
function canShare(files) {
  try { return !!navigator.share && !!navigator.canShare?.({files}); }
  catch { return false; }
}
const url = f => base + '/media/' + f.id;
const filename = f => (f.role === 'cover' ? 'cover' : String(f.seq+1).padStart(2,'0')) + '.' +
  ({'video/quicktime':'mov','image/jpeg':'jpg'}[f.mime] || f.mime.split('/')[1]);
async function load(f, progress) {
  const res = await fetch(url(f));
  if (!res.ok) throw new Error(res.status);
  const chunks = [];
  let n = 0;
  const reader = res.body.getReader();
  for (;;) {
    const {done,value} = await reader.read();
    if (done) break;
    chunks.push(value);
    n += value.byteLength;
    progress?.(Math.floor(n/f.size*100));
  }
  if (n !== f.size) throw new Error('incomplete');
  return new File(chunks,filename(f),{type:f.mime});
}
function share(button, files, next) {
  if (!canShare(files)) return fallback(button);
  const reject = err => { if (err.name !== 'AbortError') fallback(button); };
  try {
    const result = navigator.share({files});
    button.disabled = true;
    result.then(next,reject).finally(()=>{button.disabled=false;});
  } catch (err) { reject(err); }
}
function fallback(button) {
  $('#warn').hidden = false;
  button.hidden = true;
  if (button === $('#save')) $('#ready').textContent = '可单独下载保存';
  if (button === $('#cover')) $('#coverFile').hidden = false;
}
function view(src, name, movie=false) {
  const dialog = $('#viewer'), image = $('#viewer img'), video = $('#viewer video');
  image.hidden = movie;
  video.hidden = !movie;
  $('#original').download = name;
  $('#original').href = src;
  (movie ? video : image).src = src;
  dialog.showModal();
  if (movie) video.play().catch(()=>{});
  $('#close').onclick = ()=>dialog.close();
  dialog.onclose = ()=>{
    video.pause();
    video.removeAttribute('src');
    video.load();
    image.removeAttribute('src');
  };
}
async function images(items, supported) {
  const files = [], save = $('#save');
  const previews = items.map((f,i)=>{
    const figure = element('figure'), full = element('button'), img = element('img'), down = element('a','下载');
    down.href = url(f);
    down.download = filename(f);
    img.alt = '图片 ' + (i+1);
    full.append(img,element('b',i+1));
    full.onclick = ()=>view(down.href,down.download);
    figure.append(full,down);
    $('#thumbs').append(figure);
    if (!supported) img.src = down.href;
    return {img,down};
  });
  if (!supported) return;
  const prepare = async () => {
    save.disabled = true;
    for (let i=files.length; i<items.length; i++) {
      save.textContent = '准备图片中 ' + i + '/' + items.length + '…';
      try {
        const file = await load(items[i]);
        previews[i].img.src = previews[i].down.href = URL.createObjectURL(file);
        files.push(file);
      } catch {
        save.textContent = '第 ' + (i+1) + ' 张加载中断，点此重试';
        save.disabled = false;
        save.onclick = prepare;
        return;
      }
    }
    $('#ready').textContent = '● ' + files.length + '/' + files.length + ' 张已就绪，分享面板中选「存储图像」';
    const bind = (button,batch,label)=>{
      if (!canShare(batch)) return fallback(button);
      button.textContent = label;
      button.hidden = button.disabled = false;
      button.onclick = ()=>share(button,batch,()=>button.classList.add('done'));
    };
    bind(save,files.slice(0,9),files.length<=9 ? '一键存全部 ' + files.length + ' 张图到相册' : '先存前 9 张');
    if (files.length>9) bind($('#second'),files.slice(9),'存剩余 ' + (files.length-9) + ' 张');
  };
  await prepare();
}
async function video(item, cover, supported) {
  const save = $('#save'), preview = $('#play img'), button = $('#cover');
  $('#movie').hidden = $('#extras').hidden = false;
  $('#download').href = url(item);
  $('#play').onclick = ()=>view($('#download').href, filename(item),true);
  $('#download').download = filename(item);
  button.hidden = !cover;
  if (cover) {
    preview.hidden = false;
    const a = element('a','下载封面图');
    a.id = 'coverFile';
    a.href = url(cover);
    a.download = filename(cover);
    a.hidden = true;
    button.after(a);
    const direct = () => { button.hidden = true; a.hidden = false; preview.src = a.href; };
    if (supported) load(cover).then(file=>{
      preview.src = a.href = URL.createObjectURL(file);
      button.disabled = false;
      button.onclick = () => share(button,[file],()=>{});
      if (!canShare([file])) direct();
    }).catch(direct);
    else direct();
  }
  $('#hint').textContent = '轻点预览，或下载原片';
  if (!supported) return;
  const prepare = async () => {
    save.disabled = true;
    save.textContent = '下载中 0%…';
    try {
      const file = await load(item,n=>{
        $('progress').value = n;
        save.textContent = '下载中 ' + n + '%…';
      });
      $('#download').href = URL.createObjectURL(file);
      if (!canShare([file])) return fallback(save);
      $('#hint').textContent = '已就绪，在分享面板选「存储视频」';
      save.textContent = '点我存视频到相册（已就绪）';
      save.classList.add('done');
      save.onclick = () => share(save,[file],()=>{});
    } catch {
      save.textContent = '下载中断，点此重试';
      save.onclick = prepare;
    } finally { save.disabled = false; }
  };
  if (item.size <= 15*1048576) return prepare();
  save.disabled = false;
  save.textContent = '加载视频准备保存（' + mb(item.size) + '）';
  save.onclick = prepare;
}
async function pickup() {
  const d = await request(base+'/meta');
  const items = d.media.filter(f=>f.role==='item'), movie = d.kind==='video';
  $('#kind').textContent = nameOf({...d,count:items.length});
  $('#left').textContent = days(d);
  $('#title').textContent = d.title;
  $('#count').textContent = [...d.title].length + ' / 20 字';
  for (const part of d.body.split(/(#[^\s#]+)/g)) {
    $('#body').append(part.startsWith('#') ? element('em',part) : part);
  }
  const count = [...d.body].length + ' 字 · ';
  $('#expand').textContent = count + '展开全文';
  $('#expand').onclick = () => $('#expand').textContent = count + ($('#body').classList.toggle('compact')?'展开全文':'收起');
  copyButton($('#copyTitle'),d.title,'标题');
  copyButton($('#copyBody'),d.body,'正文');
  $('#label').textContent = movie?'第 3 步 · 视频原片与封面':'第 3 步 · 配图（点开大图长按保存）';
  $('#size').textContent = (movie ? (items[0].mime==='video/mp4'?'MP4 · ':'MOV · ') : '') + mb(items.reduce((n,f)=>n+f.size,0));
  function archive() {
    $('#archive').textContent = d.archived?'已归档 · 撤销归档':'已发完，标记归档';
    $('#archive').classList.toggle('archived',d.archived);
  }
  archive();
  $('#archive').onclick = async () => {
    try {
      await request(base+(d.archived?'/unarchive':'/archive'),'POST');
      d.archived = !d.archived;
      archive();
    } catch(e) { failed(e); }
  };
  if (base.startsWith('/api/ui/')) {
    $('#remove').hidden = false;
    $('#remove').onclick = () => {
      if (confirm('确定删除这份内容和全部素材？')) request(base,'DELETE').then(()=>location.replace('/')).catch(failed);
    };
  }
  const supported = canShare([new File(['probe'],filename(items[0]),{type:items[0].mime})]);
  if (!supported) fallback($('#save'));
  else if (/MicroMessenger|Feishu|Lark/i.test(navigator.userAgent)) {
    $('#warn').hidden = false;
    $('#warn').textContent = '在微信或飞书里无法存入相册时，点右上角「用 Safari 打开」，也可单独下载。';
  }
  return movie ? video(items[0],d.media.find(f=>f.role==='cover'),supported) : images(items,supported);
}
const page = document.body.dataset.page;
Promise.resolve({login,list,pickup}[page]?.()).catch(failed);
