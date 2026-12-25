import concurrent.futures
import contextlib
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import resource
import secrets
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
import app
import auth
import cleanup
import db
import media

PNG = b"\x89PNG\r\n\x1a\n" + b"x"*90
MP4 = b"\x00\x00\x00\x20ftypisom" + b"x"*80
API = "/api/v1/drops"
UI = "/api/ui"
DATA = dict(title="五张图",body="第一段\n\n第二段 #标签",kind="images")
IMG = "/media?role=item&order=0&filename=a.png"


class Service(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.cfg, self.receipt = auth.generate()
        self.server = app.Server(self.root,self.cfg,0)
        self.addCleanup(self.server.server_close)
        self.addr = self.server.server_address
        self.token = self.receipt['uploadToken']
        self.headers = {"Authorization":"Bearer "+self.token}
        self.auth = {}
        t = threading.Thread(target=self.server.serve_forever,args=(0.02,),daemon=True)
        t.start()
        self.addCleanup(self.server.shutdown)

    def req(self,path,method="GET",body=None,status=200,h=None):
        headers = dict((self.headers if path.startswith(API) else self.auth) if h is None else h)
        if isinstance(body,dict):
            headers["Content-Type"]="application/json"
            body=json.dumps(body).encode()
        if body is not None:
            headers.setdefault("Content-Type","application/octet-stream")
        c = http.client.HTTPConnection(*self.addr,timeout=30)
        with contextlib.closing(c):
            c.request(method,path,body,headers)
            r = c.getresponse()
            data = r.read()
            self.response = r.headers
            self.assertEqual(r.status,status, path.split('/')[1])
            self.assertEqual(r.headers['X-Robots-Tag'],'noindex, nofollow, noarchive')
            self.assertEqual(r.headers['Referrer-Policy'],'no-referrer')
            if r.headers.get_content_type() == "application/json" and data:
                return json.loads(data)
            return data

    def create(self, **kw):
        d = self.req(API,"POST",{**DATA,**kw})
        self.assertRegex(d['shareToken'],r'^[A-Za-z0-9_-]{43}$')
        self.assertEqual(d['url'],app.BASE+'/p/'+d['shareToken'])
        return API+'/'+d['id'], '/p/'+d['shareToken']

    def ready(self):
        url,p = self.create()
        fid = self.req(url+IMG,"POST",PNG)['id']
        info = self.req(url+"/finalize","POST")
        self.assertEqual(info['url'],app.BASE+p)
        self.assertEqual((info['mediaCount'],info['totalBytes']),(1,len(PNG)))
        return url,p,fid

    def login(self):
        self.req(UI+'/login','POST',dict(passcode=self.receipt['passcode']))
        cookie = self.response['Set-Cookie']
        for value in ('md_sess=', 'Secure','HttpOnly','SameSite=Lax','Path=/','Max-Age=2592000'):
            self.assertIn(value,cookie)
        self.auth = {"Cookie":cookie.split(';')[0]}

    def test_auth_matrix(self):
        self.assertEqual(self.req('/api/health'),{'ok':True})
        self.assertIn(b'Disallow: /',self.req('/robots.txt'))
        self.assertIn(b'data-page="login"',self.req('/',status=401))
        for suffix,method in [('',"POST"),('/x/media','POST'),('/x/finalize','POST'),('/x','DELETE')]:
            for bad in ({},{"Authorization":"Bearer "+secrets.token_hex(32)},{"Authorization":self.token}):
                self.req(API+suffix,method,status=401,h=bad)
        for path,method in [('/drops','GET'),('/drops/x/archive','POST'),('/drops/x/unarchive','POST'),
                            ('/drops/x','DELETE'),('/logout','POST')]:
            self.req(UI+path,method,status=401)
        self.req('/p/'+'x'*43,status=404)

    def test_login_limit_session_and_delete(self):
        for i in range(5):
            self.req(UI+'/login','POST',dict(passcode='bad'),401 if i<4 else 429)
        self.req(UI+'/login','POST',dict(passcode=self.receipt['passcode']),429)
        with patch('auth.time.time',return_value=db.now()+901):
            self.login()
        self.req('/',status=401,h={'Cookie':self.auth['Cookie']+'1'})
        with patch('auth.time.time',return_value=db.now()+auth.MONTH+1000):
            self.req('/',status=401)
        self.req('/')
        url,p,fid = self.ready()
        path = UI+'/drops/'+url.split('/')[-1]
        self.assertNotIn('share',json.dumps(self.req(UI+'/drops')))
        self.req(path+'/meta')
        self.assertEqual(self.req(path+'/media/'+fid),PNG)
        self.req(path+'/archive','POST',status=403,h={**self.auth,'Origin':'https://invalid.example'})
        for action in ('archive','unarchive'):
            self.req(path+'/'+action,'POST')
        self.req(path,'DELETE')
        self.req(p,status=404)
        self.req(UI+'/logout','POST')
        self.assertIn('Max-Age=0',self.response['Set-Cookie'])

    def test_private_scope_and_storage(self):
        with contextlib.redirect_stderr(io.StringIO()) as logs:
            url,p,fid = self.ready()
            _,other,fid2 = self.ready()
            self.req(p)
            self.req(p+'/media/'+fid2,status=404)
            self.req(other+'/media/'+fid,status=404)
            self.req(p,'DELETE',status=404)
            for action in ['archive','unarchive']:
                self.req(p+'/'+action,'POST')
                self.assertEqual(self.req(p+'/meta')['archived'],action=='archive')
            self.req(url+IMG,'POST',PNG,404)
            with db.connect(self.root) as conn:
                self.assertEqual(conn.execute('pragma journal_mode').fetchone()[0],'wal')
                self.assertEqual(conn.execute('select share_token_hash from drops order by rowid').fetchone()[0],auth.digest(p[3:]))
                self.assertEqual(conn.execute('select sha256 from media').fetchone()[0],hashlib.sha256(PNG).hexdigest())
            self.assertNotIn(p[3:].encode(),(self.root/'drops.db').read_bytes())
            self.req(url,'DELETE')
            for suffix in ('','/meta','/media/'+fid):
                self.req(p+suffix,status=404)
            self.req(p+'/archive','POST',status=404)
        self.assertEqual(logs.getvalue(),'')

    def test_encrypted_storage_and_range_authentication(self):
        from cryptography.exceptions import InvalidTag
        url, pickup = self.create()
        payload = PNG + os.urandom(2 * media.CHUNK)
        fid = self.req(url + IMG, "POST", payload)["id"]
        self.req(url + "/finalize", "POST")
        path = self.root / "media" / url.split("/")[-1] / fid
        stored = path.read_bytes()
        self.assertNotIn(PNG, stored)
        with db.connect(self.root) as conn:
            title, body = conn.execute("SELECT title, body FROM drops").fetchone()
            self.assertNotIn(DATA["title"].encode(), title)
            self.assertNotIn(DATA["body"].encode(), body)
        start, end = media.CHUNK - 1, media.CHUNK + 12
        self.assertEqual(self.req(pickup + "/media/" + fid, status=206,
                                  h={"Range": f"bytes={start}-{end}"}), payload[start:end+1])
        mutated = bytes([stored[0] ^ 1]) + stored[1:]
        for data, name in ((mutated, fid), (stored, "other")):
            with self.assertRaises(InvalidTag):
                list(media.blocks(io.BytesIO(data), self.server.cipher, name, len(payload), 0, end))

    def test_files_and_ranges(self):
        url,p = self.create(kind='video')
        self.req(url+IMG.replace('item','cover'),'POST',PNG)
        self.req(url+'/finalize','POST',status=400)
        fid = self.req(url+IMG.replace('png','mp4'),'POST',MP4)['id']
        self.req(url+'/finalize','POST')
        file = p+'/media/'+fid
        for spec,expected in [('0-3',MP4[:4]),('4-',MP4[4:]),('-3',MP4[-3:]),('1-999',MP4[1:])]:
            self.assertEqual(self.req(file,status=206,h={'Range':'bytes='+spec}),expected)
            self.assertIn('bytes ',self.response['Content-Range'])
            self.assertEqual(self.response['Content-Security-Policy'],"default-src 'none'")
            self.assertEqual(self.response['Cache-Control'],'private, max-age=3600')
        for invalid in ('-0','9-3','1000-','0-1,2-3'):
            self.req(file,status=416,h={'Range':'bytes='+invalid})
        self.req(file,'HEAD')
        self.assertEqual(int(self.response['Content-Length']),len(MP4))

    def test_types_traversal_and_count(self):
        url,p = self.create()
        for name in ('../a.png','..%2Fa.png','a.sh','a.svg','a.html','a.js','a.mp4','a%00.png','a%5Cb.png'):
            self.req(url+IMG.replace('a.png',name),'POST',PNG,400)
        for data in (b'<script>x</script>',b'<svg>',b'#!/bin/bash',MP4):
            self.req(url+IMG,'POST',data,400)
        self.req(url+IMG,'POST',PNG,400,h={**self.headers,'Content-Type':'text/html'})
        for i in range(19):
            self.req(url+IMG.replace('order=0','order='+str(i)),'POST',PNG,413 if i==18 else 200)
        self.req(p,status=404)
        self.req(url+'/finalize','POST')
        self.assertEqual(len(self.req(p+'/meta')['media']),18)
        for mime,data in [('image/jpeg',b'\xff\xd8\xff'),('image/webp',b'RIFF1234WEBP'),
                          ('video/quicktime',MP4.replace(b'isom',b'qt  '))]:
            self.assertTrue(media.matches(mime,data))

    def test_cleanup(self):
        url,p,fid = self.ready()
        _,live,fid2 = self.ready()
        old,_ = self.create()
        self.req(old+IMG,'POST',PNG)
        key = url.split('/')[-1]
        with db.connect(self.root) as conn:
            conn.execute('update drops set expires=0 where id=?',(key,))
            conn.execute("update drops set created=0 where status='draft'")
        self.req(p,status=404)
        (self.root/'media'/'orphan.part').touch()
        for _ in range(2):
            cleanup.cleanup(self.root)
        self.assertEqual(self.req(live+'/media/'+fid2),PNG)
        self.assertEqual(len(list((self.root/'media').iterdir())),1)
        self.assertFalse((self.root/'media'/key).exists())
        with db.connect(self.root) as conn:
            self.assertEqual(conn.execute("select count(*) from drops where status='expired'").fetchone()[0],2)
            conn.execute('update drops set removed=1 where removed is not null')
        cleanup.cleanup(self.root)
        with db.connect(self.root) as conn:
            self.assertEqual(conn.execute("select count(*) from drops").fetchone()[0],1)

    def test_limits_interruption_and_concurrency(self):
        for ttl in (0,31,1.5,True):
            self.req(API,'POST',dict(DATA,ttlDays=ttl),400)
        url,p = self.create(ttlDays=30)
        self.req(url+IMG,'POST',PNG,413,h={**self.headers,'Content-Length':str(20*db.MB+1)})
        video,_ = self.create(kind='video')
        self.req(video+IMG.replace('png','mp4'),'POST',MP4,413,h={**self.headers,'Content-Length':str(180*db.MB+1)})
        with patch.object(db,'RESERVE',10**17):
            self.req(API,'POST',DATA,507)
            self.req(url+IMG,'POST',PNG,507)
        with socket.create_connection(self.addr) as sock:
            sock.sendall((f'POST {url+IMG} HTTP/1.0\r\nAuthorization: Bearer {self.token}\r\nContent-Length: 9999\r\n'
                          'Content-Type: application/octet-stream\r\n\r\n').encode()+PNG)
            sock.shutdown(socket.SHUT_WR)
            self.assertIn(b'400',sock.recv(100))
        self.assertFalse(list(self.root.rglob('*.part')))
        other,_=self.create()
        def post(u):
            with contextlib.closing(http.client.HTTPConnection(*self.addr)) as c:
                c.request('POST',u+IMG,PNG,{**self.headers,'Content-Type':'application/octet-stream'})
                return c.getresponse().status
        with patch.object(db,'LIMIT',len(PNG)),concurrent.futures.ThreadPoolExecutor(2) as pool:
            self.assertEqual(sorted(pool.map(post,[url,other])),[200,507])
            self.req(API,'POST',DATA,507)

    def test_180mb_stream(self):
        url,p = self.create(kind='video')
        n = 180*db.MB
        with tempfile.TemporaryFile() as f:
            f.write(MP4)
            f.truncate(n)
            f.seek(0)
            self.req(url+IMG.replace('png','mp4'),'POST',f,h={**self.headers,'Content-Length':str(n)})
        self.req(url+IMG.replace('item','cover'),'POST',PNG,413)
        self.assertEqual(self.req(url+'/finalize','POST')['totalBytes'],n)
        peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        mb = peak/(db.MB if sys.platform=='darwin' else 1024)
        print(f"180 MiB upload, process peak RSS {mb:.2f} MiB")
        self.assertLess(mb,256)

    def test_credentials_and_sliding_window(self):
        path=self.root/'secrets.json'
        path.write_text(json.dumps(self.cfg))
        with patch.dict(os.environ,{'CREDENTIALS_DIRECTORY':str(self.root)}):
            path.chmod(0o644)
            with self.assertRaises(ValueError):
                auth.credentials()
            path.chmod(0o600)
            self.assertEqual(auth.credentials(),self.cfg)
        bad={'passcode':'bad'}
        for i in range(4):
            self.req(UI+'/login','POST',bad,401)
        with patch('auth.time.time',return_value=db.now()+601):
            self.req(UI+'/login','POST',bad,401)
            self.login()
            for i in range(5):
                self.req(UI+'/login','POST',bad,401 if i<4 else 429)
            self.req(UI+'/login','POST',bad,401,h={'X-Real-IP':'127.0.0.2'})

    def test_public_and_session_same_archive_state(self):
        self.login()
        url,p,fid=self.ready()
        self.req(p+'/archive','POST')
        self.assertTrue(self.req(UI+'/drops')['drops'][0]['archived'])
        self.req(UI+'/drops/'+url.split('/')[-1]+'/unarchive','POST')
        self.assertFalse(self.req(p+'/meta')['archived'])
        self.req(p+'/media/../'+fid,status=404)
        self.req('/static/../app.py',status=404)
        self.req('/p/'+'A'*43+'/archive','POST',status=404)
        self.assertIn(b'data-page="login"',self.req('/api/ui/drops/'+url.split('/')[-1],status=401,h={}))
        self.assertEqual(self.req('/api/ui/drops/'+url.split('/')[-1]+'/meta',status=401,h={}),{'ok':False})

    def test_cli(self):
        config = self.root/'.config/mobile-drop/config.json'
        config.parent.mkdir(parents=True)
        config.write_text(json.dumps({'baseUrl':'http://127.0.0.1:'+str(self.addr[1]),'uploadToken':'not-a-real-upload-key'}))
        file = self.root/'a.png'
        file.write_bytes(PNG)
        args = ['node',HERE/'cli/mobile-drop.mjs','push','--title','标题','--body','正文','--media',file]
        def run(extra=(),fail=True,**env):
            r = subprocess.run(args+list(extra),capture_output=True,text=True,timeout=20,
                               env={'HOME':str(self.root),'PATH':os.environ['PATH'],'MOBILE_DROP_TOKEN':self.token,**env})
            self.assertEqual(bool(r.returncode),fail,r.stderr)
            self.assertNotIn(self.token,r.stderr)
            return r.stderr if fail else r.stdout
        config.chmod(0o644)
        self.assertIn('0600',run())
        config.chmod(0o600)
        self.assertIn('密钥',run(MOBILE_DROP_TOKEN=secrets.token_hex(32)))
        self.assertIn('有效期',run(['--ttl-days','31']))
        self.assertIn('不存在',run(['--media',self.root/'missing.png']))
        with patch.object(db,'LIMIT',0):
            self.assertIn('空间不足',run())
        self.assertEqual(json.loads(run(['--media',file,'--json'],False))['mediaCount'],2)
        with file.open('wb') as out:
            out.truncate(181*db.MB)
        self.assertIn('20 MB',run())
        movie=file.with_suffix('.mp4')
        file.rename(movie)
        args[-1]=movie
        self.assertIn('180 MB',run())
        movie.write_bytes(MP4)
        config.write_text('{}')
        env=dict(MOBILE_DROP_URL='http://127.0.0.1:'+str(self.addr[1]),MOBILE_DROP_TOKEN=self.token)
        self.assertTrue(run(fail=False,**env).startswith(app.BASE+'/p/'))
        self.assertIn('安全',run(MOBILE_DROP_URL='http://example.invalid',MOBILE_DROP_TOKEN=self.token))

    def test_cli_large_boundary_and_invalid_files(self):
        movie=self.root/'demo.mp4'
        args=['node',HERE/'cli/mobile-drop.mjs','push','--title','标题','--body','正文','--media',movie,'--json']
        env=dict(HOME=str(self.root),PATH=os.environ['PATH'],MOBILE_DROP_TOKEN=self.token,
                 MOBILE_DROP_URL='http://127.0.0.1:'+str(self.addr[1]))
        movie.write_bytes(b'<svg></svg>')
        r=subprocess.run(args,capture_output=True,text=True,timeout=20,env=env)
        self.assertNotEqual(r.returncode,0)
        with db.connect(self.root) as conn:
            self.assertFalse(conn.execute("select id from drops where removed is null").fetchone())
        with movie.open('wb') as f:
            f.write(MP4)
            f.truncate(180*db.MB)
        r=subprocess.run(args,capture_output=True,text=True,timeout=60,env=env)
        self.assertEqual(r.returncode,0,r.stderr)
        self.assertEqual(json.loads(r.stdout)['totalBytes'],180*db.MB)


    def test_pending_cleanup_parallel_and_limit(self):
        import time
        url,p=self.create()
        for i in range(17):
            self.req(url+IMG.replace('order=0',f'order={i}'),'POST',PNG)
        slow=IMG.replace('order=0','order=17')
        data=PNG + bytes(2*media.CHUNK)
        with socket.create_connection(self.addr,timeout=4) as s:
            s.sendall((f"POST {url+slow} HTTP/1.0\r\nAuthorization: Bearer {self.token}\r\n"
                       f"Content-Length: {len(data)}\r\nContent-Type: application/octet-stream\r\n\r\n").encode()
                      + data[:media.CHUNK])
            for _ in range(200):
                with db.connect(self.root) as conn:
                    if db.reserved(conn)==len(data):
                        break
                time.sleep(.005)
            else:
                self.fail('no reservation')
            start=time.monotonic()
            other,_=self.create()
            elapsed=time.monotonic()-start
            self.assertLess(elapsed,1)
            self.req(url+IMG.replace("order=0","order=18"),"POST",PNG,413)
            self.req(url+'/finalize','POST',status=409)
            self.req(url,'DELETE',status=409)
            with patch.object(db,'LIMIT',len(data)+17*len(PNG)):
                self.req(other+IMG,'POST',PNG,507)
                self.req(API,'POST',DATA,507)
            subprocess.run([sys.executable,'-B',HERE/'cleanup.py'],check=True,timeout=3,
                           env={**os.environ,'MOBILE_DROP_DATA':str(self.root)})
            self.assertEqual(len(list(self.root.rglob('*.part'))),1)
            s.sendall(data[media.CHUNK:])
            self.assertEqual(s.recv(80).split()[1],b'200')
        self.assertEqual(self.req(url+'/finalize','POST')['mediaCount'],18)
        cleanup.cleanup(self.root)
        items=self.req(p+'/meta')['media']
        for i,item in enumerate(items):
            self.assertEqual(self.req(p+'/media/'+item['id']),data if i==17 else PNG)
        print('PASS slow upload concurrent creation %.4fs, 19th blocked, separate cleanup retained 18 files'%elapsed)

    def test_charge_until_registration_and_cleanup(self):
        url,p=self.create()
        other,_=self.create()
        entered,release=threading.Event(),threading.Event()
        sync=os.fsync
        def hold(fd):
            sync(fd)
            entered.set()
            if not release.wait(5): raise TimeoutError()
        with patch.object(db,'LIMIT',len(PNG)),patch.object(media.os,'fsync',side_effect=hold), concurrent.futures.ThreadPoolExecutor(1) as pool:
            pending=pool.submit(self.req,url+IMG,'POST',PNG)
            try:
                self.assertTrue(entered.wait(3))
                cleanup.cleanup(self.root)
                self.req(other+IMG,'POST',PNG,507)
            finally:
                release.set()
            pending.result()
            self.req(url+'/finalize','POST')
            with db.connect(self.root) as conn:
                conn.execute('update drops set expires=0 where id=?',(url.split('/')[-1],))
            self.req(p,status=404)
            self.req(other+IMG,'POST',PNG,507)
            cleanup.cleanup(self.root)
            self.req(other+IMG,'POST',PNG)
        with db.connect(self.root) as conn:
            self.assertEqual(db.used(conn),len(PNG))
            self.assertFalse(db.reserved(conn))

    def test_failed_upload_and_crash_reclaim(self):
        url,p=self.create()
        key=url.split('/')[-1]
        with patch.object(db,'LIMIT',len(PNG)):
            with patch('media.os.fsync',side_effect=OSError(28,'disk')):
                self.req(url+IMG,'POST',PNG,507)
            self.assertFalse(list(self.root.rglob('*.part')))
            with db.lock(self.root) as conn:
                self.assertEqual(db.used(conn),0)
                conn.execute('INSERT INTO pending VALUES(?,?,?,?,?)',('lost',key,'item',0,len(PNG)))
                (self.root/'media'/key/'lost').write_bytes(PNG)
            self.req(url+IMG.replace('order=0','order=1'),'POST',PNG,507)
            cleanup.cleanup(self.root)
            self.req(url+IMG,'POST',PNG)
            self.assertFalse((self.root/'media'/key/'lost').exists())

    def test_restart_random_tokens_and_origin(self):
        code=self.receipt['passcode']
        token=secrets.token_urlsafe(32)
        self.cfg['upload_token_hash']=auth.digest(token)
        self.headers={'Authorization':'Bearer '+token}
        url,p=self.create(kind='video')
        self.req(url+'/media?role=cover&filename=100%25real.jpg','POST',b'\xff\xd8\xff')
        self.req(url+IMG.replace('a.png','%E6%B5%B7%25.mp4'),'POST',MP4)
        self.req(UI+'/login','POST',{'passcode':code},403,h={'Sec-Fetch-Site':'cross-site'})
        for i in range(5):
            self.req(UI+'/login','POST',{'passcode':'bad'},401 if i<4 else 429)
        self.server.shutdown()
        self.server.server_close()
        server=app.Server(self.root,self.cfg,0,origin='http://127.0.0.1:8032')
        self.addr=server.server_address
        threading.Thread(target=server.serve_forever,args=(0.02,),daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.req(UI+'/login','POST',{'passcode':code},429,h={'Origin':server.origin})
        self.req(UI+'/login','POST',{'passcode':code},403,h={'Origin':'http://127.0.0.1:8033'})
        self.req(UI+'/login','POST',{'passcode':code},200,h={'Origin':server.origin,'X-Real-IP':'127.0.0.2'})
        self.req(url+'/finalize','POST',status=400,h={**self.headers,'X-Share-Token':'A'*43})
        result=self.req(url+'/finalize','POST',h={**self.headers,'X-Share-Token':p[3:]})
        self.assertTrue(result['url']==app.BASE+p)
        self.req(p+'/meta')
        self.assertFalse(any(p[3:].encode() in f.read_bytes() for f in self.root.glob('drops.db*')))

    def test_cli_symlink_config_and_cleanup(self):
        tool=self.root/'mobile-drop'
        tool.symlink_to(HERE/'cli/mobile-drop.mjs')
        file=self.root/'100%真实.png'
        file.write_bytes(PNG)
        cfg=self.root/'config'
        token=secrets.token_urlsafe(32)
        self.cfg['upload_token_hash']=auth.digest(token)
        env={'PATH':os.environ['PATH'],'HOME':str(self.root),'MOBILE_DROP_TOKEN':token}
        cfg.write_text(json.dumps({'baseUrl':'http://127.0.0.1:'+str(self.addr[1])}))
        def run(ok):
            r=subprocess.run(['node',tool,'push','--title','标题','--body','正文','--media',file,'--config',cfg],
                             env=env,capture_output=True,text=True,timeout=10)
            self.assertEqual(r.returncode==0,ok,r.stderr)
            self.assertTrue(not ok or r.stdout.startswith(app.BASE+'/p/'))
        cfg.chmod(0o400)
        run(False)
        cfg.chmod(0o600)
        run(True)
        with patch.object(db,'LIMIT',len(PNG)+1):
            run(False)
        with db.connect(self.root) as conn:
            self.assertEqual(conn.execute("select count(*) from drops where status='draft'").fetchone()[0],0)

    def test_cleanup_snapshot_then_second_upload(self):
        url,p=self.create()
        first=self.req(url+IMG,'POST',PNG)['id']
        entered,release=threading.Event(),threading.Event()
        original=Path.iterdir
        def gated(path):
            if path==self.root/'media':
                entered.set()
                if not release.wait(4): raise TimeoutError()
            return original(path)
        with patch.object(Path,'iterdir',gated),concurrent.futures.ThreadPoolExecutor(2) as pool:
            cleaning=pool.submit(cleanup.cleanup,self.root)
            self.assertTrue(entered.wait(2))
            upload=pool.submit(self.req,url+IMG.replace('order=0','order=1'),'POST',PNG)
            try:
                with self.assertRaises(concurrent.futures.TimeoutError):
                    upload.result(timeout=.15)
            finally:
                release.set()
            cleaning.result()
            second=upload.result()['id']
        self.assertEqual(self.req(url+'/finalize','POST')['mediaCount'],2)
        for fid in [first,second]:
            self.assertEqual(self.req(p+'/media/'+fid),PNG)

    def test_failed_disk_delete_retains_usage(self):
        url,p,_=self.ready()
        with patch.object(db,'LIMIT',len(PNG)):
            with patch.object(db.shutil,'rmtree',side_effect=OSError()):
                self.req(url,'DELETE',status=500)
            self.req(p,status=404)
            self.req(API,'POST',DATA,507)
            cleanup.cleanup(self.root)
            self.create()

    def test_official_cli_capacity_error_after_create(self):
        video=self.root/'录制样片.mp4'
        with video.open('wb') as f:
            f.write(MP4)
            f.truncate(3*db.MB)
        env=dict(HOME=str(self.root),PATH=os.environ['PATH'],MOBILE_DROP_TOKEN=self.token,
                 MOBILE_DROP_URL='http://127.0.0.1:'+str(self.addr[1]))
        with patch.object(db,'LIMIT',db.MB):
            r=subprocess.run(['node',HERE/'cli/mobile-drop.mjs','push','--title','片段','--body','正文','--media',video],
                             capture_output=True,text=True,timeout=10,env=env)
        self.assertNotEqual(r.returncode,0)
        self.assertIn('空间不足',r.stderr)
        with db.connect(self.root) as conn:
            self.assertFalse(conn.execute("select id from drops where removed is null").fetchone())
