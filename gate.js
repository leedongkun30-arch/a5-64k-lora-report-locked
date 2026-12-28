'use strict';
(() => {
  const form = document.querySelector('form');
  const password = document.getElementById('password');
  const button = form.querySelector('button');
  const state = document.getElementById('state');
  const chinese = document.documentElement.lang.startsWith('zh');
  const message = (en, zh) => chinese ? zh : en;
  const utf8 = new TextEncoder();
  const text = new TextDecoder();
  const bytes = str => Uint8Array.from(atob(str), c => c.charCodeAt(0));
  const base = new URL('.', location.href);
  const read = async name => {
    const response = await fetch(new URL(name, base), {credentials:'omit',cache:'no-store'});
    if (!response.ok) throw Error('Fetch failed');
    return new Uint8Array(await response.arrayBuffer());
  };
  const decrypt = (key, file, label) => crypto.subtle.decrypt({
    name:'AES-GCM', iv:file.subarray(0,12), additionalData:utf8.encode(label)
  }, key, file.subarray(12));
  const error = msg => {
    state.className = 'error';
    state.textContent = msg;
    button.disabled = false;
  };
  if (!window.crypto?.subtle || !window.DecompressionStream) {
    error(message('Use a recent browser with HTTPS.','请使用支持 HTTPS 的新版浏览器。'));
    button.disabled = true;
    return;
  }
  button.disabled = false;
  form.addEventListener('submit',async event=>{
    event.preventDefault();
    if (button.disabled) return;
    button.disabled = true;
    state.className = '';
    state.textContent = message('Checking password…','正在验证密码…');
    const input = utf8.encode(password.value);
    password.value = '';
    try {
      const config = JSON.parse(text.decode(await read('bundle.json')));
      const material = await crypto.subtle.importKey('raw',input,'PBKDF2',false,['deriveKey']);
      input.fill(0);
      const key = await crypto.subtle.deriveKey({
        name:'PBKDF2', hash:'SHA-256', salt:bytes(config.salt), iterations:1000000
      },material,{name:'AES-GCM',length:256},false,['decrypt']);
      try {
        await decrypt(key,bytes(config.check),'unlock-v1');
      } catch {
        error(message('Incorrect password. Try again.','密码错误，请重试。'));
        password.focus();
        return;
      }
      state.textContent = message('Opening report…','正在打开报告…');
      const compressed = await decrypt(key,await read(config.id),'report-v1');
      const stream = new Blob([compressed]).stream().pipeThrough(new DecompressionStream('gzip'));
      const data = new Uint8Array(await new Response(stream).arrayBuffer());
      const start = 4+new DataView(data.buffer).getUint32(0);
      const {entries,attachments} = JSON.parse(text.decode(data.subarray(4,start)));
      const file = path=>{
        const [offset,size] = entries[path];
        return data.subarray(start+offset,start+offset+size);
      };
      const urls = new Map();
      const asset = path=>{
        if (!urls.has(path)) urls.set(path,URL.createObjectURL(new Blob([file(path)],{type:entries[path][2]})));
        return urls.get(path);
      };
      async function download(link,name,zh) {
        if (link.dataset.busy) return;
        link.dataset.busy = '1';
        const previous = link.innerHTML;
        link.textContent = zh ? '正在下载…' : 'Downloading…';
        try {
          const id = attachments[name];
          const payload = await decrypt(key,await read(id),id);
          const a = document.createElement('a');
          a.href = URL.createObjectURL(new Blob([payload],{type:'application/zip'}));
          a.download = name.split('/').pop();
          document.body.append(a);
          a.click();
          a.remove();
          setTimeout(()=>URL.revokeObjectURL(a.href),60000);
        } catch {
          alert(zh ? '下载失败，请重试。' : 'Download failed. Please try again.');
        } finally {
          link.innerHTML = previous;
          delete link.dataset.busy;
        }
      }
      function display(zh,hash) {
        const name = zh ? 'index-zh.html' : 'index.html';
        const parsed = new DOMParser().parseFromString(text.decode(file(name)), 'text/html');
        parsed.querySelectorAll('script[src], link[rel=stylesheet]').forEach(el=>el.remove());
        const style = parsed.createElement('style');
        style.textContent = text.decode(file('styles.css'));
        parsed.head.append(style);
        for (const img of parsed.images) img.src = asset(img.getAttribute('src'));
        for (const a of parsed.querySelectorAll('a[href]')) {
          const path = a.getAttribute('href');
          if (path in attachments) {
            a.setAttribute('href','#');
            a.removeAttribute('download');
            a.removeAttribute('target');
            a.dataset.package = path;
          } else if (path in entries && !path.endsWith('.html')) {
            a.setAttribute('href',asset(path));
            if (a.hasAttribute('download') || /\.(json|csv|md)$/.test(path)) a.setAttribute('download',path.split('/').pop());
          }
        }
        const lock = parsed.querySelector('.language-switch form');
        const lockButton = lock.querySelector('button');
        lockButton.type = 'button';
        lock.removeAttribute('action');
        const uri = new URL(name,base);
        uri.hash = hash;
        history.replaceState(null,'',uri);
        document.open();
        document.write('<!doctype html>\n'+parsed.documentElement.outerHTML);
        document.close();
        document.querySelector('.language-switch button').onclick=()=>{
          urls.forEach(url=>URL.revokeObjectURL(url));
          location.reload();
        };
        document.querySelectorAll('a[data-package]').forEach(a=>a.onclick=e=>{
          e.preventDefault();
          download(a,a.dataset.package,zh);
        });
        document.querySelectorAll('.language-switch a').forEach(a=>a.onclick=e=>{
          e.preventDefault();
          if (!a.hasAttribute('aria-current')) display(!zh,a.hash);
        });
        const script=document.createElement('script');
        const source=text.decode(file('app.js')).replace(/(\.(?:href|src)\s*=\s*)(fwd|bwd);/g,'$1resolveAsset($2);');
        const paths=Object.fromEntries(Object.keys(entries).filter(p=>p.endsWith('.svg')).map(p=>[p,asset(p)]));
        script.textContent='(()=>{const paths='+JSON.stringify(paths)+';const resolveAsset=path=>paths[path];\n'+source+'\n})();';
        document.body.append(script);
        const anchor = document.getElementById(hash.slice(1));
        if (anchor) anchor.scrollIntoView({behavior:'instant'});
        else scrollTo({top:0,behavior:'instant'});
        addEventListener('pageshow',event=>{if(event.persisted) location.reload()});
      }
      display(chinese,location.hash);
    } catch {
      error(message('Could not load the report. Reload and try again.','加载失败，请刷新后重试。'));
    }
  });
})();
