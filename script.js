const $=s=>document.querySelector(s),$$=s=>[...document.querySelectorAll(s)];
const b64=u=>{let s='';for(const c of u)s+=String.fromCharCode(c);return btoa(s)},un=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
let db,V,K,E=[],cur,ver=0,done=0,timer,chain=Promise.resolve(),month=new Date(),day;

const openDB=()=>new Promise((ok,no)=>{const r=indexedDB.open('my-journal',1);r.onupgradeneeded=()=>r.result.createObjectStore('v');r.onsuccess=()=>ok(r.result);r.onerror=()=>no(r.error)});
const getRec=()=>new Promise((ok,no)=>{const r=db.transaction('v').objectStore('v').get('j');r.onsuccess=()=>ok(r.result);r.onerror=()=>no(r.error)});
// expect = revision we last saw; stops a second tab overwriting newer writing
const putRec=(rec,expect)=>new Promise((ok,no)=>{const t=db.transaction('v','readwrite'),s=t.objectStore('v'),g=s.get('j');g.onsuccess=()=>{if(expect!==null&&(g.result?.rev||0)!==expect)t.abort();else s.put(rec,'j')};t.oncomplete=ok;t.onabort=t.onerror=()=>no(Error('save failed'))});

async function derive(secret,salt){
 const m=await crypto.subtle.importKey('raw',new TextEncoder().encode(secret),'PBKDF2',false,['deriveKey']);
 return crypto.subtle.deriveKey({name:'PBKDF2',hash:'SHA-256',salt,iterations:600000},m,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
}
async function decrypt(rec,key){return JSON.parse(new TextDecoder().decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:un(rec.iv)},key,un(rec.data))))}
async function seal(key,salt,type,rev){
 const iv=crypto.getRandomValues(new Uint8Array(12));
 const data=await crypto.subtle.encrypt({name:'AES-GCM',iv},key,new TextEncoder().encode(JSON.stringify(E)));
 return{app:'my-journal',type,rev,salt:b64(salt),iv:b64(iv),data:b64(new Uint8Array(data))};
}

/* lock screen */
let type='pattern',dots=[],drawing=false,answer;
for(let i=0;i<9;i++){const d=document.createElement('button');d.type='button';d.className='dot';d.dataset.i=i;d.setAttribute('aria-label','Dot '+(i+1));$('#pad').append(d)}
function addDot(d){if(!d?.classList.contains('dot')||dots.includes(d.dataset.i))return;dots.push(d.dataset.i);d.classList.add('on');$('#line').setAttribute('points',dots.map(i=>`${i%3*80+40},${(i/3|0)*80+40}`).join(' '))}
function clearLock(){dots=[];$$('.dot').forEach(d=>d.classList.remove('on'));$('#line').setAttribute('points','');$('#secret').value=''}
$('#pad').onpointerdown=e=>{e.preventDefault();drawing=true;e.target.releasePointerCapture(e.pointerId);addDot(e.target)};
$('#pad').onpointermove=e=>{if(drawing)addDot(document.elementFromPoint(e.clientX,e.clientY))};
onpointerup=()=>drawing=false;
$('#pad').onclick=e=>{if(e.detail===0)addDot(e.target)}; // keyboard
function setType(t){type=t;clearLock();$('#secret').type=t==='hint'?'text':'password';$('#pad').hidden=t!=='pattern';$('#secret').hidden=t==='pattern';$('#secret').inputMode=t==='pin'?'numeric':'text';$('#secret').placeholder=t==='hint'?'A clue only you understand':t==='pin'?'At least 4 digits':'At least 8 characters';$$('#types button').forEach(b=>b.classList.toggle('main',b.dataset.t===t))}
$$('#types button').forEach(b=>b.onclick=()=>setType(b.dataset.t));
$('#clear').onclick=clearLock;
function ask(title,text,fixed,cancel,err='',hint){
 $('#forgot').hidden=hint===undefined;$('#forgot').textContent='Forgot your password?';$('#hintText').textContent='';$('#gImport').hidden=!!K;
 $('#forgot').onclick=()=>{const open=!$('#hintText').textContent;$('#hintText').textContent=open?'Hint: '+hint:'';$('#forgot').textContent=open?'Hide hint':'Forgot your password?'};
 $('#app').hidden=true;$('#gate').hidden=false;$('#gTitle').textContent=title;$('#gText').textContent=text;$('#err').textContent=err;
 $('#types').hidden=!!fixed;$('#cancel').hidden=!cancel;setType(fixed||type);$('#secret').focus();
 return new Promise(r=>answer=r);
}
$('#cancel').onclick=()=>{clearLock();answer(null)};
$('#form').onsubmit=e=>{e.preventDefault();const s=type==='pattern'?dots.join(''):$('#secret').value;clearLock();answer({secret:s,type})};

const weak=(t,s)=>t==='pin'?/^(\d)\1+$/.test(s)||'01234567890'.includes(s)||'9876543210'.includes(s)||['1212','1122','2580','6969'].includes(s):t==='pattern'?['01258','03678','01246','21036','67852','012345','012543'].includes(s):/^(.)\1+$|password|qwerty|12345|iloveyou/i.test(s);
async function createLock(cancel,title,text){
 let err='';
 for(;;){
  const a=await ask(title||'Create your lock',text||'Choose a method. A long password is by far the strongest.',null,cancel,err);
  if(!a)return;
  const bad=a.type==='pattern'?a.secret.length<5&&'Connect at least 5 dots.':a.type==='pin'?!/^\d{4,}$/.test(a.secret)&&'Use at least 4 digits.':a.secret.length<8&&'Use at least 8 characters.';
  if(bad){err=bad;continue}
  if(weak(a.type,a.secret)&&!confirm('That is very easy to guess. Use it anyway?'))continue;
  $('#go').textContent='Continue';
  const pending=ask('Confirm it','Enter the same lock again.',a.type,true);if(V?.data&&!title)$('#go').textContent='Save changes';
  const b=await pending;$('#go').textContent='Continue';
  if(!b){if(cancel)return;err='';continue}
  if(b.secret===a.secret){const salt=crypto.getRandomValues(new Uint8Array(16));return{salt,type:a.type,secret:a.secret,key:await derive(a.secret,salt)}}
  err='Those did not match. Try again.';
 }
}
async function unlock(rec,title,cancel){
 let err='';
 for(;;){
  const a=await ask(title,'Enter your lock to open these pages.',rec.type,cancel,err);
  if(!a)return;
  try{const key=await derive(a.secret,un(rec.salt));return{key,entries:await decrypt(rec,key)}}catch{err='That did not unlock it. Try again.'}
 }
}

/* saving */
function status(t){$('#status').textContent=t}
function save(){
 clearTimeout(timer);const s=S;
 chain=chain.catch(()=>{}).then(async()=>{
  const v=ver;if(v===done)return status('Saved');
  if(s?.key)s.x.lock={...s.x.lock,...await enc(s.key,{title:s.title,body:s.body})};
  const rec=await seal(K,un(V.salt),V.type,V.rev+1);await putRec(rec,V.rev);V=rec;done=v;
  status(done===ver?'Saved at '+new Date().toLocaleTimeString():'Saving…');
 });
 chain.catch(()=>status('NOT SAVED. Is the journal open in another tab? Note your latest changes, then reload this tab to get the newer copy.'));
 return chain;
}
function changed(){ver++;status('Saving…');clearTimeout(timer);timer=setTimeout(save,700)}

/* views */
const when=t=>new Date(t).toLocaleString(undefined,{dateStyle:'full',timeStyle:'short'});
const key=t=>new Date(t).toDateString();
let S=null;
const ICON={pattern:['⠿','Pattern'],pin:['123','PIN'],word:['Aa','Password']};
async function enc(key,obj){const iv=crypto.getRandomValues(new Uint8Array(12));return{iv:b64(iv),data:b64(new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv},key,new TextEncoder().encode(JSON.stringify(obj)))))}}
function cards(el,list,empty){
 el.textContent=list.length?'':empty;
 for(const x of [...list].sort((a,b)=>b.created-a.created)){
  const row=document.createElement('div'),b=document.createElement('button'),i=document.createElement('span'),[icon,name]=ICON[x.lock?.type]||['○','No entry password'];
  row.className='row';b.className='item';i.className='badge';i.textContent=icon;i.title=name;b.setAttribute('aria-label','Private entry, '+name);
  b.onclick=()=>open_(x);row.append(b,i);el.append(row);
 }
}
const back=()=>{$('#gate').hidden=true;$('#app').hidden=false};
async function askHint(secret,type,old=''){
 let err='';
 for(;;){
  const p=ask('Password hint',old?'Current hint: '+old:'A memory aid only. It cannot recover the entry.','hint',true,err),a=await p;
  if(!a)return;const t=a.secret.trim();
  if(!t)err='Write a hint.';else if(secret&&type!=='pattern'&&t.toLowerCase().includes(secret.toLowerCase()))err='The hint must not contain the password.';else return t;
 }
}
async function newLock(){
 const n=await createLock(true,'Protect this entry','If you forget this password, the entry is lost. A hint cannot unlock it.');if(!n)return;
 const hint=await askHint(n.secret,n.type);if(hint)return{key:n.key,lock:{type:n.type,salt:b64(n.salt),hint}};
}
function edit(s){S=s;show('edit');$('#title').value=s.title;$('#body').value=s.body;$('#ehint').hidden=!s.key;stamp();status(E.includes(s.x)?'Saved':'Saves automatically as you write');$('#body').focus()}
async function newEntry(){
 const n=await newLock();back();if(!n)return;
 edit({x:{id:crypto.randomUUID(),created:Date.now(),updated:Date.now(),lock:n.lock},key:n.key,title:'',body:''});
}
async function open_(x){
 if(!x.lock)return edit({x,key:null,title:x.title,body:x.body});
 let err='';
 for(;;){
  const a=await ask('Private entry','Enter this entry’s password.',x.lock.type,true,err,x.lock.hint);
  if(!a)return back();
  try{const key=await derive(a.secret,un(x.lock.salt)),p=await decrypt(x.lock,key);back();return edit({x,key,...p})}catch{err='That did not unlock it. Try again.'}
 }
}
$('#epw').onclick=async()=>{
 const s=S;await save();const n=await newLock();
 if(n){s.key=n.key;s.x.lock={...n.lock,...await enc(n.key,{title:s.title,body:s.body})};delete s.x.title;delete s.x.body;if(!E.includes(s.x))E.push(s.x);ver++;await save();alert('Entry password saved.')}
 back();$('#ehint').hidden=!s.key;
};
$('#ehint').onclick=async()=>{const s=S;const hint=await askHint('',s.x.lock.type,s.x.lock.hint);if(hint){s.x.lock.hint=hint;if(E.includes(s.x)){ver++;await save()}}back()};
function show(v){
 if(v==='new')return newEntry();
 if(v!=='edit'&&S){save();S=null;$('#title').value=$('#body').value=''}
 $$('main section').forEach(s=>s.hidden=s.id!==(v==='find'?'list':v));
 $$('nav [data-v]').forEach(b=>b.classList.toggle('on',b.dataset.v===v));
 if(v==='home'){const h=new Date().getHours();$('#hello').textContent=(h<12?'Good morning':h<18?'Good afternoon':'Good evening')+'. Welcome back.';$('#today').textContent=new Date().toLocaleDateString(undefined,{dateStyle:'full'});cards($('#recent'),[...E].sort((a,b)=>b.created-a.created).slice(0,4),'Your first page is waiting.')}
 if(v==='list'||v==='find'){$('#listTitle').textContent=v==='find'?'Search':'Previous entries';$('#search').value='';filter();if(v==='find')$('#search').focus()}
 if(v==='cal')calendar();
}
function filter(){const q=$('#search').value.toLowerCase();cards($('#results'),E.filter(x=>!q||!x.lock&&(x.title+'\n'+x.body).toLowerCase().includes(q)),q?'No pages match.':'No entries yet.')}
$('#search').oninput=filter;
function stamp(){const x=S.x;$('#stamp').textContent=when(x.created)+(x.updated>x.created?' (edited '+when(x.updated)+')':'')}
function typed(){const x=S.x;S.title=$('#title').value;S.body=$('#body').value;if(!S.key){x.title=S.title;x.body=S.body}x.updated=Date.now();if(!E.includes(x))E.push(x);stamp();changed()}
$('#title').oninput=$('#body').oninput=typed;
$('#save').onclick=save;
$('#del').onclick=()=>{if(!confirm('Delete this entry permanently?'))return;E=E.filter(x=>x!==S.x);S=null;ver++;save();show('list')};
function calendar(){
 const y=month.getFullYear(),m=month.getMonth(),g=$('#grid');g.textContent='';
 $('#month').textContent=month.toLocaleDateString(undefined,{month:'long',year:'numeric'});
 for(const d of ['Sun','Mon','Tue','Wed','Thu','Fri','Sat']){const n=document.createElement('small');n.textContent=d;g.append(n)}
 for(let i=0;i<new Date(y,m,1).getDay();i++)g.append(document.createElement('i'));
 for(let d=1;d<=new Date(y,m+1,0).getDate();d++){
  const k=new Date(y,m,d).toDateString(),b=document.createElement('button');b.textContent=d;
  b.className=(E.some(x=>key(x.created)===k)?'has':'')+(k===day?' sel':'');
  b.onclick=()=>{day=k;calendar()};g.append(b);
 }
 cards($('#dayList'),E.filter(x=>key(x.created)===day),day?'Nothing written on '+day+'.':'Highlighted days have entries.');
}
for(const [id,n] of [['#prev',-1],['#next',1]])$(id).onclick=()=>{month=new Date(month.getFullYear(),month.getMonth()+n,1);calendar()};
$$('[data-v]').forEach(b=>b.onclick=()=>show(b.dataset.v));

/* no copying out while the journal is open; paste is untouched */
for(const t of ['copy','cut','dragstart'])document.addEventListener(t,e=>{if(!$('#app').hidden)e.preventDefault()},true);

/* lock, backup, restore */
async function lock(){try{await save()}catch{return}location.reload()}
$('#lock').onclick=lock;
let idle=Date.now();
for(const t of ['keydown','pointerdown','pointermove','input'])addEventListener(t,()=>idle=Date.now(),true);
setInterval(()=>{if(K&&Date.now()-idle>600000)lock()},15000);
addEventListener('beforeunload',e=>{if(ver!==done){save();e.preventDefault();e.returnValue=''}});
document.addEventListener('visibilitychange',()=>{if(document.hidden&&ver!==done)save()});
$('#export').onclick=async()=>{await save();const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([JSON.stringify(V)],{type:'application/json'}));a.download='journal-backup-'+new Date().toISOString().slice(0,10)+'.json';a.click()};
$$('input[accept=".json"]').forEach(f=>f.onchange=async()=>{
 const file=f.files[0];f.value='';if(!file)return;
 try{
  const rec=JSON.parse(await file.text());
  if(rec.app!=='my-journal'||!['pattern','pin','word'].includes(rec.type))throw 0;
  if(K)await save();
  $('#gImport').hidden=true;
  if(await unlock(rec,'Unlock the backup',true)&&confirm('Replace the journal in this browser with this backup?')){rec.rev=((await getRec())?.rev||0)+1;await putRec(rec,null);done=ver}
  location.reload();
 }catch{alert('That file could not be restored. Your journal was not changed.')}
});
$('#change').onclick=async()=>{
 await save();$('#gImport').hidden=true;
 if(await unlock(V,'Current lock',true)){
  const n=await createLock(true);
  if(n){const rec=await seal(n.key,n.salt,n.type,V.rev+1);try{await putRec(rec,V.rev);V=rec;K=n.key;alert('Your password has been successfully changed. Download a new backup: older backups still open with the old password.')}catch{alert('Your password was not changed. Your old password still works.')}}
 }
 $('#gate').hidden=true;$('#app').hidden=false;
};

let busy=false;
for(const f of ['alert','confirm']){const o=window[f].bind(window);window[f]=m=>{busy=true;const r=o(m);setTimeout(()=>busy=false,300);return r}}
$$('input[type=file]').forEach(f=>f.addEventListener('click',()=>busy=true));
addEventListener('focus',()=>busy=false);
const stored=()=>{try{return localStorage.getItem('decoy')}catch{return null}};
function cover(){const p=stored();if(p){$('#decoy').src=p;$('#decoy').hidden=false}return !!p}
function away(){if(K&&!busy&&$('#decoy').hidden&&cover()){sessionStorage.setItem('covered','1');$('#app').hidden=$('#gate').hidden=true;lock()}}
addEventListener('blur',away);document.addEventListener('visibilitychange',()=>{if(document.hidden)away()});
$('#decoy').onclick=()=>{sessionStorage.removeItem('covered');$('#decoy').hidden=true};
if(sessionStorage.getItem('covered'))cover();
$('#pic').onchange=async e=>{
 busy=false;const f=e.target.files[0];e.target.value='';if(!f)return;
 try{const i=await createImageBitmap(f),k=Math.min(1,1600/Math.max(i.width,i.height)),v=document.createElement('canvas');v.width=i.width*k;v.height=i.height*k;v.getContext('2d').drawImage(i,0,0,v.width,v.height);localStorage.setItem('decoy',v.toDataURL('image/jpeg',.85));alert('Decoy picture saved.')}catch{alert('That picture could not be saved.')}
};
$('#nopic').onclick=()=>{localStorage.removeItem('decoy');alert('Decoy screen turned off.')};

(async()=>{
 db=await openDB();V=await getRec();
 if(V){const u=await unlock(V,'Welcome back');K=u.key;E=u.entries}
 else{const n=await createLock();K=n.key;V={salt:b64(n.salt),type:n.type,rev:0};const rec=await seal(K,n.salt,n.type,1);await putRec(rec,0);V=rec}
 navigator.storage?.persist?.();
 $('#gate').hidden=true;$('#app').hidden=false;show('home');
})().catch(()=>{document.body.textContent='The journal could not start. Use a current Chrome, Edge or Firefox, not a private window.'});
