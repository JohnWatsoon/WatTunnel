// Everything the pages read: the API, the live stream, the job list, and what a tunnel's state means.
import {$,sum,toast,ask,tickLive,store,syncClock} from './ui.js';
export const S={me:null,ov:null,ovSeq:0,live:{},hist:{},t:0,on:false,es:null,busy:{},jobs:[],job:{},jobsAt:0,lastTest:null,hosts:{}};
export const enc=encodeURIComponent;
/* what other modules hand in, so that this one needs none of them */
export const hooks={signedOut(){},overview(){},live(){},jobs(){},openJob(){},hosts(){}};
export async function api(path,o={}){
  const q={method:o.method||'GET',headers:{'X-Requested-With':'panel'},credentials:'same-origin',cache:'no-store'};
  if(o.body!==undefined){q.headers['Content-Type']='application/json';q.body=JSON.stringify(o.body)}
  /* an answer that never comes must not hold up the pages; an exit server may take minutes */
  if(q.method==='GET'&&!path.startsWith('kharej/'))q.signal=AbortSignal.timeout(30000);
  const sent=Date.now(),r=await fetch('api/'+path,q);syncClock(r.headers.get('Date'),sent);let j={};try{j=await r.json()}catch(e){}
  if(r.status===401&&!o.auth){hooks.signedOut();throw new Error('signed out')}
  return {ok:r.ok,status:r.status,j}}
/* get returns the answer's body, or null when the server refused or did not answer */
export const get=p=>api(p).then(r=>r.ok?r.j:null,()=>null);
const twofa=()=>!!(S.ov&&S.ov.twofa);
export const askMe=(t,o={})=>ask(t,{...o,twofa:twofa()});
/* one call with every answer the server can give: a confirm, a last-link warning, a password check, a job, an error.
   opts: {full, title, confirm (text), danger, fields, body, method, ok, quiet (do not open the job)} */
export async function act(path,o={}){
  const body={...(o.body||{})};
  if(o.confirm||o.full||o.fields){const v=await askMe(o.title||'Are you sure?',{text:o.confirm,fields:o.fields,full:o.full,danger:o.danger,ok:o.ok});if(!v)return null;Object.assign(body,v)}
  for(let i=0;i<4;i++){let r;try{r=await api(path,{method:o.method||'POST',body})}catch(e){toast('No answer from the server.',true);return null}
    if(r.ok){if(r.j.job){jobStarted(r.j.job);if(!o.quiet)hooks.openJob(r.j.job,true)}return r.j}
    if(r.status===409&&r.j.lastlink){const v=await askMe('Last link to '+r.j.host,{text:r.j.error,fields:[{k:'confirm',label:'Type '+(r.j.name||'the tunnel name')+' to confirm',ph:r.j.name}],danger:true});if(!v)return null;body.confirm=v.confirm;continue}
    if(r.status===403&&r.j.reauth){const v=await askMe(o.title||'Confirm',{full:true,err:r.j.error});if(!v)return null;Object.assign(body,v);continue}
    toast(r.j.error||('Failed ('+r.status+').'),true);return null}
  return null}
export function saveBlob(b,name){const a=document.createElement('a');a.href=URL.createObjectURL(b);a.download=name;document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(a.href),5000)}
/* ---- overview: polled, and pushed by the stream when something changes ---- */
let ovBusy=false,ovAgain=false;
export async function loadOverview(){if(ovBusy){ovAgain=true;return}ovBusy=true;
  try{const j=await get('overview');if(j){S.ov=j;S.ovSeq=j.seq||0;hooks.overview()}}finally{ovBusy=false;if(ovAgain){ovAgain=false;loadOverview()}}}
export const tunnels=()=>S.ov?S.ov.tunnels:[];
export const tun=n=>tunnels().find(t=>t.name===n);
/* a tunnel's colour is its place in the list; one that only lives in the history takes the next free colour */
const gone={};export const colOf=n=>{const a=tunnels(),i=a.findIndex(t=>t.name===n);if(i>=0)return 'var(--t'+(i%8+1)+')';if(!(n in gone))gone[n]=a.length+Object.keys(gone).length;return 'var(--t'+(gone[n]%8+1)+')'};
export const isGone=n=>!!S.ov&&!tun(n);
/* the exit server a tunnel ends on: the pairing knows it by host, the tunnel by its peer or by name */
export const khOf=t=>{const a=(S.ov&&S.ov.kharej)||[];return a.find(k=>k.via.includes(t.name))||a.find(k=>t.peer&&(k.host===t.peer||t.peer.startsWith(k.host+':')))};
export const cityOf=host=>{const g=S.ov&&S.ov.geo&&S.ov.geo[host];return (g&&g.city)||''};
export const placeOf=t=>{const k=khOf(t),host=k?k.host:t.peer;return cityOf(host)||host||(t.role==='Kharej'?'entry server':'exit server')};
export const hereName=()=>cityOf(S.ov&&S.ov.host.ip)||(S.ov&&S.ov.host.name)||'here';
export const blockedOf=n=>{for(const k of (S.ov&&S.ov.kharej)||[])if(k.blocked&&k.blocked[n])return k.blocked[n];return ''};
/* [class, words]: never Up before the tunnel says so */
export function statusOf(t){const l=S.live[t.name];if(S.busy[t.name])return['slow',S.busy[t.name]];
  if(!t.active)return t.enabled?['down','Down']:['off','Stopped'];if(!l)return['off','Checking'];if(l.metrics&&!l.alive)return['down','No link'];
  if(blockedOf(t.name))return['slow','Ports refused'];if(l.loss>=5)return['slow','Lossy'];return['up','Up']}
export const isUp=t=>['up','slow'].includes(statusOf(t)[0])&&!S.busy[t.name]&&t.active;
/* the management channel lost its hello: it retries by itself and the tunnels keep forwarding */
export const reconnecting=k=>!k.online&&/pairing hello/.test(k.error||'');
export function newer(a,b){const x=String(a||'').split('.').map(Number),y=String(b||'').split('.').map(Number);for(let i=0;i<Math.max(x.length,y.length);i++)if((x[i]||0)!==(y[i]||0))return (x[i]||0)>(y[i]||0);return false}
export const latest=()=>S.ov&&[S.ov.latest,S.ov.host.version,...S.ov.kharej.map(k=>k.version)].filter(Boolean).reduce((a,b)=>newer(b,a)?b:a);
/* what the pairing lets this panel do on an exit server; one that does not say is not held back */
const CAPS=['tunnel','create','manage','full'];export const may=(k,need)=>!CAPS.includes(k.caps)||CAPS.indexOf(k.caps)>=CAPS.indexOf(need);
/* the servers with an older version that this panel can update */
export const behind=()=>{const o=S.ov,L=o&&o.latest;return L?[o.host.version&&newer(L,o.host.version)&&'this server',...o.kharej.filter(k=>k.online&&k.version&&newer(L,k.version)&&may(k,'full')).map(k=>cityOf(k.host)||k.host)].filter(Boolean):[]};
/* ---- live: one sample a second, five minutes kept per tunnel ---- */
const KEEP=320;
export async function seed(n){if(S.hist[n]&&S.hist[n].seeded)return;const a=S.hist[n]=S.hist[n]||[];a.seeded=true;const d=await get('tunnels/'+enc(n)+'/history'),t=tun(n);if(!Array.isArray(d)||d.length<2||d.some(x=>x.bytes_in===undefined))return; // an engine before 4.0.1 kept no byte totals
  const out=[];
  for(let i=1;i<d.length;i++){const dt=Math.max(1,d[i].t-d[i-1].t);let dn=(d[i].bytes_in-d[i-1].bytes_in)/dt,up=(d[i].bytes_out-d[i-1].bytes_out)/dt;if(dn<0||up<0)dn=up=0;if(t&&t.role==='Kharej')[dn,up]=[up,dn];
    out.push({t:d[i].t,d:dn,u:up,r:d[i].srtt_ms||0,l:0})}
  const first=a.length?a[0].t:Infinity;a.unshift(...out.filter(x=>x.t<first))}
function sample(d){S.t=d.t;S.live={};d.tunnels.forEach(t=>{S.live[t.name]=t;const a=S.hist[t.name]=S.hist[t.name]||[];a.push({t:d.t,d:t.down,u:t.up,r:t.rtt,l:t.loss,c:t.conns});while(a.length>KEEP||a.length&&a[0].t<d.t-KEEP)a.shift()});
  for(const n in S.hist)if(!S.live[n])delete S.hist[n]}
/* series(names, key, n, step): n buckets of step seconds ending now; the gaps between samples are filled in */
export function series(names,key,n,step){const out=new Array(n).fill(0),now=Math.floor((S.t||0)/step);
  names.forEach(m=>{const s=new Array(n).fill(0),c=new Array(n).fill(0);(S.hist[m]||[]).forEach(x=>{const i=n-1-(now-Math.floor(x.t/step));if(i>=0&&i<n){s[i]+=x[key]||0;c[i]++}});let p=-1;for(let i=0;i<n;i++){if(!c[i])continue;s[i]/=c[i];/* the server's own samples are 5 s apart: draw a line between them */if(p<0?i*step<=20:(i-p)*step<=12)for(let k=p+1;k<i;k++)s[k]=p<0?s[i]:s[p]+(s[i]-s[p])*(k-p)/(i-p);else if(p>=0)s.fill(s[p],p+1,i);p=i}if(p>=0)s.fill(s[p],p+1);s.forEach((x,i)=>out[i]+=x)});return out}
export const liveSum=k=>sum(tunnels(),t=>(S.live[t.name]||{})[k]||0);
export function openLive(){if(S.es)S.es.close();const es=S.es=new EventSource('api/live');const st=v=>{if(S.on!==v){S.on=v;hooks.live(true)}};
  es.onopen=()=>st(true);es.onerror=()=>{st(false);api('me').catch(()=>{})};
  es.onmessage=m=>{let d;try{d=JSON.parse(m.data)}catch(e){return}if(d.refresh)return loadOverview();if(d.ov_seq&&S.ov&&d.ov_seq!==S.ovSeq)loadOverview();if(!d.tunnels)return;const had=JSON.stringify(tunnels().map(statusOf));sample(d);hooks.live(had!==JSON.stringify(tunnels().map(statusOf)));if(!document.hidden)tickLive()}}
export function closeLive(){if(S.es)S.es.close();S.es=null;S.on=false}
/* a page kept for the Back button would hold its connection open, and a browser allows six to one server */
addEventListener('pagehide',()=>{if(S.es)S.es.close()});addEventListener('pageshow',e=>{if(e.persisted&&S.es)openLive()});
/* ---- jobs: the list, and the full log of the ones that run ---- */
const subs=new Set();export const onJobs=f=>{subs.add(f);return()=>subs.delete(f)};
const emit=()=>{subs.forEach(f=>f());hooks.jobs()};
let jt=0,polling=false;
export const running=()=>S.jobs.filter(j=>j.state==='running');
/* the list can say that a job is over before its last log was read: it is read once more, or its view would run for ever */
const unread=()=>S.jobs.filter(j=>j.state==='running'||(S.job[j.id]||{}).state==='running');
export function jobStarted(id){if(!S.jobs.some(j=>j.id===id))S.fresh=id;pollJobs()}
export async function pollJobs(){clearTimeout(jt);if(polling){jt=setTimeout(pollJobs,150);return}polling=true;
  try{const now=Date.now(),run=unread();
    if(!S.jobsAt||now-S.jobsAt>(run.length?3000:15000)||S.fresh){S.fresh=null;const j=await get('jobs');if(j){S.jobs=j.jobs||[];S.jobsAt=now}}
    await Promise.all(unread().map(async j=>{const v=await get('jobs/'+j.id);if(!v){j.miss=(j.miss||0)+1;return}j.miss=0;const was=S.job[j.id];S.job[j.id]=v;Object.assign(j,{state:v.state,ended:v.ended,rc:v.rc});if(v.state!=='running'){S.jobsAt=0;ended(v,was)}}));
    emit()}catch(e){}finally{polling=false}
  if(!S.me)return;const r=unread();clearTimeout(jt);jt=setTimeout(pollJobs,!S.jobsAt?200:r.some(j=>j.kind==='speedtest')?300:r.length?900:4000)}
/* the Jobs page opens with its list and its first result in place */
export async function firstJob(){if(!S.jobs.length){const j=await get('jobs');if(j){S.jobs=j.jobs||[];S.jobsAt=Date.now()}}const j=S.jobs[0];if(j&&!S.job[j.id]){const v=await get('jobs/'+j.id);if(v)S.job[j.id]=v}return false}
export const jobsKnown=()=>S.jobsAt>0||S.jobs.length>0;
function ended(v){loadOverview();const watched=document.querySelector('[data-job="'+v.id+'"]');if(!watched)toast(v.title+(v.state==='done'?' is done':' failed'),v.state!=='done',()=>hooks.openJob(v.id))}
export async function jobDetail(id){if(S.job[id]&&S.job[id].state!=='running')return S.job[id];const v=await get('jobs/'+id);if(v)S.job[id]=v;return v}
export const jobTunnel=j=>j.tunnel||(tunnels().find(t=>(' '+j.title+' ').includes(' '+t.name+' '))||{}).name||'';
/* the running job of a tunnel, of one kind or of any */
export const jobOf=(n,k)=>running().find(j=>jobTunnel(j)===n&&(!k||j.kind===k));
export const lastJob=(n,k)=>S.jobs.find(j=>j.state!=='running'&&j.kind===k&&jobTunnel(j)===n);
export function stopStore(){closeLive();clearTimeout(jt);S.me=null;S.ov=null;S.jobs=[];S.job={};S.jobsAt=0;S.hist={}}
/* ---- speed tests kept by the server, newest first ---- */
export async function loadTests(){const j=await get('speedtests');if(j)S.tests=j.rows||[];return S.tests||[]}
export const testsOf=n=>(S.tests||[]).filter(r=>(!n||r.name===n)&&(r.down||r.up));
/* the middle of a tunnel's last ten runs: what it usually does */
export function usual(n,k='down',before=Infinity){const a=testsOf(n).filter(r=>r.t<before&&r[k]>0).slice(0,10).map(r=>r[k]).sort((x,y)=>x-y);return a.length>1?a[Math.floor(a.length/2)]:0}
export const toastErr=m=>toast(m,true);
/* ---- slower data shared by the pages: per-port use, traffic totals, the chart's longer ranges ---- */
S.ports={};S.tr=null;S.tp={};S.uptime=null;const at={};
const every=(k,ms,f)=>{const n=Date.now();if(at[k]&&n-at[k]<ms)return Promise.resolve(false);at[k]=n;return f().then(()=>true)};
export const stale=k=>{delete at[k]};
export const loadPorts=(n,ms=15000)=>every('p:'+n,ms,async()=>{const j=await get('tunnels/'+enc(n)+'/ports');if(j)S.ports[n]=j.ports||[]});
export const loadAllPorts=()=>Promise.all(tunnels().filter(t=>t.active).map(t=>loadPorts(t.name))).then(a=>a.some(Boolean));
export const loadTraffic=(d=30,ms=60000)=>every('tr'+d,ms,async()=>{const j=await get('traffic?days='+d);if(j){S.tr=j;S.trDays=d}});
export const loadRange=h=>every('tp'+h,h>1?60000:15000,async()=>{const j=await get('throughput?h='+h);if(j)S.tp[h]=j});
/* the hour-by-hour record of every server: CPU, memory, disk and network */
export const loadHosts=(h=24)=>every('hosts'+h,9000,async()=>{const j=await get('hosts?h='+h);if(j){S.hosts[h]=j;hooks.hosts()}});
export const loadUptime=()=>every('up',60000,async()=>{const j=await get('uptime?days=30');if(j)S.uptime=(j.outages||[]).map(o=>o.open?{...o,now:true}:o)});
export const todayOf=n=>{const x=S.tr&&S.tr.totals&&S.tr.totals[n];return x&&x.today?x.today[0]+x.today[1]:0};
export const portsOf=t=>(t.ports||[]).map(raw=>{const s=String(raw).trim(),m=/^(\d+)(?:(?::|→|->)(\d+))?(?:\/(\w+))?$/.exec(s);const here=m?m[1]:s,udp=m&&m[3]==='udp',u=(S.ports[t.name]||[]).find(p=>p.port===here||p.port===here+'/udp');return{raw:s,here,exit:(m&&m[2])||here,udp,u:u||null}});
export const usedPorts=()=>{const s=new Set();tunnels().forEach(t=>portsOf(t).forEach(p=>s.add(p.here+(p.udp?'/udp':''))));return s};
