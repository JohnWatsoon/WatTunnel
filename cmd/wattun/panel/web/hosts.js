// What a server uses: five tiles (processor, memory, swap, disk, network) that open their history below them, and the
// list of processes. The same for this server and for every exit server.
import {h,ico,btn,seg,dlg,fx,tb,live,onLeave,bytes,rate,dur,when,RM} from './ui.js';
import {S,api,loadHosts,hooks} from './store.js';
import {plot} from './plot.js';
const DAY=t=>new Date(t*1000).toLocaleDateString('en-GB',{day:'numeric',month:'short'}),pct=v=>v.toFixed(v<10?1:0)+' %',gb=m=>m>=1024?(m/1024).toFixed(m<10240?1:0)+' GB':Math.round(m)+' MB';
const of=(t,p)=>t>=1024?(t*p/102400).toFixed(1)+' of '+(t/1024).toFixed(t<10240?1:0)+' GB':Math.round(t*p/100)+' of '+Math.round(t)+' MB',MiB=1048576;
export const cpuOf=r=>!r?0:r.cpu_pct!=null&&r.cpu_pct>=0?Math.min(100,r.cpu_pct):r.cpus?Math.min(100,r.load1/r.cpus*100):0;
/* servers before 5.0.0 send no totals, no swap and no network counters */
const old=r=>!r.mem_mb;
/* key, name, column in the history, value now (null = none), the line under it */
const MET=[['cpu','CPU',1,cpuOf,r=>(r.cpus||'?')+(r.cpus===1?' core':' cores')],
  ['mem','Memory',2,r=>r.mem_pct,r=>r.mem_mb?of(r.mem_mb,r.mem_pct):'in use'],
  ['swap','Swap',3,r=>old(r)||r.swap_pct<0?null:r.swap_pct,r=>old(r)?'from 5.0.0':r.swap_pct<0?'none here':of(r.swap_mb,r.swap_pct)],
  ['disk','Disk',4,r=>r.disk_pct,()=>'main disk'],['net','Network',5,null,null]];
const RG=[[1,'1 h'],[24,'24 h'],[168,'7 days'],[720,'30 days']];let hours=24;const PICK={},subs=new Set();
hooks.hosts=()=>subs.forEach(f=>f());
const J=()=>S.hosts[hours]||{},rowsOf=k=>(J().hosts||{})[k]||[];
/* a time without readings (the panel or the server was off) falls to the ground instead of being drawn over */
const line=(L,i,st)=>{const o=[];L.forEach(r=>{const v=i>4?r[i]/MiB:r[i];if(v<0)return;const p=o[o.length-1];if(p&&r[0]-p[0]>st*4)o.push([p[0]+st,0],[r[0]-st,0]);o.push([r[0],v])});return o};
export const hasHist=k=>rowsOf(k).length>1;
export function hostPanel(key,get,H){let m=PICK[key]||'cpu';const M=()=>MET.find(x=>x[0]===m),net=()=>m==='net',say=h('p.mut.nor'),facts=h('div.rng.n'),opt={key:'host-'+key,label:'History',h:H,max:100,left:44,day:DAY,axis:v=>net()?String(+v.toFixed(1)):v+' %',
    tip:(t,V)=>{const L=rowsOf(key),q=L.reduce((a,r)=>!a||Math.abs(r[0]-t)<Math.abs(a[0]-t)?r:a,null);return !q||Math.abs(q[0]-t)>(J().step||60)*2?tb('No reading','',[],'The panel or the server was off.'):net()?tb('Received',rate(V[0]*MiB)+' MB/s',[{l:'Sent',v:rate(V[1]*MiB)+' MB/s'}]):tb(M()[1],pct(V[0]))}};
  const data=()=>{const L=rowsOf(key),st=J().step||300,c=m==='net'?'var(--green)':'var(--violet)',s=[{c,p:line(L,M()[2],st)}];if(net())s.push({c:'var(--blue)',p:line(L,6,st)});opt.max=net()?0:100;opt.min=net()?1:0;if(s[0].p.length<2)return null;const end=L[L.length-1][0];return{id:hours+m,end,span:Math.max(600,Math.min(hours*3600,end-L[0][0])),step:0,series:s}};
  const ch=plot(data,opt),box=h('div.hch',null,ch,say),T={};
  const tiles=h('div.hms',{role:'group','aria-label':'What to show'},MET.map(([k,l])=>{const v=h('b.n'),s=h('span.n'),i=h('i');T[k]={v,s,i,b:h('button.hm',{type:'button','aria-pressed':k===m,onclick:()=>{m=PICK[key]=k;MET.forEach(x=>T[x[0]].b.setAttribute('aria-pressed',x[0]===k));put()}},h('span',null,l),v,s,k!=='net'&&h('div.trk',null,i))};return T[k].b}));
  const now=()=>{const r=get();MET.forEach(([k,,,f,sub])=>{const t=T[k];if(!r){t.v.textContent='–';t.s.textContent='no reading';t.i.style.width=0;return}if(k==='net'){const n=(J().now||{})[key]||[-1,-1],ok=n[0]>=0;t.v.textContent=ok?rate(n[0])+' MB/s':'–';t.s.textContent=ok?rate(n[1])+' sent':key!=='here'&&(old(r)||r.net_rx<0)?'from 5.0.0':'measuring';return}
      const v=f(r);t.v.textContent=v==null?'–':pct(v||0);t.s.textContent=sub(r);t.i.style.width=(v||0)+'%';t.i.parentNode.classList.toggle('hot',v>=90)})};
  /* the numbers under the chart, for the range it shows */
  const put=()=>{const L=rowsOf(key).filter(r=>r[M()[2]]>=0),v=L.map(r=>r[M()[2]]),has=v.length>1;box.classList.toggle('none',!has);const r=get()||{};
    say.textContent=has?'':m==='swap'&&!old(r)&&r.swap_pct<0?'This server has no swap.':(m==='swap'||net())&&old(r)?'This server sends its '+(net()?'network':'swap')+' readings from version 5.0.0 on.':get()?'The history starts now. The first line is here in two minutes.':'No readings in this time.';
    const sum=a=>a.reduce((x,y)=>x+y,0),F=!has?[]:net()?[['Received',bytes(sum(v)*J().step)],['Sent',bytes(sum(L.map(r=>Math.max(0,r[6])))*J().step)],['Fastest',rate(Math.max(...v))+' MB/s']]:[['Average',pct(sum(v)/v.length)],['Highest',pct(Math.max(...v))],['Lowest',pct(Math.min(...v))]];
    facts.replaceChildren(...F.map(([a,b])=>h('span',null,a+' ',h('b',null,b))),has?'':h('span',null,'\u00a0'));now();ch.redraw()};
  const rg=seg(RG,hours,k=>{hours=k;subs.forEach(f=>f(k));loadHosts(hours)},'Time range'),on=k=>{if(!rg.isConnected&&k===undefined)return;if(k!==undefined)rg.querySelectorAll('button').forEach((b,i)=>b.setAttribute('aria-pressed',RG[i][0]===k)),rg.put&&rg.put();put()};
  subs.add(on);const iv=setInterval(()=>loadHosts(hours),15000);onLeave(()=>{clearInterval(iv);subs.delete(on)});live(now);put();
  return h('div.hp',null,tiles,box,h('div.flr.hpf',null,facts,rg))}
/* ---- processes ---- */
export function showProcs(name,path){let by='cpu',L=[],tot=0,on=true;const st=h('span.mut.n'),body=h('div.prs'),els=new Map(),err=h('p.mut.pe',null,'Reading the processes …');
  const cell=p=>{let e=els.get(p.pid);if(!e){e={c:h('span.n'),m:h('span.n'),u:h('span.n.mut'),i:h('i')};e.r=h('div.pr'+(p.ours?'.ours':''),null,h('span.pn',null,h('b',null,p.name),h('span.dim.n',null,p.pid)),h('span.mut',null,p.user||'–'),h('div.trk',null,e.i),e.c,e.m,e.u);els.set(p.pid,e)}return e};
  const draw=()=>{const top=Math.max(1,...L.map(p=>by==='cpu'?p.cpu:p.mem_mb)),s=[...L].sort((a,b)=>by==='cpu'?b.cpu-a.cpu||b.mem_mb-a.mem_mb:b.mem_mb-a.mem_mb),y0=new Map([...body.children].map(e=>[e,e.offsetTop]));
    st.textContent=tot+' running, the '+s.length+' that use the most';const rows=s.map(p=>{const e=cell(p);e.i.style.width=(by==='cpu'?p.cpu:p.mem_mb)/top*100+'%';e.c.textContent=p.cpu.toFixed(1)+' %';e.m.textContent=gb(p.mem_mb);e.u.textContent=dur(p.up_s);return e.r});body.replaceChildren(...rows);
    if(!RM)rows.forEach(e=>{const d=y0.has(e)?y0.get(e)-e.offsetTop:0;if(d)e.animate([{transform:'translateY('+d+'px)'},{transform:'none'}],{duration:420,easing:'cubic-bezier(.3,.7,.2,1)'})})};
  const load=async()=>{const r=await api(path).catch(()=>null);if(!on)return;if(!r||!r.ok){if(!L.length)err.textContent=(r&&r.j.error)||'No answer from '+name+'.';if(r&&r.status===409)on=false;return}L=r.j.procs||[];tot=r.j.total||L.length;err.remove();draw()};
  const d=dlg('w',h('h2',null,'Processes on '+name),h('div.flr.mb',null,st,seg([['cpu','By CPU'],['mem','By memory']],by,k=>{by=k;L.length&&draw()},'Sort')),h('div.pr.prh',null,h('span',null,'Name'),h('span',null,'User'),h('span'),h('span.n',null,'CPU'),h('span.n',null,'Memory'),h('span.n',null,'Running')),err,body,h('p.hint',null,'CPU is the share of the whole server. The list renews itself every 4 seconds. The bright rows are the tunnels and this panel.'),fx(btn('Close','',()=>d.close())));
  let iv;d.addEventListener('close',()=>{on=false;clearTimeout(iv)});const tick=async()=>{await load();if(on)iv=setTimeout(tick,4000)};tick()}
