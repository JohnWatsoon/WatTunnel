// What needs the owner's attention, and what happened: events from alerts, outages, jobs and the audit log in one list.
import {h,ico,btn,seg,card,small,head,kv,info,when,hm,dur,dayWord,onLeave,nowS} from './ui.js';
import {S,colOf,get,tunnels,cityOf,onJobs,loadUptime} from './store.js';
import {ribbons,month} from './charts.js';
import {jobList,runSpeed,askTest,KIND,openJob} from './jobs.js';
import {unit} from './live.js';
import {go} from './app.js';
import {tun} from './store.js';
import {limitPort} from './tunnels.js';
const since=a=>a.since?'for '+dur(nowS()-a.since):'';
export const certGone=()=>S.cert&&S.cert.not_after&&Date.parse(S.cert.not_after)/1000<nowS();
/* [bad|warn, title, detail, button, action]: the open alerts, worst first, then what is simply not set up yet */
export function needs(){if(!S.ov)return[];const out=[];
  (S.ov.alerts||[]).forEach(a=>{const [k,n,p]=String(a.key).split(':'),t=n&&tun(n),city=n&&(cityOf(n)||n);
    if(k==='down'&&t&&!S.busy[n])out.push(['bad',n+' is down','no link '+since(a),'Restart',()=>unit(n,'restart')]);
    else if(k==='crash'&&t)out.push(['bad',n+' keeps crashing','it restarted several times in 5 minutes; the log says why','Open',()=>go('tunnels/'+n)]);
    else if(k==='loss'&&t)out.push(['warn',n+' is losing packets',a.text.replace(/^.*? has /,''),'Test carriers',()=>askTest(n)]);
    else if(k==='kharej')out.push(['bad',city+' cannot be reached',since(a)+'; tunnels may still run','Open',()=>go('servers')]);
    else if(k==='quota'&&t){const m=/used (\d+)%/.exec(a.text);out.push([m?'warn':'bad','Port '+p+(m?' at '+m[1]+' % of quota':' is over its quota'),'on '+n+(m?'':', users are refused'),'Change',()=>limitPort(t,p)])}
    else if(k==='speed'&&t)out.push(['warn',n+' is slower than usual',a.text.replace(/^.*? ran at /,''),'Test again',()=>runSpeed(n)]);
    else if(k==='cert'){const gone=/expired/.test(a.text);out.push([gone?'bad':'warn',gone?'Certificate expired':'Certificate expires soon',a.text.replace(/^The panel certificate /,''),gone?'Fix it':'See',()=>go('settings/cert')])}
    else if(k==='disk'||k==='ram')out.push(['warn',a.text,'on this server '+since(a),'See',()=>go('servers')]);
    else if(k==='logins')out.push(['warn',a.text,'someone is guessing the password','Protect it',()=>go('settings/account')]);
    else if(k!=='update'&&k!=='down')out.push(['warn',a.text,since(a),'See',()=>go('activity')])});
  if(!S.ov.twofa)out.push(['warn','Two-step sign-in is off','only your password protects this','Turn on',()=>go('settings/account')]);
  return out.sort((a,b)=>(a[0]==='bad'?0:1)-(b[0]==='bad'?0:1))}
export const needRows=max=>{const n=needs().slice(0,max);return n.length?n.map((x,i)=>h('div.set.sm.need.'+x[0],{css:{'--w':i}},h('div',null,h('b',null,h('i.d'),x[1]),h('p',null,x[2])),btn(x[3],'',x[4]))):[h('div.calm',null,h('div.calmd',{'aria-hidden':'true'},Array.from({length:35},(_,i)=>h('i',{css:{'--x':i%7,'--y':Math.floor(i/7)}}))),h('p',null,'Nothing needs you.'))]};
const monthOf=()=>{const m=h('div'),W=(S.ov.watchdog||[]).map(w=>w.seen||Infinity),f=()=>S.uptime&&m.replaceChildren(month(S.uptime,Math.min(...W,nowS())));f();if(!S.uptime)loadUptime().then(f);return m};
export const needCard=c=>card(c,['Needs you',needs().length?small(needs().length):null],needs().length>4?btn('All '+needs().length,'',()=>go('activity')):null,...needRows(4),needs().length<3&&tunnels().length>0&&h('div.m30b',null,h('p.mut.sm13',null,'Outages, last 30 days'),monthOf()));
/* ---- the list ---- */
const ACT={start:['play','started'],stop:['stop','stopped'],restart:['restart','restarted']},okRe=/^(ok|accepted|job )/;
async function events(){const [al,up,au]=await Promise.all([get('alerts'),get('uptime?days=30'),get('audit')]);if(!al&&!up&&!au)throw new Error('no answer');const ev=[];
  (up&&up.outages||[]).map(o=>o.open?{...o,end:0}:o).forEach(o=>ev.push({t:o.start,k:'problems',i:'pulse',bad:!o.end,x:o.tunnel+' lost its link',s:o.end?'back after '+dur(o.end-o.start):'still down',d:[['Tunnel',o.tunnel],['Lost',when(o.start)],['Back',o.end?when(o.end):'not yet'],['Without a link',dur((o.end||nowS())-o.start)]]}));
  const A=al||{active:[],history:[]};[...A.active,...A.history].filter(a=>a.kind!=='down').forEach(a=>ev.push({t:a.since,k:'problems',i:a.kind==='update'?'down':'warn',bad:!a.cleared&&a.kind!=='update',x:a.text,s:a.cleared?'over after '+dur(a.cleared-a.since):'still so',d:[['Since',when(a.since)],['Until',a.cleared?when(a.cleared):'now'],['Kind',a.kind]]}));
  (au&&au.rows||[]).forEach(r=>{if(/^job /.test(r.result||''))return;const bad=!!r.result&&!okRe.test(r.result),a=ACT[r.action],w=a&&!bad?(r.target||'')+' '+a[1]:r.action[0].toUpperCase()+r.action.slice(1)+(r.target?', '+r.target:'');ev.push({t:r.t,k:'changes',i:a?a[0]:/key|token|pass|2fa|sign|log/i.test(r.action)?'key':/backup/.test(r.action)?'box':'pen',bad,x:w,s:'by '+(r.user||'nobody')+(r.ip?' from '+r.ip:'')+(bad?': '+r.result:''),d:[['When',when(r.t)],['By',r.user||'–'],['From',r.ip||'–'],['Action',r.action],['Target',r.target||'–'],['Result',r.result||'ok']]})});
  S.jobs.filter(j=>j.state!=='running').forEach(j=>ev.push({t:j.started,k:'changes',i:(KIND[j.kind]||['list'])[0]||'list',bad:j.state!=='done',x:j.title,s:(j.state==='done'?'done':'failed')+(j.ended?' in '+dur(j.ended-j.started):'')+', by '+(j.user||'–'),job:j.id}));
  return ev.sort((a,b)=>b.t-a.t)}
let flt='all',shown=60;
export function activityPage(){const L=h('section.card.c8.evs',null,h('div.sk',null,h('i'),h('i'),h('i'))),mon=h('div'),W=(S.ov.watchdog||[]).map(w=>({...w,off:!(tun(w.name)||{}).active}));let E=[];shown=60;
  const put=()=>{let d='';const F=E.filter(e=>flt==='all'||(flt==='problems'?e.k==='problems'||e.bad:e.k==='changes'));L.replaceChildren(...(F.length?F.slice(0,shown).flatMap((e,i)=>{const w=dayWord(e.t),top=w!==d;d=w;return[top&&h('div.day',null,w),h('div.ev'+(e.bad?'.bad':''),{css:{'--w':Math.min(i,16)}},h('span.dim.n',null,hm(e.t)),h('span.ei',null,ico(e.i)),h('div',null,h('div',null,e.x),h('p',null,e.s)),btn('Details','',()=>e.job?openJob(e.job):info(e.x,h('div',null,e.d.map(([a,b])=>kv(a,b))))))].filter(Boolean)}):[h('p.mut.pe',null,flt==='problems'?'No problems on record.':'Nothing has happened yet.')]),F.length>shown?btn('Show more','mt',()=>{shown+=60;put()}):'')};
  const load=()=>events().then(e=>{if(L.isConnected){E=e;put()}},()=>{if(L.isConnected&&!E.length)L.replaceChildren(h('p.mut.pe',null,'The list could not be read.'),btn('Try again','mt',load))});load();let n=S.jobs.length;onLeave(onJobs(()=>{if(S.jobs.length!==n){n=S.jobs.length;load()}}));
  loadUptime().then(()=>mon.replaceChildren(month(S.uptime||[],Math.min(...W.map(w=>w.seen||Infinity),nowS()))));if(S.uptime)mon.replaceChildren(month(S.uptime,Math.min(...W.map(w=>w.seen||Infinity),nowS())));
  return[head('Activity','Outages, alerts and every change made in this panel.',seg([['all','All'],['problems','Problems'],['changes','Changes']],flt,k=>{flt=k;put()},'Show')),h('div.grid.top',null,L,card('c4',['Needs you',needs().length?small(needs().length):null],null,...needRows(),h('div.sub',null,'Last 30 days'),mon,h('div.sub',null,'Last 24 hours'),W.length?ribbons(W,{col:colOf}):h('p.mut.pe',null,'Watching starts with the first tunnel.')),
    h('section.card.c12',null,h('div.ch',null,h('h2',null,'Latest jobs'),btn('All jobs','',()=>go('jobs'))),jobList(()=>true,6,{two:true})))]}
