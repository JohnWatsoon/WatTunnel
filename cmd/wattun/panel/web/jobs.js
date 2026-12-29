// Jobs: everything that takes a while runs on the server on its own. Any view can watch one, now or weeks later: the
// log is parsed the same way for both.
import {h,sv,ico,btn,tip,tb,spin,dlg,fx,odo,seg,small,card,head,copy,when,dur,pickOne,RM,sum,pillOf,onLeave,ask,nowS} from './ui.js';
import {S,act,api,get,onJobs,running,jobDetail,jobTunnel,jobStarted,tun,enc,saveBlob,toastErr,usual,hooks,jobsKnown} from './store.js';
import {dial} from './charts.js';
import {go,redraw} from './app.js';
import {newTunnel} from './wizard.js';
import {testPick,presetName} from './carriers.js';
export const KIND={speedtest:['gauge','Speed tests','speed'],retest:['swap','Carrier tests','test'],tune:['gear','Tuning','tune'],update:['down','','other'],backup:['box','','other'],restore:['up','','other'],create:['plus','','other'],pair:['server','','other'],delete:['trash','','other'],diagnose:['pulse','','other'],bond:['stack','','other'],preset:['eye','','other'],actest:['eye','','other'],use:['swap','','other'],rename:['pen','','other'],ipv6:['swap','','other']};
const kind=j=>KIND[j.kind]||['bolt','','other'];
/* ---- the log, read once per change ---- */
const strip=l=>l.replace(/\x1b\[[0-9;]*m/g,'');
export function parse(v){if(!v||!v.log)return null;if(v._n===v.log.length&&v._l===v.log[v.log.length-1]&&v._s===v.state)return v._p;
  const L=v.log.map(strip),p={lines:L,say:L.filter(l=>l.trim()&&!/^[A-Z_]+=/.test(l)),plan:0,rows:new Map(),picks:new Set(),now:'',refine:[],rdone:new Set(),preset:'',tun:'',kh:'',down:null,up:null,dT:[],uT:[],dir:'',mb:0,tplan:[],tbase:null,tnow:null,tcur:{},tauto:{},trows:{},tleft:{},tkeep:{},tscore:{},tdone:null,car:''};const seen=new Set();let m;
  for(const l of L){
    if(m=/^PROG=(down|up)\|([\d.]+)\|([\d.]+)/.exec(l))(m[1]==='down'?p.dT:p.uT).push([+m[3],+m[2]]);
    else if(m=/^(down|up): ([\d.]+) MB\/s in ([\d.]+) s/.exec(l))p[m[1]]=[+m[2],+m[3]];
    else if(m=/: (\d+) MB (download|upload) \.\.\./.exec(l)){p.dir=m[2]==='download'?'down':'up';p.mb=+m[1]}
    else if(m=/^ATPLAN=(\d+)/.exec(l))p.plan=+m[1];else if(m=/^ATPRESET=(\w+)/.exec(l))p.preset=m[1];else if(m=/^ATMISS=(.+)$/.exec(l))p.miss=m[1];else if(m=/^ATPICK=(.+)$/.exec(l))p.picks.add(m[1].trim());
    else if(m=/^TUNNEL=(.+)$/.exec(l))p.tun=m[1].trim();else if(m=/^KHAREJ=(.+)$/.exec(l))p.kh=m[1].trim();
    else if(m=/^ATNOW=(.+)$/.exec(l)){p.now=m[1].trim();if(p.refine.includes(p.now))seen.add(p.now)}
    else if(m=/^ATREFINE=(.+)$/.exec(l))p.refine=m[1].split('|').map(x=>x.trim());
    else if(m=/^ATROW=(ok|fail)\|([^|]*)\|(.*)$/.exec(l)){const f=m[3].split('|');p.rows.set(m[2],m[1]==='ok'?{ok:true,down:+f[0],up:+f[1],rtt:+f[2]}:{ok:false,why:f.join('|')});if(seen.has(m[2]))p.rdone.add(m[2]);if(m[2]===p.now)p.now=''}
    else if(m=/^TUNEPLAN=([^|]*)\|(.*)$/.exec(l)){p.car=m[1];p.tplan=m[2].split(/\s+/).filter(Boolean).map(x=>{const [k,q]=x.split(':');return [k,(q||'').split(',')]})}
    else if(m=/^TUNEBASE=([\d.]+)/.exec(l)){p.tbase=+m[1];p.tnow=null}else if(m=/^TUNENOW=([^|]*)\|?(.*)$/.exec(l))p.tnow=[m[1],m[2]];else if(m=/^TUNECUR=([^|]*)\|([^|]*)\|?(.*)$/.exec(l)){p.tcur[m[1]]=m[2];p.tauto[m[1]]=m[3]}else if(m=/^TUNESTEP=(\d+)\/(\d+)/.exec(l))p.tstep=[+m[1],+m[2]];else if(m=/^TUNEGAIN=([\d.]+)/.exec(l))p.tgain=+m[1];
    else if(m=/^TUNEROW=([^|]*)\|([^|]*)\|(-?[\d.]+)/.exec(l)){(p.trows[m[1]]=p.trows[m[1]]||{})[m[2]]=+m[3];p.tnow=null}
    else if(m=/^TUNELEFT=([^|]*)\|(.*)$/.exec(l))p.tleft[m[1]]=m[2].split(',');else if(m=/^TUNEKEEP=([^|]*)\|([^|]*)\|([\d.]+)/.exec(l)){p.tkeep[m[1]]=m[2];p.tscore[m[1]]=+m[3]}else if(m=/^TUNEDONE=([\d.]+)\|(.*)$/.exec(l))p.tdone=[+m[1],m[2]]}
  v._n=v.log.length;v._l=v.log[v.log.length-1];v._s=v.state;return v._p=p}
/* how far a job is, 0-100; null when its log gives no plan */
export function pct(j){const v=S.job[j.id],p=v&&parse(v);if(j.state!=='running')return 100;if(!p)return null;
  if(j.kind==='speedtest'){if(!p.mb)return 0;const f=a=>Math.min(1,a.length?a[a.length-1][0]/p.mb:0);return Math.round(p.down||p.dir==='up'?50+(p.up?50:f(p.uT)*50):f(p.dT)*50)}
  if(p.tplan.length)return p.tstep?Math.min(99,Math.round((p.tstep[0]-1)/p.tstep[1]*100)):0;
  if(p.plan)return Math.min(99,Math.round(p.refine.length?75+p.rdone.size/p.refine.length*25:p.rows.size/p.plan*75));return null}
const says=l=>l.trim().replace(/^[·•\-*]\s*/,'');
export function result(j){const v=S.job[j.id],r=j.result||(v&&v.result)||{};
  if(j.state==='running'){const p=pct(j),q=v&&parse(v);return p!=null?p+' %'+(q&&q.now?', '+q.now:''):q&&q.say.length?says(q.say[q.say.length-1]):'starting'}
  if(j.kind==='speedtest'&&r.RESULT){const [d,u]=r.RESULT.split('/');if(+d)return (+d).toFixed(1)+' MB/s down, '+(+u||0).toFixed(1)+' up'}
  if(j.kind==='tune'&&r.TUNEDONE){const [n,k]=r.TUNEDONE.split('|'),g=+r.TUNEGAIN;return k?k+(g>1?', '+Math.round((g-1)*100)+' % faster':''):r.TUNELEFT?'settings kept, not every value was tested':'already at its fastest'}
  if(r.ATPICK)return r.ATPICK+' chosen';
  const last=j.last||(v&&parse(v).say.slice(-1)[0])||'';return says(last)||{done:'finished',failed:'failed, code '+j.rc,lost:'ended without a result'}[j.state]}
export const jpill=j=>pillOf({running:'slow',done:'up',failed:'down',lost:'down'}[j.state],{running:'Running',done:'Done',failed:'Failed',lost:'No result'}[j.state]);
/* ================= the speed test: one dial, two traces drawn from the megabytes that really passed ================= */
function trace(c){const box=h('div.trc'),w=h('div.trw'),g=sv('svg',{preserveAspectRatio:'none',viewBox:'0 0 100 40','aria-hidden':'true'}),ar=sv('path',{class:'ta',fill:c}),ln=sv('path',{class:'tl',stroke:c}),dot=h('i.trd',{css:{background:c}});g.append(ar,ln);w.append(g);box.append(w,dot);
  return{el:box,set(pts,total,peak,done,res){let p=pts.filter(q=>q[0]>0);if(done&&res){p=p.filter(q=>q[0]<total*.96);p.push([total,p.length>2?p[p.length-1][1]*.4+res*.6:res])}const at=p.length?Math.min(1,p[p.length-1][0]/total):0;if(p.length)p=[[0,p[0][1]*(p.length>1?.55:1)],...p];
    const X=v=>Math.min(100,v/total*100),Y=v=>38-Math.min(1,v/peak)*34;let d='';p.forEach((q,i)=>{if(!i){d='M0 '+Y(q[1]).toFixed(2);return}const a=p[i-1],m=(X(a[0])+X(q[0]))/2;d+=`C${m.toFixed(2)} ${Y(a[1]).toFixed(2)} ${m.toFixed(2)} ${Y(q[1]).toFixed(2)} ${X(q[0]).toFixed(2)} ${Y(q[1]).toFixed(2)}`});
    ln.setAttribute('d',d);ar.setAttribute('d',d&&d+`L${(at*100).toFixed(2)} 40L0 40Z`);box.style.setProperty('--p',at*100+'%');dot.style.bottom=(p.length?(40-Y(p[p.length-1][1]))/40*100:0)+'%';box.classList.toggle('go',!!p.length&&!done);box.classList.toggle('fin',!!done&&!!p.length)}}}
export function speedView(b,j,o={}){const g=dial(),num=h('b.n'),unit=h('span.u',null,'MB/s'),say=h('span.dsay'),C={d:'var(--green)',u:'var(--blue)'};
  const lane=(k,l)=>{const v=h('span.n'),s=h('span.mut.n'),t=trace(C[k]),e=h('div.lane.ln'+k,null,h('div.lh1',null,ico(k==='d'?'down':'up'),h('span',null,l),v),t.el,h('div.lf',null,s));return{e,v,s,t}};const D=lane('d','Download'),U=lane('u','Upload'),foot=h('p.sfact.mut');
  const w=h('div.spd'+(o.sm?'.sm':''),null,h('div.dw',null,g.el,h('div.dc',null,num,unit,say)),h('div.lanes',null,D.e,U.e,foot));b.append(w);let phase='';g.on((d,u)=>{const v=phase==='up'?u:d;num.textContent=v<100?v.toFixed(1):v.toFixed(0)});
  const nm=()=>jobTunnel(j);const us=usual(nm(),'down',j.started);if(us)g.usual(us);
  return()=>{const v=S.job[j.id],p=v&&parse(v);if(!p)return g.wait(true);const run=j.state==='running',last=a=>a.length?a[a.length-1]:null,ld=last(p.dT),lu=last(p.uT),tot=p.mb||10;
    phase=run?(p.dir==='up'&&!p.up||p.down&&!p.up?'up':'down'):'done';const d=p.down?p.down[0]:ld?ld[1]:0,u=p.up?p.up[0]:lu?lu[1]:0;g.set(d,u);g.wait(run&&!d&&!u);w.classList.toggle('up',phase==='up');w.classList.toggle('fin',!run);
    say.textContent=run?phase==='up'?'upload':d?'download':'connecting':j.state==='done'?'download':'no result';
    const peak=Math.max(1,...p.dT.map(x=>x[1]),...p.uT.map(x=>x[1]),d,u)*1.05;D.t.set(p.dT,tot,peak,!!p.down,p.down&&p.down[0]);U.t.set(p.uT,tot,peak,!!p.up,p.up&&p.up[0]);
    [[D,p.down,ld,'down'],[U,p.up,lu,'up']].forEach(([L,r,l,k])=>{const on=run&&phase===k;L.e.classList.toggle('now',on);L.e.classList.toggle('ok',!!r);L.v.textContent=r?r[0].toFixed(1)+' MB/s':on&&l?l[1].toFixed(1)+' MB/s':run?(on?'measuring':''):'–';L.s.textContent=r?tot+' MB in '+(r[1]<10?r[1].toFixed(2):r[1].toFixed(1))+' s':on?Math.min(tot,l?l[0]:0).toFixed(1)+' of '+tot+' MB':run?'waits its turn':''});
    if(!run&&p.down){const x=us?Math.round((p.down[0]/us-1)*100):null;foot.textContent=x==null?'':Math.abs(x)<6?'About what '+nm()+' usually does.':Math.abs(x)+' % '+(x>0?'faster':'slower')+' than '+nm()+' usually is ('+us.toFixed(1)+' MB/s).'}}}
/* ================= the carrier test: a live board, sorted by speed, with the answer on top ================= */
/* carriers that never join a bond; bondrule_test.go holds this list to the engine's */
export const SOLO=new Set(['ptcp','spray','gre-tcp','ipip-tcp','sit','6to4','xfrm-ipsec','etherip','l2tpv3','fou-gre','gue-ipip','vxlan','geneve','dnscrypt-udp','ntp-direct','openvpn-dco','srtp-direct']),REVCAP=new Set(['tcp','tls','ws','wss','h2','h2c','grpc']);
const rowKind=l=>/ reverse$/.test(l)?'reverse':/via CDN| · chrome\+ech/.test(l)?'CDN':'direct';
const joinable=l=>rowKind(l)!=='direct'?!SOLO.has(l.split(' ')[0]):(/^[a-z0-9]+$/.test(l)&&!SOLO.has(l))||l==='udp hop';
const side=l=>rowKind(l)==='reverse'?'r':'d';
/* direct and CDN rows bond together; reverse rows with each other, or on a paired tunnel next to direct ones */
const canBond=(ls,mix)=>ls.every(joinable)&&(new Set(ls.map(side)).size<2||mix&&ls.every(l=>side(l)==='d'||REVCAP.has(l.split(' ')[0])));
export const useCarrier=(n,ls)=>act('tunnels/'+enc(n)+'/use',{body:{labels:ls},title:ls.length>1?'Bond '+ls.join(' + ')+'?':'Switch '+n+' to '+ls[0]+'?',confirm:n+' restarts on the new carrier'+(ls.length>1?'s':'')+', so open connections drop for a few seconds.'+(ls.length>1?' A bond spreads traffic over every leg and keeps going when one fails.':''),ok:ls.length>1?'Bond them':'Switch'});
function carrierView(b,j){const cnt=h('div.big.n'),sub=h('span.mut'),strip2=h('div.pst'),win=h('div.win',{hidden:true}),box=h('div.cb'),fs=h('summary'),fl=h('div.cb'),fails=h('details.mo',{hidden:true},fs,fl),bar2=h('div.pickb',{hidden:true}),els=new Map();b.append(h('div.cth',null,cnt,sub),strip2,win,box,bar2,fails);let made=false;const sel=new Set();
  const pend=h('div.cr.now',null,h('span.cs',null,spin()),h('b'),h('div.trk.ind',null,h('i')),h('span.n'));
  return()=>{const v=S.job[j.id],p=v&&parse(v);if(!p||!p.plan&&!p.rows.size)return false;const run=j.state==='running',rows=[...p.rows],good=rows.filter(r=>r[1].ok).sort((x,y)=>y[1].down-x[1].down),bad=rows.filter(r=>!r[1].ok),peak=Math.max(1,...good.map(r=>r[1].down)),re=run&&p.refine.length>0;
    cnt.textContent=re?Math.min(p.refine.length,p.rdone.size+1)+' of '+p.refine.length:good.length;sub.textContent=re?'The fastest get a longer run, so the ranking holds under load.':(good.length===1?'carrier works':'carriers work')+', '+rows.length+(run&&p.plan?' of '+p.plan:'')+' tested'+(presetName(p.preset)?', '+presetName(p.preset):'')+(p.miss?'. Not open on this exit server: '+p.miss:'');
    const n=Math.max(p.plan,rows.length);if(strip2.childElementCount!==n)strip2.replaceChildren(...Array.from({length:n},()=>h('i')));[...strip2.children].forEach((e,i)=>{const r=rows[i];e.className=r?(r[1].ok?'ok':'bad'):run&&!re&&i===rows.length?'now':'';if(re&&r&&p.refine.includes(r[0]))e.classList.add(p.rdone.has(r[0])?'re':r[0]===p.now?'now':'rw')});
    const was=new Map([...box.children].map(e=>[e,e.getBoundingClientRect().top]));
    good.forEach(([l,r],k)=>{let e=els.get(l);if(!e){const i=h('i'),n=h('span.n'),st=h('span.cs');e=h('div.cr.ok',null,st,h('b',null,l.replace(/ reverse$| via CDN$/,''),h('span.dim',null,' '+rowKind(l))),h('div.trk',null,i),n);Object.assign(e,{i,n,st,l});els.set(l,e);i.style.width='0%';requestAnimationFrame(()=>i.style.width=r.down/peak*100+'%')}else e.i.style.width=r.down/peak*100+'%';
      e.n.textContent=r.down.toFixed(1)+' down, '+r.up.toFixed(1)+' up, '+r.rtt.toFixed(0)+' ms';const u=p.picks.has(l),first=!k&&!run,mk=re&&l===p.now?'spin':u?'check':first?'check':'';e.classList.toggle('win1',u||!p.picks.size&&first);e.classList.toggle('now',re&&l===p.now);if(e.mk!==mk&&!e.cb){e.mk=mk;e.st.replaceChildren(mk==='spin'?spin():mk?ico(mk):'')}if(box.children[k]!==e)box.insertBefore(e,box.children[k]||null)});
    if(run&&!re){pend.children[1].textContent=p.now||'next carrier';pend.lastChild.textContent=p.now?'testing':'';box.append(pend)}else pend.remove();
    if(!RM)was.forEach((t,e)=>{const d=t-e.getBoundingClientRect().top;if(e.isConnected&&Math.abs(d)>2)e.animate([{transform:'translateY('+d+'px)'},{transform:'none'}],{duration:450,easing:'cubic-bezier(.16,1,.3,1)'})});
    fails.hidden=!bad.length;fs.textContent=bad.length+(bad.length===1?' carrier':' carriers')+' did not connect, and why';if(fl.childElementCount!==bad.length)fl.replaceChildren(...bad.map(([l,r])=>h('div.cr.bad.f',null,h('span.cs',null,ico('x')),h('b',null,l),h('span.why',null,r.why))));
    const pair=j.kind==='pair',nm=p.tun||jobTunnel(j);if(!run&&!made&&good.length&&(pair?p.kh:tun(nm))){made=true;answer(p,good,nm,pair)}return true};
  /* the test is over: every row that works gets a checkbox, what is in use is ticked, and one bar below acts on the ticks */
  function answer(p,good,nm,pair){const use=pair?ls=>{closeJobs();newTunnel({via:p.kh,use:ls})}:ls=>useCarrier(nm,ls),[l,r]=good[0],t=tun(nm),mix=pair||!!(t&&t.paired),start=pair?[l]:[...p.picks].filter(x=>good.some(g=>g[0]===x));start.forEach(x=>sel.add(x));
    const inUse=x=>!pair&&p.picks.has(x),same=()=>!pair&&sel.size===start.length&&start.every(x=>sel.has(x));
    /* the best carriers that can share one bond: at least half as fast as the winner, three at most */
    const mates=good.reduce((m,[q,x])=>m.length<3&&x.down>=r.down*.5&&canBond([...m,q],mix)?[...m,q]:m,[]);
    win.hidden=false;win.replaceChildren(h('div',null,h('span.mut',null,'Fastest on this route'),h('div.big',null,l,h('span.u.n',null,r.down.toFixed(1)+' MB/s'))),h('div.wb',null,inUse(l)?pillOf('up','In use'):btn(pair?'Make a tunnel on it':'Use '+l,'pri',()=>use([l])),mates.length>1&&btn('Tick the best '+mates.length,'',()=>{sel.clear();mates.forEach(x=>sel.add(x));paint()})));
    const say=h('span.mut'),goB=btn('Switch','pri',()=>use([...sel]));bar2.hidden=false;bar2.replaceChildren(say,goB);
    const paint=()=>{let blocked=0;good.forEach(([x])=>{const e=els.get(x),off=sel.size&&!sel.has(x)&&!canBond([...sel,x],mix);if(off)blocked++;e.classList.toggle('offr',!!off);e.classList.toggle('sel',sel.has(x));e.cb.setAttribute('aria-checked',sel.has(x));e.cb.disabled=!!off});
      goB.disabled=!sel.size||same();goB.lastChild.textContent=pair?'Make the tunnel':sel.size>1?'Bond these '+sel.size:'Switch';
      say.textContent=!sel.size?'Tick one carrier to switch to it, or several to bond them.':same()?'In use now: '+[...sel].join(' + ')+'. Tick more to bond them.':[...sel].join(' + ');bar2.title=blocked?'The grey ones cannot share a bond with what is ticked.':''};
    good.forEach(([x])=>{const e=els.get(x);e.cb=h('button.ckb',{type:'button',role:'checkbox','aria-label':'Use '+x},ico('check'));e.st.replaceChildren(e.cb);e.classList.add('pick');e.onclick=()=>{if(e.cb.disabled)return;sel.has(x)?sel.delete(x):sel.add(x);paint()}});paint()}}
/* the saved results of a tunnel's last carrier test, with the same choices as right after it */
export function lastResults(n,c){const id='last-'+n;S.job[id]={id,kind:'retest',state:'done',rc:0,started:c.at,log:['TUNNEL='+n,'ATPRESET='+(c.preset||''),...c.rows.map(x=>'ATROW='+x),...(c.use||[]).map(x=>'ATPICK='+x)]};const b=h('div.jv'),d=dlg('w.job',h('h2',null,'Carriers of '+n),h('p.mut.p6',null,'From the test of '+when(c.at)+'. Test again if the route has changed since.'),b,fx(btn('Test again','',()=>{d.close();askTest(n,{forceNew:true})},'restart'),btn('Close','pri',()=>d.close())));openD=d;carrierView(b,{id,kind:'retest',state:'done',started:c.at,tunnel:n,title:n})()}
/* ================= auto tune ================= */
const KNOB={sessions:['Sessions','separate sessions side by side'],conns:['Connections','links in each session'],mtu:['Packet size','bytes in one packet'],'win-max':['Window','MB one stream may have on the way'],'udp-hop':['Port hopping','packets before a new source port'],batch:['Batching','many packets per system call']};
function tuneView(b,j){const hd=h('div.big.n'),sub=h('span.mut'),gain=h('span.pill.up',{hidden:true}),g=h('div.kn'),note=h('p.mut.sm13');b.append(h('div.tnh',null,hd,h('div',null,sub,gain)),g,note);const K={};
  return()=>{const v=S.job[j.id],p=v&&parse(v);if(!p||!p.tplan.length)return false;const run=j.state==='running',ended=j.state==='failed'||j.state==='lost',tried=Object.values(p.trows).flatMap(r=>Object.values(r)),none=tried.filter(x=>x<=0).length,left=Object.values(p.tleft).flat().length,all=tried.filter(x=>x>0),best=p.tdone?p.tdone[0]:Math.max(0,...all),peak=Math.max(.1,...all),lo=all.length?Math.min(...all)*.6:0;
    odo(hd,best,1);sub.textContent=ended?'stopped early':p.tbase==null?'measuring the settings it has now':run?'best so far on '+p.car:p.tdone&&p.tdone[1]?'kept '+p.tdone[1]:left?'kept the settings it has':'it already ran at its fastest';gain.hidden=!(p.tgain>1);gain.textContent=p.tgain?'+'+Math.round((p.tgain-1)*100)+' %':'';note.textContent=run?'Each try restarts the tunnel, so open connections drop for a few seconds. The best value is tried again in turns with the current one, and stays only when it wins by 5 %.':p.tdone&&!p.tdone[1]?'Nothing was more than 5 % faster when it was tried again next to the current settings.'+(none?' '+none+' of '+tried.length+' values got no result.':'')+(left?' '+left+' more '+(left>1?'were':'was')+' not tested after two failed tries in a row.':''):'';
    p.tplan.forEach(([k,vals],ki)=>{const cur=p.tcur[k],row=p.trows[k]||{},base=row.now;let c=K[k];if(c&&c.cur!==cur){c.e.remove();c=null}
      if(!c){const cols=h('div.kc'),n=KNOB[k]||[k,''];c=K[k]={cur,e:h('div.kb',null,h('b',null,n[0]),h('span.dim',null,n[1]),cols)};c.x=[['now',cur||'']].concat(vals.filter(q=>q!==(cur||'')).map(q=>[q,q])).map(([id,q])=>{const s=h('span.n'),mx=h('div.kd',null,Array.from({length:10},()=>h('i'))),e=h('div',null,s,mx,h('em.n',null,q||p.tauto[k]||'auto'),h('small',null,id!=='now'?'':!q&&p.tauto[k]?'auto, now':'now'));cols.append(e);return{id,q,e,s,mx}});g.insertBefore(c.e,g.children[ki]||null)}
      const kept=p.tkeep[k];c.x.forEach(x=>{const sc=x.id==='now'?base:row[x.q],on=run&&p.tnow&&p.tnow[0]===k&&p.tnow[1]===(x.id==='now'?'now':x.q),win=kept!==undefined&&(kept?x.q===kept&&(x.id!=='now'||cur===kept):x.id==='now');x.e.className=(on?'now':sc!=null?'got':'')+(win?' best':'')+(sc!=null&&sc<=0?' bad':'');x.s.textContent=sc>0?sc.toFixed(1):sc===-1?'n/a':sc===-2?'failed':sc===0?'no link':'';const f=sc>0?Math.max(1,Math.round(1+(sc-lo)/Math.max(peak-lo,.01)*9)):0;[...x.mx.children].forEach((d,i)=>d.className=9-i<f?'on':'')})});return true}}
/* ================= everything else: its own lines as steps ================= */
function stepView(b){const box=h('div.srs');b.append(box);return(p,j)=>{let L=p?p.say.slice(-7):[];const run=j.state==='running';if(j.state==='failed'&&L.length>1&&/^error/i.test(L[L.length-1]))L=L.slice(0,-1);if(!L.length)L=[run?'Starting':'It ended before it printed anything.'];const old=[...box.children];while(old.length&&old[0].t!==L[0]&&old.some(o=>o.t===L[0]))old.shift().remove();if(old.length&&old[0].t!==L[0]){old.forEach(o=>o.remove());old.length=0}
  L.forEach((l,i)=>{const last=i===L.length-1,st=last&&run?'now':last&&j.state!=='done'&&!(p&&p.say[p.say.length-1]!==l)?'bad':'ok';let r=old[i];if(r&&r.t!==l){r.remove();r=null}if(!r){r=h('div.sr',null,h('span.cs'),h('span',null,says(l)));r.t=l;box.insertBefore(r,box.children[i]||null)}if(r.k!==st){r.k=st;r.className='sr '+st;r.firstChild.replaceChildren(st==='now'?spin():ico(st==='ok'?'check':'x'))}});while(box.childElementCount>L.length)box.lastChild.remove()}}
export function tokenBox(tok,svg){const t=h('textarea.in',{rows:3,readonly:true,'aria-label':'Token'});t.value=tok;const q=h('div.qr',{'aria-label':'QR code of the token'});if(svg){const d=new DOMParser().parseFromString(svg,'image/svg+xml').documentElement;if(d.nodeName==='svg')q.append(document.importNode(d,true))}return h('div.tokb'+(svg?'.q':''),null,svg&&q,h('div',null,t,h('div.wb',null,btn('Copy the token','pri',()=>copy(tok),'copy')),h('p.hint',null,'It holds the key. Anyone who has it can use this tunnel.')))}
/* ---- one job, in a dialog or on the Jobs page: the same body ---- */
function jobBody(j){const bd=h('div.jv.k-'+j.kind,{'data-job':j.id}),lg=h('div.log'),bar=h('div.jbar',null,h('i')),pl=h('span'),inf=h('span.mut.n'),end=h('div.jend'),f1=h('details.mo',null,h('summary',null,'Full log'),lg);let st='',view=null,steps=null,nlog=-1;
  const up=()=>{const v=S.job[j.id],p=v&&parse(v);if(v)Object.assign(j,{state:v.state,ended:v.ended,rc:v.rc,result:v.result});const run=j.state==='running',c=pct(j),t=(run?nowS():j.ended||j.started)-j.started;
    if(j.kind==='speedtest'){view=view||speedView(bd,j);view()}
    else if(v){if(!view)view=j.kind==='tune'?tuneView(bd,j):['use','bond','delete','rename'].includes(j.kind)?()=>false:carrierView(bd,j);const ok=view();if(ok){if(steps){steps.box.remove();steps=null}bd.classList.add('has')}else if(!bd.classList.contains('has')){if(!steps){const x=h('div');bd.append(x);steps={box:x,f:stepView(x)}}steps.f(p,j)}}
    else if(!bd.childElementCount)bd.append(h('div.wait1',null,spin()));if(v)bd.querySelector(':scope>.wait1')?.remove();
    bar.className='jbar '+j.state+(run&&c==null?' ind':'');bar.firstChild.style.width=c==null?'':c+'%';inf.textContent=j.miss>3?'waiting for the panel to come back':run?dur(t)+(c!=null?', '+c+' %':''):when(j.started)+(j.ended?', took '+dur(Math.max(1,t)):'')+', by '+(j.user||'schedule');
    if(p&&p.lines.length!==nlog){nlog=p.lines.length;const at=lg.scrollTop+lg.clientHeight>=lg.scrollHeight-8;lg.textContent=p.say.join('\n')||'nothing printed yet';if(at)lg.scrollTop=lg.scrollHeight}
    if(st!==j.state+!!v){st=j.state+!!v;pl.replaceChildren(jpill(j));end.replaceChildren();if(v&&!run){const r=v.result||{};
      if(j.state!=='done')end.append(h('div.note.bad',null,ico('warn'),h('div',null,h('b',null,j.rc===127?'The command could not start on this server':'It did not finish'),h('p',null,(/^error/i.test(p.say[p.say.length-1]||'')?p.say.slice(-1):p.say.slice(-2)).map(says).join(' ')||'It printed nothing (code '+j.rc+'). The server journal may say more.'))));
      if(r.TOKEN&&S.ov.host.role==='kharej')end.append(tokenBox(r.TOKEN)); /* only the other server needs it */

      if(j.kind==='pair'&&j.state==='done'&&r.LINK)end.append(h('div.note',null,ico('check'),h('div',null,h('b',null,'Paired'),h('p',null,'You can build tunnels to it from here now.')),btn('New tunnel','pri',()=>{closeJobs();newTunnel({via:r.KHAREJ||''})})));
      if(j.kind==='create'&&j.state==='done'&&r.TUNNEL&&tun(r.TUNNEL))end.append(h('div.wb',null,btn('Open '+r.TUNNEL,'pri',()=>{closeJobs();go('tunnels/'+r.TUNNEL)},'arrow')))}}};
  const el=h('div',null,h('div.jh',null,pl,inf),bar,bd,end,f1);el.up=up;up();if(!S.job[j.id])jobDetail(j.id).then(()=>{if(el.isConnected||el.up)up()});return el}
let openD=null;const closeJobs=()=>{if(openD)openD.close()};
const again=j=>{const n=jobTunnel(j);if(!n&&j.kind!=='backup')return null;return{speedtest:()=>runSpeed(n),retest:()=>{const q=(S.job[j.id]&&parse(S.job[j.id]).preset)||'';return q==='custom'?askTest(n,{forceNew:true}):runTest(n,q?{test:q}:{})},tune:()=>runTune(n),diagnose:()=>act('tunnels/'+enc(n)+'/diagnose'),actest:()=>act('tunnels/'+enc(n)+'/ac-test'),backup:()=>act('backups')}[j.kind]||null};
const ctl=(j,cmd,label)=>act('jobs/'+j.id+'/ctl',{body:{cmd,label}});
function foot(j,close){const a=h('div.fx');let k='';a.up=()=>{const v=S.job[j.id],p=v&&parse(v),run=j.state==='running',test=run&&p&&p.plan>0,key=j.state+test+(p?p.now:'');if(key===k)return;k=key;const g=!run&&again(j);
    a.replaceChildren(...[test&&btn('End the test','',()=>ctl(j,'stop',p.now),'stop'),test&&(()=>{const s=btn(p.now?'Skip '+p.now:'Skip','',()=>ctl(j,'skip',p.now),'skip');s.disabled=!p.now;return s})(),!run&&j.kind==='speedtest'&&sizePick(),g&&btn('Run again',close?'':'pri',()=>{if(close)close();return g()},'restart'),close&&btn(run?'Close, it keeps running':'Done',run?'':'pri',close)].filter(Boolean))};a.up();return a}
export function openJob(id){closeJobs();const j=S.jobs.find(x=>x.id===id)||{id,kind:'',title:'Starting',state:'running',started:nowS(),rc:0};const T=h('h2',null,j.title),hold=h('div');let v=null,a=null;const d=openD=dlg('w.job',T,hold);
  const build=()=>{v=jobBody(j);a=foot(j,()=>d.close());hold.replaceChildren(v,a)};const f=()=>{const x=S.jobs.find(q=>q.id===id);if(!j.kind){if(!x)return;Object.assign(j,x);T.textContent=j.title;build();return}if(x&&x!==j)Object.assign(j,{miss:x.miss});v.up();a.up()};
  if(j.kind)build();else hold.append(h('div.wait1',null,spin()));const off=onJobs(f);d.addEventListener('close',()=>{off();if(openD===d)openD=null});if(!j.kind){jobStarted(id);jobDetail(id).then(x=>{if(x&&!j.kind){Object.assign(j,x);T.textContent=j.title;build()}})}}
hooks.openJob=openJob;
/* ================= starting them ================= */
const SIZES=[[10,'10 MB'],[25,'25 MB'],[50,'50 MB'],[100,'100 MB'],[500,'500 MB']];let mbNow=+(localStorage.getItem('speed-mb')||10);
export const sizePick=()=>tip(h('div.szp',null,pickOne(SIZES.map(([a,b])=>[String(a),b]),String(mbNow),v=>{mbNow=+v;try{localStorage.setItem('speed-mb',v)}catch(e){}},'How much to send each way')),()=>tb('Each way',mbNow+' MB',[],'More data gives a steadier number on a fast link. It counts as traffic.'));
export const sizeNow=()=>mbNow;
const watch=(n,k)=>{const j=running().find(x=>jobTunnel(x)===n&&x.kind===k);if(j)openJob(j.id);return !!j};
export const runSpeed=(n,quiet)=>watch(n,'speedtest')?null:act('tunnels/'+enc(n)+'/speedtest',{body:{mb:mbNow},quiet});
export const runTune=async n=>{if(!watch(n,'tune')&&await ask('Auto tune '+n+'?',{text:'It restarts '+n+' for every value it tries, 10 to 30 times in 5 to 10 minutes. Everyone on it is cut off for a few seconds each time, so pick a quiet hour. If the tunnel stops working on the way, it puts the settings back and ends.',ok:'Start'}))act('tunnels/'+enc(n)+'/tune')};
export const runTest=(n,body)=>watch(n,'retest')?null:act('tunnels/'+enc(n)+'/retest',{body:{...body,pick:'best'}});
export async function askTest(n,opts={}){
  if(watch(n,'retest'))return;
  if(!(opts&&opts.forceNew)){
    const c=await get('tunnels/'+enc(n)+'/carriers');
    if(c&&Array.isArray(c.rows)&&c.rows.length>0){lastResults(n,c);return}
  }
  const p=testPick(),err=h('p.err',{role:'alert'});
  const d=dlg('w',h('h2',null,'Test the carriers of '+n),h('p.mut.p6',null,'The fastest one is used when the test ends. Then you can switch to any other, or tick several to bond them, direct and reverse.'),p,err,fx(btn('Cancel','',()=>d.close()),btn('Start the test','pri',()=>{if(err.textContent=p.wrong())return;d.close();return runTest(n,p.value())})))}
/* ---- a tool button: it shows its last result, fills up while it runs, and opens the running job ---- */
export function tool(o){const l=h('b',null,o.label),s=h('span.n'),ic=h('span.ti2',null,ico(o.icon)),b=h('button.tool',{type:'button',disabled:!!o.off,onclick:()=>{const j=o.kind&&running().find(x=>jobTunnel(x)===o.t&&x.kind===o.kind);j?openJob(j.id):o.run()}},ic,h('span.tx',null,l,s));let on=null;
  const f=()=>{const j=o.kind&&running().find(x=>jobTunnel(x)===o.t&&x.kind===o.kind),p=j?pct(j):null,la=o.kind&&S.jobs.find(x=>x.state!=='running'&&x.kind===o.kind&&jobTunnel(x)===o.t);b.style.setProperty('--p',j?(p==null?8:p)+'%':'0%');b.classList.toggle('on',!!j);s.textContent=j?(p==null?'running, watch':p+' %, watch'):o.sub||(la?la.state==='done'?result(la).split(/ down,|, /)[0].replace(' chosen',''):'failed last time':'never run');if(on!==!!j){on=!!j;ic.replaceChildren(j?spin():ico(o.icon))}};f();if(o.kind)onLeave(onJobs(f));
  return tip(b,()=>{const la=o.kind&&S.jobs.find(x=>x.state!=='running'&&x.kind===o.kind&&jobTunnel(x)===o.t);return tb(o.label,null,[],o.desc+(la?' Last: '+result(la)+', '+when(la.started)+'.':''))})}
/* ================= rows, the card and the page ================= */
export function jrow(j,o={}){const s=h('span.n.mut'),p=h('span'),ic=h('span.ji');let st='';const b=h('button.jr',{type:'button','aria-current':o.sel?'true':null,onclick:()=>o.pick?o.pick(j):openJob(j.id)},ic,h('span.jt',null,h('b',null,j.title),s),h('span.dim.n.jw',null,when(j.started)),p);
  b.up=()=>{const x=S.jobs.find(q=>q.id===j.id)||j;s.textContent=result(x);const c=pct(x);b.style.setProperty('--p',x.state==='running'?(c==null?8:c)+'%':'0%');if(st!==x.state){st=x.state;p.replaceChildren(jpill(x));ic.replaceChildren(x.state==='running'?spin():ico(x.state==='done'?kind(x)[0]:'x'))}};b.up();return b}
/* a list that follows the server: rows are rebuilt only when the set of jobs changes */
export function jobList(pickF,n,o={}){const box=h('div.jls'+(o.two?'.two':''));let key=null;const f=()=>{const L=S.jobs.filter(pickF).slice(0,n),k=L.map(j=>j.id).join();if(k!==key){key=k;box.replaceChildren(...(L.length?L.map(j=>jrow(j,o.row&&o.row(j))):[h('p.mut.pe',null,o.empty||'Nothing here yet.')]))}else box.querySelectorAll('.jr').forEach(r=>r.up())};f();onLeave(onJobs(f));box.redo=()=>{key=null;f()};return box}
export const jobsCard=(c,t,n=t?5:6)=>card(c,[t?'Jobs of this tunnel':'Jobs',small('latest')],btn('All jobs','',()=>go('jobs')),jobList(j=>!t||jobTunnel(j)===t,n));
let sel='',flt='all';
export function jobsPage(a){if(!jobsKnown()){onLeave(onJobs(()=>redraw()));return[head('Jobs','Every test, update and backup is kept. Open one to see its result again.'),h('div.wait1',null,spin())]}
  if(a)sel=a;const view=h('section.card.c7.jd'),sched=h('div');let cur='',bd=null,ft=null;const match=j=>flt==='all'||(flt==='failed'?j.state==='failed'||j.state==='lost':kind(j)[2]===flt);
  const show=()=>{const L=S.jobs.filter(match),j=L.find(x=>x.id===sel)||L[0];if(!j){cur='';view.replaceChildren(h('p.mut',null,'Pick a job to see its result again.'));return}if(cur===j.id){bd.up();ft.up();return}cur=j.id;bd=jobBody(j);ft=foot(j);const n=jobTunnel(j);view.replaceChildren(h('div.ch',null,h('h2',null,j.title),n&&tun(n)&&btn('Open '+n,'',()=>go('tunnels/'+n))),bd,ft)};
  const list=jobList(match,60,{empty:'No jobs of this kind yet.',row:j=>({sel:j.id===(sel||(S.jobs.find(match)||{}).id),pick:x=>{sel=x.id;if(innerWidth<1000)return openJob(x.id);list.redo();show()}})});show();onLeave(onJobs(show));
  get('schedule').then(x=>{if(!x)return;const at=t=>t?t<nowS()?'due now':new Date(t*1000).toLocaleDateString('en-US',{weekday:'short'})+' '+when(t).split(' ').pop():'off';sched.replaceChildren(...[['gauge','Speed test of every tunnel',x.speed,x.speed_every],['box','Backup of this server',x.backup,x.backup_every],['shield','Certificate renewal',x.cert]].map(([i,l,t,e])=>h('div.kv',null,h('span.kvi',null,ico(i),l),h('span.mut.n',null,at(t)))))});
  return[head('Jobs','Every test, update and backup is kept. Open one to see its result again.',seg([['all','All'],['speed','Speed tests'],['test','Carrier tests'],['tune','Tuning'],['other','Other'],['failed','Failed']],flt,k=>{flt=k;sel='';list.redo();cur='';show()},'Kind')),h('div.grid.top',null,h('div.c5.stack',null,h('section.card.jll',null,list),h('section.card',null,h('div.ch',null,h('h2',null,'Coming up',small('runs by itself')),btn('Schedules','',()=>go('settings/schedules'))),sched)),view)]}
/* a file answer: the password check first, then the browser saves it */
export async function download(path,body){let r;try{r=await fetch('api/'+path,{method:'POST',headers:{'X-Requested-With':'panel','Content-Type':'application/json'},credentials:'same-origin',body:JSON.stringify(body)})}catch(e){return toastErr('No answer from the server.')}
  if(!r.ok){let j={};try{j=await r.json()}catch(e){}return toastErr(j.error||'Failed ('+r.status+')')}const m=/filename="([^"]+)"/.exec(r.headers.get('Content-Disposition')||'');saveBlob(await r.blob(),m?m[1]:'download')}
