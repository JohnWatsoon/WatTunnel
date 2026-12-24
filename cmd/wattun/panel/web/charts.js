// The panel's other pictures of data: the uptime ribbon, the speed dial, the run history, the clock and the month.
import {RM,h,sv,$$,tip,tipAt,tipOff,tb,hm,hms,dur,when,dayName,spl,sum,nowD} from './ui.js';
/* ---- the uptime ribbon: one continuous band per tunnel, cut exactly where the link was lost ----
   w is the panel's watchdog row: from, seen, spans [[start,end]], hours, ongoing_since. One time line runs through every
   ribbon of a card, so an outage that hit all tunnels at once reads as one event. */
export function ribbons(rows,o={}){const box=h('div.rbs'+(o.big?'.big':'')),cur=h('div.rcur',null,h('span.n'));const day=86400;
  rows.forEach((w,k)=>{const from=w.from,to=from+day,x=t=>Math.max(0,Math.min(100,(t-from)/day*100)),seen=Math.max(from,w.seen||to),band=h('div.rband',{css:{'--w':k}});
    if(seen>from)band.append(h('i.rno',{css:{left:0,width:x(seen)+'%'}}));
    const spans=(w.spans||[]).slice().sort((a,b)=>a[0]-b[0]);let at=seen;const upTo=t=>{if(t>at)band.append(h('i.rup',{css:{left:x(at)+'%',width:x(t)-x(at)+'%'}}));};
    spans.forEach(([a,b])=>{upTo(a);at=Math.max(at,b)});if(at<to)upTo(to);
    spans.forEach(([a,b])=>band.append(h('i.rdn'+(w.ongoing_since===a?'.on':''),{css:{left:x(a)+'%',width:x(b)-x(a)+'%'}})));
    if(!w.off)band.append(h('i.rnow'+(w.ongoing_since?'.bad':'')));
    const line=h('div.rrow',null,o.names===false?null:h('div.rh',null,h('span',null,h('i.d',{css:{color:o.col?o.col(w.name):'var(--dim)'}}),w.name),h('span.n'+(w.ongoing_since?'.badt':'.mut'),null,w.ongoing_since?'down for '+dur(to-w.ongoing_since):w.seen?spl(Math.floor(w.uptime_pct*100)/100,'%'):'no data')),band);
    const say=e=>{const r=band.getBoundingClientRect(),p=Math.max(0,Math.min(.9999,(e.clientX-r.left)/r.width)),t=from+p*day,near=spans.map(s=>[Math.max(0,s[0]-t,t-s[1])/day*r.width,s]).sort((a,b)=>a[0]-b[0])[0],hit=near&&near[0]<7?near[1]:null;
      const q=box.getBoundingClientRect();cur.classList.add('on');cur.style.transform='translateX('+(r.left-q.left+p*r.width)+'px)';cur.firstChild.textContent=hm(t);
      $$('.rdn.hot').forEach(i=>i.classList.remove('hot'));if(hit)[...band.querySelectorAll('.rdn')][spans.indexOf(hit)]?.classList.add('hot');
      const i=Math.floor((t-from)/3600),hs=from+i*3600,he=hs+3600,inH=spans.filter(s=>s[1]>hs&&s[0]<he),lost=sum(inH,s=>Math.min(he,s[1])-Math.max(hs,s[0]));
      const head=w.name+', '+hm(hs)+' to '+(i===23?'now':hm(he));let b;
      if(he<=seen||!w.seen)b=tb(head,'no data',[],'The panel was not watching this tunnel yet.');
      else if(!inH.length)b=tb(head,'100 %',[],hs<seen?'Up since the panel started watching at '+hm(seen)+'.':'Up the whole hour.');
      else b=tb(head,'down '+dur(lost),inH.slice(0,4).map(s=>({c:s===hit?'var(--red)':null,l:hms(s[0]),v:w.ongoing_since===s[0]?'still down':dur(s[1]-s[0])})),(inH.length>4?'And '+(inH.length-4)+' more. ':'')+'It should run, but had no live link to the other server.');
      tipAt(band,e.clientX,r.top,r.bottom,b)};
    band.addEventListener('pointermove',say);band.addEventListener('pointerdown',say);band.addEventListener('pointerleave',()=>{tipOff(band);cur.classList.remove('on');$$('.rdn.hot').forEach(i=>i.classList.remove('hot'))});box.append(line)});
  box.append(cur);const f=rows[0]&&rows[0].from;if(f&&o.axis!==false){const ax=h('div.rax.n',{'aria-hidden':'true'});for(let i=0;i<=24;i+=6)ax.append(h('span',null,i===24?'now':hm(f+i*3600)));box.append(ax)}
  box.setAttribute('role','img');box.setAttribute('aria-label',rows.map(w=>w.name+' '+(w.seen?w.uptime_pct.toFixed(2)+' % up, '+w.outages+' outages':'no data')).join('; '));return box}
/* ---- the speed dial: an even-spaced scale that suits 2 MB/s and 200 MB/s alike ---- */
const STOPS=[0,1,5,10,25,50,100,250,1000];
const pos=v=>{for(let i=1;i<STOPS.length;i++)if(v<=STOPS[i])return Math.min(1,(i-1+(v-STOPS[i-1])/(STOPS[i]-STOPS[i-1]))/7);return 1};
const A0=205,SW=230,pt=(r,p)=>{const a=(A0-SW*p)*Math.PI/180;return [160+r*Math.cos(a),150-r*Math.sin(a)]};
const arc=(r,p=1)=>{const a=pt(r,0),b=pt(r,p);return `M${a[0].toFixed(2)} ${a[1].toFixed(2)}A${r} ${r} 0 ${SW*p>180?1:0} 1 ${b[0].toFixed(2)} ${b[1].toFixed(2)}`};
export function dial(){const g=sv('svg',{viewBox:'0 0 320 222',class:'dial','aria-hidden':'true'});const T=57,ticks=[];
  for(let i=0;i<T;i++){const p=i/(T-1),big=i%8===0,a=pt(big?143:144,p),b=pt(big?152:149,p);const l=sv('line',{x1:a[0],y1:a[1],x2:b[0],y2:b[1],class:'dt'+(big?' b':'')});l.style.setProperty('--w',i);ticks.push(l);g.append(l)}
  STOPS.slice(0,8).forEach((v,i)=>{const q=pt(100,i/7);g.append(sv('text',{x:q[0],y:q[1]+4,'text-anchor':'middle',class:'dn'},document.createTextNode(v)))});
  const mk=(r,c)=>{const n=sv('path',{d:arc(r),class:'da '+c,pathLength:1});return n};
  g.append(sv('path',{d:arc(129),class:'da t1'}),sv('path',{d:arc(114),class:'da t2'}));const run=mk(129,'run'),d=mk(129,'dl'),u=mk(114,'ul'),usual=sv('path',{class:'dus'}),k=sv('circle',{r:6.5,class:'dk'}),k2=sv('circle',{r:4.5,class:'dk u'});g.append(run,d,u,usual,k,k2);
  const st={d:0,u:0,vd:0,vu:0,td:0,tu:0};let raf=0,last=0,cb=null;
  const paint=()=>{const pd=pos(st.d),pu=pos(st.u);[[d,pd,k,129],[u,pu,k2,114]].forEach(([p,v,c,r])=>{p.style.strokeDashoffset=1-v;p.style.opacity=v>.002?1:0;const q=pt(r,v);c.setAttribute('cx',q[0]);c.setAttribute('cy',q[1]);c.style.opacity=v>.002?1:0});const m=Math.max(pd,pu);ticks.forEach((l,i)=>l.classList.toggle('on',m>.002&&i/(T-1)<=m));cb&&cb(st.d,st.u)};
  /* a damped spring towards the last measured value: real samples a quarter second apart still move like a needle */
  const step=now=>{const dt=Math.min(.04,(now-last)/1000||.016);last=now;let busy=false;[['d','vd','td'],['u','vu','tu']].forEach(([a,v,t])=>{const f=(st[t]-st[a])*46-st[v]*11;st[v]+=f*dt;st[a]=Math.max(0,st[a]+st[v]*dt);if(Math.abs(st[t]-st[a])>.004*Math.max(1,st[t])||Math.abs(st[v])>.02)busy=true;else{st[a]=st[t];st[v]=0}});paint();raf=busy&&g.isConnected?requestAnimationFrame(step):0};
  const go=()=>{if(RM){st.d=st.td;st.u=st.tu;return paint()}if(!raf){last=performance.now();raf=requestAnimationFrame(step)}};paint();
  return{el:g,on:f=>cb=f,set(a,b){st.td=a;st.tu=b;go()},jump(a,b){st.d=st.td=a;st.u=st.tu=b;st.vd=st.vu=0;paint()},wait:w=>g.classList.toggle('wait',w),usual(v){if(!v)return usual.removeAttribute('d');const p=pos(v),a=pt(120.5,p),b=pt(137.5,p);usual.setAttribute('d',`M${a[0]} ${a[1]}L${b[0]} ${b[1]}`)}}}
/* ---- past speed tests: download grows up, upload grows down from one line ---- */
export function runs(rows,o={}){const box=h('div.runs'+(o.cls?'.'+o.cls:'')),m=Math.max(...rows.flatMap(r=>[r.down,r.up]),1),md=Math.max(...rows.map(r=>r.down),.01),mu=Math.max(...rows.map(r=>r.up),.01);
  box.style.setProperty('--ru',(Math.max(.25,Math.min(.75,md/(md+mu)))*100).toFixed(1)+'%');
  rows.forEach((r,i)=>{const bad=!r.down&&!r.up,b=h('button.run1'+(bad?'.bad':'')+(i===rows.length-1?'.last':''),{type:'button','aria-label':r.name+', '+r.down.toFixed(1)+' MB/s down, '+r.up.toFixed(1)+' up',css:{'--w':i},onclick:()=>o.pick&&o.pick(r)},h('span.ru',null,h('i',{css:{height:Math.max(bad?0:3,r.down/md*100)+'%'}})),h('span.rd',null,h('i',{css:{height:Math.max(bad?0:3,r.up/mu*100)+'%'}})));
    box.append(tip(b,()=>tb(r.name,when(r.t),bad?[]:[{c:'var(--green)',l:'Download',v:r.down.toFixed(1)+' MB/s'},{c:'var(--blue)',l:'Upload',v:r.up.toFixed(1)+' MB/s'}],(r.error?r.error.slice(0,160):r.carrier+', '+r.mb+' MB each way')+(r.auto?', scheduled':''))))});return box}
/* ---- traffic by hour as a clock face: v[0..23], now = the hour running ---- */
export function clock(v,o){const m=Math.max(...v.map(x=>x.b),1),g=sv('svg',{viewBox:'0 0 240 240',role:'img','aria-label':'Traffic by hour of the day'});const best=v.reduce((a,x,i)=>x.b>v[a].b?i:a,0);const c1=sv('text',{x:120,y:122,'text-anchor':'middle',class:'ck1'}),c2=sv('text',{x:120,y:137,'text-anchor':'middle',class:'ck2'});const mid=(a,b)=>{c1.textContent=a;c2.textContent=b};const rest=()=>v[best].b?mid(String(best).padStart(2,'0')+':00','busiest hour'):mid('–','no traffic yet');
  for(let i=0;i<24;i+=6){const a=i/24*2*Math.PI-Math.PI/2;g.append(sv('text',{x:120+44*Math.cos(a),y:124+43*Math.sin(a),'text-anchor':'middle',class:'ck3'},document.createTextNode(i)))}
  v.forEach((x,i)=>{const a=i/24*2*Math.PI-Math.PI/2,r1=54+x.b/m*56,c=Math.cos(a),q=Math.sin(a),l=sv('line',{x1:120+54*c,y1:120+54*q,x2:120+r1*c,y2:120+r1*q,class:i===o.now?'cn':x.old?'co':'cd','stroke-width':8,'stroke-linecap':'round'});l.style.setProperty('--w',i);tip(l,()=>o.tip(x,i));l.addEventListener('pointerenter',()=>mid(o.val(x),String(i).padStart(2,'0')+':00'));l.addEventListener('pointerleave',rest);g.append(l)});g.append(c1,c2);rest();return h('div.clk',null,g)}
/* ---- a month of days, one square each: outages is the uptime answer, first the first day the panel has data for ---- */
export function month(outages,first,n=30){const box=h('div.m30');const d0=nowD();d0.setHours(0,0,0,0);
  for(let i=n-1;i>=0;i--){const a=new Date(d0);a.setDate(a.getDate()-i);const s=a/1000,e=s+86400,o=outages.filter(x=>x.end>s&&x.start<e),lost=sum(o,x=>Math.min(e,x.end)-Math.max(s,x.start)),none=e<=first;
    const by={};o.forEach(x=>{by[x.tunnel]=(by[x.tunnel]||0)+Math.min(e,x.end)-Math.max(s,x.start)});
    box.append(tip(h('i'+(none?'.o':!o.length?'':lost>1800?'.x':'.s'),{css:{'--w':n-1-i}}),()=>tb(dayName(a,{weekday:'short',month:'short',day:'numeric'}),none?'no data':o.length?o.length+(o.length>1?' outages':' outage'):'no outage',Object.entries(by).slice(0,5).map(([k,v])=>({l:k,v:'down '+dur(v)})),i===0?'today so far':'')))}
  return box}
