// The panel's charts: the live area chart, the uptime ribbon, the speed dial, the run history, the clock and the month.
import {RM,h,sv,NS,$$,tip,tipAt,tipOff,tb,sized,hm,hms,dur,when,dayName,spl,sum} from './ui.js';
const nice=v=>{const p=10**Math.floor(Math.log10(v));return [1,1.5,2,3,4,5,6,8,10].map(x=>x*p).find(x=>x>=v*.999)};
let uid=0;
/* a smooth line through the samples that never overshoots them (monotone cubic), so a flat stretch stays flat */
function smooth(p){const n=p.length;if(n<3)return p.map((q,i)=>(i?'L':'M')+q[0].toFixed(1)+' '+q[1].toFixed(1)).join('');
  const d=[],m=[];for(let i=0;i<n-1;i++)d.push((p[i+1][1]-p[i][1])/(p[i+1][0]-p[i][0]||1));m[0]=d[0];m[n-1]=d[n-2];
  for(let i=1;i<n-1;i++)m[i]=d[i-1]*d[i]<=0?0:2*d[i-1]*d[i]/(d[i-1]+d[i]);
  let s='M'+p[0][0].toFixed(1)+' '+p[0][1].toFixed(1);for(let i=0;i<n-1;i++){const x=(p[i+1][0]-p[i][0])/3;s+='C'+(p[i][0]+x).toFixed(1)+' '+(p[i][1]+m[i]*x).toFixed(1)+' '+(p[i+1][0]-x).toFixed(1)+' '+(p[i+1][1]-m[i+1]*x).toFixed(1)+' '+p[i+1][0].toFixed(1)+' '+p[i+1][1].toFixed(1)}return s}
/* area(get,{label,h,bare,ms}): get() gives {series:[{v,c,n}],labels,at(i),rows(i)}; redraw(true) slides one step in ms */
export function area(get,o){const box=h('div.chart',{role:'img','aria-label':o.label,css:o.h?{'min-height':o.h+'px'}:{}}),id='p'+(++uid);let hover=-1,geo=null,first=!RM&&o.intro!==false,top=0;const hold=h('div');box.append(hold);
  const draw=(w,H,slide)=>{const g=get(),{series,labels}=g,n=series[0].v.length,b=o.bare,L=b?0:36,R=b?6:8,T=8,B=b?4:24;if(n<2)return;
    const want=nice(Math.max(o.min||.1,...series.flatMap(s=>s.v))*1.08);if(want>top||want<top*.55||!slide)top=want;
    const X=i=>L+i*(w-L-R)/(n-1),Y=v=>T+(1-v/top)*(H-T-B),dx=(w-L-R)/(n-1);geo={...g,X,Y,n,L,R,w,H};
    let s=`<svg class="${first?'intro':''}" width="${w}" height="${H}" aria-hidden="true"><defs><clipPath id="${id}c"><rect x="${L}" width="${w-L-R+1}" height="${H}"/></clipPath><pattern id="${id}" width="5" height="5" patternUnits="userSpaceOnUse"><circle cx="2.5" cy="2.5" r=".95" fill="${series[0].c}" opacity=".6"/></pattern><linearGradient id="${id}g" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#fff"/><stop offset="1" stop-color="#fff" stop-opacity="0"/></linearGradient><mask id="${id}m" maskUnits="userSpaceOnUse" x="-40" y="0" width="${w+80}" height="${H}"><rect x="-40" width="${w+80}" height="${H-B}" fill="url(#${id}g)"/></mask></defs>`;
    if(!b)for(let k=0;k<=4;k++){const v=top*k/4;if(k%2===0)s+=`<text x="0" y="${Y(v)+4}">${+v.toFixed(2)}</text>`;s+=`<line class="gl" x1="${L}" x2="${w-R}" y1="${Y(v)}" y2="${Y(v)}"/>`}
    s+=`<g clip-path="url(#${id}c)"><g class="mv">`;
    series.forEach((q,k)=>{const d=smooth(q.v.map((v,i)=>[X(i),Y(v)]));if(!k)s+=`<path class="ar" d="${d}L${X(n-1)} ${Y(0)}L${L} ${Y(0)}Z" fill="url(#${id})" mask="url(#${id}m)"/>`;s+=`<path class="ln" pathLength="1" d="${d}" fill="none" stroke="${q.c}" stroke-width="${k?1.4:2}" stroke-linejoin="round"/>`});s+='</g></g>';
    series.forEach((q,k)=>{const y=Y(q.v[n-1]);if(!k&&!RM)s+=`<circle class="dp" r="3.5" cx="${X(n-1)}" cy="${y}" fill="${q.c}"/>`;s+=`<circle r="${k?2.5:3.5}" fill="${q.c}" cx="${X(n-1)}" cy="${y}"/>`});
    labels.forEach((l,i)=>{s+=`<text x="${L+i*(w-L-R)/(labels.length-1)}" y="${H-4}" text-anchor="${i?i===labels.length-1?'end':'middle':'start'}">${l}</text>`});
    if(hover>=0){s+=`<line class="hx" x1="${X(hover)}" x2="${X(hover)}" y1="${T}" y2="${H-B}"/>`;series.forEach(q=>s+=`<circle class="hd" r="4.5" cx="${X(hover)}" cy="${Y(q.v[hover])}" fill="${q.c}"/>`)}
    hold.innerHTML=s+'</svg>';if(slide&&hover<0&&!RM){const m=hold.querySelector('.mv');m.style.setProperty('--dx',dx+'px');m.style.setProperty('--ms',(o.ms||1000)+'ms');m.classList.add('sl')}};
  const re=sized(box,(w,H)=>{draw(w,H);if(first)setTimeout(()=>first=false,1300)});box.redraw=sl=>{if(first&&sl)return;geo?draw(geo.w,geo.H,sl):re();if(hover>=0)show()};
  const show=()=>{const r=box.getBoundingClientRect(),x=geo.X(hover),q=geo.series;tipAt(box,r.left+x,r.top+geo.Y(Math.max(...q.map(s=>s.v[hover]))),r.bottom,geo.tip?geo.tip(hover):tb(geo.at(hover),'↓ '+q[0].v[hover].toFixed(2)+' MB/s',geo.rows?geo.rows(hover):[],q[1]?'↑ '+q[1].v[hover].toFixed(2)+' MB/s':''))};
  box.onpointermove=e=>{if(!geo)return;const r=box.getBoundingClientRect(),i=Math.max(0,Math.min(geo.n-1,Math.round((e.clientX-r.left-geo.L)/((geo.w-geo.L-geo.R)/(geo.n-1)))));if(i!==hover){hover=i;draw(geo.w,geo.H)}show()};
  box.onpointerleave=()=>{hover=-1;tipOff(box);geo&&draw(geo.w,geo.H)};return box}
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
export function month(outages,first,n=30){const box=h('div.m30');const d0=new Date();d0.setHours(0,0,0,0);
  for(let i=n-1;i>=0;i--){const a=new Date(d0);a.setDate(a.getDate()-i);const s=a/1000,e=s+86400,o=outages.filter(x=>x.end>s&&x.start<e),lost=sum(o,x=>Math.min(e,x.end)-Math.max(s,x.start)),none=e<=first;
    const by={};o.forEach(x=>{by[x.tunnel]=(by[x.tunnel]||0)+Math.min(e,x.end)-Math.max(s,x.start)});
    box.append(tip(h('i'+(none?'.o':!o.length?'':lost>1800?'.x':'.s'),{css:{'--w':n-1-i}}),()=>tb(dayName(a,{weekday:'short',month:'short',day:'numeric'}),none?'no data':o.length?o.length+(o.length>1?' outages':' outage'):'no outage',Object.entries(by).slice(0,5).map(([k,v])=>({l:k,v:'down '+dur(v)})),i===0?'today so far':'')))}
  return box}
/* ---- stacked columns: D[i][k] bytes, cols[k] colour; o: lab(i), names, val(v), tipRows ---- */
export function stacks(D,cols,o){const box=h('div.chart',{role:'img','aria-label':o.label,css:{'min-height':(o.h||270)+'px'}}),hold=h('div');box.append(hold);let first=!RM;
  sized(box,(w,H)=>{const L=52,B=24,top=nice(Math.max(...D.map(d=>sum(d)),1)*1.05),bw=(w-L)/D.length,Y=v=>8+(1-v/top)*(H-B-8),every=Math.ceil(D.length/(w<500?4:8));const g=document.createElementNS(NS,'svg');g.setAttribute('width',w);g.setAttribute('height',H);if(first)g.setAttribute('class','grow');
    for(let k=0;k<=4;k++){g.append(sv('line',{class:'gl',x1:L,x2:w,y1:Y(top*k/4),y2:Y(top*k/4)}));if(k%2===0)g.append(sv('text',{x:0,y:Y(top*k/4)+4},document.createTextNode(o.val(top*k/4))))}
    D.forEach((d,i)=>{let y=0;const c=sv('g',{class:'col'});c.style.setProperty('--w',i);d.forEach((v,k)=>{const a=Y(y+v),b=Y(y);y+=v;if(b-a>.6)c.append(sv('rect',{x:L+i*bw+bw*.14,width:bw*.72,y:a,height:Math.max(.5,b-a-1.5),rx:Math.min(3,bw*.2),fill:cols[k]}))});g.append(c);
      if(i%every===0&&i<D.length-Math.max(1,every*.8)||i===D.length-1)g.append(sv('text',{x:i===D.length-1?w:L+i*bw+bw/2,y:H-4,'text-anchor':i===D.length-1?'end':'middle'},document.createTextNode(o.lab(i))))});hold.replaceChildren(g);setTimeout(()=>{first=false;g.classList.remove('grow')},1500);
    box.onpointermove=e=>{const b=box.getBoundingClientRect(),i=Math.max(0,Math.min(D.length-1,Math.floor((e.clientX-b.left-L)/bw))),a=sum(D[i]);g.classList.add('hot');g.querySelectorAll('.col').forEach((c,k)=>c.classList.toggle('on',k===i));tipAt(box,b.left+L+i*bw+bw/2,b.top+Y(a),b.bottom,o.tip(i,a))};box.onpointerleave=()=>{tipOff(box);g.classList.remove('hot')}});return box}
