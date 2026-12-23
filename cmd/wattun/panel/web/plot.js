// The panel's two charts: a line that flows with the clock (plot) and columns that grow from the ground (bars).
// A chart keeps its picture between redraws of a page: new numbers move it, nothing starts over.
import {RM,h,cv,tipAt,tipOff,tb,hm,hms} from './ui.js';
import {mount,rgb,fit,fresh} from './matrix.js';
export const nice=v=>{if(!(v>0))return 1;const p=10**Math.floor(Math.log10(v));return [1,1.5,2,3,4,5,6,8,10].map(x=>x*p).find(x=>x>=v*.999)};
const ease=t=>t<=0?0:t>=1?1:1-(1-t)**3,MEM={};
/* the server's clock, read between its one-second beats, so that a live line moves evenly however the beats arrive */
let off=null,seen=0;
export const beat=t=>{if(!t||t===seen)return;seen=t;const m=t-performance.now()/1000;off=off==null||Math.abs(m-off)>3?m:off+(m-off)*.08};
const clockNow=()=>off==null?Date.now()/1000:performance.now()/1000+off;
/* monotone cubic: smooth through the samples and never above or below them */
function curve(p){const n=p.length,d=[],m=new Array(n).fill(0);for(let i=0;i<n-1;i++)d.push((p[i+1][1]-p[i][1])/(p[i+1][0]-p[i][0]||1));for(let i=1;i<n-1;i++)m[i]=d[i-1]*d[i]<=0?0:2*d[i-1]*d[i]/(d[i-1]+d[i]);let k=0;
  return t=>{if(!n)return 0;if(t<=p[0][0])return p[0][1];if(t>=p[n-1][0])return p[n-1][1];if(p[k][0]>t)k=0;while(p[k+1][0]<t)k++;const a=p[k],b=p[k+1],w=b[0]-a[0],u=(t-a[0])/w,u2=u*u,u3=u2*u;return Math.max(0,(2*u3-3*u2+1)*a[1]+(u3-2*u2+u)*w*m[k]+(3*u2-2*u3)*b[1]+(u3-u2)*w*m[k+1])}}
const STEP=[15,30,60,120,300,600,900,1800,3600,7200,10800,14400,21600,43200,86400,172800];
/* plot(get, o): get() answers {id, span (seconds), step, live, end, series:[{c,n,p:[[time,value],...]}], rows(time)}.
   o: key (what the chart remembers itself by), label, h, bare, max (a fixed top), val(v), quiet (no hover) */
export function plot(get,o){const c=h('canvas',{'aria-hidden':'true'}),pulse=h('i.pdot',{hidden:true}),box=h('div.chart',{role:'img','aria-label':o.label,css:o.h?{'min-height':o.h+'px'}:{}},c,pulse),val=o.val||(v=>v.toFixed(2)+' MB/s'),ax=o.axis||(v=>String(+v.toFixed(2)));
  const st=MEM[o.key]=MEM[o.key]||{top:0,cols:null,id:null,ticks:new Map()};let x=null,W=0,H=0,D=null,F=[],from=null,t0=0,intro=false,goal=0,lastV=0,last=0,dirty=true,hx=0,hv=0,ha=0,ht=0,on=false,said=0,saidX=0;
  const B=()=>o.bare?4:24,L=()=>o.bare?0:o.left||34,R=()=>o.bare?5:8,T=o.bare?6:10;
  const load=()=>{const n=get();if(!n)return;const same=D&&D.id===n.id;beat(n.beat);if(!same||!n.live){if(st.cols&&(st.id===n.id||st.id!==null)&&!RM&&(!n.live||st.id!==n.id)){from=st.cols;intro=false;t0=performance.now()}else if(!st.cols&&!RM){from=n.series.map(()=>[0,0]);intro=true;t0=performance.now()}}
    D=n;st.id=n.id;F=n.series.map(s=>curve(s.p));dirty=true;let m=0;const lo=(n.live?clockNow():n.end)-n.span-n.step*3;n.series.forEach(s=>s.p.forEach(q=>{if(q[0]>=lo&&q[1]>m)m=q[1]}));const w=o.max||nice(Math.max(o.min||.1,m)*1.1);if(w>goal||w<goal*.55||!same)goal=w;if(!st.top||!same)st.top=goal};
  const m=mount(c,now=>{if(!x||!D)return false;const dt=Math.min(.1,(now-last)/1000||.016);last=now;if(m.stale){m.stale=false;dirty=true}const l=L(),pw=W-l-R(),ph=H-T-B(),tv=D.live?clockNow()-D.step*2-.6:D.end,pps=pw/D.span;
    if(Math.abs(goal-st.top)>goal*.002){st.top+=(goal-st.top)*(RM?1:1-Math.exp(-dt*7));dirty=true}else st.top=goal;
    const want=on?1:0;if(Math.abs(want-ha)>.01){ha+=(want-ha)*(RM?1:1-Math.exp(-dt*14));dirty=true}else ha=want;
    if(ha>0){const f=RM?1:Math.min(1,dt*18);if(Math.abs(ht-hx)>.15){hx+=(ht-hx)*f;dirty=true}else hx=ht}
    if(from)dirty=true;if(Math.abs(tv-lastV)*pps>.2)dirty=true;m.fast=on||ha>0;if(!dirty)return D.live||m.fast;dirty=false;lastV=tv;
    const N=Math.max(2,Math.floor(pw/2)+1),q=pw/(N-1),b=from?(now-t0)/(intro?1100:520):1,old=from;if(b>=1)from=null;
    const cols=D.series.map((s,k)=>{const a=new Array(N),g=old&&(old[k]||old[0]);for(let i=0;i<N;i++){const y=Math.min(1.02,F[k](tv-(N-1-i)*q/pps)/st.top);if(!from){a[i]=y;continue}const z=intro?ease(b*1.7-i/N*.7):ease(b),j=i/(N-1)*(g.length-1),u=Math.floor(j),v=g[u]+((g[u+1]??g[u])-g[u])*(j-u);a[i]=v+(y-v)*z}return a});st.cols=cols;
    x.clearRect(0,0,W,H);const Y=v=>T+(1-v)*ph,base=T+ph,line=a=>{x.moveTo(l,Y(a[0]));for(let i=1;i<N;i++)x.lineTo(l+i*q,Y(a[i]))};
    /* the ground under the first line: a lattice of dots that travels with the data and fades towards the axis */
    const c0=rgb(D.series[0].c);x.beginPath();line(cols[0]);x.lineTo(l+pw,base);x.lineTo(l,base);x.closePath();x.fillStyle=dotsOf(x,c0,o.bare?4:5,l-(D.live?tv*pps:0));x.fill();
    x.globalCompositeOperation='destination-in';let g=x.createLinearGradient(0,T,0,base);g.addColorStop(0,'rgba(0,0,0,.95)');g.addColorStop(1,'rgba(0,0,0,.12)');x.fillStyle=g;x.fillRect(0,0,W,H);x.globalCompositeOperation='source-over';
    if(!o.bare){const dim=rgb('var(--dim)'),ln=rgb('var(--line)');x.font='400 11.5px '+cv('--sans');x.lineWidth=1;
      [0,.25,.5,.75,1].forEach(f=>st.ticks.has(goal*f)||st.ticks.set(goal*f,0));const keep=new Set([0,.25,.5,.75,1].map(f=>goal*f));
      st.ticks.forEach((a,v)=>{const to=keep.has(v)?1:0;a=RM?to:a+(to-a)*Math.min(1,dt*8);if(!to&&a<.03)return st.ticks.delete(v);if(Math.abs(a-to)>.01)dirty=true;else a=to;st.ticks.set(v,a);const y=Math.round(Y(v/st.top))+.5;if(y<T-3)return;x.strokeStyle=`rgba(${ln},${a})`;x.beginPath();x.moveTo(l,y);x.lineTo(W-R(),y);x.stroke();const k=Math.round(v/goal*4);if(!to||k%2===0){x.fillStyle=`rgba(${dim},${a})`;x.textAlign='left';x.fillText(ax(v),0,y+3.5)}});
      const tk=STEP.find(s=>s*pps>=(W<460?64:84))||172800,z=new Date().getTimezoneOffset()*60;for(let t=Math.ceil((tv-D.span-z)/tk)*tk+z;t<=tv+tk;t+=tk){const px=l+pw-(tv-t)*pps,w=20,a=Math.max(0,Math.min(1,(px-l-w+14)/14,(W-w+8-px)/14))*(1-ha*Math.max(0,1-Math.abs(px-hx)/52));if(a<=0)continue;x.fillStyle=`rgba(${dim},${a})`;x.textAlign='center';x.fillText(D.span>172800?o.day(t):hm(t),px,H-5)}}
    x.lineJoin='round';for(let k=cols.length-1;k>=0;k--){x.beginPath();line(cols[k]);x.strokeStyle=`rgb(${rgb(D.series[k].c)})`;x.lineWidth=k?1.4:2;x.stroke()}
    const e=cols[0][N-1];x.fillStyle=`rgb(${c0})`;x.beginPath();x.arc(l+pw,Y(e),o.bare?2.6:3.2,0,6.283);x.fill();if(D.live&&!RM&&!o.quiet){pulse.hidden=false;pulse.style.background=`rgb(${c0})`;pulse.style.transform=`translate(${l+pw-4}px,${Y(e)-4}px)`}else pulse.hidden=true;
    /* the pointer: beads glide along the lines, the time and the value sit on the axes */
    if(ha>0){const px=Math.max(l,Math.min(l+pw,hx)),i=(px-l)/q,u=Math.min(N-2,Math.floor(i)),at=a=>a[u]+(a[u+1]-a[u])*(i-u),t=tv-(l+pw-px)/pps,fg=rgb('var(--fg)'),cd=rgb('var(--card)');
      g=x.createLinearGradient(0,T,0,base);g.addColorStop(0,`rgba(${fg},0)`);g.addColorStop(.25,`rgba(${fg},${.34*ha})`);g.addColorStop(1,`rgba(${fg},${.34*ha})`);x.strokeStyle=g;x.lineWidth=1;x.beginPath();x.moveTo(px,T-4);x.lineTo(px,base);x.stroke();
      for(let k=cols.length-1;k>=0;k--){const y=Y(at(cols[k])),r=(k?3.4:5)*ha;x.fillStyle=`rgb(${cd})`;x.beginPath();x.arc(px,y,r+2.5*ha,0,6.283);x.fill();x.fillStyle=`rgb(${rgb(D.series[k].c)})`;x.beginPath();x.arc(px,y,r,0,6.283);x.fill()}
      if(!o.bare){const s=D.span>172800?o.day(t):D.span>7200?hm(t):hms(t);x.font='500 11.5px '+cv('--sans');const w=x.measureText(s).width+16,cx=Math.max(l+w/2,Math.min(W-w/2,px));x.globalAlpha=ha;x.fillStyle=`rgb(${fg})`;x.beginPath();x.roundRect(cx-w/2,H-20,w,19,9.5);x.fill();x.fillStyle=`rgb(${cd})`;x.textAlign='center';x.fillText(s,cx,H-6.5);x.globalAlpha=1}
      if(on&&(Math.abs(px-saidX)>.4||now-said>500)){said=now;saidX=px;const r=box.getBoundingClientRect(),V=F.map(f=>f(t)),y=Y(Math.max(...cols.map(at)));tipAt(box,r.left+px,r.top+y,r.bottom,o.tip?o.tip(t,V,D):tb(D.series[0].n||'Download',val(V[0]),D.rows?D.rows(t):[],D.series[1]?(D.series[1].n||'Upload')+' '+val(V[1]):''))}}
    return D.live||!!from||dirty||m.fast});
  const ro=new ResizeObserver(()=>{const w=box.clientWidth,k=box.clientHeight;if(w&&(w!==W||k!==H)){x=fit(c,W=w,H=k);dirty=true;m.wake()}});ro.observe(box);
  if(!o.quiet){const mv=e=>{const p=e.clientX-box.getBoundingClientRect().left;ht=Math.max(L(),Math.min(W-R(),p));if(!on&&ha<.05)hx=ht;on=true;m.wake()};box.addEventListener('pointermove',mv);box.addEventListener('pointerdown',mv);box.addEventListener('pointerleave',()=>{on=false;tipOff(box);m.wake()})}
  load();box.redraw=()=>{load();m.wake()};return box}
/* one tile of the lattice per colour and size, moved by a transform */
const TILE={};function dotsOf(x,c,p,sx){const k=c+p;let t=TILE[k];if(!t){const e=document.createElement('canvas');e.width=e.height=p*4;const y=e.getContext('2d');y.fillStyle=`rgb(${c})`;y.beginPath();y.arc(p*2,p*2,p*.21*4,0,6.283);y.fill();t=TILE[k]=x.createPattern(e,'repeat')}t.setTransform(new DOMMatrix([.25,0,0,.25,sx%p,0]));return t}
/* bars(o): columns made of rounded pieces, one per name. set({D:[[value,...],...], names, cols, lab(i), avg, tip(i,total), now}) moves the ones that are there */
export function bars(o){const grid=h('div.bgr',{'aria-hidden':'true'}),plotB=h('div.bpl'),axis=h('div.bax.n',{'aria-hidden':'true'}),avg=h('div.bav',{hidden:true}),box=h('div.bars',{role:'img','aria-label':o.label,css:{'--bh':(o.h||260)+'px'}},grid,plotB,axis);let n=0,X=null,cs=[];plotB.append(avg);
  const over=e=>{if(!X)return;const r=plotB.getBoundingClientRect(),none=()=>{tipOff(box);cs.forEach(c=>c.classList.remove('on'))},i=Math.max(0,Math.min(X.D.length-1,Math.floor((e.clientX-r.left)/r.width*X.D.length))),s=X.D[i].reduce((a,b)=>a+b,0),q=cs[i].getBoundingClientRect();if(!X.tip(i,s))return none();cs.forEach((c,k)=>c.classList.toggle('on',k===i));tipAt(box,q.left+q.width/2,r.bottom-s/X.top*r.height,r.bottom,X.tip(i,s))};
  box.addEventListener('pointermove',over);box.addEventListener('pointerdown',over);box.addEventListener('pointerleave',()=>{tipOff(box);cs.forEach(c=>c.classList.remove('on'))});
  box.set=d=>{const old=MEM[o.key];if(!n&&!fresh()&&old&&old.D.length===d.D.length){box.classList.add('still');put(old);void box.offsetWidth;box.classList.remove('still')}put(d);if(o.key)MEM[o.key]=d};
  const put=d=>{X=d;const first=!n,N=d.D.length,most=Math.max(...d.D.map(c=>c.reduce((a,b)=>a+b,0)),1),unit=1024**Math.floor(Math.log(most)/Math.log(1024)),top=d.top=nice(most*1.04/unit)*unit,anew=N!==n;
    if(anew){n=N;cs=d.D.map((_,i)=>h('div.bc',{css:{'--w':i/N}},h('div.bs')));plotB.replaceChildren(...cs,avg);if(!RM&&(!first||fresh())){box.classList.add('low');void box.offsetWidth}const ev=Math.max(1,Math.ceil(N/(innerWidth<700?5:10)));axis.replaceChildren(...d.D.map((_,i)=>h('span',null,(N-1-i)%ev===0?d.lab(i):'')));}
    [...box.querySelectorAll('.bs')].forEach((s,i)=>{const c=d.D[i],t=c.reduce((a,b)=>a+b,0);s.style.height=t/top*100+'%';s.classList.toggle('now',i===d.now);while(s.childElementCount<c.length)s.append(h('i',{css:{'flex-grow':0}}));while(s.childElementCount>c.length)s.lastChild.remove();c.forEach((v,k)=>{const e=s.children[k];e.style.background=d.cols[k];e.style.flexGrow=t?v/t:0;e.classList.toggle('z',!v)})});
    grid.replaceChildren(...[0,.5,1].map(f=>h('div',{css:{bottom:f*100+'%'}},h('span.n',null,o.val(top*f)))));avg.hidden=!(d.avg>0);if(d.avg>0){avg.style.bottom=d.avg/top*100+'%'}box.classList.remove('low')};return box}
