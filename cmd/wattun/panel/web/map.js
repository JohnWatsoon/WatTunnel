// The dotted world: the route map on the Overview and the globe behind the sign-in form.
import {RM,h,$,sum,mb,rate,tip,tb,card,small,cv,hash,live,onLeave,dur} from './ui.js';
import {S,tunnels,isUp,colOf,cityOf,hereName,reconnecting} from './store.js';
import {inPoly,IRAN,isLand} from './geo.js';
import {go} from './app.js';
const C_IR='154,140,255',C_OK='62,224,138';
/* Positions come from the server's IP-location cache (overview.geo). An address it could not place yet falls back: this
   server to Tehran only when it is an entry server, everything else to a European anchor in pairing order. */
const IRAN_LL=[51.4,35.7],ANCHORS=[[8.7,50.1],[24.9,60.2],[4.9,52.4],[2.35,48.9],[13.4,52.5],[-0.1,51.5],[16.4,48.2],[18.1,59.3]];
export function places(){const o=S.ov,g=(o.geo||{})[o.host.ip],ir=o.host.role==='iran'||(!o.host.role&&o.tunnels.some(t=>t.role==='Iran'));
  return{me:{ll:g?[g.lon,g.lat]:ir?IRAN_LL:ANCHORS[0],ir:g?g.cc==='IR':ir},kh:o.kharej.map((k,i)=>{const q=(o.geo||{})[k.host];return{k,ll:q?[q.lon,q.lat]:ANCHORS[i%ANCHORS.length]}})}}
export const viaOf=k=>tunnels().filter(t=>k.via.includes(t.name)&&t.name!==k.link);
export const hostRate=k=>sum(k.via,n=>(S.live[n]||{}).down||0);
export const hostRtt=k=>{const a=k.via.map(n=>S.live[n]).filter(l=>l&&l.alive&&l.rtt);return a.length?sum(a,l=>l.rtt)/a.length:0};
function bounds(lls,w,H){const lo=lls.map(p=>p[0]),la=lls.map(p=>p[1]),l0=Math.min(...lo),l1=Math.max(...lo),a0=Math.min(...la),a1=Math.max(...la),k=Math.max(.35,Math.cos((a0+a1)/2*Math.PI/180)),A=w/H;
  let dl=Math.max((l1-l0)*1.5,40),da=Math.max((a1-a0)*1.7,20);if(dl*k/da<A)dl=A*da/k;else da=dl*k/A;if(da>142){da=142;dl=Math.min(360,A*da/k)}
  let ca=(a0+a1)/2-da*.03;const cl=(l0+l1)/2;if(ca+da/2>84)ca=84-da/2;if(ca-da/2<-62)ca=-62+da/2;return{L0:cl-dl/2,L1:cl+dl/2,A0:ca-da/2,A1:ca+da/2}}
let seen=false;const phase={};
export function mapCard(cls){const c=h('canvas',{role:'img','aria-label':'Map of the routes from this server to its exit servers'}),w=h('div.mapw',null,c);let P=places(),B,g,pts=[],md=1;
  const pr=ll=>[(ll[0]-B.L0)/(B.L1-B.L0)*g.w,(B.A1-ll[1])/(B.A1-B.A0)*g.h];
  const col=k=>k.online||reconnecting(k)?viaOf(k).some(t=>t.active&&!isUp(t))?'o':'g':'r';
  const me=tip(h('div.tip',null,h('i.d',{css:{color:'var(--violet)'}}),h('b',null,hereName())),()=>{const x=S.ov.host;return tb(hereName()+', this server','',[{l:'CPU',v:x.cpu_pct>=0?x.cpu_pct.toFixed(0)+' %':'load '+x.load1.toFixed(2)},{l:'Memory',v:x.mem_pct.toFixed(0)+' %'},{l:'Connections',v:sum(tunnels(),t=>(S.live[t.name]||{}).conns||0)}],'up '+dur(x.uptime_s))});
  const tags=P.kh.map(({k})=>{const v=h('span.mut.n'),e=h('button.tip',{type:'button',onclick:()=>go('servers')},h('i.d',{css:{color:{g:'var(--green)',o:'var(--orange)',r:'var(--red)'}[col(k)]}}),h('b',null,cityOf(k.host)||k.host),v);tip(e,()=>tb(cityOf(k.host)||k.host,k.online?rate(hostRate(k))+' MB/s':'unreachable',viaOf(k).slice(0,6).map(t=>{const l=S.live[t.name]||{};return{c:colOf(t.name),l:t.name,v:isUp(t)?rate(l.down)+' MB/s':'down',x:l.rtt?l.rtt.toFixed(0)+' ms':''}}),k.online&&k.res?'CPU '+(k.res.cpu_pct>=0?k.res.cpu_pct:Math.min(100,k.res.load1/(k.res.cpus||1)*100)).toFixed(0)+' %, memory '+k.res.mem_pct.toFixed(0)+' %':k.error||''));return{e,v,k}});
  w.append(me,...tags.map(t=>t.e));live(()=>tags.forEach(t=>{const l=hostRtt(t.k);t.v.textContent=t.k.online||hostRate(t.k)>0?rate(hostRate(t.k))+' MB/s'+(l&&tags.length<3?', '+l.toFixed(0)+' ms':''):'unreachable'}));
  const place=()=>{const put=[];[[me,P.me.ll],...tags.map((t,i)=>[t.e,P.kh[i].ll])].forEach(([e,ll])=>{const p=pr(ll),W=e.offsetWidth,H=e.offsetHeight,x0=p[0]-W/2,opts=[[x0,p[1]+14],[x0,p[1]-H-14],[p[0]+14,p[1]-H/2],[p[0]-W-14,p[1]-H/2]].map(([x,y])=>[Math.max(4,Math.min(g.w-W-4,x)),Math.max(4,Math.min(g.h-H-4,y))]);
      const over=([x,y])=>sum(put,q=>Math.max(0,Math.min(x+W,q[0]+q[2])-Math.max(x,q[0]))*Math.max(0,Math.min(y+H,q[1]+q[3])-Math.max(y,q[1])))+(p[0]>x-4&&p[0]<x+W+4&&p[1]>y-4&&p[1]<y+H+4?400:0);const [x,y]=opts.reduce((a,b)=>over(b)<over(a)?b:a);e.style.left=x+'px';e.style.top=y+'px';put.push([x,y,W,H])})};
  const fit=()=>{const r=Math.min(2,devicePixelRatio||1),W=c.clientWidth,H=c.clientHeight;if(!W||!H)return;c.width=W*r;c.height=H*r;const x=c.getContext('2d');x.setTransform(r,0,0,r,0,0);g={x,w:W,h:H};B=bounds([P.me.ll,...P.kh.map(q=>q.ll)],W,H);const pit=W<420?4.8:5.4,glow=Math.max(1.4,(B.L1-B.L0)*.03),a=pr(P.me.ll);pts=[];md=1;
    for(let j=0;j*pit<H;j++)for(let i=0;i*pit<W;i++){const sx=i*pit+pit/2,sy=j*pit+pit/2,lo=B.L0+sx/W*(B.L1-B.L0),la=B.A1-sy/H*(B.A1-B.A0),land=isLand(lo,la),d=Math.hypot(sx-a[0],sy-a[1]);md=Math.max(md,d);let hit=null;
      if(land){if(P.me.ir?inPoly(lo,la,IRAN):Math.hypot(lo-P.me.ll[0],(la-P.me.ll[1])*1.4)<glow)hit=-1;else for(let n=0;n<P.kh.length;n++)if(Math.hypot(lo-P.kh[n].ll[0],(la-P.kh[n].ll[1])*1.4)<glow){hit=n;break}}pts.push([sx,sy,land,hash(i,j),d,hit])}place()};
  let raf=0,last=0;const land={c:document.createElement('canvas'),k:''},t0=performance.now(),rgb={};const cols=()=>{const f=n=>{const v=cv(n);return[1,3,5].map(i=>parseInt(v.slice(i,i+2),16)).join()};rgb.v=f('--violet');rgb.g=f('--green');rgb.o=f('--orange');rgb.r=f('--red');rgb.d=cv('--dot');rgb.n=cv('--node')};cols();
  const mo=new MutationObserver(cols);mo.observe(document.documentElement,{attributes:true,attributeFilter:['data-theme']});const was=seen;seen=true;
  const dr=now=>{raf=requestAnimationFrame(dr);if(!g||document.hidden||now-last<30)return;const {x,w:W,h:H}=g,t=(now-t0)/1000,dt=Math.min(.1,(now-last)/1000);last=now;x.clearRect(0,0,W,H);const intro=RM||was?1:Math.min(1,t/1.4);const dot=(q,r)=>{x.beginPath();x.arc(q[0],q[1],r,0,6.283);x.fill()};
    /* the land stands still once it has appeared: keep it as one picture, drawn again only when a colour changes */
    const kk=intro<1?'':[W,H,rgb.d,rgb.v,...P.kh.map(q=>rgb[col(q.k)])].join();if(!kk||land.k!==kk){const m=x;{const x=kk?(land.c.width=c.width,land.c.height=c.height,land.c.getContext('2d')):m;if(kk)x.setTransform(c.width/W,0,0,c.height/H,0,0);const dot=(q,r)=>{x.beginPath();x.arc(q[0],q[1],r,0,6.283);x.fill()};
    for(const p of pts){const f=Math.max(0,Math.min(1,(intro*1.25*md-p[4])/(md*.18)));if(f<=0)continue;const k=p[5]===null?null:p[5]<0?rgb.v:rgb[col(P.kh[p[5]].k)];x.fillStyle=k?`rgba(${k},${.95*f})`:`rgba(${rgb.d},${(p[2]?.3+.18*p[3]:.055)*f})`;dot(p,p[2]?1.3:1)}}land.k=kk}if(kk)x.drawImage(land.c,0,0,W,H);
    const a=pr(P.me.ll),ar=RM||was?1:Math.max(0,Math.min(1,(t-1)/.9));const ring=(q,k,ph,r)=>{x.strokeStyle=`rgba(${k},${(1-ph)*.55})`;x.lineWidth=1;x.beginPath();x.arc(q[0],q[1],3+ph*r,0,6.283);x.stroke()};
    P.kh.forEach(({k,ll},i)=>{const b=pr(ll),cl=rgb[col(k)],mx=(a[0]+b[0])/2,my=(a[1]+b[1])/2-Math.hypot(a[0]-b[0],a[1]-b[1])*.16,Q=s=>{const v=1-s;return[v*v*b[0]+2*v*s*mx+s*s*a[0],v*v*b[1]+2*v*s*my+s*s*a[1]]},n=Math.max(8,Math.floor(Math.hypot(a[0]-b[0],a[1]-b[1])/4));
      for(let j=0;j<=n*ar;j++){x.fillStyle=`rgba(${rgb.d},.38)`;dot(Q(j/n),.8)}
      /* packets run at the pace of the live rate; the phase moves on by speed x time, so a new rate never makes them jump */
      const r=mb(hostRate(k));if(ar>=1&&r>.01){const ph=phase[k.host]=((phase[k.host]??i*.27)+(RM?0:.05+Math.min(.3,r/120))*dt)%1;for(let m=0;m<2;m++){const hd=(ph+m*.5)%1;for(let j=0;j<26;j++){const s=hd-j*.007;if(s<0)break;const al=1-j/26;x.fillStyle=`rgba(${cl},${al*.95})`;dot(Q(s),j?.6+1.2*al:2.2)}}}
      if(!RM)ring(b,cl,(t*.45+i*.3)%1,16);x.fillStyle=rgb.n;dot(b,3)});if(!RM)ring(a,rgb.v,(t*.45+.5)%1,20);x.fillStyle=rgb.n;dot(a,3)};
  const ro=new ResizeObserver(fit);ro.observe(c);raf=requestAnimationFrame(dr);onLeave(()=>{cancelAnimationFrame(raf);ro.disconnect();mo.disconnect()});
  const T=tunnels(),up=T.filter(isUp).length;return card(cls,[P.kh.length===1?'Route':'Routes',small(up+' of '+T.length+' up')],null,w)}
/* ================= the globe behind the sign-in form ================= */
let GL=null,stopG=null;
const build=()=>{const N=14000,ga=Math.PI*(3-Math.sqrt(5)),p=[];for(let i=0;i<N;i++){const y=1-i/(N-1)*2,r=Math.sqrt(1-y*y),th=ga*i,lat=Math.asin(y)*180/Math.PI,lon=Math.atan2(Math.sin(th)*r,Math.cos(th)*r)*180/Math.PI,land=isLand(lon,lat);p.push({lon:lon*Math.PI/180,lat:lat*Math.PI/180,land,reg:land&&inPoly(lon,lat,IRAN),n:hash(lon,lat)})}return p};
const orth=(lon,lat,l0,p0,alt)=>{const cl=Math.cos(lat);return[cl*Math.sin(lon-l0)*alt,(Math.cos(p0)*Math.sin(lat)-Math.sin(p0)*cl*Math.cos(lon-l0))*alt,Math.sin(p0)*Math.sin(lat)+Math.cos(p0)*cl*Math.cos(lon-l0)]};
function slerp(a,b,s){const V=p=>{const lo=p[0]*Math.PI/180,la=p[1]*Math.PI/180;return[Math.cos(la)*Math.cos(lo),Math.cos(la)*Math.sin(lo),Math.sin(la)]},A=V(a),B=V(b),d=Math.acos(Math.min(1,A[0]*B[0]+A[1]*B[1]+A[2]*B[2])),k=Math.sin((1-s)*d)/Math.sin(d),q=Math.sin(s*d)/Math.sin(d),v=A.map((x,i)=>x*k+B[i]*q);return[Math.atan2(v[1],v[0]),Math.asin(v[2])]}
export const stopGlobe=()=>{if(stopG)stopG();stopG=null};
export function startGlobe(){if(stopG)return;const c=$('#globe');GL=GL||build();let g;const fit=()=>{const r=Math.min(2,devicePixelRatio||1),w=c.clientWidth,H=c.clientHeight;c.width=Math.max(1,w*r);c.height=Math.max(1,H*r);const x=c.getContext('2d');x.setTransform(r,0,0,r,0,0);g={x,w,H}};fit();const ro=new ResizeObserver(fit);ro.observe(c);const t0=performance.now();let raf=0;
  const draw=now=>{raf=requestAnimationFrame(draw);const {x,w,H}=g,t=(now-t0)/1000;x.clearRect(0,0,w,H);const R=Math.min(w*.62,H*.78),cx=w*.5,cy=H*.68,l0=(28+(RM?0:Math.sin(t*.07)*14))*Math.PI/180,p0=33*Math.PI/180,intro=RM?1:Math.min(1,t/1.8),dot=(X,Y,r)=>{x.beginPath();x.arc(X,Y,r,0,6.283);x.fill()};
    for(const p of GL){const q=orth(p.lon,p.lat,l0,p0,1);if(q[2]<0)continue;const X=cx+q[0]*R,Y=cy-q[1]*R;if(Y>H+4||Y<-4||X<-4||X>w+4)continue;const ap=Math.max(0,Math.min(1,(intro*1.3-(1-q[2]))*2.2));if(ap<=0)continue;const sh=.25+.75*q[2];
      if(p.reg){x.fillStyle=`rgba(${C_IR},${(.95*sh*ap).toFixed(3)})`;dot(X,Y,1.35)}else if(p.land){x.fillStyle=`rgba(236,236,240,${((.42+.3*p.n)*sh*ap).toFixed(3)})`;dot(X,Y,1.2)}else{x.fillStyle=`rgba(236,236,240,${(.06*sh*ap).toFixed(3)})`;x.fillRect(X-.5,Y-.5,1,1)}}
    x.strokeStyle='rgba(255,255,255,.06)';x.lineWidth=1;x.beginPath();x.arc(cx,cy,R,0,6.283);x.stroke();const ar=RM?1:Math.max(0,Math.min(1,(t-1.4)/1.2));
    [[ANCHORS[0],.11],[ANCHORS[1],.07]].forEach(([to,sp],k)=>{const P=[],n=90;for(let i=0;i<=n;i++){const s=i/n,ll=slerp(IRAN_LL,to,s),q=orth(ll[0],ll[1],l0,p0,1+.16*Math.sin(Math.PI*s));P.push([cx+q[0]*R,cy-q[1]*R])}for(let i=0;i<=n*ar;i+=2){x.fillStyle='rgba(255,255,255,.32)';dot(P[i][0],P[i][1],.9)}
      if(ar>=1){const hd=1-(t*sp+k*.5)%1;for(let j=0;j<22;j++){const s=hd+j*.008;if(s>1)break;const q=P[Math.round(s*n)],a=1-j/22;x.fillStyle=`rgba(${C_OK},${(a*.95).toFixed(3)})`;dot(q[0],q[1],j?1.5*a+.4:2.4)}}x.fillStyle='#f3f3f4';dot(P[n][0],P[n][1],2.6)});
    const o=orth(IRAN_LL[0]*Math.PI/180,IRAN_LL[1]*Math.PI/180,l0,p0,1),X=cx+o[0]*R,Y=cy-o[1]*R,ph=t*.5%1;x.strokeStyle=`rgba(${C_IR},${((1-ph)*.7).toFixed(3)})`;x.beginPath();x.arc(X,Y,3+ph*26,0,6.283);x.stroke();x.fillStyle='#f3f3f4';dot(X,Y,3)};
  raf=requestAnimationFrame(draw);stopG=()=>{cancelAnimationFrame(raf);ro.disconnect()}}
