// Pictures drawn on a canvas: one loop for all of them, and the dot letters for the one big number or name of a page.
import {RM,h,cv,hash} from './ui.js';
/* ---- one loop for all of them: 30 pictures a second, only for what is on screen, and none for what has settled ---- */
const ON=new Set(),ALL=new Set();let raf=0;
const eye=new IntersectionObserver(l=>l.forEach(e=>{const m=e.target.mx;m.vis=e.isIntersecting;if(m.vis)m.wake()}),{rootMargin:'60px'});
const tick=now=>{raf=0;{ON.forEach(m=>{if(now-m.at<(m.fast?0:30))return;m.at=now;
    if(!m.c.isConnected){if(now-m.born>4000){ON.delete(m);ALL.delete(m);eye.unobserve(m.c)}return}
    if(!m.vis||m.draw(now)===false)ON.delete(m)})}
  if(ON.size&&!raf)raf=requestAnimationFrame(tick)};
/* mount(canvas, draw): draw(now) paints one picture and answers false once nothing moves any more */
export function mount(c,draw){const m={c,draw,vis:true,at:0,fast:false,born:performance.now(),wake(){ON.add(m);if(!raf)raf=requestAnimationFrame(tick)}};c.mx=m;ALL.add(m);eye.observe(c);m.wake();return m}
/* ---- colours, read once per theme ---- */
let RGB={};export const rgb=v=>RGB[v]=RGB[v]||(x=>/^#[\da-f]{3}$/i.test(x)?[...x.slice(1)].map(c=>parseInt(c+c,16)).join():/^#[\da-f]{6}/i.test(x)?[1,3,5].map(i=>parseInt(x.slice(i,i+2),16)).join():x||'160,160,170')(v.startsWith('var(')?cv(v.slice(4,-1)):v);
new MutationObserver(()=>{RGB={};ALL.forEach(m=>{if(!m.c.isConnected)return ALL.delete(m);m.stale=true;m.wake()})}).observe(document.documentElement,{attributes:true,attributeFilter:['data-theme']});
export const fit=(c,w,H)=>{const r=Math.min(2,devicePixelRatio||1);c.width=Math.round(w*r);c.height=Math.round(H*r);c.style.width=w+'px';c.style.height=H+'px';const x=c.getContext('2d');x.setTransform(r,0,0,r,0,0);return x};
/* dots of one colour and strength are filled in one go, so a field of thousands stays cheap */
const pen=()=>{const P=new Map();return{dot(x,y,r,col,a){if(a<.02)return;const k=col+'|'+Math.round(Math.min(1,a)*20)/20;let p=P.get(k);if(!p)P.set(k,p=new Path2D());p.moveTo(x+r,y);p.arc(x,y,r,0,6.284)},
  flush(x){P.forEach((p,k)=>{const [c,a]=k.split('|');x.fillStyle=`rgba(${c},${a})`;x.fill(p)});P.clear()}}};
/* things play their entrance when a page opens, not each time it is redrawn in place */
export const fresh=()=>{const m=document.querySelector('#main');return !RM&&(!m||m.classList.contains('enter'))};
const ease=t=>t<=0?0:t>=1?1:1-(1-t)**3;
/* ---- dot letters and numbers, 5 by 7; each character is its columns, the lowest bit on top ---- */
const F={0:'3e4141413e',1:'427f40',2:'4261514946',3:'2141454b31',4:'1814127f10',5:'2745454539',6:'3c4a494930',7:'0171090503',8:'3649494936',9:'064949291e',
  A:'7e1111117e',B:'7f49494936',C:'3e41414122',D:'7f4141221c',E:'7f49494941',F:'7f09090901',G:'3e4149497a',H:'7f0808087f',I:'417f41',J:'2040413f01',K:'7f08142241',L:'7f40404040',M:'7f020c027f',N:'7f0408107f',O:'3e4141413e',P:'7f09090906',Q:'3e4151215e',R:'7f09192946',S:'4649494931',T:'01017f0101',U:'3f4040403f',V:'1f2040201f',W:'3f4038403f',X:'6314081463',Y:'0708700807',Z:'6151494543',
  '.':'60','-':'080808','–':'080808',' ':'0000','/':'2010080402','_':'40404040',':':'14'};
export const dotable=s=>[...String(s).toUpperCase()].every(c=>c in F);
/* led({p: pitch, dim: the part after the point in grey, max: widest in px}): .set(text) turns only the dots that differ */
export function led(o={}){const c=h('canvas',{'aria-hidden':'true'}),e=h('span.led',{role:'img'},c),q=pen();let text='',cols=[],D=[],x=null,nw=fresh(),p=o.p||6,t0=0,W=0;
  const m=mount(c,now=>{if(!x)return false;let busy=false;const fg=rgb('var(--fg)'),gd=rgb('var(--dim)');x.clearRect(0,0,W,7*p);
    D.forEach((col,i)=>{for(let j=0;j<7;j++){const d=col[j],go=RM||now>t0+d.w;if(go){const z=d.t-d.v;if(Math.abs(z)>.02){d.v+=RM?z:z*.3;busy=true}else d.v=d.t}else busy=true;
      if(d.v>.05)q.dot((i+.5)*p,(j+.5)*p,p*(.12+.32*d.v),cols[i].g?gd:fg,.2+.8*d.v)}});q.flush(x);return busy});
  return{el:e,set(s,label){s=String(s).toUpperCase();e.setAttribute('aria-label',label||s);if(s===text)return;const first=!text;text=s;const next=[];let g=false;
      [...s].forEach((ch,i)=>{const f=F[ch]||F[' '];if(ch==='.'&&o.dim)g=true;if(i)next.push({b:0,g});for(let k=0;k<f.length;k+=2)next.push({b:parseInt(f.slice(k,k+2),16),g})});
      cols=next;D=next.map((n,i)=>Array.from({length:7},(_,j)=>({v:first?nw?0:n.b>>j&1:(D[i]||[])[j]?.v||0,t:n.b>>j&1,w:first?i*16+hash(i,j)*260:hash(j,i)*170})));t0=performance.now();
      p=o.max?Math.min(o.p,o.max/D.length):o.p||6;if(W!==D.length*p)x=fit(c,W=D.length*p,7*p);m.wake()}}}
/* a word on the board, for a server's name */
export const board=s=>{const l=led({p:4,max:220});l.set(s,s);l.el.classList.add('board');return l.el};
