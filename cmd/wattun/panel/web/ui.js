// The panel's building blocks: elements, icons, hover cards, dialogs, menus, toasts, small charts. No product name in
// any static file: they are served before sign-in. The CSP blocks style="" inside markup, so styles go through setProperty.
import {board,dotable} from './matrix.js';
export const RM=matchMedia('(prefers-reduced-motion: reduce)').matches;
export const $=s=>document.querySelector(s),$$=s=>[...document.querySelectorAll(s)];
/* h('div.card',{onclick,css:{'--k':1},'aria-label':x},...children): strings become text nodes, never markup */
export function h(t,a,...c){const [tag,...cl]=t.split('.');const e=document.createElement(tag||'div');if(cl.length)e.className=cl.join(' ');
  for(const k in a||{}){const v=a[k];if(k.startsWith('on'))e.addEventListener(k.slice(2),v);else if(k==='css')for(const p in v)e.style.setProperty(p,v[p]);else if(k==='value')e.value=v;
    else if(k.startsWith('aria-')&&typeof v==='boolean')e.setAttribute(k,String(v));else if(v===true)e.setAttribute(k,'');else if(v!=null&&v!==false)e.setAttribute(k,v)}
  c.flat(9).forEach(x=>x!=null&&x!==false&&x!==''&&e.append(x));return e}
export const NS='http://www.w3.org/2000/svg';
export function sv(t,a,...c){const e=document.createElementNS(NS,t);for(const k in a||{})if(a[k]!=null)e.setAttribute(k,a[k]);c.flat(9).forEach(x=>x!=null&&x!==false&&e.append(x));return e}
const IC={back:'M15 5l-7 7 7 7',next:'M9 5l7 7-7 7',arrow:'M5 12h14M13 6l6 6-6 6',chev:'M7 10l5 5 5-5',bolt:'M13 3L5 14h6l-1 7 8-11h-6z',git:'M12 3a9 9 0 0 0-3 17.5c.5.1.6-.2.6-.5v-1.8c-2.5.5-3-1.1-3-1.1-.4-1-1-1.3-1-1.3-.8-.6.1-.6.1-.6.9.1 1.4.9 1.4.9.8 1.4 2.1 1 2.6.8.1-.6.3-1 .6-1.200-2-.2-4.1-1-4.1-4.4 0-1 .3-1.8.9-2.4-.1-.2-.4-1.1.1-2.3 0 0 .8-.2 2.5.9a8 8 0 0 1 4.6 0c1.7-1.1 2.5-.9 2.5-.9.5 1.2.2 2.1.1 2.3.6.6.9 1.4.9 2.4 0 3.4-2.1 4.2-4.1 4.4.3.3.6.8.6 1.7V20c0 .3.1.6.6.5A9 9 0 0 0 12 3z',grid:'M4 4h6v6H4zM14 4h6v6h-6zM4 14h6v6H4zM14 14h6v6h-6z',route:'M6 19a2 2 0 1 0 0-4 2 2 0 0 0 0 4zM18 9a2 2 0 1 0 0-4 2 2 0 0 0 0 4zM16 7H9a3 3 0 0 0 0 6h6a3 3 0 0 1 0 6H8',server:'M4 4h16v7H4zM4 13h16v7H4zM8 7.5h.01M8 16.5h.01',bars:'M5 20V10M12 20V4M19 20v-7',pulse:'M3 12h4l2-6 4 12 2-6h6',gear:'M4 7h9M17 7h3M4 17h3M11 17h9M15 9a2 2 0 1 0 0-4 2 2 0 0 0 0 4zM9 19a2 2 0 1 0 0-4 2 2 0 0 0 0 4z',plus:'M12 5v14M5 12h14',minus:'M5 12h14',restart:'M20 12a8 8 0 1 1-2.3-5.6M20 4v5h-5',stop:'M7 7h10v10H7z',play:'M8 5l11 7-11 7z',gauge:'M4 17a8 8 0 1 1 16 0M12 17l4-5',more:'M5 12h.01M12 12h.01M19 12h.01',x:'M6 6l12 12M18 6L6 18',check:'M5 12.5l4.5 4.5L19 7',down:'M12 4v12M7 11l5 5 5-5M5 20h14',up:'M12 16V4M7 9l5-5 5 5M5 20h14',box:'M4 8h16v12H4zM3 4h18v4H3zM10 12h4',key:'M8 19a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM11 12l8-8M16 7l3 3',trash:'M5 7h14M10 7V4h4v3M7 7l1 13h8l1-13',pen:'M4 20l1-4L16 5l3 3L8 19z',eye:'M2 12s4-6 10-6 10 6 10 6-4 6-10 6-10-6-10-6zM12 14a2 2 0 1 0 0-4 2 2 0 0 0 0 4z',swap:'M4 8h14l-4-4M20 16H6l4 4',warn:'M12 4l9 16H3zM12 10v4M12 17h.01',user:'M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM4 21a8 8 0 0 1 16 0',sun:'M12 16a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM12 2v2M12 20v2M2 12h2M20 12h2M5 5l1 1M18 18l1 1M19 5l-1 1M6 18l-1 1',moon:'M20 14.500A8.500 8.500 0 0 1 9.500 4 8.500 8.500 0 1 0 20 14.500z',list:'M8 6h12M8 12h12M8 18h12M4 6h.01M4 12h.01M4 18h.01',out:'M14 4h5v16h-5M10 8l-4 4 4 4M6 12h9',shield:'M12 3l8 3v6c0 5-3.500 8-8 9-4.500-1-8-4-8-9V6z',copy:'M9 9h11v11H9zM5 15H4V4h11v1',clock:'M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM12 7v5l3 2',stack:'M12 3l9 5-9 5-9-5zM3 13l9 5 9-5',bell:'M6 16V11a6 6 0 1 1 12 0v5l2 2H4zM10 21h4',skip:'M5 5l9 7-9 7zM18 5v14'};
export const ico=n=>sv('svg',{viewBox:'0 0 24 24',class:'i i-'+n,'aria-hidden':'true'},sv('path',{d:IC[n]||IC.more,'stroke-width':n==='more'?3:null}));
/* a button whose handler returns a promise shows the small dot loader until it settles */
export const btn=(t,cls,fn,i)=>h('button.btn'+(cls?'.'+cls.replace(/ /g,'.'):''),{type:'button',onclick:fn&&(e=>busy(e.currentTarget,fn(e)))},i&&ico(i),h('span.bl',null,t));
export const ib=(i,t,fn)=>tip(h('button.ib',{type:'button','aria-label':t,onclick:e=>busy(e.currentTarget,fn(e))},ico(i)),()=>t);
export function busy(b,r){if(!r||typeof r.then!=='function')return r;const id=setTimeout(()=>{b.classList.add('busy');b.setAttribute('aria-busy','true');b.prepend(spin())},120);
  const done=()=>{clearTimeout(id);b.classList.remove('busy');b.removeAttribute('aria-busy');b.querySelectorAll(':scope>.dm').forEach(x=>x.remove())};r.then(done,done);return r}
export const spin=()=>h('span.dm',{'aria-hidden':'true'},Array.from({length:9},(_,i)=>h('i',{css:{'--k':[0,1,2,7,8,3,6,5,4][i]}})));
export const sum=(a,f=x=>x)=>a.reduce((x,y)=>x+f(y),0);
export const hash=(a,b)=>{const s=Math.sin(a*127.1+b*311.7)*43758.5453;return s-Math.floor(s)};
export const cv=n=>getComputedStyle(document.documentElement).getPropertyValue(n).trim();
export const store={get(k){try{return localStorage.getItem(k)}catch(e){return null}},set(k,v){try{localStorage.setItem(k,v)}catch(e){}}};
/* ---- numbers and dates ---- */
export const mb=b=>b/1048576;
export const rate=b=>{const v=mb(b||0);return v>=100?v.toFixed(0):v>=10?v.toFixed(1):v.toFixed(2)};
export function bytesParts(b){const u=['B','KB','MB','GB','TB','PB'];let i=0;b=b||0;while(b>=1000&&i<5){b/=1024;i++}return[i<1?b.toFixed(0):b>=100?b.toFixed(0):b.toFixed(b<10?2:1),u[i]]}
export const bytes=b=>bytesParts(b).join(' ');
export function dur(s){s=Math.max(0,Math.round(s||0));if(s<60)return s+' s';if(s<3600){const m=Math.floor(s/60),r=s%60;return m+' min'+(m<5&&r?' '+r+' s':'')}if(s<86400){const x=Math.floor(s/3600),m=Math.round(s%3600/60);return x+' h'+(m&&x<10?' '+m+' min':'')}const d=Math.floor(s/86400);return d+(d>1?' days':' day')}
export const persian=()=>store.get('cal')==='persian';
const calName=()=>'en-US-u-ca-'+(persian()?'persian':'gregory')+'-nu-latn';
export const hm=t=>new Date(t*1000).toLocaleTimeString('en-GB',{hour:'2-digit',minute:'2-digit'});
export const hms=t=>new Date(t*1000).toLocaleTimeString('en-GB');
export const dayName=(d,o)=>(d instanceof Date?d:new Date(d*1000)).toLocaleDateString(calName(),o||{month:'short',day:'numeric'});
export const isoDay=d=>d.getFullYear()+'-'+String(d.getMonth()+1).padStart(2,'0')+'-'+String(d.getDate()).padStart(2,'0');
export function dayWord(t){const d=new Date(t*1000),n=new Date();if(isoDay(d)===isoDay(n))return 'Today';n.setDate(n.getDate()-1);return isoDay(d)===isoDay(n)?'Yesterday':dayName(d,{month:'long',day:'numeric'})}
export const when=t=>dayWord(t)+' '+hm(t);
export const ago=t=>{const s=Date.now()/1000-t;return s<60?'just now':s<3600?Math.round(s/60)+' min ago':s<86400?Math.round(s/3600)+' h ago':dur(s)+' ago'};
export const spl=(v,u,cls)=>{const s=String(v),i=s.indexOf('.');return h('span.n'+(cls?'.'+cls:''),null,i<0?s:s.slice(0,i),i<0?null:h('span.fr',null,s.slice(i)),u?h('span.u',null,u):null)};
/* ---- a page's life ----
   A page is made of parts. Each part remembers what it was made of and holds its own subscriptions, so that new data
   replaces the parts it touches and leaves the rest of the page, its charts and its open menus alone. */
const PAGE={offs:[],L:new Set()},PARTS=new Map();let cur=null;const own=()=>cur||PAGE,end=s=>{s.offs.splice(0).forEach(f=>f());s.L.clear()};
export const onLeave=f=>own().offs.push(f);
export function leave(){PARTS.forEach(end);PARTS.clear();end(PAGE);tipOff()}
export const live=f=>{own().L.add(f);f(true)};
export const tickLive=()=>[PAGE,...PARTS.values()].forEach(s=>s.L.forEach(f=>f()));
/* part(id, key, build): build() runs only when key differs from the part now on the page */
export function part(id,key,build){const k=JSON.stringify(key),o=PARTS.get(id);if(o&&o.k===k&&o.el.isConnected){const e=h('i',{'data-part':id});e.keep=o;return e}
  const s={offs:[],L:new Set(),k,id},was=cur;cur=s;try{s.el=build()}finally{cur=was}if(!s.el){end(s);return null}s.el.dataset.part=id;s.el.made=s;return s.el}
const bare=e=>e.outerHTML?e.outerHTML.replace(/ style="[^"]*"/g,''):e.textContent;
/* the parts of a that are not in b stay; a node without parts is swapped only when what it says changed */
function patch(a,b){const x=[...a.childNodes],y=[...b.childNodes],id=e=>e.dataset&&e.dataset.part;if(x.length!==y.length||x.some((e,i)=>id(e)!==id(y[i])||e.nodeName!==y[i].nodeName&&!y[i].keep||!id(e)&&e.className!==y[i].className))return a.replaceChildren(...y);
  x.forEach((e,i)=>{const n=y[i];if(id(e)){if(!n.keep)e.replaceWith(n)}else if(n.querySelector&&n.querySelector('[data-part]')&&e.querySelector('[data-part]'))patch(e,n);else if(bare(e)!==bare(n))e.replaceWith(n)})}
/* place(root, nodes): the first time everything goes in; after that only the parts that changed */
export function place(root,kids){const b=h('div',null,...kids),made=[...b.querySelectorAll('[data-part]')];if(PARTS.size&&made.length)patch(root,b);else root.replaceChildren(...b.childNodes);
  root.querySelectorAll('i[data-part]').forEach(e=>e.keep&&e.replaceWith(e.keep.el));const now=new Set();made.forEach(e=>{const s=e.made;now.add(e.dataset.part);if(s){const o=PARTS.get(s.id);if(o)end(o);PARTS.set(s.id,s)}});PARTS.forEach((s,k)=>{if(!now.has(k)){end(s);PARTS.delete(k)}});const lost=!!tipEl&&!tipEl.isConnected;if(lost)tipOff();return lost}
/* what the page itself holds, outside its parts, is set up anew by every redraw */
export const renew=()=>PARTS.size?end(PAGE):leave();
/* ---- the hover card: one for everything ---- */
const TIP=h('div.tipx.n',{role:'tooltip',popover:'manual'});document.body.append(TIP);let tipEl=null;
export const tipOff=e=>{if(e&&tipEl!==e)return;tipEl=null;if(TIP.matches(':popover-open'))TIP.hidePopover()};
export function tipAt(owner,x,top,bottom,body){tipEl=owner;TIP.replaceChildren(...[body].flat().filter(Boolean));
  const host=owner.closest('dialog[open]')||document.body;if(TIP.parentNode!==host)host.append(TIP);
  if(!TIP.matches(':popover-open'))TIP.showPopover();const w=TIP.offsetWidth,H=TIP.offsetHeight,up=top-H-10>6;TIP.style.left=Math.max(8,Math.min(innerWidth-w-8,x-w/2))+'px';TIP.style.top=(up?top-H-10:Math.min(innerHeight-H-8,bottom+10))+'px'}
export function tip(e,fn){const go=()=>{const b=fn();if(!b)return;const r=e.getBoundingClientRect();tipAt(e,r.left+r.width/2,r.top,r.bottom,b)};
  e.addEventListener('pointerenter',v=>v.pointerType!=='touch'&&go());e.addEventListener('focus',()=>setTimeout(()=>e.matches(':focus-visible')&&go()));['pointerleave','blur','click'].forEach(k=>e.addEventListener(k,()=>tipOff(e)));return e}
/* tb(title, value, [{c: colour, l: label, v: value, x: extra, s: second line}], note) */
export const tb=(title,right,rows,note)=>[h('div.th',null,h('b',null,title),right!=null&&right!==''&&h('b',null,right)),...(rows||[]).filter(Boolean).map(r=>h('div.tr2',null,r.c?h('i',{css:{background:r.c}}):h('i.no'),h('span',null,r.l),h('span',null,r.v),r.x!=null&&h('b',null,r.x),r.s&&h('em',null,r.s))),note&&h('p',null,note)];
addEventListener('scroll',()=>tipEl&&tipOff(),{passive:true,capture:true});
/* ---- toasts turn to dust when they leave ---- */
export function dust(n){if(RM||!n.isConnected)return n.remove();const r=n.getBoundingClientRect(),c=h('canvas.dust'),W=r.width+160,H=r.height+80;c.width=W;c.height=H;c.style.left=r.left-40+'px';c.style.top=r.top-60+'px';document.body.append(c);const x=c.getContext('2d'),col=getComputedStyle(n).backgroundColor,ps=Array.from({length:Math.min(420,r.width*r.height/40)},()=>{const px=Math.random()*r.width;return{x:40+px,y:60+Math.random()*r.height,vx:.6+Math.random()*1.8,vy:-.2-Math.random()*1.1,d:px/r.width*260+Math.random()*120,s:1+Math.random()*1.6}});n.style.transition='opacity .3s';n.style.opacity=0;const t0=performance.now();(function f(now){const t=now-t0;x.clearRect(0,0,W,H);x.fillStyle=col;let l=0;for(const p of ps){const k=t-p.d;if(k<0){l++;continue}const a=1-k/700;if(a<=0)continue;l++;x.globalAlpha=a*.85;x.fillRect(p.x+p.vx*k/16,p.y+p.vy*k/16,p.s,p.s)}if(t>400)n.remove();if(l&&t<1600)requestAnimationFrame(f);else{n.remove();c.remove()}})(t0)}
export const toast=(t,bad,open)=>{const d=h('div'+(bad?'.bad':''),{role:bad?'alert':'status'},t,open&&h('button',{type:'button',onclick:()=>{d.remove();open()}},'Open'));$('#toast').append(d);while($('#toast').childElementCount>4)$('#toast').firstChild.remove();setTimeout(()=>dust(d),bad?8000:open?5600:3600)};
/* ---- dialogs ---- */
export const modal=()=>!!document.querySelector('dialog[open]')||!!document.querySelector('.menu:popover-open,.dd-p:popover-open');
export const closeAll=()=>$$('dialog[open]').forEach(d=>d.close());
export function dlg(cls,...c){const d=h('dialog'+(cls?'.'+cls.replace(/ /g,'.'):''),{onpointerdown:e=>{if(e.target===d)d.close()},onclose:()=>{tipOff();if(d.contains(TIP))document.body.append(TIP);d.remove();dispatchEvent(new Event('dialogclosed'))}},...c);document.body.append(d);d.showModal();return d}
export const fx=(...b)=>h('div.fx',null,...b);
export function info(title,body,o={}){const d=dlg(o.wide?'w':'',h('h2',null,title),h('div.db',null,body),fx(...(o.acts||[]),btn(o.ok||'Close','',()=>d.close())));return d}
/* ask: fields, choices, a danger slide; resolves with the values, or null when cancelled.
   fields: {k,label,value,type,mode,ph,hint,area,rows,options:[[v,label]],cards:[[v,title,text,time]],check,adv,onchange} */
export function ask(title,{text,fields=[],ok='Go ahead',danger=false,full=false,twofa=false,err='',body,wide}={}){return new Promise(res=>{
  const all=fields.slice(),inputs={},box=h('div.db');let adv=null,settled=null;
  if(full){all.push({k:'password',label:'Password',type:'password'});if(twofa)all.push({k:'code',label:'Code from your authenticator app',mode:'numeric'})}
  if(text)box.append(h('p.mut',null,text));if(body)box.append(body);
  const into=f=>{if(!f.adv)return box;if(!adv){adv=h('details.mo',null,h('summary',null,'More options'));box.append(adv)}return adv};
  all.forEach(f=>{const id='dlg_'+f.k;let i;
    if(f.check){i=h('input',{type:'hidden',id});i.checked=!!f.value;into(f).append(h('div.set.sm',null,h('div',null,h('b',null,f.label),f.hint&&h('p',null,f.hint)),toggle(f.label,f.value,v=>{i.checked=v})));inputs[f.k]=i;i.type='checkbox';return}
    if(f.cards){i=h('input',{type:'hidden',id,value:f.value!=null?f.value:f.cards[0][0]});const g=h('div.opts');const paint=()=>g.querySelectorAll('.opt').forEach(b=>b.setAttribute('aria-pressed',b.dataset.v===i.value));
      f.cards.forEach(([v,t,d,tm])=>g.append(h('button.opt',{type:'button','data-v':v,onclick:()=>{i.value=v;paint()}},h('b',null,t,tm&&h('em.n',null,tm)),h('span',null,d))));paint();into(f).append(h('span.fl',null,f.label),g);inputs[f.k]=i;return}
    if(f.options){i=h('select',{id});f.options.forEach(([v,t])=>i.append(h('option',{value:v},t)))}
    else i=h(f.area?'textarea.in':'input.in',{id,rows:f.area?f.rows||3:null,type:f.area?null:f.type||'text',inputmode:f.mode,placeholder:f.ph,spellcheck:'false',autocomplete:f.type==='password'?'current-password':'off'});
    if(f.value!=null)i.value=f.value;const lab=h('label.fl',{for:id},f.label);into(f).append(h('div.fld2',null,lab,f.options?dd(i,lab):i,f.hint&&h('p.hint',null,f.hint)));inputs[f.k]=i;if(f.onchange)i.addEventListener('change',()=>f.onchange(i.value,inputs))});
  const e=h('p.err',{role:'alert'},err),form=h('form',{onsubmit:v=>{v.preventDefault();settled={};Object.entries(inputs).forEach(([k,i])=>settled[k]=i.type==='checkbox'?i.checked:i.value.trim());d.close()}});
  const go=danger?swipe(ok,form):h('button.btn.pri',{type:'submit'},h('span.bl',null,ok));form.append(h('h2',null,title),box,e,fx(btn('Cancel','',()=>d.close()),go));
  const d=dlg(wide||all.some(f=>f.cards)?'w':'',form);d.addEventListener('close',()=>res(settled));Object.values(inputs).forEach(i=>i.dispatchEvent(new Event('change')));
  const f=Object.values(inputs).find(i=>i.type!=='checkbox'&&i.type!=='hidden'&&!i.hidden);(f&&f.tagName!=='SELECT'?f:go.querySelector('button')||go).focus()})}
/* a dangerous action is confirmed by sliding, not by a click that lands by habit; Enter on the knob works too */
function swipe(label,form){const fill=h('i.sw-fill'),t=h('span.sw-t',null,'Slide to '+(label==='Go ahead'?'confirm':label.toLowerCase())),k=h('button.sw-k',{type:'button','aria-label':label+' (slide, or press Enter)'},ico('arrow')),w=h('div.swipe',null,fill,t,k);
  let x0=null,x=0;const max=()=>w.clientWidth-k.offsetWidth-8,put=v=>{x=Math.max(0,Math.min(max(),v));k.style.transform='translateX('+x+'px)';fill.style.width=x+k.offsetWidth+4+'px';t.style.opacity=1-x/max()*.9};
  const fire=()=>{w.classList.add('done');put(max());setTimeout(()=>form.requestSubmit(),220)};
  k.addEventListener('pointerdown',e=>{if(w.classList.contains('done'))return;x0=e.clientX-x;k.setPointerCapture(e.pointerId);w.classList.add('drag')});k.addEventListener('pointermove',e=>{if(x0!==null)put(e.clientX-x0)});
  const up=()=>{if(x0===null)return;x0=null;w.classList.remove('drag');if(x>=max()*.86)fire();else put(0)};k.addEventListener('pointerup',up);k.addEventListener('pointercancel',up);
  k.addEventListener('keydown',e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();fire()}});k.addEventListener('click',()=>{if(!x&&!w.classList.contains('done')){w.classList.remove('nudge');void w.offsetWidth;w.classList.add('nudge')}});return w}
/* ---- menus and drop-downs ---- */
export function menu(b,items){$$('.menu:not(.dd-p)').forEach(x=>x.remove());const m=h('div.menu',{popover:'auto',role:'menu'},items.filter(x=>x!==false).map((x,i)=>x?h('button'+(x[3]?'.red':''),{type:'button',role:'menuitem',css:{'--w':i},onclick:()=>{m.hidePopover();x[2]()}},ico(x[0]),x[1]):h('hr')));
  m.addEventListener('toggle',e=>{if(e.newState==='closed')setTimeout(()=>m.remove(),0)});m.addEventListener('keydown',e=>{const a=[...m.querySelectorAll('button')],k=a.indexOf(document.activeElement);if(e.key==='ArrowDown'||e.key==='ArrowUp'){e.preventDefault();a[(k+(e.key==='ArrowDown'?1:-1)+a.length)%a.length].focus()}});
  (b.closest('dialog')||document.body).append(m);m.showPopover();const r=b.getBoundingClientRect();m.style.left=Math.max(8,Math.min(innerWidth-m.offsetWidth-8,r.right-m.offsetWidth))+'px';const up=r.bottom+6+m.offsetHeight>innerHeight;m.style.top=(up?Math.max(8,r.top-m.offsetHeight-6):r.bottom+6)+'px';m.classList.toggle('up',up);m.querySelector('button').focus({preventScroll:true})}
/* the native select stays (it holds the value and fires change) behind a button with our own list */
export function dd(sel,lab){sel.hidden=true;const l=h('span'),b=h('button.in.dd-b',{type:'button','aria-haspopup':'listbox','aria-expanded':'false','aria-label':lab?lab.textContent:sel.getAttribute('aria-label')},l,ico('chev')),p=h('div.dd-p.menu',{popover:'auto',role:'listbox'}),w=h('div.dd',null,sel,b,p);
  const sync=()=>{l.textContent=sel.selectedOptions[0]?sel.selectedOptions[0].textContent:''};
  const place=()=>{const r=b.getBoundingClientRect(),up=innerHeight-r.bottom<p.offsetHeight+12&&r.top>innerHeight-r.bottom;p.classList.toggle('up',up);p.style.left=r.left+'px';p.style.minWidth=r.width+'px';p.style.top=(up?Math.max(8,r.top-p.offsetHeight-6):r.bottom+6)+'px'};
  b.onclick=()=>{if(p.matches(':popover-open'))return p.hidePopover();p.replaceChildren(...[...sel.options].map((o,k)=>h('button',{type:'button',role:'option','aria-selected':o.selected,css:{'--w':k},onclick:()=>{sel.value=o.value;sync();p.hidePopover();b.focus();sel.dispatchEvent(new Event('change',{bubbles:true}))}},h('span',null,o.textContent),ico('check'))));p.showPopover();place();(p.querySelector('[aria-selected=true]')||p.firstChild).focus({preventScroll:true})};
  b.onkeydown=e=>{if(e.key==='ArrowDown'||e.key==='ArrowUp'){e.preventDefault();b.onclick()}};p.addEventListener('toggle',e=>b.setAttribute('aria-expanded',e.newState==='open'));
  p.addEventListener('keydown',e=>{const a=[...p.children],k=a.indexOf(document.activeElement);if(e.key==='ArrowDown'||e.key==='ArrowUp'){e.preventDefault();a[(k+(e.key==='ArrowDown'?1:-1)+a.length)%a.length].focus()}});sel.addEventListener('change',sync);sync();if(lab)lab.htmlFor='';return w}
export const pickOne=(opts,cur,fn,label)=>{const s=h('select',{'aria-label':label});opts.forEach(([v,t])=>s.append(h('option',{value:v},t)));s.value=cur;s.addEventListener('change',()=>fn(s.value));return dd(s)};
export const toggle=(l,v,fn)=>{const b=h('button.sw',{type:'button',role:'switch','aria-checked':!!v,'aria-label':l,onclick:async()=>{const n=b.getAttribute('aria-checked')!=='true';b.setAttribute('aria-checked',n);if(fn&&await fn(n)===false)b.setAttribute('aria-checked',!n)}});return b};
/* a segmented switch; its marker slides to the picked option */
export const seg=(opts,cur,fn,lab)=>{const mk=h('i.sgi'),s=h('div.seg',{role:'group','aria-label':lab},mk);const put=()=>{const b=s.querySelector('[aria-pressed=true]');if(b&&b.offsetWidth){mk.style.width=b.offsetWidth+'px';mk.style.transform='translateX('+b.offsetLeft+'px)';mk.style.opacity=1}};
  opts.forEach(([k,t])=>s.append(h('button',{type:'button','aria-pressed':k===cur,onclick:e=>{s.querySelectorAll('button').forEach(b=>b.setAttribute('aria-pressed',b===e.currentTarget));put();fn(k)}},t)));requestAnimationFrame(()=>{mk.style.transition='none';put();void mk.offsetWidth;mk.style.transition=''});return s};
/* ---- small pieces ---- */
export const card=(c,title,right,...body)=>h('section.card'+(c?'.'+c:''),null,title&&h('div.ch',null,h('h2',null,...[].concat(title)),right),...body);
export const small=t=>h('span.n',null,t);
export const kv=(k,v)=>h('div.kv',null,h('span',null,k),h('span.n',null,v));
export const row=(l,d,x)=>h('div.set.sm',null,h('div',null,h('b',null,l),d&&h('p',null,d)),x);
export const bar=(n,p,v,c)=>[h('span',null,n),h('div.trk'+(c?'.'+c:''),null,h('i',{css:{width:Math.max(0,Math.min(100,p||0))+'%'}})),h('span.n',null,v)];
export const pillOf=(cls,t)=>h('span.pill.'+cls,null,h('i'),t);
/* a server's name: dot letters, or plain tiles when the name has letters the board does not know */
export const flaps=w=>dotable(w)?board([...String(w)].slice(0,16).join('')):h('div.flaps',{role:'img','aria-label':w},[...String(w).toUpperCase()].slice(0,16).map((c,i)=>h('span.flap'+(c===' '?'.sp':''),{'aria-hidden':'true',css:{'--w':i}},c)));
export const head=(t,p,...acts)=>h('div.head',null,h('div',null,h('h1',null,t),p&&h('p',null,...[].concat(p))),h('div.acts',null,...acts));
export const copy=async t=>{try{await navigator.clipboard.writeText(t);toast('Copied')}catch(e){const a=h('textarea',{css:{position:'fixed',opacity:0}});a.value=t;(document.querySelector('dialog[open]')||document.body).append(a);a.select();document.execCommand('copy');a.remove();toast('Copied')}};
/* rolling digits: each digit is a column of 0-9 that slides to its value */
export function odo(e,val,dec=1,unit='MB/s'){const s=(+val||0).toFixed(dec);if(e.dataset.l!==s.length+unit){e.dataset.l=s.length+unit;const o=h('span.odo',{'aria-hidden':'true'});[...s].forEach((ch,i)=>o.append(/\d/.test(ch)?h('span.c'+(i>s.indexOf('.')&&dec?'.dec':''),null,...Array.from({length:10},(_,d)=>h('span',null,''+d))):h('span.dec',null,ch)));e.replaceChildren(o,unit&&h('span.u',null,unit)||'')}
  e.setAttribute('aria-label',s+' '+unit);let k=0;const cs=e.querySelectorAll('.c');[...s].forEach(ch=>{if(/\d/.test(ch))cs[k++].style.transform='translateY(-'+ch+'em)'})}
export function gauge(l,p,sub){p=Math.max(0,Math.min(100,Math.round(p||0)));const g=sv('svg',{viewBox:'0 0 120 64','aria-hidden':'true'});for(let i=0;i<31;i++){const a=Math.PI*(1-i/30),c=Math.cos(a),q=Math.sin(a),o=i/30<=p/100&&p>0;const n=sv('line',{x1:60+52*c,y1:58-52*q,x2:60+42*c,y2:58-42*q,class:o?p>85?'g2':'g1':'g0','stroke-width':2.6,'stroke-linecap':'round'});n.style.setProperty('--w',i);g.append(n)}return h('div.ga',null,h('div',null,g),h('b.n',null,p+'%'),h('span',null,l+(sub?', '+sub:'')))}
document.addEventListener('pointerdown',e=>{const b=e.target.closest&&e.target.closest('.btn,.tool,.tile,.quick');if(!b||RM||b.disabled)return;const q=b.getBoundingClientRect(),i=h('i.rip',{css:{left:e.clientX-q.left+'px',top:e.clientY-q.top+'px','--r':Math.max(q.width,q.height)*2+'px'}});b.append(i);setTimeout(()=>i.remove(),650)});
