// Every page except the overview, the tunnel drawer's actions, dialogs, jobs and settings. Plain JS over app.js's
// helpers (window.PANEL). No product name in this file: it is served before sign-in.
(function(){
"use strict";
const P=window.PANEL;const {api,el,$,S}=P;
const store={get(k){try{return localStorage.getItem(k)}catch(e){return null}},set(k,v){try{localStorage.setItem(k,v)}catch(e){}}};
P.VIEWS.traffic=['#vTraffic','Traffic'];P.VIEWS.system=['#vSystem','System'];
const enc=encodeURIComponent;
const COLS=['#3ee08a','#5b93ff','#9a8cff','#ff7a33','#d4f36a','#ff5d62','#7fe0ff','#f0a6ff'];
// a tunnel's colour: the live ones by their order, a deleted one (only in the traffic history) the next free colour,
// so no two tunnels share one (owner report 2026-12-05: every deleted tunnel took the first tunnel's green)
const GONE={};
const colOf=n=>{const ts=S.ov?S.ov.tunnels:[];const i=ts.findIndex(t=>t.name===n);if(i>=0)return COLS[i%COLS.length];
  if(!(n in GONE))GONE[n]=COLS[(ts.length+Object.keys(GONE).length)%COLS.length];return GONE[n]};
const isGone=n=>!!S.ov&&!S.ov.tunnels.some(t=>t.name===n);
function svgEl(tag,attrs){const e=document.createElementNS('http://www.w3.org/2000/svg',tag);for(const k in attrs)e.setAttribute(k,attrs[k]);return e}
function btn(txt,cls,fn){const b=el('button','btn sm '+(cls||'sec'),txt);b.type='button';if(fn)b.onclick=e=>P.busy(b,fn(e));return b}
function card(cls,title,sub,right){const c=el('section','card '+(cls||''));const h=el('div','ch');const t=el('div','ct',title);if(sub)t.appendChild(el('span','lab',sub));h.appendChild(t);if(right)h.appendChild(right);c.appendChild(h);return c}
function pill(cls,txt){const p=el('span','pill '+cls);p.append(el('i'),txt);return p}
function split(v,unit){const w=el('span','sv');const s=String(v);const i=s.indexOf('.');w.append(i<0?s:s.slice(0,i));if(i>=0)w.appendChild(el('span','dim',s.slice(i)));if(unit)w.appendChild(el('span','unit',unit));return w}
function bytesSplit(b){const t=P.fmtBytes(b).split(' ');return split(t[0],t[1])}

/* ---------- dates: Gregorian or Persian (Settings -> Display) ---------- */
const cal=()=>store.get('cal')==='persian'?'persian':'gregory';
function when(t){const d=new Date(t*1000);const o={calendar:cal(),numberingSystem:'latn'};
  return d.toLocaleDateString('en-US-u-ca-'+cal(),Object.assign({month:'short',day:'numeric'},o))+' '+d.toLocaleTimeString('en-GB',{hour:'2-digit',minute:'2-digit'})}
function dayLabel(iso){const d=new Date(iso+'T12:00:00');return d.toLocaleDateString('en-US-u-ca-'+cal(),{month:'short',day:'numeric',calendar:cal(),numberingSystem:'latn'})}
P.when=when;

/* ---------- toasts ---------- */
function toast(msg,bad){const t=el('div','toast'+(bad?' bad':''),msg);$('#toasts').appendChild(t);setTimeout(()=>P.dust(t),bad?9000:4500)}
P.toast=toast;

/* ---------- dialog: fields + buttons, resolves with the values or null ---------- */
function ask(title,{text,fields=[],ok='Go ahead',danger=false,full=false,err='',body}={}){
  return new Promise(res=>{
    const d=$('#dlg');$('#dlgT').textContent=title;const b=$('#dlgB');b.textContent='';$('#dlgE').textContent=err;
    if(text)b.appendChild(el('p','note',text));
    if(body)b.appendChild(body);
    const all=fields.slice();
    if(full){all.push({k:'password',label:'Password',type:'password'});if(S.ov&&S.ov.twofa)all.push({k:'code',label:'Code from your authenticator app',mode:'numeric'})}
    const inputs={};
    // fields marked adv sit behind one "More options" fold: the first screen asks only what most people change
    let adv=null;const box=f=>{if(!f.adv)return b;if(!adv){adv=el('details','adv');adv.appendChild(el('summary',null,'More options'));b.appendChild(adv)}return adv};
    all.forEach(f=>{const w=el('div','fld');const id='dlg_'+f.k;let i;
      if(f.check){w.className='chk';i=el('input');i.type='checkbox';i.id=id;i.checked=!!f.value;const l=el('label',null,f.label);l.htmlFor=id;w.append(i,l);box(f).appendChild(w);inputs[f.k]=i;return}
      // cards: one outlined choice per option (value, title, description, time), the picked one checked
      if(f.cards){i=el('input');i.type='hidden';i.id=id;i.value=f.value||f.cards[0][0];const g=el('div','nt-tests');
        const paint=()=>{g.textContent='';f.cards.forEach(([v,t,dsc,tm])=>{const c=el('button','nt-c tst'+(i.value===v?' on':''));c.type='button';c.setAttribute('aria-pressed',i.value===v);
          const tx=el('span','nt-ct');tx.append(el('b',null,t),el('span','cap',dsc));c.appendChild(tx);if(tm)c.appendChild(el('span','nt-tm n',tm));
          const r=el('span','nt-r');r.appendChild(P.ico('check'));c.appendChild(r);c.onclick=()=>{i.value=v;paint()};g.appendChild(c)})};paint();
        w.append(el('div','nt-lab',f.label),g,i);box(f).appendChild(w);inputs[f.k]=i;d.classList.add('wide');return}
      const l=el('label',null,f.label);l.htmlFor=id;
      if(f.options){i=el('select');f.options.forEach(([v,t])=>{const o=el('option',null,t);o.value=v;i.appendChild(o)})}
      else if(f.area){i=el('textarea');i.rows=f.rows||3;i.spellcheck=false}
      else{i=el('input');i.type=f.type||'text';if(f.mode)i.inputMode=f.mode;i.autocomplete=f.type==='password'?'current-password':'off';i.spellcheck=false}
      i.id=id;if(f.value!=null)i.value=f.value;if(f.ph)i.placeholder=f.ph;w.append(l,f.options?P.dd(i):i);if(f.hint)w.appendChild(el('div','lab mt4',f.hint));box(f).appendChild(w);inputs[f.k]=i;
      if(f.onchange)i.addEventListener('change',()=>f.onchange(i.value,inputs))});
    Object.values(inputs).forEach(i=>i.dispatchEvent(new Event('change')));
    const a=$('#dlgA');a.textContent='';
    const cancel=el('button','btn sec','Cancel');cancel.type='button';const go=danger?swipe(ok):el('button','btn pri','');if(!danger){go.textContent=ok;go.type='submit'}a.append(cancel,go);
    let settled=false;const done=v=>{if(settled)return;settled=true;d.oncancel=null;d.close();d.classList.remove('wide');res(v)};
    cancel.onclick=()=>done(null);d.onclose=null;d.oncancel=e=>{e.preventDefault();done(null)};
    $('#dlgF').onsubmit=e=>{e.preventDefault();const v={};Object.entries(inputs).forEach(([k,i])=>{v[k]=i.type==='checkbox'?i.checked:i.value.trim()});done(v)};
    if(!d.open)d.showModal();const first=Object.values(inputs).find(i=>i.type!=='checkbox');(first||go.querySelector('button')||go).focus();
  });
}
/* a dangerous action is confirmed by sliding, not by a click that lands by habit: drag the knob to the end. The knob
   is a real button, so Enter or Space on it confirms from the keyboard. */
function swipe(label){
  const w=el('div','swipe');const fill=el('i','sw-fill');const t=el('span','sw-t','Slide to '+(label==='Go ahead'?'confirm':label.toLowerCase()));const k=el('button','sw-k');k.type='button';
  k.setAttribute('aria-label',label+' (slide, or press Enter)');k.appendChild(P.ico('arrow'));w.append(fill,t,k);
  let x0=null,x=0;const max=()=>w.clientWidth-k.offsetWidth-8;
  const put=v=>{x=Math.max(0,Math.min(max(),v));k.style.transform='translateX('+x+'px)';fill.style.width=(x+k.offsetWidth+4)+'px';t.style.opacity=String(1-x/max()*.9)};
  const fire=()=>{w.classList.add('done');put(max());setTimeout(()=>$('#dlgF').requestSubmit(),220)};
  k.addEventListener('pointerdown',e=>{if(w.classList.contains('done'))return;x0=e.clientX-x;k.setPointerCapture(e.pointerId);w.classList.add('drag')});
  k.addEventListener('pointermove',e=>{if(x0!==null)put(e.clientX-x0)});
  const up=()=>{if(x0===null)return;x0=null;w.classList.remove('drag');if(x>=max()*.86)fire();else{w.classList.add('back');put(0);setTimeout(()=>w.classList.remove('back'),420)}};
  k.addEventListener('pointerup',up);k.addEventListener('pointercancel',up);
  k.addEventListener('keydown',e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();fire()}});
  k.addEventListener('click',e=>{e.preventDefault();if(!x&&!w.classList.contains('done')){w.classList.remove('nudge');void w.offsetWidth;w.classList.add('nudge')}});
  return w}
// digits roll into place like a counter (speed results): each digit is a column of 0-9 that spins to its value
function roll(v,unit){const w=el('span','sv roll');const s=String(v);let dec=false;
  [...s].forEach((ch,i)=>{if(ch==='.'){dec=true;w.appendChild(el('span','dim','.'));return}
    if(!/\d/.test(ch)){w.appendChild(document.createTextNode(ch));return}
    const c=el('span','rl'+(dec?' dim':''));const col=el('span','rl-c');for(let d=0;d<=9;d++)col.appendChild(el('span',null,String(d)));
    col.style.setProperty('--d',ch);col.style.setProperty('--i',i);c.appendChild(col);w.appendChild(c)});
  if(unit)w.appendChild(el('span','unit',unit));w.setAttribute('aria-label',s+(unit?' '+unit:''));return w}
function info(title,body,opts){const d=$('#dlg');d.classList.toggle('wide',!!(opts&&opts.wide));$('#dlgT').textContent=title;$('#dlgE').textContent='';const b=$('#dlgB');b.textContent='';b.appendChild(body);
  const a=$('#dlgA');a.textContent='';const c=el('button','btn sec','Close');c.type='button';c.onclick=()=>d.close();a.appendChild(c);$('#dlgF').onsubmit=e=>e.preventDefault();d.onclose=()=>{if(!d.open)d.classList.remove('wide')};d.oncancel=null;if(!d.open)d.showModal();c.focus({preventScroll:true})}

/* ---------- act: one call with every answer the server can give ---------- */
// opts: {full, title, confirm (text), danger, fields, body, method, ok}
async function act(path,opts={}){
  let body=Object.assign({},opts.body||{});
  if(opts.confirm||opts.full||opts.fields){
    const v=await ask(opts.title||'Are you sure?',{text:opts.confirm,fields:opts.fields,full:opts.full,danger:opts.danger,ok:opts.ok});
    if(!v)return null;Object.assign(body,v);
  }
  for(let i=0;i<4;i++){
    let r;try{r=await api(path,{method:opts.method||'POST',body})}catch(e){toast('No answer from the server.',true);return null}
    if(r.ok){if(r.j.job)openJob(r.j.job);return r.j}
    if(r.status===409&&r.j.lastlink){const v=await ask('Last link to '+r.j.host,{text:r.j.error,fields:[{k:'confirm',label:'Type '+(r.j.name||'the tunnel name')+' to confirm',ph:r.j.name}],danger:true});if(!v)return null;body.confirm=v.confirm;continue}
    if(r.status===403&&r.j.reauth){const v=await ask(opts.title||'Confirm',{full:true,err:r.j.error});if(!v)return null;Object.assign(body,v);continue}
    toast(r.j.error||('Failed ('+r.status+').'),true);return null;
  }
  return null;
}
P.act=act;

/* ---------- dot matrix: the speed test's look (Overview card and the speed test job) ---------- */
// cols: one fill height per column (0..rows), null = empty; .run makes it a wave. Built with createElement:
// the CSP blocks style="" inside markup.
function matrix(box,cols,rows,run){
  rows=rows||7;const n=cols?cols.length:7;box.textContent='';box.style.setProperty('--n',n);box.classList.toggle('run',!!run);
  for(let j=0;j<rows;j++)for(let i=0;i<n;i++){const d=el('i');d.style.setProperty('--d',((Math.abs(i-(n-1)/2)+Math.abs(j-(rows-1)/2))*0.09).toFixed(2)+'s');
    if(cols&&cols[i]!=null&&(rows-1-j)<cols[i])d.className='f';box.appendChild(d)}
}
function fillCols(vals,n,rows){const v=vals.slice(-n);const top=Math.max(...v,0.001),lo=Math.min(...v)*0.5;const out=v.map(x=>Math.max(1,Math.round(1+(x-lo)/Math.max(top-lo,0.001)*(rows-1))));while(out.length<n)out.unshift(null);return out}

/* ---------- jobs: one card per kind ---------- */
let jobT=0;
const strip=l=>l.replace(/\x1b\[[0-9;]*m/g,'');
function jobShell(){
  const d=$('#dlg');d.classList.add('wide');$('#dlgE').textContent='';const b=$('#dlgB');b.textContent='';
  const head=el('div','jh');const st=pill('p-slow','running');const sub=el('span','lab n');head.append(st,sub);const bar=el('div','jbar run');bar.appendChild(el('i'));
  const body=el('div','jbody');const det=el('details','jlog');det.appendChild(el('summary',null,'Full log'));const pre=el('pre','log');det.appendChild(pre);const res=el('div','mt8');
  b.append(head,bar,body,res,det);
  const a=$('#dlgA');a.textContent='';const close=el('button','btn sec','Close (it keeps running)');close.type='button';close.onclick=()=>{clearTimeout(jobT);d.close()};a.appendChild(close);
  $('#dlgF').onsubmit=e=>e.preventDefault();d.onclose=()=>{if(!d.open)d.classList.remove('wide')};d.oncancel=()=>clearTimeout(jobT);
  if(!d.open)d.showModal();
  return {st,sub,bar,body,pre,res,close};
}
// speed test: the matrix waves while it measures, then fills; download and upload as big split numbers
function speedView(body){
  const w=el('div','jspeed');const mx=el('div','mx big');const r=el('div','js-r');
  const tile=(lab)=>{const d=el('div','js-t');const l=el('div','lab',lab);const v=el('div','big2 n','··');d.append(l,v);return {d,l,v}};
  const dn=tile('download'),up=tile('upload');r.append(dn.d,up.d);w.append(mx,r);body.appendChild(w);matrix(mx,null,9,true);
  return (lines,state)=>{
    // PROG=dir|MB/s|MB: the live rate while a direction runs (panel 3.6.1)
    let D=null,U=null,now='',tot=0;const P_={};lines.forEach(l=>{let m=/^(down|up): ([\d.]+) MB\/s in ([\d.]+) s/.exec(l);if(m){if(m[1]==='down')D=[+m[2],+m[3]];else U=[+m[2],+m[3]]}
      m=/: (\d+) MB (download|upload) \.\.\./.exec(l);if(m){now=m[2];tot=+m[1]}m=/^PROG=(down|up)\|([\d.]+)\|([\d.]+)/.exec(l);if(m)P_[m[1]==='down'?'download':'upload']=[+m[2],+m[3]]});
    const set=(t,x,word)=>{const p=state==='running'&&now===word?P_[word]:null,txt=x?'x'+x[0]+x[1]:p?'p'+p[0]+p[1]:'w'+(state==='running'&&now===word);
      if(t.v.dataset.s===txt)return;t.v.dataset.s=txt;t.v.textContent='';t.v.classList.toggle('wait',!x&&!p);
      if(x){t.v.appendChild(roll(x[0].toFixed(1),'MB/s'));t.l.textContent=word+' · '+x[1].toFixed(1)+' s'}
      else if(p){t.v.appendChild(split(p[0].toFixed(2),'MB/s'));t.l.textContent=word+' · '+Math.min(p[1],tot||p[1]).toFixed(1)+(tot?' of '+tot:'')+' MB'}
      else t.v.textContent=state==='running'&&now===word?'measuring':'··';t.d.classList.toggle('now',state==='running'&&now===word&&!x)};
    set(dn,D,'download');set(up,U,'upload');
    if(state!=='running'){const top=Math.max(D?D[0]:0,U?U[0]:0,1);const h=x=>x?Math.max(1,Math.round(x[0]/top*9)):null;const a=h(D),b=h(U);matrix(mx,[a,a,a,a,null,b,b,b,b],9,false)}
  };
}
// carrier test: a live board, one row per carrier as the manager tests it (ATROW lines), the winner marked
const PRESETS={normal:'standard carriers',fast:'anti-censor',anti:'anti-censor full',reverse:'reverse only',extended:'extended (ptcp, spray & shapes)'};
const SHAPED=new Set(['sit','6to4','xfrm-ipsec','etherip','l2tpv3','fou-gre','gue-ipip','vxlan','geneve','dnscrypt-udp','ntp-direct','openvpn-dco','srtp-direct']);
const NOBOND=new Set(['ptcp','spray']); // the hopping raw carriers: single carrier only, like the shapes (engine hopCarrier)
// a row label's kind, as the manager builds them (mgr/auto.go avAdd): "tcp", "wss via CDN", "tcp reverse", "vxlan (shape only)"
const rowKind=l=>/ reverse$/.test(l)?'r':/via CDN| · chrome\+ech/.test(l)?'c':'d';
const KIND_TAG={d:'direct',c:'CDN',r:'reverse'};
// rows a bond can join (mgr atJoinableSummary): no shaped carrier, no anti-censor variant (those carry their own fake-SNI mix)
const solo=c=>SHAPED.has(c)||NOBOND.has(c);
const joinable=l=>{const k=rowKind(l);if(k!=='d')return !solo(l.split(' ')[0]);return (/^[a-z0-9]+$/.test(l)&&!solo(l))||l==='udp hop'};
// direct and CDN rows bond together; reverse rows with each other, or (4.5.1, a paired tunnel) next to direct rows
// as -rev legs, which exist for the pool carriers only (engine 4.1.2; mgr autoUseMixed)
const bondSide=l=>rowKind(l)==='r'?'r':'d';
const REVCAP=new Set(['tcp','tls','ws','wss','h2','h2c','grpc']);
const pairedT=tun=>{const t=((S.ov&&S.ov.tunnels)||[]).find(x=>x.name===tun);return !!(t&&t.paired)};
const canBond=(ls,mix)=>ls.every(joinable)&&(new Set(ls.map(bondSide)).size<2||mix&&ls.every(l=>bondSide(l)==='d'||REVCAP.has(l.split(' ')[0])));
function carrierView(body,id,pairUse){
  const w=el('div','jcar');
  const phases=el('div','jc-ph');const PH=['Screen every carrier','Re-measure the best','Choose'];const phEls=PH.map((t,i)=>{const p=el('div','jc-p');p.append(el('i',null,String(i+1)),el('span',null,t));phases.appendChild(p);return p});
  const top=el('div','jc-top');const cnt=el('div','jc-cnt');const prog=el('div','jc-prog');
  const meta=el('div','jc-meta');const pre=el('span','jc-pre');const end=el('button','btn sec','End test');end.type='button';meta.append(pre);
  top.append(cnt,meta,prog);
  const best=el('div','jc-best');best.hidden=true;
  const list=el('div','jc-list');const fails=el('details','jc-fails');const fsum=el('summary');const flist=el('div','jc-list');fails.append(fsum,flist);fails.hidden=true;
  w.append(phases,top,best,list,fails);body.appendChild(w);
  const seen=new Set();let tun='',kh='',now='',chosen=false;
  const ctl=(cmd,b)=>P.busy(b,act('jobs/'+id+'/ctl',{body:{cmd,label:now}}));
  end.onclick=()=>ctl('stop',end);
  const pend=el('div','jc-row pend');const pl=el('span','jc-lab');const pmx=el('div','mx line');matrix(pmx,new Array(12).fill(0),1,true);
  const skip=el('button','btn sec','Skip');skip.type='button';skip.hidden=true;end.hidden=true;skip.onclick=()=>ctl('skip',skip); // shown for the whole carrier test; live only while a carrier is under test
  pend.append(el('span','jc-rank'),pl,pmx);
  $('#dlgA').prepend(skip,end); // next to Close, one row of buttons
  return (lines,state)=>{
    let plan=0,preset='';const picks=new Set();const rows=new Map();now='';
    // ATREFINE=a|b|c (4.0.8): the re-measure stage starts, with these rows; each finishes with its ATROW after its ATNOW
    let rq=[];const rnow=new Set(),rdone=new Set();
    lines.forEach(l=>{let m=/^ATPLAN=(\d+)/.exec(l);if(m)plan=+m[1];m=/^ATPICK=(.+)$/.exec(l);if(m)picks.add(m[1].trim());m=/^TUNNEL=(.+)$/.exec(l);if(m)tun=m[1].trim();m=/^KHAREJ=(.+)$/.exec(l);if(m)kh=m[1].trim();
      m=/^ATPRESET=(\w+)/.exec(l);if(m)preset=m[1];m=/^ATNOW=(.+)$/.exec(l);if(m){now=m[1].trim();if(rq.includes(now))rnow.add(now)}
      m=/^ATREFINE=(.+)$/.exec(l);if(m)rq=m[1].split('|').map(x=>x.trim());
      m=/^ATROW=(ok|fail)\|([^|]*)\|(.*)$/.exec(l);if(m){const f=m[3].split('|');rows.set(m[2],m[1]==='ok'?{ok:true,down:+f[0],up:+f[1],rtt:+f[2]}:{ok:false,why:f.join('|')});if(rnow.has(m[2]))rdone.add(m[2]);if(m[2]===now)now=''}});
    const refine=state==='running'&&rq.length>0;
    pre.textContent=preset?PRESETS[preset]||preset:'';pre.hidden=!preset;end.hidden=state!=='running';
    if(!plan&&!rows.size){skip.hidden=true;end.hidden=true;return false}
    const ph=state!=='running'?2:refine?1:0;phEls.forEach((p,i)=>p.className='jc-p'+(i<ph?' ok':i===ph?' now':''));
    const done=rows.size,ok=[...rows.values()].filter(r=>r.ok).length;
    cnt.textContent='';
    if(refine){const k=Math.min(rq.length,Math.max(1,rdone.size+(now&&rq.includes(now)?1:0)));
      cnt.append(el('span','big2 n',String(k)),el('span','cap','of '+rq.length+' re-measured'),el('span','cap jc-sub','The fastest get a longer run, so the ranking holds under load.'))}
    else cnt.append(el('span','big2 n',String(ok)),el('span','cap',(ok===1?'carrier works':'carriers work')+', of '+done+' tested'+(plan&&state==='running'?' · '+plan+' planned':'')));
    prog.textContent='';prog.classList.toggle('refine',refine);const labs=[...rows.keys()];const N=Math.max(plan,done);
    for(let i=0;i<N;i++){const d=el('i');const lab=labs[i],r=rows.get(lab);d.className=r?(r.ok?'ok':'bad'):(i===done&&state==='running'&&!refine?'now':'');
      if(refine&&rq.includes(lab))d.classList.add('rq',rdone.has(lab)?'rdone':lab===now?'rnow':'rwait');prog.appendChild(d)}
    const peak=Math.max(1,...[...rows.values()].map(r=>r.ok?Math.max(r.down,r.up):0));
    const good=[...rows.entries()].filter(([,r])=>r.ok).sort((a,b)=>b[1].down-a[1].down),bad=[...rows.entries()].filter(([,r])=>!r.ok);
    [...list.children].forEach(c=>{if(c!==pend)c.remove()});flist.textContent='';
    good.forEach(([lab,r],k)=>{const row=el('div','jc-row'+(picks.has(lab)?' win':'')+(seen.has(lab)?'':' new'));seen.add(lab);row.dataset.lab=lab;row.dataset.ok='1';
      row.appendChild(el('span','jc-rank n',String(k+1)));const ln=el('span','jc-lab');ln.append(document.createTextNode(lab.replace(/ reverse$/,'')),el('span','jc-kind k-'+rowKind(lab),KIND_TAG[rowKind(lab)]));row.appendChild(ln);
      const bar=el('span','jc-bar');const B=16,on=Math.max(1,Math.round(r.down/peak*B));for(let i=0;i<B;i++)bar.appendChild(el('i',i<on?'on':''));row.appendChild(bar);
      const v=el('span','jc-v n');v.append(el('b',null,r.down.toFixed(1)),el('span',null,r.up.toFixed(1)+' up · '+r.rtt.toFixed(0)+' ms'));v.title=r.down.toFixed(1)+' MB/s down, '+r.up.toFixed(1)+' MB/s up, '+r.rtt.toFixed(0)+' ms';row.appendChild(v);
      if(picks.has(lab))ln.appendChild(el('span','jc-pick',picks.size>1?'in the bond':'in use'));
      list.insertBefore(row,pend.parentNode===list?pend:null)});
    bad.forEach(([lab,r])=>{const row=el('div','jc-row fail');row.append(el('span','jc-rank n','–'),el('span','jc-lab',lab),el('span','jc-why',r.why));flist.appendChild(row);seen.add(lab)});
    fails.hidden=!bad.length;fsum.textContent=bad.length+(bad.length===1?' carrier did not connect':' carriers did not connect')+' · why';
    // a pairing test (Add exit server): the same choice, made into the first tunnel with no new test (4.5.1)
    if(state==='done'&&(pairUse?kh:tun)&&!chosen&&good.length){chosen=true;recommend(best,list,tun,good,picks,pairUse?labels=>pairUse(kh,labels):null)}
    if(state==='running'){const re=rq.length>0||(plan&&done>=plan);pl.textContent='';
      if(now)pl.append(re?'re-measuring ':'testing ',el('b',null,now));else pl.textContent=re?'re-measuring the best ones':'starting the next carrier';
      // it stays in place between probes (disabled) instead of blinking out, so it is there when you reach for it
      skip.hidden=false;skip.disabled=!now;skip.textContent=now?'Skip '+now:'Skip';if(pend.parentNode!==list)list.appendChild(pend)}else{pend.remove();skip.hidden=true}
    return true;
  };
}
// after a carrier test: the best row with one-click Use, a ready bond of the best joinable rows, or pick by hand
function recommend(box,list,tun,good,picks,useFn){
  box.hidden=false;box.textContent='';
  const [lab,r]=good[0];const inUse=!useFn&&picks.has(lab)&&picks.size===1;
  const hd=el('div','jb-hd');const t=el('div','jb-t');t.append(el('span','cap','Fastest on this route'),el('b',null,lab));
  const nums=el('div','jb-n n');const nb=el('b');nb.append(r.down.toFixed(1),el('span','unit','MB/s'));nums.append(nb,el('span','cap',r.up.toFixed(1)+' MB/s up · '+r.rtt.toFixed(0)+' ms'));hd.append(t,nums);box.appendChild(hd);
  const acts=el('div','jb-a');box.appendChild(acts);
  const use=useFn||(labels=>act('tunnels/'+enc(tun)+'/use',{body:{labels},title:labels.length>1?'Bond '+labels.join(' + '):'Switch to '+labels[0],confirm:tun+' restarts on the new carrier'+(labels.length>1?'s':'')+'; open connections drop for a few seconds.'+(labels.length>1?' A bond spreads traffic over every leg and keeps going when one fails.':''),ok:labels.length>1?'Bond':'Switch'}));
  if(inUse){const u=el('span','ok-t');u.append(P.ico('check'),'The tunnel already runs on it');acts.appendChild(u)}else acts.appendChild(btn((useFn?'Make a tunnel on ':'Use ')+lab,'pri',()=>use([lab])));
  // the best joinable rows of the winner's side, up to 3, within half of its speed (a slow leg drags a bond down)
  const side=bondSide(lab);const mates=good.filter(([l,x])=>joinable(l)&&bondSide(l)===side&&x.down>=r.down*.5).slice(0,3).map(([l])=>l);
  if(mates.length>1&&!(mates.length===picks.size&&mates.every(x=>picks.has(x))))acts.appendChild(btn('Bond the best '+mates.length,'sec',()=>use(mates)));
  const man=btn('Pick by hand','sec',()=>{man.remove();chooser(box,list,tun,useFn?new Set():picks,use,!!useFn)});acts.appendChild(man);
  if(mates.length>1)box.appendChild(el('div','cap jb-why','A bond of '+mates.join(' + ')+' carries one session over every leg. If one is blocked, the traffic moves to the others.'));
}
// pick by hand: tick rows to switch to one, or several of one side to bond them; rows of the other side grey out
function chooser(box,list,tun,picks,use,mixOK){
  const bar=el('div','jc-use');const say=el('span','cap','Tick one to switch to it, or several to bond them.');const go=el('button','btn pri','Switch');go.type='button';go.disabled=true;bar.append(say,go);box.appendChild(bar);
  const sel=new Set();const rowsOk=[...list.querySelectorAll('.jc-row[data-ok="1"]')];
  const mix=mixOK||pairedT(tun); // a tunnel made from a pairing test is paired
  const paint=()=>{
    rowsOk.forEach(row=>{const l=row.dataset.lab,c=row.querySelector('.jc-chk');const off=sel.size&&!sel.has(l)&&!canBond([...sel,l],mix);
      row.classList.toggle('off',!!off);c.disabled=!!off;row.title=off?(!joinable(l)?l+' runs alone: it cannot join a bond':!mix?'direct and reverse carriers share a bond only on a paired tunnel':'next to direct carriers a reverse one can be tcp, tls, ws, wss, h2, h2c or grpc'):''});
    const same=sel.size===picks.size&&[...sel].every(x=>picks.has(x));go.disabled=!sel.size||same;go.textContent=sel.size>1?'Bond these '+sel.size:'Switch to this one';
    say.textContent=sel.size>1?[...sel].join(' + '):sel.size?'Tick more to bond them.':'Tick one to switch to it, or several to bond them.'};
  rowsOk.forEach(row=>{const c=el('input');c.type='checkbox';c.className='jc-chk';c.setAttribute('aria-label','use '+row.dataset.lab);row.prepend(c);row.classList.add('pickable');
    c.onchange=()=>{c.checked?sel.add(row.dataset.lab):sel.delete(row.dataset.lab);row.classList.toggle('sel',c.checked);paint()};
    row.onclick=e=>{if(e.target!==c&&!c.disabled){c.checked=!c.checked;c.onchange()}}});
  list.classList.add('picking');go.onclick=()=>use([...sel]);paint();
}
// Auto tune: one column of dots per tried value, its height the measured speed; the value under test breathes,
// the kept one turns green. TUNE* lines come from mgr/tune_live.go (tuneEmit).
const KNOB={sessions:['Sessions','parallel sessions to the exit server'],conns:['Connections','pooled connections per session']};
function tuneView(body){
  const w=el('div','jtune');const hd=el('div','tn-hd');const big=el('div','tn-big');const meta=el('div','tn-meta');hd.append(big,meta);
  const knobs=el('div','tn-knobs');const end=el('div','tn-end');w.append(hd,knobs,end);body.appendChild(w);
  const H=10;const cols={};
  return (lines,state)=>{
    let car='',plan=[],base=null,now=null,done=null;const cur={},rows={},keep={},kscore={};
    lines.forEach(l=>{let m=/^TUNEPLAN=([^|]*)\|(.*)$/.exec(l);if(m){car=m[1];plan=m[2].split(/\s+/).filter(Boolean).map(x=>{const [k,v]=x.split(':');return [k,(v||'').split(',')]})}
      m=/^TUNEBASE=([\d.]+)/.exec(l);if(m)base=+m[1];m=/^TUNENOW=([^|]*)\|?(.*)$/.exec(l);if(m)now=m[1]==='now'?['now','']:[m[1],m[2]];
      m=/^TUNECUR=([^|]*)\|(.*)$/.exec(l);if(m)cur[m[1]]=m[2];m=/^TUNEROW=([^|]*)\|([^|]*)\|(-?[\d.]+)/.exec(l);if(m){(rows[m[1]]=rows[m[1]]||{})[m[2]]=+m[3];if(now&&now[0]===m[1]&&now[1]===m[2])now=null}
      m=/^TUNEKEEP=([^|]*)\|([^|]*)\|([\d.]+)/.exec(l);if(m){keep[m[1]]=m[2];kscore[m[1]]=+m[3]}m=/^TUNEDONE=([\d.]+)\|(.*)$/.exec(l);if(m)done=[+m[1],m[2]]});
    if(!plan.length)return false;
    if(base!=null&&now&&now[0]==='now')now=null;
    const all=[base||0,...Object.values(rows).flatMap(r=>Object.values(r))].filter(x=>x>0),best=Math.max(0,...all),peak=Math.max(1,best),lo=all.length?Math.min(...all)*.6:0;
    const shown=done?done[0]:best,bk=shown>0?shown.toFixed(1):state;
    if(big.dataset.v!==bk){big.dataset.v=bk;big.textContent='';if(shown>0)big.append(roll(shown.toFixed(1),'MB/s'));else big.append(el('span','tn-wait',state==='running'?'measuring':'no link'))}
    meta.textContent='';meta.append(el('div','tn-car',car||'carrier'),el('div','cap',done?(done[1]?'down+up, after tuning':'down+up, already its fastest'):base!=null?'best so far, down+up · was '+base.toFixed(1):'measuring the current settings'));
    if(base!=null&&shown>base*1.01){const g=el('span','tn-gain n','+'+Math.round((shown/base-1)*100)+'%');meta.firstChild.appendChild(g)}
    plan.forEach(([k,vals],ki)=>{let c=cols[k];const nowScore=ki===0?base:kscore[plan[ki-1][0]]!=null?kscore[plan[ki-1][0]]:null;
      if(c&&c.sig!==cur[k]){c.box.remove();c=null}
      if(!c){const box=el('div','tn-k');const t=el('div','tn-kt');const nm=KNOB[k]||[k,''];t.append(el('b',null,nm[0]),el('span','cap',nm[1]));const g=el('div','tn-g');box.append(t,g);knobs.insertBefore(box,knobs.children[ki]||null);
        const curv=cur[k]||'';const all=[['now',curv]].concat(vals.filter(v=>v!==curv).map(v=>[v,v]));
        c=cols[k]={sig:cur[k],box,g,cells:all.map(([id,v])=>{const col=el('div','tn-c');const sc=el('span','tn-s n','');const mx=el('div','tn-mx');for(let i=0;i<H;i++)mx.appendChild(el('i'));
          const vl=el('span','tn-v n',id==='now'?(v||'default'):v);if(id==='now')vl.appendChild(el('small',null,'current'));col.append(sc,mx,vl);g.appendChild(col);return {id,v,col,sc,mx}})}}
      const r=rows[k]||{},kept=keep[k];
      c.cells.forEach(x=>{const score=x.id==='now'?nowScore:r[x.v];const testing=state==='running'&&(x.id==='now'?now&&now[0]==='now'||base==null&&!Object.keys(rows).length:now&&now[0]===k&&now[1]===x.v);
        const on=score>0?Math.max(1,Math.round(1+(score-lo)/Math.max(peak-lo,.01)*(H-1))):0;
        [...x.mx.children].forEach((d,i)=>{d.className=(H-1-i)<on?'on':''});
        x.sc.textContent=score>0?score.toFixed(1):score===-1?'n/a':score===0?'0':'';
        const win=kept!==undefined&&(kept?x.v===kept&&x.id!=='now':x.id==='now');
        x.col.className='tn-c'+(testing?' now':'')+(score!=null&&!testing?' got':'')+(win?' win':'')+(score===0||score===-1?' bad':'')});
      c.box.classList.toggle('done',kept!==undefined)});
    end.textContent='';
    if(state==='running')end.append(el('span','cap','Each try restarts the tunnel: open connections drop for a few seconds.'));
    else if(done)end.append(el('span','cap',done[1]?'Kept '+done[1]+'.':'Nothing changed: the settings it had were the fastest.'));
    return true;
  };
}
// any other job: its steps, the current one a dot-matrix. Rows are updated in place, so a poll only animates the
// line that is new (rebuilding them all replayed every entry animation and made the dialog stutter).
function stepView(body){
  const steps=el('div','jsteps jsv');body.appendChild(steps);
  const row=(k,text,old)=>{const s=old||el('div','jstep');if(s.dataset.k===k&&s.dataset.t===text)return s;s.className='jstep '+k;s.dataset.k=k;s.dataset.t=text;
    const m=el('i');if(k==='now')m.appendChild(P.dm('spiral',3,4));else m.appendChild(P.ico(k==='ok'?'check':'x'));s.replaceChildren(m,el('span',null,text));return s};
  return (lines,state)=>{let ls=lines.filter(l=>l.trim()).slice(-6);let ks;
    if(!ls.length){ls=[state==='running'?'Starting …':'It stopped before printing anything.'];ks=[state==='running'?'now':'bad']}
    else ks=ls.map((l,i)=>{const last=i===ls.length-1;return last&&state==='running'?'now':last&&state!=='done'?'bad':'ok'});
    const old=[...steps.children];
    // the window slides when a 7th line arrives: drop from the top, then match the rest by position
    while(old.length&&old.length>ls.length)old.shift().remove();
    if(old.length&&old[0].dataset.t!==ls[0]&&old.findIndex(o=>o.dataset.t===ls[0])>0){const k=old.findIndex(o=>o.dataset.t===ls[0]);old.splice(0,k).forEach(o=>o.remove())}
    ls.forEach((l,i)=>{const s=row(ks[i],l,old[i]);if(!old[i])steps.appendChild(s)})};
}
async function openJob(id){
  clearTimeout(jobT);
  const v=jobShell();let spd=null,car=null,steps=null,tn=null;let misses=0;
  const tick=async()=>{
    let r=null;try{r=await api('jobs/'+id,{auth:true})}catch(e){}
    if(!r||!r.ok){misses++;v.st.lastChild.textContent=misses>3?'waiting for the panel to come back':'running';jobT=setTimeout(tick,2000);return}
    misses=0;const j=r.j;$('#dlgT').textContent=j.title;
    const all=(j.log||[]).map(strip).filter(l=>j.kind!=='pair'||!/^TUNNEL=/.test(l)); /* a pairing link is hidden: no carrier switch on it */const shown=all.filter(l=>!/^[A-Z_]+=/.test(l));
    if(j.kind==='speedtest'){spd=spd||speedView(v.body);spd(all,j.state)}
    else if(j.kind==='tune'){tn=tn||tuneView(v.body);steps=steps||stepView(v.body);if(tn(all,j.state))v.body.classList.add('has-car');else steps(shown,j.state)}
    else{car=car||carrierView(v.body,id,j.kind==='pair'?(host,labels)=>{$('#dlg').close();newTunnel({via:host,use:labels})}:null);steps=steps||stepView(v.body);
      // the board takes over as soon as the manager reports carriers; until then the plain steps
      if(car(all,j.state))v.body.classList.add('has-car');else steps(shown,j.state)}
    const atEnd=v.pre.scrollTop+v.pre.clientHeight>=v.pre.scrollHeight-8;v.pre.textContent=shown.join('\n')||'…';if(atEnd)v.pre.scrollTop=v.pre.scrollHeight;
    const secs=Math.max(0,Math.round(Date.now()/1000-j.started));const dur=secs<60?secs+' s':Math.floor(secs/60)+' min '+(secs%60)+' s';if(j.state==='running')v.seen=1;v.sub.textContent=j.state==='running'?dur:v.seen?'took '+dur:'';
    v.bar.className='jbar '+({running:'run',done:'ok'}[j.state]||'bad');
    const cls={running:'p-slow',done:'p-up',failed:'p-down',lost:'p-down'}[j.state];v.st.className='pill '+cls;v.st.lastChild.textContent={running:'running',done:'done',failed:'failed (code '+j.rc+')',lost:'ended without a result'}[j.state];
    if(j.state==='running'){jobT=setTimeout(tick,1000);return}
    v.close.textContent='Close';v.res.textContent='';
    if(j.state!=='done'){const last=shown.filter(l=>l.trim()).slice(-2).join(' · ');
      v.res.appendChild(el('p','note bad',last||(j.rc===127?'The command could not start on this server (code 127: not found). Reinstall with the installer, then try again.':'It ended with code '+j.rc+' and printed nothing. The server journal has more: '+(S.cli||'wattun')+' logs.')))}
    if(j.result&&j.result.TOKEN)v.res.appendChild(tokenBox(j.result.TOKEN));
    if(j.kind==='pair'&&j.state==='done'&&j.result&&j.result.LINK){const nx=el('div','kh-next');
      nx.appendChild(el('p','note','Paired.'));
      nx.appendChild(btn('New tunnel','pri',()=>{$('#dlg').close();newTunnel({via:j.result.KHAREJ||''})}));v.res.appendChild(nx)}
    toast(j.title+(j.state==='done'?': done':': failed'),j.state!=='done');P.loadOverview();if(S.view==='system')loadSystem(true);loadSpeedCard();
  };
  tick();
}
P.openJob=openJob;P.toast=toast;
function tokenBox(tok,svg){const w=el('div','tokbox');if(svg){const q=el('div','qr');q.innerHTML=svg;w.appendChild(q)}
  const r=el('div','tokr');const t=el('code','tok',tok);t.hidden=true;const sh=btn('Show the token','sec',()=>{t.hidden=!t.hidden;sh.textContent=t.hidden?'Show the token':'Hide'});
  const cp=btn('Copy','sec',()=>{navigator.clipboard&&navigator.clipboard.writeText(tok).then(()=>toast('Copied'),()=>toast('The browser blocked the clipboard: select and copy it.',true))});
  r.append(sh,cp);w.append(r,t);return w}

// download: a POST (password + code, optional passphrase) that answers a file
async function download(path,body){
  let r;try{r=await fetch('api/'+path,{method:'POST',headers:{'X-Requested-With':'panel','Content-Type':'application/json'},credentials:'same-origin',body:JSON.stringify(body)})}catch(e){toast('No answer from the server.',true);return}
  if(!r.ok){let j={};try{j=await r.json()}catch(e){}toast(j.error||'Failed ('+r.status+')',true);return}
  const cd=r.headers.get('Content-Disposition')||'';const m=/filename="([^"]+)"/.exec(cd);const blob=await r.blob();
  const a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download=m?m[1]:'download';document.body.appendChild(a);a.click();setTimeout(()=>{URL.revokeObjectURL(a.href);a.remove()},1000);
}
function askDownload(title,path,what){
  ask(title,{text:what+' Add a passphrase to encrypt the file (10+ characters); without one it downloads as it is.',
    fields:[{k:'passphrase',label:'Passphrase (optional)',type:'password',hint:'Needed again to restore it. It is not stored anywhere.'}],ok:'Download'}).then(v=>{if(v)download(path,v)});
}

/* ---------- live series per tunnel (for the tiles) ---------- */
const SER={};
P.onLive=()=>{
  Object.entries(S.live).forEach(([n,l])=>{const a=SER[n]=SER[n]||[];a.push(l.metrics&&l.alive?l.down:0);if(a.length>90)a.shift()});
  if(S.view==='tunnels')liveTunnels();
  if(S.view==='kharej')liveKharej();
};
function sparkPath(vals,W,H){const n=vals.length;if(n<2)return '';const top=Math.max(...vals,1);let p='';vals.forEach((v,i)=>{p+=(i?'L':'M')+(i*W/(n-1)).toFixed(1)+' '+(H-2-(v/top)*(H-6)).toFixed(1)});return p}

/* ================= TUNNELS ================= */
const PORTS={};let portsAt=0;
async function loadPorts(){
  if(Date.now()-portsAt<15000||!S.ov)return;portsAt=Date.now();
  await Promise.all(S.ov.tunnels.filter(t=>t.active).map(async t=>{try{const r=await api('tunnels/'+enc(t.name)+'/ports');if(r.ok)PORTS[t.name]=r.j.ports}catch(e){}}));
  if(S.view==='tunnels')renderTunnels(true);
}
function quotaOf(n){return (PORTS[n]||[]).filter(p=>p.quota_limit>0)}
// a background refresh never rebuilds a view under the pointer: the card being clicked vanished mid-click
// (every ~6 s on Tunnels). It catches up when the pointer leaves.
function held(v,still,redo){if(!still||!v.matches(':hover'))return false;
  if(!v._pend){v._pend=true;v.addEventListener('mouseleave',()=>{v._pend=false;redo()},{once:true})}return true}
function renderTunnels(still){
  const v=$('#vTunnels');if(!S.ov)return;
  const sig=JSON.stringify([S.ov.tunnels.map(t=>[t.name,P.statusOf(t),P.blockedOf(t.name),t.carrier,t.reverse,t.peer,t.ports]),
    S.ov.tunnels.map(t=>quotaOf(t.name).map(q=>[q.port,Math.round(q.quota_used*100/q.quota_limit),q.exceeded])),(S.ov.watchdog||[]).map(w=>w.hours)]);
  if(still&&v.dataset.sig===sig)return; // nothing on the cards changed; the live numbers update in place
  if(held(v,still,()=>renderTunnels(true)))return;
  const ts=S.ov.tunnels;const st=ts.map(t=>P.statusOf(t)[0]);
  const up=st.filter(x=>x==='p-up'||x==='p-slow').length,down=st.filter(x=>x==='p-down').length,off=st.filter(x=>x==='p-off').length;
  const wd=$('#wdCard');v.dataset.sig=sig;v.classList.toggle('still',!!still);
  // In-place update when the set of tunnels is unchanged: keeps #wdCard, tiles and packet-dot animations untouched.
  const curTiles=still&&ts.length?[...v.querySelectorAll(':scope>.tgrid>.tile')]:[];
  if(still&&ts.length&&curTiles.length===ts.length&&curTiles.every((a,i)=>a.dataset.name===ts[i].name)){
    const seg=v.querySelector(':scope>.tstrip .segbar');
    if(seg&&seg.children.length===st.length)st.forEach((c,i)=>{seg.children[i].className=c;seg.children[i].title=ts[i].name});
    const leg=v.querySelector(':scope>.tstrip .ts-leg');
    if(leg){leg.textContent='';[[up,'up','p-up'],[down,'down','p-down'],[off,'stopped','p-off']].forEach(([n,w,c])=>{if(n||w==='up'){const x=el('span','tl');x.append(el('i',c),el('b',null,String(n)),' '+w);leg.appendChild(x)}})}
    ts.forEach((t,i)=>patchTile(curTiles[i],t));
    liveTunnels();loadPorts();return;
  }
  // Keep #wdCard attached in place when rebuilding Tunnels so it never flashes or replays its entrance animation.
  [...v.children].forEach(ch=>{if(ch!==wd)ch.remove()});
  // command strip
  const strip=el('section','card tstrip');
  const sum=el('div','ts-sum');
  const cnt=el('div','ts-cnt');cnt.append(el('span','ts-n',String(ts.length)),el('span','ts-w',ts.length===1?'tunnel':'tunnels'));
  const seg=el('div','segbar');st.forEach((c,i)=>{const s=el('i',c);s.title=ts[i].name;if(!still)s.style.animationDelay=(i*40)+'ms';seg.appendChild(s)});
  const leg=el('div','ts-leg');[[up,'up','p-up'],[down,'down','p-down'],[off,'stopped','p-off']].forEach(([n,w,c])=>{if(n||w==='up'){const x=el('span','tl');x.append(el('i',c),el('b',null,String(n)),' '+w);leg.appendChild(x)}});
  sum.append(cnt,seg,leg);
  const rate=el('div','ts-rate');rate.append(el('div','lab','all tunnels, now'));const rv=el('div','big2 n');rv.id='tsRate';rate.appendChild(rv);
  const tools=el('div','ts-tools');
  [['start','Start all'],['restart','Restart all'],['stop','Stop all']].forEach(([a,t])=>tools.appendChild(btn(t,'sec'+(a==='stop'?' danger':''),()=>bulk(a))));
  tools.appendChild(btn('New tunnel','pri',newTunnel));
  strip.append(sum,rate,tools);
  // tiles
  const g=el('div','tgrid');
  if(!ts.length){const e=el('section','card empty-hero');e.append(el('div','eh-t','No tunnels on this server yet.'),el('p','note','Paste a token from the exit server, or create the tunnel on the exit server and here in one go.'),btn('New tunnel','pri',newTunnel));g.appendChild(e)}
  ts.forEach((t,i)=>g.appendChild(tile(t,i,still)));
  if(ts.length){if(wd.parentNode===v){v.insertBefore(strip,wd);v.insertBefore(g,wd)}else{v.append(strip,g,wd)}}
  else{v.append(strip,g);$('#parked').appendChild(wd)}
  liveTunnels();loadPorts();
}
function chipTarget(p){let s=String(p).trim(),pr='';if(s.endsWith('/udp')){pr='/udp';s=s.slice(0,-4)}else if(s.endsWith('/tcp'))s=s.slice(0,-4);const m=s.split(/→|->|:/);return m[m.length-1].trim()+pr}
function tilePorts(pr,t){
  pr.textContent='';
  const blSet=new Set((P.blockedOf(t.name)||'').split(',').filter(Boolean));
  const ps=t.ports||[];const ord=blSet.size?[...ps.filter(p=>blSet.has(chipTarget(p))),...ps.filter(p=>!blSet.has(chipTarget(p)))]:ps;
  ord.slice(0,6).forEach(p=>{const bad=blSet.has(chipTarget(p));const c=el('span','pchip'+(bad?' bad':''),p);if(bad)c.title='Not allowed on the exit server';pr.appendChild(c)});
  if(ord.length>6)pr.appendChild(el('span','pchip','+'+(ord.length-6)));
}
function patchTile(a,t){
  const [cls,word]=P.statusOf(t);a.className='tile '+cls;a.setAttribute('aria-label',t.name+', '+word);
  const car=a.querySelector('.t-h .chip');if(car)car.textContent=(t.carrier||'–')+(t.reverse?' · reverse':'');
  const pl=a.querySelector('.t-h .pill');if(pl){pl.className='pill '+cls;pl.lastChild.textContent=word}
  const ln=a.querySelector('.t-route .t-line');if(ln)ln.classList.toggle('on',cls==='p-up'||cls==='p-slow');
  const far=a.querySelectorAll('.t-route .t-end')[1];if(far)far.textContent=t.peer||(t.role==='Kharej'?'Entry server clients':'–');
  const wd=a.querySelector('.t-wd');if(wd){const old=wd.querySelector('.spk');if(old)old.replaceWith(P.sparkCells(t.name))}
  const pr=a.querySelector('.t-ports');if(pr)tilePorts(pr,t);
  a.querySelectorAll(':scope>.qbar').forEach(q=>q.remove());
  quotaOf(t.name).slice(0,2).forEach(q=>a.appendChild(quotaBar(q)));
}
function tile(t,i,still){
  const [cls,word]=P.statusOf(t);const a=el('article','tile '+cls);a.dataset.name=t.name;a.tabIndex=0;if(!still)a.style.animationDelay=(0.05+i*0.05)+'s';
  a.setAttribute('aria-label',t.name+', '+word);
  const h=el('div','t-h');const nm=el('span','t-name',t.name);const car=el('span','chip',t.carrier||'–');if(t.reverse)car.textContent+=' · reverse';h.append(nm,car,pill(cls,word));a.appendChild(h);
  const r=el('div','t-route');const me=el('span','t-end',S.ov.host.name||'here');const ln=el('i','t-line'+(cls==='p-up'||cls==='p-slow'?' on':''));ln.appendChild(el('b'));const far=el('span','t-end',t.peer||(t.role==='Kharej'?'Entry server clients':'–'));r.append(me,ln,far);a.appendChild(r);
  const rt=el('div','t-rate');const big=el('span','big2 n');big.dataset.k='down';const sub=el('span','lab');sub.dataset.k='up';rt.append(big,sub);a.appendChild(rt);
  const sv=svgEl('svg',{class:'t-spark',viewBox:'0 0 300 54',preserveAspectRatio:'none','aria-hidden':'true'});
  const gid='tg'+i;const defs=svgEl('defs',{});const pat=svgEl('pattern',{id:gid,width:4,height:4,patternUnits:'userSpaceOnUse'});pat.appendChild(svgEl('circle',{cx:2,cy:2,r:.8,fill:colOf(t.name),opacity:.55}));defs.appendChild(pat);sv.appendChild(defs);
  sv.appendChild(svgEl('path',{'data-k':'area',fill:'url(#'+gid+')'}));sv.appendChild(svgEl('path',{'data-k':'line',fill:'none',stroke:colOf(t.name),'stroke-width':1.6,'vector-effect':'non-scaling-stroke'}));a.appendChild(sv);
  const m=el('div','t-meta');[['latency','rtt'],['loss','loss'],['users','conns']].forEach(([l,k])=>{const d=el('div');d.append(el('span','lab',l),el('span','n',''));d.lastChild.dataset.k=k;m.appendChild(d)});a.appendChild(m);
  const w=el('div','t-wd');w.append(el('span','lab','24 h'),P.sparkCells(t.name));a.appendChild(w);
  const pr=el('div','t-ports');tilePorts(pr,t);a.appendChild(pr);
  quotaOf(t.name).slice(0,2).forEach(q=>a.appendChild(quotaBar(q)));
  a.addEventListener('click',()=>P.openDrawer(t.name));a.addEventListener('keydown',e=>{if(e.key==='Enter')P.openDrawer(t.name)});
  return a;
}
function quotaBar(q){const pct=Math.min(100,q.quota_used*100/q.quota_limit);const w=el('div','qbar'+(q.exceeded?' over':pct>=90?' hi':''));
  const top=el('div','q-top');top.append(el('span','lab','port '+q.port+' quota'),el('span','n',P.fmtBytes(q.quota_used)+' / '+P.fmtBytes(q.quota_limit)));
  const tr=el('div','q-tr');const f=el('i');f.style.width=pct.toFixed(1)+'%';tr.appendChild(f);w.append(top,tr);
  if(q.resets_at)w.appendChild(el('div','lab q-r','resets '+when(q.resets_at)));return w}
function liveTunnels(){
  let tot=0;Object.values(S.live).forEach(l=>tot+=l.down||0);const r=$('#tsRate');if(r){r.textContent='';r.appendChild(split(P.fmtRate(tot),'MB/s'))}
  document.querySelectorAll('.tile').forEach(a=>{const n=a.dataset.name;const l=S.live[n]||{};const m=l.metrics&&l.alive;
    const b=a.querySelector('[data-k=down]');b.textContent='';b.appendChild(split(m?P.fmtRate(l.down):'–',m?'MB/s':''));
    a.querySelector('[data-k=up]').textContent=m?'↑ '+P.fmtRate(l.up)+' MB/s':(l.metrics?'no link to the exit server':'not running');
    a.querySelector('[data-k=rtt]').textContent=m&&l.rtt?l.rtt.toFixed(0)+' ms':'–';
    const lo=a.querySelector('[data-k=loss]');lo.textContent=m?l.loss.toFixed(1)+'%':'–';lo.classList.toggle('warnc',m&&l.loss>=5);
    a.querySelector('[data-k=conns]').textContent=m?String(l.conns||0):'–';
    const vals=(SER[n]||[]).slice(-60);const p=sparkPath(vals,300,54);a.querySelector('[data-k=line]').setAttribute('d',p);a.querySelector('[data-k=area]').setAttribute('d',p?p+'L300 54L0 54Z':'')});
}
async function bulk(a){
  const r=await act('bulk',{body:{action:a},title:a[0].toUpperCase()+a.slice(1)+' every tunnel',confirm:a==='stop'?'Every tunnel on this server stops; users lose their connections.':'Every tunnel on this server '+(a==='start'?'starts':'restarts')+'.',danger:a==='stop'});
  if(r){const bad=Object.entries(r.results).filter(([,v])=>v!=='ok');toast(bad.length?bad.map(([k,v])=>k+': '+v).join('; '):'Done',bad.length>0);P.loadOverview()}
}
P.newTunnel=v=>newTunnel(v);
// a wat1: token's fields (carrier|peer|key|path|sni|icmp-type|allowed-ports|reverse|auto-plan|pair): only what the
// dialog shows; the key never leaves this function
function decodeTok(t){t=(t||'').trim();if(!/^wat1:\S+$/.test(t))return null;
  try{const f=atob(t.slice(5).replace(/-/g,'+').replace(/_/g,'/')).split('|');if(f.length<6)return null;
    const plan=f[8]||'',d=(/(?:^|;)d=([^;]*)/.exec(plan)||[])[1]||'';
    return {carrier:f[0],peer:(f[1]||'').replace(/:\d+$/,''),ports:f[6]||'',reverse:f[7]==='1'||f[7]==='true',auto:f[0]==='auto'||!!plan,
      ext:d.split(',').some(e=>SHAPED.has(e.split(':')[0])),pairing:(f[6]||'')==='1'&&f.some(x=>/^pair=/.test(x))}}catch(e){return null}}
// test presets as cards: what each finds, how long it takes
const TESTS=[['normal','Normal','Direct, CDN and reverse carriers','1-3 min'],
  ['fast','Anti-censor','rst/synrst on tcp, tls, wss × 3 SNIs','1-3 min'],
  ['anti','Anti-censor full','All working desync modes + TLS frag & fingerprints','6-12 min'],
  ['reverse','Reverse only','The exit server dials here (incl. icmp & udp)','1-2 min'],
  ['extended','Extended','ptcp, spray and 13 shaped carriers','2-3 min']];
// carrier picker groups: [groupLabel, cols, [[id, label, badge?], ...]]
const CARS_DIR=[
  ['Core',4,[['tcp','tcp'],['tls','tls'],['udp','udp'],['udp-hop','udp hop','hop']]],
  ['HTTP',5,[['wss','wss','CDN'],['grpc','grpc','CDN'],['h2','h2'],['ws','ws'],['h2c','h2c']]],
  ['Raw',5,[['icmp','icmp'],['ptcp','ptcp'],['spray','spray'],['gre','gre'],['ipip','ipip']]]
];
const CARS_REV=[
  ['Core',3,[['reverse-tcp','tcp'],['reverse-tls','tls'],['reverse-udp','udp']]],
  ['HTTP',5,[['reverse-wss','wss','CDN'],['reverse-grpc','grpc','CDN'],['reverse-h2','h2'],['reverse-ws','ws'],['reverse-h2c','h2c']]]
];
const REV_OK=new Set(['tcp','tls','udp','wss','grpc','h2','ws','h2c']);
const CDN_DIR=new Set(['wss','grpc','ws']);
const carLabel=c=>c==='udp-hop'?'udp hop':c.startsWith('reverse-')?c.slice(8)+' · reverse':c;
async function newTunnel(pre){
  const ov=S.ov||{tunnels:[],kharej:[]},vias=(ov.kharej||[]).filter(k=>k.online),here=(ov.host&&ov.host.ip)||'this server';
  const st={where:vias.length?'both':'here',via:(pre&&pre.via)||(vias[0]&&vias[0].host)||'',token:'',tok:null,ports:[],how:pre&&pre.use&&pre.use.length?'use':'test',use:(pre&&pre.use)||[],test:'normal',bond:false,carrier:'tcp',domain:'',name:''};
  const used=new Set();(ov.tunnels||[]).forEach(t=>(t.ports||[]).forEach(p=>{const s=String(p).trim().toLowerCase(),u=s.endsWith('/udp'),lp=s.replace(/\/(udp|tcp)$/,'').split(/→|->|:/)[0].trim();if(lp)used.add(u?lp+'/udp':lp)}));
  const d=$('#dlg');d.classList.add('wide','nt');$('#dlgT').textContent='New tunnel';const B=$('#dlgB'),A=$('#dlgA'),E=$('#dlgE');
  const STEPS=['Where','Ports','Connection'];let at=0;
  const close=()=>{d.close()};d.onclose=()=>{d.classList.remove('wide','nt')};d.oncancel=null;$('#dlgF').onsubmit=e=>e.preventDefault();
  // the rail reads as the route: each stop shows what was chosen, the line to the next lights up once it is done
  const rail=el('div','nt-rail');const lines=[];const rs=STEPS.map((t,i)=>{if(i){const ln=el('i','t-line');ln.appendChild(el('b'));lines.push(ln);rail.appendChild(ln)}
    const b=el('button','nt-s');b.type='button';const tx=el('span','nt-st');tx.append(el('b',null,t),el('span'));b.append(el('i',null,String(i+1)),tx);b.onclick=()=>{if(i<at||ok(at)&&i===at+1)go(i)};rail.appendChild(b);return b});
  const pane=el('div','nt-pane');
  B.textContent='';B.append(rail,pane);
  const choice=(cls,on,title,desc,extra,fn,dis,icon)=>{const b=el('button','nt-c '+cls+(on?' on':'')+(dis?' dis':''));b.type='button';b.setAttribute('aria-pressed',on);
    if(icon){const ic=el('span','nt-ci');ic.appendChild(P.ico(icon));b.appendChild(ic)}
    const t=el('span','nt-ct');if(title)t.append(el('b',null,title));if(desc)t.append(el('span','cap',desc));b.appendChild(t);if(extra)b.append(extra);
    const r=el('span','nt-r');r.appendChild(P.ico('check'));b.appendChild(r);if(dis){b.disabled=true;b.title=dis}else b.onclick=fn;return b};
  const city=h=>{const q=(ov.geo||{})[h];return q&&q.city?q.city:''};
  // a step is done when the next can use it
  const ok=i=>i===0?(st.where==='both'?!!st.via:!!st.tok):i===1?st.ports.length>0:true;
  const why=i=>i===0?(st.where==='both'?'Pick an exit server.':!st.token?'Paste the token from the exit server.':'That is not a wat1: token.'):i===1?'Add at least one port.':'';
  const summary=()=>{const auto=st.where==='both'?st.how==='test':st.tok&&st.tok.auto;
    const vals=[st.where==='both'?(st.via?city(st.via)||st.via:''):st.tok?st.tok.peer:'',
      st.ports.map(p=>p.replace(':','→')).join(', '),
      at===2?(st.where==='both'&&st.how==='use'?'tested: '+st.use.join(' + '):auto?((TESTS.find(t=>t[0]===st.test)||[])[1]||'')+' test'+(st.bond?' + bond':''):st.where==='both'?carLabel(st.carrier):st.tok?st.tok.carrier:''):''];
    rs.forEach((b,i)=>{const sp=b.querySelector('.nt-st span');sp.textContent=vals[i]||'';sp.title=vals[i]||''});
    lines.forEach((ln,i)=>ln.classList.toggle('on',i<at||i===at&&ok(at)));if(ok(at))E.textContent=''}; // a fixed step drops its old error line
  let flushStep=null;
  const foot=()=>{A.textContent='';const back=el('button','btn sec',at?'Back':'Cancel');back.type='button';back.onclick=()=>at?go(at-1):close();
    const last=at===STEPS.length-1;const nx=el('button','btn pri',last?'Create':'Next');nx.type='button';
    nx.onclick=()=>{if(flushStep)flushStep();if(!ok(at)){E.textContent=why(at);return}E.textContent='';last?create(nx):go(at+1)};A.append(back,nx)};
  const go=i=>{at=i;flushStep=null;E.textContent='';rs.forEach((b,k)=>b.className='nt-s'+(k<i?' ok':k===i?' now':''));pane.textContent='';const v=el('div','nt-v');pane.appendChild(v);
    [whereStep,portStep,connStep][i](v);foot();summary()};
  function whereStep(v){
    const grid=el('div','nt-grid');v.appendChild(grid);
    const sub=el('div','nt-sub');
    const paint=()=>{grid.textContent='';
      grid.append(choice('big',st.where==='both','Exit server and here','The panel sets up both ends through the pairing. Nothing to copy.',null,()=>{st.where='both';paint();summary()},vias.length?'':'No exit server is reachable. Add one under Exit servers first.','route'),
        choice('big',st.where==='here','Here, from a token','Paste the token an exit server printed for this tunnel.',null,()=>{st.where='here';paint();summary()},'','key'));
      sub.textContent='';
      if(st.where==='both'){sub.appendChild(el('div','nt-lab','Exit server'));const ks=el('div','nt-ks');
        vias.forEach(k=>{const old=k.version&&newer('3.6.0',k.version);const c=city(k.host);const n=(k.via||[]).filter(x=>x!==k.link).length;
          const kn=el('span','nt-kn');kn.append(el('b',null,c||k.host));if(c)kn.append(el('span','n',k.host));
          const km=el('span','nt-km n',n+(n===1?' tunnel':' tunnels')+(k.version?' · v'+k.version:''));if(old)km.append(' · ',el('em',null,'old, some tests need 3.6.0'));
          ks.appendChild(choice('kh',st.via===k.host,'','',null,()=>{st.via=k.host;paint();summary()})).querySelector('.nt-ct').append(kn,km)});sub.appendChild(ks);
        if(!vias.length)sub.appendChild(btn('Add an exit server','sec',()=>{d.close();addKharej()}))}
      else{sub.appendChild(el('div','nt-lab','Token'));const ta=el('textarea','nt-tok');ta.rows=3;ta.spellcheck=false;ta.placeholder='wat1:…';ta.value=st.token;ta.setAttribute('aria-label','Token from the exit server');
        const info=el('div','nt-ti');const read=()=>{st.token=ta.value.trim();st.tok=decodeTok(st.token);info.textContent='';
          if(!st.token){summary();return}if(!st.tok){info.append(el('span','cap bad','Not a wat1: token. Copy the whole line the exit server printed.'));summary();return}
          if(st.tok.pairing){info.append(el('span','cap','Pairing token of the exit server: '+st.tok.peer+' is added first, then the tunnel is made on both servers.'));summary();return}
          [['Exit server',st.tok.peer],['Carrier',st.tok.auto?'tested here':st.tok.carrier],st.tok.reverse?['Direction','exit server dials here']:null,st.tok.ports?['Exit ports',st.tok.ports]:null].filter(Boolean).forEach(([a,b])=>{const r=el('span','nt-kv');r.append(el('span','cap',a),el('b',null,b));info.appendChild(r)});summary()};
        ta.oninput=read;sub.append(ta,info);read();setTimeout(()=>ta.focus(),60)}};
    v.append(sub);paint()}
  function portStep(v){
    // a token names the exit server's allowed ports: offer them as same-number mappings (preserving /udp and /both)
    if(!st.ports.length&&st.where==='here'&&st.tok&&/^\d+(?:\/(?:udp|tcp|both))?(?:,\d+(?:\/(?:udp|tcp|both))?)*$/i.test(st.tok.ports)&&st.tok.ports!=='1'){
      st.tok.ports.split(',').forEach(raw=>{const low=raw.trim().toLowerCase();
        const bm=/^(\d+)\/both$/.exec(low);const parts=bm?[bm[1],bm[1]+'/udp']:[low.replace(/\/tcp$/,'')];
        parts.forEach(p=>{if(!used.has(p)&&!st.ports.includes(p))st.ports.push(p)})});
    }
    v.appendChild(el('p','cap','Users connect to a port here; the tunnel hands them to a port on the exit server. Pick the default protocol below, or write /udp or /both on a port (e.g. 8443:443, 51820/udp, 9990/both).'));
    let proto='tcp';
    const prow=el('div','ochips');
    const paintProto=()=>{prow.textContent='';[['tcp','TCP'],['udp','UDP'],['both','TCP + UDP']].forEach(([k,lab])=>{
      const b=el('button','och'+(proto===k?' on':''),lab);b.type='button';b.setAttribute('aria-pressed',proto===k);
      b.onclick=()=>{proto=k;paintProto();inp.focus()};prow.appendChild(b)})};
    const box=el('div','nt-ports');const inp=el('input');inp.placeholder=st.ports.length?'another port':'443, 8443:443, 51820/udp, 9990/both';inp.inputMode='text';inp.spellcheck=false;inp.autocomplete='off';inp.setAttribute('aria-label','Ports');
    const msg=el('div','cap nt-pm');const prev=el('div','nt-prev');
    const chip=p=>{const m=/^(\d+)(?::(\d+))?(\/udp)?$/.exec(p);const c=el('span','nt-pc');const a=m[1],b=m[2]||m[1];
      c.append(el('b','n',a),el('span','nt-ar','→'),el('span','n',b));if(m[3])c.append(el('span','jc-kind','udp'));const x=el('button','nt-x');x.appendChild(P.ico('x'));x.type='button';x.setAttribute('aria-label','remove '+p);x.onclick=()=>{st.ports=st.ports.filter(q=>q!==p);draw()};c.appendChild(x);return c};
    const draw=()=>{box.querySelectorAll('.nt-pc').forEach(c=>c.remove());if(inp.parentNode!==box)box.appendChild(inp);st.ports.forEach(p=>box.insertBefore(chip(p),inp));inp.placeholder=st.ports.length?'another port':'443, 8443:443, 51820/udp, 9990/both';
      const ex=st.where==='both'?city(st.via)||st.via:st.tok?st.tok.peer:'exit server';
      const ep=(a,b,r)=>{const e=el('span','nt-ep'+(r?' r':''));e.append(el('b','n',a),el('span',null,b));return e};const ln=()=>{const l=el('i','t-line on');l.appendChild(el('b'));return l};
      prev.textContent='';st.ports.slice(0,3).forEach(p=>{const m=/^(\d+)(?::(\d+))?(\/udp)?$/.exec(p);const r=el('div','nt-route');
        r.append(ep(here+':'+m[1]+(m[3]?' udp':''),'users connect here'),ln(),ep(ex,'exit server'),ln(),ep('127.0.0.1:'+(m[2]||m[1]),'its service',true));prev.appendChild(r)});
      if(st.ports.length>3)prev.appendChild(el('span','cap','and '+(st.ports.length-3)+' more'));summary()};
    const add=raw=>{const bads=[];
      const norm=String(raw).replace(/\s*(?:\u2192|->)\s*/g,':').replace(/(\d)\s+(tcp|udp|both|tcp\+udp|udp\+tcp|tcpudp|udptcp)(?=[\s,]|$)/gi,'$1/$2');
      norm.split(/[\s,]+/).filter(Boolean).forEach(tok=>{let low=tok.toLowerCase();
        if(!low.includes('/')&&proto!=='tcp')low+='/'+proto;
        const bm=/^(.+)\/(both|tcp\+udp|udp\+tcp|tcpudp|udptcp)$/.exec(low);
        const parts=bm?[bm[1],bm[1]+'/udp']:[low.replace(/\/tcp$/,'')];
        parts.forEach(x=>{const m=/^(\d+)(?::(\d+))?(\/udp)?$/.exec(x);
          if(!m||+m[1]<1||+m[1]>65535||m[2]&&(+m[2]<1||+m[2]>65535)){bads.push(tok+' is not a port (1-65535, or here:exit)');return}
          const uk=m[3]?m[1]+'/udp':m[1];
          if(st.ports.some(p=>p.split(':')[0].replace('/udp','')===m[1]&&/\/udp$/.test(p)===!!m[3])){bads.push(uk+' is already in the list');return}
          if(used.has(uk)){bads.push(uk+' is already used by another tunnel here');return}
          st.ports.push(m[1]+(m[2]&&m[2]!==m[1]?':'+m[2]:'')+(m[3]||''))})});msg.textContent=bads.join(' · ');msg.classList.toggle('bad',bads.length>0);draw()};
    const commit=()=>{if(inp.value.trim()){add(inp.value);inp.value=''}};
    flushStep=commit;
    inp.onkeydown=e=>{if(e.key==='Enter'||e.key===','||e.key===' '){e.preventDefault();if(inp.value.trim()){commit()}else if(e.key==='Enter'&&st.ports.length){E.textContent='';go(2)}}
      if(e.key==='Backspace'&&!inp.value&&st.ports.length){st.ports.pop();draw()}};
    inp.oninput=()=>{const m=/^(.*)[\s,]+([^\s,]*)$/.exec(inp.value);if(m){if(m[1].trim())add(m[1]);inp.value=m[2]}}; // mobile keyboards send no key events
    inp.onblur=commit;inp.onpaste=e=>{e.preventDefault();add((e.clipboardData||window.clipboardData).getData('text'))};
    box.onclick=e=>{if(e.target===box)inp.focus()};
    paintProto();v.append(prow,box,msg,prev);draw();setTimeout(()=>inp.focus(),60)}
  function connStep(v){
    const auto=st.where==='both'||st.tok&&st.tok.auto;
    if(st.where==='both'){const sg=el('div','nt-seg');sg.setAttribute('role','tablist');v.appendChild(sg);const body=el('div','nt-sub');v.appendChild(body);
      const tabs=(st.use.length?[['use','Use the tested ones']]:[]).concat([['test','Test and keep the fastest'],['pick','Choose a carrier']]);
      const paint=()=>{sg.textContent='';tabs.forEach(([k,t])=>{const b=el('button',st.how===k?'on':'',t);b.type='button';b.setAttribute('role','tab');b.setAttribute('aria-selected',st.how===k);b.onclick=()=>{st.how=k;paint();summary()};sg.appendChild(b)});
        body.textContent='';st.how==='use'?usedRows(body):st.how==='test'?tests(body):cars(body)};paint()}
    else if(auto)tests(v);
    else{const r=el('div','nt-fixed');r.append(el('span','cap','Carrier from the token'),el('b',null,st.tok.carrier+(st.tok.reverse?' (the exit server dials here)':'')));v.appendChild(r)}
    const nm=el('div','nt-name');const ni=el('input');ni.placeholder='automatic';ni.value=st.name;ni.spellcheck=false;ni.autocomplete='off';ni.id='ntName';ni.oninput=()=>{st.name=ni.value.trim()};const nl=el('label','nt-lab','Name (optional)');nl.htmlFor='ntName';nm.append(nl,ni);v.appendChild(nm)}
  function tests(v){const k=st.where==='both'?vias.find(x=>x.host===st.via):null;
    const extOK=st.where==='both'?!(k&&k.version&&newer('3.6.0',k.version)):!!(st.tok&&(st.tok.ext||st.tok.pairing));
    const grid=el('div','nt-tests');v.appendChild(grid);
    const paint=()=>{grid.textContent='';TESTS.forEach(([id,t,dsc,tm])=>{if(id==='extended'&&!extOK||id==='reverse'&&st.where==='here'&&st.tok&&st.tok.pairing)return; // a new exit server needs a direct carrier first
      grid.appendChild(choice('tst',st.test===id,t,dsc,el('span','nt-tm n',tm),()=>{st.test=id;paint();summary()}))})};paint();
    if(!extOK&&st.where==='both')v.appendChild(el('span','cap','Extended needs the exit server on 3.6.0 or newer.'));
    const bw=el('div','orow inl nt-bond'),sw=el('button','tgl'+(st.bond?' on':''));sw.type='button';sw.setAttribute('role','switch');sw.setAttribute('aria-checked',st.bond);sw.setAttribute('aria-label','Bond the best ones');sw.appendChild(el('i'));
    const bt=el('div','or-l');bt.append(el('div','or-n','Bond the best ones'),el('div','lab','Join the fastest carriers into one tunnel: more speed, and it keeps going when one is blocked.'));
    sw.onclick=()=>{st.bond=!st.bond;sw.classList.toggle('on',st.bond);sw.setAttribute('aria-checked',st.bond);summary()};bw.append(bt,sw);v.appendChild(bw);
    if(st.where==='both'){const dm=el('details','nt-dom');dm.open=!!st.domain;dm.appendChild(el('summary',null,'Cloudflare domain (optional)'));const di=el('input');di.placeholder='cdn.example.com';di.value=st.domain;di.spellcheck=false;di.setAttribute('aria-label','Cloudflare domain');di.oninput=()=>{st.domain=di.value.trim()};
      dm.append(di,el('div','cap mt4','Proxied to the exit server (orange cloud, SSL Full). The test then also tries wss and grpc through it.'));v.appendChild(dm)}}
  // the rows the exit server's pairing test measured: the tunnel is made on them without testing again (4.5.1)
  function usedRows(v){const w=el('div','nt-fixed');w.append(el('span','cap',st.use.length>1?'Bond of the tested carriers':'The tested carrier'),el('b',null,st.use.join(' + ')));v.appendChild(w);
    v.appendChild(el('div','cap mt4','Measured when this exit server was added, so no new test runs.'+(st.use.some(l=>/ reverse$/.test(l))&&st.use.some(l=>!/ reverse$/.test(l))?' The reverse ones join as legs the exit server dials in on.':'')))}
  function cars(v){
    let rev=st.carrier.startsWith('reverse-');
    const dir=el('div','nt-seg nt-dir');dir.setAttribute('role','tablist');
    const wrap=el('div','nt-cwrap');
    v.append(dir,wrap);
    const flip=r=>{if(rev===r)return;rev=r;const base=st.carrier.replace(/^reverse-/,'');
      st.carrier=rev?(REV_OK.has(base)?'reverse-'+base:'reverse-tcp'):(REV_OK.has(base)?base:'tcp');paint();summary()};
    const paint=()=>{
      dir.textContent='';
      [['Direct',false],['Reverse',true]].forEach(([t,r])=>{const b=el('button',rev===r?'on':'',t);b.type='button';b.setAttribute('role','tab');b.setAttribute('aria-selected',rev===r);b.onclick=()=>flip(r);dir.appendChild(b)});
      wrap.textContent='';
      (rev?CARS_REV:CARS_DIR).forEach(([g,cols,list])=>{
        const cg=el('div','nt-cg');cg.appendChild(el('div','nt-lab',g));
        const row=el('div','nt-cars c'+cols);
        list.forEach(([c,lab,tag])=>{
          const on=st.carrier===c;
          const b=el('button','nt-car'+(on?' on':''));b.type='button';b.setAttribute('aria-pressed',on);
          b.appendChild(el('b',null,lab));
          if(tag)b.appendChild(el('span','nt-tag',tag));
          const ck=el('span','nt-ck');ck.appendChild(P.ico('check'));b.appendChild(ck);
          b.onclick=()=>{st.carrier=c;paint();summary()};
          row.appendChild(b);
        });
        cg.appendChild(row);wrap.appendChild(cg);
      });
      if(!rev&&CDN_DIR.has(st.carrier)){const dm=el('details','nt-dom');dm.open=!!st.domain;dm.appendChild(el('summary',null,'Cloudflare domain (optional)'));
        const di=el('input');di.placeholder='cdn.example.com';di.value=st.domain;di.spellcheck=false;di.setAttribute('aria-label','Cloudflare domain');di.oninput=()=>{st.domain=di.value.trim()};
        const modeNote=st.carrier==='ws'?'orange cloud, HTTP / Flexible':'orange cloud, SSL Full';
        dm.append(di,el('div','cap mt4','Proxied to the exit server ('+modeNote+'). The exit server opens a Cloudflare port and the entry server dials through Cloudflare instead of the raw IP.'));wrap.appendChild(dm)}
    };
    paint();
  }
  async function create(b){const used=st.where==='both'&&st.how==='use';const auto=st.where==='both'?st.how==='test'||used:st.tok&&st.tok.auto;
    const wantDom=st.where==='both'&&!used&&(auto||CDN_DIR.has(st.carrier));
    if(st.name&&!/^[A-Za-z0-9_-]{1,32}$/.test(st.name)){E.textContent='Name: letters, digits, - and _, up to 32.';return}
    if(wantDom&&st.domain&&!/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(st.domain)){E.textContent='Cloudflare domain: a name like cdn.example.com.';return}
    const body={where:st.where,token:st.where==='here'?st.token:'',via:st.where==='both'?st.via:'',map:st.ports.join(','),carrier:st.where==='both'?(auto?'auto':st.carrier):'',
      test:auto&&!used?st.test:'',pick:auto&&!used&&st.bond?'bond':'',use:used?st.use:[],name:st.name,domain:wantDom?st.domain:''};
    b.disabled=true;const r=await api('new',{method:'POST',body}).catch(()=>null);b.disabled=false;
    if(!r){E.textContent='No answer from the server.';return}if(!r.ok){E.textContent=r.j.error||'Failed ('+r.status+').';return}
    d.classList.remove('nt');if(r.j.job)openJob(r.j.job)}
  if(!d.open)d.showModal();go(0);
}

/* ---------- drawer: ports and actions ---------- */
/* tunnel boot: while a start or restart comes up, the drawer shows its stages on a dot matrix that fills stage by
   stage, a live rate trace, and the time; it folds away once traffic can flow, or turns red with the reason */
function boot(name,t,verb){
  $('#drawer .boot')&&$('#drawer .boot').remove();
  const W=26,H=6,b=el('div','boot');const mx=el('div','bt-mx');const dots=[];
  for(let y=0;y<H;y++)for(let x=0;x<W;x++){const i=el('i');i.style.setProperty('--x',x);i.style.setProperty('--y',y);i.style.setProperty('--r',((x*7+y*13)%10)/10);mx.appendChild(i);dots.push(i)}
  const st=el('div','bt-st');const stages=[verb==='restart'?'Restart sent':'Start sent','Unit running',t.role==='Iran'?'Session with exit server':'Entry server connected','Ready for traffic'];
  const rows=stages.map(x=>{const r=el('div','bt-r');r.append(el('i'),el('span',null,x));st.appendChild(r);return r});
  const NS='http://www.w3.org/2000/svg',g=document.createElementNS(NS,'svg');g.setAttribute('viewBox','0 0 260 40');g.setAttribute('preserveAspectRatio','none');g.setAttribute('class','bt-g');g.setAttribute('aria-hidden','true');
  const pl=document.createElementNS(NS,'polyline');g.appendChild(pl);
  const head=el('div','bt-h');const tt=el('span',null,(verb==='restart'?'Restarting ':'Starting ')+name);const tm=el('span','lab n','0.0 s');head.append(tt,tm);
  b.append(head,mx,st,g);$('#dRoute').after(b);
  // only state read after the start/restart answered counts: before that the overview and live feed still describe the old process
  const t0=performance.now();let stage=0,ok=null,since3=0,iv,fresh=false,seen=0,lastT=null,at=0;const pts=[];
  const set=k=>{if(k<=stage||performance.now()-at<450)return;stage=k;at=performance.now();rows.forEach((r,i)=>r.className='bt-r'+(i<k?' ok':i===k?' now':''));
    const fill=Math.round(k/4*W);dots.forEach((d,i)=>d.classList.toggle('on',i%W<fill))};
  set(0);rows[0].className='bt-r now';
  const end=(good,msg)=>{clearInterval(iv);b.classList.add(good?'done':'fail');tm.textContent=((performance.now()-t0)/1000).toFixed(1)+' s';
    if(good){at=0;set(4);tt.textContent=name+' is up';setTimeout(()=>{b.classList.add('fold');setTimeout(()=>b.remove(),600)},2200)}
    else{tt.textContent=msg;rows.forEach((r,i)=>{if(i===stage)r.className='bt-r bad'})}};
  iv=setInterval(()=>{const sec=(performance.now()-t0)/1000;tm.textContent=sec.toFixed(1)+' s';
    if(!b.isConnected){clearInterval(iv);return}
    const tv=(S.ov.tunnels||[]).find(x=>x.name===name)||{},l=S.live[name]||{},lt=(S.series[S.series.length-1]||{}).t;
    if(ok&&lt!==lastT){lastT=lt;seen++}
    if(ok)set(1);if(fresh&&tv.active)set(2);if(stage>=2&&seen>=2&&l.alive)set(3);
    if(stage===3){since3=since3||sec;if(l.down>0||l.conns>0||sec-since3>2.5)end(true)}
    pts.push(l.down||0);if(pts.length>80)pts.shift();const mxv=Math.max(.01,...pts);pl.setAttribute('points',pts.map((v,i)=>(i/Math.max(1,pts.length-1)*260).toFixed(1)+','+(38-v/mxv*34).toFixed(1)).join(' '));
    if(ok&&sec%1<.26)P.loadOverview().then(()=>{fresh=true});
    if(sec>40)end(false,name+' did not come up: the journal below says why')},250);
  return r=>{if(!r){end(false,'The '+verb+' was refused');return}ok=true;lastT=(S.series[S.series.length-1]||{}).t}}
P.onDrawer=async(name,t)=>{
  const a=$('#dActs');a.textContent='';
  const route=$('#dRoute');route.textContent='';const ln=el('i','t-line'+(t.active?' on':''));ln.appendChild(el('b'));route.append(el('span','t-end',S.ov.host.name||'here'),ln,el('span','t-end',t.peer||'–'));
  // a quick bar for the everyday four, then one-column rows like Settings: icon, name, what it does
  const quick=el('div','ochips qbar');a.appendChild(quick);
  const qb=(label,fn,cls)=>{const b=el('button','och'+(cls?' '+cls:''),label);b.type='button';b.onclick=e=>P.busy(b,fn(e));quick.appendChild(b)};
  const grp=(title,items,fold)=>{items=items.filter(Boolean);if(!items.length)return;const g=el(fold?'details':'div','ogrp'+(fold?' ofold':''));g.appendChild(el(fold?'summary':'div','og-t',title));items.forEach(x=>g.appendChild(x));a.appendChild(g)};
  const row=(label,desc,fn,cls)=>{const b=el('button','btn arow'+(cls?' '+cls:''));b.type='button';b.append(el('span','ar-n',label),el('span','ar-d',desc),el('i','ar-c'));b.onclick=e=>P.busy(b,fn(e));return b};
  const u=act2=>()=>{const b=act2!=='stop'?boot(name,t,act2):null;
    return act('tunnels/'+enc(name)+'/'+act2,act2==='stop'?{confirm:'Stop '+name+'? Its users lose the connection.',title:'Stop '+name,danger:true}:{}).then(r=>{if(b)b(r);if(r){if(!b)toast(name+': '+act2+' done');P.loadOverview()}})};
  if(t.active){qb('Restart',u('restart'));qb('Stop',u('stop'),'bad')}else qb('Start',u('start'));
  if(t.role==='Iran')qb('Speed test',()=>act('tunnels/'+enc(name)+'/speedtest',{title:'Speed test of '+name,fields:[{k:'mb',label:'Megabytes each way',value:'10',mode:'numeric'}],ok:'Run'}));
  qb('Diagnose',()=>act('tunnels/'+enc(name)+'/diagnose'));
  const cdnc=/^(ws|wss|h2|h2c|grpc)$/.test(t.carrier||''),pool=/^(tcp|tls|ws|wss|h2|h2c|grpc)(\+(tcp|tls|ws|wss|h2|h2c|grpc))*$/.test(t.carrier||'');
  const tool=(op,label,desc,confirm)=>row(label,desc,()=>act('tunnels/'+enc(name)+'/tool',{body:{op},title:label,confirm,ok:'Start'}));
  const ir=t.role==='Iran';
  const au=ir&&t.auto;
  // three everyday groups; the rarely used tools fold into More (owner: the drawer was too busy, 4.0.12)
  grp('Carrier',[ir&&row('Auto tune','Keep '+(t.carrier||'this carrier')+', find its fastest settings',()=>act('tunnels/'+enc(name)+'/tune',{title:'Auto tune '+name,confirm:'Measures '+(t.carrier||'this carrier')+' again with each sessions and connections setting and keeps the fastest. No other carrier is tested. The tunnel restarts once per try, so open connections drop for a few seconds each time.',ok:'Start'})),
    au&&row('Change carrier','Pick from the last test, or test again',()=>changeCarrier(name,t)),
    ir&&!au&&row('Test carriers','The exit server opens every carrier for a test; the best replaces '+(t.carrier||'this one'),()=>retest(name)),
    ir&&!t.reverse&&t.paired&&!solo(t.carrier||'')&&row('Add a reverse leg','The exit server also dials in here, so the tunnel keeps going when one direction is blocked',()=>addRevLeg(name,t))]);
  if(/\+/.test(t.carrier||''))bondBlock(a,name);
  const bl=P.blockedOf(name);
  grp('Ports',[bl&&row('Allow on exit server','Exit server blocks '+bl+' · allow with no restart',()=>act('tunnels/'+enc(name)+'/allow-ports').then(r=>{if(r){toast(r.note||'Allowed on exit server');P.loadOverview()}}),'bad'),
    row('Ports','Public ports here and their targets on the exit server',()=>editPorts(name,t)),
    ir&&row('Move ports','Hand ports over to another entry tunnel',()=>movePorts(name,t))]);
  grp('Tunnel',[row('Rename','Give it another name on this server',()=>act('tunnels/'+enc(name)+'/rename',{title:'Rename '+name,fields:[{k:'name',label:'New name',value:name}],confirm:'The tunnel restarts under the new name; open connections drop for a few seconds. Its exit side keeps its own name.',ok:'Rename'}).then(r=>{if(r)P.closeDrawer()})),
    row('Show token','The token exit server made for this tunnel',()=>showToken(name)),
    row('Delete','Stop it and remove its config, key and token',()=>deleteTunnel(name,t),'bad')]);
  grp('More',[ir&&!t.reverse&&pool&&tool('acmatrix','Find best anti-censorship','Try every fake-SNI, desync and ECH mix','Tests every fake-SNI, desync mode and ECH combination on this route and applies the fastest. Takes a few minutes; the tunnel restarts once at the end.'),
    ir&&!t.reverse&&cdnc&&tool('cdntune','Tune Cloudflare path','Find the fastest edges for this domain','Finds the Cloudflare edges that serve this tunnel\'s domain, with ECH and TLS settings, and applies the best. Needs a domain on the tunnel.'),
    ir&&/\+/.test(t.carrier||'')&&tool('bondretest','Re-test bond legs','Try every leg again and add back what works','Tests every leg again plus the ones that failed before, and adds one that works again.'),
    row('Limit a port','Speed cap or monthly quota for one port',()=>limitPort(name)),
    tool('resettraffic','Reset traffic','Zero the lifetime counters','Zeroes the lifetime traffic counters of this tunnel. It restarts.'),
    t.paired&&row('Forget pairing','Manage the exit server from its own console instead',()=>act('tunnels/'+enc(name)+'/pair-forget',{danger:true,title:'Forget the pairing of '+name,confirm:'Turns off the management channel of '+name+' (pairing: false) and restarts it. The tunnel keeps working; the exit server is then managed from its own console until you pair again.'}).then(r=>{if(r){toast('Pairing forgotten');P.loadOverview()}}))],true);
  renderDrawerPorts(name,[]);settingsBlock(name,t);
  const r=await api('tunnels/'+enc(name)+'/ports').catch(()=>null);
  if(S.drawer===name&&r&&r.ok){PORTS[name]=r.j.ports;renderDrawerPorts(name,r.j.ports)}
};
// Bonding: the mode as four cards with a small picture of how traffic spreads, then every leg live from /stats.
// balanced splits by capacity (share %); active-backup and adaptive ride one leg (active / standby); replicate sends
// datagrams on every leg. Mute takes a leg out without a restart.
const BOND_MODES=[['balanced','Balanced','spreads traffic by each leg\'s capacity','fast: every leg carries'],
  ['adaptive','Adaptive','rides the best leg, moves only when another stays better','calm: low latency, no flapping'],
  ['active-backup','Backup','one leg, the next only when it fails','simple: the first leg first'],
  ['replicate','Replicate','every datagram on every leg','for games and calls: costs bandwidth']];
function bondPic(m){const g=el('span','bpic');[0,1,2].forEach(i=>{const r=el('span','bp-l');for(let j=0;j<5;j++){const d=el('i');
    const on=m==='balanced'?j<(i===0?5:i===1?3:2):m==='replicate'?true:i===0;if(on)d.className=m==='adaptive'&&i===0?'on g':'on';r.appendChild(d)}g.appendChild(r)});return g}
async function bondBlock(a,name){
  const g=el('div','agrp bondg');const hd=el('div','bd-hd');hd.append(el('div','og-t','Bonding'),el('span','lab bd-sum n',''));g.appendChild(hd);a.appendChild(g);
  const seg=el('div','bmodes');seg.setAttribute('role','radiogroup');seg.setAttribute('aria-label','Bond mode');const desc=el('div','bm-d');const share=el('div','bshare');const legs=el('div','legs');const foot=el('div','bd-foot');g.append(seg,desc,share,legs,foot);
  const r=await api('tunnels/'+enc(name)+'/paths').catch(()=>null);if(!r||!r.ok||S.drawer!==name)return;
  const mode=r.j.mode||'balanced';
  BOND_MODES.forEach(([m,l,h,why])=>{
    const b=el('button','bmode'+(mode===m?' on':''),l);b.type='button';b.setAttribute('role','radio');b.setAttribute('aria-checked',mode===m);b.title=h+' ('+why+')';
    if(mode===m){const tx=el('div','cap');tx.append(el('span','fg',l+': '),h+'. '+why[0].toUpperCase()+why.slice(1)+'.');desc.append(bondPic(m),tx)}
    else b.onclick=()=>act('tunnels/'+enc(name)+'/bond-mode',{body:{mode:m},title:'Bond mode: '+l,confirm:l+' '+h+' ('+why+'). '+name+' restarts with it; open connections drop for a few seconds.',ok:'Switch to '+l}).then(x=>{if(x)setTimeout(()=>P.openDrawer(name),4000)});
    seg.appendChild(b)});
  const ps=r.j.paths||[];
  if(!ps.length){share.remove();legs.appendChild(el('div','empty','No live leg data: the tunnel is stopped.'));return}
  const one=mode==='adaptive'||mode==='active-backup';const up=ps.filter(p=>p.alive&&!p.muted).length;
  hd.lastChild.textContent=up+' of '+ps.length+' legs up';
  // one colour per leg, the same in the bar and on its row (the row is the legend)
  const col=i=>COLS[i%COLS.length];
  const carry=ps.map((p,i)=>({p,i,w:p.alive&&!p.muted?(mode==='replicate'?1:+(p.share||0)):0})).filter(x=>x.w>0);
  if(one||!carry.length)share.remove();else carry.forEach((x,k)=>{const s=el('i');s.style.setProperty('--c',col(x.i));s.style.setProperty('--w',x.w);s.style.animationDelay=(k*.08)+'s';s.title=x.p.name+(mode==='replicate'?': a copy of every datagram':': '+x.p.share+' %');share.appendChild(s)});
  ps.forEach((p,i)=>{const sh=+(p.share||0);const active=one&&p.alive&&!p.muted&&sh>0;
    const row=el('div','leg'+(p.muted?' muted':p.alive?'':' down'));
    const nm=el('span','leg-n');const c=el('i','leg-c');if(p.alive&&!p.muted&&!one)c.style.setProperty('--c',col(i));else if(active)c.style.setProperty('--c','var(--green)');nm.append(c,document.createTextNode(p.name));
    const st=el('span','leg-s');
    if(p.muted)st.textContent='muted';
    else if(!p.alive){st.textContent='down';st.classList.add('bad')}
    else if(one){st.textContent=active?'carrying traffic':'standby';st.classList.toggle('on',active)}
    else if(mode==='replicate')st.textContent='copy of all';
    else st.append(el('b','n',sh+' %'),' of traffic');
    const nums=el('span','leg-q n',p.alive&&!p.muted?[p.rtt?p.rtt+' ms':'',p.loss&&+p.loss>0?p.loss+' % loss':''].filter(Boolean).join(' · '):'');
    const mb=el('button','lnk',p.muted?'Unmute':'Mute');mb.type='button';mb.title=p.muted?'Let '+p.name+' carry traffic again':'Take '+p.name+' out of the bond, without a restart';
    mb.onclick=()=>{mb.disabled=true;act('tunnels/'+enc(name)+'/mute',{body:{path:p.name,mute:!p.muted}}).then(x=>{mb.disabled=false;if(x){toast(p.name+(p.muted?' carries traffic again':' muted'));setTimeout(()=>P.openDrawer(name),2500)}})};
    row.append(nm,st,nums,mb);
    if(/-rev$/.test(p.name)&&ps.length>1){const rb=el('button','lnk','Remove');rb.type='button';rb.title='Take the reverse leg '+p.name+' out on both servers';
      rb.onclick=()=>act('tunnels/'+enc(name)+'/tool',{body:{op:'delrev',carrier:p.name},title:'Remove '+p.name+' from '+name,confirm:'Removes the reverse leg on both servers. Both restart; open connections drop for a few seconds.',ok:'Remove'});row.appendChild(rb)}
    legs.appendChild(row)});
  foot.append(el('span','cap',up<ps.length?'A leg that comes back joins again by itself.':mode==='adaptive'?'Switches after a leg is 20 % better for 5 min; change it under Bonding below.':'Every leg carries traffic; one that drops is skipped at once.'),
    btn('Test the legs again','sec sm',()=>act('tunnels/'+enc(name)+'/tool',{body:{op:'bondretest'},title:'Re-test the legs of '+name,confirm:'Tests every leg again plus the ones that failed before, and adds back one that works.',ok:'Start'})));
}
// A reverse leg (engine 4.1.2 -rev): both servers change through the pairing, and both go back when the leg is
// not up within a minute. The legs already there keep the tunnel running meanwhile.
const REV_LEGS=[['tls','tls','TLS, the usual choice'],['tcp','tcp','plain TCP, fastest'],['wss','wss','WebSocket over TLS'],['ws','ws','WebSocket'],
  ['h2','h2','HTTP/2 over TLS'],['h2c','h2c','HTTP/2 without TLS'],['grpc','grpc','gRPC']];
function addRevLeg(name,t){
  const have=(t.carrier||'').split('+');
  act('tunnels/'+enc(name)+'/tool',{title:'Add a reverse leg to '+name,fields:[{k:'carrier',label:'Carrier of the new leg',cards:REV_LEGS.filter(c=>!have.includes(c[0]+'-rev'))}],
    body:{op:'addrev'},confirm:'This server listens on a random free port and the exit server dials it. The tunnel restarts here and on the exit server; open connections drop for a few seconds.',ok:'Add the leg'});
}
// Change carrier: the tunnel's last carrier test with the same picker, plus Test again (re-test merged in, 4.0.12)
const retest=name=>act('tunnels/'+enc(name)+'/retest',{confirm:'Tests every carrier again. The tunnel restarts if it switches; pick bond to join the best ones.',title:'Test the carriers of '+name,fields:[{k:'test',label:'Which test',cards:TESTS}],ok:'Start the test'});
async function changeCarrier(name){
  const r=await api('tunnels/'+enc(name)+'/carriers').catch(()=>null);
  if(!r||!r.ok||!r.j.rows.length)return retest(name); // nothing saved to pick from yet: the test is the only way
  const body=el('div');info('Change the carrier of '+name,body);
  body.appendChild(el('p','note','From the test of '+when(r.j.at)+'. Tick one to switch, or several to bond them. Test again if the route changed since.'));
  carrierView(body,'')(['TUNNEL='+name,'ATPRESET='+(r.j.preset||'')].concat(r.j.rows.map(x=>'ATROW='+x),(r.j.use||[]).map(x=>'ATPICK='+x)),'done');
  body.appendChild(btn('Test again','sec',()=>retest(name))); // the same dialog turns into the test form
}
// Settings: the console's Advanced page as presets. A click only marks a change; the bar at the bottom applies them
// all with one restart (keys both ends must share go to Kharej first, on the server side).
async function settingsBlock(name,t){
  const w=$('#dSet'),bar=$('#dApply');w.textContent='';bar.hidden=true;$('#dSetSub').textContent='';
  const r=await api('tunnels/'+enc(name)+'/settings').catch(()=>null);
  if(S.drawer!==name)return;
  if(!r||!r.ok||!r.j.options){w.appendChild(el('div','empty','Could not read the settings.'));return}
  const st=r.j,pend={},opts=st.options;
  const top=el('div','ogrp');top.appendChild(el('div','og-t','General'));w.appendChild(top);
  // start at boot: a switch, applied at once (no restart)
  const bw=el('div','orow inl'),sw=el('button','tgl'+(st.boot?' on':''));sw.type='button';sw.setAttribute('role','switch');sw.setAttribute('aria-checked',st.boot);sw.setAttribute('aria-label','Start at boot');sw.appendChild(el('i'));
  const bt=el('div','or-l'),bl=el('div','lab');bt.append(el('div','or-n','Start at boot'),bl);
  const bpaint=()=>{sw.classList.toggle('on',st.boot);sw.setAttribute('aria-checked',st.boot);bl.textContent=st.boot?'comes back after a reboot':'stays down after a reboot'};bpaint();
  sw.onclick=()=>P.busy(sw,act('tunnels/'+enc(name)+'/boot',{body:{on:!st.boot}}).then(x=>{if(x){st.boot=!st.boot;bpaint();P.loadOverview()}}));
  bw.append(bt,sw);top.appendChild(bw);
  // anti-censorship: one preset, applied on the end that dials
  if(st.presets&&st.presets.length){
    const aw=el('div','orow'),hd=el('div','or-l');
    hd.append(el('div','or-n','Anti-censorship'),el('div','lab',st.ac_where==='kharej'?'Reverse tunnel: the exit server dials, so the preset is set there':'now: '+(st.ac_now||'none')));
    const ch=el('div','ochips wrap');
    st.presets.forEach(p=>{const b=el('button','och'+(st.ac_where==='here'&&acMatch(st.ac_now,p.value)?' on':''),p.label);b.type='button';if(p.hint)b.title=p.hint;
      b.onclick=()=>act('tunnels/'+enc(name)+'/ac-preset',{body:{preset:p.value},title:'Anti-censorship: '+p.label,confirm:(p.hint?p.hint[0].toUpperCase()+p.hint.slice(1)+'. ':'')+(st.ac_where==='kharej'?'The exit server applies it and restarts its side; it rolls back if the tunnel does not come up.':name+' restarts with it; open connections drop for a few seconds.'),ok:'Apply'}).then(x=>{if(x){toast('Preset '+p.label+(x.job?' is being applied':' applied on exit server'));setTimeout(()=>{if(S.drawer===name)settingsBlock(name,t)},x.job?6000:1500)}});
      ch.appendChild(b)});
    aw.append(hd,ch);
    if(st.ac_where==='here'){const tb=btn('Test what passes the filter','sec',()=>act('tunnels/'+enc(name)+'/ac-test'));tb.classList.add('ortest');aw.appendChild(tb)}
    top.appendChild(aw)}
  // the option groups
  const rows=[];
  const draw=()=>{
    const n=Object.keys(pend).length;bar.hidden=!n;bar.textContent='';if(!n)return;
    const both=Object.keys(pend).some(k=>opts.find(o=>o.key===k).both_ends);
    const sum=Object.entries(pend).map(([k,v])=>{const o=opts.find(x=>x.key===k);return o.label+' '+labelOf(o,v)}).join(' · ');
    const tx=el('div','ab-t');tx.append(el('b',null,n+(n===1?' change':' changes')),el('span','lab',sum));
    const onlyMax=n===1&&('max-mbps' in pend);
    const actLbl=onlyMax?'Apply':'Apply and restart';
    const actMsg=onlyMax
      ?'Saves the speed limit on both servers (when paired). Applies live within a few seconds on 4.6.3+, or restarts once if an older binary is in memory.'
      :(both?'The exit server changes first; if it refuses, nothing changes here. ':'')+name+' restarts once with the new settings; open connections drop for a few seconds.';
    bar.append(tx,btn('Discard','sec',()=>{Object.keys(pend).forEach(k=>delete pend[k]);rows.forEach(f=>f());draw()}),
      btn(actLbl,'pri',()=>act('tunnels/'+enc(name)+'/settings',{method:'PUT',body:{set:pend},title:'Apply '+n+(n===1?' change':' changes'),
        confirm:actMsg,ok:actLbl}).then(x=>{if(x){toast(x.note||('Settings applied. '+name+' restarted.'));P.loadOverview();settingsBlock(name,t)}})))};
  [...new Set(opts.map(o=>o.group))].forEach(g=>{
    const box=el('div','ogrp');box.appendChild(el('div','og-t',g));w.appendChild(box);
    opts.filter(o=>o.group===g).forEach(o=>{
      const row=el('div','orow'),lt=el('div','or-l'),nm=el('div','or-n',o.label);
      if(o.both_ends)nm.appendChild(el('span','tag','both ends'));lt.append(nm,el('div','lab',o.help));
      const ch=el('div','ochips');row.append(lt,ch);box.appendChild(row);
      const cur=()=>o.key in pend?pend[o.key]:o.value;
      const set=v=>{if(v===o.value)delete pend[o.key];else pend[o.key]=v;paint();draw()};
      let cb=null,f=null,inp=null;
      const paint=()=>{const v=cur(),known=o.choices.some(c=>c.value===v),p=o.key in pend;
        ch.querySelectorAll('.och[data-v]').forEach(b=>{const on=b.dataset.v===v;b.classList.toggle('on',on&&!p);b.classList.toggle('pend',on&&p)});
        if(cb){cb.hidden=false;f.hidden=true;cb.textContent=known?'Custom':v+(o.custom.unit?' '+o.custom.unit:'');cb.classList.toggle('on',!known&&!p);cb.classList.toggle('pend',!known&&p)}};
      o.choices.forEach(c=>{const b=el('button','och',c.label);b.type='button';b.dataset.v=c.value;if(c.hint)b.title=c.hint;b.onclick=()=>set(c.value);ch.appendChild(b)});
      if(o.custom){cb=el('button','och','Custom');cb.type='button';f=el('span','ocust');f.hidden=true;
        inp=el('input');inp.inputMode=o.custom.ip?'text':'decimal';inp.spellcheck=false;inp.autocomplete='off';inp.placeholder=o.custom.ip?'10.0.0.5':o.custom.min+'–'+o.custom.max;inp.setAttribute('aria-label',o.label);
        const ok=el('button','och on','Set');ok.type='button';
        const take=()=>{const v=inp.value.trim();if(!v){paint();return}const e=checkCustom(o,v);if(e){toast(e,true);inp.focus();return}set(v)};
        ok.onclick=take;inp.onkeydown=e=>{if(e.key==='Enter'){e.preventDefault();take()}if(e.key==='Escape')paint()};
        f.append(inp);if(o.custom.unit)f.appendChild(el('span','lab',o.custom.unit));f.appendChild(ok);
        cb.onclick=()=>{cb.hidden=true;f.hidden=false;const v=cur();inp.value=o.choices.some(c=>c.value===v)?'':v;inp.focus()};ch.append(cb,f)}
      paint();rows.push(paint)})});
  $('#dSetSub').textContent=opts.length+' options';
}
const AC_WORD={cloudflare:'cloudflare','rst-fast':'rst-fast',mci:'mci',irancell:'irancell',conservative:'conservative',blackout:'blackout'};
function acMatch(now,v){now=(now||'').toLowerCase();return v==='off'?/none|disabled/.test(now):now.includes(AC_WORD[v])}
function labelOf(o,v){const c=o.choices.find(x=>x.value===v);return c?c.label:v+(o.custom&&o.custom.unit?' '+o.custom.unit:'')}
function checkCustom(o,v){const c=o.custom;
  if(c.ip)return /^\[?[0-9a-fA-F:.]+\]?$/.test(v)?'':o.label+': enter an IPv4 or IPv6 address';
  const f=Number(v);if(!isFinite(f)||(!c.float&&!Number.isInteger(f))||f<(c.min||0)||f>c.max)return o.label+': enter '+(c.float?'a number':'a whole number')+' from '+c.min+' to '+c.max+(c.unit?' '+c.unit:'');return ''}
function renderDrawerPorts(name,ports){
  const w=$('#dPorts');w.textContent='';$('#dPortsSub').textContent=ports.length?ports.length+' public':'';
  if(!ports.length){w.appendChild(el('div','empty','No per-port numbers yet (the tunnel is stopped, or has no metrics address).'));return}
  // busiest first; only the top 4 until asked, so a 19-port tunnel does not bury the rest of the drawer
  const all=ports.slice().sort((a,b)=>(b.rate_down+b.rate_up)-(a.rate_down+a.rate_up)||(b.down+b.up)-(a.down+a.up)||b.conns-a.conns),open=S.portsAll===name;
  (open?all:all.slice(0,4)).forEach(p=>{const c=el('div','pcard');
    const h=el('div','pc-h');h.append(el('span','pc-port n',p.port),el('span','lab',p.conns+' users'));c.appendChild(h);
    const s=el('div','pc-s');s.append(el('span',null,'↓ '+P.fmtBytes(p.down)),el('span',null,'↑ '+P.fmtBytes(p.up)),el('span','lab',P.fmtRate(p.rate_down)+' MB/s now'));c.appendChild(s);
    if(p.rate_limit){const bps=p.rate_limit*8;const rt=bps>=1e6?(bps/1e6).toFixed(bps%1e6?1:0)+' Mbit/s':Math.round(bps/1e3)+' kbit/s';c.appendChild(el('div','lab','limited to '+rt))}
    const pa=el('div','pc-a');pa.appendChild(btn('Limit','sec',()=>limitPort(name,p.port)));
    if(p.quota_limit>0){c.appendChild(quotaBar(p));pa.appendChild(btn('Reset quota','sec',()=>act('tunnels/'+enc(name)+'/quota-reset',{body:{port:+p.port},confirm:'Usage of port '+p.port+' goes back to zero now.',title:'Reset the quota'}).then(r=>{if(r){toast('Quota reset');portsAt=0;P.openDrawer(name)}})))}
    c.appendChild(pa);
    w.appendChild(c)});
  if(all.length>4)w.appendChild(btn(open?'Show the busiest 4':'Show all '+all.length+' ports','sec pmore',()=>{S.portsAll=open?null:name;renderDrawerPorts(name,ports)}));
}
async function editPorts(name,t){const v=await ask('Ports of '+name,{fields:[{k:'ports',label:'One mapping per line: 443, 8443:443, 53/udp, 9990/both',area:true,rows:6,value:(t.ports||[]).join('\n')}],ok:'Save'});
  if(!v)return;const norm=v.ports.replace(/\s*(?:\u2192|->)\s*/g,':').replace(/(\d)\s+(tcp|udp|both|tcp\+udp|udp\+tcp|tcpudp|udptcp)\b/gi,'$1/$2');
  const r=await act('tunnels/'+enc(name)+'/ports',{method:'PUT',body:{ports:norm.split(/[\n,]+/).map(x=>x.trim()).filter(Boolean)}});if(r){toast(r.note||'Saved');P.loadOverview()}}
// move ports to another Iran tunnel; a paired target gets them added on its Kharej first (4.0.3)
async function movePorts(name,t){
  const ps=t.ports||[],to=((S.ov&&S.ov.tunnels)||[]).filter(x=>x.role==='Iran'&&x.name!==name);
  if(ps.length<2||!to.length){toast(ps.length<2?name+' has one port; a tunnel keeps at least one.':'No other entry tunnel to move to.',true);return}
  const fields=[{k:'to',label:'Move to',options:to.map(x=>[x.name,x.name+' · '+x.carrier])}].concat(ps.map((p,i)=>({k:'p'+i,label:p,check:true})));
  const v=await ask('Move ports of '+name,{text:'Tick the ports to move. The other tunnel takes them over within seconds, no restart.',fields,ok:'Move'});if(!v)return;
  const ports=ps.filter((p,i)=>v['p'+i]);if(!ports.length){toast('Tick at least one port.',true);return}
  const r=await act('tunnels/'+enc(name)+'/move-ports',{body:{to:v.to,ports}});if(r){toast(r.note);P.loadOverview()}}
async function limitPort(name,port){const v=await ask('Limit a port of '+name,{fields:[{k:'port',label:'Port',mode:'numeric',value:port||''},{k:'rate',label:'Rate, e.g. 10mbit or 5MB (empty = none)'},{k:'quota',label:'Quota, for example 50G (empty = none)'},{k:'period',label:'Quota resets every',options:[['month','month'],['week','week'],['day','day']]}],ok:'Save'});
  if(!v)return;if(await act('tunnels/'+enc(name)+'/limit',{method:'PUT',body:v})){toast('Saved. Limits apply within seconds.');portsAt=0}}
async function showToken(name){const r=await act('tunnels/'+enc(name)+'/token',{title:'Show the token of '+name});if(!r)return;
  const b=el('div');b.appendChild(el('p','note','Anyone with this token can connect to the exit side. Paste it only into your own servers.'));b.appendChild(tokenBox(r.token,r.svg));info('Token of '+name,b)}
async function deleteTunnel(name,t){
  // paired: its Kharej; not paired: the one Kharej that has a tunnel of the same name (the panel makes both halves so)
  const base=s=>String(s||'').replace(/-r$/,'').replace(/-e-.*$/,'');
  const same=S.ov.kharej.filter(x=>(x.tunnels||[]).some(r=>r.name===name||base(r.name)===base(name)));
  const k=S.ov.kharej.find(x=>x.via.includes(name))||(same.length===1?same[0]:null);const tn=(k&&k.twins&&k.twins[name])||name;
  const twin=k&&((k.tunnels||[]).find(x=>x.name===tn)||(k.tunnels||[]).find(x=>base(x.name)===base(tn)));
  const fields=[];if(twin)fields.push({k:'alsoK',label:'Also delete '+twin.name+' on '+k.host,check:true,value:true});
  const v=await ask('Delete '+name,{full:true,danger:true,ok:'Delete',fields,text:'Stops '+name+' and deletes its config, key and token on this server.'+(k&&!twin?' Its exit side stays (no tunnel of the same name there).':'')});
  if(!v)return;const body={password:v.password,code:v.code};if(v.alsoK)body.kharej=twin.name;
  const r=await act('tunnels/'+enc(name)+'/delete',{body});if(r)P.closeDrawer();
}

/* ================= KHAREJ ================= */
const TIERS=['tunnel','create','manage','full'];
function renderKharejPage(still){
  const v=$('#vKharej');if(!S.ov)return;
  const kh=S.ov.kharej;const latest=S.ov.latest;const geo=S.ov.geo||{};
  const sig=JSON.stringify([S.ov.host.role,latest,kh.map(k=>[k.host,k.online,k.version,k.caps,k.error,k.via,k.link,!!k.seen,!!k.res,k.res?k.res.cpus:0,k.res&&k.res.cpu_pct>=0?1:0,k.res?k.res.engine_mode:'',k.tunnels,geo[k.host]])]);
  if(still&&v.dataset.sig===sig){
    v.querySelectorAll('.ksrv').forEach(c=>{const k=kh.find(x=>x.host===c.dataset.host);if(!k)return;
      const up=c.querySelector('[data-k=kup]');if(up&&k.res&&k.res.uptime_s)up.textContent='up '+P.fmtDur(k.res.uptime_s);
      const sn=c.querySelector('[data-k=kseen]');if(sn&&k.seen)sn.textContent='seen '+when(k.seen);
      if(k.online&&k.res){const r=k.res,ca=cpuArcSpec(r);
        setArc(c.querySelector('[data-k=aload]'),ca.pct,ca.text,85,ca.label,ca.title);
        setArc(c.querySelector('[data-k=amem]'),r.mem_pct,r.mem_pct.toFixed(0)+'%',90);
        setArc(c.querySelector('[data-k=adisk]'),r.disk_pct,r.disk_pct.toFixed(0)+'%',90)}});
    liveKharej();return;
  }
  if(held(v,still,()=>renderKharejPage(true)))return;
  v.dataset.sig=sig;v.textContent='';v.classList.toggle('still',!!still);
  if(S.ov.host.role==='kharej'){pairingCard(v);return}
  const bar=el('div','k-bar');bar.append(el('span','lab grow',kh.length?kh.length+' paired':''),btn('Add exit server','pri',addKharej));v.appendChild(bar);
  if(!kh.length){const e=el('section','card empty-hero');e.append(el('div','eh-t','No exit server is paired with this one.'),el('p','note','On the exit server run '+(S.cli||'wattun')+' and press t, or open its panel: it shows the pairing token. Then press Add the exit server here and paste it.'));v.appendChild(e);return}
  const g=el('div','kgrid');
  kh.forEach((k,i)=>{
    const re=P.kReconn(k);const c=el('section','card ksrv'+(k.online||re?'':' off'));if(!still)c.style.animationDelay=(0.1+i*0.08)+'s';c.dataset.host=k.host;
    const top=el('div','k-top');top.appendChild(pill(k.online?'p-up':re?'p-slow':'p-down',k.online?'online':re?'reconnecting':'unreachable'));
    if(k.version){const vc=el('span','chip n','v'+k.version);top.appendChild(vc);if(latest&&newer(latest,k.version))top.appendChild(el('span','chip upd','v'+latest+' is out'))}
    if(k.online&&k.res&&k.res.engine_mode){const em=el('span','chip',k.res.engine_mode==='single'?'single-daemon':'per-unit');if(k.res.wat_procs)em.title=k.res.wat_procs+(k.res.wat_procs===1?' process':' processes')+' · '+k.res.wat_mem_mb.toFixed(0)+' MB RAM';top.appendChild(em)}
    top.appendChild(el('span','grow'));if(k.res&&k.res.uptime_s){const up=el('span','lab','up '+P.fmtDur(k.res.uptime_s));up.dataset.k='kup';top.appendChild(up)}
    if(k.caps)top.title='This pairing may: '+TIERS.slice(0,TIERS.indexOf(k.caps)+1).join(', ');c.appendChild(top);
    const fl=P.flaps(k,'big',24,0.04);c.appendChild(fl);
    // the link: this server to Kharej, packets at the live rate
    const link=el('div','k-link');const a1=el('div','kl-end');a1.append(el('span','kl-dot me'),el('span',null,S.ov.host.name||'this server'));
    const mid=el('div','kl-mid');const line=el('i','t-line wide'+(k.online?' on':''));line.appendChild(el('b'));const st=el('div','kl-st');st.dataset.k='kst';mid.append(line,st);
    const a2=el('div','kl-end r');a2.append(el('span',null,k.host),el('span','kl-dot '+(k.online?'ok':'bad')));link.append(a1,mid,a2);c.appendChild(link);
    // cpu (or load on older exit servers), memory and disk (Kharej 3.6.1+ hello, 4.6.7+ adds real cpu_pct)
    if(k.online&&k.res){const r=k.res,ar=el('div','arcs sm'),ca=cpuArcSpec(r);
      const aL=arc(ca.label,ca.pct,ca.text,85,ca.title);aL.dataset.k='aload';
      const aM=arc('memory',r.mem_pct,r.mem_pct.toFixed(0)+'%',90);aM.dataset.k='amem';
      const aD=arc('disk',r.disk_pct,r.disk_pct.toFixed(0)+'%',90);aD.dataset.k='adisk';
      ar.append(aL,aM,aD);c.appendChild(ar)}
    // the tunnels here that lead to it (the pairing link stays out of sight: it is not a tunnel to manage)
    const via=el('div','k-via');const mine=k.via.filter(n=>n!==k.link);if(mine.length)via.appendChild(el('span','lab','tunnels here'));mine.forEach(n=>{const b=el('button','pchip lnk',n);b.type='button';b.onclick=()=>P.openDrawer(n);via.appendChild(b)});
    if(re)via.appendChild(el('span','lab','Management channel reconnecting by itself; the tunnels keep forwarding.'));else if(!k.online&&k.error)via.appendChild(el('span','lab bad',k.error));if(k.seen){const sn=el('span','lab grow r','seen '+when(k.seen));sn.dataset.k='kseen';via.appendChild(sn)}c.appendChild(via);
    const list=el('div','k-tuns');
    (k.tunnels||[]).forEach(rt=>{const row=el('div','ktr');const ok=rt.health==='ok',act2=rt.state==='active';
      const rawP=(rt.ports||'').split(',').map(s=>s.trim()).filter(Boolean);
      const car=el('span','chip',rt.carrier||'–');if(rt.carrier)car.title=rt.carrier;
      const pts=el('span','kt-p n',rawP.length?P.portRuns(rawP):'');if(rawP.length)pts.title=rawP.join(', ');
      const sub=el('div','kt-sub');sub.append(car,pts);
      row.append(el('i','kdot '+(ok?'ok':act2?'bad':'off')),el('span','kt-n',rt.name),el('span','lab kt-s',ok?'up':act2?(rt.health||'no link'):'stopped'),sub);
      const m=el('div','kt-a');
      if(k.online){[[act2?'restart':'start',act2?'Restart':'Start',''],act2&&['stop','Stop','danger']].filter(Boolean).forEach(([a,t,d])=>m.appendChild(btn(t,'sec ic '+d,()=>act('kharej/'+enc(k.host)+'/tunnel',{body:{name:rt.name,action:a},confirm:a==='stop'?'Stop '+rt.name+' on '+k.host+'?':null,title:t+' '+rt.name,danger:a==='stop'}).then(r=>{if(r){toast(rt.name+': '+a+' done');P.loadOverview()}}))));
        m.appendChild(btn('New key','sec ic',()=>keyRotate(k,rt)));m.appendChild(btn('Delete','sec ic danger',()=>kharejDelete(k,rt)))}
      row.appendChild(m);list.appendChild(row)});
    if(k.online&&!(k.tunnels||[]).length)list.appendChild(el('div','empty','No tunnels listed on that server.'));
    c.appendChild(list);
    if(k.online){const t=el('div','k-acts');
      t.append(btn('Update','sec sm',()=>act('kharej/'+enc(k.host)+'/update',{title:'Update '+k.host,confirm:'The exit server downloads the latest release, checks its signature and restarts its tunnels. It rolls back by itself if the new version fails.'}).then(r=>r&&toast(r.note||'Update started'))),
        btn('Backup','sec sm',()=>askDownload('Back up '+k.host,'kharej/'+enc(k.host)+'/backup','It holds every tunnel key of that server.')));
      if(k.res&&k.res.engine_mode){
        const toSingle=k.res.engine_mode!=='single';
        t.append(btn(toSingle?'Single-daemon':'Per-unit','sec ic',()=>act('kharej/'+enc(k.host)+'/daemon',{body:{mode:toSingle?'single':'per-unit'},title:(toSingle?'Switch '+k.host+' to single-daemon':'Switch '+k.host+' to per-unit services'),confirm:toSingle?'Runs all tunnels on '+k.host+' inside one process (cuts RAM use by ~80%). Open connections drop for a few seconds; rolls back automatically if startup fails.':'Splits tunnels on '+k.host+' back into separate services (one process per tunnel). Open connections drop for a few seconds.'}).then(r=>r&&toast(r.note||'Engine mode switch started'))));
      }
      t.append(btn('Update status','sec ic push',()=>showKharejStatus(k)),
        btn('Audit','sec ic',()=>showKharejAudit(k)),
        btn('Rotate pairing','sec ic',()=>act('kharej/'+enc(k.host)+'/pair-rotate',{title:'New pairing credential for '+k.host,confirm:'The exit server makes a new pairing credential; '+k.via.join(', ')+' switch to it and restart. The old one keeps working for 5 minutes.'}).then(r=>r&&toast('Pairing rotated'))));
      if(k.link)t.appendChild(removeBtn(k));c.appendChild(t)}
    else if(k.link){const t=el('div','k-acts');t.appendChild(removeBtn(k));c.appendChild(t)}
    g.appendChild(c);
  });
  v.appendChild(g);liveKharej();
}
function removeBtn(k){return btn('Remove','sec sm danger',()=>act('kharej/'+enc(k.host)+'/remove',{full:true,danger:true,title:'Remove exit server '+k.host,confirm:'Deletes the pairing link to '+k.host+'. Your tunnels to it keep running; they are no longer managed from here. Add it again with its pairing token.'}).then(r=>{if(r)setTimeout(()=>P.loadOverview(),1500)}))}
function rawFold(label,text){const det=el('details','jlog');det.append(el('summary','lab',label),el('pre','log',text));return det}
async function showKharejStatus(k){
  const r=await api('kharej/'+enc(k.host)+'/status');
  const w=el('div','us-wrap');
  if(!r.ok){const bx=el('div','us-upd');bx.append(pill('p-down','Unavailable'),el('p','note bad mt8',(r.j&&r.j.error)||'Could not read update status.'));w.appendChild(bx);info('Update status · '+k.host,w,{wide:true});return}
  const j=r.j||{};const u=j.update||null;const prev=j.prev||{};const units=Array.isArray(j.units)?j.units:[];
  const phMap={applied:['p-up','Applied'],started:['p-slow','Updating…'],rolled_back:['p-slow','Rolled back'],failed:['p-down','Failed']};
  const [phCls,phTxt]=u&&phMap[u.phase]?phMap[u.phase]:['p-up','Ready'];
  // hero card
  const hero=el('div','us-hero');const hl=el('div','us-hl');
  const ver=el('div','us-ver');ver.append(el('span','big2 n',j.ver?'v'+j.ver:(k.version?'v'+k.version:'–')));
  const plat=[j.goos,j.arch].filter(Boolean).join('/');if(plat)ver.appendChild(el('span','chip n',plat));
  const meta=el('div','us-meta');meta.append(pill(j.systemd?'p-up':'p-off',j.systemd?'systemd active':'no systemd'));
  if(typeof j.daemon==='boolean')meta.append(pill(j.daemon?'p-up':'p-off',j.daemon?'single-daemon':'per-unit'));
  if(j.staged&&j.staged.bytes)meta.append(pill('p-slow','update staged · '+P.fmtBytes(j.staged.bytes)));
  hl.append(ver,meta);hero.append(hl,pill(phCls,phTxt));w.appendChild(hero);
  // last update mailbox record
  if(u){
    const ub=el('div','us-upd');const uh=el('div','us-uh');
    uh.append(el('span','lab','Last update'),el('span','lab n',u.ts?when(u.ts):''));ub.appendChild(uh);
    const tr=el('div','us-tr');
    tr.append(el('span',null,(u.from?'v'+u.from:'?')+' → '+(u.to?'v'+u.to:'latest')),pill(phCls,phTxt));ub.appendChild(tr);
    if(u.detail)ub.appendChild(el('div','lab'+(u.phase==='failed'||u.phase==='rolled_back'?' bad':''),u.detail));
    w.appendChild(ub);
  }
  // two-column details: rollback backup + installation
  const kvRow=(box,label,val,title)=>{const d=el('div','kv');const v=el('span','n',val);if(title)v.title=title;d.append(el('span',null,label),v);box.appendChild(d)};
  const grid=el('div','us-grid');
  const bPrev=el('div','us-box');const bh1=el('div','us-bh');bh1.append(el('span',null,'Rollback backup'),pill(prev.present?'p-up':'p-off',prev.present?'available':'none'));bPrev.appendChild(bh1);
  kvRow(bPrev,'Version',prev.present&&prev.ver?'v'+prev.ver:'–');
  kvRow(bPrev,'Size',prev.present&&prev.bytes?P.fmtBytes(prev.bytes):'–');
  kvRow(bPrev,'Saved',prev.present&&prev.mtime?when(prev.mtime):'–');
  kvRow(bPrev,'Path',prev.present&&prev.path?prev.path:'–',prev.path||'');
  const bInst=el('div','us-box');const bh2=el('div','us-bh');bh2.append(el('span',null,'Installation'),pill(j.staged&&j.staged.bytes?'p-slow':'p-up',j.staged&&j.staged.bytes?'staged':'clean'));bInst.appendChild(bh2);
  kvRow(bInst,'Binary',j.bin||'–',j.bin||'');
  kvRow(bInst,'Config',j.conf||'–',j.conf||'');
  kvRow(bInst,'Staged',j.staged&&j.staged.bytes?P.fmtBytes(j.staged.bytes):'none');
  kvRow(bInst,'Platform',plat||'–');
  grid.append(bPrev,bInst);w.appendChild(grid);
  // services / units
  if(units.length){
    const actN=units.filter(x=>x.active).length;
    const ub=el('div','us-box');const uh=el('div','us-bh');uh.append(el('span',null,'Services'),el('span','lab n',actN+' of '+units.length+' active'));ub.appendChild(uh);
    const ul=el('div','us-ulist');
    units.forEach(x=>{const r2=el('div','us-u');r2.append(el('i','kdot '+(x.active?'ok':'off')),el('span','vn',x.name),el('span','lab',x.active?'active':'stopped'));ul.appendChild(r2)});
    ub.appendChild(ul);w.appendChild(ub);
  }
  w.appendChild(rawFold('Raw response',JSON.stringify(j,null,2)));
  info('Update status · '+k.host,w,{wide:true});
}
function parseAuditPayload(j){
  let auditRaw=[],journalRaw=[];
  const docs=Array.isArray(j&&j.logs)?j.logs:[];
  docs.forEach(s=>{try{const o=typeof s==='string'?JSON.parse(s):s;
    if(o&&o.src==='audit'&&Array.isArray(o.entries))auditRaw=o.entries;
    else if(o&&o.src==='journal'&&Array.isArray(o.entries))journalRaw=o.entries}catch(e){}});
  if(!auditRaw.length&&Array.isArray(j&&j.entries))auditRaw=j.entries;
  const parseLine=line=>{
    const m=/^(\S+)\s+(\S+)(?:\s+(.*))?$/.exec(String(line).trim());
    if(!m)return {ts:0,cmd:String(line),ok:true,code:0,hb:false,sub:'',raw:String(line)};
    const ts=Date.parse(m[1])/1000||0,ev=m[2],rest=(m[3]||'').trim();
    const kv={};rest.split(/\s+/).forEach(tok=>{const i=tok.indexOf('=');if(i>0)kv[tok.slice(0,i)]=tok.slice(i+1)});
    if(ev==='scepter_cmd'&&kv.cmd){
      const code=kv.code!=null?Number(kv.code):0;
      const hb=kv.cmd==='scepter.ping'||kv.cmd==='scepter.hello';
      const sub=[kv.uuid?'key '+kv.uuid.slice(0,8):'',kv.id?'id '+kv.id:''].filter(Boolean).join(' · ');
      return {ts,cmd:kv.cmd,ok:code===0,code,hb,kind:code===0?'ok':'bad',sub,raw:String(line)};
    }
    return {ts,cmd:ev,ok:true,code:0,hb:false,kind:'warn',sub:rest,raw:String(line)};
  };
  const parseJ=line=>{
    try{const o=typeof line==='string'?JSON.parse(line):line;const resp=o.resp||{};
      const code=resp.code!=null?Number(resp.code):0;const ok=resp.ok!==false&&code===0;
      const sub=[resp.err||'',o.id?'id '+o.id:''].filter(Boolean).join(' · ');
      return {ts:o.ts||0,cmd:o.cmd||'mutation',ok,code,hb:false,kind:ok?'ok':'bad',err:resp.err||'',sub,raw:String(line)}}
    catch(e){return {ts:0,cmd:String(line),ok:true,code:0,hb:false,kind:'ok',sub:'',raw:String(line)}}
  };
  return {audit:auditRaw.map(parseLine).reverse(),journal:journalRaw.map(parseJ).reverse(),rawAudit:auditRaw,rawJournal:journalRaw};
}
async function showKharejAudit(k){
  const r=await api('kharej/'+enc(k.host)+'/audit');
  const w=el('div','ka-wrap');
  if(!r.ok){const bx=el('div','us-upd');bx.append(pill('p-down','Unavailable'),el('p','note bad mt8',(r.j&&r.j.error)||'Could not read audit log.'));w.appendChild(bx);info('Audit · '+k.host,w,{wide:true});return}
  const data=parseAuditPayload(r.j);
  const errs=data.audit.filter(x=>!x.ok).length+data.journal.filter(x=>!x.ok).length;
  const nonHb=data.audit.filter(x=>!x.hb).length;
  // KPI strip
  const stats=el('div','ka-stats');
  const st=(lab,val,cls)=>{const d=el('div');d.append(el('div','lab',lab),el('div','v n'+(cls?' '+cls:''),String(val)));return d};
  stats.append(st('Activity',data.audit.length),st('Changes',data.journal.length),st('Errors',errs,errs?'bad':''));
  w.appendChild(stats);
  // tabs + heartbeat filter
  let tab='audit',hideHb=nonHb>0;
  const bar=el('div','ka-bar');
  const sw=el('div','ochips tp-r');sw.setAttribute('role','group');
  const tBtns=[['audit','Activity ('+data.audit.length+')'],['journal','Changes ('+data.journal.length+')']].map(([id,lab])=>{
    const b=el('button','och'+(id===tab?' on':''),lab);b.type='button';
    b.onclick=()=>{tab=id;tBtns.forEach(x=>x.classList.toggle('on',x===b));hbLbl.hidden=tab!=='audit';paint()};
    sw.appendChild(b);return b});
  const hbLbl=el('label','tr-gone');const hbCb=el('input');hbCb.type='checkbox';hbCb.checked=hideHb;
  hbCb.onchange=()=>{hideHb=hbCb.checked;paint()};hbLbl.append(hbCb,' Hide pings & hellos');
  const cnt=el('span','lab ka-cnt n');
  bar.append(sw,hbLbl,cnt);w.appendChild(bar);
  const list=el('div','ka-list');w.appendChild(list);
  const paint=()=>{
    list.textContent='';
    const src=tab==='audit'?data.audit:data.journal;
    const shown=tab==='audit'&&hideHb?src.filter(x=>!x.hb):src;
    const hidden=src.length-shown.length;
    cnt.textContent=shown.length+(hidden?' shown · '+hidden+' heartbeats hidden':' entries');
    if(!shown.length){list.appendChild(el('div','empty',tab==='journal'?'No configuration changes recorded yet.':'No audit entries match this filter.'));return}
    shown.forEach(e=>{
      const row=el('div','ka-row');row.title=e.raw;
      const dot=el('i','kdot '+e.kind);
      const m=el('div','ka-m');const top=el('div','ka-top');
      top.append(el('span','ka-cmd',e.cmd));
      if(!e.ok){const SC={1:'bad request',2:'denied',3:'expired',4:'rate limited',5:'unknown cmd',6:'not found',7:'internal error',8:'too large',9:'unpaired',10:'name taken',11:'port busy',12:'unsupported carrier',13:'port guarded'};
        top.append(pill('p-down',e.err||SC[e.code]||('code '+e.code)))}
      else if(e.kind==='warn')top.append(pill('p-slow','pairing'));
      else top.append(pill('p-up','ok'));
      m.appendChild(top);
      if(e.sub)m.appendChild(el('div','ka-sub',e.sub));
      const tm=el('span','ka-tm n',e.ts?when(e.ts):'–');
      row.append(dot,m,tm);list.appendChild(row);
    });
  };
  paint();
  const rawTxt=[data.rawAudit.length?'--- audit ---\n'+data.rawAudit.join('\n'):'',data.rawJournal.length?'--- journal ---\n'+data.rawJournal.join('\n'):''].filter(Boolean).join('\n\n')||'(empty)';
  w.appendChild(rawFold('Raw log',rawTxt));
  info('Audit · '+k.host,w,{wide:true});
}
// Iran: pair with one more Kharej from its pairing token (wattun add-kharej as a job; connect-first, no speed test)
P.addKharej=()=>addKharej();
function addKharej(){return act('kharej-add',{title:'Add exit server',ok:'Add',fields:[{k:'token',label:'Pairing token from the exit server (wat1:...)',area:true,rows:3,hint:'On the exit server: '+(S.cli||'wattun')+', then t. Or its panel: exit servers.'}]})}
// Kharej: its pairing token and who is paired; made on first use, rotate makes a new one
async function pairingCard(v){
  const c=el('section','card pairc');v.appendChild(c);
  c.append(el('div','eh-t','This is an exit server.'),el('p','note','The entry server adds it with the pairing token below (exit servers, Add the exit server). Tunnels are then made from the entry server, on both servers at once.'));
  const st=el('div','k-via');c.appendChild(st);const acts=el('div','k-acts');c.appendChild(acts);
  const r=await api('pairing').catch(()=>null);if(!r||!r.ok){st.appendChild(el('span','lab bad','The pairing state could not be read.'));return}
  st.append(el('span','lab','pairing'),el('span',null,r.j.state));
  if(!r.j.made){acts.appendChild(btn('Make the pairing token','pri',()=>act('pairing',{body:{action:'make'},title:'Make the pairing token',confirm:'Opens the hidden pairing link on this server (a minute at most). The token is shown here afterwards.'})));return}
  acts.append(btn('Show the pairing token','pri',async()=>{const x=await act('pairing',{body:{action:'show'},title:'Show the pairing token'});if(!x)return;
      const b=el('div');b.appendChild(el('p','note','It holds the link key. Paste it only into your own entry server.'));b.appendChild(tokenBox(x.token));info('Pairing token',b)}),
    btn('Rotate the token','sec danger',()=>act('pairing',{body:{action:'rotate'},danger:true,title:'New pairing token',confirm:'The old token stops working. The entry server paired now loses its link and has to add this exit server again with the new token.'})));
}
function liveKharej(){document.querySelectorAll('.ksrv').forEach(c=>{const k=S.ov.kharej.find(x=>x.host===c.dataset.host);if(!k)return;let d=0,rtt=0,n=0;k.via.forEach(v=>{const l=S.live[v];if(l&&l.metrics&&l.alive){d+=l.down;rtt+=l.rtt;n++}});
  const st=c.querySelector('[data-k=kst]');if(st)st.textContent=k.online?P.fmtRate(d)+' MB/s'+(n?' · '+(rtt/n).toFixed(0)+' ms':''):'no channel'})}
async function keyRotate(k,rt){const r=await act('kharej/'+enc(k.host)+'/keyrotate',{body:{name:rt.name},title:'New key for '+rt.name,danger:true,confirm:'The exit server makes a new key and restarts '+rt.name+'. Its twin here switches by itself; any other entry server needs the new token.'});
  if(r){toast(r.local?r.local+' here uses the new key':'The exit server has the new key: paste the token where it is used',!r.ok);if(r.warning)toast(r.warning,true);if(r.token&&!r.local)info('New token for '+rt.name,tokenBox(r.token))}}
async function kharejDelete(k,rt){const r=await act('kharej/'+enc(k.host)+'/delete',{full:true,danger:true,title:'Delete '+rt.name+' on '+k.host,confirm:'Deletes the tunnel, its key and config on the exit server. The entry tunnels that use it stop working.',fields:[{k:'confirm',label:'Type '+rt.name+' to confirm'}],body:{name:rt.name},ok:'Delete'});if(r){toast(rt.name+' deleted on '+k.host);P.loadOverview()}}
const newer=P.newer;
// every server behind the newest release: Kharej first, then this one (the backend's update-all job)
P.updateAll=()=>act('update-all',{title:'Update every server',ok:'Update all',confirm:'Each exit server that runs an older version updates itself (its tunnels restart, it rolls back by itself if the new version fails), then this server updates and this page reconnects.'});
$('#sbUpdB').onclick=()=>P.updateAll();

/* ================= TRAFFIC ================= */
function dayClock(hours){
  const hc=card('dclock','Time of day','last 24 h over the day before');
  const now=Math.floor(Date.now()/3600000)*3600,byT={};hours.forEach(h=>byT[h.t]=h.d+h.u);
  const cur=[],prev=[];for(let i=0;i<24;i++){const t=now-i*3600;const hr=new Date(t*1000).getHours();cur[hr]=byT[t]||0;prev[hr]=byT[t-86400]||0}
  const max=Math.max(1,...cur,...prev),C=130,R0=48,RL=74,nowH=new Date(now*1000).getHours();
  const svg=svgEl('svg',{viewBox:'0 0 260 260',role:'img','aria-label':'Traffic per hour of the day'});
  svg.appendChild(svgEl('circle',{cx:C,cy:C,r:R0-8,class:'dc-in'}));
  for(let hr=0;hr<24;hr++){const a=hr/24*2*Math.PI-Math.PI/2,cs=Math.cos(a),sn=Math.sin(a);
    const sp=(v,cls,w)=>{if(!v)return document.createComment('');const r=R0+Math.max(3,v/max*RL);const l=svgEl('line',{x1:C+cs*R0,y1:C+sn*R0,x2:C+cs*r,y2:C+sn*r,class:cls,'stroke-width':w});l.style.setProperty('--i',hr);return l};
    const gr=svgEl('g',{class:'dc-h'+(hr===nowH?' now':'')});gr.append(sp(prev[hr],'dc-p',7),sp(cur[hr],'dc-c',3.4));
    const tt=svgEl('title',{});tt.textContent=String(hr).padStart(2,'0')+':00 · last 24 h '+P.fmtBytes(cur[hr])+' · the day before '+P.fmtBytes(prev[hr]);gr.appendChild(tt);svg.appendChild(gr)}
  [0,6,12,18].forEach(hr=>{const a=hr/24*2*Math.PI-Math.PI/2,r=R0+RL+14;const t=svgEl('text',{x:C+Math.cos(a)*r,y:C+Math.sin(a)*r+3.5,'text-anchor':'middle',class:'dc-t'});t.textContent=String(hr).padStart(2,'0');svg.appendChild(t)});
  const tot=cur.reduce((a,x)=>a+x,0),tp=svgEl('text',{x:C,y:C+2,'text-anchor':'middle',class:'dc-v'});tp.textContent=P.fmtBytes(tot);svg.appendChild(tp);
  const tl=svgEl('text',{x:C,y:C+17,'text-anchor':'middle',class:'dc-t'});tl.textContent='last 24 h';svg.appendChild(tl);
  const w=el('div','dc-w');w.appendChild(svg);hc.appendChild(w);
  const busy=cur.indexOf(Math.max(...cur)),quiet=cur.indexOf(Math.min(...cur)),hh=h=>String(h).padStart(2,'0')+':00';
  const f=el('div','dc-f');
  if(tot){[['busiest',hh(busy),P.fmtBytes(cur[busy])],['quietest',hh(quiet),P.fmtBytes(cur[quiet])],['vs the day before',(()=>{const p=prev.reduce((a,x)=>a+x,0);return p?((tot>=p?'+':'−')+Math.abs((tot-p)*100/p).toFixed(0)+'%'):'–'})(),'']].forEach(([l,v,sub])=>{const d=el('div');d.append(el('div','lab',l),el('div','n dc-n',v));if(sub)d.appendChild(el('div','lab',sub));f.appendChild(d)})}
  else f.appendChild(el('div','empty','Nothing moved in the last 24 hours.'));
  hc.appendChild(f);return hc}
async function loadTraffic(){
  const v=$('#vTraffic');if(!v.childElementCount)loading(v,'rail');
  const [r,sp]=await Promise.all([api('traffic?days=30'),api('speedtests')]);if(S.view!=='traffic')return;
  const tp=$('#tpCard');v.textContent='';v.appendChild(tp);const g=el('div','grid trg');
  // deleted tunnels stay in the history; they are shown only when the box is ticked
  const showGone=store.get('wat.trGone')==='1';const keep=nm=>showGone||!isGone(nm);
  const raw=r.ok?r.j.days:[];const days=raw.map(d=>({day:d.day,tunnels:Object.fromEntries(Object.entries(d.tunnels).filter(([nm])=>keep(nm)))}));
  const tot=Object.fromEntries(Object.entries(r.ok?r.j.totals:{}).filter(([nm])=>keep(nm)));const hours=r.ok?r.j.hours:[];
  const gone=[...new Set([...raw.flatMap(d=>Object.keys(d.tunnels)),...Object.keys(r.ok?r.j.totals:{})])].filter(isGone);
  const sum=k=>Object.values(tot).reduce((a,x)=>a+((x[k]||[0,0])[0]+(x[k]||[0,0])[1]),0);
  // hero: this month, with the 30-day bars stacked per tunnel
  const tools=el('div','tools');
  if(gone.length){const lb=el('label','tr-gone');const cb=el('input');cb.type='checkbox';cb.checked=showGone;
    cb.onchange=()=>{store.set('wat.trGone',cb.checked?'1':'0');loadTraffic()};lb.append(cb,' Show deleted tunnels ('+gone.length+')');tools.appendChild(lb)}
  tools.appendChild((()=>{const a=el('a','btn sec sm','CSV');a.href='api/traffic.csv';a.download='traffic.csv';return a})());
  const hero=card('s3 trhero','Traffic','last 30 days, both directions',tools);
  const nums=el('div','tr-nums');const big=el('div','tr-big');big.appendChild(el('div','lab','30 days'));const bv=el('div','huge n');bv.appendChild(bytesSplit(sum('month')));big.appendChild(bv);nums.appendChild(big);
  [['today','today'],['week','7 days']].forEach(([k,l])=>{const d=el('div','tr-small');d.append(el('div','lab',l));const x=el('div','mid n');x.appendChild(bytesSplit(sum(k)));d.appendChild(x);nums.appendChild(d)});
  hero.appendChild(nums);
  const names=[...new Set(days.flatMap(d=>Object.keys(d.tunnels)))];
  const W=1300,H=210,B=22,T=8,L=56;const dsum=days.map(d=>Object.values(d.tunnels).reduce((a,x)=>a+x[0]+x[1],0));const top=Math.max(1,...dsum);const n=Math.max(30,days.length);const bw=(W-L)/n;
  const svg=svgEl('svg',{viewBox:`0 0 ${W} ${H}`,class:'trbars',role:'img','aria-label':'Traffic per day, per tunnel'});
  for(let k=1;k<=3;k++){const y=T+(H-T-B)*(1-k/3);svg.appendChild(svgEl('line',{x1:L,x2:W,y1:y,y2:y,class:'gl'}));const tx=svgEl('text',{x:0,y:y+3});tx.textContent=P.fmtBytes(top*k/3);svg.appendChild(tx)}
  // one group per day: its stacked tunnels plus a full-height hit area, so hovering anywhere over a day lifts it
  // and the tooltip lists every tunnel's share of that day
  const tc=el('div','tc');const tip=el('div','tt dtip');tip.hidden=true;
  days.forEach((d,i)=>{let y=H-B;const x=L+(n-days.length+i)*bw;const gd=svgEl('g',{class:'bday'});gd.style.setProperty('--i',i);
    names.forEach(nm=>{const v=d.tunnels[nm];if(!v)return;const h=(v[0]+v[1])/top*(H-T-B);y-=h;gd.appendChild(svgEl('rect',{x:x+1.5,y:y,width:Math.max(1,bw-3),height:Math.max(0,h-1),rx:2,fill:colOf(nm)}))});
    gd.appendChild(svgEl('rect',{x:x,y:T,width:bw,height:H-T-B,class:'bhit'}));
    gd.addEventListener('pointerenter',()=>{svg.classList.add('hot');gd.classList.add('on');tip.textContent='';
      const t=dsum[i];const hd=el('div','bt-h');hd.append(el('b',null,dayLabel(d.day)),el('span','n',P.fmtBytes(t)));tip.appendChild(hd);
      Object.entries(d.tunnels).sort((a,b)=>(b[1][0]+b[1][1])-(a[1][0]+a[1][1])).forEach(([nm,v])=>{const row=el('div','bt-r');const dot=el('i');dot.style.background=colOf(nm);
        row.append(dot,el('span',null,nm+(isGone(nm)?' (deleted)':'')),el('span','n',P.fmtBytes(v[0]+v[1])),el('span','lab',(t?(v[0]+v[1])*100/t:0).toFixed(0)+'%'));
        row.appendChild(el('span','lab bt-d','↓ '+P.fmtBytes(v[0])+' · ↑ '+P.fmtBytes(v[1])));tip.appendChild(row)});
      tip.hidden=false;const cx=(x+bw/2)/W*100;tip.style.left=cx+'%';tip.classList.toggle('lf',cx>70)});
    gd.addEventListener('pointerleave',()=>{svg.classList.remove('hot');gd.classList.remove('on');tip.hidden=true});
    svg.appendChild(gd)});
  if(days.length){const a=svgEl('text',{x:L+(n-days.length)*bw,y:H-4});a.textContent=dayLabel(days[0].day);svg.appendChild(a);const b=svgEl('text',{x:W,y:H-4,'text-anchor':'end'});b.textContent='today';svg.appendChild(b)}
  else{const e=svgEl('text',{x:W/2,y:H/2,'text-anchor':'middle'});e.textContent='No traffic recorded yet: the panel counts from when it started.';svg.appendChild(e)}
  tc.append(svg,tip);hero.appendChild(tc);
  const lg=el('div','chips mt14');names.forEach(nm=>{const c=el('span','chip');const i=el('i');i.style.background=colOf(nm);c.append(i,nm+(isGone(nm)?' (deleted)':''));lg.appendChild(c)});hero.appendChild(lg);
  g.appendChild(hero);
  // a day as a clock: one spoke per hour of the day, the last 24 hours bright over the 24 before them, so the busy
  // and quiet times of day read at a glance
  g.appendChild(dayClock(hours));
  // share per tunnel
  const sc=card('s2','Who used it','30 days, per tunnel');const all=Math.max(1,sum('month'));
  Object.entries(tot).sort((a,b)=>((b[1].month||[0,0])[0]+(b[1].month||[0,0])[1])-((a[1].month||[0,0])[0]+(a[1].month||[0,0])[1])).forEach(([nm,x])=>{const m=x.month||[0,0];const pct=(m[0]+m[1])*100/all;
    const row=el('div','share');const h=el('div','sh-h');const nmS=el('span','sh-n');const dot=el('i');dot.style.background=colOf(nm);nmS.append(dot,nm);h.append(nmS,el('span','n',P.fmtBytes(m[0]+m[1])),el('span','lab',pct.toFixed(0)+'%'));
    const bar=el('div','sh-bar');const f=el('i');f.style.width=pct.toFixed(1)+'%';f.style.background=colOf(nm);bar.appendChild(f);
    const sub=el('div','lab sh-s','↓ '+P.fmtBytes(m[0])+' · ↑ '+P.fmtBytes(m[1])+' · today '+P.fmtBytes(((x.today||[0,0])[0]+(x.today||[0,0])[1])));row.append(h,bar,sub);sc.appendChild(row)});
  if(!Object.keys(tot).length)sc.appendChild(el('div','empty','Nothing yet.'));
  g.appendChild(sc);
  // speed tests: real-pixel crisp multi-series chart with smooth monotone curves, down/up toggle,
  // interactive tunnel filter cards, and 2D nearest-point hover crosshair + tooltip
  const allRows=sp.ok?sp.j.rows:[];
  const filtRows=allRows.filter(x=>keep(x.name));
  const rows=filtRows.length?filtRows:allRows;
  const iran=S.ov?S.ov.tunnels.filter(t=>t.role==='Iran'):[];
  const sel=el('select');sel.setAttribute('aria-label','Tunnel');iran.forEach(t=>{const o=el('option',null,t.name);o.value=t.name;sel.appendChild(o)});
  let spDir='down',spPin=null,spCardHover=null;
  const dirSw=el('div','ochips tp-r');dirSw.setAttribute('role','group');dirSw.setAttribute('aria-label','Direction');
  const dBtns=[['down','↓ Down'],['up','↑ Up']].map(([k,lab])=>{const b=el('button','och'+(k===spDir?' on':''),lab);b.type='button';
    b.onclick=()=>{if(spDir===k)return;spDir=k;dBtns.forEach(x=>x.classList.toggle('on',x===b));subLab.textContent=(k==='down'?'download':'upload')+', MB/s';drawSpeed()};
    dirSw.appendChild(b);return b});
  const tl=el('div','tools');tl.append(dirSw,P.dd(sel),btn('Run a test','pri',()=>sel.value&&act('tunnels/'+enc(sel.value)+'/speedtest',{body:{mb:10}}).then(()=>{})));
  const spc=card('s3','Speed tests','download, MB/s',tl);
  const subLab=spc.querySelector('.ct .lab');
  const latest={};rows.forEach(x=>{if(!latest[x.name]&&(x.down>0||x.up>0))latest[x.name]=x});
  const lt=el('div','sp-latest');const spCards=[];
  Object.values(latest).slice(0,6).forEach(x=>{
    const d=el('button','sp-l');d.type='button';d.dataset.name=x.name;
    const dot=el('i');dot.style.background=colOf(x.name);
    const h=el('div','lab');h.append(dot,x.name+(isGone(x.name)?' (deleted)':''));
    const v=el('div','mid n');v.appendChild(split(x.down?x.down.toFixed(1):'–',x.down?'MB/s':''));
    d.append(h,v,el('div','lab','↑ '+(x.up?x.up.toFixed(1):'–')+' · '+when(x.t)));
    d.onclick=()=>{spPin=spPin===x.name?null:x.name;syncCards();drawSpeed()};
    d.onpointerenter=()=>{spCardHover=x.name;if(!spPin)applyHi(x.name)};
    d.onpointerleave=()=>{spCardHover=null;if(!spPin)applyHi(null)};
    lt.appendChild(d);spCards.push(d);
  });
  const syncCards=()=>spCards.forEach(c=>{c.classList.toggle('on',spPin===c.dataset.name);c.classList.toggle('dim',!!spPin&&spPin!==c.dataset.name)});
  if(spCards.length)spc.appendChild(lt);
  const stc=el('div','tc spsc-w mt14');const ssvg=svgEl('svg',{class:'spsc',role:'img','aria-label':'Speed tests over time'});
  const stip=el('div','tt sptip');stip.hidden=true;stc.append(ssvg,stip);spc.appendChild(stc);
  const niceTop=m=>{if(m<=0)return 10;const p=Math.pow(10,Math.floor(Math.log10(m))),f=m/p;return (f<=1?1:f<=1.5?1.5:f<=2?2:f<=3?3:f<=4?4:f<=5?5:f<=6?6:f<=8?8:10)*p};
  const monoPath=(P,yMin,yMax)=>{
    if(!P.length)return '';if(P.length===1)return `M${P[0][0].toFixed(1)} ${P[0][1].toFixed(1)}`;
    const m=P.length,dx=[],dy=[],sl=[],tg=new Array(m).fill(0);
    for(let i=0;i<m-1;i++){dx[i]=P[i+1][0]-P[i][0];dy[i]=P[i+1][1]-P[i][1];sl[i]=dx[i]>0.5?dy[i]/dx[i]:0}
    tg[0]=sl[0];tg[m-1]=sl[m-2];
    for(let i=1;i<m-1;i++){if(dx[i-1]<=0.5||dx[i]<=0.5||sl[i-1]*sl[i]<=0)tg[i]=0;else tg[i]=(sl[i-1]+sl[i])/2}
    for(let i=0;i<m-1;i++){if(Math.abs(sl[i])<1e-6){tg[i]=0;tg[i+1]=0;continue}
      const a=tg[i]/sl[i],b=tg[i+1]/sl[i],s=a*a+b*b;if(s>9){const k=3/Math.sqrt(s);tg[i]=k*a*sl[i];tg[i+1]=k*b*sl[i]}}
    const cl=y=>Math.max(yMin,Math.min(yMax,y));
    let o=`M${P[0][0].toFixed(1)} ${P[0][1].toFixed(1)}`;
    for(let i=0;i<m-1;i++){if(dx[i]<=0.5){o+=`L${P[i+1][0].toFixed(1)} ${P[i+1][1].toFixed(1)}`;continue}
      const c1x=P[i][0]+dx[i]/3,c1y=cl(P[i][1]+tg[i]*dx[i]/3),c2x=P[i+1][0]-dx[i]/3,c2y=cl(P[i+1][1]-tg[i+1]*dx[i]/3);
      o+=`C${c1x.toFixed(1)} ${c1y.toFixed(1)} ${c2x.toFixed(1)} ${c2y.toFixed(1)} ${P[i+1][0].toFixed(1)} ${P[i+1][1].toFixed(1)}`}
    return o;
  };
  let applyHi=()=>{},lastW=0;
  const drawSpeed=()=>{
    const W=Math.max(360,stc.clientWidth||960),H=224,L=40,R=14,T=16,B=26;
    lastW=stc.clientWidth;
    ssvg.setAttribute('viewBox',`0 0 ${W} ${H}`);ssvg.textContent='';stip.hidden=true;ssvg.classList.remove('hot','one');
    const valOf=x=>spDir==='down'?x.down:x.up;
    const pts=rows.filter(x=>valOf(x)>0&&(!spPin||x.name===spPin)).slice().reverse();
    if(!pts.length){const e=svgEl('text',{x:W/2,y:H/2,'text-anchor':'middle'});
      e.textContent=spPin?'No '+spDir+'load tests for '+spPin+' yet.':'No speed tests yet. Run one, or schedule them in Settings.';
      ssvg.appendChild(e);ssvg.onpointermove=null;ssvg.onpointerleave=null;ssvg.onpointerdown=null;return}
    const t0=pts[0].t,t1=pts[pts.length-1].t,span=Math.max(60,t1-t0);
    const padT=pts.length===1?30:span*0.02;
    const vt=niceTop(Math.max(...pts.map(valOf))*1.08);
    const y0=H-B,X=t=>pts.length===1?(L+W-R)/2:L+((t-(t0-padT))/(span+2*padT))*(W-L-R),Y=v=>y0-(v/vt)*(y0-T);
    const fmtY=v=>v===0?'0':v>=10?v.toFixed(0):(v%1?v.toFixed(1):v.toFixed(0));
    const defs=svgEl('defs',{});ssvg.appendChild(defs);
    // horizontal guides + Y labels
    for(let k=0;k<=3;k++){const v=vt*k/3,y=Y(v);
      ssvg.appendChild(svgEl('line',{x1:L,x2:W-R,y1:y.toFixed(1),y2:y.toFixed(1),class:k?'gl gd':'gl'}));
      const tx=svgEl('text',{x:0,y:(y+3.5).toFixed(1)});tx.textContent=fmtY(v);ssvg.appendChild(tx)}
    // X ticks + labels (compact dates when spanning >36h, else HH:MM)
    const shortFmt=t=>{const d=new Date(t*1000);
      if(span>129600)return d.toLocaleDateString('en-US-u-ca-'+cal(),{month:'short',day:'numeric',calendar:cal(),numberingSystem:'latn'});
      return d.toLocaleTimeString('en-GB',{hour:'2-digit',minute:'2-digit'})};
    const nTicks=pts.length===1?1:Math.min(5,Math.max(2,Math.floor((W-L-R)/160)+1));
    for(let k=0;k<nTicks;k++){const f=nTicks===1?0.5:k/(nTicks-1);const tt=t0+span*f,tx=X(tt);
      ssvg.appendChild(svgEl('line',{x1:tx.toFixed(1),x2:tx.toFixed(1),y1:y0,y2:y0+4,class:'tp-tick'}));
      const lb=svgEl('text',{x:tx.toFixed(1),y:H-5,'text-anchor':nTicks===1?'middle':k===0?'start':k===nTicks-1?'end':'middle'});
      lb.textContent=k===0||k===nTicks-1?when(tt):shortFmt(tt);ssvg.appendChild(lb)}
    // series grouped by tunnel
    const by={};pts.forEach(x=>(by[x.name]=by[x.name]||[]).push(x));
    const names=Object.keys(by);ssvg.classList.toggle('one',names.length===1);
    const plotted=[],groups={};
    names.forEach((nm,si)=>{
      const col=colOf(nm),arr=by[nm],P2=arr.map(x=>[X(x.t),Y(valOf(x))]);
      const gid='spg'+si;const lg=svgEl('linearGradient',{id:gid,x1:'0',y1:'0',x2:'0',y2:'1'});
      lg.append(svgEl('stop',{offset:'0%','stop-color':col,'stop-opacity':'.18'}),svgEl('stop',{offset:'100%','stop-color':col,'stop-opacity':'0'}));
      defs.appendChild(lg);
      const gr=svgEl('g',{class:'sp-s'});gr.dataset.name=nm;
      if(P2.length>1){
        const lp=monoPath(P2,T,y0);
        gr.appendChild(svgEl('path',{d:`${lp}L${P2[P2.length-1][0].toFixed(1)} ${y0.toFixed(1)}L${P2[0][0].toFixed(1)} ${y0.toFixed(1)}Z`,class:'sp-ar',fill:`url(#${gid})`}));
        gr.appendChild(svgEl('path',{d:lp,class:'sp-ln',stroke:col}));
      }
      arr.forEach((x,i)=>{const [px,py]=P2[i];
        gr.appendChild(svgEl('circle',{cx:px.toFixed(1),cy:py.toFixed(1),r:x.auto?'2.5':'3.4',fill:col,class:'sp-pt'}));
        plotted.push({x:px,y:py,row:x,col})});
      ssvg.appendChild(gr);groups[nm]=gr;
    });
    // hover crosshair + active point overlay
    const hov=svgEl('g',{class:'sp-hov',opacity:'0'});
    const cxL=svgEl('line',{y1:T,y2:y0,class:'sp-cx'});
    const cyL=svgEl('line',{x1:L,class:'sp-cy'});
    const halo=svgEl('circle',{r:'9',class:'sp-halo'});
    const hdot=svgEl('circle',{r:'4.8',class:'sp-hdot'});
    hov.append(cxL,cyL,halo,hdot);ssvg.appendChild(hov);
    applyHi=nm=>{ssvg.classList.toggle('hot',!!nm&&names.length>1);
      Object.entries(groups).forEach(([k,g])=>g.classList.toggle('hi',k===nm))};
    if(spCardHover&&!spPin)applyHi(spCardHover);
    let lastPt=null;
    const showPt=pt=>{
      if(pt===lastPt)return;lastPt=pt;
      const r=pt.row;
      applyHi(r.name);
      cxL.setAttribute('x1',pt.x.toFixed(1));cxL.setAttribute('x2',pt.x.toFixed(1));
      cyL.setAttribute('x2',pt.x.toFixed(1));cyL.setAttribute('y1',pt.y.toFixed(1));cyL.setAttribute('y2',pt.y.toFixed(1));
      halo.setAttribute('cx',pt.x.toFixed(1));halo.setAttribute('cy',pt.y.toFixed(1));halo.setAttribute('fill',pt.col);
      hdot.setAttribute('cx',pt.x.toFixed(1));hdot.setAttribute('cy',pt.y.toFixed(1));hdot.setAttribute('fill',pt.col);
      hov.setAttribute('opacity','1');
      stip.textContent='';
      const hd=el('div','spt-h');const dt=el('i');dt.style.background=pt.col;
      hd.append(dt,el('b',null,r.name));if(r.carrier)hd.appendChild(el('span','lab',r.carrier));
      const vr=el('div','spt-v');
      vr.append(el('span','dn','↓ '+r.down.toFixed(1)+' MB/s'),el('span','up','↑ '+(r.up?r.up.toFixed(1):'0.0')+' MB/s'));
      const ft=el('div','spt-f',when(r.t)+(r.mb?' · '+r.mb+' MB':'')+(r.auto?' · scheduled':''));
      stip.append(hd,vr,ft);
      stip.hidden=false;
      const pct=pt.x/W*100;stip.style.left=pct+'%';stip.classList.toggle('lf',pct>62);
    };
    const pick=e=>{const b=ssvg.getBoundingClientRect();
      const px=(e.clientX-b.left)/b.width*W,py=(e.clientY-b.top)/b.height*H;
      let best=null,bd=1e9;
      plotted.forEach(p=>{const dd=Math.hypot(p.x-px,(p.y-py)*0.75);if(dd<bd){bd=dd;best=p}});
      if(best)showPt(best)};
    ssvg.onpointermove=pick;ssvg.onpointerdown=pick;
    ssvg.onpointerleave=()=>{lastPt=null;hov.setAttribute('opacity','0');stip.hidden=true;applyHi(spCardHover&&!spPin?spCardHover:null)};
  };
  const fails=rows.filter(x=>x.error).slice(0,3);fails.forEach(x=>spc.appendChild(el('div','lab bad mt4',when(x.t)+' · '+x.name+': '+x.error)));
  g.appendChild(spc);
  v.appendChild(g);
  drawSpeed();
  if(window.ResizeObserver)new ResizeObserver(()=>{if(stc.clientWidth&&stc.clientWidth!==lastW)drawSpeed()}).observe(stc);
}

/* ================= SYSTEM ================= */
function cpuArcSpec(r){
  const cores=r.cpus?(r.cpus===1?'1 core':r.cpus+' cores'):'? cores';
  if(r.cpu_pct!=null&&r.cpu_pct>=0){
    const pct=Math.min(100,Math.max(0,r.cpu_pct));
    let tip='load '+r.load1.toFixed(2)+' on '+cores;
    if(r.wat_procs)tip+=' · tunnels '+r.wat_cpu_pct.toFixed(1)+'% ('+r.wat_mem_mb.toFixed(0)+' MB)';
    return{label:'cpu · '+cores,pct,text:pct.toFixed(0)+'%',title:tip};
  }
  return{label:'load · '+cores,pct:r.cpus?Math.min(100,r.load1/r.cpus*100):0,text:r.load1.toFixed(2),title:'1 min load average on '+cores};
}
function arc(label,pct,text,warn,title){
  const w=el('div','arc');if(title)w.title=title;const N=28;const svg=svgEl('svg',{viewBox:'0 0 120 70','aria-hidden':'true'});
  for(let i=0;i<N;i++){const a=Math.PI*(1-i/(N-1));const on=i/(N-1)<=pct/100+1e-9;const col=!on?'var(--line)':i/(N-1)>=warn/100?'var(--orange)':'var(--fg)';
    svg.appendChild(svgEl('line',{x1:60+52*Math.cos(a),y1:62-52*Math.sin(a),x2:60+43*Math.cos(a),y2:62-43*Math.sin(a),stroke:col,'stroke-width':2.6,'stroke-linecap':'round'}))}
  const t=el('div','arc-t');t.append(el('div','mid n',text),el('div','lab',label));w.append(svg,t);return w}
function setArc(w,pct,text,warn,label,title){
  if(!w)return;const ls=w.querySelectorAll('svg line');const N=ls.length;
  ls.forEach((l,i)=>{const on=i/(N-1)<=pct/100+1e-9;l.setAttribute('stroke',!on?'var(--line)':i/(N-1)>=warn/100?'var(--orange)':'var(--fg)')});
  const m=w.querySelector('.mid');if(m)m.textContent=text;
  if(label){const lb=w.querySelector('.lab');if(lb)lb.textContent=label}
  if(title!=null)w.title=title}
async function loadSystem(still){
  const v=$('#vSystem');if(!v.childElementCount)loading(v,'radar');
  const [b,al,jb,au,ov]=await Promise.all([api('backups'),api('alerts'),api('jobs'),api('audit'),api('overview')]);if(S.view!=='system')return;
  if(ov.ok)S.ov=ov.j;const h=S.ov.host;const latest=S.ov.latest;const stc=$('#stCard');v.classList.toggle('still',!!still);v.textContent='';const g=el('div','grid sysg');
  // vitals
  const vc=card('s2','This server',h.uptime_s?'up '+P.fmtDur(h.uptime_s):'');const arcs=el('div','arcs'),ca=cpuArcSpec(h);
  arcs.append(arc(ca.label,ca.pct,ca.text,85,ca.title),arc('memory',h.mem_pct,h.mem_pct.toFixed(0)+'%',90),arc('disk',h.disk_pct,h.disk_pct.toFixed(0)+'%',90));
  vc.appendChild(arcs);const kv=el('div','kvrow');
  const engVal=h.engine_mode==='single'?(h.daemon_stale?'single-daemon (restart needed)':'single-daemon'):'per-unit';
  [['clock',h.clock_synced?'synced':'not synced'],['address',h.ip||'–'],['engine',engVal],['two-factor',S.ov.twofa?'on':'off']].forEach(([k,x])=>{const d=el('div');d.append(el('span','lab',k),el('span','n'+((x==='not synced'||x==='off'||x.includes('restart'))?' warnc':''),x));kv.appendChild(d)});vc.appendChild(kv);g.appendChild(vc);
  // versions
  const vr=card('s2','Versions',latest?'latest release '+latest:'release check pending');const vl=el('div','vlist');
  const vrow=(name,ver,on)=>{const r=el('div','vrow');const behind=latest&&ver&&newer(latest,ver);r.append(el('i','kdot '+(on?(behind?'warn':'ok'):'off')),el('span','vn',name),el('span','n',ver?'v'+ver:'–'),el('span','lab',!on?'unreachable':behind?'update available':'up to date'));vl.appendChild(r)};
  vrow('this server',h.version,true);S.ov.kharej.forEach(k=>vrow(k.host,k.version,k.online));vr.appendChild(vl);vr.classList.add('vcard');
  const behind=latest?[h.version,...S.ov.kharej.filter(k=>k.online).map(k=>k.version)].filter(x=>x&&newer(latest,x)).length:0;
  const vt=el('div','tools vfoot');
  vt.append(btn(behind?'Update all ('+behind+')':'Update all','pri',()=>P.updateAll()),
    btn('Update this server','sec',()=>act('update',{title:'Update this server',confirm:'Downloads the latest release, checks its signature, swaps the binary and restarts the tunnels and this panel. Open connections drop for a few seconds.'})),
    btn('Check for updates','sec push',()=>act('update-check').then(r=>{if(!r)return;toast(newer(r.latest,r.here)?'v'+r.latest+' is out':'Up to date: v'+r.latest+' is the newest');loadSystem(true)})));
  vr.append(el('p','note',behind?'Update all does the exit servers first, then this one; the page reconnects by itself.':'Every server runs the newest release.'),vt);g.appendChild(vr);
  // the manager's server tools (4.0.3)
  // each tool is a row that says what it does, grouped like the tunnel page's actions
  const st=card('s2','Speed and access','engine mode, kernel tuning, auto tunnels, who may connect');
  const tool=(op,label,desc,confirm)=>{const r=el('button','btn arow');r.type='button';r.append(el('span','ar-n',label),el('span','ar-d',desc),el('i','ar-c'));
    r.onclick=()=>P.busy(r,act('server-tool',{body:{op},title:label,confirm,ok:'Start'}));return r};
  const tg=(title,rows)=>{const g2=el('div','ogrp');g2.appendChild(el('div','og-t',title));rows.forEach(x=>g2.appendChild(x));return g2};
  const sw=el('div','acts');
  const engRows=h.engine_mode==='single'?[
    h.daemon_stale&&tool('daemon-restart','Restart single-daemon','Running an older binary in memory — restart to apply the update','Restarts the single-daemon service so all tunnels load the new binary. Open connections drop for a few seconds.'),
    tool('daemon-reload','Reload configs','Scan for added, removed or changed tunnel configs without restarting running tunnels','Reloads the single-daemon configuration. Active tunnels stay connected.'),
    tool('daemon-off','Switch to per-unit services','Run each tunnel in its own isolated service instead of one shared process','Stops the single-daemon service and starts each enabled tunnel as its own service. Open connections drop for a few seconds.')
  ].filter(Boolean):[
    tool('daemon-on','Switch to single-daemon','Run all tunnels in one process — cuts RAM use by ~80%','Moves all enabled tunnels into one supervised process. Open connections drop for a few seconds; rolls back automatically if startup fails.')
  ];
  sw.append(tg('Engine mode',engRows),
    tg('Speed',[tool('boost','Kernel speed boost','BBR, 64 MB socket buffers and FQ on this server','Turns on BBR, 64 MB socket buffers and FQ on this server. Safe to run again; Undo puts the old values back.'),
      tool('boost-undo','Undo boost','Put the kernel settings back as they were','Puts the kernel settings back as they were before the boost.'),
      tool('optimize','Re-test auto tunnels','Test every auto tunnel now, as the night run does','Tests every auto tunnel again now, as the night run does, and switches where a carrier is clearly better.')]),
    tg('Who may connect',[tool('fw-on','Iran-only clients','Only Iranian addresses reach the client ports','Only Iranian addresses may connect to the client ports of this server. Others are dropped by the firewall.'),
      tool('fw-off','Allow every address','Remove the Iran-only rule from the client ports','Removes Iran-only rule from the client ports.')]));
  st.appendChild(sw);g.appendChild(st);stc.classList.add('s2');g.appendChild(stc);
  // backups
  const bk=card('s2','Backups','settings and keys of this server',btn('Back up now','pri',async()=>{if(await act('backups'))setTimeout(()=>loadSystem(true),1500)}));
  const tl=el('div','btl');const list=b.ok?b.j.backups:[];
  if(!list.length)tl.appendChild(el('div','empty','No backups yet. Schedule them in Settings, or back up now.'));
  list.forEach(x=>{const r=el('div','bt');r.append(el('i','bt-dot'+(x.auto?' auto':'')));const m=el('div','bt-m');m.append(el('span',null,when(x.t)),el('span','lab',(x.auto?'scheduled · ':x.name.startsWith('restore-')?'uploaded · ':'by hand · ')+P.fmtBytes(x.size)));
    const a=el('div','bt-a');a.append(btn('Download','sec',()=>askDownload('Download this backup','backups/'+enc(x.name)+'/download','It holds every tunnel key of this server.')),btn('Delete','sec danger',async()=>{if(await act('backups/'+enc(x.name)+'/delete',{confirm:'Delete this backup file?',danger:true,title:'Delete backup'}))loadSystem(true)}));
    r.append(m,a);tl.appendChild(r)});
  bk.appendChild(tl);
  const drop=el('label','drop');const fi=el('input');fi.type='file';fi.accept='.gz,.tgz,.wbk,application/gzip';const dt=el('div',null);dt.append(el('b',null,'Restore from a file'),el('span','lab','drop a .tar.gz or encrypted .wbk here, or click'));drop.append(fi,dt);
  drop.addEventListener('dragover',e=>{e.preventDefault();drop.classList.add('over')});drop.addEventListener('dragleave',()=>drop.classList.remove('over'));
  drop.addEventListener('drop',e=>{e.preventDefault();drop.classList.remove('over');if(e.dataTransfer.files[0])restore(e.dataTransfer.files[0])});fi.addEventListener('change',()=>{if(fi.files[0])restore(fi.files[0]);fi.value=''});
  bk.appendChild(drop);g.appendChild(bk);
  // alerts
  const ac=card('s2','Alerts');const af=el('div','afeed');const A=al.ok?al.j:{active:[],history:[]};
  A.active.forEach(a=>{const r=el('div','al on');r.append(el('i'),el('span',null,a.text),el('span','lab','since '+when(a.since)));af.appendChild(r)});
  A.history.slice(0,12).forEach(a=>{const r=el('div','al');r.append(el('i'),el('span',null,a.text),el('span','lab',when(a.since)+' – '+when(a.cleared)));af.appendChild(r)});
  if(!A.active.length&&!A.history.length)af.appendChild(el('div','empty','No alerts. Thresholds are in Settings.'));ac.appendChild(af);g.appendChild(ac);
  // jobs
  const jc=card('s4','Jobs','long actions, kept across restarts');const jl=el('div','jlist');(jb.ok?jb.j.jobs:[]).slice(0,12).forEach(j=>{const r=el('button','jrow');r.type='button';r.onclick=()=>openJob(j.id);r.append(pill({running:'p-slow',done:'p-up'}[j.state]||'p-down',j.state),el('span',null,j.title),el('span','lab',when(j.started)));jl.appendChild(r)});
  if(!jl.childElementCount)jl.appendChild(el('div','empty','No jobs yet.'));jc.appendChild(jl);g.appendChild(jc);
  // audit
  const auc=card('s4','Audit log','every change made in this panel');const pre=el('div','aud');(au.ok?au.j.rows:[]).slice(0,150).forEach(x=>{const r=el('div','au'+(x.result&&!/^(ok|accepted|job )/.test(x.result)?' err':''));r.append(el('span','lab',when(x.t)),el('span',null,x.user||'–'),el('span','lab',x.ip),el('b',null,x.action),el('span','n',x.target||''),el('span','lab',x.result||''));pre.appendChild(r)});
  if(!pre.childElementCount)pre.appendChild(el('div','empty','Nothing changed through the panel yet.'));auc.appendChild(pre);g.appendChild(auc);
  v.appendChild(g);
}
async function restore(f){
  if(f.size>8*1024*1024){toast('That file is too big for a settings backup.',true);return}
  const buf=new Uint8Array(await f.arrayBuffer());let bin='';for(let i=0;i<buf.length;i+=32768)bin+=String.fromCharCode.apply(null,buf.subarray(i,i+32768));const data=btoa(bin);
  const sealed=bin.startsWith('WATBK1');let pass='';
  if(sealed){const v=await ask('Encrypted backup',{fields:[{k:'p',label:'Passphrase',type:'password'}],ok:'Open'});if(!v)return;pass=v.p}
  const r=await api('restore/preview',{method:'POST',body:{data,passphrase:pass}});
  if(!r.ok){toast(r.j.error||'Not a backup of this server.',true);return}
  const body=el('div','rprev');const fs=r.j.files;const ch=fs.filter(x=>x.status!=='same');
  body.appendChild(el('p','note',ch.length?ch.length+' of '+fs.length+' files would change. Keys and tokens are compared but not shown.':'Nothing would change: the backup matches this server.'));
  fs.forEach(x=>{const d=el('details','rf '+x.status);const s=el('summary');s.append(el('span','rf-s',{new:'new',changed:'changed',same:'same',secret:'key changes'}[x.status]),el('span','n',x.file));d.appendChild(s);
    if(x.diff&&x.diff.length){const pre=el('pre','diff');x.diff.forEach(l=>{if(l.op===' '&&x.diff.length>30)return;const ln=el('span','d'+(l.op==='+'?'a':l.op==='-'?'r':'c'),l.op+' '+l.text+'\n');pre.appendChild(ln)});d.appendChild(pre)}
    if(x.status==='changed'||x.status==='new')d.open=ch.length<=3;body.appendChild(d)});
  if(r.j.kept.length)body.appendChild(el('p','note mt14','Not in the backup, left as they are: '+r.j.kept.join(', ')));
  const v=await ask('Restore '+f.name,{body,full:true,danger:true,ok:'Restore',text:''});
  if(!v)return;await act('restore',{body:{data,passphrase:pass,password:v.password,code:v.code}});
}

/* ================= SETTINGS ================= */
async function loadSettings2(){
  const box=$('#setMore');
  const [r,ss]=await Promise.all([api('settings'),api('settings/sessions')]);if(S.view!=='settings'||!r.ok)return;const j=r.j;box.textContent='';
  const g=el('div','grid g2');
  // access
  const acc=card('','Panel access','who reaches this page, and where');
  const f=(id,label,val,o={})=>{const w=el('div','fld');const l=el('label',null,label);l.htmlFor=id;const i=el(o.area?'textarea':'input');i.id=id;i.value=val;i.spellcheck=false;if(o.area)i.rows=3;if(o.mode)i.inputMode=o.mode;if(o.max)i.maxLength=o.max;w.append(l,i);if(o.after)w.appendChild(o.after);if(o.hint)w.appendChild(el('div','lab mt4',o.hint));return w};
  const dice=btn('Random free port','sec',async()=>{const x=await api('settings/random-port');if(x.ok&&x.j.port)$('#stPort').value=x.j.port});
  acc.append(f('stTitle','Page title, also the name in the 2FA app',j.title,{max:60}),f('stPath','Secret path',j.path),
    f('stPort','Port',String(j.port),{mode:'numeric',after:dice,hint:'10000-65535, never a common port. The panel restarts on the new port and the old one closes.'}),
    f('stAllow','Only these addresses may open it (IP or range per line, empty = anyone)',j.allow.join('\n'),{area:true,hint:'your address now: '+j.your_ip}));
  acc.appendChild(btn('Save','pri',async()=>{
    const body={title:$('#stTitle').value,path:$('#stPath').value.trim(),port:+$('#stPort').value,allow:$('#stAllow').value.split(/[\n,]+/).map(x=>x.trim()).filter(Boolean)};
    const x=await act('settings/panel',{method:'PUT',full:true,title:'Save panel access',body});if(!x)return;
    if(x.moved){const u=location.protocol+'//'+location.hostname+':'+x.port+'/'+x.path+'/';toast('The panel moved. Opening '+u);setTimeout(()=>{location.href=u},x.port_changed?5000:1200)}else toast('Saved')}));
  g.appendChild(acc);
  // certificate as four tiles
  const ce=card('','Certificate','what the browser is shown');const c=j.cert;
  const tiles=el('div','cetiles');[['self','Self-signed','made here, the browser warns once'],['owner','Your own','paste a PEM certificate and key'],['ca','Private CA','install once on your phone, valid only for this server'],['acme','ACME','Let\'s Encrypt, for a domain or this server\'s IP']].forEach(([k,t,d])=>{const b=el('button','cet'+(c.kind===k?' on':''));b.type='button';b.append(el('b',null,t),el('span','lab',d));b.onclick=()=>certPick(k);tiles.appendChild(b)});
  ce.appendChild(tiles);
  const ci=el('div','ceinfo');[['for',(c.names||[]).join(', ')||c.subject||'–'],['issued by',c.issuer||'–'],['expires',c.not_after?c.not_after.slice(0,10):'–']].forEach(([k,x])=>{const d=el('div','kv');d.append(el('span',null,k),el('span','n',x));ci.appendChild(d)});
  ci.appendChild(el('div','fp n','SHA-256 '+c.fingerprint));if(c.has_ca){const a=el('a','btn sec sm mt8','Download the CA');a.href='api/settings/ca.crt';a.download='panel-ca.crt';ci.appendChild(a)}
  ce.appendChild(ci);g.appendChild(ce);
  // alerts & schedules
  const al=card('','Alerts and schedules');const a=j.alerts;
  const num=(id,label,val,unit)=>{const w=el('div','numf');const l=el('label',null,label+(unit?' ('+unit+')':''));l.htmlFor=id;const st=el('div','stepper');const i=el('input');i.id=id;i.value=val;i.inputMode='decimal';
    const mk=(s,d)=>{const b=el('button','sbtn',s);b.type='button';b.setAttribute('aria-label',(d>0?'more ':'less ')+label);b.onclick=()=>{i.value=Math.max(0,(+i.value||0)+d)};return b};st.append(mk('−',-1),i,mk('+',1));w.append(l,st);return w};
  al.append(num('alLoss','Packet loss for 5 minutes above',a.loss,'%'),num('alDisk','Disk use above',a.disk,'%'),num('alRam','RAM use above',a.ram,'%'),
    num('alSpeed','Speed test every',a.speed_every,'hours, 0 = off'),num('alBackup','Backup every',a.backup_every,'hours, 0 = off'),num('alKeep','Scheduled backups kept',a.keep,''));
  al.appendChild(el('p','note','Also raised by themselves: a tunnel down, an exit server unreachable, a port at 90% of its quota, a new release, a scheduled speed test under half its usual, an expiring certificate, 10 failed sign-ins.'));
  al.appendChild(btn('Save','pri',async()=>{const n=id=>Number($(id).value);if(await act('settings/alerts',{method:'PUT',body:{loss:n('#alLoss'),disk:n('#alDisk'),ram:n('#alRam'),speedevery:n('#alSpeed'),backupevery:n('#alBackup'),keep:n('#alKeep')}}))toast('Saved')}));
  g.appendChild(al);
  // display and sessions
  const dc=card('','This browser');
  const tg=(id,label,on,fn)=>{const w=el('label','tog');const i=el('input');i.type='checkbox';i.id=id;i.checked=on;i.addEventListener('change',()=>fn(i));w.append(i,el('span','tg-k'),el('span',null,label));return w};
  dc.append(tg('stCal','Persian calendar for dates',cal()==='persian',i=>{store.set('cal',i.checked?'persian':'gregory');toast(i.checked?'Dates in the Persian calendar':'Dates in the Gregorian calendar')}),
    tg('stNotify','Browser notifications for new alerts',store.get('notify')==='1',async i=>{
      if(i.checked){if(!window.Notification){toast('This browser has no notifications.',true);i.checked=false;return}
        const p=await Notification.requestPermission();if(p!=='granted'){toast('The browser did not allow notifications (an untrusted certificate blocks them).',true);i.checked=false;return}}
      store.set('notify',i.checked?'1':'0')}));
  dc.appendChild(el('div','ch mt28')).appendChild(el('div','ct','Signed-in browsers'));
  (ss.ok?ss.j.sessions:[]).forEach(x=>{const row=el('div','sess');const ag=(x.agent||'').replace(/\(.*?\)/g,'').replace(/\s+/g,' ').trim();
    row.append(el('i','kdot '+(x.current?'ok':'off')),el('div','ss-m'));row.lastChild.append(el('span',null,(x.current?'this browser · ':'')+x.ip),el('span','lab',ag.slice(0,48)+' · '+when(Date.parse(x.seen)/1000)));
    if(!x.current)row.appendChild(btn('Sign out','sec',async()=>{if(await act('settings/sessions/'+x.id+'/drop'))loadSettings2()}));dc.appendChild(row)});
  g.appendChild(dc);
  box.appendChild(g);
}
async function certPick(k){
  const done=r=>{if(r&&r.cert){toast('The panel uses the new certificate now. Reload if the browser asks.');loadSettings2()}};
  if(k==='self')return done(await act('settings/cert/self',{title:'Back to the self-signed certificate'}));
  if(k==='ca')return done(await act('settings/cert/ca',{title:'Make the private CA',confirm:'Makes a CA that can only vouch for this server\'s own IPs, and a certificate from it. Download the CA afterwards and install it on your phone.'}));
  if(k==='owner'){const v=await ask('Use your own certificate',{fields:[{k:'cert',label:'Certificate (PEM)',area:true,rows:5},{k:'key',label:'Private key (PEM)',area:true,rows:5}],ok:'Use it'});if(!v)return;
    return done(await act('settings/cert',{body:v}))}
  if(k==='acme'){const ip=S.ov&&S.ov.host.ip||'';const v=await ask('Certificate from Let’s Encrypt',{text:'For '+(ip||'this server’s IP')+', unless you give a domain that points here. IP certificates last 6 days and renew by themselves. Port 80 opens for a few seconds during the check. If it fails, the current certificate stays.',fields:[{k:'domain',label:'Domain (optional)',ph:ip,hint:'Empty: this server’s IP'}],ok:'Get it'});if(!v)return;
    await act('settings/cert/acme',{body:v})}
}

/* ---------- Overview: speed test card ---------- */
// The matrix fills the card: one column per real run of the shown tunnel (download, scaled to their best), as many
// columns and rows as fit; Run test keeps it waving while the job measures.
let stRun=null,stDown=[];
function mxFit(box){return [Math.max(7,Math.floor((box.clientWidth+5)/14)),Math.max(4,Math.floor((box.clientHeight+5)/14))]}
function mxDraw(){const box=$('#mx');if(!box||stRun)return;const [n,rows]=mxFit(box);matrix(box,fillCols(stDown.slice(0,n).reverse(),n,rows),rows,false)}
let mxT=0;window.addEventListener('resize',()=>{clearTimeout(mxT);mxT=setTimeout(mxDraw,150)});
if(window.ResizeObserver&&$('#mx'))new ResizeObserver(()=>{clearTimeout(mxT);mxT=setTimeout(mxDraw,60)}).observe($('#mx'));
async function loadSpeedCard(){
  const box=$('#mx');if(!box||!S.ov)return;
  const iran=S.ov.tunnels.filter(t=>t.role==='Iran');const btn=$('#stBtn');
  $('#stCard').hidden=!iran.length;if(!iran.length)return;
  const r=await api('speedtests').catch(()=>null);const rows=r&&r.ok?r.j.rows:[];
  const name=(rows.find(x=>iran.some(t=>t.name===x.name))||{}).name||(iran.find(t=>t.active)||iran[0]).name;
  $('#stName').textContent=name;btn.dataset.name=name;
  if(stRun)return;
  const mine=rows.filter(x=>x.name===name&&x.down>0);const last=mine[0];
  stDown=mine.map(x=>x.down);mxDraw();
  const v=$('#stVal');v.textContent='';
  if(last){v.appendChild(split(last.down.toFixed(1),'MB/s'));$('#stLab').textContent='last run · '+P.fmtDur(Math.max(1,Math.round(Date.now()/1000-last.t)))+' ago';$('#stSub').textContent='↑ '+last.up.toFixed(1)+' MB/s · '+last.mb+' MB'+(last.auto?' · scheduled':'')}
  else{v.textContent='–';$('#stLab').textContent='no test yet';$('#stSub').textContent=''}
  btn.disabled=false;btn.textContent=last?'Run again':'Run test';
}
$('#stBtn').addEventListener('click',async()=>{
  const b=$('#stBtn');const name=b.dataset.name;if(!name||stRun)return;
  let r;try{r=await api('tunnels/'+enc(name)+'/speedtest',{method:'POST',body:{mb:10}})}catch(e){return}
  if(!r.ok||!r.j.job){toast(r.j.error||'Could not start the test.',true);return}
  stRun=r.j.job;b.disabled=true;b.textContent='Testing…';{const [n,rows]=mxFit($('#mx'));matrix($('#mx'),new Array(n).fill(null),rows,true)}$('#stVal').textContent='··';$('#stSub').textContent='';
  const t0=Date.now();
  const poll=async()=>{let j=null;try{const x=await api('jobs/'+stRun,{auth:true});if(x.ok)j=x.j}catch(e){}
    const lines=j?(j.log||[]):[];const down=lines.map(l=>/^down: ([\d.]+) MB\/s/.exec(l)).filter(Boolean).pop();
    $('#stLab').textContent=down?'download done · now upload':'measuring · '+Math.round((Date.now()-t0)/1000)+' s';
    if(down){const v=$('#stVal');v.textContent='';v.appendChild(split((+down[1]).toFixed(1),'MB/s'))}
    if(j&&j.state==='running'||!j){setTimeout(poll,1000);return}
    stRun=null;if(j.state!=='done')toast('Speed test failed: '+((lines.filter(l=>l.trim()).pop())||''),true);loadSpeedCard()};
  poll();
});

/* ---------- loading state: a waving dot matrix while a page fetches ---------- */
function loading(v,kind){v.textContent='';const c=el('section','card loadc');c.append(P.dm(kind||'rail',5,6),el('div','lab','loading'));v.appendChild(c)}

/* ---------- browser notifications ---------- */
const seenAlerts=new Set();let alertsPrimed=false;
function notifyAlerts(){
  const al=(S.ov&&S.ov.alerts)||[];
  if(alertsPrimed&&store.get('notify')==='1'&&window.Notification&&Notification.permission==='granted')al.forEach(a=>{if(!seenAlerts.has(a.key))try{new Notification(document.title,{body:a.text,tag:a.key})}catch(e){}});
  al.forEach(a=>seenAlerts.add(a.key));alertsPrimed=true;
}

/* ---------- view hooks ---------- */
let spLoaded=false;
P.onRender=()=>{notifyAlerts();if(S.view==='overview'&&!spLoaded){spLoaded=true;loadSpeedCard()}if(S.view==='tunnels'&&!S.drawer)renderTunnels(true);if(S.view==='kharej')renderKharejPage(true)};
P.onView=v=>{if(v==='overview')loadSpeedCard();if(v==='tunnels')renderTunnels();if(v==='kharej')renderKharejPage();if(v==='traffic')loadTraffic();if(v==='system'){loadSystem();loadSpeedCard()}if(v==='settings')loadSettings2()};
})();
