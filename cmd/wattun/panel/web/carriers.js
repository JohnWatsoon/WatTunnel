// The carriers in plain words, the carrier-test presets, and the two ways to choose: one carrier for a tunnel, or the
// rows of a test. A row is carrier/kind: d direct, c through Cloudflare, r reverse (the manager's own keys).
import {h,ico,btn,seg} from './ui.js';
/* key, name, what it is, group, kinds it can run as */
export const CAR=[
  ['tcp','TCP','fastest if it passes','Everyday','dr'],['tls','TLS','like a secure site','Everyday','dr'],['udp','UDP','quick, no handshake','Everyday','dr'],['icmp','Ping','if only ping passes','Everyday','dr'],
  ['wss','WebSocket TLS','like a web app','Web','dcr'],['h2','HTTP/2','like a modern site','Web','dr'],['grpc','gRPC','like a mobile app','Web','dcr'],['ws','WebSocket','plain, without TLS','Web','dr'],['h2c','HTTP/2 plain','without TLS','Web','dr'],
  ['udp-hop','UDP hop','changes its port','Raw','d'],['ptcp','Raw TCP','TCP, no connection','Raw','d'],['spray','Spray','over many ports','Raw','d'],['gre','GRE','what routers use','Raw','d'],['ipip','IPIP','IP inside IP','Raw','d'],
  ['gre-tcp','GRE + TCP','built by Linux, less CPU','Raw','d'],['ipip-tcp','IPIP + TCP','built by Linux, less CPU','Raw','d']];
const SHAPES=['sit','6to4','xfrm-ipsec','etherip','l2tpv3','fou-gre','gue-ipip','vxlan','geneve','dnscrypt-udp','ntp-direct','openvpn-dco','srtp-direct'];
const GROUPS=[['Everyday','the first ones to try'],['Web','looks like browsing'],['Raw','for routes that block ordinary traffic']];
export const carLabel=k=>(CAR.find(c=>c[0]===k)||[k,k])[1];
/* name, what is tested, how long */
export const PRESETS={normal:['Standard','Common ones, both ways','1 to 3 min'],quick:['Quick','The six that win most often','1 min'],direct:['Direct only','This server connects out','1 to 2 min'],reverse:['Reverse only','The exit server connects in','1 to 2 min'],web:['Looks like HTTPS','TLS, HTTP/2, gRPC','1 to 2 min'],nontcp:['Without TCP','Ping, UDP and raw carriers','2 to 4 min'],cdn:['Cloudflare only','Through your domain','1 min'],fast:['Anti-censor','Fake names on TCP and TLS','1 to 3 min'],anti:['Anti-censor, all','Every disguise there is','6 to 12 min'],extended:['Raw and shaped','Raw TCP, spray, GRE + TCP, 13 disguises','2 to 3 min'],all:['Everything','Every carrier, both ways','3 to 6 min']};
export const presetName=p=>p==='custom'?'your selection':PRESETS[p]?PRESETS[p][0].toLowerCase()+' test':'';
const mins=n=>n?Math.max(1,Math.round(n/3))+' min':'';
/* testPick({ext: raw and shaped too, rev, cdn, on}): the presets as tiles, and "Choose carriers" which opens the full list.
   .value() is the body of the request: {test} or {carriers} */
export function testPick(o={}){const ext=o.ext!==false;let cur=o.cur||'normal';const sel=new Set(['tcp/d','tls/d','udp/d','tcp/r','tls/r']),g=h('div.tps',{role:'group','aria-label':'Which test'}),more=h('div.cpw',{hidden:true}),box=h('div.tpk',null,g,more);let built=false;
  const ids=Object.keys(PRESETS).filter(k=>(ext||k!=='extended'&&k!=='all')&&!(o.rev===false&&k==='reverse')),T=new Map();
  const cnt=()=>{const e=T.get('custom');e.lastChild.textContent=cur==='custom'?sel.size+' ticked, about '+(mins(sel.size)||'0 min'):'Tick them yourself';if(o.on)o.on(cur)};
  const tile=(k,a,b,t)=>{const e=h('button.opt',{type:'button','aria-pressed':k===cur,onclick:()=>{cur=k;T.forEach((x,i)=>x.setAttribute('aria-pressed',i===k));if(k==='custom'&&!built){built=true;more.append(list())}more.hidden=k!=='custom';cnt()}},h('b',null,a,t&&h('em.n',null,t)),h('span',null,b));T.set(k,e);return e};
  g.append(...ids.map(k=>tile(k,...PRESETS[k])),tile('custom','Choose carriers','Tick them yourself'));
  function list(){const cells=[],mk=(k,l)=>{const c=h('button.ckb',{type:'button',role:'checkbox','aria-checked':sel.has(k),'aria-label':l,onclick:()=>{sel.has(k)?sel.delete(k):sel.add(k);paint()}},ico('check'));cells.push([k,c]);return c};
    const paint=()=>{cells.forEach(([k,c])=>c.setAttribute('aria-checked',sel.has(k)));cnt()};
    const col=(kind,l)=>h('button.lk',{type:'button','aria-label':'Tick or clear the column '+l,onclick:()=>{const ks=cells.map(c=>c[0]).filter(k=>k.split('/')[1]===kind),all=ks.every(k=>sel.has(k));ks.forEach(k=>all?sel.delete(k):sel.add(k));paint()}},l);
    const line=([k,n,d,,kinds])=>{const id=k==='udp-hop'?'udp/d/hop':k+'/d';return h('div.cpr',null,h('span',null,h('b',null,n),h('span.dim',null,d)),mk(id,n+' direct'),kinds.includes('r')&&o.rev!==false?mk(k+'/r',n+' reverse'):h('i'),kinds.includes('c')?mk(k+'/c',n+' through Cloudflare'):h('i'))};
    const rows=CAR.filter(c=>ext||!['ptcp','spray','gre-tcp','ipip-tcp'].includes(c[0])).map(line);if(ext)rows.push(h('div.cpr.cph',null,h('span.mut',null,'Disguises'),h('i'),h('i'),h('i')),...SHAPES.map(k=>line([k,k,'','','d'])));
    return h('div.cpl',null,h('div.cpr.cph.top',null,h('span.mut',null,'Carrier'),col('d','Direct'),o.rev===false?h('i'):col('r','Reverse'),col('c','Cloudflare')),h('div.cps',null,rows))}
  cnt();box.value=()=>cur==='custom'?{carriers:[...sel]}:{test:cur};box.name=()=>cur;
  box.wrong=()=>cur==='custom'&&!sel.size?'Tick at least one carrier to test':'';box.needsDomain=()=>cur==='cdn'||cur==='custom'&&[...sel].every(k=>k.endsWith('/c'));return box}
/* carrierPick({rev, car, here, far, on(rev, car)}): the direction as two drawings, then the carriers by what they look like */
export function carrierPick(o){let rev=!!o.rev,car=o.car||'tls';const dirs=h('div.dirs',{role:'group','aria-label':'Direction'}),say=h('p.hint'),list=h('div.cgs');
  const can=c=>!rev||c[4].includes('r')&&c[0]!=='icmp'; /* the panel cannot create a reverse ping tunnel, only test it */
  const dir=(r,n,d)=>h('button.opt.dir',{type:'button','aria-pressed':r===rev,onclick:()=>{rev=r;if(!can(CAR.find(c=>c[0]===car)))car='tcp';paint()}},h('span.dwg'+(r?'.r':''),{'aria-hidden':'true'},h('i'),h('u'),h('i')),h('b',null,n),h('span',null,d));
  const paint=()=>{const kb=document.activeElement,ld=dirs.contains(kb),lc=list.contains(kb);dirs.replaceChildren(dir(false,'Direct',o.here+' connects to '+o.far),dir(true,'Reverse',o.far+' connects to '+o.here));say.textContent=rev?'For routes where '+o.here+' cannot reach out, or where the way back is faster.':'The usual choice.';
    list.replaceChildren(...GROUPS.map(([g,d])=>{const L=CAR.filter(c=>c[3]===g&&can(c));return L.length?h('div.cg',null,h('p.cgl',null,g,h('span.dim',null,d)),h('div.cgr',null,L.map(c=>h('button.opt.ca',{type:'button','aria-pressed':c[0]===car,onclick:()=>{car=c[0];paint()}},h('b',null,c[1]),h('span',null,c[2]))))):null}).filter(Boolean));const f=ld?dirs:lc?list:null;if(f)f.querySelector('[aria-pressed=true]')?.focus({preventScroll:true});o.on(rev,car)};
  paint();return h('div',null,dirs,say,list)}
