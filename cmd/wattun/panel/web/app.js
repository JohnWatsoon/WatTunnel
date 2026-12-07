// The panel front end. Plain JS, no build step, embedded in the binary. No product name in this file: it is
// served before sign-in (the command name arrives with /api/me).
(function(){
"use strict";
/* ---------- geography (coarse, for dot rendering) ---------- */
function inPoly(x,y,p){let c=false;for(let i=0,j=p.length-1;i<p.length;j=i++){const xi=p[i][0],yi=p[i][1],xj=p[j][0],yj=p[j][1];if((yi>y)!==(yj>y)&&x<(xj-xi)*(y-yi)/(yj-yi)+xi)c=!c}return c}
const WATER=[
 [[-12,12],[-12,66],[12,66],[10,63.5],[5,62],[5,58.5],[7,58],[8,57],[8.5,55.5],[8.5,54],[5,53.3],[4,52],[2,51],[1.5,50.2],[-1.5,49.7],[-4.8,48.4],[-2.3,47],[-1.3,46],[-1.6,43.4],[-8,43.7],[-9.3,43],[-8.9,38.7],[-9,37],[-6.3,36.5],[-5.6,36],[-6,35.7],[-9.5,32.5],[-9.8,30],[-12,27.5]],
 [[-5.6,36],[-4.5,36.7],[-2,36.8],[0,38.5],[0.2,39.5],[-0.3,39.5],[0.8,41],[3.2,41.9],[3,43.3],[5,43.4],[7.5,43.8],[9,44.4],[10.3,43.5],[12,42],[14,41],[15.7,40],[16,38],[15.6,38],[17,39],[18.5,40.2],[17,41],[16,41.9],[14,42.5],[13.6,43.6],[12.3,44.5],[12.5,45.5],[13.7,45.7],[15,44.8],[16.5,43.5],[18.5,42.4],[19.5,41.8],[19.4,40.4],[21,38.5],[21.5,37],[22.5,36.4],[23,37.5],[23,38.2],[24,38.2],[22.8,40.5],[24,40.8],[26,40.8],[26.2,40.1],[27,38.5],[27.3,37],[28,36.7],[30.5,36.6],[32,36.3],[34,36.8],[36,36.8],[35.9,35.5],[35.6,34.5],[35,33],[34.5,31.5],[32.3,31.3],[30,31.5],[25,31.9],[23,32.6],[20,32],[19.5,30.3],[15.5,31.5],[13,32.8],[11,33.3],[10.2,34.3],[11,35.2],[10.4,36.9],[9.7,37.3],[8,36.9],[3,36.8],[-1,35.6],[-2.2,35.1],[-5.3,35.9]],
 [[27.5,42],[28,43.5],[29.6,45.2],[30.7,46.5],[32,46.2],[33.5,46],[33,45.3],[32.5,45.4],[33.5,44.4],[35.5,45],[36.5,45.3],[38,47],[39.3,47.1],[38,46],[37.5,44.7],[39.8,43.4],[41.6,41.6],[40,41],[36,41.7],[33,42],[29,41.2],[28,41.6]],
 [[47,44.5],[47.5,45.6],[49,46.6],[51.4,47],[53,46.6],[53.1,45.2],[51.3,44.6],[51,43.2],[52.7,42],[53,40.5],[53.8,40],[53.9,38],[53.9,37],[51.5,36.7],[50.2,37.4],[49,38],[48.9,38.9],[49.5,40.3],[48.5,41.9],[47.5,43]],
 [[32.5,29.9],[34.5,29.5],[35,28],[36.5,26],[39,21.5],[41,18],[42.5,15.5],[43.3,12.7],[45,12.8],[48.5,14],[52,15.6],[55,17.2],[57,18.8],[58.5,20.5],[59.8,22.5],[58.8,23.6],[57,24],[56.4,24.8],[56.3,26.2],[55.5,25.5],[54.5,24.2],[52,24],[51.6,24.6],[51.5,25.9],[50.8,24.8],[50.2,25.8],[50,26.5],[49.4,27],[48.5,28.4],[48,29.5],[48.5,30],[49.6,30],[50.5,29],[51.5,27.9],[53.5,26.8],[54.8,26.5],[56.2,27.1],[57,25.7],[61.5,25.1],[64,25.3],[66.5,25.4],[67.3,24.7],[68.5,23.5],[70.3,22.5],[72.7,21],[73,19],[73.5,15.5],[74.5,13],[75,12],[43,12],[43,12.6],[41.5,14.5],[39.5,15.8],[38.5,18],[37.3,21],[36.8,22],[35.6,23.9],[34.6,26.2],[33.5,27.6],[32.6,29.9]],
 [[10.5,54.3],[13,54.2],[14.2,53.9],[18.5,54.7],[21.2,55.2],[21,56.8],[22,57.5],[24.3,57.2],[23.5,58.5],[23.5,59.3],[28,59.6],[30,60],[28.5,60.6],[22.5,60.1],[21.5,61],[21.5,63],[25,65],[22,65.8],[21,64.5],[17.5,62.5],[17.5,61],[18.8,59.8],[18.5,59],[16.5,57.5],[16,56.2],[14.2,55.4],[12.8,55.9],[12.5,56.5],[11.8,57.6],[11,58.8],[10.5,59.4],[9.5,58.9],[8,58],[8.1,57],[8.6,57.1],[10.3,57.6],[10.5,56.5],[10,55.5],[10.5,54.6]]
];
const LANDX=[
 [[-5.7,50],[-3,50.6],[1.4,51.2],[1.7,52.7],[0,53.5],[-1.5,55],[-2,56],[-1.8,57.6],[-3.5,58.6],[-5,58.6],[-6.2,57.5],[-5.6,55.5],[-4.8,54.8],[-3.2,54.6],[-3,53.4],[-4.6,53.3],[-4.2,52.3],[-5.2,51.8],[-3.2,51.4],[-4.5,51.1]],
 [[-6,52],[-6.2,53.4],[-5.6,54.5],[-7,55.3],[-8.3,55.1],[-10,54.2],[-9.8,53],[-10.3,51.8],[-8.3,51.6]],
 [[12.4,38],[15.6,38.3],[15.1,36.7],[12.4,37.6]],[[8.4,41],[9.6,41],[9.6,39.1],[8.4,39]],[[8.5,43],[9.5,43],[9.5,41.4],[8.6,41.4]],
 [[23.5,35.6],[26.3,35.3],[26,35],[23.6,35.2]],[[32.3,35],[34.6,35.6],[33.9,34.6],[32.4,34.7]]
];
const IRAN=[[44,39.5],[48,38.5],[49,38],[51.5,36.8],[54,37.3],[57,38],[60.5,36.6],[61.2,35.6],[60.5,33.5],[61.5,31.3],[63,29.5],[61.5,25.2],[57.3,25.7],[54.5,26.6],[51.5,27.9],[48.6,30],[48,31],[46,33],[45.5,34.5],[44.5,37.2]];
// Outside the detailed Europe / Middle East box: coarse continent outlines, enough for a world-wide dot map.
const WORLD=[
 [[-168,66],[-162,70],[-156,71.3],[-141,69.6],[-128,70],[-115,68.5],[-95,68],[-85,69.5],[-80,63],[-94,59],[-92,57],[-82,55],[-79,52],[-77,60],[-70,59],[-64,60],[-61,56],[-55,52],[-60,47],[-66,45],[-70,43],[-70,41.5],[-74,40.5],[-76,38],[-75.5,35.5],[-81,31.5],[-80,27],[-80.4,25.2],[-82,26.5],[-83,29.5],[-85,30],[-89,30.2],[-91,29.5],[-94,29.5],[-97.3,27.5],[-97.5,25],[-97.7,22],[-96,19],[-94.5,18.2],[-91,18.8],[-90.5,21],[-87,21.5],[-88,17],[-88.5,15.8],[-84,15.9],[-83.5,11],[-81.5,9],[-79.5,9.5],[-77.5,8.5],[-78,7],[-80,7.5],[-81.5,8],[-83.5,8.4],[-85.7,11],[-87.5,13],[-91,13.9],[-94.5,16],[-96.5,15.7],[-100,17],[-105.5,20.5],[-105.5,23],[-109.5,25.5],[-112.5,29],[-114.5,31],[-113,29],[-110,23],[-112,24.5],[-114,27.5],[-115,30],[-117,32.5],[-120.5,34.5],[-122.5,37.5],[-124.3,40.5],[-124,46],[-124.7,48.4],[-123,49],[-127,50.5],[-130,54.5],[-133,57],[-137,58.5],[-142,60],[-146,61],[-150,59.5],[-154,57.5],[-158,56],[-163,54.7],[-158,58.5],[-162,60],[-165,62.5],[-164,64.5],[-168,65.5]],
 [[-77.5,8.5],[-72,12],[-68,10.6],[-62,10.7],[-60,8.5],[-57,6],[-52,5],[-50,1.5],[-48,-1],[-44,-2.5],[-39,-3.5],[-35,-5.5],[-35,-9],[-39,-13.5],[-39.5,-18],[-41,-22],[-44.5,-23.2],[-48.5,-26],[-48.7,-28.5],[-52,-32],[-54,-34.8],[-57.5,-35],[-57.5,-38],[-62,-39],[-62.5,-41],[-65,-42],[-63.5,-42.8],[-65,-45],[-67.5,-46.5],[-66,-48],[-69,-50.5],[-68.5,-52.5],[-71,-54],[-74.5,-52],[-75.5,-48],[-74,-44],[-73.5,-40],[-73.5,-37],[-71.5,-32],[-71.4,-28],[-70.4,-23],[-70.2,-18.4],[-75,-15.5],[-77,-12],[-79.5,-7.5],[-81.2,-5],[-80,-2],[-80.5,0.5],[-78.8,1.5],[-77.5,4],[-77.4,7]],
 [[-17,21],[-16.5,14.7],[-17.5,14.7],[-15,11],[-13,8],[-10.5,6.3],[-7.5,4.4],[-3,5],[1.5,6.2],[4.5,6.3],[6,4.3],[8.5,4.5],[9.5,3.5],[9.5,-1],[11.8,-4.5],[13.2,-9],[11.8,-16.5],[14.5,-22.5],[15.3,-27],[18.4,-34.2],[20,-34.8],[25.5,-34],[28,-33],[31,-29.5],[32.8,-26],[35.5,-24],[35.4,-21.5],[34.8,-19.8],[39.2,-16],[40.5,-10.5],[39.3,-7],[39.2,-4.7],[41.5,-1.5],[43.5,1.5],[47,4.5],[49.5,8],[51.2,11.8],[48,11.2],[44.5,10.4],[43.3,11.6],[42.7,13],[41,15],[39,15],[32,15],[0,15],[-17,15]],
 [[49.3,-12],[50.4,-15.5],[47.2,-24.9],[45.2,-25.5],[43.7,-21.5],[44.2,-16.3],[46.5,-15.5],[48.7,-13.3]],
 [[75,66],[75,72],[80,73],[88,75.5],[100,77.5],[105,77.5],[113,73.5],[128,72.5],[140,72.5],[150,71.5],[160,70],[170,70],[180,69],[180,65],[178,64.5],[174,61.5],[164,60],[163,57],[156.5,51],[156,57.5],[160,61.5],[154,59.3],[142,59.3],[137,54],[141,52],[140.5,48.5],[135,43.5],[132,43],[129.5,41],[129.5,37],[129,35],[126.5,34.5],[126.5,37.5],[125,39.5],[121.5,40],[122,40.5],[119,39.2],[118,38],[121,37],[119.5,35],[121,32.5],[122,30],[120,26],[116.5,22.8],[113.5,22.2],[110,21],[109.7,18.5],[108,21.5],[106,20],[106.5,17],[109,13],[109,11.5],[105,8.6],[103,10.5],[100.5,13.5],[100,12],[99.5,9],[100.5,7],[102,6.2],[103.5,4],[103.5,1.4],[101,2.5],[98,8],[98.5,10.5],[97.7,16],[95,15.8],[94,18],[92,21.5],[90,22],[88.5,21.7],[86.5,20],[85,19],[82.3,16.6],[80.2,13.5],[80,9.5],[77.5,8],[76.5,9],[75,12]],
 [[12,66],[15,68],[18,69.8],[23,70.8],[28,71],[31,70],[40,68],[44,68.5],[53,68.5],[60,69.8],[68,69],[69,72.5],[73,72.5],[75,72],[75,66]],
 [[79.8,9.8],[81.8,7.5],[81.2,6],[80,6],[79.7,8]],
 [[130,31],[131.5,31.5],[132,33.5],[135,33.5],[137,34.5],[139.8,35],[141,37],[142,39.5],[141.5,41.4],[140,41.5],[140,40],[139.5,38],[137,37],[136,36],[133,35.5],[131,34.3],[129.7,33.2]],
 [[140,41.5],[141.2,41.8],[143.5,42],[145.5,43.3],[144.5,44],[141.8,45.5],[141.5,43.3],[140,42.6]],
 [[120,18.5],[122.3,18.5],[122,16],[124,13],[126,9],[125.5,6],[122,7],[123,10],[120,15]],
 [[109,1.5],[109.7,-1],[110.5,-3],[114.5,-4],[116.5,-3.5],[118,1],[119,5],[117,7],[115.5,5],[113,3.2],[111,1.8]],
 [[95.3,5.6],[97.5,5.2],[100.5,2],[104,-1],[106,-3],[105.7,-5.8],[104.5,-5.8],[102,-4],[100.5,-1],[98.5,2]],
 [[105.2,-6.8],[106,-5.9],[108.5,-6.3],[111,-6.4],[114.5,-7.7],[114.4,-8.7],[110.7,-8.2],[106.5,-7.4]],
 [[131,-1.5],[134,-0.8],[138,-1.5],[141,-2.6],[145.7,-5.3],[147.5,-6.2],[150.5,-10.5],[147,-10],[144,-7.8],[141,-9],[138,-8],[137.7,-5],[135,-4.4],[132,-2.8]],
 [[113.5,-22],[114,-26.5],[115,-30],[115,-33.5],[117.8,-35.1],[123.5,-33.9],[126,-32.3],[131,-31.5],[134.2,-32.6],[135.9,-34.9],[137.7,-32.6],[137.5,-35.2],[140,-37.7],[143.5,-38.8],[146.3,-39.1],[150,-37.5],[151.2,-33.9],[153.2,-30],[153,-25],[150.8,-22.5],[146.3,-18.9],[145.3,-14.9],[143.5,-14],[142.5,-10.7],[141.5,-13.5],[141.6,-17],[140,-17.7],[135.8,-14.8],[136.8,-12.1],[132.6,-11.5],[131,-12.2],[129.5,-15],[126.5,-14],[122.2,-17.4],[121,-19.6],[117,-20.6]],
 [[144.6,-40.7],[148.3,-40.9],[148,-43.2],[146,-43.6]],
 [[172.7,-34.4],[174.4,-36.4],[175.9,-37.4],[178.5,-37.7],[176.9,-39.6],[174.9,-41.4],[173,-40.5],[172.7,-43.4],[171,-44.5],[169,-46.6],[166.5,-46],[168,-44],[170.8,-42.5],[172.2,-40.6],[173.9,-39.2],[174.6,-36.9]],
 [[-73,78.3],[-66,81],[-50,82.5],[-30,83.5],[-20,82],[-18,77],[-20,72],[-22,70],[-30,68.2],[-40,65],[-43,60],[-48,61],[-52,65],[-54,68.5],[-56,72.5],[-62,76],[-70,77]],
 [[-24,65.5],[-22,66.4],[-16,66.5],[-13.5,65.2],[-14.5,64.4],[-18,63.4],[-22.6,63.8]],
 [[-62,66.5],[-65,63],[-72,62.5],[-78,64.5],[-73,68],[-80,70],[-90,73.5],[-80,73.8],[-70,71],[-64,68]],
 [[-125,72],[-115,73.5],[-105,73],[-96,72],[-90,76],[-80,77],[-70,79],[-62,82],[-80,83],[-95,81.5],[-100,78],[-110,77.8],[-120,76],[-125,74.5]],
 [[-85,21.8],[-82,23.2],[-77,22.2],[-74.2,20.2],[-77.5,19.8],[-81,21.5]],
 [[-74.4,18.4],[-72.8,19.9],[-69,19.7],[-68.4,18.6],[-71,18.1]]
];
function isLand(lon,lat){
  if(lon>=-12&&lon<=75&&lat>=12&&lat<=66) return !WATER.some(p=>inPoly(lon,lat,p))||LANDX.some(p=>inPoly(lon,lat,p));
  if(lat<-63) return true;
  return WORLD.some(p=>inPoly(lon,lat,p));
}
function hash(a,b){const s=Math.sin(a*127.1+b*311.7)*43758.5453;return s-Math.floor(s)}

/* ---------- places ---------- */
// Positions come from the server's IP-location cache (overview.geo, keyed by address). An address it could not
// place yet falls back: this server to Tehran only when it is an entry (Iran) server, else to Europe; a Kharej
// server to a European anchor in pairing order. A fresh server with no tunnel is not an Iran server: it used to
// light up Iran while its place was still being looked up (field report 2026-12-05).
const IRAN_LL=[51.4,35.7];
const ANCHORS=[[8.7,50.1],[24.9,60.2],[4.9,52.4],[2.35,48.9],[13.4,52.5],[-0.1,51.5],[16.4,48.2],[18.1,59.3]];
const C_OK='62,224,138',C_BAD='255,93,98',C_IR='154,140,255';
function regionOf(lon,lat){return inPoly(lon,lat,IRAN)?1:0}
function places(){
  const ov=S.ov;const geo=ov.geo||{};const g=geo[ov.host.ip];
  // not placed yet: an entry server falls back to Tehran, anything else to the first European anchor
  const ir=ov.host.role==='iran'||(!ov.host.role&&ov.tunnels.some(t=>t.role==='Iran'));
  const me={ll:g?[g.lon,g.lat]:ir?IRAN_LL:ANCHORS[0],city:g?(g.city||g.cc):'',cc:g?g.cc:(ir?'IR?':''),known:!!g};
  const kh=ov.kharej.map((k,i)=>{const q=geo[k.host];return {k,ll:q?[q.lon,q.lat]:ANCHORS[i%ANCHORS.length],city:q?(q.city||q.cc):'',cc:q?q.cc:'',known:!!q}});
  return {me,kh};
}
// an exit server's name line: its city when the location cache knows it, else its address
function flaps(k,cls){const q=(S.ov.geo||{})[k.host];const city=q&&q.city?q.city:'';
  const fl=el('div','kname '+(cls||''),city||k.host);fl.dataset.city=city;return fl}
/* ---------- small helpers ---------- */
const $=(s)=>document.querySelector(s);
const RM=matchMedia('(prefers-reduced-motion: reduce)').matches;
function el(tag,cls,text){const e=document.createElement(tag);if(cls)e.className=cls;if(text!=null)e.textContent=text;return e}
/* ---------- icons: one line set (lucide geometry, 24 grid, 1.5 stroke), picked from the button's label ---------- */
const ICO={sun:['M12 4V2M12 22v-2M4 12H2M22 12h-2M5.6 5.6 4.2 4.2M19.8 19.8l-1.4-1.4M5.6 18.4l-1.4 1.4M19.8 4.2l-1.4 1.4','M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8z'],moon:['M20 14.5A8 8 0 0 1 9.5 4 8 8 0 1 0 20 14.5z'],play:['M7 4.5v15l12-7.5z'],stop:['M7 7h10v10H7z'],restart:['M20 12a8 8 0 1 1-2.34-5.66','M20 4v5h-5'],
  rotate:['M4 12a8 8 0 1 0 2.34-5.66','M4 4v5h5'],key:['M2.5 15.5a5 5 0 1 0 10 0a5 5 0 1 0-10 0','m11 12 9.5-9.5','m16.5 6.5 3 3','m19 4 2 2'],
  trash:['M4 7h16','M9 7V4.5h6V7','M6.5 7l1 13h9l1-13','M10 11v5.5','M14 11v5.5'],plus:['M12 5v14','M5 12h14'],
  down:['M12 4v11','m7 10.5 5 5 5-5','M5 20h14'],up:['M12 20V9','m7 13.5 5-5 5 5','M5 4h14'],box:['M3.5 4.5h17v4h-17z','M5 8.5v11h14v-11','M10 12.5h4'],
  pulse:['M3 12h4l3-7 4 14 3-7h4'],list:['M9 6h11','M9 12h11','M9 18h11','M4.5 6h.01','M4.5 12h.01','M4.5 18h.01'],
  gauge:['M12 14.5l4.5-4.5','M3.8 18.5a9.5 9.5 0 1 1 16.4 0'],copy:['M9 9h11v11H9z','M5 15H4V4h11v1'],
  eye:['M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z','M9.5 12a2.5 2.5 0 1 0 5 0a2.5 2.5 0 1 0-5 0'],
  x:['M18 6 6 18','M6 6l12 12'],check:['M20 6.5 9 17.5l-5-5'],arrow:['M5 12h14','m13 6 6 6-6 6'],
  unlink:['M9 17H7a5 5 0 0 1 0-10h2','M15 7h2a5 5 0 0 1 3.9 8.1','M8 12h3','M3 3l18 18'],
  power:['M12 3v9','M17.7 6.3a8 8 0 1 1-11.4 0'],pen:['M16.5 4.5a2.1 2.1 0 1 1 3 3L8 19l-4 1 1-4z'],
  share:['M5 12v7.5h14V12','M12 3v12','m8 7 4-4 4 4'],link:['M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1','M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1'],
  shield:['M12 21s7.5-3.5 7.5-9.5V5.5L12 3 4.5 5.5v6C4.5 17.5 12 21 12 21z'],
  grid:['M5 4h4a1 1 0 0 1 1 1v4a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V5a1 1 0 0 1 1-1z','M15 4h4a1 1 0 0 1 1 1v4a1 1 0 0 1-1 1h-4a1 1 0 0 1-1-1V5a1 1 0 0 1 1-1z','M5 14h4a1 1 0 0 1 1 1v4a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1v-4a1 1 0 0 1 1-1z','M15 14h4a1 1 0 0 1 1 1v4a1 1 0 0 1-1 1h-4a1 1 0 0 1-1-1v-4a1 1 0 0 1 1-1z'],
  route:['M3 19a3 3 0 1 0 6 0a3 3 0 1 0-6 0','M9 19h8.5a3.5 3.5 0 0 0 0-7h-11a3.5 3.5 0 0 1 0-7H15','M15 5a3 3 0 1 0 6 0a3 3 0 1 0-6 0'],
  globe:['M2.5 12a9.5 9.5 0 1 0 19 0a9.5 9.5 0 1 0-19 0','M2.5 12h19','M12 2.5a14.5 14.5 0 0 1 0 19a14.5 14.5 0 0 1 0-19z'],
  bars:['M3.5 3.5v15a2 2 0 0 0 2 2h15','M18 16.5V9','M13 16.5V5.5','M8 16.5v-3'],
  server:['M5 3.5h14a2 2 0 0 1 2 2v3a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-3a2 2 0 0 1 2-2z','M5 13.5h14a2 2 0 0 1 2 2v3a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-3a2 2 0 0 1 2-2z','M7 7h.01','M7 17h.01'],
  sliders:['M20 7h-9','M14 17H4','M14 17a3 3 0 1 0 6 0a3 3 0 1 0-6 0','M4 7a3 3 0 1 0 6 0a3 3 0 1 0-6 0'],
  github:['M15 21.5v-3.8a4.4 4.4 0 0 0-1-3.2c3 0 6-2 6-5.5a5.4 5.4 0 0 0-1-3.5 4.6 4.6 0 0 0 0-3.5s-1 0-3 1.5a10.3 10.3 0 0 0-8 0C6 2 5 2 5 2a4.6 4.6 0 0 0 0 3.5A5.4 5.4 0 0 0 4 9c0 3.5 3 5.5 6 5.5a4.4 4.4 0 0 0-1 3.2v3.8','M9 18c-4.5 2-5-2-7-2'],
  chev:['m6 9 6 6 6-6'],
  logout:['M9 20.5H5.5a2 2 0 0 1-2-2v-13a2 2 0 0 1 2-2H9','m16 16.5 4.5-4.5L16 7.5','M20.5 12H9'],refresh:['M20 12a8 8 0 0 1-14.3 4.9','M4 12a8 8 0 0 1 14.3-4.9','M18 3v4.5h-4.5','M6 21v-4.5h4.5']};
function ico(n){const ns='http://www.w3.org/2000/svg',s=document.createElementNS(ns,'svg');s.setAttribute('viewBox','0 0 24 24');s.setAttribute('class','ico i-'+n);s.setAttribute('aria-hidden','true');
  ICO[n].forEach(d=>{const p=document.createElementNS(ns,'path');p.setAttribute('d',d);s.appendChild(p)});return s}
// first match wins: the specific labels before the generic verbs
const ICO_BY=[[/^find best|^iran-only|^allow every/i,'shield'],[/^tune|^auto tune|^kernel|^undo boost/i,'sliders'],[/^reset traffic/i,'refresh'],[/^re-test auto/i,'refresh'],[/^diagnose/i,'pulse'],[/^move ports/i,'route'],[/^re-?test/i,'refresh'],[/^roll ?back/i,'restart'],[/^back ?up/i,'box'],[/^limit/i,'gauge'],[/^ports/i,'pen'],[/^csv$/i,'down'],[/^random/i,'refresh'],[/^reset quota/i,'refresh'],[/^forget/i,'unlink'],[/^run a test/i,'gauge'],[/^(run test|run again|speed|test)/i,'gauge'],[/^(start|resume|turn on)/i,'play'],[/^restart/i,'restart'],[/^(stop|turn off|pause)/i,'stop'],
  [/key/i,'key'],[/^(rotate|new pairing)/i,'rotate'],[/^remove kharej|^remove$|^forget|^unpair/i,'unlink'],[/^(delete|remove|clear)/i,'trash'],
  [/^(new|add|set up)/i,'plus'],[/^update status/i,'pulse'],[/^(update|install|download)/i,'down'],[/^(backup|export)/i,'box'],
  [/^(restore|upload|import)/i,'up'],[/^(audit|log|journal|history)/i,'list'],[/^copy/i,'copy'],[/^(show|hide|reveal)/i,'eye'],
  [/^(close|cancel|dismiss)/i,'x'],[/^(sign out)/i,'power'],[/token|qr/i,'share'],[/^(edit|change|rename|move)/i,'pen'],
  [/^(bond|use)/i,'link'],[/^pick/i,'list'],[/^(refresh|reload|retry|re-?measure)/i,'refresh'],[/cert|2fa|two-factor/i,'shield'],
  [/^(save|apply|done|confirm|verify|ok|yes)/i,'check'],[/^(open|go|continue|next|details|why)/i,'arrow']];
function decorate(b){if(b.querySelector(':scope>svg.ico'))return;const t=b.textContent.trim();if(!t)return;
  const m=ICO_BY.find(([re])=>re.test(t));if(!m)return;b.prepend(ico(m[1]));
  if(b.classList.contains('ic')){b.setAttribute('aria-label',t);b.title=t}}
// every .btn, now and later (labels change after a run, rows re-render): decorate on any change
new MutationObserver(ms=>{for(const m of ms){const t=m.target;if(t.nodeType===1&&t.classList.contains('btn'))decorate(t);
  m.addedNodes.forEach(n=>{if(n.nodeType!==1)return;if(n.classList.contains('btn'))decorate(n);n.querySelectorAll&&n.querySelectorAll('.btn').forEach(decorate)})}})
  .observe(document.documentElement,{childList:true,subtree:true});
// press: the socket pops; a click handler that returns a promise keeps the ring turning until it settles
document.addEventListener('pointerdown',e=>{const b=e.target.closest&&e.target.closest('.btn');if(!b||b.disabled)return;b.classList.remove('hit');void b.offsetWidth;b.classList.add('hit')});
document.addEventListener('animationend',e=>{if(e.animationName==='pop'){const b=e.target.closest('.btn');if(b)b.classList.remove('hit')}});
/* dot-matrix loaders: one N×N grid of dots, each dot carries its column, row, distance from the centre, angle and
   spiral order as CSS variables; the kind picks which one drives the delay (app.css .dm-*). Different waits get
   different shapes: a button strobes, a page scans, a job climbs, a boot spirals. */
const DM_KINDS=['strobe','drift','ladder','spiral','ring','orbit','drop','bars','rail','halo','radar','checker'];
function dm(kind,n=3,size){const w=el('span','dm dm-'+kind);w.setAttribute('aria-hidden','true');w.style.setProperty('--n',n);if(size)w.style.setProperty('--s',size+'px');
  const c=(n-1)/2,maxd=Math.hypot(c,c)||1,ord=spiralOrder(n);
  for(let y=0;y<n;y++)for(let x=0;x<n;x++){const i=el('i');const st=i.style;
    st.setProperty('--x',(x/(n-1||1)).toFixed(3));st.setProperty('--y',(y/(n-1||1)).toFixed(3));
    st.setProperty('--d',(Math.hypot(x-c,y-c)/maxd).toFixed(3));st.setProperty('--a',((Math.atan2(y-c,x-c)/(2*Math.PI)+1)%1).toFixed(3));
    st.setProperty('--o',(ord[y*n+x]/(n*n)).toFixed(3));st.setProperty('--c',(x+y)%2);st.setProperty('--r',((x*7+y*13)%10/10).toFixed(1));w.appendChild(i)}
  return w}
function spiralOrder(n){const o=new Array(n*n);let x=0,y=0,dx=1,dy=0,t=0,l=0,r=n-1,b=n-1;for(let k=0;k<n*n;k++){o[y*n+x]=k;
  if(dx===1&&x===r){dx=0;dy=1;t++}else if(dy===1&&y===b){dx=-1;dy=0;r--}else if(dx===-1&&x===l){dx=0;dy=-1;b--}else if(dy===-1&&y===t){dx=1;dy=0;l++}x+=dx;y+=dy}return o}
/* dropdowns: the native select stays (it holds the value, fires change, and a form or code reads it as before)
   but is hidden; a button shows the choice and opens a popover list (top layer, so it also floats over dialogs).
   Arrows move, Enter picks, Escape or a click outside closes. Returns a wrapper to place instead of the select. */
function dd(sel){
  const w=el('div','dd'),b=el('button','dd-b'),lab=el('span','dd-l'),list=el('div','dd-p');
  b.type='button';b.setAttribute('aria-haspopup','listbox');b.setAttribute('aria-expanded','false');b.append(lab,ico('chev'));
  list.setAttribute('popover','auto');list.setAttribute('role','listbox');sel.classList.add('nsel');sel.tabIndex=-1;sel.setAttribute('aria-hidden','true');
  w.append(sel,b,list);
  const sync=()=>{lab.textContent=sel.selectedOptions[0]?sel.selectedOptions[0].textContent:''};
  const opts=()=>[...list.querySelectorAll('.dd-o')];
  const pick=o=>{sel.value=o.value;sync();sel.dispatchEvent(new Event('change'));list.hidePopover();b.focus()};
  const place=()=>{const r=b.getBoundingClientRect(),up=innerHeight-r.bottom<260&&r.top>innerHeight-r.bottom;list.classList.toggle('up',up);
    list.style.left=r.left+'px';list.style.minWidth=r.width+'px';list.style.top=up?'auto':r.bottom+6+'px';list.style.bottom=up?(innerHeight-r.top+6)+'px':'auto'};
  const open=()=>{list.textContent='';[...sel.options].forEach((o,k)=>{const it=el('button','dd-o'+(o.selected?' on':''));it.type='button';it.setAttribute('role','option');it.setAttribute('aria-selected',String(o.selected));
      it.style.setProperty('--k',k);it.append(el('span',null,o.textContent),ico('check'));it.onclick=()=>pick(o);list.appendChild(it)});
    list.showPopover();place();(list.querySelector('.on')||list.firstChild).focus({preventScroll:true})};
  b.onclick=()=>list.matches(':popover-open')?list.hidePopover():open();
  b.onkeydown=e=>{if(e.key==='ArrowDown'||e.key==='ArrowUp'){e.preventDefault();open()}};
  list.onkeydown=e=>{const a=opts(),k=a.indexOf(document.activeElement);if(e.key==='ArrowDown'||e.key==='ArrowUp'){e.preventDefault();a[(k+(e.key==='ArrowDown'?1:-1)+a.length)%a.length].focus()}else if(e.key==='Tab')list.hidePopover()};
  list.addEventListener('toggle',e=>{const on=e.newState==='open';b.setAttribute('aria-expanded',String(on));w.classList.toggle('open',on)});
  addEventListener('scroll',()=>{if(list.matches(':popover-open'))place()},true);
  sel.addEventListener('change',sync);
  const lb=sel.id&&document.querySelector('label[for="'+sel.id+'"]');if(lb){lb.htmlFor='';lb.onclick=()=>b.focus();b.setAttribute('aria-label',lb.textContent)}else b.setAttribute('aria-label',sel.getAttribute('aria-label')||'');
  sync();return w}
// busy: the button's icon turns into a small strobing matrix while the action runs, and the label stays
/* a running button keeps its dot matrix across re-renders: the views rebuild every poll, so the state is held by
   the button's identity (its section and label), and every new button with that identity comes up busy too */
const BUSY=new Set();
function bkey(b){const h=b.closest('[data-host],[id]');return (h?h.dataset.host||h.id:'')+'|'+b.textContent.trim()}
function busyOn(b){if(b.classList.contains('busy'))return;b.classList.add('busy');b.setAttribute('aria-busy','true');
  const m=dm(b.dataset.dm||'strobe',3);m.classList.add('bdm');b.prepend(m)}
function busyOff(b){b.classList.remove('busy');b.removeAttribute('aria-busy');const m=b.querySelector(':scope>.bdm');if(m)m.remove()}
function busy(b,r){if(!r||typeof r.then!=='function')return r;const k=bkey(b);BUSY.add(k);busyOn(b);
  const done=()=>{BUSY.delete(k);document.querySelectorAll('.btn.busy').forEach(x=>{if(bkey(x)===k)busyOff(x)})};r.then(done,done);return r}
new MutationObserver(ms=>{if(!BUSY.size)return;for(const m of ms)for(const n of m.addedNodes){if(n.nodeType!==1)continue;
  (n.matches('.btn')?[n]:n.querySelectorAll('.btn')).forEach(b=>{if(BUSY.has(bkey(b)))busyOn(b)})}}).observe(document.documentElement,{childList:true,subtree:true});
document.addEventListener('DOMContentLoaded',()=>{document.querySelectorAll('.btn').forEach(decorate);const o=document.getElementById('out');if(o)o.replaceChildren(ico('logout'))});
function mb(bps){return bps/1048576}
function fmtRate(bps){const v=mb(bps);return v>=100?v.toFixed(0):v>=10?v.toFixed(1):v.toFixed(2)}
function fmtDur(s){if(!s)return '–';if(s<60)return s+' s';if(s<3600)return Math.round(s/60)+' m';if(s<86400)return (s/3600).toFixed(1)+' h';return (s/86400).toFixed(1)+' d'}
function fmtBytes(b){const u=['B','KB','MB','GB','TB'];let i=0;while(b>=1024&&i<4){b/=1024;i++}return (b>=100?b.toFixed(0):b.toFixed(1))+' '+u[i]}
function fitCanvas(c){const r=Math.min(2,window.devicePixelRatio||1);const w=c.clientWidth,h=c.clientHeight;c.width=Math.max(1,Math.round(w*r));c.height=Math.max(1,Math.round(h*r));const x=c.getContext('2d');x.setTransform(r,0,0,r,0,0);return {x,w,h}}
function markDots(){document.querySelectorAll('.mk').forEach(m=>{if(m.childElementCount)return;[1,0,0,1,0,1,1,0,0,1,1,0,1,0,0,1].forEach(v=>m.appendChild(el('i',v?'on':'')))})}

async function api(path,opts={}){
  const o={method:opts.method||'GET',headers:{'X-Requested-With':'panel'},credentials:'same-origin',cache:'no-store'};
  if(opts.body!==undefined){o.headers['Content-Type']='application/json';o.body=JSON.stringify(opts.body)}
  const r=await fetch('api/'+path,o);
  let j={};try{j=await r.json()}catch(e){}
  if(r.status===401&&!opts.auth){showLogin();throw new Error('signed out')}
  return {ok:r.ok,status:r.status,j};
}

/* ---------- globe (login) ---------- */
const globe={pts:null,raf:0,stop:null};
function buildGlobe(){
  // Dense 28k Fibonacci sphere storing only land points with 4-neighbor coastline detection
  // and soft radial hub proximity tinting: 2x sharper continents at lower per-frame cost.
  const N=28000,pts=[],ga=Math.PI*(3-Math.sqrt(5)),deg=Math.PI/180;
  const hubs=[ANCHORS[0],ANCHORS[1],ANCHORS[2]];
  for(let i=0;i<N;i++){
    const y=1-(i/(N-1))*2,rr=Math.sqrt(1-y*y),th=ga*i;
    const lat=Math.asin(y)/deg,lon=Math.atan2(Math.sin(th)*rr,Math.cos(th)*rr)/deg;
    if(!isLand(lon,lat))continue;
    const dl=1.15/Math.max(0.25,Math.cos(lat*deg));
    const coast=!isLand(lon+dl,lat)||!isLand(lon-dl,lat)||!isLand(lon,lat+1.15)||!isLand(lon,lat-1.15);
    let hub=0,tint=0;
    const dIr=Math.hypot(lon-IRAN_LL[0],(lat-IRAN_LL[1])*1.25);
    if(regionOf(lon,lat)){hub=-1;tint=0.88}
    else if(dIr<11){hub=-1;tint=Math.pow(1-dIr/11,1.6)*0.78}
    for(let h=0;h<hubs.length;h++){
      const d=Math.hypot(lon-hubs[h][0],(lat-hubs[h][1])*1.25);
      if(d<8.5){const t2=Math.pow(1-d/8.5,1.5)*0.85;if(t2>tint){hub=h+1;tint=t2}}
    }
    pts.push({lon:lon*deg,lat:lat*deg,coast,hub,tint,n:hash(lon,lat)});
  }
  globe.pts=pts;
}
function orth(lon,lat,l0,p0,alt){const cl=Math.cos(lat);const x=cl*Math.sin(lon-l0);const y=Math.cos(p0)*Math.sin(lat)-Math.sin(p0)*cl*Math.cos(lon-l0);const z=Math.sin(p0)*Math.sin(lat)+Math.cos(p0)*cl*Math.cos(lon-l0);return [x*alt,y*alt,z]}
function slerp(a,b,s){const toV=p=>{const lo=p[0]*Math.PI/180,la=p[1]*Math.PI/180;return [Math.cos(la)*Math.cos(lo),Math.cos(la)*Math.sin(lo),Math.sin(la)]};const A=toV(a),B=toV(b);const d=Math.acos(Math.min(1,A[0]*B[0]+A[1]*B[1]+A[2]*B[2]));const k1=Math.sin((1-s)*d)/Math.sin(d),k2=Math.sin(s*d)/Math.sin(d);const v=[A[0]*k1+B[0]*k2,A[1]*k1+B[1]*k2,A[2]*k1+B[2]*k2];return [Math.atan2(v[1],v[0]),Math.asin(v[2])]}
function startGlobe(){
  const c=$('#globe');if(!globe.pts)buildGlobe();
  let g=fitCanvas(c);const t0=performance.now();
  const ro=new ResizeObserver(()=>{if(c.clientWidth&&c.clientHeight)g=fitCanvas(c)});ro.observe(c);
  let mx=0,my=0,px=0,py=0;
  const onMove=e=>{if(RM)return;const r=c.getBoundingClientRect();if(!r.width||!r.height)return;
    mx=((e.clientX-r.left)/r.width-0.5)*2;my=((e.clientY-r.top)/r.height-0.5)*2};
  const onLeave=()=>{mx=0;my=0};
  c.parentNode.addEventListener('pointermove',onMove,{passive:true});
  c.parentNode.addEventListener('pointerleave',onLeave,{passive:true});
  const routes=[[ANCHORS[0],0.16,0.0],[ANCHORS[1],0.12,0.38],[ANCHORS[2],0.14,0.71]];
  const deg=Math.PI/180;
  const draw=(now)=>{
    const {x,w,h}=g;const t=(now-t0)/1000;x.clearRect(0,0,w,h);
    px+=(mx-px)*0.05;py+=(my-py)*0.05;
    const R=Math.min(w*0.43,h*0.44),cx=w*0.5,cy=h*0.51;
    const l0=(26+(RM?0:Math.sin(t*0.09)*12+px*9))*deg;
    const p0=(34+(RM?0:Math.cos(t*0.06)*3-py*6))*deg;
    const intro=RM?1:Math.min(1,t/1.5);
    // 1. outer atmospheric corona
    const cor=x.createRadialGradient(cx,cy,R*0.86,cx,cy,R*1.28);
    cor.addColorStop(0,'rgba(91,147,255,0.12)');
    cor.addColorStop(0.45,'rgba(154,140,255,0.045)');
    cor.addColorStop(1,'rgba(10,10,12,0)');
    x.fillStyle=cor;x.beginPath();x.arc(cx,cy,R*1.28,0,6.283);x.fill();
    // 2. shaded 3D sphere body
    const sph=x.createRadialGradient(cx-R*0.28,cy-R*0.3,R*0.06,cx,cy,R);
    sph.addColorStop(0,'rgba(28,30,40,0.92)');
    sph.addColorStop(0.68,'rgba(14,15,20,0.96)');
    sph.addColorStop(1,'rgba(8,8,11,0.98)');
    x.fillStyle=sph;x.beginPath();x.arc(cx,cy,R,0,6.283);x.fill();
    // 3. subtle front-hemisphere orbital lat/lon graticule
    x.save();x.strokeStyle='rgba(236,236,240,0.042)';x.lineWidth=0.65;
    for(let lat=-60;lat<=60;lat+=30){
      x.beginPath();let down=false;
      for(let lo=-180;lo<=180;lo+=4){const q=orth(lo*deg,lat*deg,l0,p0,1);
        if(q[2]>0.02){const sx=cx+q[0]*R,sy=cy-q[1]*R;if(!down){x.moveTo(sx,sy);down=true}else x.lineTo(sx,sy)}else down=false}
      x.stroke();
    }
    for(let lo=-180;lo<180;lo+=30){
      x.beginPath();let down=false;
      for(let lat=-84;lat<=84;lat+=4){const q=orth(lo*deg,lat*deg,l0,p0,1);
        if(q[2]>0.02){const sx=cx+q[0]*R,sy=cy-q[1]*R;if(!down){x.moveTo(sx,sy);down=true}else x.lineTo(sx,sy)}else down=false}
      x.stroke();
    }
    x.restore();
    // 4. atmospheric hub glow on the surface
    const origQ=orth(IRAN_LL[0]*deg,IRAN_LL[1]*deg,l0,p0,1);
    const surfAura=(q,rgb,rad,al)=>{if(q[2]<=0)return;const sx=cx+q[0]*R,sy=cy-q[1]*R;
      const g2=x.createRadialGradient(sx,sy,0,sx,sy,rad);
      g2.addColorStop(0,`rgba(${rgb},${(al*q[2]).toFixed(3)})`);g2.addColorStop(1,`rgba(${rgb},0)`);
      x.fillStyle=g2;x.beginPath();x.arc(sx,sy,rad,0,6.283);x.fill()};
    x.save();x.beginPath();x.arc(cx,cy,R,0,6.283);x.clip();
    surfAura(origQ,C_IR,R*0.36,0.28);
    routes.forEach(([dst])=>surfAura(orth(dst[0]*deg,dst[1]*deg,l0,p0,1),C_OK,R*0.28,0.22));
    x.restore();
    // 5. coastline-highlighted halftone land dots
    for(const p of globe.pts){
      const q=orth(p.lon,p.lat,l0,p0,1);if(q[2]<0.02)continue;
      const appear=Math.max(0,Math.min(1,(intro*1.32-(1-q[2]))*2.3));if(appear<=0)continue;
      const sx=cx+q[0]*R,sy=cy-q[1]*R;
      const shade=Math.pow(q[2],0.68)*appear;
      const rad=(p.coast?1.35:0.95)*(0.62+0.38*q[2]);
      if(p.hub!==0&&p.tint>0.08){
        const rgb=p.hub<0?C_IR:C_OK;
        x.fillStyle=`rgba(${rgb},${Math.min(0.96,(0.32+p.tint*0.64)*shade).toFixed(3)})`;
        x.beginPath();x.arc(sx,sy,rad*(1+p.tint*0.18),0,6.283);x.fill();
      }else{
        const al=(p.coast?0.64:0.24+0.18*p.n)*shade;
        x.fillStyle=`rgba(236,236,240,${al.toFixed(3)})`;
        x.beginPath();x.arc(sx,sy,rad,0,6.283);x.fill();
      }
    }
    // 6. Fresnel rim highlight
    const rim=x.createLinearGradient(cx-R,cy-R,cx+R,cy+R);
    rim.addColorStop(0,'rgba(154,140,255,0.24)');rim.addColorStop(0.45,'rgba(91,147,255,0.12)');rim.addColorStop(1,'rgba(255,255,255,0.04)');
    x.strokeStyle=rim;x.lineWidth=1.2;x.beginPath();x.arc(cx,cy,R,0,6.283);x.stroke();
    // 7. elevated luminous orbital arcs + bidirectional comets
    const ar=RM?1:Math.max(0,Math.min(1,(t-0.85)/0.95));
    const easeAr=1-Math.pow(1-ar,3);
    const ox=cx+origQ[0]*R,oy=cy-origQ[1]*R;
    routes.forEach(([dst,sp,off],k)=>{
      const n=72,pts=[];
      for(let i=0;i<=n;i++){const s=i/n,ll=slerp(IRAN_LL,dst,s);
        const q=orth(ll[0],ll[1],l0,p0,1+0.16*Math.sin(Math.PI*s));pts.push([cx+q[0]*R,cy-q[1]*R,q[2]])}
      const endP=pts[n];
      if(easeAr>0){
        const lim=Math.floor(n*easeAr);
        const grad=x.createLinearGradient(ox,oy,endP[0],endP[1]);
        grad.addColorStop(0,`rgba(${C_IR},0.65)`);grad.addColorStop(0.55,'rgba(91,147,255,0.48)');grad.addColorStop(1,`rgba(${C_OK},0.72)`);
        const trace=()=>{x.beginPath();x.moveTo(pts[0][0],pts[0][1]);for(let i=1;i<=lim;i++)x.lineTo(pts[i][0],pts[i][1])};
        x.save();trace();x.strokeStyle=grad;x.globalAlpha=0.16;x.lineWidth=6;x.lineCap='round';x.stroke();x.restore();
        x.save();trace();x.strokeStyle=grad;x.lineWidth=1.35;x.stroke();x.restore();
      }
      if(easeAr>=0.98&&!RM){
        const head=1-((t*sp+off)%1);
        for(let j=0;j<20;j++){const idx=Math.round((head+j*0.008)*n);if(idx<0||idx>n)continue;
          const q=pts[idx],al=Math.pow(1-j/20,1.6);
          x.fillStyle=`rgba(${C_OK},${(al*0.95).toFixed(3)})`;x.beginPath();x.arc(q[0],q[1],0.6+1.8*al,0,6.283);x.fill()}
        const hi=Math.max(0,Math.min(n,Math.round(head*n))),hq=pts[hi];
        const gl=x.createRadialGradient(hq[0],hq[1],0,hq[0],hq[1],9);
        gl.addColorStop(0,`rgba(${C_OK},0.7)`);gl.addColorStop(1,`rgba(${C_OK},0)`);
        x.fillStyle=gl;x.beginPath();x.arc(hq[0],hq[1],9,0,6.283);x.fill();
        x.fillStyle='#ffffff';x.beginPath();x.arc(hq[0],hq[1],1.6,0,6.283);x.fill();
      }
      // destination beacon
      if(endP[2]>0){
        const ph=(t*0.42+off)%1;
        x.strokeStyle=`rgba(${C_OK},${((1-ph)*(1-ph)*0.55).toFixed(3)})`;x.lineWidth=1;
        x.beginPath();x.arc(endP[0],endP[1],3+ph*14,0,6.283);x.stroke();
        x.fillStyle='#0d0d10';x.beginPath();x.arc(endP[0],endP[1],4.2,0,6.283);x.fill();
        x.fillStyle=`rgb(${C_OK})`;x.beginPath();x.arc(endP[0],endP[1],2.7,0,6.283);x.fill();
        x.fillStyle='#ffffff';x.beginPath();x.arc(endP[0],endP[1],1.1,0,6.283);x.fill();
      }
    });
    // 8. origin beacon (double staggered radar rings)
    if(origQ[2]>0){
      for(let r2=0;r2<2;r2++){const ph=(t*0.4+r2*0.5)%1;
        x.strokeStyle=`rgba(${C_IR},${((1-ph)*(1-ph)*0.65).toFixed(3)})`;x.lineWidth=1.1;
        x.beginPath();x.arc(ox,oy,3.5+ph*22,0,6.283);x.stroke()}
      x.fillStyle='#0d0d10';x.beginPath();x.arc(ox,oy,5.2,0,6.283);x.fill();
      x.fillStyle=`rgb(${C_IR})`;x.beginPath();x.arc(ox,oy,3.4,0,6.283);x.fill();
      x.fillStyle='#ffffff';x.beginPath();x.arc(ox,oy,1.4,0,6.283);x.fill();
    }
    globe.raf=requestAnimationFrame(draw);
  };
  globe.raf=requestAnimationFrame(draw);
  globe.stop=()=>{cancelAnimationFrame(globe.raf);ro.disconnect();c.parentNode.removeEventListener('pointermove',onMove);c.parentNode.removeEventListener('pointerleave',onLeave);globe.stop=null};
}

/* ---------- login ---------- */
let ticket='',clockIv=0;
const f1=$('#f1'),f2=$('#f2');const otp=[];
const pwEye=$('#pwEye');if(pwEye){pwEye.appendChild(ico('eye'));pwEye.addEventListener('click',()=>{const p=$('#pass'),show=p.type==='password';p.type=show?'text':'password';pwEye.setAttribute('aria-label',show?'Hide password':'Show password');p.focus()})}
for(let i=0;i<6;i++){const inp=el('input');inp.inputMode='numeric';inp.maxLength=1;inp.setAttribute('aria-label','Digit '+(i+1));if(i===0)inp.autocomplete='one-time-code';$('.otp').appendChild(inp);otp.push(inp)}
function showLogin(){document.title=preTitle;return showLogin0.apply(this,arguments)}
function showLogin0(){
  stopApp();applyTheme(false);$('#app').hidden=true;$('#login').hidden=false;
  f2.hidden=true;f1.hidden=false;$('#p2').classList.remove('on');$('#e1').textContent='';$('#pass').value='';
  if(!globe.stop)startGlobe();
  const tick=()=>{$('#clock').textContent=new Date().toISOString().slice(11,19)+' UTC'};tick();clearInterval(clockIv);clockIv=setInterval(tick,1000);
  $('#user').focus();
}
f1.addEventListener('submit',async e=>{
  e.preventDefault();const u=$('#user').value.trim(),p=$('#pass').value;
  if(!u||!p){$('#e1').textContent='Enter your username and password.';return}
  const b=f1.querySelector('.go');b.disabled=true;
  try{
    const r=await api('login',{method:'POST',body:{user:u,pass:p},auth:true});
    if(r.status===404){$('#e1').textContent='Too many tries. Wait 15 minutes.';return}
    if(!r.ok){$('#e1').textContent=r.j.error||'Sign-in failed.';return}
    if(r.j.need2fa){ticket=r.j.ticket;$('#recWrap').hidden=true;$('.otp').hidden=false;$('#useRec').textContent='Use a recovery code instead';f1.hidden=true;f2.hidden=false;$('#p2').classList.add('on');$('#e2').textContent='';otp.forEach(o=>o.value='');$('#rec').value='';otp[0].focus();return}
    enterApp();
  }catch(err){$('#e1').textContent='No answer from the server.'}finally{b.disabled=false}
});
$('#back').addEventListener('click',()=>{f2.hidden=true;f1.hidden=false;$('#p2').classList.remove('on')});
$('#useRec').addEventListener('click',()=>{const on=$('#recWrap').hidden;$('#recWrap').hidden=!on;$('.otp').hidden=on;$('#useRec').textContent=on?'Use the 6-digit code':'Use a recovery code instead';(on?$('#rec'):otp[0]).focus()});
otp.forEach((o,i)=>{
  o.addEventListener('input',()=>{o.value=o.value.replace(/\D/g,'').slice(-1);if(o.value&&otp[i+1])otp[i+1].focus();if(otp.every(x=>x.value))f2.requestSubmit()});
  o.addEventListener('keydown',e=>{if(e.key==='Backspace'&&!o.value&&otp[i-1])otp[i-1].focus()});
  o.addEventListener('paste',e=>{const d=(e.clipboardData.getData('text')||'').replace(/\D/g,'').slice(0,6);if(!d)return;e.preventDefault();d.split('').forEach((c,k)=>{if(otp[k])otp[k].value=c});(otp[d.length]||otp[5]).focus();if(d.length===6)f2.requestSubmit()});
});
f2.addEventListener('submit',async e=>{
  e.preventDefault();
  const code=$('#recWrap').hidden?otp.map(o=>o.value).join(''):$('#rec').value.trim();
  if(!code)return;
  const r=await api('2fa',{method:'POST',body:{ticket,code},auth:true});
  if(r.ok){enterApp();return}
  if(r.status===404){f2.hidden=true;f1.hidden=false;$('#e1').textContent='Too many tries. Wait 15 minutes.';return}
  f2.hidden=true;f1.hidden=false;$('#p2').classList.remove('on');$('#pass').value='';
  $('#e1').textContent=(r.j.error||'Wrong code.')+(r.j.server_time?' The server’s clock reads '+r.j.server_time+'.':'')+' Sign in again.';
  $('#pass').focus();
});

/* ---------- app shell ---------- */
const S={cli:'',ov:null,ovSeq:0,ovBusy:false,ovAgain:false,live:{},series:[],peak:0,moved:0,tp:{h:1,pts:[],md:0,mu:0},day:{peak:0,moved:0},es:null,ovIv:0,view:'overview',mapStarted:false,started:false,drawer:null};
function enterApp(){
  if(globe.stop)globe.stop();clearInterval(clockIv);
  $('#login').hidden=true;$('#app').hidden=false;applyTheme(true);
  if(!S.started){S.started=true}
  setView(location.hash.slice(1)||'overview');
  loadOverview();clearInterval(S.ovIv);S.ovIv=setInterval(loadOverview,10000);
  loadThroughput();clearInterval(S.tpIv);S.tpIv=setInterval(loadThroughput,30000);
  openLive();
}
/* theme: light or dark for the signed-in panel (field report 2026-12-04). The browser remembers the choice; until
   then the system setting decides. The sign-in page keeps its dark art. */
const themeKey='wt-theme';
function themeNow(){let t=null;try{t=localStorage.getItem(themeKey)}catch(e){}return t||(matchMedia('(prefers-color-scheme: light)').matches?'light':'dark')}
function applyTheme(on){const t=on?themeNow():'dark';document.documentElement.dataset.theme=t;
  const b=$('#theme');if(b){b.textContent='';b.appendChild(ico(t==='light'?'moon':'sun'));b.setAttribute('aria-label',t==='light'?'Dark theme':'Light theme');b.title=b.getAttribute('aria-label')}
  if(S.started){if(S.mapStarted)mapPlaces();if(S.ov)loadOverview()}}
// map ink: the land dots and markers in the theme's foreground
function ink(){return document.documentElement.dataset.theme==='light'?'23,23,26':'236,236,240'}
function stopApp(){clearInterval(S.ovIv);clearInterval(S.tpIv);S.me=null;if(S.es){S.es.close();S.es=null}}
document.querySelectorAll('.nav button').forEach(b=>{if(b.dataset.ic)b.prepend(ico(b.dataset.ic));b.addEventListener('click',()=>{if(S.drawer)closeDrawer();location.hash=b.dataset.v;b.classList.remove('hit');void b.offsetWidth;b.classList.add('hit')})});
$('#gh').appendChild(ico('github'));
$('#theme').addEventListener('click',()=>{const t=themeNow()==='light'?'dark':'light';try{localStorage.setItem(themeKey,t)}catch(e){}applyTheme(true)});
// the active row's background slides to the row; re-measured when the rail/full sidebar switch moves the rows
function placeInd(){const b=$('.nav button[aria-current]'),i=$('#navInd');if(!b||!b.offsetParent){i.classList.remove('on');return}i.style.setProperty('--y',b.offsetTop+'px');i.style.setProperty('--x',b.offsetLeft+'px');i.style.setProperty('--w',b.offsetWidth+'px');i.style.height=b.offsetHeight+'px';i.classList.add('on')}
addEventListener('resize',placeInd);
addEventListener('hashchange',()=>{if(S.drawer)closeDrawer();if(!$('#app').hidden)setView(location.hash.slice(1))});
const VIEWS={overview:['#vOverview','Overview'],tunnels:['#vTunnels','Tunnels'],kharej:['#vKharej','Exit servers'],settings:['#vSettings','Settings']};
function setView(v){
  if(!VIEWS[v])v='overview';S.view=v;
  const order=Object.keys(VIEWS),prev=S.prevView;S.prevView=v;
  Object.entries(VIEWS).forEach(([k,[sel]])=>{$(sel).hidden=k!==v});
  document.querySelectorAll('.nav button').forEach(b=>{if(b.dataset.v===v)b.setAttribute('aria-current','page');else b.removeAttribute('aria-current')});
  placeInd();
  if(prev&&prev!==v){const pn=$(VIEWS[v][0]),t=$('#vTitle');[pn,t].forEach(e=>{e.classList.remove('enter','up');void e.offsetWidth;e.classList.add('enter')});if(order.indexOf(v)<order.indexOf(prev))pn.classList.add('up')}
  $('#vTitle').textContent=VIEWS[v][1];$('#hAct').hidden=v!=='overview';$('#find').hidden=v!=='overview'; // the alert line once, on Overview; the nav badges carry it elsewhere
  if(v==='overview'&&S.ov&&!S.mapStarted)startMap();
  if(v==='settings')loadSettings();
  if(window.PANEL&&PANEL.onView)PANEL.onView(v);
  render();
}
$('#out').addEventListener('click',async()=>{try{await api('logout',{method:'POST'})}catch(e){}showLogin()});

async function loadOverview(){
  // the first load asks both at once (one round trip on a slow link, not two)
  if(!S.me)api('me').then(m=>{if(m.ok){S.me=m.j;S.cli=m.j.cli;brand(m.j)}}).catch(()=>{});else brand(S.me);
  if(S.ovBusy){S.ovAgain=true;return}
  S.ovBusy=true;
  try{const r=await api('overview');if(r.ok){S.ov=r.j;S.ovSeq=r.j.seq||0;if(S.view==='overview'&&!S.mapStarted)startMap();render()}}catch(e){}
  finally{S.ovBusy=false;if(S.ovAgain){S.ovAgain=false;loadOverview()}}
}
// the software's name and project page arrive only after sign-in (the login page does not say what this runs)
// the tab says the product only after sign-in (the name comes from an authenticated answer; the page served before sign-in
// carries the neutral title, which showLogin puts back)
const preTitle=document.title;
function brand(m){if(!m.product)return;$('#brand').textContent=m.product;document.title=m.product;const g=$('#gh');g.href=m.repo;g.setAttribute('aria-label',m.product+' on GitHub');g.title='Project page';g.hidden=false}
function newer(a,b){const x=a.split('.').map(Number),y=b.split('.').map(Number);for(let i=0;i<Math.max(x.length,y.length);i++){if((x[i]||0)!==(y[i]||0))return (x[i]||0)>(y[i]||0)}return false}
// the management channel lost its hello (an exit server restarting or before 4.1.2): it retries by itself and
// the tunnels keep forwarding, so this is not "unreachable"
const kReconn=k=>!k.online&&/pairing hello/.test(k.error||'');
function sideBar(ov){
  const down=ov.tunnels.filter(t=>statusOf(t)[0]==='p-down').length,off=ov.kharej.filter(k=>!k.online&&!kReconn(k)).length;
  const ct=$('#cTun');ct.textContent=ov.tunnels.length||'';ct.className='cnt n'+(down?' bad':'');ct.title=down?down+' down':'';
  const ck=$('#cKh');ck.textContent=ov.kharej.length||'';ck.className='cnt n'+(off?' bad':'');ck.title=off?off+' unreachable':'';
  const L=ov.latest,behind=L?[ov.host.version,...ov.kharej.filter(k=>k.online).map(k=>k.version)].filter(v=>v&&newer(L,v)).length:0;
  $('#sbUpd').hidden=!behind;
  if(behind){$('#sbUpdV').textContent=L;$('#sbUpdS').textContent=behind===1?'1 server runs an older one':behind+' servers run older ones'}
  if(!S.navPlaced){S.navPlaced=true;placeInd()}
}
function openLive(){
  if(S.es)S.es.close();
  const es=new EventSource('api/live');S.es=es;
  es.onopen=()=>{$('#pulse').classList.add('on');$('#liveTxt').textContent='live'};
  es.onerror=()=>{$('#pulse').classList.remove('on');$('#liveTxt').textContent='reconnecting';
    api('me').catch(()=>{})}; // a 401 here sends the page to sign-in
  es.onmessage=(m)=>{
    let d;try{d=JSON.parse(m.data)}catch(e){return}
    if(d.refresh){loadOverview();return}
    if(d.ov_seq&&S.ov&&d.ov_seq!==S.ovSeq)loadOverview();
    if(!d.tunnels)return;
    S.live={};let down=0,up=0;
    d.tunnels.forEach(t=>{S.live[t.name]=t;down+=t.down;up+=t.up});
    S.series.push({t:d.t,down,up});if(S.series.length>600)S.series.shift();
    renderLive(down,up);
  };
}

/* ---------- rendering ---------- */
function statusOf(t){
  const l=S.live[t.name];
  if(!t.active)return t.enabled?['p-down','Down']:['p-off','Stopped'];
  if(!l)return ['p-off','Checking']; // no live numbers yet: never claim Up before the tunnel says so
  if(l&&l.metrics&&!l.alive)return ['p-down','No link'];
  if(blockedOf(t.name))return ['p-slow','Ports refused'];
  if(l&&l.loss>=5)return ['p-slow','Lossy'];
  return ['p-up','Up'];
}
// the target ports of a tunnel the exit server does not allow (4.5.5): they connect and are cut at once
const blockedOf=n=>{for(const k of (S.ov&&S.ov.kharej)||[])if(k.blocked&&k.blocked[n])return k.blocked[n];return ''};
// while a dialog is open the page behind it stays still: redrawing it under the dialog's 12 px backdrop blur every
// second made the dialog stutter. The view catches up when the dialog closes.
const modal=()=>{const d=$('#dlg');return d&&d.open};
function render(){
  const ov=S.ov;if(!ov)return;if(modal()){S.stale=true;return}
  syncDrawer();
  $('#hName').textContent=ov.host.name||'server';
  const side={iran:'Entry server',kharej:'Exit server',mixed:'Entry and exit server'}[ov.host.role]||(ov.tunnels.some(t=>t.role==='Iran')?'Entry server':ov.tunnels.length?'Exit server':'');
  $('#hMeta').textContent=(side?side+' · ':'')+ov.host.version;
  sideBar(ov);
  // headline: what is wrong, in words
  const f=$('#find');f.textContent='';
  const down=ov.tunnels.filter(t=>statusOf(t)[0]==='p-down');
  const lossy=ov.tunnels.filter(t=>statusOf(t)[0]==='p-slow');
  const offK=ov.kharej.filter(k=>!k.online);
  const parts=[];
  const go=(e,fn)=>{e.classList.add('fgo');e.tabIndex=0;e.setAttribute('role','link');e.onclick=fn;e.onkeydown=k=>{if(k.key==='Enter')fn()};return e};
  down.forEach(t=>{const b=go(el('b',null,t.name),()=>openDrawer(t.name));parts.push([b,statusOf(t)[1]==='No link'?' has no link':' is down'])});
  lossy.forEach(t=>{const m=go(el('em',null,t.name),()=>openDrawer(t.name));const bl=blockedOf(t.name);
    const lossMsg=S.live[t.name]&&S.live[t.name].loss>=5?'is losing '+S.live[t.name].loss.toFixed(1)+'%':'';
    parts.push([m,bl?': the exit server does not allow port'+(bl.includes(',')?'s ':' ')+bl+(lossMsg?' ('+lossMsg+')':''):' '+lossMsg])});
  offK.forEach(k=>{const b=go(el('b',null,k.host),()=>setView('kharej'));parts.push([b,' cannot be reached'])});
  (ov.alerts||[]).filter(a=>a.kind!=='down'&&a.kind!=='kharej').forEach(a=>parts.push([el('em',null,a.text),'']));
  if(!ov.twofa)parts.push([go(el('em',null,'Two-factor sign-in is off'),()=>setView('settings')),'']);
  if(!parts.length)f.appendChild(el('span','ok',ov.tunnels.length?'Everything is up.':'No tunnels yet. Use New tunnel on the Tunnels page, or the manager: '+S.cli+' new'));
  const more=parts.length>3?parts.splice(3).length:0;
  parts.forEach((p,i)=>{if(i)f.append(' · ');f.append(...p)});
  if(more){f.append(' · ');const a=el('a','dim','+'+more+' more');a.href='#system';f.appendChild(a)}
  heads(down,lossy);
  renderTables();renderWatchdog();renderServer();renderKharej();renderRoutes();
  if(window.PANEL&&PANEL.onRender)PANEL.onRender();
}
// the head's buttons fix the first problem in the headline; with none, the two things people come here to do
function heads(down,lossy){
  const h=$('#hAct');if(!h)return;const P=window.PANEL;const enc=encodeURIComponent;const w=[];
  const d=down.find(t=>t.enabled||t.active),l=lossy[0];
  if(l)w.push(['sec',statusOf(l)[1]==='Ports refused'?'Allow '+l.name+' ports':'Why is '+l.name+' slow?',statusOf(l)[1]==='Ports refused'?()=>P.act('tunnels/'+enc(l.name)+'/allow-ports').then(r=>{if(r){P.toast(r.note||'Allowed on exit server');loadOverview()}}):()=>openDrawer(l.name)]);
  if(d)w.push(['pri',(d.active?'Restart ':'Start ')+d.name,()=>P.act('tunnels/'+enc(d.name)+'/'+(d.active?'restart':'start')).then(r=>{if(r){P.toast(d.name+': done');loadOverview()}})]);
  if(!w.length){const st=$('#stBtn');if(st&&st.dataset.name)w.push(['sec','Speed test',()=>st.click()])}
  if(w.length<2&&P.newTunnel)w.push([w.some(x=>x[0]==='pri')?'sec':'pri','New tunnel',()=>P.newTunnel()]);
  const key=w.map(x=>x[0]+x[1]).join('|');if(h.dataset.k===key)return;h.dataset.k=key;h.textContent='';
  w.forEach(([c,t,fn])=>{const b=el('button','btn '+c,t);b.type='button';b.onclick=()=>busy(b,fn());h.appendChild(b)});
}
// the dialog follows its content's height smoothly (a job's lines, an error, a second step) instead of jumping
{const dlg=$('#dlg');let lastH=0;
  new ResizeObserver(()=>{if(!dlg.open){lastH=0;return}const h=dlg.offsetHeight;
    if(lastH&&Math.abs(h-lastH)>8&&!RM)dlg.animate([{height:lastH+'px'},{height:h+'px'}],{duration:300,easing:'cubic-bezier(.16,1,.3,1)'});lastH=h}).observe($('#dlgF'));
  dlg.addEventListener('close',()=>{lastH=0;if(S.stale){S.stale=false;render()}})}
function sparkCells(name){if(!S.ov)return el('div','spk');
  const w=(S.ov.watchdog||[]).find(x=>x.name===name);
  const sp=el('div','spk');(w?w.hours:new Array(24).fill(0)).forEach(v=>sp.appendChild(el('i','s'+v)));return sp;
}
function renderTables(){
  const ov=S.ov;
  const sig=JSON.stringify(ov.tunnels.map(t=>{const w=(ov.watchdog||[]).find(x=>x.name===t.name);
    return [t.name,statusOf(t),t.role,t.peer,t.carrier,t.reverse,t.ports,t.active,w?w.hours:null]}));
  [['#rows','#tunN']].forEach(([tb,cnt])=>{
    $(cnt).textContent=ov.tunnels.length;const body=$(tb);
    if(body.dataset.sig===sig){
      body.querySelectorAll('tr[data-name]').forEach(tr=>{const l=S.live[tr.dataset.name]||{};
        const d=tr.querySelector('[data-k=down]'),u=tr.querySelector('[data-k=up]'),r=tr.querySelector('[data-k=rtt]'),lo=tr.querySelector('[data-k=loss]');
        if(d)d.textContent=l.metrics?fmtRate(l.down)+' MB/s':'–';
        if(u)u.textContent=l.metrics?fmtRate(l.up)+' MB/s':'–';
        if(r)r.textContent=l.metrics&&l.rtt?l.rtt.toFixed(0)+' ms':'–';
        if(lo)lo.textContent=l.metrics?l.loss.toFixed(1)+'%':'–'});
      return;
    }
    body.dataset.sig=sig;body.textContent='';
    if(!ov.tunnels.length){const tr=el('tr');const td=el('td','empty','No tunnels on this server yet.');td.colSpan=10;tr.appendChild(td);body.appendChild(tr);return}
    ov.tunnels.forEach(t=>{
      const l=S.live[t.name]||{};const [cls,word]=statusOf(t);const tr=el('tr');tr.dataset.name=t.name;tr.tabIndex=0;
      const td=(c,txt)=>{const d=el('td',c,txt);tr.appendChild(d);return d};
      td('id',t.name);
      tr.firstChild.appendChild(el('span','sub',t.role==='Iran'?(t.peer?'to '+t.peer:'Entry side'):'Exit side'));
      const car=td(null,t.carrier||'–');if(t.reverse)car.appendChild(el('span','sub','reverse'));
      const st=td();const p=el('span','pill '+cls);p.append(el('i'),word);st.appendChild(p);
      td('r n',l.metrics?fmtRate(l.down)+' MB/s':'–').dataset.k='down';
      td('r n',l.metrics?fmtRate(l.up)+' MB/s':'–').dataset.k='up';
      td('r n',l.metrics&&l.rtt?l.rtt.toFixed(0)+' ms':'–').dataset.k='rtt';
      const lo=td('r n',l.metrics?l.loss.toFixed(1)+'%':'–');lo.dataset.k='loss';if(cls==='p-slow')lo.classList.add('warnc');
      td().appendChild(sparkCells(t.name));
      td('ports n',portRuns(t.ports)||'–').title=(t.ports||[]).join(', ');
      const ta=td('r ta');const P=window.PANEL,enc=encodeURIComponent;
      const ib=(lab,fn)=>{const b=el('button','btn ic',lab);b.type='button';b.onclick=e=>{e.stopPropagation();busy(b,fn())};ta.appendChild(b)};
      ib(t.active?'Restart':'Start',()=>P.act('tunnels/'+enc(t.name)+'/'+(t.active?'restart':'start')).then(r=>{if(r)loadOverview()}));
      if(t.role==='Iran'&&t.active)ib('Speed test',()=>P.act('tunnels/'+enc(t.name)+'/speedtest',{body:{mb:10}}));
      ib('Details',()=>openDrawer(t.name));
      tr.addEventListener('click',()=>openDrawer(t.name));tr.addEventListener('keydown',e=>{if(e.key==='Enter')openDrawer(t.name)});
      body.appendChild(tr);
    });
  });
}
function renderWatchdog(){
  const wd=S.ov.watchdog||[];const hm=$('#hm');
  const namesSig=JSON.stringify(wd.map(w=>w.name));
  let up=0,n=0,outs=0,longest=0,ongoing=0;
  wd.forEach(w=>{up+=w.uptime_pct;n++;outs+=w.outages;if(w.longest_s>longest)longest=w.longest_s;if(w.ongoing_since)ongoing++});
  if(hm.dataset.names===namesSig&&wd.length){
    const rows=hm.querySelectorAll('.hr');
    wd.forEach((w,r)=>{const cells=rows[r]?rows[r].children:null;if(!cells)return;
      w.hours.forEach((v,h)=>{const c=cells[h];if(c&&c.className!=='h'+v)c.className='h'+v})});
  }else{
    const first=!hm.dataset.painted;hm.dataset.painted='1';hm.dataset.names=namesSig;
    hm.classList.toggle('still',!first);
    hm.textContent='';
    if(!wd.length){hm.appendChild(el('div','empty','Nothing to watch yet.'));}
    wd.forEach((w,r)=>{
      const nm=w.name;hm.appendChild(el('span','nm',nm));const row=el('div','hr');
      w.hours.forEach((v,h)=>{const c=el('i','h'+v);if(first)c.style.animationDelay=(0.3+(r*24+h)*0.004).toFixed(3)+'s';c.tabIndex=-1;
        c.addEventListener('pointerenter',()=>{const cur=(S.ov&&S.ov.watchdog||[]).find(x=>x.name===nm);if(cur)wdTip(c,cur,h,cur.hours[h])});
        c.addEventListener('pointerleave',()=>{$('#wdTip').hidden=true});row.appendChild(c)});
      hm.appendChild(row);
    });
    $('#hmPad').textContent=wd.reduce((a,w)=>w.name.length>a.length?w.name:a,'');
  }
  // the axis in clock time: the start of cells 0, 6, 12 and 18, then now
  const from=wd.length&&wd[0].from?wd[0].from:Date.now()/1000-86400;const hx=$('#hx');
  const hxLabs=[0,6,12,18].map(h=>hhmm(from+h*3600));const hxSig=hxLabs.join('|');
  if(hx.dataset.sig!==hxSig){hx.dataset.sig=hxSig;hx.textContent='';
    [0,6,12,18].forEach((h,i)=>{const sp=el('span',null,hxLabs[i]);sp.style.left=(h/24*100)+'%';hx.appendChild(sp)});hx.appendChild(el('span','nw','now'))}
  const pct=n?up/n:100;const u=$('#wdUp');const uTxt=pct.toFixed(1);
  if(u.dataset.v!==uTxt){u.dataset.v=uTxt;u.textContent='';u.append(String(Math.floor(pct)));const dec=el('span','dim','.'+(pct%1).toFixed(1).slice(2)+'%');u.appendChild(dec);u.appendChild(el('span','unit','uptime'))}
  $('#wdN').textContent=outs;$('#wdL').textContent=fmtDur(longest);$('#wdO').textContent=ongoing;$('#wdO').classList.toggle('bad',ongoing>0);
}
// a port list for one line: plain ports in runs (10000–10012), mappings and udp ports as they are
function portRuns(ps){ps=ps||[];const n=ps.filter(p=>/^\d+$/.test(p)).map(Number).sort((a,b)=>a-b),o=[];
  for(let i=0;i<n.length;){let j=i;while(j+1<n.length&&n[j+1]<=n[j]+1)j++;o.push(n[i]===n[j]?String(n[i]):n[i]+'–'+n[j]);i=j+1}
  return o.concat(ps.filter(p=>!/^\d+$/.test(p))).join(', ')}
const hhmm=t=>new Date(t*1000).toLocaleTimeString([],{hour:'2-digit',minute:'2-digit',hourCycle:'h23'});
// one watchdog cell under the pointer: its hour in clock time and why it has its colour
function wdTip(c,w,h,v){
  const tip=$('#wdTip'),hs=w.from+h*3600,he=hs+3600;tip.textContent='';
  tip.append(el('b',null,w.name),el('span','lab',' '+hhmm(hs)+' – '+(h===23?'now':hhmm(he))));
  const line=t=>tip.appendChild(el('div',null,t));
  const sp=(w.spans||[]).filter(o=>o[1]>hs&&o[0]<he);const down=sp.reduce((a,o)=>a+Math.min(he,o[1])-Math.max(hs,o[0]),0);
  if(v===0)line('No data: the panel was not watching this tunnel yet');
  else if(v===1)line('Up the whole hour');
  else{line((v===3?'Down most of the hour':'Some downtime')+': '+fmtDur(down)+' in '+sp.length+(sp.length===1?' outage':' outages'));
    sp.slice(0,3).forEach(o=>line('· '+new Date(o[0]*1000).toLocaleTimeString([],{hourCycle:'h23'})+(w.ongoing_since===o[0]?', still down':' for '+fmtDur(o[1]-o[0]))));
    if(sp.length>3)line('· and '+(sp.length-3)+' more');
    if(w.seen>hs)line('Watched only from '+hhmm(w.seen)+', when the panel started');
    line('The tunnel should run but had no live link to the other server');}
  const card=$('#wdCard').getBoundingClientRect(),r=c.getBoundingClientRect();tip.hidden=false;
  const x=Math.max(8,Math.min(card.width-tip.offsetWidth-8,r.left-card.left+r.width/2-tip.offsetWidth/2));
  tip.style.left=x+'px';tip.style.top=(r.top-card.top-tip.offsetHeight-8)+'px';
}
function setBar(id,lab,text,pct){$(lab).textContent=text;const b=$(id);b.style.width=Math.max(0,Math.min(100,pct)).toFixed(0)+'%';b.classList.toggle('hi',pct>=85)}
// a ring per resource: the arc is the share used, orange from 70 %, red from 85 %
function ring(id,txt,pct,title){const r=$(id);if(!r)return;const f=Math.max(0,Math.min(100,pct))/100;const c=2*Math.PI*42;
  const a=r.querySelector('.r1');a.style.setProperty('stroke-dasharray',(c*f).toFixed(1)+' '+c.toFixed(1));
  r.classList.toggle('warn',pct>=70&&pct<85);r.classList.toggle('hi',pct>=85);r.querySelector('.rv .n').textContent=txt;if(title)r.title=title}
function renderServer(){
  const h=S.ov.host;
  // CPU use of the whole machine (load average when the server cannot say), and how much of it is the tunnels: a Kharej
  // often runs other services too, and the owner should see which part is ours
  const cp=h.cpu_pct>0||h.wat_procs?h.cpu_pct:-1;
  if(cp>=0)ring('#gCpu',cp.toFixed(0)+'%',cp,'load '+h.load1.toFixed(2)+' on '+(h.cpus||'?')+' cores');else ring('#gCpu',h.load1.toFixed(2),h.cpus?h.load1/h.cpus*100:0,(h.cpus||'?')+' cores');
  $('#gCpu .rv .lab').textContent=cp>=0?'cpu':'load';
  const ws=$('#srvWat');if(ws){ws.textContent=h.wat_procs?h.wat_cpu_pct.toFixed(1)+'% cpu · '+h.wat_mem_mb.toFixed(0)+' MB':'–';ws.title=h.wat_procs+' processes: tunnels, this panel, heal';
    $('#srvOther').textContent=cp>=0?Math.max(0,cp-h.wat_cpu_pct).toFixed(0)+'% cpu':'–'}
  ring('#gMem',h.mem_pct.toFixed(0)+'%',h.mem_pct);
  ring('#gDisk',h.disk_pct.toFixed(0)+'%',h.disk_pct);
  $('#srvUp').textContent=h.uptime_s?'up '+fmtDur(h.uptime_s):'';
  $('#srvClock').textContent=h.clock_synced?'synced':'not synced';$('#srvClock').className=h.clock_synced?'':'warnc';
  $('#srv2fa').textContent=S.ov.twofa?'on':'off';$('#srv2fa').className=S.ov.twofa?'':'warnc';
}
function khCard(k){
  const c=el('div','kh');
  // paired is not a tunnel: a link alone forwards no port (field report 2026-12-04, "connected but nothing works")
  const bare=k.online&&!k.via.some(v=>v!==k.link);
  const re=kReconn(k);const top=el('div','khtop');const p=el('span','pill '+(bare||re?'p-slow':k.online?'p-up':'p-down'));p.append(el('i'),bare?'paired, no tunnel yet':re?'reconnecting':k.online?'online':'unreachable');top.appendChild(p);
  top.appendChild(el('span','lab',k.online?(k.version?'v'+k.version:'')+(k.caps?' · '+k.caps:''):re?'tunnels unaffected':(k.error||'')));c.appendChild(top);
  const fl=flaps(k,'',20,0.05);c.appendChild(fl);
  c.appendChild(el('div','lab',(fl.dataset.city?k.host+' · ':'')+'through '+k.via.map(n=>n===k.link?'pairing link':n).join(', ')));
  const ul=el('ul','rtl');(k.tunnels||[]).forEach(t=>{const li=el('li');li.appendChild(el('span',null,t.name));const p=el('span','pill '+(t.health==='ok'?'p-up':t.state==='active'?'p-down':'p-off'));p.append(el('i'),t.health==='ok'?'up':t.state==='active'?'no link':'stopped');li.appendChild(p);ul.appendChild(li)});
  if(k.online&&!(k.tunnels||[]).length)ul.appendChild(el('li','empty','No tunnels listed.'));
  c.appendChild(ul);
  if(bare&&P.newTunnel){const nb=el('div','kh-next');nb.appendChild(el('p','note','No port is forwarded yet. Make a tunnel to use this exit server.'));
    const b=el('button','btn pri sm','Make the first tunnel');b.type='button';b.onclick=()=>P.newTunnel();nb.appendChild(b);c.appendChild(nb)}
  return c;
}
function renderKharej(){
  const kh=S.ov.kharej;$('#khSub').textContent=kh.length?kh.length+' paired':'';
  const l=$('#khList');const geo=S.ov.geo||{};
  const sig=JSON.stringify(kh.map(k=>[k.host,k.online,k.version,k.caps,k.error,k.via,k.link,k.tunnels,geo[k.host]]));
  if(l.dataset.sig===sig)return;
  l.dataset.sig=sig;l.textContent='';
  if(!kh.length){l.appendChild(el('div','empty','No exit server is paired yet. Exit servers, then Add the exit server, with the pairing token the exit server shows.'));return}
  kh.forEach(k=>l.appendChild(khCard(k)));
}

/* routes: per Kharej host, the summed live rate of the local tunnels paired with it */
function kTun(k){const n=k.via.filter(v=>v!==k.link).length;return n?n+' tunnel'+(n>1?'s':''):'paired, no tunnel yet'}
function hostRate(k){let d=0;k.via.forEach(n=>{const l=S.live[n];if(l)d+=l.down});return d}
function hostUp(k){let u=0;k.via.forEach(n=>{const l=S.live[n];if(l)u+=l.up});return u}
function hostRtt(k){let r=0,c=0;k.via.forEach(n=>{const l=S.live[n];if(l&&l.metrics&&l.alive&&l.rtt){r+=l.rtt;c++}});return c?r/c:0}
function renderRoutes(){
  const ov=S.ov;const kh=ov.kharej;
  $('#mapSub').textContent=ov.tunnels.length+' tunnels · '+kh.length+' exit';
  const geo=ov.geo||{};const busy=kh.slice().sort((a,b)=>hostRate(b)-hostRate(a));
  const top2=busy.slice(0,2);
  const sig=JSON.stringify([kh.length,kh.some(k=>!k.online),top2.map(k=>[k.host,(geo[k.host]&&geo[k.host].city)||''])]);
  const r=$('#routes');
  if(r.dataset.sig!==sig){
    r.dataset.sig=sig;
    const chips=$('#mapChips');chips.textContent='';
    const ch=(cls,t)=>{const c=el('span','chip');const i=el('i');i.style.background=cls;c.append(i,t);chips.appendChild(c)};
    ch('var(--violet)','this server');if(kh.length)ch('var(--green)','Exit server, up');if(kh.some(k=>!k.online))ch('var(--red)','unreachable');
    r.textContent='';
    top2.forEach(k=>{const g=geo[k.host];const b=el('div','rt');b.appendChild(el('div','lab','to '+(g&&g.city||k.host)));const v=el('div','mid n');v.dataset.host=k.host;v.append(fmtRate(hostRate(k)));v.appendChild(el('span','unit','MB/s'));b.appendChild(v);r.appendChild(b)});
    const mv=el('div','rt');mv.appendChild(el('div','lab','moved, last 24 h'));const v=el('div','mid n');v.id='movedNum';v.textContent=fmtBytes(S.day.moved);mv.appendChild(v);r.appendChild(mv);
  }else{
    r.querySelectorAll('[data-host]').forEach(v=>{const k=kh.find(x=>x.host===v.dataset.host);if(k)v.firstChild.textContent=fmtRate(hostRate(k))});
    const mv=$('#movedNum');if(mv)mv.textContent=fmtBytes(S.day.moved);
  }
  if(S.mapStarted)mapPlaces();
}

/* live numbers */
function odo(e,val){
  const str=val.toFixed(1);
  if(e.dataset.len!==String(str.length)){
    e.textContent='';e.dataset.len=str.length;
    const o=el('span','odo');o.setAttribute('aria-hidden','true');const dot=str.indexOf('.');
    str.split('').forEach((ch,i)=>{if(/\d/.test(ch)){const c=el('span','c'+(i>dot?' dec':''));for(let d=0;d<10;d++)c.appendChild(el('span',null,String(d)));o.appendChild(c)}else o.appendChild(el('span','dec',ch))});
    e.appendChild(o);e.appendChild(el('span','unit','MB/s'));
  }
  e.setAttribute('aria-label',str+' megabytes per second');
  const cs=e.querySelectorAll('.c');let k=0;str.split('').forEach(ch=>{if(/\d/.test(ch)){cs[k].style.transform='translateY(-'+ch+'em)';k++}});
}
function renderLive(down,up){
  if(!S.ov||modal())return;
  odo($('#odo'),mb(down));$('#upNow').textContent=mb(up).toFixed(1);
  // health counts the tunnels meant to run; one stopped by hand is not a problem
  const want=S.ov.tunnels.filter(t=>t.enabled||t.active);const ups=want.filter(t=>statusOf(t)[0]==='p-up').length;
  $('#upChip').lastChild.textContent=ups+' of '+want.length+' up';
  stripes();
  const ls=Object.values(S.live).filter(l=>l.metrics&&l.alive);
  $('#kvRtt').textContent=ls.length?(ls.reduce((a,l)=>a+l.rtt,0)/ls.length).toFixed(0)+' ms':'–';
  $('#kvLoss').textContent=ls.length?Math.max(...ls.map(l=>l.loss)).toFixed(1)+'%':'–';
  $('#kvConns').textContent=Object.values(S.live).reduce((a,l)=>a+(l.conns||0),0).toLocaleString('en-US');
  document.querySelectorAll('#rows tr').forEach(tr=>{const l=S.live[tr.dataset.name];if(!l||!l.metrics)return;tr.querySelector('[data-k=down]').textContent=fmtRate(l.down)+' MB/s';tr.querySelector('[data-k=up]').textContent=fmtRate(l.up)+' MB/s'});
  document.querySelectorAll('#routes [data-host]').forEach(v=>{const k=S.ov.kharej.find(x=>x.host===v.dataset.host);if(k)v.firstChild.textContent=fmtRate(hostRate(k))});
  document.querySelectorAll('#mapw .tip[data-mhost]').forEach(t=>{const k=S.ov.kharej.find(x=>x.host===t.dataset.mhost);if(!k)return;
    const sub=t.querySelector('.lab');if(!sub)return;
    if(!k.online){sub.textContent='unreachable';return}
    const rtt=hostRtt(k);sub.textContent=kTun(k)+(rtt?' · '+rtt.toFixed(0)+' ms':'')});
  if(S.drawer)drawerLive();
  if(window.PANEL&&PANEL.onLive)PANEL.onLive(down,up);
}
function stripes(){
  // 30 bars of 2 s each = the last 60 s, so the labels under them are true; each bar is that pair's average
  const svg=$('#sbars');const src=S.series.slice(-60),last=[];for(let i=src.length%2;i<src.length;i+=2)last.push({down:(src[i].down+(src[i+1]||src[i]).down)/2});
  const n=30,bw=300/n;const top=Math.max(131072,...last.map(s=>s.down));$('#sbTop').textContent='bar top '+mb(top).toFixed(mb(top)<10?1:0)+' MB/s';
  let s='<defs><pattern id="hz" width="4" height="4" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><rect width="1.6" height="4" fill="#3a3a41"/></pattern></defs>';
  for(let i=0;i<n-last.length;i++)s+=`<rect x="${(i*bw+1).toFixed(2)}" y="81" width="${(bw-2).toFixed(2)}" height="3" rx="1.5" fill="#232327"/>`;
  last.forEach((p,i)=>{const x=(n-last.length+i)*bw;const hh=Math.max(3,p.down/top*82);s+=`<rect x="${(x+1).toFixed(2)}" y="${(84-hh).toFixed(2)}" width="${(bw-2).toFixed(2)}" height="${hh.toFixed(2)}" rx="1.5" fill="${i===last.length-1?'#3ee08a':'url(#hz)'}"/>`});
  svg.innerHTML=s;
}
/* throughput: the server keeps every minute of the last 24 h (api/throughput), so the chart and the totals are the
   same for every visit and survive a reload (field report 2026-12-04: "this visit" was useless). */
async function loadThroughput(){
  const h=S.tp.h;let r,d;try{[r,d]=await Promise.all([api('throughput?h='+h),h===24?null:api('throughput?h=24')])}catch(e){return}
  if(!r||!r.ok)return;d=d&&d.ok?d:r;
  S.tp={h,pts:r.j.points||[],md:r.j.moved_down||0,mu:r.j.moved_up||0,step:r.j.step||60};
  const dp=d.j.points||[];S.day={peak:d.j.peak_down!=null?d.j.peak_down:dp.reduce((a,p)=>Math.max(a,p[1]),0),moved:(d.j.moved_down||0)+(d.j.moved_up||0)};
  $('#peak').textContent=mb(S.day.peak).toFixed(1);const mv=$('#movedNum');if(mv)mv.textContent=fmtBytes(S.day.moved);
  chart();
}
document.querySelectorAll('#tpR .och').forEach(b=>b.addEventListener('click',()=>{
  document.querySelectorAll('#tpR .och').forEach(x=>x.classList.toggle('on',x===b));S.tp.h=+b.dataset.h;loadThroughput()}));
function chart(){
  const svg=$('#tsvg'),box=svg.parentNode;$('#tt').hidden=true;
  const L=44,R=14,T=28,B=24,gap=18,uH=32;
  const W=Math.max(320,box.clientWidth||640),H=Math.max(244,box.clientHeight||244); // 1 unit = 1 px: the dots stay round
  svg.setAttribute('viewBox','0 0 '+W+' '+H);const d=S.tp.pts;const n=d.length;const h=S.tp.h;
  const now=Date.now()/1000,from=now-h*3600;
  const foot=(a,p,l)=>{$('#fAvg').textContent=a;$('#fPeak').textContent=p;$('#fLow').textContent=l;$('#fMoved').textContent=fmtBytes(S.tp.md+S.tp.mu)};
  if(!n){svg.innerHTML=`<text x="${W/2}" y="${H/2}" text-anchor="middle">No traffic recorded in the last ${h} h yet.</text>`;foot('–','–','–');return}
  const niceTop=m=>{if(m<=0)return 1;const p=Math.pow(10,Math.floor(Math.log10(m))),f=m/p;return (f<=1?1:f<=1.5?1.5:f<=2?2:f<=3?3:f<=5?5:f<=7.5?7.5:10)*p};
  const vals=d.map(p=>mb(p[1])),ups=d.map(p=>mb(p[2]||0));
  const peakD=Math.max(...vals),peakU=Math.max(...ups),top=niceTop(Math.max(0.5,peakD)),topUp=niceTop(Math.max(0.1,peakU));
  const x0=L+4,xMax=W-R,u0=H-B,uTop=u0-uH,y0=uTop-gap,yTop=T;
  const X=t=>x0+Math.max(0,Math.min(1,(t-from)/(h*3600)))*(xMax-x0);
  const Y=v=>y0-(Math.max(0,v)/top)*(y0-yTop),YU=v=>u0-(Math.max(0,v)/topUp)*uH;
  // Two synchronized halftone dot bands: download on top (tapered dot radius and opacity from crest to base,
  // with an electric-blue spotlight trailing the active cursor), compact upload strip below on its own scale.
  const CW=7,RH=6,uRH=5,maxRD=Math.max(1,Math.floor((y0-yTop)/RH)),maxRU=Math.max(1,Math.floor(uH/uRH));
  const fmtTick=v=>v===0?'0':v>=10?v.toFixed(0):v>=1?(v%1?v.toFixed(1):v.toFixed(0)):v.toFixed(2);
  let s=`<defs><pattern id="dg" x="${(x0-CW/2).toFixed(1)}" y="${(y0-RH/2).toFixed(1)}" width="${CW}" height="${RH}" patternUnits="userSpaceOnUse"><circle cx="${CW/2}" cy="${RH/2}" r=".85" class="dgrid"/></pattern></defs>`;
  s+=`<rect x="${(x0-CW/2).toFixed(1)}" y="${yTop}" width="${Math.max(0,xMax-x0+CW).toFixed(1)}" height="${(y0-yTop+RH/2).toFixed(1)}" fill="url(#dg)"/>`;
  for(let k=0;k<=2;k++){const v=top*k/2,yy=Y(v);
    if(k>0)s+=`<line x1="${L}" x2="${xMax}" y1="${yy.toFixed(1)}" y2="${yy.toFixed(1)}" class="tp-guide"/>`;
    s+=`<text x="0" y="${(yy+3.5).toFixed(1)}">${fmtTick(v)}</text>`}
  s+=`<line x1="${L}" x2="${xMax}" y1="${u0.toFixed(1)}" y2="${u0.toFixed(1)}" class="tp-guide"/>`;
  s+=`<text x="0" y="${(uTop+uH/2+3).toFixed(1)}" class="tp-ulab">UP</text>`;
  s+=`<text x="${xMax}" y="${(uTop-2).toFixed(1)}" text-anchor="end" class="tp-upeak">↑ peak ${peakU.toFixed(peakU<10?1:0)} MB/s</text>`;
  // the highest point inside a column, else linear interpolation between neighbours; a gap longer than two buckets stays dark
  const at=(x,arr)=>{let v=-1;d.forEach((p,i)=>{const px=X(p[0]);if(px>=x-CW/2&&px<x+CW/2)v=Math.max(v,arr[i])});
    if(v<0){const j=d.findIndex(p=>X(p[0])>=x);if(j>0&&d[j][0]-d[j-1][0]<=2*S.tp.step){const a=X(d[j-1][0]),b=X(d[j][0]);v=arr[j-1]+(arr[j]-arr[j-1])*(b>a?(x-a)/(b-a):0)}}return v};
  const nearT=x=>{let bt=from+(x-x0)/Math.max(1,xMax-x0)*h*3600,bd=CW*1.2;
    for(let i=0;i<n;i++){const dd=Math.abs(X(d[i][0])-x);if(dd<bd){bd=dd;bt=d[i][0]}}return bt};
  const intro=S.tpIntro!==h&&!RM;S.tpIntro=h;const cols=[];let dMarkup='',uMarkup='';
  for(let x=x0;x<=xMax+0.5;x+=CW){
    const vd=at(x,vals),vu=Math.max(0,at(x,ups));if(vd<0&&vu<=0)continue;
    const vdc=Math.max(0,vd);
    const kd=vdc>0?Math.max(0,Math.min(maxRD,Math.round((y0-Y(vdc))/RH))):0;
    const ku=vu>0?Math.max(0,Math.min(maxRU,Math.round((u0-YU(vu))/uRH))):0;
    const xr=Number(x.toFixed(1)),cyD=Number((y0-kd*RH).toFixed(1)),cyU=Number((u0-ku*uRH).toFixed(1));
    let dg=`<g class="col" data-i="${cols.length}">`;
    for(let i=0;i<=kd;i++){const f=kd>0?i/kd:1;const r=(0.82+1.50*Math.pow(f,0.58)).toFixed(2),op=(0.14+0.86*Math.pow(f,0.78)).toFixed(2);
      dg+=`<circle cx="${xr}" cy="${(y0-i*RH).toFixed(1)}" r="${r}" fill="currentColor" fill-opacity="${op}"/>`}
    dMarkup+=dg+'</g>';
    let ug=`<g class="ucol" data-i="${cols.length}">`;
    for(let i=0;i<=ku;i++){const f=ku>0?i/ku:1;const r=(0.70+1.05*Math.pow(f,0.62)).toFixed(2),op=(0.18+0.78*Math.pow(f,0.85)).toFixed(2);
      ug+=`<circle cx="${xr}" cy="${(u0-i*uRH).toFixed(1)}" r="${r}" fill="currentColor" fill-opacity="${op}"/>`}
    uMarkup+=ug+'</g>';
    cols.push({x:xr,t:nearT(x),vd:vdc,vu,cyD,cyU});
  }
  const avg=vals.reduce((a,b)=>a+b,0)/n;const ay=Y(avg);
  s+=`<line x1="${L}" x2="${xMax}" y1="${ay.toFixed(1)}" y2="${ay.toFixed(1)}" class="ref"/>`;
  s+=dMarkup+uMarkup;
  s+=`<text x="${xMax-10}" y="${Math.max(yTop+10,ay-6).toFixed(1)}" text-anchor="end" class="rl">avg ${avg.toFixed(1)} MB/s</text>`;
  // bottom clock axis with subtle tick marks
  const ticks=4;
  for(let k=0;k<=ticks;k++){const tx=x0+(xMax-x0)*k/ticks;const lab=k===0?h+' h ago':k===ticks?'now':hhmm(from+h*3600*k/ticks);
    const anc=k===0?'start':k===ticks?'end':'middle';
    s+=`<line x1="${tx.toFixed(1)}" x2="${tx.toFixed(1)}" y1="${u0+4}" y2="${u0+8}" class="tp-tick"/>`;
    s+=`<text x="${tx.toFixed(1)}" y="${H-3}" text-anchor="${anc}">${lab}</text>`}
  if(cols.length){
    s+=`<g class="tp-cur"><line class="tp-line" x1="0" x2="0" y1="${yTop-8}" y2="${u0+4}"/>`+
      `<g class="tp-bd"><circle class="tp-halo" cx="0" cy="0" r="6.5"/><circle class="fgdot" cx="0" cy="0" r="3.4"/></g>`+
      `<g class="tp-bu"><circle class="fgdot" cx="0" cy="0" r="2.3"/></g>`+
      `<text class="hv tp-rd" x="-10" y="${yTop-12}" text-anchor="end"><tspan class="rd-d"></tspan><tspan class="rd-s"> · </tspan><tspan class="rd-u"></tspan><tspan class="rd-t"></tspan></text></g>`;
  }
  svg.innerHTML=s;svg.classList.toggle('intro',intro);svg.classList.remove('hot');
  foot(avg.toFixed(1)+' MB/s',peakD.toFixed(1)+' MB/s',Math.min(...vals).toFixed(1)+' MB/s');
  const dEls=[...svg.querySelectorAll('g.col')],uEls=[...svg.querySelectorAll('g.ucol')];
  if(intro){dEls.forEach((g,k)=>{g.style.animationDelay=(k*4)+'ms'});uEls.forEach((g,k)=>{g.style.animationDelay=(k*4)+'ms'})}
  if(!cols.length){svg.onpointermove=null;svg.onpointerleave=null;return}
  const cur=svg.querySelector('.tp-cur'),bd=svg.querySelector('.tp-bd'),bu=svg.querySelector('.tp-bu'),rd=svg.querySelector('.tp-rd');
  const rdD=rd.querySelector('.rd-d'),rdU=rd.querySelector('.rd-u'),rdT=rd.querySelector('.rd-t');
  const TRAIL=16,flipX=x0+(xMax-x0)*0.56;let lastIdx=-1,lastHot=null;
  const paintCursor=(idx,hot)=>{
    if(idx===lastIdx&&hot===lastHot)return;
    lastIdx=idx;lastHot=hot;
    const c=cols[idx];
    cur.style.transform=`translateX(${c.x}px)`;
    bd.style.transform=`translateY(${c.cyD}px)`;
    bu.style.transform=`translateY(${c.cyU}px)`;
    const left=c.x>flipX;
    rd.setAttribute('x',left?'-10':'10');rd.setAttribute('text-anchor',left?'end':'start');
    rdD.textContent=c.vd.toFixed(1)+' MB/s';
    rdU.textContent='↑ '+c.vu.toFixed(1);
    rdT.textContent=hot?' · '+hhmm(c.t):' · now';
    svg.classList.toggle('hot',hot);
    for(let k=0;k<cols.length;k++){
      const dist=idx-k,dg=dEls[k],ug=uEls[k];
      if(dist<0){dg.style.color='';dg.style.opacity='0.24';ug.style.opacity='0.2'}
      else if(dist<=TRAIL){
        const b=Math.pow(1-dist/TRAIL,1.15),pct=Math.round(b*100);
        dg.style.color=pct>2?`color-mix(in srgb,var(--blue) ${pct}%,var(--fg))`:'';
        dg.style.opacity='1';ug.style.opacity=(0.68+0.32*b).toFixed(2);
      }else{dg.style.color='';dg.style.opacity=hot?'0.84':'0.94';ug.style.opacity=hot?'0.64':'0.76'}
    }
  };
  const restIdx=cols.length-1;
  paintCursor(restIdx,false);
  const pickAt=e=>{const b=svg.getBoundingClientRect();const px=(e.clientX-b.left)/b.width*W;
    let best=0,md=1e9;for(let k=0;k<cols.length;k++){const dd=Math.abs(cols[k].x-px);if(dd<md){md=dd;best=k}}
    S.tpHoverT=cols[best].t;paintCursor(best,true)};
  if(S.tpHoverT!=null&&svg.matches(':hover')){let best=restIdx,md=1e9;cols.forEach((c,k)=>{const dd=Math.abs(c.t-S.tpHoverT);if(dd<md){md=dd;best=k}});paintCursor(best,true)}
  svg.onpointermove=pickAt;
  svg.onpointerdown=pickAt;
  svg.onpointerleave=()=>{S.tpHoverT=null;paintCursor(restIdx,false)};
}

// drawn in real pixels, so it redraws when its box changes size (and once the page holding it is shown)
new ResizeObserver(()=>{if(S.tp&&S.tp.pts&&$('#tsvg').parentNode.clientWidth)chart()}).observe($('#tsvg').parentNode);

/* ---------- map ---------- */
// Equirectangular network atlas with coastline-highlighted halftone dots, subtle lat/lon graticule,
// atmospheric hub glows, bidirectional luminous route comets and live hub beacons.
let MAPB={L0:-11,L1:66,A0:25.5,A1:66};const map={sig:''};
function fitBounds(lls,w,h){
  const lo=lls.map(p=>p[0]),la=lls.map(p=>p[1]);const l0=Math.min(...lo),l1=Math.max(...lo),a0=Math.min(...la),a1=Math.max(...la);
  const k=Math.max(0.35,Math.cos((a0+a1)/2*Math.PI/180));const A=w/h;
  let dl=Math.max((l1-l0)*1.55,48),da=Math.max((a1-a0)*2.1,28);
  if(dl*k/da<A)dl=A*da/k;else da=dl*k/A;
  if(da>142){da=142;dl=Math.min(360,A*da/k)}
  let ca=(a0+a1)/2+da*0.03;const cl=(l0+l1)/2;
  if(ca+da/2>84)ca=84-da/2;if(ca-da/2<-62)ca=-62+da/2;
  return {L0:cl-dl/2,L1:cl+dl/2,A0:ca-da/2,A1:ca+da/2};
}
function projM(ll,w,h){return [(ll[0]-MAPB.L0)/(MAPB.L1-MAPB.L0)*w,(MAPB.A1-ll[1])/(MAPB.A1-MAPB.A0)*h]}
function edgeFade(sx,sy,w,h){
  const fx=Math.min(1,sx/(w*0.09),(w-sx)/(w*0.09)),fy=Math.min(1,sy/(h*0.12),(h-sy)/(h*0.12));
  const f=Math.max(0,fx*fy);return f*f*(3-2*f);
}
function drawGraticule(x,w,h,ic,lt){
  const step=MAPB.L1-MAPB.L0>150?30:15;
  const gA=lt?0.055:0.045,tA=lt?0.12:0.1;
  x.save();x.lineWidth=0.6;
  const lStart=Math.ceil(MAPB.L0/step)*step,aStart=Math.ceil(MAPB.A0/step)*step;
  for(let lon=lStart;lon<=MAPB.L1;lon+=step){
    const sx=projM([lon,0],w,h)[0],ef=Math.min(1,sx/(w*0.12),(w-sx)/(w*0.12));if(ef<=0)continue;
    const g=x.createLinearGradient(0,0,0,h);
    g.addColorStop(0,`rgba(${ic},0)`);g.addColorStop(0.15,`rgba(${ic},${(gA*ef).toFixed(3)})`);
    g.addColorStop(0.85,`rgba(${ic},${(gA*ef).toFixed(3)})`);g.addColorStop(1,`rgba(${ic},0)`);
    x.strokeStyle=g;x.beginPath();x.moveTo(sx,0);x.lineTo(sx,h);x.stroke();
  }
  for(let lat=aStart;lat<=MAPB.A1;lat+=step){
    const sy=projM([0,lat],w,h)[1],ef=Math.min(1,sy/(h*0.15),(h-sy)/(h*0.15));if(ef<=0)continue;
    const g=x.createLinearGradient(0,0,w,0);
    g.addColorStop(0,`rgba(${ic},0)`);g.addColorStop(0.12,`rgba(${ic},${(gA*ef).toFixed(3)})`);
    g.addColorStop(0.88,`rgba(${ic},${(gA*ef).toFixed(3)})`);g.addColorStop(1,`rgba(${ic},0)`);
    x.strokeStyle=g;x.beginPath();x.moveTo(0,sy);x.lineTo(w,sy);x.stroke();
  }
  // crisp tiny crosshairs at lat/lon intersections
  x.strokeStyle=`rgba(${ic},${tA})`;x.lineWidth=0.7;
  for(let lon=lStart;lon<=MAPB.L1;lon+=step)for(let lat=aStart;lat<=MAPB.A1;lat+=step){
    const [sx,sy]=projM([lon,lat],w,h),ef=edgeFade(sx,sy,w,h);if(ef<0.35)continue;
    x.beginPath();x.moveTo(sx-2.5,sy);x.lineTo(sx+2.5,sy);x.moveTo(sx,sy-2.5);x.lineTo(sx,sy+2.5);x.stroke();
  }
  x.restore();
}
function drawHubAuras(x,w,h,pl,lt){
  const a=projM(pl.me.ll,w,h),rad=Math.max(70,Math.min(w,h)*0.38);
  const aura=(pt,rgb,al)=>{const g=x.createRadialGradient(pt[0],pt[1],0,pt[0],pt[1],rad);
    g.addColorStop(0,`rgba(${rgb},${al})`);g.addColorStop(0.45,`rgba(${rgb},${(al*0.35).toFixed(3)})`);g.addColorStop(1,`rgba(${rgb},0)`);
    x.fillStyle=g;x.beginPath();x.arc(pt[0],pt[1],rad,0,6.283);x.fill()};
  aura(a,C_IR,lt?0.16:0.18);
  pl.kh.forEach(pk=>aura(projM(pk.ll,w,h),pk.k.online?C_OK:C_BAD,lt?0.14:0.16));
}
function buildMap(w,h){
  const pl=map.pl;MAPB=fitBounds([pl.me.ll,...pl.kh.map(x=>x.ll)],w,h);
  const pitch=w<520?4.4:5.0,cols=Math.floor(w/pitch),rows=Math.floor(h/pitch),ox=(w-cols*pitch)/2+pitch/2,oy=(h-rows*pitch)/2+pitch/2;
  const iran=pl.me.cc==='IR'||pl.me.cc==='IR?';
  const ir=projM(pl.me.ll,w,h),kPts=pl.kh.map(pk=>projM(pk.ll,w,h));
  const haloR=Math.max(46,Math.min(w,h)*0.24);
  const landG=new Uint8Array(rows*cols);
  for(let j=0;j<rows;j++)for(let i=0;i<cols;i++){
    const sx=ox+i*pitch,sy=oy+j*pitch;
    const lon=MAPB.L0+sx/w*(MAPB.L1-MAPB.L0),lat=MAPB.A1-sy/h*(MAPB.A1-MAPB.A0);
    if(isLand(lon,lat))landG[j*cols+i]=1;
  }
  const pts=[];let md=1;
  for(let j=0;j<rows;j++)for(let i=0;i<cols;i++){
    if(!landG[j*cols+i])continue;
    const sx=ox+i*pitch,sy=oy+j*pitch;
    const ef=edgeFade(sx,sy,w,h);if(ef<=0.02)continue;
    const lon=MAPB.L0+sx/w*(MAPB.L1-MAPB.L0),lat=MAPB.A1-sy/h*(MAPB.A1-MAPB.A0);
    const coast=(i>0&&!landG[j*cols+i-1])||(i+1<cols&&!landG[j*cols+i+1])||(j>0&&!landG[(j-1)*cols+i])||(j+1<rows&&!landG[(j+1)*cols+i]);
    const d=Math.hypot(sx-ir[0],sy-ir[1]);if(d>md)md=d;
    // soft radial hub tinting: Iran polygon or smooth radial falloff around each server
    let hit=null,tint=0;
    const dMe=d;
    if(iran&&regionOf(lon,lat)){hit=-1;tint=0.82}
    else if(dMe<haloR){hit=-1;tint=Math.pow(1-dMe/haloR,1.6)*0.92}
    for(let n=0;n<kPts.length;n++){
      const dk=Math.hypot(sx-kPts[n][0],sy-kPts[n][1]);
      if(dk<haloR){const t2=Math.pow(1-dk/haloR,1.6)*0.92;if(t2>tint){hit=n;tint=t2}}
    }
    pts.push([sx,sy,coast?1:0,hit,tint,hash(i,j),d,ef]);
  }
  map.pts=pts;map.md=md;map.pitch=pitch;
  // pre-render settled static cartography onto an offscreen canvas so steady-state 60fps draws cost ~0.1 ms
  const dpr=Math.min(2,window.devicePixelRatio||1);
  const bg=document.createElement('canvas');bg.width=Math.max(1,Math.round(w*dpr));bg.height=Math.max(1,Math.round(h*dpr));
  const bx=bg.getContext('2d');bx.setTransform(dpr,0,0,dpr,0,0);
  const ic=ink(),lt=document.documentElement.dataset.theme==='light';
  drawGraticule(bx,w,h,ic,lt);
  drawHubAuras(bx,w,h,pl,lt);
  const r=pitch*0.24,kh=pl.kh;
  for(const p of pts){
    const ef=p[7],coast=p[2],hit=p[3],tint=p[4];
    const baseA=(coast?(lt?0.52:0.56):(lt?0.18:0.22)+0.16*p[5])*ef;
    if(hit!==null&&tint>0.06){
      const rgb=hit<0?C_IR:(kh[hit]&&kh[hit].k.online?C_OK:C_BAD);
      bx.fillStyle=`rgba(${rgb},${Math.min(0.95,(baseA+tint*0.58)*ef).toFixed(3)})`;
      bx.beginPath();bx.arc(p[0],p[1],r*(coast?1.18:0.95+tint*0.2),0,6.283);bx.fill();
    }else{
      bx.fillStyle=`rgba(${ic},${baseA.toFixed(3)})`;
      bx.beginPath();bx.arc(p[0],p[1],r*(coast?1.14:0.86),0,6.283);bx.fill();
    }
  }
  map.bg=bg;
}
function mapPlaces(){
  if(!S.ov)return;const pl=places();
  const sig=JSON.stringify([ink(),pl.me.ll,pl.kh.map(x=>[x.ll,x.k.online])]);map.pl=pl;
  if(sig!==map.sig&&map.g){map.sig=sig;buildMap(map.g.w,map.g.h);if(!map.introDone){map.introDone=true;map.t0=performance.now()}}
  placeTips();
}
function placeTips(force){
  const c=$('#map');const w=c.clientWidth,h=c.clientHeight;const wrap=$('#mapw');if(!S.ov||!map.pl){wrap.querySelectorAll('.tip').forEach(t=>t.remove());wrap.dataset.tsig='';return}
  const me=map.pl.me;
  const tsig=JSON.stringify([w,h,me.ll,me.city,S.ov.host.name,map.pl.kh.map(x=>[x.ll,x.city,x.k.host,x.k.online,kTun(x.k)])]);
  if(!force&&wrap.dataset.tsig===tsig)return;
  wrap.dataset.tsig=tsig;
  wrap.querySelectorAll('.tip').forEach(t=>t.remove());
  const meP=projM(me.ll,w,h);
  const khPs=map.pl.kh.map(x=>projM(x.ll,w,h));
  const avgKx=khPs.length?khPs.reduce((a,p)=>a+p[0],0)/khPs.length:meP[0]-100;
  const tip=(ll,dot,name,sub,pref,mhost)=>{const p=projM(ll,w,h);
    const t=el('div','tip '+pref[0]+(S.mapShown?' on':''));const i=el('i');i.style.background=dot;i.style.boxShadow=`0 0 8px ${dot}`;
    if(mhost)t.dataset.mhost=mhost;
    t.append(i,el('b',null,name),el('span','lab',sub));t.style.left=p[0]+'px';t.style.top=p[1]+'px';wrap.appendChild(t);
    // keep labels clear of the route arc and inside the map frame
    const W=wrap.getBoundingClientRect();const hit=r=>r.left<W.left+6||r.right>W.right-6||r.top<W.top+6||r.bottom>W.bottom-6||put.some(q=>r.left<q.right+4&&r.right>q.left-4&&r.top<q.bottom+4&&r.bottom>q.top-4);
    let ok=false;
    for(const k of pref){t.className='tip '+k+(S.mapShown?' on':'');if(!hit(t.getBoundingClientRect())){ok=true;break}}
    if(!ok){t.className='tip '+pref[0]+(S.mapShown?' on':'');
      for(const dy of [-26,26,-52,52]){t.style.top=(p[1]+dy)+'px';if(!hit(t.getBoundingClientRect())){ok=true;break}}
      if(!ok)t.style.top=p[1]+'px'}
    put.push(t.getBoundingClientRect())};
  const put=[];
  // entry server: place outward/below so it stays clear of the northern route arc
  const mePref=meP[0]>=avgKx?['dn','rt','up','lf']:['dn','lf','up','rt'];
  tip(me.ll,'var(--violet)',me.city||(S.ov.host.name||'this server'),me.city?'this server':'this server · place unknown',mePref,null);
  map.pl.kh.forEach((x,idx)=>{
    const p=khPs[idx],k=x.k,rtt=hostRtt(k);
    const pref=p[0]<=meP[0]?['lf','dn','up','rt']:['rt','dn','up','lf'];
    const sub=k.online?kTun(k)+(rtt?' · '+rtt.toFixed(0)+' ms':''):'unreachable';
    tip(x.ll,k.online?'var(--green)':'var(--red)',x.city||k.host,sub,pref,k.host);
  });
}
function startMap(){
  S.mapStarted=true;const c=$('#map');map.g=fitCanvas(c);map.sig='';map.introDone=false;map.t0=performance.now();mapPlaces();
  new ResizeObserver(()=>{if(!c.clientWidth||!c.clientHeight)return;map.g=fitCanvas(c);if(map.pl){buildMap(map.g.w,map.g.h);placeTips(true)}}).observe(c);
  setTimeout(()=>{S.mapShown=true;document.querySelectorAll('.tip').forEach(t=>t.classList.add('on'))},RM?0:1600);
  const draw=(now)=>{
    requestAnimationFrame(draw);
    if(document.hidden||$('#vOverview').hidden||!map.pts||modal())return;
    const {x,w,h}=map.g;const t=(now-map.t0)/1000;x.clearRect(0,0,w,h);
    const fdt=Math.min(0.1,(now-(map.last||now))/1000);map.last=now;map.ph=map.ph||{};map.uph=map.uph||{};
    const kh=map.pl.kh,ic=ink(),lt=document.documentElement.dataset.theme==='light';
    const intro=RM?1:Math.min(1,t/1.35);
    if(intro>=1&&map.bg){
      x.drawImage(map.bg,0,0,w,h);
    }else{
      x.save();x.globalAlpha=intro;drawGraticule(x,w,h,ic,lt);drawHubAuras(x,w,h,map.pl,lt);x.restore();
      const r=map.pitch*0.24;
      for(const p of map.pts){
        const f=Math.max(0,Math.min(1,(intro*1.25*map.md-p[6])/(map.md*0.18)));if(f<=0)continue;
        const ef=p[7]*f,coast=p[2],hit=p[3],tint=p[4];
        const baseA=(coast?(lt?0.52:0.56):(lt?0.18:0.22)+0.16*p[5])*ef;
        if(hit!==null&&tint>0.06){
          const rgb=hit<0?C_IR:(kh[hit]&&kh[hit].k.online?C_OK:C_BAD);
          x.fillStyle=`rgba(${rgb},${Math.min(0.95,(baseA+tint*0.58)*f).toFixed(3)})`;
          x.beginPath();x.arc(p[0],p[1],r*(coast?1.18:0.95+tint*0.2),0,6.283);x.fill();
        }else{
          x.fillStyle=`rgba(${ic},${baseA.toFixed(3)})`;
          x.beginPath();x.arc(p[0],p[1],r*(coast?1.14:0.86),0,6.283);x.fill();
        }
      }
    }
    const a=projM(map.pl.me.ll,w,h);
    const ar=RM?1:Math.max(0,Math.min(1,(t-0.75)/0.85));
    const easeAr=1-Math.pow(1-ar,3);
    const comet=(B,head,dir,rgb,tailLen,steps,headR,bright)=>{
      for(let j=0;j<steps;j++){
        const s=head-dir*j*(tailLen/steps);if(s<0||s>1)continue;
        const q=B(s),al=Math.pow(1-j/steps,1.7);
        x.fillStyle=`rgba(${rgb},${(al*bright).toFixed(3)})`;
        x.beginPath();x.arc(q[0],q[1],0.55+(headR-0.55)*al,0,6.283);x.fill();
      }
      if(head>=0&&head<=1){
        const q=B(head);
        const g=x.createRadialGradient(q[0],q[1],0,q[0],q[1],headR*4.2);
        g.addColorStop(0,`rgba(${rgb},${(bright*0.7).toFixed(3)})`);g.addColorStop(1,`rgba(${rgb},0)`);
        x.fillStyle=g;x.beginPath();x.arc(q[0],q[1],headR*4.2,0,6.283);x.fill();
        x.fillStyle=lt?`rgb(${rgb})`:'#ffffff';
        x.beginPath();x.arc(q[0],q[1],headR*0.72,0,6.283);x.fill();
      }
    };
    const beacon=(pt,rgb,phaseOff,rad)=>{
      // two staggered radar pulse rings + soft breathing core + crisp pin
      for(let r2=0;r2<2;r2++){
        const ph=(t*0.38+phaseOff+r2*0.5)%1;
        x.strokeStyle=`rgba(${rgb},${((1-ph)*(1-ph)*0.55).toFixed(3)})`;
        x.lineWidth=1.1;x.beginPath();x.arc(pt[0],pt[1],rad+ph*20,0,6.283);x.stroke();
      }
      const br=0.85+0.15*Math.sin(t*2.4+phaseOff*6);
      const gl=x.createRadialGradient(pt[0],pt[1],0,pt[0],pt[1],rad*4.2);
      gl.addColorStop(0,`rgba(${rgb},${(0.45*br).toFixed(3)})`);gl.addColorStop(1,`rgba(${rgb},0)`);
      x.fillStyle=gl;x.beginPath();x.arc(pt[0],pt[1],rad*4.2,0,6.283);x.fill();
      x.fillStyle=lt?'#ffffff':'#141416';x.beginPath();x.arc(pt[0],pt[1],rad+1.8,0,6.283);x.fill();
      x.fillStyle=`rgb(${rgb})`;x.beginPath();x.arc(pt[0],pt[1],rad,0,6.283);x.fill();
      x.fillStyle=lt?'#ffffff':'rgba(255,255,255,.92)';x.beginPath();x.arc(pt[0],pt[1],rad*0.42,0,6.283);x.fill();
    };
    kh.forEach((pk,i)=>{const k=pk.k;
      const b=projM(pk.ll,w,h);const col=k.online?C_OK:C_BAD;
      const mx=(a[0]+b[0])/2,my=(a[1]+b[1])/2,lx=b[0]-a[0],ly=b[1]-a[1],len=Math.hypot(lx,ly)||1;
      let nx=-ly/len,ny=lx/len;if(ny>0){nx=-nx;ny=-ny}
      const lift=Math.min(h*0.36,Math.max(26,len*0.17));
      const qx=mx+nx*lift,qy=my+ny*lift;
      const B=(s)=>{const v=1-s;return [v*v*b[0]+2*v*s*qx+s*s*a[0],v*v*b[1]+2*v*s*qy+s*s*a[1]]};
      if(easeAr>0){
        // clip draw progress during intro via subdivided polyline up to easeAr
        const steps=Math.max(16,Math.floor(len/6));
        const grad=x.createLinearGradient(b[0],b[1],a[0],a[1]);
        grad.addColorStop(0,`rgba(${col},${k.online?(lt?0.7:0.65):0.55})`);
        grad.addColorStop(0.55,`rgba(${k.online?'91,147,255':col},${k.online?(lt?0.45:0.42):0.35})`);
        grad.addColorStop(1,`rgba(${C_IR},${lt?0.68:0.62})`);
        const trace=()=>{x.beginPath();const p0=B(0);x.moveTo(p0[0],p0[1]);
          for(let j=1;j<=steps;j++){const s=j/steps*easeAr;const q=B(s);x.lineTo(q[0],q[1])}};
        // soft atmospheric glow ribbon
        x.save();trace();x.strokeStyle=grad;x.globalAlpha=k.online?(lt?0.14:0.16):0.1;x.lineWidth=7;x.lineCap='round';x.stroke();x.restore();
        // crisp core curve
        x.save();trace();x.strokeStyle=grad;x.lineWidth=k.online?1.45:1.2;if(!k.online)x.setLineDash([4,5]);x.stroke();x.restore();
        // subtle drifting energy dashes along live route
        if(k.online&&!RM){
          x.save();trace();x.strokeStyle=`rgba(${col},${lt?0.35:0.32})`;x.lineWidth=1.4;
          x.setLineDash([3,13]);x.lineDashOffset=-(t*22+i*9);x.stroke();x.restore();
        }
      }
      // live bidirectional comets: download (exit -> entry, green), upload (entry -> exit, violet-blue)
      if(easeAr>=0.98&&k.online&&!RM){
        const dn=mb(hostRate(k)),up=mb(hostUp(k));
        const dnSp=0.14+Math.min(0.42,Math.sqrt(dn)*0.08);
        const ph0=map.ph[k.host]=((map.ph[k.host]??i*0.31)+dnSp*fdt)%1;
        const nC=dn>5?3:dn>0.2?2:1;
        for(let m=0;m<nC;m++)comet(B,(ph0+m/nC)%1,1,col,0.16,24,dn>0.1?2.3:1.8,dn>0.02?0.95:0.55);
        if(up>0.005){
          const upSp=0.12+Math.min(0.32,Math.sqrt(up)*0.07);
          const up0=map.uph[k.host]=((map.uph[k.host]??(0.5+i*0.23))+upSp*fdt)%1;
          comet(B,1-up0,-1,'154,140,255',0.11,16,1.75,0.75);
        }
      }
      beacon(b,col,i*0.33,3.2);
    });
    beacon(a,C_IR,0.5,3.6);
  };
  requestAnimationFrame(draw);
}

/* ---------- tunnel drawer ---------- */
// drawerHead fills the parts of the open drawer that follow the tunnel's state; S.dKey remembers what the action
// buttons were built for, so a start or stop (here, from the quick menu or by the watchdog) rebuilds them
function drawerHead(t){
  $('#dName').textContent=t.name;$('#dSub').textContent=[{Iran:'Entry server',Kharej:'Exit server'}[t.role]||t.role,t.carrier,t.reverse?'reverse':'',t.uptime?'up '+t.uptime:''].filter(Boolean).join(' · ');
  const info=$('#dInfo');info.textContent='';
  const kv=(k,v)=>{const d=el('div','kv');d.append(el('span',null,k),el('span','n',v));info.appendChild(d)};
  if(t.peer)kv('Exit server',t.peer);kv('Ports',portRuns(t.ports)||'–');kv('Paired',t.paired?'yes':'no');kv('Starts at boot',t.enabled?'yes':'no');
  const [pc,pw]=statusOf(t);const pl=$('#dPill');pl.textContent='';const pp=el('span','pill '+pc);pp.append(el('i'),pw);pl.appendChild(pp);
  const key=[t.active,t.enabled,t.paired,t.carrier].join('/');
  if(S.dKey!==key){S.dKey=key;if(window.PANEL&&PANEL.onDrawer)PANEL.onDrawer(t.name,t)}
}
function syncDrawer(){if(!S.drawer||!S.ov)return;const t=S.ov.tunnels.find(x=>x.name===S.drawer);if(t)drawerHead(t)}
async function openDrawer(name){
  S.drawer=name;S.dKey=null;S.hAt=Date.now();$('#drawer').hidden=false;const t=S.ov.tunnels.find(x=>x.name===name)||{name};
  drawerHead(t);drawerLive();$('#dX').focus();
  const [h,l]=await Promise.all([api('tunnels/'+encodeURIComponent(name)+'/history').catch(()=>null),api('tunnels/'+encodeURIComponent(name)+'/logs?n=200').catch(()=>null)]);
  if(S.drawer!==name)return;
  drawHist(h&&h.ok&&Array.isArray(h.j)?h.j:[]);
  showLog(l);
}
function showLog(l){const pre=$('#dLog');pre.textContent=l&&l.ok?(l.j.lines.join('\n')||'(empty)'):'Could not read the log.';pre.scrollTop=pre.scrollHeight}
$('#dLogR').addEventListener('click',async()=>{if(!S.drawer)return;showLog(await api('tunnels/'+encodeURIComponent(S.drawer)+'/logs?n=200').catch(()=>null))});
function drawerLive(){const l=S.live[S.drawer]||{};const now=Date.now();if(now-(S.hAt||0)>5000){S.hAt=now;const nm=S.drawer;api('tunnels/'+encodeURIComponent(nm)+'/history').then(h=>{if(S.drawer===nm&&h&&h.ok&&Array.isArray(h.j))drawHist(h.j)}).catch(()=>{})}const set=(id,v,u)=>{const e=$(id);e.textContent=v;if(u)e.appendChild(el('span','unit',u))};
  set('#dDown',l.metrics?fmtRate(l.down):'–',l.metrics?'MB/s':'');set('#dUp',l.metrics?fmtRate(l.up):'–',l.metrics?'MB/s':'');set('#dRtt',l.metrics&&l.rtt?l.rtt.toFixed(0):'–',l.metrics&&l.rtt?'ms':'');set('#dLoss',l.metrics?l.loss.toFixed(1):'–',l.metrics?'%':'')}
// The drawer's 5 minutes: download and upload from the engine's byte totals (4.0.1+; down = bytes in on Iran, bytes
// out on Kharej, as the live rates), latency dashed. An older engine has no totals: its pacing rate stands in, labelled.
function drawHist(d){
  // drawn in real pixels across the page's full width; the resize observer below redraws it from S.dHist
  const svg=$('#dChart');S.dHist=d;const W=Math.max(320,svg.parentNode.clientWidth||640),H=innerWidth>1180?240:180,L=40,T=12,B=24;
  svg.setAttribute('viewBox','0 0 '+W+' '+H);
  if(d.length<2){svg.innerHTML='<text x="'+W/2+'" y="90" text-anchor="middle">No history yet: the tunnel keeps 5 minutes once it runs.</text>';$('#dLegend').textContent='';return}
  const t=S.ov&&S.ov.tunnels.find(x=>x.name===S.drawer),kh=t&&t.role==='Kharej',real=d.every(s=>s.bytes_in!==undefined);
  let dn=[],up=[],r=[],ts=[];
  if(real){for(let i=1;i<d.length;i++){const dt=Math.max(1,d[i].t-d[i-1].t);let a=d[i].bytes_in-d[i-1].bytes_in,b=d[i].bytes_out-d[i-1].bytes_out;if(a<0||b<0){a=0;b=0}if(kh)[a,b]=[b,a];dn.push(mb(a/dt));up.push(mb(b/dt));r.push(d[i].srtt_ms||0);ts.push(d[i].t)}}
  else{d.forEach(s=>{dn.push(mb(s.rate_bps||0));r.push(s.srtt_ms||0);ts.push(s.t)})}
  const n=dn.length;if(n<2){svg.innerHTML='<text x="'+W/2+'" y="90" text-anchor="middle">Collecting: the graph fills in over the next seconds.</text>';return}
  const top=Math.max(1,Math.ceil(Math.max(...dn,...up)/5)*5),rt=Math.max(10,Math.max(...r)*1.2);
  const X=i=>L+i*(W-L-4)/(n-1),Y=x=>T+(1-x/top)*(H-T-B),YR=x=>T+(1-x/rt)*(H-T-B),y0=Y(0);
  // smooth curves (Catmull-Rom as cubic Béziers), the handles kept inside the plot so a curve never dips below 0
  const cl=y=>Math.max(T,Math.min(y0,y));
  const path=(v,f)=>{const P=v.map((x,i)=>[X(i),f(x)]);let o='M'+P[0][0].toFixed(1)+' '+P[0][1].toFixed(1);
    for(let i=0;i<P.length-1;i++){const p0=P[Math.max(0,i-1)],p1=P[i],p2=P[i+1],p3=P[Math.min(P.length-1,i+2)];
      o+=`C${(p1[0]+(p2[0]-p0[0])/6).toFixed(1)} ${cl(p1[1]+(p2[1]-p0[1])/6).toFixed(1)} ${(p2[0]-(p3[0]-p1[0])/6).toFixed(1)} ${cl(p2[1]-(p3[1]-p1[1])/6).toFixed(1)} ${p2[0].toFixed(1)} ${p2[1].toFixed(1)}`}return o};
  const area=v=>path(v,Y)+`L${X(n-1).toFixed(1)} ${y0.toFixed(1)}L${X(0).toFixed(1)} ${y0.toFixed(1)}Z`;
  let s=`<defs><linearGradient id="dgf" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="var(--green)" stop-opacity=".14"/><stop offset="1" stop-color="var(--green)" stop-opacity="0"/></linearGradient>`+
    `<linearGradient id="dgu" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="var(--blue)" stop-opacity=".1"/><stop offset="1" stop-color="var(--blue)" stop-opacity="0"/></linearGradient>`+'</defs>';
  for(let k=0;k<=4;k++){const y=top*k/4;s+=`<line x1="${L}" x2="${W}" y1="${Y(y).toFixed(1)}" y2="${Y(y).toFixed(1)}" class="gl${k?' gd':''}"/><text x="0" y="${(Y(y)+3.5).toFixed(1)}">${y.toFixed(y<10?1:0)}</text>`}
  // download green with a faint fill, upload blue with its own fill, latency violet dashed
  if(up.length)s+=`<path class="dar" d="${area(up)}" fill="url(#dgu)"/>`;
  s+=`<path class="dar" d="${area(dn)}" fill="url(#dgf)"/>`;
  s+=`<path class="dlat" d="${path(r,YR)}" fill="none" stroke="var(--violet)" stroke-width="1.2" stroke-dasharray="3 3" opacity=".7"/>`;
  if(up.length)s+=`<path class="dln" pathLength="1" d="${path(up,Y)}" fill="none" stroke="var(--blue)" stroke-width="1.4" stroke-linecap="round"/>`;
  s+=`<path class="dln" pathLength="1" d="${path(dn,Y)}" fill="none" stroke="var(--green)" stroke-width="1.6" stroke-linejoin="round" stroke-linecap="round"/>`;
  // now: a live dot on the download line's end that keeps pulsing
  s+=`<circle class="dpulse" cx="${X(n-1).toFixed(1)}" cy="${Y(dn[n-1]).toFixed(1)}" r="4" fill="var(--green)"/><circle cx="${X(n-1).toFixed(1)}" cy="${Y(dn[n-1]).toFixed(1)}" r="3.2" fill="var(--green)" stroke="var(--card)" stroke-width="1.5"/>`;
  s+=`<g class="dhov" opacity="0"><line y1="${T}" y2="${y0.toFixed(1)}" class="dcross"/><circle r="4.5" class="dhd" fill="var(--green)"/>${up.length?'<circle r="3.5" class="dhu" fill="var(--blue)"/>':''}<circle r="3" class="dhr" fill="var(--violet)"/></g>`;
  s+=`<text x="${L}" y="${H-4}">${fmtDur(ts[n-1]-ts[0])} ago</text><text x="${W}" y="${H-4}" text-anchor="end">MB/s · latency max ${Math.max(...r).toFixed(0)} ms</text>`;
  const intro=S.dIntro!==S.drawer&&!RM;S.dIntro=S.drawer;
  svg.innerHTML=s;svg.classList.toggle('intro',intro);
  $('#dLegend').textContent=real?'— download · — upload · - - latency':'— pacing rate (update this tunnel for real traffic) · - - latency';
  const hov=svg.querySelector('.dhov'),tip=$('#dtt');
  svg.onpointermove=e=>{const bx=svg.getBoundingClientRect();const i=Math.max(0,Math.min(n-1,Math.round(((e.clientX-bx.left)/bx.width*W-L)/((W-L-4)/(n-1)))));const x=X(i).toFixed(1);
    hov.setAttribute('opacity','1');hov.querySelector('line').setAttribute('x1',x);hov.querySelector('line').setAttribute('x2',x);
    const put=(c,y)=>{const e=hov.querySelector(c);if(e){e.setAttribute('cx',x);e.setAttribute('cy',y.toFixed(1))}};put('.dhd',Y(dn[i]));if(up.length)put('.dhu',Y(up[i]));put('.dhr',YR(r[i]));
    tip.hidden=false;tip.textContent='';tip.append(el('span','lab',ts[i]?new Date(ts[i]*1000).toLocaleTimeString([],{hourCycle:'h23'}):''),el('span','tg','↓ '+dn[i].toFixed(2)),...(up.length?[el('span','tb','↑ '+up[i].toFixed(2))]:[]),el('span','tv',r[i].toFixed(0)+' ms'));
    tip.style.left=(X(i)/W*100)+'%';tip.classList.toggle('lf',X(i)>W*0.8);tip.classList.toggle('rt',X(i)<W*0.2);
    svg.setAttribute('aria-label',dn[i].toFixed(2)+' MB/s')};
  svg.onpointerleave=()=>{hov.setAttribute('opacity','0');tip.hidden=true};
}
new ResizeObserver(()=>{if(S.drawer&&S.dHist&&$('#dChart').parentNode.clientWidth)drawHist(S.dHist)}).observe($('#dChart').parentNode);
const closeDrawer=()=>{S.drawer=null;$('#drawer').hidden=true};
$('#dX').addEventListener('click',closeDrawer);$('#drawer').addEventListener('click',e=>{if(e.target===$('#drawer'))closeDrawer()});
document.addEventListener('keydown',e=>{if(e.key==='Escape'&&S.drawer)closeDrawer()});

/* ---------- settings ---------- */
async function loadSettings(){
  const r=await api('me');if(!r.ok)return;const on=r.j.twofa;
  document.querySelectorAll('[data-cli]').forEach(e=>{e.textContent=r.j.cli+' '+e.dataset.cli});
  if(document.activeElement!==$('#unNew'))$('#unNew').value=r.j.user||'';
  $('#tfChip').textContent=on?'on':'off';$('#tfOff').hidden=on;$('#tfOnBox').hidden=!on;
  $('#tfLeft').textContent=on?r.j.recovery_left+' recovery codes left.':'';
}
$('#tfStart').addEventListener('click',()=>busy($('#tfStart'),tfStart()));
async function tfStart(){
  const r=await api('settings/2fa/setup',{method:'POST'});if(!r.ok){PANEL.toast(r.j.error||'Could not start the setup.',true);return}
  $('#tfQR').innerHTML=r.j.svg;$('#tfKey').textContent=r.j.secret;$('#tfSetup').hidden=false;$('#tfStart').hidden=true;$('#tfCode').focus();
}
$('#tfOn').addEventListener('click',()=>busy($('#tfOn'),tfOn()));
$('#tfCode').addEventListener('keydown',e=>{if(e.key==='Enter')$('#tfOn').click()});
async function tfOn(){
  const code=$('#tfCode').value.trim();if(!/^\d{6}$/.test(code)){$('#tfErr').textContent='Type the 6 digits the app shows.';return}
  const r=await api('settings/2fa/enable',{method:'POST',body:{code}});
  if(!r.ok){$('#tfErr').textContent=r.j.error||'Failed.';return}
  $('#tfErr').textContent='';$('#tfSetup').hidden=true;$('#tfStart').hidden=false;$('#tfCode').value='';
  await loadSettings();$('#tfRec').hidden=false;$('#tfRecList').textContent=r.j.recovery.join('\n');loadOverview();PANEL.toast('Two-factor sign-in is on. Keep the recovery codes.');
}
$('#tfOffBtn').addEventListener('click',async()=>{
  const r=await api('settings/2fa/disable',{method:'POST',body:{pass:$('#tfOffPass').value,code:$('#tfOffCode').value.trim()}});
  if(!r.ok){$('#tfOffErr').textContent=r.j.error||'Failed.';return}
  $('#tfOffErr').textContent='';$('#tfOffPass').value='';$('#tfOffCode').value='';$('#tfRec').hidden=true;loadSettings();loadOverview();
});
$('#unBtn').addEventListener('click',async()=>{
  const r=await api('settings/username',{method:'POST',body:{user:$('#unNew').value.trim(),pass:$('#unPass').value}});
  $('#unErr').textContent=r.ok?'':(r.j.error||'Failed.');if(r.ok){$('#unPass').value='';if(S.me)S.me.user=r.j.user;P.toast('Username changed to '+r.j.user+'. Use it the next time you sign in.');$('#unBtn').textContent='Changed';setTimeout(()=>{$('#unBtn').textContent='Change name'},2000)}
});
$('#pwBtn').addEventListener('click',async()=>{
  const r=await api('settings/password',{method:'POST',body:{old:$('#pwOld').value,new:$('#pwNew').value}});
  $('#pwErr').textContent=r.ok?'':(r.j.error||'Failed.');if(r.ok){$('#pwOld').value='';$('#pwNew').value='';$('#pwErr').textContent='';P.toast('Password changed. Use the new one the next time you sign in.');$('#pwBtn').textContent='Changed';setTimeout(()=>{$('#pwBtn').textContent='Change password'},2000)}
});
$('#outAll').addEventListener('click',async()=>{try{await api('logout-all',{method:'POST'})}catch(e){}showLogin()});

/* a press sends a ripple out from the finger instead of squashing the button */
if(!RM){
  document.addEventListener('pointerdown',e=>{const b=e.target.closest&&e.target.closest('.btn');if(!b||b.disabled)return;const r=b.getBoundingClientRect();
    b.style.setProperty('--mx',(e.clientX-r.left).toFixed(0)+'px');b.style.setProperty('--my',(e.clientY-r.top).toFixed(0)+'px');
    const s=document.createElement('span');s.className='rip';s.style.setProperty('--rx',(e.clientX-r.left)+'px');s.style.setProperty('--ry',(e.clientY-r.top)+'px');
    s.style.setProperty('--rs',(Math.hypot(r.width,r.height)*2)+'px');b.appendChild(s);setTimeout(()=>s.remove(),700);},{passive:true})}
/* phones: the bottom bar and the quick action button are liquid glass. A lens with a squircle bevel: the middle stays
   clear, the rim bends what scrolls under it (Snell, IOR 3) and splits it slightly by colour (blue bends most); a hairline
   catches a light that follows the pointer, the phone's tilt or the scroll. Only Chromium can bend the page
   (backdrop-filter: url()); every other browser keeps the rim, tint and light over a light frost. A 3 px frost under the lens keeps text
   that scrolls beneath from reading as sharp as the page around it. */
(()=>{
  const SV='http://www.w3.org/2000/svg',mq=matchMedia('(max-width:760px)'),de=document.documentElement;
  if('userAgentData' in navigator)de.classList.add('lg-refract');
  const host=document.createElementNS(SV,'svg');host.setAttribute('width','0');host.setAttribute('height','0');host.setAttribute('aria-hidden','true');host.setAttribute('class','lg-defs');
  host.setAttribute('color-interpolation-filters','sRGB');document.body.appendChild(host);
  const sq=x=>Math.pow(1-Math.pow(1-x,4),.25);
  function profile(th,bz,n=128){const eta=1/3,o=new Float64Array(n);
    for(let i=0;i<n;i++){const x=i/n,y=sq(x),dx=x<1?1e-4:-1e-4,d=(sq(x+dx)-y)/dx,m=Math.hypot(d,1),nx=-d/m,ny=-1/m,k=1-eta*eta*(1-ny*ny);
      if(k<0)continue;const q=Math.sqrt(k),rx=-(eta*ny+q)*nx,ry=eta-(eta*ny+q)*ny;o[i]=rx*((y*bz+th)/ry)}return o}
  // displacement map of a rounded rect, drawn at 2x: R/G = x/y shift around 128, pointing inward along the edge normal
  function dmap(w,h,r,bz,th){const P=profile(th,bz),N=P.length;let mx=0;for(const v of P)mx=Math.max(mx,Math.abs(v));mx=mx||1;
    const S=2,W=w*S,H=h*S,c=document.createElement('canvas');c.width=W;c.height=H;const x=c.getContext('2d'),im=x.createImageData(W,H),d=im.data;
    for(let j=0;j<H;j++)for(let i=0;i<W;i++){const px=(i+.5)/S-w/2,py=(j+.5)/S-h/2,qx=Math.abs(px)-(w/2-r),qy=Math.abs(py)-(h/2-r);
      let f,nx=0,ny=0;if(qx>0&&qy>0){const l=Math.hypot(qx,qy);f=r-l;nx=Math.sign(px)*qx/l;ny=Math.sign(py)*qy/l}
      else if(qx>qy){f=r-qx;nx=Math.sign(px)}else{f=r-qy;ny=Math.sign(py)}
      const o=(j*W+i)*4;d[o+2]=0;d[o+3]=255;
      if(f<0||f>=bz){d[o]=d[o+1]=128;continue}
      const v=P[Math.min(N-1,(f/bz*N)|0)]/mx,op=Math.min(1,f);d[o]=128+(-nx*v)*127*op;d[o+1]=128+(-ny*v)*127*op}
    x.putImageData(im,0,0);return [c.toDataURL(),mx]}
  function build(el,id){const w=el.offsetWidth,h=el.offsetHeight;if(!w||!h)return;const key=w+'x'+h;if(el.dataset.lg===key)return;el.dataset.lg=key;
    const r=Math.min(h/2,w/2,parseFloat(getComputedStyle(el).borderTopLeftRadius)||h/2),bz=Math.min(r-1,14),[url,mx]=dmap(w,h,r,bz,18);
    const old=host.querySelector('#'+id);if(old)old.remove();const f=document.createElementNS(SV,'filter');f.id=id;
    ['x','y'].forEach(a=>f.setAttribute(a,'0'));f.setAttribute('width','100%');f.setAttribute('height','100%');
    const sc=k=>(mx*k).toFixed(1),ch=(n,i)=>{const m=Array(20).fill(0);m[i*6]=1;m[18]=1;return `<feColorMatrix in="d${n}" type="matrix" values="${m.join(' ')}" result="c${n}"/>`};
    f.innerHTML=`<feGaussianBlur in="SourceGraphic" stdDeviation="3" result="s"/><feImage href="${url}" x="0" y="0" width="${w}" height="${h}" preserveAspectRatio="none" result="m"/>`+
      [['r',.94],['g',1],['b',1.06]].map(([n,k])=>`<feDisplacementMap in="s" in2="m" scale="${sc(k)}" xChannelSelector="R" yChannelSelector="G" result="d${n}"/>`).join('')+
      ch('r',0)+ch('g',1)+ch('b',2)+`<feComposite in="cr" in2="cg" operator="arithmetic" k2="1" k3="1" result="rg"/><feComposite in="rg" in2="cb" operator="arithmetic" k2="1" k3="1"/>`;
    host.appendChild(f);el.style.setProperty('--lg-filter','url(#'+id+')')}
  const els=[['#nav','lgNav']].map(([q,id])=>[$(q),id]).filter(([e])=>e);
  if(de.classList.contains('lg-refract')){const ro=new ResizeObserver(()=>{if(mq.matches)els.forEach(([e,id])=>build(e,id))});els.forEach(([e])=>ro.observe(e))}
  // the light: pointer (mouse), else the phone's tilt, else a slow sway with the scroll
  if(RM)return;let a=-45,raf=0;const put=v=>{a=v;if(!raf)raf=requestAnimationFrame(()=>{raf=0;de.style.setProperty('--a',a.toFixed(1)+'deg')})};
  addEventListener('pointermove',e=>{if(e.pointerType!=='mouse'||!mq.matches)return;const b=$('#nav').getBoundingClientRect();put(Math.atan2(e.clientX-(b.left+b.width/2),-(e.clientY-(b.top+b.height/2)))*180/Math.PI)},{passive:true});
  let tilt=false;addEventListener('deviceorientation',e=>{if(e.gamma==null)return;tilt=true;put(-45+Math.max(-60,Math.min(60,e.gamma*2)))},{passive:true});
  addEventListener('scroll',()=>{if(!tilt&&mq.matches)put(-45+Math.sin(scrollY/260)*40)},{passive:true});
})();
/* an element leaves as dust: its box breaks into specks that drift off and fade (toasts, mostly) */
function dust(n){
  if(RM||!n.isConnected){n.remove();return}
  const r=n.getBoundingClientRect(),cv=document.createElement('canvas'),d=devicePixelRatio||1,W=r.width+160,H=r.height+80;
  cv.width=W*d;cv.height=H*d;cv.className='dust';cv.style.left=(r.left-40)+'px';cv.style.top=(r.top-60)+'px';cv.style.width=W+'px';cv.style.height=H+'px';
  document.body.appendChild(cv);const x=cv.getContext('2d');x.scale(d,d);
  const col=getComputedStyle(n).color,ps=[];
  for(let i=0;i<Math.min(420,r.width*r.height/40);i++){const px=40+Math.random()*r.width,py=60+Math.random()*r.height;
    ps.push({x:px,y:py,vx:.6+Math.random()*1.8,vy:-(.2+Math.random()*1.1),d:(px-40)/r.width*260+Math.random()*120,s:1+Math.random()*1.6})}
  n.classList.add('dusting');const t0=performance.now();
  (function f(now){const t=now-t0;x.clearRect(0,0,W,H);x.fillStyle=col;let live=0;
    for(const p of ps){const k=t-p.d;if(k<0){live++;continue}const a=1-k/700;if(a<=0)continue;live++;
      x.globalAlpha=a*.85;x.fillRect(p.x+p.vx*k/16,p.y+p.vy*k/16-k*k/90000,p.s,p.s)}
    if(t>220&&n.isConnected)n.remove();
    if(live&&t<1600)requestAnimationFrame(f);else cv.remove()})(t0)}
window.PANEL={kReconn,blockedOf,dust,api,el,$,S,busy,ico,dm,dd,DM_KINDS,newer,placeInd,flaps,render,loadOverview,fmtBytes,fmtDur,fmtRate,mb,portRuns,openDrawer,closeDrawer,VIEWS,setView,statusOf,sparkCells,gaugeArc:null};

/* ---------- boot ---------- */
markDots();
document.querySelectorAll('[data-title]').forEach(e=>{e.textContent=document.title});
api('me',{auth:true}).then(r=>{if(r.ok)enterApp();else showLogin()}).catch(()=>showLogin());
})();
