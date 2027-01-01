'use strict';
const $=q=>document.querySelector(q);
const names={
 tune:'M3 7h3m4 0h11M3 17h11m4 0h3M10 7a2 2 0 1 1-4 0 2 2 0 1 1 4 0ZM18 17a2 2 0 1 1-4 0 2 2 0 1 1 4 0',
 arrow:'M4 12h16m-6-6 6 6-6 6',
 share:'M8 10.5 16 6m-8 7.5 8 4.5M9 12a3 3 0 1 1-6 0 3 3 0 1 1 6 0M22 5a3 3 0 1 1-6 0 3 3 0 1 1 6 0M22 19a3 3 0 1 1-6 0 3 3 0 1 1 6 0',
 users:'M15 20v-2a5 5 0 0 0-5-5H7a5 5 0 0 0-5 5v2M12.5 7a4 4 0 1 1-8 0 4 4 0 0 1 8 0M16 3.5a4 4 0 0 1 0 7M17 13a5 5 0 0 1 5 5v2',
 clock:'M12 7v5l3 2M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0',
 down:'M12 4v16m-7-7 7 7 7-7',
 up:'M12 20V4m-7 7 7-7 7 7',
 key:'M21 7a5 5 0 1 1-9.5 2L3 17.5V21h4v-3h3v-3l3.5-3.5A5 5 0 0 1 21 7ZM17 6h.1',
 exit:'M10 4H4v16h6M9 12h12m-5-5 5 5-5 5',
 copy:'M9 8h12v13H9zM5 16H3V3h12v2',
 help:'M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M9 9a3 3 0 1 1 4.5 2.6Q12 12 12 14m0 3h.01',
 activity:'M2 12h5l3-9 4 18 3-9h5',
 home:'M3 10 12 3l9 7v10a1 1 0 0 1-1 1h-5v-7H9v7H4a1 1 0 0 1-1-1Z',
 box:'m3 7 9-4 9 4-9 4zM3 12l9 4 9-4M3 17l9 4 9-4',
 star:'m12 2 3.1 6.4 7 1-5.1 5 .9 7L12 18l-6.2 3.4 1.1-7-5-5 7-1z',
 shield:'M12 2 3.5 6v5q.5 7 8.5 11 8-4 8.5-11V6ZM8.5 12l2.5 2.5 5-5',
 plus:'M5 12h14M12 5v14',x:'m6 6 12 12M6 18 18 6',
 search:'M18 10.5a7.5 7.5 0 1 1-15 0 7.5 7.5 0 1 1 15 0ZM16 16l5 5',
 sort:'M8 4h13M8 10h9M8 16h6M4 4v17m-3-3 3 3 3-3',
 bolt:'m14 2-11 12h8l-1 8 11-13h-8z',
 refresh:'M20 5v6h-6M4 19v-6h6M4 9a8.4 8.4 0 0 1 16 1M20 15a8.4 8.4 0 0 1-16-1',
 check:'m5 12 4 4 10-10',trash:'M3 6h18M9 6V3h6v3M5 6l1 15h12l1-15M10 10v7m4-7v7',
 power:'M12 2v10M6.5 5.5a9 9 0 1 0 11 0',
 globe:'M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0ZM2 12h20M12 2q-9 10 0 20 9-10 0-20',
 more:'M5 12h.2M12 12h.2M19 12h.2'
};
function icon(k,size=18,solid=false){
 return '<svg aria-hidden="true" width="'+size+'" height="'+size+'" viewBox="0 0 24 24" fill="'+(solid?'currentColor':'none')+'" stroke="currentColor" stroke-width="'+(k==='more'||k==='check'?3:1.75)+'" stroke-linecap="round" stroke-linejoin="round"><path d="'+names[k]+'"/></svg>';
}
document.querySelectorAll('[data-i]').forEach(i=>i.innerHTML=icon(i.dataset.i,i.closest('aside')?20:17));
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
function flag(code){
 const rect=(c,x=0,y=0,w=30,h=20)=>'<rect x="'+x+'" y="'+y+'" width="'+w+'" height="'+h+'" fill="#'+c+'"/>';
 const dot=(x,y,r,c)=>'<circle cx="'+x+'" cy="'+y+'" r="'+r+'" fill="#'+c+'"/>';
 const tri={DE:['121212','e93732','ffcb32'],NL:['d63345','fff','2455a3'],LT:['ffca27','008060','c42a36'],EE:['4995e8','111','fff'],RU:['fff','2857ad','e24043'],FR:['164898','fff','e53847']};
 let s='';
 if(tri[code])s=tri[code].map((c,i)=>code==='FR'?rect(c,i*10,0,10):rect(c,0,i*20/3,30,7)).join('');
 if(code==='EU'){s=rect('23479f');for(let i=0;i<12;i++)s+=dot(15+6*Math.cos(i*Math.PI/6),10+6*Math.sin(i*Math.PI/6),.85,'ffdd34')}
 if(code==='JP')s=rect('fff')+dot(15,10,6,'c61640');
 if(code==='PL')s=rect('fff')+rect('df2348',0,10);
 if(code==='SE'||code==='FI'){const c=code==='SE'?'ffcf2a':'1f5094';s=rect(code==='SE'?'1370af':'fff')+rect(c,9,0,4)+rect(c,0,8,30,4)}
 if(code==='CH')s=rect('e43330')+rect('fff',13,3,4,14)+rect('fff',8,8,14,4);
 if(code==='GB')s=rect('183777')+'<path stroke="#fff" stroke-width="4" d="M0 0 30 20M0 20 30 0"/><path stroke="#d32442" stroke-width="1.7" d="M0 0 30 20M0 20 30 0"/>'+rect('fff',12,0,6)+rect('fff',0,7,30,6)+rect('d32442',13,0,4)+rect('d32442',0,8,30,4);
 if(code==='US'){s=rect('fff');for(let i=0;i<7;i++)s+=rect('c63145',0,i*40/13,30,20/13);s+=rect('25467b',0,0,13,11);for(let i=0;i<12;i++)s+=dot(2+i%4*3,2+Math.floor(i/4)*3,.7,'fff')}
 return '<span class="flag">'+(s?'<svg width="23" height="16" viewBox="0 0 30 20" preserveAspectRatio="none">'+s+'</svg>':esc(code)||icon('globe'))+'</span>';
}
let state,s,page,order='original',busy=false,timer,filter='all';
const modal=$('#modal');
const protectedPanel=location.protocol==='https:';
async function panelFetch(url,options){
 if(url==='/api/state'&&!options)options={headers:{'X-Beam2PK-Status':'brief'},signal:AbortSignal.timeout?.(20000)};
 const res=await fetch(url,options);
 if(protectedPanel&&res.status===401){
  location.replace('/');
  throw Error('login');
 }
 return res;
}
if(protectedPanel){
 $('.account').hidden=false;
 $('#logout').onclick=async()=>{
  if(busy){toast('Завершите текущую операцию перед выходом.');return}
  pauseLive();
  cancelProbes();
  try{
   const r=await panelFetch('/api/logout',{method:'POST',headers:{'Content-Type':'application/json','X-Beam2PK':'1'},body:'{}'});
   if(!r.ok)throw Error();
   location.replace('/');
  }catch{toast('Не удалось выйти. Проверьте подключение к роутеру.');scheduleLive()}
 };
 window.addEventListener('pageshow',e=>{if(e.persisted)location.reload()});
}
const statuses={revoked:'Доступ запрещён',expired:'Срок истёк',unknown:'Нет ответа',local:'Локальный импорт',unverified:'Список загружен',disabled:'Отключена'};
const dates=sec=>sec?new Date(sec*1000).toLocaleDateString('ru-RU',{day:'numeric',month:'short',year:'numeric'}):'—';
const stamp=sec=>sec?new Date(sec*1000).toLocaleString('ru-RU'):'—';
const timeOf=sec=>sec?new Date(sec*1000).toLocaleTimeString('ru-RU'):'—';
function duration(start,now){
 if(!start||!now||now<start)return '—';
 return elapsedText(now-start);
}
function elapsedText(seconds){
 if(!Number.isFinite(seconds)||seconds<0)return '—';
 const t=Math.floor(seconds);
 return [Math.floor(t/3600),Math.floor(t/60)%60,t%60].map(n=>String(n).padStart(2,'0')).join(':');
}
const gb=n=>(n/1073741824).toLocaleString('ru-RU',{maximumFractionDigits:2})+' ГБ';
const button=(act,text,css='',id='')=>'<button type="button" class="'+css+'" data-do="'+act+'" data-id="'+esc(id)+'">'+text+'</button>';
const square=(act,i,title,id='')=>'<button title="'+title+'" aria-label="'+title+'" class="square" data-do="'+act+'" data-id="'+esc(id)+'">'+icon(i)+'</button>';
function toast(t){
 if(!t||!$('#toast').hidden&&$('#toast').textContent===t)return;
 if($('#gateway:not([hidden])')?.textContent.includes(t)||$('#probeState:not([hidden])')?.textContent===t)return;
 clearTimeout(timer);$('#toast').textContent=t;$('#toast').hidden=false;
 timer=setTimeout(()=>$('#toast').hidden=true,4200);
}
function show(title,html){
 pauseLive();
 modal.classList.remove('networkDialog');
 $('#error').textContent='';$('#modalTitle').textContent=title;$('#body').innerHTML=html;
 if(!modal.open)modal.showModal();
 $('#body').scrollTop=0;
 modal.scrollTop=0;
}
let draftID='',draftTimer,reading;
function clearDraft(){
 clearTimeout(draftTimer);
 const id=draftID;
 draftID='';
 if(id)panelFetch('/api/action',{method:'POST',keepalive:true,headers:{'X-Beam2PK':'1','Content-Type':'application/json'},body:JSON.stringify({action:'discard',id,revision:state.revision})}).catch(()=>{});
}
window.addEventListener('pagehide',clearDraft);
modal.addEventListener('close',()=>{reading?.abort();clearDraft();if(!modal.open){networkLoad?.abort();networkDraft=null;$('#body').replaceChildren()}});
function feedback(t){
 if(modal.open){
  $('#error').textContent=t;
  if(!$('#networkForm'))$('#error').scrollIntoView({block:'nearest'});
  else $('#networkForm textarea:focus')?.scrollIntoView({block:'center',behavior:'instant'});
 }else toast(t);
}
const failures={
 providerDNS:'Проверьте параметры DNS подписки. Для подробностей проверьте один профиль.',
 providerResolver:'Роутер не смог определить адрес DNS-сервера подписки.',
 notMeasured:"Общее время замера истекло. Проверьте этот профиль отдельно.",
 tcpTimeout:'Не удалось установить TCP-соединение с узлом вовремя',handshakeTimeout:'Истекло время ожидания данных от узла',timeout:'Узел или контрольный сайт не ответил вовремя',failed:'Нет ответа HTTPS через VLESS',resolve:'DNS не определил адрес узла',address:'DNS вернул непубличный адрес. Проверьте настройки DNS и других VPN.',invalid:'Ядро не приняло параметры',unexpected:'Контрольный сайт вернул ответ, отличный от HTTPS 204',
 certificate:'Не прошла проверка сертификата узла',targetcert:'Не прошла проверка сертификата контрольного сайта',refused:'Узел отклонил соединение',reality:'Не удалось установить REALITY',handshake:'Не удалось согласовать параметры соединения',closed:'Соединение с узлом было прервано',dial:'Ядро не подключилось к узлу',mixed:'Узлы группы не прошли проверку по разным причинам'
};
const reasons={notMeasured:"Не замерен",tcpTimeout:'Тайм-аут TCP',handshakeTimeout:'Ожидание',timeout:'Тайм-аут',failed:'Нет HTTPS',resolve:'DNS',address:'Адрес IP',invalid:'Параметры',unexpected:'Ответ',certificate:'Сертификат',targetcert:'Сертификат',refused:'Отказ',reality:'REALITY',handshake:'Сбой связи',closed:'Обрыв',dial:'Нет связи',mixed:'Сбой группы'};
reasons.providerDNS='DNS подписки';
reasons.providerResolver='Адрес DNS';
let checking,expiry,received=0,receivedMono=0,operation='',contactIssue='';
const elapsedSinceRead=()=>Math.max(0,Date.now()-received,performance.now()-receivedMono);
const panelNow=()=>state.now+Math.floor(elapsedSinceRead()/1000);
const fallbackPolicy='При снятии перехвата новые соединения могут идти напрямую с IP провайдера. Без интернета на WAN связь не восстановится.';
const missingCoverage='Охват устройств неизвестен. Возможен прямой выход с IP провайдера.';
function acceptState(data,age=0){
 if(!data?.proxy||!data.proxy.restoring&&!Array.isArray(data.library))throw Error('state');
 const before=state&&viewKey();
 state=data;s=data.current;
 received=Date.now()-age;receivedMono=performance.now()-age;
 contactIssue='';
 expire();
 if(before&&before!==viewKey())$('#toast').hidden=true;
}
function loseStatus(message){
 if(!state)return;
 contactIssue=message;
 const p=state.proxy;
 p.confirmed=false;p.route='UNKNOWN';
 if(s)s.connected=false;
 clearTimeout(clockTimer);
 $('#toast').hidden=true;
 if(modal.open&&$('#body .netPreview,#body [data-do=recheck],#body .networkReview,#networkForm'))modal.close();
 render();
}
const pingText=p=>p.ms+' мс';
const measurement=p=>'HTTPS '+p.ms+' мс · '+(p.backup?'Cloudflare':'Google');
function explain(p){
 if(!p?.problem)return '';
 if(p.problem==='mixed'&&p.issues)return Object.entries(p.issues).map(([code,n])=>(reasons[code]||'Ошибка')+' × '+n).join(' · ');
 if(p.problem==='unexpected'&&p.httpStatus)return 'Ответ HTTP '+p.httpStatus+' вместо 204. Доступ не подтверждён.';
 return failures[p.problem]||'Проверка не прошла';
}
const relayLabel=()=>s?.profiles.find(p=>p.id===s.relay)?.name||'';
const homePolicy=()=>state.profileRouting?(routeHints[state.probeRouting]||'Уточните правила перед запуском.')+' При прямом подключении сайт видит IP провайдера.':routeHints.ru;
const routeLabel=p=>p?.viaRelay?'Через посредника · '+relayLabel():'Без промежуточного узла';
const confirmed=()=>!contactIssue&&operation!=='stop'&&state.proxy.running&&state.proxy.confirmed&&!checking&&
 !state.proxy.cleanupPending&&!state.proxy.bootStopPending&&!state.proxy.localProbe&&!state.proxy.retryAt&&!state.waitingForClock&&
 !['unknown','expired','revoked','disabled'].includes(s?.status)&&
 (!state.router||gatewayRunning()&&state.proxy.guardChecked>0&&state.proxy.guardChecked<=state.now&&state.proxy.route==='PROXY')&&
 !!selected()&&state.proxy.checked>0&&state.now>=state.proxy.checked&&
 state.now+elapsedSinceRead()/1000<state.proxy.checked+(state.proxy.validFor??state.lifetime);
const selected=()=>s?.profiles.find(p=>p.id===s.selected&&(p.members===1&&(s.member??0)===0||Number.isInteger(s.member)&&s.member>0&&s.member<=p.members));
const aliasOf=(p,n)=>s.profiles[(p.aliases?.[n-1]||0)-1];
const memberName=(p,n)=>'Сервер '+n+(aliasOf(p,n)?' · '+aliasOf(p,n).name:'');
const profileName=p=>p?.members>1?p.name+' · '+memberName(p,s.member):p?.name||'';
let memberDialog;
function chooseMember(p){
 memberDialog={id:p.id,revision:state.revision};
 show('Выберите сервер','<p class="copy">'+esc(p.name)+' · Если включите автопереподключение, повторы будут только к выбранному серверу.</p>'+
  '<div class="memberList">'+Array.from({length:p.members},(_,i)=>button('pickMember',esc(memberName(p,i+1)),'wide '+(p.id===s.selected&&s.member===i+1?'chosen':''),String(i+1))).join('')+'</div>');
}
const networkReady=()=>!!(state.router&&state.profileRouting&&!state.localOnly&&s&&(s.nativeXray?s.providerRules&&s.hasXray:s.splitRU&&s.hasMihomo)&&!s.relay&&selected());
const networkActive=()=>state.proxy.running&&state.proxy.network;
const gatewayRunning=()=>!!(networkActive()||state.proxy.home||state.proxy.tunClient);
// Keep one browser timer for both visible clocks. Derive time from the
// router snapshot so a delayed callback never loses seconds.
let clockTimer;
function syncClock(){
 clearTimeout(clockTimer);
 if(!state||document.hidden)return;
 const clocks=document.querySelectorAll('#gateway:not([hidden]) [data-vpn-time], #diagnostics:not([hidden]) [data-vpn-time]');
 const p=state.proxy;
 const retry=p.retryAt&&$('#gateway:not([hidden]) [data-retry-in]');
 if(!clocks.length&&!retry)return;
 if(contactIssue||!state.now||!retry&&(!confirmed()||p.retryAt||!p.since)){
  for(const el of clocks)el.textContent='—';
  return;
 }
 const origin=performance.now()-elapsedSinceRead();
 function tick(){
  if(document.hidden)return;
  const elapsed=performance.now()-origin;
  const now=state.now+Math.floor(elapsed/1000);
  if(retry){
   const remaining=p.retryAt-now;
   if(remaining<=0){
    retry.textContent=(p.wanSince?'Проверка с ':'Повтор с ')+timeOf(p.retryAt);
    const title=$('#gateway [data-retry-title]');
    if(title){
     title.textContent='Статус на '+timeOf(state.now);
     $('#gateway .netHead p').textContent=p.wanSince||p.checkOutage?'Ожидаем результат проверки интернета. Статус обновится автоматически.':'Ожидаем результат повтора. Статус обновится автоматически.';
     const note=$('#gateway .scopeNote');
     if(note)note.textContent=missingCoverage;
    }
    return;
   }
   retry.textContent=(p.wanSince?'До проверки · ':'До повтора · ')+(remaining>=3600?elapsedText(remaining):Math.floor(remaining/60)+':'+String(remaining%60).padStart(2,'0'));
  }else{
   const text=duration(p.since,now);
   for(const el of clocks)if(el.textContent!==text)el.textContent=text;
  }
  clockTimer=setTimeout(tick,Math.ceil(1000-elapsed%1000));
 }
 tick();
}
function expire(){
 clearTimeout(expiry);
 if(!s)return;
 const now=panelNow();
 let next=Infinity;
 if(s.expires&&s.expires<=now&&!['disabled','revoked'].includes(s.status)){
  s.status='expired';state.probe=false;
  const entry=state.library.find(v=>v.id===s.id);
  if(entry)entry.status=s.status;
  s.connected=false;
  if(state.proxy.running)state.proxy={...state.proxy,confirmed:false,route:'UNKNOWN',message:'Истёк срок подписки. Обновите статус VPN.'};
 }else if(s.expires>now)next=s.expires;
 if(state.proxy.confirmed){
  const until=state.proxy.checked+(state.proxy.validFor??state.lifetime);
  if(!state.proxy.running||until<=now){state.proxy.confirmed=false;state.proxy.route='UNKNOWN';s.connected=false}
  else next=Math.min(next,until);
 }
 for(const p of s.profiles){
  if(!p.tested)continue;
  const until=p.tested+state.lifetime;
  if(until<=now||!state.probe)Object.assign(p,{ms:0,ping:0,viaRelay:false,onlyDirect:false,omitted:0,directProblem:'',problem:'',issues:null,tested:0,passed:0});
  else next=Math.min(next,until);
 }
 if(next<Infinity&&next-now<2147483)expiry=setTimeout(()=>{
  expire();
  if(modal.open&&!confirmed()&&$('#body .netPreview,#body [data-do=recheck]'))modal.close();
  render();
 },Math.max(20,(next-state.now)*1000-elapsedSinceRead()+50));
}
function probeInfo(){
 const box=$('#probeState');
 box.hidden=!s||page==='subs'||page==='diag'||page==='share'||!!contactIssue||!!state.proxy.cleanupPending||!!state.proxy.bootStopPending||!!state.waitingForClock;
 if(box.hidden)return;
 if(operation==='trial'){box.textContent='Не закрывайте вкладку. Для обычного выхода через провайдера нажмите «Завершить тест».';return}
 if(checking){
  box.innerHTML=(['homeStart','tunStart','networkStart'].includes(operation)?'Проверяем профиль, прямой выход и защиту сети… ':operation==='probeDirect'?'Проверяем VLESS без резерва… ':'Проверяем доступ через VLESS… ')+button('abort','Отменить');return;
 }
 const p=selected(),all=s.profiles.filter(v=>v.tested);
 if(state.proxy.retryAt){box.hidden=true;return}
 if(s.notice||!state.probe){
  if(s.notice&&$('#gateway:not([hidden])')?.textContent.includes(s.notice)){box.hidden=true;return}
  box.textContent=s.notice||statuses[s.status];return
 }
 if(state.proxy.message&&$('#gateway:not([hidden])')?.textContent.includes(state.proxy.message)){box.hidden=true;return}
 if(state.proxy.message){box.textContent=[state.proxy.message,explain(p)].filter(Boolean).join(' · ');return}
 if(state.proxy.running){
  box.textContent=confirmed()?(p?.ms?'Замер выхода · '+measurement(p)+' · Доступ на устройстве проверяется отдельно.':'Выход проверен. Свежего замера задержки нет.'):'Ожидаем подтверждение маршрута от роутера. Статус обновится автоматически.';
  return;
 }
 if(!all.length){box.hidden=true;return}
 const result=p?.ms?'<strong>Ответ через VLESS · '+measurement(p)+'</strong>':esc(explain(p)||'Выбранный профиль ещё не проверен');
 box.innerHTML=result+(p?.ms&&p.viaRelay?' · '+esc(routeLabel(p)):'')+(all.length>1?' · Профилей доступно '+all.filter(v=>v.ms).length+' из '+all.length+(s.relay&&!s.nativeXray?' · Без резерва '+all.filter(v=>v.ms&&!v.viaRelay).length+(all.every(v=>v.onlyDirect)?' (резерв не проверялся)':' · Через резерв '+all.filter(v=>v.ms&&v.viaRelay).length):''):'')+(p?.tested?' · '+new Date(p.tested*1000).toLocaleTimeString('ru-RU'):'');
}
let clientTrial=false,tunTrial=false,tunUntil=0;
const canTryTUN=()=>networkReady()&&protectedPanel;
// Router actions are intentionally on demand. No background device or traffic polling.
let networkDraft=null,networkLoad;
// The imported format determines the engine. A node list has no rules.
const smartGroups=[
 ['ИИ',{chatgpt:'ChatGPT / OpenAI',claude:'Claude',gemini:'Gemini',perplexity:'Perplexity'}],
 ['Видео и музыка',{youtube:'YouTube',spotify:'Spotify',twitch:'Twitch',netflix:'Netflix',tiktok:'TikTok'}],
 ['Общение',{telegram:'Telegram',whatsapp:'WhatsApp',discord:'Discord',instagram:'Instagram',facebook:'Facebook',x:'X / Twitter',reddit:'Reddit'}],
 ['Работа и поиск',{google:'Google',github:'GitHub',gitlab:'GitLab',notion:'Notion',slack:'Slack'}],
 ['Игры',{steam:'Steam',epic:'Epic Games',battlenet:'Battle.net',riot:'Riot Games'}]
];
const smartLabels=Object.assign({},...smartGroups.map(([,services])=>services));
const routeNames={smart:'Умный VPN',ru:'РФ и Steam напрямую',services:'По категориям',provider:'По подписке',custom:'Свои правила',global:'Весь интернет через VPN (прежний режим)'};
function smartPicker(route,catalog){
 const chosen=new Set(route.mode==='smart'?route.presets:[]);
 const groups=smartGroups.map(([title,services])=>{
  const ids=Object.keys(services);
  const fields=ids.map(id=>'<label><input type="checkbox" name="smart" value="'+id+'" '+(chosen.has(id)?'checked ':'')+(catalog[id]?.length?'':'disabled')+'><span>'+services[id]+'</span></label>').join('');
  return '<details class="smartGroup" '+(ids.some(id=>chosen.has(id))?'open':'')+'><summary><span>'+title+'</span><small></small></summary><div class="smartGrid">'+fields+'</div></details>';
 }).join('');
 return '<div class="smartSearch"><input type="search" id="smartFind" aria-label="Найти сервис" placeholder="Найти сервис" autocomplete="off" spellcheck="false"><small id="smartCount"></small></div>'+groups+'<p id="smartEmpty" hidden>Сервис не найден. Можно добавить свой домен ниже.</p>';
}
function initSmartPicker(form){
 const search=form.querySelector('#smartFind'),groups=[...form.querySelectorAll('.smartGroup')];
 let savedOpen;
 const counts=()=>{
  let total=0;
  for(const group of groups){
   const n=group.querySelectorAll('input:checked').length;
   group.querySelector('small').textContent=n?'Выбрано · '+n:'';
   total+=n;
  }
  $('#smartCount').textContent='Выбрано · '+total;
 };
 search.onkeydown=e=>{if(e.key==='Enter')e.preventDefault()};
 search.oninput=()=>{
  const q=search.value.trim().toLowerCase();
  if(q&&!savedOpen)savedOpen=groups.map(group=>group.open);
  groups.forEach((group,i)=>{
   const all=group.querySelector('summary span').textContent.toLowerCase().includes(q);
   let shown=0;
   for(const label of group.querySelectorAll('label')){
    label.hidden=!all&&!label.textContent.toLowerCase().includes(q);
    if(!label.hidden)shown++;
   }
   group.hidden=!shown;
   group.open=q?!!shown:!!(savedOpen?.[i]||group.querySelector('input:checked'));
  });
  if(!q)savedOpen=null;
  $('#smartEmpty').hidden=groups.some(group=>!group.hidden);
 };
 return counts;
}
const routeHints={
 smart:'Через VPN идут отмеченные сервисы и свои адреса. Остальное идёт через местного провайдера. При обрыве дома возможен прямой выход и для выбранных сервисов.',
 ru:'Распознанные адреса РФ, домены Steam и локальная сеть идут напрямую. Прочие внешние TCP и UDP по IPv4 идут через VPN.',
 services:'Через VPN идут выбранные категории и свои адреса. Выше по приоритету локальная сеть, РФ, Steam и прямые исключения. Прочие сайты идут напрямую.',
 provider:'Правила Xray из подписки определяют, что идёт напрямую и что через VPN. Если правил нет, внешние TCP и UDP по IPv4 идут через выбранный сервер.',
 get global(){return (s?.nativeXray?'Правила подписки отключены. ':'Из подписки взяты только серверы. ')+'Внешние TCP и UDP по IPv4 идут через выбранный сервер, включая РФ и Steam. Локальная сеть остаётся доступна напрямую.'},
 get custom(){return s?.nativeXray?'Сначала действуют ваши правила, затем правила подписки.':'Сначала действуют ваши правила. Остальные внешние подключения идут через VPN.'}
};
// Old settings can still be active after a restart. Describe their real policy.
const categories={ai:['ИИ',['chatgpt','claude','gemini']],video:['Мультимедиа',['youtube']],work:['Работа',[]],games:['Игры',[]],chat:['Общение',[]]};
const legacyServices={chatgpt:'ChatGPT',claude:'Claude',gemini:'Gemini',youtube:'YouTube'};
function serviceSummary(route,count=route?.vpnCount??route?.vpn?.length){
 if(route?.mode==='smart')return [...(route.presets||[]).map(k=>smartLabels[k]),count?'Своих адресов · '+count:''].filter(Boolean).join(', ');
 if(route?.mode!=='services')return '';
 const ids=route.presets||[],labels=[];
 for(const [id,[name,legacy]] of Object.entries(categories)){
  const part=legacy.filter(k=>ids.includes(k));
  if(ids.includes(id)||id==='ai'&&part.length===3)labels.push(name);
  else if(part.length)labels.push(part.map(key=>legacyServices[key]).join(', '));
 }
 return [labels.join(', '),count?'Свои адреса · '+count:''].filter(Boolean).join(' · ');
}
const modeName=v=>v==='tun'?'TUN':v==='tproxy'?'TProxy':'—';
const engineName=v=>v==='xray'?'Xray':v==='mihomo'?'Mihomo':'—';
const savedPolicy=()=>serviceSummary({mode:state.probeRouting,presets:state.probeCategories},state.probeAddressCount);
const modeTitle=o=>routeNames[o?.routing?.mode]||'Маршрут не подтверждён';
const customGroups=o=>o?.routing?.mode==='services'?(o.groupCount?'Своих групп · '+o.groupCount:(o.groups||[]).filter(g=>g.enabled).map(g=>g.name).join(', ')):'';
const routeDescription=o=>[modeTitle(o),o?.routing?.mode==='provider'&&o.routing.chatVPN?'Правило для ChatGPT':'',serviceSummary(o?.routing),customGroups(o)].filter(Boolean).join(' · ');
const overlayNames={
 radmin:['Radmin VPN','Сервер связи · TCP к 17301. Прямые UDP-соединения могут менять порты.'],
 tailscale:['Tailscale','Прямые соединения · UDP с 41641. Ретрансляторы по HTTPS используют обычные правила.'],
 easytier:['EasyTier','TCP к 11010–11013, UDP с 11010–11012 и к ним.'],
 zerotier:['ZeroTier','UDP с 9993 и к 9993.'],
 wireguard:['WireGuard','UDP к 51820. Для другого порта добавьте своё правило.']
};
function overlayLabel(opt,devices){
 if(!opt)return '';
 const label=opt.target==='scope'?'Все с VPN':devices.find(d=>d.mac===opt.target)?.name||opt.target;
 const parts=(opt.presets||[]).map(k=>overlayNames[k]?.[0]).filter(Boolean);
 if(opt.extra?.length)parts.push('своих правил · '+opt.extra.length);
 return label+' — '+parts.join(', ');
}
function overlayForm(opt,devices){
 const enabled=new Set(opt?.presets||[]),target=opt?.target||'scope';
 const items=Object.entries(overlayNames).map(([id,[label,hint]])=>'<label class="netDevice"><input type="checkbox" name="overlay" value="'+id+'" '+(enabled.has(id)?'checked':'')+'><span class="grow"><b>'+label+'</b><small>'+hint+'</small></span></label>').join('');
 const hosts=[...devices];
 if(target!=='scope'&&!hosts.some(d=>d.mac===target))hosts.push({mac:target,name:'Не в сети',ip:target});
 return '<details id="overlayBox"><summary>Виртуальные сети <span id="overlayCount"></span></summary>'+
  '<p>Совпадения идут через провайдера до применения правил VPN. Это касается всех программ на указанных портах. Входящие порты не открываются.</p>'+
  '<label class="netField">Для кого<select name="overlayTarget"><option value="scope">Все устройства с VPN</option>'+
  hosts.map(d=>'<option value="'+esc(d.mac)+'" '+(d.mac===target?'selected':'')+'>'+esc((d.name&&d.name!==d.ip?d.name+' · ':'')+d.ip)+'</option>').join('')+'</select></label>'+
  items+'<label>Другие сети и порты<textarea name="overlayExtra" rows="3" maxlength="768" spellcheck="false" placeholder="192.0.2.10&#10;udp:51821">'+esc((opt?.extra||[]).join('\n'))+'</textarea></label>'+
  '<p>До 16 строк. Введите IPv4 узла или сеть /16–/32. Для порта назначения укажите udp:51821 или tcp:11020, для исходного — src-udp:41642. Допустимы порты 1024–65535.</p>'+
  '<p>Если порт меняется, укажите внешний адрес узла в виде udp@192.0.2.10. Напрямую пойдёт только UDP к этому адресу. Частные сети и 100.64.0.0/10 уже исключены.</p></details>';
}
const overlayExtra=data=>[...new Set(data.get('overlayExtra').split(/\r?\n/).map(x=>x.trim().toLowerCase()).filter(Boolean))];
function validOverlayExtra(line){
 if(line.startsWith('udp@')){
  if(line.includes('/'))return false;
  line=line.slice(4);
  if(line.includes(':'))return false;
 }
 const m=/^(?:src-udp|udp|tcp):([1-9]\d{3,4})$/.exec(line);
 if(m)return +m[1]>=1024&&+m[1]<=65535;
 const ip=/^((?:\d{1,3}\.){3}\d{1,3})(?:\/(1[6-9]|2\d|3[0-2]))?$/.exec(line);
 if(!ip)return false;
 const octets=ip[1].split('.');
 if(octets.some(n=>+n>255||String(+n)!==n))return false;
 return (octets.reduce((v,n)=>v*256+Number(n),0)%2**(32-Number(ip[2]||32)))===0;
}
const coverage=(o,ip)=>{
 if(o?.scope==='home')return 'Весь дом';
 if(o?.scope==='client')return ip?'Устройство '+ip:'Одно устройство по IP и MAC';
 if(o?.scope==='selected')return 'Выбранные · '+(o.clientCount??o.clients?.length??'—');
 return '—';
};
const scopeText=scope=>scope==='home'?'Все устройства основного Wi-Fi и проводной сети на br0, включая новые. Гостевой Wi-Fi вне охвата.':scope==='selected'?'По MAC-адресу, до 32 устройств. Остальные устройства обходят VPN панели.':scope==='client'?'Только это устройство по IPv4 и MAC. Остальные устройства обходят VPN панели.':'Выберите устройства вручную. Режим «Только здесь» доступен по домашнему HTTPS.';
function scopeSummary(o){
 if(o?.scope==='home')return 'Основной Wi-Fi и проводные устройства на br0. Гостевая сеть вне охвата.';
 if(o?.scope==='selected')return 'По правилам выбранных устройств. Остальные обходят VPN панели.';
 if(o?.scope==='client')return 'Только устройство с сохранённой парой IP и MAC. Остальные обходят VPN панели.';
 return missingCoverage;
}
function releaseSummary(o){
 const who=o?.scope==='selected'?'Выбранные устройства':o?.scope==='client'?'Выбранное устройство':o?.scope==='home'?'Устройства на br0':'Устройства домашней сети';
 return who+' сейчас без VPN панели. Новые соединения могут идти с IP провайдера. Доступ в интернет зависит от WAN.';
}
function waitingTitle(p){
 if(p.scheduleLost)return 'Проверки приостановлены';
 if(s?.status==='expired')return 'Срок подписки истёк';
 if(p.checkOutage)return 'Проверка интернета';
 if(p.wanSince)return 'Ожидание интернета';
 if(p.catalogFailures>0)return 'Ждём сервис подписки';
 return p.booting?'Ожидание автозапуска':'Переподключение';
}
function waitingNote(p){
 if(p.booting||p.checkOutage)return missingCoverage+' Доступ в интернет зависит от WAN.';
 return releaseSummary(p.network);
}
const retryExpired=()=>s?.status==='expired';
const retryHint=p=>retryExpired()?'Обновите статус восстановления и проверьте срок подписки.':
 (!p.wanSince&&p.catalogFailures>0&&p.catalogLimit>0?'Запросы к сервису подписки · '+p.catalogFailures+' из '+p.catalogLimit+'. ':'')+
 (p.message||'Ожидаем повторной проверки выбранного сервера.');
function networkCard(box){
 const p=state.proxy,opt=networkActive(),waiting=!!p.retryAt,starting=operation==='networkStart';
 const line=starting?'Подключение…':waiting?waitingTitle(p):opt?(confirmed()?'Выход VPN проверен':'Статус требует проверки'):'VPN выключен';
 const hint=starting?'Проверяем доступ перед переключением сети.':waiting?retryHint(p):opt?
  modeName(opt.mode)+' · '+coverage(opt,p.tunClient)+' · '+routeDescription(opt)+(opt.overlay||opt.hasOverlay?' · Есть исключения':''):p.message||s?.notice||'Выберите устройства и маршрутизацию. Панель предложит совместимый режим.';
 const note=starting?fallbackPolicy:waiting?waitingNote(p):opt?
  (confirmed()?scopeSummary(opt)+' Только TCP и UDP по IPv4. Проверка HTTPS не гарантирует работу видео и приложений.':missingCoverage):
  'До подключения панель не направляет устройства через VPN. При обрыве возможен прямой выход с IP провайдера.';
 const control=(opt||waiting)?
  button('stop',icon('power',21)+(waiting?'Отменить повторы':'Выключить VPN'),'powerButton danger'):
  !checking&&state.probe?button('configureNetwork',icon('power',22)+'Подключить VPN','powerButton primary'):'';
 const extra=waiting?'':opt?square('refreshHome','refresh','Обновить статус VPN'):!checking&&state.probe?
  (canTryTUN()?(s.nativeXray?button('showTUN','Тест TUN · 35 с','testButton'):button('shortTest','Тест · 35 с','testButton')):!s.nativeXray?button('showTrial','Тест TProxy · 35 с','testButton'):''):'';
 const profile=selected();
 const footer=waiting?'<div class="netInfo retryInfo">'+(p.scheduleLost||retryExpired()?'':'<span>'+icon('clock',15)+'<b data-retry-in></b></span>')+(p.waitSaved?'<span>Ожидание сохранено</span>':'')+button('refreshHome',icon('refresh',15)+'Обновить статус')+'</div>':opt?'<div class="netInfo"><span title="Время с начала последнего подключения VPN">'+icon('clock',15)+'<b data-vpn-time>'+duration(p.since,state.now)+'</b></span>'+
  '<span title="Панель получает результаты защиты автоматически">'+icon('shield',16)+'<span data-guard-time>Проверка в '+timeOf(p.guardChecked)+'</span></span><span class="recovery">'+(opt.reconnect?'Автоповтор включён':'Без повторов')+'</span>'+
  (opt.autoStart?'<span class="bootStatus">Автозапуск включён</span>':'')+
  '<span>При обрыве возможен выход с IP провайдера</span>'+
  button('listDevices',icon('users',16)+'Устройства')+'<a href="#diag">'+icon('activity',16)+'Диагностика</a></div>':'';
 box.classList.add('network');
 box.innerHTML='<div class="netHead"><div class="grow"><div class="netStatus '+(waiting?'mid':opt&&confirmed()?'good':'muted')+'"><i class="dot"></i>'+(waiting?'<span data-retry-title>'+line+'</span>':line)+'</div>'+
  '<h2>'+flag(profile?.country)+'<span>'+esc(profileName(profile)||'Сервер не выбран')+'</span></h2><p>'+esc(hint)+'</p><p class="scopeNote">'+esc(note)+'</p></div>'+
  '<div class="netButtons">'+control+extra+'</div></div>'+footer;
}

function deviceRows(devices,o,edit,boundMAC){
 const chosen=new Set((o.clients||[]).map(v=>v.toLowerCase()));
 const rows=devices.slice();
 for(const mac of chosen)if(!devices.some(d=>d.mac===mac))rows.push({mac,offline:true});
 return rows.map(d=>{
  if(d.offline){
   const info='<span class="grow"><b>Нет в сети</b><small>'+esc(d.mac)+'</small></span>';
   return edit?'<label class="netDevice"><input type="checkbox" name="clients" value="'+esc(d.mac)+'" checked data-offline>'+info+'</label>':'<div class="netDevice">'+info+'</div>';
  }
  const selected=chosen.has(d.mac.toLowerCase());
  const sameIP=o.scope==='client'&&state.proxy.tunClient===d.ip;
  const included=o.scope==='home'||sameIP&&boundMAC===d.mac||o.scope==='selected'&&selected;
  const title='<span class="grow"><b>'+esc(d.name||d.ip)+'</b><small>'+esc(d.name?d.ip+' · '+d.mac:d.mac)+'</small></span>';
  return edit?'<label class="netDevice"><input type="checkbox" name="clients" value="'+esc(d.mac)+'" '+(selected?'checked':'')+'>'+title+'</label>':
   '<div class="netDevice">'+title+'<span class="'+(included&&confirmed()?'good':'muted')+'">'+(included?(!confirmed()?'Охват не подтверждён':o.overlay&&(o.overlay.target==='scope'||o.overlay.target===d.mac)?'В охвате с исключениями':'В охвате правил'):sameIP?'MAC не подтверждён':'Вне охвата VPN панели')+'</span></div>';
 }).join('')||'<p class="copy">Сейчас нет доступных устройств. Подключитесь к домашней сети и обновите список.</p>';
}

// A draft represents the exact member and capabilities reviewed by the user.
// Refreshes may replace both the subscription and the active session.
function currentNetworkDraft(d){
 return !!(d&&!contactIssue&&networkReady()&&state.probe&&!state.proxy.running&&!state.proxy.retryAt&&
  !state.proxy.cleanupPending&&!state.proxy.bootStopPending&&!state.proxy.restoring&&!state.waitingForClock&&!state.pendingBoot&&
  d.sub===s.id&&d.profile===s.selected&&d.member===s.member&&d.native===!!s.nativeXray&&
  d.revision===state.revision&&d.runID===state.proxy.runID&&d.boot===!!state.bootResume);
}
function changedNetworkDraft(){
 networkDraft=null;
 show('Подключение изменилось','<p class="copy" role="alert">Обновите статус и заново проверьте профиль, сервер и устройства.</p>'+button('refreshHome','Обновить статус','wide'));
}
async function networkSettings(readOnly=false){
 const draft={profile:s?.selected,sub:s?.id,member:s?.member,native:!!s?.nativeXray,revision:state.revision,runID:state.proxy.runID,capture:state.proxy.captureID,boot:!!state.bootResume};
 if(readOnly?!networkActive():!currentNetworkDraft(draft))return;
 networkLoad?.abort();
 const load=networkLoad=new AbortController();
 const title=readOnly?'Устройства':'Подключение VPN';
 show(title,'<p class="copy" role="status">Получаем список устройств…</p>');
 try{
  const res=await panelFetch('/api/devices',{signal:load.signal});
  const data=await res.json();
  if(load.signal.aborted||load!==networkLoad||!modal.open)return;
  if(!res.ok||data.error){
   show(title,'<p class="copy" role="alert">'+esc(data.error||'Устройства недоступны')+'</p>'+button('refreshHome','Обновить статус','wide'));
   return;
  }
  if(draft.runID!==state.proxy.runID||draft.revision!==state.revision||data.runID&&data.runID!==draft.runID||
   readOnly&&(draft.capture!==state.proxy.captureID||draft.capture!==data.captureID)||
   data.revision&&data.revision!==draft.revision||typeof data.running==='boolean'&&data.running!==state.proxy.running||
   !readOnly&&!currentNetworkDraft(draft))return changedNetworkDraft();
  const devices=(data.devices||[]).filter(d=>d.ip&&d.mac).map(d=>({...d,mac:d.mac.toLowerCase()}));
  if(readOnly){
   const o=networkActive();
   if(!o)return modal.close();
   show(title,'<div class="netPreview">'+esc(modeName(o.mode)+' · '+coverage(o,state.proxy.tunClient))+'<small>'+esc(routeDescription(o))+'</small></div>'+
    (o.overlay?'<p class="copy">Виртуальные сети напрямую · '+esc(overlayLabel(o.overlay,devices))+'</p>':'')+
    '<div class="netHosts">'+deviceRows(devices,o,false,data.boundMAC)+'</div><p class="copy">Указан охват правил IPv4. Список не подтверждает передачу пакетов. За пределами охвата панель не управляет маршрутом.</p>'+
    button('listDevices','Обновить список','wide')+button('close','Закрыть','wide plain'));
   return;
  }
  if(!data.options?.routing)return changedNetworkDraft();
  if(data.recommendation&&data.recommendation.engine!==(draft.native?'xray':'mihomo'))return changedNetworkDraft();
  networkDraft={...draft,devices,guarded:!!data.smartGuard,catalog:data.smartCatalog||{},previous:data.previous,current:data.options,blocked:data.blockedModes||{},plan:data.recommendation};
  editNetwork(data.options);
 }catch(e){
  if(load.signal.aborted||load!==networkLoad||!modal.open)return;
  show(title,'<p class="copy">Не удалось загрузить параметры сети. Проверьте подключение к панели.</p>'+button(readOnly?'listDevices':'configureNetwork','Повторить','wide')+button('close','Закрыть','wide'));
 }
}
// Browser-side syntax checks keep the cursor at the offending input. The
// server revalidates the full policy, including its local regional data.
function smartIssue(ids,names,via,direct){
 if(!ids.length&&!via.length)return 'Отметьте сервис или добавьте свой адрес.';
 if(via.length+direct.length>128)return 'Допускается до 128 своих правил.';
 const net=v=>{
  if(!/^[0-9.]+(?:\/\d+)?$/.test(v))return null;
  const [a,b='32']=v.split('/'),lo=a.split('.').reduce((n,c)=>n*256+Number(c),0);
  return [lo,lo+2**(32-Number(b))];
 };
 const overlap=(a,b)=>a[0]<b[1]&&b[0]<a[1];
 const local=['0.0.0.0/8','10.0.0.0/8','100.64.0.0/10','127.0.0.0/8','169.254.0.0/16','172.16.0.0/12','192.168.0.0/16','198.18.0.0/15','224.0.0.0/3'].map(net);
 for(const item of [...via,...names]){
  const a=net(item);
  if(a?(a[1]-a[0]>2**24||local.some(n=>overlap(n,a))):/(^|\.)(local|lan|localdomain|home\.arpa|localhost|internal|in-addr\.arpa|ip6\.arpa)$/.test(item))return 'Уточните адрес VPN. Локальные сети исключены.';
  if(direct.some(d=>{const b=net(d);return a||b?a&&b&&overlap(a,b):d===item||item.endsWith('.'+d)||d.endsWith('.'+item)}))return 'Конфликт с прямым исключением · '+item;
 }
 return '';
}
function readRoutes(field,preview=false){
 const seen=new Set(),values=[];
 // Keep the original cursor ranges for a rejected draft, even with empty
 // lines, duplicated addresses, or IDNs normalized for the backend.
 field.routeRows=[];
 let offset=0,line=0;
 for(const raw of field.value.split('\n')){
  const input=raw.trim().toLowerCase();
  const start=offset;
  line++;
  offset+=raw.length+1;
  if(!input)continue;
  const fail=()=>{
   if(preview)throw Error('Проверьте формат адреса в строке '+line+'.');
   field.closest('details')?.setAttribute('open','');
   field.focus();
   field.setSelectionRange(start,start+raw.length);
   throw Error('Проверьте выделенный адрес. Укажите домен без пути, IPv4 или сеть CIDR.');
  };
  let value=input;
  if(/^[\d.]+(?:\/\d+)?$/.test(value)){
   const [addr,mask='32']=value.split('/'),parts=addr.split('.');
   if(parts.length!==4||parts.some(v=>!v||+v>255||String(+v)!==v)||+mask>32||String(+mask)!==mask)fail();
   if(parts.reduce((v,n)=>v*256+Number(n),0)%2**(32-Number(mask)))fail();
   if(mask==='32')value=addr;
  }else{
   value=value.replace(/\.$/,'');
   if(!/^[\p{L}\p{M}0-9.-]+$/u.test(value)||!value.includes('.'))fail();
   if(/[^\x00-\x7F]/.test(value)){
    try{value=new URL('https://'+value).hostname}catch{fail()}
   }
   if(value.length>253||!/[a-z]/.test(value.split('.').pop())||value.split('.').some(label=>!label||label.length>63||label.startsWith('-')||label.endsWith('-')))fail();
  }
  if(!seen.has(value)){
   if(values.length===128)throw Error('Допускается до 128 правил.');
   seen.add(value);values.push(value);
   field.routeRows.push({line,start,end:start+raw.length});
  }
 }
 return values;
}
function locateRouteIssue(d,issue){
 if(!issue?.reason||!Number.isInteger(issue.row))return '';
 if(d.options.routing.mode!=='ru'||issue.list!=='direct')return '';
 const field=d.form.elements.extraDirect;
 const row=field?.routeRows?.[issue.row-1];
 if(!row)return '';
 field.closest('details')?.setAttribute('open','');
 field.focus();
 field.setSelectionRange(row.start,row.end);
 return 'Напрямую · строка '+row.line+'. '+issue.reason;
}
function wireGuardScope(mode,scope){
 if(!state.sharing||!mode||!scope)return '';
 if(networkDraft?.guarded)return mode==='tun'&&scope==='home'?'Защищённый клиент WireGuard направляется на выбранный сервер.':'У защищённого клиента WireGuard выход закрыт.';
 return mode==='tun'&&scope==='home'?'При настроенной раздаче WireGuard правила TUN могут применяться и к её клиенту.':'При настроенной раздаче клиент WireGuard обходит VPN панели.';
}
function fallbackNote(reconnect){
 return '<div class="fallbackNote" role="note"><b>При обрыве VPN</b>После снятия правил новые соединения могут идти напрямую с IP провайдера. '+
  (reconnect?'При наличии интернета роутер попробует вернуть тот же сервер.':'Повторы выключены. Для восстановления нажмите «Подключить VPN».')+'</div>';
}
function editNetwork(o){
 if(!currentNetworkDraft(networkDraft))return changedNetworkDraft();
 const devices=networkDraft.devices;
 const blocked=networkDraft.blocked;
 const engine=networkDraft.native?'xray':'mihomo',plan=networkDraft.plan;
 const recommended=plan?.engine===engine&&['tun','tproxy'].includes(plan.mode)&&!blocked[plan.mode]?plan.mode:'';
 const mode=o.autoMode===true?'auto':o.mode;
 const automatic=!!recommended&&mode==='auto';
 const scope=o.scope;
 const unavailableBoot=o.autoStart&&!networkDraft.boot;
 const route=o.routing||{};
 const saved=route.mode||'smart';
 const legacy=['services','custom'].includes(saved);
 const availableRoutes=['smart','ru',...(legacy?[saved]:[]),...(networkDraft.native?['provider']:[])];
 const oldPolicy=!availableRoutes.includes(saved);
 const oldLabel='Ранее использовался режим «'+(routeNames[saved]||'Другие правила')+'».';
 const legacyNote=oldPolicy?'<p id="legacyRoute" role="note">'+esc(oldLabel)+' Выберите новый маршрут. При подключении он заменит прежние правила.</p>':'';
 const lines=items=>esc((items||[]).join('\n'));
 const radio=(name,value,label,checked)=>'<label><input type="radio" name="'+name+'" value="'+value+'" '+(checked?'checked':'')+'><span>'+label+'</span></label>';
 const exceptions=['ru','smart'].includes(route.mode)?route.direct:null;
 const smart=route.mode==='smart',catalog=networkDraft.catalog;
 const missingSmart=smart&&(route.presets||[]).some(id=>!Object.hasOwn(smartLabels,id)||!catalog[id]?.length);
 const smartProblem=(ids,names,via,direct)=>missingSmart?'Не все сохранённые сервисы есть в списке. Обновите страницу перед подключением.':smartIssue(ids,names,via,direct);
 const smartForm='<div id="smartBox">'+smartPicker(route,catalog)+
  '<details class="ownRoutes" '+(smart&&route.vpn?.length?'open':'')+'><summary>Свои адреса через VPN</summary><textarea name="smartVPN" aria-label="Адреса через VPN" rows="3" spellcheck="false" placeholder="example.org">'+lines(smart?route.vpn:[])+'</textarea><p>Домен с поддоменами, IPv4 или сеть /8–/32. Один адрес в строке.</p></details>'+
  '<p id="smartPreview" aria-live="polite"></p><details><summary>Как определяются сервисы</summary><p>TCP и UDP по IPv4. Если имя скрыто, используется IP. Без совпадения трафик идёт напрямую. Игры и звонки могут обращаться к IP без домена. Такие адреса можно добавить вручную. Google включает общие API, в том числе часть запросов YouTube. Выбор одного YouTube не добавляет весь Google. Внешний вход через Google может потребовать его отдельного выбора. Блокировки профиля Xray сохраняют приоритет.</p><p id="smartList"></p></details></div>';
 const ruRules='<details class="ownRoutes" id="ruRules" '+(exceptions?.length?'open':'')+'><summary>'+icon('plus',16)+'Дополнительные исключения напрямую</summary>'+
  '<textarea aria-label="Исключения напрямую" name="extraDirect" rows="2" spellcheck="false" autocapitalize="off" placeholder="example.org">'+lines(exceptions)+'</textarea>'+
  '<p>По одному адресу на строку. Подойдут домены, IPv4 или сети CIDR.</p></details>';
 const unavailable=blocked.tun&&blocked.tun===blocked.tproxy?[blocked.tun]:
  ['tproxy','tun'].filter(k=>blocked[k]).map(k=>modeName(k)+' · '+blocked[k]);
 const picker='<fieldset class="transport" aria-describedby="transportHint"><legend>Режим роутера</legend><div class="segments">'+radio('mode','auto','Авто',automatic)+radio('mode','tun','TUN',mode==='tun')+radio('mode','tproxy','TProxy',mode==='tproxy')+'</div>'+
  '<p id="transportHint"></p></fieldset>'+
  '<fieldset class="engine" aria-describedby="engineHint"><legend>Ядро</legend><div class="segments">'+radio('engine','auto','Авто',!o.engine)+radio('engine','xray','Xray',o.engine==='xray')+radio('engine','mihomo','Mihomo',o.engine==='mihomo')+'</div>'+
  '<p id="engineHint">'+(networkDraft.native?'Полный профиль JSON использует Xray. При переводе в список Mihomo могут потеряться DNS и правила.':'Список серверов использует Mihomo. В нём нет полной конфигурации Xray с правилами.')+' Фиксация ядра не меняет сервер.</p></fieldset>';
 const reviewMode=mode==='auto'?!automatic:!!blocked[mode];
 show('Подключение VPN','<form id="networkForm"><div class="netScroll">'+
  '<div class="netProfile">'+flag(selected().country)+'<span class="grow">'+esc(profileName(selected()))+'</span><small>'+(s.nativeXray?'Xray':'Mihomo')+' · IPv4</small></div>'+
  '<p id="planInfo" aria-live="polite"></p>'+
  unavailable.map(msg=>'<p class="modeIssue" role="alert">'+esc(msg)+'</p>').join('')+
  (networkDraft.previous?'<div class="savedRules">'+button('previousOptions',o===networkDraft.previous?'Вернуть текущие настройки':'Открыть предыдущие настройки','wide')+
   '<small>'+(o===networkDraft.previous?'Открыта копия. Проверьте устройства и правила перед запуском.':'Заменит поля формы. Подписка и выбранный сервер сохранятся.')+'</small></div>':'')+
  '<fieldset aria-describedby="scopeHint"><legend>Устройства</legend><div class="segments">'+(protectedPanel?radio('scope','client','Только здесь',scope==='client'):'')+radio('scope','selected','Выбранные устройства',scope==='selected')+radio('scope','home','Весь дом',scope==='home')+'</div>'+
  '<p id="scopeHint"></p><div id="netHosts" class="netHosts" hidden>'+deviceRows(devices,o,true)+'</div></fieldset>'+
  (unavailableBoot?'<label class="deviceOpt"><input type="checkbox" name="confirmNoBoot"><span>Сохранить без автозапуска<small>Ранее автозапуск был включён. Сейчас он недоступен. Если хотите сохранить прежнюю настройку, закройте форму.</small></span></label>':'')+
  '<fieldset class="routes" aria-describedby="routeHint"><legend>Маршрутизация</legend>'+legacyNote+
  '<div class="segments routeTabs">'+['smart','provider','ru'].map(v=>radio('route',v,routeNames[v],!oldPolicy&&saved===v)).join('')+'</div>'+
  (legacy?'<details class="ownRoutes" open><summary>Прежние правила</summary><div class="segments">'+radio('route',saved,routeNames[saved],true)+'</div></details>':'')+
  (networkDraft.native?'':'<p>В списке серверов нет правил маршрутизации подписки.</p>')+
  '<p id="routeHint" aria-live="polite"></p></fieldset>'+smartForm+ruRules+
  '<details id="connectionBox" '+(reviewMode?'open':'')+'><summary>'+icon('tune',18)+'<span class="grow">Дополнительные настройки<small id="connectionHint"></small></span>'+icon('down',15)+'</summary>'+picker+
  (s.nativeXray?'<label class="deviceOpt" hidden><input name="chatVPN" type="checkbox" disabled '+(route.mode==='provider'&&route.chatVPN===true?'checked':'')+'><span>ChatGPT через выбранный сервер<small>Для распознанных доменов ChatGPT и OpenAI на 443. Правило встаёт после последней блокировки. Более ранние правила подписки сохраняют приоритет. DNS Windows не меняется.</small></span></label>':'')+
  '<label class="deviceOpt"><input name="blockQUIC" type="checkbox" '+(route.allowQUIC===true?'':'checked')+'><span>Блокировать QUIC (UDP 443) для стабильного видео<small>Для VPN-маршрутов. Приложения с поддержкой TCP смогут перейти на HTTPS по TCP. Другие программы, которым нужен UDP 443, могут перестать работать. Прямые исключения сохраняются.</small></span></label>'+
  '<label class="deviceOpt"><input name="reconnect" type="checkbox" '+(o.reconnect?'checked':'')+'><span>Автопереподключение<small>До пяти попыток подключения к выбранному серверу. Ожидание интернета не расходует попытки. Ручная остановка их отменяет.</small></span></label>'+
  (state.bootResume?'<label class="deviceOpt"><input name="autoStart" type="checkbox" '+(o.autoStart?'checked':'')+'><span>Восстановить после перезагрузки<small>Вернуть тот же сервер и устройства. С автоповтором ожидание интернета сохранится и при перезапуске панели.</small></span></label>':'')+
  overlayForm(o.overlay,devices)+'</details>'+
  '<div id="startRisks"><p>Только TCP и UDP по IPv4. Локальная сеть и DNS роутера идут напрямую. IPv6 на br0, кроме канального адреса, блокирует запуск. При подключении возможен краткий обрыв.</p>'+
  '<p id="overlaySummary" hidden></p></div>'+
  '<div id="networkFallback">'+fallbackNote(o.reconnect)+'</div>'+
  '<label class="deviceOpt" hidden><input type="checkbox" id="allowAutoHome"><span>Включить для всего домашнего Wi-Fi и проводной сети</span></label></div>'+
  '<div class="netFooter"><small id="launchSummary"></small><button class="wide primary" type="submit" aria-describedby="launchSummary networkFallback">Продолжить</button></div></form>');
 modal.classList.add('networkDialog');
 const f=$('#networkForm');
 networkDraft.form=f;
 const countServices=initSmartPicker(f);
 for(const input of f.querySelectorAll('[name=mode]')){
  if(input.value==='auto'?!recommended:blocked[input.value]){
   input.checked=false;
   input.disabled=true;
  }
 }
 for(const input of f.querySelectorAll('[name=engine]')){
  if(input.value!=='auto'&&input.value!==engine){
   input.disabled=true;
   input.checked=false;
  }
 }
 f.querySelector('[name=route][value=provider]').disabled=!networkDraft.native;
 const consent=$('#allowAutoHome'),submit=f.querySelector('[type=submit]');
 const routing=()=>f.elements.route.value;
 const resolveMode=v=>v==='auto'?recommended:['tun','tproxy'].includes(v)&&!blocked[v]?v:'';
 const describe=()=>{
  const data=new FormData(f),scope=data.get('scope'),selected=scope==='selected',route=routing();
  const auto=data.get('mode')==='auto',transport=resolveMode(data.get('mode'));
  const needsConsent=auto&&scope==='home';
  consent.closest('label').hidden=!needsConsent;
  if(!needsConsent)consent.checked=false;
  submit.disabled=!transport||!scope||!availableRoutes.includes(route)||!data.get('engine')||needsConsent&&!consent.checked;
  submit.textContent=auto?'Подключить VPN':'Продолжить';
  $('#planInfo').textContent=!transport?'Проверьте доступные режимы в дополнительных настройках.':auto?
   'Авто · '+modeName(transport)+'. '+(plan.reason||'Режим определён по возможностям роутера.'):'Выбран вручную · '+modeName(transport);
  $('#startRisks').hidden=!auto;
  $('#launchSummary').textContent=[scope==='selected'?'Выбранные · '+data.getAll('clients').length:scope==='home'?'Весь дом':scope==='client'?'Только здесь':'',routeNames[route],auto?'При обрыве возможен прямой выход с IP провайдера':''].filter(Boolean).join(' · ');
  $('#transportHint').textContent=!transport?(blocked.tproxy&&blocked.tun?'Подключение пока недоступно. После исправления откройте форму заново.':'Выберите доступный режим вручную.'):transport==='tproxy'?
   'TProxy перехватывает TCP и UDP по IPv4. Пакеты передаёт ядру фильтр роутера. Поддержка TPROXY в Netfilter проверяется при запуске.':
   'TUN направляет TCP и UDP по IPv4 через виртуальный интерфейс. Маршрут задают выбранные правила.';
  if(transport)$('#transportHint').textContent+=' Авто выбирает режим только перед подключением. При обрыве сохраняются режим и сервер.';
  $('#netHosts').hidden=!selected;
  $('#scopeHint').textContent=[selected?'Отмечено '+data.getAll('clients').length+' из 32.':'',scopeText(scope),wireGuardScope(transport,scope)].filter(Boolean).join(' ');
  $('#ruRules').hidden=route!=='ru'&&route!=='smart';
  $('#smartBox').hidden=route!=='smart';
  if(route==='smart'){
   countServices();
   const ids=data.getAll('smart'),names=[...new Set(ids.flatMap(id=>catalog[id]||[]))];
   $('#smartList').textContent=names.join(' · ');
   try{
    const via=readRoutes(f.elements.smartVPN,true),direct=readRoutes(f.elements.extraDirect,true);
    const reason=smartProblem(ids,names,via,direct);
    $('#smartPreview').textContent=reason||'VPN · '+serviceSummary({mode:'smart',presets:ids,vpn:via})+'. Напрямую · остальные сайты'+(direct.length?', исключений '+direct.length:'')+'.';
    $('#smartPreview').classList.toggle('mid',!!reason);
    if(reason)submit.disabled=true;
   }catch(err){submit.disabled=true;$('#smartPreview').textContent=err.message}
  }
  if(networkDraft.guarded){
   const sharing=scope==='home'&&transport==='tun';
   if(sharing&&(route!=='smart'||f.elements.extraDirect.value.trim())){
    submit.disabled=true;
    $('#launchSummary').textContent='Вход WireGuard защищён. Для всего дома в TUN нужен Умный VPN без прямых исключений. Для другого плана верните полную раздачу.';
   }else $('#launchSummary').textContent+=sharing?' · Защищённый вход WG через выбранный сервер':' · У получателя WG выход закрыт';
  }
  const chat=f.elements.chatVPN;
  if(chat)chat.closest('label').hidden=chat.disabled=route!=='provider';
  const extra=overlayExtra(data),count=data.getAll('overlay').length+extra.length;
  $('#routeHint').textContent=(routeHints[route]||'Выберите вариант маршрутизации.')+(count?' У исключений виртуальных сетей приоритет.':'');
  $('#overlayCount').textContent=count?'Напрямую · '+count:'Выкл';
  $('#overlaySummary').hidden=!count;
  $('#overlaySummary').textContent=count?'До правил VPN напрямую · '+overlayLabel({target:data.get('overlayTarget'),presets:data.getAll('overlay'),extra},devices)+(extra.length?' · '+extra.join(', '):''):'';
  $('#connectionHint').textContent=[data.get('engine')===engine?'Ядро закреплено · '+engineName(engine):'',chat?.checked&&!chat.disabled?'Правило для ChatGPT':'',data.has('reconnect')?'Автоповтор':'Без повторов',data.has('autoStart')?'Автозапуск':'',count?'Исключений · '+count:''].filter(Boolean).join(' · ');
  $('#error').textContent='';
 };
 f.onchange=e=>{if(e.target.id==='smartFind')return;if(e.target!==consent)consent.checked=false;describe()};
 f.elements.reconnect.onchange=()=>{$('#networkFallback').innerHTML=fallbackNote(f.elements.reconnect.checked)};
 f.oninput=()=>{$('#error').textContent=''};
 f.elements.overlayExtra.oninput=describe;
 for(const field of [f.elements.smartVPN,f.elements.extraDirect])field.oninput=()=>{consent.checked=false;describe()};
 describe();
 f.onsubmit=e=>{
  e.preventDefault();
  if(!currentNetworkDraft(networkDraft))return changedNetworkDraft();
  const data=new FormData(f),scope=data.get('scope'),mode=routing();
  const transport=resolveMode(data.get('mode')),auto=data.get('mode')==='auto',core=data.get('engine');
  if(!transport)return feedback('Выберите доступный режим VPN.');
  if(core!=='auto'&&core!==engine)return feedback('Выберите ядро, совместимое с форматом подписки.');
  if(!scope)return feedback('Выберите, для каких устройств включить VPN.');
  if(auto&&scope==='home'&&!consent.checked)return feedback('Подтвердите подключение всего дома.');
  if(unavailableBoot&&!data.has('confirmNoBoot')){
   f.elements.confirmNoBoot.focus();
   return feedback('Подтвердите сохранение без автозапуска или закройте форму.');
  }
  const clients=scope==='selected'?data.getAll('clients'):[];
  if(scope==='selected'&&(!clients.length||clients.length>32))return feedback('Выберите от 1 до 32 устройств.');
  if(scope==='selected'&&f.querySelector('[data-offline]:checked'))return feedback('Сохранённое устройство сейчас не в сети. Снимите отметку или подключите его и заново откройте настройки.');
  if(!availableRoutes.includes(mode))return feedback('Выберите вариант маршрутизации.');
  let direct=[];
  if(mode==='ru'||mode==='smart'){
   try{direct=readRoutes(f.elements.extraDirect)}catch(err){return feedback(err.message)}
  }
  // Retain dormant user groups. Only the old services backend applies them.
  const groups=o.groups||[],remaining=128-groups.reduce((sum,g)=>sum+g.entries.length,0);
  if(direct.length>remaining)return feedback('С учётом ранее сохранённых групп доступно исключений — '+remaining+'.');
  const opt={mode:transport,scope,clients,routing:{mode,direct,vpn:[]},reconnect:data.has('reconnect'),autoStart:data.has('autoStart')};
  if(mode==='smart'){
   const ids=data.getAll('smart');
   let via;
   try{via=readRoutes(f.elements.smartVPN)}catch(err){return feedback(err.message)}
   const reason=smartProblem(ids,ids.flatMap(k=>catalog[k]||[]),via,direct);
   if(reason||via.length+direct.length>remaining)return feedback(reason||'Сократите число правил.');
   opt.routing.presets=ids;opt.routing.vpn=via;
  }else if(mode==='services'||mode==='custom'){
   opt.routing={...route,mode};
   delete opt.routing.allowQUIC;
  }
  if(auto)opt.autoMode=true;
  if(core===engine)opt.engine=engine;
  if(mode==='provider'&&data.has('chatVPN'))opt.routing.chatVPN=true;
  if(!data.has('blockQUIC'))opt.routing.allowQUIC=true;
  if(groups.length)opt.groups=groups;
  const presets=data.getAll('overlay'),extra=overlayExtra(data),target=data.get('overlayTarget');
  if(presets.length||extra.length){
   if(extra.length>16||!extra.every(validOverlayExtra)){
    $('#connectionBox').open=$('#overlayBox').open=true;
    f.elements.overlayExtra.focus();
    return feedback('Проверьте виртуальные сети. Допустимо до 16 IPv4, сетей /16–/32 или отдельных портов 1024–65535.');
   }
   if(target!=='scope'&&(scope==='client'||scope==='selected'&&!clients.includes(target))){
    $('#connectionBox').open=$('#overlayBox').open=true;
    f.elements.overlayTarget.focus();
    return feedback('Для виртуальных сетей выберите устройство в охвате VPN или пункт «Все устройства с VPN».');
   }
   opt.overlay={target,presets,extra};
  }
  networkDraft.scroll=f.querySelector('.netScroll').scrollTop;
  if(auto){
   networkDraft.options=opt;
   consent.checked=false;
   if(scope==='home')submit.disabled=true;
   return request('networkStart',networkDraft.profile,{text:'network-confirm',options:opt});
  }
  confirmNetwork(opt);
 };
}
function returnToNetwork(d){
 if(!d?.form)return;
 if(!currentNetworkDraft(d))return changedNetworkDraft();
 networkDraft=d;
 show('Подключение VPN','');
 modal.classList.add('networkDialog');
 $('#body').append(d.form);
 d.form.querySelector('.netScroll').scrollTop=d.scroll||0;
}
function confirmNetwork(o){
 networkDraft.options=o;
 const all=o.scope==='home',selectedOnly=o.scope==='selected';
 const title=all?'Подключить весь дом?':selectedOnly?'Подключить выбранные устройства?':'Включить VPN на этом устройстве?';
 const devices=selectedOnly?networkDraft.devices.filter(d=>o.clients.includes(d.mac)).map(d=>'<li>'+esc((d.name||'Устройство')+' · '+d.ip)+'</li>').join(''):'';
 const facts=[['Профиль',profileName(selected())],['Режим',(networkDraft.native?'Xray':'Mihomo')+' · '+modeName(o.mode)],['Устройства',o.scope==='client'?'Это устройство':coverage(o)],['Маршрутизация',modeTitle(o)]];
 if(o.routing.mode==='smart')facts.push(['Через VPN',serviceSummary(o.routing)]);
 if(o.routing.chatVPN)facts.push(['ChatGPT и OpenAI','Правило VPN на порту 443 после последней блокировки']);
  facts.push(['UDP 443 через VPN',o.routing.allowQUIC?'Разрешён по правилам':'Блокировка QUIC']);
 if(o.routing.direct.length)facts.push(['Своих адресов напрямую',String(o.routing.direct.length)]);
 facts.push(['После перезагрузки',!o.autoStart?'Оставить выключенным':o.reconnect?'Дождаться интернета и попробовать тот же сервер':'Одна попытка запуска']);
 if(o.overlay)facts.push(['Виртуальные сети напрямую',overlayLabel(o.overlay,networkDraft.devices)]);
 const routeNote=routeHints[o.routing.mode];
 show(title,'<div class="networkReview">'+facts.map(([label,value])=>'<div class="fact"><span>'+label+'</span><b>'+esc(value)+'</b></div>').join('')+
  (devices?'<ul class="netConfirmed">'+devices+'</ul>':'')+
  '<p class="copy">'+esc([scopeText(o.scope),wireGuardScope(o.mode,o.scope)].filter(Boolean).join(' '))+'</p>'+
  '<p class="copy">'+esc(routeNote)+'</p>'+
  (o.overlay?'<p class="copy">Исключения виртуальных сетей имеют приоритет. Совпадения обходят VPN панели.'+(o.overlay.extra.length?' Свои правила — '+esc(o.overlay.extra.join(', '))+'.':'')+'</p>':'')+
  '<p class="copy">Только TCP и UDP по IPv4. IPv6 и другие сегменты вне охвата. Адрес IPv6 на br0, кроме канального (link-local), блокирует запуск обоих режимов.</p>'+
  '<p class="copy">Локальная сеть и DNS роутера обходят VPN панели. VPN на самом устройстве может изменить маршрут.</p>'+
  '<div id="confirmFallback">'+fallbackNote(o.reconnect)+'</div><p class="copy">При переключении возможен краткий обрыв.</p>'+
  (all?'<label class="deviceOpt"><input type="checkbox" id="allowAll"><span>Включить для всего домашнего Wi-Fi и проводной сети</span></label>':'')+
  button('confirmNetwork',all?'Включить для всего дома':selectedOnly?'Включить для выбранных':'Включить только здесь','wide primary')+button('editNetwork','Назад к настройкам','wide plain')+'</div>');
 modal.classList.add('networkDialog');
 $('#body').scrollTop=0;
 const run=$('[data-do=confirmNetwork]');
 run.setAttribute('aria-describedby','confirmFallback');
 if(all){
  run.disabled=true;
  $('#allowAll').onchange=e=>{run.disabled=!e.target.checked};
 }
}
function startNetwork(){
 const d=networkDraft;
 if(!d?.options||!modal.open||!$('.networkReview [data-do=confirmNetwork]'))return;
 if(!currentNetworkDraft(d))return changedNetworkDraft();
 if(d.options.scope==='home'&&!$('#allowAll')?.checked)return;
 request('networkStart',d.profile,{text:'network-confirm',options:d.options});
}
function gateway(){
 const box=$('#gateway');
 box.classList.remove('network');
 const p=state.proxy;
 const attention=!!(contactIssue||p.cleanupPending||p.bootStopPending||state.waitingForClock||operation==='stop');
 box.hidden=!state.router||!attention&&(page==='share'||!p.running&&(page==='diag'||page==='subs'));
 if(box.hidden)return;
 if(operation==='stop'){
  box.innerHTML='<div role="status"><h2>Ожидаем подтверждения остановки</h2><p>'+missingCoverage+'</p></div>';
  return;
 }
 if(contactIssue){
  box.innerHTML='<div role="alert"><h2>Состояние не получено</h2><p>'+esc(contactIssue)+' '+missingCoverage+'</p></div><div>'+button('refreshHome','Обновить статус')+
   (p.runID&&p.runID!=='idle'?button('stop',p.retryAt||state.pendingBoot?'Отменить повторы':'Выключить VPN','danger'):'')+'</div>';
  return;
 }
 if(p.bootStopPending){
  box.innerHTML='<div role="alert"><h2>Отмена автозапуска не подтверждена</h2><p>После перезагрузки VPN может включиться. Проверьте накопитель и повторите отмену.</p><p>'+
   esc(p.cleanupPending?'Снятие перехвата тоже не подтверждено. '+missingCoverage:releaseSummary())+'</p></div><div>'+button('stop','Повторить отмену','danger')+'</div>';
  return;
 }
 if(state.waitingForClock&&!state.pendingBoot&&!state.proxy.cleanupPending){
  const hint=state.clockStopped?'Планировщик остановлен. Проверьте часы и cron на роутере.':'После синхронизации времени откроется HTTPS. VPN останется выключенным.';
  box.innerHTML='<div><h2>Ожидание времени для HTTPS</h2><p>'+hint+'</p></div><div>'+button('refreshHome','Обновить статус')+'</div>';
  return;
 }
 if(state.pendingBoot){
  const title=state.clockStopped?'Ожидание приостановлено':'Ожидание системного времени';
  const hint=state.clockStopped?'Планировщик остановлен. Перезапустите панель или отмените восстановление.':'VPN выключен. Проверка выбранного сервера начнётся после синхронизации часов и запуска HTTPS.';
  box.innerHTML='<div><h2>'+title+'</h2><p>'+hint+'</p><p>'+missingCoverage+'</p></div><div>'+button('refreshHome','Обновить статус')+button('stop','Отменить восстановление','danger')+'</div>';
  return;
 }
 const live=state.proxy.running,trial=operation==='trial';
 if(!trial&&state.proxy.cleanupPending){
  box.innerHTML='<div role="alert"><h2>Снятие перехвата не подтверждено</h2><p>'+missingCoverage+' Проверка только читает правила и не переключает сеть.</p></div><div>'+button('checkDetached','Проверить правила')+'<a href="#diag">Диагностика</a></div>';
  return;
 }
 if(!trial&&(networkActive()||state.proxy.retryAt&&state.proxy.network||networkReady()&&(!live||operation==='networkStart'))) {
  networkCard(box);
  return;
 }
 let hint=p.message||s?.notice||(!s?'Добавьте подписку, чтобы подключить домашнюю сеть.':
  !selected()?'Выберите профиль и сервер вручную.':s.nativeXray?'Проверьте доступность Xray и совместимость профиля в диагностике.':state.profileRouting?'Проверьте наличие ядра Mihomo в диагностике.':'Для этой установки доступен TProxy на весь дом.');
 let controls='';
 if(state.localOnly){
  box.innerHTML='<div><small>BEAM2PK</small><h2>Только диагностика</h2><p>Проверки выполняются на роутере. Домашняя сеть не переключается.</p></div>';
  return;
 }
 const vpn=state.proxy.home,device=state.proxy.tunClient,waiting=!!state.proxy.retryAt;
 let title='VPN панели выключен';
 if(trial){
  title=tunTrial?'TUN · только это устройство':clientTrial?'Тест этого устройства':'Тест Wi-Fi и LAN';
  hint=clientTrial?'Оставьте вкладку открытой. Проверьте сайт в соседней вкладке. Возврат к провайдеру через 35 секунд или раньше при сбое.':'Тест сети до 35 секунд. При ошибке перехват снимается.';
  if(tunTrial){
   title=tunUntil?'TUN · только это устройство':'Подготовка TUN…';
   hint=tunUntil?'Проверьте сайт в соседней вкладке. Возврат к провайдеру примерно в '+new Date(tunUntil).toLocaleTimeString('ru-RU')+' или раньше при сбое.':'Проверяем подписку и выбранный сервер. Появится сообщение, когда начнутся 35 секунд теста.';
  }
  controls=button('abort','Завершить тест','danger');
 }else if(waiting){
  title=waitingTitle(p);
  hint=[retryHint(p),waitingNote(p),p.scheduleLost||retryExpired()?'':'Повтор не раньше '+timeOf(p.retryAt)+'.'].filter(Boolean).join(' ');
  controls=button('refreshHome','Обновить')+button('stop','Отменить повторы','danger');
 }else if(device){
  title=confirmed()?'TUN · выход VPN проверен':'TUN · обновите статус';
  hint=(profileName(selected())||'Проверьте выбранный сервер')+' · Только одно устройство. Последняя проверка правил · '+timeOf(p.guardChecked);
  controls=button('refreshHome','Обновить')+button('stop',icon('power',16)+'Выключить TUN','danger');
 }else if(vpn){
  title=confirmed()?'TProxy · выход VPN проверен':'VPN для дома · обновите статус';
  hint=(profileName(selected())||'Проверьте выбранный сервер')+' · '+(state.proxy.reconnect?'Автопереподключение включено':'Без повторов')+' · Последняя проверка правил · '+timeOf(p.guardChecked);
  controls=button('refreshHome','Обновить')+button('stop',icon('power',16)+'Выключить VPN','danger');
 }else if(live){
  title='Ядро запущено';
  hint='Перехват домашнего трафика не подтверждён.';
  controls=button('refreshHome','Обновить')+button('stop','Остановить','danger');
 }else if(!checking&&!state.profileRouting&&state.probe&&s&&!s.nativeXray&&selected()){
  controls=button('showHome',icon('power',16)+'Подключить TProxy','primary')+button('showTrial','Тест TProxy · 35 с');
 }else if(checking&&operation==='tunStart'){
  title='Подключение TUN…';
  hint='После проверки подключится только это устройство. Дождитесь подтверждения.';
 }else if(checking&&operation==='homeStart'){
  title='Подключение…';
  hint='Перехват включится после проверки интернета.';
 }
 const viaSettings=s?.nativeXray||device||tunTrial;
 const paths=!s||waiting||!confirmed()?'':'<div class="paths"><span>'+(viaSettings?'LAN':'РФ, Steam и LAN')+' → напрямую</span><span>'+(viaSettings?esc(savedPolicy()||modeTitle({routing:{mode:state.probeRouting}})):'Остальное → VPN')+'</span></div>';
 if(!trial&&!waiting&&s)hint+=' '+(live?(confirmed()?fallbackPolicy:missingCoverage):checking?fallbackPolicy:releaseSummary());
 const mode=device||operation==='tunStart'||trial&&tunTrial?'TUN':vpn||trial||waiting||operation==='homeStart'?'TProxy':'';
 box.innerHTML='<div><small>'+(s?.nativeXray?'XRAY':s?'MIHOMO':'BEAM2PK')+(mode?' · '+mode:'')+' · IPv4</small><h2>'+esc(title)+'</h2><p>'+esc(hint)+'</p>'+paths+'</div>'+
 (controls?'<div class="trialActions">'+controls+'</div>':'');
}
async function request(action,id='',extra={}){
 if(busy)return;
 pauseLive();
 if(action==='stop')cancelProbes();
 const launch=action==='networkStart'?networkDraft:null;
 busy=true;operation=action||'';
 if(action==='stop'){
  $('#toast').hidden=true;
  if(modal.open)modal.close();
  render();
 }
 tunTrial=action==='trial'&&extra.text==='client-tun-35s';
 tunUntil=0;
 clientTrial=tunTrial||action==='trial'&&extra.text==='client-35s';
 const form=$('#import');
 if(form){
  reading=new AbortController();
  form.querySelectorAll('[type=submit]').forEach(b=>b.disabled=true);
  $('#error').textContent='';
  form.querySelector('.primary').textContent='Чтение подписки…';
  if(action==='commit')$('#confirmImport').textContent='Сохранение…';
 }
 if(action==='check'&&!modal.open)toast('Проверяем ответ провайдера…');
 if(action==='update'){
  updateAllowed=false;
  const btn=$('[data-do=installUpdate]');
  if(btn){btn.disabled=true;btn.textContent='Устанавливаем обновление…'}
 }
 if(['probe','probeDirect','diagnose','recheck','trial','homeStart','tunStart','networkStart'].includes(action)){
  checking=new AbortController();
  for(const p of s.profiles)if(!id||p.id===id)Object.assign(p,{ms:0,ping:0,viaRelay:false,onlyDirect:false,omitted:0,directProblem:'',tested:0,passed:0,problem:'',issues:null});
  if(modal.open)modal.close();
  render();
 }
 try{
  const headers={'X-Beam2PK':'1','Content-Type':'application/json'};
  if(tunTrial)headers['X-Beam2PK-Progress']='1';
  if(action==='stop'&&(state.pendingBoot||state.proxy.retryAt||state.proxy.restoring))extra.cancelPending=true;
  const stopSignal=action==='stop'?AbortSignal.timeout?.(60000):undefined;
  const res=await panelFetch(action?'/api/action':'/api/state',action?{method:'POST',signal:checking?.signal||reading?.signal||stopSignal,headers,body:JSON.stringify({action,id,revision:state.revision,runID:state.proxy.runID,...extra})}:undefined);
  if(tunTrial&&res.headers.get('X-Beam2PK-Trial')==='tun'){
   tunUntil=Date.now()+35000;
   gateway();syncClock();
   toast('Временные правила TUN установлены. Проверьте сайт с этого устройства.');
  }
  const data=await res.json();
  if(!res.ok||data.error){
   if(res.status===409&&data.stale&&data.state){
    // Drop confirmations tied to an earlier run. Never repeat the command.
    if(form&&modal.open){
     clearTimeout(draftTimer);draftID='';
     $('#preview').hidden=true;$('#editor').hidden=false;
     $('#modalTitle').textContent='Добавить подписку';
    }else if(modal.open)modal.close();
    if(data.state.current?.id!==s?.id){$('#query').value='';filter='all';order='original'}
   }
   if(data.state){
    acceptState(data.state);
    if(action==='stop')operation='';
    render();
   }else if(!action||action==='stop'||res.status>=500||state&&gatewayRunning()&&res.status===409){
    loseStatus(data.error||'Обновите статус подключения.');
   }
   if(!state)throw Error('initial status');
   // Only an explicit preflight refusal can restore a local draft.
   // A missing response leaves the outcome unknown. Never auto-retry here.
   if(launch&&res.status===400&&data.state&&!modal.open&&currentNetworkDraft(launch)){
    returnToNetwork(launch);
    const detail=locateRouteIssue(launch,data.routeIssue);
    if(detail)return feedback(detail);
    if(launch.options.routing.mode==='provider'){
     feedback(data.error||'Подключение не выполнено. Проверьте параметры подписки.');
     launch.form.querySelector('.routes').scrollIntoView({block:'nearest'});
     return;
    }
   }
   if(!contactIssue||modal.open)feedback(data.error||'Действие не выполнено. Проверьте состояние панели.');
   return
  }
  if(data.preview){if(modal.open)preview(data);return}
  if(action==='commit'){draftID='';action='import'}
  acceptState(data);
  checking=null;operation='';
  if(modal.open)modal.close();
  if(['activate','import','delete'].includes(action)){$('#query').value='';order='original';filter='all'}
  if(['activate','import'].includes(action))location.hash='home';
  render();
  if(action==='check')toast(s.notice||('Список обновлён · '+s.profiles.length+' проф. · '+s.format+(s.skipped?' · пропущено '+s.skipped:'')));
  if(action==='recheck')toast(confirmed()?'Выход VPN проверен · '+profileName(selected()):s?.notice||state.proxy.message||'Проверьте доступ через VPN');
  if(action==='diagnose'){
   const p=selected();
   toast(s.notice||state.proxy.message||(p?.ms?p.name+' · HTTPS '+pingText(p):explain(p)||'Доступ не подтверждён'));
  }
  if(action==='trial')toast(state.proxy.message);
  if(['homeStart','networkStart','tunStart'].includes(action))toast(confirmed()?'Выход проверен. Проверьте связь на устройстве.':state.proxy.message||'Обновите статус VPN. Подключение пока не подтверждено.');
  if(action==='stop'&&!state.proxy.message)toast('VPN панели выключен');
  if(action==='checkDetached')toast(state.proxy.message||'Правила проверены. Отдельно проверьте доступ в интернет.');
  if(action==='update')toast(data.warning||'Обновление запрошено. После перезапуска откройте панель заново.');
  if(action==='probeDirect')toast(s.notice||('Без резерва ответили '+s.profiles.filter(v=>v.ms).length+' из '+s.profiles.length));
  if(action==='probe'){
   const p=s.profiles.find(p=>p.id===id);
   toast(s.notice||(p?(p.ms?p.name+' · '+measurement(p):explain(p)||'Нет ответа') :('Ответили '+s.profiles.filter(v=>v.ms).length+' из '+s.profiles.length+' профилей')));
  }
  if(action==='import')toast('Добавлено профилей — '+s.profiles.length+(s.skipped?' · пропущено '+s.skipped:''));
  if(action==='relay')toast(s.relay?'Резервный узел · '+relayLabel():'Резервный маршрут отключён');
  if(action==='delete')toast('Подписка удалена из панели');
  if(data.warning&&action!=='update')toast(data.warning);
 }catch(e){
  const reason=action==='stop'?'Остановка не подтверждена. Обновите статус перед повтором.':
   action==='update'?'Связь с панелью прервана. После перезапуска проверьте версию в диагностике.':
   e.name==='AbortError'?'Запрос прерван. Результат на роутере неизвестен.':'Нет ответа панели. Обновите статус.';
  // A transport failure is never proof that a mutation ran or was rolled back.
  // In particular, do not replay a start/stop or silently re-open the old draft.
  operation='';
  if(state)loseStatus(reason);
  else{
   $('#gateway').hidden=false;
   $('#gateway').innerHTML='<div role="alert"><h2>Панель не ответила</h2><p>'+missingCoverage+'</p></div>'+button('refreshHome','Повторить');
  }
  if(modal.open)feedback(reason);
 }
 finally{
  const stopping=operation==='stop';
  busy=false;reading=null;operation='';
  if(checking||stopping){checking=null;render()}
  if(form){
   form.querySelectorAll('[type=submit]').forEach(b=>b.disabled=false);
   form.querySelector('.primary').textContent='Добавить';
   if($('#confirmImport'))$('#confirmImport').textContent='Сохранить подписку';
  }
  liveFailures=0;
  scheduleLive();
 }
}
// Keep measurements tied to the same selection, capture and confirmed
// state. A repair can replace a capture within the same second and run.
function viewKey(){
 const p=state.proxy,o=p.network;
 return JSON.stringify([state.revision,s?.id,s?.selected,s?.member,s?.status,p.runID,p.captureID,p.since,p.running,p.confirmed,
  p.route,!!p.localProbe,p.guardChecked>0&&p.guardChecked<=state.now,o?.mode,o?.scope,o?.routing?.mode,!!o?.routing?.chatVPN,!!o?.routing?.allowQUIC,
  p.cleanupPending,p.bootStopPending,p.retryAt,p.scheduleLost,p.waitSaved,p.checkOutage,p.wanSince,p.catalogFailures,
  state.pendingBoot,state.waitingForClock,state.clockStopped,!!contactIssue,operation==='stop']);
}
function sameSnapshot(d){
 const p=state.proxy,r=d.recovery,o=d.home?.network;
 return !contactIssue&&!p.restoring&&operation!=='stop'&&
  (!d.runID||d.runID===p.runID)&&(!d.revision||d.revision===state.revision)&&
  (p.captureID||'')===(d.udp?.capture||'')&&!!d.localProbe===!!p.localProbe&&
  (!d.running||o?.mode===p.network?.mode&&o?.scope===p.network?.scope&&
    o?.routing?.mode===p.network?.routing?.mode&&!!o?.routing?.chatVPN===!!p.network?.routing?.chatVPN&&!!o?.routing?.allowQUIC===!!p.network?.routing?.allowQUIC)&&
  !!d.running===!!p.running&&(!d.running||d.since===p.since)&&
  (r?.retryAt||0)===(p.retryAt||0)&&!!r?.scheduleLost===!!p.scheduleLost&&
  (r?.catalogFailures||0)===(p.catalogFailures||0)&&
  !!r?.checkOutage===!!p.checkOutage&&!!r?.wanSince===!!p.wanSince&&
  !!d.cleanupPending===!!p.cleanupPending&&!!d.bootStopPending===!!p.bootStopPending&&
  !!d.pendingBoot===!!state.pendingBoot&&!!d.waitingForClock===!!state.waitingForClock&&
  !!d.clockStopped===!!state.clockStopped;
}
// One manual sample, shared only while the user is looking at the same run.
let sampling,sampleKey,diagKey;
function readMetrics(){
 if(sampling&&sampleKey!==viewKey())return Promise.reject(Error('stale'));
 if(!sampling){
  sampleKey=viewKey();
  sampling=panelFetch('/api/diagnostics').then(async res=>({res,d:await res.json(),key:sampleKey})).finally(()=>{sampling=null});
 }
 return sampling;
}
function volume(v){
 if(!v||!Number.isFinite(v.bytes))return 'Нет данных';
 const size=v.bytes>=1073741824?gb(v.bytes):(v.bytes/1048576).toLocaleString('ru-RU',{maximumFractionDigits:2})+' МиБ';
 return size+' · с '+stamp(v.since);
}
let ipSample,ipRequest=false;
function egressView(){
 if(!protectedPanel)return '';
 const valid=networkActive()&&confirmed()&&!contactIssue;
 const hit=valid&&ipSample?.key===viewKey()&&Date.now()-ipSample.when<300000?ipSample:null;
 const value=(ip,at)=>ip&&at?esc(ip)+' · '+esc(timeOf(at)):'Не проверен';
 return '<div class="exitRow"><span>IP провайдера · с роутера<b>'+value(hit?.direct,hit?.directAt)+'</b></span><span>IP VPN · ядро роутера<b>'+value(hit?.via,hit?.viaAt)+'</b></span>'+
 (valid?'<button type="button" data-do="egress" '+(ipRequest?'disabled':'')+'>'+(ipRequest?'Проверяем…':'Проверить IP')+'</button>':'')+
 '<small>'+(valid?'По кнопке api.ipify.org увидит оба IP.':'Замер доступен при подтверждённом VPN.')+' Проверяется выход роутера. WAN второй сети неизвестен.'+
 (hit?.direct&&hit.direct===hit.via?' Адреса совпали. Отдельный выход не подтверждён.':'')+'</small></div>';
}
async function measureEgress(){
 if(!protectedPanel||!networkActive()||!confirmed()||busy||ipRequest||contactIssue)return;
 const key=viewKey(),{runID,captureID:capture}=state.proxy;
 const repaint=()=>{const el=$('#egress');if(el)el.innerHTML=egressView()};
 ipRequest=true;ipSample=null;repaint();
 const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),18000);
 try{
  const res=await panelFetch('/api/route-check',{method:'POST',signal:controller.signal,cache:'no-store',redirect:'error',credentials:'same-origin',
   headers:{'X-Beam2PK':'1','Content-Type':'application/json'},body:JSON.stringify({runID,capture,service:'egress'})});
  const data=await res.json();
  if(key!==viewKey()||contactIssue||!confirmed())return;
  if(!res.ok||data.runID!==runID||data.capture!==capture||!data.egress){toast(data.error||'Нет свежего замера.');return}
  ipSample={...data.egress,key,when:Date.now()};
  if(!data.egress.direct||!data.egress.via)toast('Не все выходы удалось подтвердить.');
 }catch{toast('Не удалось проверить внешние адреса.')}
 finally{clearTimeout(timer);ipRequest=false;repaint()}
}
function quickStats(p){
 const country=p?.members>1?aliasOf(p,s.member)?.country:p?.country;
 const ping=p?.ms?'HTTPS '+pingText(p)+' · '+timeOf(p.tested):'Нет свежего замера';
 const line=p?countryName(country)+' · '+ping:'Выберите сервер для проверки';
 return '<div class="quickStats"><div class="flex"><span>'+esc(line)+'</span>'+button('sampleHome',icon('activity',15)+'Показатели роутера')+'</div><div id="homeReadout" role="status"></div><div id="egress" aria-live="polite">'+egressView()+'</div></div>';
}
async function homeReadout(el){
 const box=$('#homeReadout');
 if(!box||el.disabled)return;
 el.disabled=true;
 box.textContent='Измеряем нагрузку…';
 try{
  const {res,d,key}=await readMetrics();
  if(!box.isConnected)return;
  if(!res.ok){box.textContent=d.error||'Нет данных';return}
  if(key!==viewKey())return;
  if(!sameSnapshot(d)||confirmed()&&!d.confirmed){
   loseStatus('Показатели относятся к другому состоянию. Обновите статус VPN.');return
  }
  const m=d.memory,source=d.speedSource==='TUN'?' · TUN':d.speedSource==='WAN'?' · WAN':'';
  const data=[['Процессор',Number.isFinite(d.cpu)&&d.cpu>=0?Math.round(d.cpu)+' %':'—'],
   ['Свободно ОЗУ',m?.known?Math.round(m.available/1024)+' МиБ':'—'],
   ['Приём'+source,speed(d.downloadBps)],['Отдача'+source,speed(d.uploadBps)],
   ['WAN сегодня',volume(d.wanDay)],['WAN за месяц',volume(d.wanMonth)],
   ['Обрывы за сеанс',d.stability?.interruptions??'—'],['Восстановления',d.stability?.recoveries??'—']];
  box.innerHTML='<dl>'+data.map(([label,value])=>'<div><dt>'+esc(label)+'</dt><dd>'+esc(value)+'</dd></div>').join('')+'</dl>'+
   '<small>Снимок на '+esc(stamp(d.time))+'. WAN включает прямой трафик и VPN. Объём виден со второго замера. Отсчёт идёт с первой отметки периода.</small>'+
   (d.lastFault?'<small>Последний сбой · '+esc(stamp(d.lastFault.at)+' · '+d.lastFault.stage+' · '+d.lastFault.reason)+'</small>':'');
 }catch{box.textContent='Показатели не получены. Обновите статус панели.'}
 finally{el.disabled=false;el.lastChild.textContent='Обновить показатели'}
}
let diagnosticReport='',snapshot=false,updateAllowed=false;
let udpRequest,udpUnlock,udpSummary='',routeRequest,routeSummary='';
function cancelProbes(){
 routeRequest?.abort();
 routeRequest=null;
 routeSummary='';
 $('#routeCheck')?.remove();
 clearTimeout(udpUnlock);
 udpRequest?.abort();
 udpRequest=null;
 udpSummary='';
 $('#udpCheck')?.remove();
}
window.addEventListener('pagehide',cancelProbes);
const domainPrivacy='Роутер сверит домен с правилами без запроса к сайту. В отчёт домен не попадает.';
function routeCheckCard(){
 const p=state.proxy;
 if(!protectedPanel||!networkActive()||!p.runID||p.runID==='idle'||!p.captureID)return '';
 return '<section id="routeCheck" class="diagCheck"><h2>Маршрут сайта</h2>'+
  '<p id="routeExplain" class="muted">Сравните правила для нового подключения с устройства и через прокси роутера.</p>'+
  '<div class="routeInputs"><input id="routeDomain" type="text" inputmode="url" enterkeyhint="go" maxlength="254" autocorrect="off" autocomplete="off" autocapitalize="off" spellcheck="false" aria-label="Точный домен без адреса страницы" aria-describedby="routeExplain routePrivacy" placeholder="example.org">'+
  '<button type="button" data-do="routeYoutube" data-service="youtube" aria-pressed="false" aria-describedby="routePrivacy">YouTube</button>'+
  '<button type="button" data-do="routeChatGPT" data-service="chatgpt" aria-pressed="false" aria-describedby="routePrivacy">ChatGPT</button></div>'+
  '<div class="smartFiles">'+Object.entries({discord:'discord.com',instagram:'instagram.com',spotify:'open.spotify.com',google:'www.google.com',steam:'store.steampowered.com'}).map(([k,name])=>'<button type="button" data-do="routePreset" data-host="'+name+'">'+smartLabels[k]+'</button>').join('')+'</div>'+
  '<small id="routePrivacy">'+domainPrivacy+'</small>'+
  '<button type="button" data-do="checkRoute" aria-describedby="routePrivacy" class="primary">Проверить</button>'+
  '<details id="routeHelp"><summary>Почему приложение и браузер работают по-разному?</summary>'+
  '<p>Прокси в этой проверке получает имя сайта. В TUN и TProxy роутер видит IP. Если имя скрыто, правило по домену может не сработать. Один IP могут использовать разные сайты.</p>'+
  '<p>Приложение может взять прежний адрес из кэша DNS или продолжить открытое соединение. После смены правил полностью закройте приложение и откройте снова. Адрес может сохраниться до истечения срока кэша.</p></details>'+
  '<div id="routeResult" role="status" aria-live="polite"></div></section>';
}
function setServiceRoute(service){
 const box=$('#routeCheck');
 if(!box||routeRequest)return;
 box.querySelectorAll('[data-service]').forEach(el=>el.setAttribute('aria-pressed',String(service===el.dataset.service)));
 box.querySelector('[data-do=checkRoute]').textContent=service==='youtube'?'Проверить YouTube':service==='chatgpt'?'Проверить ChatGPT':'Проверить';
 $('#routePrivacy').textContent=service==='youtube'?
  'Роутер сверит адрес VPN с DNS и запросит заголовки HTTPS у четырёх адресов YouTube через локальный прокси. Видео не скачивается. По правилам возможен прямой выход с IP провайдера.':
  service==='chatgpt'?
  'Роутер сверит адрес VPN с DNS и проверит HTTPS и WebSocket по фиксированным адресам ChatGPT через локальный прокси. По правилам возможен прямой выход с IP провайдера.':
  domainPrivacy;
 routeSummary='';
 $('#routeResult').replaceChildren();
}
function exactDomain(raw){
 let host=raw.trim().toLowerCase().replace(/\.$/,'');
 if(!/^[\p{L}\p{M}0-9.-]+$/u.test(host))return '';
 try{host=new URL('https://'+host).hostname}catch{return ''}
 const labels=host.split('.');
 if(host.length>253||labels.length<2||!/[a-z]/.test(labels[labels.length-1])||
    labels.some(v=>!v||v.length>63||v.startsWith('-')||v.endsWith('-')))return '';
 return host;
}
function routeResults(data,service){
 const video=service==='youtube',chat=service==='chatgpt';
 const routes=Array.isArray(data.routes)?data.routes:[],checks=service&&Array.isArray(data.checks)?data.checks:[];
 const parts={'www.youtube.com':'Страница','youtubei.googleapis.com':'API проигрывателя','i.ytimg.com':'Обложки','redirector.googlevideo.com':'Выбор сервера видео'};
 const labels={vpn:'Через VPN',direct:'Напрямую',blocked:'Заблокировано',unknown:'Не определён'};
 const issues={handshake:'Ответ на запрос WebSocket не прошёл проверку',tls:'Не удалось подтвердить TLS',failed:'Сбой до подтверждения ответа. Точный этап неизвестен',timeout:'Превышено время ожидания ответа',canceled:'Проверка прервана',invalid:'Проверку не удалось начать',blocked:'Запрос пропущен по правилу блокировки',skipped:'Запрос не отправлен. Недостаточно данных, чтобы исключить блокировку по правилам.'};
 const label=r=>Object.prototype.hasOwnProperty.call(labels,r.route)?labels[r.route]:labels.unknown;
 const ruleText=r=>{
  if(!Number.isInteger(r.rule)||r.rule<=0)return '';
  if(Number.isInteger(r.earlierRule)&&r.earlierRule>0&&r.earlierRule<r.rule)return 'Возможны правила с №'+r.earlierRule+' по №'+r.rule;
  return (label(r)===labels.unknown?'Зависит от №':'Правило №')+r.rule;
 };
 const line=(source,r)=>'<div class="routePlan"><span>'+esc(source)+'</span><strong>'+esc(label(r))+'</strong><small>'+
  esc([ruleText(r),r.reason].filter(Boolean).join(' · '))+'</small></div>';
 const mode=modeName(data.mode||networkActive()?.mode);
 let html='',quicRows='',quicDiff=0,different=0,uncertain=0,compared=0,answered=0,skipped=0,attempted=0,reached=0;
 for(const r of routes){
  if(!r?.host)continue;
  const p=r.proxy,same=p&&p.route===r.route&&p.rule===r.rule&&p.earlierRule===r.earlierRule&&p.reason===r.reason;
  const differs=p&&label(p)!==labels.unknown&&label(r)!==labels.unknown&&label(p)!==label(r);
  if(r.quic){
   const split=label(r.quic)!==labels.unknown&&label(r)!==labels.unknown&&label(r.quic)!==label(r);
   if(split)quicDiff++;
   quicRows+='<div class="routeComparison"><b>'+esc(r.host)+'</b>'+
    (split?'<small class="routeDiff">По TCP другой маршрут</small>':'')+line('UDP/443',r.quic)+'</div>';
  }
  if(!p||label(p)===labels.unknown||label(r)===labels.unknown)uncertain++;
  else{compared++;if(differs)different++}
  html+='<div class="routeComparison"><b>'+esc(video&&Object.hasOwn(parts,r.host)?parts[r.host]+' · '+r.host:r.host)+'</b>'+
   (differs?'<small class="routeDiff">Ожидаются разные маршруты</small>':'')+
   line(same?mode+' и прокси':mode,r)+(p&&!same?line('Локальный прокси',p):'')+'</div>';
 }
 // The core has the same two projections for every destination with no
 // hostname and an unspecified IP. Show them once for the whole request.
 const row=routes.find(r=>r?.tcpNoName||r?.udpNoName);
 const noName=[['TCP/443',row?.tcpNoName],['UDP/443',row?.udpNoName]].filter(([,v])=>v);
 const changed=routes.some(r=>r?.route&&label(r)!==labels.unknown&&noName.some(([,v])=>label(v)!==labels.unknown&&label(v)!==label(r)));
 const fallback=noName.length?'<details class="noName"><summary>'+(changed?'Если имя скрыто или протокол другой, маршрут может измениться':'Если роутер видит только IP')+'</summary>'+
   '<small>Общая оценка для устройства без распознанного имени и точного IP. Оценка UDP не проверяет работу QUIC.</small>'+
   noName.map(([title,v])=>line(title+' без имени',v)).join('')+'</details>':'';
 const totals=[compared?'Сравнено '+compared+' · различий '+different:'',uncertain?'Без сравнения '+uncertain:''].filter(Boolean).join(' · ');
 const paths=new Set(routes.map(r=>r?.route).filter(r=>r==='direct'||r==='vpn'));
 const quicNote=quicRows?'<details class="noName quicPlan"><summary>'+(quicDiff?'Маршруты TCP и QUIC различаются · '+quicDiff:'Если имя распознано в QUIC')+'</summary>'+
  '<small>Прогноз для нового соединения по UDP/443. Передача видео не проверялась.</small>'+quicRows+'</details>':'';
 const videoNote=video?'<h3>Загрузка видео</h3><small>Страница и видео загружаются с разных адресов. Проверка не видит конкретный видеосервер, трафик устройства или воспроизведение по QUIC.</small>'+
  (paths.size>1?'<small class="routeDiff">Для частей YouTube ожидаются разные выходы. Это повод сверить правила подписки, но само по себе не доказывает сбой.</small>':''):'';
 html=videoNote+'<h3>Прогноз для TCP/443 по IPv4</h3><small>Фактический маршрут приложения неизвестен. Показаны правила ядра, если оно распознало имя. Исключения роутера здесь не учитываются.</small>'+
  (totals?'<div class="routeTotals">'+esc(totals)+'</div>':'')+
  quicNote+fallback+(html||'<small>Маршрут определить не удалось.</small>');
 if(chat)html+='<h3>Ответы через локальный прокси</h3><small>HTTPS допускает HTTP/2. Для WebSocket используется HTTP/1.1. Ответ на анонимный запрос с роутера не подтверждает вход в аккаунт или работу приложения.</small>';
 if(video)html+='<h3>Ответы HTTPS через локальный прокси</h3><small>Запрос без входа в аккаунт. Даже HTTP 403, 404 или 405 подтверждает ответ сервера, но не доступ к ролику.</small>';
 for(const c of checks){
  if(!c?.host||!['https','wss'].includes(c.kind))continue;
  const ws=c.kind==='wss',code=Number.isInteger(c.code)&&c.code>=100&&c.code<=599?c.code:0;
  const ok=c.status==='ok'&&(ws?code===101:code>=200&&code<300);
  if((c.status==='ok'||c.status==='http')&&code)reached++;
  if(c.status==='blocked'||c.status==='skipped')skipped++;
  else{attempted++;if(ok)answered++}
  let result=ok?(ws?'Согласован WebSocket':'Получен ответ HTTPS'):Object.prototype.hasOwnProperty.call(issues,c.status)?issues[c.status]:'Доступ не подтверждён';
  if(c.status==='http'&&code)result=ws?'Сервер ответил без перехода на WebSocket':code>=300&&code<400?'Редирект. Переход не выполнялся':code===401||code===403?'Сервер ответил на анонимный запрос отказом':'Сервер ответил. Доступ не подтверждён';
  const detail=[result,code?'HTTP '+code:'',Number.isFinite(c.ms)&&c.ms>=0?c.ms+' мс':''].filter(Boolean).join(' · ');
  html+='<div class="routeLine"><b>'+esc(c.host)+'</b><strong>'+(ws?'WebSocket':'HTTPS')+'</strong><small class="'+(ok?'routeOK':'routeWarn')+'">'+esc(detail)+'</small></div>';
 }
 if(service&&!checks.length)html+='<small>Ответы сервисов не получены.</small>';
 if(video&&attempted)html+='<small>Получено HTTP-ответов · '+reached+' из '+attempted+'. '+(reached===attempted?'Если ролик зависает, отдельно проверьте UDP и повторите запуск видео на том же устройстве.':'Сбой запроса к одному адресу не отключает VPN дома.')+'</small>';
 if(data.dns)html+='<small><b>DNS</b> · '+esc(data.dns)+'</small>';
 if(data.endpointDNS)html+='<small><b>Сервер VPN</b> · '+esc(data.endpointDNS)+'</small>';
 if(data.udp)html+='<small><b>UDP</b> · '+esc(data.udp)+'</small>';
 // Only counters and a timestamp may enter the export. Never include a
 // hostname, returned explanation, response body, rule ID or capture ID.
 const summary=['Прогноз TCP/443 · '+stamp(data.at)+' · '+(totals||'Нет данных'),
  'Маршрут приложения неизвестен',
  service?[attempted?(video?'Ответы HTTP с роутера · '+reached:'Успешные проверки с роутера · '+answered)+' из '+attempted:'Нет результатов с роутера',skipped?'Пропущено по правилам · '+skipped:''].filter(Boolean).join('\n'):''].filter(Boolean).join('\n');
 return {html,summary};
}
async function checkRoute(){
 const box=$('#routeCheck'),result=$('#routeResult'),field=$('#routeDomain');
 if(!box||!result||!field||routeRequest||busy||page!=='diag'||!protectedPanel)return;
 if(!networkActive()||!confirmed()||diagKey!==viewKey())return discardDiagnostics();
 routeSummary='';
 if(udpRequest){result.textContent='Дождитесь окончания проверки UDP.';return}
 const service=box.querySelector('[data-service][aria-pressed=true]')?.dataset.service||'';
 const domain=service?'':exactDomain(field.value);
 if(!domain&&!service){
  result.textContent='Введите точный домен, например example.org, без https://, порта и пути.';
  field.focus();return;
 }
 const {runID,captureID:capture}=state.proxy;
 const body=service?{service,runID,capture}:{domain,runID,capture};
 const controller=routeRequest=new AbortController(),key=viewKey();
 const timeout=setTimeout(()=>controller.abort(),25000);
 const controls=box.querySelectorAll('input,button');
 controls.forEach(el=>el.disabled=true);
 result.textContent=service==='youtube'?'Проверяем правила и ответы серверов YouTube…':service?'Проверяем правила, HTTPS и WebSocket…':'Проверяем правила…';
 try{
  const res=await panelFetch('/api/route-check',{method:'POST',signal:controller.signal,cache:'no-store',credentials:'same-origin',redirect:'error',
   headers:{'X-Beam2PK':'1','Content-Type':'application/json'},body:JSON.stringify(body)});
  const data=await res.json();
  if(!box.isConnected||routeRequest!==controller||page!=='diag')return;
  if(controller.signal.aborted)throw Error('timeout');
  if(key!==diagKey||key!==viewKey()||!confirmed()||!networkActive())return discardDiagnostics();
  if(res.status===409||res.ok&&(data.runID!==runID||data.capture!==capture||data.mode!==networkActive().mode)){
   loseStatus('Проверка занята или подключение изменилось. Обновите статус VPN.');
   return;
  }
  if(!res.ok||data.error){
   result.textContent=res.status===429?'Проверка сервисов доступна через 30 секунд после начала предыдущей.':
    res.status===408?'Роутер не завершил проверку маршрута. Это не означает, что VPN отключён.':
    res.status===400?'Не удалось проверить запрос. Укажите точный домен или выберите сервис.':'Проверка сейчас недоступна. Обновите сводку.';
   return;
  }
  if(!Number.isSafeInteger(data.at)||data.at<=0||data.at<state.proxy.since||(data.service||'')!==service||!service&&(data.routes?.length!==1||data.routes[0]?.host!==domain)){
   result.textContent='Ответ не соответствует запросу. Обновите сводку и повторите проверку.';
   return;
  }
  const {html,summary}=routeResults(data,service);
  result.innerHTML='<small>Оценка на '+esc(stamp(data.at))+'</small>'+html;
  routeSummary=summary;
 }catch{
  if(box.isConnected&&routeRequest===controller){
   result.textContent=controller.signal.aborted?'Нет ответа за 25 секунд.':'Ответ роутера не получен. Обновите сводку.';
  }
 }finally{
  clearTimeout(timeout);
  if(routeRequest===controller){
   routeRequest=null;
   controls.forEach(el=>el.disabled=false);
  }
 }
}
function udpSiteLine(site){
 const ms=site.ms;
 const latency=ms.length===3?'медиана '+[...ms].sort((a,b)=>a-b)[1]+' мс':ms.map(x=>x+' мс').join(', ');
 return site.site+' · ответов '+ms.length+' из '+site.sent+(latency?' · '+latency:'');
}
function udpActivityLine(w){
 if(!w?.known)return 'Нужны два показания счётчика. Обновите сводку после следующей проверки VPN.';
 return (w.packets?'Пакетов UDP на входе — '+w.packets.toLocaleString('ru-RU'):'Новых пакетов UDP не было')+
  ' за '+(w.at-w.from)+' с · '+stamp(w.at);
}
function udpCard(u,now,since){
 if(!u||!confirmed()||state.proxy.since!==since||state.proxy.captureID&&state.proxy.captureID!==u.capture)return '';
 const activity=udpActivityLine(u.activity),r=u.result;
 const lines=r?[r.primary,r.backup].filter(Boolean).map(udpSiteLine):[];
 const answered=r&&(r.primary.ms.length||r.backup?.ms.length);
 const old=r&&(!u.ready||now-r.at>=60||now<r.at);
 const label=!r?'Нет сохранённого замера через VPN':(old?'Прошлый замер':'Последний замер')+' · '+stamp(r.at);
 const detail=!r?'':answered?'Получен ответ STUN через выбранный сервер.':'Нет ответов STUN. По этому замеру нельзя судить об обрыве VPN.';
 const reason=!protectedPanel?'Для проверки войдите в домашнюю панель по HTTPS.':
  !u.supported?'У запущенного ядра нет отдельного входа для этой проверки.':
  !u.ready?'Дождитесь подтверждения маршрута VPN и обновите сводку.':'';
 udpSummary=['UDP · '+activity,label,...lines].join('\n');
 return '<section id="udpCheck" class="diagCheck udpCheck" data-since="'+esc(since)+'">'+
  '<h2>UDP · игры и звонки</h2><p>'+esc(activity)+'<small>Счётчик показывает пакеты до маршрутизации. Ответы сервера он не учитывает.</small></p>'+
  '<div role="status" class="udpResult"><b>'+esc(label)+'</b>'+lines.map(line=>'<span>'+esc(line)+'</span>').join('')+
  (detail?'<small>'+esc(detail)+'</small>':'')+'</div>'+
  (reason?'<p class="muted">'+esc(reason)+'</p>':
   '<p class="muted">Замер займёт до 4 секунд. Cloudflare увидит IP выхода VPN. Если ответов нет, возможен запрос к Google. Результат не влияет на защиту VPN и не оценивает качество конкретной игры или звонка.</p>'+
   button('checkUDP','Проверить UDP','udpButton',u.capture))+'</section>';
}
function udpCooldown(seconds){
 clearTimeout(udpUnlock);
 const btn=$('#udpCheck .udpButton');
 if(!btn||!(seconds>0))return;
 btn.disabled=true;
 btn.textContent='Повтор с '+new Date(Date.now()+seconds*1000).toLocaleTimeString('ru-RU');
 // One local unlock, no network request or countdown polling.
 udpUnlock=setTimeout(()=>{
  if(btn.isConnected){btn.disabled=false;btn.textContent='Проверить UDP'}
 },seconds*1000);
}
async function checkUDP(btn,key){
 const box=$('#udpCheck'),status=box?.querySelector('.udpResult');
 if(!protectedPanel||!key||!status||udpRequest||page!=='diag'||!confirmed()||diagKey!==viewKey()||btn.disabled)return;
 if(routeRequest){toast('Дождитесь окончания проверки маршрута.');return}
 const controller=new AbortController();
 udpRequest=controller;
 const timeout=setTimeout(()=>controller.abort(),6500);
 btn.disabled=true;
 udpSummary='';
 status.textContent='Проверяем ответы UDP через выбранный сервер…';
 try{
  const res=await panelFetch('/api/diagnostics/udp',{method:'POST',signal:controller.signal,
   headers:{'X-Beam2PK':'1','Content-Type':'application/json'},body:JSON.stringify({capture:key})});
  const data=await res.json();
  if(!box.isConnected||udpRequest!==controller||page!=='diag')return;
  if(controller.signal.aborted)throw Error('timeout');
  if(diagKey!==viewKey()||!confirmed()||!networkActive())return discardDiagnostics();
  if(res.ok&&data.udp?.capture!==key){
   loseStatus('Подключение изменилось во время проверки UDP. Обновите статус VPN.');
   return;
  }
  if(!res.ok){
   status.textContent=data.error||'Результат устарел. Обновите сводку.';
   btn.outerHTML=button('reloadDiag','Обновить сводку','udpButton');
   return;
  }
  box.outerHTML=udpCard(data.udp,data.time,Number(box.dataset.since));
  udpCooldown(data.udp.retryAfter);
 }catch{
  if(box.isConnected&&udpRequest===controller){
   status.textContent='Результат UDP не получен. Обновите сводку.';
   btn.outerHTML=button('reloadDiag','Обновить сводку','udpButton');
  }
 }finally{
  clearTimeout(timeout);
  if(udpRequest===controller)udpRequest=null;
 }
}
function speed(bps){
 if(!Number.isFinite(bps)||bps<0)return '—';
 const scale=bps>=1e9?1e9:bps>0&&bps<1e6?1000:1e6;
 return (bps/scale).toLocaleString('ru-RU',{maximumFractionDigits:2})+(scale===1e9?' Гбит/с':scale===1000?' Кбит/с':' Мбит/с');
}
function historyList(events){
 const recent=item=>{
  if(!(item.count>1)||!Array.isArray(item.recentAt))return '';
  const times=item.recentAt.slice(-8).filter(t=>Number.isSafeInteger(t)&&t>0&&t<=item.at&&t>=item.firstAt);
  if(times.length<2)return '';
  return '<details class="hookTimes"><summary>Время подтверждений · '+times.length+' из '+esc(item.count)+'</summary>'+
   times.reverse().map(t=>'<time>'+esc(stamp(t))+'</time>').join('')+'<small>Показано завершение проверки. По этим отметкам нельзя узнать, прерывалась ли передача данных.</small></details>';
 };
 return '<section class="history"><h3>История с запуска панели</h3>'+(events?.length?
  '<ol>'+events.slice(0,16).map(item=>'<li><time>'+stamp(item.at)+'</time><div>'+
   esc([item.stage,item.message].filter(Boolean).join(' · '))+
   (item.count>1?'<small>Повторений · '+esc(item.count)+' · с '+stamp(item.firstAt)+'</small>':'')+recent(item)+'</div></li>').join('')+'</ol>':
  '<small>Событий пока нет.</small>')+'</section>';
}
function updateBox(d){
 if(!state.router||!d.update)return '';
 const blocked=d.running||d.recovery||state.proxy.running||state.proxy.retryAt||d.cleanupPending||state.proxy.cleanupPending||state.waitingForClock||state.pendingBoot||state.proxy.bootStopPending||contactIssue;
 updateAllowed=d.update.available===true&&!blocked;
 return '<section class="release"><h3>Beam2PK · '+esc(d.version)+'</h3>'+
  '<p class="copy">'+esc(d.update.message||'Обновление не настроено.')+'</p>'+
  (updateAllowed?button('showUpdate',icon('refresh',16)+'Обновить панель','wide'):
   blocked&&d.update.available?'<small>Перед установкой выключите VPN и отмените повторы.</small>':'')+'</section>';
}
function renderChecks(){
 const box=$('#diagCheck');
 if(!box)return;
 box.hidden=!s||!state.probe||state.proxy.running||!!state.proxy.retryAt||!!contactIssue||!!state.waitingForClock||!!state.proxy.bootStopPending||!!state.proxy.cleanupPending;
 if(box.hidden){box.replaceChildren();return}
 const p=selected(),pending=['diagnose'].includes(operation);
 const result=p?.ms?' · Последний замер HTTPS '+pingText(p)+(p.partial&&p.members>1?' · Проверен выход через один узел':''):p?.tested?' · '+(explain(p)||'Нет ответа'):'';
 const actions=checking?(pending?button('abort','Отменить'):''):(p?button('diagnose','Проверить профиль','',s.selected):'')+(p?'':'<p class="muted">Сначала выберите профиль и сервер на главной.</p>');
 box.innerHTML='<h2>Проверка через локальный прокси</h2>'+
  '<p class="muted">Роутер проверит доступ через VLESS и сразу закроет прокси. Домашняя сеть останется без изменений. Выбор сервера сохранится.</p>'+
  '<p aria-live="polite">'+(pending?'Проверяем доступ…':esc(p?p.name+result:'Профиль не выбран'))+'</p><div class="launch">'+actions+'</div>';
}
function recoveryNotice(r,now){
 if(!r)return '';
 const controls='<div class="trialActions">'+button('refreshHome','Обновить статус')+button('stop','Отменить повторы','danger')+'</div>';
 const hint=r.scheduleLost?'Планировщик остановлен. Перезапустите панель или отмените восстановление.':retryHint(r);
 const schedule=r.scheduleLost||retryExpired()?'':r.retryAt>now?(r.wanSince?'Проверка интернета с ':'Следующая попытка не раньше ')+timeOf(r.retryAt)+'. ':'Обновите статус, чтобы узнать результат. ';
 return '<section class="recoveryNotice" role="status"><h2>'+waitingTitle(r)+'</h2>'+
  '<p>'+esc(hint)+'</p>'+
  '<small>'+esc(schedule+waitingNote(state.proxy))+'</small>'+controls+'</section>';
}
function diagStatus(d,verified){
 if(d.cleanupPending)return 'Снятие перехвата не подтверждено';
 if(d.bootStopPending)return 'Отмена автозапуска не подтверждена';
 if(d.clockStopped)return 'Проверка часов приостановлена';
 if(d.waitingForClock)return d.pendingBoot?'Ожидание часов для автозапуска':'Ожидание часов для HTTPS';
 if(d.recovery)return waitingTitle(d.recovery);
 if(!d.running)return 'VPN панели выключен';
 if(!d.home||d.localProbe)return 'Ядро запущено, перехват не подтверждён';
 return verified?'Проверены выход и правила IPv4':'Состояние требует проверки';
}
function discardDiagnostics(){
 diagKey=undefined;diagnosticReport='';updateAllowed=false;
 cancelProbes();
 if(modal.open&&$('#diagnosticText'))modal.close();
 if(page==='diag')$('#diagnostics').innerHTML='<p class="copy" role="status">Данные подключения изменились или устарели.</p>'+
  (contactIssue?button('refreshHome','Обновить статус'):button('reloadDiag','Обновить сводку'));
}
async function diagnose(){
 if(snapshot)return;
 cancelProbes();
 snapshot=true;
 diagKey=viewKey();
 diagnosticReport='';
 updateAllowed=false;
 const pane=$('#diagnostics');
 pane.innerHTML='<p class="copy">Проверяем локальные файлы…</p>';
 $('#note').textContent='Сводка обновляется вручную. Показания отражают нагрузку во время замера.';
 try{
  const {res,d,key}=await readMetrics();
  if(page!=='diag'||key!==diagKey||key!==viewKey())return;
  if(res.status===409&&d.error){
   pane.innerHTML='<p class="copy" role="status">'+esc(d.error)+'</p>'+button('reloadDiag','Обновить сводку');
   return;
  }
  if(!res.ok)throw Error(d.error);
  if(!sameSnapshot(d)||confirmed()&&!d.confirmed){
   loseStatus('Состояние при замере изменилось. Обновите статус VPN.');
   return;
  }
  const verified=!!d.home&&d.confirmed&&confirmed()&&d.checked>0&&d.checked<=d.time&&
   d.time-d.checked<(d.validFor??state.proxy.validFor??state.lifetime);
  const status=diagStatus(d,verified);
  const mib=kib=>(kib/1024).toLocaleString('ru-RU',{maximumFractionDigits:1})+' МиБ';
  const ram=(d.ram/1048576).toFixed(1).replace('.',',')+' МиБ';
  const mode=d.home?.network;
  const cards=[
   d.memory?.panel?['Панель',mib(d.memory.panel),'Оперативная память процесса Beam2PK (RSS)']:['Память Go',ram,'Оценка памяти панели без браузера и ядра'],
   ['Ядро '+(d.engine==='Xray'?'Xray':'Mihomo'),d.running?'Процесс запущен':d.core?'Файл найден':'Нет файла',d.running?(verified?'HTTPS 204 в '+timeOf(d.checked):'Выход VPN не подтверждён'):d.core?'VPN не запущен':'Проверьте установку ядра'],
   ['Профили и узлы',(d.profiles??0)+' / '+(d.nodes??0),'В выбранной подписке, без повторов узлов'],
   ['Ответили через VLESS',d.passed+d.failed?d.passed+' из '+(d.passed+d.failed):'Нет замеров','За последние 2 минуты, по запросу']
  ];
  if(state.router){
   const m=d.memory,used=m?.known&&m.total>0&&Number.isFinite(m.available)?Math.round(100*(m.total-m.available)/m.total):null;
   const cpu=Number.isFinite(d.cpu)&&d.cpu>=0?Math.round(d.cpu*10)/10:null;
   const source=d.speedSource==='WAN'?'WAN':d.speedSource==='TUN'?'TUN':'';
   const suffix=source?' · '+source:'',traffic=source==='WAN'?'Через WAN, включая прямой выход':'Счётчик интерфейса TUN';
   cards.unshift(
    ['Процессор',cpu===null?'—':cpu.toLocaleString('ru-RU')+' %','Нагрузка роутера',cpu],
    ['Память',used===null?'—':used+' %',used===null?'Нет данных':mib(m.available)+' доступно',used],
    ['Приём'+suffix,speed(d.downloadBps),Number.isFinite(d.downloadBps)?traffic:'Нет данных',null,'down'],
    ['Отдача'+suffix,speed(d.uploadBps),Number.isFinite(d.uploadBps)?traffic:'Нет данных',null,'up']);
  }
  const facts=[
   ['Состояние на момент замера',status],['HTTPS в текущем сеансе',stamp(d.checked)],['Последнее подтверждение с запуска панели',stamp(d.lastConfirmedAt)],['Версия','Beam2PK '+d.version],['Платформа',d.os+' · '+d.arch],
   ['Время работы',Math.floor(d.uptime/3600)+' ч '+Math.floor(d.uptime/60)%60+' мин'],
   ['Всего подписок',d.subscriptions],['Файлы профилей',!d.subscriptions?'Нет импортированных':d.files?'На месте':(d.saved??0)+' из '+d.subscriptions+' · проверьте подписки']
  ];
  if(d.lastFault)facts.unshift(['Последний сбой',stamp(d.lastFault.at)+' · '+d.lastFault.stage+' · '+d.lastFault.reason]);
  if(d.recovery?.waitSaved)facts.unshift(['После перезапуска','Сохранено ожидание того же сервера']);
  if(state.router)facts.push(['WAN сегодня',volume(d.wanDay)],['WAN за месяц',volume(d.wanMonth)]);
  if(d.recovery?.scheduleLost)facts.unshift(['Планировщик','Остановлен']);
  else if(d.recovery?.wanSince)facts.unshift(['Ждём интернет с',stamp(d.recovery.wanSince)],['Проверка связи с',stamp(d.recovery.retryAt)],['Частота проверок',d.recovery.wanSlow?'Раз в минуту':'Короткие паузы'],['Попыток запуска VPN',String(d.recovery.attempt)]);
  else if(d.recovery?.catalogFailures>0)facts.unshift(['Сервис подписки','Запросы · '+d.recovery.catalogFailures+' из '+d.recovery.catalogLimit],['Следующий запрос не раньше',stamp(d.recovery.retryAt)]);
  else if(d.recovery)facts.unshift(['Ожидание',d.recovery.booting?'Автозапуск':'Переподключение'],['Повтор не раньше',stamp(d.recovery.retryAt)]);
  if(d.ipv6Audit)facts.push(['IPv6 на роутере',d.ipv6Audit]);
  if(d.netfilter){
   const n=d.netfilter,why={owner:'владелец или срок защиты',gates:'защитные наборы',route:'таблица 218',ingress:'входящие правила',output:'пересылка или NAT',write:'запись правил',changed:'повторный сброс',lookup:'маршрут до TUN',counters:'счётчики',timeout:'превышено время ожидания'};
   facts.push(['Проверки TUN по событиям Keenetic',String(n.events)],['Восстановлено на месте',String(n.repairs)],['Без подтверждения',String(n.unconfirmed)],
    ['Последнее событие TUN',stamp(n.at)+' · '+(n.cause==='busy'?'Панель была занята, результат события неизвестен':n.ms+' мс · '+(n.cause?why[n.cause]||'нет подтверждения':'правила на месте'))]);
   if(n.lastRepair)facts.push(['Последнее восстановление',stamp(n.lastRepair)]);
   if(Number.isInteger(n.udpSample))facts.push(['UDP 443 без ответа в выборке после ремонта',String(n.udpSample)+' · это не доказывает обрыв']);
  }
  if(d.stability){
   const {interruptions,recoveries,directSeconds}=d.stability;
   facts.push(['Обрывы VPN за сеанс',String(interruptions)],['Успешные восстановления',String(recoveries)],
    ['Время без VPN при обрывах',elapsedText(directSeconds)]);
  }
  if(d.home)facts.unshift(mode?[modeName(mode.mode)+' · IPv4',coverage(mode)]:d.home.singleClient||d.home.tunClient?['TUN · IPv4','Одно устройство']:['Домашняя сеть','TProxy · IPv4'],['Время подключения',verified?duration(d.since,d.time):'—',verified],['На входе TCP / UDP',d.home.counted?d.home.tcp+' / '+d.home.udp:'Нет данных'],['Проверка правил',stamp(d.home.checked)]);
  if(d.wan){
   const w=d.wan;
   facts.push(['Последняя проверка WAN на роутере',(w.site?'Подтверждён · '+w.site:'Не подтверждён')+' · '+stamp(w.at)],
    ['Запасная проверка помогла',String(w.fallbacks)],['Ни один адрес не подтвердил доступ',String(w.failures)]);
   if(w.lastProblem)facts.push(['Сбой при последней проверке',w.lastProblem]);
  }
  if(d.memory){
   const m=d.memory;
   facts.unshift(['Память '+(d.engine==='Xray'?'Xray':'Mihomo')+' (RSS)',m.core?mib(m.core):d.running?'Нет данных':'Ядро остановлено'],
    ['Свободно на роутере',m.known?mib(m.available)+(m.total?' из '+mib(m.total):''):'Нет данных'],
    ['Проверка узлов',m.workers===1?'По одному':'До '+m.workers+' одновременно'],
    ['При следующем запуске',m.low?'Недостаточно памяти':'Цель памяти ядра · '+m.heapMiB+' МиБ']);
  }
  if(mode){
   const engine=d.engine==='Xray'||d.engine==='Mihomo'?d.engine:'—';
   facts.push(['Подбор режима',modeName(mode.mode)+(mode.autoMode?' · Авто при подключении':' · Вручную')],
    ['Ядро VPN',mode.engine?engineName(mode.engine)+' · Закреплено':engine+' · По формату подписки'],
    ['Маршрутизация',routeDescription(mode)],['UDP 443 через VPN',mode.routing?.allowQUIC?'По правилам':'Блокировка QUIC'],['Автоповтор',mode.reconnect?'Включён':'Выключен']);
  }
  else if(state.profileRouting&&d.home)facts.push(['Маршрутизация',s?.nativeXray||d.home.singleClient||d.home.tunClient?modeTitle({routing:{mode:state.probeRouting}}):routeNames.ru]);
  let regional='';
  if(['tun','tproxy'].includes(mode?.mode)&&['ru','services'].includes(mode.routing?.mode)){
   const {regionSet,regionPackets}=d.home;
   regional=!verified||typeof regionSet!=='boolean'?'Нет подтверждения':
    !regionSet?'Обрабатывает ядро VPN':
    Number.isSafeInteger(regionPackets)&&regionPackets>=0?'Linux · ipset · пакетов по правилу '+regionPackets.toLocaleString('ru-RU'):
    'ipset · нет подтверждения по счётчику';
   facts.push(['IPv4 РФ · '+modeName(mode.mode),regional]);
  }
  // The report is built from a whitelist, never the rendered form or API payload.
  diagnosticReport=['Beam2PK '+d.version+' · '+d.os+' / '+d.arch,stamp(d.time)+' · '+d.engine,
   'Снимок — '+status,'Режим — '+modeName(mode?.mode),'HTTPS в сеансе — '+stamp(d.checked),
   'Последняя проверка выхода и правил с запуска панели — '+stamp(d.lastConfirmedAt),
   'Правила — '+stamp(d.home?.checked),'Последняя проверка WAN — '+(d.wan?(d.wan.site?'есть ответ':'ответа нет')+' · '+stamp(d.wan.at):'нет данных'),
   ...(regional?['IPv4 РФ в '+modeName(mode.mode)+' — '+regional]:[]),
   'Профили — '+d.profiles+' · узлы — '+d.nodes+' · ответили — '+d.passed,
   'Обрывы — '+(d.stability?.interruptions??'—')+' · восстановления — '+(d.stability?.recoveries??'—'),
   'ЦП — '+(Number.isFinite(d.cpu)&&d.cpu>=0?Math.round(d.cpu)+' %':'—'),
   'ОЗУ доступно — '+(d.memory?.known?mib(d.memory.available):'—'),
   d.lastFault?'Последний сбой — '+stamp(d.lastFault.at)+' · '+d.lastFault.stage:'Сбоев не записано',
   ...(d.history||[]).slice(0,16).filter(e=>e.stage).map(e=>stamp(e.at)+' · '+e.stage+(e.count>1?' × '+e.count:''))].join('\n');
  pane.innerHTML='<div class="diaghead"><span class="muted">Снимок · '+stamp(d.time)+'</span>'+button('reloadDiag',icon('refresh',16)+'Обновить')+'</div>'+
   recoveryNotice(d.recovery,d.time)+
   (d.recovery?'':'<section id="diagCheck" class="diagCheck" hidden></section>')+
   (verified?routeCheckCard():'')+
   (verified?udpCard(d.udp,d.time,d.since):'')+
   '<div class="overview '+(state.router?'router':'')+'">'+cards.map(([label,value,hint,percent,pic])=>'<article><div>'+(pic?icon(pic,16):'')+esc(label)+'</div><b>'+esc(value)+'</b><small>'+esc(hint)+'</small>'+(Number.isFinite(percent)?'<progress aria-label="'+esc(label)+'" max="100" value="'+percent+'"></progress>':'')+'</article>').join('')+'</div>'+
   (state.router?historyList(d.history)+updateBox(d):'')+
   '<div class="facts">'+facts.map(([label,value,clock])=>'<div class="fact"><span>'+label+'</span><b'+(clock?' data-vpn-time':'')+'>'+esc(value)+'</b></div>').join('')+'</div>'+
   button('report','Отчёт без личных данных','wide')+
   (protectedPanel?'<a class="wide passwordLink" href="/password">'+icon('key',16)+'Сменить пароль панели</a>':'');
  const field=$('#routeDomain');
  if(field){
   field.oninput=()=>{delete field.dataset.before;setServiceRoute('')};
   field.onkeydown=e=>{
    if(e.key==='Enter'&&!e.isComposing){e.preventDefault();$('#routeCheck [data-do=checkRoute]')?.click()}
   };
  }
  udpCooldown(d.udp?.retryAfter);
  renderChecks();
 }catch(e){
  if(page==='diag'&&diagKey===viewKey()){
   diagnosticReport='';updateAllowed=false;
   pane.innerHTML='<p class="copy">Не удалось получить сводку. Дождитесь окончания других операций и попробуйте снова.</p>'+button('reloadDiag','Повторить');
  }
 }
 finally{snapshot=false;syncClock()}
}
const sharing=()=>protectedPanel&&state?.router===true&&state.sharing===true;
function shareTab(){
 const link=$('nav a[href="#share"]');
 if(!sharing())link?.remove();
 else if(!link)$('nav [data-do=access]').insertAdjacentHTML('beforebegin','<a href="#share"><i>'+icon('share',20)+'</i>Раздача</a>');
}
function sharePage(){
 const current=$('#share');
 if(page!=='share'){current?.remove();return}
 if(current)return;
 $('#note').textContent='Статус обновляется по запросу.';
 $('#diagnostics').insertAdjacentHTML('afterend','<section id="share" aria-label="Раздача через WireGuard"></section>');
 loadShare();
}
function downloadBlob(file,name){
 const url=URL.createObjectURL(file);
 try{
  const link=document.createElement('a');
  link.download=name;link.href=url;link.click();
 }finally{setTimeout(()=>URL.revokeObjectURL(url),1500)}
}
const wireguardSteps='<ol><li>Импортируйте <b>beam2pk.conf</b> в клиент WireGuard. На Keenetic это раздел «Интернет → Другие подключения → WireGuard». Подойдёт и ранее выданный файл.</li>'+
 '<li>Включите туннель. На втором роутере разрешите выход в интернет через него.</li>'+
 '<li>Для всей сети за вторым роутером проверьте NAT и поставьте WireGuard выше WAN в основной политике. Оставьте обычный интернет резервным.</li>'+
 '<li>Вернитесь сюда и нажмите «Обновить», чтобы проверить рукопожатие.</li></ol>';
// Browser-only instructions. The choice is independent of the WireGuard peer.
const plan={local:false,zones:false,list:null,loading:false};
function smartGuide(d){
 const box=$('#planGuide'),kit=d.kit;
 const instructions=[
 'Сохраните настройки второго роутера. Используйте выданный beam2pk.conf с NAT и AllowedIPs 0.0.0.0/0. Если он уже импортирован, не заменяйте ключ.',
 'Поставьте местный WAN выше WireGuard. Не используйте WG как резервный маршрут по умолчанию. Проверьте, что ваш оператор не меняет внешний адрес WG. Закрепите адрес сервера WG /32 через WAN и проверьте маршрут после смены WAN. Оставьте локальный DNS второго роутера.',
 'Нужна KeeneticOS 5.0+ с маршрутами DNS. Устройства должны быть в политике по умолчанию и использовать DNS этого роутера. Проверьте DoH в приложениях.',
 'На основном роутере включите защиту раздачи. Запустите Умный VPN в TUN для всего дома. При остановке VPN защищённый вход не должен выпускать клиента через WAN основного роутера.',
 'На втором роутере создайте список DNS с указанным именем. Вставьте строки из TXT без звёздочек. Выберите интерфейс WG и исключительный маршрут. Отдельно импортируйте BAT с сетями через WG, если файл есть. Проверьте отсутствие пересечений. BAT не запускайте на ПК.',
 'Очистите кэш DNS и переподключите приложение. Проверьте на клиенте внешний IPv4 обычного сайта и выбранного сервиса. Для проверки можно временно добавить отдельный сайт проверки IP в список на втором роутере и удалить после замера.',
 'При изменении версии обновите список на втором роутере. После смены адреса сервера проверьте исключение /32. Для отмены удалите только свой список, правило и добавленные сети, верните прежние DNS и приоритеты.'
 ];
 const label=kit?'Beam2PK-'+kit.revision:'';
 const list=kit?[...(kit.domains||[]),...(kit.prefixes||[]).filter(n=>n.endsWith('/32')).map(n=>n.slice(0,-3))]:[];
 const nets=(kit?.prefixes||[]).filter(n=>!n.endsWith('/32'));
 const bat=nets.map(n=>{
  const [ip,b]=n.split('/'),mask=[0,1,2,3].map(i=>256-2**(8-Math.max(0,Math.min(8,+b-8*i)))).join('.');
  return 'route ADD '+ip+' MASK '+mask+' 0.0.0.0';
 }).join('\r\n');
 box.innerHTML='<p class="copy"><b>Местный WAN выше WG.</b> Обычные сайты видят провайдера второй сети. Только выбранное идёт через WG к VPN. Один .conf не выбирает сайты.</p>'+
 '<p class="copy">WAN получателя неизвестен. Версия на втором роутере неизвестна. Рукопожатие не подтверждает выход VPN.</p>'+
 (kit?'<h3>'+esc(label)+'</h3><p class="copy">Список из сохранённого Умного VPN. После изменений повторите импорт вручную.</p><div class="smartFiles">'+
 (list.length?'<button id="smartTXT">Список DNS · '+list.length+'</button>':'')+(nets.length?'<button id="smartBAT">Сети BAT · '+nets.length+'</button>':'')+
 '<button id="smartHelp">Инструкция и отмена</button></div><details><summary>Состав комплекта</summary><p class="copy">'+esc([...list,...nets].join(' · '))+'</p></details>':
 '<p class="copy mid">'+esc(d.kitIssue||'Нужен настроенный вход WireGuard и сохранённый Умный VPN в TUN для всего дома.')+'</p>')+
 '<details open><summary>Настройка второго Keenetic</summary><ol>'+instructions.map(t=>'<li>'+esc(t)+'</li>').join('')+'</ol></details>'+
 '<p class="copy">Общие IP могут затронуть соседние сайты. При скрытом DNS, смене адреса и старом кэше возможен прямой выход. Для BAT при недоступности WG резервный путь зависит от прошивки. IPv6 вне охвата. За NAT основной роутер видит одного клиента.</p>';
 const save=(suffix,body)=>downloadBlob(new Blob([body+'\r\n'],{type:'text/plain;charset=utf-8'}),label+suffix);
 if(kit){
  if(list.length)$('#smartTXT').onclick=()=>save('-dns.txt',list.join('\r\n'));
  if(nets.length)$('#smartBAT').onclick=()=>save('-ipv4.bat',bat);
  $('#smartHelp').onclick=()=>save('-readme.txt',[label,...instructions,'Список DNS',...list,'Сети IPv4',...nets,'Удалённая версия и внешний IP клиента неизвестны. Проверяйте IPv4 на втором роутере. IPv6 вне охвата.'].join('\r\n'));
 }
}
function setupPlan(d){
 const panel=$('#sharePlan');
 panel.innerHTML='<h3 id="planTitle">Маршрутизация на втором роутере</h3>'+
  '<p class="copy">Выберите инструкцию. Примените настройки на втором роутере. Повторно выпускать ключ не нужно.</p>'+
  '<div class="segments" role="radiogroup" aria-labelledby="planTitle">'+
  '<label><input type="radio" name="plan" value="smart"><span>Умная раздача</span></label>'+
  '<label><input type="radio" name="plan" value="tunnel"><span>Полная раздача</span></label></div>'+
  '<details><summary>Прежний план</summary><label><input type="radio" name="plan" value="local"> РФ через местного провайдера</label></details>'+
  '<p class="copy" id="guardHint"></p><button id="changeGuard" hidden></button><div id="planGuide"></div>';
 plan.smart=!!d.guarded;
 if(plan.smart)plan.local=false;
 const refresh=()=>{
  const change=$('#changeGuard');
  $('#guardHint').textContent=(d.guarded?'Вход WG защищён. Без TUN для всего дома выход закрыт.':'На основном роутере разрешён прямой выход через его провайдера.')+' Выбор инструкции сам ничего не меняет.';
  change.hidden=!d.active||plan.smart===!!d.guarded||plan.smart&&!d.kit;
  change.disabled=!!state.proxy.running||contactIssue;
  change.textContent=change.disabled?'Смена доступна при выключенном VPN':plan.smart?'Закрыть выход WG через WAN основного роутера':'Вернуть прямой выход WG через WAN основного роутера';
  change.onclick=()=>{
   if(!confirm('Будет кратко прерван вход WireGuard. '+(plan.smart?'Без Умного VPN в TUN выбранные сайты будут недоступны.':'Клиент сможет выходить напрямую через провайдера основного роутера.')+' Настройки второго роутера применяются отдельно. Продолжить?'))return;
   changeShare({action:plan.smart?'smart':'full',endpoint:d.endpoint,revision:plan.smart?d.kit.revision:undefined});
  };
  if(plan.smart)smartGuide(d);
  else if(plan.local&&!plan.list&&!plan.loading)loadRoutes();else showPlan();
 };
 for(const radio of panel.querySelectorAll('input[name=plan]')){
  radio.checked=radio.value===(plan.smart?'smart':plan.local?'local':'tunnel');
  radio.onchange=()=>{
   plan.local=radio.value==='local';plan.smart=radio.value==='smart';
   refresh();
  };
 }
 refresh();
}
async function loadRoutes(){
 if(!sharing()||page!=='share'||!plan.local||plan.loading)return;
 plan.loading=true;
 showPlan();
 try{
  const res=await panelFetch('/api/share/routes',{cache:'no-store',credentials:'same-origin'});
  const d=await res.json();
  const valid=a=>Array.isArray(a)&&a.length&&a.length<=48&&a.every(v=>typeof v==='string'&&/^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/.test(v));
  if(!res.ok||!valid(d.domains)||!Array.isArray(d.zones)||d.zones.join(' ')!=='ru xn--p1ai su'||
     !Number.isInteger(d.networks)||d.networks<1||d.networks>64||!Number.isInteger(d.total)||d.total<d.networks||
     typeof d.bat!=='string'||!d.bat.endsWith('\r\n')||d.bat.length>4096)throw Error();
  const lines=d.bat.slice(0,-2).split('\r\n');
  if(lines.length!==d.networks||!lines.every(v=>/^route ADD \d{1,3}(?:\.\d{1,3}){3} MASK 255(?:\.\d{1,3}){3} 0\.0\.0\.0$/.test(v)))throw Error();
  plan.list=d;
 }catch{plan.list=null}
 finally{plan.loading=false;if(plan.local)showPlan()}
}
function showPlan(){
 const guide=$('#planGuide');
 if(!guide)return;
 if(!plan.local){
  guide.innerHTML='<p class="copy">Весь внешний трафик IPv4 пойдёт через туннель. Дальше действуют правила роутера с Beam2PK. При прямом выходе сайт видит IP провайдера основного роутера.</p>'+wireguardSteps+
   '<details><summary>Как вернуться к этому плану</summary><p class="copy">На втором роутере отключите созданное для списка DNS-правило через WAN. Удалите только маршруты, которые сами импортировали из routes-ru.bat. Остальные маршруты оставьте как есть.</p></details>';
  return;
 }
 if(plan.loading){guide.innerHTML='<p role="status" class="copy">Загружаем список…</p>';return}
 const d=plan.list;
 if(!d){
  guide.innerHTML='<p class="copy" role="alert">Не удалось загрузить список маршрутов.</p><button id="retryRoutes">Повторить</button>';
  $('#retryRoutes').onclick=loadRoutes;
  return;
 }
 guide.innerHTML='<p class="copy">Сайты из списка и их поддомены пойдут через местного провайдера. Остальной IPv4-трафик пойдёт через WireGuard по правилам Beam2PK. Список покрывает часть российских сайтов.</p>'+
  '<details><summary>1. Подключить WireGuard</summary>'+wireguardSteps+'</details>'+
  '<h4>2. Выбрать сайты РФ</h4><p class="copy">Популярные домены · '+d.domains.length+'</p>'+
  '<label class="deviceOpt"><input id="addZones" type="checkbox"><span>Добавить зоны .ru, .рф и .su'+
  '<small>Прошивка может отклонить целые зоны. Они увеличивают число DNS-записей. Из-за общих IP через WAN могут пойти и другие сайты. При росте нагрузки уберите зоны из правила.</small></span></label>'+
  '<details id="domainList"><summary>Показать список · <span id="domainCount"></span></summary>'+
  '<textarea aria-label="Домены для DNS-маршрута" rows="6" readonly spellcheck="false"></textarea></details>'+
  '<div class="planButtons"><button id="copyDomains">'+icon('copy',16)+'Копировать</button><button id="saveDomains">'+icon('down',16)+'domains-ru.txt</button></div>'+
  '<h4>3. Настроить DNS на втором роутере</h4><ol><li>В KeeneticOS 5+ откройте «Маршрутизация → DNS-маршруты». Создайте список и вставьте домены.</li>'+
  '<li>Для списка в основной политике выберите выход через местного провайдера (WAN). Сохраните правило.</li>'+
  '<li>Устройства должны использовать DNS второго роутера. Собственный DNS или DoH в браузере может помешать работе правила.</li></ol>'+
  '<details id="extraRoutes"><summary>Дополнительно · сети IPv4</summary>'+
  '<p class="copy">В файле '+d.networks+' из '+d.total.toLocaleString('ru-RU')+' сетей базы РФ. Все сайты с IP в этих сетях пойдут через местный WAN. Сохраните резервную копию настроек второго роутера и проверьте, нет ли совпадений со своими маршрутами.</p>'+
  '<p class="copy">На втором Keenetic откройте «Маршрутизация → Загрузить из файла». Выберите местного провайдера (WAN). Шлюз 0.0.0.0 остаётся в файле, интерфейс задаётся на роутере.</p>'+
  '<p class="mid">Только для импорта в KeeneticOS. Не запускайте BAT на ПК.</p>'+
  '<button class="wide" id="saveRoutes">'+icon('down',16)+'Скачать routes-ru.bat</button></details>'+
  '<details id="clientLoad"><summary>Как проверить нагрузку на втором роутере</summary>'+
  '<ol><li>В «Системном мониторе» второго роутера запишите загрузку процессора и свободную память при обычной работе с WireGuard.</li>'+
  '<li>Начните с доменов без целых зон и файла BAT. Повторите ту же загрузку и видеопросмотр. Сравните скорость, задержку, процессор и память.</li>'+
  '<li>Если процессор долго занят почти на 100%, растут задержки или пропадает связь, отключите новое правило и повторите проверку. Если проблема остаётся, проверьте обычный WAN без WireGuard.</li></ol>'+
  '<p class="copy">Показания в Beam2PK относятся только к роутеру, на котором установлена панель.</p></details>';
 const zones=$('#addZones'),preview=$('#domainList textarea');
 let text='';
 const update=()=>{
  plan.zones=zones.checked;
  const items=plan.zones?[...new Set([...d.domains,...d.zones])]:d.domains;
  $('#domainCount').textContent=items.length;
  text=items.join('\r\n')+'\r\n';
  preview.value=text;
 };
 zones.checked=plan.zones;
 zones.onchange=update;
 update();
 $('#copyDomains').onclick=async()=>{
  try{await navigator.clipboard.writeText(text);toast('Список доменов скопирован')}
  catch{if(preview.isConnected){$('#domainList').open=true;preview.focus();preview.select();toast('Скопируйте выделенный список вручную.')}}
 };
 const download=(name,data)=>downloadBlob(new Blob([data],{type:'text/plain;charset=utf-8'}),name);
 $('#saveDomains').onclick=()=>download('domains-ru.txt',text);
 $('#saveRoutes').onclick=()=>download('routes-ru.bat',d.bat);
}
let shareView;
async function loadShare(notice=''){
 const pane=$('#share');
 if(!pane||!sharing())return;
 const requestedView=viewKey();
 const body=document.createElement('div');
 body.innerHTML='<p role="status" class="copy">Проверяем WireGuard…</p>';
 pane.replaceChildren(body);
 const reload=button('reloadShare',icon('refresh',16)+'Обновить');
 try{
  const res=await panelFetch('/api/share',{cache:'no-store',credentials:'same-origin'});
  const d=await res.json();
  if(!res.ok||d.error)throw Error();
  if(!body.isConnected)return;
  shareView=requestedView;
  if(requestedView!==viewKey())d.pathUnknown=true;
  const ready=d.enabled&&d.ready,connected=d.active&&d.connected;
  const status=!d.enabled?'Выключен':!ready?'Сервер недоступен':connected?'Есть рукопожатие':d.active?'Нет свежего рукопожатия':'Готов к настройке';
  const remote=d.endpoint?esc(d.endpoint)+(d.port?':'+esc(d.port):''):'Не указан';
  const handshake=d.lastHandshake?stamp(d.lastHandshake):'Ещё не было';
  const form='<form id="shareForm"><label for="endpoint">Внешний адрес этого роутера</label>'+
   '<input id="endpoint" placeholder="router.example.org" value="'+esc(d.endpoint)+'" required maxlength="253" spellcheck="false" autocapitalize="off" autocomplete="off">'+
   '<small>Домен или публичный IPv4 без порта. Порт UDP '+esc(d.port)+' добавится автоматически.</small>'+
   '<p class="keyNote">'+icon('key',18)+'<span>Файл выдаётся один раз для одного клиента. Храните закрытый ключ в безопасном месте.</span></p>'+
   '<button class="primary" type="submit">'+icon('down')+'Создать и скачать beam2pk.conf</button></form>';
  const revoke='<p class="copy">Файл с закрытым ключом уже выдан. Если файл потерян, отзовите доступ и создайте новый.</p>'+button('askRevoke','Отозвать доступ','danger');
  const fact=(label,value)=>'<div class="fact"><span>'+label+'</span><b>'+value+'</b></div>';
  body.innerHTML='<article class="panel"><div class="flex"><div class="grow"><h2>Подключение по WireGuard</h2><div class="netStatus '+(ready&&(!d.active||connected)?'muted':'mid')+'"><i class="dot"></i>WireGuard · '+status+'</div></div>'+reload+'</div>'+
   (d.message?'<p class="copy">'+esc(d.message)+'</p>':'')+
   (d.enabled?fact('WAN раздачи',d.wan?esc(d.wan)+' · автоматически':'Не подтверждён'):'')+
   (d.active?fact('Правила на момент запроса','<span data-share-path>'+(!ready||d.pathUnknown||contactIssue?'Требует проверки':d.viaVPN?'По правилам TUN · IPv4':d.guarded?'Вход защищён · выход не подтверждён':'Вне TUN панели · возможен прямой выход')+'</span>'):'')+
   (d.active?fact('Адрес сервера',remote)+fact('IP клиента',esc(d.address)||'—')+fact('Последнее рукопожатие',handshake):'')+
   '<p class="copy">Снимок на '+esc(stamp(Math.floor(Date.now()/1000)))+'. Для новых данных нажмите «Обновить». Рукопожатие подтверждает связь с роутером. Доступ в интернет проверяйте с самого клиента.</p>'+
   (d.guarded&&!ready?'<p class="copy mid">Защита запрошена, правила не подтверждены. Проверьте вход перед использованием.</p>':d.guarded?'<p class="copy">Защита входа включена. Для раздачи нужен Умный VPN и TUN для всего дома.</p>':'<p class="copy">Для выхода через VPN включите TUN для всего дома. При TProxy, частичном охвате или аварийном снятии правил новые подключения могут идти с IP провайдера. У клиента нет доступа к устройствам домашней сети.</p>')+
   '<div id="shareNotice" role="status" class="mid">'+esc(notice)+'</div>'+
   (d.active?revoke:ready?form:'')+'</article>'+
   (ready?'<article class="panel" id="sharePlan"></article>':'<article class="panel"><h3>Как подключить устройство</h3>'+wireguardSteps+'</article>');
  if(ready)setupPlan(d);
  const f=$('#shareForm');
  if(f)f.onsubmit=e=>{
   e.preventDefault();
   const host=$('#endpoint').value.trim();
   if(!host||/[\s:/@?#\\]/.test(host)){$('#shareNotice').textContent='Укажите домен или IPv4 без протокола, пути и порта.';return}
   changeShare({action:'create',endpoint:host});
  };
 }catch{
  body.innerHTML='<p class="copy" role="alert">'+esc(notice)+' Не удалось получить статус WireGuard. Проверьте подключение к панели.</p>'+reload;
 }
}
async function changeShare(payload){
 if(busy||!sharing()||page!=='share')return;
 busy=true;
 const create=payload.action==='create';
 let notice='';
 $('#shareNotice').textContent=create?'Готовим файл…':payload.action==='revoke'?'Отзываем доступ…':'Меняем защиту входа…';
 $('#share').querySelectorAll('button,input').forEach(el=>el.disabled=true);
 try{
  const res=await panelFetch('/api/share',{method:'POST',cache:'no-store',credentials:'same-origin',redirect:'error',
   headers:{'X-Beam2PK':'1','Content-Type':'application/json'},body:JSON.stringify(payload)});
  if(!res.ok)notice=(await res.json()).error||'Не удалось выполнить операцию.';
  else if(create){
   if(!/^text\/plain(?:;|$)/i.test(res.headers.get('Content-Type')||''))throw Error();
   const file=await res.blob();
   if(!file.size)throw Error();
   downloadBlob(file,'beam2pk.conf');
   toast('Проверьте загрузку beam2pk.conf');
  }else{
   const data=await res.json();
   if(data.error)notice=data.error;else toast(payload.action==='revoke'?'Доступ клиента отозван':'Изменён только вход основного роутера. Проверьте второй роутер.');
  }
 }catch{notice='Не удалось подтвердить результат. Проверьте статус WireGuard и загрузки браузера.'}
 finally{
  busy=false;
  if(page==='share')loadShare(notice);
  else if(notice)toast(notice);
 }
}
function renderRecovery(){
 cancelProbes();
 diagKey=undefined;
 page='restoring';
 clearTimeout(clockTimer);
 updateAllowed=false;diagnosticReport='';
 $('#version').textContent='Beam2PK '+state.version;
 $('h1').textContent='Подключение';
 $('#count').textContent=$('#nstar').textContent='';
 for(const el of document.querySelectorAll('header button,#summary,#library,#catalog,#diagnostics,#probeState'))el.hidden=true;
 $('#share')?.remove();
 $('#diagnostics').replaceChildren();
 $('#note').textContent=contactIssue||operation==='stop'?'Обновите статус для проверки результата.':'Закрытие вкладки не отменяет проверку на роутере.';
 const box=$('#gateway');
 box.hidden=false;
 box.classList.add('network');
 if(contactIssue||operation==='stop'){
  box.innerHTML='<div role="status"><h2>'+(contactIssue?'Статус восстановления неизвестен':'Ожидаем подтверждения отмены')+'</h2><p>'+esc(contactIssue)+' '+missingCoverage+'</p></div>'+
   (contactIssue?button('refreshHome','Обновить статус')+button('stop','Отменить повторы','danger'):'');
  return;
 }
 box.innerHTML='<div class="netHead"><div class="grow"><div class="netStatus mid"><i class="dot"></i>Восстановление VPN</div>'+
  '<h2>'+(state.proxy.checkingWAN?'Проверяем интернет':'Проверяем подключение')+'</h2><p>Восстанавливаем выбранный сервер. '+missingCoverage+'</p></div>'+
  '<div class="netButtons restoringButtons">'+button('refreshHome',icon('refresh',16)+'Обновить статус')+
  button('stop','Отменить повторы','danger')+'</div></div>';
}
function render(){
 if(!state)return;
 if(state.proxy.restoring)return renderRecovery();
 page=location.hash.slice(1);
 const udpBox=$('#udpCheck');
 if(page!=='diag'||!state.proxy.running||udpBox&&Number(udpBox.dataset.since)!==state.proxy.since)cancelProbes();
 shareTab();
 if(!['home','stars','subs','diag'].includes(page)&&!(page==='share'&&sharing()))page='home';
 $('h1').textContent={home:'Главная',stars:'Избранное',subs:'Подписки',diag:'Диагностика',share:'Раздача'}[page];
 document.querySelectorAll('nav a').forEach(el=>el.classList.toggle('active',el.hash==='#'+page));
 $('#version').textContent='Beam2PK '+state.version;
 $('#count').textContent=state.library.length;
 $('#nstar').textContent=s?s.profiles.filter(p=>p.favorite).length:0;
 $('#library').hidden=page!=='subs';$('#summary').hidden=$('#catalog').hidden=page==='subs'||page==='diag'||page==='share';
 $('#diagnostics').hidden=page!=='diag';
 $('header button').hidden=page==='share'||state.proxy.running||!!state.proxy.retryAt||!!state.waitingForClock||state.pendingBoot===true||!!checking||!!contactIssue||!!state.proxy.cleanupPending||!!state.proxy.bootStopPending;
 gateway();syncClock();probeInfo();
 sharePage();
 if(page==='diag'){
  if(contactIssue||operation==='stop'||diagKey!==undefined&&diagKey!==viewKey())discardDiagnostics();
  else if(!$('#diagnostics').hasChildNodes()){if(snapshot)discardDiagnostics();else diagnose()}
  else if(diagKey===undefined)discardDiagnostics();
  else renderChecks();
  return;
 }
 diagKey=undefined;diagnosticReport='';
 $('#diagnostics').replaceChildren();updateAllowed=false;
 if(page==='share'){
  const path=$('[data-share-path]');
  if(path&&(contactIssue||state.proxy.cleanupPending||operation==='stop'||shareView!==viewKey()))path.textContent='Требует проверки';
  return;
 }
 if(!s&&state.library.length){
  $('#library').hidden=false;
  $('#summary').hidden=$('#catalog').hidden=true;
  $('#summary').replaceChildren();$('#profiles').replaceChildren();
  $('#library').innerHTML=state.library.map(v=>'<div class="box"><div class="grow"><h3>'+esc(v.title)+'</h3><small>'+esc(v.format)+' · '+v.count+' проф.</small></div>'+button('activate','Выбрать','',v.id)+button('delete','Удалить','danger',v.id)+'</div>').join('');
  $('#note').textContent='Выберите подписку. VPN останется выключенным до ручного запуска.';
  return;
 }
 if(!s){
  $('#library').hidden=false;
  $('#summary').hidden=$('#catalog').hidden=true;
  $('#summary').replaceChildren();$('#profiles').replaceChildren();
  $('#library').innerHTML='<div class="emptyLibrary">'+icon('box',36)+'<h2>Подписок пока нет</h2><p class="copy">Добавьте ссылку, файл или текст со списком профилей.</p>'+'<small>Поддерживаются ссылки HTTPS, списки VLESS, Base64, YAML и Xray JSON.</small>'+'</div>';
  if(state.router&&!contactIssue&&!state.proxy.cleanupPending&&!state.proxy.bootStopPending&&!state.waitingForClock&&!state.pendingBoot&&!checking)$('#library .emptyLibrary').insertAdjacentHTML('beforeend',button('add','Добавить подписку','primary firstImport'));
  $('#note').textContent='';return;
 }
 if(page==='subs'){
  $('#library').innerHTML=state.library.map(v=>'<div class="box"><div class="avatar">'+(icon('box',25))+'</div><div class="grow"><h3>'+esc(v.title)+'</h3><small>'+esc(v.format)+' · '+v.count+' проф. · '+statuses[v.status]+'</small></div>'+button('activate',v.id===s.id?'Открыть':'Выбрать',v.id===s.id?'chosen':'',v.id)+button('delete',icon('trash',15)+'Удалить','danger',v.id)+'</div>').join('');
  $('#note').textContent='Удаление из панели не отменяет тариф и не удаляет устройство в кабинете провайдера.';return
 }
 const disabled=s.status==='disabled';
 const p=selected();
 const days=Math.max(0,Math.ceil((s.expires-panelNow())/86400));
 const remaining=new Intl.PluralRules('ru').select(days);
 const unit={one:'день',few:'дня',many:'дней'}[remaining]||'дней';
 const left=s.total&&s.usageKnown?Math.max(0,s.total-s.used):null;
 const traffic=left!==null?'Осталось '+gb(left)+' из '+gb(s.total):s.total?'Лимит '+gb(s.total)+' · расход неизвестен':s.usageKnown?'Использовано '+gb(s.used):'';
 const near=s.expires&&days<=3||left!==null&&left<=s.total*.1;
 const bar=traffic||s.expires?'<div class="usageNotice '+(near?'warn':'')+'">'+
  esc([s.expires?(days?'Осталось '+days+' '+unit:'Срок истёк'):'',traffic].filter(Boolean).join(' · '))+
  (near?' · Проверьте тариф':'')+'</div>'+(left!==null?'<progress aria-label="Использованный трафик" value="'+Math.min(s.used,s.total)+'" max="'+s.total+'"></progress>':''):'';
 const live=state.proxy.running,pending=!!(contactIssue||state.proxy.retryAt||state.waitingForClock||state.pendingBoot||state.proxy.bootStopPending||state.proxy.cleanupPending);
 const label=contactIssue?'Состояние неизвестно':state.proxy.bootStopPending?'Проверьте автозапуск':state.waitingForClock?'Ожидание времени':pending?'Восстановление отложено':live?(checking?'Проверяем доступ…':confirmed()?'HTTPS · '+timeOf(state.proxy.checked):'Ждём подтверждения'):p?.tested?(p.ms?'Замер HTTPS · '+timeOf(p.tested):'Проверка не прошла'):statuses[s.status];
 const status='<button class="status '+(pending||state.proxy.cleanupPending?'neutral':(live?confirmed():p?.ms)?'':p?.problem||['unknown','revoked','expired'].includes(s.status)?'bad':'neutral')+'" data-do="access"><span class="dot"></span>'+(state.proxy.cleanupPending?'Маршрут не подтверждён':label)+'</button>';
 const controls=gatewayRunning()&&state.probe&&!pending&&!checking&&p?button('recheck',icon('bolt',16)+'Проверить VPN','',s.selected):'';
 $('#summary').innerHTML='<div class="panel"><div class="subline"><div class="avatar">'+(icon('box',26))+'</div><div class="grow"><h2 class="title">'+esc(s.title)+'<span class="badge">'+(esc(s.format))+'</span></h2><small>'+(s.expires?'До '+dates(s.expires):'Обновлено '+dates(s.updated))+' · '+s.profiles.length+' проф.</small></div><div class="subactions">'+(!disabled&&s.kind!=='local'?square('check','refresh','Обновить подписку'):'')+square('access','more','Данные подписки')+'</div></div>'+bar+
 '<div class="footline"><div class="flex">'+status+'<span class="muted">'+(p?(live?'Вручную':'Выбран профиль')+' · '+esc(profileName(p)):'Выберите профиль из списка')+'</span></div>'+controls+'</div>'+(state.router?quickStats(p):'')+'</div>';
 $('#measure').hidden=live||pending;
 $('#summary .title').parentElement.querySelector('small').append(s.nativeXray?' · Xray':' · Mihomo');
 if(!s.nativeXray&&s.relay)$('#summary .title').parentElement.querySelector('small').append(' · Резерв · '+relayLabel());
 if(live||pending)$('#summary [data-do=check]')?.remove();
 if(!live&&!pending)$('#summary .subactions').insertAdjacentHTML('beforeend',square('delete','trash','Удалить подписку',s.id));
 $('#measure').disabled=!!checking||!state.probe;$('#measure').title='Проверить одиночные профили и выбранный сервер группы';
 $('#measure').dataset.do='probe';
 $('#measure').lastChild.textContent=checking?'Проверяем…':'Замерить HTTPS';
 $('#note').textContent='HTTPS — время запроса через VLESS до ответа 204. Замер включает установление соединения. Результат действует 2 минуты. '+(state.router?'Замер охватывает одиночные профили и выбранный сервер группы. Для других групп сначала выберите сервер.':'Замер не меняет выбранный сервер.')+(s.skipped?' Пропущено несовместимых записей — '+s.skipped+'.':'');
 list();
}
const regionNames=typeof Intl.DisplayNames==='function'?new Intl.DisplayNames(['ru'],{type:'region'}):null;
function countryName(code){
 if(!/^[A-Z]{2}$/.test(code||''))return 'Страна не указана';
 return regionNames?.of(code)||code;
}
const profilePageSize=50;
let profilePage=0,profileViewKey='';
const profileCollator=new Intl.Collator('ru',{numeric:true});
function list(){
 if(!s)return;
 const q=$('#query').value.trim().toLowerCase();
 const base=s.profiles.filter(p=>(page!=='stars'||p.favorite)&&(!q||[p.name,p.network,p.security,p.country,countryName(p.country),'vless'].join(' ').toLowerCase().includes(q)));
 const good=base.filter(p=>p.ms>0);
 const failed=base.filter(p=>p.problem);
 const pending=base.filter(p=>!p.ms&&!p.problem);
 const groups={all:base,good,failed,pending};
 const results=$('#results');
 results.hidden=!(good.length||failed.length);
 if(!groups[filter]?.length)filter='all';
 const arr=groups[filter];
 results.innerHTML='<div class="filters">'+[['all','Все'],['good','Доступны'],['failed','Сбой'],['pending','Без замера']].filter(([k])=>groups[k].length).map(([k,t])=>button('filter',t+' '+groups[k].length,filter===k?'chosen':'',k)).join('')+'</div>';
 if(order==='country')arr.sort((a,b)=>(a.country||'ZZZ').localeCompare(b.country||'ZZZ'));
 if(order==='abc')arr.sort((a,b)=>profileCollator.compare(a.name,b.name));
 if(order==='ms')arr.sort((a,b)=>(a.ms||Infinity)-(b.ms||Infinity));
 $('#amount').textContent=arr.length;
 $('#sort').classList.toggle('chosen',order!=='original');
 const viewKey=JSON.stringify([s.id,page,q,order,filter]);
 if(viewKey!==profileViewKey){profilePage=0;profileViewKey=viewKey}
 const pages=Math.max(1,Math.ceil(arr.length/profilePageSize));
 profilePage=Math.min(profilePage,pages-1);
 const offset=profilePage*profilePageSize;
 let lastCountry=null;
 $('#profiles').innerHTML=arr.slice(offset,offset+profilePageSize).map(p=>{
  const heading=order==='country'&&p.country!==lastCountry?'<h3 class="countryGroup">'+esc(countryName(p.country))+'</h3>':'';
  lastCountry=p.country;
  const active=p.id===s.selected&&(p.members<=1||!!s.member);
  const needMember=p.members>1&&!active;
  const meta=p.members>1?(active?memberName(p,s.member):p.members+' серверов · выбрать вручную'):'VLESS · '+p.network+' · '+p.security;
  const lat=p.ms?'<span class="dot '+(p.ms<450?'good':p.ms<950?'mid':'bad')+'"></span><span class="timings">'+pingText(p)+'</span>':p.problem?reasons[p.problem]||'Ошибка':state.probe&&!checking?icon('bolt',16):'—';
  const title=p.ms?measurement(p)+' · '+routeLabel(p)+(p.viaRelay&&p.directProblem?' · Без резерва — '+(reasons[p.directProblem]||'нет ответа'):''):explain(p)||(state.probe?'Проверить через VLESS':'Недоступно');
  return heading+'<div class="row '+(active?'active':'')+'"><button class="profile" data-do="select" data-id="'+p.id+'" aria-pressed="'+active+'" '+(s.status==='disabled'?'disabled':'')+'>'+flag(p.country)+'<span>'+esc(p.name)+'<small>'+esc(meta)+(p.onlyDirect&&!s.nativeXray?' · Без резерва':'')+(p.omitted?' · Пропусков в правилах — '+p.omitted:'')+(p.viaRelay?' · <span class="via">'+esc(routeLabel(p))+'</span>':'')+'</small>'+(p.problem?'<small class="reason">'+esc(title)+'</small>':'')+'</span></button>'+
  '<button class="latency '+(p.problem?'fail':'')+'" data-do="'+(needMember?'select':'probe')+'" data-id="'+p.id+'" title="'+esc(needMember?'Выберите сервер группы':title)+'" aria-label="'+esc(title)+' · '+esc(p.name)+'" '+(!checking&&state.probe&&!state.proxy.running?'':'disabled')+'>'+lat+'</button>'+
  '<button class="star '+(p.favorite?'fav':'')+'" data-do="favorite" data-id="'+p.id+'" aria-label="'+(p.favorite?'Убрать из избранного':'В избранное')+'" aria-pressed="'+p.favorite+'" '+(s.status==='disabled'?'disabled':'')+'>'+icon('star',18,p.favorite)+'</button><span class="circle" aria-hidden="true" data-do="select" data-id="'+p.id+'">'+(active?icon('check',14):'')+'</span></div>';
 }).join('')||'<p class="empty">'+(q?'Профили не найдены':'Нажмите звезду рядом с профилем на главной')+'</p>';
 if(pages>1)$('#profiles').insertAdjacentHTML('beforeend','<div class="profilePages">'+
  (profilePage?button('profilePage','Назад','',String(profilePage-1)):'<span></span>')+
  '<span aria-live="polite">'+(offset+1)+'–'+Math.min(offset+profilePageSize,arr.length)+' из '+arr.length+'</span>'+
  (profilePage+1<pages?button('profilePage','Далее','',String(profilePage+1)):'<span></span>')+'</div>');
}
function access(){
 const password=protectedPanel?'<a class="wide passwordLink" href="/password">'+icon('key',16)+'Сменить пароль панели</a>':'';
 if(!s){if(password)show('Доступ',password+button('close','Закрыть','wide'));else add();return}
 const off=s.status==='disabled';
 const detail={unknown:'Свежей проверки нет. Список сохранён, пинг недоступен.',revoked:'Проверка отклонена. Подключение недоступно, прошлые задержки очищены.',local:'Профили прочитаны из текста. У такого источника нет адреса для проверки выдачи.',unverified:'Список получен. Это не подтверждает, что устройство авторизовано или трафик проходит через VPN.',expired:'Срок подписки закончился.',disabled:'Подписка отключена только в панели. Копия профилей сохранена.'};
 let html=password+'<h3>'+esc(s.title)+' · '+statuses[s.status]+'</h3><p class="copy">'+esc(s.notice||detail[s.status])+'</p><p class="copy">Обновление · '+stamp(s.updated)+'<br>Проверка · '+stamp(s.checked)+(s.interval?'<br>Интервал провайдера · '+s.interval+' ч':'')+'<br>Пропущено · '+s.skipped+' · Повторов · '+s.duplicates+'</p>';
 if(state.profileRouting)html+='<h3>Маршрутизация</h3><p class="copy">'+(networkActive()?esc(modeTitle(state.proxy.network)+' · '+coverage(state.proxy.network,state.proxy.tunClient)):networkReady()&&!state.proxy.running?'Выберите режим при включении VPN.':homePolicy())+'</p>';
 if(state.proxy.running){
  show(confirmed()?'Выход VPN проверен':'Нужна проверка',html+'<p class="copy">'+esc(confirmed()?routeLabel(state.proxy):missingCoverage)+'<br>Последняя проверка HTTPS · '+stamp(state.proxy.checked)+'</p>'+(gatewayRunning()&&selected()?button('recheck','Проверить подключение','wide',s.selected):'')+button('stop','Выключить VPN','wide danger'));return;
 }
 if(state.probe&&selected()){
  const p=selected();
  html+='<p class="copy">'+esc(p.name)+' · '+(p.ms?measurement(p)+' · ответ 204 через VLESS':explain(p)||'Нет свежего замера')+'<br>Проверка узла не подтверждает регистрацию в кабинете провайдера.</p>'+button('probe','Проверить доступ','wide',p.id);
 }
 if(!off&&s.kind==='url'){
  html+='<p class="copy">Формат · '+esc(s.format)+'<br>ID устройства (HWID) · '+(s.hasHWID?'отправляется провайдеру':'не отправляется')+'</p>';
  html+='<p class="copy">Обновление повторно запросит подписку с сохранёнными заголовками. Провайдер может зарегистрировать устройство.</p>'+button('check','Обновить подписку','wide primary');
  if(s.xrayJSON||!s.nativeXray&&s.format!=='Xray JSON'){
   html+='<p class="copy">'+(s.xrayJSON?'Обновления используют /json. При возврате к исходной ссылке состав профилей может измениться.':'Если провайдер поддерживает /json, можно получить группы узлов. Одна группа занимает одну строку.')+' При смене ядра выберите сервер заново и проверьте его отдельные настройки.</p>'+button('check',s.xrayJSON?'Вернуть исходный формат':'Загрузить Xray JSON','wide',s.xrayJSON?'original':'json');
  }
 }
 show('Доступ',html+button('toggle',off?'Включить подписку':'Отключить в панели','wide')+
  button('delete',icon('trash',16)+'Удалить подписку','wide danger',s.id));
}
function add(){
 show('Добавить подписку','<section id="editor"><div class="tabs">'+button('url','Ссылка','chosen')+button('text','Текст или файл')+'</div>'+
 '<form id="import" autocomplete="off">'+
 '<section id="fromURL"><label>Ссылка на подписку<input type="password" name="url" required placeholder="https://…" maxlength="4096" autocomplete="off" spellcheck="false" autofocus></label>'+
 '<p class="copy">Формат определится автоматически. Укажите ссылку, которую выдал провайдер.</p>'+
 '<label class="deviceOpt"><input type="checkbox" name="device"><span>Отправить ID устройства (HWID)<small>Для тарифов с привязкой. Провайдер получит постоянный ID этой установки и название ОС уже при первом запросе. Это может занять место в тарифе.</small></span></label>'+
 '<details class="importOptions"><summary>Формат и заголовки запроса</summary>'+
 '<label class="deviceOpt"><input type="checkbox" name="json"><span>Запросить группы Xray JSON<small>Добавляет /json к адресу, если провайдер поддерживает эту опцию. Одна группа будет одним профилем.</small></span></label>'+
 '<div id="manual"><label>User-Agent<input name="agent" placeholder="По умолчанию" maxlength="256"></label><label>x-hwid<input type="password" name="hwid" maxlength="256" autocomplete="off"></label><label>x-device-os<input name="os" maxlength="256"></label></div></details></section>'+
 '<section id="fromText" hidden><label>VLESS, Base64, Mihomo YAML или Xray JSON<textarea spellcheck="false" name="text" placeholder="vless://…"></textarea></label><label>Выбрать файл до 5 МБ<input type="file" id="file"></label></section>'+
 '<label>Название <span class="muted">· необязательно</span><input name="name" maxlength="90" placeholder="Из подписки"></label>'+
 '<p class="copy">Данные сохранятся на накопителе роутера без шифрования. VPN включается отдельно.</p>'+
 '<div class="importActions"><button class="primary" type="submit" value="import">Добавить</button><button type="submit" value="preview">Предпросмотр</button></div></form></section><section id="preview" hidden></section>');
 $('input[name=device]').onchange=e=>{$('#manual').hidden=e.target.checked};
 $('#file').onchange=async e=>{
  const f=e.target.files[0];if(!f)return;
  const area=$('textarea');area.value='';
  if(f.size>5242880){feedback('Файл больше 5 МБ');return}
  try{const value=await f.text();if(e.target.files[0]===f&&area.isConnected){area.value=value;$('#error').textContent=''}}catch{feedback('Не удалось прочитать файл')}
 };
 $('#import').onsubmit=e=>{
  e.preventDefault();const f=new FormData(e.target);
  const title=f.get('name'),action=e.submitter?.value==='preview'?'preview':'import';
  if($('#fromURL').hidden){
   const text=f.get('text').trim();
   if(/^https?:\/\/\S+$/i.test(text)){feedback('Вставьте адрес подписки на вкладке «Ссылка».');return}
   request(action,'',{title,text});
  }else{
   const url=f.get('url').trim();
   if(/^vless:\/\//i.test(url)){request(action,'',{title,text:url});return}
   const device=f.has('device'),xrayJSON=f.has('json');
   request(action,'',{title,device,source:device?{url,xrayJSON}:{url,xrayJSON,agent:f.get('agent'),hwid:f.get('hwid'),os:f.get('os')}});
  }
 };
}
function preview(data){
 draftID=data.id;
 $('#editor').hidden=true;
 $('#modalTitle').textContent='Предпросмотр';
 const panel=$('#preview');panel.hidden=false;
 const stats=[['Профили',data.profiles.length],['Узлы',data.nodes],['Повторы',data.duplicates],['Пропущено',data.skipped]];
 const importHint=data.engine==='Xray'?'Xray · параметры и правила профиля проверяются при подключении.':
  data.format==='Xray JSON'?'Mihomo · из файла или текста переносятся только совместимые узлы VLESS. Для правил Xray добавьте HTTPS-ссылку на JSON.':
  'Mihomo · импортируются только узлы VLESS. Маршруты выбираются при подключении.';
 panel.innerHTML='<div class="reviewTitle"><h3>'+esc(data.title)+'</h3><span class="badge">'+esc(data.format)+'</span></div>'+
  '<p class="copy">'+importHint+'</p>'+
  '<div class="stats">'+stats.map(([label,n])=>'<div><b>'+n+'</b><small>'+label+'</small></div>').join('')+'</div>'+
  '<div class="reviewList" tabindex="0">'+data.profiles.map(p=>'<div>'+flag(p.country)+'<span class="grow">'+esc(p.name)+'<small>VLESS · '+esc(p.network)+' · '+esc(p.security)+'</small></span>'+(p.members>1?'<span class="badge">'+p.members+' узл.</span>':'')+'</div>').join('')+'</div>'+
  (data.profiles.some(p=>p.members>1)?'<p class="copy">В группе выберите сервер вручную. Панель не переключит его при обрыве.</p>':'')+
  (data.format==='Base64'&&(data.skipped||data.duplicates)?'<p class="copy">Часть записей пропущена. Если провайдер поддерживает /json, вернитесь к вводу и выберите «Запросить группы Xray JSON».</p>':'')+
  (data.expires?'<p class="copy">Срок действия до '+dates(data.expires)+'</p>':'')+
  '<p class="copy">Данные сохранятся на накопителе роутера без шифрования. Трафик устройств не изменится.</p>'+
  ('<button id="confirmImport" class="wide primary" data-do="commit">Сохранить подписку</button>')+
  button('editDraft','Вернуться к вводу','wide plain');
 modal.scrollTop=0;
 draftTimer=setTimeout(()=>{
  if(!draftID||busy)return;
  clearDraft();
  $('#confirmImport').disabled=true;
  feedback('Предпросмотр устарел. Вернитесь к вводу и повторите проверку.');
 },data.ttl*1000);
}
document.addEventListener('click',e=>{
 const el=e.target.closest('[data-do]');if(el?.dataset.do==='abort'){
 if(operation==='trial'){
  if(el.disabled)return;
  el.disabled=true;
  el.textContent='Останавливаем…';
  panelFetch('/api/trial-stop',{method:'POST',headers:{'X-Beam2PK':'1','Content-Type':'application/json'},body:'{}'}).then(r=>{if(!r.ok)throw Error()}).catch(()=>toast('Команда не дошла. Действует таймер роутера.'));
 }else checking?.abort();
 return
}
 if(el?.dataset.do==='close'&&reading){reading.abort();modal.close();return}
 if(!el||busy)return;
 if(!state){if(el.dataset.do==='refreshHome')request();return}
 const {do:act,id}=el.dataset;
 if((contactIssue||state.proxy.bootStopPending||state.proxy.cleanupPending||state.waitingForClock)&&!['stop','refreshHome','checkDetached','close','reloadDiag','reloadShare','report','copyReport'].includes(act)){
  toast(contactIssue?'Обновите статус панели.':'Проверьте состояние на главной перед изменениями.');
  return;
 }
 if(state.proxy.restoring&&!['stop','refreshHome','close'].includes(act)){toast('Обновите статус подключения.');return}
 if((state.proxy.retryAt||state.pendingBoot)&&!['stop','refreshHome','sampleHome','close','reloadDiag','reloadShare','askRevoke','revokeShare','report','copyReport','profilePage','filter','sort','order'].includes(act)){toast('Сначала отмените переподключение.');return}
 if(state.proxy.running&&act==='activate'&&id===s.id){location.hash='home';return}
 if(state.proxy.running&&act==='delete'&&id===s.id){toast('Выключите VPN перед удалением активной подписки.');return}
 if(state.proxy.running&&['diagnose','probe','probeDirect','activate','select','add','check'].includes(act)){
  toast('Для этого действия сначала выключите VPN.');return;
 }
 switch(act){
 case 'diagnose':
  if(page==='diag'&&!state.proxy.running&&!state.proxy.retryAt&&state.probe&&s)request(act,id);
  break;
 case 'sampleHome':homeReadout(el);break;
 case 'checkDetached':if(state.proxy.cleanupPending)request(act);break;
 case 'checkUDP':checkUDP(el,id);break;
 case 'routePreset':
  if(!routeRequest&&$('#routeDomain')){setServiceRoute('');delete $('#routeDomain').dataset.before;$('#routeDomain').value=el.dataset.host;$('#routeDomain').focus()}
  break;
 case 'routeYoutube':
 case 'routeChatGPT':{
  const field=$('#routeDomain');
  if(!field||routeRequest)break;
  const active=el.getAttribute('aria-pressed')!=='true';
  if(active){field.dataset.before??=exactDomain(field.value);field.value=el.dataset.service==='youtube'?'www.youtube.com':'chatgpt.com'}
  else{field.value=field.dataset.before||'';delete field.dataset.before}
  setServiceRoute(active?el.dataset.service:'');
  break;
 }
 case 'egress':measureEgress();break;
 case 'checkRoute':checkRoute();break;
 case 'reloadShare':loadShare();break;
 case 'askRevoke':
  if(sharing()&&page==='share')show('Отозвать доступ клиента?', '<p class="copy">Подключение WireGuard прервётся. Старый файл больше не подойдёт. Если у клиента настроено резервное подключение, он сможет выйти через него.</p>'+
   button('revokeShare','Отозвать доступ','wide danger')+button('close','Отмена','wide'));
  break;
 case 'revokeShare':
  if(modal.open&&page==='share'&&sharing()){modal.close();changeShare({action:'revoke'})}
  break;
 case 'previousOptions':{
  const d=networkDraft;
  if(d?.previous&&d.current&&d.revision===state.revision&&!state.proxy.running&&modal.open){
   d.copy=!d.copy;editNetwork(d.copy?d.previous:d.current);
  }
  break;
 }
 case 'configureNetwork':networkSettings();break;
 case 'listDevices':networkSettings(true);break;
 case 'editNetwork':returnToNetwork(networkDraft);break;
 case 'confirmNetwork':startNetwork();break;
 case 'refreshHome':request();break;
 case 'showHome':
  if(!s||s.nativeXray||state.profileRouting||!selected()||!state.router||state.localOnly||!state.probe||state.proxy.running)break;
  show('Включить TProxy для всего дома?', '<h3>'+esc(profileName(selected()))+'</h3>'+
    '<p class="copy">Все устройства домашнего Wi-Fi и проводной сети будут использовать выбранный профиль без ограничения по времени. При переключении возможен короткий обрыв.</p>'+
    '<p class="copy">'+homePolicy()+' При сбое новые подключения пойдут через провайдера с обычным IP.</p>'+
    '<label class="deviceOpt"><input type="checkbox" id="reconnect" checked><span>Автопереподключение<small>После восстановления связи повторить подключение в выбранном профиле. До пяти попыток. Ручное выключение отменяет повторы.</small></span></label>'+
    button('runHome','Включить VPN','wide primary')+button('close','Отмена','wide'));
  break;
 case 'runHome':request('homeStart',s.selected,{text:'br0-home',reconnect:$('#reconnect').checked});break;
 case 'shortTest':
  if(canTryTUN()&&!s.nativeXray&&state.probe&&!state.proxy.running){
   show('Тест на 35 секунд','<h3>'+esc(profileName(selected()))+'</h3>'+
    '<p class="copy">TUN проверит это устройство с сохранённой маршрутизацией. Для теста TProxy доступны это устройство или весь дом с режимом «Российские ресурсы и Steam напрямую».</p>'+
    button('showTUN','Тест TUN','wide')+button('showTrial','Тест TProxy','wide')+
    '<p class="copy">Сеть переключится только после подтверждения.</p>');
  }
  break;
 case 'showTUN':
  if(!canTryTUN()||state.proxy.running)break;
  show('Проверить TUN на этом устройстве?', '<h3>'+esc(profileName(selected()))+'</h3>'+
    '<p class="copy">Только на этом устройстве и только на 35 секунд. Оставьте вкладку открытой.</p>'+
    '<p class="copy"><b>'+esc(modeTitle({routing:{mode:state.probeRouting}}))+'</b> · '+esc(routeHints[state.probeRouting]||'Проверьте параметры подключения.')+'</p>'+
    (['smart','services'].includes(state.probeRouting)?'<p class="copy">Через VPN · '+esc(savedPolicy())+'</p>':'')+
    '<p class="copy">Тест затрагивает TCP и UDP по IPv4. Локальная сеть и DNS роутера останутся напрямую. Проверьте сохранённые исключения виртуальных сетей перед тестом.</p>'+
    '<p class="copy">При сбое TUN отключится. Новые соединения пойдут с IP провайдера. Для повторного подключения включите TUN вручную.</p>'+
    button('runTUN','Короткий тест · 35 с','wide primary')+button('close','Отмена','wide'));
  break;
 case 'runTUN':if(canTryTUN()&&!state.proxy.running)request('trial',s.selected,{text:'client-tun-35s'});break;
 case 'showTrial':
  if(!s||s.nativeXray||!selected()||!state.router||state.localOnly||!state.probe||state.proxy.running)break;
  if(location.protocol==='https:'){
   show('Тест TProxy на 35 секунд?', '<h3>'+esc(profileName(selected()))+'</h3>'+
     '<p class="copy">Для этого теста РФ, Steam и локальная сеть идут напрямую. Можно проверить одно устройство или весь дом. Оставьте панель открытой и перейдите на нужный сайт в соседней вкладке.</p>'+
     '<p class="copy">При сбое или по таймеру новые подключения снова пойдут с IP провайдера. Возможен краткий обрыв связи.</p>'+
     button('runClientTrial','Только это устройство','wide primary')+button('showFullTrial','Проверить весь дом…','wide')+button('close','Отмена','wide'));
   break;
  }
  // The SSH bridge has no authenticated LAN peer.
 case 'showFullTrial':
  show('Проверить всю домашнюю сеть?', '<p class="copy">Все устройства основного Wi-Fi и проводной сети на br0 попадут в тест IPv4 на срок до 35 секунд. Возможен краткий обрыв текущих соединений.</p>'+
    '<p class="copy">'+routeHints.ru+' Профиль «'+esc(profileName(selected()))+'». IPv6 и другие сегменты не участвуют.</p>'+
    '<p class="copy">При сбое или по окончании теста новые соединения снова будут идти через провайдера с обычным IP. Если доступ не восстановился, переподключите приложение.</p>'+
    button('runTrial','Запустить на 35 секунд','wide primary')+button('close','Отмена','wide'));
  break;
 case 'runTrial':request('trial',s.selected,{text:'br0-35s'});break;
 case 'runClientTrial':request('trial',s.selected,{text:'client-35s'});break;
 case 'close':modal.close();break;
 case 'add':add();break;
 case 'reloadDiag':diagnose();break;
 case 'showUpdate':
  if(updateAllowed&&state.router&&!state.proxy.running&&!state.proxy.retryAt){
   show('Обновить Beam2PK?', '<p class="copy">Панель перезапустится. Во время установки не отключайте питание роутера и накопитель. После обновления может понадобиться повторный вход.</p>'+
    button('installUpdate','Установить обновление','wide primary')+button('close','Отмена','wide'));
  }
  break;
 case 'installUpdate':
  if(updateAllowed&&state.router&&!state.proxy.running&&!state.proxy.retryAt&&modal.open)request('update','',{text:'update-confirm'});
  break;
 case 'report':
  if(!diagnosticReport||diagKey!==viewKey()){discardDiagnostics();break}
  show('Локальный отчёт','<textarea id="diagnosticText" rows="12" readonly aria-label="Отчёт">'+esc([diagnosticReport,routeSummary,udpSummary].filter(Boolean).join('\n'))+'</textarea>'+button('copyReport','Скопировать','wide primary'));
  break;
 case 'copyReport':
  Promise.resolve().then(()=>navigator.clipboard.writeText($('#diagnosticText').value)).then(()=>{modal.close();toast('Отчёт скопирован')}).catch(()=>{$('#diagnosticText')?.select();feedback('Выделенный текст можно скопировать вручную.')});
  break;
 case 'commit':request('commit',draftID);break;
 case 'editDraft':
  clearDraft();
  $('#preview').replaceChildren();$('#preview').hidden=true;
  $('#editor').hidden=false;$('#modalTitle').textContent='Добавить подписку';$('#error').textContent='';
  break;
 case 'access':access();break;
 case 'url':case 'text':
  $('#fromURL').hidden=act!=='url';$('#fromText').hidden=act==='url';
  $('input[name=url]').required=act==='url';$('textarea').required=act==='text';
  document.querySelectorAll('.tabs button').forEach(b=>b.classList.toggle('chosen',b.dataset.do===act));
  $('#error').textContent='';break;
 case 'order':
  show('Сортировка',[['original','Порядок подписки'],['country','По странам'],['abc','По названию'],['ms','По задержке']].filter(([k])=>k!=='ms'||state.probe).map(([k,t])=>button('sort',t,'wide '+(k===order?'chosen':''),k)).join(''));break;
 case 'sort':order=id;modal.close();list();break;
 case 'filter':filter=id;list();break;
 case 'profilePage':
  if(!s||!/^\d+$/.test(id))break;
  profilePage=Number(id);list();
  $('#profiles').scrollIntoView({block:'start'});
  $('#profiles .profile')?.focus({preventScroll:true});
  break;
 case 'select':{
  const p=s?.profiles.find(p=>p.id===id);
  if(p?.members>1)chooseMember(p);
  else if(p)request('select',id);
  break;
 }
 case 'pickMember':{
  if(!memberDialog||memberDialog.revision!==state.revision){modal.close();toast('Список изменился. Выберите сервер заново.');break}
  const choice=memberDialog;memberDialog=null;modal.close();
  request('select',choice.id,{member:Number(id)});
  break;
 }
 case 'delete':{
  const item=state.library.find(v=>v.id===id);
  if(!item)break;
  show('Удалить подписку?','<p class="copy">«'+esc(item.title)+'» и все её профили ('+item.count+') будут удалены с роутера.</p><p class="copy">'+('Тариф и регистрация устройства у провайдера сохранятся. Для повторного импорта понадобится исходная ссылка или файл.')+'</p>'+button('confirm','Удалить с роутера','danger wide',id)+button('close','Отмена','wide'));
  break;
 }
 case 'confirm':request('delete',id);break;
 default:request(act,id);
 }
});
$('#query').oninput=list;
window.addEventListener('hashchange',()=>{$('#toast').hidden=true;$('#query').value='';filter='all';render()});
window.addEventListener('pagehide',()=>{pauseLive();clearTimeout(clockTimer)});
window.addEventListener('pageshow',e=>{if(e.persisted)syncClock()});
document.addEventListener('visibilitychange',()=>{
 if(document.hidden){pauseLive();clearTimeout(clockTimer);return}
 if(!state){scheduleLive(250);return}
 // Background tabs can suspend timers. Expire the old snapshot before
 // showing it again, including while a modal blocks the usual refresh.
 expire();
 if(modal.open&&!confirmed()&&$('#body .netPreview,#body [data-do=recheck]'))modal.close();
 render();
 if(!modal.open&&!busy)refreshLive();
});
// One outstanding read for the visible page. Refresh metadata only. Never
// run a user action, ask a provider, sample devices or re-measure a profile.
let liveTimer,liveRead,liveFailures=0;
function pauseLive(){
 clearTimeout(liveTimer);
 const old=liveRead;
 liveRead=null;
 old?.abort();
}
function canReadLive(){
 return (!state||state.router||state.proxy.restoring)&&!busy&&!modal.open&&!document.hidden;
}
function scheduleLive(delay){
 clearTimeout(liveTimer);
 if(!canReadLive()||liveRead)return;
 if(!state){liveTimer=setTimeout(refreshLive,delay??5000);return}
 const p=state.proxy;
 if(delay===undefined){
  delay=p.running?10000:30000;
  if(p.retryAt||state.waitingForClock||state.pendingBoot||p.restoring||contactIssue||p.running&&!confirmed())delay=5000;
  if(p.running&&confirmed()){
   const left=(p.checked+(p.validFor??state.lifetime)-state.now)*1000-elapsedSinceRead();
   delay=Math.min(delay,Math.max(2500,left-3500));
  }
 }
 liveTimer=setTimeout(refreshLive,delay);
}
function liveKey(data){
 if(!data)return '';
 const p=data.proxy;
 return p.restoring?'':[data.revision||'',p.runID,!!p.running,p.since||0].join('/');
}
function acceptLive(data,age){
 const old=state.proxy,p=data?.proxy;
 if(!p||typeof p.running!=='boolean'||typeof p.confirmed!=='boolean'||!p.runID)throw Error('status');
 if(!data.live){
  if(data.current?.id!==s?.id){$('#query').value='';filter='all';order='original'}
  acceptState(data,age);render();return;
 }
 if(data.version!==state.version||liveKey(data)!==liveKey(state)||!Number.isFinite(data.now)||!data.now)throw Error('snapshot');
 const before=viewKey(),wasChecked=confirmed();
 const current=s&&{...s,status:data.status,connected:!!p.confirmed&&p.route==='PROXY'};
 const next={...state,now:data.now,current,probe:data.probe,proxy:{...p,network:old.network,tunClient:old.tunClient},
  pendingBoot:data.pendingBoot,waitingForClock:data.waitingForClock,clockStopped:data.clockStopped};
 if(s&&s.status!==data.status)next.library=state.library.map(x=>x.id===s.id?{...x,status:data.status}:x);
 // An expiry callback is normally responsible for removing stale pings.
 // A clock jump or a delayed browser timer can cross that boundary here.
 const expired=s?.profiles.some(x=>x.tested&&x.tested+state.lifetime<=data.now);
 acceptState(next,age);
 if(expired||before!==viewKey()||wasChecked!==confirmed()||p.message!==old.message||p.attempt!==old.attempt){
  render();return;
 }
 // No change of selection, session or validity. Keep DOM focus, manual
 // diagnostics, search and the current scroll position intact.
 const when=$('[data-guard-time]');
 if(when)when.textContent='Проверка в '+timeOf(p.guardChecked);
 const badge=$('#summary .status');
 if(badge&&confirmed()&&badge.lastChild?.nodeType===3)badge.lastChild.nodeValue='HTTPS · '+timeOf(p.checked);
 syncClock();
}
async function refreshLive(){
 clearTimeout(liveTimer);
 if(!canReadLive()||liveRead)return;
 const ref=state,read=new AbortController(),start=performance.now();
 liveRead=read;
 const current=()=>liveRead===read&&canReadLive()&&state===ref;
 const timeout=setTimeout(()=>read.abort(),6000);
 let delay;
 try{
  const res=await panelFetch('/api/state',{cache:'no-store',signal:read.signal,
   headers:{'X-Beam2PK-Status':'live','X-Beam2PK-View':liveKey(ref)}});
  if(!current())return;
  if(res.status===409){
   // A busy watchdog is not a disconnect. Never extend the last lease.
   liveFailures=0;
   delay=3500;
   return;
  }
  if(!res.ok)throw Error('status');
  const data=await res.json();
  if(!current())return;
  acceptLive(data,Math.max(0,performance.now()-start));
  liveFailures=0;
 }catch{
  if(!current())return;
  liveFailures=Math.min(liveFailures+1,4);
  delay=Math.min(30000,4000*2**(liveFailures-1));
  if(!contactIssue)loseStatus('Нет ответа панели. Повторим проверку автоматически.');
 }finally{
  clearTimeout(timeout);
  if(liveRead===read){liveRead=null;scheduleLive(delay)}
 }
}
modal.addEventListener('close',()=>scheduleLive(500));
window.addEventListener('online',()=>scheduleLive(250));
request();
