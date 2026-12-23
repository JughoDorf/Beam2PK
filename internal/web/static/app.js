'use strict';
const $=q=>document.querySelector(q);
const names={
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
 desktop:'M3 4h18v13H3zM12 17v4M8 21h8',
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
  try{
   const r=await panelFetch('/api/logout',{method:'POST',headers:{'Content-Type':'application/json','X-Beam2PK':'1'},body:'{}'});
   if(!r.ok)throw Error();
   location.replace('/');
  }catch{toast('Не удалось выйти. Проверьте подключение к роутеру.')}
 };
 window.addEventListener('pageshow',e=>{if(e.persisted)location.reload()});
}
const statuses={revoked:'Доступ запрещён',expired:'Срок истёк',unknown:'Нет ответа',local:'Локальный импорт',unverified:'Список загружен',disabled:'Отключена'};
const dates=sec=>sec?new Date(sec*1000).toLocaleDateString('ru-RU',{day:'numeric',month:'short',year:'numeric'}):'—';
const stamp=sec=>sec?new Date(sec*1000).toLocaleString('ru-RU'):'—';
const timeOf=sec=>sec?new Date(sec*1000).toLocaleTimeString('ru-RU'):'—';
function duration(start,now){
 if(!start||!now||now<start)return '—';
 const t=Math.floor(now-start);
 return [Math.floor(t/3600),Math.floor(t/60)%60,t%60].map(n=>String(n).padStart(2,'0')).join(':');
}
const gb=n=>(n/1073741824).toLocaleString('ru-RU',{maximumFractionDigits:2})+' ГБ';
const button=(act,text,css='',id='')=>'<button type="button" class="'+css+'" data-do="'+act+'" data-id="'+esc(id)+'">'+text+'</button>';
const square=(act,i,title,id='')=>'<button title="'+title+'" aria-label="'+title+'" class="square" data-do="'+act+'" data-id="'+esc(id)+'">'+icon(i)+'</button>';
function toast(t){
 clearTimeout(timer);$('#toast').textContent=t;$('#toast').hidden=false;
 timer=setTimeout(()=>$('#toast').hidden=true,4200);
}
function show(title,html){
 modal.classList.remove('networkDialog');
 $('#error').textContent='';$('#modalTitle').textContent=title;$('#body').innerHTML=html;
 if(!modal.open)modal.showModal();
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
 if(modal.open)$('#error').textContent=t;else toast(t);
}
const failures={
 notMeasured:"Общее время замера истекло. Проверьте этот профиль отдельно.",
 tcpTimeout:'Не удалось установить TCP-соединение с узлом вовремя',handshakeTimeout:'Истекло время ожидания данных от узла',timeout:'Узел или контрольный сайт не ответил вовремя',failed:'Нет ответа HTTPS через VLESS',resolve:'DNS не определил адрес узла',address:'DNS вернул непубличный адрес. Проверьте настройки DNS и других VPN.',invalid:'Ядро не приняло параметры',unexpected:'Контрольный сайт вернул ответ, отличный от HTTPS 204',
 certificate:'Не прошла проверка сертификата узла',targetcert:'Не прошла проверка сертификата контрольного сайта',refused:'Узел отклонил соединение',reality:'Не удалось установить REALITY',handshake:'Не удалось согласовать параметры соединения',closed:'Соединение с узлом было прервано',dial:'Ядро не подключилось к узлу',mixed:'Узлы группы не прошли проверку по разным причинам'
};
const reasons={notMeasured:"Не замерен",tcpTimeout:'Тайм-аут TCP',handshakeTimeout:'Ожидание',timeout:'Тайм-аут',failed:'Нет HTTPS',resolve:'DNS',address:'Адрес IP',invalid:'Параметры',unexpected:'Ответ',certificate:'Сертификат',targetcert:'Сертификат',refused:'Отказ',reality:'REALITY',handshake:'Сбой связи',closed:'Обрыв',dial:'Нет связи',mixed:'Сбой группы'};
let checking,expiry,received=0,operation='';
const estimate=p=>'≈'+p.ping+' мс';
const pingText=p=>state.router?p.ms+' мс':estimate(p);
const measurement=p=>'HTTPS '+p.ms+' мс · '+(p.backup?'Cloudflare':'Google')+' · INCY Ping '+estimate(p);
function explain(p){
 if(!p?.problem)return '';
 if(p.problem==='mixed'&&p.issues)return Object.entries(p.issues).map(([code,n])=>(reasons[code]||'Ошибка')+' × '+n).join(' · ');
 if(p.problem==='unexpected'&&p.httpStatus)return 'Ответ HTTP '+p.httpStatus+' вместо 204. Доступ не подтверждён.';
 return failures[p.problem]||'Проверка не прошла';
}
const relayLabel=()=>s?.profiles.find(p=>p.id===s.relay)?.name||'';
const homePolicy=()=>state.profileRouting?(s?.nativeXray?'Локальная сеть идёт напрямую. Внешние подключения и DNS ядра определяет профиль Xray. Прямые подключения покажут сайтам IP провайдера. Если правил нет, внешний трафик идёт через VPN.':'Локальная сеть идёт напрямую, остальные TCP и UDP по IPv4 — через VPN.'):'Локальные адреса и распознанные ресурсы РФ идут напрямую. Остальные подключения по IPv4 идут через VPN.';
const routeMode=()=>s.nativeXray?(s.providerRules?'Правила подписки':'Всё через VPN'):s.splitRU?'РФ и LAN напрямую':'Всё через VPN';
const routeLabel=p=>p?.viaRelay?'Через посредника · '+relayLabel():'Без промежуточного узла';
const confirmed=()=>state.proxy.running&&state.proxy.confirmed&&!checking;
const bySpeed=(a,b)=>Number(a.viaRelay)-Number(b.viaRelay)||a.ms-b.ms||a.members-b.members;
const selected=()=>s.profiles.find(p=>p.id===s.selected);
const networkReady=()=>!!(state.router&&state.profileRouting&&!state.localOnly&&s?.nativeXray&&s.providerRules&&s.hasXray&&!s.relay&&selected());
const networkActive=()=>state.proxy.running&&state.proxy.network;
const gatewayRunning=()=>!!(networkActive()||state.proxy.home||state.proxy.tunClient);
// Keep one browser timer for both visible clocks. Derive time from the
// router snapshot so a delayed callback never loses seconds.
let clockTimer;
function syncClock(){
 clearTimeout(clockTimer);
 if(!state||document.hidden)return;
 const clocks=document.querySelectorAll('#gateway:not([hidden]) [data-vpn-time], #diagnostics:not([hidden]) [data-vpn-time]');
 if(!clocks.length)return;
 const p=state.proxy;
 if(!p.running||p.retryAt||!p.since||!state.now){
  for(const el of clocks)el.textContent='—';
  return;
 }
 const origin=performance.now()-Math.max(0,Date.now()-received);
 function tick(){
  if(document.hidden)return;
  const elapsed=performance.now()-origin;
  const text=duration(p.since,state.now+Math.floor(elapsed/1000));
  for(const el of clocks)if(el.textContent!==text)el.textContent=text;
  clockTimer=setTimeout(tick,Math.ceil(1000-elapsed%1000));
 }
 tick();
}
function expire(){
 clearTimeout(expiry);
 if(!s)return;
 const now=state.now+Math.floor((Date.now()-received)/1000);
 let next=Infinity;
 if(s.expires&&s.expires<=now&&!['disabled','revoked'].includes(s.status)){
  s.status='expired';state.probe=false;
  if(state.proxy.running)state.proxy={...state.proxy,running:false,message:'Истёк срок подписки. Прокси остановлен.'};
 }else if(s.expires>now)next=s.expires;
 if(state.proxy.confirmed){
  const until=state.proxy.checked+state.lifetime;
  if(!state.proxy.running||until<=now){state.proxy.confirmed=false;s.connected=false}
  else next=Math.min(next,until);
 }
 for(const p of s.profiles){
  if(!p.tested)continue;
  const until=p.tested+state.lifetime;
  if(until<=now||!state.probe)Object.assign(p,{ms:0,ping:0,viaRelay:false,onlyDirect:false,omitted:0,directProblem:'',problem:'',issues:null,tested:0,passed:0});
  else next=Math.min(next,until);
 }
 if(next<Infinity&&next-now<2147483)expiry=setTimeout(()=>{expire();render()},(next-now)*1000+50);
}
function probeInfo(){
 const box=$('#probeState');
 box.hidden=!s||page==='subs'||page==='diag'||page==='share';
 if(box.hidden)return;
 if(operation==='trial'){box.textContent='Не закрывайте вкладку. Для обычного выхода через провайдера нажмите «Завершить тест».';return}
 if(checking){
  box.innerHTML=(['homeStart','tunStart','networkStart'].includes(operation)?'Проверяем профиль, прямой выход и защиту сети… ':operation==='autoStart'?'Ищем рабочий профиль и проверяем подключение… ':operation==='start'?'Подключаем выбранный профиль… ':operation==='probeDirect'?'Проверяем VLESS без резерва… ':'Проверяем доступ через VLESS… ')+button('abort','Отменить');return;
 }
 const p=selected(),all=s.profiles.filter(v=>v.tested);
 if(s.notice||!state.probe){box.textContent=s.notice||statuses[s.status];return}
 if(state.proxy.retryAt){box.hidden=true;return}
 if(state.proxy.message){box.textContent=[state.proxy.message,explain(p)].filter(Boolean).join(' · ');return}
 if(state.proxy.running){
  if(gatewayRunning()){
   box.textContent=p?.ms?'Последний замер · '+measurement(p):'Защита работает на роутере. Сводка обновляется по запросу.';
   return
  }
  const last=new Date(state.proxy.checked*1000).toLocaleTimeString('ru-RU');
  if(state.router&&confirmed()&&p?.ms){
   box.textContent='Доступ подтверждён в '+last+' · '+measurement(p);
   return
  }
  box.textContent=[state.proxy.automatic?'Автоподбор':'Ручной выбор',routeLabel(state.proxy),
    confirmed()&&p?.ms?'HTTPS 204 в '+last+' · '+measurement(p):'Последний успех в '+last+'. Нажмите «Проверить», чтобы подтвердить доступ.',
    state.proxy.omitted?'Пропущено правил — '+state.proxy.omitted:'',
    state.proxy.automatic?'При проверке без ответа подберём другой профиль.':''].filter(Boolean).join(' · ');
  return;
 }
 if(!all.length){
  if(state.router){box.hidden=true;return}
  box.textContent=s.kind==='url'?'Запуск и проверка заново запрашивают подписку. Провайдер может зарегистрировать устройство.':'Трафик пойдёт через профиль только в приложениях, где вы укажете адрес прокси.';
  return;
 }
 const result=p?.ms?'<strong>Ответ через VLESS · '+measurement(p)+'</strong>':esc(explain(p)||'Выбранный профиль ещё не проверен');
 box.innerHTML=result+(p?.tested&&!p.session&&p.members>1?' · Узлов доступно '+p.passed+' из '+p.members:'')+(p?.ms&&p.viaRelay?' · '+esc(routeLabel(p)):'')+(all.length>1?' · Профилей доступно '+all.filter(v=>v.ms).length+' из '+all.length+(s.relay&&!s.nativeXray?' · Без резерва '+all.filter(v=>v.ms&&!v.viaRelay).length+(all.every(v=>v.onlyDirect)?' (резерв не проверялся)':' · Через резерв '+all.filter(v=>v.ms&&v.viaRelay).length):''):'')+(p?.tested?' · '+new Date(p.tested*1000).toLocaleTimeString('ru-RU'):'');
}
let clientTrial=false,tunTrial=false,tunUntil=0;
const canTryTUN=()=>networkReady()&&protectedPanel;
// Router actions are intentionally on demand. No background device or traffic polling.
let networkDraft=null,networkLoad;
const routeNames={provider:'Правила подписки',ru:'РФ напрямую',global:'Весь трафик через VPN',custom:'Свои правила'};
const routeHints={
 provider:'Маршруты определяет профиль Xray. Если правил нет, внешний трафик идёт через VPN.',
 ru:'Домены и адреса РФ идут напрямую, остальной внешний трафик через VPN.',
 global:'Все внешние подключения по IPv4 идут через VPN.',
 custom:'Ваши правила применяются первыми. Для остальных адресов действуют правила подписки.'
};
const modeName=v=>v==='tun'?'TUN':v==='tproxy'?'TProxy':'—';
const modeTitle=o=>routeNames[o?.routing?.mode]||routeNames.provider;
const coverage=(o,ip)=>{
 if(o?.scope==='home')return 'Весь дом';
 if(o?.scope==='client')return ip?'Устройство '+ip:'Это устройство';
 if(o?.scope==='selected')return 'Выбранные · '+(o.clients||[]).length;
 return '—';
};
const scopeText=scope=>scope==='home'?'Все устройства основного Wi-Fi и проводной сети, включая новые. Гостевая сеть останется без изменений.':scope==='selected'?'Отметьте до 32 устройств. Остальные подключения останутся прямыми.':'Только устройство, с которого вы открыли панель по HTTPS.';
function networkCard(box){
 const p=state.proxy,opt=networkActive(),waiting=!!p.retryAt,starting=operation==='networkStart';
 const line=starting?'Подключение…':p.booting?'Напрямую · автозапуск':waiting?'Напрямую · переподключение':opt?(confirmed()?'VPN включён':'Обновите статус VPN'):'VPN выключен';
 const hint=starting?'Проверяем доступ перед переключением сети.':waiting?(p.message||'Защита вернула прямой доступ.')+' Следующая попытка в '+timeOf(p.retryAt)+'.':opt?
  modeName(opt.mode)+' · '+coverage(opt,p.tunClient)+' · '+modeTitle(opt):'Прямой доступ · выберите режим и устройства перед запуском';
 const control=(opt||waiting)?
  button('stop',icon('power',21)+(waiting?'Отменить повторы':'Выключить VPN'),'powerButton danger'):
  !checking&&state.probe?button('configureNetwork',icon('power',22)+'Подключить VPN','powerButton primary'):'';
 const extra=(opt||waiting)?square('refreshHome','refresh','Обновить статус VPN'):!checking&&state.probe&&canTryTUN()?button('showTUN','Тест · 35 с','testButton'):'';
 const profile=selected();
 const footer=opt?'<div class="netInfo"><span title="Время с начала последнего подключения VPN">'+icon('clock',15)+'<b data-vpn-time>'+duration(p.since,state.now)+'</b></span>'+
  '<span>'+icon('shield',16)+'Проверка в '+timeOf(p.guardChecked)+'</span><span class="recovery">'+(opt.reconnect?'Автоповтор включён':'Без повторов')+'</span>'+
  (opt.autoStart?'<span class="bootStatus">Автозапуск включён</span>':'')+
  button('listDevices',icon('users',16)+'Устройства')+'<a href="#diag">'+icon('activity',16)+'Нагрузка</a></div>':'';
 box.classList.add('network');
 box.innerHTML='<div class="netHead"><div class="grow"><div class="netStatus '+(waiting?'mid':opt&&confirmed()?'good':'muted')+'"><i class="dot"></i>'+line+'</div>'+
  '<h2>'+flag(profile?.country)+'<span>'+esc(profile?.name)+'</span></h2><p>'+esc(hint)+'</p></div>'+
  '<div class="netButtons">'+control+extra+'</div></div>'+footer;
}

function deviceRows(devices,o,edit){
 const chosen=new Set((o.clients||[]).map(v=>v.toLowerCase()));
 return devices.map(d=>{
  const selected=chosen.has(d.mac.toLowerCase());
  const included=o.scope==='home'||o.scope==='client'&&state.proxy.tunClient===d.ip||o.scope==='selected'&&selected;
  const title='<span class="grow"><b>'+esc(d.name||d.ip)+'</b><small>'+esc(d.name?d.ip+' · '+d.mac:d.mac)+'</small></span>';
  return edit?'<label class="netDevice"><input type="checkbox" name="clients" value="'+esc(d.mac)+'" '+(selected?'checked':'')+'>'+title+'</label>':
   '<div class="netDevice">'+title+'<span class="'+(included?'good':'muted')+'">'+(included?'VPN':'Напрямую')+'</span></div>';
 }).join('')||'<p class="copy">Сейчас нет доступных устройств. Подключитесь к домашней сети и обновите список.</p>';
}

async function networkSettings(readOnly=false){
 if(readOnly?!networkActive():!networkReady()||state.proxy.running||state.proxy.retryAt||!state.probe)return;
 networkLoad?.abort();
 const load=networkLoad=new AbortController();
 const title=readOnly?'Устройства':'Подключение VPN';
 show(title,'<p class="copy" role="status">Получаем список устройств…</p>');
 try{
  const res=await panelFetch('/api/devices',{signal:load.signal});
  const data=await res.json();
  if(load.signal.aborted||load!==networkLoad||!modal.open)return;
  if(!res.ok||data.error)throw new Error(data.error||'Устройства недоступны');
  const devices=(data.devices||[]).filter(d=>d.ip&&d.mac);
  if(readOnly){
   const o=networkActive();
   if(!o)return modal.close();
   show(title,'<div class="netPreview">'+esc(modeName(o.mode)+' · '+coverage(o,state.proxy.tunClient))+'<small>'+esc(modeTitle(o))+'</small></div>'+
    '<div class="netHosts">'+deviceRows(devices,o,false)+'</div><p class="copy">Указан охват VPN. Часть сайтов может идти напрямую по правилам профиля.</p>'+
    button('listDevices','Обновить список','wide')+button('close','Закрыть','wide plain'));
   return;
  }
  networkDraft={devices,profile:s.selected,sub:s.id,revision:state.revision};
  editNetwork(data.options||{});
 }catch(e){
  if(load.signal.aborted||load!==networkLoad||!modal.open)return;
  show(title,'<p class="copy">Не удалось загрузить параметры сети. Проверьте подключение к панели.</p>'+button(readOnly?'listDevices':'configureNetwork','Повторить','wide')+button('close','Закрыть','wide'));
 }
}
function editNetwork(o){
 const devices=networkDraft.devices;
 const mode=o.mode==='tproxy'?'tproxy':'tun';
 const scope=['home','selected','client'].includes(o.scope)&&!(o.scope==='client'&&!protectedPanel)?o.scope:protectedPanel?'client':'selected';
 const route=o.routing||{};
 const lines=items=>esc((items||[]).join('\n'));
 const radio=(name,value,label,checked)=>'<label><input type="radio" name="'+name+'" value="'+value+'" '+(checked?'checked':'')+'><span>'+label+'</span></label>';
 const picker='<fieldset><legend>Режим</legend><div class="segments">'+radio('mode','tun','TUN',mode==='tun')+radio('mode','tproxy','TProxy',mode==='tproxy')+'</div></fieldset>';
 show('Подключение VPN','<form id="networkForm">'+
  '<div class="netPreview">'+flag(selected().country)+'<span class="grow">'+esc(selected().name)+'<small>Xray · IPv4 · TCP и UDP</small></span></div>'+
  picker+
  '<fieldset><legend>Устройства</legend><div class="segments">'+(protectedPanel?radio('scope','client','Только здесь',scope==='client'):'')+radio('scope','selected','Выбранные',scope==='selected')+radio('scope','home','Весь дом',scope==='home')+'</div>'+
  '<p id="scopeHint"></p><div id="netHosts" class="netHosts" hidden>'+deviceRows(devices,o,true)+'</div></fieldset>'+
  '<label class="netField">Маршрутизация<select name="route">'+Object.entries(routeNames).map(([k,label])=>'<option value="'+k+'" '+(k===route.mode?'selected':'')+'>'+label+'</option>').join('')+'</select></label>'+
  '<p id="routeHint"></p><div id="customRules" hidden><p>До 128 правил. По одному домену в ASCII или Punycode, IPv4 или сети CIDR на строку.</p>'+
  '<label>Напрямую<textarea name="direct" rows="2" spellcheck="false" placeholder="example.org">'+lines(route.direct)+'</textarea></label>'+
  '<label>Через VPN<textarea name="vpn" rows="2" spellcheck="false" placeholder="example.net">'+lines(route.vpn)+'</textarea></label></div>'+
  '<label class="deviceOpt"><input name="reconnect" type="checkbox" '+(o.reconnect?'checked':'')+'><span>Автопереподключение<small>При обрыве повторять подключение в этом профиле с паузами до 4 минут. До восстановления интернет пойдёт напрямую. Кнопка «Остановить» отменяет повторы.</small></span></label>'+
  (state.bootResume?'<label class="deviceOpt"><input name="autoStart" type="checkbox" '+(o.autoStart?'checked':'')+'><span>Восстановить VPN после перезагрузки<small>Только если VPN работал до выключения роутера. Профиль и устройства сохранятся. Пока идёт проверка, интернет работает напрямую.</small></span></label>':'')+
  '<button class="wide primary" type="submit">Продолжить</button></form>');
 modal.classList.add('networkDialog');
 const f=$('#networkForm');
 const describe=()=>{
  const data=new FormData(f),selected=data.get('scope')==='selected';
  $('#netHosts').hidden=!selected;
  $('#scopeHint').textContent=scopeText(data.get('scope'))+(selected?' Отмечено '+data.getAll('clients').length+'.':'');
  $('#routeHint').textContent=routeHints[data.get('route')];
  $('#customRules').hidden=data.get('route')!=='custom';
  $('#error').textContent='';
 };
 f.onchange=describe;
 describe();
 f.onsubmit=e=>{
  e.preventDefault();
  const data=new FormData(f),scope=data.get('scope'),mode=data.get('route');
  const clients=scope==='selected'?data.getAll('clients'):[];
  if(scope==='selected'&&(!clients.length||clients.length>32))return feedback('Выберите от 1 до 32 устройств.');
  const parse=name=>mode==='custom'?[...new Set(data.get(name).split(/\r?\n/).map(x=>x.trim().toLowerCase()).filter(Boolean))]:[];
  const direct=parse('direct'),vpn=parse('vpn');
  if(mode==='custom'&&!direct.length&&!vpn.length)return feedback('Добавьте хотя бы одно правило.');
  if(direct.length+vpn.length>128)return feedback('Допускается до 128 правил.');
  if(direct.some(x=>vpn.includes(x)))return feedback('Один и тот же адрес указан в обоих списках.');
  if([...direct,...vpn].some(x=>!/^[a-z0-9./-]+$/.test(x)))return feedback('Проверьте правила. Введите домен или IPv4 без схемы и параметров.');
  confirmNetwork({mode:data.get('mode'),scope,clients,routing:{mode,direct,vpn},reconnect:data.has('reconnect'),autoStart:data.has('autoStart')});
 };
}

function confirmNetwork(o){
 networkDraft.options=o;
 const all=o.scope==='home',selectedOnly=o.scope==='selected';
 const title=all?'Подключить весь дом?':selectedOnly?'Подключить выбранные устройства?':'Включить VPN на этом устройстве?';
 const devices=selectedOnly?networkDraft.devices.filter(d=>o.clients.includes(d.mac)).map(d=>'<li>'+esc((d.name||'Устройство')+' · '+d.ip)+'</li>').join(''):'';
 const facts=[['Профиль',selected().name],['Режим',modeName(o.mode)+' · '+coverage(o)],['Маршрутизация',modeTitle(o)],['Повтор при сбое',o.reconnect?'Да':'Нет']];
 if(state.bootResume)facts.push(['После перезагрузки',o.autoStart?'Восстановить VPN':'Оставить выключенным']);
 show(title,facts.map(([label,value])=>'<div class="fact"><span>'+label+'</span><b>'+esc(value)+'</b></div>').join('')+
  (devices?'<ul class="netConfirmed">'+devices+'</ul>':'')+
  '<p class="copy">'+(all?scopeText('home')+' ':'')+'Локальная сеть останется доступна напрямую. При переключении возможен обрыв. При сбое новые подключения пойдут с IP провайдера.</p>'+
  (all?'<label class="deviceOpt"><input type="checkbox" id="allowAll"><span>Включить для всего домашнего Wi-Fi и проводной сети</span></label>':'')+
  button('confirmNetwork',all?'Включить для всего дома':selectedOnly?'Включить для выбранных':'Включить только здесь','wide primary')+button('editNetwork','Назад к настройкам','wide plain'));
 if(all){
  const run=$('[data-do=confirmNetwork]');
  run.disabled=true;
  $('#allowAll').onchange=e=>{run.disabled=!e.target.checked};
 }
}
function startNetwork(){
 const d=networkDraft;
 if(!d?.options||!modal.open||!networkReady()||!state.probe||state.proxy.running||state.proxy.retryAt)return;
 if(d.options.scope==='home'&&!$('#allowAll')?.checked)return;
 if(d.profile!==s.selected||d.sub!==s.id||d.revision!==state.revision)return feedback('Настройки изменились. Откройте подключение ещё раз.');
 request('networkStart',d.profile,{text:'network-confirm',options:d.options});
}
function gateway(){
 const box=$('#gateway');
 box.classList.remove('network');
 box.hidden=!state.router||page==='share'||(!state.proxy.running&&(page==='diag'||page==='subs'));
 if(box.hidden)return;
 const live=state.proxy.running,trial=operation==='trial';
 if(!trial&&(networkActive()||networkReady()&&(!live||operation==='networkStart'))) {
  networkCard(box);
  return;
 }
 let hint=!s?'Добавьте подписку. Проверка VPN проходит на самом роутере.':
  live?'Локальный прокси работает только на роутере. Подключите дом, чтобы использовать VPN по Wi-Fi и кабелю.':
  'Выберите профиль ниже и включите VPN для всех устройств.';
 let controls='';
 if(state.localOnly){
  hint=live?'Прокси доступен программам на роутере. Домашняя сеть не переключается.':'Проверки и подключения выполняются на роутере. Домашняя сеть не переключается.';
  if(live&&!checking)controls=(page==='home'||page==='stars')?button('recheck','Проверить','',s.selected):button('stop','Остановить');
  box.innerHTML='<div><small>BEAM2PK · MIHOMO</small><h2>Локальный режим</h2><p>'+hint+'</p></div>'+controls;
  return;
 }
 const vpn=state.proxy.home,device=state.proxy.tunClient,waiting=!!state.proxy.retryAt;
 let title='Wi-Fi и LAN · напрямую';
 if(trial){
  title=tunTrial?'TUN · только это устройство':clientTrial?'Тест этого устройства':'Тест Wi-Fi и LAN';
  hint=clientTrial?'Оставьте вкладку открытой. Проверьте сайт в соседней вкладке. Возврат к провайдеру через 35 секунд или раньше при сбое.':'Тест сети до 35 секунд. При ошибке перехват снимается.';
  if(tunTrial){
   title=tunUntil?'TUN · только это устройство':'Подготовка TUN…';
   hint=tunUntil?'Проверьте сайт в соседней вкладке. Возврат к провайдеру примерно в '+new Date(tunUntil).toLocaleTimeString('ru-RU')+' или раньше при сбое.':'Проверяем подписку и выбираем стабильный узел. Появится сообщение, когда начнутся 35 секунд теста.';
  }
  controls=button('abort','Завершить тест','danger');
 }else if(waiting){
  title='Напрямую · переподключение';
  hint=state.proxy.message+' Следующая попытка — '+new Date(state.proxy.retryAt*1000).toLocaleTimeString('ru-RU')+'.';
  controls=button('refreshHome','Обновить')+button('stop','Отменить повторы','danger');
 }else if(device){
  title=confirmed()?'TUN включён · '+device:'TUN · обновите статус';
  hint=selected().name+' · Только одно устройство. Защита проверена в '+new Date(state.proxy.guardChecked*1000).toLocaleTimeString('ru-RU')+'.';
  controls=button('refreshHome','Обновить')+button('stop',icon('power',16)+'Выключить TUN','danger');
 }else if(vpn){
  title=confirmed()?'VPN для дома включён':'VPN для дома · обновите статус';
  hint=selected().name+' · '+(state.proxy.reconnect?'Автопереподключение включено':'Без повторов')+' · Проверка в '+new Date(state.proxy.guardChecked*1000).toLocaleTimeString('ru-RU');
  controls=button('refreshHome','Обновить')+button('stop',icon('power',16)+'Выключить VPN','danger');
 }else if(!checking&&state.probe){
  if(live)controls+=button('showTrial','Тест · 35 с');
  controls+=button('showHome',icon('power',16)+'Включить VPN для дома','primary');
 }else if(checking&&operation==='tunStart'){
  title='Подключение TUN…';
  hint='После проверки подключится только это устройство. Дождитесь подтверждения.';
 }else if(checking&&operation==='homeStart'){
  title='Подключение…';
  hint='Перехват включится после проверки интернета.';
 }
 const paths=!s||waiting?'':'<div class="paths"><span>'+(state.profileRouting?'LAN':'РФ и LAN')+' → напрямую</span><span>'+(s.nativeXray?'Правила подписки':'Остальное → '+(vpn?'VPN':'VPN при включении'))+'</span></div>';
 const mode=device||operation==='tunStart'||trial&&tunTrial?'TUN':vpn||trial||waiting||operation==='homeStart'?'TPROXY':live?'ПРОКСИ':'';
 box.innerHTML='<div><small>'+(s?.nativeXray?'XRAY':s?'MIHOMO':'BEAM2PK')+(mode?' · '+mode:'')+' · IPv4</small><h2>'+esc(title)+'</h2><p>'+esc(hint)+'</p>'+paths+'</div>'+
 (controls?'<div class="trialActions">'+controls+'</div>':'');
}
function proxyBar(){
 const box=$('#proxyBar'),live=state.proxy.running;
 const inList=page==='home'||page==='stars';
 box.hidden=state.router||!s||(!live&&!inList);
 const addButton=$('header button');
 addButton.hidden=page==='share'||live||['start','autoStart'].includes(operation);
 if(box.hidden)return;
 box.classList.toggle('running',confirmed());
 const controls=live&&!inList?button('stop',icon('power',16)+'Остановить','danger'):
  state.probe?button(live?'recheck':'probe',icon('shield',16)+'Проверить','',s.selected):'';
 box.innerHTML='<div class="address">'+icon('desktop',18)+'<div><small>'+(live?'Ядро запущено':'Ядро остановлено')+' · '+routeMode()+'</small><code>'+esc(state.proxy.address)+'</code></div>'+square('copyProxy','copy','Скопировать адрес')+'</div><div class="subactions">'+controls+square('proxyHelp','help','Как подключить приложение')+'</div>';
}
function proxyHelp(){
 const [host,port]=state.proxy.address.split(':');
 show('Локальный прокси','<p class="copy">Выберите профиль и нажмите «Подключить». После успешной проверки укажите прокси в сетевых настройках нужного приложения.</p>'+
  '<div class="fact"><span>Тип</span><b>HTTP или SOCKS5</b></div><div class="fact"><span>Адрес</span><b>'+esc(host)+'</b></div><div class="fact"><span>Порт</span><b>'+esc(port)+'</b></div>'+
  button('copyProxy','Скопировать адрес с портом','wide primary')+
  '<p class="copy">Порт доступен локальным программам без пароля. Системный прокси, TUN и INCY не переключаются. Если у приложения есть настройка DNS через SOCKS5, можно включить её в самом приложении.</p>'+
  '<p class="copy">Закрытие вкладки оставляет прокси включённым. После остановки отключите прокси в приложении, чтобы оно снова использовало обычное подключение.</p>');
}
async function request(action,id='',extra={}){
 if(busy)return;
 busy=true;operation=action||'';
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
 if(['probe','probeDirect','start','autoStart','recheck','trial','homeStart','tunStart','networkStart'].includes(action)){
  checking=new AbortController();
  for(const p of s.profiles)if(!id||p.id===id)Object.assign(p,{ms:0,ping:0,viaRelay:false,onlyDirect:false,omitted:0,directProblem:'',tested:0,passed:0,problem:'',issues:null});
  if(modal.open)modal.close();
  render();
 }
 try{
  const headers={'X-Beam2PK':'1','Content-Type':'application/json'};
  if(tunTrial)headers['X-Beam2PK-Progress']='1';
  const res=await panelFetch(action?'/api/action':'/api/state',action?{method:'POST',signal:checking?.signal||reading?.signal,headers,body:JSON.stringify({action,id,revision:state.revision,...extra})}:{});
  if(tunTrial&&res.headers.get('X-Beam2PK-Trial')==='tun'){
   tunUntil=Date.now()+35000;
   gateway();syncClock();
   toast('TUN включён на этом устройстве. Проверьте сайт.');
  }
  const data=await res.json();
  if(!res.ok||data.error){
   if(data.state){state=data.state;s=state.current;received=Date.now();expire();render()}
   if(!state){$('#probeState').hidden=false;$('#probeState').textContent=data.error}
   feedback(data.error);return
  }
  if(data.preview){if(modal.open)preview(data);return}
  if(action==='commit'){draftID='';action='import'}
  state=data;s=data.current;received=Date.now();expire();
  if(modal.open)modal.close();
  if(['activate','import','delete'].includes(action)){$('#query').value='';order='original';filter='all'}
  if(['activate','import'].includes(action))location.hash='home';
  render();
  if(action==='check')toast(s.notice||('Список обновлён · '+s.profiles.length+' проф. · '+s.format));
  if(action==='autoStart'&&state.proxy.running){filter='all';$('#query').value='';location.hash='home'}
  if(['start','autoStart','recheck'].includes(action))toast(state.proxy.confirmed?('Доступ подтверждён · '+selected().name):(s.notice||state.proxy.message||'Прокси остановлен'));
  if(action==='trial')toast(state.proxy.message);
  if(action==='homeStart')toast(state.proxy.home?'Домашний VPN включён':s.notice||state.proxy.message||'VPN не включён');
  if(action==='networkStart')toast(networkActive()?('VPN включён · '+coverage(state.proxy.network,state.proxy.tunClient)):state.proxy.message||'Проверьте статус VPN');
  if(action==='tunStart')toast(state.proxy.tunClient?'TUN включён. Можно закрыть вкладку.':state.proxy.message||'TUN не включён');
  if(action==='stop')toast(state.proxy.message||'Локальный прокси остановлен');
  if(action==='update')toast(data.warning||'Обновление запрошено. После перезапуска откройте панель заново.');
  if(action==='engine')toast(s.nativeXray?'Xray · без промежуточного узла':'Выбрано ядро Mihomo');
  if(action==='routing')toast('Маршрутизация · '+routeMode());
  if(action==='probeDirect')toast(s.notice||('Без резерва ответили '+s.profiles.filter(v=>v.ms).length+' из '+s.profiles.length));
  if(action==='probe'){
   const p=s.profiles.find(p=>p.id===id);
   toast(s.notice||(p?(p.ms?p.name+' · '+measurement(p):explain(p)||'Нет ответа') :('Ответили '+s.profiles.filter(v=>v.ms).length+' из '+s.profiles.length+' профилей')));
  }
  if(action==='import')toast('Добавлено профилей — '+s.profiles.length+(s.skipped?' · пропущено '+s.skipped:''));
  if(action==='relay')toast(s.relay?'Резервный узел · '+relayLabel():'Резервный маршрут отключён');
  if(action==='delete')toast('Подписка удалена из панели');
  if(data.warning)toast(data.warning);
 }catch(e){
  if(checking){
   try{
    const res=await panelFetch('/api/state');
    if(res.ok){state=await res.json();s=state.current;received=Date.now();expire()}
   }catch{state.proxy.confirmed=false}
  }
  feedback(e.name==='AbortError'?'Проверка отменена':action==='update'?'Связь с панелью прервана. После перезапуска проверьте версию в диагностике.':'Не удалось получить ответ панели. Обновите страницу.')}
 finally{
  busy=false;reading=null;operation='';
  if(checking){checking=null;render()}
  if(form){
   form.querySelectorAll('[type=submit]').forEach(b=>b.disabled=false);
   form.querySelector('.primary').textContent='Добавить';
   if($('#confirmImport'))$('#confirmImport').textContent='Сохранить подписку';
  }
 }
}
let diagnosticReport='',snapshot=false,updateAllowed=false;
function speed(bps){
 if(!Number.isFinite(bps)||bps<0)return '—';
 const scale=bps>=1e9?1e9:bps>0&&bps<1e6?1000:1e6;
 return (bps/scale).toLocaleString('ru-RU',{maximumFractionDigits:2})+(scale===1e9?' Гбит/с':scale===1000?' Кбит/с':' Мбит/с');
}
function historyList(events){
 return '<section class="history"><h3>История подключения</h3>'+(events?.length?
  '<ol>'+events.slice(0,16).map(item=>'<li><time>'+stamp(item.at)+'</time><span>'+esc(item.message)+'</span></li>').join('')+'</ol>':
  '<small>Событий пока нет.</small>')+'</section>';
}
function updateBox(d){
 if(!state.router||!d.update)return '';
 const blocked=d.running||state.proxy.running||state.proxy.retryAt;
 updateAllowed=d.update.available===true&&!blocked;
 return '<section class="release"><h3>Beam2PK · '+esc(d.version)+'</h3>'+
  '<p class="copy">'+esc(d.update.message||'Обновление не настроено.')+'</p>'+
  (updateAllowed?button('showUpdate',icon('refresh',16)+'Обновить панель','wide'):
   blocked&&d.update.available?'<small>Перед установкой остановите VPN или прокси и отмените повторы.</small>':'')+'</section>';
}
async function diagnose(){
 if(snapshot)return;
 snapshot=true;
 diagnosticReport='';
 updateAllowed=false;
 const pane=$('#diagnostics');
 pane.innerHTML='<p class="copy">Проверяем локальные файлы…</p>';
 $('#note').textContent='Сводка обновляется вручную. Показания отражают нагрузку во время замера.';
 try{
  const res=await panelFetch('/api/diagnostics');
  const d=await res.json();
  if(!res.ok)throw Error(d.error);
  // A manual snapshot can reveal a stop or reconnect from another device.
  if(!busy&&!modal.open&&page==='diag'&&state.router&&(!!d.running!==state.proxy.running||d.running&&d.since!==state.proxy.since))await request();
  const mib=kib=>(kib/1024).toLocaleString('ru-RU',{maximumFractionDigits:1})+' МиБ';
  const ram=(d.ram/1048576).toFixed(1).replace('.',',')+' МиБ';
  const mode=d.home?.network;
  const cards=[
   d.memory?.panel?['Панель',mib(d.memory.panel),'Оперативная память процесса Beam2PK (RSS)']:['Память Go',ram,'Оценка памяти панели без браузера и ядра'],
   ['Ядро '+(d.engine==='Xray'?'Xray':'Mihomo'),d.running?d.home?'VPN включён':'Прокси запущен':d.core?'Файл найден':'Нет файла',d.core?d.memory?.core?'Занимает '+mib(d.memory.core):'Проверки и локальный прокси':'Поместите ядро рядом с Beam2PK'],
   ['Профили и узлы',(d.profiles??0)+' / '+(d.nodes??0),'В выбранной подписке, без повторов узлов'],
   ['Ответили через VLESS',d.passed+d.failed?d.passed+' из '+(d.passed+d.failed):'Нет замеров','За последние 2 минуты, по запросу']
  ];
  if(state.router){
   const m=d.memory,used=m?.known&&m.total>0&&Number.isFinite(m.available)?Math.round(100*(m.total-m.available)/m.total):null;
   const cpu=Number.isFinite(d.cpu)&&d.cpu>=0?Math.round(d.cpu*10)/10:null;
   const source=d.speedSource==='WAN'?'WAN':'TUN',traffic=source==='WAN'?'Весь интернет дома':'Трафик VPN';
   cards.unshift(
    ['Процессор',cpu===null?'—':cpu.toLocaleString('ru-RU')+' %','Нагрузка роутера',cpu],
    ['Память',used===null?'—':used+' %',used===null?'Нет данных':mib(m.available)+' доступно',used],
    ['Приём · '+source,speed(d.downloadBps),Number.isFinite(d.downloadBps)?traffic:'Нет данных',null,'down'],
    ['Отдача · '+source,speed(d.uploadBps),Number.isFinite(d.uploadBps)?traffic:'Нет данных',null,'up']);
  }
  const facts=[
   [d.home?'Доступ через VPN':'VPN через прокси',!d.running?'Выключен':d.confirmed?'HTTPS 204 · '+(d.viaRelay?'через посредника':'без посредника'):'Нужна проверка'],['Последний успех в сессии',stamp(d.checked)],['Версия','Beam2PK '+d.version],['Платформа',d.os+' · '+d.arch],
   ['Время работы',Math.floor(d.uptime/3600)+' ч '+Math.floor(d.uptime/60)%60+' мин'],
   ['Всего подписок',d.subscriptions],['Файлы профилей',!d.saved?'Нет импортированных':d.files?'На месте':'Нужна повторная загрузка']
  ];
  if(!state.router)facts.push(['Системный прокси и TUN','Не управляются панелью']);
  if(d.home)facts.unshift(mode?[modeName(mode.mode)+' · IPv4',coverage(mode)]:d.home.tunClient?['TUN · IPv4','Одно устройство']:['Домашняя сеть','TProxy · IPv4'],['Время подключения',duration(d.since,d.time),true],['Пакеты TCP / UDP',d.home.counted?d.home.tcp+' / '+d.home.udp:'Нет данных'],['Защита',stamp(d.home.checked)]);
  if(d.memory){
   const m=d.memory;
   facts.unshift(['Память '+(d.engine==='Xray'?'Xray':'Mihomo')+' (RSS)',m.core?mib(m.core):d.running?'Нет данных':'Ядро остановлено'],
    ['Свободно на роутере',m.known?mib(m.available)+(m.total?' из '+mib(m.total):''):'Нет данных'],
    ['Проверка узлов',m.workers===1?'По одному':'До '+m.workers+' одновременно'],
    ['При следующем запуске',m.low?'Недостаточно памяти':'Цель памяти ядра · '+m.heapMiB+' МиБ']);
  }
  if(mode)facts.push(['Маршрутизация',modeTitle(mode)],['Автоповтор',mode.reconnect?'Включён':'Выключен']);
  else if(state.profileRouting&&d.home)facts.push(['Маршрутизация',s?.nativeXray?'Настройки подписки Xray':'Внешние подключения через VPN']);
  if(d.engine==='Xray'&&!state.router)facts.push(['Геобазы Xray',d.geo==='error'?'Ошибка проверки':(d.geo==='provider'?'Проверены · из подписки':'Штатные')+(s.providerRules?' · правила подписки':' · правила подписки выключены')]);
 diagnosticReport=[...cards,...facts].map(([label,value])=>label+' — '+value).join('\n');
  pane.innerHTML='<div class="diaghead"><span class="muted">'+stamp(d.time)+'</span>'+button('reloadDiag',icon('refresh',16)+'Обновить')+'</div>'+
   '<div class="overview '+(state.router?'router':'')+'">'+cards.map(([label,value,hint,percent,pic])=>'<article><div>'+(pic?icon(pic,16):'')+esc(label)+'</div><b>'+esc(value)+'</b><small>'+esc(hint)+'</small>'+(Number.isFinite(percent)?'<progress aria-label="'+esc(label)+'" max="100" value="'+percent+'"></progress>':'')+'</article>').join('')+'</div>'+
   (state.router?historyList(d.history)+updateBox(d):'')+
   '<div class="facts">'+facts.map(([label,value,clock])=>'<div class="fact"><span>'+label+'</span><b'+(clock?' data-vpn-time':'')+'>'+esc(value)+'</b></div>').join('')+'</div>'+
   button('report','Отчёт без личных данных','wide')+
   (protectedPanel?'<a class="wide passwordLink" href="/password">'+icon('key',16)+'Сменить пароль панели</a>':'');
 }catch(e){pane.innerHTML='<p class="copy">Не удалось получить сводку. Дождитесь окончания других операций и попробуйте снова.</p>'+button('reloadDiag','Повторить')}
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
function setupPlan(){
 const panel=$('#sharePlan');
 panel.innerHTML='<h3 id="planTitle">Маршрутизация на втором роутере</h3>'+
  '<p class="copy">Выберите инструкцию. Примените настройки на втором роутере. Повторно выпускать ключ не нужно.</p>'+
  '<div class="segments" role="radiogroup" aria-labelledby="planTitle">'+
  '<label><input type="radio" name="plan" value="tunnel"><span>Всё через WireGuard</span></label>'+
  '<label><input type="radio" name="plan" value="local"><span>РФ через местного провайдера</span></label></div>'+
  '<div id="planGuide"></div>';
 for(const radio of panel.querySelectorAll('input[name=plan]')){
  radio.checked=plan.local===(radio.value==='local');
  radio.onchange=()=>{
   plan.local=radio.value==='local';
   if(plan.local&&!plan.list&&!plan.loading)loadRoutes();else showPlan();
  };
 }
 showPlan();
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
  guide.innerHTML='<p class="copy">Весь внешний трафик IPv4 пойдёт через туннель. Дальше действуют правила роутера с Beam2PK.</p>'+wireguardSteps+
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
async function loadShare(notice=''){
 const pane=$('#share');
 if(!pane||!sharing())return;
 const body=document.createElement('div');
 body.innerHTML='<p role="status" class="copy">Проверяем WireGuard…</p>';
 pane.replaceChildren(body);
 const reload=button('reloadShare',icon('refresh',16)+'Обновить');
 try{
  const res=await panelFetch('/api/share',{cache:'no-store',credentials:'same-origin'});
  const d=await res.json();
  if(!res.ok||d.error)throw Error();
  if(!body.isConnected)return;
  const ready=d.enabled&&d.ready,connected=d.active&&d.connected;
  const status=!d.enabled?'Выключен':!ready?'Сервер недоступен':connected?'Подключён':d.active?'Ожидаем подключения':'Готов к настройке';
  const remote=d.endpoint?esc(d.endpoint)+(d.port?':'+esc(d.port):''):'Не указан';
  const handshake=d.lastHandshake?stamp(d.lastHandshake):'Ещё не было';
  const form='<form id="shareForm"><label for="endpoint">Внешний адрес этого роутера</label>'+
   '<input id="endpoint" placeholder="router.example.org" value="'+esc(d.endpoint)+'" required maxlength="253" spellcheck="false" autocapitalize="off" autocomplete="off">'+
   '<small>Домен или публичный IPv4 без порта. Порт UDP '+esc(d.port)+' добавится автоматически.</small>'+
   '<p class="keyNote">'+icon('key',18)+'<span>Файл выдаётся один раз для одного клиента. Храните закрытый ключ в безопасном месте.</span></p>'+
   '<button class="primary" type="submit">'+icon('down')+'Создать и скачать beam2pk.conf</button></form>';
  const revoke='<p class="copy">Файл с закрытым ключом уже выдан. Если файл потерян, отзовите доступ и создайте новый.</p>'+button('askRevoke','Отозвать доступ','danger');
  const fact=(label,value)=>'<div class="fact"><span>'+label+'</span><b>'+value+'</b></div>';
  body.innerHTML='<article class="panel"><div class="flex"><div class="grow"><h2>Подключение по WireGuard</h2><div class="netStatus '+(ready&&(!d.active||connected)?'good':'mid')+'"><i class="dot"></i>WireGuard · '+status+'</div></div>'+reload+'</div>'+
   (d.message?'<p class="copy">'+esc(d.message)+'</p>':'')+
   fact('Выход сервера',d.viaVPN?'<span class="good">Через VPN</span>':'Напрямую через провайдера')+
   (d.active?fact('Адрес сервера',remote)+fact('IP клиента',esc(d.address)||'—')+fact('Последнее рукопожатие',handshake):'')+
   '<p class="copy">Для выхода через VPN включите TUN для всего дома. В режиме TProxy, при выборе части устройств или при сбое VPN выход будет напрямую с IP провайдера. У клиента нет доступа к устройствам домашней сети.</p>'+
   '<div id="shareNotice" role="status" class="mid">'+esc(notice)+'</div>'+
   (d.active?revoke:ready?form:'')+'</article>'+
   (ready?'<article class="panel" id="sharePlan"></article>':'<article class="panel"><h3>Как подключить устройство</h3>'+wireguardSteps+'</article>');
  if(ready)setupPlan();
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
 $('#shareNotice').textContent=create?'Готовим файл…':'Отзываем доступ…';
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
   if(data.error)notice=data.error;else toast('Доступ клиента отозван');
  }
 }catch{notice='Не удалось подтвердить результат. Проверьте статус WireGuard и загрузки браузера.'}
 finally{
  busy=false;
  if(page==='share')loadShare(notice);
  else if(notice)toast(notice);
 }
}
function render(){
 if(!state)return;
 if(state.router)$('#place').textContent='На роутере';
 page=location.hash.slice(1);
 shareTab();
 if(!['home','stars','subs','diag'].includes(page)&&!(page==='share'&&sharing()))page='home';
 $('h1').textContent={home:'Главная',stars:'Избранное',subs:'Подписки',diag:'Диагностика',share:'Раздача'}[page];
 document.querySelectorAll('nav a').forEach(el=>el.classList.toggle('active',el.hash==='#'+page));
 $('#version').textContent='Beam2PK '+state.version;
 $('#count').textContent=state.library.length;
 $('#nstar').textContent=s?s.profiles.filter(p=>p.favorite).length:0;
 $('#library').hidden=page!=='subs';$('#summary').hidden=$('#catalog').hidden=page==='subs'||page==='diag'||page==='share';
 $('#diagnostics').hidden=page!=='diag';
 gateway();syncClock();proxyBar();probeInfo();
 sharePage();
 if(page==='diag'){if(!$('#diagnostics').hasChildNodes())diagnose();return}
 $('#diagnostics').replaceChildren();updateAllowed=false;
 if(page==='share')return;
 if(!s){
  $('#library').hidden=false;
  $('#summary').hidden=$('#catalog').hidden=true;
  $('#summary').replaceChildren();$('#profiles').replaceChildren();
  $('#library').innerHTML='<div class="emptyLibrary">'+icon('box',36)+'<h2>Подписок пока нет</h2><p class="copy">Добавьте ссылку, файл или текст со списком профилей.</p>'+'<small>Поддерживаются ссылки HTTPS, списки VLESS, Base64, YAML и Xray JSON.</small>'+'</div>';
  $('#note').textContent='';return;
 }
 if(page==='subs'){
  $('#library').innerHTML=state.library.map(v=>'<div class="box"><div class="avatar">'+(icon('box',25))+'</div><div class="grow"><h3>'+esc(v.title)+'</h3><small>'+esc(v.format)+' · '+v.count+' проф. · '+statuses[v.status]+'</small></div>'+button('activate',v.id===s.id?'Открыть':'Выбрать',v.id===s.id?'chosen':'',v.id)+button('delete',icon('trash',15)+'Удалить','danger',v.id)+'</div>').join('');
  $('#note').textContent='Удаление из панели не отменяет тариф и не удаляет устройство в кабинете провайдера.';return
 }
 const disabled=s.status==='disabled';
 const p=s.profiles.find(p=>p.id===s.selected);
 const days=Math.max(0,Math.ceil((s.expires*1000-Date.now())/86400000));
 const remaining=new Intl.PluralRules('ru').select(days);
 const unit={one:'день',few:'дня',many:'дней'}[remaining]||'дней';
 const bar=s.total||s.used||s.expires?'<div class="metertext"><span>'+(s.expires?'Осталось <b>'+days+' '+unit+'</b>':'Трафик')+'</span><span>'+(s.used||s.total?'<b>'+gb(s.used)+'</b>'+(s.total?' / '+gb(s.total):''):'')+'</span></div>'+(s.total?'<progress aria-label="Использованный трафик" value="'+s.used+'" max="'+s.total+'"></progress>':''):'';
 const live=state.proxy.running;
 const label=live?(checking?'Проверяем доступ…':confirmed()?(state.router&&!gatewayRunning()?'Прокси проверен':'VPN подтверждён'):'Нужна проверка'):p?.tested?(p.ms?'Проверка пройдена':'Проверка не прошла'):statuses[s.status];
 const status='<button class="status '+((live?confirmed():p?.ms)?'':p?.problem||['unknown','revoked','expired'].includes(s.status)?'bad':'neutral')+'" data-do="access"><span class="dot"></span>'+label+'</button>';
 const controls=['trial','tunStart','networkStart'].includes(operation)||state.proxy.retryAt?'':gatewayRunning()?button('recheck',icon('bolt',16)+'Проверить VPN','',s.selected):live?button('stop',icon('power',16)+'Остановить','danger'):
  state.probe?'<div class="launch">'+button('autoStart',icon('bolt',16)+(operation==='autoStart'?'Подбираем…':state.router?'Подобрать узел':'Подключить автоматически'),state.router&&!state.localOnly?'':'primary')+button('start',icon('power',16)+(operation==='start'?'Подключаем…':state.router?'Локальный прокси':'Подключить'),state.router?'':'primary',s.selected)+'</div>' :button('access',icon('shield',16)+'Подробнее');
 $('#summary').innerHTML='<div class="panel"><div class="subline"><div class="avatar">'+(icon('box',26))+'</div><div class="grow"><h2 class="title">'+esc(s.title)+'<span class="badge">'+(esc(s.format))+'</span></h2><small>'+(s.expires?'До '+dates(s.expires):'Обновлено '+dates(s.updated))+' · '+s.profiles.length+' проф.</small></div><div class="subactions">'+(!disabled&&s.kind!=='local'?square('check','refresh','Обновить подписку'):'')+square('access','more','Данные подписки')+'</div></div>'+bar+
 '<div class="footline"><div class="flex">'+status+'<span class="muted">'+(live?(state.proxy.automatic?'Авто':'Вручную'):'Выбран профиль')+' · '+esc(p?.name)+'</span></div>'+controls+'</div></div>';
 const auto=$('#summary [data-do=autoStart]');
 if(auto)auto.title=state.router&&!s.nativeXray?'Проверить подписку и запустить первый рабочий узел. Полный замер не требуется.':'Проверить всю подписку и подключить самый быстрый рабочий профиль. Приоритет у маршрутов без посредника.';
 $('#summary').querySelectorAll('.launch button').forEach(b=>b.disabled=!!checking);
 $('#measure').hidden=live||!!state.proxy.retryAt;
 $('#summary .title').parentElement.querySelector('small').append(s.nativeXray?' · Xray':' · Mihomo');
 if(!s.nativeXray&&s.relay)$('#summary .title').parentElement.querySelector('small').append(' · Резерв · '+relayLabel());
 if(live)$('#summary [data-do=check]')?.remove();
 if(!live)$('#summary .subactions').insertAdjacentHTML('beforeend',square('delete','trash','Удалить подписку',s.id));
 $('#measure').disabled=!!checking||!state.probe;$('#measure').title='Проверить все профили подписки через VLESS';
 $('#measure').dataset.do='probe';
 $('#measure').lastChild.textContent=checking?'Проверяем…':state.router?'Замерить все':'Пинг всех';
 $('#note').textContent='HTTPS — время запроса через VLESS до ответа 204. Знак ≈ показывает оценку по формуле INCY Ping (HTTPS ÷ 3,3). Результат действует 2 минуты. '+(state.router?'Общий замер ждёт до 3 секунд на узел. Чтобы проверить один профиль, нажмите на задержку.':'Для группы показан лучший результат за один замер. Автоподбор проверяет всю подписку, сначала без посредника.')+(s.skipped?' Пропущено несовместимых записей — '+s.skipped+'.':'');
 list();
}
function list(){
 if(!s)return;
 const q=$('#query').value.trim().toLowerCase();
 const base=s.profiles.filter(p=>(page!=='stars'||p.favorite)&&[p.name,p.network,p.security,p.country,'vless'].join(' ').toLowerCase().includes(q));
 const good=base.filter(p=>p.ms>0);
 const failed=base.filter(p=>p.problem);
 const pending=base.filter(p=>!p.ms&&!p.problem);
 const groups={all:base,good,failed,pending};
 const results=$('#results');
 results.hidden=!(good.length||failed.length);
 if(!groups[filter]?.length)filter='all';
 const arr=groups[filter];
 const best=state.proxy.running?null:good.reduce((prev,p)=>!prev||bySpeed(p,prev)<0?p:prev,null);
 results.innerHTML='<div class="filters">'+[['all','Все'],['good','Доступны'],['failed','Сбой'],['pending','Без замера']].filter(([k])=>groups[k].length).map(([k,t])=>button('filter',t+' '+groups[k].length,filter===k?'chosen':'',k)).join('')+'</div>'+
  (best&&best.id!==s.selected?button('fastest',icon('bolt',14)+'<span>Выбрать · '+esc(best.name)+' · '+pingText(best)+'</span>','quick',best.id):'');
 if(order==='abc')arr.sort((a,b)=>a.name.localeCompare(b.name,'ru',{numeric:true}));
 if(order==='ms')arr.sort((a,b)=>(a.ms||Infinity)-(b.ms||Infinity));
 $('#amount').textContent=arr.length;
 $('#sort').classList.toggle('chosen',order!=='original');
 $('#profiles').innerHTML=arr.map(p=>{
  const active=p.id===s.selected;
  const meta=p.members>1?'VLESS · '+(p.tested&&!p.session?p.passed+' из ':'')+p.members+' узл. · JSON':'VLESS · '+p.network+' · '+p.security;
  const lat=p.ms?'<span class="dot '+((state.router?p.ms<450:p.ping<150)?'good':(state.router?p.ms<950:p.ping<300)?'mid':'bad')+'"></span><span class="timings">'+pingText(p)+(state.router?'<small>INCY '+estimate(p)+'</small>':'<small>HTTPS '+p.ms+' мс</small>')+'</span>':p.problem?reasons[p.problem]||'Ошибка':state.probe&&!checking?icon('bolt',16):'—';
  const title=p.ms?measurement(p)+' · '+routeLabel(p)+(p.viaRelay&&p.directProblem?' · Без резерва — '+(reasons[p.directProblem]||'нет ответа'):''):explain(p)||(state.probe?'Проверить через VLESS':'Недоступно');
  return '<div class="row '+(active?'active':'')+'"><button class="profile" data-do="select" data-id="'+p.id+'" aria-pressed="'+active+'" '+(s.status==='disabled'?'disabled':'')+'>'+flag(p.country)+'<span>'+esc(p.name)+'<small>'+esc(meta)+(p.onlyDirect&&!s.nativeXray?' · Без резерва':'')+(p.omitted?' · Пропусков в правилах — '+p.omitted:'')+(p.viaRelay?' · <span class="via">'+esc(routeLabel(p))+'</span>':'')+'</small>'+(p.problem?'<small class="reason">'+esc(title)+'</small>':'')+'</span></button>'+
  '<button class="latency '+(p.problem?'fail':'')+'" data-do="probe" data-id="'+p.id+'" title="'+esc(title)+'" aria-label="'+esc(title)+' · '+esc(p.name)+'" '+(!checking&&(state.probe)?'':'disabled')+'>'+lat+'</button>'+
  '<button class="star '+(p.favorite?'fav':'')+'" data-do="favorite" data-id="'+p.id+'" aria-label="'+(p.favorite?'Убрать из избранного':'В избранное')+'" aria-pressed="'+p.favorite+'" '+(s.status==='disabled'?'disabled':'')+'>'+icon('star',18,p.favorite)+'</button><span class="circle" aria-hidden="true" data-do="select" data-id="'+p.id+'">'+(active?icon('check',14):'')+'</span></div>';
 }).join('')||'<p class="empty">'+(q?'Профили не найдены':'Нажмите звезду рядом с профилем на главной')+'</p>';
}
function access(){
 const password=protectedPanel?'<a class="wide passwordLink" href="/password">'+icon('key',16)+'Сменить пароль панели</a>':'';
 if(!s){if(password)show('Доступ',password+button('close','Закрыть','wide'));else add();return}
 const off=s.status==='disabled';
 const detail={unknown:'Свежей проверки нет. Список сохранён, пинг недоступен.',revoked:'Проверка отклонена. Подключение недоступно, прошлые задержки очищены.',local:'Профили прочитаны из текста. У такого источника нет адреса для проверки выдачи.',unverified:'Список получен. Это не подтверждает, что устройство авторизовано или трафик проходит через VPN.',expired:'Срок подписки закончился.',disabled:'Подписка отключена только в панели. Копия профилей сохранена.'};
 let html=password+'<h3>'+esc(s.title)+' · '+statuses[s.status]+'</h3><p class="copy">'+esc(s.notice||detail[s.status])+'</p><p class="copy">Обновление · '+stamp(s.updated)+'<br>Проверка · '+stamp(s.checked)+(s.interval?'<br>Интервал провайдера · '+s.interval+' ч':'')+'<br>Пропущено · '+s.skipped+' · Повторов · '+s.duplicates+'</p>';
 if(state.profileRouting)html+='<h3>Маршрутизация</h3><p class="copy">'+(networkActive()?esc(modeTitle(state.proxy.network)+' · '+coverage(state.proxy.network,state.proxy.tunClient)):networkReady()&&!state.proxy.running?'Выберите режим при включении VPN.':homePolicy())+'</p>';
 if(state.proxy.running){
  show(confirmed()?'VPN подтверждён':'Нужна проверка',html+'<p class="copy">'+esc(routeLabel(state.proxy))+'<br>Последний успех · '+stamp(state.proxy.checked)+'</p>'+button('recheck','Проверить подключение','wide',s.selected)+button('stop',gatewayRunning()?'Выключить VPN':'Остановить прокси','wide danger'));return;
 }
 if(state.probe){
  const p=selected();
  html+='<p class="copy">'+esc(p.name)+' · '+(p.ms?measurement(p)+' · ответ 204 через VLESS':explain(p)||'Нет свежего замера')+'<br>Проверка узла не подтверждает регистрацию в кабинете провайдера.</p>'+button('probe','Проверить доступ','wide',p.id);
 }
 if(!state.router&&!off&&s.kind==='url'&&s.format==='Xray JSON'){
  html+='<h3>Ядро подключения</h3><p class="copy">Xray использует параметры VLESS из исходного JSON. Проверка и подключение идут без резервного сервера. Настройки Mihomo сохраняются.</p>'+
   button('engine','Mihomo','wide'+(!s.nativeXray?' chosen':''),'mihomo')+
   (s.hasXray?button('engine','Xray · без посредника','wide'+(s.nativeXray?' chosen':''),'xray'):'<p class="copy">Установите Xray рядом с Beam2PK.</p>');
 }
 if(state.probe&&s.relay&&!s.nativeXray)html+=button('probeDirect','Проверить все без резерва','wide');
 if(!off&&!state.router&&s.nativeXray){
  html+='<h3>Маршрутизация Xray</h3><p class="copy">Режим «Правила подписки» разрешает DNS провайдера и прямые соединения по его правилам. Сайты могут увидеть ваш обычный IP. Используйте только для доверенной подписки.</p>'+
   button('routing','Всё через VPN','wide'+(!s.providerRules?' chosen':''),'vpn')+
   button('routing','Правила подписки','wide'+(s.providerRules?' chosen':''),'provider')+
   '<p class="copy">Панель заменяет входы и фоновый балансировщик, проверяет узлы по запросу. Несовместимые правила и отсутствующие геометки пропускаются. Проверка HTTPS всегда идёт через VLESS. Источник геобаз указан в диагностике.</p>';
 }else if(!off&&!state.router){
  html+='<h3>Маршрутизация</h3><p class="copy">Только для приложений с локальным прокси. В раздельном режиме российские домены, известные IP РФ и локальные адреса идут напрямую. Российские сайты увидят ваш обычный IP. Остальное идёт через профиль. Панель использует свои правила.</p>'+
   button('routing','Всё через VPN','wide'+(!s.splitRU?' chosen':''),'vpn')+button('routing','РФ и LAN напрямую','wide'+(s.splitRU?' chosen':''),'ru');
 }
 if(!state.router&&!off&&!s.nativeXray&&s.profiles.some(p=>p.relayEligible)){
  html+='<h3>Резервный маршрут</h3><p class="copy">Если профиль не отвечает, подключаться к нему через другой сервер этой подписки. Выбранный профиль остаётся выходом. Промежуточный узел видит адрес выхода. Задержка и расход трафика могут вырасти.</p>'+
   '<label>Промежуточный узел<select id="entryNode"><option value="">Не использовать</option>'+s.profiles.filter(p=>p.relayEligible).map(p=>'<option value="'+esc(p.id)+'" '+(p.id===s.relay?'selected':'')+'>'+esc(p.name)+'</option>').join('')+'</select></label>'+button('saveRelay','Сохранить маршрут','wide');
 }
 if(!off&&s.kind==='url'){
  html+='<p class="copy">Формат · '+esc(s.format)+'<br>ID устройства (HWID) · '+(s.hasHWID?'отправляется провайдеру':'не отправляется')+'</p>';
  html+='<p class="copy">Обновление повторно запросит подписку с сохранёнными заголовками. Провайдер может зарегистрировать устройство.</p>'+button('check','Обновить подписку','wide primary');
  if(!s.nativeXray&&(s.xrayJSON||s.format!=='Xray JSON')){
   html+='<p class="copy">'+(s.xrayJSON?'Обновления используют /json. При возврате к исходной ссылке состав профилей может измениться.':'Если провайдер поддерживает /json, можно получить группы узлов. Профилей может стать меньше, так как одна группа занимает одну строку.')+'</p>'+button('check',s.xrayJSON?'Вернуть исходный формат':'Загрузить Xray JSON','wide',s.xrayJSON?'original':'json');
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
 '<section id="fromText" hidden><label>VLESS, Base64, Mihomo YAML или Xray JSON<textarea spellcheck="false" name="text" placeholder="vless://…"></textarea></label><label>Загрузить с ПК до 5 МБ<input type="file" id="file"></label></section>'+
 '<label>Название <span class="muted">· необязательно</span><input name="name" maxlength="90" placeholder="Из подписки"></label>'+
 '<p class="copy">'+(state.router?'Данные сохранятся на флешке роутера':'Данные сохранятся на этом ПК')+' без шифрования. VPN включается отдельно.</p>'+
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
 panel.innerHTML='<div class="reviewTitle"><h3>'+esc(data.title)+'</h3><span class="badge">'+esc(data.format)+'</span></div>'+
  '<div class="stats">'+stats.map(([label,n])=>'<div><b>'+n+'</b><small>'+label+'</small></div>').join('')+'</div>'+
  '<div class="reviewList" tabindex="0">'+data.profiles.map(p=>'<div>'+flag(p.country)+'<span class="grow">'+esc(p.name)+'<small>VLESS · '+esc(p.network)+' · '+esc(p.security)+'</small></span>'+(p.members>1?'<span class="badge">'+p.members+' узл.</span>':'')+'</div>').join('')+'</div>'+
  (data.profiles.some(p=>p.members>1)?'<p class="copy">Один профиль может включать несколько узлов. Общие узлы учитываются один раз.</p>':'')+
  (data.format==='Base64'&&(data.skipped||data.duplicates)?'<p class="copy">Часть записей пропущена. Если провайдер поддерживает /json, вернитесь к вводу и выберите «Запросить группы Xray JSON».</p>':'')+
  (data.expires?'<p class="copy">Срок действия до '+dates(data.expires)+'</p>':'')+
  '<p class="copy">'+(state.router?'Данные сохранятся на флешке роутера без шифрования. Трафик устройств не изменится.':'После подтверждения данные сохранятся на этом ПК без шифрования. VPN не запустится.')+'</p>'+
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
  el.textContent='Останавливаем…';
  panelFetch('/api/trial-stop',{method:'POST',headers:{'X-Beam2PK':'1','Content-Type':'application/json'},body:'{}'}).then(r=>{if(!r.ok)throw Error()}).catch(()=>toast('Команда не дошла. Действует таймер роутера.'));
 }else checking?.abort();
 return
}
 if(el?.dataset.do==='close'&&reading){reading.abort();modal.close();return}
 if(!el||busy||!state)return;
 const {do:act,id}=el.dataset;
 if(state.proxy.retryAt&&!['stop','refreshHome','close','reloadDiag','reloadShare','askRevoke','revokeShare'].includes(act)){toast('Сначала отмените переподключение.');return}
 if(state.proxy.running&&act==='activate'&&id===s.id){location.hash='home';return}
 if(state.proxy.running&&act==='delete'&&id===s.id){toast('Остановите прокси перед удалением активной подписки.');return}
 if(state.proxy.running&&['autoStart','probe','probeDirect','routing','engine','activate','select','fastest','add','check'].includes(act)){
  toast(gatewayRunning()?'Для этого действия сначала выключите VPN.':'Для этого действия сначала остановите прокси.');return;
 }
 switch(act){
 case 'reloadShare':loadShare();break;
 case 'askRevoke':
  if(sharing()&&page==='share')show('Отозвать доступ клиента?', '<p class="copy">Подключение WireGuard прервётся. Старый файл больше не подойдёт. Если у клиента настроено резервное подключение, он сможет выйти через него.</p>'+
   button('revokeShare','Отозвать доступ','wide danger')+button('close','Отмена','wide'));
  break;
 case 'revokeShare':
  if(modal.open&&page==='share'&&sharing()){modal.close();changeShare({action:'revoke'})}
  break;
 case 'configureNetwork':networkSettings();break;
 case 'listDevices':networkSettings(true);break;
 case 'editNetwork':if(networkDraft?.options)editNetwork(networkDraft.options);break;
 case 'confirmNetwork':startNetwork();break;
 case 'refreshHome':request();break;
 case 'showHome':
  if(!s||!selected()||!state.router||state.localOnly||!state.probe)break;
  show('Включить VPN для дома?', '<h3>'+esc(selected().name)+'</h3>'+
    '<p class="copy">Все устройства домашнего Wi-Fi и проводной сети будут использовать выбранный профиль без ограничения по времени. При переключении возможен короткий обрыв.</p>'+
    '<p class="copy">'+homePolicy()+' При сбое новые подключения пойдут через провайдера с обычным IP.</p>'+
    '<label class="deviceOpt"><input type="checkbox" id="reconnect" checked><span>Автопереподключение<small>После восстановления связи повторить подключение в выбранном профиле. До пяти попыток. Ручное выключение отменяет повторы.</small></span></label>'+
    button('runHome','Включить VPN','wide primary')+button('close','Отмена','wide'));
  break;
 case 'runHome':request('homeStart',s.selected,{text:'br0-home',reconnect:$('#reconnect').checked});break;
 case 'showTUN':
  if(!canTryTUN()||state.proxy.running)break;
  show('Проверить TUN на этом устройстве?', '<h3>'+esc(selected().name)+'</h3>'+
    '<p class="copy">Только на этом устройстве и только на 35 секунд. Оставьте вкладку открытой. Используются правила профиля Xray.</p>'+
    '<p class="copy">Трафик TCP и UDP по IPv4 пойдёт по правилам профиля. Локальная сеть и DNS роутера останутся напрямую. Для внешнего DNS на порту 53 используются резолверы профиля, если они заданы.</p>'+
    '<p class="copy">При сбое TUN отключится. Новые соединения пойдут с IP провайдера. Для повторного подключения включите TUN вручную.</p>'+
    button('runTUN','Короткий тест · 35 с','wide primary')+button('close','Отмена','wide'));
  break;
 case 'runTUN':if(canTryTUN()&&!state.proxy.running)request('trial',s.selected,{text:'client-tun-35s'});break;
 case 'showTrial':
  if(location.protocol==='https:'){
   show('Проверить VPN на 35 секунд?', '<h3>'+esc(selected().name)+'</h3>'+
     '<p class="copy">Проверьте доступ с этого устройства, пока остальные дома используют обычный интернет. Оставьте панель открытой и перейдите на нужный сайт в соседней вкладке.</p>'+
     '<p class="copy">При сбое или по таймеру новые подключения снова пойдут с IP провайдера. Возможен краткий обрыв связи.</p>'+
     button('runClientTrial','Только это устройство','wide primary')+button('showFullTrial','Проверить весь дом…','wide')+button('close','Отмена','wide'));
   break;
  }
  // The SSH bridge has no authenticated LAN peer.
 case 'showFullTrial':
  show('Проверить всю домашнюю сеть?', '<p class="copy">Все устройства основного Wi-Fi и проводной сети на br0 попадут в тест IPv4 на срок до 35 секунд. Возможен краткий обрыв текущих соединений.</p>'+
    '<p class="copy">'+homePolicy()+' Профиль «'+esc(selected().name)+'». IPv6 и другие сегменты не участвуют.</p>'+
    '<p class="copy">При сбое или по окончании теста новые соединения снова будут идти через провайдера с обычным IP. Если доступ не восстановился, переподключите приложение.</p>'+
    button('runTrial','Запустить на 35 секунд','wide primary')+button('close','Отмена','wide'));
  break;
 case 'runTrial':request('trial',s.selected,{text:'br0-35s'});break;
 case 'runClientTrial':request('trial',s.selected,{text:'client-35s'});break;
 case 'proxyHelp':proxyHelp();break;
 case 'copyProxy':
  Promise.resolve().then(()=>navigator.clipboard.writeText(state.proxy.address)).then(()=>{if(modal.open)modal.close();toast('Адрес скопирован')}).catch(()=>feedback('Адрес прокси — '+state.proxy.address));
  break;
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
  show('Локальный отчёт','<textarea rows="12" readonly aria-label="Отчёт">'+esc(diagnosticReport)+'</textarea>'+button('copyReport','Скопировать','wide primary'));
  break;
 case 'copyReport':
  Promise.resolve().then(()=>navigator.clipboard.writeText(diagnosticReport)).then(()=>{modal.close();toast('Отчёт скопирован')}).catch(()=>{$('#body textarea')?.select();feedback('Выделенный текст можно скопировать вручную.')});
  break;
 case 'saveRelay':request('relay',$('#entryNode').value);break;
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
  show('Сортировка',[['original','Порядок подписки'],['abc','По названию'],['ms','По задержке']].filter(([k])=>k!=='ms'||state.probe).map(([k,t])=>button('sort',t,'wide '+(k===order?'chosen':''),k)).join(''));break;
 case 'sort':order=id;modal.close();list();break;
 case 'filter':filter=id;list();break;
 case 'fastest':
  if(s.profiles.some(p=>p.id===id&&p.ms>0)){filter='all';request('select',id)}
  break;
 case 'delete':{
  const item=state.library.find(v=>v.id===id);
  if(!item)break;
  show('Удалить подписку?','<p class="copy">«'+esc(item.title)+'» и все её профили ('+item.count+') будут удалены '+(state.router?'с роутера':'с этого ПК')+'.</p><p class="copy">'+('Тариф и регистрация устройства у провайдера сохранятся. Для повторного импорта понадобится исходная ссылка или файл.')+'</p>'+button('confirm',state.router?'Удалить с роутера':'Удалить с ПК','danger wide',id)+button('close','Отмена','wide'));
  break;
 }
 case 'confirm':request('delete',id);break;
 default:request(act,id);
 }
});
$('#query').oninput=list;
window.addEventListener('hashchange',()=>{$('#toast').hidden=true;$('#query').value='';filter='all';render()});
window.addEventListener('pagehide',()=>clearTimeout(clockTimer));
window.addEventListener('pageshow',e=>{if(e.persisted)syncClock()});
document.addEventListener('visibilitychange',()=>{
 syncClock();
 if(!document.hidden&&state&&!modal.open&&!busy)request();
});
request();
