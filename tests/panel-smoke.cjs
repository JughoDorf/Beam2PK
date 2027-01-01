// Offline browser fixture. Only the embedded assets and an in-memory API are used.
// Run with Playwright for Node.js. CHROME_PATH optionally selects a local browser.
const {chromium}=require('playwright');
const assert=require('node:assert/strict');
const path=require('node:path');
const base='https://127.0.0.1:19876';
const dir=path.join(__dirname,'..','internal','web','static');
(async()=>{
 const browser=await chromium.launch({executablePath:process.env.CHROME_PATH||undefined,headless:true});
 try {
 for(const [width,native,mihomo] of [[1280,true,false],[360,true,false],[1280,true,true],[360,true,true],[1280,false,true]]){
  const context=await browser.newContext({viewport:{width,height:840},locale:'ru-RU'});
  try {
  const page=await context.newPage();
  const errors=[],calls=[];
  let requests=0,signedIn=false,deviceRequests=0,diagnosticRequests=0,networkStarts=0;
  const devices=[{ip:'192.168.9.21',mac:'02:10:10:10:10:21',name:'Телефон'},{ip:'192.168.9.22',mac:'02:10:10:10:10:22',name:'Ноутбук'},{ip:'192.168.9.23',mac:'02:10:10:10:10:23',name:'Телевизор <img src="/invalid">'}];
  const primary=mihomo?'smart':'provider';
  const primaryRouting=()=>({mode:primary,direct:[],vpn:[],...(mihomo?{presets:['youtube']}:{})});
  const engine=mihomo?'mihomo':'xray',otherEngine=mihomo?'xray':'mihomo';
  const primaryName=mihomo?'Умный VPN':'По подписке',ruName='РФ и Steam напрямую';
  const refused=mihomo?'Ядро не подтвердило готовность VPN. Проверьте запуск ядра и выбранный режим.':'Профиль Xray содержит неподдерживаемый параметр DNS подписки. Выберите «РФ напрямую» вручную или исправьте профиль.';
  let options={mode:'tun',scope:'client',clients:[],routing:primaryRouting(),reconnect:true,autoStart:true};
  let rejectNext=false,rejectRow=false,restoring=false;
  let blockedModes={},previous,refusePlan=false;
  const recommendation=()=>({engine,mode:blockedModes.tun?(blockedModes.tproxy?'':'tproxy'):'tun',
    reason:previous?'Проверены условия запуска <img src="/invalid">':
      (mihomo?'Mihomo обрабатывает список серверов без правил Xray.':'Xray сохраняет параметры профиля JSON.')+
      (blockedModes.tun?' TUN недоступен. Поддержка TProxy будет проверена до включения перехвата.':' Доступен виртуальный интерфейс TUN для TCP и UDP по IPv4.')});
  page.on('request',()=>requests++);
  page.on('pageerror',e=>errors.push(String(e)));
  const state={router:true,sharing:native,bootResume:native,library:[],version:'0.21.0',revision:'a',proxy:{running:false,runID:'idle'},lifetime:120,now:Math.floor(Date.now()/1000)};
  const routeChecks=[];
  const share={enabled:false,ready:false,endpoint:'home.example.org',port:51820,active:false,connected:false,viaVPN:false,lastHandshake:0,address:'10.7.0.2',message:'Сервер выключен.'};
  const shareActions=[];
  const routes=require('../internal/web/share_routes.json');
  let shareReads=0,routeReads=0;
  const grouped=native&&!mihomo;
  const sub={kind:'url',id:'1',title:'Моя подписка',status:'unverified',format:'Xray JSON',updated:state.now,used:5120000000,total:24000000000,usageKnown:true,selected:'',member:0,profiles:[
   {id:'a',name:grouped?'Группа':'Основной',country:'EU',members:grouped?4:1,aliases:grouped?[2,3,4,0]:undefined,network:'TCP',security:'TLS',ms:0},
   {id:'b',name:'Германия',country:'DE',members:1,network:'TCP',security:'TLS',ms:0},
   {id:'c',name:'Швеция',country:'SE',members:1,network:'TCP',security:'TLS',ms:0},
   {id:'d',name:'Нидерланды',country:'NL',members:1,network:'TCP',security:'REALITY',ms:0}
  ]};
  await page.route('**/*',async r=>{
   const url=new URL(r.request().url());
   if(url.origin!==base&&url.origin!==base.replace('https:','http:')){errors.push('external request');return r.abort()}
   const p=url.pathname;
   if(p==='/api/login'){
    if(r.request().postDataJSON().password!=='local-only-test')return r.fulfill({status:401,json:{error:'Неверный пароль Beam2PK.'}});
    signedIn=true;
    return r.fulfill({status:204});
   }
   if(p==='/api/password'){
    const v=r.request().postDataJSON();
    if(!signedIn||v.password!=='local-only-test'||v.next!=='six-ok')errors.push('password form');
    return r.fulfill({status:204});
   }
   if(p==='/api/logout'){signedIn=false;return r.fulfill({status:204})}
   if((p==='/'&&!signedIn)||p==='/password')return r.fulfill({path:path.join(dir,'login.html')});
   if(p==='/login.js')return r.fulfill({path:path.join(dir,'login.js')});
   if(!signedIn && !['/mark.svg','/app.css'].includes(p))errors.push('unauthorized data read');

   if(['/','/app.js','/app.css','/mark.svg'].includes(p)){
    return r.fulfill({path:path.join(dir,p==='/'?'index.html':p.slice(1))});
   }
   if(p==='/api/share/routes'){
    if(!signedIn||url.protocol!=='https:'||!state.router||!state.sharing||!share.ready||r.request().method()!=='GET'||url.search)errors.push('invalid route request');
    routeReads++;
    if(width===360&&routeReads===1)return r.fulfill({status:409,json:{error:'Временно занято'}});
    if(width===1280&&routeReads===1)return r.fulfill({json:{...routes,bat:routes.bat+'invalid-data\r\n'}});
    return r.fulfill({json:routes});
   }
   if(p==='/api/share'){
    const request=r.request();
    if(!signedIn||url.protocol!=='https:'||!state.router||!state.sharing)errors.push('unauthorized share request');
    if(request.method()==='GET'){shareReads++;return r.fulfill({json:share})}
    if(request.method()!=='POST'||request.headers()['x-beam2pk']!=='1'||request.headers()['content-type']!=='application/json')errors.push('invalid share request');
    const change=request.postDataJSON();
    shareActions.push(change);
    if(change.action==='create'){
     if(!share.ready||share.active)errors.push('share created while unavailable');
     if(change.endpoint==='bad.example.org')return r.fulfill({status:400,json:{error:'Адрес недоступен.'}});
     Object.assign(share,{active:true,endpoint:change.endpoint});
     return r.fulfill({contentType:'text/plain; charset=utf-8',body:'unit-only-configuration'});
    }
    if(change.action!=='revoke'||!share.active)errors.push('unexpected share action');
    Object.assign(share,{active:false,connected:false,lastHandshake:0});
    return r.fulfill({json:{ok:true}});
   }
   if(p==='/api/devices'){
    deviceRequests++;
    return r.fulfill({json:{devices,smartCatalog:{youtube:['youtube.com','googlevideo.com']},options,previous,blockedModes,recommendation:state.proxy.running?undefined:recommendation(),boundMAC:devices[0].mac,revision:state.revision,runID:state.proxy.runID,captureID:state.proxy.captureID,running:state.proxy.running}});
   }
   if(p==='/api/route-check'){
    const req=r.request(),{runID,capture,domain,service}=req.postDataJSON();
    if(!signedIn||req.method()!=='POST'||req.headers()['x-beam2pk']!=='1'||!state.proxy.running||runID!==state.proxy.runID||capture!==state.proxy.captureID)errors.push('wrong diagnostic target');
    routeChecks.push(service||domain);
    if(service==='youtube'){
     if(domain!==undefined)errors.push('video diagnostic took a user domain');
     const routes=['www.youtube.com','youtubei.googleapis.com','i.ytimg.com','redirector.googlevideo.com'].map((host,i)=>({
      host,route:i===3?'direct':'vpn',rule:i+1,reason:'Правило по имени',proxy:{route:'vpn',reason:'Выход'},
      quic:{route:'vpn',reason:'Условие по UDP'},tcpNoName:{route:'direct',reason:'По умолчанию'},udpNoName:{route:'unknown',reason:'Неизвестен IP'}}));
     const checks=routes.map(({host},i)=>({host,kind:'https',status:['ok','http','blocked','timeout'][i],code:[200,405,0,0][i]}));
     return r.fulfill({json:{runID,capture,service,checks,mode:state.proxy.network.mode,at:state.now,observed:'unknown',routes,endpointDNS:'В текущем ответе DNS нет адреса подключённого сервера VPN.'}});
    }
    if(domain==='stale.example')return r.fulfill({json:{runID,capture:'old-capture',mode:state.proxy.network.mode,at:state.now,routes:[{host:domain,route:'vpn'}]}});
    const checks=service?[{host:'ws.chatgpt.com',kind:'wss',status:'http',code:403,ms:90},{host:'desktop.chat.openai.com',kind:'https',status:'ok',code:200,ms:14},
     {host:'chatgpt.com',kind:'https',status:'blocked'},{host:'auth.openai.com',kind:'https',status:width===360?'skipped':'tls'}]:[];
    const row={host:domain||'chatgpt.com',route:domain?'vpn':'blocked',reason:domain?'Проверка <img src="/invalid">':'Точное совпадение имени.',rule:4,
     proxy:{route:'direct',reason:'Локальный запрос',rule:2}};
    const routes=domain?[row]:[row,{host:'auth.openai.com',route:'unknown',reason:'Нужен IP',rule:3},
     {host:'ws.chatgpt.com',route:'direct',rule:6,earlierRule:2,reason:'Возможны разные правила.'}];
    return r.fulfill({json:{runID,capture,service,checks,mode:state.proxy.network.mode,at:state.now,observed:'unknown',dns:'DNS профиля',udp:'Отдельная проверка',routes}});
   }
   if(p==='/api/diagnostics'){
    diagnosticRequests++;
    const recovery=state.proxy.retryAt?{retryAt:state.proxy.retryAt,booting:state.proxy.booting,catalogFailures:state.proxy.catalogFailures,catalogLimit:state.proxy.catalogLimit,message:'Не удалось определить IP сервера подписки. Проверьте адрес и DNS.'}:undefined;
    const active=!recovery&&state.proxy.network;
    const network=active&&{mode:active.mode,autoMode:!!active.autoMode,engine:active.engine||'',scope:active.scope,clientCount:active.clients.length,reconnect:active.reconnect,routing:{mode:active.routing.mode,presets:active.routing.presets,chatVPN:active.routing.chatVPN}};
    const traffic=active?{speedSource:'TUN',since:state.proxy.since,home:{network,checked:state.now,tcp:278,udp:23,counted:true},wan:{site:'Яндекс',at:state.now,attempts:3,fallbacks:2,failures:0,lastProblem:'Cloudflare · тайм-аут'},running:true,confirmed:true,checked:state.now,validFor:32,lastConfirmedAt:state.now,udp:{capture:state.proxy.captureID,ready:false,supported:false},downloadBps:71000000,uploadBps:3100000}:{speedSource:'WAN',downloadBps:54000000,uploadBps:0};
    Object.assign(traffic,{runID:state.proxy.runID,revision:state.revision});
    if(active||recovery)traffic.stability={interruptions:recovery?3:2,recoveries:2,directSeconds:91};
    const history=[{at:state.now,message:'Восстановлен доступ через VPN'},{at:state.now-35,message:'Временный прямой доступ'},
     {at:state.now-40,firstAt:state.now-300,count:11,recentAt:Array.from({length:8},(_,i)=>state.now-180+i*20),stage:'Перехват трафика',message:'Панель вернула недостающие правила TUN без снятия перехвата.'}];
    return r.fulfill({json:{time:state.now,nodes:0,profiles:0,passed:0,failed:0,saved:0,subscriptions:0,uptime:360,arch:'arm',os:'linux',engine:active&&!mihomo?'Xray':'Mihomo',version:state.version,core:true,recovery,memory:{panel:9024,known:true,available:72400,total:120000,workers:1,heapMiB:32},cpu:8.1,...traffic,history,update:{available:true,message:'Доступна новая версия.'}}});
   }
   if(p==='/api/action'){
    const c=r.request().postDataJSON();calls.push(c.action);
    if(c.action==='stop'&&state.proxy.runID&&c.runID!==state.proxy.runID){
     assert.equal(c.runID,'before-phone');
     assert.equal(c.cancelPending,true);
     return r.fulfill({status:409,json:{error:'Подключение уже изменилось. Проверьте текущий статус.',state,stale:true}});
    }
    if(c.action==='import'){
     if(c.device||c.source.xrayJSON||c.source.hwid||c.source.url!=='https://unit.invalid/sub')errors.push('unexpected parameters');
     if(native){
      state.profileRouting=true;state.probeRouting=options.routing.mode;
      Object.assign(sub,{nativeXray:!mihomo,providerRules:!mihomo,hasXray:!mihomo,splitRU:mihomo,hasMihomo:mihomo,format:mihomo?'Base64':'Xray JSON'});
     }
     state.current=sub;state.library=[{...sub,count:sub.profiles.length}];state.probe=true;
    }else if(c.action==='diagnose'){
     assert.equal(c.id,'a');
     assert.equal(sub.selected,c.id);
     assert.equal(sub.member,grouped?2:0);
     assert.equal(c.proxyMode,undefined);
     assert.equal(state.proxy.running,false);
     state.proxy={running:false,runID:'idle'};
     Object.assign(sub.profiles[0],{ms:241,ping:73,tested:state.now,session:false,partial:true,passed:1,httpStatus:204});
    }else if(c.action==='networkStart'){
     assert.equal(c.nativeConsent,undefined);
     if(sub.selected!==c.id||sub.member!==(grouped?2:0)||c.id!=='a'||c.text!=='network-confirm'||c.ip||c.mac||state.proxy.running)errors.push('unsafe network activation');
     if(![primary,'ru'].includes(c.options.routing.mode)||c.options.routing.vpn.length)errors.push('unexpected active policy');
     assert.deepEqual(c.options.routing.presets||[],mihomo&&c.options.routing.mode==='smart'?['youtube']:[]);
     if(c.options.engine&&c.options.engine!==engine||c.options.mode==='auto'||c.options.autoMode&&c.options.mode!==recommendation().mode)errors.push('wrong engine or transport');
     if(refusePlan){
      refusePlan=false;
      assert.equal(c.options.autoMode,true);
      return r.fulfill({status:400,json:{error:'Доступный режим VPN изменился. Откройте настройки подключения заново.',state}});
     }
     if(rejectRow){
      rejectRow=false;
      assert.deepEqual(c.options.routing,{mode:'ru',direct:['xn--e1afmkfd.com','198.51.100.0/24'],vpn:[]});
      return r.fulfill({status:400,json:{error:'В списке «Напрямую» строка 2.',routeIssue:{list:'direct',row:2,reason:'Проверьте исключение.'},state}});
     }
     if(rejectNext){
      rejectNext=false;
      assert.deepEqual(c.options.routing,primaryRouting());
      return r.fulfill({status:400,json:{error:refused,state}});
     }
     options=c.options;networkStarts++;
     state.probeRouting=options.routing.mode;
     const client=options.scope==='client'?'192.168.9.21':'';
     state.proxy={running:true,home:options.scope==='home',network:options,tunClient:client,runID:'manual-'+networkStarts,captureID:'capture-'+networkStarts,route:'PROXY',confirmed:true,checked:state.now,guardChecked:state.now,since:state.now-90};
    }else if(c.action==='update'){
     if(c.text!=='update-confirm'||state.proxy.running)errors.push('unsafe update');
     return r.fulfill({json:{...state,warning:'Установка запрошена'}});
    }else if(c.action==='trial'){
     if(c.text!==(native?'client-tun-35s':'client-35s')||c.id!=='a'||c.ip||c.mac)errors.push('wrong trial scope');
     if(c.text==='client-tun-35s'){
      if(r.request().headers()['x-beam2pk-progress']!=='1')errors.push('no progress');
      state.proxy={running:false,runID:'idle',message:'Тест завершён.'};
      return r.fulfill({headers:{'X-Beam2PK-Trial':'tun'},json:state});
     }
     state.proxy={running:false,runID:'idle',message:'Тест завершён.'};
    }else if(c.action==='homeStart'){
     if(c.text!=='br0-home'||!c.reconnect||c.id!=='a')errors.push('missing network consent');
     Object.assign(state.proxy,{running:true,home:true,route:'PROXY',confirmed:true,reconnect:true,checked:state.now,guardChecked:state.now});
    }else if(c.action==='stop'){state.proxy={running:false,runID:'idle'}}
    else if(c.action==='delete'){state.library=[];delete state.current}
    else if(c.action==='check'){sub.selected='';sub.member=0;sub.notice='Прежний профиль исчез. Выберите профиль из списка.'}
    else if(c.action==='select'){
     assert.equal(c.id,'a');
     assert.equal(c.member??0,grouped?2:0);
     sub.selected=c.id;sub.member=c.member??0;sub.notice='';
    }
    else if(c.action==='preview'){return r.fulfill({json:{...sub,preview:true,ttl:120,nodes:6,duplicates:0,skipped:0}})}
    else if(c.action!=='discard')errors.push('unexpected '+c.action)
   }else if(p!=='/api/state'){errors.push(p);return r.abort()}
   else if(r.request().headers()['x-beam2pk-status']==='live'){
    if(restoring)return r.fulfill({status:409,json:{busy:true}});
    // The Go handler always emits both boolean fields, even when idle.
    const proxy={confirmed:false,since:0,...state.proxy};
    const key=[state.revision,proxy.runID,proxy.running,proxy.since].join('/');
    if(r.request().headers()['x-beam2pk-view']!==key)return r.fulfill({json:{...state,proxy}});
    const {network,tunClient,...small}=proxy;
    return r.fulfill({json:{live:true,version:state.version,revision:state.revision,now:state.now,proxy:small,
     status:state.current?.status,probe:state.probe,pendingBoot:state.pendingBoot,waitingForClock:state.waitingForClock,clockStopped:state.clockStopped}});
   }
   else if(restoring&&r.request().headers()['x-beam2pk-status']==='brief'){
    return r.fulfill({json:{version:state.version,proxy:{restoring:true,runID:state.proxy.runID}}});
   }
   return r.fulfill({json:state});
  });
  const click=q=>page.locator(q).first().click({timeout:3000});
  const inspect=async name=>{
   const overflow=await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth+1||[...document.querySelectorAll('dialog[open]')].some(d=>d.scrollWidth>d.clientWidth+1));
   assert.equal(overflow,false,name+': overflow at '+width);
   if(process.env.BEAM_UI_OUT&&native)await page.screenshot({path:path.join(process.env.BEAM_UI_OUT,(mihomo?'mihomo-':'')+name+'-'+width+'.png'),style:'#toast{visibility:hidden!important}'});
  };
  page.setDefaultTimeout(4000);
  await page.goto(base);
  await inspect('login');
  await page.fill('#secret','incorrect');
  await click('#continue');
  await page.getByText('Неверный пароль Beam2PK.').waitFor();
  await page.fill('#secret','local-only-test');
  await click('#continue');
  await page.getByText('Подписок пока нет').waitFor();
  await click('[data-do=add]');
  await inspect('add');
  await page.fill('input[name=url]','https://unit.invalid/sub');
  await click('button[value=import]');
  const connect=native?'[data-do=configureNetwork]':'[data-do=showHome]';
  const desktop='#proxyBar,[data-do=proxyOptions],[name=desktop],[data-do=start],[data-do=autoStart]';
  await page.locator('#summary').getByText('Выберите профиль из списка',{exact:true}).waitFor();
  assert.equal(await page.locator('.row.active,'+connect).count(),0);
  const selectProfile=async()=>{
   await click('.profile[data-id="a"]');
   if(grouped){
    const members=page.locator('dialog[open] [data-do=pickMember]');
    await members.first().waitFor();
    assert.equal(await members.count(),4);
    assert.equal(await members.nth(1).innerText(),'Сервер 2 · Швеция');
    assert.equal(sub.selected,'');
    await click('dialog[open] [data-do=pickMember][data-id="2"]');
   }
   await page.locator(connect).waitFor();
   assert.equal(await page.locator('.row.active').count(),1);
   if(grouped)assert.match(await page.locator('.row.active').innerText(),/Сервер 2 · Швеция/);
  };
  if(grouped){
   await click('.profile[data-id="a"]');
   await page.locator('dialog[open] .memberList').waitFor();
   await page.keyboard.press('Escape');
   assert.deepEqual(calls,['import']);
  }
  await selectProfile();
  assert.equal(await page.locator('.row').count(),4);
  assert.equal(await page.locator(desktop+',[data-do=diagnose],[data-do=diagnoseAuto]').count(),0);
  assert(!/локальный прокси|системный прокси|Windows/i.test(await page.innerText('body')));
  await inspect('profiles');
  assert(await page.locator('#gateway').evaluate(el=>Array.from(el.querySelectorAll('button')).every(b=>b.getBoundingClientRect().right<=el.getBoundingClientRect().right+1)),'clipped controls');
  await click('#summary [data-do=check]');
  await page.getByText('Выберите профиль из списка',{exact:true}).waitFor();
  assert.equal(await page.locator('.row.active,[data-do=start],[data-do=autoStart],[data-do=configureNetwork],[data-do=showHome]').count(),0);
  await click('#summary [data-do=access]');
  await page.locator('dialog[open]').getByText(/Прежний профиль исчез/).waitFor();
  await page.keyboard.press('Escape');
  await selectProfile();
  assert.deepEqual(calls.splice(1,3),['select','check','select']);
  if(native){
   assert.equal(deviceRequests,0);
   const open=async()=>{
    await click('[data-do=configureNetwork]');
    await page.locator('#networkForm').waitFor();
    assert.deepEqual(await page.locator('.transport input').evaluateAll(items=>items.map(v=>v.value)),['auto','tun','tproxy']);
    assert.deepEqual(await page.locator('#networkForm [name=route]').evaluateAll(items=>items.map(v=>v.value)),['smart','provider','ru',...(['services','custom'].includes(options.routing.mode)?[options.routing.mode]:[])]);
    assert.equal(await page.locator('[name=route][value=provider]').isDisabled(),mihomo);
    assert.ok(await page.locator('[name=engine][value='+otherEngine+']').isDisabled());
    assert.equal(await page.locator('#planInfo img').count(),0);
    assert.equal(await page.locator('#moreRules,#customRules,#serviceRules,.routeGroup,[name=advancedRoute],[name=service]').count(),0);
   };
   const chosen=()=>page.locator('#networkForm [name=route]:checked').inputValue();
   const exceptions=async()=>{
    if(!await page.locator('#ruRules').evaluate(d=>d.open))await click('#ruRules summary');
   };
   const route=async id=>{
    assert.ok(await page.locator('.routeTabs [name=route][value='+id+']+span').isVisible());
    await click('[name=route][value='+id+']+span');
    if(id==='smart'&&!await page.locator('[name=smart][value=youtube]').isChecked()){
     await page.fill('#smartFind','youtube');
     await page.check('[name=smart][value=youtube]');
     await page.fill('#smartFind','');
    }
   };
   const params=async()=>{if(!await page.locator('#connectionBox').evaluate(d=>d.open))await click('#connectionBox>summary')};
   const submit=()=>click('#networkForm button[type=submit]');
   const visibleError=async()=>{
    assert.ok(await page.locator('#error').evaluate(d=>{
     const rect=d.getBoundingClientRect();
     return rect.height>0&&rect.top>=0&&rect.bottom<=innerHeight+1;
    }),'network error outside the viewport');
   };
   blockedModes={tun:'Нет устройства TUN.'};
   await open();
   assert.equal(await page.locator('[name=mode]:checked').count(),0);
   assert.ok(await page.locator('[name=mode][value=tun]').isDisabled());
   assert.ok(await page.locator('#networkForm [type=submit]').isDisabled());
   await click('#networkForm input[value=tproxy]+span');
   assert.ok(await page.locator('#networkForm [type=submit]').isEnabled());
   await page.keyboard.press('Escape');
   const ipv6='На br0 есть IPv6. Перехват IPv6 не поддерживается.';
   blockedModes={tun:ipv6,tproxy:ipv6};
   await open();
   assert.deepEqual(await page.locator('[name=mode]:disabled').evaluateAll(nodes=>nodes.map(n=>n.value)),['auto','tun','tproxy']);
   assert.deepEqual(await page.locator('#networkForm .modeIssue').allTextContents(),[ipv6]);
   assert.ok(await page.locator('#networkForm [type=submit]').isDisabled());
   assert.equal(networkStarts,0);
   await page.keyboard.press('Escape');
   blockedModes={};
   await open();
   assert.equal(await page.locator('[name=desktop]').count(),0);
   assert.equal(await page.locator('[name=mode]:checked').inputValue(),'tun');
   assert.match(await page.locator('.netProfile').innerText(),mihomo?/Mihomo/:/Xray/);
   assert.equal(await chosen(),primary);
   assert.deepEqual(await page.locator('#networkForm [name=route]+span').allTextContents(),['Умный VPN','По подписке',ruName]);
   assert.match(await page.locator('#routeHint').innerText(),mihomo?/отмеченные сервисы/i:/правила Xray/i);
   assert.equal(await page.locator('#ruRules').isVisible(),mihomo);
   assert.equal(await page.locator('#connectionBox').evaluate(d=>d.open),false);
   await params();
   await click('#networkForm input[value=tproxy]+span');
   await page.getByText(/TProxy перехватывает TCP и UDP по IPv4/).waitFor();
   await inspect('transparent');
   await click('#networkForm input[value=tun]+span');
   await inspect('tunnel');
   assert.equal(await chosen(),primary);
   if(width===360){
    await page.setViewportSize({width:320,height:568});
    await inspect('narrow');
    assert.ok(await page.locator('#networkForm button[type=submit]').evaluate(d=>{
     const r=d.getBoundingClientRect();return r.top>=0&&r.bottom<=innerHeight+1;
    }));
    await page.setViewportSize({width,height:840});
   }
   assert.equal(await chosen(),primary);
   assert.equal(await page.locator('[name=autoStart]').isChecked(),true);
   await click('#networkForm button[type=submit]');
   assert.equal(networkStarts,0);
   await click('[data-do=confirmNetwork]');
   await page.getByText('TUN · Устройство 192.168.9.21',{exact:false}).waitFor();
   assert.equal(options.scope,'client');
   assert.deepEqual(options.routing,primaryRouting());
   assert.ok((await page.locator('#gateway').innerText()).includes(primaryName));
   assert.equal(await page.locator('[data-do=showHome]').count(),0);
   await inspect('tunActive');
   await click('[data-do=refreshHome]');
   await page.getByText('Выключить VPN',{exact:true}).waitFor();
   await click('[data-do=stop]');
   await open();
   await click('#networkForm input[value=selected]+span');
   await params();
   await click('#networkForm input[value=tproxy]+span');
   await click('#networkForm button[type=submit]');
   await page.locator('#error').getByText('Выберите от 1 до 32 устройств.').waitFor();
   await page.locator('[name=clients]').first().check();
   await page.locator('[name=clients]').nth(2).check();
   await route('ru');
   assert.match(await page.locator('#routeHint').innerText(),/Steam/);
   await exceptions();
   const direct=page.locator('[name=extraDirect]');
   for(const value of ['bad..example','999.0.1.1','192.0.2.1/24','https://invalid.example/path']){
    await direct.fill(value);
    await submit();
    await page.locator('#error').getByText(/Проверьте выделенный адрес/).waitFor();
    await visibleError();
    assert.equal(await direct.evaluate(d=>d.value.slice(d.selectionStart,d.selectionEnd)),value);
   }
   const originalDraft='пример.com\n\nПРИМЕР.com.\n198.51.100.0/24';
   await direct.fill(originalDraft);
   assert.equal(await page.locator('#error').textContent(),'');
   await page.locator('[name=reconnect]').uncheck();
   await page.locator('[name=autoStart]').uncheck();
   await inspect('directExceptions');
   await submit();
   await click('[data-do=editNetwork]');
   assert.equal(await page.locator('[name=clients]:checked').count(),2);
   assert.equal(await chosen(),'ru');
   assert.equal(await direct.inputValue(),originalDraft);
   await click('#ruRules summary');
   await submit();
   rejectRow=true;
   await click('[data-do=confirmNetwork]');
   await page.locator('#error').getByText(/строка 4\. Проверьте исключение/).waitFor();
   await visibleError();
   assert.equal(await direct.inputValue(),originalDraft);
   assert.equal(await direct.evaluate(d=>d.value.slice(d.selectionStart,d.selectionEnd)),'198.51.100.0/24');
   assert.ok(await direct.evaluate(d=>{
    const r=d.getBoundingClientRect(),scroll=d.closest('.netScroll').getBoundingClientRect();
    return r.top>=scroll.top-1&&r.bottom<=scroll.bottom+1&&d.scrollTop>0;
   }),'selected line should be visible above footer');
   assert.equal(networkStarts,1);
   await inspect('directIssue');
   await direct.fill(originalDraft.replace('198.51.100.0/24','203.0.113.0/24'));
   await submit();
   await click('[data-do=confirmNetwork]');
   await page.locator('#gateway').getByText('TProxy · Выбранные · 2 · '+ruName).waitFor();
   assert.deepEqual(options,{scope:'selected',mode:'tproxy',clients:[devices[0].mac,devices[2].mac],routing:{mode:'ru',direct:['xn--e1afmkfd.com','203.0.113.0/24'],vpn:[]},reconnect:false,autoStart:false});
   await click('[data-do=listDevices]');
   await page.locator('dialog .netHosts').waitFor();
   assert.equal(await page.locator('dialog .netHosts .good').count(),2);
   await inspect('deviceList');
   await click('[data-do=close]');
   await click('[data-do=stop]');
   await open();
   assert.equal(await chosen(),'ru');
   await exceptions();
   assert.equal(await direct.inputValue(),options.routing.direct.join('\n'));
   await route(primary);
   assert.equal(await page.locator('#ruRules').isVisible(),mihomo);
   if(mihomo){
    assert.equal(await direct.inputValue(),options.routing.direct.join('\n'));
    await direct.fill('');
   }
   if(!mihomo){
    await params();
    const pref=page.locator('#connectionBox [name=chatVPN]');
    assert.equal(await pref.isChecked(),false);
    await pref.check();
    await route('ru');
    assert.equal(await pref.isDisabled(),true);
    await route(primary);
    assert.equal(await pref.isChecked(),true);
   }else assert.equal(await page.locator('[name=chatVPN]').count(),0);
   await submit();
   assert.equal(await page.locator('.networkReview').getByText('Своих адресов напрямую').count(),0);
   await click('[data-do=editNetwork]');
   assert.equal(await chosen(),primary);
   await submit();
   await click('[data-do=confirmNetwork]');
   await page.locator('#gateway').getByText('TProxy · Выбранные · 2 · '+primaryName).waitFor();
   assert.deepEqual(options.routing,{...primaryRouting(),...(!mihomo?{chatVPN:true}:{})});
   await click('[data-do=stop]');
   await page.locator('[data-do=configureNetwork]').waitFor();
   const stored=options;
   if(width===360)await page.setViewportSize({width,height:640});
   // Keep a saved global policy unchanged until the user selects another one.
   // Do not offer global for new connections.
   options={...stored,routing:{mode:'global',direct:[],vpn:[]}};
   await open();
   assert.equal(await page.locator('[name=route]:checked').count(),0);
   assert.match(await page.innerText('#legacyRoute'),/Весь интернет через VPN/);
   assert.ok(await page.locator('#networkForm [type=submit]').isDisabled());
   assert.equal(await page.locator('[name=mode]:checked').inputValue(),'tproxy');
   await page.keyboard.press('Escape');
   assert.equal(options.routing.mode,'global');
   assert.equal(networkStarts,3);
   const oldRoutes=[{mode:'custom',direct:['example.org'],vpn:['example.net']}];
   for(const routing of oldRoutes){
    options={...stored,routing};
    await open();
    assert.equal(await chosen(),routing.mode);
    assert.equal(await page.locator('[name=route]:checked').count(),1);
    assert.equal(await page.locator('.routes details').evaluate(e=>e.open),true);
    await page.keyboard.press('Escape');
    assert.deepEqual(options.routing,routing);
    assert.equal(networkStarts,3);
   }
   const dormant=[{enabled:true,name:'Работа',entries:['work.example']}];
   options={...stored,clients:[devices[0].mac,'02:10:10:10:10:29'],groups:dormant,routing:{mode:'services',presets:['youtube','chatgpt'],direct:[],vpn:[]}};
   await open();
   await page.locator('.routes details').getByText(/По категориям/).waitFor();
   assert.equal(await chosen(),'services');
   assert.equal(await page.locator('[name=route]:checked').count(),1);
   assert.deepEqual(options.routing.presets,['youtube','chatgpt']);
   await page.locator('.routes').evaluate(d=>d.scrollIntoView({block:'start'}));
   await inspect('legacySelection');
   await route(primary);
   await submit();
   await page.getByText(/Сохранённое устройство сейчас не в сети/).waitFor();
   await visibleError();
   await page.uncheck('[data-offline]');
   await submit();
   await click('[data-do=editNetwork]');
   assert.equal(await chosen(),primary);
   await submit();
   await click('[data-do=confirmNetwork]');
   await page.locator('#gateway').getByText('TProxy · Выбранные · 1 · '+primaryName).waitFor();
   assert.deepEqual(options.routing,primaryRouting());
   assert.deepEqual(options.groups,dormant);
   assert.deepEqual(options.clients,[devices[0].mac]);
   await click('[data-do=stop]');
   await open();
   assert.equal(await chosen(),primary);
   await submit();
   rejectNext=true;
   const beforeRefusal=calls.length;
   await click('[data-do=confirmNetwork]');
   await page.locator('#error').getByText(refused,{exact:true}).waitFor();
   await visibleError();
   assert.equal(await chosen(),primary);
   assert.equal(await page.locator('[name=mode]:checked').inputValue(),'tproxy');
   assert.deepEqual(await page.locator('[name=clients]:checked').evaluateAll(items=>items.map(v=>v.value)),[devices[0].mac]);
   assert.equal(state.proxy.running,false);
   assert.equal(networkStarts,4);
   assert.deepEqual(calls.slice(beforeRefusal),['networkStart']);
   await inspect('routeIssue');
   await route('ru');
   assert.equal(await page.locator('#error').textContent(),'');
   await exceptions();
   await direct.fill('пример.com');
   await submit();
   assert.deepEqual(calls.slice(beforeRefusal),['networkStart']);
   await click('[data-do=confirmNetwork]');
   await page.locator('#gateway').getByText('TProxy · Выбранные · 1 · '+ruName).waitFor();
   assert.deepEqual(options.routing,{mode:'ru',direct:['xn--e1afmkfd.com'],vpn:[]});
   assert.deepEqual(options.clients,[devices[0].mac]);
   await click('[data-do=stop]');
   await page.locator('[data-do=configureNetwork]').waitFor();
   options=stored;
   if(width===360)await page.setViewportSize({width,height:840});
   await open();
   assert.equal(await chosen(),primary);
   await click('#networkForm input[value=home]+span');
   await params();
   await click('#networkForm input[value=tun]+span');
   await route('ru');
   await exceptions();
   assert.equal(await direct.inputValue(),'');
   await page.fill('[name=extraDirect]','Games.example');
   await page.locator('[name=reconnect]').check();
   assert.equal(await page.locator('[name=autoStart]').isChecked(),false);
   await page.locator('[name=autoStart]').check();
   await click('#overlayBox summary');
   for(const name of ['radmin','tailscale','easytier'])await page.check('[name=overlay][value='+name+']');
   await page.fill('[name=overlayExtra]','udp:443');
   await click('#networkForm button[type=submit]');
   await page.locator('#error').getByText(/Проверьте виртуальные сети/).waitFor();
   assert.equal(networkStarts,5);
   await page.fill('[name=overlayExtra]','192.0.2.0/24\nUDP:51821\nsrc-udp:41642');
   await page.locator('[name=overlay][value=tailscale]').scrollIntoViewIfNeeded();
   await inspect('overlays');
   await click('#networkForm button[type=submit]');
   await page.getByText('Виртуальные сети напрямую',{exact:true}).waitFor();
   await click('[data-do=editNetwork]');
   assert.equal(await page.locator('[name=overlay]:checked').count(),3);
   assert.equal(await page.locator('[name=overlayExtra]').inputValue(),'192.0.2.0/24\nUDP:51821\nsrc-udp:41642');
   await click('#networkForm button[type=submit]');
   assert.equal(await page.locator('[data-do=confirmNetwork]').isDisabled(),true);
   await inspect('homeTUNConsent');
   await page.check('#allowAll');
   await click('[data-do=confirmNetwork]');
   await page.locator('#gateway').getByText('TUN · Весь дом · '+ruName).waitFor();
   assert.equal(options.autoStart,true);
   await page.getByText('Автозапуск включён').waitFor();
   assert.equal(options.clients.length,0);
   assert.deepEqual(options.routing,{mode:'ru',direct:['games.example'],vpn:[]});
   assert.deepEqual(options.overlay,{target:'scope',presets:['radmin','tailscale','easytier'],extra:['192.0.2.0/24','udp:51821','src-udp:41642']});
   assert.equal(options.reconnect,true);
   await inspect('homeTUN');
   const clock=page.locator('#gateway [data-vpn-time]');
   const before=await clock.innerText(),requestCount=requests;
   assert.match(before,/^00:01:3[0-9]$/);
   await page.waitForFunction(old=>document.querySelector('#gateway [data-vpn-time]').textContent!==old,before,{timeout:3500});
   assert.equal(requests,requestCount,'VPN clock must not poll the panel');
   if(width===1280){
    const paused=await page.evaluate(()=>{
     Object.defineProperty(document,'hidden',{value:true,configurable:true});
     document.dispatchEvent(new Event('visibilitychange'));
     return document.querySelector('#gateway [data-vpn-time]').textContent;
    });
    await page.waitForTimeout(1100);
    assert.equal(await clock.innerText(),paused);
    assert.equal(requests,requestCount);
    const refresh=page.waitForResponse(r=>r.url().endsWith('/api/state'));
    await page.evaluate(()=>{
     delete document.hidden;
     document.dispatchEvent(new Event('visibilitychange'));
    });
    await refresh;
   }
   assert.equal(diagnosticRequests,0);
   await click('a[href="#diag"]');
   await page.getByText('71 Мбит/с').waitFor();
   await page.getByText('Приём · TUN').waitFor();
   await page.getByText('Восстановлен доступ через VPN').waitFor();
   await page.getByText(/Подтверждён · Яндекс/).waitFor();
   await page.getByText('Cloudflare · тайм-аут').waitFor();
   await page.getByText('Обрывы VPN за сеанс').waitFor();
   await page.locator('#diagnostics .fact').filter({hasText:'Время без VPN при обрывах'}).getByText('00:01:31').waitFor();
   await inspect('metrics');
   const clocks=page.locator('[data-vpn-time]');
   const times=await clocks.allInnerTexts();
   assert.deepEqual(times,[times[0],times[0]]);
   await page.waitForFunction(old=>document.querySelector('#diagnostics [data-vpn-time]').textContent!==old,times[0],{timeout:3500});
   const updated=await clocks.allInnerTexts();
   assert.deepEqual(updated,[updated[0],updated[0]]);
   assert.equal(await page.locator('[data-do=showUpdate]').count(),0);
   assert.equal(diagnosticRequests,1);
   assert.equal(routeChecks.length,0);
   const beforeHelp=requests;
   await click('.hookTimes summary');
   await page.locator('.hookTimes').getByText(/Время подтверждений · 8 из 11/).waitFor();
   assert.equal(await page.locator('.hookTimes time').count(),8);
   await page.locator('.hookTimes').getByText(/прерывалась ли передача/).waitFor();
   await click('.hookTimes summary');
   await click('#routeHelp summary');
   await page.locator('#routeHelp').getByText(/Один IP/).waitFor();
   await page.locator('#routeHelp').getByText(/кэша DNS/).waitFor();
   await page.locator('#routeCheck').evaluate(d=>d.scrollIntoView({block:'start'}));
   await inspect('route-help');
   await click('#routeHelp summary');
   assert.equal(requests,beforeHelp,'help must not issue probes');
   const report=async()=>{
    await click('[data-do=report]');
    const text=await page.locator('#diagnosticText').inputValue();
    assert.doesNotMatch(text,/example\.org|games\.example|openai|chatgpt|capture-|manual-|Проверка <img|192\.0\.2\.|Телефон|02:10:10:10:10:21/i);
    await page.keyboard.press('Escape');
    return text;
   };
   await page.locator('#routeDomain').fill('https://example.org/private');
   await click('[data-do=checkRoute]');
   await page.locator('#routeResult').getByText(/Введите точный домен/).waitFor();
   assert.equal(routeChecks.length,0);
   await page.locator('#routeDomain').fill('Example.ORG.');
   await click('[data-do=checkRoute]');
   await page.locator('#routeResult').getByText('example.org').waitFor();
   assert.equal(await page.locator('#routeResult img').count(),0);
   assert.match(await page.locator('#routeResult').innerText(),/Проверка <img/);
   await page.locator('#routeResult').getByText(/Фактический маршрут приложения неизвестен/).waitFor();
   await page.locator('#routeResult').getByText('Ожидаются разные маршруты').waitFor();
   await page.locator('#routeResult').getByText(/Правило №4/).waitFor();
   await page.locator('#routeResult').getByText(/Правило №2/).waitFor();
   assert.match(await report(),/Сравнено 1 · различий 1/);
   await click('[data-do=routeChatGPT]');
   assert.doesNotMatch(await report(),/Прогноз TCP/);
   assert.deepEqual(routeChecks,['example.org']);
   await click('[data-do=checkRoute]');
   await page.locator('#routeResult').getByText(/HTTP 403/).waitFor();
   assert.deepEqual(routeChecks,['example.org','chatgpt']);
   assert.equal(await page.locator('#routeResult img').count(),0);
   await page.locator('#routeResult').getByText(/Запрос пропущен по правилу блокировки/).waitFor();
   await page.locator('#routeResult').getByText(width===360?/Запрос не отправлен/:/Не удалось подтвердить TLS/).waitFor();
   await page.locator('#routeResult').getByText(/HTTPS допускает HTTP\/2/).waitFor();
   await page.locator('#routeResult').getByText(/Зависит от №3/).waitFor();
   await page.locator('#routeResult').getByText(/Возможны правила с №2 по №6/).waitFor();
   assert.equal(await page.locator('#routeResult .routeWarn').count(),3);
   assert.equal(await page.locator('#routeResult .routeOK').count(),1);
   await page.locator('#routeResult').evaluate(d=>d.scrollIntoView({block:'start'}));
   await inspect('route-check');
   const summary=await report();
   assert.match(summary,/Маршрут приложения неизвестен/);
   assert.match(summary,width===360?/Пропущено по правилам · 2/:/Пропущено по правилам · 1/);
   await click('[data-do=routeYoutube]');
   assert.equal(await page.locator('[data-do=routeChatGPT]').getAttribute('aria-pressed'),'false');
   await page.locator('#routePrivacy').getByText(/Видео не скачивается/).waitFor();
   assert.deepEqual(routeChecks,['example.org','chatgpt']);
   await click('[data-do=checkRoute]');
   await page.locator('#routeResult').getByText(/Для частей YouTube ожидаются разные выходы/).waitFor();
   await page.locator('#routeResult').getByText(/Получено HTTP-ответов · 2 из 3/).waitFor();
   await page.locator('#routeResult').getByText(/В текущем ответе DNS нет адреса/).waitFor();
   await page.locator('#routeResult').getByText(/Превышено время ожидания/).waitFor();
   await page.locator('#routeResult .quicPlan summary').filter({hasText:/Маршруты TCP и QUIC различаются · 1/}).first().click();
   await page.locator('#routeResult .quicPlan').getByText('По TCP другой маршрут').waitFor();
   await page.locator('#routeResult .quicPlan summary').first().click();
   await page.locator('#routeResult .noName:not(.quicPlan) summary').first().click();
   await page.locator('#routeResult').getByText('UDP/443 без имени').first().waitFor();
   await page.locator('#routeResult').evaluate(d=>d.scrollIntoView({block:'start'}));
   await inspect('route-youtube');
   const videoReport=await report();
   assert.doesNotMatch(videoReport,/googlevideo|youtube|ytimg|googleapis/i);
   assert.match(videoReport,/Ответы HTTP с роутера · 2 из 3/);
   await click('[data-do=routeYoutube]');
   assert.equal(await page.locator('#routeDomain').inputValue(),'example.org');
   assert.equal(diagnosticRequests,1);
   await page.locator('#routeDomain').fill('stale.example');
   assert.equal(await page.locator('#routeResult').innerText(),'');
   await click('[data-do=checkRoute]');
   await page.locator('#diagnostics').getByText(/изменились или устарели/).waitFor();
   assert.equal(await page.locator('#gateway .good,#routeCheck,[data-do=report]').count(),0);
   assert.deepEqual(routeChecks,['example.org','chatgpt','youtube','stale.example']);
   await click('a[href="#home"]');
   state.proxy={running:false,network:options,runID:'before-phone',route:'DIRECT',retryAt:state.now+45,message:'VPN недоступен.'};
   await click('#gateway [data-do=refreshHome]');
   await page.locator('#gateway').getByText('Переподключение',{exact:true}).waitFor();
   await page.locator('#gateway .scopeNote').filter({hasText:/без VPN панели.*IP провайдера/}).waitFor();
   assert.equal(await page.locator('[data-do=configureNetwork]').count(),0);
   await inspect('retry');
   await page.getByText(/^До повтора · 0:4/).waitFor();
   Object.assign(state.proxy,{catalogFailures:3,catalogLimit:10});
   await click('#gateway [data-do=refreshHome]');
   await page.locator('#gateway').getByText('Ждём сервис подписки',{exact:true}).waitFor();
   await page.locator('#gateway').getByText(/Запросы к сервису подписки · 3 из 10/).waitFor();
   await inspect('catalog-wait');
   Object.assign(state.proxy,{wanSince:state.now-3600,waitSaved:true,wanSlow:true});
   await click('#gateway [data-do=refreshHome]');
   await page.locator('#gateway').getByText('Ожидание интернета',{exact:true}).waitFor();
   await page.locator('#gateway').getByText('Ожидание сохранено').waitFor();
   assert.equal(await page.locator('#gateway .good').count(),0);
   delete state.proxy.wanSince;
   delete state.proxy.catalogFailures;
   delete state.proxy.catalogLimit;
   delete state.proxy.waitSaved;
   delete state.proxy.wanSlow;
   await click('#gateway [data-do=refreshHome]');
   await page.locator('#gateway').getByText('Переподключение',{exact:true}).waitFor();
   await click('a[href="#diag"]');
   await page.locator('.recoveryNotice').getByText(/Проверьте адрес и DNS/).waitFor();
   assert.equal(await page.locator('#routeCheck').count(),0);
   assert.equal(await page.locator('#diagnostics [data-do=showUpdate],#diagnostics [data-do=diagnose]').count(),0);
   if(width===360)await page.setViewportSize({width:320,height:568});
   await inspect('recovery');
   if(width===360)await page.setViewportSize({width,height:840});
   await click('a[href="#home"]');
   state.proxy.booting=true;
   state.proxy.retryAt=state.now+2;
   await click('#gateway [data-do=refreshHome]');
   await page.getByText('Ожидание автозапуска',{exact:true}).waitFor();
   assert.equal(await clocks.count(),0);
   const waitingRequests=requests;
   await page.getByText('Ожидаем результат повтора. Статус обновится автоматически.').waitFor();
   assert.doesNotMatch(await page.locator('#gateway').innerText(),/VPN недоступен/);
   assert.equal(requests,waitingRequests,'retry clock must not poll the panel');
   await inspect('retryDue');
   restoring=true;
   await click('#gateway [data-do=refreshHome]');
   await page.getByText('Проверяем подключение',{exact:true}).waitFor();
   assert.equal(await page.locator('#catalog').isVisible(),false);
   await inspect('restoring');
   restoring=false;
   // The phone starts a new session before the older browser's stop arrives.
   const stopIndex=calls.length;
   state.proxy={running:true,network:options,runID:'from-phone',route:'PROXY',confirmed:true,guardChecked:state.now,checked:state.now,since:state.now,home:true};
   await click('[data-do=stop]');
   await page.locator('#toast').getByText(/Подключение уже изменилось/).waitFor();
   await page.locator('#gateway').getByText('Выход VPN проверен',{exact:true}).waitFor();
   assert.equal(state.proxy.running,true);
   assert.deepEqual(calls.splice(stopIndex),['stop']);
   delete state.proxy.route;
   await click('#gateway [data-do=refreshHome]');
   await page.locator('#gateway').getByText('Статус требует проверки',{exact:true}).waitFor();
   assert.equal(await page.locator('#gateway .netStatus.good').count(),0);
   state.proxy.route='PROXY';
   state.proxy.validFor=0;
   await click('#gateway [data-do=refreshHome]');
   await page.locator('#gateway').getByText('Статус требует проверки',{exact:true}).waitFor();
   assert.equal(await page.locator('#gateway .netStatus.good').count(),0);
   assert.equal(await page.locator('#gateway [data-do=stop]').count(),1);
   await click('[data-do=stop]');
   await page.locator(mihomo?'[data-do=shortTest]':'[data-do=showTUN]').waitFor();
   if(mihomo){
    await click('[data-do=shortTest]');
    await inspect('shortTest');
    await click('dialog [data-do=showTrial]');
    await page.locator('[data-do=runClientTrial]').waitFor();
    await page.keyboard.press('Escape');
    await click('[data-do=shortTest]');
   }
   assert.deepEqual(calls.splice(1,14),['networkStart','stop','networkStart',...Array(3).fill(['networkStart','stop']).flat(),'networkStart','networkStart','stop','networkStart','stop']);
   await click('[data-do=showTUN]');
   await page.locator('dialog').getByText(ruName,{exact:true}).waitFor();
   await click('[data-do=runTUN]');
   const completed=page.locator('#gateway:visible,#probeState:visible,#toast:visible').filter({hasText:'Тест завершён.'});
   await completed.first().waitFor();
   assert.equal(await completed.count(),1,'trial result is visible exactly once');
   assert.equal(calls.splice(1,1)[0],'trial');
   // A recommendation can choose only the technical mode. The server,
   // policy, engine pin and scope remain bound to the reviewed draft.
   const autoStartIndex=calls.length;
   previous=options;
   options={mode:'tun',autoMode:true,scope:'client',clients:[],routing:primaryRouting(),reconnect:true,autoStart:true};
   await open();
   assert.equal(await chosen(),primary);
   assert.equal(await page.locator('[name=mode]:checked').inputValue(),'auto');
   assert.equal(await page.locator('[name=engine]:checked').inputValue(),'auto');
   assert.equal(await page.locator('#connectionBox').evaluate(d=>d.open),false);
   assert.match(await page.locator('#planInfo').innerText(),/Авто · TUN/);
   assert.match(await page.locator('#launchSummary').innerText(),/Только здесь.*прямой выход/);
   assert.equal(await page.locator('#networkForm [type=submit]').innerText(),'Подключить VPN');
   assert.equal(await page.locator('#planInfo img').count(),0);
   assert.match(await page.locator('#planInfo').innerText(),/Проверены условия запуска <img/);
   await click('[data-do=previousOptions]');
   assert.equal(await page.locator('[name=mode]:checked').inputValue(),'tun');
   assert.equal(await chosen(),'ru');
   await click('[data-do=previousOptions]');
   assert.equal(await page.locator('[name=mode]:checked').inputValue(),'auto');
   assert.equal(await chosen(),primary);
   await click('[name=scope][value=home]+span');
   assert.ok(await page.locator('#networkForm [type=submit]').isDisabled());
   await page.check('#allowAutoHome');
   assert.ok(await page.locator('#networkForm [type=submit]').isEnabled());
   await route('ru');
   assert.ok(await page.locator('#networkForm [type=submit]').isDisabled());
   assert.equal(await page.locator('#allowAutoHome').isChecked(),false);
   await route(primary);
   await click('[name=scope][value=client]+span');
   assert.equal(await page.locator('#allowAutoHome').isVisible(),false);
   assert.deepEqual(calls.slice(autoStartIndex),[]);
   refusePlan=true;
   await submit();
   await page.locator('#error').getByText(/Доступный режим VPN изменился/).waitFor();
   await visibleError();
   assert.deepEqual(calls.slice(autoStartIndex),['networkStart']);
   assert.equal(state.proxy.running,false);
   assert.equal(await chosen(),primary);
   await page.keyboard.press('Escape');
   previous=undefined;
   await open();
   await inspect('autoMode');
   await submit();
   await page.locator('#gateway').getByText('TUN · Устройство 192.168.9.21 · '+primaryName).waitFor();
   await inspect('autoConnected');
   assert.equal(options.autoMode,true);
   assert.equal(options.mode,'tun');
   assert.equal(options.engine,undefined);
   assert.equal(options.scope,'client');
   assert.equal(options.routing.mode,primary);
   assert.equal(await page.locator('.networkReview').count(),0);
   await click('[data-do=stop]');
   blockedModes={tun:'Нет устройства TUN.'};
   await open();
   assert.match(await page.locator('#planInfo').innerText(),/Авто · TProxy/);
   await click('[name=scope][value=selected]+span');
   await page.locator('[name=clients]').first().check();
   await params();
   await click('[name=engine][value='+engine+']+span');
   assert.equal(await page.locator('[name=mode]:checked').inputValue(),'auto');
   await inspect('autoEnginePin');
   await route('ru');
   await submit();
   await page.locator('#gateway').getByText('TProxy · Выбранные · 1 · '+ruName).waitFor();
   assert.equal(options.autoMode,true);
   assert.equal(options.mode,'tproxy');
   assert.equal(options.engine,engine);
   assert.equal(options.routing.mode,'ru');
   assert.deepEqual(options.clients,[devices[0].mac]);
   await click('[data-do=stop]');
   await open();
   assert.equal(await page.locator('[name=engine]:checked').inputValue(),engine);
   assert.equal(await chosen(),'ru');
   await page.keyboard.press('Escape');
   blockedModes={};
   assert.deepEqual(calls.splice(autoStartIndex),['networkStart','networkStart','stop','networkStart','stop']);
  }else assert.equal(await page.locator('[data-do=showTUN]').count(),0);
  await click('a[href="#diag"]');
  await page.locator('#diagCheck [data-do=diagnose]').waitFor();
  assert.equal(await page.locator(desktop).count(),0);
  await click('[data-do=diagnose]');
  await page.locator('#diagCheck').getByText(/HTTPS 241 мс/).waitFor();
  assert.equal(await page.locator('[data-do=diagnoseAuto]').count(),0);
  assert.equal(state.proxy.running,false);
  await inspect('localCheck');
  await click('a[href="#home"]');
  await page.locator(connect).waitFor();
  assert.equal(await page.locator('[data-do=diagnose],[data-do=diagnoseAuto]').count(),0);
  assert.equal(await page.locator('#gateway [data-do=showTrial]').count(),native?0:1);
  assert.equal(await page.locator('#gateway [data-do=shortTest]').count(),native&&mihomo?1:0);
  const times=await page.locator('#profiles .timings').first().innerText();
  assert.equal(times.trim(),'241 мс');
  assert(!/1 из/.test(await page.locator('#profiles .row.active').innerText()));
  await inspect('checked');
  if(process.env.BEAM_UI_OUT)await page.locator('#profiles').screenshot({path:path.join(process.env.BEAM_UI_OUT,'timing-'+width+'.png')});
  if(!native){
   await click('[data-do=showTrial]');
   await inspect('trialConsent');
   await click('[data-do=showFullTrial]');
   await page.locator('[data-do=runTrial]').waitFor();
   await click('[data-do=close]');
   await click('[data-do=showTrial]');
   await click('[data-do=runClientTrial]');
   await page.locator(connect).waitFor();
   await click('[data-do=showHome]');
   await inspect('homeConsent');
   await click('[data-do=runHome]');
   await page.locator('#gateway').getByText('TProxy · выход VPN проверен',{exact:true}).waitFor();
   await inspect('homeActive');
   assert.match(await page.locator('#gateway').innerText(),/MIHOMO · TProxy/);
   await click('[data-do=stop]');
  }
  await click('#summary [data-do=delete]');
  await page.getByText('Удалить с роутера',{exact:true}).click();
  await page.getByText('Подписок пока нет').waitFor();
  await click('[data-do=add]');
  await page.fill('input[name=url]','https://unit.invalid/sub');
  await click('button[value=preview]');
  await page.locator('#confirmImport').waitFor();
  await click('[data-do=close]');
  await click('a[href="#diag"]');
  await page.getByText('Память Mihomo (RSS)').waitFor();
  await page.getByText('Приём · WAN').waitFor();
  await inspect('diagnostics');
  assert(!/undefined|NaN/.test(await page.locator('#diagnostics').innerText()));
  await click('[data-do=showUpdate]');
  assert.equal(calls.includes('update'),false);
  await click('[data-do=installUpdate]');
  await page.getByText('Установка запрошена').waitFor();
  assert.equal(calls.includes('update'),true);
  assert.equal(shareReads,0);
  assert.equal(await page.locator('a[href="#share"]').count(),native?1:0);
  if(native){
   await click('a[href="#share"]');
   await page.getByText('WireGuard · Выключен').waitFor();
   assert.equal(await page.locator('#shareForm').count(),0);
   assert.equal(await page.locator('#sharePlan').count(),0);
   assert.doesNotMatch(await page.innerText('#share'),/speedster|спидстер|hopper/i);
   Object.assign(share,{enabled:true,ready:true,message:''});
   await click('[data-do=reloadShare]');
   await page.locator('#shareForm').waitFor();
   assert.equal(await page.locator('#endpoint').inputValue(),share.endpoint);
   await inspect('shareCreate');
   assert.match(await page.innerText('#sharePlan'),/Полная раздача/);
   assert.match(await page.innerText('#sharePlan'),/beam2pk\.conf/);
   assert(await page.isChecked('[name=plan][value=tunnel]'));
   assert.equal(routeReads,0);
   await click('#sharePlan > details summary');
   await click('[name=plan][value=local]');
   await click('#retryRoutes');
   await page.locator('#addZones').waitFor();
   const expectedReads=2;
   assert.equal(routeReads,expectedReads);
   assert.equal(await page.isChecked('#addZones'),false);
   assert.equal(await page.textContent('#domainCount'),'48');
   const downloadText=async(selector,name,expected)=>{
    const [download]=await Promise.all([page.waitForEvent('download'),click(selector)]);
    assert.equal(download.suggestedFilename(),name);
    assert.equal(await require('node:fs/promises').readFile(await download.path(),'utf8'),expected);
    await download.delete();
   };
   const compact=routes.domains.join('\r\n')+'\r\n',expanded=compact+routes.zones.join('\r\n')+'\r\n';
   await downloadText('#saveDomains','domains-ru.txt',compact);
   await page.evaluate(()=>Object.defineProperty(navigator,'clipboard',{value:{writeText:async text=>{window.mockClipboard=text}}}));
   await click('#copyDomains');
   assert.equal(await page.evaluate(()=>window.mockClipboard),compact);
   await page.check('#addZones');
   assert.equal(await page.textContent('#domainCount'),'51');
   await click('#domainList summary');
   assert.equal(await page.inputValue('#domainList textarea'),expanded.replaceAll('\r',''));
   await inspect('shareZones');
   await click('#domainList summary');
   await click('#extraRoutes summary');
   assert.match(await page.innerText('#extraRoutes'),/Не запускайте BAT на ПК/);
   await downloadText('#saveRoutes','routes-ru.bat',routes.bat);
   await click('#clientLoad summary');
   assert.match(await page.innerText('#clientLoad'),/Системном мониторе/);
   await inspect('shareRoutes');
   assert.deepEqual(shareActions,[]);
   assert.equal(shareReads,2);
   await page.fill('#endpoint','https://bad.example.org:51820');
   await click('#shareForm button');
   await page.getByText('Укажите домен или IPv4 без протокола, пути и порта.').waitFor();
   assert.equal(shareActions.length,0);
   await page.fill('#endpoint','bad.example.org');
   await click('#shareForm button');
   await page.getByText('Адрес недоступен.').waitFor();
   await page.fill('#endpoint',' wg.example.org ');
   const [file]=await Promise.all([page.waitForEvent('download'),click('#shareForm button')]);
   assert.equal(file.suggestedFilename(),'beam2pk.conf');
   assert.equal(await file.failure(),null);
   await file.delete();
   await page.getByText('Ещё не было').waitFor();
   await page.getByText('wg.example.org:51820').waitFor();
   assert(await page.isChecked('[name=plan][value=local]'));
   assert(await page.isChecked('#addZones'));
   await page.getByText('Вне TUN панели · возможен прямой выход').waitFor();
   assert.equal(await page.locator('#shareForm').count(),0);
   assert(!(await page.content()).includes('unit-only-configuration'));
   await inspect('shareIssued');
   assert.doesNotMatch(await page.innerText('#share'),/speedster|спидстер|hopper/i);
   Object.assign(share,{connected:true,viaVPN:true,lastHandshake:state.now});
   await click('[data-do=reloadShare]');
   await page.getByText('WireGuard · Есть рукопожатие').waitFor();
   await page.getByText('По правилам TUN · IPv4',{exact:true}).waitFor();
   assert(await page.isChecked('[name=plan][value=local]'));
   await downloadText('#saveDomains','domains-ru.txt',expanded);
   assert.equal(routeReads,expectedReads);
   await click('[name=plan][value=tunnel]+span');
   await click('#planGuide summary');
   assert.match(await page.innerText('#planGuide'),/только маршруты/);
   assert.equal(routeReads,expectedReads);
   await inspect('shareActive');
   Object.assign(share,{pathUnknown:true,viaVPN:false});
   await click('[data-do=reloadShare]');
   await page.locator('#share').getByText('Требует проверки',{exact:true}).waitFor();
   assert.doesNotMatch(await page.innerText('#share'),/По правилам TUN · IPv4|Вне TUN панели · возможен прямой выход/);
   share.pathUnknown=false;
   await click('[data-do=askRevoke]');
   await click('dialog [data-do=close]');
   assert.equal(shareActions.length,2);
   await click('[data-do=askRevoke]');
   await click('[data-do=revokeShare]');
   await page.locator('#shareForm').waitFor();
   assert.deepEqual(shareActions,[{action:'create',endpoint:'bad.example.org'},{action:'create',endpoint:'wg.example.org'},{action:'revoke'}]);
   assert.equal(shareReads,7);
  }
  await click('a[href="/password"]');
  await page.getByText('Смена пароля',{exact:true}).waitFor();
  await inspect('password');
  await page.fill('#secret','local-only-test');
  await page.fill('#next','six-ok');
  await page.fill('#again','test');
  await click('#continue');
  await page.getByText('Пароли не совпадают.').waitFor();
  await page.fill('#again','six-ok');
  await click('#continue');
  await page.getByText('Пароль изменён',{exact:true}).waitFor();
  await inspect('passwordChanged');
  await click('#back');
  await click('#logout');
  await page.locator('#secret').waitFor();
  assert.equal(signedIn,false);
  const expected=['import','diagnose',...(native?[]:['trial','homeStart','stop']),'delete','preview'];
  assert.deepEqual(calls.slice(0,expected.length),expected);
  assert.deepEqual(errors,[]);
  if(native){
   signedIn=true;
   const before=deviceRequests;
   Object.assign(state,{localOnly:true,current:sub,library:[{...sub,count:sub.profiles.length}]});
   await page.goto(base);
   await page.getByText('Только диагностика',{exact:true}).waitFor();
   assert.equal(await page.locator(desktop+',[data-do=showHome],[data-do=configureNetwork],[data-do=showTrial]').count(),0);
   await click('a[href="#diag"]');
   await page.locator('[data-do=diagnose]').waitFor();
   assert.equal(deviceRequests,before);
   state.localOnly=false;
   await page.goto(base.replace('https:','http:')+'/#share');
   await page.locator(connect).waitFor();
   assert.equal(await page.locator('a[href="#share"]').count(),0);
   assert.equal(await page.locator('[name=desktop]').count(),0);
   assert.equal(shareReads,7);
   assert.deepEqual(errors,[]);
  }
  console.log('UI OK',width,native?(mihomo?'Mihomo':'Xray'):'Mihomo legacy',networkStarts+' network launches',calls.join(', '));
  }finally{await context.close()}
 }
 }finally{await browser.close()}
})().catch(err=>{console.error(err);process.exitCode=1});
