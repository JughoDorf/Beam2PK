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
 for(const [width,native] of [[1280,true],[360,true],[1280,false]]){
  const page=await browser.newPage({viewport:{width,height:840},locale:'ru-RU'});
  const errors=[],calls=[];
  let requests=0,signedIn=false,deviceRequests=0,diagnosticRequests=0,networkStarts=0;
  const devices=[{ip:'192.168.9.21',mac:'02:10:10:10:10:21',name:'Телефон'},{ip:'192.168.9.22',mac:'02:10:10:10:10:22',name:'Ноутбук'},{ip:'192.168.9.23',mac:'02:10:10:10:10:23',name:'Телевизор <img src="/invalid">'}];
  let options={mode:'tun',scope:'client',clients:[],routing:{mode:'provider',direct:[],vpn:[]},reconnect:true,autoStart:true};
  page.on('request',()=>requests++);
  page.on('pageerror',e=>errors.push(String(e)));
  const state={router:true,sharing:native,bootResume:native,library:[],version:'0.20.5-dev',revision:'a',proxy:{running:false},lifetime:120,now:Math.floor(Date.now()/1000)};
  const share={enabled:false,ready:false,endpoint:'home.example.org',port:51820,active:false,connected:false,viaVPN:false,lastHandshake:0,address:'10.7.0.2',message:'Сервер выключен.'};
  const shareActions=[];
  const routes=require('../internal/web/share_routes.json');
  let shareReads=0,routeReads=0;
  const sub={kind:'url',id:'1',title:'Моя подписка',status:'unverified',format:'Xray JSON',updated:state.now,used:5120000000,total:24000000000,selected:'a',profiles:[
   {id:'a',name:'Автовыбор',country:'EU',members:4,ms:0},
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
    return r.fulfill({json:{devices,options}});
   }
   if(p==='/api/diagnostics'){
    diagnosticRequests++;
    const active=state.proxy.network,traffic=active?{since:state.proxy.since,home:{network:active,checked:state.now,tcp:278,udp:23,counted:true},running:true,confirmed:true,downloadBps:71000000,uploadBps:3100000}:{speedSource:'WAN',downloadBps:54000000,uploadBps:0};
    return r.fulfill({json:{time:state.now,nodes:0,profiles:0,passed:0,failed:0,saved:0,subscriptions:0,uptime:25,arch:'arm',os:'linux',engine:active?'Xray':'Mihomo',version:state.version,core:true,memory:{panel:9024,known:true,available:72400,total:120000,workers:1,heapMiB:32},cpu:8.1,...traffic,history:[{at:state.now,message:'Восстановлен доступ через VPN'},{at:state.now-35,message:'Временный прямой доступ'}],update:{available:true,message:'Доступна новая версия.'}}});
   }
   if(p==='/api/action'){
    const c=r.request().postDataJSON();calls.push(c.action);
    if(c.action==='import'){
     if(c.device||c.source.xrayJSON||c.source.hwid||c.source.url!=='https://unit.invalid/sub')errors.push('unexpected parameters');
     if(native){state.profileRouting=true;sub.nativeXray=true;sub.providerRules=true;sub.hasXray=true}
     state.current=sub;state.library=[{...sub,count:sub.profiles.length}];state.probe=true;
    }else if(c.action==='autoStart'){
     Object.assign(state.proxy,{running:true,confirmed:true,automatic:true,checked:state.now});
     Object.assign(sub.profiles[0],{ms:241,ping:73,tested:state.now,session:true,httpStatus:204});
    }else if(c.action==='networkStart'){
     if(c.id!=='a'||c.text!=='network-confirm'||c.ip||c.mac||state.proxy.running)errors.push('unsafe network activation');
     options=c.options;networkStarts++;
     const client=options.scope==='client'?'192.168.9.21':'';
     state.proxy={running:true,home:options.scope==='home',network:options,tunClient:client,confirmed:true,checked:state.now,guardChecked:state.now,since:state.now-90};
    }else if(c.action==='update'){
     if(c.text!=='update-confirm'||state.proxy.running)errors.push('unsafe update');
     return r.fulfill({json:{...state,warning:'Установка запрошена'}});
    }else if(c.action==='trial'){
     if(c.text!==(state.proxy.running?'client-35s':'client-tun-35s')||c.id!=='a'||c.ip||c.mac)errors.push('wrong trial scope');
     if(c.text==='client-tun-35s'){
      if(r.request().headers()['x-beam2pk-progress']!=='1')errors.push('no progress');
      state.proxy={running:false,message:'Тест завершён.'};
      return r.fulfill({headers:{'X-Beam2PK-Trial':'tun'},json:state});
     }
     state.proxy={running:false,message:'Тест завершён.'};
    }else if(c.action==='homeStart'){
     if(c.text!=='br0-home'||!c.reconnect||c.id!=='a')errors.push('missing network consent');
     Object.assign(state.proxy,{running:true,home:true,confirmed:true,reconnect:true,checked:state.now,guardChecked:state.now});
    }else if(c.action==='stop'){state.proxy={running:false}}
    else if(c.action==='delete'){state.library=[];delete state.current}
    else if(c.action==='preview'){return r.fulfill({json:{...sub,preview:true,ttl:120,nodes:6,duplicates:0,skipped:0}})}
    else if(c.action!=='discard')errors.push('unexpected '+c.action)
   }else if(p!=='/api/state'){errors.push(p);return r.abort()}
   return r.fulfill({json:state});
  });
  const click=q=>page.locator(q).first().click({timeout:3000});
  const inspect=async name=>{
   const overflow=await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth+1||[...document.querySelectorAll('dialog[open]')].some(d=>d.scrollWidth>d.clientWidth+1));
   assert.equal(overflow,false,name+': overflow at '+width);
   if(process.env.BEAM_UI_OUT&&native)await page.screenshot({path:path.join(process.env.BEAM_UI_OUT,name+'-'+width+'.png'),style:'#toast{visibility:hidden!important}'});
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
  await page.locator('[data-do=autoStart]').waitFor();
  assert.equal(await page.locator('.row').count(),4);
  await inspect('profiles');
  if(native){
   assert.equal(deviceRequests,0);
   const open=async()=>{await click('[data-do=configureNetwork]');await page.locator('#networkForm').waitFor()};
   await open();
   await inspect('tunnel');
   assert.equal(await page.locator('[name=autoStart]').isChecked(),true);
   await click('#networkForm button[type=submit]');
   assert.equal(networkStarts,0);
   await click('[data-do=confirmNetwork]');
   await page.getByText('TUN · Устройство 192.168.9.21',{exact:false}).waitFor();
   assert.equal(options.scope,'client');
   assert.equal(await page.locator('[data-do=showHome]').count(),0);
   await inspect('tunActive');
   await click('[data-do=refreshHome]');
   await page.getByText('Выключить VPN',{exact:true}).waitFor();
   await click('[data-do=stop]');
   await open();
   await click('#networkForm input[value=selected]+span');
   await click('#networkForm input[value=tproxy]+span');
   await click('#networkForm button[type=submit]');
   await page.locator('#error').getByText('Выберите от 1 до 32 устройств.').waitFor();
   await page.locator('[name=clients]').first().check();
   await page.locator('[name=clients]').nth(2).check();
   await page.selectOption('[name=route]','custom');
   await page.fill('[name=direct]','example.org');
   await page.fill('[name=vpn]','example.org');
   await click('#networkForm button[type=submit]');
   await page.getByText('Один и тот же адрес указан в обоих списках.').waitFor();
   await page.fill('[name=vpn]','example.net\n198.51.100.0/24');
   await page.locator('[name=reconnect]').uncheck();
   await page.locator('[name=autoStart]').uncheck();
   await inspect('customRules');
   await click('#networkForm button[type=submit]');
   await click('[data-do=editNetwork]');
   assert.equal(await page.locator('[name=clients]:checked').count(),2);
   await click('#networkForm button[type=submit]');
   await click('[data-do=confirmNetwork]');
   await page.getByText('TProxy · Выбранные · 2 · Свои правила').waitFor();
   assert.deepEqual(options,{scope:'selected',mode:'tproxy',clients:[devices[0].mac,devices[2].mac],routing:{mode:'custom',direct:['example.org'],vpn:['example.net','198.51.100.0/24']},reconnect:false,autoStart:false});
   await click('[data-do=listDevices]');
   await page.locator('dialog .netHosts').waitFor();
   assert.equal(await page.locator('dialog .netHosts .good').count(),2);
   await inspect('deviceList');
   await click('[data-do=close]');
   await click('[data-do=stop]');
   await open();
   await click('#networkForm input[value=home]+span');
   await click('#networkForm input[value=tun]+span');
   await page.selectOption('[name=route]','ru');
   await page.locator('[name=reconnect]').check();
   assert.equal(await page.locator('[name=autoStart]').isChecked(),false);
   await page.locator('[name=autoStart]').check();
   await click('#networkForm button[type=submit]');
   assert.equal(await page.locator('[data-do=confirmNetwork]').isDisabled(),true);
   await inspect('homeTUNConsent');
   await page.check('#allowAll');
   await click('[data-do=confirmNetwork]');
   await page.getByText('TUN · Весь дом · РФ напрямую').waitFor();
   assert.equal(options.autoStart,true);
   await page.getByText('Автозапуск включён').waitFor();
   assert.equal(options.clients.length,0);
   assert.deepEqual(options.routing,{mode:'ru',direct:[],vpn:[]});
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
   await inspect('metrics');
   const clocks=page.locator('[data-vpn-time]');
   const times=await clocks.allInnerTexts();
   assert.deepEqual(times,[times[0],times[0]]);
   await page.waitForFunction(old=>document.querySelector('#diagnostics [data-vpn-time]').textContent!==old,times[0],{timeout:3500});
   const updated=await clocks.allInnerTexts();
   assert.deepEqual(updated,[updated[0],updated[0]]);
   assert.equal(await page.locator('[data-do=showUpdate]').count(),0);
   assert.equal(diagnosticRequests,1);
   await click('a[href="#home"]');
   state.proxy={running:false,network:options,route:'DIRECT',retryAt:state.now+45,message:'VPN недоступен.'};
   await click('#gateway [data-do=refreshHome]');
   await page.getByText('Напрямую · переподключение').waitFor();
   assert.equal(await page.locator('[data-do=configureNetwork]').count(),0);
   await inspect('retry');
   state.proxy.booting=true;
   await click('#gateway [data-do=refreshHome]');
   await page.getByText('Напрямую · автозапуск').waitFor();
   assert.equal(await clocks.count(),0);
   await click('[data-do=stop]');
   await page.locator('[data-do=showTUN]').waitFor();
   assert.deepEqual(calls.splice(1,6),Array(3).fill(['networkStart','stop']).flat());
   await click('[data-do=showTUN]');
   await click('[data-do=runTUN]');
   await page.locator('#probeState').getByText('Тест завершён.',{exact:false}).waitFor();
   assert.equal(calls.splice(1,1)[0],'trial');
  }else assert.equal(await page.locator('[data-do=showTUN]').count(),0);
  await click('[data-do=autoStart]');
  await page.getByText('241 мс',{exact:false}).first().waitFor();
  assert.equal(await page.locator('[data-do=showTrial]').count(),1);
  const times=await page.locator('#profiles .timings').first().innerText();
  assert(times.includes('241 мс')&&times.includes('INCY ≈73 мс'));
  await inspect('connected');
  if(process.env.BEAM_UI_OUT)await page.locator('#profiles').screenshot({path:path.join(process.env.BEAM_UI_OUT,'timing-'+width+'.png')});
  await click('[data-do=showTrial]');
  await inspect('trialConsent');
  await click('[data-do=showFullTrial]');
  await page.locator('[data-do=runTrial]').waitFor();
  await click('[data-do=close]');
  await click('[data-do=showTrial]');
  await click('[data-do=runClientTrial]');
  await page.locator('[data-do=autoStart]').first().waitFor();
  await click('[data-do=autoStart]');
  await page.locator('[data-do=showTrial]').waitFor();
  await click('[data-do=showHome]');
  await inspect('homeConsent');
  await click('[data-do=runHome]');
  await page.getByText('VPN для дома включён').first().waitFor();
  await inspect('homeActive');
  if(width===360){
   const msg=await page.locator('#gateway').innerText();
   assert(msg.includes('XRAY')&&msg.includes('Правила подписки')&&!msg.includes('РФ'));
  }
  await click('[data-do=stop]');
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
   assert.match(await page.innerText('#sharePlan'),/Всё через WireGuard/);
   assert.match(await page.innerText('#sharePlan'),/beam2pk\.conf/);
   assert(await page.isChecked('[name=plan][value=tunnel]'));
   assert.equal(routeReads,0);
   await click('[name=plan][value=local]+span');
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
   await page.getByText('Напрямую через провайдера').waitFor();
   assert.equal(await page.locator('#shareForm').count(),0);
   assert(!(await page.content()).includes('unit-only-configuration'));
   await inspect('shareIssued');
   assert.doesNotMatch(await page.innerText('#share'),/speedster|спидстер|hopper/i);
   Object.assign(share,{connected:true,viaVPN:true,lastHandshake:state.now});
   await click('[data-do=reloadShare]');
   await page.getByText('WireGuard · Подключён').waitFor();
   await page.getByText('Через VPN',{exact:true}).waitFor();
   assert(await page.isChecked('[name=plan][value=local]'));
   await downloadText('#saveDomains','domains-ru.txt',expanded);
   assert.equal(routeReads,expectedReads);
   await click('[name=plan][value=tunnel]+span');
   await click('#planGuide summary');
   assert.match(await page.innerText('#planGuide'),/только маршруты/);
   assert.equal(routeReads,expectedReads);
   await inspect('shareActive');
   await click('[data-do=askRevoke]');
   await click('dialog [data-do=close]');
   assert.equal(shareActions.length,2);
   await click('[data-do=askRevoke]');
   await click('[data-do=revokeShare]');
   await page.locator('#shareForm').waitFor();
   assert.deepEqual(shareActions,[{action:'create',endpoint:'bad.example.org'},{action:'create',endpoint:'wg.example.org'},{action:'revoke'}]);
   assert.equal(shareReads,6);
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
  assert.deepEqual(calls.slice(0,8),['import','autoStart','trial','autoStart','homeStart','stop','delete','preview']);
  assert.deepEqual(errors,[]);
  if(native){
   signedIn=true;
   const before=deviceRequests;
   Object.assign(state,{router:false,profileRouting:false,current:sub,library:[{...sub,count:sub.profiles.length}]});
   await page.goto(base);
   await page.locator('#summary [data-do=autoStart]').waitFor();
   assert(await page.locator('#gateway').isHidden());
   assert.equal(await page.locator('a[href="#share"]').count(),0);
   assert.equal(await page.locator('[data-do=configureNetwork]').count(),0);
   await click('#summary [data-do=autoStart]');
   await page.locator('#summary [data-do=stop]').waitFor();
   await inspect('desktopProxy');
   await click('#summary [data-do=stop]');
   await click('a[href="#diag"]');
   await page.getByText('Системный прокси и TUN').waitFor();
   assert.equal(await page.locator('[data-do=showUpdate]').count(),0);
   assert.equal(deviceRequests,before);
   state.router=true;
   await page.goto(base.replace('https:','http:')+'/#share');
   await page.locator('#summary [data-do=autoStart]').waitFor();
   assert.equal(await page.locator('a[href="#share"]').count(),0);
   assert.equal(shareReads,6);
   assert.deepEqual(errors,[]);
  }
  console.log('UI OK',width,native?'Xray + PC':'legacy',networkStarts+' network launches',calls.join(', '));
  await page.close();
 }
 }finally{await browser.close()}
})().catch(err=>{console.error(err);process.exitCode=1});
