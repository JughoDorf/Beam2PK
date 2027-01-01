// Offline. All requests are intercepted and all clocks are synthetic.
const {chromium}=require('playwright');
const assert=require('node:assert/strict');
const path=require('node:path');
const dir=path.join(__dirname,'..','internal','web','static');
const base='https://panel.invalid';
async function exercise(browser,width){
 const ctx=await browser.newContext({viewport:{width,height:800},locale:'ru-RU'});
 try{
  const page=await ctx.newPage(),errors=[];
  const start=1800000000;
  let now=start,mode='normal',reads=0,actions=0,release;
  let proxy={runID:'one',captureID:'entry',home:true,running:true,confirmed:true,route:'PROXY',
   since:start-40,checked:start,guardChecked:start,validFor:32,
   network:{mode:width<400?'tun':'tproxy',scope:'home',routing:{mode:'ru',direct:[],vpn:[]},reconnect:true,autoStart:true}};
  const sub={id:'1',kind:'url',title:'Тест',format:'VLESS',status:'unverified',selected:'a',member:0,splitRU:true,hasMihomo:true,
   profiles:[{id:'a',name:'Сервер',members:1,country:'DE',network:'TCP',security:'TLS',ms:0}]};
  const state=()=>({now,proxy,version:'test',router:true,profileRouting:true,revision:'a',library:[sub],current:sub,probe:true,lifetime:120});
  page.on('pageerror',e=>errors.push(String(e)));
  await page.route('**/*',async r=>{
   const req=r.request(),url=new URL(req.url()),p=url.pathname;
   if(url.origin===base&&['/','/app.js','/app.css','/mark.svg'].includes(p))
    return r.fulfill({path:path.join(dir,p==='/'?'index.html':p.slice(1))});
   if(url.origin!==base||!['/api/state','/api/action'].includes(p)){errors.push(p);return r.abort()}
   if(p==='/api/action'){
    actions++;
    if(req.postDataJSON().action!=='stop')errors.push('unexpected action');
    proxy={runID:'idle',confirmed:false,running:false,since:0};
    return r.fulfill({json:state()});
   }
   if(req.headers()['x-beam2pk-status']!=='live')return r.fulfill({json:state()});
   reads++;
   if(mode==='busy')return r.fulfill({status:409,json:{busy:true}});
   if(mode==='offline')return r.abort();
   if(req.headers()['x-beam2pk-view']!==['a',proxy.runID,proxy.running,proxy.since].join('/'))return r.fulfill({json:state()});
   const {network,...small}=proxy;
   if(mode==='hold')await new Promise(done=>{release=done});
   return r.fulfill({json:{live:true,now,version:'test',revision:'a',proxy:small,status:sub.status,probe:true}}).catch(()=>{});
  });
  await page.clock.install({time:new Date((start-10)*1000)});
  await page.clock.pauseAt(new Date(start*1000));
  page.setDefaultTimeout(4000);
  await page.goto(base);
  const settle=async()=>page.waitForFunction(()=>!busy&&!liveRead,null,{polling:20,timeout:3500});
  const advance=async seconds=>{
   now+=seconds;
   if(proxy.running)proxy.checked=proxy.guardChecked=now;
   await page.clock.runFor(seconds*1000);
   await settle();
  };
  const visible=async value=>page.evaluate(v=>{
   Object.defineProperty(document,'hidden',{value:!v,configurable:true});
   document.dispatchEvent(new Event('visibilitychange'));
  },value);
  await settle();
  const title=()=>page.locator('#gateway').innerText();
  assert.match(await title(),/Выход VPN проверен/);
  await page.evaluate(()=>{const input=document.querySelector('#query');input.focus();input.value='Сервер'});
  for(let i=0;i<6;i++)await advance(10);
  assert.equal(reads,6);
  assert.equal(await page.evaluate(()=>state.proxy.guardChecked),now);
  assert.equal(await page.evaluate(()=>document.activeElement.id),'query');
  assert.match(await title(),/Выход VPN проверен/);
  assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),true);
  await visible(false);
  await advance(60);
  assert.equal(reads,6);
  await visible(true);await settle();
  assert.equal(reads,7);
  assert.match(await title(),/Выход VPN проверен/);
  await page.evaluate(()=>show('Черновик','<input id="unsaved" value="draft">'));
  await advance(12);
  assert.equal(reads,7);
  assert.equal(await page.inputValue('#unsaved'),'draft');
  await page.evaluate(()=>document.querySelector('dialog').close());
  await page.waitForFunction(()=>!document.querySelector('#unsaved'));
  await advance(1);
  assert.equal(reads,8);
  mode='busy';
  await advance(10);
  assert.match(await title(),/Выход VPN проверен/);
  // Allow each busy response through before the next timer. A single
  // large clock jump could instead simulate a six-second network timeout.
  for(let tick=0;tick<24;tick++)await advance(1);
  assert.ok(reads>=13&&reads<=17,'bounded retries without overlapping requests');
  assert.doesNotMatch(await title(),/Выход VPN проверен/);
  mode='normal';await advance(4);
  assert.match(await title(),/Выход VPN проверен/);
  mode='offline';await advance(10);
  assert.doesNotMatch(await title(),/Выход VPN проверен/);
  mode='normal';await advance(5);
  assert.match(await title(),/Выход VPN проверен/);
  const previous=proxy;
  proxy={...proxy,running:false,confirmed:false,retryAt:now+20,route:'DIRECT',since:0};
  await advance(10);
  assert.match(await title(),/Переподключение/);
  proxy={...previous,since:now,captureID:'replacement'};
  await advance(6);
  assert.match(await title(),/Выход VPN проверен/);
  assert.equal(actions,0);
  mode='hold';
  await page.clock.runFor(10000);
  for(let n=0;!release&&n<80;n++)await new Promise(r=>setTimeout(r,20));
  assert.ok(release);
  await page.evaluate(()=>document.querySelector('#gateway [data-do=stop]').click());
  await settle();release();
  await advance(12);
  assert.equal(actions,1);
  assert.match(await title(),/VPN выключен/);
  assert.deepEqual(errors,[]);
  console.log(width,'px: visible, hidden, dialog, busy, expiry, offline, recovery and stop OK');
 }finally{await ctx.close()}
}
(async()=>{
 const browser=await chromium.launch({executablePath:process.env.CHROME_PATH||undefined,headless:true});
 try{for(const w of [360,1280])await exercise(browser,w)}finally{await browser.close()}
})().catch(e=>{console.error(e);process.exitCode=1});
