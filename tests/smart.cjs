// Offline UI only. No live credentials, DNS requests or network mutations.
const {chromium}=require('playwright');
const assert=require('node:assert/strict');
const path=require('node:path');
const fs=require('node:fs');
const out=process.env.BEAM_UI_OUT;
const base='https://panel.invalid',dir=path.join(__dirname,'..','internal','web','static');
async function check(browser,width,mh){
 const c=await browser.newContext({viewport:{width,height:850},locale:'ru-RU'});
 try{
  const page=await c.newPage(),errors=[];
  page.setDefaultTimeout(5000);
  page.on('pageerror',err=>errors.push(err.message));
  const now=Math.floor(Date.now()/1000);
  const sub={id:'lab',title:'Тестовая подписка',kind:'url',format:mh?'VLESS':'Xray JSON',status:'unverified',selected:'one',member:0,splitRU:mh,hasMihomo:mh,nativeXray:!mh,hasXray:!mh,providerRules:!mh,profiles:[{id:'one',name:'Германия',members:1,country:'DE',network:'TCP',security:'TLS',ms:0}]};
  const options={mode:'tun',autoMode:true,scope:'client',clients:[],routing:{mode:'smart',direct:[],vpn:[],presets:['chatgpt','youtube']},reconnect:true,autoStart:true};
  const keys='chatgpt claude gemini perplexity youtube spotify twitch netflix tiktok telegram whatsapp discord instagram facebook x reddit google github gitlab notion slack steam epic battlenet riot'.split(' ');
  const smartCatalog=Object.fromEntries(keys.map(id=>[id,[id+'.example']]));
  smartCatalog.chatgpt=['chatgpt.com'];
  smartCatalog.youtube=['youtube.com','googlevideo.com'];
  let writes=0;
  await page.route('**/*',r=>{
   const req=r.request(),url=new URL(req.url()),p=url.pathname;
   if(url.origin!==base){errors.push('external');return r.abort()}
   if(req.method()!=='GET'){writes++;return r.abort()}
   if(['/','/app.css','/app.js','/mark.svg'].includes(p))return r.fulfill({path:path.join(dir,p==='/'?'index.html':p.slice(1))});
   if(p==='/api/state')return r.fulfill({json:{router:true,sharing:true,bootResume:true,profileRouting:true,probe:true,probeRouting:'smart',probeCategories:options.routing.presets,revision:'1',version:'0.21.0',now,lifetime:120,library:[sub],current:sub,proxy:{runID:'idle',running:false,confirmed:false}}});
   if(p==='/api/devices')return r.fulfill({json:{devices:[],options,recommendation:{engine:mh?'mihomo':'xray',mode:'tun',reason:'Доступен интерфейс TUN.'},smartCatalog}});
   if(p==='/api/share')return r.fulfill({json:{enabled:true,wan:mh?'eth2.2':'ppp1',active:true,ready:true,guarded:true,viaVPN:false,connected:false,address:'10.214.84.2/32',endpoint:'203.0.113.10',port:51828,kit:{revision:'780ffd6749c1',domains:['example.org','video.example'],prefixes:['203.0.113.128/25','198.51.100.1/32']}}});
   errors.push(p);return r.abort();
  });
  const shot=async name=>{
   assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth+1||[...document.querySelectorAll('dialog[open]')].some(d=>d.scrollWidth>d.clientWidth+1)),false,'overflow');
   if(out)await page.screenshot({path:path.join(out,name+'-'+width+'.png')});
  };
  await page.goto(base);
  await page.click('[data-do=configureNetwork]');
  await page.waitForSelector('#smartGrid, .smartGrid');
  assert.deepEqual(await page.locator('[name=smart]:enabled').evaluateAll(ss=>ss.map(v=>v.value)),keys);
  assert.equal(await page.locator('.smartGroup').count(),5);
  assert.deepEqual(await page.locator('#networkForm [name=route]+span').allTextContents(),['Умный VPN','По подписке','РФ и Steam напрямую']);
  assert.equal(await page.locator('[name=route][value=provider]').isDisabled(),mh);
  assert.equal(await page.locator('[name=route]:checked').inputValue(),'smart');
  assert.equal(await page.innerText('#smartCount'),'Выбрано · 2');
  const mode=id=>page.click('[name=route][value='+id+']+span');
  await mode('ru');
  assert.equal(await page.locator('#smartBox').isVisible(),false);
  assert.equal(await page.locator('#ruRules').isVisible(),true);
  assert.match(await page.innerText('#routeHint'),/домены Steam/);
  if(!mh){
   await mode('provider');
   assert.match(await page.innerText('#routeHint'),/Правила Xray/);
   assert.equal(await page.locator('#ruRules').isVisible(),false);
  }
  await mode('smart');
  assert.deepEqual(await page.locator('[name=smart]:checked').evaluateAll(ss=>ss.map(v=>v.value)),['chatgpt','youtube']);
  assert.equal(await page.locator('[name=mode]:checked').inputValue(),'auto');
  await page.locator('#networkForm .routes').evaluate(e=>e.scrollIntoView({block:'start'}));
  await shot('smart');
  await page.click('#ruRules summary');
  await page.fill('[name=extraDirect]','a.youtube.com');
  assert.ok(await page.locator('#networkForm [type=submit]').isDisabled());
  assert.match(await page.innerText('#smartPreview'),/Конфликт/);
  await page.fill('[name=extraDirect]','');
  await page.fill('#smartFind','sTeaM');
  await page.press('#smartFind','Enter');
  assert.equal(await page.locator('.smartGroup:visible').count(),1);
  await page.check('[name=smart][value=steam]');
  assert.equal(await page.innerText('#smartCount'),'Выбрано · 3');
  await page.fill('#smartFind','GitHub');
  assert.equal(await page.locator('.smartGrid label:visible').count(),1);
  await page.fill('#smartFind','unknown');
  assert.equal(await page.locator('#smartEmpty').isVisible(),true);
  await page.fill('#smartFind','');
  assert.equal(await page.locator('.smartGroup:visible').count(),5);
  await mode('ru');
  await mode('smart');
  assert.deepEqual(await page.locator('[name=smart]:checked').evaluateAll(ss=>ss.map(v=>v.value)),['chatgpt','youtube','steam']);
  assert.match(await page.innerText('#smartPreview'),/Steam/);
  assert.equal(await page.locator('[name=smart][value=google]').isChecked(),false);
  await page.keyboard.press('Escape');
  options.routing.presets.push('retired');
  await page.click('[data-do=configureNetwork]');
  await page.waitForSelector('#smartPreview');
  assert.match(await page.innerText('#smartPreview'),/Не все сохранённые/);
  assert.ok(await page.locator('#networkForm [type=submit]').isDisabled());
  await page.keyboard.press('Escape');
  options.routing={mode:'global',direct:[],vpn:[]};
  await page.click('[data-do=configureNetwork]');
  await page.waitForSelector('#legacyRoute');
  assert.equal(await page.locator('[name=route]:checked').count(),0);
  assert.ok(await page.locator('#networkForm [type=submit]').isDisabled());
  await page.keyboard.press('Escape');
  await page.click('a[href="#share"]');
  await page.waitForSelector('#smartTXT');
  assert.match(await page.innerText('body'),/WAN раздачи/);
  assert.ok((await page.innerText('body')).includes((mh?'eth2.2':'ppp1')+' · автоматически'));
  await page.locator('#sharePlan').evaluate(e=>e.scrollIntoView({block:'start'}));
  await shot('sharing');
  assert.match(await page.innerText('#sharePlan'),/WAN получателя неизвестен/);
  for(const [id,expected] of [['smartTXT','example.org\r\nvideo.example\r\n198.51.100.1\r\n'],['smartBAT','route ADD 203.0.113.128 MASK 255.255.255.128 0.0.0.0\r\n']]){
    const [download]=await Promise.all([page.waitForEvent('download'),page.click('#'+id)]);
    assert.equal(fs.readFileSync(await download.path(),'utf8'),expected);
    if(out&&width===360)await download.saveAs(path.join(out,download.suggestedFilename()+(id==='smartBAT'?'.txt':'')));
  }
  if(out&&width===360){
   const [guide]=await Promise.all([page.waitForEvent('download'),page.click('#smartHelp')]);
   await guide.saveAs(path.join(out,guide.suggestedFilename()));
  }
  await page.click('[name=plan][value=tunnel]+span');
  assert.match(await page.innerText('#planGuide'),/Весь внешний трафик/);
  assert.equal(writes,0);
  page.once('dialog',dialog=>dialog.dismiss());
  await page.click('#changeGuard');
  assert.equal(writes,0);
  assert.deepEqual(errors,[]);
  console.log('OK smart',width,mh?'Mihomo':'Xray');
 } finally{await c.close()}
}
(async()=>{const browser=await chromium.launch({executablePath:process.env.CHROME_PATH,headless:true});
try{await check(browser,360,true);await check(browser,1280,false)}finally{await browser.close()}})().catch(e=>{console.error(e);process.exitCode=1});
