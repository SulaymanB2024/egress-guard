// Native qualification for the reviewed MSN open-component rules. Local fixture,
// actual MV3 in disposable Chrome; no real MSN requests or personal profile.
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {fileURLToPath} from "node:url";
import {build, loadLists, FILTER_LISTS} from "../../../scripts/build-browser.mjs";
import {startServer} from "../../../lab/lib/server.mjs";
import {setUpCompanion} from "../../../lab/lib/browser.mjs";
import {launch, stockProfile, removeProfile, DEFAULT_CHROME, sleep} from "../support/cdp.mjs";

const here = path.dirname(fileURLToPath(import.meta.url)), cache = path.join(here, "../../../.cache");
fs.mkdirSync(cache, {recursive:true});
const work = fs.mkdtempSync(path.join(cache,"cosmetic-shadow-native-")), profile=path.join(work,"profile"), dist=path.join(work,"dist");
fs.mkdirSync(profile); stockProfile(profile);
const text = "@@||msn.com/private^$elemhide\n##.fixture-unrelated-ad\n";
const source = {...FILTER_LISTS.find(s=>s.id==="easylist"),name:"Synthetic shadow fixture",url:"fixture://cosmetic-shadow",
  stale:false,version:"fixture",fetched_at:Date.now()/1000,sha256:crypto.createHash("sha256").update(text).digest("hex")};
build({out:dist,lists:loadLists(path.join(here,"../fixtures/feeds"),{allowSmall:true,allowMissing:true}),filters:{easylist:{text,source}}});
const html = `<!doctype html><title>MSN component fixture</title><h1 id="main">Main story</h1><entry-point id="entry"></entry-point><div id="article-banner" class="consumption-page-banner-wrapper"><div class="consumption-page-banner-ad"><display-ads></display-ads></div></div>
<script>
// Fill the old discovery budget before the reviewed components are reached.
// These ordinary open roots must not crowd out the measured ad roots.
for(let i=0;i<132;i++){const e=document.createElement('div');document.getElementById('entry').before(e);e.attachShadow({mode:'open'}).innerHTML='<span>Editorial</span>';}
const entry=document.getElementById("entry").attachShadow({mode:"open"});
entry.innerHTML='<div id="banner" class="ad-banner-wrapper" role="banner"><div class="display-ads-container"><display-ads></display-ads></div><div class="ad-banner-placeholder shimmer"></div></div><cs-responsive-feed-layout id="feed"></cs-responsive-feed-layout><me-stripe-tile id="paid"></me-stripe-tile><me-stripe-tile id="organic"></me-stripe-tile><nav id="nav"><me-stripe-tile id="nav-tile"></me-stripe-tile></nav><views-native-ad id="native"></views-native-ad><above-river-block id="river"></above-river-block><above-river-block id="river-protected"></above-river-block><div id="river-reserve" style="min-height:373px"><above-river-block id="river-outer"></above-river-block></div>';
const displayLabel = host => host.attachShadow({mode:'open'}).innerHTML='<div class="displayAdContainer"><div class="displayAdWCContainer"></div><a class="adSlugDisabled" tabindex="-1"><span>Sponsored</span></a></div>';
displayLabel(entry.getElementById('banner').querySelector('display-ads'));
displayLabel(document.getElementById('article-banner').querySelector('display-ads'));
const feed=entry.getElementById("feed").attachShadow({mode:"open"});
feed.innerHTML='<cs-responsive-card id="displayAdCard"></cs-responsive-card><cs-responsive-card id="nativead-river-1"></cs-responsive-card><cs-responsive-card id="nativead-paid"></cs-responsive-card><cs-responsive-card id="nativead-publisher"></cs-responsive-card><cs-responsive-card id="nativead-river-protected"></cs-responsive-card><cs-responsive-card id="nativead-river-closed"></cs-responsive-card>';
const display=feed.getElementById('displayAdCard');
display.setAttribute('role','article');
display.innerHTML='<div id="displayAdCard"><display-ads></display-ads></div>';
displayLabel(display.querySelector('display-ads'));
display.attachShadow({mode:'open'}).innerHTML='<div class="root"><slot></slot></div>';
feed.getElementById('nativead-river-1').attachShadow({mode:"open"}).innerHTML='<div>Advertisement</div>';
const nativeMarkup=label=>'<div class="content-card-container"><img><a href="/offer">A partner offer</a>'+'<span> </span>'.repeat(100)+'<a href="/about" class="attribution ad-label">'+label+'</a></div>';
feed.getElementById('nativead-paid').attachShadow({mode:'open'}).innerHTML=nativeMarkup('Sponsored');
feed.getElementById('nativead-publisher').attachShadow({mode:'open'}).innerHTML=nativeMarkup('Partner news');
feed.getElementById("nativead-river-protected").attachShadow({mode:"open"}).innerHTML='<form><input aria-label="Search"><button>Checkout</button></form>';
feed.getElementById("nativead-river-closed").attachShadow({mode:"closed"}).innerHTML='<p>Uninspectable content</p>';
const nativeNavigation=document.createElement('div');nativeNavigation.id='native-navigation';nativeNavigation.className='desktop-feed';nativeNavigation.setAttribute('role','navigation');
nativeNavigation.innerHTML='<button id="feed-action">Search</button><cs-feed-layout id="nav-feed"></cs-feed-layout>';
entry.append(nativeNavigation);
const navFeed=entry.getElementById('nav-feed').attachShadow({mode:'open'});
navFeed.innerHTML='<cs-responsive-card id="nativead-nav-paid"></cs-responsive-card><cs-responsive-card id="nativead-nav-publisher"></cs-responsive-card><a href="/story">Ordinary story</a>';
navFeed.getElementById('nativead-nav-paid').attachShadow({mode:'open'}).innerHTML=nativeMarkup('Sponsored');
navFeed.getElementById('nativead-nav-publisher').attachShadow({mode:'open'}).innerHTML=nativeMarkup('Partner news');
entry.getElementById('feed-action').addEventListener('click',()=>{window.__feedActionWorked=true;});
for(const id of ["paid","organic","nav-tile"]) {
 const label=id==="organic"?"News":"ad";
 entry.getElementById(id).attachShadow({mode:"open"}).innerHTML='<div class="me-stripe-tile-content"><a href="/story"><span class="me-stripe-title-subtitle">'+label+'</span>Link</a></div>';
}
entry.getElementById("native").attachShadow({mode:"open"}).innerHTML='<div class="native-ad-container" id="native-slot">Advertisement</div>';
for(const id of ['river','river-protected','river-outer']) {
 const r=entry.getElementById(id).attachShadow({mode:'open'});
 r.innerHTML='<div><h2 class="heading c4">Sponsored Content </h2><views-native-ad class="fetched"></views-native-ad>'+(id==='river-protected'?'<form><button>Account</button></form>':'')+'</div>';
 const view=r.querySelector('views-native-ad').attachShadow({mode:'open'});
 view.innerHTML='<div class="native-ad-container"></div>';
 for(let i=0;i<3;i++) {
  const card=document.createElement('responsive-views-ad-card');view.querySelector('.native-ad-container').append(card);
  const root=card.attachShadow({mode:'open'});root.innerHTML='<cs-responsive-card role="article"></cs-responsive-card>';
  root.querySelector('cs-responsive-card').attachShadow({mode:'open'}).innerHTML='<div class="content-card-container"><img><span class="attribution">Partner</span><a class="heading" href="/offer">A paid partner offer</a><span>Sponsored</span>'+ '<span> </span>'.repeat(110)+'</div>';
 }
}
</script>`;
const rtHTML = `<!doctype html><title>RT ad reservation fixture</title><header><nav id="rt-nav"><a href="/movies">Movies</a></nav><div id="header_and_leaderboard"><div id="top_leaderboard_wrapper" class="leaderboard_wrapper"><ad-unit id="top-unit"></ad-unit></div></div></header><main id="rt-main"><h1>Movie details</h1><aside id="rt-rail" class="adColumn"><div class="adColumn__content"><ad-unit id="rail-unit"></ad-unit></div></aside></main>
<script>for(const id of ['top-unit','rail-unit']) {const unit=document.getElementById(id);unit.append(document.createElement('div'));unit.attachShadow({mode:'open'}).innerHTML='<style></style><div><slot></slot><a class="hide">Advertise With Us</a><slot></slot></div>';}</script>`;
const server=await startServer({certDir:path.join(work,"cert"),handle(req,res,url){
  res.writeHead(200,{"content-type":"text/html"});res.end(url.hostname === "www.rottentomatoes.com" ? rtHTML : url.pathname === "/phone-fixture" ? html.replaceAll('class="heading c4"','class="heading c1"') : html);
}});
const browser=launch({bin:DEFAULT_CHROME,profile,args:[`--host-resolver-rules=MAP * 127.0.0.1:${server.port}`,`--ignore-certificate-errors-spki-list=${server.spki}`,"--no-proxy-server","--disable-quic"],timeout:45000});
try {
  await browser.cdp("Browser.getVersion");
  await setUpCompanion(browser,path.join(dist,"chrome"),"standard",[]);
  const {targetId}=await browser.cdp("Target.createTarget",{url:"about:blank"});
  const page=(await browser.cdp("Target.attachToTarget",{targetId,flatten:true})).sessionId;
  let context=null;
  browser.on("Runtime.executionContextCreated",(p,s)=>{if(s===page&&(p.context.name.includes("Flypaper")||p.context.origin.startsWith("chrome-extension://")))context=p.context.id;});
  browser.on("Runtime.executionContextDestroyed",(p,s)=>{if(s===page&&p.executionContextId===context)context=null;});
  await browser.cdp("Runtime.enable",{},page);await browser.cdp("Page.enable",{},page);
  const state=()=>browser.evaluate(page,`(()=>{const e=document.getElementById("entry")?.shadowRoot;if(!e)return null;const f=e.getElementById("feed").shadowRoot,n=e.getElementById('nav-feed').shadowRoot;
    const show=n=>!!n&&getComputedStyle(n).display!=="none";
    const tile=id=>{const t=e.getElementById(id);return show(t)&&show(t.shadowRoot.querySelector(".me-stripe-tile-content"));};
    return {banner:show(e.getElementById("banner")),articleBanner:show(document.getElementById('article-banner')),display:show(f.getElementById("displayAdCard")),native:show(f.getElementById("nativead-river-1")),nativePaid:show(f.getElementById('nativead-paid')),publisher:show(f.getElementById('nativead-publisher')),navQualified:show(n.getElementById('nativead-nav-paid')),navPublisher:show(n.getElementById('nativead-nav-publisher')),feedNavigation:show(e.getElementById('native-navigation')),feedAction:show(e.getElementById('feed-action')),protected:show(f.getElementById("nativead-river-protected")),closed:show(f.getElementById("nativead-river-closed")),paid:tile("paid"),organic:tile("organic"),nav:tile("nav-tile"),slot:show(e.getElementById("native").shadowRoot.getElementById("native-slot")),river:show(e.getElementById('river')),riverOuter:show(e.getElementById('river-reserve')),riverInner:show(e.getElementById('river-outer')),'river-protected':show(e.getElementById('river-protected')),main:show(document.getElementById("main"))};})()`);
  async function until(pred,label,read=state){let last;const end=Date.now()+45000;while(Date.now()<end){last=await read().catch(()=>null);if(last&&pred(last)){console.log("PASS",label);return last;}await sleep(250);}const status=context!=null?await browser.cdp("Runtime.evaluate",{contextId:context,expression:"globalThis.__EGCosmetic?.status()",returnByValue:true},page).catch(()=>null):null;throw Error(label+": "+JSON.stringify(last)+"; cosmetic policy "+JSON.stringify(status?.result?.value||"unavailable"));}
  await browser.cdp("Page.navigate",{url:"https://www.msn.com/shadow-fixture"},page);
  const found=await until(s=>["banner","articleBanner","display","native","nativePaid","navQualified","paid","slot","river","riverOuter"].every(k=>s[k]===false),"reviewed MSN shadow and article ad slots hidden despite discovery saturation");
  for(const k of ["publisher","navPublisher","feedNavigation","feedAction","protected","closed","organic","nav","main","river-protected"])assert.equal(found[k],true,k);
  console.log("PASS protected, closed shadow, editorial, navigation and main content remain");
  const feedPoint=await browser.evaluate(page,`(()=>{const n=document.getElementById('entry').shadowRoot.getElementById('feed-action');n.scrollIntoView({block:'center'});const r=n.getBoundingClientRect();return{x:r.x+r.width/2,y:r.y+r.height/2}})()`);
  await browser.cdp('Input.dispatchMouseEvent',{type:'mousePressed',...feedPoint,button:'left',clickCount:1},page);
  await browser.cdp('Input.dispatchMouseEvent',{type:'mouseReleased',...feedPoint,button:'left',clickCount:1},page);
  assert.equal(await browser.evaluate(page,'window.__feedActionWorked'),true);console.log('PASS measured feed navigation action remains functional');
  const navRoot=`document.getElementById('entry').shadowRoot.getElementById('nav-feed').shadowRoot`;
  await browser.evaluate(page,`(()=>{const root=${navRoot},form=document.createElement('form');form.id='repurposed-form';root.append(form);form.append(root.getElementById('nativead-nav-paid'));})()`);
  await until(s=>s.navQualified,"native paid child restores after reparenting into a form");
  await browser.evaluate(page,`(()=>{const root=${navRoot};root.append(root.getElementById('nativead-nav-paid'));root.getElementById('repurposed-form').remove();})()`);
  await until(s=>!s.navQualified,"native paid child requalifies in the measured feed");
  const nativePaidRoot = `document.getElementById('entry').shadowRoot.getElementById('feed').shadowRoot.getElementById('nativead-paid').shadowRoot`;
  await browser.evaluate(page,`(()=>{const input=document.createElement('input');input.id='native-late-control';${nativePaidRoot}.append(input)})()`);
  await until(s=>s.nativePaid,"a late core input restores the dense native slot");
  await browser.evaluate(page,`${nativePaidRoot}.querySelector('#native-late-control').remove()`);
  await until(s=>!s.nativePaid,"qualified dense native slot re-hides after the control is removed");
  const lastRiverCard = `document.getElementById('entry').shadowRoot.getElementById('river').shadowRoot.querySelector('views-native-ad').shadowRoot.querySelectorAll('responsive-views-ad-card')[2].shadowRoot.querySelector('cs-responsive-card').shadowRoot`;
  await browser.evaluate(page,`(()=>{const button=document.createElement('button');button.id='late-control';button.textContent='Sign in';${lastRiverCard}.append(button)})()`);
  await until(s=>s.river,"late core control in the third dense paid card restores the row");
  await browser.evaluate(page,`${lastRiverCard}.querySelector('#late-control').remove()`);
  await until(s=>!s.river,"dense paid row is reconsidered after the core control is removed");
  await browser.evaluate(page,`(()=>{const e=document.getElementById('entry').shadowRoot.getElementById('river-reserve');const h=document.createElement('h2');h.textContent='More stories';e.append(h)})()`);
  await until(s=>s.riverOuter&&s.riverInner===false,"exclusive river reservation restores around an editorial sibling");
  const disclosure = `document.getElementById('entry').shadowRoot.getElementById('feed').shadowRoot.getElementById('displayAdCard').querySelector('display-ads').shadowRoot.querySelector('a')`;
  await browser.evaluate(page,`${disclosure}.setAttribute('tabindex','0')`);
  await until(s=>s.display,"focusable disclosure restores the card");
  await browser.evaluate(page,`${disclosure}.removeAttribute('tabindex')`);
  await until(s=>!s.display,"disabled disclosure returns to the empty reservation");
  await browser.evaluate(page,`document.getElementById('article-banner').querySelector('display-ads').shadowRoot.querySelector('a').setAttribute('href','/privacy')`);
  await until(s=>s.articleBanner,"privacy link restores the document-level reservation");
  await browser.evaluate(page,`document.getElementById('entry').shadowRoot.getElementById('feed').shadowRoot.getElementById('nativead-paid').shadowRoot.querySelector('.attribution').textContent='Publisher'`);
  await until(s=>s.nativePaid,"native card restores when its paid disclosure disappears");
  await browser.evaluate(page,`document.getElementById("entry").shadowRoot.getElementById("feed").shadowRoot.getElementById("displayAdCard").shadowRoot.innerHTML='<h2>New real content</h2>'`);
  await until(s=>s.display===true,"new shadow content releases the former blank ad reservation");
  await browser.evaluate(page,`document.getElementById("entry").shadowRoot.getElementById("paid").shadowRoot.querySelector(".me-stripe-title-subtitle").textContent="News"`);
  await until(s=>s.paid===true,"paid label mutation restores the component");
  await browser.evaluate(page,`document.getElementById('entry').shadowRoot.getElementById('river').shadowRoot.querySelector('h2').textContent='More stories'`);
  await until(s=>s.river===true,"sponsored river label mutation restores the component");
  if(context!=null) {
    await browser.cdp("Runtime.evaluate",{contextId:context,expression:"globalThis.__EGCosmetic?.setGeneric(false)",returnByValue:true},page);
    await until(s=>s.banner&&s.native&&s.slot,"site pause restores shadow reservations");
  }
  await browser.cdp("Page.navigate",{url:"https://www.msn.com/private"},page);
  await until(s=>s.banner&&s.articleBanner&&s.display&&s.native&&s.nativePaid&&s.paid&&s.slot&&s.river,"source page exemption protects all shadow components");
  await browser.cdp("Page.navigate",{url:"https://other.test/shadow-fixture"},page);
  await until(s=>s.banner&&s.articleBanner&&s.display&&s.native&&s.nativePaid&&s.paid&&s.slot&&s.river,"no arbitrary shadow rules on another site");
  await browser.cdp("Page.navigate",{url:"https://www.rottentomatoes.com/shadow-fixture"},page);
  const rtState=()=>browser.evaluate(page,`Object.fromEntries(['header_and_leaderboard','rt-rail','rt-nav','rt-main'].map(id=>[id,document.getElementById(id)?getComputedStyle(document.getElementById(id)).display!=='none':null]))`);
  await until(s=>s.header_and_leaderboard===false&&s['rt-rail']===false&&s['rt-nav']&&s['rt-main'],"RT measured empty leaderboard and rail collapse; navigation and movie details stay",rtState);
  await browser.evaluate(page,`document.getElementById('top-unit').shadowRoot.querySelector('a').setAttribute('href','/privacy')`);
  await until(s=>s.header_and_leaderboard&&s['rt-rail']===false,"RT reservation restores when disclosure becomes a privacy link",rtState);
  await browser.cdp("Emulation.setDeviceMetricsOverride",{width:390,height:844,deviceScaleFactor:1,mobile:false},page);
  await browser.cdp("Page.navigate",{url:"https://www.msn.com/phone-fixture"},page);
  await until(s=>!s.river&&!s.riverOuter&&!s.nativePaid&&!s.navQualified&&s.publisher&&s.navPublisher&&s.feedAction&&s.main&&s.nav,"phone c1 river and qualified native slots hide; publisher and primary controls remain");
  if(context!=null) {
    await browser.cdp("Runtime.evaluate",{contextId:context,expression:"globalThis.__EGCosmetic?.setGeneric(false)",returnByValue:true},page);
    await until(s=>s.river&&s.nativePaid&&s.main,"phone site Pause restores both paid surfaces");
  }
}finally {
  await browser.close(); await removeProfile(profile); await server.close();fs.rmSync(work,{recursive:true,force:true});
}
