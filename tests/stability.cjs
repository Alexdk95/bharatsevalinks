// Run: NODE_PATH=/path/to/node_modules TEST_URL=http://localhost:8081 node tests/stability.cjs
const {chromium}=require('playwright');
const assert=require('node:assert/strict');
const base=process.env.TEST_URL||'http://127.0.0.1:8081';
(async()=>{
 const browser=await chromium.launch({headless:true,args:['--no-sandbox']});
 for(const width of [320,390,412,1280]){
  const page=await browser.newPage({viewport:{width,height:844},isMobile:width<600,hasTouch:width<600});const errors=[];page.on('pageerror',e=>errors.push(e.message));
  await page.goto(base+'/about');await page.goto(base+'/');await page.locator('.cat-card').first().waitFor();
  const card=page.locator('.cat-card').nth(8);await card.scrollIntoViewIfNeeded();const y=await page.evaluate(()=>scrollY);
  await card.click();await page.locator('#detailView.show').waitFor();await page.waitForTimeout(100);
  const categoryUrl=page.url();assert(categoryUrl.includes('#category-'));
  const savedY=await page.evaluate(()=>history.state.homeY);
  await page.locator('.favorite-toggle').first().click();assert.equal(await page.locator('.favorite-toggle').first().getAttribute('aria-pressed'),'true');assert.equal(page.url(),categoryUrl);
  await page.locator('#backBtn').click();await page.locator('#detailView.show').waitFor({state:'hidden'});await page.waitForTimeout(100);
  assert(Math.abs((await page.evaluate(()=>scrollY))-savedY)<5,'home scroll not restored');
  await page.goForward();await page.locator('#detailView.show').waitFor();
  await page.reload();await page.locator('#detailView.show').waitFor();
  await page.locator('.header-search-button').click();await page.locator('#searchInput').fill('aadhaar');await page.locator('.search-result').first().waitFor();
  await page.goBack();await page.locator('#searchInput').waitFor({state:'hidden'});assert.equal(page.url(),categoryUrl);assert(await page.locator('#detailView').isVisible());
  await page.goForward();await page.locator('#searchInput').waitFor({state:'visible'});await page.locator('#searchClose').click();await page.locator('#searchInput').waitFor({state:'hidden'});
  await page.locator('#bnHome').click();await page.locator('#detailView.show').waitFor({state:'hidden'});
  await page.goBack();await page.waitForURL('**/about'); // No history trap on home.
  await page.goto(categoryUrl);await page.locator('#detailView.show').waitFor();await page.locator('#backBtn').click();await page.locator('#detailView.show').waitFor({state:'hidden'});assert(!page.url().includes('#category-'),'direct link Back must reach home');
  await page.locator('#todoInput').fill('Mobile regression task');await page.locator('#todoAdd').click();assert(await page.locator('.todo-item').last().innerText().then(t=>t.includes('Mobile regression task')));
  await page.locator('#notesArea').fill('Saved regression note');await page.waitForTimeout(650);
  await page.reload();await page.locator('.cat-card').first().waitFor();assert.equal(await page.locator('#notesArea').inputValue(),'Saved regression note');
  await page.locator('.header-search-button').click();await page.locator('#searchInput').fill('zzzz-no-service');await page.locator('.search-empty').waitFor();
  assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false);assert.deepEqual(errors,[]);
  console.log('PASS',width,'px: scroll, Back/Forward, reload, deep link, search history, favorites, notes, tasks, no JS errors');await page.close();
 }
 // Cached directory remains usable when its network request fails.
 const page=await browser.newPage();const errors=[];page.on('pageerror',e=>errors.push(e.message));
 await page.goto(base);await page.locator('.cat-card').first().waitFor();await page.route('**/api/categories',r=>r.abort());await page.reload();await page.locator('.cat-card').first().waitFor();assert((await page.locator('.cat-card').count())>0);await page.close();
 const fresh=await browser.newPage();await fresh.route('**/api/categories',r=>r.abort());await fresh.goto(base);await fresh.locator('.directory-status button').waitFor();await fresh.unroute('**/api/categories');await fresh.locator('.directory-status button').click();await fresh.locator('.cat-card').first().waitFor();await fresh.close();
 const restricted=await browser.newPage();await restricted.addInitScript(()=>{Storage.prototype.getItem=()=>{throw new DOMException('Blocked','SecurityError')};Storage.prototype.setItem=()=>{throw new DOMException('Blocked','SecurityError')}});restricted.on('pageerror',e=>errors.push(e.message));await restricted.goto(base);await restricted.locator('.cat-card').first().waitFor();await restricted.locator('#bnTheme').click();assert.deepEqual(errors,[]);await restricted.close();
 console.log('PASS network failure fallback, first-load retry, blocked storage');await browser.close();
})().catch(e=>{console.error(e);process.exit(1)});
