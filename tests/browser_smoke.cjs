// Actual file:// browser smoke test. All inputs are artificial, non-firmware files.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { pathToFileURL } = require("node:url");
const { spawn, execFileSync } = require("node:child_process");
const { setTimeout: delay } = require("node:timers/promises");

async function waitFor(fn, description) {
  for (let tryNo=0; tryNo<100; tryNo++) {
    const value=await fn();
    if (value) return value;
    await delay(100);
  }
  throw new Error("Timed out: "+description);
}
async function run() {
  let browser;
  for (const candidate of ["google-chrome","google-chrome-stable","chromium","chromium-browser"]) {
    try {browser=execFileSync("which",[candidate],{encoding:"utf8"}).trim();break;} catch {}
  }
  assert.ok(browser,"Chrome/Chromium must be installed for the real-browser test");
  console.log("Browser:",execFileSync(browser,["--version"],{encoding:"utf8"}).trim());
  const tmp=fs.mkdtempSync(path.join(os.tmpdir(),"pc05-browser-test-"));
  const profile=path.join(tmp,"profile");
  const small=path.join(tmp,"synthetic-short.bin");
  const fake=path.join(tmp,"synthetic-wrong-hash.bin");
  fs.writeFileSync(small,Buffer.alloc(7,0xA5));
  fs.writeFileSync(fake,Buffer.alloc(88392,0xA5));
  const chrome=spawn(browser,["--headless","--no-sandbox","--disable-gpu","--disable-background-networking","--no-first-run","--disable-default-apps","--remote-debugging-port=0","--user-data-dir="+profile,"about:blank"],{stdio:"ignore"});
  let socket;
  try {
    const port=await waitFor(()=>{
      try{return fs.readFileSync(path.join(profile,"DevToolsActivePort"),"utf8").split("\n")[0];}catch{return null;}
    },"Chrome DevTools endpoint");
    const targets=await (await fetch("http://127.0.0.1:"+port+"/json/list")).json();
    const target=targets.find(t=>t.type==="page");
    assert.ok(target,"browser page available");
    socket=new WebSocket(target.webSocketDebuggerUrl);
    await new Promise((resolve,reject)=>{socket.addEventListener("open",resolve,{once:true});socket.addEventListener("error",reject,{once:true});});
    let seq=0;const pending=new Map();
    socket.addEventListener("message",event=>{
      const msg=JSON.parse(event.data);
      if(!msg.id)return;
      const resolver=pending.get(msg.id);
      if(!resolver)return;
      pending.delete(msg.id);
      msg.error?resolver.reject(new Error(JSON.stringify(msg.error))):resolver.resolve(msg.result);
    });
    const cdp=(method,params={})=>new Promise((resolve,reject)=>{
      const id=++seq;pending.set(id,{resolve,reject});
      socket.send(JSON.stringify({id,method,params}));
    });
    const evaluate=async expression=>{
      const r=await cdp("Runtime.evaluate",{expression,returnByValue:true,awaitPromise:true});
      if(r.exceptionDetails)throw new Error(JSON.stringify(r.exceptionDetails));
      return r.result.value;
    };
    await cdp("Page.enable");
    await cdp("Emulation.setDeviceMetricsOverride",{width:960,height:1000,deviceScaleFactor:1,mobile:false});
    await cdp("Network.enable");
    await cdp("Network.emulateNetworkConditions",{offline:true,latency:0,downloadThroughput:0,uploadThroughput:0});
    const url=pathToFileURL(path.resolve("pc05_g7_offline.html")).href;
    await cdp("Page.navigate",{url});
    await waitFor(()=>evaluate("location.protocol==='file:' && !!document.querySelector('#ack')"),"local HTML loaded");
    assert.equal(await evaluate("document.querySelector('#file').disabled"),true);
    assert.equal(await evaluate("!!globalThis.crypto?.subtle"),true);
    assert.equal(await evaluate("document.querySelector('#download').hidden"),true);
    await evaluate("document.querySelector('#ack').click()");
    assert.equal(await evaluate("document.querySelector('#file').disabled"),false);
    fs.mkdirSync("test-artifacts",{recursive:true});
    const screenshot=async name=>{
      const {cssContentSize}=await cdp("Page.getLayoutMetrics");
      const {data}=await cdp("Page.captureScreenshot",{format:"png",captureBeyondViewport:true,clip:{x:0,y:0,width:cssContentSize.width,height:cssContentSize.height,scale:1}});
      fs.writeFileSync(path.join("test-artifacts",name+".png"),Buffer.from(data,"base64"));
    };
    await screenshot("01-ready-no-firmware");
    const {root}=await cdp("DOM.getDocument");
    const {nodeId}=await cdp("DOM.querySelector",{nodeId:root.nodeId,selector:"#file"});
    await cdp("DOM.setFileInputFiles",{files:[small],nodeId});
    await waitFor(()=>evaluate("document.querySelector('#status').textContent.includes('Unexpected firmware size: 7')"),"reject malformed file via picker");
    assert.equal(await evaluate("document.querySelector('#download').hidden"),true);
    console.log("PASS: real offline local-file browser picker rejects malformed input");
    await cdp("DOM.setFileInputFiles",{files:[fake],nodeId});
    await waitFor(()=>evaluate("document.querySelector('#status').textContent.includes('Stock SHA-256 mismatch')"),"reject exact-length wrong hash via picker");
    assert.equal(await evaluate("document.querySelector('#download').hidden"),true);
    assert.equal(fs.readFileSync(fake).equals(Buffer.alloc(88392,0xA5)),true);
    console.log("PASS: real browser Web Crypto rejects exact-length synthetic file; file unchanged");
    await screenshot("02-synthetic-wrong-hash-rejected");
    await evaluate("(()=>{const dt=new DataTransfer();dt.items.add(new File([new Uint8Array(3)],'artificial.bin'));document.querySelector('#drop').dispatchEvent(new DragEvent('drop',{dataTransfer:dt,bubbles:true,cancelable:true}));})()");
    await waitFor(()=>evaluate("document.querySelector('#status').textContent.includes('Unexpected firmware size: 3')"),"drag and drop rejects malformed input");
    assert.equal(await evaluate("document.querySelector('#download').hidden"),true);
    console.log("PASS: real browser drag-and-drop guard");
    await evaluate("document.querySelector('#ack').click()");
    assert.equal(await evaluate("document.querySelector('#file').disabled"),true);
    assert.equal(await evaluate("document.querySelector('#download').hasAttribute('href')"),false);
    console.log("PASS: revoking acknowledgement closes download and disables picker");
  } finally {
    if(socket?.readyState===WebSocket.OPEN) {
      // Ask Chrome to close cleanly, allowing child processes to flush the temporary profile.
      socket.send(JSON.stringify({id:999999,method:"Browser.close"}));
    }
    const exit = chrome.exitCode !== null || chrome.signalCode !== null
      ? Promise.resolve() : new Promise(resolve=>chrome.once("exit",resolve));
    await Promise.race([exit,delay(5000)]);
    if(chrome.exitCode===null && chrome.signalCode===null) {
      chrome.kill("SIGTERM");
      await Promise.race([exit,delay(5000)]);
    }
    if(socket)socket.close();
    await fs.promises.rm(tmp,{recursive:true,force:true,maxRetries:10,retryDelay:300});
  }
}
run().catch(e=>{console.error(e);process.exitCode=1;});
