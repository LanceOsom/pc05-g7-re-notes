// No stock or patched firmware is embedded, fetched or written by these tests.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const { webcrypto } = require("node:crypto");
const { execFileSync } = require("node:child_process");
const { test } = require("node:test");
const html = fs.readFileSync("pc05_g7_offline.html","utf8");
const source = html.match(/<script>([\s\S]*?)<\/script>/)[1];
let downloads=0, revoked=0;
function element() {
  return { checked:false, hidden:true, disabled:true, value:"", textContent:"",
    classList:{add(){},remove(){}}, events:{}, addEventListener(k,fn){this.events[k]=fn;},
    removeAttribute(k){delete this[k];} };
}
function boot(crypto = webcrypto) {
  const elements=Object.fromEntries(["ack","file","drop","status","download"].map(k=>[k,element()]));
  const ctx=vm.createContext({crypto,Uint8Array,Blob,
    document:{getElementById:k=>elements[k]},
    URL:{createObjectURL(){downloads++;return "blob:test";},revokeObjectURL(){revoked++;}},
    window:{addEventListener(){}}});
  vm.runInContext(source+"\nglobalThis.api={checkGuards,applyPatch,checkDraft,createPatch,selectFiles};",ctx);
  return {api:ctx.api,elements};
}
const py = `
import json, patch_pc05_g7 as p
x = bytearray([0xA5]) * p.EXPECTED_SIZE
for offset,value in [(p.NAME_OFF,p.EXPECTED_NAME),(p.HOOK_OFF,p.EXPECTED_HOOK_BYTES),
                     (p.IDX10_CALL_OFF,p.EXPECTED_IDX10_CALL),(p.NOOP_W4_OFF,p.EXPECTED_NOOP_STUB),
                     (p.IDX8_W4_OFF,p.OLD_IDX8_W4.to_bytes(4,'little'))]:
    x[offset:offset+len(value)] = value
out, handler_len, ranges, total = p.apply_patch(bytes(x))
print(json.dumps({"input":x.hex(),"output":out.hex(),"handler":handler_len,
                  "guards":[p.NAME_OFF,p.HOOK_OFF,p.IDX10_CALL_OFF,p.NOOP_W4_OFF,p.IDX8_W4_OFF]}))
`;
const reference=JSON.parse(execFileSync("python",["-c",py],{encoding:"utf8",maxBuffer:2**20}));
const fixture=()=>Uint8Array.from(Buffer.from(reference.input,"hex"));
const stockLike=bytes=>({name:"PC05_V2.0.bin",size:bytes.length,arrayBuffer:async()=>bytes.buffer});
test("synthetic, non-firmware: all bytes match independent Python apply_patch; input unchanged",()=>{
  const {api}=boot(), input=fixture(), snapshot=input.slice();
  api.checkGuards(input);
  const output=api.applyPatch(input);
  assert.equal(Buffer.from(output).toString("hex"),reference.output);
  assert.deepEqual(input,snapshot); assert.notEqual(output.buffer,input.buffer);
  assert.equal(reference.handler,140);
});
test("all five original guards reject a one-byte substitution independently",()=>{
  const {api}=boot();
  for (const offset of reference.guards) {
    const bytes=fixture();bytes[offset]^=1;
    assert.throws(()=>api.checkGuards(bytes),/guard failed/);
    assert.throws(()=>api.applyPatch(bytes),/guard failed/);
  }
});
test("public pipeline rejects wrong lengths, correct-length fake and nonreference output",async()=>{
  const {api}=boot();
  await assert.rejects(api.createPatch(new Uint8Array(0)),/size/);
  await assert.rejects(api.createPatch(new Uint8Array(88393)),/size/);
  await assert.rejects(api.createPatch(fixture()),/Stock SHA-256 mismatch/);
  await assert.rejects(api.checkDraft(api.applyPatch(fixture())),/Output SHA-256/);
});
test("no local Web Crypto means no patch",async()=>{
  const {api}=boot(null);
  await assert.rejects(api.createPatch(fixture()),/Local Web Crypto is unavailable/);
});
test("UI refuses unacknowledged, multi-file, same-name, wrong size, wrong hash; no downloads",async()=>{
  const {api,elements}=boot(), file=stockLike(fixture()), before=downloads;
  await api.selectFiles([file]);assert.match(elements.status.textContent,/warning/);
  elements.ack.checked=true; elements.ack.events.change();assert.equal(elements.file.disabled,false);
  await api.selectFiles([file,file]);assert.match(elements.status.textContent,/exactly one/);
  await api.selectFiles([{...file,name:"pc05_v2.0_G7_DRAFT.BIN"}]);assert.match(elements.status.textContent,/different/);
  await api.selectFiles([stockLike(new Uint8Array(7))]);assert.match(elements.status.textContent,/size/);
  await api.selectFiles([file]);assert.match(elements.status.textContent,/Stock SHA-256 mismatch/);
  assert.equal(elements.download.hidden,true);assert.equal(downloads,before);
  assert.equal(elements.download.href,undefined);
  elements.ack.checked=false;elements.ack.events.change();assert.equal(elements.file.disabled,true);
});
test("stale verification does not restore a download after acknowledgement revoked",async()=>{
  const {api,elements}=boot(), bytes=fixture(), before=downloads;
  let finish;const file={name:"PC05_V2.0.bin",size:bytes.length,arrayBuffer:()=>new Promise(resolve=>finish=resolve)};
  elements.ack.checked=true;elements.ack.events.change();
  const pending=api.selectFiles([file]);elements.ack.checked=false;elements.ack.events.change();
  finish(bytes.buffer);await pending;
  assert.equal(elements.download.hidden,true);assert.equal(downloads,before);
  assert.match(elements.status.textContent,/Acknowledge/);
});
test("offline policy blocks network; no external script or form, no hardware or writable file APIs",()=>{
  assert.match(html,/connect-src 'none'/);
  assert.doesNotMatch(html,/<script[^>]+src\s*=|<form\b/i);
  assert.doesNotMatch(source,/\b(fetch|XMLHttpRequest|WebSocket|showSaveFilePicker|requestDevice)\b/);
});
