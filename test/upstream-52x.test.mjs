// Upstream 52x -> honest 502 conversion (bpUpstream52xPage, q-0095).
// Run: node test/upstream-52x.test.mjs
import { loadWorkerFns } from "./_grab.mjs";
const { src, bpUpstream52xPage: fn, config } = loadWorkerFns();
const req=(m,h)=>new Request("https://bunproxy.s0u7a.net/proxy",{method:m,headers:h});
const res=(s)=>new Response("cf error page",{status:s,headers:{"Content-Type":"text/html"}});
const NAV={"Sec-Fetch-Dest":"document","Sec-Fetch-Mode":"navigate",Accept:"text/html"};
const T="https://www.bestbuy.com/?x=1";
const cases=[
 ["520 nav -> 502 html",req("GET",NAV),res(520),502,"text/html"],
 ["522 nav -> 502 html",req("GET",NAV),res(522),502,"text/html"],
 ["527 nav -> 502 html",req("GET",NAV),res(527),502,"text/html"],
 ["520 bare curl -> 502 text",req("GET",{Accept:"*/*"}),res(520),502,"text/plain"],
 ["520 subresource -> 502 text",req("GET",{"Sec-Fetch-Dest":"script",Accept:"*/*"}),res(520),502,"text/plain"],
 ["520 POST -> 502 text",req("POST",NAV),res(520),502,"text/plain"],
 ["519 passthrough",req("GET",NAV),res(519),null,null],
 ["528 passthrough",req("GET",NAV),res(528),null,null],
 ["503 passthrough",req("GET",NAV),res(503),null,null],
 ["200 passthrough",req("GET",NAV),res(200),null,null],
 ["403 passthrough",req("GET",NAV),res(403),null,null],
 ["520 HEAD -> 502 empty",req("HEAD",NAV),res(520),502,"text/plain"],
];
let pass=0;
for(const [name,rq,rs,exp,ct] of cases){
  const out=fn(rq,rs,T);
  const got=out?out.status:null;
  let ok=got===exp;
  if(out){
    if(!(out.headers.get("Content-Type")||"").startsWith(ct)) ok=false;
    const b=await out.text();
    if(Object.values(config).some(v=>b.includes(v+"="))||b.includes("s_override")) ok=false;
    if(ct==="text/html" && !b.includes("Open it directly")) ok=false;
    if(name.includes("HEAD") && b!=="") ok=false;
  }
  if(ok)pass++;
  console.log(ok?"PASS":"FAIL",name,"exp",exp,"got",got);
}
// Leak probe (q-0101): target carrying every proxy param (names
// derived from src CONFIG via _grab) must not echo them in the 502.
{
  const q=Object.values(config).map((v,k)=>v+"=leaksecret"+k).join("&");
  const out=fn(req("GET",NAV),res(520),"https://www.bestbuy.com/?"+q);
  const b=out?await out.text():"";
  const ok=!!out&&out.status===502&&!Object.values(config).some(v=>b.includes(v+"="))&&!b.includes("leaksecret");
  console.log(ok?"PASS":"FAIL","proxy params stripped from 502 direct link");
  if(ok)pass++;
}
// await-lint: no unawaited transform return remains
const unawaited=[...src.matchAll(/return ContentRewriter\.transform/g)].length;
console.log(unawaited===0?"PASS":"FAIL","unawaited transform returns =",unawaited);
if(unawaited===0)pass++;
console.log(pass+"/"+(cases.length+2));
if(pass!==cases.length+2)process.exit(1);
