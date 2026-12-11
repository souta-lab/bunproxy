// Denied-host explanation conversion (bpUpstreamDeniedPage).
// Registry: codeberg.org, sourceforge.net (+www/downloads, q-0085),
// sourceforge.io apex (q-0086), stackoverflow.com, opendev.org.
// Unregistered guards pin deliberate exclusions (*.sourceforge.io,
// *.dl.sourceforge.net, www.stackoverflow.com) so registry drift
// fails loudly. Run: node test/denied-hosts.test.mjs
import { loadWorkerFns } from "./_grab.mjs";
const { bpUpstreamDeniedPage: fn, config } = loadWorkerFns();
// Leak probe (q-0101): param names derived from src CONFIG via _grab,
// so a src rename cannot leave this check guarding stale literals.
const LEAK_Q=Object.values(config).map((v,k)=>v+"=leaksecret"+k).join("&");
const req=(m,h)=>new Request("https://bunproxy.s0u7a.net/proxy",{method:m,headers:h});
const res=(s,b,h={})=>new Response(b,{status:s,headers:{"Content-Type":"text/html; charset=UTF-8",...h}});
const NAV={"Sec-Fetch-Dest":"document","Sec-Fetch-Mode":"navigate",Accept:"text/html"};
const CHL="<!DOCTYPE html><html lang=\"en-US\"><head><title>Just a moment...</title></head><body><script src=\"/cdn-cgi/challenge-platform/h/b/orchestrate/chl_page/v1?ray=x\"></script></body></html>";
const MIT={"cf-mitigated":"challenge"};
const SF="https://sourceforge.net/projects/x/", SO="https://stackoverflow.com/questions/1";
const cases=[
 ["sourceforge 403 challenge",req("GET",NAV),res(403,CHL,MIT),SF,403],
 ["stackoverflow 403 challenge",req("GET",NAV),res(403,CHL,MIT),SO,403],
 ["stackoverflow 429 challenge",req("GET",NAV),res(429,CHL,MIT),SO,429],
 ["phoronix not registered",req("GET",NAV),res(403,CHL,MIT),"https://www.phoronix.com/",null],
 ["nytimes not registered",req("GET",NAV),res(403,CHL,MIT),"https://www.nytimes.com/",null],
 ["downloads registered (q-0085)",req("GET",NAV),res(403,CHL,MIT),"https://downloads.sourceforge.net/x",403],
 ["no cf-mitigated header",req("GET",NAV),res(403,CHL),SF,null],
 ["cf-mitigated other value",req("GET",NAV),res(403,CHL,{"cf-mitigated":"block"}),SF,null],
 ["title variant still converts (pi)",req("GET",NAV),res(403,CHL.replace("Just a moment...","Un momento..."),MIT),SF,403],
 ["no challenge-platform marker",req("GET",NAV),res(403,CHL.replace("/cdn-cgi/challenge-platform/","/x/"),MIT),SF,null],
 ["status 503",req("GET",NAV),res(503,CHL,MIT),SF,null],
 ["status 200",req("GET",NAV),res(200,CHL,MIT),SF,null],
 ["ct plain",req("GET",NAV),res(403,CHL,{...MIT,"Content-Type":"text/plain"}),SF,null],
 ["POST",req("POST",NAV),res(403,CHL,MIT),SF,null],
 ["subresource",req("GET",{"Sec-Fetch-Dest":"script",Accept:"*/*"}),res(403,CHL,MIT),SF,null],
 ["oversize",req("GET",NAV),res(403,CHL+"x".repeat(20000),MIT),SF,null],
 ["lookalike",req("GET",NAV),res(403,CHL,MIT),"https://sourceforge.net.evil.example/",null],
 ["www registered (q-0085)",req("GET",NAV),res(403,CHL,MIT),"https://www.sourceforge.net/",403],
 ["port",req("GET",NAV),res(403,CHL,MIT),"https://stackoverflow.com:8443/",null],
 ["sourceforge.io apex registered (q-0086)",req("GET",NAV),res(403,CHL,MIT),"https://sourceforge.io/",403],
 ["*.sourceforge.io unregistered guard",req("GET",NAV),res(403,CHL,MIT),"https://keepass.sourceforge.io/",null],
 ["*.dl.sourceforge.net unregistered guard",req("GET",NAV),res(403,CHL,MIT),"https://a.dl.sourceforge.net/x",null],
 ["www.stackoverflow.com unregistered guard",req("GET",NAV),res(403,CHL,MIT),"https://www.stackoverflow.com/questions/1",null],
 ["opendev Anubis deny",req("GET",NAV),res(200,"<html><title>Oh noes!</title>Anubis Access Denied: error code 0123456789abcdef.</html>"),"https://opendev.org/x",200],
 ["opendev PoW page not converted",req("GET",NAV),res(200,"<html><title>Oh noes!</title>Anubis Making sure you are not a bot. Access Denied: error code 0123456789abcdef.</html>"),"https://opendev.org/x",null],
 ["opendev no error code",req("GET",NAV),res(200,"<html><title>Oh noes!</title>Anubis</html>"),"https://opendev.org/x",null],
 ["codeberg body mismatch",req("GET",NAV),new Response("Forbidden",{status:403,headers:{"Content-Type":"text/plain"}}),"https://codeberg.org/x",null],
 ["codeberg challenge shape not in CF group",req("GET",NAV),res(403,CHL,MIT),"https://codeberg.org/x",null],
 ["codeberg 200 exact body",req("GET",NAV),new Response("Access denied.",{status:200,headers:{"Content-Type":"text/plain"}}),"https://codeberg.org/x",null],
 ["codeberg regression",req("GET",NAV),new Response("Access denied.",{status:403,headers:{"Content-Type":"text/plain"}}),"https://codeberg.org/x",403],
 // Trailing dot is the same host in FQDN form, not a new registry
 // entry: normalized before exact-match (q-0099). Conversion still
 // requires the full measured criteria, so only a real challenge
 // response converts. Double dot stays unmatched.
 ["trailing-dot sourceforge converts",req("GET",NAV),res(403,CHL,MIT),"https://sourceforge.net./projects/x/",403],
 ["trailing-dot codeberg converts",req("GET",NAV),new Response("Access denied.",{status:403,headers:{"Content-Type":"text/plain"}}),"https://codeberg.org./x",403],
 ["double-dot not registered",req("GET",NAV),res(403,CHL,MIT),"https://sourceforge.net../projects/x/",null],
 ["proxy params stripped from direct link",req("GET",NAV),res(403,CHL,MIT),"https://sourceforge.net/projects/x/?"+LEAK_Q,403],
];
let pass=0;
for(const [name,rq,rs,t,exp] of cases){
  const out=await fn(rq,rs,t);
  const got=out?out.status:null;
  let ok=got===exp;
  if(out){const b=await out.text();
    if(Object.values(config).some(v=>b.includes(v+"="))||b.includes("leaksecret")){ok=false;console.log("FAIL leak",name);}
    if(!b.includes("Open it directly")){ok=false;console.log("FAIL direct link",name);}
    if(out.headers.get("Cache-Control")!=="private, no-store"){ok=false;console.log("FAIL cache",name);}}
  if(ok)pass++;
  console.log((ok?"PASS":"FAIL"),name,"exp",exp,"got",got);
}
console.log(pass+"/"+cases.length);
if(pass!==cases.length)process.exit(1);
