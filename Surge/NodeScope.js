/*
 * NodeScope 1.0.0 | Surge iOS
 * Only read-only internal API calls; all measurement requests explicitly use a node.
 * No credentials, subscription URLs, or raw config are logged/transmitted.
 * Cloudflare receives only standard probe traffic (including visible egress IP).
 */
(function () {
  "use strict";
  const CF = "https://speed.cloudflare.com";
  const TRACE = "https://www.cloudflare.com/cdn-cgi/trace";
  const TYPES = {
    ss:"Shadowsocks", snell:"Snell", vmess:"VMess", vless:"VLESS", trojan:"Trojan",
    hysteria2:"Hysteria 2", "hysteria 2":"Hysteria 2", hy2:"Hysteria 2",
    tuic:"TUIC", "tuic-v5":"TUIC v5", anytls:"AnyTLS", socks5:"SOCKS5",
    "socks5-tls":"SOCKS5-TLS", http:"HTTP", https:"HTTPS", "h2-connect":"HTTP/2 CONNECT",
    wireguard:"WireGuard", tailscale:"Tailscale", ssh:"SSH", masque:"MASQUE",
    "trust-tunnel":"Trust Tunnel", external:"External", direct:"DIRECT", shadowsocks:"Shadowsocks"
  };
  const GROUP_TYPES = ["select","url-test","fallback","load-balance","smart","subnet"];
  const BUILTIN = /^(DIRECT|REJECT(?:-.*)?|CELLULAR(?:-ONLY)?|HYBRID|NO-HYBRID)$/i;
  function own(o,k) { return !!o && Object.prototype.hasOwnProperty.call(o,k); }
  function number(v, fallback, min, max) {
    if (v == null || String(v).trim() === "") return fallback;
    const n = Number(v);
    return Number.isFinite(n) ? Math.max(min, Math.min(max, Math.round(n))) : fallback;
  }
  function args(raw) {
    const x = String(raw || "").split("|");
    return { mode:["info","speed","rank"].includes(x[0]) ? x[0]:"info",
      count:number(x[1],5,3,10), down:number(x[2],10,1,20), up:number(x[3],2,0,5),
      limit:number(x[4],8,1,12), target:x.slice(5).join("|").trim() || "AUTO" };
  }
  function api(path, query) {
    return new Promise(resolve => {
      let finished = false;
      function done(v) { if (!finished) { finished=true; resolve(v && typeof v==="object" && !v.error ? v:null); } }
      try { $httpAPI("GET", path, query || {}, done); } catch (_) { done(null); }
      setTimeout(()=>done(null),3000);
    });
  }
  function http(method, policy, url, options) {
    if (!policy) return Promise.resolve({ok:false,ms:0,status:0});
    return new Promise(resolve => {
      let ended = false;
      const start=Date.now();
      function finish(r) { if(!ended){ended=true;resolve(r);} }
      const opts=Object.assign({url,policy,timeout:4,"auto-redirect":false,"auto-cookie":false,
        headers:{"Cache-Control":"no-cache","Accept-Encoding":"identity"}}, options||{});
      try {
        $httpClient[method](opts,(err,res,data)=>{
          const status=Number(res && res.status)||0;
          finish({ok:!err && status>=200 && status<300,ms:Math.max(1,Date.now()-start),status,data});
        });
      } catch (_) { finish({ok:false,ms:Date.now()-start,status:0}); }
      setTimeout(()=>finish({ok:false,ms:Date.now()-start,status:0}),(opts.timeout+1)*1000);
    });
  }
  function nameOf(x) { return typeof x==="string"?x:(x && typeof x.name==="string"?x.name:""); }
  function unique(a) { return [...new Set(a.filter(Boolean))]; }
  function listNames(x) { return Array.isArray(x)?unique(x.map(nameOf)):x && typeof x==="object"?Object.keys(x):[]; }
  function selections() {
    try { const d=$surge.selectGroupDetails(); return d && typeof d==="object"?d:{}; } catch (_) {return {};}
  }
  function groupMembers(g) {
    if (Array.isArray(g)) return g.map(nameOf).filter(Boolean);
    if (g && typeof g==="object") {
      for (const k of ["policies","members","options","subPolicies"]) if(Array.isArray(g[k])) return g[k].map(nameOf).filter(Boolean);
    }
    return [];
  }
  async function inventory() {
    const s=selections();
    const [p,g,m,global]=await Promise.all([api("/v1/policies",{include_external:true}),api("/v1/policy_groups"),api("/v1/outbound"),api("/v1/outbound/global")]);
    const groups=Object.assign({},s.groups||{});
    const decisions=Object.assign({},s.decisions||{});
    const raw=g && (g["policy-groups"] || g.policyGroups || g.groups || g);
    if(Array.isArray(raw)) {
      raw.forEach(x=>{if(x && typeof x==="object" && nameOf(x) && !own(groups,nameOf(x))) groups[nameOf(x)]=groupMembers(x);});
    } else if(raw && typeof raw==="object"){
      Object.keys(raw).forEach(k=>{if(!own(groups,k) && groupMembers(raw[k]).length)groups[k]=groupMembers(raw[k]);});
    }
    for(const n of listNames(p && p["policy-groups"])) if(!own(groups,n))groups[n]=[];
    const ext=Array.isArray(p && p["external-policies"])?p["external-policies"].filter(x=>x && typeof x.name==="string" && typeof x.group==="string" && typeof x.identifier==="string" && x.identifier.startsWith("POLICY::")):[];
    ext.forEach(x=>{if(!own(groups,x.group))groups[x.group]=[];});
    return {groups,decisions,knownSelect:Object.keys(s.groups||{}),ext,proxies:listNames(p && p.proxies),pOK:!!p,
      global:m && m.mode==="proxy" && global && typeof global.policy==="string"?global.policy:""};
  }
  function chooseTarget(cfg,inv) {
    if(cfg.target!=="AUTO")return cfg.target;
    if(inv.global)return inv.global;
    const choices=inv.knownSelect.filter(g=> groupMembers(inv.groups[g]).some(n=>!BUILTIN.test(n)) || inv.ext.some(e=>e.group===g));
    if(choices.length===1)return choices[0];
    if(!choices.length && inv.proxies.length===1 && !inv.ext.length)return inv.proxies[0];
    throw new Error("请在模块参数 Target 填写准确的节点或策略组名称。\n"+(choices.length?"可选策略组："+choices.slice(0,12).join(" / "):"未识别到唯一的节点或选择组。"));
  }
  function externalMatch(inv,name,parent) {
    const groupScoped=inv.ext.filter(e=>e.name===name && e.group===parent);
    if(groupScoped.length===1)return groupScoped[0];
    if(groupScoped.length>1)throw new Error("同一策略组存在重复外部节点名，请确保节点名唯一。");
    if(inv.proxies.includes(name))return null;
    const byName=inv.ext.filter(e=>e.name===name);
    if(byName.length>1)throw new Error("存在多个外部同名节点，请使用 策略组::节点名。");
    return byName[0]||null;
  }
  async function resolveNode(target,inv,parent,seen) {
    seen=seen||[];
    if(seen.includes(target)||seen.length>10)throw new Error("策略组嵌套过深或存在循环。");
    const qualified=inv.ext.filter(e=>e.group+"::"+e.name===target);
    if(qualified.length===1)return {name:qualified[0].name,policy:qualified[0].identifier,group:qualified[0].group,external:true,meta:qualified[0]};
    if(qualified.length>1)throw new Error("该策略组内存在同名节点。");
    const ext=externalMatch(inv,target,parent);
    if(ext && (parent===ext.group || !own(inv.groups,target)))return {name:ext.name,policy:ext.identifier,group:ext.group,external:true,meta:ext};
    if(own(inv.groups,target)) {
      let selected=inv.decisions[target];
      if(typeof selected!=="string" || !selected) {
        const result=await api("/v1/policy_groups/select",{group_name:target});
        selected=result && result.policy;
      }
      if(typeof selected!=="string" || !selected || selected===target)
        throw new Error("无法锁定策略组「"+target+"」的实际节点；请把 Target 改为手动选择组或具体节点名称。");
      return resolveNode(selected,inv,target,seen.concat(target));
    }
    if(/^DIRECT$/i.test(target))return {name:"DIRECT",policy:"DIRECT",group:parent,external:false};
    if(BUILTIN.test(target))throw new Error("不测试 REJECT、CELLULAR 等非普通节点。");
    if(inv.proxies.includes(target))return {name:target,policy:target,group:parent,external:false};
    throw new Error("找不到指定节点「"+target+"」。外部节点建议 Surge iOS 6.0+，并用 策略组::节点名。");
  }
  function splitCSV(s) {
    const a=[]; let buf="",q=false,esc=false;
    for(const c of String(s)) {
      if(esc){buf+=c;esc=false;continue;}
      if(c==="\\" && q){buf+=c;esc=true;continue;}
      if(c==='"'){q=!q;buf+=c;continue;}
      if(c===","&&!q){a.push(buf.trim());buf="";}else buf+=c;
    }
    a.push(buf.trim());return a;
  }
  function textVal(v) {return typeof v==="string"?v.trim().replace(/^"|"$/g,""):"";}
  function safeHost(v) {
    const s=textVal(v);
    return s && !/^(masked|<masked>|null|undefined)$/i.test(s) && /^[a-z0-9._:\[\]%-]{1,253}$/i.test(s)?s:"";
  }
  function safeToken(v) { const s=String(v==null?"":v);return /^[a-z0-9_.+-]{1,50}$/i.test(s)&&!/^masked$/i.test(s)?s:""; }
  function typeKey(t) { const v=textVal(t).toLowerCase();return own(TYPES,v)?v:""; }
  function portVal(v) { const p=Number(v);return Number.isInteger(p)&&p>0&&p<=65535?p:null; }
  function booleanVal(v){if(v===true||v==="true"||v===1||v==="1")return "启用";if(v===false||v==="false"||v===0||v==="0")return "关闭";return "";}
  function descriptor(str,expected) {
    if(typeof str!=="string")return {};
    const eq=str.indexOf("=");
    let data=str;
    // A line begins with a name followed by '='; bare descriptors may also contain parameter '='.
    if(eq>=0 && str.slice(0,eq).trim()===expected) data=str.slice(eq+1);
    const a=splitCSV(data), type=typeKey(a[0]);
    if(!type)return {};
    const host=safeHost(a[1]);const out={type,host,port:host?portVal(a[2]):null};
    for(const p of a.slice(3)){
      const n=p.indexOf("=");if(n<0)continue;
      const k=p.slice(0,n).trim().toLowerCase(),v=textVal(p.slice(n+1));
      if(k==="version"||k==="encrypt-method"||k==="obfs")out[k]=safeToken(v);
      else if(k==="sni")out.sni=safeHost(v);
      else if(k==="udp-relay"||k==="tls")out[k]=booleanVal(v);
    }
    return out;
  }
  function profileDetail(p,name) {
    if(!p)return {};
    let text=typeof p.profile==="string"?p.profile:typeof p.originalProfile==="string"?p.originalProfile:"";
    let inProxy=false;
    for(const line of text.split(/\r?\n/)){
      const s=line.trim();
      if(/^\[.*\]$/.test(s)){inProxy=s.toLowerCase()==="[proxy]";continue;}
      if(!inProxy || /^#|^;/.test(s))continue;
      const eq=s.indexOf("=");
      if(eq>0&&s.slice(0,eq).trim()===name)return descriptor(s,name);
    }
    return {};
  }
  function mergeKnown(dst,src) {for(const k of Object.keys(src||{}))if(src[k]!==null&&src[k]!==undefined&&src[k]!==""&&!dst[k])dst[k]=src[k];return dst;}
  function readDetail(x,name,depth) {
    if(depth>3||!x)return {};
    if(typeof x==="string")return descriptor(x,name);
    if(typeof x!=="object"||Array.isArray(x))return {};
    const out={type:typeKey(x.type)||typeKey(x.protocol)||typeKey(x.proxyType),
      host:safeHost(x.server)||safeHost(x.host)||safeHost(x.hostname)||safeHost(x.address),
      port:portVal(x.port||x.serverPort),version:safeToken(x.version),
      "encrypt-method":safeToken(x["encrypt-method"]||x.cipher||x.method),
      sni:safeHost(x.sni), "udp-relay":booleanVal(x["udp-relay"]??x.udpRelay??x.udp),tls:booleanVal(x.tls),
      obfs:safeToken(x.obfs)};
    if(!out.host)out.port=null;
    for(const k of ["proxy","policy","detail","config","descriptor","line","definition","policyDescriptor","parameters","options"]){
      if(own(x,k))mergeKnown(out,readDetail(x[k],name,depth+1));
    }
    return out;
  }
  async function details(node) {
    if(node.policy==="DIRECT")return {type:"direct"};
    // The detail API response is not specified; accept only recognized, allowlisted fields.
    // External nodes are queried ONLY by their identifier, never using an ambiguous display name.
    const p=await api("/v1/policies/detail",{policy_name:node.policy});
    const out=readDetail(p,node.name,0);
    mergeKnown(out,readDetail(node.meta,node.name,0));
    if(!node.external && (!out.type||!out.host)){
      const prof=await api("/v1/profiles/current",{sensitive:0});
      mergeKnown(out,profileDetail(prof,node.name));
    }
    return out;
  }
  function region(ip,loc) {
    let country=loc||"",asn="",org="";
    try{country=$utils.geoip(ip)||country;}catch(_){}
    try{const n=$utils.ipasn(ip);if(n!=null&&n!=="")asn="AS"+String(n).replace(/^AS/i,"");}catch(_){}
    try{org=$utils.ipaso(ip)||"";}catch(_){}
    return {country,asn,org};
  }
  async function egress(node) {
    const r=await http("get",node.policy,TRACE+"?t="+Date.now());
    if(!r.ok||typeof r.data!=="string")return null;
    const data={};
    r.data.split(/\r?\n/).forEach(l=>{let i=l.indexOf("=");if(i>0)data[l.slice(0,i)]=l.slice(i+1);});
    if(!data.ip||!/^[0-9a-f.:]+$/i.test(data.ip))return null;
    return Object.assign({ip:data.ip,colo:/^[A-Z]{3}$/.test(data.colo||"")?data.colo:""},region(data.ip,data.loc));
  }
  let serial=0;
  function nonce(){return "n="+Date.now()+"-"+(++serial);}
  async function ping(node,count,warm) {
    if(warm)await http("get",node.policy,CF+"/__down?bytes=0&"+nonce(),{timeout:3});
    const samples=[];
    for(let i=0;i<count;i++){
      const r=await http("get",node.policy,CF+"/__down?bytes=0&"+nonce(),{timeout:3});
      samples.push(r.ok?r.ms:null);
    }
    return stats(samples);
  }
  function stats(samples) {
    const valid=samples.filter(v=>typeof v==="number"&&Number.isFinite(v));
    const sorted=valid.slice().sort((a,b)=>a-b);
    const avg=valid.length?valid.reduce((s,v)=>s+v,0)/valid.length:null;
    const median=sorted.length?(sorted[Math.floor((sorted.length-1)/2)]+sorted[Math.ceil((sorted.length-1)/2)])/2:null;
    const diffs=[];
    for(let i=1;i<samples.length;i++)if(samples[i]!=null&&samples[i-1]!=null)diffs.push(Math.abs(samples[i]-samples[i-1]));
    return {samples,avg,median,min:sorted.length?sorted[0]:null,max:sorted.length?sorted[sorted.length-1]:null,
      jitter:diffs.length?diffs.reduce((s,v)=>s+v,0)/diffs.length:null,fail:samples.length-valid.length,total:samples.length};
  }
  function ms(v){return v==null?"—":Math.round(v)+" ms";}
  function mbps(bytes,ms){return ms>0?bytes*8/(ms*1000):null;}
  function size(data){return data && typeof data.byteLength==="number"?data.byteLength:0;}
  async function speed(node,cfg) {
    const requested=cfg.down*1000000;
    const d=await http("get",node.policy,CF+"/__down?bytes="+requested+"&"+nonce(),{timeout:15,"binary-mode":true});
    const got=size(d.data);
    const down=d.ok && got===requested?{rate:mbps(got,d.ms),bytes:got,ms:d.ms}:null;
    let up=null;
    if(cfg.up>0){
      const n=cfg.up*1000000;
      const u=await http("post",node.policy,CF+"/__up?bytes="+n+"&"+nonce(),{timeout:15,
        headers:{"Content-Type":"application/octet-stream","Cache-Control":"no-cache","Accept-Encoding":"identity"},
        body:"x".repeat(n)});
      if(u.ok)up={rate:mbps(n,u.ms),bytes:n,ms:u.ms};
    }
    return {down,up};
  }
  function typeLabel(d){return d.type?(TYPES[d.type]||d.type)+(d.type==="snell"&&d.version?" V"+d.version:""):"未公开 / 未知";}
  function label(v,limit){return String(v||"").replace(/[\r\n\t]/g," ").slice(0,limit||100);}
  function infoLines(target,node,d,ip,p) {
    const lines=["目标："+label(target),"节点："+label(node.name),"协议："+typeLabel(d)];
    if(d.host)lines.push("入口："+d.host+(d.port?":"+d.port:""));
    else if(node.policy!=="DIRECT")lines.push("入口：未公开（不猜测）");
    if(d["encrypt-method"])lines.push("加密："+d["encrypt-method"]);
    if(d.sni)lines.push("SNI："+d.sni);
    if(d["udp-relay"])lines.push("UDP 配置："+d["udp-relay"]);
    if(d.obfs)lines.push("混淆："+d.obfs);
    if(ip){
      lines.push("落地 IP："+ip.ip);
      if(ip.country||ip.asn)lines.push("归属："+[ip.country,ip.asn].filter(Boolean).join(" · "));
      if(ip.org)lines.push("AS 组织："+label(ip.org));
      if(ip.colo)lines.push("Cloudflare 接入点："+ip.colo);
    } else lines.push("落地 IP：查询失败");
    lines.push("", "HTTP Ping · Cloudflare", "中位数："+ms(p.median)+"  平均："+ms(p.avg),
      "最小 / 最大："+ms(p.min)+" / "+ms(p.max),"抖动："+ms(p.jitter)+"  请求失败："+p.fail+"/"+p.total,
      "采样："+p.samples.map(v=>v==null?"×":Math.round(v)).join(" / ")+" ms");
    if(!d.type && node.external)lines.push("注：外部订阅若未公开详情，则无法识别协议。");
    return lines;
  }
  function quality(p){return p.fail===p.total?"error":p.fail>0?"alert":"good";}
  function result(title,lines,style){return {title,content:lines.join("\n"),style:style||"info"};}
  function rate(v){return v? v.rate.toFixed(2)+" Mbps  ("+(v.bytes/1000000).toFixed(1)+" MB)": "失败 / 超时";}
  async function rank(target,inv,cfg){
    if(!own(inv.groups,target))throw new Error("排行需要策略组名称，请在 Target 中填写策略组。");
    const names=unique(groupMembers(inv.groups[target]).concat(inv.ext.filter(e=>e.group===target).map(e=>e.name)));
    const candidates=names.filter(n=>!BUILTIN.test(n)&&!own(inv.groups,n));
    const limited=candidates.slice(0,cfg.limit);
    if(!limited.length)throw new Error("该组没有可单独锁定的节点；请使用直接包含节点的手动选择组。");
    const rows=[];
    // At most three nodes simultaneously; each performs three sequential lightweight HTTP requests.
    for(let i=0;i<limited.length;i+=3){
      const batch=await Promise.all(limited.slice(i,i+3).map(async n=>{
        try{
          const node=await resolveNode(n,inv,target,[]);
          const p=await ping(node,3,false);
          return {name:node.name,p};
        }catch(_){return {name:n,p:stats([null,null,null])};}
      }));
      rows.push(...batch);
    }
    rows.sort((a,b)=>a.p.fail-b.p.fail || (a.p.median??Infinity)-(b.p.median??Infinity));
    const lines=["策略组："+label(target),"测试 "+rows.length+" / "+candidates.length+" 个直接成员 · 每个 3 次 HTTP","按请求失败次数、延迟中位数排序",""];
    rows.forEach((r,i)=>lines.push((i+1)+". "+label(r.name,64)+"\n    "+ms(r.p.median)+"  |  抖动 "+ms(r.p.jitter)+"  |  失败 "+r.p.fail+"/3"));
    if(candidates.length>limited.length)lines.push("仅取前 "+limited.length+" 个；可调 RankLimit。");
    lines.push("不包含嵌套策略组；并发结果仅作快速比较。");
    return result("节点 HTTP 延迟排行",lines,rows.every(r=>r.p.fail===3)?"error":"info");
  }
  async function run(){
    const cfg=args(typeof $argument==="string"?$argument:"");
    if(typeof $trigger!=="undefined"&&$trigger==="auto-interval")return result("NodeScope",["为避免自动消耗流量，请手动点击刷新。"],"info");
    const inv=await inventory();
    const target=chooseTarget(cfg,inv);
    if(cfg.mode==="rank")return rank(target,inv,cfg);
    const node=await resolveNode(target,inv,"",[]);
    if(cfg.mode==="info"){
      const [d,ip]=await Promise.all([details(node),egress(node)]);
      const p=await ping(node,cfg.count,true);
      return result("节点详情 · NodeScope",infoLines(target,node,d,ip,p),quality(p));
    }
    // Baseline latency first, then transfers sequentially, so download/upload don't contaminate baseline.
    const p=await ping(node,cfg.count,true);
    const lines=["节点："+label(node.name),"HTTP Ping："+ms(p.median)+"  抖动："+ms(p.jitter),
      "请求失败："+p.fail+"/"+p.total,""];
    if(p.fail===p.total){lines.push("节点未通过连通性测试，为节省流量跳过测速。");return result("Speed Test · NodeScope",lines,"error");}
    const s=await speed(node,cfg);
    lines.push("↓ 下载："+rate(s.down),"↑ 上传："+(cfg.up===0?"已关闭":rate(s.up)),"",
      "服务：Cloudflare 单连接短时测试","包含连接/请求耗时，非 Ookla 峰值","计划流量："+(cfg.down+cfg.up)+" MB（另有少量协议开销）");
    return result("Speed Test · NodeScope",lines,!s.down||cfg.up>0&&!s.up?"alert":quality(p));
  }
  let ended=false;
  function finish(x){if(!ended){ended=true;$done(x);}}
  run().then(finish).catch(e=>finish(result("NodeScope · 无法检测",[label(e&&e.message,500)],"alert")));
})();
