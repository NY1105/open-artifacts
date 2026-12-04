// Whole-document right-click drawing + double-right-click quote comments UI,
// host↔frame annotations relay, and iframe clipboard fallback shim.
//
// Security invariant: the artifact iframe runs under connect-src 'none' and an
// opaque sandbox origin. It never fetches and never holds keys or tokens. All
// API calls live in annotationsRelayScript() on the host page, which authenticates
// messages by window identity (e.source === frame.contentWindow) and constructs
// every URL from its serve-time artifactId.

function jsonForScript(value: unknown): string {
  return JSON.stringify(value).replaceAll("<", "\\u003c");
}

export const FRAME_CLIPBOARD_SCRIPT = `
(function(){
  var seq=0,pending={};
  function send(m){if(window.parent&&window.parent!==window)window.parent.postMessage(m,"*")}
  window.addEventListener("message",function(e){
    if(e.source!==window.parent)return;
    var m=e.data;
    if(!m||typeof m!=="object"||m.type!=="oa:clipboard:reply")return;
    var p=pending[m.id];
    if(!p)return;
    delete pending[m.id];
    if(m.ok)p.resolve();else p.reject(new Error(m.error||"Clipboard write failed"));
  });
  function execCopy(text){
    try{
      var ta=document.createElement("textarea");
      ta.value=text;
      ta.setAttribute("readonly","");
      ta.style.cssText="position:fixed;top:-9999px;left:-9999px;opacity:0;pointer-events:none";
      (document.body||document.documentElement).appendChild(ta);
      ta.focus({preventScroll:true});
      ta.select();
      var ok=document.execCommand&&document.execCommand("copy");
      ta.remove();
      return !!ok;
    }catch(e){return false}
  }
  function relayCopy(text){
    return new Promise(function(resolve,reject){
      if(!window.parent||window.parent===window){reject(new Error("Clipboard unavailable"));return}
      var id=++seq;
      pending[id]={resolve:resolve,reject:reject};
      send({type:"oa:clipboard:write",id:id,text:text});
      setTimeout(function(){
        if(pending[id]){delete pending[id];reject(new Error("Clipboard write timed out"))}
      },3000);
    });
  }
  var origClip=navigator.clipboard;
  var origWrite=origClip&&typeof origClip.writeText==="function"?origClip.writeText.bind(origClip):null;
  function writeText(raw){
    var text=String(raw==null?"":raw);
    if(origWrite){
      try{
        var p=origWrite(text);
        if(p&&typeof p.then==="function"){
          return p.catch(function(){
            if(execCopy(text))return;
            return relayCopy(text);
          });
        }
        return Promise.resolve();
      }catch(e){}
    }
    if(execCopy(text))return Promise.resolve();
    return relayCopy(text);
  }
  try{
    if(origClip){
      try{origClip.writeText=writeText}catch(e){
        Object.defineProperty(origClip,"writeText",{value:writeText,configurable:true,writable:true});
      }
    }else{
      Object.defineProperty(navigator,"clipboard",{value:{writeText:writeText},configurable:true});
    }
  }catch(e){
    try{
      Object.defineProperty(navigator,"clipboard",{value:{writeText:writeText},configurable:true});
    }catch(e2){}
  }
})();
`;

export const HOST_CLIPBOARD_RELAY_SCRIPT = `
(function(){
  function frame(){return document.getElementById("oa-frame")}
  function post(m){var f=frame();if(f&&f.contentWindow)f.contentWindow.postMessage(m,"*")}
  function execCopy(text){
    try{
      var ta=document.createElement("textarea");
      ta.value=text;
      ta.setAttribute("readonly","");
      ta.style.cssText="position:fixed;top:-9999px;left:-9999px;opacity:0;pointer-events:none";
      document.body.appendChild(ta);
      ta.focus({preventScroll:true});
      ta.select();
      var ok=document.execCommand&&document.execCommand("copy");
      ta.remove();
      return !!ok;
    }catch(e){return false}
  }
  window.addEventListener("message",function(e){
    var f=frame();
    if(!f||e.source!==f.contentWindow)return;
    var m=e.data;
    if(!m||typeof m!=="object"||m.type!=="oa:clipboard:write")return;
    var id=m.id;
    var text=typeof m.text==="string"?m.text:"";
    if(text.length>262144){post({type:"oa:clipboard:reply",id:id,ok:false,error:"too large"});return}
    if(navigator.clipboard&&typeof navigator.clipboard.writeText==="function"){
      navigator.clipboard.writeText(text).then(function(){
        post({type:"oa:clipboard:reply",id:id,ok:true});
      },function(){
        post({type:"oa:clipboard:reply",id:id,ok:execCopy(text)});
      });
    }else{
      post({type:"oa:clipboard:reply",id:id,ok:execCopy(text)});
    }
  });
})();
`;

export const FRAME_ANNOTATIONS_CSS = `
html.oa-ann-drawing,html.oa-ann-drawing *{cursor:crosshair!important;user-select:none!important;-webkit-user-select:none!important}
html.oa-ann-pen-mode{cursor:crosshair;touch-action:none;user-select:none;-webkit-user-select:none}
::highlight(oa-ann-quotes){background-color:rgba(239,68,68,.18);color:inherit}
::highlight(oa-ann-quote-active){background-color:rgba(239,68,68,.36);color:inherit}
#oa-ann-layer{position:absolute;top:0;left:0;width:100%;height:100%;pointer-events:none;z-index:2147483640;overflow:visible}
#oa-ann-layer[data-hidden="true"]{display:none}
#oa-ann-svg{position:absolute;top:0;left:0;pointer-events:none;overflow:visible;display:block}
#oa-ann-pins{position:absolute;top:0;left:0;width:100%;height:100%;pointer-events:none;overflow:visible}
.oa-ann-pin{position:absolute;transform:translate(-50%,-50%);width:26px;height:26px;border-radius:999px;border:2px solid #ffffff;background:#ef4444;color:#ffffff;font-family:var(--oa-font);font-size:11px;font-weight:700;line-height:1;display:inline-flex;align-items:center;justify-content:center;padding:0;cursor:pointer;pointer-events:auto;box-shadow:0 2px 8px rgba(0,0,0,.28);transition:transform .12s ease,box-shadow .12s ease,background .12s ease}
.oa-ann-pin:hover,.oa-ann-pin[data-active="true"]{transform:translate(-50%,-50%) scale(1.14);box-shadow:0 4px 14px rgba(239,68,68,.45)}
.oa-ann-pin:focus-visible{outline:none;box-shadow:var(--oa-focus-ring)}
.oa-ann-popover{position:absolute;z-index:2147483644;width:min(320px,calc(100vw - 24px));background:var(--oa-bg);color:var(--oa-fg);border:1px solid var(--oa-border);border-radius:12px;box-shadow:0 14px 36px rgba(0,0,0,.22);padding:12px;font-family:var(--oa-font);font-size:13px;line-height:1.45;pointer-events:auto;box-sizing:border-box}
.oa-ann-popover-head{display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:8px}
.oa-ann-popover-meta{display:flex;align-items:center;gap:6px;min-width:0;font-size:11px;color:var(--oa-muted)}
.oa-ann-badge{display:inline-flex;align-items:center;justify-content:center;min-width:20px;height:20px;padding:0 6px;border-radius:999px;background:#ef4444;color:#fff;font-size:11px;font-weight:700;flex-shrink:0}
.oa-ann-sec{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.oa-ann-quote{margin:0 0 8px;padding:6px 9px;border-left:3px solid #ef4444;background:var(--oa-surface);border-radius:0 6px 6px 0;font-size:12px;color:var(--oa-fg);max-height:84px;overflow:auto;word-break:break-word}
.oa-ann-text{margin:0 0 10px;white-space:pre-wrap;word-break:break-word;font-size:13px;color:var(--oa-fg)}
.oa-ann-input{width:100%;min-height:68px;max-height:180px;resize:vertical;padding:8px 10px;border:1px solid var(--oa-border);border-radius:8px;background:var(--oa-surface);color:var(--oa-fg);font-family:var(--oa-font);font-size:13px;line-height:1.45;box-sizing:border-box}
.oa-ann-input:focus{outline:none;border-color:var(--oa-accent);box-shadow:0 0 0 2px color-mix(in oklab,var(--oa-accent) 22%,transparent)}
.oa-ann-actions{display:flex;align-items:center;justify-content:space-between;gap:8px;margin-top:8px}
.oa-ann-hint{font-size:11px;color:var(--oa-muted)}
.oa-ann-btns{display:flex;align-items:center;gap:6px;margin-left:auto}
.oa-ann-btn{appearance:none;border:1px solid var(--oa-border);background:var(--oa-surface);color:var(--oa-fg);font-family:var(--oa-font);font-size:12px;font-weight:500;padding:5px 10px;border-radius:7px;cursor:pointer;line-height:1.2}
.oa-ann-btn:hover{border-color:color-mix(in oklab,var(--oa-border),var(--oa-fg) 30%)}
.oa-ann-btn-primary{background:#ef4444;border-color:#ef4444;color:#ffffff}
.oa-ann-btn-primary:hover{background:#dc2626;border-color:#dc2626}
.oa-ann-btn-danger{color:var(--oa-danger);border-color:color-mix(in oklab,var(--oa-danger) 35%,var(--oa-border))}
.oa-ann-btn-icon{width:24px;height:24px;padding:0;display:inline-flex;align-items:center;justify-content:center;border:none;background:transparent;color:var(--oa-muted);border-radius:6px;cursor:pointer;font-size:15px;line-height:1}
.oa-ann-btn-icon:hover{background:var(--oa-surface);color:var(--oa-fg)}
.oa-ann-err{margin-top:6px;font-size:11px;color:var(--oa-danger)}
#oa-ann-pill{position:fixed;right:16px;bottom:16px;z-index:2147483645;display:flex;align-items:center;gap:5px;padding:5px 8px;border-radius:999px;background:color-mix(in oklab,var(--oa-bg) 92%,transparent);-webkit-backdrop-filter:blur(12px);backdrop-filter:blur(12px);border:1px solid var(--oa-border);box-shadow:0 8px 24px rgba(0,0,0,.16);font-family:var(--oa-font);font-size:12px;color:var(--oa-fg);pointer-events:auto}
#oa-ann-pill[hidden]{display:none}
@media (pointer:coarse){#oa-ann-pill[data-empty="true"]{display:flex}}
.oa-ann-swatch{width:16px;height:16px;border-radius:999px;border:2px solid transparent;padding:0;cursor:pointer;flex-shrink:0;transition:transform .1s ease}
.oa-ann-swatch:hover{transform:scale(1.15)}
.oa-ann-swatch[data-selected="true"]{border-color:var(--oa-fg);transform:scale(1.12)}
.oa-ann-sep{width:1px;height:16px;background:var(--oa-border);margin:0 2px}
.oa-ann-pill-btn{appearance:none;border:none;background:transparent;color:var(--oa-fg);font-family:var(--oa-font);font-size:11px;font-weight:500;padding:4px 7px;border-radius:999px;cursor:pointer;display:inline-flex;align-items:center;gap:4px;line-height:1}
.oa-ann-pill-btn:hover{background:var(--oa-surface)}
.oa-ann-pill-btn[aria-pressed="true"]{background:#ef4444;color:#ffffff}
.oa-ann-pill-btn[data-danger="true"]{color:var(--oa-danger)}
.oa-ann-count{font-variant-numeric:tabular-nums;color:var(--oa-muted);font-size:11px;padding:0 3px}
`;

export const FRAME_ANNOTATIONS_SCRIPT = `
(function(){
  if(window.__oaAnnotationsInit)return;
  window.__oaAnnotationsInit=true;
  var SVG_NS="http://www.w3.org/2000/svg";
  var COLORS=["#ef4444","#f59e0b","#3b82f6","#10b981"];
  var state={
    strokes:[],
    comments:[],
    color:"#ef4444",
    width:3,
    hidden:false,
    penMode:false,
    canClearAll:false,
    clearArmedUntil:0
  };
  var seq=0,pendingOps={};
  function send(m){if(window.parent&&window.parent!==window)window.parent.postMessage(m,"*")}
  function callHost(op,payload){
    return new Promise(function(resolve,reject){
      var id=++seq;
      pendingOps[id]={resolve:resolve,reject:reject};
      send({type:"oa:ann:op",reqId:id,op:op,payload:payload});
      setTimeout(function(){
        if(pendingOps[id]){delete pendingOps[id];reject(new Error("Request timed out"))}
      },15000);
    });
  }
  function round1(n){return Math.round(n*10)/10}
  function docDims(){
    var de=document.documentElement,b=document.body;
    var w=Math.max(de?de.scrollWidth:0,b?b.scrollWidth:0,window.innerWidth||1);
    var h=Math.max(de?de.scrollHeight:0,b?b.scrollHeight:0,window.innerHeight||1);
    return {width:Math.max(1,Math.ceil(w)),height:Math.max(1,Math.ceil(h))};
  }
  function pathD(pts){
    if(!pts||!pts.length)return "";
    if(pts.length===1)return "M "+pts[0].x+" "+pts[0].y+" L "+(pts[0].x+0.1)+" "+pts[0].y;
    if(pts.length===2)return "M "+pts[0].x+" "+pts[0].y+" L "+pts[1].x+" "+pts[1].y;
    var d="M "+pts[0].x+" "+pts[0].y;
    for(var i=1;i<pts.length-1;i++){
      var mx=round1((pts[i].x+pts[i+1].x)/2);
      var my=round1((pts[i].y+pts[i+1].y)/2);
      d+=" Q "+pts[i].x+" "+pts[i].y+" "+mx+" "+my;
    }
    var last=pts[pts.length-1];
    return d+" L "+last.x+" "+last.y;
  }

  // Root overlay lives on documentElement so document.body layout & text offsets stay untouched.
  var layer=document.createElement("div");
  layer.id="oa-ann-layer";
  var svg=document.createElementNS(SVG_NS,"svg");
  svg.id="oa-ann-svg";
  var pinsEl=document.createElement("div");
  pinsEl.id="oa-ann-pins";
  layer.appendChild(svg);
  layer.appendChild(pinsEl);
  document.documentElement.appendChild(layer);

  var activePopover=null;
  var activePinId=null;

  function closePopover(){
    if(activePopover){activePopover.remove();activePopover=null}
    activePinId=null;
    updatePinActiveStates();
    renderHighlights();
  }

  function syncSize(){
    var d=docDims();
    for(var i=0;i<state.strokes.length;i++){
      var b=state.strokes[i].bbox;
      if(b){
        d.width=Math.max(d.width,Math.ceil(b.x+b.width+24));
        d.height=Math.max(d.height,Math.ceil(b.y+b.height+24));
      }
    }
    for(var j=0;j<state.comments.length;j++){
      d.width=Math.max(d.width,Math.ceil((state.comments[j].x||0)+32));
      d.height=Math.max(d.height,Math.ceil((state.comments[j].y||0)+32));
    }
    layer.style.width=d.width+"px";
    layer.style.height=d.height+"px";
    svg.setAttribute("width",String(d.width));
    svg.setAttribute("height",String(d.height));
    svg.setAttribute("viewBox","0 0 "+d.width+" "+d.height);
  }
  syncSize();
  if(typeof ResizeObserver==="function"){
    var ro=new ResizeObserver(function(){syncSize()});
    if(document.documentElement)ro.observe(document.documentElement);
    if(document.body)ro.observe(document.body);
  }
  window.addEventListener("resize",syncSize);
  window.addEventListener("load",syncSize);

  function findNearestSection(docY){
    if(!document.body)return "";
    var nodes=document.body.querySelectorAll("h1,h2,h3,h4,h5,h6,[data-section],section > header");
    var bestAbove="",bestAboveY=-Infinity,firstAny="",firstAnyY=Infinity;
    for(var i=0;i<nodes.length;i++){
      var el=nodes[i];
      var txt=(el.textContent||"").replace(/\\s+/g," ").trim();
      if(!txt)continue;
      var rect=el.getBoundingClientRect();
      if(rect.width===0&&rect.height===0)continue;
      var top=rect.top+window.scrollY;
      if(top<firstAnyY){firstAnyY=top;firstAny=txt}
      if(top<=docY+16&&top>=bestAboveY){bestAboveY=top;bestAbove=txt}
    }
    return (bestAbove||firstAny||"").slice(0,200);
  }

  function bodyTextWalker(){
    return document.createTreeWalker(document.body,NodeFilter.SHOW_TEXT,{
      acceptNode:function(n){
        var p=n.parentNode;
        return p&&(p.nodeName==="SCRIPT"||p.nodeName==="STYLE")?NodeFilter.FILTER_REJECT:NodeFilter.FILTER_ACCEPT;
      }
    });
  }
  function getFullText(){
    if(!document.body)return "";
    var w=bodyTextWalker(),s="",n;
    while((n=w.nextNode()))s+=n.textContent;
    return s;
  }
  function rangeForOffsets(start,end){
    if(!document.body||end<=start)return null;
    var w=bodyTextWalker(),pos=0,n,r=document.createRange(),hasStart=false;
    while((n=w.nextNode())){
      var len=n.textContent.length;
      if(!hasStart&&pos+len>=start){r.setStart(n,start-pos);hasStart=true}
      if(hasStart&&pos+len>=end){r.setEnd(n,end-pos);return r}
      pos+=len;
    }
    return hasStart?r:null;
  }
  function findQuoteRange(quote,prefix,suffix){
    if(!quote)return null;
    var full=getFullText();
    if(!full)return null;
    var hits=[],idx=full.indexOf(quote);
    while(idx!==-1){hits.push(idx);idx=full.indexOf(quote,idx+1)}
    if(!hits.length)return null;
    var best=hits[0],bestScore=-1;
    for(var i=0;i<hits.length;i++){
      var at=hits[i],score=0;
      if(prefix&&full.slice(Math.max(0,at-prefix.length),at)===prefix)score+=2;
      if(suffix&&full.slice(at+quote.length,at+quote.length+suffix.length)===suffix)score+=2;
      if(score>bestScore){bestScore=score;best=at}
    }
    return rangeForOffsets(best,best+quote.length);
  }
  function renderHighlights(hoverId){
    if(!window.CSS||!CSS.highlights||typeof Highlight==="undefined")return;
    if(state.hidden){
      CSS.highlights.delete("oa-ann-quotes");
      CSS.highlights.delete("oa-ann-quote-active");
      return;
    }
    var hlAll=new Highlight();
    var hlActive=new Highlight();
    for(var i=0;i<state.comments.length;i++){
      var cm=state.comments[i];
      if(!cm.quote)continue;
      var r=findQuoteRange(cm.quote,cm.prefix,cm.suffix);
      if(!r)continue;
      if(cm.id===activePinId||cm.id===hoverId)hlActive.add(r);
      else hlAll.add(r);
    }
    CSS.highlights.set("oa-ann-quotes",hlAll);
    CSS.highlights.set("oa-ann-quote-active",hlActive);
  }

  function captureSelection(){
    var sel=window.getSelection();
    if(!sel||sel.isCollapsed||sel.rangeCount===0)return null;
    var text=sel.toString().replace(/\\s+/g," ").trim();
    if(!text)return null;
    var r=sel.getRangeAt(0);
    if(document.body&&!document.body.contains(r.commonAncestorContainer))return null;
    var rect=r.getBoundingClientRect();
    var rawText=sel.toString();
    var full=getFullText();
    var at=full.indexOf(rawText);
    var prefix=at>0?full.slice(Math.max(0,at-64),at):"";
    var suffix=at>=0?full.slice(at+rawText.length,at+rawText.length+64):"";
    return {
      quote:text.slice(0,1800),
      prefix:prefix,
      suffix:suffix,
      x:round1(rect.right+window.scrollX),
      y:round1(rect.top+window.scrollY+Math.min(14,rect.height/2)),
      time:Date.now()
    };
  }

  function createStrokePathEl(stroke){
    var p=document.createElementNS(SVG_NS,"path");
    p.setAttribute("data-stroke-id",stroke.id);
    p.setAttribute("d",pathD(stroke.points));
    p.setAttribute("fill","none");
    p.setAttribute("stroke",stroke.color||"#ef4444");
    p.setAttribute("stroke-width",String(stroke.width||3));
    p.setAttribute("stroke-linecap","round");
    p.setAttribute("stroke-linejoin","round");
    return p;
  }

  function renderStrokes(){
    svg.textContent="";
    for(var i=0;i<state.strokes.length;i++){
      svg.appendChild(createStrokePathEl(state.strokes[i]));
    }
  }

  function updatePinActiveStates(){
    var btns=pinsEl.querySelectorAll(".oa-ann-pin");
    for(var i=0;i<btns.length;i++){
      var id=btns[i].getAttribute("data-comment-id");
      if(id===activePinId)btns[i].setAttribute("data-active","true");
      else btns[i].removeAttribute("data-active");
    }
  }

  function positionPopover(pop,docX,docY){
    var dims=docDims();
    var vw=window.innerWidth||800;
    var popW=Math.min(320,vw-24);
    var left=Math.max(12,Math.min(docX+14,Math.max(12,window.scrollX+vw-popW-12)));
    var top=Math.max(12,docY-12);
    if(top+220>dims.height&&docY>240)top=Math.max(12,docY-200);
    pop.style.left=left+"px";
    pop.style.top=top+"px";
  }

  function formatTime(iso){
    var t=Date.parse(iso||"");
    if(isNaN(t))return "";
    var s=Math.max(0,(Date.now()-t)/1000);
    if(s<45)return "just now";
    var m=Math.round(s/60);if(m<60)return m+"m ago";
    var h=Math.round(m/60);if(h<24)return h+"h ago";
    return new Date(t).toLocaleDateString(undefined,{month:"short",day:"numeric"});
  }

  function openCommentCard(cm,idx){
    closePopover();
    activePinId=cm.id;
    updatePinActiveStates();
    renderHighlights(cm.id);

    var pop=document.createElement("div");
    pop.className="oa-ann-popover";
    pop.setAttribute("data-mode","view");
    pop.setAttribute("data-comment-id",cm.id);

    var head=document.createElement("div");
    head.className="oa-ann-popover-head";
    var meta=document.createElement("div");
    meta.className="oa-ann-popover-meta";
    var badge=document.createElement("span");
    badge.className="oa-ann-badge";
    badge.textContent="#"+(idx+1);
    meta.appendChild(badge);
    if(cm.section){
      var sec=document.createElement("span");
      sec.className="oa-ann-sec";
      sec.textContent=cm.section;
      sec.title=cm.section;
      meta.appendChild(sec);
    }
    var ts=document.createElement("span");
    ts.textContent=formatTime(cm.createdAt);
    meta.appendChild(ts);
    var closeBtn=document.createElement("button");
    closeBtn.type="button";closeBtn.className="oa-ann-btn-icon";
    closeBtn.setAttribute("aria-label","Close");
    closeBtn.textContent="\\u00d7";
    closeBtn.addEventListener("click",closePopover);
    head.appendChild(meta);head.appendChild(closeBtn);
    pop.appendChild(head);

    if(cm.quote){
      var q=document.createElement("blockquote");
      q.className="oa-ann-quote";
      q.textContent="\\u201c"+cm.quote+"\\u201d";
      pop.appendChild(q);
    }

    var bodyWrap=document.createElement("div");
    var txt=document.createElement("p");
    txt.className="oa-ann-text";
    txt.textContent=cm.text;
    bodyWrap.appendChild(txt);
    pop.appendChild(bodyWrap);

    var errEl=document.createElement("div");
    errEl.className="oa-ann-err";
    errEl.hidden=true;
    pop.appendChild(errEl);

    var footer=document.createElement("div");
    footer.className="oa-ann-actions";
    var btns=document.createElement("div");
    btns.className="oa-ann-btns";

    if(cm.canDelete||state.canClearAll){
      var editBtn=document.createElement("button");
      editBtn.type="button";editBtn.className="oa-ann-btn";editBtn.textContent="Edit";
      editBtn.addEventListener("click",function(){
        bodyWrap.textContent="";
        var ta=document.createElement("textarea");
        ta.className="oa-ann-input";
        ta.value=cm.text;
        bodyWrap.appendChild(ta);
        btns.textContent="";
        var cancelBtn=document.createElement("button");
        cancelBtn.type="button";cancelBtn.className="oa-ann-btn";cancelBtn.textContent="Cancel";
        cancelBtn.addEventListener("click",function(){openCommentCard(cm,idx)});
        var saveBtn=document.createElement("button");
        saveBtn.type="button";saveBtn.className="oa-ann-btn oa-ann-btn-primary";saveBtn.textContent="Save";
        function doSave(){
          var next=ta.value.trim();
          if(!next)return;
          saveBtn.disabled=true;errEl.hidden=true;
          callHost("update",{id:cm.id,text:next}).then(function(res){
            cm.text=res.annotation?res.annotation.text:next;
            cm.updatedAt=res.annotation?res.annotation.updatedAt:new Date().toISOString();
            openCommentCard(cm,idx);
          }).catch(function(err){
            saveBtn.disabled=false;
            errEl.textContent=err&&err.message?err.message:"Could not save edit";
            errEl.hidden=false;
          });
        }
        saveBtn.addEventListener("click",doSave);
        ta.addEventListener("keydown",function(ev){
          if((ev.metaKey||ev.ctrlKey)&&ev.key==="Enter"){ev.preventDefault();doSave()}
          else if(ev.key==="Escape"){ev.preventDefault();openCommentCard(cm,idx)}
        });
        btns.appendChild(cancelBtn);btns.appendChild(saveBtn);
        ta.focus();ta.select();
      });
      btns.appendChild(editBtn);

      var delBtn=document.createElement("button");
      delBtn.type="button";delBtn.className="oa-ann-btn oa-ann-btn-danger";delBtn.textContent="Delete";
      delBtn.addEventListener("click",function(){
        delBtn.disabled=true;errEl.hidden=true;
        callHost("delete",{id:cm.id}).then(function(){
          state.comments=state.comments.filter(function(c){return c.id!==cm.id});
          closePopover();
          renderAll();
        }).catch(function(err){
          delBtn.disabled=false;
          errEl.textContent=err&&err.message?err.message:"Could not delete";
          errEl.hidden=false;
        });
      });
      btns.appendChild(delBtn);
    }

    footer.appendChild(btns);
    pop.appendChild(footer);
    positionPopover(pop,cm.x,cm.y);
    document.documentElement.appendChild(pop);
    activePopover=pop;
  }

  function openComposePopover(opts){
    closePopover();
    var selChip=document.querySelector(".oa-cm-sel");
    if(selChip)selChip.remove();

    var pop=document.createElement("div");
    pop.className="oa-ann-popover";
    pop.setAttribute("data-mode","compose");

    var head=document.createElement("div");
    head.className="oa-ann-popover-head";
    var meta=document.createElement("div");
    meta.className="oa-ann-popover-meta";
    var badge=document.createElement("span");
    badge.className="oa-ann-badge";
    badge.textContent=opts.quote?"Quote":"Pin";
    meta.appendChild(badge);
    if(opts.section){
      var sec=document.createElement("span");
      sec.className="oa-ann-sec";
      sec.textContent=opts.section;
      meta.appendChild(sec);
    }
    var closeBtn=document.createElement("button");
    closeBtn.type="button";closeBtn.className="oa-ann-btn-icon";
    closeBtn.setAttribute("aria-label","Cancel");
    closeBtn.textContent="\\u00d7";
    closeBtn.addEventListener("click",closePopover);
    head.appendChild(meta);head.appendChild(closeBtn);
    pop.appendChild(head);

    if(opts.quote){
      var q=document.createElement("blockquote");
      q.className="oa-ann-quote";
      q.textContent="\\u201c"+opts.quote+"\\u201d";
      pop.appendChild(q);
    }

    var ta=document.createElement("textarea");
    ta.className="oa-ann-input";
    ta.placeholder="Add a comment...";
    ta.setAttribute("aria-label","Add a comment");
    pop.appendChild(ta);

    var errEl=document.createElement("div");
    errEl.className="oa-ann-err";
    errEl.hidden=true;
    pop.appendChild(errEl);

    var footer=document.createElement("div");
    footer.className="oa-ann-actions";
    var hint=document.createElement("span");
    hint.className="oa-ann-hint";
    hint.textContent="\\u2318/Ctrl+Enter to save";
    var btns=document.createElement("div");
    btns.className="oa-ann-btns";
    var cancelBtn=document.createElement("button");
    cancelBtn.type="button";cancelBtn.className="oa-ann-btn";cancelBtn.textContent="Cancel";
    cancelBtn.addEventListener("click",closePopover);
    var saveBtn=document.createElement("button");
    saveBtn.type="button";saveBtn.className="oa-ann-btn oa-ann-btn-primary";saveBtn.textContent="Save";

    var saving=false;
    function save(){
      var text=ta.value.trim();
      if(!text||saving)return;
      saving=true;saveBtn.disabled=true;errEl.hidden=true;
      var dims=docDims();
      callHost("create",{
        kind:"comment",
        quote:opts.quote||"",
        prefix:opts.prefix||"",
        suffix:opts.suffix||"",
        text:text,
        section:opts.section||"",
        x:opts.x,
        y:opts.y,
        docWidth:dims.width,
        docHeight:dims.height,
        version:window.__oaViewedVersion||1
      }).then(function(res){
        var saved=res.annotation;
        if(saved){
          saved.canDelete=true;
          state.comments.push(saved);
        }
        state.hidden=false;
        var sel=window.getSelection();
        if(sel)sel.removeAllRanges();
        closePopover();
        renderAll();
      }).catch(function(err){
        saving=false;saveBtn.disabled=false;
        errEl.textContent=err&&err.message?err.message:"Could not save comment";
        errEl.hidden=false;
      });
    }
    saveBtn.addEventListener("click",save);
    ta.addEventListener("keydown",function(ev){
      if((ev.metaKey||ev.ctrlKey)&&ev.key==="Enter"){ev.preventDefault();save()}
      else if(ev.key==="Escape"){ev.preventDefault();closePopover()}
    });
    btns.appendChild(cancelBtn);btns.appendChild(saveBtn);
    footer.appendChild(hint);footer.appendChild(btns);
    pop.appendChild(footer);

    positionPopover(pop,opts.x,opts.y);
    document.documentElement.appendChild(pop);
    activePopover=pop;
    setTimeout(function(){ta.focus()},0);
  }

  function renderPins(){
    pinsEl.textContent="";
    state.comments.forEach(function(cm,idx){
      var pin=document.createElement("button");
      pin.type="button";
      pin.className="oa-ann-pin";
      pin.setAttribute("data-comment-id",cm.id);
      pin.setAttribute("aria-label","Comment "+(idx+1)+(cm.quote?": "+cm.quote.slice(0,40):""));
      pin.title=(cm.quote?"\\u201c"+cm.quote.slice(0,60)+"\\u201d — ":"")+cm.text.slice(0,100);
      pin.textContent=String(idx+1);
      pin.style.left=cm.x+"px";
      pin.style.top=cm.y+"px";
      pin.addEventListener("mouseenter",function(){renderHighlights(cm.id)});
      pin.addEventListener("mouseleave",function(){renderHighlights()});
      pin.addEventListener("click",function(e){
        e.preventDefault();e.stopPropagation();
        if(activePinId===cm.id){closePopover();return}
        openCommentCard(cm,idx);
      });
      pinsEl.appendChild(pin);
    });
    updatePinActiveStates();
  }

  // Floating pill (only shown when annotations exist, drawing is active, or coarse pointer)
  var pill=document.createElement("div");
  pill.id="oa-ann-pill";
  pill.setAttribute("role","toolbar");
  pill.setAttribute("aria-label","Annotation tools");
  pill.hidden=true;

  var penBtn=document.createElement("button");
  penBtn.type="button";penBtn.className="oa-ann-pill-btn";
  penBtn.setAttribute("aria-pressed","false");
  penBtn.title="Toggle draw mode (or hold right-click anywhere)";
  penBtn.textContent="Draw";
  penBtn.addEventListener("click",function(){
    state.penMode=!state.penMode;
    penBtn.setAttribute("aria-pressed",state.penMode?"true":"false");
    document.documentElement.classList.toggle("oa-ann-pen-mode",state.penMode);
    updatePill();
  });
  pill.appendChild(penBtn);

  var swatches=[];
  COLORS.forEach(function(c){
    var sw=document.createElement("button");
    sw.type="button";sw.className="oa-ann-swatch";
    sw.style.background=c;
    sw.setAttribute("aria-label","Ink color "+c);
    if(c===state.color)sw.setAttribute("data-selected","true");
    sw.addEventListener("click",function(){
      state.color=c;
      swatches.forEach(function(s){
        if(s===sw)s.setAttribute("data-selected","true");
        else s.removeAttribute("data-selected");
      });
    });
    swatches.push(sw);
    pill.appendChild(sw);
  });

  var sep=document.createElement("span");sep.className="oa-ann-sep";
  pill.appendChild(sep);

  var countEl=document.createElement("span");countEl.className="oa-ann-count";
  pill.appendChild(countEl);

  var undoBtn=document.createElement("button");
  undoBtn.type="button";undoBtn.className="oa-ann-pill-btn";
  undoBtn.textContent="Undo";
  undoBtn.title="Undo last stroke";
  undoBtn.addEventListener("click",function(){
    for(var i=state.strokes.length-1;i>=0;i--){
      var s=state.strokes[i];
      if(s.canDelete||state.canClearAll){
        var targetId=s.id;
        state.strokes.splice(i,1);
        renderAll();
        callHost("delete",{id:targetId}).catch(function(){});
        return;
      }
    }
  });
  pill.appendChild(undoBtn);

  var toggleVisBtn=document.createElement("button");
  toggleVisBtn.type="button";toggleVisBtn.className="oa-ann-pill-btn";
  toggleVisBtn.textContent="Hide";
  toggleVisBtn.addEventListener("click",function(){
    state.hidden=!state.hidden;
    if(state.hidden)closePopover();
    renderAll();
  });
  pill.appendChild(toggleVisBtn);

  var exportBtn=document.createElement("button");
  exportBtn.type="button";exportBtn.className="oa-ann-pill-btn";
  exportBtn.textContent="SVG";
  exportBtn.title="Download annotations as SVG";
  exportBtn.addEventListener("click",function(){
    var d=docDims();
    var copy=svg.cloneNode(true);
    copy.setAttribute("xmlns",SVG_NS);
    copy.setAttribute("width",String(d.width));
    copy.setAttribute("height",String(d.height));
    copy.setAttribute("viewBox","0 0 "+d.width+" "+d.height);
    var blob=new Blob([copy.outerHTML],{type:"image/svg+xml;charset=utf-8"});
    var url=URL.createObjectURL(blob);
    var a=document.createElement("a");
    a.href=url;a.download="annotations.svg";a.click();
    setTimeout(function(){URL.revokeObjectURL(url)},1000);
  });
  pill.appendChild(exportBtn);

  var clearBtn=document.createElement("button");
  clearBtn.type="button";clearBtn.className="oa-ann-pill-btn";
  clearBtn.setAttribute("data-danger","true");
  clearBtn.textContent="Clear";
  clearBtn.addEventListener("click",function(){
    var now=Date.now();
    if(now>state.clearArmedUntil){
      state.clearArmedUntil=now+3000;
      clearBtn.textContent="Clear?";
      setTimeout(function(){
        if(Date.now()>=state.clearArmedUntil)clearBtn.textContent="Clear";
      },3100);
      return;
    }
    state.clearArmedUntil=0;
    clearBtn.textContent="Clear";
    closePopover();
    callHost("clear",{}).then(function(res){
      if(res&&res.clearedAll){state.strokes=[];state.comments=[]}
      else if(res&&Array.isArray(res.remainingStrokes)){
        state.strokes=res.remainingStrokes;
        state.comments=res.remainingComments||[];
      }else{
        state.strokes=[];state.comments=[];
      }
      renderAll();
    }).catch(function(){});
  });
  pill.appendChild(clearBtn);
  document.documentElement.appendChild(pill);

  function updatePill(){
    var total=state.strokes.length+state.comments.length;
    var show=total>0||state.penMode||!!(gesture&&gesture.drawing);
    pill.hidden=!show;
    pill.setAttribute("data-empty",total===0?"true":"false");
    countEl.textContent=total>0?String(total):"";
    toggleVisBtn.textContent=state.hidden?"Show":"Hide";
    undoBtn.hidden=!state.strokes.some(function(s){return s.canDelete||state.canClearAll});
    exportBtn.hidden=state.strokes.length===0;
    clearBtn.hidden=!(total>0&&(state.canClearAll||state.strokes.some(function(s){return s.canDelete})||state.comments.some(function(c){return c.canDelete})));
  }

  function renderAll(){
    layer.setAttribute("data-hidden",state.hidden?"true":"false");
    syncSize();
    renderStrokes();
    renderPins();
    renderHighlights();
    updatePill();
  }

  function isOwnUi(target){
    if(!target||!target.closest)return false;
    return !!(target.closest("#oa-ann-pill")||target.closest(".oa-ann-popover")||target.closest(".oa-ann-pin"));
  }

  var gesture=null;
  var lastRightClick=null;
  var rafId=0;

  function enterDraw(){
    if(!gesture||gesture.drawing)return;
    gesture.drawing=true;
    if(gesture.timer){clearTimeout(gesture.timer);gesture.timer=null}
    state.hidden=false;
    layer.setAttribute("data-hidden","false");
    document.documentElement.classList.add("oa-ann-drawing");
    closePopover();
    var p=document.createElementNS(SVG_NS,"path");
    p.setAttribute("fill","none");
    p.setAttribute("stroke",state.color);
    p.setAttribute("stroke-width",String(state.width));
    p.setAttribute("stroke-linecap","round");
    p.setAttribute("stroke-linejoin","round");
    p.setAttribute("d",pathD(gesture.points));
    svg.appendChild(p);
    gesture.pathEl=p;
    updatePill();
  }

  function schedulePathRedraw(){
    if(rafId||!gesture||!gesture.pathEl)return;
    rafId=requestAnimationFrame(function(){
      rafId=0;
      if(gesture&&gesture.pathEl){
        gesture.pathEl.setAttribute("d",pathD(gesture.points));
      }
    });
  }

  function finishStroke(g){
    var pts=g.points;
    if(!pts||pts.length===0)return;
    var minX=Infinity,minY=Infinity,maxX=-Infinity,maxY=-Infinity;
    for(var i=0;i<pts.length;i++){
      if(pts[i].x<minX)minX=pts[i].x;
      if(pts[i].y<minY)minY=pts[i].y;
      if(pts[i].x>maxX)maxX=pts[i].x;
      if(pts[i].y>maxY)maxY=pts[i].y;
    }
    var dims=docDims();
    var tempId="tmp_"+Date.now()+"_"+Math.random().toString(36).slice(2,7);
    var stroke={
      id:tempId,
      kind:"stroke",
      color:state.color,
      width:state.width,
      points:pts,
      bbox:{x:round1(minX),y:round1(minY),width:round1(maxX-minX),height:round1(maxY-minY)},
      section:findNearestSection(g.startY),
      docWidth:dims.width,
      docHeight:dims.height,
      canDelete:true,
      createdAt:new Date().toISOString()
    };
    if(g.pathEl)g.pathEl.setAttribute("data-stroke-id",tempId);
    state.strokes.push(stroke);
    renderAll();

    callHost("create",{
      kind:"stroke",
      color:stroke.color,
      width:stroke.width,
      points:stroke.points,
      section:stroke.section,
      docWidth:stroke.docWidth,
      docHeight:stroke.docHeight,
      version:window.__oaViewedVersion||1
    }).then(function(res){
      var saved=res&&res.annotation;
      if(!saved)return;
      for(var k=0;k<state.strokes.length;k++){
        if(state.strokes[k].id===tempId){
          saved.canDelete=true;
          state.strokes[k]=saved;
          break;
        }
      }
      renderAll();
    }).catch(function(){
      state.strokes=state.strokes.filter(function(s){return s.id!==tempId});
      renderAll();
    });
  }

  // Suppress native context menu on document (Shift+Right-Click keeps native menu; inputs keep native menu)
  document.addEventListener("contextmenu",function(e){
    if(e.shiftKey)return;
    var tag=e.target&&e.target.nodeName;
    if(tag==="TEXTAREA"||tag==="INPUT")return;
    e.preventDefault();
  },true);

  // Prevent right-button mousedown from clearing the user's highlighted text selection!
  document.addEventListener("mousedown",function(e){
    if(e.button!==2||e.shiftKey||isOwnUi(e.target))return;
    e.preventDefault();
  },true);

  document.addEventListener("pointerdown",function(e){
    if(isOwnUi(e.target))return;
    if(activePopover&&!activePopover.contains(e.target)&&e.button===0&&!state.penMode){
      closePopover();
    }
    var isRight=e.button===2&&!e.shiftKey;
    var isPen=state.penMode&&(e.button===0||e.pointerType==="touch"||e.pointerType==="pen");
    if(!isRight&&!isPen)return;

    syncSize();
    var px=round1(e.pageX),py=round1(e.pageY);
    var selSnap=isRight?captureSelection():null;
    gesture={
      isRight:isRight,
      pointerId:e.pointerId,
      startX:px,
      startY:py,
      startTime:Date.now(),
      drawing:false,
      points:[{x:px,y:py}],
      pathEl:null,
      timer:null,
      selection:selSnap
    };
    if(isPen){
      e.preventDefault();
      enterDraw();
    }else{
      gesture.timer=setTimeout(enterDraw,180);
    }
  },true);

  window.addEventListener("pointermove",function(e){
    if(!gesture||e.pointerId!==gesture.pointerId)return;
    var px=round1(e.pageX),py=round1(e.pageY);
    if(!gesture.drawing){
      var dist=Math.hypot(px-gesture.startX,py-gesture.startY);
      if(dist>=4){
        enterDraw();
      }else{
        return;
      }
    }
    var last=gesture.points[gesture.points.length-1];
    if(Math.hypot(px-last.x,py-last.y)>=1.5&&gesture.points.length<1990){
      gesture.points.push({x:px,y:py});
      schedulePathRedraw();
    }
  },true);

  function endGesture(e,cancelled){
    if(!gesture||e.pointerId!==gesture.pointerId)return;
    var g=gesture;
    gesture=null;
    if(g.timer){clearTimeout(g.timer);g.timer=null}
    if(rafId){cancelAnimationFrame(rafId);rafId=0}
    document.documentElement.classList.remove("oa-ann-drawing");

    if(g.drawing){
      lastRightClick=null;
      if(cancelled){
        if(g.pathEl)g.pathEl.remove();
        updatePill();
        return;
      }
      if(g.pathEl)g.pathEl.setAttribute("d",pathD(g.points));
      finishStroke(g);
      return;
    }

    if(!g.isRight||cancelled)return;
    var now=Date.now();
    var px=round1(e.pageX),py=round1(e.pageY);
    if(
      lastRightClick&&
      (now-lastRightClick.time)<=350&&
      Math.hypot(px-lastRightClick.x,py-lastRightClick.y)<6
    ){
      var prevSel=lastRightClick.selection;
      lastRightClick=null;
      var liveSel=captureSelection();
      var chosen=liveSel||(g.selection&&(now-g.selection.time)<600?g.selection:null)||(prevSel&&(now-prevSel.time)<600?prevSel:null);
      var anchorX=chosen?chosen.x:px;
      var anchorY=chosen?chosen.y:py;
      openComposePopover({
        quote:chosen?chosen.quote:"",
        prefix:chosen?chosen.prefix:"",
        suffix:chosen?chosen.suffix:"",
        section:findNearestSection(anchorY),
        x:anchorX,
        y:anchorY
      });
    }else{
      lastRightClick={x:px,y:py,time:now,selection:g.selection||captureSelection()};
    }
  }

  window.addEventListener("pointerup",function(e){endGesture(e,false)},true);
  window.addEventListener("pointercancel",function(e){endGesture(e,true)},true);
  document.addEventListener("keydown",function(e){
    if(e.key==="Escape"){
      if(activePopover){closePopover()}
      else if(state.penMode){
        state.penMode=false;
        penBtn.setAttribute("aria-pressed","false");
        document.documentElement.classList.remove("oa-ann-pen-mode");
        updatePill();
      }
    }
  });

  window.addEventListener("message",function(e){
    if(e.source!==window.parent)return;
    var m=e.data;
    if(!m||typeof m!=="object")return;
    if(m.type==="oa:ann:init"){
      state.strokes=Array.isArray(m.strokes)?m.strokes:[];
      state.comments=Array.isArray(m.comments)?m.comments:[];
      state.canClearAll=!!m.canClearAll;
      renderAll();
    }else if(m.type==="oa:ann:reply"){
      var p=pendingOps[m.reqId];
      if(!p)return;
      delete pendingOps[m.reqId];
      if(m.ok)p.resolve(m.data);
      else p.reject(new Error(m.error||"Annotation request failed"));
    }
  });

  send({type:"oa:ann:ready"});
})();
`;

export function annotationsRelayScript(artifactId: string): string {
  return `
(function(){
  var ID=${jsonForScript(artifactId)};
  var BASE="/api/artifacts/"+encodeURIComponent(ID)+"/annotations";
  function frame(){return document.getElementById("oa-frame")}
  function post(m){var f=frame();if(f&&f.contentWindow)f.contentWindow.postMessage(m,"*")}
  var store={
    get:function(k){try{return localStorage.getItem(k)}catch(e){return null}},
    set:function(k,v){try{localStorage.setItem(k,v)}catch(e){}},
    del:function(k){try{localStorage.removeItem(k)}catch(e){}}
  };
  function savedKey(){return store.get("oa-key")}
  function ownerWt(){return store.get("oa-cm-wt-"+ID)}
  function tokenKey(annId){return "oa-ann-dt-"+ID+"-"+annId}
  function saveAnnToken(annId,t){if(annId&&t)store.set(tokenKey(annId),t)}
  function getAnnToken(annId){return store.get(tokenKey(annId))}
  function dropAnnToken(annId){store.del(tokenKey(annId))}
  var serverOwner=false;
  function isOwnerSession(){return !!(serverOwner||ownerWt()||window.__oaCanManage)}
  function authHeaders(annId){
    var h={};
    var k=savedKey();
    if(k)h["x-oa-key"]=k;
    var tok=(annId?getAnnToken(annId):null)||ownerWt();
    if(tok)h["authorization"]="Bearer "+tok;
    return h;
  }
  function decorate(list){
    var owner=isOwnerSession();
    return (Array.isArray(list)?list:[]).map(function(item){
      var copy=Object.assign({},item);
      copy.canDelete=owner||!!getAnnToken(item.id);
      return copy;
    });
  }
  function fetchAndPush(){
    fetch(BASE,{headers:authHeaders(),cache:"no-store"})
      .then(function(r){
        if(!r.ok)return null;
        if(r.headers.get("x-oa-can-manage")==="1")serverOwner=true;
        return r.json();
      })
      .then(function(data){
        if(!data)return;
        post({
          type:"oa:ann:init",
          strokes:decorate(data.strokes),
          comments:decorate(data.comments),
          canClearAll:isOwnerSession()
        });
      })
      .catch(function(){});
  }
  function collectStoredTokens(){
    var prefix="oa-ann-dt-"+ID+"-";
    var out={};
    try{
      for(var i=0;i<localStorage.length;i++){
        var k=localStorage.key(i);
        if(k&&k.indexOf(prefix)===0){
          var annId=k.slice(prefix.length);
          var v=localStorage.getItem(k);
          if(annId&&v)out[annId]=v;
        }
      }
    }catch(e){}
    return out;
  }
  window.addEventListener("message",function(e){
    var f=frame();
    if(!f||e.source!==f.contentWindow)return;
    var m=e.data;
    if(!m||typeof m!=="object")return;
    if(m.type==="oa:ann:ready"){
      fetchAndPush();
      return;
    }
    if(m.type!=="oa:ann:op")return;
    var reqId=m.reqId,op=m.op,p=m.payload||{};
    if(op==="create"){
      var h=authHeaders();
      h["content-type"]="application/json";
      fetch(BASE,{method:"POST",headers:h,body:JSON.stringify(p),cache:"no-store"})
        .then(function(r){return r.json().catch(function(){return{}}).then(function(j){return{ok:r.ok,status:r.status,json:j}})})
        .then(function(res){
          if(res.ok){
            if(res.json.id&&res.json.deleteToken)saveAnnToken(res.json.id,res.json.deleteToken);
            post({type:"oa:ann:reply",reqId:reqId,ok:true,data:{annotation:res.json.annotation}});
          }else{
            post({type:"oa:ann:reply",reqId:reqId,ok:false,error:res.json.error||("HTTP "+res.status)});
          }
        }).catch(function(){
          post({type:"oa:ann:reply",reqId:reqId,ok:false,error:"Network error"});
        });
    }else if(op==="update"&&typeof p.id==="string"){
      var hu=authHeaders(p.id);
      hu["content-type"]="application/json";
      fetch(BASE+"/"+encodeURIComponent(p.id),{method:"PATCH",headers:hu,body:JSON.stringify({text:p.text}),cache:"no-store"})
        .then(function(r){return r.json().catch(function(){return{}}).then(function(j){return{ok:r.ok,status:r.status,json:j}})})
        .then(function(res){
          if(res.ok)post({type:"oa:ann:reply",reqId:reqId,ok:true,data:{annotation:res.json.annotation}});
          else post({type:"oa:ann:reply",reqId:reqId,ok:false,error:res.json.error||("HTTP "+res.status)});
        }).catch(function(){
          post({type:"oa:ann:reply",reqId:reqId,ok:false,error:"Network error"});
        });
    }else if(op==="delete"&&typeof p.id==="string"){
      fetch(BASE+"/"+encodeURIComponent(p.id),{method:"DELETE",headers:authHeaders(p.id),cache:"no-store"})
        .then(function(r){return r.json().catch(function(){return{}}).then(function(j){return{ok:r.ok,status:r.status,json:j}})})
        .then(function(res){
          if(res.ok){
            dropAnnToken(p.id);
            post({type:"oa:ann:reply",reqId:reqId,ok:true,data:{ok:true}});
          }else{
            post({type:"oa:ann:reply",reqId:reqId,ok:false,error:res.json.error||("HTTP "+res.status)});
          }
        }).catch(function(){
          post({type:"oa:ann:reply",reqId:reqId,ok:false,error:"Network error"});
        });
    }else if(op==="clear"){
      var hc=authHeaders();
      var tokens=collectStoredTokens();
      var body=isOwnerSession()?undefined:JSON.stringify({tokens:tokens});
      if(body)hc["content-type"]="application/json";
      fetch(BASE,{method:"DELETE",headers:hc,body:body,cache:"no-store"})
        .then(function(r){return r.json().catch(function(){return{}}).then(function(j){return{ok:r.ok,status:r.status,json:j}})})
        .then(function(res){
          if(res.ok){
            Object.keys(tokens).forEach(dropAnnToken);
            if(isOwnerSession()){
              post({type:"oa:ann:reply",reqId:reqId,ok:true,data:{clearedAll:true}});
            }else{
              fetch(BASE,{headers:authHeaders(),cache:"no-store"})
                .then(function(r2){return r2.ok?r2.json():null})
                .then(function(fresh){
                  post({
                    type:"oa:ann:reply",
                    reqId:reqId,
                    ok:true,
                    data:fresh?{remainingStrokes:decorate(fresh.strokes),remainingComments:decorate(fresh.comments)}:{clearedAll:true}
                  });
                }).catch(function(){
                  post({type:"oa:ann:reply",reqId:reqId,ok:true,data:{clearedAll:true}});
                });
            }
          }else{
            post({type:"oa:ann:reply",reqId:reqId,ok:false,error:res.json.error||("HTTP "+res.status)});
          }
        }).catch(function(){
          post({type:"oa:ann:reply",reqId:reqId,ok:false,error:"Network error"});
        });
    }
  });
})();
`;
}
