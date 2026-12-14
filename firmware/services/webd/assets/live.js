(function(){
var root=document.documentElement;
var mbtn=by('mode-btn');
function syncMode(){
  var m=root.dataset.mode==='light'?'light':'dark';
  mbtn.setAttribute('aria-label',mbtn.title=m==='dark'?'Light mode':'Dark mode');
}
if(mbtn)mbtn.onclick=function(){
  var nxt=root.dataset.mode==='light'?'dark':'light';
  root.dataset.mode=nxt;
  try{localStorage.setItem('parapet-mode',nxt)}catch(e){}
  syncMode();
};
syncMode();

(function(){
  var fm=by('flash-msg');
  if(!fm)return;
  var tmr=null;
  function hide(){if(tmr){clearTimeout(tmr);tmr=null}fm.hidden=true}
  var x=fm.querySelector('.al-x');if(x)x.onclick=hide;
  if(fm.classList.contains('ok')&&fm.dataset.code!=='wifitry')tmr=setTimeout(hide,5000);
})();


function by(id){return document.getElementById(id)}
function each(selector,fn){document.querySelectorAll(selector).forEach(fn)}
function mark(selector,test){
  each(selector,function(el){
    var yes=test(el)
    el.classList.toggle('on',yes)
    if(el.tagName==='BUTTON')el.setAttribute('aria-pressed',yes)
  })
}
var logSource=by('log-source'),logOut=by('log-out')
function loadLog(){
  var src=logSource.value
  if(location.protocol==='file:')return
  logOut.textContent='Loading…'
  fetch('/logs.txt?src='+src,{cache:'no-store'}).then(function(r){
    if(r.status===401)location.reload()
    return r.text()
  }).then(function(t){if(src===logSource.value)logOut.textContent=t})
    .catch(function(){logOut.textContent='Could not load log.'})
}
logSource.onchange=by('log-ref').onclick=loadLog
var current
function navigate(tab,sub,replace){
  var page=by('tab-'+tab),sw=page.querySelector('.sw')
  if(!sub&&tab==='live')sub=document.querySelector('[data-panel].on').dataset.panel
  each('.reveal-btn[data-shown="1"]',function(b){b.click()})
  current={tab:tab,sub:sub||''}
  mark('[data-tab]',function(el){return el.dataset.tab===tab})
  mark('.tp',function(el){return el===page})
  if(sw){
    sw.classList.toggle('drilled',!!sub)
    var id=sub||sw.querySelector('.ri').dataset.sub
    mark('#tab-'+tab+' .ri',function(el){return el.dataset.sub===id})
    mark('#tab-'+tab+' .sp',function(el){return el.id===id})
    if(id==='net-logs')loadLog()
  }
  if(tab==='live'){
    mark('[data-panel]',function(el){return el.dataset.panel===sub})
    mark('.ip',function(el){return el.id===sub})
  }
  by('addresses').hidden=sub==='encoding'
  by('enc-card').hidden=sub!=='encoding'
  if(location.protocol!=='file:'){
    var u=new URL(location.href)
    u.searchParams.delete('m')
    u.searchParams.set('tab',tab)
    if(sub)u.searchParams.set('sub',sub);else u.searchParams.delete('sub')
    history[replace?'replaceState':'pushState'](current,'',u)
  }
  preview()
  syncPlayer()
}
window.onpopstate=function(e){if(e.state)navigate(e.state.tab,e.state.sub,true)}
each('[data-tab],[data-panel],[data-go],[data-sub],.back',function(el){
  el.onclick=function(){
    var d=el.dataset,sub=d.panel||d.go||d.sub
    var tab=d.tab||'settings'
    if(sub==='streams'||sub==='encoding')tab='streams'
    else if(sub&&by(sub))tab=by(sub).closest('.tp').id.slice(4)
    navigate(tab,sub==='streams'?null:sub)
    if(!d.panel)window.scrollTo(0,0)
  }
})
each('[data-edit]',function(b){
  var label=b.textContent
  b.onclick=function(){
    var el=by(b.dataset.edit)
    el.hidden=!el.hidden
    b.textContent=el.hidden?label:'Cancel'
    if(el.hidden){
      (el.querySelector('form')||el).reset()
      if(el.id==='ip-edit')ipm.onchange()
      if(el.id==='wifi-edit')resetScan()
    }else if(el.id==='wifi-edit')scanb.focus()
    else el.querySelector('input:not([type=hidden]),select').focus()
  }
})
by('enc-defaults').onclick=function(){
  var values={k0:1200,k1:500,g0:60,g1:60,r0:'avbr',r1:'avbr',f1:15}
  each('#enc-card select',function(el){el.value=values[el.name]})
}
var osd=by('osd-en').form
function preview(){
  var label=by('preview'),pos=by('osd-pos').value,time=by('osd-time')
  var enabled=by('osd-en').value==='on'
  each('#osd-card .fld:not(:first-child)',function(e){e.hidden=!enabled})
  var sample=time.value==='off'?'':time.selectedOptions[0].text
  if(by('osd-name').value==='on')sample+=' '+by('name').textContent
  time.setCustomValidity(enabled&&!sample?'Select a time format or show the camera name.':'')
  var changed=Array.from(osd.querySelectorAll('select')).some(function(e){return !e.selectedOptions[0].defaultSelected})
  label.hidden=by('preview-note').hidden=current.sub!=='text'||!changed||!enabled||!sample
  label.textContent=sample
  label.style.inset=(pos[0]==='t'?'3% ':'auto ')+(pos[1]==='r'?'3% ':'auto ')+(pos[0]==='b'?'3% ':'auto ')+(pos[1]==='l'?'3%':'auto')
}
osd.onchange=preview
var ipm=by('ipmode'),stf=by('static-fields');
if(ipm&&stf)ipm.onchange=function(){stf.hidden=(ipm.value!=='static')};
var tzp=by('tz-pick'),tzi=by('tz-in');
if(tzp&&tzi)tzp.onclick=function(){
  try{var tz=Intl.DateTimeFormat().resolvedOptions().timeZone;if(tz)tzi.value=tz;}catch(e){}
};
var nsb=by('ntp-sync-btn'),nsm=by('ntp-msg');
if(nsb)nsb.onclick=function(){
  nsb.disabled=true;nsb.textContent='Syncing…';
  fetch('/network/ntp-sync',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded','Accept':'application/json'},
    body:'t='+encodeURIComponent(nsb.dataset.tok)})
  .then(function(r){if(r.status===401){location.reload();throw 0}return r.json()})
  .then(function(j){showToast(!!j.ok,j.msg||(j.ok?'Synced.':'Sync failed.'),nsm);u()})
  .catch(function(e){if(e!==0)showToast(false,'Connection error while syncing NTP.',nsm)})
  .finally(function(){nsb.disabled=false;nsb.textContent='Sync now'});
};
var scanb=by('scan-btn'),panel=by('scan-panel'),rows=by('scan-rows'),query=by('scan-filter')
var ssid=by('wssid'),browse=by('scan-browse'),scanMsg=by('scan-msg'),scanId=0
function filterNetworks(){
  var term=query.value.toLowerCase(),found=0
  each('#scan-rows button',function(row){
    row.hidden=!row.firstChild.textContent.toLowerCase().includes(term)
    if(!row.hidden)found++
  })
  rows.scrollTop=0
  rows.hidden=!found
  by('scan-empty').hidden=!!found
}
function showPicker(open){
  panel.hidden=!open
  by('wifi-save').disabled=open||scanb.disabled
  ssid.readOnly=scanb.disabled
  by('net-entry').hidden=open
  by('wifi-label').htmlFor=open?(query.hidden?'scan-btn':'scan-filter'):'wssid'
  browse.hidden=!rows.childElementCount
  if(open){
    query.value=''
    filterNetworks()
    each('#scan-rows button',function(row){
      row.setAttribute('aria-pressed',row.firstChild.textContent===ssid.value)
    })
  }
}
function resetScan(){
  scanId++
  rows.textContent=''
  scanMsg.textContent=''
  scanb.disabled=false
  scanb.textContent='Scan networks'
  showPicker(false)
}
function networkRow(n){
  var row=document.createElement('button'),name=document.createElement('span')
  row.type='button'
  name.textContent=n.ssid
  row.appendChild(name)
  if(!n.wpa2){
    row.disabled=true
    var note=document.createElement('small')
    note.textContent='Needs WPA2'
    row.appendChild(note)
  }else{
    var strength=document.createElement('span')
    strength.className='net-signal'
    strength.textContent=n.rssi+' dBm'
    strength.dataset.bars=n.rssi>=-55?4:n.rssi>=-65?3:n.rssi>=-75?2:1
    row.appendChild(strength)
    row.onclick=function(){
      ssid.value=n.ssid
      showPicker(false)
      browse.focus()
    }
  }
  rows.appendChild(row)
}
browse.onclick=function(){
  showPicker(true)
  var next=query.hidden?rows.querySelector('button:enabled')||by('scan-manual'):query
  next.focus()
}
by('scan-manual').onclick=function(){
  showPicker(false)
  ssid.focus()
  ssid.select()
}
query.oninput=filterNetworks
panel.onkeydown=function(e){
  if(e.key==='Escape'){
    e.preventDefault()
    showPicker(false)
    browse.focus()
  }else if(e.target===query&&(e.key==='Enter'||e.key==='ArrowDown')){
    e.preventDefault()
    var first=rows.querySelector('button:enabled:not([hidden])')
    if(first)first.focus()
  }
}
ssid.oninvalid=function(){showPicker(false)}
scanb.onclick=function(){
  var id=++scanId
  scanb.disabled=true
  scanb.textContent='Scanning…'
  scanMsg.textContent=''
  rows.textContent=''
  showPicker(false)
  fetch('/network/scan',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded','Accept':'application/json'},
    body:'t='+encodeURIComponent(scanb.form.elements.t.value)})
  .then(function(r){if(r.status===401){location.reload();throw 0}return r.json()})
  .then(function(j){
    if(id!==scanId)return
    if(!j.ok){scanMsg.textContent=j.msg||'Wi-Fi scan failed. Try again.';return}
    if(!j.networks.length){scanMsg.textContent='No visible 2.4 GHz networks found. Try again or enter the name below.';return}
    j.networks.forEach(networkRow)
    query.hidden=j.networks.length<=5
    query.placeholder='Search '+j.networks.length+' networks'
  }).catch(function(e){if(id===scanId&&e!==0)scanMsg.textContent='Could not get scan results from the camera. Try again.'})
  .finally(function(){
    if(id!==scanId)return
    scanb.disabled=false
    showPicker(!!rows.childElementCount)
    scanb.textContent=rows.childElementCount?'Scan again':'Scan networks'
  })
}

document.querySelectorAll('.reveal-btn').forEach(function(b){
  b.onclick=function(){
    var el=by(b.dataset.target);if(!el)return;
    var shown=b.dataset.shown==='1';
    el.textContent=shown?el.dataset.mask:el.dataset.plain;
    b.dataset.shown=shown?'0':'1';
    b.textContent=shown?'Show':'Hide';
  };
});

document.querySelectorAll('.copy-btn').forEach(function(b){
  var label=b.textContent,reset;
  b.onclick=function(){
    var txt=b.dataset.copy||'';
    function done(){
      clearTimeout(reset);
      b.textContent='Copied!';
      reset=setTimeout(function(){b.textContent=label},1400)
    }
    if(navigator.clipboard&&navigator.clipboard.writeText){
      navigator.clipboard.writeText(txt).then(done).catch(fallback);
    }else{fallback()}
    function fallback(){
      var ta=document.createElement('textarea');
      ta.value=txt;ta.style.position='fixed';ta.style.opacity='0';
      document.body.appendChild(ta);ta.select();
      try{if(document.execCommand('copy'))done();else throw 0}catch(e){window.prompt('Copy this value',txt)}
      document.body.removeChild(ta);
    }
  };
});

var setMsg=by('set-msg');
function showToast(ok,txt,scope){
  var el=scope||setMsg;if(!el)return;
  el.textContent=txt;
  el.className='al ajax-toast '+(ok?'ok':'dng');
  el.hidden=false;
  if(el._t)clearTimeout(el._t);
  el._t=setTimeout(function(){el.hidden=true},4000);
}

function infrared(){
  by('ir-note').hidden=document.querySelector('input[value=WHITELIGHT]').form.querySelector('button').getAttribute('aria-checked')!=='true'
}
infrared()
each('form.set',function(f){
  var select=f.querySelector('select'),last=select&&select.value
  function save(control){
    var value=control.value
    var target=f.closest('.sp,.card').querySelector('.ajax-toast')||setMsg
    var data=new URLSearchParams({t:f.elements.t.value,k:f.elements.k.value,v:value})
    var controls=f.querySelectorAll('button,select')
    controls.forEach(function(el){el.disabled=true})
    fetch('/set',{method:'POST',headers:{Accept:'application/json'},body:data})
      .then(function(r){if(r.status===401)location.reload();return r.json()})
      .then(function(j){
        if(j.ok){
          if(select)last=value
          else if(control.dataset.enabled){
            control.setAttribute('aria-checked',value!=='off')
            control.value=value==='off'?control.dataset.enabled:'off'
            infrared()
          }else controls.forEach(function(el){
            el.classList.toggle('on',el.value===value)
            el.setAttribute('aria-pressed',el.value===value)
          })
          u()
        }
        showToast(j.code==='saved',j.msg,target)
      }).catch(function(){showToast(false,'Connection error while saving.',target)})
      .finally(function(){
        if(select)select.value=last
        controls.forEach(function(el){el.disabled=false})
      })
  }
  if(select)select.onchange=function(){save(select)}
  f.onsubmit=function(e){e.preventDefault();if(e.submitter||select)save(e.submitter||select)}
})
var curCh=0
try{if(localStorage.getItem('parapet-live-channel')==='1')curCh=1}catch(e){}
function syncChannel(){
  mark('#ch-seg button',function(x){return Number(x.dataset.ch)===curCh})
  syncHud()
}
function syncHud(){
  by('hud-ch').textContent=(curCh?'640 × 360':'2304 × 1296')+' · '+by(curCh?'ch1_fps':'fps').textContent+' fps'
  by('snapshot').href='/ch'+curCh+'.jpg'
  by('snapshot').download='ch'+curCh+'.jpg'
}
function u(){
  if(window.otaRestart||location.protocol==='file:')return;
  fetch('/status.json',{cache:'no-store'}).then(function(r){
    if(r.status===401){location.reload();throw 0}return r.json();
  }).then(function(j){
    var k,e;
    for(k in j){
      e=by(k);if(!e||!e.matches('td,span,#clients'))continue;
      if(k==='clients')e.textContent=j[k].length?j[k].join('\n'):'none';
      else e.textContent=j[k];
    }
    by('ae-pic').textContent='Auto-exposure (AE): '+j.ae+'%';
    by('ov-sig').textContent=j.signal+' dBm';
    var s2=by('signal2');if(s2)s2.textContent=j.signal;
    var oip=by('ov-ip');if(oip&&j.addr)oip.textContent=j.addr;
    each('[data-reading]',function(el){el.textContent=j[el.dataset.reading]})
    by('enc-now').textContent='Now: main '+j.fps+' fps · '+j.kbps+' kbps, sub '+j.ch1_fps+' fps · '+j.ch1_kbps+' kbps'
    var wst=by('wifi-st');
    if(wst&&j.wifi_state){
      wst.textContent='Wi-Fi status: '+j.wifi_state;
      wst.className='al '+(j.wifi_state==='committed'?'ok':j.wifi_state==='testing'?'wrn':'dng');
      wst.hidden=false;
    }
    var nsum=by('ntp_summary')
    if(j.ntp_state==='synced'){
      nsum.textContent=(j.ntp_server||'?')+(j.ntp_offset_ms?' · offset '+j.ntp_offset_ms+' ms':'')+(j.ntp_synced_utc?' · '+j.ntp_synced_utc:'')
    }else nsum.textContent=j.ntp_error||'Not synced yet'
    var whw=by('wd_hw'),wst2=by('wd_st'),wwf=by('wd_wf')
    if(j.wd_wdt){
      if(whw)whw.textContent=j.wd_wdt+(j.wd_timeout?' ('+j.wd_timeout+' s)':'');
      if(wst2)wst2.textContent=(j.wd_stream||'?')+' ('+(j.wd_restarts||0)+' restarts)';
      if(wwf)wwf.textContent=(j.wd_wifi||'?')+' ('+(j.wd_recovers||0)+' recoveries)';
    }
    syncHud();
    function setM(pfx,used,tot,mb){
      var pct=tot>0?Math.min(100,Math.floor(used*100/tot)):0;
      var cls='mf '+(pct>=90?'dng':pct>=70?'wrn':'ok');
      var txt=mb?(used/1024).toFixed(1)+' / '+(tot/1024).toFixed(1)+' MB ('+pct+'%)':used+' / '+tot+' KB ('+pct+'%)';
      var b=by('n-'+pfx+'-bar'),t=by('n-'+pfx+'-txt');
      if(b){b.style.width=pct+'%';b.className=cls}if(t)t.textContent=txt;
    }
    if(j.mem_total_kb){
      setM('ram',j.mem_used_kb,j.mem_total_kb,true);
      var sub=by('ram-det');
      if(sub)sub.textContent='avail '+(j.mem_avail_kb/1024).toFixed(0)+' MB · cache '+(j.mem_cache_kb/1024).toFixed(0)+' MB';
    }
    if(j.rom_total_kb)setM('rom',j.rom_used_kb,j.rom_total_kb,false);
    if(j.tmp_total_kb)setM('tmp',j.tmp_used_kb,j.tmp_total_kb,true);
  }).catch(function(){});
}

setInterval(function(){if(!document.hidden)u()},5000)
var v=by('lv'),b=by('lvb'),st=by('lvs'),
    fsb=by('lvfs'),seg=by('ch-seg'),
    MS=window.ManagedMediaSource||window.MediaSource,gen=0,on=0,ac=null,paused=false;
function say(t){st.textContent=t;st.classList.toggle('streaming',t==='Live')}
function toggleFs(){
  if(!v)return;
  if(document.fullscreenElement)document.exitFullscreen().catch(function(){});
  else if(v.requestFullscreen)v.requestFullscreen().catch(function(){});
  else if(v.webkitEnterFullscreen)try{v.webkitEnterFullscreen()}catch(e){}
}
if(v)v.onclick=toggleFs;
if(fsb)fsb.onclick=toggleFs;
function codec(h){
  for(var i=0;i+8<h.length;i++)
    if(h[i]===97&&h[i+1]===118&&h[i+2]===99&&h[i+3]===67){
      var s='avc1.';for(var j=5;j<8;j++)s+=(h[i+j]<16?'0':'')+h[i+j].toString(16);return s;
    }
  return null;
}
function cat(a,c){var d=new Uint8Array(a.length+c.length);d.set(a);d.set(c,a.length);return d}
function stop(){
  gen++;on=0;if(ac)ac.abort();ac=null;
  URL.revokeObjectURL(v.src);v.pause();v.removeAttribute('src');v.load();v.hidden=true;
  b.classList.add('play');b.title=b.textContent='Watch live';say('Paused');
}
function start(){
  var g=++gen,ms=new MS(),sb=null,q=[],head=null;
  on=1;b.classList.remove('play');b.title=b.textContent='Pause';v.hidden=false;say('Connecting…');
  URL.revokeObjectURL(v.src);v.disableRemotePlayback=true;v.src=URL.createObjectURL(ms);
  function again(t){if(g!==gen)return;var g2=++gen;say(t);if(ac)ac.abort();setTimeout(function(){if(gen===g2)start()},2000)}
  function feed(){if(g!==gen||!sb||sb.updating||!q.length)return;try{sb.appendBuffer(q.shift())}catch(e){again('Reconnecting…')}}
  function edge(){
    var n=v.buffered.length;if(g!==gen||!n)return;
    var s=v.buffered.start(n-1),e=v.buffered.end(n-1);
    if(v.currentTime<s||e-v.currentTime>1.2)v.currentTime=Math.max(s,e-0.3);
    if(v.paused)v.play().catch(function(){});
    if(!sb.updating&&v.currentTime-v.buffered.start(0)>30){sb.remove(0,v.currentTime-10);return}
    say('Live');
  }
  ms.addEventListener('sourceopen',function(){
    if(g!==gen)return;ac=new AbortController();
    fetch('/live.mp4?ch='+curCh,{cache:'no-store',signal:ac.signal}).then(function(r){
      if(r.status===401){location.reload();throw 0}
      if(!r.ok)throw r.status===503?'busy':'err';
      var rd=r.body.getReader();
      function pump(){
        return rd.read().then(function(x){
          if(g!==gen)return;if(x.done)throw 'end';var d=x.value;
          if(!sb){
            head=head?cat(head,d):d;var c=codec(head);if(!c)return pump();
            var t='video/mp4; codecs="'+c+'"';
            if(!MS.isTypeSupported(t)){stop();b.disabled=true;say('Unsupported codec ('+c+').');return}
            sb=ms.addSourceBuffer(t);sb.addEventListener('updateend',function(){edge();feed()});d=head;
          }
          q.push(d);feed();return pump();
        });
      }
      return pump();
    }).catch(function(e){if(e===0||g!==gen)return;again(e==='busy'?'Viewer limit reached: retrying…':'Reconnecting…')});
  },{once:true});
  v.play().catch(function(){});
}

function syncPlayer(){
  if(location.protocol==='file:'){say('Live');return}
  if(!MS||!window.ReadableStream){b.disabled=true;say('Browser lacks MSE. Use RTSP.');return}
  if(document.hidden||current.tab!=='live'||paused){if(on)stop()}
  else if(!on&&!b.disabled)start()
}
b.onclick=function(){paused=!!on;syncPlayer()}
each('#ch-seg button',function(x){
  x.onclick=function(){
    var n=Number(x.dataset.ch)
    if(n===curCh&&on)return
    if(on)stop()
    curCh=n
    try{localStorage.setItem('parapet-live-channel',x.dataset.ch)}catch(e){}
    syncChannel()
    paused=false;syncPlayer()
  }
})
document.addEventListener('visibilitychange',syncPlayer)
document.querySelectorAll('.tip').forEach(function(el){
  function place(){
    var b=el.querySelector('.tipt');if(!b)return;
    el.classList.remove('below');b.style.left='50%';b.style.transform='translateX(-50%)';
    var r=b.getBoundingClientRect(),pad=10;
    if(r.top<pad)el.classList.add('below');
    r=b.getBoundingClientRect();
    var dx=0;
    if(r.left<pad)dx=pad-r.left;
    else if(r.right>window.innerWidth-pad)dx=(window.innerWidth-pad)-r.right;
    if(dx)b.style.transform='translateX(calc(-50% + '+Math.round(dx)+'px))';
  }
  el.addEventListener('mouseenter',place);
  el.addEventListener('focusin',place);
});

var initial=document.querySelector('.tp.on')
var pane=initial.querySelector('.sw.drilled .sp.on,.ip.on,#enc-card:not([hidden])')
syncChannel()
navigate(initial.id.slice(4),pane&&pane.id==='enc-card'?'encoding':pane&&pane.id,true)
})()
