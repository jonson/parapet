// Display hint only. Limit compressed input as well as the first tar header and VERSION.
async function otaRelease(file,generation){
  if(typeof DecompressionStream==='undefined')return '';
  let reader;
  try{
    reader=file.slice(144,144+4096).stream().pipeThrough(new DecompressionStream('gzip')).getReader();
    const data=new Uint8Array(512+128);
    let used=0;
    while(used<data.length){
      const {value,done}=await reader.read();
      if(done)break;
      const chunk=value.subarray(0,data.length-used);
      data.set(chunk,used);
      used+=chunk.length
    }
    const text=(start,end)=>String.fromCharCode(...data.slice(start,end));
    const size=text(124,136),sum=text(148,156);
    if(text(0,100)!=='parapet/VERSION'.padEnd(100,'\0')||data[156]!==48||
       data.slice(345,500).some(x=>x)||!/^([0-7]{11})\0$/.test(size)||!/^([0-7]{6})\0 $/.test(sum))return '';
    data.fill(32,148,156);
    const n=parseInt(size,8);
    if(!n||n>128||used<512+n||data.slice(0,512).reduce((a,b)=>a+b)!==parseInt(sum,8))return '';
    const m=/^parapet ([0-9]{2}\.(?:0[1-9]|1[0-2])(?:-SNAPSHOT|\.(?:0|[1-9][0-9]*)(?:-rc[1-9][0-9]*)?)) g([1-9][0-9]{0,9}) [A-Za-z0-9+.-]{1,40} [0-9]{8}T[0-9]{6}Z\n?$/.exec(text(512,512+n));
    return m&&Number(m[2])===generation?m[1]:''
  }catch(_){return ''}
  finally{if(reader)reader.cancel().catch(()=>{})}
}
document.getElementById('otaform').onsubmit=async function(e){
  e.preventDefault();
  const b=this.querySelector('button'),s=document.getElementById('otaresult');
  const file=document.getElementById('otaimg').files[0];
  b.disabled=true;
  try{
    const bytes=new Uint8Array(await file.slice(0,144).arrayBuffer());
    const magic=String.fromCharCode(...bytes.slice(64,72));
    if(magic!=='GO2KAPP1'&&magic!=='GO2KUNS1'){
      s.textContent='Firmware update refused. Select an application.ota package.';
      b.disabled=false;
      return;
    }
    const unsigned=magic==='GO2KUNS1';
    if(bytes.length!==144||unsigned!==bytes.slice(0,64).every(x=>x===0)){
      s.textContent='Invalid signature field for this package type.';
      b.disabled=false;
      return;
    }
    const generation=new DataView(bytes.buffer).getUint32(72,true);
    const kind=unsigned?'UNSIGNED · Full camera privileges':'Signed · Signature will be verified by the camera';
    const release=await otaRelease(file,generation);
    const preview=(release?release+' · ':'')+'Generation '+generation+' · '+kind+'\nUnverified preview. Install this firmware and restart the camera?';
    if(!confirm(preview)){b.disabled=false;return}
    s.textContent='Uploading and checking firmware…';
    const r=await fetch('/firmware',{method:'POST',headers:{'X-CSRF-Token':this.dataset.tok},body:file});
    s.textContent=await r.text();
    if(r.status===202){
      window.otaRestart=true;
      setTimeout(function poll(){
        fetch('/',{cache:'no-store'}).then(r=>{if(!r.ok)throw 0;location.href='/'}).catch(()=>setTimeout(poll,2500))
      },15000);
      return
    }
  }catch(err){s.textContent='Connection lost during upload. Check the firmware version after reconnecting.'}
  b.disabled=false
};
