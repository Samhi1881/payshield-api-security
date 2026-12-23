const $=id=>document.getElementById(id);const button=$("runScan");let lastReport=null;function toast(message){const el=$("toast");el.textContent=message;el.classList.add("show");setTimeout(()=>el.classList.remove("show"),2600)}function paint(report){lastReport=report;const f=report.findings||[];const count=f.length;const high=f.filter(x=>x.severity==="high").length;const medium=f.filter(x=>x.severity==="medium").length;const low=f.filter(x=>x.severity==="low").length;$("checks").textContent=report.checks_run;$("checksLabel").textContent=report.checks_run;$("totalFindings").textContent=count;$("highFindings").textContent=high;$("ringValue").textContent=count;$("target").textContent=report.target;$("scope").textContent=report.scope;$("lastRun").textContent=new Date().toLocaleString();$("findingCount").textContent=count+" finding"+(count===1?"":"s");$("sevHigh").textContent=high;$("sevMedium").textContent=medium;$("sevLow").textContent=low;$("ring").style.background=count?"conic-gradient(#ff7185 0 12%,#26374b 12% 100%)":"conic-gradient(#54d69a 0 100%,#26374b 100%)";$("scanStatus").textContent=count?"REVIEW REQUIRED":"SCAN COMPLETE";$("postureTitle").textContent=count?"Security findings need review":"No findings in implemented checks";$("postureText").textContent=count?"Review the evidence and remediation guidance below.":"All "+report.checks_run+" implemented passive checks completed without reporting a finding.";$("findings").innerHTML=count?f.map(x=>'<div class="finding"><span class="sev-tag '+esc(x.severity)+'">'+esc(x.severity.toUpperCase())+'</span><div><h3>'+esc(x.title)+'</h3><p><code>'+esc(x.id)+'</code> · '+esc(x.category)+'</p><p>'+esc(x.evidence)+'</p><p class="remediation"><b>Remediation:</b> '+esc(x.remediation)+'</p></div></div>').join(""):'<div class="findings-empty"><div class="empty-icon">✓</div><strong>No findings to display</strong><p>The latest scan returned no findings from its implemented checks.</p></div>';$("severityNote").textContent=count?"Severity counts reflect the latest scanner response.":"No findings have been reported in the latest scan."}function esc(value){return String(value??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]))}async function health(){try{const r=await fetch("/health",{cache:"no-store"});if(!r.ok)throw Error();$("apiStatus").textContent="Online";$("apiStatus").classList.add("online")}catch{$("apiStatus").textContent="Offline";$("apiStatus").classList.remove("online")}}async function runScan(){button.disabled=true;button.textContent="Scanning…";try{const response=await fetch("/security/scan",{method:"POST",headers:{"Accept":"application/json"},cache:"no-store"});const data=await response.json();if(!response.ok)throw Error(data.detail||"Scan failed");paint(data);toast("Security scan completed.");}catch(error){toast(error.message||"Could not reach the scanner.");}finally{button.disabled=false;button.textContent="↻ Run security scan";health()}}button.addEventListener("click",runScan);
const authzButton=$("runAuthzAudit");
async function runAuthzAudit(){authzButton.disabled=true;authzButton.textContent="Auditing…";$("authzSummary").textContent="Running synthetic authentication and ownership checks…";$("authzResults").innerHTML="";try{const response=await fetch("/security/authorization-audit",{method:"POST",headers:{"Accept":"application/json"},cache:"no-store"});const data=await response.json();if(!response.ok)throw Error(data.detail||"Authorization audit failed");$("authzSummary").textContent=data.passed+" of "+data.checks_run+" checks passed · "+data.failed+" failed";$("authzResults").innerHTML=(data.checks||[]).map(x=>'<div class="audit-row"><span class="audit-status '+(x.status==="PASS"?"pass":"fail")+'">'+esc(x.status)+'</span><div><strong>'+esc(x.id)+'</strong><p>'+esc(x.evidence)+'</p></div></div>').join("");toast("Authorization audit completed.");}catch(error){$("authzSummary").textContent=error.message||"Could not run authorization audit.";}finally{authzButton.disabled=false;authzButton.textContent="Run authorization audit";}}
authzButton.addEventListener("click",runAuthzAudit);
const simulateLabButton=$("simulateLab");
const restoreLabButton=$("restoreLab");
const verifyLabButton=$("verifyLab");
const labState=$("labState");
const labMessage=$("labMessage");
async function verifyLab(){
  verifyLabButton.disabled=true;
  verifyLabButton.textContent="Verifying…";
  try{
    const response=await fetch("/health",{cache:"no-store"});
    if(!response.ok)throw Error("Health endpoint returned HTTP "+response.status);
    const header=response.headers.get("X-Frame-Options");
    const secure=header!==null&&header.toUpperCase()==="DENY";
    labState.textContent=secure?"SECURE CONFIGURATION":"MISCONFIGURATION DETECTED";
    labState.className="status "+(secure?"":"warning-status");
    labMessage.textContent=secure
      ?"Verified: X-Frame-Options: DENY is present on /health. The secure configuration is active."
      :"Verified: X-Frame-Options is missing or incorrect on /health. Run the security scan to inspect the finding, then restore the secure configuration.";
    toast(secure?"Secure header verified.":"Missing security header detected.");
  }catch(error){
    labMessage.textContent=error.message||"Could not verify the local health response.";
    toast("Configuration verification failed.");
  }finally{
    verifyLabButton.disabled=false;
    verifyLabButton.textContent="Verify configuration";
  }
}
async function runLabAction(path,button,busyText,successText){
  const controls=[simulateLabButton,restoreLabButton,verifyLabButton];
  controls.forEach(control=>control.disabled=true);
  const original=button.textContent;
  button.textContent=busyText;
  labMessage.textContent="Applying the lab action…";
  try{
    const response=await fetch(path,{method:"POST",headers:{"Accept":"application/json"},cache:"no-store"});
    const data=await response.json();
    if(!response.ok)throw Error(data.detail||"Lab action failed");
    labMessage.textContent=successText;
    toast(data.active?"Misconfiguration simulation enabled.":"Secure configuration restored.");
    await verifyLab();
    await refreshMonitoring();
  }catch(error){
    labMessage.textContent=error.message||"Could not complete the lab action.";
    toast("Lab action failed.");
  }finally{
    controls.forEach(control=>control.disabled=false);
    button.textContent=original;
  }
}
simulateLabButton.addEventListener("click",()=>{
  if(!window.confirm("Enable the controlled training misconfiguration? Only the local /health response will be affected."))return;
  runLabAction("/security/lab/simulate-misconfiguration",simulateLabButton,"Enabling…","Training simulation enabled. Run the security scan to detect the missing header.");
});
restoreLabButton.addEventListener("click",()=>{
  runLabAction("/security/lab/restore",restoreLabButton,"Restoring…","Restore request completed. Verifying the security header…");
});
verifyLabButton.addEventListener("click",verifyLab);


const aiSecurityButton=$("runAiSecurity");
aiSecurityButton.addEventListener("click",async()=>{
  aiSecurityButton.disabled=true;
  aiSecurityButton.textContent="Running scenarios…";
  $("aiLabNote").textContent="Running deterministic synthetic scenarios…";
  $("aiLabResults").innerHTML="";
  try{
    const response=await fetch("/security/lab/ai-security-checks",{method:"POST",headers:{"Accept":"application/json"},cache:"no-store"});
    const data=await response.json();
    if(!response.ok)throw Error(data.detail||"AI security scenarios failed");
    $("aiLabNote").textContent=data.checks_run+" scenarios reviewed · "+data.mode+" · Live LLM called: "+(data.llm_called?"yes":"no")+". "+data.note;
    $("aiLabResults").innerHTML=(data.checks||[]).map(item=>'<div class="audit-row"><span class="audit-status pass">'+esc(item.status)+'</span><div><strong>'+esc(item.id)+" · "+esc(item.name)+'</strong><p>'+esc(item.detail)+'</p></div></div>').join("");
    toast("AI security scenarios completed.");
    await refreshMonitoring();
  }catch(error){
    $("aiLabNote").textContent=error.message||"Could not run AI security scenarios.";
    toast("AI security lab failed.");
  }finally{
    aiSecurityButton.disabled=false;
    aiSecurityButton.textContent="Run AI security scenarios";
  }
});

health();
const refreshEventsButton=$("refreshEvents");
const severityFilter=$("severityFilter");
const typeFilter=$("typeFilter");
function eventLabel(value){return String(value||"event").replaceAll("_"," ").toUpperCase()}
async function loadEvents(){const summary=$("eventSummary");const list=$("eventList");try{const params=new URLSearchParams({limit:"50",severity:severityFilter.value,event_type:typeFilter.value});const response=await fetch("/security/events?"+params.toString(),{headers:{"Accept":"application/json"},cache:"no-store"});const data=await response.json();if(!response.ok)throw Error(data.detail||"Could not load events");summary.textContent=data.count+" matching event"+(data.count===1?"":"s")+" · latest 50";list.innerHTML=data.events.length?data.events.map(event=>'<div class="event-row"><span class="event-severity '+esc(event.severity)+'">'+esc(event.severity.toUpperCase())+'</span><div class="event-main"><strong>'+esc(eventLabel(event.event_type))+'</strong><p>'+esc(event.description)+'</p></div><time>'+esc(new Date(event.created_at).toLocaleString())+'</time></div>').join(""):'<div class="findings-empty"><strong>No matching security events</strong><p>Try another filter or perform an API action.</p></div>';}catch(error){summary.textContent=error.message||"Could not load event history.";list.innerHTML="";}}
async function loadAnalytics(){try{const response=await fetch("/security/analytics",{cache:"no-store"});const data=await response.json();if(!response.ok)throw Error(data.detail||"Analytics unavailable");$("analyticsTotal").textContent=data.total_events;$("analyticsFailed").textContent=data.failed_logins_24h;$("analyticsSuccess").textContent=data.successful_logins_24h;$("analyticsLimited").textContent=data.rate_limited_24h;const max=Math.max(1,...data.breakdown.map(x=>x.count));$("analyticsChart").innerHTML=data.breakdown.length?data.breakdown.map(x=>'<div class="bar-row"><span>'+esc(eventLabel(x.event_type))+'</span><div class="bar-track"><i style="width:'+Math.max(3,100*x.count/max)+'%"></i></div><b>'+x.count+'</b></div>').join(""):'<p>No events recorded in the last 24 hours.</p>';$("alertList").innerHTML=data.alerts.length?data.alerts.map(a=>'<div class="detected-alert"><b>'+esc(a.title)+'</b><p>'+esc(a.detail)+'</p></div>').join(""):'<div class="no-alert">No detection rules triggered in the latest evaluation.</div>';}catch(error){$("analyticsChart").textContent=error.message||"Analytics unavailable.";}}
async function refreshMonitoring(){await Promise.all([loadEvents(),loadAnalytics()]);}
refreshEventsButton.addEventListener("click",refreshMonitoring);
severityFilter.addEventListener("change",loadEvents);
typeFilter.addEventListener("change",loadEvents);
refreshMonitoring();
setInterval(refreshMonitoring,10000);


// Vulnerability register: all server-provided text is escaped before insertion.
const findingForm=$("findingForm");
async function loadFindingRegister(){
  try{
    const response=await fetch("/security/findings",{cache:"no-store"});
    const data=await response.json();
    if(!response.ok)throw Error(data.detail||"Could not load findings");
    $("findingRegisterStatus").textContent=data.count+" finding(s) recorded · local-only register";
    $("findingRegisterList").innerHTML=data.findings.length?data.findings.map(item=>
      '<div class="audit-row"><span class="audit-status '+(item.status==="resolved"?"pass":"fail")+'">'+esc(item.status.toUpperCase())+'</span><div><strong>'+esc(item.title)+' · '+esc(item.severity.toUpperCase())+'</strong><p>'+esc(item.category)+' · '+esc(item.affected_component)+'</p><p>'+esc(item.evidence)+'</p><p><b>Impact:</b> '+esc(item.impact)+'</p><p><b>Remediation:</b> '+esc(item.remediation)+'</p><p><b>Retest:</b> '+esc(item.retest_evidence||"Not yet recorded")+'</p><div class="event-actions"><button class="secondary" data-retest="'+item.id+'" data-result="pass">Record passing retest</button><button class="secondary" data-retest="'+item.id+'" data-result="fail">Record failing retest</button><button class="secondary" data-explain="'+item.id+'">AI explanation</button></div></div></div>'
    ).join(""):'<div class="findings-empty"><strong>No findings recorded</strong><p>Use the form above to document a finding.</p></div>';
  }catch(error){$("findingRegisterStatus").textContent=error.message||"Could not load findings";}
}
findingForm.addEventListener("submit",async event=>{
  event.preventDefault();
  const payload={
    title:$("findingTitle").value,category:$("findingCategory").value,severity:$("findingSeverity").value,
    affected_component:$("findingComponent").value,evidence:$("findingEvidence").value,
    impact:$("findingImpact").value,remediation:$("findingRemediation").value
  };
  const submit=findingForm.querySelector('button[type="submit"]');submit.disabled=true;
  try{
    const response=await fetch("/security/findings",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(payload)});
    const data=await response.json();if(!response.ok)throw Error(data.detail||"Could not save finding");
    findingForm.reset();$("findingSeverity").value="medium";toast("Finding recorded.");await loadFindingRegister();await refreshMonitoring();
  }catch(error){toast(error.message||"Could not save finding");}
  finally{submit.disabled=false;}
});
$("findingRegisterList").addEventListener("click",async event=>{
  const retest=event.target.closest("[data-retest]");
  const explain=event.target.closest("[data-explain]");
  if(retest){
    const evidence=window.prompt("Enter the reviewer evidence for this retest (at least 8 characters):");
    if(evidence===null)return;
    if(evidence.trim().length<8){toast("Retest evidence must contain at least 8 characters.");return;}
    try{
      const response=await fetch("/security/findings/"+retest.dataset.retest+"/retest",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({result:retest.dataset.result,evidence})});
      const data=await response.json();if(!response.ok)throw Error(data.detail||"Retest failed");
      toast("Retest evidence recorded: "+data.status);await loadFindingRegister();await refreshMonitoring();
    }catch(error){toast(error.message||"Retest failed");}
  }
  if(explain){
    try{
      const response=await fetch("/security/ai/explain",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({finding_id:Number(explain.dataset.explain)})});
      const data=await response.json();if(!response.ok)throw Error(data.detail||"AI explanation unavailable");
      window.alert(data.explanation);
    }catch(error){toast(error.message||"AI explanation unavailable; configure OPENAI_API_KEY.");}
  }
});
$("runCryptoAudit").addEventListener("click",async()=>{
  const button=$("runCryptoAudit");button.disabled=true;button.textContent="Auditing…";
  try{
    const response=await fetch("/security/crypto-audit",{cache:"no-store"});const data=await response.json();
    if(!response.ok)throw Error(data.detail||"Crypto audit failed");
    $("cryptoAuditResults").innerHTML=data.checks.map(item=>
      '<div class="audit-row"><span class="audit-status '+(item.status==="PASS"?"pass":"fail")+'">'+esc(item.status)+'</span><div><strong>'+esc(item.control.replaceAll("_"," "))+'</strong><p>'+esc(item.detail)+'</p><p><b>Remediation:</b> '+esc(item.remediation)+'</p></div></div>'
    ).join("");
    toast("Cryptographic posture audit completed.");
  }catch(error){$("cryptoAuditResults").textContent=error.message||"Crypto audit failed";}
  finally{button.disabled=false;button.textContent="Run crypto audit";}
});
loadFindingRegister();
