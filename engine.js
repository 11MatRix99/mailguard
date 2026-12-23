/* MailGuard: transparent, local static email triage. No reputation or DNS calls. */
(function(root){
'use strict';
function headers(raw){const out={};raw.replace(/\r\n/g,'\n').replace(/\n[ \t]+/g,' ').split('\n').forEach(line=>{const m=line.match(/^([\w-]+):\s*(.*)$/);if(m)(out[m[1].toLowerCase()]??=[]).push(m[2]);});return out;}
function bytes(str){return Uint8Array.from(str,c=>c.charCodeAt(0)&255);}
function decode(raw,encoding='',charset='utf-8'){
 try{let b;if(/base64/i.test(encoding))b=bytes(atob(raw.replace(/\s/g,'')));else if(/quoted-printable/i.test(encoding))b=bytes(raw.replace(/=\r?\n/g,'').replace(/=([\da-f]{2})/gi,(_,h)=>String.fromCharCode(parseInt(h,16))));else return raw;
 return new TextDecoder(charset).decode(b);}catch{return raw;}
}
function cleanHTML(s){return s.replace(/<(script|style)[\s\S]*?<\/\1>/gi,'').replace(/<\/(p|div|li|tr)>|<br\s*\/?\s*>/gi,'\n').replace(/<[^>]*>/g,' ').replace(/&nbsp;/gi,' ').replace(/&amp;/gi,'&').replace(/&lt;/gi,'<').replace(/&gt;/gi,'>').replace(/&quot;/gi,'"').replace(/&#(\d+);/g,(_,n)=>String.fromCodePoint(Math.min(+n,0x10ffff)));}
function parse(raw,depth=0){
 if(depth>12)throw Error('The email contains too many nested MIME parts.');
 const normal=raw.replace(/\r\n/g,'\n');const split=normal.indexOf('\n\n');let hs='',body=normal;
 if(split>=0&&/^[\w-]+:/m.test(normal.slice(0,split))){hs=normal.slice(0,split);body=normal.slice(split+2);}
 else if(/^(From|To|Subject|Received|Authentication-Results|Content-Type|Date):/im.test(normal)){hs=normal;body='';}
 const h=headers(hs),get=k=>(h[k]||[]).join('\n');const ct=get('content-type')||'text/plain';const disp=get('content-disposition');
 const boundary=ct.match(/boundary\s*=\s*(?:"([^"]+)"|([^;\s]+))/i);let text='',html='',attachments=[],warnings=[];
 if(/^multipart\//i.test(ct)&&boundary){const mark='--'+(boundary[1]||boundary[2]);const chunks=body.split(mark).slice(1);for(let part of chunks){if(part.startsWith('--'))break;part=part.replace(/^\n/,'').replace(/\n$/,'');const p=parse(part,depth+1);text+='\n'+p.text;html+='\n'+p.html;attachments.push(...p.attachments);warnings.push(...p.warnings);}}
 else {const enc=get('content-transfer-encoding');const charset=ct.match(/charset\s*=\s*["']?([^;"'\s]+)/i)?.[1]||'utf-8';let fn=disp.match(/filename\s*=\s*(?:"([^"]+)"|([^;\n]+))/i)||ct.match(/name\s*=\s*(?:"([^"]+)"|([^;\n]+))/i);
 if(/attachment/i.test(disp)||fn){let payload;try{payload=/base64/i.test(enc)?bytes(atob(body.replace(/\s/g,''))):bytes(body.replace(/=\r?\n/g,'').replace(/=([\da-f]{2})/gi,(_,h)=>String.fromCharCode(parseInt(h,16))));}catch{payload=new Uint8Array();warnings.push('An attachment could not be decoded.');}attachments.push({name:(fn?.[1]||fn?.[2]||'Unnamed attachment').trim(),type:ct.split(';')[0],size:payload.length,payload});}
 else if(/text\/html/i.test(ct)){html=decode(body,enc,charset);text=cleanHTML(html);}else if(/text\/plain/i.test(ct))text=decode(body,enc,charset);else warnings.push('An unsupported content type could not be inspected.');}
 return {headers:h,text:text.trim(),html,attachments,warnings};
}
function domain(s){let email=s.match(/[\w.+-]+@([\w.-]+\.[a-z]{2,})/i);return email?.[1].toLowerCase().replace(/\.$/,'')||'';}
function host(u){try{return new URL(u.replace(/^hxxps/i,'https').replace(/^hxxp/i,'http').replace(/\[:\]/g,':').replace(/\[\.\]/g,'.')).hostname.toLowerCase();}catch{return '';}}
function same(a,b){return !!a&&!!b&&(a===b||a.endsWith('.'+b)||b.endsWith('.'+a));}
function analyze(raw){
 const p=parse(raw);const h=p.headers;const get=k=>(h[k]||[]).join('\n');const body=p.text,subject=get('subject');const source=subject+'\n'+body;
 const normal=source.replace(/hxxps/gi,'https').replace(/hxxp/gi,'http').replace(/\[:\]/g,':').replace(/\[\.\]/g,'.');
 const urls=[...new Set((normal.match(/https?:\/\/[^\s<>"']+/gi)||[]).map(s=>s.replace(/[).,;]+$/,'')))];
 // HTML destinations are examined as text, never inserted into the DOM.
 const href=[...p.html.matchAll(/href\s*=\s*["'](https?:\/\/[^"']+)/gi)].map(m=>m[1]);urls.push(...href.filter(u=>!urls.includes(u)));
 const from=domain(get('from')),to=domain(get('to')),reply=domain(get('reply-to'));const replyMismatch=!!(from&&reply&&!same(from,reply));
 const auth=get('authentication-results');const authentication=Object.fromEntries(['spf','dkim','dmarc'].map(k=>[k,auth.match(new RegExp('(?:^|[;\\s])'+k+'\\s*=\\s*([a-z]+)','i'))?.[1]?.toLowerCase()||'unknown']));
 const missing=['from','date','received','authentication-results'].filter(k=>!get(k));
 const times=(h.received||[]).map(s=>Date.parse(s.slice(s.lastIndexOf(';')+1))).reverse();const routeConflict=times.some((t,i)=>i&&Number.isFinite(t)&&Number.isFinite(times[i-1])&&t<times[i-1]);
 const invalidRoute=(h.received||[]).some(s=>!Number.isFinite(Date.parse(s.slice(s.lastIndexOf(';')+1))));
 const lines=source.split(/\n|(?<=[.!?])\s+/).filter(Boolean);
 const credentialRE=/(?:enter|provide|confirm|verify|submit|send|share|requests?|asking|asks|supply|update|re.?enter|validate).{0,65}(?:credentials?|password|passcode|login details|account details|one.time code)|(?:sign\s*in|log\s*in).{0,65}(?:verify|account|access)|(?:أدخل|ادخل|ارسل|أرسل|أكد).{0,45}(?:كلمة المرور|بيانات الدخول|رمز التحقق)/i;
 const nonRequest=/^(?:never|do not|don't|no need to)\b|(?:does not|doesn't|never) (?:ask|request)|لا (?:تشارك|ترسل)/i;
 const credentialLine=lines.find(l=>(credentialRE.test(l)||(/\b(?:sign\s*in|log\s*in)\b/i.test(l)&&/https?:|hxxps?:/i.test(source)))&&!nonRequest.test(l.trim()));const credential=!!credentialLine;
 const paymentLine=lines.find(l=>/(?:chang|replac|updat|new).{0,70}(?:payment|bank|supplier.{0,20}account)|(?:payment|bank).{0,40}(?:chang|new|updat)|تغيير.{0,30}(?:حساب|بنكي)/i.test(l));
 const bypassLine=lines.find(l=>/(?:avoid|skip|bypass|without|do not|don't).{0,45}(?:confirm|verif|call|phone)|تجاهل.{0,25}(?:تحقق|تأكيد)/i.test(l));
 const urgent=/\burgent\w*\b|immediately|right now|today only|عاجل|فوراً/i.test(source);
 const executionLine=lines.find(l=>/(?:request|asks?|please|must|need|unexpected).{0,70}(?:run|execute|enable macros|open.{0,20}\.exe)|(?:run|execute|enable macros).{0,70}(?:attachment|\.exe|\.bat|\.js|\.scr|\.ps1)|شغل.{0,30}(?:المرفق|الملف)/i.test(l)&&!nonRequest.test(l.trim()));
 const executable=p.attachments.some(a=>/\.(exe|scr|com|bat|cmd|ps1|vbs|js|msi|hta)$/i.test(a.name));
 const externalHosts=urls.map(host).filter(Boolean).filter(d=> to ? !same(d,to):from?!same(d,from):true);
 const external=externalHosts.length>0;
 const authIssue=Object.values(authentication).some(v=>['fail','softfail','temperror','permerror'].includes(v));
 const safetyAdvice=/never share|does not ask you to sign in|password safety|لا تشارك/i.test(body);
 const routine=/workshop|meeting|reading list|timetable|room|schedule|appointment|receipt|thank you|موعد|اجتماع|ورشة/i.test(body);
 const evidence=[];const add=(label,detail,quote,kind='neutral')=>evidence.push({label,detail,quote:quote||'',kind});
 let verdict='Suspicious',reason='There is not enough verified context to call this email benign.',path=[];
 if(credential&&external){verdict='Phishing';reason='A credential request directs the reader to an external destination.';path=['q1','phishing'];}
 else if(paymentLine&&bypassLine&&(urgent||replyMismatch)){verdict='Phishing';reason='A payment-account change asks to bypass verification, with additional warning signs.';path=['q1','q2','phishing'];}
 else if(executionLine&&(p.attachments.length||/unexpected|purported|attachment|\.exe/i.test(source))){verdict='Phishing';reason='An unexpected request asks the reader to execute an attachment or program.';path=['q1','q2','q3','phishing'];}
 else if(missing.length||routeConflict||invalidRoute||replyMismatch||authIssue||p.warnings.length||executable){reason='Missing, conflicting or risky evidence needs independent verification.';path=['q1','q2','q3','q4','suspicious'];}
 else if((routine||safetyAdvice)&&!credential&&!paymentLine&&!executionLine&&!urls.length&&!executable&&['spf','dkim','dmarc'].every(k=>authentication[k]==='pass')&&!!body){verdict='Benign';reason='Routine content or safety advice has no observed sensitive request or unresolved header warning.';path=['q1','q2','q3','q4','q5','benign'];}
 else path=['q1','q2','q3','q4','q5','suspicious'];
 if(credentialLine)add('Credential request','The message asks for login information.',credentialLine,'risk');
 if(external)add('External destination','Destination differs from the recipient organisation (or sender when no recipient is supplied).',externalHosts.join(', '),credential?'risk':'neutral');
 if(paymentLine)add('Payment-account change','A changed payment destination needs independent confirmation.',paymentLine,'risk');
 if(bypassLine)add('Verification bypass','The message asks to avoid normal verification.',bypassLine,'risk');
 if(executionLine)add('Execution request','This is a request to run a file; it is not a malware diagnosis.',executionLine,'risk');
 if(executable)add('Executable attachment name','An executable or script filename requires safe specialist inspection.',p.attachments.filter(a=>/\.(exe|scr|com|bat|cmd|ps1|vbs|js|msi|hta)$/i.test(a.name)).map(a=>a.name).join(', '),'risk');
 if(replyMismatch)add('Reply address mismatch','Replies go to a different domain from the visible sender.',get('from')+' → '+get('reply-to'),'warning');
 if(routeConflict)add('Reversed delivery time','One Received hop is earlier than its preceding hop; check clocks or message data.',(h.received||[]).join('\n'),'warning');
 if(missing.length)add('Incomplete headers','These fields are missing. Missing does not mean failed.',missing.join(', '),'warning');
 if(invalidRoute)add('Unreadable routing time','A Received timestamp could not be parsed.','Received','warning');
 if(authIssue)add('Authentication needs review','Recorded authentication failures or errors require context; they are not live verification.',Object.entries(authentication).map(([a,b])=>a.toUpperCase()+': '+b).join(' · '),'warning');
 if(auth&& !authIssue)add('Recorded authentication','Header values are supplied claims, not independently verified DNS or signatures.',Object.entries(authentication).map(([a,b])=>a.toUpperCase()+': '+b).join(' · '));
 if(safetyAdvice&&!credential)add('Safety advice','A password keyword alone is not evidence of phishing.',body,'positive');
 if(verdict==='Benign'&&!safetyAdvice)add('Routine message','No credential, payment-change or execution request was detected.',body,'positive');
 for(const warning of p.warnings)add('Inspection limit',warning,'','warning');
 if(!evidence.length)add('More context needed','No decisive evidence was found. Verify the request with a known contact.',body||'No readable message body.','warning');
 return {verdict,reason,evidence,path,authentication,from:get('from')||'Not supplied',replyTo:get('reply-to')||'Not supplied',subject:subject||'No subject',urls,attachments:p.attachments,body,missing};
}
const api={analyze,parse};if(typeof module!=='undefined')module.exports=api;root.MailGuard=api;
})(typeof globalThis!=='undefined'?globalThis:this);
