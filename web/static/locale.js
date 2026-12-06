/* UI localization only. Original evidence, API payloads and input values are invariant. */
(() => {
'use strict';
const messages=window.IOC_MESSAGES,entries=new Map(),attrs=new Map(),textEntries=new Map();
let language='en';try{const saved=localStorage.getItem('ioc-language');language=saved==='ar'||saved==='en'?saved:navigator.language?.startsWith('ar')?'ar':'en';}catch{}
const isolate=value=>String(value).replace(/https?:\/\/[^\s]+|\b(?:[\w-]+\.)+[\w-]+(?:\/[\w/?=&%-]+)?|\b(?:DNS|Squid|HTTP|CONNECT|GET|UTC|JSON|SHA256|URLhaus|ThreatFox|VirusTotal|AbuseIPDB)\b/g,x=>'\u2066'+x+'\u2069');
function rawTranslate(key){
 if(messages[key])return messages[key];let m;
 const rules=[
 [/^([○✓◐–]) (.+)$/,m=>m[1]+' '+rawTranslate(m[2])],
 [/^(.+) · (\d+)$/,m=>rawTranslate(m[1])+' · '+m[2]],
 [/^Missing (DNS|PROXY) source$/,m=>'مصدر '+m[1]+' غير مرفوع'],
 [/^No (DNS|PROXY) log was supplied\. Activity in this source cannot be assessed\.$/,m=>'لم يُرفع سجل '+m[1]+'. لا يمكن تقييم نشاط هذا المصدر.'],
 [/^Saved (dns|proxy|observables) evidence$/,m=>'دليل '+m[1]+' المحفوظ'],
 [/^(DNS|PROXY) diagnostic (\d+)$/,m=>m[1]+' · التشخيص '+m[2]],
 [/^Rejected (DNS|PROXY) rows$/,m=>'أسطر '+m[1]+' المرفوضة'],
 [/^Provider engine counts: malicious (.+?) \| suspicious (.+?) \| undetected (.+?) \| harmless (.+)$/,m=>'تصنيفات محركات المصدر: خبيث '+m[1]+' | مشبوه '+m[2]+' | دون اكتشاف '+m[3]+' | غير ضار '+m[4]+'؛ هذه تصنيفات المصدر وليست حكم المنصة.'],
 [/^Provider abuse confidence: (.+?)\/100 \(provider rating, not an IOC Analyzer risk score\)$/,m=>'مؤشر الثقة بالإساءة لدى المصدر: '+m[1]+'/100؛ تقييم المصدر وليس درجة خطورة من المنصة.'],
 [/^Provider confidence: (.+?)\/100 \(not an IOC Analyzer risk score\)$/,m=>'ثقة المصدر: '+m[1]+'/100؛ ليست درجة خطورة من المنصة.'],
 [/^Reports in (\d+) days: (.+?) \| Distinct reporters: (.+)$/,m=>'البلاغات خلال '+m[1]+' يومًا: '+m[2]+' | جهات الإبلاغ المختلفة: '+m[3]],
 [/^Showing (\d+) of (\d+) returned relationships\. Provider results may also be limited\.$/,m=>'المعروض '+m[1]+' من '+m[2]+' علاقات مستلمة. قد تكون نتائج المصدر محدودة أيضًا.'],

 [/^(\d+) with local matches$/,m=>m[1]+' بتطابق محلي'],
 [/^(\d+) unresolved$/,m=>m[1]+' نتائج غير محسومة'],
 [/^Page (\d+) of (\d+)$/,m=>'الصفحة '+m[1]+' من '+m[2]],
 [/^(\d+) of (\d+) services complete$/,m=>'اكتملت '+m[1]+' من '+m[2]+' خدمات'],
 [/^(\d+) matching events · DNS (\d+) · (Squid|Proxy) (\d+) · (\d+) message occurrences\.$/,m=>'الأحداث المتطابقة: '+m[1]+' · DNS: '+m[2]+' · '+(m[3]==='Squid'?'Squid':'الوكيل')+': '+m[4]+' · مرات الظهور في الرسالة: '+m[5]+'.'],
 [/^(\d+) displayed of (\d+) summarized rows; (\d+) distinct normalized values extracted\.(.*)$/,m=>'المؤشرات المطابقة للتصفية: '+m[1]+' من '+m[2]+' صفوف ملخّصة؛ إجمالي القيم المستخرجة: '+m[3]+'.'+(m[4]?' العرض محدود؛ تبقى المواضع الأصلية كاملة في JSON.':'')],
 [/^Review evidence for (\w+) (.+)$/,m=>'استعرض دليل المؤشر '+m[1]+': '+m[2]],
 [/^Message occurrence (\d+)$/,m=>'موضع المؤشر في الرسالة: '+m[1]],
 [/^(DNS|PROXY) event (\d+) · line (\d+)$/,m=>m[1]+' · الحدث '+m[2]+' · السطر '+m[3]],
 [/^(.+) · line (\d+)$/,m=>m[1]+' · السطر '+m[2]],
 [/^HTTP (\w+) request$/,m=>'طلب HTTP بطريقة '+m[1]],
 [/^HTTP (\d+|null) status recorded$/,m=>m[1]==='null'?'لم تُسجّل حالة استجابة':'سُجّلت حالة HTTP '+m[1]],
 [/^Accepted: (\d+) · Rejected: (\d+)$/,m=>'الأسطر المقبولة: '+m[1]+' · المرفوضة: '+m[2]],
 [/^Source coverage & review notes · (\d+)$/,m=>'تغطية المصادر وملاحظات المراجعة · '+m[1]],
 [/^Parsing \/ extraction issues \((\d+)\)$/,m=>'تشخيصات القراءة والاستخراج ('+m[1]+')'],
 [/^Excluded header occurrences: (\d+)$/,m=>'مواضع الترويسات المستبعدة: '+m[1]],
 [/^Extraction notes: (\d+)$/,m=>'ملاحظات الاستخراج: '+m[1]],
 [/^This review expires at (.+)\. Changed values or recipients require a new review\.$/,m=>'تنتهي صلاحية هذه المراجعة عند '+m[1]+'. تغيير القيم أو الجهات يتطلب مراجعة جديدة.'],
 [/^(\d+) eligible indicators shown \(maximum 100\)\. Select at most three\. Headers, non-global IPs and URLs over 2048 bytes are excluded\.$/,m=>'المؤشرات المؤهلة المعروضة: '+m[1]+' (حتى 100). اختر ثلاثة على الأكثر. تُستبعد الترويسات وعناوين IP غير العامة والروابط التي تتجاوز 2048 بايت.'],
 [/^(.+) · Attempt (\d+) · (Original investigation|Reanalysis) · (.+)$/,m=>m[1]+' · المحاولة '+m[2]+' · '+(m[3]==='Reanalysis'?'إعادة تحليل':'التحقيق الأصلي')+' · '+m[4]],
 [/^(?:Squid|The proxy log) recorded a request matching the complete message URL(?: for (.+?))?\.(.*)$/,m=>'سجّل '+(m[0].startsWith('Squid')?'Squid':'الوكيل')+' طلبًا يطابق رابط الرسالة كاملًا'+(m[1]?' إلى '+m[1]:'')+'.'+(m[2]?' وتظهر سجلات DNS استعلامات عن المضيف نفسه.':'')],
 [/^The matching source record carries an explicit proxy-denial classification(?: for (.+?))?\.$/,m=>'يحمل سجل المصدر المتطابق تصنيفًا صريحًا بالمنع من الوكيل'+(m[1]?' للمضيف '+m[1]:'')+'.'],
 [/^The proxy recorded CONNECT(?: for (.+?))?\.$/,m=>'سجّل الوكيل طلب CONNECT'+(m[1]?' للمضيف '+m[1]:'')+'.'],
 [/^A proxy destination host matched(?: (.+?))?\. No complete-URL match supports this readout\.$/,m=>'طابقت وجهة الوكيل المضيف'+(m[1]?' '+m[1]:'')+'. لا يوجد تطابق للرابط كاملًا يدعم هذه الخلاصة.'],
 [/^The supplied DNS records contain a matching query(?: for (.+?))?\.$/,m=>'تتضمن سجلات DNS المرفوعة استعلامًا متطابقًا'+(m[1]?' عن '+m[1]:'')+'.'],
 [/^Correlate (?:the recorded client address (.+?)|the matching client records) and source timestamps with endpoint or user-action telemetry to investigate clicks, downloads or execution\.$/,m=>'اربط '+(m[1]?'عنوان العميل المسجّل '+m[1]:'سجلات العملاء المتطابقة')+' وأوقات المصادر ببيانات الجهاز أو نشاط المستخدم للتحقق من النقرات والتنزيلات وتشغيل الملفات.'],
 [/^(\d+) (?:other )?extracted indicators? ha(?:s|ve) no match in the supplied scope\.$/,m=>'عدد المؤشرات المستخرجة التي لا تطابق ضمن النطاق المرفوع: '+m[1]+'.'],
 [/^(\d+) source (?:row was|rows were) rejected\.$/,m=>'عدد أسطر المصدر المرفوضة: '+m[1]+'.'],
 [/^(\d+) matched message values refer to this same host\. Shared events are counted once; this is not a count of separate destinations\.$/,m=>'تشير '+m[1]+' قيم متطابقة إلى المضيف نفسه. تُحسب الأحداث المشتركة مرة واحدة، ولا يمثل ذلك عدد وجهات منفصلة.'],
 [/^The destination host is linked to a proxy record( and DNS query records)?\. A host match does not establish the complete message URL\.$/,m=>'يرتبط المضيف بسجل لدى الوكيل'+(m[1]?' وسجلات استعلامات DNS':'')+'. تطابق المضيف لا يثبت رابط الرسالة كاملًا.']
 ];
 for(const [pattern,render] of rules)if((m=key.match(pattern)))return render(m);
 // Compound narrative clauses are translated independently; domain dots are not separators.
 const pieces=key.split(/(?<=\.) (?=[A-Z0-9])/);if(pieces.length>1){const output=pieces.map(piece=>rawTranslate(piece));if(output.some((part,i)=>part!==pieces[i]))return output.join(' ');}
 if(key.endsWith(' ↗')&&messages[key.slice(0,-2)])return messages[key.slice(0,-2)]+' ↗';
 const parts=key.split(/ (\||·) /);if(parts.length>1)return parts.map(part=>part==='|'||part==='·'?part:rawTranslate(part)).join(' ');
 const prefixPairs=[['Source: ','المصدر: '],['Retrieved: ','وقت الاستعلام: '],['Request: ','وقت الطلب: '],['Recipient: ','الجهة المستقبلة: '],['Attempt started: ','بداية المحاولة: '],['Finished: ','نهاية المحاولة: '],['Requested services: ','الخدمات المطلوبة: '],['Reviewed disclosure recorded: ','مراجعة المشاركة محفوظة: '],['Sharing acknowledged: ','تأكيد المشاركة: '],['Message occurrence references: ','مراجع مواضع المؤشر: '],['Provider analysis date: ','تاريخ تحليل المصدر: '],['Last reported: ','آخر بلاغ: '],['Snapshot reused: ','وقت إعادة استخدام النسخة: '],['Lookup: ','حالة الاستعلام: '],['Provider malware label: ','تسمية البرمجية وفق المصدر: '],['Extraction notes: ','ملاحظات الاستخراج: ']];
 for(const [prefix,translated] of prefixPairs)if(key.startsWith(prefix)){const tail=key.slice(prefix.length);return translated+(messages[tail]||tail.replace(/^true$/,'نعم').replace(/^false$/,'لا'));}
 if(key.includes(': ')&&key.indexOf(': ')<15){const [prefix,...rest]=key.split(': ');if(['VirusTotal','AbuseIPDB','URLhaus','ThreatFox'].includes(prefix))return prefix+': '+rawTranslate(rest.join(': '));}
 return key;
}
function t(source){const value=String(source);if(language!=='ar')return value;const trimmed=value.trim(),translated=rawTranslate(trimmed);return value.replace(trimmed,translated===trimmed?trimmed:isolate(translated));}
let cleanupQueued=false;function cleanup(){if(cleanupQueued)return;cleanupQueued=true;queueMicrotask(()=>{cleanupQueued=false;for(const map of [entries,attrs,textEntries])for(const key of map.keys())if(!key.isConnected)map.delete(key);});}
function write(element,source){source=String(source??'');entries.set(element,source);element.textContent=t(source);cleanup();}
function attribute(element,name,source){let item=attrs.get(element);if(!item){item={};attrs.set(element,item);}item[name]=source;element.setAttribute(name,t(source));cleanup();}
const ignored='script,style,pre,[data-original],.technical-value,time,[data-language-toggle]';
function mount(root){
 const walker=document.createTreeWalker(root,NodeFilter.SHOW_TEXT);let n;while((n=walker.nextNode())){if(!n.nodeValue.trim()||n.parentElement.closest(ignored)||entries.has(n.parentElement)||textEntries.has(n))continue;textEntries.set(n,n.nodeValue);n.nodeValue=t(n.nodeValue);}
 for(const el of root.querySelectorAll('[aria-label],[placeholder],[title]')){if(el.closest(ignored))continue;for(const name of ['aria-label','placeholder','title'])if(el.hasAttribute(name)&&!attrs.get(el)?.[name])attribute(el,name,el.getAttribute(name));}
 for(const el of root.querySelectorAll('pre,.technical-value,time'))el.dir='ltr';
}
function setLanguage(next){language=next==='ar'?'ar':'en';document.documentElement.lang=language;document.documentElement.dir=language==='ar'?'rtl':'ltr';
 for(const [el,source] of entries){if(el.isConnected)el.textContent=t(source);else entries.delete(el);}for(const [n,source]of textEntries){if(n.isConnected)n.nodeValue=t(source);else textEntries.delete(n);}
 for(const [el,values]of attrs){if(!el.isConnected){attrs.delete(el);continue;}for(const [name,source]of Object.entries(values))el.setAttribute(name,t(source));}
 for(const el of document.querySelectorAll('[data-language-toggle]')){el.textContent=language==='ar'?'English':'العربية';el.lang=language==='ar'?'en':'ar';el.dir='ltr';el.setAttribute('aria-label',language==='ar'?'Switch to English':'التبديل إلى العربية');}
 try{localStorage.setItem('ioc-language',language);}catch{}document.title=language==='ar'?'IOC Analyzer · مساحة التحقيق':'IOC Analyzer · Evidence workspace';
}
window.IOCUI={t,write,attribute,mount,setLanguage,get language(){return language;}};
for(const b of document.querySelectorAll('[data-language-toggle]'))b.onclick=()=>setLanguage(language==='ar'?'en':'ar');setLanguage(language);
})();
